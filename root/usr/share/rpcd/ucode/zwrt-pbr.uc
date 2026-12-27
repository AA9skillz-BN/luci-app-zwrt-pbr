'use strict';

import { readfile, popen } from 'fs';
import { cursor } from 'uci';

const SYSROOT = getenv('ZWRT_PBR_SYSROOT') || '';
const MARK_MASK = '0x00f00000';

function sp(p) {
	return SYSROOT ? (SYSROOT + p) : p;
}

function runPbr(cmd) {
	if (SYSROOT)
		return 0;
	return system('/usr/sbin/zwrt-pbr ' + cmd + ' >/dev/null 2>&1');
}

function ipToInt(ip) {
	if (type(ip) != 'string' || !match(ip, /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/))
		return null;
	let p = split(ip, '.');
	let out = 0;
	for (let i = 0; i < 4; i++) {
		let n = int(p[i]);
		if (n != n || n < 0 || n > 255) return null;
		out = (out * 256) + n;
	}
	return out;
}

function parseIpv6Hextets(addr) {
	if (type(addr) != 'string' || index(addr, ':') < 0)
		return null;
	let low = lc(trim(addr));
	if (!match(low, /^[0-9a-f:]+$/) || index(low, ':::') >= 0)
		return null;
	let halves = split(low, '::');
	if (length(halves) > 2)
		return null;
	let left = (length(halves[0]) > 0) ? split(halves[0], ':') : [];
	let right = (length(halves) == 2 && length(halves[1]) > 0) ? split(halves[1], ':') : [];
	if (length(halves) == 1 && length(left) != 8)
		return null;
	if (length(halves) == 2 && (length(left) + length(right)) >= 8)
		return null;
	let out = [];
	for (let g in left) {
		if (!match(g, /^[0-9a-f]{1,4}$/)) return null;
		let v = hex(g);
		if (v != v) return null;
		push(out, v);
	}
	if (length(halves) == 2) {
		let zeros = 8 - length(left) - length(right);
		for (let i = 0; i < zeros; i++)
			push(out, 0);
		for (let g in right) {
			if (!match(g, /^[0-9a-f]{1,4}$/)) return null;
			let v = hex(g);
			if (v != v) return null;
			push(out, v);
		}
	}
	return length(out) == 8 ? out : null;
}

function isMac(tok) {
	return type(tok) == 'string' && !!match(lc(trim(tok)), /^[0-9a-f]{2}:[0-9a-f]{2}:[0-9a-f]{2}:[0-9a-f]{2}:[0-9a-f]{2}:[0-9a-f]{2}$/);
}

function ipMatchesSpec(ip, specList) {
	let ipNum = ipToInt(ip);
	if (ipNum == null) return false;
	for (let raw in split(replace(specList, /,/g, ' '), /\s+/)) {
		let item = trim(raw);
		if (!length(item)) continue;
		if (index(item, '/') >= 0) {
			let parts = split(item, '/');
			let net = ipToInt(parts[0]);
			let bits = int(parts[1]);
			if (net == null || bits != bits || bits < 0 || bits > 32) continue;
			let shift = 32 - bits;
			let div = 1;
			for (let i = 0; i < shift; i++) div = div * 2;
			if (int(ipNum / div) == int(net / div))
				return true;
		} else if (item == ip) {
			return true;
		}
	}
	return false;
}

function ip6MatchesSpec(ip, specList) {
	let target = parseIpv6Hextets(ip);
	if (!target) return false;
	for (let raw in split(replace(specList, /,/g, ' '), /\s+/)) {
		let item = trim(raw);
		if (!length(item) || index(item, ':') < 0 || isMac(item)) continue;
		let slash = index(item, '/');
		let netAddr = slash >= 0 ? substr(item, 0, slash) : item;
		let bits = 128;
		if (slash >= 0) {
			let bs = substr(item, slash + 1);
			if (!match(bs, /^[0-9]{1,3}$/)) continue;
			bits = int(bs);
			if (bits != bits || bits < 0 || bits > 128) continue;
		}
		let net = parseIpv6Hextets(netAddr);
		if (!net) continue;
		let matched = true;
		let rem = bits;
		for (let i = 0; i < 8 && rem > 0; i++) {
			if (rem >= 16) {
				if (target[i] != net[i]) { matched = false; break; }
				rem -= 16;
			} else {
				let shift = 16 - rem;
				let div = 1;
				for (let k = 0; k < shift; k++) div = div * 2;
				if (int(target[i] / div) != int(net[i] / div)) { matched = false; break; }
				rem = 0;
			}
		}
		if (matched) return true;
	}
	return false;
}

function macMatchesSpec(mac, specList) {
	if (!isMac(mac)) return false;
	let low = lc(trim(mac));
	for (let raw in split(replace(specList, /,/g, ' '), /\s+/)) {
		let item = lc(trim(raw));
		if (item == low) return true;
	}
	return false;
}

function domainMatches(target, domList) {
	let host = lc(trim('' + (target || '')));
	if (!length(host)) return false;
	for (let raw in split(replace(domList, /,/g, ' '), /\s+/)) {
		let d = lc(trim(raw));
		if (!length(d)) continue;
		if (host == d) return true;
		let suff = '.' + d;
		if (length(host) > length(suff) && substr(host, length(host) - length(suff)) == suff)
			return true;
	}
	return false;
}

function portMatches(dport, portList) {
	let p = int(dport || 0);
	if (p != p || p <= 0) return false;
	let rawList = trim('' + (portList || ''));
	let neg = false;
	if (substr(rawList, 0, 1) == '!') {
		neg = true;
		rawList = trim(substr(rawList, 1));
	}
	let hit = false;
	for (let raw in split(replace(rawList, /,/g, ' '), /\s+/)) {
		let item = trim(raw);
		if (!length(item)) continue;
		if (index(item, '-') >= 0) {
			let rng = split(item, '-');
			if (p >= int(rng[0]) && p <= int(rng[1])) { hit = true; break; }
		} else if (p == int(item)) {
			hit = true;
			break;
		}
	}
	return neg ? !hit : hit;
}

function isSafeList(s, pat) {
	if (type(s) != 'string') return false;
	let t = trim(s);
	if (!length(t)) return true;
	return length(t) <= 512 && !!match(t, pat);
}

function classifyAddrField(raw, allowMac) {
	let text = trim('' + (raw || ''));
	if (!length(text))
		return { ok: true, neg: false, macs: [], v4s: [], v6s: [] };
	let neg = false;
	if (substr(text, 0, 1) == '!') {
		neg = true;
		text = trim(substr(text, 1));
	}
	if (!length(text) || index(text, '!') >= 0)
		return { ok: false, error: 'invalid_negation_syntax' };

	let macs = [];
	let v4s = [];
	let v6s = [];
	for (let tok in split(replace(text, /,/g, ' '), /\s+/)) {
		let item = lc(trim(tok));
		if (!length(item)) continue;
		if (isMac(item)) {
			if (!allowMac) return { ok: false, error: 'mac_not_allowed' };
			push(macs, item);
		} else if (match(item, /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+(\/[0-9]{1,2})?$/)) {
			let slash = index(item, '/');
			let addr = slash >= 0 ? substr(item, 0, slash) : item;
			if (ipToInt(addr) == null) return { ok: false, error: 'invalid_ipv4' };
			if (slash >= 0) {
				let bits = int(substr(item, slash + 1));
				if (bits != bits || bits < 1 || bits > 32) return { ok: false, error: 'invalid_ipv4_cidr' };
			}
			push(v4s, item);
		} else if (index(item, ':') >= 0) {
			let slash = index(item, '/');
			let addr = slash >= 0 ? substr(item, 0, slash) : item;
			if (addr == '::' || !parseIpv6Hextets(addr)) return { ok: false, error: 'invalid_ipv6' };
			if (slash >= 0) {
				let bs = substr(item, slash + 1);
				if (!match(bs, /^[0-9]{1,3}$/)) return { ok: false, error: 'invalid_ipv6_cidr' };
				let bits = int(bs);
				if (bits != bits || bits < 1 || bits > 128) return { ok: false, error: 'invalid_ipv6_cidr' };
			}
			push(v6s, item);
		} else {
			return { ok: false, error: 'invalid_address_token' };
		}
	}

	let buckets = (length(macs) > 0 ? 1 : 0) + (length(v4s) > 0 ? 1 : 0) + (length(v6s) > 0 ? 1 : 0);
	if (buckets == 0)
		return { ok: false, error: 'empty_address_list' };
	if (neg && buckets > 1)
		return { ok: false, error: 'negated_mixed_types_unsupported' };

	return { ok: true, neg, macs, v4s, v6s };
}

function readUplinks() {
	if (!SYSROOT)
		system('/usr/sbin/zwrt-pbr discover >/dev/null 2>&1');
	let raw = readfile(sp('/tmp/zwrt-pbr-uplinks')) || readfile(sp('/tmp/mock-uplinks')) || '';
	let out = [];
	for (let line in split(raw, '\n')) {
		let p = split(trim(line), '\t');
		if (length(p) >= 7) {
			push(out, {
				iface: p[0],
				up: (p[1] == '1'),
				device: p[2],
				gateway: p[3],
				ip: p[4],
				table: int(p[5]),
				mark: p[6],
				mark_mask: MARK_MASK,
				gateway6: length(p) >= 8 ? p[7] : '',
				ip6: length(p) >= 9 ? p[8] : ''
			});
		}
	}
	return out;
}

function readDnsmasqNftsetCap() {
	let raw = readfile(sp('/tmp/zwrt-pbr-dnsmasq-cap'));
	if (raw != null)
		return trim(raw) == '1';
	if (SYSROOT) {
		let mv = readfile(sp('/tmp/mock-dnsmasq-ver'));
		if (mv != null)
			return !!match(mv, /(^|[ \t])nftset([ \t]|$)/);
		return true;
	}
	let fd = popen('dnsmasq --version 2>/dev/null', 'r');
	if (!fd) return false;
	let out = fd.read('all') || '';
	fd.close();
	return !!match(out, /(^|[ \t])nftset([ \t]|$)/);
}

function readRules(c) {
	let rules = [];
	c.foreach('zwrt_pbr', 'rule', function(s) {
		push(rules, {
			section: s['.name'],
			name: '' + (s.name || s['.name']),
			enabled: (s.enabled != '0'),
			priority: int(s.priority || '50'),
			target: '' + (s.target || ''),
			on_fail: '' + (s.on_fail || 'fallback'),
			proto: '' + (s.proto || 'any'),
			src_addr: '' + (s.src_addr || ''),
			dst_addr: '' + (s.dst_addr || ''),
			dst_port: '' + (s.dst_port || ''),
			domains: '' + (s.domains || '')
		});
	});
	sort(rules, function(a, b) {
		if (a.priority != b.priority) return a.priority - b.priority;
		return a.section < b.section ? -1 : 1;
	});
	return rules;
}

function readNftTableJson(enabled) {
	if (!enabled)
		return null;
	let raw = '';
	if (SYSROOT) {
		raw = readfile(sp('/tmp/mock-nft-json')) || '';
	} else {
		let fd = popen('nft -j list table inet zwrt_pbr 2>/dev/null', 'r');
		if (fd) {
			raw = fd.read('all') || '';
			fd.close();
		}
	}
	if (!length(raw))
		return null;
	let parsed = null;
	try { parsed = json(raw); } catch (e) {}
	if (type(parsed) != 'object' || type(parsed.nftables) != 'array')
		return null;
	return parsed;
}

function readNftCounters(enabled) {
	let out = {};
	let parsed = readNftTableJson(enabled);
	if (!parsed)
		return out;
	for (let entry in parsed.nftables) {
		if (type(entry) != 'object')
			continue;
		let rule = entry.rule;
		if (type(rule) != 'object' || type(rule.comment) != 'string' || substr(rule.comment, 0, 4) != 'pbr:')
			continue;
		let sec = substr(rule.comment, 4);
		if (!length(sec) || type(rule.expr) != 'array')
			continue;
		for (let ex in rule.expr) {
			if (type(ex) == 'object' && type(ex.counter) == 'object') {
				if (!out[sec])
					out[sec] = { packets: 0, bytes: 0 };
				let pk = int(ex.counter.packets || 0);
				let by = int(ex.counter.bytes || 0);
				if (pk == pk && pk > 0)
					out[sec].packets += pk;
				if (by == by && by > 0)
					out[sec].bytes += by;
			}
		}
	}
	return out;
}

function readNftDomainSets(enabled) {
	let sets = {};
	let parsed = readNftTableJson(enabled);
	if (!parsed)
		return sets;
	for (let entry in parsed.nftables) {
		if (type(entry) != 'object' || type(entry.set) != 'object')
			continue;
		let s = entry.set;
		if (type(s.name) != 'string' || type(s.elem) != 'array')
			continue;
		if (substr(s.name, 0, 4) != 'dom_' && substr(s.name, 0, 5) != 'dom6_')
			continue;
		let vals = [];
		for (let el in s.elem) {
			if (type(el) == 'string')
				push(vals, lc(el));
			else if (type(el) == 'object' && type(el.elem) == 'object' && type(el.elem.val) == 'string')
				push(vals, lc(el.elem.val));
		}
		sets[s.name] = vals;
	}
	return sets;
}

function addrFieldMatchesQuery(query, parsedField, queryFamily) {
	let q = lc(trim('' + (query || '')));
	if (!length(q))
		return false;

	let isQueryMac = isMac(q);
	let isQueryV4 = (ipToInt(q) != null);
	let isQueryV6 = (!isQueryMac && parseIpv6Hextets(q) != null);

	// MAC-only field matches MAC query; for IP queries we cannot infer MAC so pass only if negated? No, MAC match fails for IP query.
	let hit = false;
	let applicable = false;

	if (length(parsedField.macs) > 0 && isQueryMac) {
		applicable = true;
		if (macMatchesSpec(q, join(',', parsedField.macs))) hit = true;
	}
	if (length(parsedField.v4s) > 0 && isQueryV4) {
		applicable = true;
		if (ipMatchesSpec(q, join(',', parsedField.v4s))) hit = true;
	}
	if (length(parsedField.v6s) > 0 && isQueryV6) {
		applicable = true;
		if (ip6MatchesSpec(q, join(',', parsedField.v6s))) hit = true;
	}

	if (!applicable)
		return false;
	return parsedField.neg ? !hit : hit;
}

const methods = {
	state: {
		call: function() {
			let c = cursor();
			let global = {
				enabled: (c.get('zwrt_pbr', 'main', 'enabled') == '1'),
				auto_flush_accel: (c.get('zwrt_pbr', 'main', 'auto_flush_accel') != '0'),
				default_on_fail: '' + (c.get('zwrt_pbr', 'main', 'default_on_fail') || 'fallback'),
				src_ifaces: '' + (c.get('zwrt_pbr', 'main', 'src_ifaces') || 'br-lan')
			};
			let uplinks = readUplinks();
			let rules = readRules(c);
			let counters = readNftCounters(global.enabled);
			for (let r in rules) {
				let cnt = counters[r.section];
				r.hits_packets = cnt ? cnt.packets : 0;
				r.hits_bytes = cnt ? cnt.bytes : 0;
			}
			let nft_preview = readfile(sp('/tmp/zwrt-pbr.nft')) || '';
			let dnsmasq_nftset_supported = readDnsmasqNftsetCap();
			return { ok: true, version: '1.2.0', global, uplinks, rules, nft_preview, dnsmasq_nftset_supported };
		}
	},

	save_global: {
		args: { enabled: false, auto_flush_accel: true, default_on_fail: 'fallback', src_ifaces: 'br-lan' },
		call: function(req) {
			let df = '' + (req.args.default_on_fail || 'fallback');
			if (df != 'fallback' && df != 'strict')
				return { ok: false, error: 'invalid_on_fail' };
			let srcIf = trim('' + (req.args.src_ifaces ?? 'br-lan'));
			if (!length(srcIf))
				srcIf = 'br-lan';
			if (srcIf != '*' && srcIf != 'auto' && !match(srcIf, /^[A-Za-z0-9._-]+([, ]+[A-Za-z0-9._-]+)*$/))
				return { ok: false, error: 'invalid_src_ifaces' };

			let c = cursor();
			c.set('zwrt_pbr', 'main', 'global');
			c.set('zwrt_pbr', 'main', 'enabled', req.args.enabled ? '1' : '0');
			c.set('zwrt_pbr', 'main', 'auto_flush_accel', req.args.auto_flush_accel ? '1' : '0');
			c.set('zwrt_pbr', 'main', 'default_on_fail', df);
			c.set('zwrt_pbr', 'main', 'src_ifaces', srcIf);
			c.commit('zwrt_pbr');
			runPbr('apply');
			return { ok: true };
		}
	},

	save_rule: {
		args: {
			section: '',
			name: '',
			enabled: true,
			priority: 50,
			target: '',
			on_fail: 'fallback',
			proto: 'any',
			src_addr: '',
			dst_addr: '',
			dst_port: '',
			domains: ''
		},
		call: function(req) {
			let target = trim('' + (req.args.target || ''));
			if (!match(target, /^[A-Za-z0-9_-]{1,32}$/))
				return { ok: false, error: 'invalid_target' };
			let onf = '' + (req.args.on_fail || 'fallback');
			if (onf != 'fallback' && onf != 'strict')
				return { ok: false, error: 'invalid_on_fail' };
			let proto = '' + (req.args.proto || 'any');
			if (proto != 'any' && proto != 'tcp' && proto != 'udp')
				return { ok: false, error: 'invalid_proto' };
			let prio = int(req.args.priority || 50);
			if (prio != prio || prio < 1 || prio > 9999)
				return { ok: false, error: 'invalid_priority' };

			let src = trim('' + (req.args.src_addr || ''));
			let dst = trim('' + (req.args.dst_addr || ''));
			let dport = trim('' + (req.args.dst_port || ''));
			let dom = trim('' + (req.args.domains || ''));
			if (!length(src) && !length(dst) && !length(dport) && !length(dom))
				return { ok: false, error: 'empty_match_condition' };
			if (!isSafeList(src, /^!?[0-9a-fA-F.:\/, -]+$/)) return { ok: false, error: 'invalid_src_addr' };
			if (!isSafeList(dst, /^!?[0-9a-fA-F.:\/, ]+$/)) return { ok: false, error: 'invalid_dst_addr' };
			if (!isSafeList(dport, /^!?[0-9, -]+$/)) return { ok: false, error: 'invalid_dst_port' };
			if (!isSafeList(dom, /^[A-Za-z0-9., -]+$/)) return { ok: false, error: 'invalid_domains' };

			let sCls = classifyAddrField(src, true);
			if (!sCls.ok) return { ok: false, error: sCls.error };
			let dCls = classifyAddrField(dst, false);
			if (!dCls.ok) return { ok: false, error: dCls.error };

			// Reject pure address-family contradiction (e.g. IPv4-only src with IPv6-only dst)
			if (length(src) && length(dst) && length(sCls.macs) == 0) {
				let sOnlyV4 = (length(sCls.v4s) > 0 && length(sCls.v6s) == 0);
				let sOnlyV6 = (length(sCls.v6s) > 0 && length(sCls.v4s) == 0);
				let dOnlyV4 = (length(dCls.v4s) > 0 && length(dCls.v6s) == 0);
				let dOnlyV6 = (length(dCls.v6s) > 0 && length(dCls.v4s) == 0);
				if ((sOnlyV4 && dOnlyV6) || (sOnlyV6 && dOnlyV4))
					return { ok: false, error: 'family_mismatch' };
			}

			let sec = trim('' + (req.args.section || ''));
			if (!length(sec) || !match(sec, /^[A-Za-z0-9_]+$/))
				sec = 'r_' + sprintf('%x', time());

			let c = cursor();
			c.set('zwrt_pbr', sec, 'rule');
			c.set('zwrt_pbr', sec, 'name', substr(trim('' + (req.args.name || sec)), 0, 48));
			c.set('zwrt_pbr', sec, 'enabled', req.args.enabled === false ? '0' : '1');
			c.set('zwrt_pbr', sec, 'priority', '' + prio);
			c.set('zwrt_pbr', sec, 'target', target);
			c.set('zwrt_pbr', sec, 'on_fail', onf);
			c.set('zwrt_pbr', sec, 'proto', proto);
			c.set('zwrt_pbr', sec, 'src_addr', src);
			c.set('zwrt_pbr', sec, 'dst_addr', dst);
			c.set('zwrt_pbr', sec, 'dst_port', dport);
			c.set('zwrt_pbr', sec, 'domains', dom);
			c.commit('zwrt_pbr');
			runPbr('apply');
			return { ok: true, section: sec };
		}
	},

	toggle_rule: {
		args: { section: '', enabled: true },
		call: function(req) {
			let sec = trim('' + (req.args.section || ''));
			if (!match(sec, /^[A-Za-z0-9_]+$/)) return { ok: false, error: 'invalid_section' };
			let c = cursor();
			c.set('zwrt_pbr', sec, 'enabled', req.args.enabled ? '1' : '0');
			c.commit('zwrt_pbr');
			runPbr('apply');
			return { ok: true, section: sec };
		}
	},

	delete_rule: {
		args: { section: '' },
		call: function(req) {
			let sec = trim('' + (req.args.section || ''));
			if (!match(sec, /^[A-Za-z0-9_]+$/)) return { ok: false, error: 'invalid_section' };
			let c = cursor();
			c.delete('zwrt_pbr', sec);
			c.commit('zwrt_pbr');
			runPbr('apply');
			return { ok: true, section: sec };
		}
	},

	apply: {
		call: function() {
			runPbr('apply');
			return { ok: true };
		}
	},

	flush_accel: {
		call: function() {
			runPbr('flush');
			return { ok: true };
		}
	},

	trace: {
		args: { src_ip: '', dst: '', proto: 'tcp', dport: 443 },
		call: function(req) {
			let c = cursor();
			let enabled = (c.get('zwrt_pbr', 'main', 'enabled') == '1');
			let uplinks = readUplinks();
			let uMap = {};
			for (let u in uplinks) uMap[u.iface] = u;

			let src = trim('' + (req.args.src_ip || ''));
			let dst = trim('' + (req.args.dst || ''));
			let proto = lc(trim('' + (req.args.proto || 'tcp')));
			let dport = int(req.args.dport || 0);

			let isSrcV6 = (!isMac(src) && parseIpv6Hextets(src) != null);
			let isDstV6 = (!isMac(dst) && parseIpv6Hextets(dst) != null);
			let isDstV4 = (ipToInt(dst) != null);
			let family = (isSrcV6 || isDstV6) ? 'ipv6' : 'ipv4';

			if (!enabled) {
				return {
					ok: true,
					matched: false,
					family,
					action: 'default_route',
					reason: '策略路由总开关未启用，流量按系统默认路由转发'
				};
			}

			let domSets = readNftDomainSets(true);
			let rules = readRules(c);
			for (let r in rules) {
				if (!r.enabled) continue;
				if (length(r.src_addr)) {
					let sCls = classifyAddrField(r.src_addr, true);
					if (!sCls.ok || !addrFieldMatchesQuery(src, sCls, family))
						continue;
				}
				if (length(r.dst_addr)) {
					let dCls = classifyAddrField(r.dst_addr, false);
					if (!dCls.ok || !addrFieldMatchesQuery(dst, dCls, family))
						continue;
				}
				let matchedViaNftset = false;
				if (length(r.domains)) {
					let domHit = domainMatches(dst, r.domains);
					if (!domHit && (isDstV4 || isDstV6)) {
						let safeSec = replace(r.section, /[^A-Za-z0-9_]/g, '');
						let setKey = isDstV6 ? ('dom6_' + safeSec) : ('dom_' + safeSec);
						let elems = domSets[setKey];
						if (type(elems) == 'array') {
							let lowDst = lc(dst);
							for (let e in elems) {
								if (e == lowDst) {
									domHit = true;
									matchedViaNftset = true;
									break;
								}
							}
						}
					}
					if (!domHit) continue;
				}
				if (r.proto != 'any' && r.proto != proto)
					continue;
				if (length(r.dst_port) && !portMatches(dport, r.dst_port))
					continue;

				let viaNote = matchedViaNftset ? '（命中实时 dnsmasq nftset 缓存）' : '';
				let u = uMap[r.target];
				if (u && u.up) {
					return {
						ok: true,
						matched: true,
						family,
						rule_section: r.section,
						rule_name: r.name,
						priority: r.priority,
						target: r.target,
						target_up: true,
						device: u.device,
						gateway: family == 'ipv6' ? (u.gateway6 || u.gateway) : u.gateway,
						mark: u.mark,
						mark_mask: MARK_MASK,
						table: u.table,
						action: 'route_via_target',
						reason: '命中规则「' + r.name + '」' + viaNote + '，将经由出口 ' + r.target + ' (' + (u.device || '--') + ') [' + family.toUpperCase() + '] 转发'
					};
				}
				if (r.on_fail == 'strict') {
					return {
						ok: true,
						matched: true,
						family,
						rule_section: r.section,
						rule_name: r.name,
						priority: r.priority,
						target: r.target,
						target_up: false,
						action: 'drop_strict',
						reason: '命中严格规则「' + r.name + '」' + viaNote + '，但目标出口 ' + r.target + ' 离线，已阻断防止泄漏至默认出口'
					};
				}
				return {
					ok: true,
					matched: true,
					family,
					rule_section: r.section,
					rule_name: r.name,
					priority: r.priority,
					target: r.target,
					target_up: false,
					action: 'fallback_default',
					reason: '命中规则「' + r.name + '」' + viaNote + '，目标出口 ' + r.target + ' 当前离线，按 fallback 策略回退至默认路由'
				};
			}

			return {
				ok: true,
				matched: false,
				family,
				action: 'default_route',
				reason: '未命中任何策略规则，走系统默认主出口'
			};
		}
	}
};

return { 'luci.zwrt_pbr': methods };
