'use strict';

import { readfile, popen } from 'fs';
import { cursor } from 'uci';

const SYSROOT = getenv('ZWRT_PBR_SYSROOT') || '';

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
		if (n < 0 || n > 255) return null;
		out = (out * 256) + n;
	}
	return out;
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
			if (net == null || bits < 0 || bits > 32) continue;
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
	if (p <= 0) return false;
	for (let raw in split(replace(portList, /,/g, ' '), /\s+/)) {
		let item = trim(raw);
		if (!length(item)) continue;
		if (index(item, '-') >= 0) {
			let rng = split(item, '-');
			if (p >= int(rng[0]) && p <= int(rng[1])) return true;
		} else if (p == int(item)) {
			return true;
		}
	}
	return false;
}

function isSafeList(s, pat) {
	if (type(s) != 'string') return false;
	let t = trim(s);
	if (!length(t)) return true;
	return length(t) <= 512 && !!match(t, pat);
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
				mark: p[6]
			});
		}
	}
	return out;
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

function readNftCounters(enabled) {
	let out = {};
	if (!enabled)
		return out;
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
		return out;
	let parsed = null;
	try { parsed = json(raw); } catch (e) {}
	if (type(parsed) != 'object' || type(parsed.nftables) != 'array')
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

const methods = {
	state: {
		call: function() {
			let c = cursor();
			let global = {
				enabled: (c.get('zwrt_pbr', 'main', 'enabled') == '1'),
				auto_flush_accel: (c.get('zwrt_pbr', 'main', 'auto_flush_accel') != '0'),
				default_on_fail: '' + (c.get('zwrt_pbr', 'main', 'default_on_fail') || 'fallback')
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
			return { ok: true, version: '1.1.0', global, uplinks, rules, nft_preview };
		}
	},

	save_global: {
		args: { enabled: false, auto_flush_accel: true, default_on_fail: 'fallback' },
		call: function(req) {
			let df = '' + (req.args.default_on_fail || 'fallback');
			if (df != 'fallback' && df != 'strict')
				return { ok: false, error: 'invalid_on_fail' };
			let c = cursor();
			c.set('zwrt_pbr', 'main', 'global');
			c.set('zwrt_pbr', 'main', 'enabled', req.args.enabled ? '1' : '0');
			c.set('zwrt_pbr', 'main', 'auto_flush_accel', req.args.auto_flush_accel ? '1' : '0');
			c.set('zwrt_pbr', 'main', 'default_on_fail', df);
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
			if (prio < 1 || prio > 9999)
				return { ok: false, error: 'invalid_priority' };

			let src = trim('' + (req.args.src_addr || ''));
			let dst = trim('' + (req.args.dst_addr || ''));
			let dport = trim('' + (req.args.dst_port || ''));
			let dom = trim('' + (req.args.domains || ''));
			if (!length(src) && !length(dst) && !length(dport) && !length(dom))
				return { ok: false, error: 'empty_match_condition' };
			if (!isSafeList(src, /^[0-9a-fA-F.:\/, -]+$/)) return { ok: false, error: 'invalid_src_addr' };
			if (!isSafeList(dst, /^[0-9.\/, ]+$/)) return { ok: false, error: 'invalid_dst_addr' };
			if (!isSafeList(dport, /^[0-9, -]+$/)) return { ok: false, error: 'invalid_dst_port' };
			if (!isSafeList(dom, /^[A-Za-z0-9., -]+$/)) return { ok: false, error: 'invalid_domains' };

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

			if (!enabled) {
				return {
					ok: true,
					matched: false,
					action: 'default_route',
					reason: '策略路由总开关未启用，流量按系统默认路由转发'
				};
			}

			let rules = readRules(c);
			for (let r in rules) {
				if (!r.enabled) continue;
				if (length(r.src_addr) && !ipMatchesSpec(src, r.src_addr) && lc(src) != lc(r.src_addr))
					continue;
				if (length(r.dst_addr) && !ipMatchesSpec(dst, r.dst_addr))
					continue;
				if (length(r.domains) && !domainMatches(dst, r.domains))
					continue;
				if (r.proto != 'any' && r.proto != proto)
					continue;
				if (length(r.dst_port) && !portMatches(dport, r.dst_port))
					continue;

				let u = uMap[r.target];
				if (u && u.up) {
					return {
						ok: true,
						matched: true,
						rule_section: r.section,
						rule_name: r.name,
						priority: r.priority,
						target: r.target,
						target_up: true,
						device: u.device,
						gateway: u.gateway,
						mark: u.mark,
						table: u.table,
						action: 'route_via_target',
						reason: '命中规则「' + r.name + '」，将经由出口 ' + r.target + ' (' + (u.device || '--') + ') 转发'
					};
				}
				if (r.on_fail == 'strict') {
					return {
						ok: true,
						matched: true,
						rule_section: r.section,
						rule_name: r.name,
						priority: r.priority,
						target: r.target,
						target_up: false,
						action: 'drop_strict',
						reason: '命中严格规则「' + r.name + '」，但目标出口 ' + r.target + ' 离线，已阻断防止泄漏至默认出口'
					};
				}
				return {
					ok: true,
					matched: true,
					rule_section: r.section,
					rule_name: r.name,
					priority: r.priority,
					target: r.target,
					target_up: false,
					action: 'fallback_default',
					reason: '命中规则「' + r.name + '」，目标出口 ' + r.target + ' 当前离线，按 fallback 策略回退至默认路由'
				};
			}

			return {
				ok: true,
				matched: false,
				action: 'default_route',
				reason: '未命中任何策略规则，走系统默认主出口'
			};
		}
	}
};

return { 'luci.zwrt_pbr': methods };
