'use strict';
'require view';
'require rpc';
'require ui';

/*
 * ZWRT Multi-Uplink Policy-Based Routing & Trace Diagnostics Center
 * Pure nftables fwmark + ip rule + dnsmasq nftset + TurboACC flowtable flush
 * SPDX-License-Identifier: MIT
 */

var callState = rpc.declare({ object: 'luci.zwrt_pbr', method: 'state', expect: {} });
var callSaveGlobal = rpc.declare({ object: 'luci.zwrt_pbr', method: 'save_global', params: [ 'enabled', 'auto_flush_accel', 'default_on_fail', 'src_ifaces' ], expect: {} });
var callSaveRule = rpc.declare({ object: 'luci.zwrt_pbr', method: 'save_rule', params: [ 'section', 'name', 'enabled', 'priority', 'target', 'on_fail', 'proto', 'src_addr', 'dst_addr', 'dst_port', 'domains' ], expect: {} });
var callToggleRule = rpc.declare({ object: 'luci.zwrt_pbr', method: 'toggle_rule', params: [ 'section', 'enabled' ], expect: {} });
var callDeleteRule = rpc.declare({ object: 'luci.zwrt_pbr', method: 'delete_rule', params: [ 'section' ], expect: {} });
var callFlushAccel = rpc.declare({ object: 'luci.zwrt_pbr', method: 'flush_accel', expect: {} });
var callTrace = rpc.declare({ object: 'luci.zwrt_pbr', method: 'trace', params: [ 'src_ip', 'dst', 'proto', 'dport' ], expect: {} });

var UPLINK_PALETTE = [
	'var(--zw-accent, #2563eb)',
	'var(--zw-ok, #059669)',
	'#7c3aed',
	'#0891b2',
	'#d97706'
];

function escHtml(s) {
	return String(s == null ? '' : s)
		.replace(/&/g, '&amp;')
		.replace(/</g, '&lt;')
		.replace(/>/g, '&gt;')
		.replace(/"/g, '&quot;')
		.replace(/'/g, '&#39;');
}

function fmtBytes(n) {
	n = Math.max(0, Number(n || 0));
	if (n >= 1073741824) return (n / 1073741824).toFixed(2) + ' GB';
	if (n >= 1048576) return (n / 1048576).toFixed(1) + ' MB';
	if (n >= 1024) return (n / 1024).toFixed(1) + ' KB';
	return Math.round(n) + ' B';
}

function truncateText(s, maxUnits) {
	s = String(s || '');
	var used = 0;
	var out = '';
	for (var i = 0; i < s.length; i++) {
		var w = s.charCodeAt(i) > 0x2e7f ? 1.85 : 1;
		if (used + w > maxUnits)
			return out ? (out + '…') : s.slice(0, 1);
		out += s[i];
		used += w;
	}
	return s;
}

function summarizeRuleMatch(r) {
	var parts = [];
	if (r.src_addr) parts.push('源:' + r.src_addr);
	if (r.domains) parts.push('域:' + r.domains);
	if (r.dst_addr) parts.push('目:' + r.dst_addr);
	if (r.dst_port) parts.push('端:' + r.dst_port);
	if (!parts.length && r.proto && r.proto !== 'any') parts.push(r.proto.toUpperCase());
	return parts.join(' · ') || '全匹配';
}

function computeSankeyLayout(uplinks, rules, globalCfg, traceResult) {
	var uList = Array.isArray(uplinks) ? uplinks : [];
	var rList = Array.isArray(rules) ? rules : [];
	var g = globalCfg || {};
	var enabledRules = rList.filter(function(r) { return r && r.enabled !== false; });
	var uMap = {};
	var uColor = {};
	for (var i = 0; i < uList.length; i++) {
		uMap[uList[i].iface] = uList[i];
		uColor[uList[i].iface] = UPLINK_PALETTE[i % UPLINK_PALETTE.length];
	}

	var maxHits = 0;
	for (var m = 0; m < enabledRules.length; m++) {
		var hp = Math.max(0, Number(enabledRules[m].hits_packets || 0));
		if (hp > maxHits) maxHits = hp;
	}
	var weightMode = maxHits > 0 ? 'live' : 'preview';

	var visibleRules = enabledRules.slice(0, 7);
	var overflowRules = enabledRules.slice(7);

	function resolveRoute(r) {
		var u = uMap[r.target];
		if (u && u.up)
			return { kind: 'target', targetId: u.iface, color: uColor[u.iface] || UPLINK_PALETTE[0] };
		if (r.on_fail === 'strict')
			return { kind: 'drop', targetId: '__drop_dst__', color: 'var(--zw-danger, #dc2626)' };
		return { kind: 'fallback', targetId: '__default_dst__', color: 'var(--zw-warn, #d97706)' };
	}

	var needDrop = !!(traceResult && traceResult.action === 'drop_strict');
	for (var d = 0; d < enabledRules.length; d++) {
		if (resolveRoute(enabledRules[d]).kind === 'drop') {
			needDrop = true;
			break;
		}
	}

	var leftNodes = [];
	for (var vi = 0; vi < visibleRules.length; vi++) {
		var vr = visibleRules[vi];
		leftNodes.push({
			id: 'rule:' + vr.section,
			ruleSection: vr.section,
			rule: vr,
			title: '#' + vr.priority + ' ' + (vr.name || vr.section),
			sub: summarizeRuleMatch(vr),
			hitsPackets: Math.max(0, Number(vr.hits_packets || 0)),
			hitsBytes: Math.max(0, Number(vr.hits_bytes || 0)),
			clickable: true,
			traced: false
		});
	}

	if (overflowRules.length > 0) {
		var ovPkts = 0;
		var ovBytes = 0;
		for (var oi = 0; oi < overflowRules.length; oi++) {
			ovPkts += Math.max(0, Number(overflowRules[oi].hits_packets || 0));
			ovBytes += Math.max(0, Number(overflowRules[oi].hits_bytes || 0));
		}
		leftNodes.push({
			id: '__overflow_src__',
			ruleSection: '',
			rule: null,
			title: '+' + overflowRules.length + ' 条其他规则',
			sub: '高优先级之后的启用规则',
			hitsPackets: ovPkts,
			hitsBytes: ovBytes,
			clickable: false,
			traced: false
		});
	}

	leftNodes.push({
		id: '__default_src__',
		ruleSection: '',
		rule: null,
		title: '其余局域网流量',
		sub: '未命中规则走默认主路由',
		hitsPackets: 0,
		hitsBytes: 0,
		clickable: false,
		traced: false
	});

	var rightNodes = [];
	var rightAgg = {};
	for (var ui = 0; ui < uList.length; ui++) {
		var up = uList[ui];
		rightAgg[up.iface] = { packets: 0, bytes: 0 };
		rightNodes.push({
			id: up.iface,
			title: String(up.iface || '').toUpperCase(),
			sub: (up.device || '--') + ' · ' + (up.mark || ''),
			state: up.up ? 'up' : 'down',
			color: uColor[up.iface] || UPLINK_PALETTE[0],
			hitsPackets: 0,
			hitsBytes: 0,
			traced: false
		});
	}
	rightAgg['__default_dst__'] = { packets: 0, bytes: 0 };
	rightNodes.push({
		id: '__default_dst__',
		title: '系统默认路由',
		sub: '主路由表 / 离线回退',
		state: 'default',
		color: 'var(--zw-text-muted, #64748b)',
		hitsPackets: 0,
		hitsBytes: 0,
		traced: false
	});
	if (needDrop) {
		rightAgg['__drop_dst__'] = { packets: 0, bytes: 0 };
		rightNodes.push({
			id: '__drop_dst__',
			title: '严格阻断 (DROP)',
			sub: '离线防泄漏拦截',
			state: 'drop',
			color: 'var(--zw-danger, #dc2626)',
			hitsPackets: 0,
			hitsBytes: 0,
			traced: false
		});
	}

	var rows = Math.max(leftNodes.length, rightNodes.length, 2);
	var height = Math.max(200, Math.min(440, 44 + rows * 46));
	var padTop = 34;
	var padBottom = 16;
	var usableH = height - padTop - padBottom;
	var nodeH = 34;

	function placeColumn(nodes, x) {
		var n = nodes.length;
		var gap = n > 1 ? (usableH - nodeH) / (n - 1) : 0;
		for (var k = 0; k < n; k++) {
			var cy = n === 1 ? (padTop + usableH / 2) : (padTop + nodeH / 2 + k * gap);
			nodes[k].x = x;
			nodes[k].y = Math.round((cy - nodeH / 2) * 10) / 10;
			nodes[k].w = 172;
			nodes[k].h = nodeH;
			nodes[k].cy = Math.round(cy * 10) / 10;
		}
	}
	placeColumn(leftNodes, 14);
	placeColumn(rightNodes, 574);

	var leftById = {};
	var rightById = {};
	for (var li = 0; li < leftNodes.length; li++) leftById[leftNodes[li].id] = leftNodes[li];
	for (var ri = 0; ri < rightNodes.length; ri++) rightById[rightNodes[ri].id] = rightNodes[ri];

	function calcWidth(pkts, isDef) {
		if (isDef) return weightMode === 'live' ? 5 : 4.5;
		if (weightMode !== 'live') return 6;
		var ratio = Math.log10(1 + Math.max(0, pkts)) / Math.log10(1 + Math.max(1, maxHits));
		return Math.round(Math.max(3, Math.min(16, 3 + ratio * 13)) * 10) / 10;
	}

	var hasTrace = !!(traceResult && typeof traceResult === 'object');
	var tracedSection = (hasTrace && traceResult.matched && traceResult.rule_section) ? traceResult.rule_section : '';
	var tracedDefault = hasTrace && !traceResult.matched;

	var links = [];
	for (var v = 0; v < visibleRules.length; v++) {
		var r = visibleRules[v];
		var rt = resolveRoute(r);
		var pkts = Math.max(0, Number(r.hits_packets || 0));
		var bytes = Math.max(0, Number(r.hits_bytes || 0));
		if (rightAgg[rt.targetId]) {
			rightAgg[rt.targetId].packets += pkts;
			rightAgg[rt.targetId].bytes += bytes;
		}
		var isTr = (tracedSection !== '' && tracedSection === r.section);
		links.push({
			sourceId: 'rule:' + r.section,
			targetId: rt.targetId,
			ruleSection: r.section,
			label: (r.name || r.section) + ' → ' + (rt.targetId === '__default_dst__' ? '默认路由(回退)' : (rt.targetId === '__drop_dst__' ? '严格阻断 DROP' : rt.targetId.toUpperCase())),
			detail: summarizeRuleMatch(r) + ' · ' + (r.on_fail === 'strict' ? '离线阻断' : '离线回退'),
			kind: rt.kind,
			color: rt.color,
			hitsPackets: pkts,
			hitsBytes: bytes,
			width: calcWidth(pkts, false),
			traced: isTr,
			dimmed: hasTrace && !isTr
		});
	}

	if (overflowRules.length > 0) {
		var groups = {};
		for (var o = 0; o < overflowRules.length; o++) {
			var orule = overflowRules[o];
			var ort = resolveRoute(orule);
			var gKey = ort.kind + ':' + ort.targetId;
			if (!groups[gKey]) {
				groups[gKey] = {
					kind: ort.kind,
					targetId: ort.targetId,
					color: ort.color,
					count: 0,
					packets: 0,
					bytes: 0,
					traced: false,
					tracedName: ''
				};
			}
			var grp = groups[gKey];
			grp.count++;
			grp.packets += Math.max(0, Number(orule.hits_packets || 0));
			grp.bytes += Math.max(0, Number(orule.hits_bytes || 0));
			if (tracedSection !== '' && tracedSection === orule.section) {
				grp.traced = true;
				grp.tracedName = orule.name || orule.section;
			}
		}
		Object.keys(groups).forEach(function(gk) {
			var gItem = groups[gk];
			if (rightAgg[gItem.targetId]) {
				rightAgg[gItem.targetId].packets += gItem.packets;
				rightAgg[gItem.targetId].bytes += gItem.bytes;
			}
			links.push({
				sourceId: '__overflow_src__',
				targetId: gItem.targetId,
				ruleSection: '',
				label: (gItem.tracedName ? ('命中 ' + gItem.tracedName + ' (+' + gItem.count + ' 条聚合)') : ('+' + gItem.count + ' 条规则')) +
					' → ' + (gItem.targetId === '__default_dst__' ? '默认路由' : (gItem.targetId === '__drop_dst__' ? '严格阻断 DROP' : gItem.targetId.toUpperCase())),
				detail: '合并展示优先级靠后的启用规则',
				kind: gItem.kind,
				color: gItem.color,
				hitsPackets: gItem.packets,
				hitsBytes: gItem.bytes,
				width: calcWidth(gItem.packets, false),
				traced: gItem.traced,
				dimmed: hasTrace && !gItem.traced
			});
		});
	}

	links.push({
		sourceId: '__default_src__',
		targetId: '__default_dst__',
		ruleSection: '',
		label: '其余局域网流量 → 系统默认路由',
		detail: g.enabled ? '未命中策略规则时的系统默认转发路径' : '策略路由总开关当前未启用（预览模式）',
		kind: 'default',
		color: 'var(--zw-text-muted, #64748b)',
		hitsPackets: 0,
		hitsBytes: 0,
		width: calcWidth(0, true),
		traced: tracedDefault,
		dimmed: hasTrace && !tracedDefault
	});

	for (var rn = 0; rn < rightNodes.length; rn++) {
		var rnode = rightNodes[rn];
		if (rightAgg[rnode.id]) {
			rnode.hitsPackets = rightAgg[rnode.id].packets;
			rnode.hitsBytes = rightAgg[rnode.id].bytes;
		}
	}

	var anyTraced = false;
	for (var lk = 0; lk < links.length; lk++) {
		if (links[lk].traced) {
			anyTraced = true;
			break;
		}
	}

	for (var li2 = 0; li2 < links.length; li2++) {
		var ln = links[li2];
		var sn = leftById[ln.sourceId];
		var tn = rightById[ln.targetId];
		ln.x1 = sn ? (sn.x + sn.w) : 186;
		ln.y1 = sn ? sn.cy : 100;
		ln.x2 = tn ? tn.x : 574;
		ln.y2 = tn ? tn.cy : 100;
		ln.dimmed = anyTraced && !ln.traced;
		if (ln.traced) {
			if (sn) sn.traced = true;
			if (tn) tn.traced = true;
		}
	}

	return {
		width: 760,
		height: height,
		enabled: !!g.enabled,
		weightMode: weightMode,
		hasTrace: hasTrace,
		leftNodes: leftNodes,
		rightNodes: rightNodes,
		links: links
	};
}

function renderSankeySvg(layout) {
	if (!layout) return '';
	var linksSvg = '';
	for (var i = 0; i < layout.links.length; i++) {
		var l = layout.links[i];
		var dx = (l.x2 - l.x1) * 0.48;
		var dPath = 'M' + l.x1 + ',' + l.y1 + ' C' + (l.x1 + dx).toFixed(1) + ',' + l.y1 + ' ' + (l.x2 - dx).toFixed(1) + ',' + l.y2 + ' ' + l.x2 + ',' + l.y2;
		var cls = 'zp-sk-link is-' + l.kind + (l.traced ? ' is-traced' : '') + (l.dimmed ? ' is-dimmed' : '') + (!layout.enabled && l.kind !== 'default' ? ' is-paused' : '');
		var dash = l.kind === 'fallback' ? ' stroke-dasharray="6 4"' : (l.kind === 'drop' ? ' stroke-dasharray="4 3"' : '');
		var aria = l.label + (l.hitsPackets > 0 ? (' · 命中 ' + l.hitsPackets + ' 次 (' + fmtBytes(l.hitsBytes) + ')') : '');
		linksSvg += '<path class="' + cls + '" d="' + dPath + '" fill="none" stroke="' + escHtml(l.color) + '" stroke-width="' + l.width + '"' + dash +
			' tabindex="0" role="button" data-lidx="' + i + '" aria-label="' + escHtml(aria) + '"/>';
		if (l.traced) {
			linksSvg += '<path class="zp-sk-pulse" d="' + dPath + '" fill="none" stroke="' + escHtml(l.color) + '" stroke-width="' + Math.max(2.5, Math.min(5, l.width * 0.55)).toFixed(1) + '" stroke-dasharray="8 8" pointer-events="none"/>';
		}
	}

	var leftSvg = '';
	for (var li = 0; li < layout.leftNodes.length; li++) {
		var ln = layout.leftNodes[li];
		var lCls = 'zp-sk-node is-left' + (ln.clickable ? ' is-clickable' : '') + (ln.traced ? ' is-traced' : '');
		var lAria = ln.title + ' · ' + ln.sub + (ln.hitsPackets > 0 ? (' · 命中 ' + ln.hitsPackets + ' 次') : '');
		leftSvg += '<g class="' + lCls + '" tabindex="0" role="button" data-nkind="left" data-nidx="' + li + '" data-sec="' + escHtml(ln.ruleSection) + '" aria-label="' + escHtml(lAria) + '">' +
			'<rect class="zp-sk-box" x="' + ln.x + '" y="' + ln.y + '" width="' + ln.w + '" height="' + ln.h + '" rx="8"/>' +
			'<svg x="' + ln.x + '" y="' + ln.y + '" width="' + ln.w + '" height="' + ln.h + '" overflow="hidden">' +
			'<text class="zp-sk-ntitle" x="10" y="14.5">' + escHtml(truncateText(ln.title, 20)) + '</text>' +
			'<text class="zp-sk-nsub" x="10" y="27">' + escHtml(truncateText(ln.hitsPackets > 0 ? (ln.hitsPackets + ' 次命中 · ' + ln.sub) : ln.sub, 24)) + '</text>' +
			'</svg>' +
			'</g>';
	}

	var rightSvg = '';
	for (var ri = 0; ri < layout.rightNodes.length; ri++) {
		var rn = layout.rightNodes[ri];
		var rCls = 'zp-sk-node is-right is-state-' + rn.state + (rn.traced ? ' is-traced' : '');
		var dotColor = rn.state === 'up' ? 'var(--zw-ok, #059669)' : (rn.state === 'down' || rn.state === 'drop' ? 'var(--zw-danger, #dc2626)' : 'var(--zw-text-muted, #64748b)');
		var rSub = rn.hitsPackets > 0 ? (rn.hitsPackets + ' 次命中 · ' + rn.sub) : rn.sub;
		var rAria = rn.title + ' · ' + (rn.state === 'up' ? '在线' : (rn.state === 'down' ? '离线' : rn.state)) + ' · ' + rSub;
		rightSvg += '<g class="' + rCls + '" tabindex="0" role="button" data-nkind="right" data-nidx="' + ri + '" aria-label="' + escHtml(rAria) + '">' +
			'<rect class="zp-sk-box" x="' + rn.x + '" y="' + rn.y + '" width="' + rn.w + '" height="' + rn.h + '" rx="8"/>' +
			'<svg x="' + rn.x + '" y="' + rn.y + '" width="' + rn.w + '" height="' + rn.h + '" overflow="hidden">' +
			'<circle cx="12" cy="12" r="3.5" fill="' + dotColor + '"/>' +
			'<text class="zp-sk-ntitle" x="21" y="15">' + escHtml(truncateText(rn.title, 18)) + '</text>' +
			'<text class="zp-sk-nsub" x="10" y="27">' + escHtml(truncateText(rSub, 24)) + '</text>' +
			'</svg>' +
			'</g>';
	}

	return '<svg class="zp-sankey-svg" viewBox="0 0 ' + layout.width + ' ' + layout.height + '" role="img" aria-label="多出口策略路由分流桑基图">' +
		'<text class="zp-sk-colhdr" x="18" y="18">策略规则 / 流量来源</text>' +
		'<text class="zp-sk-colhdr" x="578" y="18">目标出口 / 执行动作</text>' +
		linksSvg +
		leftSvg +
		rightSvg +
		'</svg>';
}

return view.extend({
	escHtml: escHtml,
	fmtBytes: fmtBytes,
	computeSankeyLayout: computeSankeyLayout,
	renderSankeySvg: renderSankeySvg,

	load: function() {
		return callState().catch(function() { return { ok: false, global: {}, uplinks: [], rules: [] }; });
	},

	render: function(initial) {
		if (!document.getElementById('zwrt-pbr-css')) {
			var link = document.createElement('link');
			link.id = 'zwrt-pbr-css';
			link.rel = 'stylesheet';
			link.href = L.resource('view/zwrt-pbr/overview.css') + '?v=1.2.0';
			document.head.appendChild(link);
		}

		var state = initial || { global: {}, uplinks: [], rules: [], nft_preview: '' };
		var lastTrace = null;
		var root = E('div', { 'class': 'zp-page' });
		var uplinkHost = E('section', { 'class': 'zp-uplinks' });
		var dnsWarnHost = E('div', { 'class': 'zp-trace-res is-warn', 'hidden': 'hidden' }, '');
		var sankeyHost = E('section', { 'class': 'zp-card zp-sankey-card' });
		var ruleHost = E('section', { 'class': 'zp-rules' });
		var traceOut = E('div', { 'class': 'zp-trace-res', 'hidden': 'hidden' }, '');

		function clearTrace() {
			lastTrace = null;
			traceOut.hidden = true;
		}

		function reload() {
			return callState().then(function(fresh) {
				if (fresh && fresh.ok) {
					state = fresh;
					paint();
				}
			});
		}

		function openRuleModal(r) {
			r = r || {
				section: '', name: '', enabled: true, priority: 50,
				target: (state.uplinks && state.uplinks[0] && state.uplinks[0].iface) || 'wan',
				on_fail: (state.global && state.global.default_on_fail) || 'fallback',
				proto: 'any', src_addr: '', dst_addr: '', dst_port: '', domains: ''
			};

			var nameInp = E('input', { 'type': 'text', 'class': 'cbi-input-text', 'value': r.name, 'placeholder': '例如：客厅电视走有线 WAN' });
			var prioInp = E('input', { 'type': 'number', 'class': 'cbi-input-text', 'min': '1', 'max': '9999', 'value': String(r.priority || 50) });
			var targetOpts = (state.uplinks && state.uplinks.length ? state.uplinks : [{ iface: 'wan', up: true }, { iface: 'fm350', up: true }, { iface: 'usbwan', up: false }]).map(function(u) {
				return E('option', { 'value': u.iface, 'selected': u.iface === r.target ? 'selected' : null },
					u.iface + (u.device ? (' (' + u.device + ')') : '') + (u.up ? ' · 在线' : ' · 离线'));
			});
			var targetSel = E('select', { 'class': 'cbi-input-select' }, targetOpts);
			var failSel = E('select', { 'class': 'cbi-input-select' }, [
				E('option', { 'value': 'fallback', 'selected': r.on_fail !== 'strict' ? 'selected' : null }, '出口离线时回退默认路由 (fallback)'),
				E('option', { 'value': 'strict', 'selected': r.on_fail === 'strict' ? 'selected' : null }, '出口离线时严格阻断防泄漏 (strict)')
			]);
			var protoSel = E('select', { 'class': 'cbi-input-select' }, [
				E('option', { 'value': 'any', 'selected': r.proto === 'any' ? 'selected' : null }, '任意协议 (TCP/UDP/ICMP)'),
				E('option', { 'value': 'tcp', 'selected': r.proto === 'tcp' ? 'selected' : null }, '仅 TCP'),
				E('option', { 'value': 'udp', 'selected': r.proto === 'udp' ? 'selected' : null }, '仅 UDP')
			]);
			var srcInp = E('input', { 'type': 'text', 'class': 'cbi-input-text', 'value': r.src_addr, 'placeholder': '源 IPv4/IPv6/CIDR 或 MAC，前置 ! 排除（如 192.168.10.20, 240e::/32, aa:bb:cc:dd:ee:01）' });
			var dstInp = E('input', { 'type': 'text', 'class': 'cbi-input-text', 'value': r.dst_addr, 'placeholder': '目标 IPv4/IPv6/CIDR，前置 ! 排除（如 1.1.1.1, 2606:4700::/32）' });
			var portInp = E('input', { 'type': 'text', 'class': 'cbi-input-text', 'value': r.dst_port, 'placeholder': '目标端口或范围，前置 ! 排除（如 443, 8000-8090）' });
			var domInp = E('input', { 'type': 'text', 'class': 'cbi-input-text', 'value': r.domains, 'placeholder': '目标域名（逗号分隔，双栈 dnsmasq nftset，如 example.com）' });
			var msgEl = E('div', { 'class': 'zp-msg' }, '');

			var saveBtn = E('button', {
				'type': 'button',
				'class': 'btn cbi-button-apply',
				'click': function() {
					saveBtn.disabled = true;
					saveBtn.textContent = '应用中…';
					callSaveRule(
						r.section || '',
						(nameInp.value || '').trim() || ('规则-' + targetSel.value),
						r.enabled !== false,
						Number(prioInp.value || 50),
						targetSel.value,
						failSel.value,
						protoSel.value,
						srcInp.value.trim(),
						dstInp.value.trim(),
						portInp.value.trim(),
						domInp.value.trim()
					).then(function(res) {
						if (!res || !res.ok) {
							saveBtn.disabled = false;
							saveBtn.textContent = '保存并应用';
							msgEl.textContent = '保存失败：' + ((res && res.error) || '至少填写一项匹配条件');
							return;
						}
						ui.hideModal();
						clearTrace();
						if (window.zwToast) window.zwToast('策略规则已生效并同步清理流表', 'ok');
						reload();
					});
				}
			}, '保存并应用');

			ui.showModal(r.section ? '编辑策略路由规则' : '新增策略路由规则', [
				E('div', { 'class': 'zp-form' }, [
					E('div', { 'class': 'zp-grid-2' }, [
						E('div', { 'class': 'zp-field' }, [ E('label', {}, '规则名称'), nameInp ]),
						E('div', { 'class': 'zp-field' }, [ E('label', {}, '优先级（越小越先匹配）'), prioInp ])
					]),
					E('div', { 'class': 'zp-grid-2' }, [
						E('div', { 'class': 'zp-field' }, [ E('label', {}, '目标出口'), targetSel ]),
						E('div', { 'class': 'zp-field' }, [ E('label', {}, '离线回退策略'), failSel ])
					]),
					E('div', { 'class': 'zp-grid-2' }, [
						E('div', { 'class': 'zp-field' }, [ E('label', {}, '源设备 / IP / MAC'), srcInp ]),
						E('div', { 'class': 'zp-field' }, [ E('label', {}, '协议'), protoSel ])
					]),
					E('div', { 'class': 'zp-grid-2' }, [
						E('div', { 'class': 'zp-field' }, [ E('label', {}, '目标 IP / CIDR'), dstInp ]),
						E('div', { 'class': 'zp-field' }, [ E('label', {}, '目标端口'), portInp ])
					]),
					E('div', { 'class': 'zp-field' }, [ E('label', {}, '目标域名（dnsmasq nftset 自动填充）'), domInp ]),
					msgEl
				]),
				E('div', { 'class': 'right', 'style': 'margin-top:12px' }, [
					E('button', { 'type': 'button', 'class': 'btn', 'click': ui.hideModal }, '取消'),
					' ',
					saveBtn
				])
			]);
		}

		var enCb = E('input', { 'type': 'checkbox', 'checked': state.global && state.global.enabled ? 'checked' : null });
		var flCb = E('input', { 'type': 'checkbox', 'checked': !(state.global && state.global.auto_flush_accel === false) ? 'checked' : null });
		var curSrcIf = (state.global && state.global.src_ifaces) || 'br-lan';
		var prevSrcIf = curSrcIf;
		var srcIfOpts = [
			E('option', { 'value': 'br-lan', 'selected': curSrcIf === 'br-lan' ? 'selected' : null }, '入站：仅 br-lan'),
			E('option', { 'value': 'auto', 'selected': (curSrcIf === 'auto' || curSrcIf === '*') ? 'selected' : null }, '入站：自动全内网/VLAN/VPN (auto)')
		];
		if (curSrcIf !== 'br-lan' && curSrcIf !== 'auto' && curSrcIf !== '*') {
			srcIfOpts.push(E('option', { 'value': curSrcIf, 'selected': 'selected' }, '入站：' + curSrcIf));
		}
		srcIfOpts.push(E('option', { 'value': '__custom__' }, '自定义入站接口…'));
		var srcIfSel = E('select', { 'class': 'cbi-input-select', 'aria-label': '策略路由入站接口范围' }, srcIfOpts);
		function saveGlob(overrideSrcIf) {
			var targetSrcIf = overrideSrcIf || srcIfSel.value || 'br-lan';
			callSaveGlobal(!!enCb.checked, !!flCb.checked, (state.global && state.global.default_on_fail) || 'fallback', targetSrcIf).then(function(res) {
				if (res && res.ok === false) {
					if (window.zwToast) window.zwToast('保存失败：' + (res.error || '参数无效'), 'error');
					srcIfSel.value = prevSrcIf;
					return;
				}
				prevSrcIf = targetSrcIf;
				clearTrace();
				if (window.zwToast) window.zwToast(enCb.checked ? '策略路由引擎已启用' : '策略路由引擎已停用', 'ok');
				reload();
			});
		}
		enCb.addEventListener('change', function() { saveGlob(); });
		flCb.addEventListener('change', function() { saveGlob(); });
		srcIfSel.addEventListener('change', function() {
			if (srcIfSel.value !== '__custom__') {
				saveGlob(srcIfSel.value);
				return;
			}
			var cInp = E('input', { 'type': 'text', 'class': 'cbi-input-text', 'value': (prevSrcIf === 'auto' || prevSrcIf === '*') ? 'br-lan, br-guest' : prevSrcIf, 'placeholder': '逗号分隔接口名，如 br-lan, br-guest, wg0' });
			ui.showModal('自定义入站接口', [
				E('div', { 'class': 'zp-form' }, [
					E('div', { 'class': 'zp-field' }, [ E('label', {}, '生效的入站网络接口（逗号分隔）'), cInp ])
				]),
				E('div', { 'class': 'right', 'style': 'margin-top:12px' }, [
					E('button', { 'type': 'button', 'class': 'btn', 'click': function() { srcIfSel.value = prevSrcIf; ui.hideModal(); } }, '取消'),
					' ',
					E('button', {
						'type': 'button',
						'class': 'btn cbi-button-apply',
						'click': function() {
							var val = (cInp.value || '').trim();
							if (!val) return;
							ui.hideModal();
							saveGlob(val);
						}
					}, '保存')
				])
			]);
		});

		var header = E('header', { 'class': 'zp-hero' }, [
			E('div', {}, [
				E('h2', {}, '多出口策略路由与分流诊断'),
				E('p', {}, '自动发现双栈有线 WAN / 5G FM350 / USB 共享出口，位掩码安全 fwmark (0x00f00000) + ip -4/-6 rule 精细分流，改规则自动刷新 TurboACC 流表。')
			]),
			E('div', { 'class': 'zp-acts' }, [
				E('label', { 'class': 'cbi-checkbox' }, [ enCb, E('span', {}, '启用策略路由') ]),
				E('label', { 'class': 'cbi-checkbox' }, [ flCb, E('span', {}, '变更自动清流表') ]),
				srcIfSel,
				E('button', {
					'type': 'button',
					'class': 'btn',
					'click': function() {
						callFlushAccel().then(function() {
							if (window.zwToast) window.zwToast('已刷新硬件/软件加速流表', 'ok');
						});
					}
				}, '刷新加速流表'),
				E('button', {
					'type': 'button',
					'class': 'btn',
					'click': function() {
						ui.showModal('生成的 nftables 规则预览', [
							E('pre', { 'class': 'zp-pre' }, state.nft_preview || '# 策略路由未启用或暂无规则'),
							E('div', { 'class': 'right' }, [ E('button', { 'type': 'button', 'class': 'btn', 'click': ui.hideModal }, '关闭') ])
						]);
					}
				}, '规则预览'),
				E('button', { 'type': 'button', 'class': 'btn cbi-button-apply', 'click': function() { openRuleModal(null); } }, '+ 新增策略规则')
			])
		]);

		// Interactive Trace Sandbox
		var tSrc = E('input', { 'type': 'text', 'class': 'cbi-input-text', 'placeholder': '源 IPv4 / IPv6 / MAC（如 192.168.10.20 或 240e::10）', 'value': '192.168.10.20' });
		var tDst = E('input', { 'type': 'text', 'class': 'cbi-input-text', 'placeholder': '目标 IPv4 / IPv6 或域名（如 1.1.1.1 / example.com）', 'value': '1.1.1.1' });
		var tProto = E('select', { 'class': 'cbi-input-select' }, [
			E('option', { 'value': 'tcp' }, 'TCP'),
			E('option', { 'value': 'udp' }, 'UDP')
		]);
		var tPort = E('input', { 'type': 'number', 'class': 'cbi-input-text', 'value': '443', 'min': '1', 'max': '65535' });
		var traceCard = E('section', { 'class': 'zp-card' }, [
			E('h4', {}, '实时分流追踪测试 (Trace)'),
			E('div', { 'class': 'zp-trace-grid' }, [
				tSrc, tDst, tProto, tPort,
				E('button', {
					'type': 'button',
					'class': 'btn cbi-button-apply',
					'click': function() {
						callTrace(tSrc.value.trim(), tDst.value.trim(), tProto.value, Number(tPort.value || 443)).then(function(res) {
							traceOut.hidden = false;
							var tone = !res.matched ? 'is-muted' : (res.action === 'route_via_target' ? 'is-ok' : (res.action === 'drop_strict' ? 'is-bad' : 'is-warn'));
							traceOut.className = 'zp-trace-res ' + tone;
							traceOut.textContent = (res && res.reason) || '追踪失败';
							lastTrace = res || null;
							paintSankey();
						});
					}
				}, '追踪测试')
			]),
			traceOut
		]);

		function paintSankey() {
			var layout = computeSankeyLayout(state.uplinks, state.rules, state.global, lastTrace);
			var modeText = !layout.enabled
				? '引擎未启用 · 拓扑预览'
				: (layout.weightMode === 'live' ? '按规则命中计数加权' : '规则拓扑预览（尚无命中计数）');
			var defaultHud = lastTrace && lastTrace.reason
				? ('追踪高亮：' + lastTrace.reason)
				: '悬停或聚焦任意规则节点与流带查看详情 · 点击规则节点直接编辑';

			var headActs = '<button type="button" class="btn zp-sk-btn" data-sk-act="refresh">刷新计数</button>';
			if (lastTrace)
				headActs = '<button type="button" class="btn zp-sk-btn" data-sk-act="clear-trace">清除追踪高亮</button>' + headActs;

			sankeyHost.innerHTML = '' +
				'<div class="zp-sk-head">' +
				'<div class="zp-sk-title-grp">' +
				'<h4>多出口策略分流图</h4>' +
				'<span class="zp-pill ' + (layout.weightMode === 'live' ? 'is-ok' : 'is-muted') + '">' + escHtml(modeText) + '</span>' +
				'</div>' +
				'<div class="zp-acts">' + headActs + '</div>' +
				'</div>' +
				'<div class="zp-sk-scroll">' + renderSankeySvg(layout) + '</div>' +
				'<div class="zp-sk-hud" data-zp="sk-hud" aria-live="polite">' + escHtml(defaultHud) + '</div>' +
				'<div class="zp-sk-legend">' +
				'<span class="zp-sk-leg"><i class="zp-sk-sw is-target"></i>正常分流</span>' +
				'<span class="zp-sk-leg"><i class="zp-sk-sw is-fallback"></i>离线回退默认</span>' +
				'<span class="zp-sk-leg"><i class="zp-sk-sw is-drop"></i>严格阻断 DROP</span>' +
				'<span class="zp-sk-leg"><i class="zp-sk-sw is-default"></i>未命中走默认</span>' +
				'</div>';

			var hud = sankeyHost.querySelector('[data-zp="sk-hud"]');
			var clrBtn = sankeyHost.querySelector('[data-sk-act="clear-trace"]');
			if (clrBtn) {
				clrBtn.addEventListener('click', function() {
					lastTrace = null;
					paintSankey();
				});
			}
			var refBtn = sankeyHost.querySelector('[data-sk-act="refresh"]');
			if (refBtn) {
				refBtn.addEventListener('click', function() { reload(); });
			}

			var ruleBySec = {};
			(state.rules || []).forEach(function(item) { ruleBySec[item.section] = item; });

			var linkEls = sankeyHost.querySelectorAll('.zp-sk-link');
			for (var li = 0; li < linkEls.length; li++) {
				linkEls[li].addEventListener('mouseenter', function() {
					var l = layout.links[Number(this.getAttribute('data-lidx'))];
					if (l && hud) {
						hud.textContent = l.label + ' · ' + l.detail + (l.hitsPackets > 0 ? (' · 命中 ' + l.hitsPackets + ' 次 (' + fmtBytes(l.hitsBytes) + ')') : '');
					}
				});
				linkEls[li].addEventListener('focus', function() {
					var l = layout.links[Number(this.getAttribute('data-lidx'))];
					if (l && hud) {
						hud.textContent = l.label + ' · ' + l.detail + (l.hitsPackets > 0 ? (' · 命中 ' + l.hitsPackets + ' 次 (' + fmtBytes(l.hitsBytes) + ')') : '');
					}
				});
				linkEls[li].addEventListener('mouseleave', function() { if (hud) hud.textContent = defaultHud; });
				linkEls[li].addEventListener('blur', function() { if (hud) hud.textContent = defaultHud; });
			}

			var nodeEls = sankeyHost.querySelectorAll('.zp-sk-node');
			for (var ni = 0; ni < nodeEls.length; ni++) {
				nodeEls[ni].addEventListener('mouseenter', function() {
					var kind = this.getAttribute('data-nkind');
					var idx = Number(this.getAttribute('data-nidx'));
					var nd = kind === 'left' ? layout.leftNodes[idx] : layout.rightNodes[idx];
					if (nd && hud) {
						hud.textContent = nd.title + ' · ' + nd.sub + (nd.hitsPackets > 0 ? (' · 累计命中 ' + nd.hitsPackets + ' 次 (' + fmtBytes(nd.hitsBytes) + ')') : '');
					}
				});
				nodeEls[ni].addEventListener('focus', function() {
					var kind = this.getAttribute('data-nkind');
					var idx = Number(this.getAttribute('data-nidx'));
					var nd = kind === 'left' ? layout.leftNodes[idx] : layout.rightNodes[idx];
					if (nd && hud) {
						hud.textContent = nd.title + ' · ' + nd.sub + (nd.hitsPackets > 0 ? (' · 累计命中 ' + nd.hitsPackets + ' 次 (' + fmtBytes(nd.hitsBytes) + ')') : '');
					}
				});
				nodeEls[ni].addEventListener('mouseleave', function() { if (hud) hud.textContent = defaultHud; });
				nodeEls[ni].addEventListener('blur', function() { if (hud) hud.textContent = defaultHud; });
				nodeEls[ni].addEventListener('click', function() {
					var sec = this.getAttribute('data-sec');
					if (sec && ruleBySec[sec]) openRuleModal(ruleBySec[sec]);
				});
				nodeEls[ni].addEventListener('keydown', function(ev) {
					if (ev.key === 'Enter' || ev.key === ' ') {
						var sec = this.getAttribute('data-sec');
						if (sec && ruleBySec[sec]) {
							ev.preventDefault();
							openRuleModal(ruleBySec[sec]);
						}
					}
				});
			}
		}

		function paint() {
			uplinkHost.innerHTML = '';
			(state.uplinks || []).forEach(function(u) {
				var v6Meta = (u.ip6 || u.gateway6)
					? E('div', { 'class': 'zp-u-meta' }, 'IPv6: ' + (u.ip6 || '--') + (u.gateway6 ? (' · GW6: ' + u.gateway6) : ''))
					: '';
				uplinkHost.appendChild(E('div', { 'class': 'zp-uplink' + (u.up ? ' is-up' : ' is-down') }, [
					E('div', { 'class': 'zp-u-top' }, [
						E('strong', {}, u.iface.toUpperCase()),
						E('span', { 'class': 'zp-pill ' + (u.up ? 'is-ok' : 'is-bad') }, u.up ? '在线' : '离线')
					]),
					E('div', { 'class': 'zp-u-meta' }, (u.device || '--') + ' · 表 #' + u.table + ' · mark ' + u.mark + '/' + (u.mark_mask || '0x00f00000')),
					E('div', { 'class': 'zp-u-meta' }, 'IPv4: ' + (u.ip || '--') + (u.gateway ? (' · GW: ' + u.gateway) : '')),
					v6Meta
				]));
			});

			var hasDomRule = (state.rules || []).some(function(r) { return r && r.enabled && r.domains; });
			if (state.dnsmasq_nftset_supported === false && hasDomRule) {
				dnsWarnHost.hidden = false;
				dnsWarnHost.textContent = '当前系统的 dnsmasq 未编译 nftset 支持：域名分流规则已自动跳过（防止破坏局域网 DNS）；如需域名分流请安装 dnsmasq-full。';
			} else {
				dnsWarnHost.hidden = true;
			}

			paintSankey();

			ruleHost.innerHTML = '';
			var rules = state.rules || [];
			if (!rules.length) {
				ruleHost.appendChild(E('div', { 'class': 'zp-empty' }, '暂无策略规则，点击右上角“+ 新增策略规则”即可按设备、IP、端口或域名指定出口'));
				return;
			}
			rules.forEach(function(r) {
				var chips = [];
				if (r.src_addr) chips.push('源: ' + r.src_addr);
				if (r.dst_addr) chips.push('目标: ' + r.dst_addr);
				if (r.domains) chips.push('域名: ' + r.domains);
				if (r.dst_port) chips.push('端口: ' + r.dst_port);
				if (r.proto !== 'any') chips.push('协议: ' + r.proto.toUpperCase());

				ruleHost.appendChild(E('article', { 'class': 'zp-rule' + (r.enabled ? '' : ' is-off') }, [
					E('div', { 'class': 'zp-rule-main' }, [
						E('div', { 'class': 'zp-rule-head' }, [
							E('span', { 'class': 'zp-prio' }, '#' + r.priority),
							E('strong', {}, r.name),
							E('span', { 'class': 'zp-pill is-accent' }, '→ ' + r.target),
							E('span', { 'class': 'zp-pill ' + (r.on_fail === 'strict' ? 'is-bad' : 'is-muted') }, r.on_fail === 'strict' ? '离线阻断' : '离线回退')
						]),
						E('div', { 'class': 'zp-chips' }, chips.map(function(c) { return E('span', { 'class': 'zp-chip' }, c); }))
					]),
					E('div', { 'class': 'zp-acts' }, [
						E('button', { 'type': 'button', 'class': 'btn', 'click': function() { callToggleRule(r.section, !r.enabled).then(function() { clearTrace(); reload(); }); } }, r.enabled ? '停用' : '启用'),
						E('button', { 'type': 'button', 'class': 'btn', 'click': function() { openRuleModal(r); } }, '编辑'),
						E('button', { 'type': 'button', 'class': 'btn cbi-button-negative', 'click': function() { callDeleteRule(r.section).then(function() { clearTrace(); reload(); }); } }, '删除')
					])
				]));
			});
		}

		root.appendChild(header);
		root.appendChild(uplinkHost);
		root.appendChild(dnsWarnHost);
		root.appendChild(sankeyHost);
		root.appendChild(traceCard);
		root.appendChild(ruleHost);
		paint();
		return root;
	},

	handleSaveApply: null,
	handleSave: null,
	handleReset: null
});
