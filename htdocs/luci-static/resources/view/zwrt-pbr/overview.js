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
var callSaveGlobal = rpc.declare({ object: 'luci.zwrt_pbr', method: 'save_global', params: [ 'enabled', 'auto_flush_accel', 'default_on_fail' ], expect: {} });
var callSaveRule = rpc.declare({ object: 'luci.zwrt_pbr', method: 'save_rule', params: [ 'section', 'name', 'enabled', 'priority', 'target', 'on_fail', 'proto', 'src_addr', 'dst_addr', 'dst_port', 'domains' ], expect: {} });
var callToggleRule = rpc.declare({ object: 'luci.zwrt_pbr', method: 'toggle_rule', params: [ 'section', 'enabled' ], expect: {} });
var callDeleteRule = rpc.declare({ object: 'luci.zwrt_pbr', method: 'delete_rule', params: [ 'section' ], expect: {} });
var callFlushAccel = rpc.declare({ object: 'luci.zwrt_pbr', method: 'flush_accel', expect: {} });
var callTrace = rpc.declare({ object: 'luci.zwrt_pbr', method: 'trace', params: [ 'src_ip', 'dst', 'proto', 'dport' ], expect: {} });

return view.extend({
	load: function() {
		return callState().catch(function() { return { ok: false, global: {}, uplinks: [], rules: [] }; });
	},

	render: function(initial) {
		if (!document.getElementById('zwrt-pbr-css')) {
			var link = document.createElement('link');
			link.id = 'zwrt-pbr-css';
			link.rel = 'stylesheet';
			link.href = L.resource('view/zwrt-pbr/overview.css') + '?v=1.0.0';
			document.head.appendChild(link);
		}

		var state = initial || { global: {}, uplinks: [], rules: [], nft_preview: '' };
		var root = E('div', { 'class': 'zp-page' });
		var uplinkHost = E('section', { 'class': 'zp-uplinks' });
		var ruleHost = E('section', { 'class': 'zp-rules' });
		var traceOut = E('div', { 'class': 'zp-trace-res', 'hidden': 'hidden' }, '');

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
			var srcInp = E('input', { 'type': 'text', 'class': 'cbi-input-text', 'value': r.src_addr, 'placeholder': '源 IP/CIDR 或 MAC（如 192.168.10.20 或 aa:bb:cc:dd:ee:01）' });
			var dstInp = E('input', { 'type': 'text', 'class': 'cbi-input-text', 'value': r.dst_addr, 'placeholder': '目标 IP/CIDR（如 1.1.1.1, 8.8.8.0/24）' });
			var portInp = E('input', { 'type': 'text', 'class': 'cbi-input-text', 'value': r.dst_port, 'placeholder': '目标端口或范围（如 443, 8000-8090）' });
			var domInp = E('input', { 'type': 'text', 'class': 'cbi-input-text', 'value': r.domains, 'placeholder': '目标域名（逗号分隔，走 dnsmasq nftset，如 example.com）' });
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
		function saveGlob() {
			callSaveGlobal(!!enCb.checked, !!flCb.checked, (state.global && state.global.default_on_fail) || 'fallback').then(function() {
				if (window.zwToast) window.zwToast(enCb.checked ? '策略路由引擎已启用' : '策略路由引擎已停用', 'ok');
				reload();
			});
		}
		enCb.addEventListener('change', saveGlob);
		flCb.addEventListener('change', saveGlob);

		var header = E('header', { 'class': 'zp-hero' }, [
			E('div', {}, [
				E('h2', {}, '多出口策略路由与分流诊断'),
				E('p', {}, '自动发现有线 WAN / 5G FM350 / USB 共享出口，基于 nftables fwmark + ip rule 精细分流，改规则自动刷新 TurboACC 流表。')
			]),
			E('div', { 'class': 'zp-acts' }, [
				E('label', { 'class': 'cbi-checkbox' }, [ enCb, E('span', {}, '启用策略路由') ]),
				E('label', { 'class': 'cbi-checkbox' }, [ flCb, E('span', {}, '变更自动清流表') ]),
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
		var tSrc = E('input', { 'type': 'text', 'class': 'cbi-input-text', 'placeholder': '源 IP（如 192.168.10.20）', 'value': '192.168.10.20' });
		var tDst = E('input', { 'type': 'text', 'class': 'cbi-input-text', 'placeholder': '目标 IP 或域名（如 1.1.1.1 / example.com）', 'value': '1.1.1.1' });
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
						});
					}
				}, '追踪测试')
			]),
			traceOut
		]);

		function paint() {
			uplinkHost.innerHTML = '';
			(state.uplinks || []).forEach(function(u) {
				uplinkHost.appendChild(E('div', { 'class': 'zp-uplink' + (u.up ? ' is-up' : ' is-down') }, [
					E('div', { 'class': 'zp-u-top' }, [
						E('strong', {}, u.iface.toUpperCase()),
						E('span', { 'class': 'zp-pill ' + (u.up ? 'is-ok' : 'is-bad') }, u.up ? '在线' : '离线')
					]),
					E('div', { 'class': 'zp-u-meta' }, (u.device || '--') + ' · 表 #' + u.table + ' · mark ' + u.mark),
					E('div', { 'class': 'zp-u-meta' }, 'IP: ' + (u.ip || '--') + (u.gateway ? (' · GW: ' + u.gateway) : ''))
				]));
			});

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
						E('button', { 'type': 'button', 'class': 'btn', 'click': function() { callToggleRule(r.section, !r.enabled).then(reload); } }, r.enabled ? '停用' : '启用'),
						E('button', { 'type': 'button', 'class': 'btn', 'click': function() { openRuleModal(r); } }, '编辑'),
						E('button', { 'type': 'button', 'class': 'btn cbi-button-negative', 'click': function() { callDeleteRule(r.section).then(reload); } }, '删除')
					])
				]));
			});
		}

		root.appendChild(header);
		root.appendChild(uplinkHost);
		root.appendChild(traceCard);
		root.appendChild(ruleHost);
		paint();
		return root;
	},

	handleSaveApply: null,
	handleSave: null,
	handleReset: null
});
