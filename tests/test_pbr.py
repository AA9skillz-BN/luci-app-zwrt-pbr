"""Automated regression tests for standalone AA9skillz-BN/luci-app-zwrt-pbr."""
import json
import os
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
NODE = shutil.which("node")
MAKE = shutil.which("make")
UCODE = os.environ.get("UCODE_TEST_BIN") or shutil.which("ucode")
UCODE_LIB = os.environ.get("UCODE_LIB_DIR")


class ZwrtPbrTests(unittest.TestCase):
    def test_package_layout_contracts_and_syntax(self):
        makefile = (ROOT / "Makefile").read_text(encoding="utf-8")
        self.assertIn("PKG_NAME:=luci-app-zwrt-pbr", makefile)
        self.assertIn("PKG_VERSION:=1.2.0", makefile)
        self.assertIn("PKGARCH:=all", makefile)
        self.assertNotIn("$$f", makefile)

        css = (ROOT / "htdocs/luci-static/resources/view/zwrt-pbr/overview.css").read_text(encoding="utf-8")
        clean_css = re.sub(r"/\*[\s\S]*?\*/", "", css)
        self.assertEqual(clean_css.count("{"), clean_css.count("}"))
        self.assertIn(':root[data-theme="dark"] .zp-card', css)
        for tok in (".zp-sankey-card", ".zp-sankey-svg", ".zp-sk-link.is-traced", "prefers-reduced-motion", 'html[data-aurora-motion="off"]'):
            self.assertIn(tok, css)

        for sh_rel in ("root/usr/sbin/zwrt-pbr", "root/etc/init.d/zwrt-pbr", "root/etc/hotplug.d/iface/92-zwrt-pbr"):
            res = subprocess.run(["sh", "-n", str(ROOT / sh_rel)], capture_output=True, text=True)
            self.assertEqual(res.returncode, 0, f"{sh_rel}: {res.stderr}")

        uc = (ROOT / "root/usr/share/rpcd/ucode/zwrt-pbr.uc").read_text(encoding="utf-8")
        self.assertNotIn("(?:", uc)
        self.assertNotIn("/\\x00/", uc)
        self.assertNotRegex(uc, r"/[^/\n]*(\+\?|\*\?|\?\?)[^/\n]*/", "ucode uses POSIX ERE; lazy quantifiers fail")
        self.assertNotRegex(uc, r"/[^/\n]*(?<!\\)\[[^\]\n]*\\[sdwSDW][^\]\n]*\][^/\n]*/", "ucode POSIX ERE treats \\s inside [...] as literal s")
        self.assertNotRegex(uc, r"\.(toUpperCase|toLowerCase|startsWith|endsWith|includes)\(", "ucode strings have no JS prototype methods; use uc()/lc()/index()")
        self.assertIn("version: '1.2.0'", uc)
        self.assertIn("readNftCounters", uc)
        self.assertIn("hits_packets", uc)
        self.assertIn("ip6MatchesSpec", uc)
        self.assertIn("dnsmasq_nftset_supported", uc)
        self.assertIn("type(parsed) != 'object'", uc, "must guard primitive JSON from nft -j")
        self.assertIn("pk == pk", uc, "must guard NaN counter values in ucode")

        ov_js = (ROOT / "htdocs/luci-static/resources/view/zwrt-pbr/overview.js").read_text(encoding="utf-8")
        for tok in ("?v=1.2.0", "computeSankeyLayout", "zp-sankey-card", "清除追踪高亮", 'overflow="hidden"', "src_ifaces", "__custom__", "自定义入站接口"):
            self.assertIn(tok, ov_js)
        self.assertIn("clearTrace()", ov_js, "rule/global mutations must clear stale lastTrace")

        pbr_sh = (ROOT / "root/usr/sbin/zwrt-pbr").read_text(encoding="utf-8")
        self.assertIn("0x00f00000", pbr_sh)
        self.assertIn("0xff0fffff", pbr_sh)
        self.assertIn("flock", pbr_sh)
        self.assertIn("9>&-", pbr_sh)

        hp_sh = (ROOT / "root/etc/hotplug.d/iface/92-zwrt-pbr").read_text(encoding="utf-8")
        self.assertIn("-ge", hp_sh, "92-zwrt-pbr must guard backward clock jump (now >= last)")

        if NODE:
            js = subprocess.run(
                [NODE, "--check", str(ROOT / "htdocs/luci-static/resources/view/zwrt-pbr/overview.js")],
                capture_output=True,
                text=True,
            )
            self.assertEqual(js.returncode, 0, js.stderr)

    @unittest.skipUnless(MAKE, "GNU make required")
    def test_makefile_openwrt_install_harness(self):
        with tempfile.TemporaryDirectory() as tmp:
            td = Path(tmp)
            inc = td / "include"
            inc.mkdir()
            stage = td / "stage"
            stage.mkdir()
            (td / "rules.mk").write_text(
                "INSTALL_DIR:=install -d -m 0755\nINSTALL_DATA:=install -m 0644\n"
                "INSTALL_CONF:=install -m 0600\nINSTALL_BIN:=install -m 0755\n",
                encoding="utf-8",
            )
            (inc / "package.mk").write_text(
                "define BuildPackage\ntest-install:\n\t$(call Package/$(1)/install,$(STAGE_DIR))\nendef\n",
                encoding="utf-8",
            )
            res = subprocess.run(
                [MAKE, "-C", str(ROOT), f"TOPDIR={td}", f"INCLUDE_DIR={inc}", f"STAGE_DIR={stage}", "test-install"],
                capture_output=True,
                text=True,
            )
            self.assertEqual(res.returncode, 0, res.stderr + res.stdout)
            for rel in (
                "www/luci-static/resources/view/zwrt-pbr/overview.js",
                "www/luci-static/resources/view/zwrt-pbr/overview.css",
                "usr/share/luci/menu.d/luci-app-zwrt-pbr.json",
                "usr/share/rpcd/acl.d/luci-app-zwrt-pbr.json",
                "usr/share/rpcd/ucode/zwrt-pbr.uc",
                "usr/sbin/zwrt-pbr",
                "etc/init.d/zwrt-pbr",
                "etc/hotplug.d/iface/92-zwrt-pbr",
                "etc/config/zwrt_pbr",
                "lib/upgrade/keep.d/luci-app-zwrt-pbr",
            ):
                self.assertTrue((stage / rel).is_file(), rel)

    def test_shell_engine_emits_nft_fwmark_dnsmasq_nftset_and_flushes_accel(self):
        with tempfile.TemporaryDirectory() as tmp:
            sr = Path(tmp)
            (sr / "etc/config").mkdir(parents=True)
            (sr / "tmp").mkdir(parents=True)
            (sr / "tmp/mock-uplinks").write_text(
                "wan\t1\teth1\t192.168.1.1\t192.168.1.2\t101\t0x00100000\tfe80::1\t240e:390::2\n"
                "fm350\t1\teth2\t\t10.10.10.2\t102\t0x00200000\t\t240e:391::2\n"
                "usbwan\t0\tusb0\t\t\t103\t0x00300000\t\t\n",
                encoding="utf-8",
            )
            (sr / "etc/config/zwrt_pbr").write_text(
                "config global 'main'\n\toption enabled '1'\n\toption auto_flush_accel '1'\n\toption src_ifaces 'br-lan'\n"
                "config rule 'r_tv'\n\toption enabled '1'\n\toption priority '10'\n\toption target 'wan'\n"
                "\toption on_fail 'fallback'\n\toption proto 'any'\n\toption src_addr '192.168.10.20'\n"
                "config rule 'r_dom'\n\toption enabled '1'\n\toption priority '20'\n\toption target 'fm350'\n"
                "\toption on_fail 'fallback'\n\toption proto 'tcp'\n\toption dst_port '443'\n\toption domains 'example.com,api.test'\n"
                "config rule 'r_strict'\n\toption enabled '1'\n\toption priority '30'\n\toption target 'usbwan'\n"
                "\toption on_fail 'strict'\n\toption proto 'any'\n\toption src_addr '192.168.10.99'\n",
                encoding="utf-8",
            )
            env = dict(os.environ, ZWRT_PBR_SYSROOT=str(sr))
            res = subprocess.run(["sh", str(ROOT / "root/usr/sbin/zwrt-pbr"), "apply"], env=env, capture_output=True, text=True)
            self.assertEqual(res.returncode, 0, res.stderr + res.stdout)

            nft = (sr / "tmp/zwrt-pbr.nft").read_text(encoding="utf-8")
            self.assertIn("meta mark set meta mark & 0xff0fffff | 0x00100000 ct mark set ct mark & 0xff0fffff | 0x00100000", nft)
            self.assertIn('iifname "br-lan" ct state established,related ct mark & 0x00f00000 == 0x00100000 meta mark set meta mark & 0xff0fffff | 0x00100000 return', nft)
            self.assertIn("ip6 daddr { ::1/128, fc00::/7, fe80::/10, ff00::/8 } return", nft)
            self.assertIn("ip daddr @dom_r_dom tcp dport { 443 } meta mark set meta mark & 0xff0fffff | 0x00200000", nft)
            self.assertIn("ip6 daddr @dom6_r_dom tcp dport { 443 } meta mark set meta mark & 0xff0fffff | 0x00200000", nft)
            self.assertIn('ip saddr { 192.168.10.99 } counter drop comment "pbr:r_strict"', nft)

            dns = (sr / "tmp/dnsmasq.d/95-zwrt-pbr.conf").read_text(encoding="utf-8")
            self.assertIn("nftset=/example.com/4#inet#zwrt_pbr#dom_r_dom,6#inet#zwrt_pbr#dom6_r_dom", dns)
            self.assertTrue((sr / "tmp/zwrt-pbr-flushed").is_file())

    def test_v120_dualstack_src_ifaces_negation_dnsmasq_probe_and_wan6_merge(self):
        with tempfile.TemporaryDirectory() as tmp:
            sr = Path(tmp)
            (sr / "etc/config").mkdir(parents=True)
            (sr / "tmp").mkdir(parents=True)
            # 1. Mixed positive MAC+v4+v6, single-family negation, auto src_ifaces, and dnsmasq lacking nftset
            (sr / "tmp/mock-uplinks").write_text(
                "wan\t1\teth1\t192.168.1.1\t192.168.1.2\t101\t0x00100000\tfe80::1\t240e:390::2\n"
                "fm350\t1\teth2\t\t10.10.10.2\t102\t0x00200000\t\t\n",
                encoding="utf-8",
            )
            (sr / "tmp/mock-dnsmasq-ver").write_text("Dnsmasq version 2.90\nCompile time options: IPv6 GNU-getopt no-DBus no-nftset\n", encoding="utf-8")
            (sr / "etc/config/zwrt_pbr").write_text(
                "config global 'main'\n\toption enabled '1'\n\toption auto_flush_accel '1'\n\toption src_ifaces 'auto'\n"
                "config rule 'r_mix'\n\toption enabled '1'\n\toption priority '10'\n\toption target 'wan'\n"
                "\toption on_fail 'fallback'\n\toption proto 'any'\n\toption src_addr 'aa:bb:cc:dd:ee:01, 192.168.10.20, 240e:390::10'\n"
                "config rule 'r_neg'\n\toption enabled '1'\n\toption priority '20'\n\toption target 'fm350'\n"
                "\toption on_fail 'fallback'\n\toption proto 'any'\n\toption src_addr '!192.168.10.50'\n"
                "config rule 'r_dom_skip'\n\toption enabled '1'\n\toption priority '30'\n\toption target 'wan'\n"
                "\toption on_fail 'fallback'\n\toption proto 'any'\n\toption domains 'example.com'\n",
                encoding="utf-8",
            )
            env = dict(os.environ, ZWRT_PBR_SYSROOT=str(sr))
            res = subprocess.run(["sh", str(ROOT / "root/usr/sbin/zwrt-pbr"), "apply"], env=env, capture_output=True, text=True)
            self.assertEqual(res.returncode, 0, res.stderr + res.stdout)

            nft = (sr / "tmp/zwrt-pbr.nft").read_text(encoding="utf-8")
            self.assertIn('iifname != { "lo", "eth1", "eth2" }', nft)
            self.assertIn('ether saddr { aa:bb:cc:dd:ee:01 }', nft)
            self.assertIn('ip saddr { 192.168.10.20 }', nft)
            self.assertIn('ip6 saddr { 240e:390::10 }', nft)
            self.assertIn('ip saddr != { 192.168.10.50 }', nft)
            self.assertFalse((sr / "tmp/dnsmasq.d/95-zwrt-pbr.conf").exists(), "must not write nftset config when dnsmasq lacks nftset")
            self.assertEqual((sr / "tmp/zwrt-pbr-dnsmasq-cap").read_text(encoding="utf-8").strip(), "0")

            # 2. Review Focus #2: discover_uplinks filters internal guest VLAN & merges offline wan + online wan6 sharing eth1
            (sr / "tmp/mock-uplinks").unlink()
            (sr / "etc/config/network").write_text(
                "config interface 'loopback'\n\toption device 'lo'\n"
                "config interface 'lan'\n\toption device 'br-lan'\n"
                "config interface 'guest'\n\toption device 'br-guest'\n"
                "config interface 'wan'\n\toption device 'eth1'\n"
                "config interface 'wan6'\n\toption device 'eth1'\n"
                "config interface 'fm350'\n\toption device 'eth2'\n",
                encoding="utf-8",
            )
            (sr / "etc/config/firewall").write_text(
                "config zone\n\toption name 'lan'\n\tlist network 'lan'\n\tlist network 'guest'\n"
                "config zone\n\toption name 'wan'\n\toption masq '1'\n\tlist network 'wan'\n\tlist network 'wan6'\n\tlist network 'fm350'\n",
                encoding="utf-8",
            )
            mock_bin = sr / "mock-bin"
            mock_bin.mkdir()
            ubus_mock = mock_bin / "ubus"
            ubus_mock.write_text(
                "#!/bin/sh\n"
                "case \"$2\" in\n"
                "  network.interface.wan) echo '{\"up\":false,\"l3_device\":\"eth1\"}' ;;\n"
                "  network.interface.wan6) echo '{\"up\":true,\"l3_device\":\"eth1\",\"ipv6-address\":[{\"address\":\"240e:390::2\",\"mask\":64}],\"route\":[{\"target\":\"::\",\"mask\":0,\"nexthop\":\"fe80::1\"}]}' ;;\n"
                "  network.interface.fm350) echo '{\"up\":true,\"l3_device\":\"eth2\",\"ipv4-address\":[{\"address\":\"10.10.10.2\",\"mask\":24}],\"route\":[{\"target\":\"0.0.0.0\",\"mask\":0,\"nexthop\":\"10.10.10.1\"}]}' ;;\n"
                "  *) echo '{\"up\":false}' ;;\n"
                "esac\n",
                encoding="utf-8",
            )
            os.chmod(ubus_mock, 0o755)
            disc_env = dict(os.environ, ZWRT_PBR_SYSROOT=str(sr), ZWRT_PBR_ALLOW_MOCK_UBUS="1", PATH=f"{mock_bin}:{os.environ.get('PATH', '')}")
            r_disc = subprocess.run(["sh", str(ROOT / "root/usr/sbin/zwrt-pbr"), "discover"], env=disc_env, capture_output=True, text=True)
            self.assertEqual(r_disc.returncode, 0, r_disc.stderr + r_disc.stdout)
            rows = [ln.split("\t") for ln in r_disc.stdout.strip().splitlines() if ln.strip()]
            by_if = {row[0]: row for row in rows}
            self.assertNotIn("guest", by_if, "internal lan-zone guest interface must not be discovered as uplink")
            self.assertNotIn("wan6", by_if, "wan6 sharing eth1 must merge into wan dual-stack slot")
            self.assertIn("wan", by_if)
            self.assertEqual(by_if["wan"][1], "1", "merged wan slot must be up when wan6 is up")
            self.assertEqual(by_if["wan"][5], "101")
            self.assertEqual(by_if["wan"][6], "0x00100000")
            self.assertEqual(by_if["wan"][7], "fe80::1")
            self.assertEqual(by_if["wan"][8], "240e:390::2")

            # 3. Important #9: IPv4-only dst_addr + domains must NOT emit unconstrained IPv6 domain rule
            (sr / "tmp/mock-dnsmasq-ver").write_text("Dnsmasq version 2.90\nCompile time options: IPv6 nftset\n", encoding="utf-8")
            (sr / "tmp/mock-uplinks").write_text(
                "wan\t1\teth1\t\t\t101\t0x00100000\tfe80::1\t\n",
                encoding="utf-8",
            )
            (sr / "etc/config/zwrt_pbr").write_text(
                "config global 'main'\n\toption enabled '1'\n\toption auto_flush_accel '0'\n\toption src_ifaces 'br-lan'\n"
                "config rule 'r_v4dom'\n\toption enabled '1'\n\toption priority '10'\n\toption target 'wan'\n"
                "\toption on_fail 'fallback'\n\toption proto 'any'\n\toption dst_addr '1.1.1.1'\n\toption domains 'example.com'\n",
                encoding="utf-8",
            )
            # Important #10 & #11: mock ip binary verifies gw6-only uplink adds ONLY ip -6 (not bogus ip -4) and sanitizes expires/nexthop
            ip_log = sr / "ip.log"
            ip_mock = mock_bin / "ip"
            ip_mock.write_text(
                f"#!/bin/sh\n"
                f"echo \"$*\" >> '{ip_log}'\n"
                f"if [ \"$1\" = \"-6\" ] && [ \"$2\" = \"route\" ] && [ \"$3\" = \"show\" ]; then\n"
                f"  printf '240e:390::/64 dev br-lan proto ra metric 256 expires 1234sec\\n'\n"
                f"  printf '\\tnexthop via fe80::2 dev eth1 weight 1\\n'\n"
                f"fi\n",
                encoding="utf-8",
            )
            os.chmod(ip_mock, 0o755)
            ip_env = dict(os.environ, ZWRT_PBR_SYSROOT=str(sr), ZWRT_PBR_ALLOW_MOCK_IP="1", PATH=f"{mock_bin}:{os.environ.get('PATH', '')}")
            r_ip = subprocess.run(["sh", str(ROOT / "root/usr/sbin/zwrt-pbr"), "apply"], env=ip_env, capture_output=True, text=True)
            self.assertEqual(r_ip.returncode, 0, r_ip.stderr + r_ip.stdout)
            nft_v4d = (sr / "tmp/zwrt-pbr.nft").read_text(encoding="utf-8")
            self.assertIn("ip daddr { 1.1.1.1 } ip daddr @dom_r_v4dom", nft_v4d)
            self.assertNotIn("ip6 daddr @dom6_r_v4dom", nft_v4d, "IPv4-scoped dst_addr+domains must not emit unconstrained IPv6 domain rule")
            ip_calls = ip_log.read_text(encoding="utf-8")
            self.assertNotIn("-4 route replace default", ip_calls, "gw6-only uplink must not add bogus IPv4 default route")
            self.assertNotIn("-4 rule add", ip_calls, "gw6-only uplink must not add bogus IPv4 rule")
            self.assertIn("-6 route replace default via fe80::1 dev eth1 table 101", ip_calls)
            self.assertIn("-6 rule add fwmark 0x00100000/0x00f00000 lookup 101", ip_calls)
            self.assertIn("-6 route replace 240e:390::/64 dev br-lan proto ra metric 256 table 101", ip_calls)
            self.assertNotIn("expires", ip_calls, "dynamic SLAAC expires token must be stripped before route replace")
            self.assertNotIn("nexthop", ip_calls, "indented multipath continuation lines must be skipped")

    @unittest.skipUnless(UCODE, "ucode runtime required")
    def test_ucode_rpcd_state_save_and_trace_engine(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            lib = root / "lib"
            lib.mkdir()
            (lib / "uci.uc").write_text(
                """'use strict';
let store = {
	zwrt_pbr: {
		main: { '.type': 'global', enabled: '1', auto_flush_accel: '1', default_on_fail: 'fallback' },
		r1: { '.type': 'rule', name: '主力机走 5G', enabled: '1', priority: '10', target: 'fm350', on_fail: 'fallback', proto: 'tcp', src_addr: '192.168.10.0/24', dst_addr: '', dst_port: '443', domains: 'github.com' },
		r2: { '.type': 'rule', name: '严格隔离机', enabled: '1', priority: '20', target: 'usbwan', on_fail: 'strict', proto: 'any', src_addr: '192.168.10.99', dst_addr: '', dst_port: '', domains: '' }
	}
};
export function cursor() {
	return {
		get: (p, s, o) => (store[p] && store[p][s]) ? store[p][s][o] : null,
		set: (p, s, o, v) => {
			if (!store[p]) store[p] = {};
			if (!store[p][s]) store[p][s] = {};
			if (v == null) store[p][s]['.type'] = o;
			else store[p][s][o] = v;
		},
		delete: (p, s) => { if (store[p]) delete store[p][s]; },
		commit: () => true,
		foreach: (p, t, cb) => {
			if (!store[p]) return;
			for (let k in keys(store[p])) {
				if (store[p][k]['.type'] == t) {
					let cp = { '.name': k };
					for (let fk in keys(store[p][k])) cp[fk] = store[p][k][fk];
					cb(cp);
				}
			}
		}
	};
};
""",
                encoding="utf-8",
            )
            sr = root / "sr"
            (sr / "tmp").mkdir(parents=True)
            (sr / "tmp/mock-uplinks").write_text(
                "wan\t1\teth1\t192.168.1.1\t192.168.1.2\t101\t0x00100000\tfe80::1\t240e:390::2\n"
                "fm350\t1\teth2\t\t10.10.10.2\t102\t0x00200000\t\t240e:391::2\n"
                "usbwan\t0\tusb0\t\t\t103\t0x00300000\t\t\n",
                encoding="utf-8",
            )
            (sr / "tmp/mock-nft-json").write_text(
                json.dumps({
                    "nftables": [
                        {"metainfo": {"version": "1.0.9"}},
                        {"set": {"family": "inet", "table": "zwrt_pbr", "name": "dom_r1", "type": "ipv4_addr", "elem": ["140.82.114.4", {"elem": {"val": "140.82.112.3", "timeout": 3600}}]}},
                        {"set": {"family": "inet", "table": "zwrt_pbr", "name": "dom6_r1", "type": "ipv6_addr", "elem": ["2606:50c0:8000::153"]}},
                        {"rule": {"family": "inet", "table": "zwrt_pbr", "chain": "prerouting", "comment": "pbr:r1", "expr": [{"counter": {"packets": 42, "bytes": 3200}}]}},
                        {"rule": {"family": "inet", "table": "zwrt_pbr", "chain": "prerouting", "comment": "pbr:r2", "expr": [{"counter": {"packets": 7, "bytes": 420}}]}},
                    ]
                }),
                encoding="utf-8",
            )
            harness = root / "run.uc"
            harness.write_text(
                f"""'use strict';
let fn = loadfile('{ROOT / "root/usr/share/rpcd/ucode/zwrt-pbr.uc"}', {{ raw_mode: true }});
let m = fn()['luci.zwrt_pbr'];
let st = m.state.call();
let t1 = m.trace.call({{ args: {{ src_ip: '192.168.10.50', dst: 'api.github.com', proto: 'tcp', dport: 443 }} }});
let t1_ip = m.trace.call({{ args: {{ src_ip: '192.168.10.50', dst: '140.82.112.3', proto: 'tcp', dport: 443 }} }});
let t2 = m.trace.call({{ args: {{ src_ip: '192.168.10.99', dst: '1.1.1.1', proto: 'udp', dport: 53 }} }});
let t3 = m.trace.call({{ args: {{ src_ip: '192.168.10.50', dst: '223.5.5.5', proto: 'udp', dport: 53 }} }});
let sg_bad = m.save_global.call({{ args: {{ enabled: true, auto_flush_accel: true, default_on_fail: 'fallback', src_ifaces: 'br-lan;id' }} }});
let sg_ok = m.save_global.call({{ args: {{ enabled: true, auto_flush_accel: true, default_on_fail: 'fallback', src_ifaces: 'auto' }} }});
let sr_bad_neg = m.save_rule.call({{ args: {{ section: 'rb1', name: 'BadNeg', enabled: true, priority: 30, target: 'wan', on_fail: 'fallback', proto: 'any', src_addr: '!192.168.10.1, aa:bb:cc:dd:ee:01', dst_addr: '', dst_port: '', domains: '' }} }});
let sr_bad_fam = m.save_rule.call({{ args: {{ section: 'rb2', name: 'BadFam', enabled: true, priority: 31, target: 'wan', on_fail: 'fallback', proto: 'any', src_addr: '192.168.10.1', dst_addr: '240e::1', dst_port: '', domains: '' }} }});
let sr_v6 = m.save_rule.call({{ args: {{ section: 'r6', name: 'IPv6 CIDR', enabled: true, priority: 5, target: 'wan', on_fail: 'fallback', proto: 'any', src_addr: '240e:390::/32', dst_addr: '', dst_port: '', domains: '' }} }});
let sr_mac = m.save_rule.call({{ args: {{ section: 'rmac', name: 'Multi MAC', enabled: true, priority: 6, target: 'fm350', on_fail: 'fallback', proto: 'any', src_addr: 'aa:bb:cc:dd:ee:01, aa:bb:cc:dd:ee:02', dst_addr: '', dst_port: '', domains: '' }} }});
let t_v6_hit = m.trace.call({{ args: {{ src_ip: '240e:390:0:1::5', dst: '2606:4700:4700::1111', proto: 'tcp', dport: 443 }} }});
let t_v6_miss = m.trace.call({{ args: {{ src_ip: '240e:391::1', dst: '2606:4700:4700::1111', proto: 'tcp', dport: 443 }} }});
let t_mac = m.trace.call({{ args: {{ src_ip: 'AA:BB:CC:DD:EE:02', dst: '1.1.1.1', proto: 'tcp', dport: 443 }} }});
print(sprintf('%J\\n', {{ st, t1, t1_ip, t2, t3, sg_bad, sg_ok, sr_bad_neg, sr_bad_fam, sr_v6, sr_mac, t_v6_hit, t_v6_miss, t_mac }}));
""",
                encoding="utf-8",
            )
            cmd = [UCODE, "-L", str(lib)]
            if UCODE_LIB:
                cmd += ["-L", UCODE_LIB]
            cmd.append(str(harness))
            res = subprocess.run(cmd, capture_output=True, text=True, env=dict(os.environ, ZWRT_PBR_SYSROOT=str(sr)))
            self.assertEqual(res.returncode, 0, res.stderr + res.stdout)
            out = json.loads(res.stdout)
            self.assertTrue(out["st"]["ok"])
            self.assertEqual(out["st"]["version"], "1.2.0")
            self.assertEqual(out["st"]["uplinks"][0]["ip6"], "240e:390::2")
            self.assertEqual(out["st"]["uplinks"][0]["mark_mask"], "0x00f00000")
            by_sec = {r["section"]: r for r in out["st"]["rules"]}
            self.assertEqual(by_sec["r1"]["hits_packets"], 42)
            self.assertEqual(by_sec["r1"]["hits_bytes"], 3200)
            self.assertEqual(by_sec["r2"]["hits_packets"], 7)
            self.assertEqual(by_sec["r2"]["hits_bytes"], 420)
            # Also verify malformed primitive JSON in mock-nft-json does not throw EXCEPTION_REFERENCE
            (sr / "tmp/mock-nft-json").write_text("123", encoding="utf-8")
            res_bad_json = subprocess.run(cmd, capture_output=True, text=True, env=dict(os.environ, ZWRT_PBR_SYSROOT=str(sr)))
            self.assertEqual(res_bad_json.returncode, 0, res_bad_json.stderr + res_bad_json.stdout)
            out_bad = json.loads(res_bad_json.stdout)
            self.assertTrue(out_bad["st"]["ok"])
            self.assertEqual(out_bad["st"]["rules"][0]["hits_packets"], 0)

            self.assertEqual(out["t1"]["action"], "route_via_target")
            self.assertEqual(out["t1"]["target"], "fm350")
            self.assertEqual(out["t1_ip"]["action"], "route_via_target")
            self.assertEqual(out["t1_ip"]["target"], "fm350")
            self.assertEqual(out["t2"]["action"], "drop_strict")
            self.assertFalse(out["t3"]["matched"])
            self.assertFalse(out["sg_bad"]["ok"])
            self.assertTrue(out["sg_ok"]["ok"])
            self.assertFalse(out["sr_bad_neg"]["ok"])
            self.assertEqual(out["sr_bad_neg"]["error"], "negated_mixed_types_unsupported")
            self.assertFalse(out["sr_bad_fam"]["ok"])
            self.assertEqual(out["sr_bad_fam"]["error"], "family_mismatch")
            self.assertTrue(out["sr_v6"]["ok"])
            self.assertTrue(out["sr_mac"]["ok"])
            self.assertEqual(out["t_v6_hit"]["target"], "wan")
            self.assertEqual(out["t_v6_hit"]["family"], "ipv6")
            self.assertFalse(out["t_v6_miss"]["matched"])
            self.assertEqual(out["t_mac"]["target"], "fm350")

    @unittest.skipUnless(NODE, "node runtime required")
    def test_sankey_layout_and_xss_in_node(self):
        script = f"""
const fs = require('fs');
const assert = require('assert');
const src = fs.readFileSync('{ROOT / "htdocs/luci-static/resources/view/zwrt-pbr/overview.js"}', 'utf8');
const view = {{ extend: (o) => o }};
const rpc = {{ declare: () => () => Promise.resolve({{}}) }};
const ui = {{}};
const mod = new Function('view', 'rpc', 'ui', src)(view, rpc, ui);

assert.strictEqual(typeof mod.computeSankeyLayout, 'function');
assert.strictEqual(typeof mod.renderSankeySvg, 'function');
assert.strictEqual(typeof mod.escHtml, 'function');

const uplinks = [
	{{ iface: 'wan', up: true, device: 'eth1', table: 101, mark: '0x65' }},
	{{ iface: 'fm350', up: true, device: 'eth2', table: 102, mark: '0x66' }},
	{{ iface: 'usbwan', up: false, device: 'usb0', table: 103, mark: '0x67' }}
];

// 1. Live hit weighting + target / fallback / strict DROP + XSS
const rules = [
	{{ section: 'r1', name: '<img src=x onerror=alert(1)>', enabled: true, priority: 10, target: 'fm350', on_fail: 'fallback', proto: 'tcp', domains: 'github.com', hits_packets: 1000, hits_bytes: 60000 }},
	{{ section: 'r2', name: 'Offline Fallback', enabled: true, priority: 20, target: 'usbwan', on_fail: 'fallback', proto: 'any', src_addr: '192.168.10.20', hits_packets: 5, hits_bytes: 300 }},
	{{ section: 'r3', name: 'Strict Isolation', enabled: true, priority: 30, target: 'usbwan', on_fail: 'strict', proto: 'any', src_addr: '192.168.10.99', hits_packets: 50, hits_bytes: 3000 }}
];
const lay = mod.computeSankeyLayout(uplinks, rules, {{ enabled: true }}, {{ matched: true, rule_section: 'r1', action: 'route_via_target', target: 'fm350' }});
assert.strictEqual(lay.weightMode, 'live');
const l1 = lay.links.find(l => l.ruleSection === 'r1');
const l2 = lay.links.find(l => l.ruleSection === 'r2');
const l3 = lay.links.find(l => l.ruleSection === 'r3');
assert.strictEqual(l1.kind, 'target');
assert.strictEqual(l1.traced, true);
assert.strictEqual(l2.kind, 'fallback');
assert.strictEqual(l2.targetId, '__default_dst__');
assert.strictEqual(l2.dimmed, true);
assert.strictEqual(l3.kind, 'drop');
assert.strictEqual(l3.targetId, '__drop_dst__');
assert.ok(l1.width > l2.width, 'Higher hits should produce wider ribbon');
assert.ok(lay.rightNodes.some(n => n.id === '__drop_dst__'));

const svgHtml = mod.renderSankeySvg(lay);
assert.ok(svgHtml.includes('<svg') && svgHtml.includes('zp-sk-link is-target is-traced'));
assert.ok(!svgHtml.includes('<img src=x'), 'XSS must be escaped in Sankey SVG');
assert.ok(svgHtml.includes('&lt;img'));
assert.ok(!svgHtml.includes('NaN'));

// 2. Preview mode (0 hits) & 0 rules empty layout
const layZero = mod.computeSankeyLayout(uplinks, [], {{ enabled: false }}, null);
assert.strictEqual(layZero.weightMode, 'preview');
assert.strictEqual(layZero.leftNodes.length, 1);
assert.ok(!mod.renderSankeySvg(layZero).includes('NaN'));

// 3. Overflow >7 rules + Trace highlighting an overflowed rule (#9)
const manyRules = [];
for (let i = 1; i <= 10; i++) {{
	manyRules.push({{ section: 'rm' + i, name: 'Rule ' + i, enabled: true, priority: i * 10, target: 'wan', on_fail: 'fallback', proto: 'any', src_addr: '192.168.10.' + i, hits_packets: 0, hits_bytes: 0 }});
}}
const layMany = mod.computeSankeyLayout(uplinks, manyRules, {{ enabled: true }}, {{ matched: true, rule_section: 'rm9', action: 'route_via_target', target: 'wan' }});
assert.strictEqual(layMany.leftNodes.length, 9, '7 rules + 1 overflow + 1 default src');
const ovLink = layMany.links.find(l => l.sourceId === '__overflow_src__');
assert.ok(ovLink && ovLink.traced === true, 'Overflow node link must highlight when overflowed rule matches trace');

// 4. Unmatched trace highlights default route
const layDef = mod.computeSankeyLayout(uplinks, rules, {{ enabled: true }}, {{ matched: false, action: 'default_route' }});
const defLink = layDef.links.find(l => l.sourceId === '__default_src__');
assert.strictEqual(defLink.traced, true);

// 5. Important #3: Stale trace pointing to deleted/disabled rule must NOT dim all links
const layStale = mod.computeSankeyLayout(uplinks, rules, {{ enabled: true }}, {{ matched: true, rule_section: 'r_deleted', action: 'route_via_target', target: 'wan' }});
assert.ok(layStale.links.every(l => !l.dimmed), 'Stale unmatched trace must not dim all ribbons');

// 6. Important #4: Nested SVG overflow clipping for long CJK names
assert.ok(svgHtml.includes('overflow="hidden"'), 'Sankey node text must be clipped inside box bounds');

console.log('PBR_SANKEY_OK');
"""
        res = subprocess.run([NODE, "-e", script], capture_output=True, text=True)
        self.assertEqual(res.returncode, 0, res.stderr + res.stdout)
        self.assertIn("PBR_SANKEY_OK", res.stdout)


if __name__ == "__main__":
    unittest.main()
