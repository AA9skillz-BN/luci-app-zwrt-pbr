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
        self.assertIn("PKG_VERSION:=1.0.0", makefile)
        self.assertIn("PKGARCH:=all", makefile)
        self.assertNotIn("$$f", makefile)

        css = (ROOT / "htdocs/luci-static/resources/view/zwrt-pbr/overview.css").read_text(encoding="utf-8")
        clean_css = re.sub(r"/\*[\s\S]*?\*/", "", css)
        self.assertEqual(clean_css.count("{"), clean_css.count("}"))
        self.assertIn(':root[data-theme="dark"] .zp-card', css)

        for sh_rel in ("root/usr/sbin/zwrt-pbr", "root/etc/init.d/zwrt-pbr", "root/etc/hotplug.d/iface/92-zwrt-pbr"):
            res = subprocess.run(["sh", "-n", str(ROOT / sh_rel)], capture_output=True, text=True)
            self.assertEqual(res.returncode, 0, f"{sh_rel}: {res.stderr}")

        uc = (ROOT / "root/usr/share/rpcd/ucode/zwrt-pbr.uc").read_text(encoding="utf-8")
        self.assertNotIn("(?:", uc)
        self.assertNotIn("/\\x00/", uc)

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
                "wan\t1\teth1\t192.168.1.1\t192.168.1.2\t101\t0x65\n"
                "fm350\t1\teth2\t\t10.10.10.2\t102\t0x66\n"
                "usbwan\t0\tusb0\t\t\t103\t0x67\n",
                encoding="utf-8",
            )
            (sr / "etc/config/zwrt_pbr").write_text(
                "config global 'main'\n\toption enabled '1'\n\toption auto_flush_accel '1'\n"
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
            self.assertIn("meta mark set 0x65", nft)
            self.assertIn("ip daddr @dom_r_dom tcp dport { 443 } meta mark set 0x66", nft)
            self.assertIn('ip saddr { 192.168.10.99 } counter drop comment "pbr:r_strict"', nft)

            dns = (sr / "tmp/dnsmasq.d/95-zwrt-pbr.conf").read_text(encoding="utf-8")
            self.assertIn("nftset=/example.com/4#inet#zwrt_pbr#dom_r_dom", dns)
            self.assertTrue((sr / "tmp/zwrt-pbr-flushed").is_file())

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
                "wan\t1\teth1\t192.168.1.1\t192.168.1.2\t101\t0x65\n"
                "fm350\t1\teth2\t\t10.10.10.2\t102\t0x66\n"
                "usbwan\t0\tusb0\t\t\t103\t0x67\n",
                encoding="utf-8",
            )
            harness = root / "run.uc"
            harness.write_text(
                f"""'use strict';
let fn = loadfile('{ROOT / "root/usr/share/rpcd/ucode/zwrt-pbr.uc"}', {{ raw_mode: true }});
let m = fn()['luci.zwrt_pbr'];
let st = m.state.call();
let t1 = m.trace.call({{ args: {{ src_ip: '192.168.10.50', dst: 'api.github.com', proto: 'tcp', dport: 443 }} }});
let t2 = m.trace.call({{ args: {{ src_ip: '192.168.10.99', dst: '1.1.1.1', proto: 'udp', dport: 53 }} }});
let t3 = m.trace.call({{ args: {{ src_ip: '192.168.10.50', dst: '223.5.5.5', proto: 'udp', dport: 53 }} }});
print(sprintf('%J\\n', {{ st, t1, t2, t3 }}));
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
            self.assertEqual(out["t1"]["action"], "route_via_target")
            self.assertEqual(out["t1"]["target"], "fm350")
            self.assertEqual(out["t2"]["action"], "drop_strict")
            self.assertFalse(out["t3"]["matched"])


if __name__ == "__main__":
    unittest.main()
