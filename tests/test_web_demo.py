"""Headless tests for the WebAssembly demo static assets and auto-generated Docs site."""

import os
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BUILD_SCRIPT = os.path.join(ROOT, "scripts", "build_web_demo.py")


class WebDemoTests(unittest.TestCase):
    def test_docs_generation_and_static_bundle(self):
        with tempfile.TemporaryDirectory() as out:
            r = subprocess.run(
                [sys.executable, BUILD_SCRIPT, "--docs-only", "--version", "1.14.1-test", "--out", out],
                capture_output=True, text=True, timeout=30,
            )
            self.assertEqual(r.returncode, 0, r.stderr)
            for fn in ("index.html", "docs.html", "style.css", "app.js", "tui.js", ".nojekyll"):
                self.assertTrue(os.path.isfile(os.path.join(out, fn)), f"missing {fn}")
            self.assertTrue(os.path.isfile(os.path.join(out, "assets", "logo.png")))
            with open(os.path.join(out, "docs.html"), encoding="utf-8") as f:
                docs = f.read()
            self.assertIn("Bootle v1.14.1-test", docs)
            self.assertIn("Live USB vs. WebAssembly Demo", docs)
            self.assertIn("UEFI_AUTHENTICODE_HASH_MISMATCH", docs)
            self.assertIn("MBR_BOOTKIT_ROVNIX", docs)
            self.assertIn("LKM_UNSIGNED", docs)
            self.assertIn("--inspect-file", docs)

    def test_web_sources_exist(self):
        for rel in ("web/index.html", "web/style.css", "web/app.js", "web/tui.js",
                    "web/wasm/bootle_wasm.c", "web/wasm/wasm_stubs.c",
                    "scripts/test_web_wasm.js", ".github/workflows/web-demo.yml"):
            self.assertTrue(os.path.isfile(os.path.join(ROOT, rel)), f"missing {rel}")


if __name__ == "__main__":
    unittest.main()
