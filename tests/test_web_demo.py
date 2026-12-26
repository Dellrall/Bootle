"""Headless tests for the WebAssembly demo static assets and auto-generated Docs site."""

import json
import os
import re
import shutil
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

    def test_linked_files_are_bundled(self):
        with tempfile.TemporaryDirectory() as out:
            subprocess.run([sys.executable, BUILD_SCRIPT, "--docs-only", "--out", out], check=True, capture_output=True, timeout=30)
            todo, seen = ["index.html"], set()
            while todo:
                rel = todo.pop()
                if rel in seen:
                    continue
                seen.add(rel)
                self.assertTrue(os.path.isfile(os.path.join(out, rel)), f"missing {rel}")
                if not rel.endswith((".html", ".js")):
                    continue
                with open(os.path.join(out, rel), encoding="utf-8") as f:
                    text = f.read()
                pattern = (r'(?:href|src)="(?!https?:)([^"#]+)' if rel.endswith(".html") else r"""(?:from |import\()['"](\.[^'"]+)""")
                refs = re.findall(pattern, text)
                todo += [os.path.normpath(os.path.join(os.path.dirname(rel), r)) for r in set(refs)
                         if r not in ("docs.html", "bootle_wasm.js")]
            self.assertLessEqual({"demo.html", "home-hero.webp", "vendor/three/three.min.js"}, seen)

    @unittest.skipUnless(shutil.which("node"), "node not installed")
    def test_guide_content(self):
        script = """
import { GRUB_ENTRIES, GROUPS, MACHINES, STEPS, TOOLS } from "./web/guide-data.js";
const pages = [];
for (const m of MACHINES) for (const s of STEPS) for (const t of TOOLS) pages.push(s.body(m, t.id));
console.log(JSON.stringify({ grub: GRUB_ENTRIES, ids: MACHINES.map((m) => m.id), pages,
  stray: MACHINES.filter((m) => !GROUPS.some((g) => g.id === m.group)).map((m) => m.id) }));
"""
        r = subprocess.run(["node", "--input-type=module", "-e", script], cwd=ROOT, capture_output=True, text=True, timeout=30)
        self.assertEqual(r.returncode, 0, r.stderr)
        guide = json.loads(r.stdout)
        with open(os.path.join(ROOT, "scripts", "build_iso.sh"), encoding="utf-8") as f:
            self.assertEqual(guide["grub"], re.findall(r'^menuentry "([^"]+)"', f.read(), re.M))
        self.assertEqual(len(guide["ids"]), len(set(guide["ids"])))
        self.assertEqual(guide["stray"], [])
        for page in guide["pages"]:
            self.assertNotRegex(page, r"undefined|\[object|null")

    def test_web_sources_exist(self):
        for rel in ("web/index.html", "web/demo.html", "web/style.css", "web/app.js", "web/tui.js",
                    "web/wasm/bootle_wasm.c", "web/wasm/wasm_stubs.c",
                    "scripts/test_web_wasm.js", ".github/workflows/web-demo.yml"):
            self.assertTrue(os.path.isfile(os.path.join(ROOT, rel)), f"missing {rel}")


if __name__ == "__main__":
    unittest.main()
