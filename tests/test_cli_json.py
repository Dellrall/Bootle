"""The JSON bootle-gui reads from bin/bootle: --inspect-file and --storage-status. Run: make test (needs bin/bootle)."""

import base64
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BOOTLE = os.path.join(REPO_ROOT, "bin", "bootle")
sys.path.insert(0, os.path.join(REPO_ROOT, "gui"))
import bootle_gui_core as core


@unittest.skipUnless(os.access(BOOTLE, os.X_OK), "bin/bootle not built")
class CliJsonTest(unittest.TestCase):
    def run_bootle(self, *args):
        return subprocess.run([BOOTLE, *args], capture_output=True, timeout=60, check=False)

    def test_inspect_file_round_trip(self):
        out = self.run_bootle("--inspect-file", BOOTLE)
        self.assertEqual(out.returncode, 0, out.stderr)
        d = json.loads(out.stdout)
        with open(BOOTLE, "rb") as f:
            data = f.read()
        self.assertTrue(d["format"].startswith("ELF64"))
        self.assertEqual(d["file_size"], len(data))
        self.assertEqual(d["sha256"], hashlib.sha256(data).hexdigest())  # whole file, as a scan hashes it
        self.assertEqual(base64.b64decode(d["data_b64"], validate=True), data[: d["sample_len"]])
        self.assertEqual(d["sample_len"], min(len(data), 256 * 1024))
        self.assertEqual(len(d["block_entropy"]), -(-d["sample_len"] // d["block_size"]))
        self.assertTrue(any(r["name"] == ".text" and r["exec"] for r in d["regions"]))
        self.assertEqual(d["sample_offset"], 0)
        self.assertNotEqual(d["arch"], "")
        self.assertTrue(0 < d["entry_offset"] < len(data))
        self.assertIn("libc.so.6", d["imports"])
        self.assertGreaterEqual(d["imports_total"], len(d["imports"]))

    def test_inspect_offset_pages(self):
        with open(BOOTLE, "rb") as f:
            data = f.read()
        whole = json.loads(self.run_bootle("--inspect-file", BOOTLE).stdout)
        pages = (("4096", 4096), ("0x1000", 0x1000), (str(len(data) - 10), len(data) - 10), (str(len(data) + 1), len(data) + 1))
        for arg, off in pages:
            out = self.run_bootle("--inspect-file", BOOTLE, "--inspect-offset", arg)
            self.assertEqual(out.returncode, 0, out.stderr)
            d = json.loads(out.stdout)
            self.assertEqual(d["sample_offset"], off)
            self.assertEqual(base64.b64decode(d["data_b64"], validate=True), data[off : off + 256 * 1024])
            self.assertEqual((d["sha256"], d["md5"], d["hashed_len"]), ("", "", 0))
            for key in ("format", "file_size", "arch", "entry_offset", "imports"):
                self.assertEqual(d[key], whole[key], key)
            self.assertEqual([r["name"] for r in d["regions"]], [r["name"] for r in whole["regions"]])

    def test_inspect_offset_rejected(self):
        for arg in ("-1", "", " 5", "12abc", "0x", "99999999999999999999999"):
            out = self.run_bootle("--inspect-file", BOOTLE, "--inspect-offset", arg)
            self.assertEqual(out.returncode, 1, arg)
            self.assertEqual(out.stdout, b"", arg)
        out = self.run_bootle("--inspect-offset", "0")
        self.assertEqual((out.returncode, out.stdout), (1, b""))

    def test_inspect_file_refuses_special_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            fifo = os.path.join(tmp, "fifo")
            os.mkfifo(fifo)
            for path in (fifo, tmp, os.path.join(tmp, "missing")):
                out = self.run_bootle("--inspect-file", path)
                self.assertEqual(out.returncode, 1, path)
                self.assertEqual(out.stdout, b"", path)

    def test_bad_option_is_not_a_threat_verdict(self):
        for args in (("-c", "--persistance-dir", "/tmp"), ("-c", "-Z"), ("-c", "-t")):
            self.assertEqual(self.run_bootle(*args).returncode, 2, args)

    def test_unsaved_report(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = os.path.join(tmp, "root")
            os.makedirs(os.path.join(root, "etc"))
            with open(os.path.join(root, "etc", "ld.so.preload"), "w") as f:
                f.write("/tmp/libevil.so\n")
            os.makedirs(os.path.join(tmp, "cases"))
            blocker = os.path.join(tmp, "file")
            open(blocker, "w").close()
            for report_dir, saved in ((os.path.join(tmp, "cases"), True), (os.path.join(blocker, "cases"), False)):
                out = self.run_bootle("-c", "-s", root, "-p", report_dir)
                last = out.stderr.decode().splitlines()[-1]
                self.assertEqual("NOT saved to " + report_dir in last, not saved, out.stderr)
                self.assertEqual(out.returncode, 1)  # findings keep their own exit status

    def test_storage_status_schema(self):
        out = self.run_bootle("--storage-status")
        self.assertEqual(out.returncode, 0, out.stderr)
        d = json.loads(out.stdout)
        self.assertEqual(set(d), {"state", "dev", "encrypted", "mount_point", "cases_dir", "can_create"})
        self.assertIn(d["state"], ("unlocked", "locked", "unavailable"))

    def test_health_map_cli_to_gui_round_trip(self):
        for extra in ((), ("--map-full",)):
            out = self.run_bootle("--disk-map", BOOTLE, "--map-cells", "32", *extra)
            self.assertEqual(out.returncode, 0, out.stderr)
            parsed = core.parse_health_map_json(out.stdout)
            self.assertEqual(parsed["kind"], "disk")
            self.assertEqual(parsed["cells"], 32)
            self.assertEqual(parsed["dead"], 0)
            self.assertEqual(parsed["bad_bytes"], 0)
            self.assertEqual(parsed["mode"], "full" if extra else "sampled")
            self.assertIn("Bootle Storage Block Map", core.format_health_map_report(parsed))

        out = self.run_bootle("--ram-map", "4", "--map-cells", "32")
        self.assertEqual(out.returncode, 0, out.stderr)
        parsed = core.parse_health_map_json(out.stdout)
        self.assertEqual(parsed["kind"], "ram")
        self.assertEqual(parsed["cells"], 32)
        self.assertEqual(parsed["ok"] + parsed["slow"] + parsed["dead"] + parsed["reserved"], 32)
        self.assertEqual(parsed["dead"], 0)
        self.assertEqual(parsed["errors"], 0)
        self.assertIn("Bootle RAM Block Map", core.format_health_map_report(parsed))


if __name__ == "__main__":
    unittest.main()
