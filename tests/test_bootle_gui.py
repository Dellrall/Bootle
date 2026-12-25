"""Headless tests for gui/bootle_gui_core.py (no GTK needed). Run: make test-gui"""

import importlib.util
import json
import os
import py_compile
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
GUI = os.path.join(os.path.dirname(HERE), "gui")
sys.path.insert(0, GUI)

import bootle_gui_core as core  # noqa: E402

# Verbatim output of `bootle -c -s <empty dir> -p <dir> --case-id T1` (1.12.4-beta).
REAL_REPORT = (
    '{"generator":"Bootle","version":"0.0.0-unknown","git_hash":"unknown","case_metadata":{"case_id":"T1",'
    '"timestamp":"2026-12-02 00:36:45 UTC","examiner":"unknown","evidence_number":"","notes":"",'
    '"target_disk":"/tmp/root","target_model":"","target_serial":"","target_fs":"unknown",'
    '"target_first_mib_sha256_before":"","target_first_mib_sha256_after":"","volatility_file":"",'
    '"volatility_suspicious_rows":0},"findings_summary":{"total_threats":0,"highest_severity":"NONE",'
    '"mbr_bootkit_threats":0,"kernel_lkm_threats":0,"uefi_bootkit_threats":0,"initramfs_script_threats":0,'
    '"userland_preload_threats":0,"package_integrity_threats":0,"windows_boot_threats":0},"verdict":"INCOMPLETE",'
    '"module_status":{"MBR/VBR":"SKIPPED","UEFI ESP":"N/A","Kernel LKM":"OK","Initramfs":"N/A",'
    '"Preload/users":"OK","Packages":"SKIPPED","Windows boot":"N/A"},"module_notes":{"MBR/VBR":"no raw device",'
    '"UEFI ESP":"no EFI system partition found","Kernel LKM":"","Initramfs":"no initramfs found",'
    '"Preload/users":"","Packages":"no dpkg or pacman database","Windows boot":"not a Windows install"},'
    '"findings":[],"host_firmware":null}\n'
)

H1 = "a" * 64
H2 = "b" * 64


def threat_report():
    doc = json.loads(REAL_REPORT)
    doc["verdict"] = "THREATS"
    doc["case_metadata"]["target_first_mib_sha256_before"] = H1
    doc["case_metadata"]["target_first_mib_sha256_after"] = H1
    doc["findings_summary"]["total_threats"] = 3
    doc["findings_summary"]["kernel_lkm_threats"] = 1
    doc["findings"] = [
        {"engine": "Kernel LKM", "severity": "CRITICAL", "name": "Diamorphine LKM", "where": "/lib/modules/x/dia.ko",
         "rule": "LKM_DIAMORPHINE", "hash": H2, "detail": "Hooks sys_kill"},
        {"engine": "Preload/users", "severity": "MEDIUM", "name": "DKMS module", "where": "/etc/ld.so.preload",
         "rule": "PERSIST_LD_PRELOAD", "hash": "", "detail": ""},
        {"engine": "UEFI ESP", "severity": "LOW", "name": "Unsigned loader", "where": "/EFI/x.efi",
         "rule": "UEFI_UNSIGNED", "hash": "", "detail": ""},
    ]
    doc["host_firmware"] = {"scope": "machine running Bootle", "uefi_boot": True, "checks": [
        {"name": "Secure Boot on", "result": "fail", "detail": "SecureBoot=0"},
        {"name": "Revocation list (dbx)", "result": "pass", "detail": ""}]}
    return json.dumps(doc)


class ReportTests(unittest.TestCase):
    def test_real_report(self):
        r = core.parse_report(REAL_REPORT)
        self.assertEqual(r["verdict"], "INCOMPLETE")
        self.assertEqual(r["metadata"]["case_id"], "T1")
        self.assertEqual([m["status"] for m in r["modules"]], ["SKIPPED", "N/A", "OK", "N/A", "OK", "SKIPPED", "N/A"])
        self.assertEqual(r["modules"][0]["note"], "no raw device")
        self.assertIsNone(r["firmware"])
        self.assertEqual(r["findings"], [])

    def test_threat_report(self):
        r = core.parse_report(threat_report())
        self.assertEqual(r["verdict"], "THREATS")
        self.assertEqual(len(r["findings"]), 3)
        self.assertEqual(r["modules"][2], {"name": "Kernel LKM", "status": "OK", "threats": 1, "note": ""})
        self.assertEqual(r["firmware"]["checks"][0]["result"], "fail")

    def test_malformed_and_hostile(self):
        for bad in ("", "{", "[]", "null", "42", "\x00\xff", b"\xff\xfe{", "[" * 100000 + "]" * 100000):
            with self.assertRaises(core.BootleDataError):
                core.parse_report(bad)
        with self.assertRaises(core.BootleDataError):
            core.parse_report(" " * (core.MAX_JSON_BYTES + 1))

    def test_wrong_types_never_crash_or_pass(self):
        doc = {"verdict": ["CLEAN"], "case_metadata": "x", "findings_summary": [], "module_status": 5,
               "findings": [1, "x", {"severity": 7, "name": ["n"], "detail": {"a": 1}}], "host_firmware": "yes"}
        r = core.parse_report(json.dumps(doc))
        self.assertEqual(r["verdict"], "INCOMPLETE")
        self.assertEqual(r["findings"], [{"engine": "", "severity": "INFO", "name": "", "where": "", "rule": "",
                                          "hash": "", "detail": ""}])
        self.assertEqual(r["modules"][0]["status"], "NOT_RUN")
        self.assertIsNone(r["firmware"])

    def test_unknown_verdict_is_incomplete(self):
        for v in ("clean", "OK", "", None, 0):
            self.assertEqual(core.parse_report(json.dumps({"verdict": v}))["verdict"], "INCOMPLETE")

    def test_findings_capped(self):
        doc = {"verdict": "THREATS", "findings": [{"severity": "LOW"}] * (core.MAX_FINDINGS + 5)}
        self.assertEqual(len(core.parse_report(json.dumps(doc))["findings"]), core.MAX_FINDINGS)

    def test_system_fields(self):
        meta = {"target_os": "Windows 11 Pro", "target_os_version": "23H2", "target_os_build": "22631.4602",
                "host_system": "LENOVO 21CB", "host_cpu": "Intel i7 (8 threads)", "host_ram_mib": 15921,
                "host_bios_vendor": "LENOVO", "host_bios_version": "N3AET75W", "host_bios_date": "05/10/2024"}
        sy = core.parse_report(json.dumps({"verdict": "CLEAN", "case_metadata": meta}))["system"]
        self.assertEqual(sy, meta)
        self.assertEqual(core.system_rows({"system": sy}), [
            ("Target OS", "Windows 11 Pro 23H2, build 22631.4602", "text"),
            ("Host Hardware", "LENOVO 21CB / Intel i7 (8 threads) / 15921 MiB RAM", "text"),
            ("BIOS / Firmware", "LENOVO N3AET75W (05/10/2024)", "text")])
        old = core.parse_report(REAL_REPORT)["system"]
        self.assertEqual(old, dict({k: "" for k in core.SYSTEM_FIELDS}, host_ram_mib=0))
        self.assertEqual(core.system_rows({"system": old}), [])

    def test_load_report_file(self):
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "case_T1.json"), "w") as f:
                f.write(REAL_REPORT)
            self.assertEqual(core.load_report(d, "T1")["verdict"], "INCOMPLETE")
            with self.assertRaises(core.BootleDataError):
                core.load_report(d, "../T1")
            with self.assertRaises(core.BootleDataError):
                core.load_report(d, "MISSING")


class VerdictTests(unittest.TestCase):
    def test_every_verdict(self):
        self.assertEqual(core.verdict_display(None)[:2], ("ready", "READY TO SCAN"))
        for v, title in (("CLEAN", "CLEAN"), ("SUSPICIOUS", "SUSPICIOUS"), ("THREATS", "THREATS DETECTED"),
                         ("INCOMPLETE", "INCOMPLETE")):
            key, t, text, counts = core.verdict_display({"verdict": v, "findings": []})
            self.assertEqual((key, t), (v.lower(), title))
            self.assertTrue(text)
        self.assertEqual(core.verdict_display({"verdict": "BOGUS", "findings": []})[1], "INCOMPLETE")

    def test_incomplete_report_never_clean(self):
        r = core.incomplete_report("cancelled")
        key, title, text, _ = core.verdict_display(r)
        self.assertEqual(title, "INCOMPLETE")
        self.assertIn("cancelled", text)

    def test_counts(self):
        r = core.parse_report(threat_report())
        self.assertEqual(core.verdict_display(r)[3], "1 critical, 0 high, 1 medium, 1 low")

    def test_fingerprint(self):
        self.assertEqual(core.fingerprint_status(H1, H1)[0], "verified")
        self.assertEqual(core.fingerprint_status(H1, H1.upper())[0], "verified")
        self.assertEqual(core.fingerprint_status(H1, H2)[0], "mismatch")
        for b, a in (("", ""), (H1, ""), ("", H1), (None, None), ("x" * 64, "x" * 64), (H1[:63], H1[:63])):
            self.assertEqual(core.fingerprint_status(b, a)[0], "unavailable")


class FindingTests(unittest.TestCase):
    def setUp(self):
        self.f = core.parse_report(threat_report())["findings"]

    def test_filters(self):
        self.assertEqual(core.filter_counts(self.f), {"all": 3, "high": 1, "medium": 1, "low": 1})
        self.assertEqual([x["rule"] for x in core.filter_findings(self.f, "high")], ["LKM_DIAMORPHINE"])
        self.assertEqual([x["rule"] for x in core.filter_findings(self.f, "medium")], ["PERSIST_LD_PRELOAD"])
        self.assertEqual([x["rule"] for x in core.filter_findings(self.f, "low")], ["UEFI_UNSIGNED"])
        self.assertEqual(len(core.filter_findings(self.f, "all")), 3)

    def test_sorted_by_severity(self):
        self.assertEqual([x["severity"] for x in core.filter_findings(list(reversed(self.f)))],
                         ["CRITICAL", "MEDIUM", "LOW"])

    def test_search(self):
        self.assertEqual(len(core.filter_findings(self.f, "all", "dkms")), 1)
        self.assertEqual(len(core.filter_findings(self.f, "all", "  SYS_KILL  ")), 1)
        self.assertEqual(len(core.filter_findings(self.f, "all", "efi unsigned")), 1)
        self.assertEqual(len(core.filter_findings(self.f, "all", H2[:10])), 1)
        self.assertEqual(core.filter_findings(self.f, "medium", "diamorphine"), [])
        self.assertEqual(core.filter_findings(self.f, "all", "nothing-matches"), [])

    def test_next_step_every_severity(self):
        steps = {}
        for sev in core.SEVERITIES:
            for eng in core.ENGINES + ("",):
                s = core.next_step({"severity": sev, "engine": eng, "rule": ""})
                self.assertTrue(s)
                steps[(sev, eng)] = s
        self.assertIn("reinstall", steps[("CRITICAL", "MBR/VBR")])
        self.assertIn("Secure Boot", steps[("HIGH", "UEFI ESP")])
        self.assertIn("rootkit", steps[("CRITICAL", "Kernel LKM")])
        self.assertIn("Windows", steps[("HIGH", "Windows boot")])
        self.assertIn("installed it on purpose", steps[("MEDIUM", "Kernel LKM")])
        self.assertNotEqual(steps[("LOW", "")], steps[("MEDIUM", "")])
        self.assertIn("no action", steps[("INFO", "")])
        self.assertIn("firmware", core.next_step({"severity": "HIGH", "engine": "?", "rule": "UEFI_X"}))

    def test_explain(self):
        t = core.explain_finding(self.f[0])
        self.assertIn("Diamorphine LKM", t)
        self.assertIn("kernel modules", t)
        self.assertIn("Hooks sys_kill", t)
        self.assertTrue(core.explain_finding({}))


class DriveTests(unittest.TestCase):
    CONTRACT = ('{"drives":[{"dev":"/dev/nvme0n1p2","name":"nvme0n1p2","fs_type":"ext4","size":"465.0 GB",'
                '"size_bytes":499289948160,"label":"fedora","uuid":"u","is_target":true,"is_boot_media":false,'
                '"is_removable":false,"is_encrypted":false,"kind":"Linux system"}]}')

    def test_contract(self):
        d = core.parse_drives(self.CONTRACT)
        self.assertEqual(len(d), 1)
        self.assertEqual(d[0]["dev"], "/dev/nvme0n1p2")
        self.assertEqual(d[0]["size_bytes"], 499289948160)
        self.assertTrue(d[0]["is_target"])
        self.assertEqual(d[0]["encryption"], "")
        self.assertEqual(core.recommended_drive(d), 0)

    def test_encrypted_and_boot_media(self):
        doc = {"drives": [
            {"dev": "/dev/sdb1", "is_target": True, "is_boot_media": True},
            {"dev": "/dev/sda3", "fs_type": "crypto_LUKS", "is_target": False},
            {"dev": "/dev/sda4", "fs_type": "BitLocker", "kind": "Encrypted (BitLocker)"},
            {"dev": "/dev/sda5", "is_encrypted": True}]}
        d = core.parse_drives(json.dumps(doc))
        self.assertEqual([x["encryption"] for x in d], ["", "luks", "bitlk", "luks"])
        self.assertEqual(d[1]["kind"], "Encrypted (LUKS)")
        self.assertIsNone(core.recommended_drive(d))

    def test_hostile_rows_dropped(self):
        doc = {"drives": [{"dev": "/dev/sda1; rm -rf /"}, {"dev": "/etc/passwd"}, {"dev": "-t"},
                          {"dev": "/dev/../etc/shadow"}, {"dev": ["x"]}, "row", {"dev": "/dev/mapper/ok-1",
                          "is_target": "true", "size_bytes": -5, "label": 9}]}
        d = core.parse_drives(json.dumps(doc))
        self.assertEqual([x["dev"] for x in d], ["/dev/mapper/ok-1"])
        self.assertFalse(d[0]["is_target"])
        self.assertEqual((d[0]["size_bytes"], d[0]["label"]), (0, ""))

    def test_bad_output(self):
        for bad in ("bootle: unrecognized option '--list-drives'", "{}", '{"drives":{}}', "[]", ""):
            with self.assertRaises(core.BootleDataError):
                core.parse_drives(bad)


class ProgressTests(unittest.TestCase):
    def test_real_line(self):
        line = "[2026-12-02 00:36:45] [INFO ] [3/7] Running Kernel LKM engine\n"
        self.assertEqual(core.parse_progress(line), (3, 7, "Kernel LKM"))
        self.assertEqual(core.progress_text(3, 7, "Kernel LKM"), "[3/7] Checking kernel modules...")
        self.assertEqual(core.parse_progress("[5/7] Running Preload/users engine"), (5, 7, "Preload/users"))
        self.assertEqual(core.progress_text(1, 9, "New"), "[1/9] Running New...")

    def test_non_progress(self):
        for line in ("Loaded 15 signed rules", "[8/7] Running X engine", "[1/0] Running X engine",
                     "[1/7] Running  engine", "UEFI ESP engine failed", ""):
            self.assertIsNone(core.parse_progress(line))


class CaseIdTests(unittest.TestCase):
    def test_safe(self):
        for ok in ("T1", "CASE-20261202_1", "a" * 50):
            self.assertTrue(core.is_safe_case_id(ok))
        for bad in ("", "a" * 51, "../x", "a/b", "a b", "x;y", "é", "a\n", None, 5):
            self.assertFalse(core.is_safe_case_id(bad))

    def test_make(self):
        cid = core.make_case_id(0, "beef")
        self.assertTrue(core.is_safe_case_id(cid))
        self.assertTrue(cid.startswith("GUI-") and cid.endswith("-beef"))
        self.assertTrue(core.is_safe_case_id(core.make_case_id()))


class ScreensaverTests(unittest.TestCase):
    def test_idle_seconds(self):
        self.assertEqual(core.screensaver_idle_seconds({}), 300)
        self.assertEqual(core.screensaver_idle_seconds({"BOOTLE_SCREENSAVER_IDLE": "0"}), 0)
        self.assertEqual(core.screensaver_idle_seconds({"BOOTLE_SCREENSAVER_IDLE": "60"}), 60)
        for bad in ("", "abc", "-5", "1.5", "999999"):
            self.assertEqual(core.screensaver_idle_seconds({"BOOTLE_SCREENSAVER_IDLE": bad}), 300, bad)

    def test_terminal_wraps_screensaver(self):
        which = {"xfce4-terminal": "/usr/bin/xfce4-terminal", "bootle-screensaver": "/usr/local/bin/bootle-screensaver"}.get
        self.assertEqual(core.build_screensaver_args(None, which),
                         ["/usr/bin/xfce4-terminal", "--fullscreen", "--hide-menubar", "--hide-borders",
                          "--hide-scrollbar", "--title=Bootle Screensaver", "-e", "/usr/local/bin/bootle-screensaver"])
        self.assertEqual(core.build_screensaver_args(None, {"xterm": "/x", "bootle-screensaver": "/s"}.get),
                         ["/x", "-fullscreen", "-e", "/s"])
        self.assertEqual(core.build_screensaver_args(None, {"x-terminal-emulator": "/t", "bootle-screensaver": "/s"}.get),
                         ["/t", "-e", "/s"])

    def test_prefers_given_binary(self):
        with tempfile.TemporaryDirectory() as d:
            ss = os.path.join(d, "a b", "bootle-screensaver")
            os.makedirs(os.path.dirname(ss))
            with open(ss, "w") as f:
                f.write("#!/bin/sh\n")
            os.chmod(ss, 0o755)
            args = core.build_screensaver_args(ss, {"xfce4-terminal": "/t"}.get)
            self.assertEqual(args[-1], "'%s'" % ss)
            # A given path that is not executable falls back to PATH.
            self.assertEqual(core.build_screensaver_args(d + "/missing", {"xterm": "/x", "bootle-screensaver": "/s"}.get)[-1], "/s")

    def test_missing(self):
        self.assertIsNone(core.build_screensaver_args(None, {"xterm": "/x"}.get))
        self.assertIsNone(core.build_screensaver_args(None, {"bootle-screensaver": "/s"}.get))


class ArgTests(unittest.TestCase):
    def test_list_drives(self):
        self.assertEqual(core.build_list_drives_args("/b"), ["/b", "--list-drives"])
        self.assertEqual(core.build_list_drives_args("/b", True), ["/b", "--list-drives", "-m"])

    def test_scan_target(self):
        self.assertEqual(core.build_scan_args("/b", "/r", "C1", target="/dev/sda2"),
                         ["/b", "-c", "-t", "/dev/sda2", "-p", "/r", "--case-id", "C1"])
        self.assertEqual(core.build_scan_args("/b", "/r", "C1", target="/dev/sda2", quarantine=True,
                                              expert_firmware=True, mock=True)[-3:], ["-q", "-x", "-m"])

    def test_scan_dir(self):
        args = core.build_scan_args("/b", "/r", "C1", scan_dir="/mnt/x")
        self.assertEqual(args[1:4], ["-c", "-s", "/mnt/x"])
        self.assertNotIn("-t", args)

    def test_scan_rejects(self):
        with self.assertRaises(ValueError):
            core.build_scan_args("/b", "/r", "../C1", target="/dev/sda")
        with self.assertRaises(ValueError):
            core.build_scan_args("/b", "/r", "C1", target="-x")
        with self.assertRaises(ValueError):
            core.build_scan_args("/b", "/r", "C1")
        with self.assertRaises(ValueError):
            core.build_scan_args("/b", "/r", "C1", target="/dev/a", scan_dir="/x")

    def test_tui(self):
        which = {"xfce4-terminal": "/usr/bin/xfce4-terminal"}.get
        self.assertEqual(core.build_tui_args("/usr/local/bin/bootle", True, which),
                         ["/usr/bin/xfce4-terminal", "--maximize", "-e", "/usr/local/bin/bootle -m"])
        self.assertEqual(core.build_tui_args("/b", False, {"xterm": "/x"}.get), ["/x", "-maximized", "-e", "/b"])
        self.assertEqual(core.build_tui_args("/b", True, {"x-terminal-emulator": "/t"}.get), ["/t", "-e", "/b", "-m"])
        self.assertIsNone(core.build_tui_args("/b", False, lambda _: None))
        self.assertEqual(core.build_terminal_args(None, which), ["/usr/bin/xfce4-terminal", "--maximize"])
        self.assertEqual(core.build_tui_args("/a b/bootle", False, which)[-1], "'/a b/bootle'")
        self.assertEqual(core.build_tui_args("/usr/local/bin/bootle", True, which, expert=True),
                         ["/usr/bin/xfce4-terminal", "--maximize", "-e", "/usr/local/bin/bootle -m --expert"])

    def test_power_guarded_in_mock(self):
        self.assertIsNone(core.power_args("poweroff", mock=True))
        self.assertIsNone(core.power_args("reboot", mock=True))
        self.assertIsNone(core.power_args("halt"))
        self.assertEqual(core.power_args("reboot"), ["systemctl", "reboot"])

    def test_unlock(self):
        setro, crypt, mapped = core.build_unlock_commands({"dev": "/dev/sda3", "fs_type": "crypto_LUKS"})
        self.assertEqual(setro, ["blockdev", "--setro", "/dev/sda3"])
        self.assertEqual(crypt, ["cryptsetup", "open", "--readonly", "--key-file=-", "/dev/sda3", "bootle_sda3"])
        self.assertEqual(mapped, "/dev/mapper/bootle_sda3")
        _, crypt, _ = core.build_unlock_commands({"dev": "/dev/nvme0n1p3", "kind": "Encrypted (BitLocker)"})
        self.assertEqual(crypt[3:5], ["--type", "bitlk"])
        self.assertEqual(core.passphrase_stdin("pässword"), "pässword".encode())
        with self.assertRaises(ValueError):
            core.build_unlock_commands({"dev": "/dev/sda1"})
        with self.assertRaises(ValueError):
            core.build_unlock_commands({"dev": "/dev/sda1;x", "is_encrypted": True})

    def test_passphrase_never_on_argv(self):
        secret = "hunter2-secret"
        setro, crypt, _ = core.build_unlock_commands({"dev": "/dev/sda3", "is_encrypted": True})
        self.assertNotIn(secret, " ".join(setro + crypt))
        self.assertFalse(core.passphrase_stdin(secret).endswith(b"\n"))

    def test_version_and_cwd(self):
        self.assertEqual(core.parse_version(" Version: 1.12.4-beta (Git: x)"), "1.12.4-beta")
        self.assertEqual(core.parse_version("nope"), "")
        repo = os.path.dirname(HERE)
        self.assertEqual(core.bootle_cwd(os.path.join(repo, "bin", "bootle")), repo)
        self.assertIsNone(core.bootle_cwd("/nonexistent/bin/bootle"))


class ExportTests(unittest.TestCase):
    def make_case(self, d, cid="C1"):
        for suffix in (".json", ".md"):
            p = os.path.join(d, "case_%s%s" % (cid, suffix))
            with open(p, "w") as f:
                f.write(REAL_REPORT)
            with open(p + ".sha256", "w") as f:
                f.write("%s  %s\n" % (core.sha256_file(p), os.path.basename(p)))

    def test_export_and_no_overwrite(self):
        with tempfile.TemporaryDirectory() as src, tempfile.TemporaryDirectory() as dst:
            self.make_case(src)
            res = dict(core.export_report(src, "C1", dst))
            self.assertEqual(res["case_C1.json"], "saved")
            self.assertEqual(res["case_C1.md.sha256"], "saved")
            self.assertEqual(res["case_C1.json.sig"], "not signed (no report key)")
            self.assertNotIn("bootle_report_key.pub", res)
            self.assertEqual(dict(core.export_report(src, "C1", dst))["case_C1.json"], "already there")
            with open(os.path.join(dst, "case_C1.md"), "w") as f:
                f.write("tampered")
            res = dict(core.export_report(src, "C1", dst))
            self.assertIn("NOT copied", res["case_C1.md"])
            with open(os.path.join(dst, "case_C1.md")) as f:
                self.assertEqual(f.read(), "tampered")

    def test_seal_mismatch_flagged(self):
        with tempfile.TemporaryDirectory() as src, tempfile.TemporaryDirectory() as dst:
            self.make_case(src)
            with open(os.path.join(src, "case_C1.json"), "a") as f:
                f.write(" ")
            self.assertIn("seal does NOT match", dict(core.export_report(src, "C1", dst))["case_C1.json"])
            self.assertTrue(core.verify_seal(os.path.join(dst, "case_C1.md")))

    def test_export_includes_inspect_and_blocks_key_mismatch(self):
        with tempfile.TemporaryDirectory() as src, tempfile.TemporaryDirectory() as dst:
            self.make_case(src)
            ip = os.path.join(src, "case_C1_inspect.json")
            with open(ip, "w") as f:
                f.write('{"path":"/tmp/x","format":"ELF64"}')
            with open(ip + ".sha256", "w") as f:
                f.write("%s  %s\n" % (core.sha256_file(ip), os.path.basename(ip)))
            for s in (".json.sig", ".md.sig", "_inspect.json.sig"):
                with open(os.path.join(src, "case_C1" + s), "wb") as f:
                    f.write(b"\x11" * 64)
            with open(os.path.join(src, "bootle_report_key.pub"), "w") as f:
                f.write("KEY-A\n")

            res = dict(core.export_report(src, "C1", dst))
            self.assertEqual(res["case_C1_inspect.json"], "saved")
            self.assertEqual(res["case_C1_inspect.json.sha256"], "saved")
            self.assertEqual(res["case_C1_inspect.json.sig"], "saved")
            self.assertTrue(os.path.isfile(os.path.join(dst, "case_C1_inspect.json")))

        with tempfile.TemporaryDirectory() as src, tempfile.TemporaryDirectory() as dst:
            self.make_case(src)
            for s in (".json.sig", ".md.sig"):
                with open(os.path.join(src, "case_C1" + s), "wb") as f:
                    f.write(b"\x22" * 64)
            with open(os.path.join(src, "bootle_report_key.pub"), "w") as f:
                f.write("KEY-EPHEMERAL\n")
            with open(os.path.join(dst, "bootle_report_key.pub"), "w") as f:
                f.write("KEY-USB\n")
            res = dict(core.export_report(src, "C1", dst))
            self.assertEqual(res["case_C1.json"], "saved")
            self.assertIn("different report key", res["case_C1.json.sig"])
            self.assertIn("different report key", res["case_C1.md.sig"])
            self.assertFalse(os.path.exists(os.path.join(dst, "case_C1.json.sig")))

    def test_html_report_exported_and_sealed_but_optional(self):
        with tempfile.TemporaryDirectory() as src, tempfile.TemporaryDirectory() as dst:
            self.make_case(src)  # a case from before the HTML report: no .html names, no "missing" noise
            self.assertFalse(any(n.endswith(".html") for n, _ in core.report_files(src, "C1")))
            self.assertNotIn("case_C1.html", dict(core.export_report(src, "C1", dst)))
        with tempfile.TemporaryDirectory() as src, tempfile.TemporaryDirectory() as dst:
            self.make_case(src)
            p = os.path.join(src, "case_C1.html")
            with open(p, "w") as f:
                f.write("<!doctype html><title>x</title>")
            with open(p + ".sha256", "w") as f:
                f.write("%s  case_C1.html\n" % core.sha256_file(p))
            res = dict(core.export_report(src, "C1", dst))
            self.assertEqual(res["case_C1.html"], "saved")
            self.assertEqual(res["case_C1.html.sha256"], "saved")
            self.assertEqual(res["case_C1.html.sig"], "not signed (no report key)")
            self.assertTrue(core.verify_seal(os.path.join(dst, "case_C1.html")))
            with open(p, "a") as f:
                f.write(" ")
            with tempfile.TemporaryDirectory() as dst2:
                self.assertIn("seal does NOT match", dict(core.export_report(src, "C1", dst2))["case_C1.html"])

    def test_default_dir(self):
        self.assertEqual(core.default_export_dir("/r"), "/r")
        with tempfile.TemporaryDirectory() as d:
            self.assertEqual(core.default_export_dir(None, d), d)
        self.assertIsNone(core.default_export_dir(None, "/nonexistent/cases"))
        with self.assertRaises(ValueError):
            core.report_files("/tmp", "../x")


class DismissSplashTests(unittest.TestCase):
    def files(self, d, pid_text):
        ready, pid = os.path.join(d, "ready"), os.path.join(d, "pid")
        with open(pid, "w") as f:
            f.write(pid_text)
        return ready, pid

    def test_signals_only_a_live_splash(self):
        with tempfile.TemporaryDirectory() as d:
            splash = subprocess.Popen(["bash", "-c", "exec -a bootle-splash sleep 30"])
            other = subprocess.Popen(["sleep", "30"])
            try:
                time.sleep(0.2)  # let exec -a take effect
                ready, pid = self.files(d, "%d\n" % other.pid)
                self.assertFalse(core.dismiss_splash(ready, pid))
                self.assertTrue(os.path.exists(ready))
                self.assertIsNone(other.poll())  # a reused pid is never signalled
                ready, pid = self.files(d, "%d\n" % splash.pid)
                core.dismiss_splash(ready, pid)
                self.assertEqual(splash.wait(5), -signal.SIGUSR1)
            finally:
                for p in (splash, other):
                    p.kill()
                    p.wait()

    def test_bad_pid_files_ignored(self):
        with tempfile.TemporaryDirectory() as d:
            for text in ("", "1", "0", "-5", "junk", "99999999999"):
                ready, pid = self.files(d, text)
                core.dismiss_splash(ready, pid)
                self.assertTrue(os.path.exists(ready))
            core.dismiss_splash(os.path.join(d, "no", "ready"), os.path.join(d, "missing"))


class StorageTests(unittest.TestCase):
    # Shape of persistence_write_status_json() in src/persistence_mgr.c.
    UNLOCKED = ('{"state":"unlocked","dev":"/dev/sdb3","encrypted":true,"mount_point":"/persistence",'
                '"cases_dir":"/persistence/cases","can_create":false}\n')

    def test_parse(self):
        st = core.parse_storage_status(self.UNLOCKED)
        self.assertEqual(st, {"state": "unlocked", "dev": "/dev/sdb3", "encrypted": True,
                              "mount_point": "/persistence", "cases_dir": "/persistence/cases", "can_create": False})
        self.assertEqual(core.storage_display(st), ("unlocked", "USB Storage",
                                                    "Saves to USB storage (/persistence/cases)"))
        ram = core.parse_storage_status('{"state":"unavailable","dev":"","encrypted":false,"mount_point":"",'
                                        '"cases_dir":"/tmp/bootle/cases","can_create":true}')
        self.assertTrue(ram["can_create"])
        self.assertEqual(core.storage_display(ram)[:2], ("unavailable", "RAM Only"))
        self.assertEqual(core.storage_display(None)[0], "unavailable")
        self.assertEqual(core.storage_display(core.unknown_storage())[0], "unavailable")

    def test_hostile_rejected(self):
        for bad in ("", "[]", "nope", '{"state":"open"}', '{"state":"unlocked","dev":"/dev/sda;rm"}',
                    '{"state":"unlocked","mount_point":"relative"}', '{"state":"unlocked","cases_dir":"/a/../etc"}'):
            with self.assertRaises(core.BootleDataError, msg=bad):
                core.parse_storage_status(bad)
        st = core.parse_storage_status('{"state":"locked","encrypted":"yes","can_create":1}')
        self.assertFalse(st["encrypted"] or st["can_create"])

    def test_auto_unlock_only_plain(self):
        self.assertTrue(core.should_auto_unlock({"state": "locked", "encrypted": False}))
        self.assertFalse(core.should_auto_unlock({"state": "locked", "encrypted": True}))
        self.assertFalse(core.should_auto_unlock({"state": "unlocked", "encrypted": False}))
        self.assertFalse(core.should_auto_unlock(None))

    def test_fetch_storage_status(self):
        with tempfile.TemporaryDirectory() as d:
            fake = os.path.join(d, "bootle")
            with open(fake, "w") as f:
                f.write("#!/bin/sh\n[ \"$1\" = --storage-status ] || exit 2\nprintf '%s' '" + self.UNLOCKED + "'\n")
            os.chmod(fake, 0o755)
            self.assertEqual(core.fetch_storage_status(fake)["state"], "unlocked")
            self.assertIsNone(core.fetch_storage_status(fake, action="unlock"))  # nonzero exit
            self.assertIsNone(core.fetch_storage_status(os.path.join(d, "missing")))  # cannot start
            with open(fake, "w") as f:
                f.write("#!/bin/sh\necho garbage\n")
            self.assertIsNone(core.fetch_storage_status(fake))  # not a storage status

    def test_args(self):
        self.assertEqual(core.build_storage_args("/b", "status"), ["/b", "--storage-status"])
        self.assertEqual(core.build_storage_args("/b", "unlock"), ["/b", "--storage-unlock"])
        self.assertEqual(core.build_storage_args("/b", "lock"), ["/b", "--storage-lock"])
        with self.assertRaises(ValueError):
            core.build_storage_args("/b", "format")
        args = core.build_create_storage_args({"xfce4-terminal": "/t"}.get)
        self.assertEqual(args[:3], ["/t", "--maximize", "-e"])
        self.assertIn("/usr/local/sbin/bootle-storage create", args[-1])
        self.assertIsNone(core.build_create_storage_args(lambda _: None))

    def test_passphrase_stdin_only(self):
        secret = "correct horse"
        self.assertNotIn(secret, core.build_storage_args("/b", "unlock"))
        self.assertEqual(core.storage_passphrase_stdin(secret), secret.encode())
        for bad in ("", "a\nb", "a\rb", "a\0b", "x" * 513):
            with self.assertRaises(ValueError):
                core.storage_passphrase_stdin(bad)


def inspect_doc(data=b"MZ\x90\x00This program\x00\x01hello world", **over):
    import base64
    doc = {"path": "/EFI/BOOT/bootx64.efi", "format": "PE32+ x86-64", "file_size": 1048576, "hashed_len": 1048576,
           "sha256": H1.upper(), "md5": "c" * 32, "regions_total": 2,
           "regions": [{"name": ".text", "offset": 1024, "size": 4096, "exec": True, "entropy": 6.1},
                       {"name": ".packed", "offset": 5120, "size": 8192, "exec": False, "entropy": 7.9}],
           "block_size": 4096, "block_entropy": [5.5, 7.95], "sample_len": len(data),
           "data_b64": base64.b64encode(data).decode()}
    doc.update(over)
    return json.dumps(doc)


class InspectTests(unittest.TestCase):
    def test_parse(self):
        ins = core.parse_inspect(inspect_doc())
        self.assertEqual(ins["format"], "PE32+ x86-64")
        self.assertEqual(ins["sha256"], H1)
        self.assertEqual(ins["md5"], "c" * 32)
        self.assertEqual(ins["data"][:2], b"MZ")
        self.assertEqual(ins["sample_len"], len(ins["data"]))
        self.assertEqual([r["name"] for r in ins["regions"]], [".text", ".packed"])
        self.assertTrue(ins["regions"][0]["exec"])
        self.assertEqual(ins["block_entropy"], [5.5, 7.95])

    def test_hostile(self):
        for bad in ("[]", inspect_doc(data_b64="!!!notbase64"), inspect_doc(data_b64=7),
                    inspect_doc(data_b64="A" * (core.INSPECT_MAX_B64 + 4))):
            with self.assertRaises(core.BootleDataError):
                core.parse_inspect(bad)
        ins = core.parse_inspect(inspect_doc(sha256="zz", md5=None, block_entropy=[99, -3, True, "x"],
                                             regions=[{"name": "a", "entropy": 1e308,
                                                       "exec": "yes"}, "junk"] + [{}] * 100))
        self.assertEqual(ins["sha256"], "")
        self.assertEqual(ins["md5"], "")
        self.assertEqual(ins["block_entropy"], [8.0, 0.0, 0.0, 0.0])
        self.assertEqual(len(ins["regions"]), core.INSPECT_MAX_REGIONS - 1)
        self.assertEqual(ins["regions"][0]["entropy"], 8.0)
        self.assertFalse(ins["regions"][0]["exec"])
        # The largest sample allowed still decodes, capped at 256 KiB.
        big = core.parse_inspect(inspect_doc(data=b"\xff" * core.INSPECT_MAX_BYTES))
        self.assertEqual(big["sample_len"], 256 * 1024)

    def test_load_rejects_traversal(self):
        with tempfile.TemporaryDirectory() as d:
            name = "case_C1_inspect.json"
            with open(os.path.join(d, name), "w") as f:
                f.write(inspect_doc())
            self.assertEqual(core.load_inspect(d, name)["data"][:2], b"MZ")
            for bad in ("../case_C1_inspect.json", "/etc/passwd", "case_C1.json", "case_../x_inspect.json", "", None):
                with self.assertRaises(core.BootleDataError, msg=bad):
                    core.load_inspect(d, bad)

    def test_report_fields(self):
        doc = json.loads(threat_report())
        doc["inspect_file"] = "../../etc/shadow"
        self.assertEqual(core.parse_report(json.dumps(doc))["inspect_file"], "")
        doc["inspect_file"] = "case_T1_inspect.json"
        self.assertEqual(core.parse_report(json.dumps(doc))["inspect_file"], "case_T1_inspect.json")
        self.assertEqual(core.parse_report(REAL_REPORT)["inspect_file"], "")

    def test_matches_finding(self):
        ins = core.parse_inspect(inspect_doc())
        self.assertTrue(core.inspect_matches({"hash": H1.upper(), "where": "/x"}, ins))
        self.assertTrue(core.inspect_matches({"hash": "", "where": "/EFI/BOOT/bootx64.efi"}, ins))
        self.assertTrue(core.inspect_matches({"hash": "", "where": "/BOOT/bootx64.efi"}, ins))
        self.assertFalse(core.inspect_matches({"hash": H2, "where": "/EFI/x.efi"}, ins))
        self.assertFalse(core.inspect_matches({"hash": "", "where": ""}, ins))
        self.assertFalse(core.inspect_matches(None, ins))
        self.assertFalse(core.inspect_matches({"hash": H1}, None))

    def test_args(self):
        self.assertEqual(core.build_inspect_file_args("/b", "/tmp/x.efi"), ["/b", "--inspect-file", "/tmp/x.efi"])
        for bad in ("", "a\0b", None):
            with self.assertRaises(ValueError):
                core.build_inspect_file_args("/b", bad)

    def test_hex_matches_inspect_c(self):
        lines = core.format_hex_lines(b"MZ\x90\x00" + bytes(range(0x41, 0x4d)) + b"tail")
        self.assertEqual(lines[0], "00000000  4d 5a 90 00 41 42 43 44  45 46 47 48 49 4a 4b 4c  |MZ..ABCDEFGHIJKL|")
        self.assertEqual(lines[1], "00000010  74 61 69 6c" + " " * 38 + " |tail|")
        self.assertEqual(lines[0].index("|"), lines[1].index("|"))
        self.assertEqual(core.format_hex_lines(b""), [])
        self.assertEqual(len(core.format_hex_lines(b"\0" * 100, max_bytes=32)), 2)

    def test_strings(self):
        rows = core.extract_strings(b"\x00\x01abc\x00This program\x00\x02KERNEL32.dll\xffhi")
        self.assertEqual(rows, [(6, "This program"), (20, "KERNEL32.dll")])
        self.assertEqual(core.extract_strings(b"abc", min_len=3), [(0, "abc")])
        self.assertEqual(len(core.extract_strings(b"abcd\0" * 50, max_strings=10)), 10)
        self.assertEqual(core.filter_strings(rows, "kernel"), [(20, "KERNEL32.dll")])
        self.assertEqual(core.filter_strings(rows, "  "), rows)

    def test_entropy_level(self):
        self.assertEqual([core.entropy_level(b) for b in (0, 3.9, 4.0, 6.5, 7.2, 7.21, 99, float("nan"))],
                         ["low", "low", "mid", "high", "high", "packed", "packed", "low"])
        self.assertEqual(core.human_size(512), "512 bytes")
        self.assertEqual(core.human_size(1048576), "1.0 MiB")


class StubInsn:
    def __init__(self, address, raw):
        self.address, self.bytes, self.mnemonic, self.op_str = address, raw, "db", "0x%02x" % raw[0]


class StubCapstone:
    """Enough of the capstone module for disassemble_sample: one 'db' per byte, at most 3 instructions."""
    CS_ARCH_X86, CS_ARCH_ARM64, CS_ARCH_ARM = 3, 1, 0
    CS_MODE_16, CS_MODE_32, CS_MODE_64, CS_MODE_ARM = 2, 4, 8, 0
    made = []

    class Cs:
        def __init__(self, arch, mode):
            StubCapstone.made.append((arch, mode))

        def disasm(self, code, addr):
            for i in range(min(3, len(code))):
                yield StubInsn(addr + i, code[i:i + 1])


class ForensicHexTests(unittest.TestCase):
    def test_parse_new_fields(self):
        ins = core.parse_inspect(inspect_doc(sample_offset=262144, arch="x86_64", entry_offset=1040,
                                             signer="CN=Microsoft Windows", imports_total=300,
                                             imports=["KERNEL32.dll!ExitProcess", 7, None, "x" * 500] * 100))
        self.assertEqual((ins["sample_offset"], ins["arch"], ins["entry_offset"]), (262144, "x86_64", 1040))
        self.assertEqual((ins["signer"], ins["imports_total"]), ("CN=Microsoft Windows", 300))
        self.assertEqual(len(ins["imports"]), 128)
        self.assertEqual(ins["imports"][0], "KERNEL32.dll!ExitProcess")
        self.assertEqual(len(ins["imports"][1]), 128)

    def test_parse_old_and_hostile_fields(self):
        old = core.parse_inspect(inspect_doc())
        self.assertEqual((old["sample_offset"], old["arch"], old["entry_offset"], old["signer"],
                          old["imports_total"], old["imports"]), (0, "", -1, "", 0, []))
        bad = core.parse_inspect(inspect_doc(sample_offset=-5, arch="sparc", entry_offset=True, signer="S" * 400,
                                             imports_total="9", imports={"a": 1}))
        self.assertEqual((bad["sample_offset"], bad["arch"], bad["entry_offset"], len(bad["signer"]),
                          bad["imports_total"], bad["imports"]), (0, "", -1, 128, 0, []))
        self.assertEqual(core.parse_inspect(inspect_doc(entry_offset=-99))["entry_offset"], -1)
        self.assertEqual(core.parse_inspect(inspect_doc(entry_offset="0x10"))["entry_offset"], -1)
        self.assertEqual(core.parse_inspect(inspect_doc(sample_offset=1 << 70))["sample_offset"], core.MAX_FILE_OFFSET)

    def test_args_offset(self):
        self.assertEqual(core.build_inspect_file_args("/b", "/tmp/x.efi", 0), ["/b", "--inspect-file", "/tmp/x.efi"])
        self.assertEqual(core.build_inspect_file_args("/b", "/tmp/x.efi", 262144),
                         ["/b", "--inspect-file", "/tmp/x.efi", "--inspect-offset", "262144"])
        for bad in (-1, True, "512", 1.5, 1 << 64):
            with self.assertRaises(ValueError):
                core.build_inspect_file_args("/b", "/tmp/x.efi", bad)

    def test_hex_absolute_offsets(self):
        lines = core.format_hex_lines(b"MZ" * 20, base_offset=0x40000)
        self.assertTrue(lines[0].startswith("00040000  4d 5a"))
        self.assertTrue(lines[2].startswith("00040020  "))
        wide = core.format_hex_lines(b"\x55\xaa", base_offset=0x100000000)
        self.assertTrue(wide[0].startswith("100000000  55 aa"))
        self.assertEqual(core.hex_addr_width(0x100000000, 2), 9)
        self.assertEqual(core.hex_addr_width(0, 0), 8)
        self.assertEqual(core.extract_strings(b"\0This program", base_offset=0x1000), [(0x1001, "This program")])

    def test_parse_offset(self):
        for text, want in (("512", 512), (" 0x7C00 ", 0x7c00), ("7c00h", 0x7c00), ("0", 0), ("010", 10)):
            self.assertEqual(core.parse_offset(text), want)
        for bad in ("", "  ", "-1", "0x", "0b101", "1_000", "12.5", "zz", None, 7, "0x" + "f" * 21, "0x8" + "0" * 15):
            with self.assertRaises(ValueError):
                core.parse_offset(bad)

    def test_parse_hex_pattern(self):
        for text in ("55 aa", "55aa", "0x55 0xaa", "55,aa", "55:AA", "  55   aa "):
            self.assertEqual(core.parse_hex_pattern(text), b"\x55\xaa")
        self.assertEqual(core.parse_hex_pattern("4d5a9000"), b"MZ\x90\x00")
        self.assertEqual(len(core.parse_hex_pattern("ab" * 64)), 64)
        for bad in ("", " , ", "5", "55 a", "zz", "0x", "ab" * 65, None):
            with self.assertRaises(ValueError):
                core.parse_hex_pattern(bad)

    def test_find_bytes(self):
        data = b"MZ\x90\x00\x55\xaa\x55\xaa This Program this PROGRAM"
        self.assertEqual(core.find_bytes(data, "55 aa"), ([(4, 2), (6, 2)], False))
        self.assertEqual(core.find_bytes(data, "aa55", base_offset=0x200), ([(0x205, 2)], False))
        self.assertEqual(core.find_bytes(data, "program", hex_mode=False), ([(14, 7), (27, 7)], False))
        self.assertEqual(core.find_bytes(b"aaaa", "aa", hex_mode=False), ([(0, 2), (1, 2), (2, 2)], False))
        self.assertEqual(core.find_bytes(b"\0" * 100, "00", max_matches=10), ([(i, 1) for i in range(10)], True))
        self.assertEqual(core.find_bytes(b"\0" * 10, "00", max_matches=10)[1], False)
        self.assertEqual(core.find_bytes(b"", "55"), ([], False))
        for q, hexm in (("", False), ("x" * 65, False), ("zz", True), (None, False)):
            with self.assertRaises(ValueError):
                core.find_bytes(data, q, hex_mode=hexm)

    def test_section_and_decode(self):
        regions = core.parse_inspect(inspect_doc())["regions"]
        self.assertEqual(core.section_for_offset(regions, 1024), ".text")
        self.assertEqual(core.section_for_offset(regions, 5119), ".text")
        self.assertEqual(core.section_for_offset(regions, 5120), ".packed")
        self.assertEqual(core.section_for_offset(regions, 0), "")
        data = bytes(range(0xf0, 0x100)) + b"MZ"
        d = core.decode_at_offset(data, 0, base_offset=1024, regions=regions)
        self.assertEqual((d["offset"], d["section"], d["uint8"], d["int8"]), (1024, ".text", "240 (0xf0)", "-16"))
        self.assertEqual(d["uint16_le"], "61936 (0xf1f0)")
        self.assertEqual(d["uint64_le"], "%d (0x%016x)" % (0xf7f6f5f4f3f2f1f0, 0xf7f6f5f4f3f2f1f0))
        tail = core.decode_at_offset(data, len(data) - 2)
        self.assertEqual((tail["uint8"], tail["uint16_le"], tail["uint32_le"], tail["uint64_le"], tail["ascii"]),
                         ("77 (0x4d)", "23117 (0x5a4d)", "-", "-", "M"))
        last = core.decode_at_offset(data, len(data) - 1)
        self.assertEqual((last["uint16_le"], last["ascii"]), ("-", "Z"))
        self.assertEqual(core.decode_at_offset(b"\x01", 0)["ascii"], ".")
        past = core.decode_at_offset(data, 99)
        self.assertEqual((past["uint8"], past["int8"], past["ascii"]), ("-", "-", "."))

    def test_cursor_mapping(self):
        data = bytes(range(0x41, 0x41 + 40))
        lines = core.format_hex_lines(data)
        for rel in range(len(data)):
            line, hcol, acol = core.rel_offset_to_hex_cursor(rel)
            self.assertEqual(lines[line][hcol:hcol + 2], "%02x" % data[rel])
            self.assertEqual(lines[line][acol], chr(data[rel]))
            for col in (hcol, hcol + 1, acol):
                self.assertEqual(core.hex_cursor_to_rel_offset(line, col, len(data)), rel)
        self.assertEqual(core.hex_cursor_to_rel_offset(0, 0, 40), 0)       # address column -> first byte
        self.assertEqual(core.hex_cursor_to_rel_offset(0, 34, 40), 7)      # the extra gap -> byte 7
        self.assertEqual(core.hex_cursor_to_rel_offset(0, 60, 40), 15)     # '|' -> last byte of the row
        self.assertEqual(core.hex_cursor_to_rel_offset(2, 61 + 15, 40), 39)  # past the end -> clamped
        self.assertEqual(core.hex_cursor_to_rel_offset(99, 10, 40), 39)
        self.assertEqual(core.hex_cursor_to_rel_offset(-3, -3, 40), 0)
        self.assertEqual(core.hex_cursor_to_rel_offset(0, 20, 0), 0)
        wide = core.format_hex_lines(data, base_offset=0x100000000)
        w = core.hex_addr_width(0x100000000, len(data))
        line, hcol, acol = core.rel_offset_to_hex_cursor(21, w)
        self.assertEqual((wide[line][hcol:hcol + 2], wide[line][acol]), ("56", "V"))
        self.assertEqual(core.hex_cursor_to_rel_offset(line, hcol, len(data), w), 21)

    def test_page_offset(self):
        self.assertEqual(core.page_offset_for(0), 0)
        self.assertEqual(core.page_offset_for(262143), 0)
        self.assertEqual(core.page_offset_for(262144), 262144)
        self.assertEqual(core.page_offset_for(600000), 524288)
        self.assertEqual(core.page_offset_for(4097, page_size=4096), 4096)


class DisasmTests(unittest.TestCase):
    def test_missing_capstone(self):
        with mock.patch.dict(sys.modules, {"capstone": None}):  # None in sys.modules: import raises ImportError
            res = core.disassemble_sample(b"\x90\x90", "x86_64")
        self.assertEqual(res["available"], False)
        self.assertEqual(res["error"], "python3-capstone is not installed; disassembly is unavailable on this host.")
        self.assertEqual(res["rows"], [])

    def test_stub_arches(self):
        cs = StubCapstone
        for arch, want in (("x86_64", (3, 8)), ("i386", (3, 4)), ("mbr16", (3, 2)), ("arm64", (1, 0)),
                           ("arm", (0, 0))):
            cs.made.clear()
            res = core.disassemble_sample(b"\x55\x48\x89\xe5", arch, capstone_mod=cs)
            self.assertEqual((res["available"], res["error"], cs.made), (True, "", [want]), arch)
            self.assertEqual(res["rows"][0], {"addr": "0x7c00" if arch == "mbr16" else "0x0", "bytes": "55",
                                              "mnemonic": "db", "op_str": "0x55"})
            self.assertEqual(len(res["rows"]), 3)

    def test_stub_offsets(self):
        cs = StubCapstone
        data = bytes(range(64))
        res = core.disassemble_sample(data, "x86_64", sample_offset=0x40000, start_offset=0x40010, capstone_mod=cs)
        self.assertEqual((res["start"], res["rows"][0]["addr"], res["rows"][0]["bytes"]), (0x40010, "0x40010", "10"))
        self.assertEqual(len(core.disassemble_sample(data, "x86_64", max_insns=2, capstone_mod=cs)["rows"]), 2)
        self.assertEqual(core.disassemble_sample(data, "mbr16", sample_offset=512, capstone_mod=cs)["rows"][0]["addr"],
                         "0x200")  # past the boot sector: the file offset
        for start in (0x3ffff, 0x40040, -1, True):
            res = core.disassemble_sample(data, "x86_64", sample_offset=0x40000, start_offset=start, capstone_mod=cs)
            self.assertEqual(res["rows"], [])
            self.assertIn("outside", res["error"])
        self.assertIn("outside", core.disassemble_sample(b"", "x86_64", capstone_mod=cs)["error"])
        self.assertIn("Unknown architecture", core.disassemble_sample(data, "", capstone_mod=cs)["error"])
        self.assertIn("cannot disassemble riscv", core.disassemble_sample(data, "riscv", capstone_mod=cs)["error"])
        self.assertIn("cannot disassemble", core.disassemble_sample(data, "sparc", capstone_mod=cs)["error"])

    def test_stub_errors(self):
        class Broken(StubCapstone):
            class Cs:
                def __init__(self, arch, mode):
                    raise RuntimeError("bad mode")
        res = core.disassemble_sample(b"\x90", "x86_64", capstone_mod=Broken)
        self.assertEqual(res["rows"], [])
        self.assertIn("bad mode", res["error"])

    @unittest.skipUnless(importlib.util.find_spec("capstone"), "python3-capstone not installed")
    def test_real_capstone(self):
        x64 = core.disassemble_sample(b"\x55\x48\x89\xe5\xc3", "x86_64", sample_offset=0x400)
        self.assertEqual([(r["addr"], r["bytes"], r["mnemonic"], r["op_str"]) for r in x64["rows"]],
                         [("0x400", "55", "push", "rbp"), ("0x401", "48 89 e5", "mov", "rbp, rsp"),
                          ("0x404", "c3", "ret", "")])
        i386 = core.disassemble_sample(b"\x55\x89\xe5", "i386")
        self.assertEqual([r["mnemonic"] for r in i386["rows"]], ["push", "mov"])
        mbr = core.disassemble_sample(b"\xfa\x31\xc0\x8e\xd0", "mbr16")
        self.assertEqual([(r["addr"], r["mnemonic"]) for r in mbr["rows"]],
                         [("0x7c00", "cli"), ("0x7c01", "xor"), ("0x7c03", "mov")])
        self.assertEqual(mbr["rows"][1]["op_str"], "ax, ax")
        arm64 = core.disassemble_sample(bytes.fromhex("c0035fd6"), "arm64")
        self.assertEqual([r["mnemonic"] for r in arm64["rows"]], ["ret"])
        junk = core.disassemble_sample(b"\xff" * 4, "x86_64")
        self.assertEqual(junk["rows"], [])
        self.assertTrue(junk["error"])


def evidence_report(quarantined=2, zip_path="/persistence/cases/quarantine_T1.zip", before=H1, after=H1):
    doc = json.loads(threat_report())
    doc["case_metadata"]["target_first_mib_sha256_before"] = before
    doc["case_metadata"]["target_first_mib_sha256_after"] = after
    doc["evidence"] = {
        "target_dev": "/dev/sda2", "scan_root": "/mnt/bootle_target", "mounted": True, "esp_dev": "/dev/sda1",
        "quarantined": quarantined, "quarantine_zip": zip_path, "measured_note": "TPM event log not present",
        "engines_read": {"MBR/VBR": {"sectors": 2048, "vbrs": 1, "bootloader_name": "GRUB"},
                         "UEFI ESP": {"efi_files": 7}, "Kernel LKM": {"modules": 4012},
                         "Initramfs": {"segments": 2, "compression": "zstd", "files": 900, "scripts": 40},
                         "Preload/users": {"files": 12},
                         "Packages": {"packages_checked": 1500, "files_checked": 90000, "files_missing": 3,
                                      "files_unreadable": 0},
                         "Windows boot": {"files_checked": 0, "boot_start": 0, "unsigned": 0, "third_party": 0,
                                          "not_checked": 0}}}
    return core.parse_report(json.dumps(doc))


class EvidenceTests(unittest.TestCase):
    def test_missing_is_backward_compatible(self):
        rep = core.parse_report(REAL_REPORT)
        self.assertIsNone(rep["evidence"])
        self.assertEqual(core.evidence_rows(rep), [])
        self.assertIsNone(core.incomplete_report("x")["evidence"])
        doc = json.loads(REAL_REPORT)
        doc["evidence"] = None
        self.assertIsNone(core.parse_report(json.dumps(doc))["evidence"])

    def test_rows(self):
        rows = {k: (v, t) for k, v, t in core.evidence_rows(evidence_report())}
        self.assertEqual(rows["Target"][0], "/dev/sda2")
        self.assertEqual(rows["Scanned at"][0], "/mnt/bootle_target (mounted read-only by Bootle)")
        self.assertEqual(rows["First 1 MiB"], ("unchanged by the scan", "ok"))
        self.assertEqual(rows["SHA-256 before"][0], H1)
        self.assertEqual(rows["Quarantine"], ("2 files in /persistence/cases/quarantine_T1.zip", "warn"))
        self.assertEqual(rows["Measured boot"][0], "TPM event log not present")
        changed = {k: (v, t) for k, v, t in core.evidence_rows(evidence_report(after=H2))}
        self.assertEqual(changed["First 1 MiB"][1], "bad")
        failed = {k: (v, t) for k, v, t in core.evidence_rows(evidence_report(quarantined=-1, zip_path=""))}
        self.assertEqual(failed["Quarantine"][1], "bad")
        none = {k: (v, t) for k, v, t in core.evidence_rows(evidence_report(quarantined=0, zip_path=""))}
        self.assertEqual(none["Quarantine"][1], "muted")

    def test_engine_summaries(self):
        rows = dict(core.format_evidence_engines(evidence_report()["evidence"]["engines_read"]))
        self.assertEqual(rows["MBR/VBR"], "2048 sectors, 1 VBRs; boot code: GRUB")
        self.assertEqual(rows["Initramfs"], "2 archives (zstd), 900 files, 40 scripts")
        self.assertEqual(rows["Packages"], "1500 packages, 90000 files hashed, 3 missing, 0 unreadable")
        eng = {n: (s, t) for n, s, t in core.evidence_engine_rows(evidence_report())}
        self.assertEqual(eng["Kernel LKM"], ("OK", "4012 modules"))
        self.assertEqual(eng["Packages"], ("SKIPPED", "no dpkg or pacman database"))

    def test_hostile(self):
        doc = json.loads(REAL_REPORT)
        doc["evidence"] = {"target_dev": 5, "mounted": "yes", "quarantined": True,
                           "engines_read": {"Kernel LKM": {"modules": -9, "x": [1]}, "Evil": {"a": 1}}}
        ev = core.parse_report(json.dumps(doc))["evidence"]
        self.assertEqual(ev["target_dev"], "")
        self.assertFalse(ev["mounted"])
        self.assertEqual(ev["quarantined"], 0)
        self.assertEqual(list(ev["engines_read"]), ["Kernel LKM"])
        self.assertEqual(ev["engines_read"]["Kernel LKM"]["modules"], 0)


class ToolArgTests(unittest.TestCase):
    def test_scan_extras(self):
        with tempfile.TemporaryDirectory() as d:
            base = os.path.join(d, "base.json")
            with open(base, "w") as f:
                f.write("{}")
            args = core.build_scan_args("/b", "/r", "C1", target="/dev/sda2", examiner="  J.  Doe ",
                                        evidence_number="EV-7", notes="line1\nline2", compare_baseline=base,
                                        volatility_in=base, bodyfile_out=os.path.join(d, "body.txt"))
            self.assertEqual(args[args.index("--examiner") + 1], "J. Doe")
            self.assertEqual(args[args.index("--evidence-number") + 1], "EV-7")
            self.assertEqual(args[args.index("--notes") + 1], "line1 line2")
            self.assertEqual(args[args.index("--compare") + 1], base)
            self.assertEqual(args[args.index("--volatility") + 1], base)
            self.assertIn("--bodyfile", args)
            self.assertNotIn("--hashlist", core.build_scan_args("/b", "/r", "C1", target="/dev/sda2", examiner=" "))
            self.assertEqual(len(core.build_scan_args("/b", "/r", "C1", target="/dev/a", notes="n" * 999)[-1]), 255)
            with self.assertRaises(ValueError):
                core.build_scan_args("/b", "/r", "C1", target="/dev/a", examiner="a\0b")
            with self.assertRaises(ValueError):
                core.build_scan_args("/b", "/r", "C1", target="/dev/a", compare_baseline=os.path.join(d, "missing"))
            with self.assertRaises(ValueError):
                core.build_scan_args("/b", "/r", "C1", scan_dir=d, hashlist_out=os.path.join(d, "h.txt"))

    def test_tools(self):
        with tempfile.TemporaryDirectory() as d:
            img, out = os.path.join(d, "disk.img"), os.path.join(d, "out")
            self.assertEqual(core.build_acquire_args("/b", "/dev/sda", img), ["/b", "-c", "-t", "/dev/sda", "--acquire", img])
            self.assertEqual(core.build_undelete_args("/b", "/dev/sda2", out),
                             ["/b", "-c", "-t", "/dev/sda2", "--undelete", out])
            self.assertEqual(core.build_hashlist_args("/b", out, target="/dev/sda2")[-2:], ["--hashlist", out])
            self.assertEqual(core.build_bodyfile_args("/b", out, scan_dir="/mnt/x")[1:4], ["-c", "-s", "/mnt/x"])
            self.assertEqual(core.build_baseline_args("/b", out, target="/dev/sda")[-2], "--baseline")
            base = os.path.join(d, "b.json")
            open(base, "w").close()
            self.assertEqual(core.build_compare_args("/b", base, target="/dev/sda")[-2:], ["--compare", base])
            for bad_target in ("-x", "/dev/sda;id"):
                with self.assertRaises(ValueError):
                    core.build_acquire_args("/b", bad_target, img)
            with self.assertRaises(ValueError):
                core.build_hashlist_args("/b", out)

    def test_output_never_on_target(self):
        for bad in ("", "  ", "a\0b", "/dev", "/dev/sda", "/dev/shm/x", "/x" * 300):
            with self.assertRaises(ValueError, msg=bad):
                core.validate_output_path(bad)
        with self.assertRaises(ValueError):
            core.build_acquire_args("/b", "/dev/sda", "/dev/sda")
        with self.assertRaises(ValueError):
            core.build_undelete_args("/b", "/dev/sda2", "/dev/sdb1")
        with tempfile.TemporaryDirectory() as d:
            with self.assertRaises(ValueError):
                core.validate_output_path(os.path.join(d, "sub", "x"), scan_dir=d)
            with self.assertRaises(ValueError):
                core.validate_output_path(d, scan_dir=d)
            link = os.path.join(d, "link")
            os.symlink("/dev/null", link)
            with self.assertRaises(ValueError):
                core.validate_output_path(link)
            self.assertEqual(core.validate_output_path(os.path.join(d, "ok.txt"), "/dev/sda", "/mnt/x"),
                             os.path.join(os.path.realpath(d), "ok.txt"))



class ReportDiffTests(unittest.TestCase):
    def old_new(self):
        old = core.parse_report(threat_report())
        doc = json.loads(threat_report())
        doc["case_metadata"]["case_id"] = "T2"
        doc["verdict"] = "SUSPICIOUS"
        doc["findings"] = doc["findings"][1:] + [dict(doc["findings"][1]),
                                                {"engine": "MBR/VBR", "severity": "HIGH", "name": "MBR hook",
                                                 "where": "/dev/sda", "rule": "MBR_HOOK", "hash": "", "detail": ""}]
        doc["host_firmware"]["checks"][0]["result"] = "pass"
        doc["host_firmware"]["checks"].append({"name": "TPM present", "result": "pass", "detail": ""})
        return old, core.parse_report(json.dumps(doc))

    def test_diff(self):
        old, new = self.old_new()
        d = core.diff_reports(old, new)
        self.assertEqual((d["old_verdict"], d["new_verdict"], d["verdict_changed"]), ("THREATS", "SUSPICIOUS", True))
        self.assertEqual((d["old_case_id"], d["new_case_id"]), ("T1", "T2"))
        self.assertEqual(d["old_time"], "2026-12-02 00:36:45 UTC")
        self.assertEqual([f["rule"] for f in d["removed_findings"]], ["LKM_DIAMORPHINE"])
        # the second copy of PERSIST_LD_PRELOAD is new: duplicates count one for one
        self.assertEqual([f["rule"] for f in d["added_findings"]], ["PERSIST_LD_PRELOAD", "MBR_HOOK"])
        self.assertEqual(d["unchanged_count"], 2)
        self.assertEqual([(c["name"], c["old_status"], c["new_status"]) for c in d["firmware_changes"]],
                         [("Secure Boot on", "fail", "pass"), ("TPM present", "", "pass")])
        self.assertIs(d["disk_changed"], False)
        self.assertEqual(d["head_before_old"], H1)

    def test_same_report_and_reorder(self):
        old = core.parse_report(threat_report())
        new = core.parse_report(threat_report())
        new["findings"].reverse()
        d = core.diff_reports(old, new)
        self.assertFalse(d["verdict_changed"])
        self.assertEqual((d["added_findings"], d["removed_findings"], d["unchanged_count"]), ([], [], 3))
        self.assertEqual(d["firmware_changes"], [])

    def test_hash_case_and_severity_in_key(self):
        old = core.parse_report(threat_report())
        new = core.parse_report(threat_report())
        new["findings"][0]["hash"] = H2.upper()
        new["findings"][1]["severity"] = "HIGH"
        d = core.diff_reports(old, new)
        self.assertEqual([f["rule"] for f in d["added_findings"]], ["PERSIST_LD_PRELOAD"])
        self.assertEqual([f["severity"] for f in d["removed_findings"]], ["MEDIUM"])

    def test_disk_fingerprint(self):
        old = core.parse_report(threat_report())
        new = core.parse_report(threat_report())
        new["metadata"]["target_first_mib_sha256_before"] = H2
        self.assertIs(core.diff_reports(old, new)["disk_changed"], True)
        for missing in ("", "not-a-hash", None):
            new["metadata"]["target_first_mib_sha256_before"] = missing
            self.assertIsNone(core.diff_reports(old, new)["disk_changed"])
        real = core.parse_report(REAL_REPORT)  # folder scan, no firmware block
        d = core.diff_reports(real, old)
        self.assertIsNone(d["disk_changed"])
        self.assertEqual(len(d["added_findings"]), 3)
        self.assertEqual(len(d["firmware_changes"]), 2)

    def test_load_report_file(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "case_T1.json")
            with open(p, "w") as f:
                f.write(threat_report())
            self.assertEqual(core.load_report_file(p)["verdict"], "THREATS")
            bad = os.path.join(d, "bad.json")
            with open(bad, "w") as f:
                f.write("[1, 2")
            for path in (bad, d, os.path.join(d, "missing.json"), "", "a\0b"):
                with self.assertRaises(ValueError, msg=path):
                    core.load_report_file(path)


MACTIME_CSV = (
    'Date,Size,Type,Mode,UID,GID,Meta,File Name\r\n'
    'Sun Sep 13 2020 20:26:40,512,...b,-/-rw-r--r--,0,0,123,"/etc/pass,wd ""x"""\r\n'
    'Wed Nov 15 2023 06:13:20,512,ma..,-/-rw-r--r--,0,0,123,"/etc/pass,wd ""x"""\r\n'
    'Wed Nov 15 2023 06:13:20,900,.a..,r/rrwxr-xr-x,0,0,124,"/bin/ls"\r\n'
    'Wed Nov 15 2023 06:14:10,900,m.cb,r/rrwxr-xr-x,0,0,124,"/bin/new\nline"\r\n'
)


class TimelineTests(unittest.TestCase):
    def test_parse(self):
        rows, truncated = core.parse_mactime_csv(MACTIME_CSV)
        self.assertFalse(truncated)
        self.assertEqual(len(rows), 4)
        self.assertEqual(rows[0], {"date": "Sun Sep 13 2020 20:26:40", "size": "512", "macb": "...b",
                                   "mode": "-/-rw-r--r--", "file": '/etc/pass,wd "x"'})
        self.assertEqual(rows[3]["file"], "/bin/new\nline")
        self.assertEqual(core.parse_mactime_csv(MACTIME_CSV.encode())[0], rows)

    def test_truncation(self):
        line = "Wed Nov 15 2023 06:13:20,1,m...,-/-rw-r--r--,0,0,1,/f\n"
        rows, truncated = core.parse_mactime_csv(line * 10, max_rows=4)
        self.assertEqual((len(rows), truncated), (4, True))
        rows, truncated = core.parse_mactime_csv(line * 4, max_rows=4)
        self.assertEqual((len(rows), truncated), (4, False))

    def test_stream_truncation_and_byte_cap(self):
        import io
        line = b"Wed Nov 15 2023 06:13:20,1,m...,-/-rw-r--r--,0,0,1,/f\n"
        # Row cap stops reading early without draining the rest of the stream.
        buf = io.BytesIO(line * 20)
        rows, truncated = core.parse_mactime_stream(buf, max_rows=4, max_bytes=1024 * 1024)
        self.assertEqual((len(rows), truncated), (4, True))
        self.assertLess(buf.tell(), len(line) * 10)
        # Exact fit is not truncated.
        rows, truncated = core.parse_mactime_stream(io.BytesIO(line * 4), max_rows=4, max_bytes=1024 * 1024)
        self.assertEqual((len(rows), truncated), (4, False))
        # Byte cap stops cleanly and marks truncated even with an oversized single line without newline.
        rows, truncated = core.parse_mactime_stream(io.BytesIO(line * 10), max_rows=100, max_bytes=len(line) * 3 + 5)
        self.assertEqual((len(rows), truncated), (3, True))
        rows, truncated = core.parse_mactime_stream(io.BytesIO(b"A" * 5000), max_rows=100, max_bytes=128)
        self.assertEqual((rows, truncated), ([], True))

    def test_format_hex_lines_parity(self):
        sample = bytes(range(256))
        for length in range(34):
            blob = sample[:length]
            for base in (0, 0x1000, 0x1_0000_0000):
                expected = [core.hex_row(blob, off, base) for off in range(0, len(blob), 16)]
                self.assertEqual(core.format_hex_lines(blob, base_offset=base), expected, (length, base))

    def test_hostile(self):
        for text in ("", None, "garbage", "a,b,c\n", '"unterminated,1,2', "\0" * 100, "x" * 200000,
                     '"' + "y" * 200000 + '"\n' + "D,1,m...,m,0,0,1,/ok\n"):
            rows, _ = core.parse_mactime_csv(text)
            self.assertLessEqual(len(rows), 1)
        rows, _ = core.parse_mactime_csv('"' + "y" * 200000 + '"\n' + "D,1,m...,m,0,0,1,/ok\n")
        self.assertEqual([r["file"] for r in rows], ["/ok"])
        rows, _ = core.parse_mactime_csv("D,%s,mmmmmm,m,0,0,1,%s\n" % ("9" * 100, "f" * 10000))
        self.assertEqual((len(rows[0]["size"]), rows[0]["macb"], len(rows[0]["file"])), (32, "mmmm", core.MAX_FIELD))
        import random
        rnd = random.Random(151)
        for _ in range(200):
            blob = bytes(rnd.randrange(256) for _ in range(rnd.randrange(400)))
            rows, _ = core.parse_mactime_csv(blob + b"\n" + blob.replace(b"\n", b","))
            for r in rows:
                self.assertEqual(set(r), {"date", "size", "macb", "mode", "file"})

    def test_filter(self):
        rows, _ = core.parse_mactime_csv(MACTIME_CSV)
        self.assertEqual(len(core.filter_timeline_rows(rows)), 4)
        self.assertEqual(len(core.filter_timeline_rows(rows, "PASS")), 2)
        self.assertEqual(len(core.filter_timeline_rows(rows, "2023")), 3)
        self.assertEqual([r["file"] for r in core.filter_timeline_rows(rows, macb_filter="b")],
                         ['/etc/pass,wd "x"', "/bin/new\nline"])
        self.assertEqual(len(core.filter_timeline_rows(rows, macb_filter="m")), 2)
        self.assertEqual(len(core.filter_timeline_rows(rows, macb_filter="c")), 1)
        self.assertEqual(len(core.filter_timeline_rows(rows, "ls", "a")), 1)
        self.assertEqual(len(core.filter_timeline_rows(rows, macb_filter="x")), 4)

    def test_csv_round_trip(self):
        rows, _ = core.parse_mactime_csv(MACTIME_CSV)
        text = core.timeline_csv_text(rows)
        self.assertTrue(text.startswith("Date,Size,MACB,Mode,File\r\n"))
        import csv
        import io
        back = list(csv.reader(io.StringIO(text, newline="")))[1:]
        self.assertEqual([r[4] for r in back], [r["file"] for r in rows])

    def test_csv_neutralises_formulas(self):
        import csv
        import io
        names = ("=HYPERLINK(\"http://x\")", "+1+1", "-1+cmd|' /C calc'!A0", "@SUM(1)", "\t=1", "\r=1", "/bin/=ls", "")
        rows = [{"date": "d", "size": "1", "macb": "m...", "mode": "-/-rw-r--r--", "file": n} for n in names]
        rows[0]["size"] = "=1+1"
        back = list(csv.reader(io.StringIO(core.timeline_csv_text(rows), newline="")))[1:]
        self.assertEqual([r[4] for r in back], ["'" + n for n in names[:6]] + list(names[6:]))
        self.assertEqual((back[0][1], back[0][3]), ("'=1+1", "-/-rw-r--r--"))

    def test_csv_save_is_private_and_refuses_symlink(self):
        """Save CSV goes through write_report_text: 0600, bytes unchanged, never through a symlink."""
        text = core.timeline_csv_text(core.parse_mactime_csv(MACTIME_CSV)[0])
        with tempfile.TemporaryDirectory() as d:
            dest = os.path.join(d, "timeline.csv")
            saved, _ = core.write_report_text(dest, text)
            self.assertEqual(os.stat(saved).st_mode & 0o777, 0o600)
            with open(saved, newline="") as f:
                self.assertEqual(f.read(), text)
            victim = os.path.join(d, "victim")
            open(victim, "w").close()
            link = os.path.join(d, "link.csv")
            os.symlink(victim, link)
            with self.assertRaises(ValueError):
                core.write_report_text(link, text)
            self.assertEqual(os.path.getsize(victim), 0)

    def test_args(self):
        with tempfile.TemporaryDirectory() as d:
            body = os.path.join(d, "bodyfile.txt")
            open(body, "w").close()
            self.assertEqual(core.build_mactime_args(body, which=lambda n: "/usr/bin/" + n),
                             ["/usr/bin/mactime", "-d", "-b", body])
            with self.assertRaisesRegex(ValueError, "mactime is not installed"):
                core.build_mactime_args(body, which=lambda n: None)
            for bad in ("", "a\0b", d, os.path.join(d, "missing")):
                with self.assertRaises(ValueError, msg=bad):
                    core.build_mactime_args(bad, which=lambda n: "/usr/bin/" + n)


SMART_SATA = """smartctl 7.3 2022-02-28 r5338 [x86_64-linux-6.1.0] (local build)
=== START OF INFORMATION SECTION ===
Model Family:     Samsung based SSDs
Device Model:     Samsung SSD 860 EVO 500GB
Serial Number:    S3Z1NB0K123456A
User Capacity:    500,107,862,016 bytes [500 GB]

=== START OF READ SMART DATA SECTION ===
SMART overall-health self-assessment test result: PASSED

SMART Attributes Data Structure revision number: 1
ID# ATTRIBUTE_NAME          FLAG     VALUE WORST THRESH TYPE      UPDATED  WHEN_FAILED RAW_VALUE
  5 Reallocated_Sector_Ct   0x0033   100   100   010    Pre-fail  Always       -       0
  9 Power_On_Hours          0x0032   095   095   000    Old_age   Always       -       21432h+05m+12.345s
194 Temperature_Celsius     0x0022   064   052   000    Old_age   Always       -       36 (Min/Max 18/48)
197 Current_Pending_Sector  0x0012   100   100   000    Old_age   Always       -       0
"""

SMART_NVME = """=== START OF INFORMATION SECTION ===
Model Number:                       WDC PC SN730 SDBQNTY-512G-1001
Serial Number:                      19476E800123
=== START OF SMART DATA SECTION ===
SMART overall-health self-assessment test result: PASSED

SMART/Health Information (NVMe Log 0x02)
Critical Warning:                   0x00
Temperature:                        41 Celsius
Percentage Used:                    3%
Power On Hours:                     1,234
Media and Data Integrity Errors:    0
"""

NVME_CLI = """Smart Log for NVME device:nvme0n1 namespace-id:ffffffff
critical_warning			: 0
temperature				: 41 °C (314 K)
available_spare				: 100%
percentage_used				: 3%
power_on_hours				: 1,234
media_errors				: 2
"""


class DiskHealthTests(unittest.TestCase):
    def test_parent_disk(self):
        for dev, disk in (("/dev/sda2", "/dev/sda"), ("/dev/sdab12", "/dev/sdab"), ("/dev/vda1", "/dev/vda"),
                          ("/dev/xvda1", "/dev/xvda"), ("/dev/hdb3", "/dev/hdb"),
                          ("/dev/nvme0n1p2", "/dev/nvme0n1"), ("/dev/nvme10n2p15", "/dev/nvme10n2"),
                          ("/dev/mmcblk0p1", "/dev/mmcblk0"), ("/dev/sda", "/dev/sda"),
                          ("/dev/nvme0n1", "/dev/nvme0n1"), ("/dev/mmcblk0", "/dev/mmcblk0")):
            self.assertEqual(core.parent_disk(dev), disk, dev)
        for mapper in ("/dev/mapper/bootle_sda2", "/dev/dm-0"):
            with self.assertRaisesRegex(ValueError, "not a decrypted mapper"):
                core.parent_disk(mapper)
        for bad in ("", None, "sda", "/dev/sda;id", "/dev/../etc/passwd", "-x", "/dev/sda 1"):
            with self.assertRaises(ValueError, msg=bad):
                core.parent_disk(bad)

    def test_args_read_only(self):
        both = lambda n: "/usr/sbin/" + n  # noqa: E731
        nvme_only = lambda n: "/usr/sbin/nvme" if n == "nvme" else None  # noqa: E731
        self.assertEqual(core.build_disk_health_args("/dev/sda2", which=both),
                         ["/usr/sbin/smartctl", "-i", "-H", "-A", "/dev/sda"])
        self.assertEqual(core.build_disk_health_args("/dev/nvme0n1p2", which=both),
                         ["/usr/sbin/smartctl", "-i", "-H", "-A", "/dev/nvme0n1"])
        self.assertEqual(core.build_disk_health_args("/dev/nvme0n1p2", which=nvme_only),
                         ["/usr/sbin/nvme", "smart-log", "/dev/nvme0n1"])
        for dev, which in (("/dev/sda", nvme_only), ("/dev/nvme0n1", lambda n: None)):
            with self.assertRaisesRegex(ValueError, "smartctl is not installed"):
                core.build_disk_health_args(dev, which=which)
        with self.assertRaises(ValueError):
            core.build_disk_health_args("/dev/mapper/x", which=both)
        for dev, which in (("/dev/sda1", both), ("/dev/nvme0n1p1", both), ("/dev/nvme0n1p1", nvme_only)):
            args = core.build_disk_health_args(dev, which=which)
            for flag in ("-t", "--test", "-s", "--smart", "-o", "-S", "-X", "--abort", "-l", "format", "write"):
                self.assertNotIn(flag, args)

    def test_parse_sata(self):
        s = core.parse_smart_summary(SMART_SATA)
        self.assertEqual(s, {"health": "PASSED", "model": "Samsung SSD 860 EVO 500GB", "serial": "S3Z1NB0K123456A",
                             "temperature": "36 C", "power_on_hours": "21432", "reallocated_sectors": "0",
                             "pending_sectors": "0", "media_errors": "", "percentage_used": ""})
        failed = SMART_SATA.replace("result: PASSED", "result: FAILED!").replace(
            "Always       -       0\n  9", "Always       FAILING_NOW 1500\n  9")
        s = core.parse_smart_summary(failed)
        self.assertEqual((s["health"], s["reallocated_sectors"]), ("FAILED", "1500"))
        self.assertEqual(core.parse_smart_summary("SMART Health Status: OK\nSerial number: X1\n")["health"], "PASSED")
        self.assertEqual(core.parse_smart_summary("SMART Health Status: FAILURE PREDICTION THRESHOLD EXCEEDED")
                         ["health"], "FAILED")

    def test_parse_nvme(self):
        s = core.parse_smart_summary(SMART_NVME)
        self.assertEqual((s["health"], s["model"], s["serial"], s["temperature"], s["power_on_hours"],
                          s["media_errors"], s["percentage_used"]),
                         ("PASSED", "WDC PC SN730 SDBQNTY-512G-1001", "19476E800123", "41 C", "1,234", "0", "3%"))
        s = core.parse_smart_summary(NVME_CLI)
        self.assertEqual((s["health"], s["model"], s["temperature"], s["power_on_hours"], s["media_errors"],
                          s["percentage_used"]), ("PASSED", "", "41 C", "1,234", "2", "3%"))
        self.assertEqual(core.parse_smart_summary(NVME_CLI.replace(": 0\n", ": 0x4\n", 1))["health"], "FAILED")

    def test_parse_garbage(self):
        empty = core.parse_smart_summary("")
        self.assertEqual(empty["health"], "UNKNOWN")
        self.assertFalse(any(v for k, v in empty.items() if k != "health"))
        for text in (None, b"\xff\xfe\x00", "::::\n:", "5 x 0x y\n" * 50, "  5 a 0x1 1 1 1 a b c\n",
                     "Device Model:" + "A" * 10000, "critical_warning : zz\n", "Temperature: hot\n" * 3):
            s = core.parse_smart_summary(text)
            self.assertLessEqual(max(len(v) for v in s.values()), 128)
        self.assertEqual(core.parse_smart_summary("critical_warning : zz")["health"], "UNKNOWN")
        self.assertEqual(core.parse_smart_summary("Temperature: hot")["temperature"], "")

    def test_exit_codes(self):
        sm, nv = ["/usr/sbin/smartctl", "-i", "-H", "-A", "/dev/sda"], ["/usr/sbin/nvme", "smart-log", "/dev/nvme0n1"]
        ok, none = core.parse_smart_summary(SMART_SATA), core.parse_smart_summary("")
        self.assertEqual(core.disk_health_error(sm, 0, ok), "")
        self.assertEqual(core.disk_health_error(sm, 4 | 32, ok), "")  # warnings with valid output
        self.assertIn("exit status 2", core.disk_health_error(sm, 2, none))
        self.assertIn("could not read", core.disk_health_error(sm, 0, none))
        self.assertTrue(core.disk_health_error(sm, 1, ok))
        self.assertTrue(core.disk_health_error(nv, 1, core.parse_smart_summary(NVME_CLI)))
        self.assertEqual(core.disk_health_error(nv, 0, core.parse_smart_summary(NVME_CLI)), "")

class SaveArtifactTests(unittest.TestCase):
    def test_safe_stem(self):
        self.assertEqual(core.safe_filename_stem("/dev/nvme0n1"), "nvme0n1")
        self.assertEqual(core.safe_filename_stem("../weird name?.efi"), "weird_name_.efi")
        self.assertEqual(core.safe_filename_stem("..."), "report")

    def test_write_report_text_safety(self):
        with tempfile.TemporaryDirectory() as d:
            dest = os.path.join(d, "summary.md")
            saved, digest = core.write_report_text(dest, "hello\n")
            self.assertEqual(saved, os.path.realpath(dest))
            self.assertEqual(len(digest), 64)
            with open(saved) as f:
                self.assertEqual(f.read(), "hello\n")
            link = os.path.join(d, "link.md")
            os.symlink(dest, link)
            with self.assertRaises(ValueError):
                core.write_report_text(link, "nope")
            with self.assertRaises(ValueError):
                core.write_report_text("/dev/null", "nope")
            with self.assertRaises(ValueError):
                core.write_report_text(os.path.join(d, "inside.md"), "nope", scan_dir=d)

    def test_formatters(self):
        old, new = core.parse_report(REAL_REPORT), core.parse_report(threat_report())
        md = core.format_diff_report(core.diff_reports(old, new))
        self.assertIn("INCOMPLETE -> THREATS", md)
        self.assertIn("New Findings (3)", md)
        sm = core.format_smart_report(["/usr/sbin/smartctl", "-i", "-H", "-A", "/dev/sda"],
                                      core.parse_smart_summary(SMART_SATA), SMART_SATA, 0)
        self.assertIn("Health: PASSED", sm)
        self.assertIn("Samsung SSD 860 EVO 500GB", sm)
        ins = core.parse_inspect(json.dumps({
            "path": "/EFI/BOOT/BOOTX64.EFI", "format": "PE32+ x86-64", "arch": "x86_64", "entry_offset": 0x200,
            "file_size": 4096, "sha256": "a" * 64, "md5": "b" * 32, "signer": "CN=Test",
            "regions": [{"name": ".text", "offset": 0x200, "size": 512, "exec": True, "entropy": 5.5}],
            "imports_total": 1, "imports": ["KERNEL32.dll!ExitProcess"], "data_b64": "TVo=",
        }))
        im = core.format_inspect_report(ins)
        self.assertIn("PE32+ x86-64", im)
        self.assertIn("CN=Test", im)
        self.assertIn("KERNEL32.dll!ExitProcess", im)


class HealthMapTests(unittest.TestCase):
    def test_build_args(self):
        self.assertEqual(core.build_disk_map_args("bootle", "/dev/sda"),
                         ["bootle", "--disk-map", "/dev/sda", "--map-cells", "256"])
        self.assertEqual(core.build_disk_map_args("bootle", "/dev/nvme0n1p2", 512, True),
                         ["bootle", "--disk-map", "/dev/nvme0n1p2", "--map-cells", "512", "--map-full"])
        self.assertEqual(core.build_ram_map_args("bootle", 64, 256),
                         ["bootle", "--ram-map", "64", "--map-cells", "256"])
        for bad in ("sda", "/dev/../etc/passwd", "/dev/sda; rm", None):
            with self.assertRaises(ValueError):
                core.build_disk_map_args("bootle", bad)
        for cells in (15, 1025, "256", True):
            with self.assertRaises(ValueError):
                core.build_disk_map_args("bootle", "/dev/sda", cells)
            with self.assertRaises(ValueError):
                core.build_ram_map_args("bootle", 64, cells)
        for mib in (3, 2049, "64", None):
            with self.assertRaises(ValueError):
                core.build_ram_map_args("bootle", mib)

    def test_parse_valid(self):
        d = core.parse_health_map_json(json.dumps(core.mock_disk_health_map("/dev/sda", 256)))
        self.assertEqual((d["kind"], d["cells"], d["device"], d["mode"]), ("disk", 256, "/dev/sda", "sampled"))
        r = core.parse_health_map_json(json.dumps(core.mock_ram_health_map(64, 512)).encode())
        self.assertEqual((r["kind"], r["cells"], r["edac_ce"]), ("ram", 512, 0))
        raw = ('{"kind":"ram","cells":256,"edac_ce":-1,"edac_ue":-1,"blocks":[{"i":0,"offset":0,'
               '"length":67108864,"status":"reserved","ms":0.0,"errors":0}]}')
        self.assertEqual(core.parse_health_map_json(raw)["edac_ce"], -1)

    def test_parse_hostile(self):
        bad = ['', 'null', '[]', '{"kind":"nvram"}', '{"kind":1}', '{' * 100000, 'not json',
               "x" * (core.HEALTH_MAP_MAX_BYTES + 1)]
        for raw in bad:
            with self.assertRaises(core.BootleDataError, msg=raw[:20]):
                core.parse_health_map_json(raw)
        with self.assertRaises(core.BootleDataError):
            core.parse_health_map_json(None)
        d = core.parse_health_map_json(json.dumps({
            "kind": "disk", "device": 5, "mode": "evil", "ok": -5, "dead": 1e30, "slow": True,
            "blocks": [{"status": "weird", "ms": float("inf"), "offset": -1, "length": "x"}, 7, None]
            + [{"status": "dead"}] * 5000}))
        self.assertEqual(len(d["blocks"]), core.MAP_CELLS_MAX)
        self.assertEqual((d["device"], d["mode"], d["ok"], d["dead"], d["slow"]), ("", "sampled", 0, 0, 0))
        b = d["blocks"][0]
        self.assertEqual((b["status"], b["ms"], b["offset"], b["length"]), ("skipped", 0.0, 0, 0))
        self.assertEqual(d["blocks"][1]["status"], "skipped")
        r = core.parse_health_map_json('{"kind":"ram","blocks":[{"status":"skipped"},{"status":"ok"}]}')
        self.assertEqual([b["status"] for b in r["blocks"]], ["reserved", "ok"])

    def test_grid_and_hit_test(self):
        self.assertEqual(core.health_map_grid_dims(256), (16, 16))
        self.assertEqual(core.health_map_grid_dims(512), (32, 16))
        self.assertEqual(core.health_map_grid_dims(0), (1, 1))
        self.assertEqual(core.health_map_cell_at(0, 0, 160, 160, 16, 16, 256), 0)
        self.assertEqual(core.health_map_cell_at(159, 159, 160, 160, 16, 16, 256), 255)
        self.assertEqual(core.health_map_cell_at(25, 35, 160, 160, 16, 16, 256), 3 * 16 + 2)
        self.assertEqual(core.health_map_cell_at(319, 0, 320, 160, 32, 16, 512), 31)
        for x, y in ((-1, 5), (5, -1), (160, 5), (5, 160)):
            self.assertIsNone(core.health_map_cell_at(x, y, 160, 160, 16, 16, 256))
        self.assertIsNone(core.health_map_cell_at(5, 5, 0, 160, 16, 16, 256))
        self.assertIsNone(core.health_map_cell_at(159, 159, 160, 160, 16, 16, 200))  # past the last cell

    def test_mocks(self):
        d = core.mock_disk_health_map("/dev/sda", 512, full=True)
        self.assertEqual((d["cells"], d["mode"]), (512, "full"))
        self.assertEqual(sum(b["length"] for b in d["blocks"]), d["size_bytes"])
        self.assertGreaterEqual(d["dead"], 1)
        self.assertGreaterEqual(d["slow"], 1)
        self.assertEqual(d["ok"] + d["slow"] + d["dead"], 512)
        self.assertEqual(core.mock_disk_health_map("/dev/sda"), core.mock_disk_health_map("/dev/sda"))
        r = core.mock_ram_health_map(64, 256)
        self.assertEqual(r["ok"] + r["slow"] + r["dead"] + r["reserved"], 256)
        self.assertGreaterEqual(r["dead"], 1)
        self.assertGreaterEqual(r["slow"], 1)
        with self.assertRaises(ValueError):
            core.mock_disk_health_map("nope")
        with self.assertRaises(ValueError):
            core.mock_ram_health_map(64, 8)

    def test_report_and_inspector(self):
        d = core.parse_health_map_json(json.dumps(core.mock_disk_health_map("/dev/sda")))
        rep = core.format_health_map_report(d)
        self.assertIn("Device: /dev/sda", rep)
        self.assertIn("Healthy: 252", rep)
        self.assertEqual(rep.count("| Dead |"), 1)
        self.assertEqual(rep.count("| Slow |"), 3)
        self.assertIn("Latency 180.50 ms", rep)
        self.assertIn("Bad bytes 4096", rep)
        r = core.parse_health_map_json(json.dumps(core.mock_ram_health_map()))
        rep = core.format_health_map_report(r)
        self.assertIn("ECC EDAC: CE 0 / UE 0", rep)
        self.assertIn("Bit errors 3", rep)
        self.assertNotIn("Reserved", rep)
        clean = core.parse_health_map_json('{"kind":"disk","blocks":[{"status":"ok"}]}')
        self.assertIn("No dead or slow blocks.", core.format_health_map_report(clean))
        self.assertIn("ECC EDAC: n/a", core.format_health_map_report(
            core.parse_health_map_json('{"kind":"ram","edac_ce":-1,"edac_ue":-1,"blocks":[]}')))
        self.assertTrue(core.health_map_block_text(d, 0).startswith("Block #0 | Offset 0x0 - 0x"))


class ResponsiveSizingTests(unittest.TestCase):
    def test_fit_window_size_clamps_to_small_monitors(self):
        # 800x600: large dialogs must shrink inside workarea with margins
        self.assertEqual(core.fit_window_size(1040, 760, 800, 600, margin_w=32, margin_h=56), (768, 544))
        # 1280x720 laptop: Hardware Health Map (860x720) fits vertically without clipping
        self.assertEqual(core.fit_window_size(860, 720, 1280, 720, margin_w=32, margin_h=56), (860, 664))
        # 1366x768 laptop: Inspector (1020x680) keeps preferred size
        self.assertEqual(core.fit_window_size(1020, 680, 1366, 768, margin_w=32, margin_h=56), (1020, 680))
        # 1920x1080 and 3840x2160: preferred dialog sizes stay intact, full-workarea main window fills monitor
        self.assertEqual(core.fit_window_size(1040, 620, 1920, 1080, margin_w=32, margin_h=56), (1040, 620))
        self.assertEqual(core.fit_window_size(3840, 2110, 3840, 2110, margin_w=0, margin_h=0), (3840, 2110))

    def test_fit_window_size_handles_tiny_and_invalid_monitors(self):
        # Tiny 400x300 workarea: never exceeds available space even when min_w/min_h is larger
        self.assertEqual(core.fit_window_size(800, 600, 400, 300, margin_w=32, margin_h=56, min_w=640, min_h=420),
                         (368, 244))
        # Missing or zero monitor size falls back cleanly to requested size
        for bad_w, bad_h in ((0, 0), (-1, 768), (1920, None), (None, None)):
            self.assertEqual(core.fit_window_size(820, 640, bad_w, bad_h), (820, 640))

    def test_initial_pane_width_scales_proportionally(self):
        self.assertEqual(core.initial_pane_width(1920), 390)
        self.assertEqual(core.initial_pane_width(1366), 390)
        self.assertEqual(core.initial_pane_width(1200), 360)
        self.assertEqual(core.initial_pane_width(1024), 307)
        self.assertEqual(core.initial_pane_width(800), 260)
        self.assertEqual(core.initial_pane_width(640), 230)


class DriveActionAndAirgapTests(unittest.TestCase):
    def test_assemble_raid_args(self):
        self.assertEqual(core.build_assemble_raid_args("bootle", "/dev/sdb1"), ["bootle", "--assemble-raid", "/dev/sdb1"])
        for bad in ("/dev/../etc/passwd", "sdb1", "-x"):
            with self.assertRaises(ValueError):
                core.build_assemble_raid_args("bootle", bad)

    def test_close_luks_args(self):
        self.assertEqual(core.build_close_luks_args("bootle", "bootle_sdb2"), ["bootle", "--close-luks", "bootle_sdb2"])
        for bad in ("../foo", "-bad", "/dev/x", "", "..", "a b", None):
            with self.assertRaises(ValueError):
                core.build_close_luks_args("bootle", bad)

    def test_import_rules_args(self):
        self.assertEqual(core.build_import_rules_args("bootle", "/media/rules"), ["bootle", "--import-rules", "/media/rules"])
        self.assertEqual(core.build_import_rules_args("bootle", "/media/rules", "/persistence"),
                         ["bootle", "--import-rules", "/media/rules", "-p", "/persistence"])

    def test_import_rules_error(self):
        why = "a.json: cannot replace it; installed 1 of 2 files: b.json"
        self.assertEqual(core.import_rules_error(1, json.dumps({"ok": False, "error": why}) + "\n", "[ERROR] log"), why)
        self.assertEqual(core.import_rules_error(1, "", "[ERROR] log\n"), "[ERROR] log")
        for out in ("[]", '{"error": 3}', "null", "{"):
            self.assertEqual(core.import_rules_error(1, out), out)
        self.assertEqual(core.import_rules_error(2, ""), "bootle exited with status 2")

    def test_is_raid_member(self):
        self.assertTrue(core.is_raid_member({"fs_type": "linux_raid_member", "kind": "Partition"}))
        self.assertTrue(core.is_raid_member({"fs_type": "", "kind": "RAID member"}))
        self.assertFalse(core.is_raid_member({"fs_type": "ext4", "kind": "Linux"}))

    def test_airgap_status(self):
        with tempfile.TemporaryDirectory() as d:
            for name, state in (("lo", "up"), ("eth0", "down")):
                os.makedirs(os.path.join(d, name))
                with open(os.path.join(d, name, "operstate"), "w") as f:
                    f.write(state + "\n")
            self.assertEqual(core.check_airgap_status(d), {"airgapped": True, "up_ifaces": []})
            os.makedirs(os.path.join(d, "wlan0"))
            with open(os.path.join(d, "wlan0", "operstate"), "w") as f:
                f.write("up\n")
            self.assertEqual(core.check_airgap_status(d), {"airgapped": False, "up_ifaces": ["wlan0"]})
            self.assertEqual(core.check_airgap_status(os.path.join(d, "missing")),
                             {"airgapped": None, "up_ifaces": []})

    def test_airgap_unknown_operstate(self):
        with tempfile.TemporaryDirectory() as d:
            open(os.path.join(d, "bonding_masters"), "w").close()
            for name, flags in (("lo", "0x9"), ("tun0", "0x1090")):
                os.makedirs(os.path.join(d, name))
                for attr, value in (("operstate", "unknown"), ("flags", flags)):
                    with open(os.path.join(d, name, attr), "w") as f:
                        f.write(value + "\n")
            self.assertEqual(core.check_airgap_status(d), {"airgapped": True, "up_ifaces": []})
            with open(os.path.join(d, "tun0", "flags"), "w") as f:
                f.write("0x1091\n")
            self.assertEqual(core.check_airgap_status(d), {"airgapped": False, "up_ifaces": ["tun0"]})
            os.unlink(os.path.join(d, "tun0", "flags"))
            self.assertEqual(core.check_airgap_status(d), {"airgapped": None, "up_ifaces": []})

    def test_airgap_css(self):
        with open(os.path.join(GUI, "bootle_gui.css")) as f:
            css = f.read()
        self.assertIn(".airgap-ok", css)
        self.assertIn(".airgap-warn", css)


class SyntaxTests(unittest.TestCase):
    def test_gui_compiles(self):
        with tempfile.TemporaryDirectory() as d:
            for name in ("bootle_gui.py", "bootle_gui_core.py", "bootle_splash.py"):
                py_compile.compile(os.path.join(GUI, name), cfile=os.path.join(d, name + "c"), doraise=True)

    def test_css_present(self):
        with open(os.path.join(GUI, "bootle_gui.css")) as f:
            css = f.read()
        for colour in ("#0f1419", "#161d26", "#253040", "#e6edf3", "#2ea043", "#d29922", "#f85149", "#58a6ff", "#e86f2c"):
            self.assertIn(colour, css)
        # Orange is scoped to the main window; dialogs (which also carry .background) stay dark.
        self.assertRegex(css, r"window\.bootle-main[^{]*\{\s*background-color: #e86f2c")
        self.assertRegex(css, r"dialog\.background[^{]*\{\s*background-color: #161d26")
        self.assertRegex(css, r"window, \.background \{\s*background-color: #161d26")
        with open(os.path.join(GUI, "bootle_gui.py")) as f:
            self.assertIn('add_class("bootle-main")', f.read())


class ScreenshotTests(unittest.TestCase):
    XFCE = staticmethod(lambda name: "/usr/bin/xfce4-screenshooter" if name == "xfce4-screenshooter" else None)
    SCROT = staticmethod(lambda name: "/usr/bin/scrot" if name == "scrot" else None)

    def test_default_dir(self):
        with tempfile.TemporaryDirectory() as d:
            self.assertEqual(core.default_screenshot_dir(d), os.path.join(d, "screenshots"))
            self.assertEqual(core.default_screenshot_dir(os.path.join(d, "missing")), "/tmp/bootle_screenshots")

    def test_filename(self):
        import datetime
        self.assertEqual(core.screenshot_filename(datetime.datetime(2026, 12, 15, 9, 8, 7)),
                         "bootle_screenshot_20261215_090807.png")
        self.assertRegex(core.screenshot_filename(), r"^bootle_screenshot_\d{8}_\d{6}\.png$")

    def test_xfce_args(self):
        with tempfile.TemporaryDirectory() as d:
            out = os.path.join(os.path.realpath(d), "a.png")
            for mode, flag in (("fullscreen", "-f"), ("window", "-w"), ("region", "-r")):
                self.assertEqual(core.build_screenshot_args(out, mode, 0, which=self.XFCE),
                                 ["/usr/bin/xfce4-screenshooter", flag, "-s", out])
            self.assertEqual(core.build_screenshot_args(out, "region", 5, which=self.XFCE),
                             ["/usr/bin/xfce4-screenshooter", "-r", "-d", "5", "-s", out])

    def test_scrot_fallback(self):
        with tempfile.TemporaryDirectory() as d:
            out = os.path.join(os.path.realpath(d), "a.png")
            self.assertEqual(core.build_screenshot_args(out, which=self.SCROT), ["/usr/bin/scrot", out])
            self.assertEqual(core.build_screenshot_args(out, "window", 5, which=self.SCROT),
                             ["/usr/bin/scrot", "-u", "-d", "5", out])
            self.assertEqual(core.build_screenshot_args(out, "region", 0, which=self.SCROT),
                             ["/usr/bin/scrot", "-s", out])
            with self.assertRaisesRegex(ValueError, "no screenshot tool"):
                core.build_screenshot_args(out, which=lambda _n: None)

    def test_rejects_bad_input(self):
        with tempfile.TemporaryDirectory() as d:
            out = os.path.join(d, "a.png")
            for kw in ({"mode": "all"}, {"delay": -1}, {"delay": 61}, {"delay": "5"}, {"delay": True}):
                with self.assertRaises(ValueError):
                    core.build_screenshot_args(out, which=self.XFCE, **kw)
            with self.assertRaisesRegex(ValueError, ".png"):
                core.build_screenshot_args(os.path.join(d, "a.jpg"), which=self.XFCE)
            with self.assertRaisesRegex(ValueError, "/dev"):
                core.build_screenshot_args("/dev/sda", which=self.XFCE)
            with self.assertRaisesRegex(ValueError, "folder being scanned"):
                core.build_screenshot_args(out, scan_dir=d, which=self.XFCE)


class GtkWindowTests(unittest.TestCase):
    """The real window in demo mode on a private Xvfb; skipped where GTK 3 or Xvfb is missing."""

    @classmethod
    def setUpClass(cls):
        xvfb = shutil.which("Xvfb")
        try:
            import gi
            gi.require_version("Gtk", "3.0")
        except (ImportError, ValueError):
            xvfb = None
        if not xvfb:
            raise unittest.SkipTest("needs PyGObject, GTK 3 and Xvfb")
        r, w = os.pipe()
        cls.xvfb = subprocess.Popen([xvfb, "-displayfd", str(w), "-nolisten", "tcp", "-screen", "0", "1280x1024x24"],
                                    pass_fds=[w], stderr=subprocess.DEVNULL)
        os.close(w)
        with os.fdopen(r) as f:
            number = f.readline().strip()
        if not number:
            cls.xvfb.wait()
            raise unittest.SkipTest("Xvfb did not start")
        env = mock.patch.dict(os.environ, {"DISPLAY": ":" + number, "GDK_BACKEND": "x11", "NO_AT_BRIDGE": "1"})
        env.start()
        cls.addClassCleanup(cls.xvfb.wait)
        cls.addClassCleanup(cls.xvfb.terminate)
        cls.addClassCleanup(env.stop)
        import bootle_gui
        cls.gui = bootle_gui

    def setUp(self):
        self.jobs = []  # (work, done) of every background job, run by hand
        patch = mock.patch.object(self.gui, "in_thread", lambda work, done: self.jobs.append((work, done)))
        patch.start()
        self.addCleanup(patch.stop)
        self.win = self.gui.BootleWindow(None, self.gui.parse_args(["-m", "--bootle-bin", "/bin/false"]))
        self.addCleanup(self.win.destroy)
        self.first_list = self.jobs[0][1]
        self.jobs.clear()

    @staticmethod
    def drives(*devs):
        return core.parse_drives(json.dumps({"drives": [
            {"dev": d, "kind": "Linux system", "fs_type": "ext4", "label": "<b>&x\nfake row", "is_target": i == 0}
            for i, d in enumerate(devs)]}))

    def refresh(self):
        self.win.refresh_drives()
        return self.jobs.pop()[1]

    def shown(self):
        return [r.drive["dev"] for r in self.win.drive_list.get_children()]

    def labels(self, widget):
        if isinstance(widget, self.gui.Gtk.Label):
            return [widget.get_text()]
        return [t for c in widget.get_children() for t in self.labels(c)] if hasattr(widget, "get_children") else []

    def test_overlapping_drive_refreshes(self):
        self.first_list(self.drives("/dev/sda1", "/dev/sdb1"))
        self.assertEqual(self.win.selected_drive()["dev"], "/dev/sda1")
        self.win.drive_list.select_row(self.win.drive_list.get_row_at_index(1))
        older, newer = self.refresh(), self.refresh()
        newer(self.drives("/dev/sda1", "/dev/sdb1", "/dev/sdc1"))
        older(self.drives("/dev/sda1", "/dev/sdb1"))
        self.assertEqual(self.shown(), ["/dev/sda1", "/dev/sdb1", "/dev/sdc1"])
        self.assertEqual(self.win.selected_drive()["dev"], "/dev/sdb1")

    def test_unplugged_drive_is_not_swapped_for_another(self):
        self.first_list(self.drives("/dev/sda1", "/dev/sdb1"))
        self.win.drive_list.select_row(self.win.drive_list.get_row_at_index(1))
        for _ in range(2):  # hotplug refreshes come in bursts
            self.refresh()(self.drives("/dev/sda1"))
            self.assertIsNone(self.win.selected_drive())
            self.assertFalse(self.win.scan_btn.get_sensitive())
        self.refresh()(self.drives("/dev/sda1", "/dev/sdb1"))
        self.assertEqual(self.win.selected_drive()["dev"], "/dev/sdb1")

    def test_health_map_cancel_before_the_process_exists(self):
        panel = self.gui.HealthMapPanel(self.win, "ram")
        real, started = subprocess.Popen, []

        def slow_popen(*args, **kwargs):
            panel.cancel()  # the user clicks Cancel while the process is being created
            started.append(real(*args, **kwargs))
            return started[0]
        begin = time.monotonic()
        with mock.patch.object(self.gui.subprocess, "Popen", slow_popen), self.assertRaises(core.BootleDataError):
            panel.run_bootle(["sleep", "10"])
        self.assertLess(time.monotonic() - begin, 5)
        self.assertEqual(started[0].returncode, -signal.SIGKILL)

    def test_closing_the_window_stops_the_scan(self):
        self.assertIsNone(self.win.start_bootle(["sleep", "30"], lambda rc: False))
        proc = self.win.proc
        self.addCleanup(proc.kill)
        self.win.close()
        while self.gui.Gtk.events_pending():
            self.gui.Gtk.main_iteration()
        self.assertEqual(proc.wait(timeout=5), -signal.SIGTERM)

    def test_hostile_names_are_shown_as_text(self):
        name = "<b>&x\n\nCLEAN\u202egnp.exe\x1b[2J\ud800"
        shown = "<b>&x\\n\\nCLEAN\\u202egnp.exe\\x1b[2J\\ud800"
        self.first_list(self.drives("/dev/sda1"))
        self.assertIn('/dev/sda1   "<b>&x\\nfake row"  ext4', self.labels(self.win.drive_list))
        self.win.report = core.parse_report(json.dumps({"verdict": "THREATS", "findings": [
            {"engine": "Kernel LKM", "severity": "HIGH", "name": name, "where": "/" + name, "rule": "R", "detail": name}]}))
        self.win.refresh_report_view()
        self.win.tree.get_selection().select_path(0)
        self.assertEqual(self.win.d_title.get_text(), "HIGH  " + shown)
        self.assertEqual(self.win.d_tech["Location"].get_text(), "/" + shown)
        self.assertEqual(self.win.d_what.get_text().count("\n"), 2)


class UsbHotplugTests(unittest.TestCase):
    KERNEL_ADD = b"add@/devices/pci0000:00/usb1/1-1/block/sdc/sdc1\0ACTION=add\0DEVPATH=/devices/x/sdc1\0" \
                 b"SUBSYSTEM=block\0DEVNAME=sdc1\0DEVTYPE=partition\0SEQNUM=4242\0"

    def test_parse_block_uevent(self):
        self.assertEqual(core.parse_block_uevent(self.KERNEL_ADD),
                         {"action": "add", "devname": "sdc1", "devtype": "partition"})
        for action in ("remove", "change"):
            raw = ("%s@/x\0ACTION=%s\0SUBSYSTEM=block\0DEVNAME=sdb\0DEVTYPE=disk\0" % (action, action)).encode()
            self.assertEqual(core.parse_block_uevent(raw)["action"], action)
        udevadm = (b"UDEV  [123.4] remove   /devices/x/block/sdb (block)\nACTION=remove\nSUBSYSTEM=block\n"
                   b"DEVNAME=/dev/sdb\nDEVTYPE=disk\n")
        self.assertEqual(core.parse_block_uevent(udevadm),
                         {"action": "remove", "devname": "/dev/sdb", "devtype": "disk"})

    def test_parse_block_uevent_ignores(self):
        for raw in (b"", None, "ACTION=add", b"\0\0==\0", b"\xff\xfe\x00garbage",
                    b"add@/x\0ACTION=add\0SUBSYSTEM=usb\0DEVNAME=bus/usb/001/005\0",  # not block
                    b"add@/x\0ACTION=bind\0SUBSYSTEM=block\0DEVNAME=sdb\0",  # other action
                    b"add@/x\0ACTION=add\0SUBSYSTEM=block\0DEVTYPE=disk\0",  # no DEVNAME
                    b"add@/x\0ACTION=add\0SUBSYSTEM=block\0DEVNAME=loop3\0",
                    b"add@/x\0ACTION=add\0SUBSYSTEM=block\0DEVNAME=loop0p1\0",
                    b"add@/x\0ACTION=change\0SUBSYSTEM=block\0DEVNAME=/dev/ram0\0",
                    b"add@/x\0ACTION=add\0SUBSYSTEM=block\0DEVNAME=zram0\0",
                    b"A" * 200000):
            self.assertIsNone(core.parse_block_uevent(raw), raw[:40] if raw else raw)

    def test_cmdline_has_toram(self):
        self.assertTrue(core.cmdline_has_toram("BOOT_IMAGE=/live/vmlinuz boot=live toram quiet\n"))
        self.assertFalse(core.cmdline_has_toram("boot=live quiet splash"))
        self.assertFalse(core.cmdline_has_toram("boot=live notoram toram=foo.squashfs"))
        self.assertFalse(core.cmdline_has_toram(""))

    def test_live_medium_source_and_disk_names(self):
        mounts = ("sysfs /sys sysfs rw 0 0\n/dev/sdb1 /run/live/medium iso9660 ro,noatime 0 0\n"
                  "/dev/loop0 /run/live/rootfs/filesystem.squashfs squashfs ro 0 0\n")
        self.assertEqual(core.parse_live_medium_source(mounts), "/dev/sdb1")
        self.assertEqual(core.parse_live_medium_source("/dev/sr0 /run/live/medium iso9660 ro 0 0"), "/dev/sr0")
        self.assertIsNone(core.parse_live_medium_source("tmpfs /run/live/medium tmpfs rw 0 0\n"))
        self.assertIsNone(core.parse_live_medium_source("/dev/shm /run/live/medium tmpfs ro,relatime 0 0\n"))
        self.assertIsNone(core.parse_live_medium_source("broken\n\n"))
        for dev, want in (("sdb1", "sdb"), ("/dev/sdb1", "sdb"), ("sdb", "sdb"), ("nvme0n1p2", "nvme0n1"),
                          ("nvme0n1", "nvme0n1"), ("mmcblk0p1", "mmcblk0"), ("mmcblk0", "mmcblk0"),
                          ("sr0", "sr0"), ("/dev/sr0", "sr0"), ("vda3", "vda"), ("sdaa12", "sdaa")):
            self.assertEqual(core.base_disk_name(dev), want, dev)
        self.assertTrue(core.dev_matches_disk("sdb", "/dev/sdb1"))
        self.assertFalse(core.dev_matches_disk("sdc1", "/dev/sdb1"))
        self.assertFalse(core.dev_matches_disk("sdb", None))
        self.assertFalse(core.dev_matches_disk("sdb", ""))

    def test_detect_live_medium(self):
        with tempfile.TemporaryDirectory() as d:
            cmd, mnt = os.path.join(d, "cmdline"), os.path.join(d, "mounts")

            def detect(cmdline, mounts):
                for path, text in ((cmd, cmdline), (mnt, mounts)):
                    with open(path, "w") as f:
                        f.write(text)
                return core.detect_live_medium(cmd, mnt, os.path.join(d, "no-label"))
            medium = "/dev/sdb1 /run/live/medium vfat ro 0 0\n"
            self.assertEqual(detect("quiet", "proc /proc proc rw 0 0\n"), {"mode": "none", "live_disk": None})
            self.assertEqual(detect("boot=live", medium), {"mode": "backed", "live_disk": "/dev/sdb1"})
            self.assertEqual(detect("boot=live toram", ""), {"mode": "toram", "live_disk": None})
            self.assertEqual(detect("boot=live toram", medium), {"mode": "toram", "live_disk": "/dev/sdb1"})
            self.assertEqual(core.detect_live_medium(os.path.join(d, "no"), os.path.join(d, "no")),
                             {"mode": "none", "live_disk": None})
            dev, link = os.path.join(d, "sdc1"), os.path.join(d, "BOOTLE_LIVE")
            open(dev, "w").close()
            os.symlink(dev, link)
            detect("boot=live toram", "")
            self.assertEqual(core.detect_live_medium(cmd, mnt, link), {"mode": "toram", "live_disk": dev})
            with open(cmd, "w") as f:
                f.write("boot=live")
            self.assertEqual(core.detect_live_medium(cmd, mnt, link), {"mode": "none", "live_disk": None})

    def test_check_toram_usb_state(self):
        with tempfile.TemporaryDirectory() as d:
            sdb, sdc, link = os.path.join(d, "sdb1"), os.path.join(d, "sdc1"), os.path.join(d, "BOOTLE_LIVE")
            uuid = "2026-01-01-00-00-00-00"
            self.assertEqual(core.check_toram_usb_state(uuid, d, link), ("absent", None))
            open(sdb, "w").close()
            open(sdc, "w").close()
            os.symlink(sdb, link)  # another Bootle USB carries the label
            self.assertEqual(core.check_toram_usb_state(uuid, d, link), ("different", sdb))
            self.assertEqual(core.check_toram_usb_state("", d, link), ("exact", sdb))  # no bootle-meta: label fallback
            os.symlink(sdc, os.path.join(d, uuid))
            self.assertEqual(core.check_toram_usb_state(uuid, d, link), ("exact", sdc))  # back under a new name

    def test_find_disk_uuid_and_delayed_replug(self):
        with tempfile.TemporaryDirectory() as d:
            sdb, sdc, link = os.path.join(d, "sdb1"), os.path.join(d, "sdc1"), os.path.join(d, "BOOTLE_LIVE")
            uuids = os.path.join(d, "by-uuid")
            os.mkdir(uuids)
            open(sdb, "w").close()
            open(sdc, "w").close()
            self.assertEqual(core.find_disk_uuid("/dev/sdb", uuids), "")
            self.assertEqual(core.find_disk_uuid(None, uuids), "")
            self.assertEqual(core.find_disk_uuid("sdb", os.path.join(d, "missing")), "")
            os.symlink(sdc, os.path.join(uuids, "0000-1111"))  # another disk
            os.symlink(sdb, os.path.join(uuids, "x..y"))  # not a UUID name
            os.symlink(sdb, os.path.join(uuids, "B000-0000"))
            os.symlink(sdb, os.path.join(uuids, "A1B2-C3D4"))  # FAT32 serial, no ISO UUID link
            self.assertEqual(core.find_disk_uuid("/dev/sdb1", uuids), "A1B2-C3D4")
            uuid = core.find_disk_uuid("/dev/sdb", uuids)
            for name in os.listdir(uuids):
                os.unlink(os.path.join(uuids, name))
            os.symlink(sdc, link)
            # replug: the label link comes first, the UUID link only once udev's blkid is done (often >450 ms)
            self.assertEqual(core.check_toram_usb_state(uuid, uuids, link), ("different", sdc))
            os.symlink(sdc, os.path.join(uuids, uuid))
            self.assertEqual(core.check_toram_usb_state(uuid, uuids, link), ("exact", sdc))

    @staticmethod
    def _fake_usb_disk(root, disk, port, vid, pid, serial, mfr="", product=""):
        """<root>/sys/block/<disk>/device -> a scsi disk under the USB device <port> that holds the descriptor files."""
        usb = os.path.join(root, "sys/devices/pci0000:00/usb1", port)
        scsi = os.path.join(usb, port + ":1.0/host0/target0:0:0/0:0:0:0")
        os.makedirs(scsi)
        for name, value in (("idVendor", vid), ("idProduct", pid), ("serial", serial), ("manufacturer", mfr),
                            ("product", product)):
            if value is not None:
                with open(os.path.join(usb, name), "w") as f:
                    f.write(value + "\n")
        os.makedirs(os.path.join(root, "sys/block", disk))
        os.symlink(scsi, os.path.join(root, "sys/block", disk, "device"))

    def test_usb_hw_id_parse_read_match(self):
        hw = core.parse_usb_hw_id("vid=0781\npid=5583\nserial= 4C53\x1b[2J \nmanufacturer=SanDisk\nproduct=Ultra Fit\n"
                                  "vid=dead\njunk\n")
        self.assertEqual(hw, {"vid": "0781", "pid": "5583", "serial": "4C53[2J", "manufacturer": "SanDisk",
                              "product": "Ultra Fit"})
        self.assertEqual(len(core.parse_usb_hw_id("serial=" + "A" * 200)["serial"]), 63)
        self.assertEqual(core.format_usb_hw_label(hw), "SanDisk Ultra Fit (0781:5583)")
        self.assertEqual(core.format_usb_hw_label({"vid": "0781", "pid": "5583"}), "0781:5583")
        self.assertEqual(core.format_usb_hw_label({}), "")
        other = dict(hw, serial="OTHER")
        self.assertTrue(core.usb_hw_matches(hw, hw))
        self.assertFalse(core.usb_hw_matches(hw, other))
        self.assertTrue(core.usb_hw_matches(dict(hw, serial=""), other))  # original has no serial: vid/pid decide
        self.assertFalse(core.usb_hw_matches(hw, dict(hw, pid="5581")))
        self.assertFalse(core.usb_hw_matches({}, {}))
        with tempfile.TemporaryDirectory() as d:
            sys_block = os.path.join(d, "sys/block")
            self._fake_usb_disk(d, "sdb", "1-1", "0781", "5583", "4C53 ", "SanDisk", "Ultra Fit")
            self.assertEqual(core.read_disk_usb_hw_id("/dev/sdb1", sys_block), hw | {"serial": "4C53"})
            self.assertEqual(core.read_disk_usb_hw_id("..", sys_block)["vid"], "")
            vda = os.path.join(d, "sys/devices/pci0000:00/virtio1/block/vda")
            os.makedirs(vda)
            os.makedirs(os.path.join(sys_block, "vda"))
            os.symlink(vda, os.path.join(sys_block, "vda", "device"))
            self.assertEqual(core.read_disk_usb_hw_id("vda", sys_block)["vid"], "")  # VM disk: no USB parent

    def test_check_toram_usb_identity(self):
        uuid = "2026-01-01-00-00-00-00"
        with tempfile.TemporaryDirectory() as d:
            sys_block, uuids, link = os.path.join(d, "sys/block"), os.path.join(d, "by-uuid"), os.path.join(d, "LIVE")
            os.makedirs(sys_block)
            os.mkdir(uuids)
            orig = {"vid": "0781", "pid": "5583", "serial": "ORIG1", "manufacturer": "SanDisk", "product": "Ultra Fit"}
            args = (uuids, link, sys_block)
            self.assertEqual(core.check_toram_usb_identity(uuid, orig, *args), ("absent", None, ""))
            # clone of the same ISO on other hardware: udev gives it the UUID and label links
            self._fake_usb_disk(d, "sdc", "1-2", "0951", "1666", "CLONE", "Kingston", "DataTraveler")
            for name in ("sdc", "sdc1"):
                open(os.path.join(d, name), "w").close()
            os.symlink(os.path.join(d, "sdc1"), os.path.join(uuids, uuid))
            os.symlink(os.path.join(d, "sdc"), link)
            self.assertEqual(core.check_toram_usb_identity(uuid, orig, *args),
                             ("spoof", os.path.join(d, "sdc1"), "Kingston DataTraveler (0951:1666)"))
            # same model, other serial: still a clone
            self._fake_usb_disk(d, "sdd", "1-3", "0781", "5583", "OTHER", "SanDisk", "Ultra Fit")
            self.assertEqual(core.check_toram_usb_identity(uuid, orig, *args)[0], "spoof")
            # both sticks in at once, the links name the clone: the original still wins by hardware
            self._fake_usb_disk(d, "sdb", "1-1", "0781", "5583", "ORIG1", "SanDisk", "Ultra Fit")
            self.assertEqual(core.check_toram_usb_identity(uuid, orig, *args),
                             ("exact", "/dev/sdb", "SanDisk Ultra Fit (0781:5583)"))
            # VM: nothing pinned, the UUID check alone
            self.assertEqual(core.check_toram_usb_identity(uuid, {}, *args), ("exact", os.path.join(d, "sdc1"), ""))
        with tempfile.TemporaryDirectory() as d:
            sys_block, link = os.path.join(d, "sys/block"), os.path.join(d, "LIVE")
            os.makedirs(sys_block)
            open(os.path.join(d, "sdc"), "w").close()
            os.symlink(os.path.join(d, "sdc"), link)
            orig = {"vid": "0781", "pid": "5583", "serial": ""}
            self.assertEqual(core.check_toram_usb_identity(uuid, orig, d, link, sys_block)[:2],
                             ("different", os.path.join(d, "sdc")))  # another build: label only
            self.assertEqual(core.check_toram_usb_identity("", orig, d, link, sys_block)[:2],
                             ("spoof", os.path.join(d, "sdc")))  # UUID unknown: the label alone is not the original

    def test_bootle_meta(self):
        ram = core.parse_bootle_meta("version=1.4.2-beta\nschema=1\niso_uuid=2026-01-01-00-00-00-00\n")
        self.assertEqual(ram, {"version": "1.4.2-beta", "schema": 1, "iso_uuid": "2026-01-01-00-00-00-00"})
        self.assertEqual(core.parse_bootle_meta("iso_uuid=../../sda\nschema=x\njunk"),
                         {"version": "", "schema": 0, "iso_uuid": ""})
        usb = lambda v, s=1, u="2027-01-01-00-00-00-00": {"version": v, "schema": s, "iso_uuid": u}  # noqa: E731
        self.assertEqual(core.compare_bootle_meta(ram, dict(ram)), "exact")
        self.assertEqual(core.compare_bootle_meta(ram, usb("1.3.9")), "older_compat")
        self.assertEqual(core.compare_bootle_meta(ram, usb("v1.10.0")), "newer_compat")
        self.assertEqual(core.compare_bootle_meta(ram, usb("1.10.0", 2)), "incompatible")
        self.assertEqual(core.compare_bootle_meta(ram, usb("1.4.2")), "older_compat")  # same version, other build
        self.assertEqual(core.compare_bootle_meta(ram, usb("dev")), "unknown")
        with tempfile.TemporaryDirectory() as d:
            meta, legacy = os.path.join(d, "meta"), os.path.join(d, "uuid")
            self.assertEqual(core.read_ram_uuid(meta, legacy), "")
            with open(legacy, "w") as f:
                f.write("2026-01-01-00-00-00-00\n")
            self.assertEqual(core.read_ram_uuid(meta, legacy), "2026-01-01-00-00-00-00")

    def test_foreign_usb_banner_css(self):
        with open(os.path.join(GUI, "bootle_gui.css")) as f:
            css = f.read()
        self.assertIn(".live-usb-compat { background-color: #2c2210; border: 1px solid #d29922;", css)

    def test_kernel_power_fallback(self):
        for bad in ("halt", "", None):
            with mock.patch.object(core.ctypes, "CDLL") as cdll, mock.patch.object(core.os, "sync") as sync:
                with self.assertRaises(ValueError):
                    core.kernel_power_fallback(bad)
                cdll.assert_not_called()
                sync.assert_not_called()
        for action, cmd in (("reboot", 0x01234567), ("poweroff", 0x4321FEDC)):
            with mock.patch.object(core.ctypes, "CDLL") as cdll, mock.patch.object(core.os, "sync") as sync:
                cdll.return_value.reboot.return_value = 0
                core.kernel_power_fallback(action)
                sync.assert_called_once_with()
                cdll.assert_called_once_with(None, use_errno=True)
                cdll.return_value.reboot.assert_called_once_with(cmd)
        with mock.patch.object(core.ctypes, "CDLL") as cdll, mock.patch.object(core.os, "sync"), \
                mock.patch.object(core.ctypes, "get_errno", return_value=1):
            cdll.return_value.reboot.return_value = -1
            with self.assertRaises(OSError) as cm:
                core.kernel_power_fallback("reboot")
            self.assertEqual(cm.exception.errno, 1)

    def test_classify_usb_event(self):
        backed = {"mode": "backed", "live_disk": "/dev/sdb1"}
        toram = {"mode": "toram", "live_disk": "/dev/sdb"}
        none = {"mode": "none", "live_disk": None}

        def ev(action, devname):
            return {"action": action, "devname": devname, "devtype": "partition"}
        for info in (backed, toram, none):  # an external stick only refreshes the drive list
            for action in ("add", "remove", "change"):
                r = core.classify_usb_event(ev(action, "sdc1"), info)
                self.assertTrue(r["refresh_drives"])
                self.assertFalse(r["live_removed"] or r["live_reinserted"])
        r = core.classify_usb_event(ev("remove", "sdb1"), backed)
        self.assertEqual(r, {"refresh_drives": True, "live_removed": True, "live_reinserted": False, "toram": False})
        r = core.classify_usb_event(ev("remove", "/dev/sdb2"), toram)
        self.assertEqual(r, {"refresh_drives": True, "live_removed": True, "live_reinserted": False, "toram": True})
        r = core.classify_usb_event(ev("add", "sdb"), toram)
        self.assertTrue(r["live_reinserted"] and not r["live_removed"])
        r = core.classify_usb_event(ev("add", "sdb"), backed)  # the dead squashfs is not remounted
        self.assertFalse(r["live_reinserted"] or r["live_removed"])
        for info in (backed, toram):
            self.assertFalse(core.classify_usb_event(ev("change", "sdb"), info)["live_removed"])
        self.assertFalse(core.classify_usb_event(ev("remove", "sdb1"), none)["live_removed"])
        self.assertFalse(core.classify_usb_event(None, backed)["refresh_drives"])

    def test_live_usb_banner_css(self):
        with open(os.path.join(GUI, "bootle_gui.css")) as f:
            css = f.read()
        self.assertRegex(css, r"\.live-usb-banner\s*\{")
        self.assertRegex(css, r"\.live-usb-backed\s*\{[^}]*background-color: #2b1719[^}]*#f85149")
        self.assertRegex(css, r"\.live-usb-toram\s*\{[^}]*background-color: #162433[^}]*#58a6ff")
        with open(os.path.join(GUI, "bootle_gui.py")) as f:
            src = f.read()
        for cls in ("live-usb-banner", "live-usb-backed", "live-usb-toram"):
            self.assertIn(cls, src)


if __name__ == "__main__":
    unittest.main()
