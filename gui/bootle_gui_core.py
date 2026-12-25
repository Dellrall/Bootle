"""Pure-Python logic behind bootle-gui: parsers, verdict text, filters, command lines.

No GTK here, so every function runs headless under `make test-gui`. bootle-gui never
mounts or parses a disk itself: it runs `bootle` and reads what bootle writes, and all
of that output is treated as untrusted (sizes capped, types checked).
"""

import base64
import binascii
import collections
import csv
import ctypes
import datetime
import hashlib
import io
import itertools
import json
import math
import os
import re
import shlex
import shutil
import signal
import stat
import subprocess
import time

MAX_JSON_BYTES = 16 * 1024 * 1024
MAX_FINDINGS = 10000
MAX_DRIVES = 256
MAX_FIELD = 4096

SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
SEVERITY_RANK = {s: i for i, s in enumerate(SEVERITIES)}
FILTERS = ("all", "high", "medium", "low")

VERDICTS = ("CLEAN", "SUSPICIOUS", "THREATS", "INCOMPLETE")
ENGINES = ("MBR/VBR", "UEFI ESP", "Kernel LKM", "Initramfs", "Preload/users", "Packages", "Windows boot")

ENGINE_FRIENDLY = {
    "MBR/VBR": "Checking the boot sectors (MBR/VBR)",
    "UEFI ESP": "Checking UEFI boot files",
    "Kernel LKM": "Checking kernel modules",
    "Initramfs": "Checking the initramfs",
    "Preload/users": "Checking startup hooks and accounts",
    "Packages": "Checking system files against packages",
    "Windows boot": "Checking the Windows boot chain",
}

PROGRESS_RE = re.compile(r"\[(\d+)/(\d+)\]\s+Running\s+(.+?)\s+engine")
CASE_ID_RE = re.compile(r"[A-Za-z0-9_-]{1,50}")
DEV_RE = re.compile(r"/dev/[A-Za-z0-9._:+-]+(?:/[A-Za-z0-9._:+-]+)*")
SHA256_RE = re.compile(r"[0-9a-fA-F]{64}")
MD5_RE = re.compile(r"[0-9a-fA-F]{32}")
INSPECT_FILE_RE = re.compile(r"case_[A-Za-z0-9_-]{1,50}_inspect\.json")

MAX_PATH_ARG = 511          # char path[512] in bootle_context_t
MAX_META = {"--examiner": 63, "--evidence-number": 63, "--notes": 255}

SPLASH_READY_FILE = "/tmp/bootle-gui.ready"
SPLASH_PID_FILE = "/tmp/bootle-splash.pid"


class BootleDataError(ValueError):
    """bootle output that cannot be used (missing, too big, malformed)."""


# ---------- small helpers ----------

def _str(v, limit=MAX_FIELD):
    """A JSON field as a bounded str; anything that is not a string becomes ''."""
    return v[:limit] if isinstance(v, str) else ""


# C0/C1 controls, line and paragraph separators, bidi overrides and lone surrogates (GTK raises on those)
UNSAFE_LINE_RE = re.compile("[\x00-\x1f\x7f-\x9f\u2028-\u202e\u2066-\u2069\ud800-\udfff]")


def _line(v, limit=MAX_FIELD):
    """_str for text from the evidence that is shown on one line: what could fake a second one becomes \\n, \\x1b..."""
    return UNSAFE_LINE_RE.sub(lambda m: ascii(m[0])[1:-1], _str(v, limit))


def _int(v):
    return v if isinstance(v, int) and not isinstance(v, bool) and v >= 0 else 0


def _check_int_range(v, lo, hi, msg):
    """v if it is an int (not a bool) in lo..hi, else ValueError(msg)."""
    if isinstance(v, bool) or not isinstance(v, int) or not lo <= v <= hi:
        raise ValueError(msg)
    return v


def _sha256_or_empty(v):
    return v.lower() if isinstance(v, str) and SHA256_RE.fullmatch(v) else ""


def load_json_text(text):
    if isinstance(text, bytes):
        if len(text) > MAX_JSON_BYTES:
            raise BootleDataError("output too large")
        text = text.decode("utf-8", errors="replace")
    if len(text) > MAX_JSON_BYTES:
        raise BootleDataError("output too large")
    try:
        return json.loads(text)
    except (ValueError, RecursionError) as e:
        raise BootleDataError("not valid JSON: %s" % e.__class__.__name__) from None


def read_capped(path, limit=MAX_JSON_BYTES):
    try:
        with open(path, "rb") as f:
            data = f.read(limit + 1)
    except OSError as e:
        raise BootleDataError("cannot read %s: %s" % (path, e.strerror)) from None
    if len(data) > limit:
        raise BootleDataError("%s is larger than %d bytes" % (path, limit))
    return data


# ---------- case IDs ----------

def is_safe_case_id(case_id):
    """Mirror of case_id_is_safe() in src/case_reporter.c: 1-50 of A-Z a-z 0-9 _ -."""
    return isinstance(case_id, str) and CASE_ID_RE.fullmatch(case_id) is not None


def make_case_id(now=None, suffix=None):
    """Unique per scan: bootle refuses to overwrite an existing report."""
    t = time.localtime(now if now is not None else time.time())
    if suffix is None:
        suffix = os.urandom(2).hex()
    cid = "GUI-%s-%s" % (time.strftime("%Y%m%d-%H%M%S", t), suffix)
    assert is_safe_case_id(cid)
    return cid


# ---------- drives ----------

def is_safe_dev(dev):
    return isinstance(dev, str) and len(dev) < 128 and DEV_RE.fullmatch(dev) is not None and "/../" not in dev + "/"


def encryption_type(drive):
    """'bitlk', 'luks' or '' from a parsed drive."""
    text = (drive.get("fs_type", "") + " " + drive.get("kind", "")).lower()
    if "bitlocker" in text or "bitlk" in text:
        return "bitlk"
    if "luks" in text or drive.get("is_encrypted"):
        return "luks"
    return ""


def parse_drives(text):
    """`bootle --list-drives` JSON -> list of drive dicts. Rows with a bad device path are dropped."""
    doc = load_json_text(text)
    if not isinstance(doc, dict) or not isinstance(doc.get("drives"), list):
        raise BootleDataError("no \"drives\" list")
    out = []
    for d in doc["drives"][:MAX_DRIVES]:
        if not isinstance(d, dict) or not is_safe_dev(d.get("dev")):
            continue
        drive = {
            "dev": d["dev"],
            "name": _str(d.get("name"), 64) or os.path.basename(d["dev"]),
            "fs_type": _str(d.get("fs_type"), 64),
            "size": _str(d.get("size"), 32),
            "size_bytes": _int(d.get("size_bytes")),
            "label": _line(d.get("label"), 128),
            "uuid": _str(d.get("uuid"), 64),
            "kind": _str(d.get("kind"), 64),
        }
        for k in ("is_target", "is_boot_media", "is_removable", "is_encrypted"):
            drive[k] = d.get(k) is True
        drive["encryption"] = encryption_type(drive)
        drive["is_encrypted"] = drive["is_encrypted"] or bool(drive["encryption"])
        if not drive["kind"]:
            drive["kind"] = ("Encrypted (%s)" % ("BitLocker" if drive["encryption"] == "bitlk" else "LUKS")
                             if drive["is_encrypted"] else "Partition")
        out.append(drive)
    return out


def recommended_drive(drives):
    """Index of the drive to preselect: bootle's target, never the boot USB; else None."""
    for i, d in enumerate(drives):
        if d["is_target"] and not d["is_boot_media"]:
            return i
    return None


# ---------- progress ----------

def parse_progress(line):
    """'[3/7] Running Kernel LKM engine' -> (3, 7, 'Kernel LKM'); anything else -> None."""
    m = PROGRESS_RE.search(line)
    if not m:
        return None
    step, total = int(m.group(1)), int(m.group(2))
    if total <= 0 or total > 100 or step > total:
        return None
    return step, total, m.group(3)


def progress_text(step, total, engine):
    return "[%d/%d] %s..." % (step, total, ENGINE_FRIENDLY.get(engine, "Running " + engine))


# ---------- case report ----------

# Target OS and the machine that ran the scan; absent from older reports.
SYSTEM_FIELDS = ("target_os", "target_os_version", "target_os_build", "host_system", "host_cpu", "host_bios_vendor",
                 "host_bios_version", "host_bios_date")


def parse_report(text):
    """case_<id>.json (src/case_reporter.c) -> normalized dict. Unknown verdict -> INCOMPLETE."""
    doc = load_json_text(text)
    if not isinstance(doc, dict):
        raise BootleDataError("report is not a JSON object")
    meta = doc.get("case_metadata") if isinstance(doc.get("case_metadata"), dict) else {}
    summ = doc.get("findings_summary") if isinstance(doc.get("findings_summary"), dict) else {}
    verdict = _str(doc.get("verdict"), 32)
    rep = {
        "version": _str(doc.get("version"), 64),
        "verdict": verdict if verdict in VERDICTS else "INCOMPLETE",
        "metadata": {k: _str(v) for k, v in meta.items() if isinstance(k, str)},
        "total_threats": _int(summ.get("total_threats")),
        "highest_severity": _str(summ.get("highest_severity"), 16) or "NONE",
        "modules": [],
        "findings": [],
        "firmware": None,
        "evidence": parse_evidence(doc.get("evidence")),
        "inspect_file": "",
        "system": {k: _str(meta.get(k), 128) for k in SYSTEM_FIELDS},
    }
    rep["system"]["host_ram_mib"] = _int(meta.get("host_ram_mib"))
    inspect_file = _str(doc.get("inspect_file"), 128)
    if is_safe_inspect_file(inspect_file):
        rep["inspect_file"] = inspect_file
    status = doc.get("module_status") if isinstance(doc.get("module_status"), dict) else {}
    notes = doc.get("module_notes") if isinstance(doc.get("module_notes"), dict) else {}
    summ_keys = ("mbr_bootkit_threats", "uefi_bootkit_threats", "kernel_lkm_threats", "initramfs_script_threats",
                 "userland_preload_threats", "package_integrity_threats", "windows_boot_threats")
    for name, key in zip(ENGINES, summ_keys):
        rep["modules"].append({"name": name, "status": _str(status.get(name), 16) or "NOT_RUN",
                               "threats": _int(summ.get(key)), "note": _str(notes.get(name), 256)})
    findings = doc.get("findings") if isinstance(doc.get("findings"), list) else []
    for f in findings[:MAX_FINDINGS]:
        if not isinstance(f, dict):
            continue
        sev = _str(f.get("severity"), 16).upper()
        rep["findings"].append({
            "engine": _line(f.get("engine"), 64),
            "severity": sev if sev in SEVERITY_RANK else "INFO",
            "name": _line(f.get("name"), 512),
            "where": _line(f.get("where")),
            "rule": _line(f.get("rule"), 128),
            "hash": _line(f.get("hash"), 128),
            "detail": _line(f.get("detail")),
        })
    fw = doc.get("host_firmware")
    if isinstance(fw, dict):
        checks = fw.get("checks") if isinstance(fw.get("checks"), list) else []
        rep["firmware"] = {
            "uefi_boot": fw.get("uefi_boot") is True,
            "checks": [{"name": _str(c.get("name"), 128), "result": _str(c.get("result"), 16) or "unknown",
                        "detail": _str(c.get("detail"), 512)}
                       for c in checks[:64] if isinstance(c, dict)],
        }
    return rep


def load_report(report_dir, case_id):
    if not is_safe_case_id(case_id):
        raise BootleDataError("unsafe case ID")
    return parse_report(read_capped(os.path.join(report_dir, "case_%s.json" % case_id)))


def incomplete_report(reason):
    """What the GUI shows when no report could be read: never CLEAN."""
    return {"version": "", "verdict": "INCOMPLETE", "metadata": {}, "total_threats": 0,
            "highest_severity": "NONE", "modules": [], "findings": [], "firmware": None, "evidence": None,
            "inspect_file": "", "system": {}, "error": reason}


# ---------- verdict banner ----------

VERDICT_TEXT = {
    "READY": ("READY TO SCAN", "Pick a drive and press Scan. Bootle only reads it; nothing on the disk is changed."),
    "CLEAN": ("CLEAN", "Every check that applies to this system ran and found no sign of a rootkit or bootkit."),
    "SUSPICIOUS": ("SUSPICIOUS", "Bootle found unusual settings that legitimate software also makes; review each one."),
    "THREATS": ("THREATS DETECTED", "Bootle found signs of a rootkit, bootkit or backdoor; do not trust this system."),
    "INCOMPLETE": ("INCOMPLETE", "Some checks could not run, so Bootle cannot call this system clean."),
}


def verdict_display(report):
    """(css key, title, one-sentence summary, counts line) for the banner."""
    if report is None:
        title, text = VERDICT_TEXT["READY"]
        return "ready", title, text, ""
    v = report.get("verdict")
    v = v if v in VERDICTS else "INCOMPLETE"
    title, text = VERDICT_TEXT[v]
    if report.get("error"):
        text = "The scan did not finish (%s), so Bootle cannot call this system clean." % report["error"]
    c = severity_counts(report.get("findings", []))
    counts = "%d critical, %d high, %d medium, %d low" % (c["CRITICAL"], c["HIGH"], c["MEDIUM"], c["LOW"])
    return v.lower(), title, text, counts


def fingerprint_status(before, after):
    """('verified'|'mismatch'|'unavailable', pill text) from the first-MiB hashes."""
    ok_b = isinstance(before, str) and SHA256_RE.fullmatch(before) is not None
    ok_a = isinstance(after, str) and SHA256_RE.fullmatch(after) is not None
    if not (ok_b and ok_a):
        return "unavailable", "Disk fingerprint unavailable (folder scan or device not read)"
    if before.lower() == after.lower():
        return "verified", "Read-Only Verified: First 1 MiB SHA-256 unchanged"
    return "mismatch", "WARNING: First 1 MiB changed during the scan"


# ---------- findings ----------

def severity_counts(findings):
    c = {s: 0 for s in SEVERITIES}
    for f in findings:
        c[f["severity"] if f.get("severity") in c else "INFO"] += 1
    return c


def filter_counts(findings):
    c = severity_counts(findings)
    return {"all": len(findings), "high": c["CRITICAL"] + c["HIGH"], "medium": c["MEDIUM"], "low": c["LOW"] + c["INFO"]}


def finding_matches(f, sev_filter="all", query=""):
    sev = f.get("severity", "INFO")
    if sev_filter == "high" and sev not in ("CRITICAL", "HIGH"):
        return False
    if sev_filter == "medium" and sev != "MEDIUM":
        return False
    if sev_filter == "low" and sev not in ("LOW", "INFO"):
        return False
    q = (query or "").strip().lower()
    if not q:
        return True
    hay = " ".join(f.get(k, "") for k in ("name", "where", "rule", "engine", "detail", "hash", "severity")).lower()
    return all(word in hay for word in q.split())


def filter_findings(findings, sev_filter="all", query=""):
    out = [f for f in findings if finding_matches(f, sev_filter, query)]
    return sorted(out, key=lambda f: SEVERITY_RANK.get(f.get("severity"), len(SEVERITIES)))


ENGINE_CONTEXT = {
    "MBR/VBR": "the first sectors of the disk, which run before any operating system starts",
    "UEFI ESP": "the EFI System Partition, where the firmware loads the boot loader from",
    "Kernel LKM": "the kernel modules, which run with full control of the system",
    "Initramfs": "the initramfs, the small system that runs before the real root is mounted",
    "Preload/users": "startup hooks, preloaded libraries, services and user accounts",
    "Packages": "system files compared with what the package manager installed",
    "Windows boot": "the Windows boot chain (boot manager, drivers, registry autostarts)",
}


def explain_finding(f):
    """Plain-language 'What Bootle found' paragraph."""
    where = f.get("where") or "an unnamed location"
    ctx = ENGINE_CONTEXT.get(f.get("engine", ""), "the %s checks" % (f.get("engine") or "scan"))
    text = "%s, in %s. This was found while checking %s." % (f.get("name") or "A finding", where, ctx)
    if f.get("detail"):
        text += "\n\n" + f["detail"]
    return text


def next_step(f):
    """Suggested next step, by severity and then engine/rule family."""
    sev = f.get("severity", "INFO")
    engine = f.get("engine", "")
    rule = f.get("rule", "")
    if sev in ("CRITICAL", "HIGH"):
        if engine in ("MBR/VBR", "UEFI ESP") or rule.startswith(("MBR_", "UEFI_")):
            return ("Treat this machine as compromised below the operating system. Do not enter passwords on it. "
                    "Export the report, back up personal files from this live USB, then rebuild the boot area: "
                    "wipe and reinstall the OS, recreate the EFI partition, and turn Secure Boot on. "
                    "If it comes back after a reinstall, ask an expert to check the firmware.")
        if engine == "Kernel LKM" or rule.startswith(("LKM_", "BOOTLE_YARA")):
            return ("A kernel-level rootkit can hide files, processes and network traffic, so the installed system "
                    "cannot check itself. Export the report, copy your personal data from this live USB, "
                    "change your passwords from a different, clean device, and reinstall the operating system.")
        if engine == "Windows boot" or rule.startswith("WIN_"):
            return ("Do not boot Windows on this machine until it is cleaned. Export the report, copy your files "
                    "from this live USB, and reinstall Windows from official media (a reset may keep the infection). "
                    "Change account passwords from a clean device.")
        return ("Something was set up to give an attacker control or a hidden way back in. Export the report, "
                "copy your personal data, change passwords from a clean device and reinstall the system. "
                "If this is a work machine, contact your IT or security team before changing anything.")
    if sev == "MEDIUM":
        return ("Legitimate setups also do this (for example DKMS or vendor drivers, custom boot loaders, admin "
                "scripts). Check whether the owner or an admin installed it on purpose. If nobody recognizes it, "
                "look up the file or rule ID and treat it as suspicious.")
    if sev == "LOW":
        return "Usually harmless. Note it, and check it only if other findings point to the same file."
    return "Information only; no action is needed."


# ---------- command lines ----------

def build_list_drives_args(bootle, mock=False):
    return [bootle, "--list-drives"] + (["-m"] if mock else [])


def _scan_source(target, scan_dir):
    """['-t', dev] or ['-s', abs folder]; exactly one of the two."""
    if (target is None) == (scan_dir is None):
        raise ValueError("pass exactly one of target or scan_dir")
    if target is not None:
        if not is_safe_dev(target):
            raise ValueError("unsafe device path")
        return ["-t", target]
    return ["-s", os.path.abspath(scan_dir)]


def clean_meta(value, limit=255):
    """Case metadata for --examiner/--evidence-number/--notes: trimmed, capped; '' if unset. NUL rejected."""
    if value is None:
        return ""
    if not isinstance(value, str) or "\0" in value:
        raise ValueError("metadata must be text without NUL bytes")
    return " ".join(value.split())[:limit]


def validate_input_path(path):
    """An existing regular file bootle reads (--compare, --volatility, --inspect-file) -> absolute path."""
    if not isinstance(path, str) or not path.strip() or "\0" in path:
        raise ValueError("empty file path")
    p = os.path.abspath(path)
    if len(p) > MAX_PATH_ARG:
        raise ValueError("file path too long")
    if not os.path.isfile(p):
        raise ValueError("%s is not a readable file" % p)
    return p


def validate_output_path(path, target_dev=None, scan_dir=None):
    """Where a forensic tool may write -> resolved absolute path.

    Never under /dev, never a block device, never the target device, never inside the folder being
    scanned: bootle's outputs go to report storage or a local folder, not onto the evidence."""
    if not isinstance(path, str) or not path.strip() or "\0" in path:
        raise ValueError("empty output path")
    p = os.path.realpath(os.path.abspath(path))
    if len(p) > MAX_PATH_ARG:
        raise ValueError("output path too long")
    if p == "/dev" or p.startswith("/dev/"):
        raise ValueError("output must not be under /dev")
    try:
        if stat.S_ISBLK(os.stat(p).st_mode):
            raise ValueError("output must not be a block device")
    except OSError:
        pass
    if target_dev and p == os.path.realpath(target_dev):
        raise ValueError("output must not be the drive being scanned")
    if scan_dir:
        root = os.path.realpath(os.path.abspath(scan_dir))
        if p == root or p.startswith(root.rstrip("/") + "/"):
            raise ValueError("output must not be inside the folder being scanned")
    return p


def build_scan_args(bootle, report_dir, case_id, target=None, scan_dir=None,
                    quarantine=False, expert_firmware=False, mock=False,
                    examiner=None, evidence_number=None, notes=None, baseline_out=None,
                    compare_baseline=None, bodyfile_out=None, hashlist_out=None, volatility_in=None):
    if not is_safe_case_id(case_id):
        raise ValueError("unsafe case ID")
    args = [bootle, "-c"] + _scan_source(target, scan_dir)
    args += ["-p", report_dir, "--case-id", case_id]
    if quarantine:
        args.append("-q")
    if expert_firmware:
        args.append("-x")
    if mock:
        args.append("-m")
    for flag, value in (("--examiner", examiner), ("--evidence-number", evidence_number), ("--notes", notes)):
        value = clean_meta(value, MAX_META[flag])
        if value:
            args += [flag, value]
    for flag, path in (("--baseline", baseline_out), ("--bodyfile", bodyfile_out), ("--hashlist", hashlist_out)):
        if path:
            args += [flag, validate_output_path(path, target, scan_dir)]
    for flag, path in (("--compare", compare_baseline), ("--volatility", volatility_in)):
        if path:
            args += [flag, validate_input_path(path)]
    return args


# ---------- forensic tools (Expert > Case & Tools) ----------

def build_acquire_args(bootle, target_dev, image_path):
    """Raw read-only image of target_dev; the image never lands on the target."""
    return _output_tool(bootle, "--acquire", image_path, target_dev, None)


def build_undelete_args(bootle, target_dev, out_dir):
    """Deleted NTFS files of target_dev copied into out_dir (on Bootle storage or a local folder)."""
    return _output_tool(bootle, "--undelete", out_dir, target_dev, None)


def _output_tool(bootle, flag, out_path, target, scan_dir):
    return [bootle, "-c"] + _scan_source(target, scan_dir) + [flag, validate_output_path(out_path, target, scan_dir)]


def build_hashlist_args(bootle, out_path, target=None, scan_dir=None):
    return _output_tool(bootle, "--hashlist", out_path, target, scan_dir)


def build_bodyfile_args(bootle, out_path, target=None, scan_dir=None):
    return _output_tool(bootle, "--bodyfile", out_path, target, scan_dir)


def build_baseline_args(bootle, out_path, target=None, scan_dir=None):
    return _output_tool(bootle, "--baseline", out_path, target, scan_dir)


def build_compare_args(bootle, baseline_path, target=None, scan_dir=None):
    return [bootle, "-c"] + _scan_source(target, scan_dir) + ["--compare", validate_input_path(baseline_path)]


def bootle_cwd(bootle):
    """Repo checkout (bin/bootle beside rules/) runs from the repo so ./rules is found."""
    root = os.path.dirname(os.path.dirname(os.path.abspath(bootle)))
    return root if os.path.isdir(os.path.join(root, "rules")) else None


def default_bootle_bin(gui_dir):
    repo_bin = os.path.join(os.path.dirname(os.path.abspath(gui_dir)), "bin", "bootle")
    if os.access(repo_bin, os.X_OK):
        return repo_bin
    return shutil.which("bootle") or "/usr/local/bin/bootle"


def parse_version(text):
    m = re.search(r"Version:\s*(\S+)", text or "")
    return m.group(1)[:32] if m else ""


TERMINALS = ("xfce4-terminal", "x-terminal-emulator", "xterm")


def _find_terminal(which):
    """(name, path) of the first installed terminal in TERMINALS, or (None, None)."""
    for term in TERMINALS:
        path = which(term)
        if path:
            return term, path
    return None, None


def build_terminal_args(command, which=shutil.which):
    """Terminal running `command` (argv list), or a shell if None. None if no terminal is installed."""
    term, path = _find_terminal(which)
    if not path:
        return None
    if term == "xfce4-terminal":
        return [path, "--maximize"] + (["-e", shlex.join(command)] if command else [])
    if term == "xterm":
        return [path, "-maximized"] + (["-e"] + command if command else [])
    return [path] + (["-e"] + command if command else [])


def screensaver_idle_seconds(env=None):
    """Idle seconds before the screensaver starts: BOOTLE_SCREENSAVER_IDLE, default 300, 0 = starts off.
    Invalid, negative or over-a-day values fall back to 300, as in the TUI."""
    v = (os.environ if env is None else env).get("BOOTLE_SCREENSAVER_IDLE", "").strip()
    try:
        s = int(v) if v else 300
    except ValueError:
        return 300
    return s if 0 <= s <= 86400 else 300


def build_screensaver_args(screensaver_bin=None, which=shutil.which):
    """Fullscreen terminal running bootle-screensaver (screensaver_bin if executable, else from PATH); None if
    the screensaver or every terminal is missing."""
    ss = screensaver_bin if screensaver_bin and os.access(screensaver_bin, os.X_OK) else which("bootle-screensaver")
    term, path = _find_terminal(which) if ss else (None, None)
    if not path:
        return None
    if term == "xfce4-terminal":
        return [path, "--fullscreen", "--hide-menubar", "--hide-borders", "--hide-scrollbar",
                "--title=Bootle Screensaver", "-e", shlex.quote(ss)]
    if term == "xterm":
        return [path, "-fullscreen", "-e", ss]
    return [path, "-e", ss]


def build_tui_args(bootle, mock=False, which=shutil.which, expert=False):
    cmd = [bootle] + (["-m"] if mock else []) + (["--expert"] if expert else [])
    return build_terminal_args(cmd, which)


def power_args(action, mock=False):
    """systemctl argv for 'reboot'/'poweroff'; None in mock mode so a test run can never act on the host."""
    if mock or action not in ("reboot", "poweroff"):
        return None
    return ["systemctl", action]


def mapper_name(dev):
    return "bootle_" + re.sub(r"[^A-Za-z0-9_-]", "_", os.path.basename(dev))[:40]


def build_unlock_commands(drive):
    """(blockdev argv, cryptsetup argv, /dev/mapper path). The passphrase goes on stdin (--key-file=-)."""
    dev = drive.get("dev")
    if not is_safe_dev(dev):
        raise ValueError("unsafe device path")
    kind = drive.get("encryption") or encryption_type(drive)
    if not kind:
        raise ValueError("drive is not encrypted")
    name = mapper_name(dev)
    crypt = ["cryptsetup", "open", "--readonly"]
    if kind == "bitlk":
        crypt += ["--type", "bitlk"]
    crypt += ["--key-file=-", dev, name]
    return ["blockdev", "--setro", dev], crypt, "/dev/mapper/" + name


MAPPER_NAME_RE = re.compile(r"[A-Za-z0-9._-]{1,127}")


def is_raid_member(drive):
    text = (drive.get("fs_type", "") + " " + drive.get("kind", "")).lower()
    return "raid" in text  # also covers linux_raid_member


def build_assemble_raid_args(bootle, target_dev):
    if not is_safe_dev(target_dev):
        raise ValueError("unsafe device path")
    return [bootle, "--assemble-raid", target_dev]


def build_close_luks_args(bootle, mapper):
    if not (isinstance(mapper, str) and MAPPER_NAME_RE.fullmatch(mapper)
            and not mapper.startswith("-") and mapper not in (".", "..")):
        raise ValueError("unsafe mapper name")
    return [bootle, "--close-luks", mapper]


def build_import_rules_args(bootle, src_dir, persist_dir=None):
    return [bootle, "--import-rules", src_dir] + (["-p", persist_dir] if persist_dir else [])


def import_rules_error(rc, stdout, stderr=""):
    """Why bootle --import-rules failed and what it installed: its own "error" text, else its raw output."""
    try:
        msg = json.loads(stdout)["error"]
        if isinstance(msg, str) and msg:
            return msg[:MAX_FIELD]
    except (ValueError, KeyError, TypeError):
        pass
    return (stdout + stderr).strip()[-MAX_FIELD:] or "bootle exited with status %d" % rc


def check_airgap_status(sys_net="/sys/class/net"):
    """{"airgapped": True, False or None (could not tell), "up_ifaces": [...]} from every interface but lo.
    Some drivers (tun, ppp) never report operstate "up": "unknown" counts as up when IFF_UP is set."""
    def attr(name, key):
        with open(os.path.join(sys_net, name, key)) as f:
            return f.read(32).strip()
    try:
        names = sorted(os.listdir(sys_net))
    except OSError:
        return {"airgapped": None, "up_ifaces": []}
    up, unread = [], False
    for name in names:
        if name == "lo":
            continue
        try:
            state = attr(name, "operstate")
        except (FileNotFoundError, NotADirectoryError):  # unplugged while we look, or the bonding_masters file
            continue
        except OSError:
            unread = True
            continue
        try:
            if state == "up" or state == "unknown" and int(attr(name, "flags"), 16) & 1:
                up.append(name)
        except (OSError, ValueError):
            unread = True
    return {"airgapped": False if up else None if unread else True, "up_ifaces": up}


def passphrase_stdin(passphrase):
    """Bytes for cryptsetup --key-file=-: read whole, so no trailing newline."""
    return passphrase.encode("utf-8")


# ---------- report storage (BOOTLE_DATA) ----------

STORAGE_STATES = ("unlocked", "locked", "unavailable")
STORAGE_HELPER = "/usr/local/sbin/bootle-storage"
STORAGE_PASSPHRASE_MAX = 512  # PASSPHRASE_MAX in src/main.c
STORAGE_ACTIONS = {"status": "--storage-status", "unlock": "--storage-unlock", "lock": "--storage-lock"}


def _abs_path_field(v):
    p = _str(v, 512)
    if p and (not p.startswith("/") or "\0" in p or "/../" in p + "/"):
        raise BootleDataError("unsafe path in storage status")
    return p


def parse_storage_status(text):
    """`bootle --storage-status|--storage-unlock|--storage-lock` JSON -> dict."""
    doc = load_json_text(text)
    if not isinstance(doc, dict) or doc.get("state") not in STORAGE_STATES:
        raise BootleDataError("not a storage status")
    dev = _str(doc.get("dev"), 128)
    if dev and not is_safe_dev(dev):
        raise BootleDataError("unsafe storage device path")
    return {"state": doc["state"], "dev": dev, "encrypted": doc.get("encrypted") is True,
            "mount_point": _abs_path_field(doc.get("mount_point")), "cases_dir": _abs_path_field(doc.get("cases_dir")),
            "can_create": doc.get("can_create") is True}


def unknown_storage():
    """What the GUI assumes when bootle cannot report storage: RAM only."""
    return {"state": "unavailable", "dev": "", "encrypted": False, "mount_point": "", "cases_dir": "",
            "can_create": False}


def build_storage_args(bootle, action):
    if action not in STORAGE_ACTIONS:
        raise ValueError("unknown storage action")
    return [bootle, STORAGE_ACTIONS[action]]


def fetch_storage_status(bootle, cwd=None, timeout=15, action="status"):
    """Fresh `bootle --storage-status` (or unlock without a passphrase) -> dict, or None when bootle fails
    (callers keep what they had)."""
    try:
        r = subprocess.run(build_storage_args(bootle, action), input=b"", capture_output=True, timeout=timeout,
                           cwd=cwd)
        return parse_storage_status(r.stdout) if r.returncode == 0 else None
    except (OSError, subprocess.SubprocessError, BootleDataError):
        return None


def should_auto_unlock(storage):
    """Plain (unencrypted) BOOTLE_DATA is mounted without asking, as the TUI does."""
    return bool(storage) and storage["state"] == "locked" and not storage["encrypted"]


def storage_passphrase_stdin(passphrase):
    """Bytes for `bootle --storage-unlock`, which reads one line: no newline, CR or NUL, at most 512 bytes."""
    data = passphrase_stdin(passphrase)
    if not data or len(data) > STORAGE_PASSPHRASE_MAX or any(c in data for c in b"\n\r\0"):
        raise ValueError("passphrase must be one line of 1-%d bytes" % STORAGE_PASSPHRASE_MAX)
    return data


def storage_display(storage):
    """(css key, header button text, Export card hint)."""
    state = (storage or {}).get("state")
    if state == "unlocked":
        return "unlocked", "USB Storage", "Saves to USB storage (%s)" % storage["cases_dir"]
    if state == "locked":
        return "locked", "Unlock Storage", "RAM only \u2014 unlock USB storage or pick a folder"
    return "unavailable", "RAM Only", "RAM only \u2014 pick a folder to keep the report"


def build_create_storage_args(which=shutil.which):
    """Terminal running bootle-storage create (F4 in the TUI), paused so its result stays readable."""
    script = "%s create; read -rp 'Press Enter to close this window. ' _" % STORAGE_HELPER
    return build_terminal_args(["bash", "-c", script], which)


# ---------- binary inspector (src/inspect.c JSON) ----------

INSPECT_MAX_BYTES = 256 * 1024
INSPECT_MAX_REGIONS = 32
INSPECT_BLOCK = 4096
INSPECT_MAX_B64 = 4 * ((INSPECT_MAX_BYTES + 2) // 3)
INSPECT_MAX_IMPORTS = 128
INSPECT_ARCHES = ("x86_64", "i386", "arm64", "arm", "riscv", "mbr16", "")
MAX_INSPECT_JSON = 1024 * 1024
MAX_FILE_OFFSET = (1 << 63) - 1  # --inspect-offset is a uint64; offsets past int64 are no real file


def _finite(v, lo, hi):
    """Clamp a JSON number to lo..hi; bools, NaN and infinities become lo."""
    if isinstance(v, bool) or not isinstance(v, (int, float)) or not math.isfinite(v):
        return lo
    return min(max(float(v), lo), hi)


def is_safe_inspect_file(name):
    return isinstance(name, str) and INSPECT_FILE_RE.fullmatch(name) is not None


def parse_inspect(text):
    """case_<id>_inspect.json or `bootle --inspect-file` JSON -> dict with the sample as bytes."""
    doc = load_json_text(text)
    if not isinstance(doc, dict):
        raise BootleDataError("inspect data is not a JSON object")
    b64 = doc.get("data_b64", "")
    if not isinstance(b64, str) or len(b64) > INSPECT_MAX_B64:
        raise BootleDataError("inspect sample missing or too large")
    try:
        data = base64.b64decode(b64, validate=True)[:INSPECT_MAX_BYTES]
    except (binascii.Error, ValueError):
        raise BootleDataError("inspect sample is not valid Base64") from None
    sha, md5 = _str(doc.get("sha256"), 64), _str(doc.get("md5"), 32)
    regions = doc.get("regions") if isinstance(doc.get("regions"), list) else []
    blocks = doc.get("block_entropy") if isinstance(doc.get("block_entropy"), list) else []
    imports = doc.get("imports") if isinstance(doc.get("imports"), list) else []
    arch, entry = _str(doc.get("arch"), 16), doc.get("entry_offset")
    return {
        "path": _line(doc.get("path")),  # as findings spell it, for inspect_matches
        "format": _str(doc.get("format"), 64) or "unknown",
        "file_size": _int(doc.get("file_size")),
        "hashed_len": _int(doc.get("hashed_len")),
        "sha256": _sha256_or_empty(sha),
        "md5": md5.lower() if MD5_RE.fullmatch(md5) else "",
        "regions_total": _int(doc.get("regions_total")),
        "regions": [{"name": _str(r.get("name"), 64), "offset": _int(r.get("offset")), "size": _int(r.get("size")),
                     "exec": r.get("exec") is True, "entropy": _finite(r.get("entropy"), 0.0, 8.0)}
                    for r in regions[:INSPECT_MAX_REGIONS] if isinstance(r, dict)],
        "block_size": _int(doc.get("block_size")) or INSPECT_BLOCK,
        "block_entropy": [_finite(b, 0.0, 8.0) for b in blocks[:INSPECT_MAX_BYTES // INSPECT_BLOCK]],
        "sample_offset": min(_int(doc.get("sample_offset")), MAX_FILE_OFFSET),
        "arch": arch if arch in INSPECT_ARCHES else "",
        "entry_offset": _signed(entry, -1, MAX_FILE_OFFSET) if type(entry) is int else -1,
        "signer": _str(doc.get("signer"), 128),
        "imports_total": _int(doc.get("imports_total")),
        "imports": list(itertools.islice((i[:128] for i in imports if isinstance(i, str)), INSPECT_MAX_IMPORTS)),
        "sample_len": len(data),
        "data": data,
    }


def load_inspect(report_dir, inspect_file):
    """The inspect JSON a scan wrote beside its report; only a bare case_<id>_inspect.json name is accepted."""
    if not is_safe_inspect_file(inspect_file):
        raise BootleDataError("unsafe inspect file name")
    return parse_inspect(read_capped(os.path.join(report_dir, inspect_file), MAX_INSPECT_JSON))


def inspect_matches(finding, inspect):
    """True when the captured sample is this finding's file: same SHA-256, or its path ends with the location."""
    if not finding or not inspect:
        return False
    if inspect["sha256"] and (finding.get("hash") or "").lower() == inspect["sha256"]:
        return True
    where = finding.get("where") or ""
    return where.startswith("/") and (inspect["path"] == where or inspect["path"].endswith(where))


def build_inspect_file_args(bootle, path, offset=0):
    """bootle --inspect-file <path> [--inspect-offset <offset>]: bootle reads the file, never bootle-gui."""
    if not isinstance(path, str) or not path or "\0" in path:
        raise ValueError("empty file path")
    _check_int_range(offset, 0, MAX_FILE_OFFSET, "offset must be a non-negative integer")
    args = [bootle, "--inspect-file", os.path.abspath(path)]
    return args + ["--inspect-offset", str(offset)] if offset else args


HEX_ADDR_WIDTH = 8
_ASCII_TRANS = bytes(b if 0x20 <= b < 0x7f else 0x2e for b in range(256))


def hex_row(data, off, base_offset=0):
    """One row as inspect_hex_row() in src/inspect.c prints it, addressed by absolute file offset."""
    chunk = data[off:off + 16]
    hexs = "".join(("%02x " % chunk[i] if i < len(chunk) else "   ") + (" " if i == 7 else "") for i in range(16))
    text = "".join(chr(b) if 0x20 <= b < 0x7f else "." for b in chunk)
    return "%08x  %s |%s|" % (base_offset + off, hexs, text)


def format_hex_lines(data, base_offset=0, max_bytes=INSPECT_MAX_BYTES):
    raw = bytes(data[:max_bytes])
    n = len(raw)
    if not n:
        return []
    ascii_all = raw.translate(_ASCII_TRANS).decode("ascii")
    mv = memoryview(raw)
    full = n & ~15
    lines = [
        "%08x  %s  %s  |%s|" % (
            base_offset + off,
            mv[off:off + 8].hex(" "),
            mv[off + 8:off + 16].hex(" "),
            ascii_all[off:off + 16],
        )
        for off in range(0, full, 16)
    ]
    if full < n:
        lines.append(hex_row(raw, full, base_offset))
    return lines


def hex_addr_width(base_offset, data_len):
    """Digits of the row address: 8, or more once the last row's offset passes 0xffffffff."""
    return max(HEX_ADDR_WIDTH, len("%x" % (base_offset + max(0, data_len - 1))))


def hex_byte_cols(i, addr_width=HEX_ADDR_WIDTH):
    """(hex column, ASCII column) of byte i (0..15) in a hex_row line."""
    return addr_width + 2 + 3 * i + (i >= 8), addr_width + 2 + 51 + i


def hex_cursor_to_rel_offset(line_index, col_index, data_len, addr_width=HEX_ADDR_WIDTH):
    """Byte index in data under a cursor at (line, column) of format_hex_lines text; clamped to 0..data_len-1."""
    if data_len <= 0:
        return 0
    hex_start, ascii_start = hex_byte_cols(0, addr_width)
    c = col_index - hex_start
    if col_index >= ascii_start:
        i = col_index - ascii_start
    elif c >= 24:          # the extra gap after byte 7 belongs to byte 7
        i = (c - 1) // 3
    else:
        i = max(0, c) // 3
    rel = max(0, line_index) * 16 + min(max(i, 0), 15)
    return min(rel, data_len - 1)


def rel_offset_to_hex_cursor(rel_off, addr_width=HEX_ADDR_WIDTH):
    """(line, hex column, ASCII column) of byte rel_off in format_hex_lines text."""
    rel_off = max(0, int(rel_off))
    hex_col, ascii_col = hex_byte_cols(rel_off % 16, addr_width)
    return rel_off // 16, hex_col, ascii_col


def page_offset_for(abs_offset, page_size=INSPECT_MAX_BYTES):
    return (max(0, int(abs_offset)) // page_size) * page_size


OFFSET_RES = (re.compile(r"0x([0-9a-f]+)"), re.compile(r"([0-9a-f]+)h"), re.compile(r"([0-9]+)"))


def parse_offset(text):
    """'512', '0x7c00' or '7c00h' -> int; anything else (negative, empty, '0b1', '1_0') raises ValueError."""
    t = (text or "").strip().lower() if isinstance(text, str) else ""
    for base, rx in zip((16, 16, 10), OFFSET_RES):
        m = rx.fullmatch(t)
        if m and len(m.group(1)) <= 20:
            v = int(m.group(1), base)
            if v <= MAX_FILE_OFFSET:
                return v
            break
    raise ValueError("not an offset: use decimal (512) or hex (0x7c00)")


MAX_PATTERN = 64


def parse_hex_pattern(text):
    """'55 aa', '4d5a9000', '0x55,0xaa', '55:aa' -> bytes (at most 64); malformed raises ValueError."""
    if not isinstance(text, str):
        raise ValueError("empty hex pattern")
    parts = [p[2:] if p.lower().startswith("0x") else p for p in re.split(r"[\s,:]+", text.strip()) if p]
    digits = "".join(parts)
    if not digits:
        raise ValueError("empty hex pattern")
    if not re.fullmatch(r"[0-9a-fA-F]+", digits) or any(len(p) % 2 for p in parts):
        raise ValueError("hex pattern must be pairs of hex digits, like 55 aa")
    if len(digits) > MAX_PATTERN * 2:
        raise ValueError("hex pattern is longer than %d bytes" % MAX_PATTERN)
    return bytes.fromhex(digits)


def find_bytes(data, query, hex_mode=True, base_offset=0, max_matches=500):
    """([(abs_offset, length)], truncated): hex pattern, or case-insensitive ASCII; overlapping matches count."""
    if hex_mode:
        needle, hay = parse_hex_pattern(query), bytes(data)
    else:
        needle = (query or "").encode("utf-8") if isinstance(query, str) else b""
        if not needle or len(needle) > MAX_PATTERN:
            raise ValueError("search text must be 1 to %d bytes" % MAX_PATTERN)
        needle, hay = needle.lower(), bytes(data).lower()
    matches, pos = [], hay.find(needle)
    while pos >= 0:
        if len(matches) >= max_matches:
            return matches, True
        matches.append((base_offset + pos, len(needle)))
        pos = hay.find(needle, pos + 1)
    return matches, False


def section_for_offset(regions, abs_offset):
    for r in regions or ():
        if r["offset"] <= abs_offset < r["offset"] + r["size"]:
            return r["name"]
    return ""


def decode_at_offset(data, rel_off, base_offset=0, regions=()):
    """Values of the bytes at data[rel_off]: little-endian ints, or '-' when fewer bytes remain."""
    def num(n, signed=False):
        if not 0 <= rel_off <= len(data) - n:
            return "-"
        v = int.from_bytes(data[rel_off:rel_off + n], "little", signed=signed)
        return "%d" % v if signed else "%d (0x%0*x)" % (v, n * 2, v)
    b = data[rel_off] if 0 <= rel_off < len(data) else None
    return {"offset": base_offset + rel_off, "section": section_for_offset(regions, base_offset + rel_off),
            "uint8": num(1), "int8": num(1, True), "uint16_le": num(2), "uint32_le": num(4), "uint64_le": num(8),
            "ascii": chr(b) if b is not None and 0x20 <= b < 0x7f else "."}


# ---------- read-only disassembly of the captured sample (python3-capstone) ----------

DISASM_MAX_INSNS = 4096
DISASM_MAX_INPUT = 16 * 1024
MBR_LOAD_ADDR = 0x7c00
NO_CAPSTONE = "python3-capstone is not installed; disassembly is unavailable on this host."
# arch -> ((arch constant names, newest first), mode constant name)
CS_ARCHES = {"x86_64": (("CS_ARCH_X86",), "CS_MODE_64"), "i386": (("CS_ARCH_X86",), "CS_MODE_32"),
             "mbr16": (("CS_ARCH_X86",), "CS_MODE_16"), "arm64": (("CS_ARCH_ARM64", "CS_ARCH_AARCH64"), "CS_MODE_ARM"),
             "arm": (("CS_ARCH_ARM",), "CS_MODE_ARM"), "riscv": (("CS_ARCH_RISCV",), "CS_MODE_RISCV64")}


def disasm_address(arch, abs_offset):
    """Shown address: the file offset, except an mbr16 boot sector (offset < 512), shown where the BIOS
    loads it (0x7c00 + offset)."""
    return MBR_LOAD_ADDR + abs_offset if arch == "mbr16" and abs_offset < 512 else abs_offset


def disassemble_sample(data, arch, sample_offset=0, start_offset=None, max_insns=256, capstone_mod=None):
    """Disassemble up to max_insns instructions of the in-memory sample, at most 16 KiB of it, from start_offset
    (absolute file offset; None = sample_offset). Never reads a file and never raises on hostile bytes."""
    start = sample_offset if start_offset is None else start_offset
    res = {"available": False, "error": "", "arch": arch, "start": start, "rows": []}
    cs = capstone_mod
    if cs is None:
        try:
            import capstone as cs
        except ImportError:
            cs = None
    if cs is None:
        res["error"] = NO_CAPSTONE
        return res
    res["available"] = True
    spec = CS_ARCHES.get(arch)
    cs_arch = next((getattr(cs, n) for n in spec[0] if hasattr(cs, n)), None) if spec else None
    cs_mode = getattr(cs, spec[1], None) if spec else None
    if cs_arch is None or cs_mode is None:
        res["error"] = ("Unknown architecture: disassembly needs a PE, ELF or MBR sample." if not arch else
                        "This Capstone build cannot disassemble %s." % arch)
        return res
    if isinstance(start, bool) or not isinstance(start, int) or not sample_offset <= start < sample_offset + len(data):
        res["error"] = "Offset is outside the captured bytes (0x%x - 0x%x)." % (
            sample_offset, sample_offset + max(0, len(data) - 1))
        return res
    rel = start - sample_offset
    code = bytes(data[rel:rel + DISASM_MAX_INPUT])
    try:
        md = cs.Cs(cs_arch, cs_mode)
        for insn in itertools.islice(md.disasm(code, disasm_address(arch, start)), max(0, min(max_insns,
                                                                                               DISASM_MAX_INSNS))):
            res["rows"].append({"addr": "0x%x" % insn.address, "bytes": " ".join("%02x" % b for b in insn.bytes),
                                "mnemonic": _str(insn.mnemonic, 32), "op_str": _str(insn.op_str, 256)})
    except Exception as e:  # CsError, or a Capstone build without this arch: report it, never crash the GUI
        res["error"] = "Capstone could not disassemble %s: %s" % (arch, e)
        return res
    if not res["rows"]:
        res["error"] = "No valid %s instructions at 0x%x." % (arch, start)
    return res


def extract_strings(data, base_offset=0, min_len=4, max_strings=2000):
    """[(absolute offset, text)] of printable ASCII runs of at least min_len bytes."""
    found = re.finditer(rb"[\x20-\x7e]{%d,}" % max(1, int(min_len)), bytes(data[:INSPECT_MAX_BYTES]))
    return [(base_offset + m.start(), m.group().decode("ascii")[:MAX_FIELD])
            for m in itertools.islice(found, max_strings)]


def filter_strings(rows, query):
    q = (query or "").strip().lower()
    return [r for r in rows if q in r[1].lower()] if q else list(rows)


def entropy_level(bits):
    """Heat tag for bits/byte: packed or encrypted data sits above 7.2."""
    bits = _finite(bits, 0.0, 8.0)
    if bits > 7.2:
        return "packed"
    if bits >= 6.0:
        return "high"
    if bits >= 4.0:
        return "mid"
    return "low"


def human_size(n):
    for unit in ("bytes", "KiB", "MiB", "GiB"):
        if n < 1024 or unit == "GiB":
            return "%d %s" % (n, unit) if unit == "bytes" else "%.1f %s" % (n, unit)
        n /= 1024.0


# ---------- evidence (TUI Page 4) ----------

def _signed(v, lo=-1, hi=1 << 31):
    return min(max(v, lo), hi) if isinstance(v, int) and not isinstance(v, bool) else 0


def parse_evidence(ev):
    """The report's "evidence" object -> dict, or None when the report has none (older bootle, or null)."""
    if not isinstance(ev, dict):
        return None
    read = ev.get("engines_read") if isinstance(ev.get("engines_read"), dict) else {}
    engines = {}
    for name in ENGINES:
        d = read.get(name)
        if isinstance(d, dict):
            engines[name] = {k: (_str(v, 64) if isinstance(v, str) else _signed(v, 0))
                             for k, v in list(d.items())[:16] if isinstance(k, str)}
    return {
        "target_dev": _str(ev.get("target_dev"), 256),
        "scan_root": _str(ev.get("scan_root"), 512),
        "mounted": ev.get("mounted") is True,
        "esp_dev": _str(ev.get("esp_dev"), 256),
        "quarantined": _signed(ev.get("quarantined")),  # -1: the archive could not be finished
        "quarantine_zip": _str(ev.get("quarantine_zip"), 512),
        "measured_note": _str(ev.get("measured_note"), 512),
        "engines_read": engines,
    }


def format_evidence_engines(engines_read):
    """[(engine, what it read)] in src/tui/pane.c Page 4 wording."""
    rows = []
    for name in ENGINES:
        d = (engines_read or {}).get(name)
        if d is None:
            continue
        g = lambda k: d.get(k, 0)  # noqa: E731
        if name == "MBR/VBR":
            text = "%d sectors, %d VBRs; boot code: %s" % (g("sectors"), g("vbrs"), d.get("bootloader_name") or "unknown")
        elif name == "UEFI ESP":
            text = "%d EFI files" % g("efi_files")
        elif name == "Kernel LKM":
            text = "%d modules" % g("modules")
        elif name == "Initramfs":
            text = "%d archives (%s), %d files, %d scripts" % (g("segments"), d.get("compression") or "-",
                                                               g("files"), g("scripts"))
        elif name == "Preload/users":
            text = "%d files" % g("files")
        elif name == "Packages":
            text = "%d packages, %d files hashed, %d missing, %d unreadable" % (
                g("packages_checked"), g("files_checked"), g("files_missing"), g("files_unreadable"))
        else:
            text = "%d files, %d boot-start drivers, %d unsigned, %d third-party, %d not checked" % (
                g("files_checked"), g("boot_start"), g("unsigned"), g("third_party"), g("not_checked"))
        rows.append((name, text))
    return rows


def evidence_rows(report):
    """Page 4 key/value rows: [(label, value, tone)], tone one of ok/bad/warn/muted/text. [] without evidence."""
    ev = (report or {}).get("evidence")
    if not ev:
        return []
    meta = report.get("metadata", {})
    before, after = meta.get("target_first_mib_sha256_before", ""), meta.get("target_first_mib_sha256_after", "")
    state = fingerprint_status(before, after)[0]
    first = {"verified": ("unchanged by the scan", "ok"), "mismatch": ("CHANGED during the scan", "bad"),
             "unavailable": ("not checked (could not read the disk)", "warn")}[state]
    q = ev["quarantined"]
    if q < 0:
        quar = ("archive could not be finished", "bad")
    elif ev["quarantine_zip"]:
        quar = ("%d file%s in %s" % (q, "" if q == 1 else "s", ev["quarantine_zip"]), "warn")
    else:
        quar = ("nothing exported (off, or nothing flagged)", "muted")
    return [
        ("Target", ev["target_dev"] or "-", "text"),
        ("Scanned at", (ev["scan_root"] or "-") + (" (mounted read-only by Bootle)" if ev["mounted"] else ""), "text"),
        ("EFI partition", ev["esp_dev"] or "none found", "text" if ev["esp_dev"] else "muted"),
        ("First 1 MiB", first[0], first[1]),
        ("SHA-256 before", before or "-", "muted"),
        ("SHA-256 after", after or "-", "muted"),
        ("Quarantine", quar[0], quar[1]),
        ("Measured boot", ev["measured_note"] or "not checked", "text"),
    ] + system_rows(report)


def system_rows(report):
    """Target OS, Host Hardware and BIOS / Firmware rows, only those the report carries."""
    sy = (report or {}).get("system") or {}
    g = lambda k: sy.get(k) or ""  # noqa: E731
    rows = []
    os_text = " ".join(x for x in (g("target_os"), g("target_os_version")) if x)
    if g("target_os_build"):
        os_text = (os_text or "unknown") + ", build " + g("target_os_build")
    if os_text:
        rows.append(("Target OS", os_text, "text"))
    ram = sy.get("host_ram_mib") or 0
    hw = " / ".join(x for x in (g("host_system"), g("host_cpu"), "%d MiB RAM" % ram if ram else "") if x)
    if hw:
        rows.append(("Host Hardware", hw, "text"))
    bios = " ".join(x for x in (g("host_bios_vendor"), g("host_bios_version")) if x)
    if g("host_bios_date"):
        bios = (bios or "unknown") + " (" + g("host_bios_date") + ")"
    if bios:
        rows.append(("BIOS / Firmware", bios, "text"))
    return rows


def evidence_engine_rows(report):
    """[(engine, status, what it read)]: the read summary only for engines that ran OK, else the engine note."""
    ev = (report or {}).get("evidence")
    read = dict(format_evidence_engines(ev["engines_read"])) if ev else {}
    return [(m["name"], m["status"], read.get(m["name"], "") if m["status"] == "OK" else m["note"])
            for m in (report or {}).get("modules", [])]


# ---------- export ----------

REPORT_SUFFIXES = (".json", ".json.sha256", ".json.sig", ".md", ".md.sha256", ".md.sig")
HTML_SUFFIXES = (".html", ".html.sha256", ".html.sig")  # absent from cases made before the HTML report
INSPECT_SUFFIXES = ("_inspect.json", "_inspect.json.sha256", "_inspect.json.sig")


def report_files(report_dir, case_id):
    """[(file name, exists)] for every file a sealed case report can have, plus optional inspect & public key."""
    if not is_safe_case_id(case_id):
        raise ValueError("unsafe case ID")
    names = ["case_%s%s" % (case_id, s) for s in REPORT_SUFFIXES]
    for suffixes in (HTML_SUFFIXES, INSPECT_SUFFIXES):
        group = ["case_%s%s" % (case_id, s) for s in suffixes]
        if any(os.path.isfile(os.path.join(report_dir, n)) for n in group):
            names += group
    names.append("bootle_report_key.pub")
    return [(n, os.path.isfile(os.path.join(report_dir, n))) for n in names]


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


# ---------- screenshots ----------

SCREENSHOT_MODES = ("fullscreen", "window", "region")
SCREENSHOT_RAM_DIR = "/tmp/bootle_screenshots"


def default_screenshot_dir(persistence="/persistence"):
    """<persistence>/screenshots when USB storage is a writable folder, else a RAM folder."""
    if persistence and os.path.isdir(persistence) and os.access(persistence, os.W_OK):
        return os.path.join(persistence, "screenshots")
    return SCREENSHOT_RAM_DIR


def screenshot_filename(now=None):
    return (now or datetime.datetime.now()).strftime("bootle_screenshot_%Y%m%d_%H%M%S.png")


def build_screenshot_args(out_path, mode="fullscreen", delay=0, target_dev=None, scan_dir=None, which=shutil.which):
    """xfce4-screenshooter (or scrot) argv writing one PNG, never onto the drive or folder being examined."""
    if mode not in SCREENSHOT_MODES:
        raise ValueError("screenshot mode must be one of %s" % ", ".join(SCREENSHOT_MODES))
    _check_int_range(delay, 0, 60, "screenshot delay must be 0-60 seconds")
    p = validate_output_path(out_path, target_dev, scan_dir)
    if not p.lower().endswith(".png"):
        raise ValueError("screenshot must be saved as a .png file")
    wait = ["-d", str(delay)] if delay > 0 else []
    tool = which("xfce4-screenshooter")
    if tool:
        return [tool, {"fullscreen": "-f", "window": "-w", "region": "-r"}[mode]] + wait + ["-s", p]
    tool = which("scrot")
    if tool:
        return [tool] + {"fullscreen": [], "window": ["-u"], "region": ["-s"]}[mode] + wait + [p]
    raise ValueError("no screenshot tool installed (xfce4-screenshooter or scrot)")


def verify_seal(path, file_hash=None):
    """True if <path>.sha256 names the file's current SHA-256."""
    try:
        line = read_capped(path + ".sha256", 4096).decode("ascii", errors="replace")
        return line.split()[0].lower() == (file_hash if file_hash is not None else sha256_file(path))
    except (BootleDataError, OSError, IndexError):
        return False


def export_report(src_dir, case_id, dest_dir):
    """Copy the case files to dest_dir without overwriting. -> [(name, status)]."""
    os.makedirs(dest_dir, exist_ok=True)
    out = []
    dst_hashes = {}
    src_pub = os.path.join(src_dir, "bootle_report_key.pub")
    dst_pub = os.path.join(dest_dir, "bootle_report_key.pub")
    key_mismatch = os.path.isfile(src_pub) and os.path.isfile(dst_pub) and sha256_file(src_pub) != sha256_file(dst_pub)
    for name, exists in report_files(src_dir, case_id):
        if not exists:
            if name.endswith(".sig"):
                out.append((name, "not signed (no report key)"))
            elif not name.endswith(".pub"):
                out.append((name, "missing"))
            continue
        if key_mismatch and name.endswith(".sig"):
            out.append((name, "NOT copied: signed by a different report key"))
            continue
        src, dst = os.path.join(src_dir, name), os.path.join(dest_dir, name)
        try:
            src_h = hashlib.sha256()
            with open(src, "rb") as fi, open(dst, "xb") as fo:  # "x": never replace earlier evidence
                while True:
                    chunk = fi.read(1 << 20)
                    if not chunk:
                        break
                    src_h.update(chunk)
                    fo.write(chunk)
        except FileExistsError:
            dst_hash = sha256_file(dst)
            same = sha256_file(src) == dst_hash
            if same:
                dst_hashes[name] = dst_hash
            out.append((name, "already there" if same else "NOT copied: a different file has this name"))
            continue
        except OSError as e:
            out.append((name, "copy failed: %s" % e.strerror))
            continue
        dst_hash = sha256_file(dst)
        dst_hashes[name] = dst_hash
        out.append((name, "saved" if src_h.hexdigest() == dst_hash else "copy CHANGED: hash differs"))
    for name, status in list(out):
        if name.endswith((".json", ".md", ".html")) and status in ("saved", "already there"):
            if not verify_seal(os.path.join(dest_dir, name), dst_hashes.get(name)):
                out[out.index((name, status))] = (name, status + ", seal does NOT match")
    return out


def default_export_dir(report_dir=None, persistence="/persistence/cases"):
    """--report-dir, else the persistence partition if writable, else None (ask the user)."""
    if report_dir:
        return report_dir
    if os.path.isdir(persistence) and os.access(persistence, os.W_OK):
        return persistence
    return None


def dismiss_splash(ready_file=SPLASH_READY_FILE, pid_file=SPLASH_PID_FILE):
    """Tell bootle-splash the window is up: touch the ready file and SIGUSR1 the splash. Never raises."""
    try:
        os.close(os.open(ready_file, os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW, 0o644))
    except OSError:
        pass
    try:
        fd = os.open(pid_file, os.O_RDONLY | os.O_NOFOLLOW)
        try:
            pid = int(os.read(fd, 32).strip())
        finally:
            os.close(fd)
        # SIGUSR1 kills a process that does not handle it: only signal a live bootle-splash of ours, never a reused pid.
        if pid > 1 and os.stat("/proc/%d" % pid).st_uid == os.getuid():
            with open("/proc/%d/cmdline" % pid, "rb") as f:
                cmdline = f.read(4096)
            if b"bootle-splash" in cmdline or b"bootle_splash" in cmdline:
                os.kill(pid, signal.SIGUSR1)
    except (OSError, ValueError):
        pass
    return False  # one-shot GLib.idle_add callback


# ---------- compare reports ----------

def load_report_file(path):
    """Any case_*.json the user picks (an earlier scan, another machine) -> parsed report."""
    return parse_report(read_capped(validate_input_path(path)))


def _finding_key(f):
    return (f.get("rule", ""), f.get("where", ""), f.get("hash", "").lower(), f.get("severity", ""))


def _findings_minus(a, b):
    """Findings of a not matched by one of b, in a's order; duplicates count one for one."""
    left = collections.Counter(_finding_key(f) for f in b)
    out = []
    for f in a:
        k = _finding_key(f)
        if left[k]:
            left[k] -= 1
        else:
            out.append(f)
    return out


def diff_reports(old, new):
    """What changed from an earlier report to a later one: verdict, first-MiB hash, findings, firmware."""
    om, nm = old.get("metadata", {}), new.get("metadata", {})
    of, nf = old.get("findings", []), new.get("findings", [])
    ho = _sha256_or_empty(om.get("target_first_mib_sha256_before"))
    hn = _sha256_or_empty(nm.get("target_first_mib_sha256_before"))
    added = _findings_minus(nf, of)
    oc = {c["name"]: c for c in (old.get("firmware") or {}).get("checks", [])}
    nc = {c["name"]: c for c in (new.get("firmware") or {}).get("checks", [])}
    fw = []
    for name in list(oc) + [n for n in nc if n not in oc]:
        o, n = oc.get(name, {}), nc.get(name, {})
        if o.get("result", "") != n.get("result", ""):
            fw.append({"name": name, "old_status": o.get("result", ""), "new_status": n.get("result", ""),
                       "old_detail": o.get("detail", ""), "new_detail": n.get("detail", "")})
    return {
        "old_verdict": old.get("verdict", "INCOMPLETE"), "new_verdict": new.get("verdict", "INCOMPLETE"),
        "verdict_changed": old.get("verdict") != new.get("verdict"),
        "old_case_id": om.get("case_id", ""), "new_case_id": nm.get("case_id", ""),
        "old_time": om.get("timestamp", ""), "new_time": nm.get("timestamp", ""),
        "head_before_old": ho, "head_before_new": hn,
        "disk_changed": (ho != hn) if ho and hn else None,
        "added_findings": added,
        "removed_findings": _findings_minus(of, nf),
        "unchanged_count": len(nf) - len(added),
        "firmware_changes": fw,
    }


# ---------- filesystem timeline (mactime) ----------

MACTIME_MAX_ROWS = 5000
MACTIME_MAX_BYTES = 64 * 1024 * 1024
MACB = "macb"


def build_mactime_args(bodyfile_path, which=shutil.which):
    """mactime -d -b <bodyfile>: reads the bodyfile only, prints CSV."""
    path = validate_input_path(bodyfile_path)
    mactime = which("mactime")
    if not mactime:
        raise ValueError("mactime is not installed (Sleuth Kit, package sleuthkit), so the timeline cannot be "
                         "built here. The bodyfile is %s." % path)
    return [mactime, "-d", "-b", path]


def _parse_mactime_reader(reader, max_rows=MACTIME_MAX_ROWS):
    rows = []
    while True:
        try:
            rec = next(reader)
        except StopIteration:
            return rows, False
        except csv.Error:  # oversized field: skip the row, the reader goes on with the next line
            continue
        if len(rec) < 8 or rec[0] == "Date":
            continue
        if len(rows) >= max_rows:
            return rows, True
        rows.append({"date": rec[0][:64], "size": rec[1][:32], "macb": rec[2][:4], "mode": rec[3][:32],
                     "file": ",".join(rec[7:])[:MAX_FIELD]})


def parse_mactime_csv(text, max_rows=MACTIME_MAX_ROWS):
    """`mactime -d` CSV (Date,Size,Type,Mode,UID,GID,Meta,File Name) -> ([{date,size,macb,mode,file}], truncated).
    Malformed rows are skipped; file names come from the evidence and stay untrusted text."""
    if isinstance(text, bytes):
        text = text.decode("utf-8", errors="replace")
    return _parse_mactime_reader(csv.reader(io.StringIO(text or "", newline="")), max_rows=max_rows)


def parse_mactime_stream(byte_stream, max_rows=MACTIME_MAX_ROWS, max_bytes=MACTIME_MAX_BYTES):
    """Stream `mactime -d` CSV from a binary stream, stopping once max_rows or max_bytes is reached."""
    state = {"capped": False}

    def lines():
        total = 0
        while True:
            rem = max_bytes - total
            if rem <= 0:
                if byte_stream.read(1):
                    state["capped"] = True
                break
            chunk = byte_stream.readline(rem + 1)
            if not chunk:
                break
            if len(chunk) > rem:
                state["capped"] = True
                break
            total += len(chunk)
            yield chunk.decode("utf-8", errors="replace")

    rows, truncated = _parse_mactime_reader(csv.reader(lines()), max_rows=max_rows)
    return rows, truncated or state["capped"]


def filter_timeline_rows(rows, query="", macb_filter=""):
    """Case-insensitive search over file and date; macb_filter one of m/a/c/b keeps rows with that time."""
    q = (query or "").strip().lower()
    i = MACB.find(macb_filter) if macb_filter and len(macb_filter) == 1 else -1
    return [r for r in rows
            if (i < 0 or r["macb"][i:i + 1] == macb_filter)
            and (not q or q in r["file"].lower() or q in r["date"].lower())]


def _csv_cell(v):
    """A file name like =HYPERLINK(...) must open in a spreadsheet as text; a -/-rw-r--r-- mode is left alone."""
    return "'" + v if v[:1] in tuple("=+-@\t\r") and not re.fullmatch(r"-/[-\w]+", v) else v


def timeline_csv_text(rows):
    out = io.StringIO(newline="")
    w = csv.writer(out)
    w.writerow(("Date", "Size", "MACB", "Mode", "File"))
    for r in rows:
        w.writerow([_csv_cell(r[k]) for k in ("date", "size", "macb", "mode", "file")])
    return out.getvalue()


# ---------- disk health (read-only SMART) ----------

MAPPER_SMART_ERROR = ("Select the underlying physical disk or partition, not a decrypted mapper, "
                      "to check SMART health.")
PARTITION_RES = (re.compile(r"(/dev/(?:nvme\d+n\d+|mmcblk\d+))p\d+"),
                 re.compile(r"(/dev/(?:sd|vd|hd|xvd)[a-z]+)\d+"))
SMART_MAX_TEXT = 1024 * 1024
SMART_FIELDS = ("model", "serial", "temperature", "power_on_hours", "reallocated_sectors", "pending_sectors",
                "media_errors", "percentage_used")
SMART_ATTRS = {"5": "reallocated_sectors", "197": "pending_sectors", "9": "power_on_hours",
               "194": "temperature", "190": "temperature"}
SMART_KEYS = {"device model": "model", "model number": "model", "product": "model",
              "serial number": "serial", "temperature": "temperature", "current drive temperature": "temperature",
              "power on hours": "power_on_hours", "power_on_hours": "power_on_hours",
              "media and data integrity errors": "media_errors", "media_errors": "media_errors",
              "percentage used": "percentage_used", "percentage_used": "percentage_used"}
LEADING_NUM_RE = re.compile(r"-?[\d,]+")


def parent_disk(dev):
    """Partition -> whole disk for SMART: /dev/sda2 -> /dev/sda, /dev/nvme0n1p2 -> /dev/nvme0n1."""
    if not is_safe_dev(dev):
        raise ValueError("unsafe device path")
    if dev.startswith(("/dev/mapper/", "/dev/dm-")):
        raise ValueError(MAPPER_SMART_ERROR)
    for r in PARTITION_RES:
        m = r.fullmatch(dev)
        if m:
            return m.group(1)
    return dev


def build_disk_health_args(dev, which=shutil.which):
    """Read-only health query of dev's disk: smartctl -i -H -A (identify, health, attributes; never a
    self-test or a setting), or nvme smart-log when only nvme-cli is installed."""
    disk = parent_disk(dev)
    smartctl = which("smartctl")
    if smartctl:
        return [smartctl, "-i", "-H", "-A", disk]
    nvme = which("nvme")
    if nvme and disk.startswith("/dev/nvme"):
        return [nvme, "smart-log", disk]
    raise ValueError("smartctl is not installed (package smartmontools), so Bootle cannot read the health of %s."
                     % disk)


def _smart_value(field, v):
    v = v.strip()
    if field in ("temperature", "power_on_hours", "reallocated_sectors", "pending_sectors", "media_errors"):
        m = LEADING_NUM_RE.match(v)
        if not m:
            return ""
        return m.group(0) + " C" if field == "temperature" else m.group(0)
    return " ".join(v.split())[:128]


def parse_smart_summary(text):
    """smartctl -i -H -A or nvme smart-log text -> {health: PASSED/FAILED/UNKNOWN, model, serial, ...}; "" if absent."""
    if isinstance(text, bytes):
        text = text.decode("utf-8", errors="replace")
    out = {"health": "UNKNOWN"}
    out.update({k: "" for k in SMART_FIELDS})
    for line in (text or "")[:SMART_MAX_TEXT].splitlines():
        tok = line.split()
        # ATA attribute row: ID NAME FLAG VALUE WORST THRESH TYPE UPDATED WHEN_FAILED RAW_VALUE...
        if len(tok) >= 10 and tok[2].startswith("0x") and SMART_ATTRS.get(tok[0]):
            field = SMART_ATTRS[tok[0]]
            if not out[field]:
                out[field] = _smart_value(field, tok[9])
            continue
        key, sep, value = line.partition(":")
        if not sep:
            continue
        key, value = key.strip().lower(), value.strip()
        if key.endswith("self-assessment test result"):
            out["health"] = "PASSED" if value.upper().startswith("PASSED") else "FAILED"
        elif key == "smart health status":
            out["health"] = "PASSED" if value.upper() == "OK" else "FAILED"
        elif key == "critical_warning" and out["health"] == "UNKNOWN":
            try:
                out["health"] = "PASSED" if int(value.split()[0], 0) == 0 else "FAILED"
            except (ValueError, IndexError):
                pass
        elif key in SMART_KEYS and not out[SMART_KEYS[key]]:
            out[SMART_KEYS[key]] = _smart_value(SMART_KEYS[key], value)
    return out


def disk_health_error(argv, rc, summary):
    """'' when the output is usable, else why not. smartctl's exit code is a bitmask: bits 0-1 mean the command
    or the device failed; bits 2-7 are SMART warnings that still come with valid output."""
    has_data = summary["health"] != "UNKNOWN" or any(summary[k] for k in SMART_FIELDS)
    failed = rc & 3 if os.path.basename(argv[0]) == "smartctl" else rc != 0
    if failed or not has_data:
        return "%s could not read SMART data from %s (exit status %d)." % (os.path.basename(argv[0]), argv[-1], rc)
    return ""


# ---------- saving tool summaries into report storage ----------

def safe_filename_stem(text, default="report"):
    """Filename-safe stem (A-Z a-z 0-9 _ - .), never empty or dot-only."""
    stem = re.sub(r"[^A-Za-z0-9._-]+", "_", os.path.basename(str(text or ""))).strip("._-")[:48]
    return stem or default


def write_report_text(path, text, target_dev=None, scan_dir=None):
    """Validate path (never /dev, target_dev or scan_dir) and write UTF-8 text without following a symlink."""
    if isinstance(path, str) and os.path.islink(path):
        raise ValueError("refusing to write through a symlink")
    dest = validate_output_path(path, target_dev=target_dev, scan_dir=scan_dir)
    if os.path.islink(dest):
        raise ValueError("refusing to write through a symlink")
    fd = os.open(dest, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(text)
    return dest, sha256_file(dest)


def format_diff_report(d):
    """Readable Markdown summary of diff_reports() for saving to USB storage."""
    verdict = "%s -> %s" % (d["old_verdict"], d["new_verdict"]) if d["verdict_changed"] else (
        "%s (unchanged)" % d["new_verdict"])
    disk = {None: "Not compared", False: "Unchanged", True: "CHANGED"}[d["disk_changed"]]
    lines = [
        "# Bootle Case Report Comparison",
        "",
        "- **Earlier:** %s (%s)" % (d["old_case_id"] or "-", d["old_time"] or "-"),
        "- **Later:** %s (%s)" % (d["new_case_id"] or "-", d["new_time"] or "-"),
        "- **Verdict:** %s" % verdict,
        "- **Disk first 1 MiB:** %s" % disk,
        "- **Findings:** +%d new, -%d resolved, %d unchanged" % (
            len(d["added_findings"]), len(d["removed_findings"]), d["unchanged_count"]),
        "",
    ]
    for title, items in (("New Findings", d["added_findings"]), ("Resolved Findings", d["removed_findings"])):
        lines.append("## %s (%d)" % (title, len(items)))
        if not items:
            lines.append("- None")
        for f in items:
            lines.append("- **[%s]** `%s` — %s (%s)" % (f["severity"], f["rule"], f["name"] or f["rule"], f["where"] or "-"))
        lines.append("")
    lines.append("## Firmware Changes (%d)" % len(d["firmware_changes"]))
    if not d["firmware_changes"]:
        lines.append("- None")
    for c in d["firmware_changes"]:
        lines.append("- **%s:** %s -> %s (%s)" % (
            c["name"], c["old_status"] or "not checked", c["new_status"] or "not checked",
            c["new_detail"] or c["old_detail"] or "-"))
    return "\n".join(lines) + "\n"


def format_smart_report(args, summary, raw_text, rc=0):
    """Readable text report of a read-only SMART / NVMe health check."""
    lines = [
        "Bootle Disk Health Report (Read-Only)",
        "====================================",
        "Device: %s" % (args[-1] if args else "-"),
        "Command: %s" % " ".join(args or ()),
        "Exit status: %d" % rc,
        "Health: %s" % summary.get("health", "UNKNOWN"),
    ]
    for label, key in (("Model", "model"), ("Serial", "serial"), ("Temperature", "temperature"),
                       ("Power-On Hours", "power_on_hours"), ("Reallocated Sectors", "reallocated_sectors"),
                       ("Pending Sectors", "pending_sectors"), ("Media Errors", "media_errors"),
                       ("Percentage Used", "percentage_used")):
        if summary.get(key):
            lines.append("%s: %s" % (label, summary[key]))
    lines.extend(["", "--- Raw Output ---", raw_text or ""])
    return "\n".join(lines).rstrip() + "\n"


def format_inspect_report(ins):
    """Readable Markdown summary of a Binary Inspector capture for saving to USB storage."""
    entry = "0x%x" % ins["entry_offset"] if ins["entry_offset"] >= 0 else "-"
    lines = [
        "# Bootle Binary Inspector Summary",
        "",
        "- **Path:** `%s`" % (ins["path"] or "-"),
        "- **Format:** %s" % (ins["format"] or "-"),
        "- **Architecture:** %s" % (ins["arch"] or "-"),
        "- **Entry offset:** %s" % entry,
        "- **File size:** %d bytes (%s)" % (ins["file_size"], human_size(ins["file_size"])),
        "- **SHA-256:** `%s`" % (ins["sha256"] or "-"),
        "- **MD5:** `%s`" % (ins["md5"] or "-"),
    ]
    if ins.get("signer"):
        lines.append("- **Signer (as written, not verified):** %s" % ins["signer"])
    lines.extend(["", "## Sections / Regions (%d)" % len(ins["regions"])])
    if not ins["regions"]:
        lines.append("- None")
    for r in ins["regions"]:
        lines.append("- `%s` offset=`0x%x` size=`%d` exec=%s entropy=%.2f" % (
            r["name"], r["offset"], r["size"], "yes" if r["exec"] else "no", r["entropy"]))
    lines.extend(["", "## Imports / Symbols (%d of %d)" % (len(ins["imports"]), ins["imports_total"])])
    if not ins["imports"]:
        lines.append("- None")
    for imp in ins["imports"]:
        lines.append("- `%s`" % imp)
    return "\n".join(lines) + "\n"


# ---------- hardware health map (storage surface / RAM blocks) ----------

HEALTH_MAP_MAX_BYTES = 2 * 1024 * 1024
MAP_CELLS_MIN, MAP_CELLS_MAX = 16, 1024
RAM_MIB_MIN, RAM_MIB_MAX = 4, 2048
_MAP_STATUSES = {"disk": ("ok", "slow", "dead", "skipped"), "ram": ("ok", "slow", "dead", "reserved")}
_MAP_FALLBACK = {"disk": "skipped", "ram": "reserved"}
_MAP_BIG = 1 << 62


def _map_cells(cells):
    return _check_int_range(cells, MAP_CELLS_MIN, MAP_CELLS_MAX,
                            "cells must be %d..%d" % (MAP_CELLS_MIN, MAP_CELLS_MAX))


def build_disk_map_args(bootle, dev, cells=256, full=False):
    """bootle --disk-map <dev> --map-cells N [--map-full]: bootle reads the device itself, read-only."""
    if not is_safe_dev(dev):
        raise ValueError("unsafe device path")
    args = [bootle, "--disk-map", dev, "--map-cells", str(_map_cells(cells))]
    return args + ["--map-full"] if full else args


def build_ram_map_args(bootle, mib=64, cells=256):
    _check_int_range(mib, RAM_MIB_MIN, RAM_MIB_MAX, "RAM test size must be %d..%d MiB" % (RAM_MIB_MIN, RAM_MIB_MAX))
    return [bootle, "--ram-map", str(mib), "--map-cells", str(_map_cells(cells))]


def _map_int(v, lo=0):
    return min(max(v, lo), _MAP_BIG) if isinstance(v, int) and not isinstance(v, bool) else lo


def parse_health_map_json(raw):
    """bootle --disk-map / --ram-map JSON -> clean dict. Hostile-input safe: size-capped, counts clamped,
    unknown block statuses become skipped (disk) or reserved (ram). Raises BootleDataError."""
    if isinstance(raw, str):
        raw = raw.encode("utf-8", errors="replace")
    if not isinstance(raw, (bytes, bytearray)) or len(raw) > HEALTH_MAP_MAX_BYTES:
        raise BootleDataError("health map output too large or missing")
    d = load_json_text(bytes(raw))
    if not isinstance(d, dict) or d.get("kind") not in ("disk", "ram"):
        raise BootleDataError("not a bootle health map")
    kind = d["kind"]
    blocks = []
    for b in (d.get("blocks") if isinstance(d.get("blocks"), list) else [])[:MAP_CELLS_MAX]:
        if not isinstance(b, dict):
            b = {}
        st = b.get("status")
        blocks.append({"i": len(blocks), "offset": _map_int(b.get("offset")), "length": _map_int(b.get("length")),
                       "status": st if st in _MAP_STATUSES[kind] else _MAP_FALLBACK[kind],
                       "ms": _finite(b.get("ms"), 0.0, 1e9),
                       "bad_bytes": _map_int(b.get("bad_bytes")), "errors": _map_int(b.get("errors"))})
    out = {"kind": kind, "cells": len(blocks), "blocks": blocks, "elapsed_ms": _map_int(d.get("elapsed_ms")),
           "dead": _map_int(d.get("dead")), "slow": _map_int(d.get("slow")), "ok": _map_int(d.get("ok"))}
    keys = ("size_bytes", "bad_bytes", "skipped") if kind == "disk" else \
        ("total_bytes", "available_bytes", "tested_bytes", "reserved", "errors")
    for k in keys:
        out[k] = _map_int(d.get(k))
    if kind == "disk":
        out["device"] = _str(d.get("device"), 255)
        out["mode"] = d.get("mode") if d.get("mode") in ("sampled", "full") else "sampled"
    else:
        out["edac_ce"] = _map_int(d.get("edac_ce"), -1)
        out["edac_ue"] = _map_int(d.get("edac_ue"), -1)
    return out


def health_map_grid_dims(n_cells):
    """(cols, rows): 256 -> 16x16, 512 -> 32x16, 1024 -> 32x32."""
    if not isinstance(n_cells, int) or n_cells < 1:
        return 1, 1
    cols = 1
    while cols * cols < n_cells:
        cols *= 2
    return cols, -(-n_cells // cols)


def health_map_cell_at(x, y, width, height, cols, rows, n_cells):
    """Pixel -> cell index for hover/click, or None outside the grid or past the last cell."""
    if width <= 0 or height <= 0 or cols < 1 or rows < 1 or not (0 <= x < width and 0 <= y < height):
        return None
    i = int(y * rows / height) * cols + int(x * cols / width)
    return i if i < n_cells else None


def health_map_block_text(data, i):
    """One-line inspector text for block i."""
    b = data["blocks"][i]
    end = b["offset"] + b["length"]
    extra = "Bit errors %d" % b["errors"] if data["kind"] == "ram" else "Bad bytes %d" % b["bad_bytes"]
    return "Block #%d | Offset 0x%x - 0x%x | Size %s | %s | Latency %.2f ms | %s" % (
        i, b["offset"], end, human_size(b["length"]), b["status"].capitalize(), b["ms"], extra)


def health_map_summary(data):
    """[(title, value)] counters shown above the grid."""
    elapsed = ("Elapsed", "%.2f s" % (data["elapsed_ms"] / 1000.0))
    if data["kind"] == "disk":
        return [("Healthy", str(data["ok"])), ("Slow", str(data["slow"])), ("Dead", str(data["dead"])),
                ("Bad bytes", str(data["bad_bytes"])), elapsed]
    ecc = "n/a" if data["edac_ce"] < 0 and data["edac_ue"] < 0 else \
        "CE %d / UE %d" % (max(data["edac_ce"], 0), max(data["edac_ue"], 0))
    return [("Total RAM", human_size(data["total_bytes"])), ("Available", human_size(data["available_bytes"])),
            ("Tested", human_size(data["tested_bytes"])), ("Healthy", str(data["ok"])), ("Slow", str(data["slow"])),
            ("Dead/Errors", "%d / %d" % (data["dead"], data["errors"])), ("ECC EDAC", ecc), elapsed]


def format_health_map_report(data):
    """Plain-text report: summary counters, then every slow or dead block with offsets and counts."""
    if data["kind"] == "disk":
        head = ["Bootle Storage Block Map (Read-Only)", "Device: %s" % data["device"], "Mode: %s" % data["mode"],
                "Size: %s (%d bytes)" % (human_size(data["size_bytes"]), data["size_bytes"])]
    else:
        head = ["Bootle RAM Block Map", "Userspace test of free RAM only; reserved blocks hold the live OS/kernel."]
    lines = head + ["Cells: %d" % data["cells"]]
    lines += ["%s: %s" % kv for kv in health_map_summary(data)]
    bad = [b for b in data["blocks"] if b["status"] in ("dead", "slow")]
    lines += ["", "Dead or slow blocks: %d" % len(bad) if bad else "No dead or slow blocks."]
    for b in bad:
        lines.append(health_map_block_text(data, b["i"]))
    return "\n".join(lines).rstrip() + "\n"


def mock_disk_health_map(dev, cells=256, full=False):
    """Deterministic demo map for -m mock mode: a few slow blocks and one dead block."""
    cells = _map_cells(cells)
    if not is_safe_dev(dev):
        raise ValueError("unsafe device path")
    size = 500107862016
    length = size // cells
    slow, dead = {cells // 5, cells // 2 + 1, cells - 9}, {cells // 3}
    blocks = []
    for i in range(cells):
        st = "dead" if i in dead else "slow" if i in slow else "ok"
        blocks.append({"i": i, "offset": i * length, "length": length if i < cells - 1 else size - i * length,
                       "status": st, "ms": {"dead": 0.0, "slow": 180.5, "ok": 0.1 + (i % 7) / 100.0}[st],
                       "bad_bytes": 4096 if st == "dead" else 0, "errors": 0})
    return {"kind": "disk", "device": dev, "mode": "full" if full else "sampled", "size_bytes": size,
            "cells": cells, "ok": cells - len(slow) - len(dead), "slow": len(slow), "dead": len(dead),
            "skipped": 0, "bad_bytes": 4096, "elapsed_ms": 1200 if full else 12, "blocks": blocks}


def mock_ram_health_map(mib=64, cells=256):
    cells = _map_cells(cells)
    total, avail = 16 << 30, 12 << 30
    length = total // cells
    free_cells = cells * avail // total
    slow, dead = {free_cells // 4}, {free_cells // 2}
    blocks = []
    for i in range(cells):
        st = "reserved" if i >= free_cells else "dead" if i in dead else "slow" if i in slow else "ok"
        blocks.append({"i": i, "offset": i * length, "length": length, "status": st,
                       "ms": 75.0 if st == "slow" else 0.0 if st == "reserved" else 0.4,
                       "bad_bytes": 0, "errors": 3 if st == "dead" else 0})
    return {"kind": "ram", "total_bytes": total, "available_bytes": avail, "tested_bytes": mib << 20,
            "edac_ce": 0, "edac_ue": 0, "cells": cells, "ok": free_cells - len(slow) - len(dead),
            "slow": len(slow), "dead": len(dead), "reserved": cells - free_cells, "errors": 3,
            "elapsed_ms": 45, "blocks": blocks}


# ---------- responsive window sizing ----------

def fit_window_size(want_w, want_h, mon_w, mon_h, margin_w=24, margin_h=48, min_w=320, min_h=240):
    """Clamp a window or dialog's (width, height) to the monitor workarea so it never overflows small screens."""
    want_w = max(1, int(want_w))
    want_h = max(1, int(want_h))
    if not mon_w or not mon_h or int(mon_w) <= 0 or int(mon_h) <= 0:
        return want_w, want_h
    max_w = max(1, int(mon_w) - max(0, int(margin_w)))
    max_h = max(1, int(mon_h) - max(0, int(margin_h)))
    lo_w = min(max(1, int(min_w)), max_w)
    lo_h = min(max(1, int(min_h)), max_h)
    return max(lo_w, min(want_w, max_w)), max(lo_h, min(want_h, max_h))


def initial_pane_width(win_w):
    """Proportional left-column width for the main horizontal Gtk.Paned across 640px to 4K screens."""
    w = max(1, int(win_w))
    if w < 720:
        return max(200, min(280, int(w * 0.36)))
    return max(260, min(390, int(w * 0.30)))


# ---------- USB hotplug and live medium ----------
MAX_UEVENT_BYTES = 64 * 1024
UEVENT_ACTIONS = ("add", "remove", "change")
VIRTUAL_BLOCK = ("loop", "ram", "zram")


def parse_block_uevent(raw):
    """NETLINK_KOBJECT_UEVENT payload (NUL-separated) or a `udevadm monitor --property` block (newlines)
    -> {"action", "devname", "devtype"} for a real block device add/remove/change, else None."""
    if not isinstance(raw, (bytes, bytearray)) or not raw:
        return None
    text = bytes(raw[:MAX_UEVENT_BYTES]).decode("utf-8", errors="replace")
    env = {}
    for part in re.split(r"[\0\n]", text):
        key, sep, value = part.partition("=")
        if sep and key:  # skips the kernel "add@/devices/..." header and udevadm's "KERNEL[...]" line
            env[key.strip()] = value.strip()
    devname = env.get("DEVNAME", "")
    if env.get("SUBSYSTEM") != "block" or env.get("ACTION") not in UEVENT_ACTIONS or not devname:
        return None
    if os.path.basename(devname).startswith(VIRTUAL_BLOCK):
        return None
    return {"action": env["ACTION"], "devname": devname, "devtype": env.get("DEVTYPE", "")}


def cmdline_has_toram(cmdline):
    return "toram" in (cmdline or "").split()


def parse_live_medium_source(mounts_text):
    """/proc/mounts -> source device of /run/live/medium (e.g. /dev/sdb1), or None."""
    for line in (mounts_text or "").splitlines():
        f = line.split()
        if len(f) >= 2 and f[1] == "/run/live/medium" and f[0].startswith("/dev/") and \
                f[0] != "/dev/shm":  # live-boot's toram tmpfs, not a disk
            return f[0]
    return None


def base_disk_name(dev):
    """Whole-disk kernel name: sdb1 -> sdb, nvme0n1p2 -> nvme0n1, mmcblk0p1 -> mmcblk0, sr0 -> sr0."""
    name = os.path.basename(dev or "")
    m = re.fullmatch(r"(nvme\d+n\d+|mmcblk\d+|nbd\d+|md\d+)p\d+|((?:[shv]|xv)d[a-z]+)\d+", name)
    return (m.group(1) or m.group(2)) if m else name


def dev_matches_disk(devname, live_disk):
    return bool(live_disk) and base_disk_name(devname) == base_disk_name(live_disk)


LIVE_LABEL_LINK = "/dev/disk/by-label/BOOTLE_LIVE"  # -volid in build_iso.sh


def detect_live_medium(cmdline_path="/proc/cmdline", mounts_path="/proc/mounts", label_link=LIVE_LABEL_LINK):
    """{"mode": "none" | "toram" | "backed", "live_disk": "/dev/..." or None} for the running live system."""
    def read(path):
        try:
            with open(path, encoding="utf-8", errors="replace") as f:
                return f.read(1 << 20)
        except OSError:
            return ""
    disk = parse_live_medium_source(read(mounts_path))
    if cmdline_has_toram(read(cmdline_path)):
        # toram often leaves /run/live/medium unmounted; the ISO label still names the stick
        if disk is None and os.path.exists(label_link):
            disk = os.path.realpath(label_link)
        return {"mode": "toram", "live_disk": disk}
    return {"mode": "backed" if disk else "none", "live_disk": disk}


def classify_usb_event(event, live_info):
    """What a parsed block uevent means for the GUI: refresh the drive list, and did the live USB leave or return."""
    action = (event or {}).get("action")
    mode = (live_info or {}).get("mode", "none")
    live = mode in ("backed", "toram") and dev_matches_disk(event.get("devname", "") if event else "",
                                                             (live_info or {}).get("live_disk"))
    return {"refresh_drives": action in UEVENT_ACTIONS,
            "live_removed": live and action == "remove",
            # backed: the dead squashfs loop is not remounted, so a re-plug never clears the warning
            "live_reinserted": live and action == "add" and mode == "toram",
            "toram": mode == "toram"}


_META_VALUE = {"version": re.compile(r"[A-Za-z0-9.+~-]{1,31}"), "iso_uuid": re.compile(r"[A-Za-z0-9-]{1,47}"),
               "schema": re.compile(r"[0-9]{1,3}")}


def parse_bootle_meta(text):
    """/etc/bootle-meta or /live/bootle-meta text -> {"version", "schema", "iso_uuid"}; bad or missing values stay empty/0."""
    meta = {"version": "", "schema": 0, "iso_uuid": ""}
    for line in (text or "")[:4096].splitlines():
        key, _, value = line.strip().partition("=")
        if key in _META_VALUE and _META_VALUE[key].fullmatch(value):
            meta[key] = int(value) if key == "schema" else value
    return meta


def _semver(version):
    m = re.match(r"v?(\d{1,6})\.(\d{1,6})(?:\.(\d{1,6}))?", version or "")
    return (int(m.group(1)), int(m.group(2)), int(m.group(3) or 0)) if m else None


def compare_bootle_meta(ram_meta, usb_meta):
    """"exact" | "older_compat" | "newer_compat" | "incompatible" | "unknown" for another Bootle USB vs the running build."""
    ram, usb = ram_meta or {}, usb_meta or {}
    if ram.get("iso_uuid") and ram.get("iso_uuid") == usb.get("iso_uuid"):
        return "exact"
    if ram.get("schema", 0) > 0 and usb.get("schema", 0) > ram["schema"]:
        return "incompatible"
    r, u = _semver(ram.get("version")), _semver(usb.get("version"))
    if r is None or u is None:
        return "unknown"
    if u != r:
        return "older_compat" if u < r else "newer_compat"
    return "older_compat" if ram.get("iso_uuid") and usb.get("iso_uuid") else "unknown"


def read_ram_uuid(meta_path="/etc/bootle-meta", uuid_path="/etc/bootle-live.uuid"):
    """This build's ISO UUID, or "" (then a BOOTLE_LIVE label alone counts as the original stick)."""
    for path in (meta_path, uuid_path):
        try:
            with open(path, encoding="utf-8", errors="replace") as f:
                text = f.read(4096)
        except OSError:
            continue
        uuid = parse_bootle_meta(text if path == meta_path else "iso_uuid=" + text.strip())["iso_uuid"]
        if uuid:
            return uuid
    return ""


def check_toram_usb_state(ram_uuid, uuid_dir="/dev/disk/by-uuid", label_link=LIVE_LABEL_LINK):
    """toram re-insert: ("exact", dev) for this build's stick (it may come back as sdc, not sdb), ("different", dev) for
    another Bootle USB (bootle-ro keeps it read-only), else ("absent", None)."""
    if ram_uuid:
        link = os.path.join(uuid_dir, ram_uuid)
        if os.path.exists(link):
            return "exact", os.path.realpath(link)
    if os.path.exists(label_link):
        return ("different" if ram_uuid else "exact"), os.path.realpath(label_link)
    return "absent", None


USB_HW_KEYS = {"vid": 15, "pid": 15, "serial": 63, "manufacturer": 63, "product": 63}  # max chars, as in usb_hw_id_t
BOOT_USB_ID_FILE = "/run/bootle-boot-usb.id"  # written by bootle-ram-lock


def _hw_value(value, cap):
    """Printable ASCII only, cut to cap, then trimmed: the rule bootle-ram-lock, bootle-ro and usb_monitor.c apply."""
    return "".join(c for c in value if " " <= c <= "~")[:cap].strip(" ")


def parse_usb_hw_id(text):
    """/run/bootle-boot-usb.id text -> {"vid", "pid", "serial", "manufacturer", "product"}; the first line per key wins."""
    hw = dict.fromkeys(USB_HW_KEYS, "")
    for line in (text or "")[:4096].split("\n"):
        key, sep, value = line.partition("=")
        if sep and key in hw and not hw[key]:
            hw[key] = _hw_value(value, USB_HW_KEYS[key])
    return hw


def read_disk_usb_hw_id(disk, sys_block="/sys/block"):
    """USB descriptor of the stick holding disk (sdb1 or /dev/sdb): walks <sys_block>/<disk>/device up to the USB device
    with idVendor + idProduct. All values empty for a virtio, SATA or NVMe disk, or a VM without USB descriptors."""
    hw = dict.fromkeys(USB_HW_KEYS, "")
    name = base_disk_name(disk)
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,63}", name or ""):
        return hw
    cur = os.path.realpath(os.path.join(sys_block, name, "device"))
    for _ in range(8):
        if not os.path.isdir(cur) or cur == "/":
            break
        if os.path.exists(os.path.join(cur, "idVendor")) and os.path.exists(os.path.join(cur, "idProduct")):
            for key, attr in (("vid", "idVendor"), ("pid", "idProduct"), ("serial", "serial"),
                              ("manufacturer", "manufacturer"), ("product", "product")):
                try:
                    with open(os.path.join(cur, attr), encoding="ascii", errors="replace") as f:
                        hw[key] = _hw_value(f.read(256), USB_HW_KEYS[key])
                except OSError:
                    pass
            return hw if hw["vid"] and hw["pid"] else dict.fromkeys(USB_HW_KEYS, "")
        cur = os.path.dirname(cur)
    return hw


def usb_hw_matches(orig, cand):
    """Same physical stick: vid and pid equal, and the serial too when the original has one."""
    orig, cand = orig or {}, cand or {}
    return bool(orig.get("vid") and orig.get("pid")) and cand.get("vid") == orig["vid"] and \
        cand.get("pid") == orig["pid"] and (not orig.get("serial") or cand.get("serial") == orig["serial"])


def format_usb_hw_label(hw):
    """"SanDisk Ultra Fit (0781:5583)", "0781:5583", or "" without a vid."""
    hw = hw or {}
    if not hw.get("vid"):
        return ""
    ids = "%s:%s" % (hw["vid"], hw.get("pid", ""))
    name = " ".join(v for v in (hw.get("manufacturer"), hw.get("product")) if v)
    return "%s (%s)" % (name, ids) if name else ids


def check_toram_usb_identity(ram_uuid, orig_hw=None, uuid_dir="/dev/disk/by-uuid", label_link=LIVE_LABEL_LINK,
                             sys_block="/sys/block"):
    """check_toram_usb_state with the boot stick's USB hardware pinned: (state, dev, hw_label).
    "exact": the original stick by vid/pid/serial, found in sys_block, never via a by-uuid link two sticks race on.
    "spoof": a stick with this build's UUID (or the label, UUID unknown) but other hardware: a clone, kept read-only.
    "different": another Bootle build by label only. No pinned hardware (VM): the UUID/label check alone, label ""."""
    if not (orig_hw or {}).get("vid") or not orig_hw.get("pid"):
        state, dev = check_toram_usb_state(ram_uuid, uuid_dir, label_link)
        return state, dev, ""
    try:
        names = sorted(os.listdir(sys_block))
    except OSError:
        names = []
    for name in names:
        if name.startswith(("loop", "ram", "zram", "dm-", ".")):
            continue
        cand = read_disk_usb_hw_id(name, sys_block)
        if usb_hw_matches(orig_hw, cand):
            return "exact", "/dev/" + name, format_usb_hw_label(cand)
    uuid_link = os.path.join(uuid_dir, ram_uuid) if ram_uuid else ""
    for link, state in ((uuid_link, "spoof"), (label_link, "different" if ram_uuid else "spoof")):
        if link and os.path.exists(link):
            dev = os.path.realpath(link)
            return state, dev, format_usb_hw_label(read_disk_usb_hw_id(dev, sys_block))
    return "absent", None, ""


def find_disk_uuid(live_disk, uuid_dir="/dev/disk/by-uuid"):
    """Lowest-named uuid_dir link that resolves to live_disk or one of its partitions, or "". FAT32 sticks (Rufus,
    setup_usb.sh) have a volume serial there, not the ISO UUID, so this names the stick for check_toram_usb_state."""
    disk = base_disk_name(live_disk)
    try:
        names = sorted(os.listdir(uuid_dir)) if disk else []
    except OSError:
        return ""
    for name in names:
        if _META_VALUE["iso_uuid"].fullmatch(name) and \
                base_disk_name(os.path.realpath(os.path.join(uuid_dir, name))) == disk:
            return name
    return ""


LINUX_REBOOT_CMD_RESTART = 0x01234567
LINUX_REBOOT_CMD_POWER_OFF = 0x4321FEDC


def kernel_power_fallback(action):
    """sync + reboot(2) for 'reboot'/'poweroff' when systemctl cannot run (squashfs EIO after the backed USB
    was pulled). Raises ValueError for another action, OSError when the kernel refuses (not root)."""
    cmd = {"reboot": LINUX_REBOOT_CMD_RESTART, "poweroff": LINUX_REBOOT_CMD_POWER_OFF}.get(action)
    if cmd is None:
        raise ValueError("unknown power action: %r" % (action,))
    os.sync()
    if ctypes.CDLL(None, use_errno=True).reboot(cmd) != 0:
        err = ctypes.get_errno()
        raise OSError(err, os.strerror(err))
