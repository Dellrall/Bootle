"""Live desktop assets: xfconf files parse, nothing mounts drives, and bootle-desktop falls back to the TUI."""

import fcntl
import glob
import os
import pty
import re
import struct
import configparser
import subprocess
import tempfile
import unittest
import termios
import xml.etree.ElementTree as ET

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
XFCE = os.path.join(ROOT, "assets", "xfce")


def prop(channel, path):
    node = ET.parse(os.path.join(XFCE, channel + ".xml")).getroot()
    for name in path.split("/"):
        node = next(p for p in node.findall("property") if p.get("name") == name)
    return node.get("value")


class DesktopAssets(unittest.TestCase):
    def test_xml_parses(self):
        files = glob.glob(os.path.join(XFCE, "*.xml"))
        self.assertEqual(len(files), 5)
        for f in files:
            ET.parse(f)

    def test_tearfree_compositor_and_no_mount_icons(self):
        self.assertEqual(prop("xfwm4", "general/use_compositing"), "true")
        self.assertEqual(prop("xfwm4", "general/vblank_mode"), "xpresent")
        for shadow in ("show_frame_shadow", "show_dock_shadow", "show_popup_shadow"):
            self.assertEqual(prop("xfwm4", "general/" + shadow), "false", shadow)
        self.assertEqual(prop("thunar", "misc-volume-management"), "false")
        self.assertEqual(prop("xfce4-panel", "panels/dark-mode"), "true")
        self.assertEqual(prop("xfce4-panel", "panels/panel-1/background-style"), "1")
        for icon in ("show-removable", "show-filesystem", "show-home", "show-trash"):
            self.assertEqual(prop("xfce4-desktop", "desktop-icons/file-icons/" + icon), "false", icon)

    def test_panel_start_menu_and_launchers(self):
        self.assertEqual(prop("xfce4-panel", "plugins/plugin-1"), "applicationsmenu")
        self.assertEqual(prop("xfce4-panel", "plugins/plugin-1/button-icon"), "/usr/local/share/bootle/logo.png")
        self.assertEqual(prop("xfce4-panel", "plugins/plugin-1/show-button-title"), "false")
        root = ET.parse(os.path.join(XFCE, "xfce4-panel.xml")).getroot()
        plugins = next(p for p in root.findall("property") if p.get("name") == "plugins")
        launchers = {}
        for p in plugins.findall("property"):
            if p.get("value") == "launcher":
                launchers[int(p.get("name").split("-")[1])] = p.find("property/value").get("value")
        self.assertEqual(launchers[2], "bootle-gui.desktop")
        panels = next(p for p in root.findall("property") if p.get("name") == "panels")
        panel = next(p for p in panels.findall("property") if p.get("name") == "panel-1")
        ids = [int(v.get("value")) for v in next(p for p in panel.findall("property") if p.get("name") == "plugin-ids")]
        self.assertEqual(ids, list(range(1, 10)))
        with open(os.path.join(ROOT, "scripts", "build_iso.sh")) as f:
            text = f.read()
        start = int(text.split("\nn=", 1)[1].split("\n", 1)[0])
        items = text.split("\nn=", 1)[1].split("for item in ", 1)[1].split("; do", 1)[0].split()
        self.assertEqual(dict(enumerate(items, start)), launchers)
        self.assertIn('install -m 644 "${REPO_ROOT}/assets/xfce/gtk.css" "${ROOTFS_DIR}/root/.config/gtk-3.0/gtk.css"', text)
        with open(os.path.join(XFCE, "gtk.css")) as f:
            css = f.read()
        for colour in ("#0f1419", "#161d26", "#253040", "#e6edf3", "#58a6ff"):
            self.assertIn(colour, css)
        cp = configparser.RawConfigParser()
        cp.read(os.path.join(XFCE, "bootle-gui.desktop"))
        self.assertEqual(cp["Desktop Entry"]["Icon"], "security-high")

    def test_terminalrc_dark_palette_installed(self):
        cp = configparser.RawConfigParser()
        cp.optionxform = str
        self.assertEqual(cp.read(os.path.join(XFCE, "terminalrc")), [os.path.join(XFCE, "terminalrc")])
        cfg = cp["Configuration"]
        self.assertEqual((cfg["ColorBackground"], cfg["ColorForeground"]), ("#0d1117", "#e6edf3"))
        self.assertEqual(cfg["FontName"], "DejaVu Sans Mono 11")
        self.assertEqual((cfg["MiscBordersDefault"], cfg["Encoding"]), ("TRUE", "UTF-8"))
        self.assertEqual((cfg["MiscMenubarDefault"], cfg["MiscToolbarDefault"]), ("FALSE", "FALSE"))
        palette = cfg["ColorPalette"].split(";")
        self.assertEqual(len(palette), 16)
        for colour in palette:
            self.assertRegex(colour, r"^#[0-9a-f]{6}$")
        with open(os.path.join(ROOT, "scripts", "build_iso.sh")) as f:
            text = f.read()
        self.assertIn('"${REPO_ROOT}/assets/xfce/terminalrc" "${ROOTFS_DIR}/root/.config/xfce4/terminal/terminalrc"', text)

    def test_utf8_locale_everywhere(self):
        for path in ("scripts/build_iso.sh", "assets/xfce/xinitrc", "assets/xfce/bootle-desktop"):
            with open(os.path.join(ROOT, path)) as f:
                self.assertIn("LANG=C.UTF-8" if path.endswith(".sh") else 'LANG="${LANG:-C.UTF-8}"', f.read(), path)
        with open(os.path.join(ROOT, "scripts", "build_iso.sh")) as f:
            text = f.read()
        for target in ("etc/environment", "etc/default/locale"):
            self.assertRegex(text, r"LANG=C\.UTF-8\\nLC_CTYPE=C\.UTF-8\\n' >+ \"\$\{ROOTFS_DIR\}/" + target)

    def run_desktop(self, startx_status, tty_size=None):
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "startx"), "w") as f:
                f.write("#!/bin/sh\nexit %d\n" % startx_status)
            os.chmod(os.path.join(d, "startx"), 0o755)
            env = dict(os.environ, PATH=d + ":/usr/bin:/bin", BOOTLE_TUI="/bin/echo")
            if tty_size is None:
                return subprocess.run([os.path.join(XFCE, "bootle-desktop")], env=env, capture_output=True, text=True)
            master, slave = pty.openpty()
            fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", tty_size[0], tty_size[1], 0, 0))
            p = subprocess.Popen([os.path.join(XFCE, "bootle-desktop")], env=env, stdin=slave, stdout=slave,
                                 stderr=subprocess.DEVNULL)
            os.close(slave)
            out = b""
            while True:
                try:
                    chunk = os.read(master, 4096)
                except OSError:  # EIO once the child closed the pty
                    break
                if not chunk:
                    break
                out += chunk
            os.close(master)
            return p.wait(10), out.decode()

    def test_transition_banner_on_console(self):
        for status in (0, 1):
            rc, out = self.run_desktop(status, (30, 100))
            self.assertEqual(rc, 0)
            self.assertTrue(out.startswith("\033[2J\033[H\033[?25l"), repr(out[:20]))
            self.assertIn("\033[14;48H\033[1;97mBOOTLE", out)  # centred on 30x100
            self.assertIn("Starting graphical desktop...", out)
            self.assertIn("Falls back to console TUI if graphics fail", out)
            self.assertIn("\033[?25h", out)  # cursor restored before exit or the TUI
        rc, out = self.run_desktop(0, (0, 0))  # unknown size: 24x80
        self.assertIn("\033[11;38H\033[1;97mBOOTLE", out)

    def test_falls_back_to_tui_when_x_fails(self):
        r = self.run_desktop(1)
        self.assertEqual(r.returncode, 0)
        self.assertEqual(r.stdout, "\n")  # BOOTLE_TUI (echo) ran
        self.assertIn("starting the console TUI", r.stderr)

    def test_no_tui_after_clean_logout(self):
        r = self.run_desktop(0)
        self.assertEqual((r.returncode, r.stdout, r.stderr), (0, "", ""))

    def test_sets_home_and_user_when_unset(self):
        with tempfile.TemporaryDirectory() as d:
            seen = os.path.join(d, "seen")
            with open(os.path.join(d, "startx"), "w") as f:
                f.write('#!/bin/sh\nprintf "%%s:%%s" "$HOME" "$USER" > "%s"\nexit 0\n' % seen)
            os.chmod(os.path.join(d, "startx"), 0o755)
            env = {k: v for k, v in os.environ.items() if k not in ("HOME", "USER")}
            env["PATH"] = d + ":/usr/bin:/bin"
            r = subprocess.run([os.path.join(XFCE, "bootle-desktop")], env=env, capture_output=True, text=True)
            self.assertEqual(r.returncode, 0)
            with open(seen) as f:
                self.assertEqual(f.read(), "/root:root")


    def test_xinitrc_starts_splash_before_xfce(self):
        with open(os.path.join(XFCE, "xinitrc")) as f:
            text = f.read()
        order = [text.index(k) for k in ("xsetroot", "rm -f /tmp/bootle-gui.ready /tmp/bootle-splash.pid",
                                         "/usr/local/bin/bootle-splash --timeout 12", "xfconf-query",
                                         "/usr/local/bin/bootle-display-autoresize",
                                         "/usr/local/bin/bootle-vbox-resize > /dev/null 2>&1 &", "exec startxfce4")]
        self.assertEqual(order, sorted(order))

    def test_display_autoresize_once_and_hotplug(self):
        script = os.path.join(XFCE, "bootle-display-autoresize")
        self.assertTrue(os.access(script, os.X_OK), "bootle-display-autoresize must be executable")
        with tempfile.TemporaryDirectory() as d:
            log = os.path.join(d, "calls.log")
            with open(os.path.join(d, "xrandr"), "w") as f:
                f.write('#!/bin/sh\nif [ "$#" -eq 0 ]; then\n  printf "Virtual-1 connected primary 1280x720+0+0\\nHDMI-1 disconnected\\n"\nelse\n  printf "xrandr %%s\\n" "$*" >> "%s"\nfi\n' % log)
            with open(os.path.join(d, "xsetroot"), "w") as f:
                f.write('#!/bin/sh\nprintf "xsetroot %%s\\n" "$*" >> "%s"\n' % log)
            with open(os.path.join(d, "xfconf-query"), "w") as f:
                f.write('#!/bin/sh\nexit 0\n')
            with open(os.path.join(d, "udevadm"), "w") as f:
                f.write('#!/bin/sh\nprintf "UDEV  [1.0] change   /devices/pci0000:00/drm/card0 (drm)\\n"\n')
            for name in ("xrandr", "xsetroot", "xfconf-query", "udevadm"):
                os.chmod(os.path.join(d, name), 0o755)
            env = dict(os.environ, PATH=d + ":/usr/bin:/bin")
            r = subprocess.run([script, "--once"], env=env, capture_output=True, text=True, timeout=10)
            self.assertEqual(r.returncode, 0, r.stderr)
            with open(log) as f:
                lines = f.read().splitlines()
            self.assertIn("xrandr --output Virtual-1 --auto", lines)
            self.assertIn("xsetroot -solid #0f1419", lines)
            # Watch mode: initial apply + one DRM change event from udevadm -> two xrandr --auto calls.
            os.unlink(log)
            r = subprocess.run([script], env=env, capture_output=True, text=True, timeout=10)
            self.assertEqual(r.returncode, 0, r.stderr)
            with open(log) as f:
                lines = f.read().splitlines()
            self.assertEqual(lines.count("xrandr --output Virtual-1 --auto"), 2)

    def test_iso_installs_vm_display_autoresize(self):
        with open(os.path.join(ROOT, "scripts", "build_iso.sh")) as f:
            text = f.read()
        pkgs = text.split('DESKTOP_PKGS="', 1)[1].split('"', 1)[0].split()
        for pkg in ("spice-vdagent", "open-vm-tools-desktop", "xserver-xorg-video-qxl", "xserver-xorg-video-vmware"):
            self.assertIn(pkg, pkgs)
        self.assertIn("bootle-display-autoresize", text)
        self.assertIn('install -m 755 "${ROOTFS_DIR}/tmp/bootle-src/bin/bootle-vbox-resize" "${ROOTFS_DIR}/usr/local/bin/bootle-vbox-resize"', text)
        self.assertIn("in_chroot /usr/local/bin/bootle-vbox-resize --help", text)
        self.assertIn('install -m 755 "${ROOTFS_DIR}/tmp/bootle-src/bin/bootle-screensaver" "${ROOTFS_DIR}/usr/local/bin/bootle-screensaver"', text)
        self.assertIn("in_chroot /usr/local/bin/bootle-screensaver --help", text)
        self.assertIn(" bootle-screensaver ", text.split("for tool in", 1)[1].split("; do", 1)[0])
        for bad in ("udisks2", "gvfs", "thunar-volman"):
            self.assertNotIn(bad, pkgs)

    def test_iso_installs_splash(self):
        with open(os.path.join(ROOT, "scripts", "build_iso.sh")) as f:
            text = f.read()
        self.assertIn('ln -sf /usr/local/share/bootle/gui/bootle_splash.py "${ROOTFS_DIR}/usr/local/bin/bootle-splash"', text)
        self.assertIn("in_chroot /usr/local/bin/bootle-splash --help", text)

    def test_iso_forensic_tools_without_disk_daemons(self):
        with open(os.path.join(ROOT, "scripts", "build_iso.sh")) as f:
            text = f.read()
        pkgs = text.split('DESKTOP_PKGS="', 1)[1].split('"', 1)[0].split()
        for pkg in ("python3-capstone", "sleuthkit", "smartmontools", "nvme-cli", "mdadm", "gddrescue", "btrfs-progs", "efibootmgr"):
            self.assertIn(pkg, pkgs)
        mask = next(line for line in text.splitlines() if "systemctl mask smartmontools.service" in line).split()
        self.assertIn("smartd.service", mask)
        self.assertIn("nvmefc-boot-connections.service", mask)
        self.assertLess(text.index("systemctl disable smartmontools.service"), text.index("systemctl mask smartmontools.service"))
        self.assertIn("in_chroot python3 -c 'import capstone'", text)
        for bad in ("udisks2", "gvfs", "thunar-volman"):
            self.assertNotIn(bad, pkgs)

    def test_iso_installs_screenshot_tool(self):
        with open(os.path.join(ROOT, "scripts", "build_iso.sh")) as f:
            text = f.read()
        pkgs = text.split('DESKTOP_PKGS="', 1)[1].split('"', 1)[0].split()
        self.assertIn("xfce4-screenshooter", pkgs)
        tools = text.split("for tool in ", 1)[1].split("; do", 1)[0].split()
        self.assertIn("xfce4-screenshooter", tools)
        for bad in ("udisks2", "gvfs", "thunar-volman"):
            self.assertNotIn(bad, pkgs)

    def test_iso_mdadm_never_assembles_or_checks_arrays(self):
        with open(os.path.join(ROOT, "scripts", "build_iso.sh")) as f:
            text = f.read()
        code = [l for l in text.splitlines() if not l.lstrip().startswith("#")]
        code = " ".join(l.strip().rstrip("\\") for l in code)
        mask = code.split("systemctl mask mdmonitor.service", 1)[1].split("chroot", 1)[0].split()
        for unit in ("mdmonitor-oneshot.service", "mdmonitor-oneshot.timer", "mdcheck_start.timer", "mdcheck_continue.timer"):
            self.assertIn(unit, mask)
        # An enabled alias symlink makes masking fail, so mdmonitor is disabled first.
        self.assertLess(text.index("systemctl disable mdmonitor.service"), text.index("systemctl mask mdmonitor.service"))
        # udev incremental assembly and the initramfs hook (which copies those rules) are removed before the initrd is rebuilt.
        self.assertIn('lib/udev/rules.d/*md-raid*.rules', code)
        self.assertIn('initramfs-tools/hooks/mdadm', code)
        self.assertIn('initramfs-tools/scripts/*/mdadm', code)
        self.assertLess(text.index("initramfs-tools/hooks/mdadm"), text.index("update-initramfs -u"))
        # md devices are write-blocked from the moment they appear.
        with open(os.path.join(ROOT, "assets", "udev", "90-bootle-readonly.rules")) as f:
            self.assertIn("|md*", f.read())

    def test_iso_size_and_boot_hygiene(self):
        with open(os.path.join(ROOT, "scripts", "build_iso.sh")) as f:
            text = f.read()
        self.assertIn("SuggestsImportant=false", text)
        self.assertIn("RecommendsImportant=false", text)
        self.assertIn("build toolchain (gcc/cc) leaked", text)
        self.assertIn("-comp zstd -Xcompression-level 19 -no-exports", text)
        self.assertIn("COMPRESSLEVEL=19", text)
        self.assertIn("Storage=volatile", text)
        self.assertIn("--invalidation-mode checked-hash", text)
        self.assertIn('rm -f "${ROOTFS_DIR}/boot"/vmlinuz-*', text)
        # Third-party man pages must be pruned BEFORE installing Bootle's own man pages.
        self.assertLess(text.index('rm -rf "${ROOTFS_DIR}/usr/share/man"/*'), text.index('man/bootle.1'))
        # Never prune hwdb.d (SOURCE_DATE_EPOCH can trigger systemd-hwdb-update at boot).
        code = "\n".join(l for l in text.splitlines() if not l.lstrip().startswith("#"))
        self.assertNotIn("hwdb.d", code)

    def test_iso_toram_entry(self):
        with open(os.path.join(ROOT, "scripts", "build_iso.sh")) as f:
            text = f.read()
        title = 'menuentry "Bootle - Graphical Desktop (Copy to RAM - Safe to Unplug USB)"'
        self.assertIn(title, text)
        entry = text[text.index(title):].split("\n}", 1)[0]
        self.assertRegex(entry, r"linux\s+/live/vmlinuz boot=live .* toram\b")
        # The default (set default=0) is the first menuentry: toram.
        self.assertIn("set default=0", text)
        self.assertEqual(text.index("menuentry "), text.index(title))
        # The low-RAM fallback runs from the USB (no toram) and comes right after it.
        low = 'menuentry "Bootle - Graphical Desktop (Live USB - Low RAM < 2 GB)"'
        self.assertIn(low, text)
        low_entry = text[text.index(low):].split("\n}", 1)[0]
        self.assertNotIn("toram", low_entry)
        self.assertLess(text.index(title), text.index(low))
        self.assertLess(text.index(low), text.index("Console TUI Only"))

    def test_write_blocker_trusts_iso_uuid_not_labels(self):
        with open(os.path.join(ROOT, "scripts", "build_iso.sh")) as f:
            iso = f.read()
        self.assertIn('printf \'%s\\n\' "${ISO_UUID}" > "${ROOTFS_DIR}/etc/bootle-live.uuid"', iso)
        self.assertIn('chmod 0644 "${ROOTFS_DIR}/etc/bootle-live.uuid"', iso)
        ro = os.path.join(ROOT, "assets", "udev", "bootle-ro")
        with open(ro) as f:
            text = f.read()
        self.assertIn("/etc/bootle-live.uuid", text)
        self.assertIn('lsblk -nro UUID "/dev/$disk"', text)
        self.assertNotIn("BOOTLE_[A-Z]", text)
        self.assertNotIn("persistence", text)
        # toram with a forged BOOTLE_LIVE label and no matching UUID: the disk still goes read-only.
        with tempfile.TemporaryDirectory() as d:
            log = os.path.join(d, "log")
            stubs = {"findmnt": "", "lsblk": "echo 'BOOTLE_LIVE BOOTLE_LIVE'",
                     "blockdev": 'echo "$@" >> ' + log}
            for name, body in stubs.items():
                with open(os.path.join(d, name), "w") as f:
                    f.write("#!/bin/sh\n" + body + "\n")
                os.chmod(os.path.join(d, name), 0o755)
            env = dict(os.environ, PATH=d + ":/usr/bin:/bin")
            subprocess.run(["sh", ro, "/dev/null"], env=env, check=True)  # not a block device: no-op
            dev = next((p for p in ("/dev/loop0", "/dev/sda", "/dev/vda", "/dev/nvme0n1") if os.path.exists(p)), None)
            if dev is None or os.path.exists("/etc/bootle-live.uuid"):
                return
            subprocess.run(["sh", ro, dev], env=env, check=True)
            with open(log) as f:
                self.assertEqual(f.read(), "--setro " + dev + "\n")
            # toram: a stale /run/live/medium source names the pulled stick; another stick on that name stays read-only.
            stubs = {"findmnt": "echo /dev/sdb1",
                     "cat": '[ "$1" = /proc/cmdline ] && { echo "boot=live toram"; exit 0; }; exec /bin/cat "$@"'}
            for name, body in stubs.items():
                with open(os.path.join(d, name), "w") as f:
                    f.write("#!/bin/sh\n" + body + "\n")
                os.chmod(os.path.join(d, name), 0o755)
            os.remove(log)
            subprocess.run(["sh", ro, dev], env=env, check=True)
            with open(log) as f:
                self.assertEqual(f.read(), "--setro " + dev + "\n")

    @staticmethod
    def _fake_usb(root, vid, pid, serial, mfr="SanDisk", product="Ultra Fit"):
        """A scsi disk dir under a USB device dir holding the descriptor files; returns the scsi disk dir."""
        usb = os.path.join(root, "devices", "usb1", "1-1")
        scsi = os.path.join(usb, "1-1:1.0", "host0", "target0:0:0", "0:0:0:0")
        os.makedirs(scsi)
        for name, value in (("idVendor", vid), ("idProduct", pid), ("serial", serial), ("manufacturer", mfr),
                            ("product", product)):
            with open(os.path.join(usb, name), "w") as f:
                f.write(value + "\n")
        return scsi

    def test_ram_lock_pins_boot_usb_hardware(self):
        path = os.path.join(ROOT, "assets", "harden", "bootle-ram-lock")
        with tempfile.TemporaryDirectory() as d:
            sys_dir, out = os.path.join(d, "sys"), os.path.join(d, "boot-usb.id")
            os.makedirs(os.path.join(sys_dir, "block", "sdzz"))
            os.symlink(self._fake_usb(sys_dir, "0781", "5583", "4C53\x1b[2J "),
                       os.path.join(sys_dir, "block", "sdzz", "device"))
            env = dict(os.environ, BOOTLE_SYS=sys_dir, BOOTLE_USB_ID=out, BOOTLE_BOOT_DEV="/dev/sdzz")
            r = subprocess.run(["sh", path, "--capture-usb-id"], env=env, capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stderr)
            with open(out) as f:
                self.assertEqual(f.read(), "vid=0781\npid=5583\nserial=4C53[2J\nmanufacturer=SanDisk\nproduct=Ultra Fit\n")
            self.assertEqual(os.stat(out).st_mode & 0o777, 0o644)
            # toram: the medium's source is /dev/shm, no disk; the stick is found by the ISO label or UUID instead
            os.remove(out)
            for name, body in (("findmnt", "echo /dev/shm"), ("lsblk", "echo BOOTLE_LIVE"), ("cat", "exit 1")):
                with open(os.path.join(d, name), "w") as f:
                    f.write("#!/bin/sh\n" + body + "\n")
                os.chmod(os.path.join(d, name), 0o755)
            with open(path) as f, open(os.path.join(d, "lock"), "w") as g:
                g.write(f.read().replace("PATH=/usr/sbin:/usr/bin:/sbin:/bin\n", ""))  # keep the stubs' PATH
            r = subprocess.run(["sh", os.path.join(d, "lock"), "--capture-usb-id"],
                               env=dict(env, BOOTLE_BOOT_DEV="", PATH=d + ":/usr/bin:/bin"))
            self.assertEqual(r.returncode, 0)
            self.assertTrue(os.path.exists(out))
            # VM disk (virtio, no USB parent): no file, so the ISO UUID check alone stays in force
            os.remove(out)
            vda = os.path.join(sys_dir, "devices", "pci0000:00", "virtio1", "block", "vdzz")
            os.makedirs(vda)
            os.makedirs(os.path.join(sys_dir, "block", "vdzz"))
            os.symlink(vda, os.path.join(sys_dir, "block", "vdzz", "device"))
            r = subprocess.run(["sh", path, "--capture-usb-id"], env=dict(env, BOOTLE_BOOT_DEV="/dev/vdzz"))
            self.assertNotEqual(r.returncode, 0)
            self.assertFalse(os.path.exists(out))
            self.assertNotEqual(subprocess.run(["sh", path, "--capture-usb-id"],
                                               env=dict(env, BOOTLE_BOOT_DEV="/dev/../sdzz")).returncode, 0)

    def test_write_blocker_rejects_cloned_usb(self):
        """toram, a stick with this build's ISO UUID: exempt only when its USB hardware is the pinned boot stick."""
        ro = os.path.join(ROOT, "assets", "udev", "bootle-ro")
        dev = next((p for p in ("/dev/loop0", "/dev/sda", "/dev/vda", "/dev/nvme0n1") if os.path.exists(p)), None)
        if dev is None:
            self.skipTest("no block device to run bootle-ro on")
        uuid = "2026-01-01-00-00-00-00"
        pin = "vid=0781\npid=5583\nserial=ORIG1\nmanufacturer=SanDisk\nproduct=Ultra Fit\n"
        with tempfile.TemporaryDirectory() as d:
            log, pin_file = os.path.join(d, "log"), os.path.join(d, "pin")
            stubs = {"findmnt": "",
                     "lsblk": 'case "$*" in *UUID*) echo ' + uuid + ' ;; esac',
                     "blockdev": 'echo "$@" >> ' + log,
                     "cat": 'case "$1" in /proc/cmdline) echo "boot=live toram" ;; /etc/bootle-live.uuid) echo ' + uuid +
                            ' ;; /run/bootle-boot-usb.id) exec /bin/cat ' + pin_file + ' ;; *) exec /bin/cat "$@" ;; esac',
                     "realpath": 'case "$1" in /sys/block/*/device) echo "$FAKE_USB_DEV" ;; *) exec /usr/bin/realpath "$@" ;; esac'}
            for name, body in stubs.items():
                with open(os.path.join(d, name), "w") as f:
                    f.write("#!/bin/sh\n" + body + "\n")
                os.chmod(os.path.join(d, name), 0o755)
            env = dict(os.environ, PATH=d + ":/usr/bin:/bin")

            def run(vid, pid, serial, pinned=pin):
                root = tempfile.mkdtemp(dir=d)
                env["FAKE_USB_DEV"] = self._fake_usb(root, vid, pid, serial)
                with open(pin_file, "w") as f:
                    f.write(pinned)
                if os.path.exists(log):
                    os.remove(log)
                subprocess.run(["sh", ro, dev], env=env, check=True)
                return os.path.exists(log)

            self.assertFalse(run("0781", "5583", "ORIG1"), "the pinned boot stick stays writable")
            self.assertTrue(run("0951", "1666", "CLONE"), "clone with the same ISO UUID on other hardware")
            self.assertTrue(run("0781", "5583", "OTHER"), "same model, other serial")
            self.assertFalse(run("0781", "5583", "OTHER", pin.replace("ORIG1", "")), "pin without serial: vid/pid")
            self.assertFalse(run("0951", "1666", "CLONE", ""), "no pin (VM disk): UUID check alone")
            check = ["sh", ro, dev, "--check"]  # bootle-storage: the same answer, nothing set read-only
            self.assertEqual(subprocess.run(check, env=env).returncode, 0)
            with open(pin_file, "w") as f:
                f.write(pin)
            self.assertEqual(subprocess.run(check, env=env).returncode, 1)
            self.assertFalse(os.path.exists(log))

    def test_iso_writes_bootle_meta(self):
        with open(os.path.join(ROOT, "scripts", "build_iso.sh")) as f:
            iso = f.read()
        self.assertIn("printf 'version=%s\\nschema=1\\niso_uuid=%s\\n' \"${BOOTLE_VERSION}\" \"${ISO_UUID}\" "
                      "> \"${ROOTFS_DIR}/etc/bootle-meta\"", iso)
        self.assertIn('chmod 0644 "${ROOTFS_DIR}/etc/bootle-meta"', iso)
        self.assertIn('install -m 0644 "${ROOTFS_DIR}/etc/bootle-meta" "${CD_DIR}/live/bootle-meta"', iso)
        self.assertIn('BOOTLE_VERSION="${BOOTLE_VERSION:-dev}"', iso)
        # the squashfs (and so /etc/bootle-meta) is packed after the meta file is written
        self.assertLess(iso.index("/etc/bootle-meta\""), iso.index("mksquashfs"))

    def test_iso_ram_hardening(self):
        with open(os.path.join(ROOT, "scripts", "build_iso.sh")) as f:
            iso = f.read()
        harden = re.search(r'KERNEL_HARDEN="([^"]*)"', iso).group(1).split()
        for opt in ("nohibernate", "init_on_alloc=1"):
            self.assertIn(opt, harden)
        self.assertNotIn("init_on_free=1", harden)  # zeroing freed pages too slows the whole scan
        self.assertNotIn("lockdown", " ".join(harden))  # flashrom and /dev/cpu/N/msr need it off
        self.assertIn("iomem=relaxed", iso)
        for line in ('assets/harden/99-bootle-harden.conf" "${ROOTFS_DIR}/etc/sysctl.d/99-bootle-harden.conf"',
                     'assets/harden/bootle-ram-lock" "${ROOTFS_DIR}/usr/local/sbin/bootle-ram-lock"',
                     'assets/harden/bootle-ram-lock.service" "${ROOTFS_DIR}/etc/systemd/system/bootle-ram-lock.service"',
                     'chroot "${ROOTFS_DIR}" systemctl enable bootle-ram-lock.service'):
            self.assertIn(line, iso)
        hook = 'assets/harden/init-bottom-squashfs-hash" "${ROOTFS_DIR}/etc/initramfs-tools/scripts/init-bottom/bootle-squashfs-hash"'
        self.assertLess(iso.index(hook), iso.index("update-initramfs -u"))
        # The hash cpio is appended after mksquashfs and before sha256sum.txt covers live/.
        append = iso.index("etc/bootle-squashfs.sha256")
        self.assertLess(iso.index('mksquashfs "${ROOTFS_DIR}"'), append)
        self.assertLess(append, iso.index("sha256sum.txt"))
        self.assertIn("cpio -o -H newc", iso)
        self.assertIn('>> "${CD_DIR}/live/initrd.img"', iso)
        with open(os.path.join(ROOT, "assets", "harden", "99-bootle-harden.conf")) as f:
            conf = dict(l.split(" = ") for l in f.read().splitlines() if l and not l.startswith("#"))
        self.assertEqual(conf["kernel.kexec_load_disabled"], "1")
        self.assertEqual(conf["kernel.yama.ptrace_scope"], "2")
        self.assertEqual(conf["net.ipv6.conf.all.disable_ipv6"], "1")
        self.assertEqual(len(conf), 12)
        with open(os.path.join(ROOT, "assets", "harden", "bootle-ram-lock.service")) as f:
            unit = f.read()
        self.assertIn("After=local-fs.target systemd-udev-settle.service", unit)
        self.assertIn("Wants=systemd-udev-settle.service", unit)
        self.assertIn("WantedBy=multi-user.target", unit)

    def test_ram_lock_script(self):
        path = os.path.join(ROOT, "assets", "harden", "bootle-ram-lock")
        with open(path) as f:
            text = f.read()
        self.assertIn("bootle.allow_modules=1", text)
        self.assertIn("echo 1 > /proc/sys/kernel/modules_disabled", text)
        self.assertIn("mount -o remount,ro /run/live/medium", text)
        for d in ("/tmp", "/dev/shm"):
            self.assertIn("mount -o remount,bind,noexec,nosuid,nodev " + d, text)
        self.assertIn("mountpoint -q /tmp 2>/dev/null || mount --bind /tmp /tmp", text)
        self.assertIn("/run/bootle-squashfs.sha256", text)
        self.assertIn("/run/bootle-squashfs.tampered", text)
        for mod in ("msr", "usb_storage", "dm_crypt", "algif_skcipher", "raid456", "ntfs3", "fuse", "nls_cp437", "nls_ascii", "mmc_block", "isofs", "dm_snapshot"):
            self.assertRegex(text, r"\b" + mod + r"\b")
        # The module lock comes after the preload loop, the hash check reads only.
        self.assertLess(text.index("modprobe -q"), text.index("modules_disabled"))
        # Unprivileged run (CI, container): every write fails quietly, the script still exits 0.
        if os.geteuid() != 0:
            r = subprocess.run(["sh", path], capture_output=True, text=True, timeout=60)
            self.assertEqual(r.returncode, 0, r.stderr)
        hook = os.path.join(ROOT, "assets", "harden", "init-bottom-squashfs-hash")
        r = subprocess.run(["sh", hook, "prereqs"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        with open(hook) as f:
            self.assertIn("cat /etc/bootle-squashfs.sha256 > /run/bootle-squashfs.sha256", f.read())

    def test_shell_syntax(self):
        for path in ("assets/xfce/bootle-desktop", "assets/xfce/xinitrc", "assets/xfce/bootle-reports",
                     "assets/xfce/bootle-display-autoresize", "assets/bootle-storage",
                     "assets/harden/bootle-ram-lock", "assets/harden/init-bottom-squashfs-hash",
                     "scripts/build_iso.sh", "scripts/setup_usb.sh", "scripts/run_qemu_vm.sh"):
            path = os.path.join(ROOT, path)
            shells = ["bash"] if (path.endswith(".sh") or path.endswith("bootle-storage")) else ["bash", "sh"]
            for sh in shells:
                r = subprocess.run([sh, "-n", path], capture_output=True, text=True)
                self.assertEqual(r.returncode, 0, sh + " " + path + ": " + r.stderr)


if __name__ == "__main__":
    unittest.main()
