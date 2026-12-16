#!/usr/bin/env bash
# ==============================================================================
# Bootle Debian-Based Live ISO Generator
# Creates a standalone, bootable hybrid ISO (BIOS + UEFI) with Amnesic Live Boot.
# ==============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

# Reproducible timestamps: derive from the last commit when building from git.
if [ -z "${SOURCE_DATE_EPOCH:-}" ]; then
    SOURCE_DATE_EPOCH="$(git -C "$REPO_ROOT" log -1 --format=%ct 2>/dev/null || date -u +%s)"
fi
export SOURCE_DATE_EPOCH
ISO_DATE="$(date -u -d "@${SOURCE_DATE_EPOCH}" +%Y%m%d%H%M%S)00"
# ISO9660 UUID that xorriso derives from --modification-date; blkid shows it as /dev/disk/by-uuid/<this>.
ISO_UUID="$(date -u -d "@${SOURCE_DATE_EPOCH}" +%Y-%m-%d-%H-%M-%S)-00"
BOOTLE_VERSION="$(git -C "$REPO_ROOT" describe --tags --always 2>/dev/null || true)"
BOOTLE_VERSION="${BOOTLE_VERSION#v}"
BOOTLE_VERSION="${BOOTLE_VERSION:-dev}"

WORK_DIR="/tmp/bootle_iso_workspace"
ROOTFS_DIR="${WORK_DIR}/chroot"
CD_DIR="${WORK_DIR}/iso_root"
OUTPUT_DIR="${REPO_ROOT}/dist"
ISO_NAME="${1:-bootle-live-amd64.iso}"
DEBIAN_VERSION="bookworm"
DEBIAN_MIRROR="http://deb.debian.org/debian"

echo "=== Bootle Live ISO Build Automation ==="
echo "Debian Base: ${DEBIAN_VERSION}"
echo "Output ISO:  ${OUTPUT_DIR}/${ISO_NAME}"

# Ensure root privileges
if [ "$(id -u)" -ne 0 ]; then
    echo "[-] Error: ISO generation requires root privileges (sudo)."
    exit 1
fi
# cpio appends the SquashFS hash to the initrd in Step 5.
command -v cpio > /dev/null || { echo "[-] Error: cpio is required on the build host."; exit 1; }

# Clean previous build artifacts. A killed earlier run can leave the host's /proc, /sys or /dev bound under the
# rootfs, and rm -rf would recurse into them: unmount those first and never cross a filesystem boundary.
findmnt -rn -o TARGET | awk -v p="${WORK_DIR}/" 'index($0, p) == 1' | sort -r | while read -r mnt; do
    umount "${mnt}" || { echo "[-] Error: cannot unmount stale ${mnt}; aborting."; exit 1; }
done
rm -rf --one-file-system "${WORK_DIR}"
mkdir -p "${WORK_DIR}" "${CD_DIR}/live" "${CD_DIR}/boot/grub" "${OUTPUT_DIR}"

echo "[+] Step 1/6: Bootstrapping Debian 12 (Bookworm) minimal rootfs..."
debootstrap --arch=amd64 \
            --variant=minbase \
            --include=linux-image-amd64,live-boot,systemd,systemd-sysv,libblkid1,libudev1,libssl3,libsqlite3-0,libyara9,cryptsetup,lvm2,util-linux,gdisk,e2fsprogs,ntfs-3g,gzip,xz-utils,zstd,lz4,bzip2,flashrom,gpm,plymouth,console-setup-linux,vim-tiny,nano,man-db,less \
            "${DEBIAN_VERSION}" "${ROOTFS_DIR}" "${DEBIAN_MIRROR}"

# The kernel and every library must carry Debian's security fixes, not only the last point release:
# the live system mounts attacker-controlled filesystems.
cat << EOF_APT > "${ROOTFS_DIR}/etc/apt/sources.list"
deb ${DEBIAN_MIRROR} ${DEBIAN_VERSION} main
deb ${DEBIAN_MIRROR} ${DEBIAN_VERSION}-updates main
deb http://security.debian.org/debian-security ${DEBIAN_VERSION}-security main
EOF_APT
trap 'for fs in dev sys proc; do umount -l "${ROOTFS_DIR}/${fs}" 2>/dev/null || true; done' EXIT
for fs in proc sys dev; do mount --bind "/${fs}" "${ROOTFS_DIR}/${fs}"; done
in_chroot() { chroot "${ROOTFS_DIR}" env DEBIAN_FRONTEND=noninteractive "$@"; }
in_chroot apt-get update
# full-upgrade: a kernel security fix bumps the ABI (new linux-image-* package), which plain upgrade holds back.
in_chroot apt-get -y full-upgrade

echo "[+] Step 2/6: Compiling Bootle inside the rootfs..."
# Built against the rootfs's own libraries: a binary from the build host links sonames Debian 12 may not ship.
BUILD_DEPS="gcc make libc6-dev libssl-dev libsqlite3-dev libyara-dev"
in_chroot apt-get install -y --no-install-recommends ${BUILD_DEPS}
# version.h needs git, which the rootfs lacks: generate it here and copy it along with the tracked sources.
rm -f "${REPO_ROOT}/include/version.h"
make -C "${REPO_ROOT}" version
mkdir -p "${ROOTFS_DIR}/tmp/bootle-src"
{ git -C "${REPO_ROOT}" ls-files -z; printf 'include/version.h\0'; } |
    tar -C "${REPO_ROOT}" --null -T - -cf - | tar -C "${ROOTFS_DIR}/tmp/bootle-src" -xf -
in_chroot make -C /tmp/bootle-src all
install -m 755 "${ROOTFS_DIR}/tmp/bootle-src/bin/bootle" "${ROOTFS_DIR}/usr/local/bin/bootle"
install -m 755 "${ROOTFS_DIR}/tmp/bootle-src/bin/bootle-vbox-resize" "${ROOTFS_DIR}/usr/local/bin/bootle-vbox-resize"
install -m 755 "${ROOTFS_DIR}/tmp/bootle-src/bin/bootle-screensaver" "${ROOTFS_DIR}/usr/local/bin/bootle-screensaver"
rm -rf "${ROOTFS_DIR}/tmp/bootle-src"
in_chroot apt-get -y purge ${BUILD_DEPS}
# Default autoremove keeps Suggests/Recommends (apt -> dpkg-dev -> gcc/binutils/sanitizers, ~200 MiB).
in_chroot apt-get -y --purge -o APT::AutoRemove::SuggestsImportant=false -o APT::AutoRemove::RecommendsImportant=false autoremove
if in_chroot dpkg-query -W -f='${Status}' gcc 2>/dev/null | grep -q "install ok installed" || \
   in_chroot sh -c 'command -v cc' > /dev/null 2>&1; then
    echo "[-] Error: build toolchain (gcc/cc) leaked into the live ISO."
    exit 1
fi
# Default boot mode: a minimal XFCE desktop running bootle-gui, VM guest display auto-resize agents/drivers
# (QEMU SPICE/QXL, VMware, VirtualBox VMSVGA/VBoxVGA via KMS+xrandr), plus the inspector's disassembler and the
# examiner's disk tools (Sleuth Kit, SMART, NVMe, mdadm, ddrescue, btrfs, efibootmgr). No recommends: they pull in automounters.
DESKTOP_PKGS="xserver-xorg-core xserver-xorg-video-fbdev xserver-xorg-video-vesa xserver-xorg-video-qxl xserver-xorg-video-vmware xserver-xorg-input-libinput xinit x11-xserver-utils dbus-x11 xfwm4 xfce4-panel xfce4-session xfce4-settings xfdesktop4 xfce4-terminal thunar mousepad adwaita-icon-theme gnome-themes-extra fonts-dejavu-core python3-gi gir1.2-gtk-3.0 python3-capstone spice-vdagent open-vm-tools-desktop sleuthkit smartmontools nvme-cli mdadm gddrescue btrfs-progs efibootmgr xfce4-screenshooter"
in_chroot apt-get install -y --no-install-recommends ${DESKTOP_PKGS}
# Forensic gate: an automounter would mount a suspect partition the moment the desktop sees it.
for bad in udisks2 gvfs gvfs-daemons gvfs-backends thunar-volman; do
    if in_chroot dpkg-query -W -f='${Status}' "$bad" 2>/dev/null | grep -q "install ok installed"; then
        echo "[-] Error: automounter $bad must not be in the live ISO."
        exit 1
    fi
done
in_chroot apt-get clean
# bootle-gui and the desktop launchers; the X session and XFCE settings go in with the data files below.
install -d -m 755 "${ROOTFS_DIR}/usr/local/share/bootle/gui"
install -m 755 "${REPO_ROOT}/gui/bootle_gui.py" "${REPO_ROOT}/gui/bootle_splash.py" "${ROOTFS_DIR}/usr/local/share/bootle/gui/"
install -m 644 "${REPO_ROOT}/gui/bootle_gui_core.py" "${REPO_ROOT}/gui/bootle_gui.css" "${ROOTFS_DIR}/usr/local/share/bootle/gui/"
ln -sf /usr/local/share/bootle/gui/bootle_gui.py "${ROOTFS_DIR}/usr/local/bin/bootle-gui"
ln -sf /usr/local/share/bootle/gui/bootle_splash.py "${ROOTFS_DIR}/usr/local/bin/bootle-splash"
install -m 644 "${REPO_ROOT}/assets/plymouth/logo.png" "${ROOTFS_DIR}/usr/local/share/bootle/logo.png"
install -m 755 "${REPO_ROOT}/assets/xfce/bootle-desktop" "${REPO_ROOT}/assets/xfce/bootle-reports" "${REPO_ROOT}/assets/xfce/bootle-display-autoresize" "${ROOTFS_DIR}/usr/local/bin/"
in_chroot python3 -c 'import gi; gi.require_version("Gtk", "3.0"); from gi.repository import Gtk' ||
    { echo "[-] Error: GTK 3 for Python does not load in the live system."; exit 1; }
in_chroot python3 -c 'import capstone' || { echo "[-] Error: capstone for Python does not load in the live system."; exit 1; }
in_chroot /usr/local/bin/bootle-gui --help > /dev/null || { echo "[-] Error: bootle-gui does not start."; exit 1; }
in_chroot /usr/local/bin/bootle-splash --help > /dev/null || { echo "[-] Error: bootle-splash does not start."; exit 1; }
in_chroot /usr/local/bin/bootle-vbox-resize --help > /dev/null || { echo "[-] Error: bootle-vbox-resize does not start."; exit 1; }
in_chroot /usr/local/bin/bootle-screensaver --help > /dev/null || { echo "[-] Error: bootle-screensaver does not start."; exit 1; }
# Precompile GUI bytecode with checked-hash so SOURCE_DATE_EPOCH mtime clamping never invalidates .pyc files.
in_chroot python3 -m compileall -q --invalidation-mode checked-hash /usr/local/share/bootle/gui
# Secure Boot: Debian's shim (signed by Microsoft) loads Debian's signed GRUB, which checks Debian's signed kernel.
# With Secure Boot off shim runs the same GRUB unchecked, so one chain boots both ways.
SIGNED_DIR="${WORK_DIR}/signed"
in_chroot sh -c 'cd /tmp && apt-get download shim-signed grub-efi-amd64-signed && for d in ./*.deb; do dpkg-deb -x "$d" /tmp/signed; done && rm -f ./*.deb'
mv "${ROOTFS_DIR}/tmp/signed" "${SIGNED_DIR}"
# Remove apt lists and binary caches after the last apt-get call (~169 MB uncompressed).
rm -rf "${ROOTFS_DIR}/var/lib/apt/lists"/* "${ROOTFS_DIR}/var/cache/apt"/*.bin \
       "${ROOTFS_DIR}/var/cache/debconf"/*-old "${ROOTFS_DIR}/var/log"/*.log "${ROOTFS_DIR}/var/log/apt"/*
if in_chroot ldd /usr/local/bin/bootle | grep -q "not found"; then
    in_chroot ldd /usr/local/bin/bootle
    echo "[-] Error: bootle needs a library the live system does not ship."
    exit 1
fi
# Every program bootle runs at scan time (grep execlp/execvp in src/ when adding one).
# Then everything the desktop session runs (assets/xfce).
for tool in bash cryptsetup vgchange lvs pvs xz gzip zstd lz4 bzip2 flashrom systemctl man vi nano sgdisk partx wipefs mkfs.ext4 udevadm \
            bootle-gui bootle-splash bootle-desktop bootle-reports bootle-display-autoresize bootle-vbox-resize bootle-screensaver startx Xorg xsetroot xrandr xfconf-query dbus-launch startxfce4 thunar xfce4-terminal xfce4-screenshooter \
            spice-vdagent vmtoolsd mactime smartctl nvme; do
    in_chroot sh -c "command -v ${tool}" > /dev/null || { echo "[-] Error: live system lacks ${tool}."; exit 1; }
done
# Unmount before the rootfs is squashed, or the host's /proc, /sys and /dev end up in the image.
for fs in dev sys proc; do umount "${ROOTFS_DIR}/${fs}"; done
trap - EXIT

echo "[+] Step 3/6: Installing Bootle data files into rootfs..."
# Prune third-party man pages, non-English locales, docs (keep copyright), extra console fonts and giant bitmap icons
# BEFORE installing Bootle's own man pages. Never prune hwdb.d (SOURCE_DATE_EPOCH can trigger systemd-hwdb-update).
rm -rf "${ROOTFS_DIR}/usr/share/man"/* "${ROOTFS_DIR}/var/cache/man"/*
find "${ROOTFS_DIR}/usr/share/locale" -mindepth 1 -maxdepth 1 -type d ! -name 'en*' -exec rm -rf {} + 2>/dev/null || true
find "${ROOTFS_DIR}/usr/share/doc" -mindepth 2 ! -name 'copyright' -delete 2>/dev/null || true
find "${ROOTFS_DIR}/usr/share/consolefonts" -mindepth 1 ! -name 'Uni2-Terminus*' -delete 2>/dev/null || true
rm -rf "${ROOTFS_DIR}/usr/share/icons/Adwaita/64x64" "${ROOTFS_DIR}/usr/share/icons/Adwaita/96x96" \
       "${ROOTFS_DIR}/usr/share/icons/Adwaita/256x256" "${ROOTFS_DIR}/usr/share/icons/Adwaita/512x512"
chroot "${ROOTFS_DIR}" gtk-update-icon-cache -f /usr/share/icons/Adwaita 2>/dev/null || true
install -d -m 755 "${ROOTFS_DIR}/usr/share/bootle/rules"
install -m 644 "${REPO_ROOT}"/rules/*.json "${REPO_ROOT}"/rules/*.json.sig \
    "${REPO_ROOT}"/rules/*.yar "${REPO_ROOT}"/rules/*.yar.sig "${ROOTFS_DIR}/usr/share/bootle/rules/"
install -m 644 "${REPO_ROOT}/LICENSE" "${ROOTFS_DIR}/usr/share/bootle/LICENSE"
install -D -m 644 "${REPO_ROOT}/man/bootle.1" "${ROOTFS_DIR}/usr/share/man/man1/bootle.1"
install -D -m 644 "${REPO_ROOT}/man/bootle-checks.7" "${ROOTFS_DIR}/usr/share/man/man7/bootle-checks.7"
# man pages and logs page through less: arrows, j/k, PgUp/PgDn and the mouse wheel scroll; q quits.
printf 'PAGER=less\nMANPAGER=less\nLESS="-R --mouse --wheel-lines=3"\n' >> "${ROOTFS_DIR}/etc/environment"
# minbase leaves LANG unset (POSIX), so VTE would draw the TUI's UTF-8 box glyphs as ???. C.UTF-8 ships in libc-bin.
printf 'LANG=C.UTF-8\nLC_CTYPE=C.UTF-8\n' >> "${ROOTFS_DIR}/etc/environment"
install -d -m 755 "${ROOTFS_DIR}/etc/default"
printf 'LANG=C.UTF-8\nLC_CTYPE=C.UTF-8\n' > "${ROOTFS_DIR}/etc/default/locale"
# The dbx rules derive from Microsoft's secureboot_objects (BSD-2-Clause-Patent): ship its notice.
install -m 644 "${REPO_ROOT}/rules/sources/secureboot_objects-License.txt" "${ROOTFS_DIR}/usr/share/bootle/rules/"
# The firmware audit reads SMM/SMRR lock bits through /dev/cpu/N/msr (read-only).
install -d -m 755 "${ROOTFS_DIR}/etc/modules-load.d"
echo "msr" > "${ROOTFS_DIR}/etc/modules-load.d/bootle.conf"
# Write blocker: every disk except the Bootle USB is read-only from the moment udev sees it.
install -D -m 644 "${REPO_ROOT}/assets/udev/90-bootle-readonly.rules" "${ROOTFS_DIR}/etc/udev/rules.d/90-bootle-readonly.rules"
install -D -m 755 "${REPO_ROOT}/assets/udev/bootle-ro" "${ROOTFS_DIR}/usr/local/sbin/bootle-ro"
# bootle-ro exempts only the disk carrying this build's ISO UUID when the live medium is unknown (toram).
printf '%s\n' "${ISO_UUID}" > "${ROOTFS_DIR}/etc/bootle-live.uuid"
chmod 0644 "${ROOTFS_DIR}/etc/bootle-live.uuid"
# Build metadata: the TUI/GUI tell this build's stick from another Bootle USB in toram mode (schema bumps on storage changes).
printf 'version=%s\nschema=1\niso_uuid=%s\n' "${BOOTLE_VERSION}" "${ISO_UUID}" > "${ROOTFS_DIR}/etc/bootle-meta"
chmod 0644 "${ROOTFS_DIR}/etc/bootle-meta"
install -m 755 "${REPO_ROOT}/assets/bootle-storage" "${ROOTFS_DIR}/usr/local/sbin/bootle-storage"
# Never auto-activate LVM on the suspect disks; Bootle activates a volume group read-only on request.
rm -f "${ROOTFS_DIR}"/lib/udev/rules.d/69-lvm*.rules
# Its initramfs hook copies those rules and fails without them; the live initramfs needs no LVM.
rm -f "${ROOTFS_DIR}"/usr/share/initramfs-tools/hooks/lvm2 "${ROOTFS_DIR}"/usr/share/initramfs-tools/scripts/*/lvm2
chroot "${ROOTFS_DIR}" systemctl mask lvm2-monitor.service lvm2-lvmpolld.socket
# Timers that write to or snapshot mounted filesystems (e2scrub on LVM, fstrim) or fetch from the net.
# Also mask console-setup (getty@tty1 sets Terminus directly), systemd-pstore (must not clear EFI pstore evidence),
# dpkg-db-backup and journal-flush; keep keyboard-setup and blk-availability intact.
chroot "${ROOTFS_DIR}" systemctl mask e2scrub_all.timer e2scrub_reap.service fstrim.timer apt-daily.timer apt-daily-upgrade.timer man-db.timer \
                                      console-setup.service systemd-pstore.service dpkg-db-backup.timer systemd-journal-flush.service
install -d -m 755 "${ROOTFS_DIR}/etc/systemd/journald.conf.d"
printf '[Journal]\nStorage=volatile\n' > "${ROOTFS_DIR}/etc/systemd/journald.conf.d/bootle.conf"
# smartd polls every disk on boot and nvmefc-boot-connections attaches NVMe-over-FC disks: no daemon touches a
# suspect disk. Disable first: the enabled smartd.service alias symlink makes masking that name fail.
chroot "${ROOTFS_DIR}" systemctl disable smartmontools.service
chroot "${ROOTFS_DIR}" systemctl mask smartmontools.service smartd.service nvmefc-boot-connections.service
# mdadm must never assemble or check an array by itself: its udev rules incrementally assemble every member that
# appears, mdmonitor/mdcheck write to arrays, and its initramfs hook copies those rules. Bootle assembles read-only on request.
rm -f "${ROOTFS_DIR}"/lib/udev/rules.d/*md-raid*.rules "${ROOTFS_DIR}"/lib/udev/rules.d/*md-clustered*.rules
rm -f "${ROOTFS_DIR}"/usr/share/initramfs-tools/hooks/mdadm "${ROOTFS_DIR}"/usr/share/initramfs-tools/scripts/*/mdadm
# Disable first (mdmonitor/timers are enabled by the package): an enabled alias symlink makes masking fail.
# mdadm-waitidle.service is already a /dev/null link in Debian 12 and fails `systemctl disable`.
chroot "${ROOTFS_DIR}" systemctl disable mdmonitor.service mdmonitor-oneshot.timer mdcheck_start.timer mdcheck_continue.timer
chroot "${ROOTFS_DIR}" systemctl mask mdmonitor.service mdmonitor-oneshot.service mdmonitor-oneshot.timer \
                                      mdcheck_start.service mdcheck_start.timer mdcheck_continue.service mdcheck_continue.timer \
                                      mdadm-last-resort@.service mdadm-last-resort@.timer
# gpm passes the mouse to the text console, which forwards it to the TUI as X10 reports
chroot "${ROOTFS_DIR}" systemctl enable gpm.service
# RAM lock: sysctl hardening, then after coldplug freeze module loading, lock the medium, /tmp and /dev/shm, verify SquashFS.
install -D -m 644 "${REPO_ROOT}/assets/harden/99-bootle-harden.conf" "${ROOTFS_DIR}/etc/sysctl.d/99-bootle-harden.conf"
install -D -m 755 "${REPO_ROOT}/assets/harden/bootle-ram-lock" "${ROOTFS_DIR}/usr/local/sbin/bootle-ram-lock"
install -D -m 644 "${REPO_ROOT}/assets/harden/bootle-ram-lock.service" "${ROOTFS_DIR}/etc/systemd/system/bootle-ram-lock.service"
chroot "${ROOTFS_DIR}" systemctl enable bootle-ram-lock.service
# Boot splash between GRUB and the TUI; getty@tty1 waits for plymouth to quit, so Bootle starts on a clean screen.
install -d -m 755 "${ROOTFS_DIR}/usr/share/plymouth/themes/bootle"
install -m 644 "${REPO_ROOT}"/assets/plymouth/* "${ROOTFS_DIR}/usr/share/plymouth/themes/bootle/"
# Real GPUs: without a KMS driver in the initrd, plymouth waits 8 s for one, then the driver loading from the rootfs wipes the boot framebuffer.
# i915 runs without firmware; amdgpu/nouveau need non-free firmware the ISO does not ship, so they keep the framebuffer fallback.
echo "i915" >> "${ROOTFS_DIR}/etc/initramfs-tools/modules"
install -d -m 755 "${ROOTFS_DIR}/etc/initramfs-tools/conf.d"
printf 'COMPRESSLEVEL=19\n' > "${ROOTFS_DIR}/etc/initramfs-tools/conf.d/bootle.conf"
printf '[Daemon]\nTheme=bootle\nDeviceTimeout=2\n' > "${ROOTFS_DIR}/etc/plymouth/plymouthd.conf"
# The initrd hands the SquashFS hash (appended after mksquashfs below) to /run for bootle-ram-lock.
install -D -m 755 "${REPO_ROOT}/assets/harden/init-bottom-squashfs-hash" "${ROOTFS_DIR}/etc/initramfs-tools/scripts/init-bottom/bootle-squashfs-hash"
chroot "${ROOTFS_DIR}" update-initramfs -u
# XFCE desktop for root (the live user): settings, panel launchers, desktop icons and bootle-gui autostart.
XFCONF_DIR="${ROOTFS_DIR}/root/.config/xfce4/xfconf/xfce-perchannel-xml"
install -d -m 755 "${XFCONF_DIR}" "${ROOTFS_DIR}/root/Desktop" "${ROOTFS_DIR}/root/.config/autostart" "${ROOTFS_DIR}/root/.config/gtk-3.0"
cat << 'GTKCFG' > "${ROOTFS_DIR}/root/.config/gtk-3.0/settings.ini"
[Settings]
gtk-theme-name=Adwaita-dark
gtk-application-prefer-dark-theme=1
gtk-icon-theme-name=Adwaita
gtk-font-name=DejaVu Sans 10
GTKCFG
install -m 644 "${REPO_ROOT}/assets/xfce/gtk.css" "${ROOTFS_DIR}/root/.config/gtk-3.0/gtk.css"
install -m 644 "${REPO_ROOT}"/assets/xfce/*.xml "${XFCONF_DIR}/"
install -m 755 "${REPO_ROOT}/assets/xfce/xinitrc" "${ROOTFS_DIR}/root/.xinitrc"
install -D -m 644 "${REPO_ROOT}/assets/xfce/terminalrc" "${ROOTFS_DIR}/root/.config/xfce4/terminal/terminalrc"
for app in bootle-gui bootle-tui bootle-reports bootle-manual; do
    install -m 755 "${REPO_ROOT}/assets/xfce/${app}.desktop" "${ROOTFS_DIR}/usr/share/applications/"
    install -m 755 "${REPO_ROOT}/assets/xfce/${app}.desktop" "${ROOTFS_DIR}/root/Desktop/"
done
install -m 644 "${REPO_ROOT}/assets/xfce/bootle-gui.desktop" "${ROOTFS_DIR}/root/.config/autostart/"
# Panel launcher N reads its item from launcher-N (plugin ids in xfce4-panel.xml).
n=2
for item in bootle-gui.desktop bootle-tui.desktop bootle-reports.desktop xfce4-terminal.desktop; do
    install -D -m 644 "${ROOTFS_DIR}/usr/share/applications/${item}" "${ROOTFS_DIR}/root/.config/xfce4/panel/launcher-${n}/${item}"
    n=$((n + 1))
done

# Configure Hostname and Network
echo "bootle-live" > "${ROOTFS_DIR}/etc/hostname"
cat << 'SYSCONFIG' > "${ROOTFS_DIR}/etc/hosts"
127.0.0.1   localhost
127.0.1.1   bootle-live
SYSCONFIG

# Autologin on TTY1: the XFCE desktop with bootle-gui (bootle-desktop falls back to the TUI when X fails),
# or only the console TUI when booted with bootle.mode=tui; bash once either exits.
# No $ in ExecStart: systemd would expand it.
mkdir -p "${ROOTFS_DIR}/etc/systemd/system/getty@tty1.service.d"
cat << 'SYSCONFIG' > "${ROOTFS_DIR}/etc/systemd/system/getty@tty1.service.d/override.conf"
[Service]
Environment=HOME=/root
Environment=USER=root
# Terminus: crisper than the VGA font, same 8x16 cell, and has every glyph the TUI draws
ExecStartPre=-/usr/bin/setfont /usr/share/consolefonts/Uni2-Terminus16.psf.gz
ExecStart=
ExecStart=-/bin/bash -c "if grep -qw bootle.mode=tui /proc/cmdline; then /usr/local/bin/bootle; else /usr/local/bin/bootle-desktop; fi; exec /bin/bash 2>&1"
StandardInput=tty
StandardOutput=tty
StandardError=journal
Restart=no
SYSCONFIG

echo "[+] Step 4/6: Extracting kernel & initramfs for ISO boot..."
# Newest kernel (the one update-initramfs -u rebuilt above) and the initrd of that same version.
vmlinuz_path=$(printf '%s\n' "${ROOTFS_DIR}/boot"/vmlinuz-* | sort -V | tail -n 1)
initrd_path="${ROOTFS_DIR}/boot/initrd.img-${vmlinuz_path##*/vmlinuz-}"
[ -f "${vmlinuz_path}" ] && [ -f "${initrd_path}" ] || { echo "[-] Error: no kernel/initrd pair in ${ROOTFS_DIR}/boot."; exit 1; }
cp "${vmlinuz_path}" "${CD_DIR}/live/vmlinuz"
cp "${initrd_path}" "${CD_DIR}/live/initrd.img"
install -m 0644 "${ROOTFS_DIR}/etc/bootle-meta" "${CD_DIR}/live/bootle-meta"
# Kernel and initrd live in /live/ on the ISO; keeping copies in SquashFS wastes ~54 MB and nothing reads them.
rm -f "${ROOTFS_DIR}/boot"/vmlinuz-* "${ROOTFS_DIR}/boot"/initrd.img-* \
      "${ROOTFS_DIR}/boot"/System.map-* "${ROOTFS_DIR}/boot"/config-*
# GRUB must boot this medium, never a /live tree planted on the suspect disk: search for a
# per-build marker instead of /live/vmlinuz. setup_usb.sh copies it along with the ISO files.
BOOT_ID="$(git -C "${REPO_ROOT}" rev-parse --short=12 HEAD 2>/dev/null || echo nogit)-${SOURCE_DATE_EPOCH}"
BOOT_MARKER="/live/bootle-${BOOT_ID}.id"
# Kernel hardening that costs the scan little (no init_on_free: zeroing every freed page too slows YARA, decompression and FUSE I/O); no lockdown, which would block flashrom and /dev/cpu/N/msr.
KERNEL_HARDEN="slab_nomerge init_on_alloc=1 nohibernate page_alloc.shuffle=1 randomize_kstack_offset=on vsyscall=none debugfs=off systemd.gpt_auto=0"
echo "${BOOT_ID}" > "${CD_DIR}${BOOT_MARKER}"

echo "[+] Step 5/6: Compressing root filesystem into SquashFS..."
# mksquashfs reads the exported SOURCE_DATE_EPOCH itself and rejects -mkfs-time/-all-time alongside it.
# zstd level 19 with default 128 KiB blocks decompresses ~10x faster than xz on cold USB boot without 1 MiB miss penalty.
mksquashfs "${ROOTFS_DIR}" "${CD_DIR}/live/filesystem.squashfs" \
           -comp zstd -Xcompression-level 19 -no-exports -noappend -wildcards
# Append the SquashFS hash to the initrd as an uncompressed newc cpio: the kernel unpacks concatenated archives,
# each starting on a 4-byte boundary, so pad first. init-bottom/bootle-squashfs-hash passes it to /run.
HASH_DIR="${WORK_DIR}/squashfs-hash"
mkdir -p "${HASH_DIR}/etc"
sha256sum "${CD_DIR}/live/filesystem.squashfs" | cut -d ' ' -f 1 > "${HASH_DIR}/etc/bootle-squashfs.sha256"
touch -d "@${SOURCE_DATE_EPOCH}" "${HASH_DIR}/etc" "${HASH_DIR}/etc/bootle-squashfs.sha256"
truncate -s %4 "${CD_DIR}/live/initrd.img"
(cd "${HASH_DIR}" && printf 'etc\netc/bootle-squashfs.sha256\n' | cpio -o -H newc -R 0:0 --reproducible --quiet) >> "${CD_DIR}/live/initrd.img"

echo "[+] Step 6/6: Assembling GRUB2 hybrid boot configuration..."
# live-media=removable: live-boot must not take filesystem.squashfs from an internal (suspect) disk.
# systemd.swap=no: never activate swap found on the suspect disk.
# verify-checksums is live-boot's media check: it checks live/ against sha256sum.txt, then always reboots
# (or halts on a mismatch), so it gets its own entry; on a normal entry every boot would loop.
LIVE_LINUX="systemd.swap=no iomem=relaxed ${KERNEL_HARDEN} quiet splash systemd.show_status=0 loglevel=3"
cat << EOF_GRUB > "${CD_DIR}/boot/grub/grub.cfg"
set default=0
set timeout=3

insmod part_gpt
insmod part_msdos
insmod fat
insmod iso9660
insmod search
insmod search_fs_file
insmod search_label
insmod linux
insmod font
insmod gfxterm

search --no-floppy --set=root --file ${BOOT_MARKER}

# Default, toram: live-boot copies the squashfs into RAM, so the USB can be unplugged after boot.
menuentry "Bootle - Graphical Desktop (Copy to RAM - Safe to Unplug USB)" {
    search --no-floppy --set=root --file ${BOOT_MARKER}
    linux  /live/vmlinuz boot=live components live-media=removable ${LIVE_LINUX} toram
    initrd /live/initrd.img
}

# Fallback for machines with too little RAM to hold the squashfs: runs from the USB, which must stay plugged in.
menuentry "Bootle - Graphical Desktop (Live USB - Low RAM < 2 GB)" {
    search --no-floppy --set=root --file ${BOOT_MARKER}
    linux  /live/vmlinuz boot=live components live-media=removable ${LIVE_LINUX}
    initrd /live/initrd.img
}

# bootle.mode=tui: the getty on tty1 runs the console TUI and never starts X.
menuentry "Bootle - Console TUI Only (Fast / Low RAM / Safe Graphics)" {
    search --no-floppy --set=root --file ${BOOT_MARKER}
    linux  /live/vmlinuz boot=live components live-media=removable ${LIVE_LINUX} bootle.mode=tui
    initrd /live/initrd.img
}

# Fallback for USB SSDs/enclosures that do not report removable: find this build's ISO by UUID (same trust as the GRUB search above).
menuentry "Bootle - USB not detected (non-removable USB drive)" {
    search --no-floppy --set=root --file ${BOOT_MARKER}
    linux  /live/vmlinuz boot=live components live-media=/dev/disk/by-uuid/${ISO_UUID} ${LIVE_LINUX}
    initrd /live/initrd.img
}

menuentry "Bootle - Live Rootkit & Bootkit Forensic System (Debug Verbose)" {
    search --no-floppy --set=root --file ${BOOT_MARKER}
    linux  /live/vmlinuz boot=live components live-media=removable systemd.swap=no iomem=relaxed ${KERNEL_HARDEN} verbose bootle.mode=tui
    initrd /live/initrd.img
}

menuentry "Bootle - Check the USB for corruption (reboots when done)" {
    search --no-floppy --set=root --file ${BOOT_MARKER}
    linux  /live/vmlinuz boot=live components live-media=removable verify-checksums ${KERNEL_HARDEN}
    initrd /live/initrd.img
}
EOF_GRUB

# EFI loaders: shim as the removable-media path, GRUB beside it where shim looks for it.
mkdir -p "${CD_DIR}/EFI/BOOT" "${CD_DIR}/boot/grub"
install -m 644 "${SIGNED_DIR}/usr/lib/shim/shimx64.efi.signed" "${CD_DIR}/EFI/BOOT/BOOTX64.EFI"
install -m 644 "${SIGNED_DIR}/usr/lib/grub/x86_64-efi-signed/gcdx64.efi.signed" "${CD_DIR}/EFI/BOOT/grubx64.efi"

# FAT efiboot.img (8 MiB for ~4.9 MiB shim+GRUB payload; fail loudly if loaders outgrow 7 MiB).
efi_bytes=$(( $(stat -c %s "${CD_DIR}/EFI/BOOT/BOOTX64.EFI") + $(stat -c %s "${CD_DIR}/EFI/BOOT/grubx64.efi") + $(stat -c %s "${CD_DIR}/boot/grub/grub.cfg") ))
if [ "${efi_bytes}" -gt $((7 * 1024 * 1024)) ]; then
    echo "[-] Error: EFI boot payload (${efi_bytes} bytes) exceeds 8 MiB efiboot.img headroom."
    exit 1
fi
dd if=/dev/zero of="${WORK_DIR}/efiboot.img" bs=1M count=8
mkfs.vfat -F 12 -n "BOOT_EFI" "${WORK_DIR}/efiboot.img"
mmd -i "${WORK_DIR}/efiboot.img" ::/EFI ::/EFI/BOOT ::/boot ::/boot/grub
mcopy -i "${WORK_DIR}/efiboot.img" "${CD_DIR}/EFI/BOOT/BOOTX64.EFI" ::/EFI/BOOT/BOOTX64.EFI
mcopy -i "${WORK_DIR}/efiboot.img" "${CD_DIR}/EFI/BOOT/grubx64.efi" ::/EFI/BOOT/grubx64.efi
mcopy -i "${WORK_DIR}/efiboot.img" "${CD_DIR}/boot/grub/grub.cfg" ::/boot/grub/grub.cfg

# Create BIOS GRUB bootloader if i386-pc is available
if [ -f /usr/lib/grub/i386-pc/cdboot.img ]; then
    echo "[+] Generating Legacy BIOS boot image (i386-pc)..."
    grub-mkstandalone \
        --format=i386-pc \
        --output="${WORK_DIR}/core.img" \
        --install-modules="part_gpt part_msdos fat iso9660 biosdisk search search_fs_file search_label linux normal configfile" \
        --modules="part_gpt part_msdos fat iso9660 biosdisk search search_fs_file search_label linux normal configfile" \
        --locales="" \
        --fonts="" \
        "boot/grub/grub.cfg=${CD_DIR}/boot/grub/grub.cfg"
    cat /usr/lib/grub/i386-pc/cdboot.img "${WORK_DIR}/core.img" > "${CD_DIR}/boot/grub/bios.img"
fi

(cd "${CD_DIR}" && find live -type f -print0 | sort -z | xargs -0 sha256sum > sha256sum.txt)

# Hybrid ISO with a real GPT: partition 1 is the ISO9660 data, partition 2 the FAT ESP (Ubuntu's layout).
# A raw-written USB then boots on firmware that ignores El Torito on disks, and bootle-storage can add
# BOOTLE_DATA in the free space after it. -isohybrid-gpt-basdat wrote no table with --grub2-mbr.
BIOS_ARGS=()
if [ -f "${CD_DIR}/boot/grub/bios.img" ]; then
    echo "[+] Building Dual BIOS + UEFI Hybrid ISO..."
    # --grub2-mbr: MBR boot code so BIOS can boot the ISO raw-written to a USB disk (El Torito alone only boots as CD).
    BIOS_ARGS=(--grub2-mbr /usr/lib/grub/i386-pc/boot_hybrid.img
               -b boot/grub/bios.img -no-emul-boot -boot-load-size 4 -boot-info-table --grub2-boot-info
               -eltorito-alt-boot)
else
    echo "[+] Building UEFI Hybrid ISO..."
fi
xorriso -as mkisofs \
    -iso-level 3 \
    -full-iso9660-filenames \
    -volid "BOOTLE_LIVE" \
    --modification-date="${ISO_DATE}" \
    -output "${OUTPUT_DIR}/${ISO_NAME}" \
    -partition_offset 16 \
    --mbr-force-bootable \
    -append_partition 2 28732ac11ff8d211ba4b00a0c93ec93b "${WORK_DIR}/efiboot.img" \
    -appended_part_as_gpt \
    -iso_mbr_part_type a2a0d0ebe5b9334487c068b6b72699c7 \
    -c boot.catalog \
    "${BIOS_ARGS[@]}" \
    -e '--interval:appended_partition_2:::' \
    -no-emul-boot \
    "${CD_DIR}"

# Generate SHA-256 Checksum Seal
cd "${OUTPUT_DIR}"
sha256sum "${ISO_NAME}" > "${ISO_NAME}.sha256"

echo "=== ISO Build Complete ==="
echo "Image:    ${OUTPUT_DIR}/${ISO_NAME}"
echo "Checksum: $(cat "${ISO_NAME}.sha256")"
