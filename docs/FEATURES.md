# Bootle Features, Modules & Reference

This document holds the full breakdown of Bootle's live environment, detection modules, headless CLI flags, TUI shortcuts, measured synthetic detection results, and offline forensic scope. For installation and USB creation see [SETUP.md](SETUP.md); for known limits see [FAQ.md](FAQ.md).

---

## Live Environment & Interfaces

- **Amnesic Live OS (Debian 12 Base)**: Runs 100% in RAM (`SquashFS` + `OverlayFS`) with zero host disk tampering. Boots with Secure Boot on (Debian's signed shim, GRUB and kernel) or off, and carries Debian's security updates.
- **Two Boot Modes**:
  - **Graphical Desktop** (default GRUB entry): Starts a minimal XFCE desktop (no compositor, so it runs on `i915`, `modesetting`, `fbdev` or `vesa`) with `bootle-gui` open and panel launchers for the Bootle TUI, reports, and a terminal.
  - **Console TUI Only** (`bootle.mode=tui`): Never starts X. When X fails to start, the console TUI starts automatically; from the console TUI, `F10` then `G` opens the graphical desktop.
  - **Zero automounters**: The ISO build fails if `udisks2`, `gvfs` or `thunar-volman` gets pulled in, and there are no desktop drive icons—only Bootle mounts a suspect disk, and strictly read-only.
- **GTK 3 Desktop Frontend (`bootle-gui`)**: Matches the TUI with Simple and Expert views, a header pill (`F4`) to unlock/lock/create USB report storage, **Inspect Captured Binary** (hashes, sections, 4 KiB entropy strip, forensic hex viewer with go-to-offset, 256 KiB paging, hex/ASCII search and live byte decoder, Capstone disassembly, Authenticode signer, imports, and strings), Evidence page, case metadata, forensic tools (`--acquire`, `--undelete`, `--hashlist`, `--bodyfile`, `--baseline`, `--inspect-file`), side-by-side **Compare Reports**, searchable `mactime` **View Timeline**, and read-only **Disk Health (SMART)** (`smartctl -i -H -A` / `nvme smart-log`).
- **Zellij-Inspired Movable TUI (`bootle`)**: Raw termios/ANSI terminal interface (no ncurses) with a Binary Space Partitioning (BSP) window manager supporting movable, resizable, and zoomable panes plus mouse support on terminals and bare Linux consoles.
- **Report Storage on the USB (`BOOTLE_DATA`)**: Reports, logs, and custom rules persist on a partition of the boot stick—LUKS2-encrypted (passphrase asked at startup) or plain ext4. Bootle only uses the partition on the stick it booted from. `scripts/setup_usb.sh` creates both partitions in one command, or `F4` (`bootle-storage create`) adds the report partition in free space after a raw `dd`/Etcher/Rufus write.
- **Safe Forensic Storage Discovery & Mounter**: Enumerates NVMe/SATA/USB block devices via `/proc/partitions` and `sysfs` (ext4, xfs, btrfs, NTFS, LUKS, Linux software RAID members, and LVM including LVM inside LUKS, activated read-only), enforcing `MS_RDONLY | MS_NODEV | MS_NOEXEC | MS_NOSUID` with `noload` / `norecovery` / `nologreplay`.
- **Read-only RAID and examiner toolkit**: `/dev/md*` arrays are listed like any other volume. `disk_mdadm_assemble_ro()` locks every member with `BLKROSET`, then runs `mdadm --assemble --readonly --no-degraded` (no superblock writes, no resync) and locks the resulting `/dev/mdN`. The live ISO ships `mdadm`, `gddrescue`, `btrfs-progs` and `efibootmgr` for the root shell, with `mdmonitor`, `mdcheck`, mdadm's udev auto-assembly and its initramfs hook disabled. For a failing disk, `ddrescue -r3 -n /dev/sdX image mapfile` retries bad areas; `--acquire` stays a single-pass copy with inline SHA-256.

---

## Detection Modules

### MBR & VBR Boot Sector Auditor
Raw sector-level parser for the Master Boot Record (sector 0), the track-0 gap, and partition Volume Boot Records, matched against MBR byte-pattern signatures.

### UEFI & ESP Bootkit Analyzer
PE32+ (PE/COFF) parser that finds every PE on the EFI System Partition by its `MZ` header (not its filename), computes each binary's Authenticode hash against Microsoft's Secure Boot DBX revocation rules, and verifies embedded Authenticode signatures so a signed loader patched after signing is flagged. First-stage loaders (`boot*`, `shim*`) signed by a non-Microsoft root are flagged (`UEFI_FIRST_STAGE_NOT_MICROSOFT`). If `/boot/efi` is empty, the ESP is located via GPT (or MBR type `0xEF`) and mounted read-only.

### Kernel Image & LKM Hook Scanner
64-bit ELF parser and symbol-table audit against LKM rootkit signature rules. When the kernel's own modules are signed, a module without a valid structural PKCS#7 signature block is flagged (`LKM_UNSIGNED`; the marker text alone does not count, and signatures are not yet verified against the target kernel's built-in keyring); self-built kernels with no signed modules are left alone.

### Initramfs Auditor
Decompresses gzip, xz, zstd, lz4, and bzip2 initramfs images (and compressed `.ko` modules), parses CPIO archives, and audits early-boot scripts and bundled binaries.

### Preload, Persistence & Account Triage (`Preload/users`)
Checks `/etc/ld.so.preload`, `LD_PRELOAD` in `/etc/environment`, PAM/sshd/systemd drop-in persistence hooks, and account tampering: secondary UID 0 accounts, empty shadow passwords, sudoers `NOPASSWD: ALL`, zero-wiped `wtmp` records, and shell history symlinked to `/dev/null` (`ACCT_*`).

### Package Integrity Engine
Re-hashes packaged system binaries and libraries offline against the target's `dpkg` `md5sums`, `pacman` `mtree` SHA-256 digests, and RPM `rpmdb.sqlite` file digests (RPM 4.16+; older Berkeley DB `Packages` databases are skipped with `INCOMPLETE`), flagging modified packaged files. Note: trusts the package database on the target disk.

### Windows Boot Chain, Persistence & Ransomware Triage
On a Windows NTFS root (mounted read-only with `ntfs-3g` on the live USB):
- Verifies embedded Authenticode signatures of `winload`, `winresume`, `ntoskrnl.exe`, `hal.dll`, `ci.dll`, and boot drivers in `System32/drivers` against Microsoft roots, flagging post-sign tampering or third-party-signed core boot files.
- Compares the ESP's `bootmgfw.efi` against the newest `Windows/Logs/MeasuredBoot` log (reported outside the verdict).
- Parses the BCD store (`testsigning`, `nointegritychecks`, debuggers, altered `winload` path) and audits boot-start drivers from the `SYSTEM` registry hive.
- Unlocks BitLocker volumes read-only via `F3` using a password or 48-digit recovery key (locked volumes report `INCOMPLETE`).
- Triages persistence and ransomware indicators (`WIN_*`): Winlogon `Shell`/`Userinit`, IFEO accessibility debuggers, `AppInit_DLLs`, script-launching Run keys and services, swapped accessibility binaries, Startup executables, mass-renamed documents, `.onion` ransom notes, disabled BCD recovery, and cleared/missing Security or System event logs (`WIN_EVTX_*`, Event IDs 1102 / 104).

### Host Firmware Audit (Device Mode Only)
Runs against the host Bootle booted on (reported separately, never part of the disk verdict): Secure Boot and setup mode, enrolled Platform Key, PKfail test keys in `PK`/`KEK`/`db`, `dbx` count, shim MOK list (non-distro keys or bare binary hashes), pending `BootNext` override, ACPI `DMAR`/`IVRS` IOMMU tables, Thunderbolt DMA protection, silicon locks (SMM lock, SMRR/TSEG, Intel BIOS write protection, CPU debug interface lock), Intel ME mode and Boot Guard state, and TPM PCR 0–7 event log replay. Read-only; privileged checks require root and report `unknown` in VMs.

On an older or unrecognised Intel chipset, `bootle -c -t <disk>` prints three read-only commands whose output helps confirm the chipset's register layout—paste it in a [GitHub issue](https://github.com/Dellrall/Bootle/issues).

---

## Integrity, Verdicts & Signed Rules

- **Write Blocker & Before/After Proof**: At boot, a udev rule sets every disk and partition except the Bootle USB read-only (`blockdev --setro`). Reports record the SHA-256 of the target's first 1 MiB before mounting and after unmounting (`unchanged` or `CHANGED`).
- **Verdicts**: Every scan ends as `CLEAN` (exit `0`), `THREATS` (exit `1`, any HIGH/CRITICAL finding), `INCOMPLETE` (exit `2`, engine failed/skipped or scan couldn't start), or `SUSPICIOUS` (exit `3`, findings all MEDIUM or lower). Findings outrank coverage; engines that do not apply report `N/A` without affecting the verdict.
- **Signed Detection Rules & YARA**: Rules in `rules/*.json` and `rules/bootkits.yar` carry Ed25519 signatures (`*.sig`) verified against a public key compiled into `bootle`. Search order: `$BOOTLE_RULES_DIR`, `/persistence/rules`, `/usr/share/bootle/rules`, `./rules` (set `BOOTLE_RULES_DIR_ONLY=1` to restrict to `$BOOTLE_RULES_DIR`). An unsigned or altered rule file is refused rather than silently skipped.
  - **Offline rule updates**: Copy a newer signed rule pack into `rules/` on `BOOTLE_DATA` (`/persistence/rules`). Bootle loads the highest signed version it finds, warns when the `/persistence/rules` copy is older, and errors if the first copy it finds fails verification.
  - The DBX rules come from Microsoft's `secureboot_objects` list; shipped LKM, MBR, and IOC signatures are illustrative samples, not an authoritative threat feed.
- **Signed Case Reports**: Exports compact JSON + Markdown reports with SHA-256 side files (`sha256sum -c`) and Ed25519 `.sig` signatures verified with `bootle_report_key.pub` (`openssl pkeyutl -verify -rawin`).
- **Defensive Verification**: Deterministic 1,500-iteration-per-parser mutation fuzzing (ELF, PE, MBR/VBR/gap, initramfs, TPM event log, registry hive, EVTX, NTFS MFT), ASan/UBSan builds, Valgrind leak checks, CBMC bounded model checking on PE/GPT/ELF parsers, and a GCC/Clang CI matrix.

---

## Measured Synthetic Detection (`make zoo`)

`make zoo` builds a synthetic test zoo and scans every case with `bootle -c` on every CI push. A planted case passes only when the expected engine fires and no other does; a clean case passes only when nothing fires.

| Set | Cases | Result |
| :--- | :--- | :--- |
| Planted | Rovnix MBR hook bytes, ESP loader patched after signing, self-signed first-stage ESP loader, unsigned module beside signed ones, module with a faked signature marker, reverse shell in the initramfs, `ld.so.preload` hook, changed packaged binary, patched `winload.efi` | 9 of 9 caught |
| Clean | Minimal Debian (`dpkg`), Arch (`pacman`), and Fedora (`rpm`) installs | 0 of 3 false alarms |

> These numbers cover synthetic look-alikes only—no real malware samples and no full real-world distro or clean Windows images yet (a clean Windows image requires a Microsoft-signed `ntoskrnl.exe`).

---

## Headless CLI Reference

On the live system or repo, `man bootle` (`man -l man/bootle.1`) and `man bootle-checks` (`man -l man/bootle-checks.7`) are the authoritative references, also published at [Online Docs](https://dellrall.github.io/Bootle/docs.html).

| Flag | Description |
| :--- | :--- |
| `-c`, `--cli` | Run headless (default is the TUI) |
| `-t`, `--target <dev>` | Raw block device to scan (mounted read-only) |
| `-s`, `--scan-dir <path>` | Local rootfs path to inspect |
| `-p`, `--persistence-dir <dir>` | Write JSON + Markdown case reports to `<dir>` |
| `-d`, `--dry-run` | Print the planned scan and exit without touching any disk |
| `-m`, `--mock-drives` | Inject virtual mock drives for TUI/GUI testing |
| `--no-mouse` | Keyboard-only TUI (disables mouse tracking so terminal text selection works; also `BOOTLE_NO_MOUSE=1`) |
| `--expert` | Open TUI in Expert view instead of Simple view |
| `--list-drives` | Print detected drives as JSON on stdout (used by `bootle-gui`; `-m` adds mock drives) |
| `-u`, `--update-rules` | Regenerate local rule files (`scripts/update_rules.sh`; signs if `BOOTLE_RULES_SIGNING_KEY` is set) |
| `-V`, `--verbose` | Verbose/debug logging |
| `-x`, `--expert-firmware` | Root CLI: hidden hypervisor probe, UEFI variable PE/ELF/blob scan, and read-only SPI flash dump via `flashrom` (`spi_flash.bin` + SHA-256) with LZMA/PE inspection. Slower; not part of the verdict |
| `-q`, `--quarantine` | CLI with `-p <dir>`: copy flagged files (and first 1 MiB for MBR findings) into `<dir>/quarantine/bootle-quarantine-<time>.zip` (stored, ZipCrypto password `infected`, `.malware` suffix, mode `0400`) |
| `--baseline <file>` | Write SHA-256 hashes of the boot chain (first 1 MiB, `/boot`, ESP, Windows core boot files) |
| `--compare <file>` | Compare current boot chain against a saved baseline (informational; does not change verdict) |
| `--bodyfile <file>` | Write a Sleuth Kit bodyfile of the scanned root for `mactime -b <file> -d` |
| `--acquire <image>` | With `-t`: raw read-only disk acquisition with `<image>.sha256` and bad-block `<image>.log` |
| `--undelete <dir>` | With `-t` on NTFS (including unlocked BitLocker): recover deleted files ≤ 64 MiB from MFT as `<record>_<name>.recovered` (`0400`, no overwrite) |
| `--hashlist <file>` | Write `sha256sum`-format hashes of all executables on the scanned root |
| `--volatility <file>` | Include Volatility 3 JSON output (`vol -r json ... linux.malware.*`) in the verdict |
| `--inspect-file <path>` | Print Binary Inspector JSON (`format`, hashes, `regions`, `block_entropy`, `arch`, `entry_offset`, `signer`, `imports`, 256 KiB sample) |
| `--inspect-offset <bytes>` | Page `--inspect-file` to a decimal or `0x` byte offset |
| `--storage-status` / `--storage-unlock` / `--storage-lock` | Manage `BOOTLE_DATA` USB persistence from scripts or `bootle-gui` (passphrase read from stdin only) |
| `-v`, `--version` / `-h`, `--help` | Version / help |

---

## TUI Window Navigation & Shortcuts

| Shortcut | Action | Description |
| :--- | :--- | :--- |
| `Alt + Arrow` | **Spatial Focus** | Move focus to adjacent pane |
| `E` | **Expert View** | Switch between Simple view and full dashboard (Engines + Log panes) |
| `Tab` | **Cycle Focus** | Cycle focus through active leaf panes |
| `Alt + M` | **Move / Swap** | Swap focused pane with the next pane |
| `Alt + Z` | **Zoom / Maximize** | Toggle full-screen on focused pane |
| `Alt + H` / `Alt + V` | **Split** | Split focused pane horizontally or vertically |
| `Alt + [` / `Alt + ]` | **Resize Split** | Adjust split ratio of the active node |
| `Space` | **Select Target** | Select drive to scan or toggle scanner module |
| `Enter` | **Mount / Unmount** | Mount target storage strictly read-only |
| `Mouse Click` | **Focus / Select** | Focus pane, select row, or toggle checkbox |
| `Double-Click` | **Activate** | Mount/unlock drive or toggle engine |
| `Right-Click` | **Menu** | Pane actions plus zoom, split, swap, and resize |
| `Mouse Drag` | **Resize** | Drag a pane border (`↔`/`↕` cursor) |
| `Mouse Wheel` | **Scroll** | Scroll pane under pointer (`↑`/`↓` or `j`/`k` for Findings/Reports) |
| `1`–`4` / `Esc` | **Pages** | Panes, Findings, Firmware, Evidence (`Esc` returns to Panes) |
| `?` | **Help** | Keybinding summary |
| `f` | **Filter** | Findings page: MEDIUM+, HIGH+, or all |
| `F3` | **Unlock** | Unlock LUKS or BitLocker target read-only |
| `F4` | **USB Storage** | Mount or create `BOOTLE_DATA` report storage on the boot USB |
| `F5` | **Start Scan** | Run forensic scan |
| `F6` | **Export Report** | Export signed JSON & Markdown case reports with SHA-256 checksums |
| `F7` | **Quarantine** | Toggle quarantine ZIP export (`infected` password) |
| `F10` / `q` | **Exit** | Power off, reboot, root shell, quit, or (`G` in Console TUI boot) launch graphical desktop |

The TUI uses CP437 box-drawing glyphs and 16 standard colours so it renders identically on a bare Linux VT and terminal emulators. Use `BOOTLE_ASCII=1` on serial consoles without CP437 glyphs, or `NO_COLOR=1` ([no-color.org](https://no-color.org)) for monochrome output.

---

## Scope: Why Offline Disk & Firmware State

Bootle boots from its own USB and reads the suspect machine's disks and firmware while that machine's OS is switched off. A bootkit or rootkit controls what an infected OS reports about itself—it can hide files, processes, kernel modules, and network connections from tools running under it—but it cannot hide the bytes it leaves on disk or in firmware to survive a reboot.

Live network traffic and GPU telemetry are intentionally out of scope: monitor network traffic externally (router, tap, or IDS), and for RAM-only evidence capture a memory image before shutdown and pass Volatility 3 output to `--volatility`.
