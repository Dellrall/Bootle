# Bootle

[![CI](https://github.com/Dellrall/Bootle/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/Dellrall/Bootle/actions/workflows/ci.yml)
[![Web Demo](https://img.shields.io/badge/demo-WebAssembly%20Live-2ea043.svg)](https://dellrall.github.io/Bootle/demo.html)
[![Docs](https://img.shields.io/badge/docs-online-58a6ff.svg)](https://dellrall.github.io/Bootle/docs.html)
[![Version](https://img.shields.io/github/v/tag/Dellrall/Bootle?label=version&include_prereleases)](CHANGELOG.md)
[![Standard](https://img.shields.io/badge/C-11-blue.svg)](https://en.wikipedia.org/wiki/C11_(C_standard_revision))
[![License](https://img.shields.io/badge/license-GPL--3.0--or--later-blue.svg)](LICENSE)

**Bootle** is an amnesic, Tails-inspired Live Linux forensic framework in **C11** for **out-of-band offline rootkit and bootkit detection**. It boots from a trusted Debian 12 Live USB so the suspect machine's OS never runs while its storage and firmware are inspected strictly read-only.

> **Status: public beta.** Bootle is ready for offline forensic triage, but has not yet been validated against real-world bootkit samples or across a broad matrix of clean machines. Do not treat a `CLEAN` report as proof a system is uncompromised. Found a false positive or hardware quirk? Please [open an issue](https://github.com/Dellrall/Bootle/issues/new/choose).

---

## Screenshots

| Graphical Desktop (`bootle-gui`) | Console TUI (`bootle`) |
| :---: | :---: |
| ![Bootle GTK 3 Graphical Interface](docs/screenshots/bootle-gui.png) | ![Bootle Console TUI](docs/screenshots/bootle-tui.png) |

New to Bootle? The **[main page](https://dellrall.github.io/Bootle/)** explains what it does with a short example. Try the compiled C11 engines directly in your browser with the **[Live WebAssembly Demo](https://dellrall.github.io/Bootle/demo.html)**. The **[3D USB Guide](https://dellrall.github.io/Bootle/guide.html)** shows how to prepare the stick and start it on your make of laptop, desktop or motherboard.

---

## Key Features & Modules

- **Amnesic Debian 12 Live USB**: Runs in RAM with Secure Boot support, zero automounters (build-gated), udev write-blocking (`BLKROSET`), and before/after first-MiB SHA-256 verification.
- **Graphical Desktop & Console TUI**: Minimal XFCE desktop running GTK 3 `bootle-gui` (with Binary Inspector, Capstone disassembler, report diffing, `mactime` timeline, and read-only SMART health) plus a raw termios/ANSI movable TUI (`bootle`), with two-way switching and optional LUKS2 USB report storage (`BOOTLE_DATA`).
- **Core Detection Modules**:
  - **MBR / VBR Auditor**: Raw sector-0, track-0 gap, and VBR bootkit signature analysis.
  - **UEFI & ESP Analyzer**: PE32+ Authenticode verification, Microsoft Secure Boot DBX revocation checks, and first-stage Microsoft root enforcement across all ESPs.
  - **Linux Kernel, Initramfs & Persistence**: ELF/LKM rootkit & unsigned module checks, compressed initramfs CPIO script/binary audits, `ld.so.preload` / PAM / sshd / systemd / account triage, and offline `dpkg` / `pacman` / `rpm` package integrity.
  - **Windows Boot Chain & Triage**: Read-only NTFS + BitLocker unlock, Authenticode checks on core boot binaries/drivers, BCD & `SYSTEM` hive checks, persistence/ransomware indicators, and cleared/missing EVTX detection.
  - **Host Firmware Audit**: Secure Boot, PKfail, MOK list, `BootNext`, IOMMU/DMA, silicon locks (SMM/BIOS WP/ME/Boot Guard), TPM PCR 0–7 replay, and optional read-only SPI flash dump (`-x`).
- **Signed Rules, YARA & Reports**: Ed25519-signed `rules/*.json` and `rules/bootkits.yar`, honest verdicts (`CLEAN`, `THREATS`, `SUSPICIOUS`, `INCOMPLETE`), and signed JSON + Markdown case reports.

For full module details, TUI shortcuts, CLI flags, measured synthetic detection results, and offline scope rationale, see **[docs/FEATURES.md](docs/FEATURES.md)**.

---

## Quick Start

- **Live USB setup & requirements**: [docs/SETUP.md](docs/SETUP.md)
- **Full features, modules & shortcuts**: [docs/FEATURES.md](docs/FEATURES.md)
- **Limits & review FAQ**: [docs/FAQ.md](docs/FAQ.md)
- **Development milestones**: [docs/MILESTONES.md](docs/MILESTONES.md)
- **Contributing & security**: [CONTRIBUTING.md](CONTRIBUTING.md) · [SECURITY.md](SECURITY.md)
- **Online docs & rule reference**: [dellrall.github.io/Bootle/docs.html](https://dellrall.github.io/Bootle/docs.html) (or `man -l man/bootle.1` and `man -l man/bootle-checks.7`)

Verify a downloaded release ISO's GitHub build provenance before flashing:
```bash
gh attestation verify bootle-<version>-amd64.iso --repo Dellrall/Bootle
```

### Build from Source (Debian / Ubuntu)
```bash
sudo apt-get install -y build-essential libblkid-dev libudev-dev libssl-dev \
    libsqlite3-dev libyara-dev cryptsetup gzip xz-utils zstd lz4 bzip2

make all          # Build bin/bootle
make test         # Run unit tests, man-page checks & mutation fuzzers
make asan         # Run under AddressSanitizer & UndefinedBehaviorSanitizer
make zoo          # Run end-to-end synthetic detection & clean-OS tests
./bin/bootle       # Launch interactive TUI (-m for mock drives)

sudo make iso                                  # Build live ISO in dist/
sudo ./scripts/setup_usb.sh /dev/sdX           # Install live OS + BOOTLE_DATA to USB
```

### Headless CLI
```bash
sudo ./bin/bootle -c -t /dev/sdb2 -p /persistence/cases   # Scan a block device and save reports
sudo ./bin/bootle -c -s /mnt/evidence                     # Scan an already-mounted rootfs
./bin/bootle -c -t /dev/sdb2 -d                           # Dry run: print plan, touch nothing
```

Exit codes: `0` `CLEAN` · `1` `THREATS` (HIGH/CRITICAL) · `2` `INCOMPLETE` (error/skipped) · `3` `SUSPICIOUS` (MEDIUM or lower). See [docs/FEATURES.md#headless-cli-reference](docs/FEATURES.md#headless-cli-reference) or `man bootle` for all flags.

---

## License

Copyright (c) 2026 Lye Wei Lun and Bootle contributors. Bootle is free software under the GNU General Public License, version 3 or (at your option) any later version; see [LICENSE](LICENSE). Releases up to and including `1.6.0-beta` were published under MIT.

The UEFI dbx rules (`rules/uefi_dbx_revocations.json`, `src/dbx_builtin.inc`) are generated from Microsoft's [secureboot_objects](https://github.com/microsoft/secureboot_objects) dbx list, © Microsoft Corporation, BSD-2-Clause-Patent; see `rules/sources/secureboot_objects-License.txt`. To update them, replace `rules/sources/dbx_info_msft_latest.json` and run `scripts/update_rules.sh rules` (or let the weekly `Upstream Rules Check` workflow open a PR to re-sign).
