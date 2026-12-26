# Bootle Development Milestones

Full release and milestone history for Bootle. For detailed per-release changes, see [CHANGELOG.md](../CHANGELOG.md).

| Stage | Version | Description | Status |
| :--- | :--- | :--- | :--- |
| **Stage 1** | `v0.1.0-alpha` | Project Foundation, Toolchain, Dynamic Versioning & CI/CD | **Completed** |
| **Stage 2** | `v0.1.5-alpha` | Zellij-Style Movable TUI Window Manager (raw termios/ANSI BSP Tree) | **Completed** |
| **Stage 3** | `v0.2.0-alpha` | Target Storage Discovery (`libblkid`) & Safe RO Mounter | **Completed** |
| **Stage 4** | `v0.4.0-beta` | Modular Detection Engines (MBR, UEFI, LKM, Initrd, Preload, Ext4 stats) | **Completed** |
| **Stage 5** | `v0.5.0-rc1` | Tails-Style LUKS2 Persistence & Case Reporting | **Completed** |
| **Stage 6** | `v0.6.0-rc1` | Dedicated Testing & Fuzzing Harness (Synthetic Disks, ASan) | **Completed** |
| **Stage 7** | `v0.7.0-rc1` | Advanced CI/CD Matrix, Sanitizers & Code Coverage | **Completed** |
| **Stage 8** | `v0.8.0-rc1` | Debian Live ISO Packaging (`make iso`) & Automated CD | **Completed** |
| **Stage 9** | `v1.0.0` | QEMU Testbed & Detection Evaluation | **Completed** |
| **Stage 10** | `v1.1.0` | MBR, Track-0 Gap & VBR Bootkit Engine | **Completed** |
| **Stage 11** | `v1.2.0` | Host Firmware Audit, ESP Auto-Discovery, Headless CLI, Runtime Rules Loader | **Completed** |
| **Stage 12** | `v1.3.0` | Firmware Audit: Silicon Locks (SMM, BIOS Write Protection) | **Completed** |
| **Stage 13** | `v1.4.0` | TPM Boot Measurements, Bounded Model Checking, Microsoft dbx Rules | **Completed** |
| **Stage 14** | `v1.5.0-beta` | Quarantine Export, Mouse & Scrolling in the TUI | **Completed** |
| **Stage 15** | `v1.6.0-beta` | Expert Firmware Scan (SPI Dump), Inspect View, Resizable Panes | **Completed** |
| **Stage 16** | `v1.7.0-beta` | Live Console Mouse, Man Pages | **Completed** |
| **Stage 17** | `v1.8.0-beta` | Right-Click Menu, Double-Click, Hover Highlight | **Completed** |
| **Stage 18** | `v1.9.0-beta` | Windows Boot Chain, Baselines, Signed Rules, YARA, Detection Zoo | **Completed** |
| **Stage 18.x** | `v1.9.8-beta` | Write Blocker, Before/After Proof, YARA for Linux, TUI Pages, Secure Boot, In-OS Report Storage, Crash Reports, Beginner View, Hidden Hypervisor Probe | **Completed** |
| **Stage 19** | `v1.10.0-beta` | YARA on ELF Binaries, FwHunt UEFI Rules, Shim Vendor Signing, Bodyfile Timeline, ME / Boot Guard / Debug Lock Checks | **Completed** |
| **Stage 20** | `v1.11.0-beta` | BitLocker Unlock, Windows Persistence & Ransomware Triage, Event Log Tampering, Account Triage, NTFS Undelete, Disk Acquisition, Signed Reports, Volatility Import | **Completed** |
| **Stage 20.1** | `v1.11.1-beta` | Case Report Fields (case ID, examiner, evidence number, disk serial), Linux YARA Rules (BPFDoor, PUMAKIT, XorDDoS, connection hiding) | **Completed** |
| **Stage 21** | `v1.12.0-beta` | SUSPICIOUS Verdict (MEDIUM-only findings, exit 3), Report and Acquisition Fixes | **Completed** |
| **Stage 21.1** | `v1.12.1-beta` | Real-Hardware Fixes: Parent-Disk MBR Audit, Fedora/Dell ESP False Positives, Per-Finding Reports, Readable Report Folders | **Completed** |
| **Stage 21.2** | `v1.12.2-beta` | Target Symlinks Resolved Inside the Scanned Root, Output Files Never Follow Symlinks | **Completed** |
| **Stage 21.3** | `v1.12.3-beta` | Security & Hardening Audit: Dual Authenticode, Verdict Honesty, Symlink & FIFO Containment, Parser DoS, LVM BLKROSET, TUI & Script Fixes | **Completed** |
| **Stage 21.4** | `v1.12.4-beta` | Real-World False-Positive Reduction & Detection Coverage: Multi-Distro Initramfs, Multi-ESP, PAM/sshd/Systemd Persistence, Signed v2 Rules Anti-Rollback & Clean-OS Zoo | **Completed** |
| **Stage 22** | `v1.13.0-beta` | Minimal XFCE Live Desktop, Native GTK 3 `booto-gui`, Two-Way GUI/TUI Switching, `--list-drives`, `--no-mouse`, `--expert` & Zero-Automount Live ISO | **Completed** |
| **Stage 22.1** | `v1.13.1` | Real-Hardware Desktop & UEFI Polish: Dark XFCE Panel (`Adwaita-dark`), `booto-gui` Window Controls & 768p Sizing, Clearer Non-EFI Capsule Finding Title | **Completed** |
| **Stage 22.2** | `v1.13.2` | Full TUI↔GUI Parity & Transition Splash: Persistent USB Storage (`BOOTO_DATA`), Binary Inspector (Map/Hex/Strings), Evidence & Forensic Tools in `booto-gui`, and Console + GTK 3 Transition Splash | **Completed** |
| **Stage 23** | `v1.14.0` | Forensic Hex Viewer (Paging, Search & Live Data Inspector), Capstone Disassembly, PE/ELF Imports & Signer, Compare Reports, `mactime` Timeline Viewer, Read-Only SMART Disk Health & Full USB Storage Integration | **Completed** |
| **Stage 23.1** | `v1.14.1` | Performance & Size Optimization: Shrunken zstd Live ISO & Faster Boot, OpenSSL EVP Hashing & LUT CRC32, Single-Read ELF/PE/LKM Inspection, Fast UEFI/Windows Paths, Vectorized Hex Viewer, Lazy Inspector Tabs, Streaming `mactime` & Leaner Splash | **Completed** |
| **Stage 23.2** | `v1.14.2` | Real-Hardware Fixes & Web Demo: Debian 12 `ntfs-3g` Read-Only Fallback, Btrfs Subvolume Root Auto-Descent (`root`/`@`/`@rootfs`), Mounted-Persistence Ed25519 Key Check, GUI `_inspect.json` Export, Self-Updating WebAssembly Demo & Online Docs | **Completed** |
| **Stage 24** | `v1.15.0` | Windows `.cat` Catalog Signature Verification, Self-Contained HTML Case Reports, `booto-gui` Storage Auto-Refresh & Dark `terminalrc`, Read-Only `mdadm` RAID & Live Rescue Toolkit (`gddrescue`, `btrfs-progs`, `efibootmgr`), and Visual Storage & RAM Block Health Map | **Completed** |
| **Stage 24.1** | `v1.15.1` | Full Rebrand to **Bootle**: Binaries (`bootle`, `bootle-gui`, `bootle-splash`, `bootle-storage`), Live ISO (`bootle-v1.15.1-amd64.iso`, `BOOTLE_LIVE`, `BOOTLE_DATA` with legacy `BOOTO_DATA` support), Plymouth `BOOTLE` Logo, Man Pages, WebAssembly Demo & Docs (`Dellrall/Bootle`) | **Completed** |
| **Stage 24.2** | `v1.15.2` | Responsive GUI/TUI Screen-Size Fitting, VirtualBox/VMware/QEMU Display Auto-Resize (`spice-vdagent`, `open-vm-tools-desktop`, QXL/VMware Xorg drivers, DRM hotplug `xrandr --auto`), and Windows Rufus/balenaEtcher Quick Start Guide | **Completed** |
| **Stage 24.3** | `v1.15.3` | Native VirtualBox Auto-Resize Daemon (`bootle-vbox-resize` via `/dev/vboxguest` + CVT modeline `xrandr`), Live Desktop `C.UTF-8` Locale for Crisp TUI Box Glyphs, and Restored `xfce4-terminal` Window Titlebar & Borders | **Completed** |
| **Stage 24.4** | `v1.15.4` | Tear-Free XPresent Compositing (`xfwm4`), Built-In GUI & TUI (`F8`) Screenshot Tool with 5s Delay & Persistence Storage (`xfce4-screenshooter`), Omarchy-Style `bootle-screensaver` with `F9` Idle Toggle, Bootle-Themed XFCE Start Menu, and Yotsugi Orange GUI Background | **Completed** |
| **Stage 24.5** | `v1.15.5` | Mouse-Movement Wake for `bootle-screensaver` (GUI/Terminals via `\033[?1003h` + 300 ms Grace Period, Bare Console `tty1` via `evdev_ptr`) and High-Contrast Dark Modal Dialogs Over the Yotsugi Orange GUI Theme | **Completed** |
| **Stage 25** | `v1.16.0` | Real-Time USB Hotplug Auto-Refresh (TUI `F2` & GUI Netlink), Live USB Removal Warning & `Copy to RAM (toram)` Boot Mode with `BOOTLE_LIVE` Label Fallback and In-RAM Kernel Reboot Fallback, Security Hardening (`bootle-ro` UUID Write-Blocker, SPI/Shim/LVM/ANSI/FIFO/CSV), and Zero-Compromise Codebase Downsizing (-828 LOC) | **Completed** |
| **Stage 26** | `v1.17.0` | Windows Scheduled Tasks XML & Offline eBPF Rootkit Detection, CLI/TUI/GUI RAID Assembly, Target LUKS Close & Ed25519 Signed Rule Import, Live Air-Gap Indicator, Target OS/Hardware/BIOS Case Report Profiles, Default `toram` Boot with 5-Layer RAM-Amnesia & Runtime Immutability Hardening (`init_on_free`, sysctl lock, RO medium, initrd SquashFS SHA-256, `modules_disabled`), `bootle-meta` USB Swap Detection, PR WebAssembly CI, Single-Source Built-In Rules, and Optional Signed ISO Releases | **Completed** |
| **Stage 26.1** | `v1.17.1` | Reliable `toram` Live USB Re-Plug Detection (1-Second Udev Retry Poll, FAT32/Rufus Volume Serial Fallback, Media `change` Event Support) and Hardware USB Identity Pinning (`idVendor`/`idProduct`/`manufacturer`/`product`/`serial` in `/run/bootle-boot-usb.id`, Race-Free `/sys/block` Lookup, `bootle-ro` Clone Write-Blocking, and GUI/TUI Spoof Warnings) | **Completed** |
| **Stage 26.2** | `v1.17.2` | Scan Engine Performance Fixes: Resolved `disk_exec_argv()` `ntfs-3g` Stdout-Pipe Stall, Dropped `init_on_free=1` Double-Zeroing Overhead, Eliminated Duplicate Windows `SOFTWARE` Hive Read, and Optimized `System32/Tasks` XML Scanning (`openat`/`fstat`, Single Allocation) | **Completed** |
| **Stage 26.3** | `v1.17.3` | Full Security Audit: EFI Mounts, Report Storage, USB Pinning and RAID Fixed in the Default `toram` Boot, Unread Boot Files Give `INCOMPLETE` Instead of `CLEAN`, Closed MBR/EFI/Windows/Linux Evasion Paths, Bounded Parser Work on Hostile Input, Newest-Signed-Rules Selection, Multi-Core Kernel Module Scans, and Releases Tested Before Publishing | **Completed** |

> **Validation note:** Bootle is in public beta—detections are verified against synthetic test images (`make zoo`) and formal/fuzzing checks, and have not yet been validated against real-world bootkit samples across a broad hardware matrix.
