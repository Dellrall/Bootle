---
name: bootle-dev
description: Specialized instructions and workflows for developing, building, testing, versioning, and packaging the Bootle C rootkit/bootkit detection engine, Zellij-style movable raw termios/ANSI TUI, and Debian-based Tails-like Live USB ISO with optional encrypted persistence.
---

# Bootle Development & Forensic Verification Skill

This skill serves as the **authoritative architectural specification, coding protocol, and operational manual** for developing, testing, debugging, versioning, and deploying the Bootle forensic live operating system and detection engines.

---

## 1. Core Engineering Principles & Architecture

1. **Zero External Dynamic Dependencies**:
   - The core engine is pure C11. It must never rely on heavy external runtimes (e.g., Python, Electron, GLib, Qt).
   - Standard POSIX syscalls and self-contained algorithms only (e.g. custom SHA-256 in `src/crypto_utils.c`, custom ELF parser in `src/elf_analyzer.c`).
2. **Strict Compiler Hardening**:
   - All code must compile warning-free with:
     ```makefile
     -std=c11 -Wall -Wextra -Wpedantic -Werror -Wshadow -Wformat=2 -Wconversion -fstack-protector-strong -D_FORTIFY_SOURCE=2 -fPIE -D_POSIX_C_SOURCE=200809L -D_DEFAULT_SOURCE
     ```
3. **Forensic Integrity & Strict Read-Only Access**:
   - Target disks must only ever be mounted with `MS_RDONLY | MS_NODEV | MS_NOEXEC | MS_NOSUID` and `noload` to guarantee zero evidence tampering.
   - Unformatted or raw partitions must be audited at the block level without throwing destructive errors.
4. **Defensive Memory Hygiene**:
   - All string formatting into fixed buffers must use precision specifiers (`snprintf(buf, sizeof(buf), "%.100s", src)`).
   - Clear sensitive memory buffers (hashes, keys, passphrases) with memory wipes prior to `free()`.

---

## 2. Standard Recipe for Implementing Any New Detection Module

Every new forensic detection module (e.g. MBR, UEFI, LKM, Preload) must strictly follow this 8-step integration recipe to maintain uniform architecture:

```mermaid
graph LR
    S1[1. Header API include/] --> S2[2. Engine Impl src/]
    S2 --> S3[3. Signatures rules/]
    S3 --> S4[4. Unit Tests tests/]
    S4 --> S5[5. Fuzzing Harness]
    S5 --> S6[6. Case Reporter]
    S6 --> S7[7. TUI Live Scan]
    S7 --> S8[8. Mock Disk & Rules Generator]
```

### Step-by-Step Implementation Checklist:

1. **Header Definition (`include/<module>.h`)**:
   - Define severity enum (`<module>_severity_t`: INFO, LOW, MEDIUM, HIGH, CRITICAL).
   - Define finding struct (`<module>_threat_finding_t` with `threat_name`, `target`, `sha256`, `rule_id`, `severity`, `description`).
   - Define aggregated result struct (`<module>_scan_result_t` with `threats_detected`, count metrics, and array of findings).
   - Declare parsing functions (`<module>_audit_buffer`, `<module>_audit_device`) and string conversion helper (`<module>_severity_to_string`). Do **not** add a `<module>_audit_mock` fallback: mocks were removed because they produced fabricated results.

2. **Core Implementation (`src/<module>.c`)**:
   - Implement low-level buffer parsing and invariant heuristics (e.g. byte patterns, opcode validation, symbol references).
   - On failure (missing input, unreadable device, missing tool), return a `bootle_error_t`; `src/forensic_scan.c` then marks the module ERROR and the verdict INCOMPLETE. Never fake a clean result.
   - Log critical alerts using `LOG_CRITICAL("[MODULE ALERT] ...")` and audit info using `LOG_INFO(...)`.

3. **Threat Signatures (`rules/<module>_*.json`, loaded by `src/rules_loader.c`)**:
   - Signatures live in signed runtime rule files searched in `$BOOTLE_RULES_DIR`, `/persistence/rules`, `/usr/share/bootle/rules`, `./rules`; a bad or missing `.sig` makes the loader refuse the file.
   - Follow the schema of the existing rules files and add a parser for the new file in `src/rules_loader.c`.
   - Generate the file and its Ed25519 signature (`.json.sig`) from `scripts/update_rules.sh` with `BOOTLE_RULES_SIGNING_KEY` set; never hand-edit a signed file.

4. **Standalone Unit Test Suite (`tests/test_<module>.c`)**:
   - Test clean baseline scenarios (e.g., standard GRUB, clean kernel modules).
   - Test synthetic threat samples (e.g., specific bootkits, malicious hooks).
   - Wire target into `Makefile`.

5. **Mutation Fuzzing Harness (`tests/test_fuzz.c`)**:
   - Integrate the parser into `test_fuzz.c` and subject it to 1,500 iterations of randomized, corrupted payloads to prove crash resilience.

6. **Forensic Case Reporter (`include/case_reporter.h` & `src/case_reporter.c`)**:
   - Add `<module>_threats_count` to `forensic_case_summary_t`.
   - Update `case_report_generate_json()` and `case_report_generate_markdown()` to include detection tables for the new module.

7. **TUI Live Scan & Modules Display (`src/tui/tui_app.c` & `src/tui/pane.c`)**:
   - In `src/tui/pane.c`: Add the module to `app->modules[...]` and increment `app->module_count`.
   - In `src/tui/tui_app.c` / `src/forensic_scan.c`: Run the module from the shared scan pipeline so it gets a per-module status (OK/THREATS/ERROR) and contributes to the CLEAN/THREATS/INCOMPLETE verdict.

8. **Synthetic Disk & Rules Generator (`scripts/gen_mock_disk.sh` & `scripts/update_rules.sh`)**:
   - In `scripts/gen_mock_disk.sh`: Inject a synthetic sample into the loopback image.
   - In `scripts/update_rules.sh`: Add rule generation and signing for the new module (it generates locally; no network fetch).

---

## 3. Real-World Lessons Learned & Common Pitfalls

| Subsystem | Common Problem | Proven Solution |
| :--- | :--- | :--- |
| **UEFI & ISO Boot (VirtualBox)** | `No bootable medium found!` in UEFI mode. | `xorriso -e` requires a formatted FAT filesystem image (`efiboot.img`), not raw PE binaries. Include `i386-pc/bios.img` for universal dual BIOS+UEFI boot. |
| **GRUB Kernel Discovery** | `error: file '/live/vmlinuz' not found`. | GRUB `$root` defaults to the EFI partition. Must embed `iso9660`, `part_gpt`, `fat`, `search` modules and run `search --no-floppy --set=root --file /live/vmlinuz`. |
| **Target Disk Mounter** | `Failed to mount /dev/sda: Invalid argument` on fresh VM disks. | New virtual disks contain raw zeroes without partition tables. Probe candidate filesystems (`ext4`, `vfat`, `ntfs`, `iso9660`, `btrfs`, `xfs`) and gracefully fall back to direct raw block/sector analysis. |
| **Systemd Getty Loop** | TUI restart loop when pressing F10/Q. | Live OS `getty@tty1.service.d/override.conf` must use `Restart=no` and `ExecStart=-/bin/bash -c "/usr/local/bin/bootle; exec /bin/bash"`. |
| **Terminal Alignment** | Table headers and data rows shifted by 2–3 characters. | Ensure printf format string widths match character-by-character (e.g. `%-20.20s %-8.8s %-9.9s %-16.16s` in both header and row). |
| **GCC Format Truncation** | `-Werror=format-truncation` build failure. | Always use bounded precision specifiers (`snprintf(dest, sizeof(dest), "%.60s", src)`). |

---

## 4. CI/CD Architecture, Git Flags & Commit Conventions

### Branches & CI Triggers:
- Work on `phase/<topic>` branches and merge via pull request; CI runs on PRs only, not on every push.
- Use `[skip ci]` in docs-only commits.

### Conventional Commit Format:
- `feat(scope): ...` — New detection engine, TUI feature, or tool.
- `fix(scope): ...` — Bug fix, memory leak fix, or bootloader correction.
- `docs(scope): ...` — Markdown documentation, skill files, or worklogs.
- `test(scope): ...` — Unit test, fuzzing, or benchmark additions.
- `chore(scope): ...` — Build script, gitignore, or dependency tweaks.

### Commit Flags (Saving Runner Time & Quota):

| Flag in Commit Message | CI/CD Behavior | Best Used When |
| :--- | :--- | :--- |
| **`[skip ci]`** or **`[ci skip]`** | Skips **all** CI tests and ISO builds completely. | Editing documentation, README, `.gitignore`, comments, or worklogs. |
| **`[skip iso]`** or **`[no iso]`** | Runs compiler matrix & unit tests, but skips the 3-minute Debian ISO build. | Testing C code logic, refactoring, or adding unit tests before tagging releases. |

### Automated Path Filtering:
GitHub Actions automatically ignores runs when commits only modify:
- `**.md`, `docs/**`, `.agents/**`, `LICENSE`, `.gitignore`.

### Version Tagging & Automated Release Protocol:
1. Update version entries in `CHANGELOG.md` under `## [X.Y.Z] - YYYY-MM-DD`.
2. Commit changes: `git commit -m "chore(release): prepare vX.Y.Z"`
3. Create annotated tag: `git tag -a vX.Y.Z -m "Release vX.Y.Z: Summary"`
4. Push tag to GitHub: `git push origin main --tags`
5. The ISO builder will automatically compile `bootle-vX.Y.Z-amd64.iso`, extract the changelog section, and publish the GitHub Release.

---

## 5. Build, Lint & Test Commands Reference

### Standard Compilation:
```bash
make clean all
```

### Run Unit Tests & Mutation Fuzzing:
```bash
make test
make fuzz
```

### AddressSanitizer & UndefinedBehaviorSanitizer:
```bash
make asan && ./build/test_mbr_auditor && ./build/test_fuzz
```

### Code Coverage Analysis (gcov):
```bash
make coverage
```

### Build Live Debian ISO Locally:
```bash
sudo ./scripts/build_iso.sh bootle-live-amd64.iso
```

### Run QEMU Virtual Machine Testbed:
```bash
./scripts/run_qemu_vm.sh ~/Downloads/bootle-v1.1.0-amd64.iso
```

## 6. Architectural Improvement Priorities & Low-Level Design Specs

The following improvements are architectural priorities for Bootle. Items marked **(Done)** are already implemented and kept for reference:

### 1. Direct Superblock Magic Probing (`src/disk_mount.c`) — **(Done)**
- **Problem**: Partition names (e.g. `sda1`, `sda2`) are unreliable indicators of filesystem types.
- **Specification**: Probe raw superblock signatures via `pread()` on sector 0 / initial disk blocks:
  - **`ext4`**: Magic `0xEF53` at offset 1024 (2 bytes).
  - **`vfat`**: Strings `"FAT12"`, `"FAT16"` at offset 54, or `"FAT32"` at offset 82.
  - **`ntfs`**: OEM ID string `"NTFS    "` at byte offset 3 (8 bytes).
  - **`btrfs`**: Superblock magic `"_BHRfS_M"` at offset 65,536 (64 KB).
  - **`xfs`**: Magic header `"XFSB"` at offset 0 (4 bytes).
  - **`iso9660`**: Volume descriptor identifier `"CD001"` at offset 32,768 (32 KB).

### 2. Multi-Partition ESP Auto-Discovery (`src/forensic_scan.c`, `src/disk_mount.c`) — **(Done)**: GPT/MBR ESP lookup via `disk_find_esp_partitions()`, sysfs mapping, read-only mount at `/tmp/bootle_esp_target`.
- **Problem**: When mounting a Linux rootfs offline (e.g. `/dev/sda2`), `/boot/efi` is an unmounted empty directory because the EFI partition resides on `/dev/sda1`.
- **Specification**:
  - Detect if `$scan_root/boot/efi` is empty or missing `.efi` binaries.
  - Query discovered partitions on the same parent disk device for `vfat` / ESP partitions (or GPT type GUID `C12A7328-F81F-11D2-BA4B-00A0C93EC93B`).
  - Automatically mount the neighbor ESP partition read-only to `/tmp/bootle_esp_target`.
  - Redirect `uefi_inspect_esp_directory()` to audit the true EFI System Partition.

### 3. Transparent Initramfs Decompression (`src/initramfs_auditor.c`) — **(Done)**: implemented by piping gzip/xz/zstd/lz4/bzip2 streams through the system tools.
- **Problem**: Production distributions compress `initrd.img` with zstd, gzip, or xz, and prepend uncompressed CPU microcode CPIO archives.
- **Specification**:
  - Identify stream compression magic signatures:
    - `Gzip`: `\x1f\x8b`
    - `Zstandard (zstd)`: `\x28\xb5\x2f\xfd`
    - `XZ`: `\xfd7zXZ\x00`
  - When encountering concatenated archives, parse the early microcode CPIO until `TRAILER!!!`, then decompress the subsequent payload stream in RAM prior to script analysis.

### 4. Asynchronous Live Scan Threading (`src/tui/tui_app.c`) — **(Done)**
- **Problem**: Synchronous scan execution (`F5`) momentarily freezes the main TUI frame refresh on slow or mechanical disks.
- **Specification**:
  - Launch `execute_forensic_scan()` via `pthread_create()`.
  - Use an `atomic_int g_scan_progress` (0 to 100%) and `atomic_bool g_scan_active`.
  - Keep the TUI main loop rendering at 60 FPS with an animated progress bar and live log streaming.

### 5. Ext4 Block Group Descriptor Table (BGDT) Traversal (`src/ext4_diff.c`)
- **Problem**: Current scanner reads superblock statistics only (no hidden-inode cross-view); it needs low-level bitmap walking.
- **Specification**:
  - Read Block Group Descriptors located immediately after the superblock (offset 2048 or 4096 depending on block size).
  - Inspect the Inode Allocation Bitmap for each block group to identify allocated raw inodes.
  - For every allocated inode, read `ext4_inode` and check `i_links_count`.
  - Inodes with allocated data blocks but `i_links_count == 0` that do not appear in a VFS `nftw()` directory walk are flagged as hidden zero-day rootkit binaries.

### 6. Native C11 "Mini-CHIPSEC" Firmware Auditor (`src/firmware_auditor.c`)
- **Problem**: Full Intel CHIPSEC requires Python 3 and heavy dependencies (~50 MB+), contradicting Bootle's zero-dependency C11 architecture. CHIPSEC is GPLv2: build from Intel/AMD datasheets and the SDM, never copy its code or register definitions.
- **Scope**: these checks describe the machine Bootle booted on, not the scanned disk. They run only in device mode, appear in a separate "Firmware" section, and never change the disk verdict. Every check is PASS / FAIL / UNKNOWN (unreadable) / N/A; UNKNOWN never counts as a pass.
- **Pass 1 — (Done)**: efivars `SecureBoot`, `SetupMode`, `PK`, test keys in `PK`/`KEK`/`db` ("DO NOT TRUST", PKfail CVE-2024-8105), `dbx` SHA-256 count; ACPI `DMAR`/`IVRS` presence (+ DMAR opt-in flag); Thunderbolt `iommu_dma_protection`. efivars files cannot be read at an offset: read the whole file and skip the 4-byte attribute header.
- **Pass 2 — silicon locks (Done, unvalidated on real hardware)**, read-only, vendor-switched via `/proc/cpuinfo`. A `hypervisor` CPU flag makes all three UNKNOWN (registers are emulated).
  - SMM locked: Intel `D_LCK` (bit 4) in the host bridge `00:00.0` SMRAM control register; AMD `HWCR` C001_0015 bit 0 `SmmLock`. `IA32_FEATURE_CONTROL` 0x3A bit 0 locks VMX settings, **not** SMM — do not use it as an SMM check. `MSR_SMM_FEATURE_CONTROL` 0x4E0 is SMM-only per the SDM, so the OS cannot read it; not used.
  - SMRAM range protected: Intel SMRR (`IA32_MTRRCAP` 0xFE bit 11 = supported, `IA32_SMRR_PHYSMASK` 0x1F3 bit 11 = valid); AMD `SMM_MASK` C001_0113 bit 1 `TValid` (TSEG). MSRs are checked on every CPU (`/dev/cpu/N/msr`; the ISO loads the `msr` module via `/etc/modules-load.d/bootle.conf`); one unprotected CPU fails the check.
  - BIOS write protection (Intel only): `BIOS_CNTL` offset 0xDC; pass needs BLE (bit 1) and SMM_BWP (bit 5). UNKNOWN when the device is hidden — unhiding it is a write. AMD reports N/A (its flash protection needs MMIO).
  - **Chipset generations** (tables in `firmware_auditor.c`; device IDs from `pci.ids`, offsets from Intel datasheets). Anything not in a table is UNKNOWN, never a guessed offset.

    | Generation | SMRAM control | `BIOS_CNTL` | SMM_BWP |
    |---|---|---|---|
    | 945 to 4 Series memory controller hubs (host bridge ID table) | `00:00.0` + 0x9D (319970 §5.1.28) | — | — |
    | ICH6–ICH10 (LPC ID table) | — | `00:1f.0` + 0xDC | absent: bits 7:5 reserved (316972 §13.1.30) → FAIL even with BLE, the lock can be raced (CVE-2014-8273) |
    | 5–9 Series PCH (LPC ID table) | — | `00:1f.0` + 0xDC | bit 5 (322169) |
    | Sandy Bridge to Raptor Lake (family 6 model allowlist) | `00:00.0` + 0x88 (337345 §3.29) | — | — |
    | 100 Series and newer (SPI class 0x0C80 at `00:1f.5`) | — | `00:1f.5` + 0xDC | bit 5 |

    Not covered (UNKNOWN): first-gen Core i (Nehalem/Westmere), Atom SoCs, HEDT/server (X79/X99/C600), Meteor Lake and newer. The 0x9D offset is verified for the 4 Series only and assumed for the earlier hubs. Non-root sysfs serves only 64 bytes of PCI config space → UNKNOWN "Needs root".
- **Pass 3 — TPM boot measurements (Done)**: replay the SHA-256 bank of `/sys/kernel/security/tpm0/binary_bios_measurements` (TCG PC Client crypto-agile log: legacy Spec ID event, then `TCG_PCR_EVENT2`; `EV_NO_ACTION` is not extended; `StartupLocality` sets PCR0's last byte; stop at zero padding) and compare with `/sys/class/tpm/tpm0/pcr-sha256/0..7` (uppercase hex). Validated against `tpm2_eventlog` on tpm2-tools' real fixture logs. A firmware implant that controls the CRTM can still produce a consistent log; the value of this check is detecting log/PCR tampering and recording the PCR0 digest for comparison across scans. Next: compare against a stored per-machine baseline and verify event data whose digest is a plain hash of it (EV_SEPARATOR, EV_EFI_VARIABLE_*).
- **Out of scope**: SPI Protected Range registers (PR0–PR4) and anything needing MMIO or `/dev/mem` (blocked by kernel lockdown under Secure Boot) or any register write.
- **Validation**: parser tests on fixture files (sparse files stand in for `/dev/cpu/N/msr`); at least one real Intel and one AMD machine before trusting results. To add a chipset, capture `sudo lspci -s 00:00.0 -xxx` and `sudo lspci -s 00:1f.0 -xxx` from real hardware and turn them into fixtures.

---

## 7. Strategic Future Roadmap

- **Stage 10: Companion Rust-Based USB Flasher (`bootle-flasher`)**:
  - Memory-safe USB drive discovery, streaming block writer with `indicatif` progress bar, and dual-partition provisioning.
- **Stage 11: Tails/CAINE-Style XFCE4 Desktop Forensic Workstation (`bootle-desktop`)**:
  - Debian Live XFCE desktop session with graphical `bootle-gui` dashboard and pre-packaged offline DFIR tools (GHex, GParted).
- **Stage 12: Offline Machine-Learning Anomaly Classifier**:
  - Pure C mathematical Shannon entropy ($H = -\sum p_i \log_2 p_i$) and section heuristic classifier for zero-day polymorphic rootkits.
- **Stage 13: Self-Hosted Runner Infrastructure & Zero-Quota Local Builds**:
  - Local Linux x86_64 runners (`runs-on: [self-hosted, linux]`) providing 0-minute cloud billing and sub-minute ISO creation.
- **Stage 14: Firmware auditor real-hardware validation**: run pass 2 on real Intel and AMD machines (see §6.6).


