# Contributing to Bootle

Thanks for helping improve **Bootle**! Whether you are reporting a false positive from a real machine, testing the live ISO on new hardware, or submitting a C11/Python patch, contributions are welcome.

> **Security vulnerabilities:** Do not open a public issue or PR for security bugs—especially anything that could write to a scan target or crash a parser on hostile input. Report privately via [SECURITY.md](SECURITY.md).

---

## Ways to Help

- **False-positive reports:** Use the [False Positive Report](https://github.com/Dellrall/Bootle/issues/new?template=false_positive.yml) template whenever a clean OS, OEM firmware/capsule, or legitimate driver triggers an unexpected finding.
- **Hardware & ISO boot testing:** Report GPU/display, Secure Boot, UEFI/BIOS, or chipset compatibility results using the [Bug / Hardware Report](https://github.com/Dellrall/Bootle/issues/new?template=bug_report.yml) template.
- **Code & documentation:** Bug fixes, engine hardening, false-positive narrowing, GUI/TUI polish, and docs improvements.

---

## Core Invariants

Every pull request must preserve these design rules:

1. **Read-only targets:** Every mount of a scan target uses `MS_RDONLY | MS_NODEV | MS_NOEXEC | MS_NOSUID` (plus `noload` / `norecovery` / `nologreplay` for journaled filesystems). Any write to a target disk is treated as a security bug.
2. **Honest verdicts:** An engine that cannot run or errors sets the scan to `INCOMPLETE`, never `CLEAN`.
3. **Hostile-input parsers:** Disk, PE, ELF, initramfs, registry hive, EVTX, MFT, and rule parsers must bound every read. New parser code needs a fuzzing case in `tests/test_fuzz.c`.
4. **Raw termios TUI:** `src/tui/` uses raw termios, ANSI escapes, CP437 glyphs, and 16 standard colours—do not add `ncurses` dependencies.
5. **No automounters in the ISO:** Never pull `udisks2`, `gvfs`, or `thunar-volman` into `scripts/build_iso.sh`.

---

## Local Development & Verification

### Dependencies (Debian / Ubuntu)
```bash
sudo apt-get install -y build-essential libblkid-dev libudev-dev libssl-dev \
    libsqlite3-dev libyara-dev cryptsetup gzip xz-utils zstd lz4 bzip2 python3
```

### Build & Test Targets
```bash
make all                                   # Build bin/bootle (-Werror -Wextra -Wconversion)
make test                                  # Unit tests, mutation fuzzers & man-page check
make asan                                  # AddressSanitizer + UndefinedBehaviorSanitizer
make zoo                                   # End-to-end synthetic detection & clean-OS tests
make test-gui                              # Headless bootle-gui unit tests
python3 -m unittest tests/test_web_demo.py # Web demo & docs builder tests
```

- Run `make test` before every commit.
- Run `make asan` and `make zoo` for any PR touching a scan engine or parser.
- Run `make test-gui` for any PR touching `gui/`.
- Note: `CFLAGS` enables `-Werror -Wextra -Wconversion` (including `-Wmissing-field-initializers`), so keep builds warning-free on both GCC and Clang.

---

## Findings, False Positives & Rules

- **Severity grading:** Keep `HIGH` and `CRITICAL` for behaviour characteristic of a bootkit or rootkit; use `MEDIUM` for conditions that legitimate setups also exhibit (e.g., DKMS modules, unsigned secondary EFI tools). Fix false positives by narrowing the rule or lowering severity while keeping the finding visible, and add tests covering both the benign and malicious cases.
- **Man pages:** `make test` runs `scripts/check_man.sh`, which fails if any rule ID (`UEFI_*`, `LKM_*`, `MBR_*`, `WIN_*`, `ACCT_*`, etc.) or CLI option is missing from `man/bootle-checks.7` or `man/bootle.1`. Update the relevant man page in the same commit.
- **Detection rules (`rules/*.json`, `rules/bootkits.yar`):** Rule packs are Ed25519-signed (`*.sig`) with a maintainer key held off-repo. If your PR edits a rule file, leave the `.sig` update to the maintainer and mention it in the PR description.

---

## Commits & Pull Requests

- Use clear, conventional commit subjects (e.g. `fix(uefi): ...`, `feat(gui): ...`, `docs: ...`).
- Keep commits focused (one logical change per commit); PRs are merged with rebase (`--rebase`).
- Add a brief bullet under `## [Unreleased]` in [CHANGELOG.md](CHANGELOG.md) for user-visible changes.
- All contributions are licensed under the **GNU General Public License v3.0 or later** ([LICENSE](LICENSE)).
