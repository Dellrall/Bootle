## Summary
<!-- Briefly describe what this PR changes and why. -->

## Type of Change
- [ ] Bug fix
- [ ] False-positive fix / rule refinement
- [ ] New detection check or feature
- [ ] GUI / TUI / Live ISO change
- [ ] Documentation / tests / CI

## Verification
<!-- Check what you ran and note any extra testing (e.g. QEMU or real hardware). -->
- [ ] `make test`
- [ ] `make asan` (required for scan engine / parser changes)
- [ ] `make zoo` (required for scan engine / rule changes)
- [ ] `make test-gui` (required for `gui/` changes)
- [ ] Booted ISO in QEMU / on real hardware (if `scripts/build_iso.sh` or boot splash changed)

## Checklist
- [ ] Strictly read-only target handling preserved (no writes to scanned disks)
- [ ] New or changed rule IDs / CLI flags documented in `man/bootle-checks.7` / `man/bootle.1`
- [ ] New parser code has bounded reads and a fuzz target in `tests/test_fuzz.c`
- [ ] False-positive fixes include tests for both benign and malicious cases
- [ ] `CHANGELOG.md` updated under `## [Unreleased]` (if user-visible)
- [ ] If `rules/*.json` or `rules/bootkits.yar` changed, noted here for maintainer Ed25519 re-signing
