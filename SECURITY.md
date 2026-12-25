# Security policy

## Reporting a vulnerability

Report it privately: open a [security advisory](https://github.com/Dellrall/Bootle/security/advisories/new) on GitHub. Do not open a public issue for a vulnerability.

Include the Bootle version (`bootle -v`), what you did, and what happened. A disk image or file that triggers the problem helps most.

Only the latest release gets fixes.

## What counts

- A crash, memory error or code execution caused by a crafted disk, partition table, PE/ELF file, initramfs, package database, UEFI variable or rule file.
- Any write to a scan target. Bootle must only read it.
- A way to make a tampered rule file or case report pass its check.
- A way for the sandboxed decompressors to reach the network or files outside their input.

## What Bootle does not protect against

- **The machine's firmware lying.** Bootle boots from USB, so the suspect disk's software is not running, but a compromised UEFI firmware or Intel ME still runs underneath Bootle and can hide from it.
- **A tampered package database.** The package integrity check trusts the database on the target disk. An attacker who rewrites both a file and its recorded hash passes it.
- **An attacker with the USB.** Rule seals and report `.sha256` files are checksums, not signatures: someone who can write to the stick can change a file and its checksum.
- **Unknown bootkits.** Most engines match known patterns. A clean verdict means nothing known was found, not that the machine is clean.
- **Encrypted volumes it cannot open.** A LUKS or BitLocker volume is read only after you unlock it (`F3`).
- **A forged download.** The ISO ships with a SHA-256 checksum and a GitHub build attestation (`gh attestation verify <iso> --repo Dellrall/Bootle`), and with an Ed25519 signature of the checksum (`.sha256.sig`) when the release has one. Nothing checks these for you; do it before writing the USB.
