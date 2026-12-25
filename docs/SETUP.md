# Bootle setup guide

How to put Bootle on a USB stick, boot a suspect machine from it, scan the machine's disk and keep the reports.

## 1. Specification

### Machine being examined

| Item | Requirement |
| :--- | :--- |
| CPU | 64-bit x86 (amd64). ARM machines and Apple Silicon Macs cannot boot it. |
| Firmware | UEFI or legacy BIOS; the ISO boots in both modes. |
| Secure Boot | On or off. The stick boots through Debian's signed shim, GRUB and kernel, so machines with Microsoft's standard keys accept it. With Secure Boot on the kernel locks down `/dev/mem`, so the expert SPI flash dump (`-x`) needs Secure Boot off. A machine with only its owner's own keys refuses the stick: turn Secure Boot off for that boot. |
| RAM | 2 GiB minimum (the QEMU test VM uses 2048 MiB). The live system runs from RAM and never writes to the internal disks. |
| Boot source | Must allow booting from USB. The live system only loads from removable media (USB stick, CD/DVD). A USB SSD that reports itself as non-removable boots only via the "USB not detected" GRUB entry (finds this build's ISO by UUID). |
| Disk being scanned | Any disk Linux can mount read-only: ext4, xfs, btrfs, NTFS (Windows), LVM volumes, and LUKS (unlocked read-only from the TUI with `F3`, including LVM inside LUKS). The package check covers Debian-, Arch- and RPM-based systems; others show it as `SKIPPED`. A Windows disk gets the Windows boot chain check. BitLocker volumes are unlocked read-only with `F3` using their password or 48-digit recovery key; a locked one gives the verdict `INCOMPLETE`. |

### USB stick

| Item | Requirement |
| :--- | :--- |
| Size | 4 GB is plenty: the live system takes under 1 GiB and reports need at least 64 MiB. |
| Layout made by `setup_usb.sh` | The ISO written as is (partition 1 `BOOTLE_LIVE`, partition 2 the EFI boot files), then `BOOTLE_DATA`: ext4 for reports and rules, LUKS2-encrypted unless you choose no passphrase. |
| Report space | About 2 KiB per scan (JSON + Markdown reports plus their checksum files), so 64 MiB holds about 30,000 scans. Choose the size with `--data-size`; the default is the rest of the stick. |

### Computer used to prepare the stick

| Item | Requirement |
| :--- | :--- |
| OS | Windows 10/11 (using Rufus or balenaEtcher), or Debian 12 / Ubuntu 22.04 or newer (any Linux with the tools below). |
| Access | Root (`sudo`). |
| Network | Only for building the ISO yourself (it downloads Debian packages). Not needed if you download the release ISO. |

## 2. Requirements

Writing the USB stick (always needed):

```bash
sudo apt-get install -y gdisk dosfstools e2fsprogs cryptsetup util-linux udev parted
```

Building from source (optional, only to build the ISO yourself):

```bash
sudo apt-get install -y build-essential git libncurses-dev libblkid-dev libudev-dev \
    debootstrap squashfs-tools xorriso grub-pc-bin grub-efi-amd64-bin grub-common mtools dosfstools
```

Testing the ISO in a virtual machine (optional):

```bash
sudo apt-get install -y qemu-system-x86 ovmf
```

## 3. Steps

### Step 1: Get the ISO

Option A, download the release (recommended):

1. Download `bootle-<version>-amd64.iso` and `bootle-<version>-amd64.iso.sha256` from <https://github.com/Dellrall/Bootle/releases> (e.g. `bootle-v1.15.1-amd64.iso`).
2. Check the download: `sha256sum -c bootle-<version>-amd64.iso.sha256`. It must print `OK`.
3. Optional, proves GitHub's CI built it from this repository (releases from v1.7.0 on): `gh attestation verify bootle-<version>-amd64.iso --repo Dellrall/Bootle`. It must print `Verification succeeded`.
4. Optional, Verify Release Signature: when a release ships `bootle-<version>-amd64.iso.sha256.sig`, it is an Ed25519 signature of the `.sha256` file made with the same release key that signs `rules/`. Rebuild that public key from the bytes in `src/rules_loader.c` (`RELEASE_PUBKEY`) and check the signature:

   ```bash
   printf '302a300506032b6570032100%s' 2c73d92261166907a71da9c551f5d8514fdf5210c7f7a64e4327c612c4b33b41 \
       | xxd -r -p | openssl pkey -pubin -inform DER -out bootle_release.pub
   openssl pkeyutl -verify -pubin -inkey bootle_release.pub -rawin \
       -in bootle-<version>-amd64.iso.sha256 -sigfile bootle-<version>-amd64.iso.sha256.sig
   ```

   It must print `Signature Verified Successfully`; then step 2 ties the ISO to the signed checksum.

Option B, build it yourself (about 10 minutes):

```bash
git clone https://github.com/Dellrall/Bootle.git && cd Bootle
sudo make iso          # writes dist/bootle-live-amd64.iso
```

Optional check in a VM: `./scripts/run_qemu_vm.sh`.

### Step 2: Write the USB stick

#### Quick Start on Windows (Rufus or balenaEtcher)

You do **not** need a Linux machine to create a Bootle Live USB. Download `bootle-<version>-amd64.iso` and its `.sha256` file from [Releases](https://github.com/Dellrall/Bootle/releases), optionally verify the checksum in PowerShell:

```powershell
Get-FileHash .\bootle-<version>-amd64.iso -Algorithm SHA256
```

Then write the ISO to a **4 GB or larger** USB stick (**all data on the stick will be erased**):

**Option A — Rufus (must use DD Image mode):**
1. Download [Rufus](https://rufus.ie/) and open it with your USB stick plugged in.
2. Under **Device**, pick your USB stick. Click **SELECT** and choose `bootle-<version>-amd64.iso`.

   ![Rufus: select USB device and Bootle ISO](screenshots/setup-rufus-select.png)

3. Click **START**. When Rufus asks how to write the image, choose **Write in DD Image mode** (do **not** use ISO Image mode—ISO mode fills the stick with one FAT partition and leaves no free space for report storage).

   ![Rufus: choose Write in DD Image mode](screenshots/setup-rufus-dd-mode.png)

4. Wait until the status bar shows **READY**, then safely eject the USB stick.

**Option B — balenaEtcher (always writes raw DD mode automatically):**
1. Download [balenaEtcher](https://etcher.balena.io/), click **Flash from file**, and choose `bootle-<version>-amd64.iso`.
2. Click **Select target**, pick your USB stick, and click **Flash!**.

   ![balenaEtcher: flash Bootle ISO to USB](screenshots/setup-etcher-flash.png)

After booting from the stick, press **`F4`** (or click the **USB Storage / RAM Only** pill in `bootle-gui`) to create the optional `BOOTLE_DATA` report partition directly inside Bootle ([Step 4](#create-unlock-change-or-remove-report-storage)).

#### On Linux (`scripts/setup_usb.sh`)

Alternative on Windows or Linux without these scripts: [bootle-writer](https://github.com/Dellrall/bootle-writer) downloads, verifies and writes the ISO with the same layout.

Alternative with any raw writer (`dd`, caligula, balenaEtcher, Rufus in **DD mode**): write the ISO, boot it, and press `F4` to add the report partition in the free space ([Step 4](#create-unlock-change-or-remove-report-storage)). Rufus's default ISO mode does not work: it fills the stick with one FAT partition and leaves no free space.

1. Plug in the stick and find its device name. The `TRAN` column must say `usb`:
   ```bash
   lsblk -d -o NAME,SIZE,MODEL,TRAN
   ```
2. Run the installer. **This erases the whole stick.** Replace `/dev/sdX` with your stick:
   ```bash
   sudo ./scripts/setup_usb.sh --data-size=512M /dev/sdX path/to/bootle-<version>-amd64.iso
   ```
   - `--data-size=SIZE` sets the report partition, e.g. `256M` or `2G` (minimum `64M`). Leave it out to use the rest of the stick.
   - `--encrypt` or `--no-encrypt` decides whether the report partition gets a passphrase. Leave both out to be asked.
   - The script refuses disks that are not removable or that hold the running system.
3. When asked, type the device path again (e.g. `/dev/sdX`) to confirm.
4. Choose whether to protect the reports with a passphrase:
   - **Yes (default):** anyone who finds the stick cannot read the reports. Write the passphrase down: reports cannot be recovered without it.
   - **No:** Bootle mounts the report partition at start without asking, and anyone with the stick can read the reports.

### Optional: capture memory before shutting down

Shutting down erases RAM, and with it any rootkit that lives only in memory. If the suspect machine runs Linux and is still on, capture its memory first with [AVML](https://github.com/microsoft/avml) (MIT, a single static binary):

1. On your own computer, download `avml` from its GitHub releases page and copy it to a second USB stick with more free space than the suspect's RAM.
2. On the suspect machine, plug in that stick and run, as root, writing only to the stick, never the suspect's own disk:
   ```bash
   sudo /media/<you>/<stick>/avml /media/<you>/<stick>/memory.lime
   sha256sum /media/<you>/<stick>/memory.lime > /media/<you>/<stick>/memory.lime.sha256
   ```
3. Analyse the capture later on your own computer with [Volatility 3](https://github.com/volatilityfoundation/volatility3), for example `vol -r json -f memory.lime linux.malware.hidden_modules > hidden.json`. Volatility needs a symbol table for the suspect's exact kernel.
4. Optional: copy `hidden.json` to the Bootle stick and pass it to the disk scan with `bootle -c --volatility hidden.json`. Bootle prints each flagged row and sets the exit status to THREATS if there is one; it reads one JSON file per run.

Running any program on a compromised machine lets the rootkit see it, so treat the capture as a lead, not proof. Bootle does not read the memory capture itself, only Volatility's JSON output.

### Optional: get the decryption keys before you start

Do this while the suspect machine still runs, if you can. An encrypted disk scanned without its key gives the verdict `INCOMPLETE`.

**BitLocker (Windows).** Your Windows login password or PIN does not unlock the disk: on most PCs the TPM chip holds the key, and Bootle cannot use the TPM. You need the 48-digit **recovery key** (eight groups of six digits). Find it in one of these places:

- On the running Windows, in an administrator Command Prompt: `manage-bde -protectors -get C:`. The key is under **Numerical Password**. Run it for every encrypted drive letter (`manage-bde -status` lists them).
- In Windows: Control Panel > BitLocker Drive Encryption > **Back up your recovery key**. On Windows 11 Home, *Device encryption* keys are always stored in the Microsoft account.
- In your Microsoft account, from any device: <https://account.microsoft.com/devices/recoverykey> (or <https://aka.ms/myrecoverykey>).
- For a work or school PC: <https://aka.ms/aadrecoverykey>, or ask your IT department.
- On paper or a USB stick saved when BitLocker was turned on: a file named `BitLocker Recovery Key <ID>.TXT`.

When there are several keys, pick the one whose **Key ID** matches the drive. In Bootle's root shell (F10), `cryptsetup bitlkDump /dev/<partition>` prints the drive's recovery key ID; compare its first 8 characters.

Get the key first: changing firmware settings to boot Bootle (Secure Boot off, a new boot order) can make Windows ask for this recovery key the next time it starts.

**LUKS (Linux, such as Fedora or Ubuntu with disk encryption).** Use the passphrase you type at boot. There is no separate recovery key unless you added one (`systemd-cryptenroll --recovery-key`). If the disk unlocks only with the TPM or a FIDO key, add a passphrase while the system runs: `sudo cryptsetup luksAddKey /dev/<partition>`.

### Step 3: Boot the suspect machine

1. Shut the machine down completely (not sleep or hibernate).
2. Plug in the stick, open the boot menu (often `F12`, `F8`, `Esc` or `Option` on Macs) and choose the USB stick. If the firmware refuses it (owner-enrolled keys only), turn Secure Boot off for this boot.
3. Choose a boot mode in the menu:
   - **Bootle - Graphical Desktop (Copy to RAM)** (the default): copies the live system into RAM, so the stick can be unplugged after boot; an XFCE desktop opens with `bootle-gui`. The top panel starts the Bootle TUI in a terminal, opens the reports folder or a terminal. If the graphics card has no working driver, the console TUI starts instead.
   - **Bootle - Graphical Desktop (Live USB - Low RAM < 2 GB)**: the same desktop run from the stick, for machines without RAM to hold it; keep the stick plugged in.
   - **Bootle - Console TUI Only**: the Bootle TUI on the first console, without X. Use it on machines with little RAM or broken graphics. `F10` then `G` switches to the desktop later.

   The desktop never mounts a drive: it ships no automounter and shows no drive icons. Bootle mounts the target read-only when you scan it, as in the TUI.

   Once the hardware has settled, the live system locks itself: it loads the drivers a later USB stick, RAID or LUKS volume needs, then turns kernel module loading off, mounts the boot medium read-only and `/tmp` and `/dev/shm` `noexec`. Memory is zeroed as it is allocated (`init_on_alloc=1`) and hibernation is off, so the session never writes a memory image to a disk. To load a driver after boot (an unusual USB adapter, say), press `e` in the boot menu and add `bootle.allow_modules=1` to the `linux` line.

   To check the running system: `cat /proc/sys/kernel/modules_disabled` prints `1`; `/run/bootle-squashfs.verified` holds the SHA-256 of the live system image, which matched the hash the build stored in the initrd. If it did not match, `/run/bootle-squashfs.tampered` exists and the kernel log shows `SQUASHFS HASH MISMATCH`: rewrite the stick from a fresh download.

### Step 4: Unlock the report partition

At boot a write blocker sets every disk except the Bootle USB read-only (`blockdev --setro`) as soon as it appears.

Bootle finds the `BOOTLE_DATA` partition on the USB stick it booted from (never one on the suspect disk):

- **With a passphrase:** a box asks for it when the TUI starts. Type it and press `Enter`. Press `Esc` to skip; reports then go to RAM and are lost at power-off. Press `F4` to unlock later.
- **Without a passphrase:** it is mounted at start; nothing to do.
- **No report partition** (the ISO was written with `dd`, Rufus DD mode or caligula): press `F4` to create one, as below. This needs an ISO from 1.9.4-beta on; older ISOs have no partition table to add to.

#### Create, unlock, change or remove report storage

1. **Create:** press `F4` (or run `bootle-storage create` in the root shell, `F10` then `S`). It shows the free space on the stick and asks:
   - `Report partition size in MiB [N]:` type a size from 64 to N, or press `Enter` to use all of it. The rest of the stick stays unallocated.
   - `Protect the reports with a passphrase? [Y/n]`: `Enter` encrypts it with LUKS2; `n` makes a plain ext4 partition anyone can read.
   - It confirms before writing, then asks for your passphrase twice and once more to format. There is no default passphrase and no recovery: a lost passphrase means lost reports.
2. **Unlock at the next boot:** the passphrase box appears when Bootle starts; `Esc` skips it and `F4` asks again later. On another Linux computer, `cryptsetup open /dev/sdXN bootle` then `mount -o ro /dev/mapper/bootle /mnt` reads the reports.
3. **Change the passphrase:** in the root shell, `cryptsetup luksChangeKey /dev/sdXN`, where `sdXN` is the partition labelled `BOOTLE_DATA` in `lsblk -o NAME,PARTLABEL` (partition 4 after `dd`, 2 with bootle-writer). It works while the storage is unlocked; only the key slot changes, not the reports.
4. **Resize or remove encryption:** `bootle-storage delete` (it erases every report; copy them off first), then create it again with the new size or answer `n`.

The Reports pane shows `Storage on USB, N MiB free` when reports will be saved to the stick.

### Step 5: Scan

In the TUI:

1. Move to the target disk with the arrow keys and press `Space` to mark it as the target. Bootle only ever mounts it read-only.
2. For an encrypted target, press `F3` and enter its passphrase (for BitLocker, its password or 48-digit recovery key, with or without the dashes). It is unlocked read-only.
3. Optionally turn engines on or off in the module list with `Space`.
4. Press `F5` to scan. The result is `CLEAN`, `THREATS` (a HIGH or CRITICAL finding), `SUSPICIOUS` (only MEDIUM or lower findings: check each against what the owner installed) or `INCOMPLETE` (an engine could not run, so the disk is not proven clean).
5. Press `2` for the Findings page (every finding with its rule, hash and detail), `3` for Firmware, `4` for Evidence (before/after hash of the target, quarantine, what each engine read, and ready-to-paste `--acquire`, `--undelete` and `--hashlist` commands for the target). `1` or `Esc` returns to the panes.
6. Press `F6` to save the reports to `/persistence/cases`.

Without the TUI (from the root shell):

```bash
bootle -c -t /dev/nvme0n1p2 -p /persistence/cases   # exit code 0 CLEAN, 1 THREATS, 2 INCOMPLETE, 3 SUSPICIOUS
bootle -c -t /dev/nvme0n1p2 -d                      # dry run: show the plan, touch nothing
bootle -c -t /dev/nvme0n1p3 --undelete /persistence/cases/recovered   # NTFS: copy deleted files out, read-only
```

### Step 6: Finish and check the reports

1. Press `F10`, then `p` to power off. Bootle unmounts and locks the report partition first, so reports are safe to carry away.
2. On your own computer, open the stick's second partition (enter the passphrase if it has one) and check that no report was changed:
   ```bash
   cd /path/to/mounted/cases && sha256sum -c case_*.sha256
   ```
   Each report has a `.json` (one line, for tools) and a `.md` (for people) file. The `.sha256` files only catch accidental changes; the `.sig` files prove the report came from this stick:
   ```bash
   openssl pkeyutl -verify -pubin -inkey bootle_report_key.pub -rawin -in case_X.json -sigfile case_X.json.sig
   ```
   It must print `Signature Verified Successfully`. Each stick makes its own Ed25519 key on first export and keeps the private half in `keys/` on the report partition, outside `cases/`; keep a copy of `bootle_report_key.pub` from a known-good run, because anyone who can write the partition can also replace the key. Record its fingerprint with `openssl pkey -pubin -in bootle_report_key.pub -outform DER | sha256sum` and compare it on each case. On a partition made without a passphrase the private key sits unencrypted, so anyone who holds the stick can sign a forged report; a signature you trust needs the encrypted partition.

## 4. Limits

- The package check trusts the package lists on the suspect disk; an attacker with root access can rewrite them.
- Bootle examines the disk only. It cannot see malware that lives only in the suspect machine's RAM, because that machine is powered off before Bootle boots; capture memory first if you need it (see the optional step above).
- On an older or unrecognised Intel chipset, `bootle -c -t <disk>` prints three commands whose output helps confirm the chipset; paste it in a [GitHub issue](https://github.com/Dellrall/Bootle/issues).
