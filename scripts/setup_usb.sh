#!/usr/bin/env bash
# ==============================================================================
# Bootle Dual-Partition Tails-Style USB Installer Utility
# Writes the live ISO to a USB drive and adds a report partition (BOOTLE_DATA) after it.
# ==============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

usage() {
    echo "Usage: sudo $0 [--yes] [--force-nonremovable] [--data-size=SIZE] [--encrypt|--no-encrypt] <target_disk e.g. /dev/sdb> [iso_path]"
    echo "  --data-size=SIZE  size of the reports/persistence partition, e.g. 256M or 2G (min 64M)."
    echo "                    Default: the rest of the drive. Space left after it stays unallocated."
    echo "  --encrypt         protect the reports partition with a LUKS2 passphrase (default with --yes)."
    echo "  --no-encrypt      plain ext4 reports partition: Bootle mounts it at boot without asking."
    echo "                    Without either flag you are asked."
    exit 1
}

ASSUME_YES=0
FORCE_NONREMOVABLE=0
DATA_SIZE=""
ENCRYPT=""
POSITIONAL=()
for arg in "$@"; do
    case "${arg}" in
        --yes) ASSUME_YES=1 ;;
        --force-nonremovable) FORCE_NONREMOVABLE=1 ;;
        --data-size=*) DATA_SIZE="${arg#--data-size=}" ;;
        --encrypt) ENCRYPT=1 ;;
        --no-encrypt) ENCRYPT=0 ;;
        -h|--help) usage ;;
        -*) echo "[-] Error: unknown option '${arg}'" >&2; usage ;;
        *) POSITIONAL+=("${arg}") ;;
    esac
done

TARGET_DRIVE="${POSITIONAL[0]:-}"
ISO_PATH="${POSITIONAL[1]:-${REPO_ROOT}/dist/bootle-live-amd64.iso}"
[ -n "${TARGET_DRIVE}" ] || usage
# /dev/disk/by-id/... -> /dev/sdX, so the partition names below are built from the real node.
TARGET_DRIVE="$(readlink -f -- "${TARGET_DRIVE}" || printf %s "${TARGET_DRIVE}")"

die() { echo "[-] Error: $*" >&2; exit 1; }

MNT_PERSIST="/tmp/bootle_persistence_mount_$$"
# On error or Ctrl-C: leave nothing mounted or open. rmdir, not rm -rf, so a mount that refused to go is never emptied.
LUKS_OPENED=0
cleanup() {
    mountpoint -q "${MNT_PERSIST}" 2>/dev/null && { umount "${MNT_PERSIST}" || true; }
    rmdir "${MNT_PERSIST}" 2>/dev/null || true
    [ "${LUKS_OPENED}" -eq 1 ] && [ -e /dev/mapper/bootle_persistence_init ] && { cryptsetup close bootle_persistence_init || true; }
    return 0
}
trap cleanup EXIT

if [ -n "${DATA_SIZE}" ]; then
    [[ "${DATA_SIZE}" =~ ^([0-9]+)([MG])$ ]] || die "--data-size must look like 256M or 2G, got '${DATA_SIZE}'."
    size_mib=$((10#${BASH_REMATCH[1]}))
    [ "${BASH_REMATCH[2]}" = "G" ] && size_mib=$((size_mib * 1024))
    # LUKS2 header takes 16 MiB; below 64 MiB there is little room left for reports.
    [ "${size_mib}" -ge 64 ] || die "--data-size must be at least 64M."
fi

[ "$(id -u)" -eq 0 ] || die "USB setup utility requires root privileges (sudo)."

for tool in lsblk findmnt wipefs sgdisk partprobe udevadm mkfs.ext4 cryptsetup; do
    command -v "${tool}" >/dev/null || die "required tool '${tool}' not found in PATH."
done

[ -b "${TARGET_DRIVE}" ] || die "'${TARGET_DRIVE}' is not a block device."
[ "$(lsblk -dno TYPE "${TARGET_DRIVE}")" = "disk" ] || die "'${TARGET_DRIVE}' is not a whole disk (pass e.g. /dev/sdb, not /dev/sdb1)."

# Refuse any disk that backs the running system (covers LVM/LUKS/RAID children via lsblk's tree).
for mp in / /boot /boot/efi; do
    src="$(findmnt -nvro SOURCE --target "${mp}" 2>/dev/null || true)"
    [ -n "${src}" ] && [ -b "${src}" ] || continue
    for parent in $(lsblk -nrso NAME,TYPE "${src}" | awk '$2 == "disk" { print $1 }'); do
        [ "/dev/${parent}" -ef "${TARGET_DRIVE}" ] && die "'${TARGET_DRIVE}' backs ${mp}; refusing to wipe the running system disk."
    done
done

if [ "$(lsblk -dno RM "${TARGET_DRIVE}" | tr -d ' ')" != "1" ] && [ "${FORCE_NONREMOVABLE}" -ne 1 ]; then
    die "'${TARGET_DRIVE}' is not a removable disk; pass --force-nonremovable if you are sure."
fi

echo "======================================================================"
echo "       BOOT TO FORENSICS (BOOT) - USB INSTALLATION UTILITY             "
echo "======================================================================"
echo "Target Block Device: ${TARGET_DRIVE}"
DEVICE_ID="$(lsblk -dbno MODEL,SIZE,SERIAL "${TARGET_DRIVE}")"
echo "Model / Size / Serial: $(lsblk -dno MODEL,SIZE,SERIAL "${TARGET_DRIVE}")"
echo "Data partition size: ${DATA_SIZE:-rest of drive}"
echo "Source Live ISO:     ${ISO_PATH}"
echo "Current layout:"
lsblk -o NAME,SIZE,FSTYPE,LABEL,MOUNTPOINT "${TARGET_DRIVE}"
echo "======================================================================"
echo "[!] CAUTION: ALL DATA ON ${TARGET_DRIVE} WILL BE COMPLETELY ERASED!"
if [ "${ASSUME_YES}" -ne 1 ]; then
    read -rp "Type the device path (${TARGET_DRIVE}) to confirm: " CONFIRM
    if [ "${CONFIRM}" != "${TARGET_DRIVE}" ]; then
        echo "[-] Confirmation did not match; operation aborted."
        exit 1
    fi
fi
if [ -z "${ENCRYPT}" ]; then
    ENCRYPT=1
    if [ "${ASSUME_YES}" -ne 1 ]; then
        echo "A passphrase keeps reports private if the USB is lost; without one, anyone with the USB can read them."
        read -rp "Protect the reports partition with a passphrase? [Y/n] " ANSWER
        [[ "${ANSWER}" =~ ^[Nn] ]] && ENCRYPT=0
    fi
fi

# Unmount each mounted child individually; abort if any refuses.
# PATH, not NAME: an unlocked LUKS/LVM child lives at /dev/mapper/<name>, not /dev/<name>.
while read -r path mnt; do
    [ -n "${mnt}" ] || continue
    echo "[+] Unmounting ${path} from ${mnt}..."
    umount "${path}" || die "failed to unmount ${path} (${mnt}); aborting."
done < <(lsblk -nro PATH,MOUNTPOINT "${TARGET_DRIVE}")
if lsblk -nro MOUNTPOINT "${TARGET_DRIVE}" | grep -q .; then
    die "'${TARGET_DRIVE}' still has mounted filesystems; aborting."
fi

# Check if ISO exists, otherwise build it
if [ ! -f "${ISO_PATH}" ]; then
    echo "[+] ISO not found at ${ISO_PATH}. Building fresh ISO..."
    # build_iso.sh always writes dist/<name>: a custom path elsewhere will still be missing, caught below.
    "${REPO_ROOT}/scripts/build_iso.sh" "$(basename "${ISO_PATH}")"
fi
[ -f "${ISO_PATH}" ] || die "ISO ${ISO_PATH} still missing after the build; ${TARGET_DRIVE} left untouched."

# The ISO build above can take minutes: refuse if the USB at this path was swapped since it was confirmed.
[ "$(lsblk -dbno MODEL,SIZE,SERIAL "${TARGET_DRIVE}" 2>/dev/null)" = "${DEVICE_ID}" ] ||
    die "'${TARGET_DRIVE}' is no longer the disk you confirmed (model, size or serial changed); aborting."

echo "[+] Step 1/4: Wiping old partition tables and filesystem headers..."
wipefs -af "${TARGET_DRIVE}"
sgdisk --zap-all "${TARGET_DRIVE}"

# Raw write, not a file copy: the stick then boots on UEFI and legacy BIOS, and carries the ISO UUID by which the
# live system knows its own stick.
echo "[+] Step 2/4: Writing the live system..."
dd if="${ISO_PATH}" of="${TARGET_DRIVE}" bs=4M conv=fsync status=progress

echo "[+] Step 3/4: Adding the BOOTLE_DATA partition after it..."
# sgdisk rewrites the protective MBR without the ISO's bootable dummy entry, which some BIOSes need: put entries 2-4 back.
MBR_ENTRIES="$(mktemp)"
dd if="${TARGET_DRIVE}" of="${MBR_ENTRIES}" bs=1 skip=462 count=48 status=none
sgdisk -e "${TARGET_DRIVE}"  # the backup GPT sits where the ISO ended: move it to the end of the stick
NUM="$(sgdisk -p "${TARGET_DRIVE}" | awk '$1 ~ /^[0-9]+$/ { n = $1 } END { print n + 1 }')"
# Reports/persistence (8309 Linux LUKS or 8300 Linux filesystem), --data-size or the remaining space
DATA_END="0"
[ -n "${DATA_SIZE}" ] && DATA_END="+${DATA_SIZE}"
DATA_TYPE="8309"
[ "${ENCRYPT}" -eq 1 ] || DATA_TYPE="8300"
sgdisk -a 2048 -n "${NUM}:0:${DATA_END}" -t "${NUM}:${DATA_TYPE}" -c "${NUM}:BOOTLE_DATA" "${TARGET_DRIVE}"
dd if="${MBR_ENTRIES}" of="${TARGET_DRIVE}" bs=1 seek=462 count=48 conv=notrunc status=none
rm -f "${MBR_ENTRIES}"
sgdisk -p "${TARGET_DRIVE}"

partprobe "${TARGET_DRIVE}"
udevadm settle

DATA_PART="${TARGET_DRIVE}${NUM}"
[[ "${TARGET_DRIVE}" =~ [0-9]$ ]] && DATA_PART="${TARGET_DRIVE}p${NUM}"
[ -b "${DATA_PART}" ] || die "partition node ${DATA_PART} did not appear after partitioning."

DATA_DEV="${DATA_PART}"
if [ "${ENCRYPT}" -eq 1 ]; then
    echo "[+] Step 4/4: Initializing the report partition as LUKS2 Encrypted Persistence..."
    echo "Enter passphrase for your forensic encrypted persistence container:"
    # Cap Argon2id memory at 256 MiB so sticks formatted on a big workstation still unlock on 1-2 GiB target machines.
    cryptsetup luksFormat --type luks2 --pbkdf-memory 262144 "${DATA_PART}"
    echo "[+] Opening LUKS container to create ext4 filesystem..."
    cryptsetup open "${DATA_PART}" bootle_persistence_init
    LUKS_OPENED=1
    DATA_DEV="/dev/mapper/bootle_persistence_init"
else
    echo "[+] Step 4/4: Initializing the report partition as plain ext4 persistence (no passphrase)..."
fi
# Reports are a few KiB: 1 KiB blocks (-T small) and inline_data (seal files live in the inode) waste far less
# than 4 KiB blocks; -m 0 drops the 5% root reserve, which on a small partition is pure loss.
mkfs.ext4 -L "persistence" -T small -O inline_data -m 0 "${DATA_DEV}"

mkdir -p "${MNT_PERSIST}"
mount "${DATA_DEV}" "${MNT_PERSIST}"

# Create Tails-style persistence configuration file and directory tree
echo "/ union" > "${MNT_PERSIST}/persistence.conf"
mkdir -p "${MNT_PERSIST}/cases" "${MNT_PERSIST}/rules" "${MNT_PERSIST}/logs"
chmod 0755 "${MNT_PERSIST}"/*  # readable on any host; a LUKS passphrase guards an encrypted one

umount "${MNT_PERSIST}"
[ "${ENCRYPT}" -eq 1 ] && cryptsetup close bootle_persistence_init
rm -rf "${MNT_PERSIST}"

echo "======================================================================"
echo "[+] SUCCESS: Bootle Dual-Partition Live USB is ready!"
echo "Live system: ${TARGET_DRIVE}"
if [ "${ENCRYPT}" -eq 1 ]; then
    echo "Report partition: LUKS2-encrypted (${DATA_PART}); Bootle asks for the passphrase at start"
else
    echo "Report partition: plain ext4 (${DATA_PART}); Bootle mounts it at start"
fi
echo "======================================================================"
