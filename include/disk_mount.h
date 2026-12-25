/**
 * @file disk_mount.h
 * @brief Block device discovery and forensic read-only mounting subsystem for Bootle.
 */
#ifndef BOOTLE_DISK_MOUNT_H
#define BOOTLE_DISK_MOUNT_H

#include "bootle.h"

#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define MAX_DISCOVERED_PARTITIONS 64
#define DEFAULT_RO_MOUNT_POINT    "/tmp/bootle_target_mnt"

/**
 * @brief Represents an enumerated block device partition.
 */
typedef struct {
    char dev_path[128];     /**< Full device path (e.g., /dev/nvme0n1p2) */
    char name[64];          /**< Device node name (e.g., nvme0n1p2) */
    char size_str[32];      /**< Human-readable size (e.g., 512 GB) */
    uint64_t size_bytes;    /**< Exact size in bytes */
    char fs_type[32];       /**< Filesystem type (ext4, vfat, xfs, etc.) */
    char label[64];         /**< Filesystem volume label */
    char uuid[64];          /**< UUID */
    char mount_point[256];  /**< Current mountpoint if mounted */
    bool is_mounted_ro;     /**< True if safely mounted read-only */
    bool is_target;         /**< Selected as the forensic target */
    bool is_boot_media;     /**< On the USB Bootle booted from: never picked as the default target */
    bool is_removable;      /**< True if USB / removable media */
} disk_partition_t;

/**
 * @brief Collection of discovered partitions.
 */
typedef struct {
    disk_partition_t partitions[MAX_DISCOVERED_PARTITIONS];
    int count;
} disk_discovery_result_t;

/**
 * @brief Discover all block storage devices and partitions on the host.
 * @param result Pointer to output discovery result struct.
 * @param include_mock If true, appends the built-in mock partition set (for tests/demo); otherwise only real devices are returned (possibly none).
 * @return BOOTLE_OK on success, negative error code on failure.
 */
bootle_error_t disk_discover_partitions(disk_discovery_result_t *result, bool include_mock);

/**
 * @brief Safely mount a partition strictly READ-ONLY. Sets BLKROSET on the device first and uses
 *        per-fs no-replay options (ext3/ext4 noload, xfs norecovery, btrfs nologreplay).
 * @param dev_path Path to device (e.g., /dev/nvme0n1p2).
 * @param mount_point Target directory (created 0700 if missing; must be a private dir owned by euid).
 * @param fs_type Optional filesystem type string (or NULL for auto-detect).
 * @return BOOTLE_OK on success, BOOTLE_ERR_PERMISSION_DENIED if not root or unsafe mount dir,
 *         BOOTLE_ERR_IO if the device cannot be set read-only, BOOTLE_ERR_MOUNT_FAILED if no mount succeeded;
 *         then errno holds the kernel error for the filesystem the superblock names, 0 if none was tried.
 */
bootle_error_t disk_mount_ro(const char *dev_path, const char *mount_point, const char *fs_type);

/**
 * @brief Safely unmount a previously mounted target partition.
 * @param mount_point Target directory to unmount.
 * @return BOOTLE_OK on success, BOOTLE_ERR_PERMISSION_DENIED if not root, BOOTLE_ERR_IO on failure.
 */
bootle_error_t disk_unmount(const char *mount_point);

/**
 * @brief Directly probe superblock magic bytes of a block device to identify filesystem.
 * @param dev_path Device node path (e.g., /dev/sda1).
 * @param fs_buf Output buffer to receive filesystem name ("ext4", "vfat", "ntfs", "btrfs", "xfs", "iso9660", "unknown").
 * @param fs_buf_size Size of output buffer.
 * @param label_buf Optional output buffer for volume label (may be NULL).
 * @param label_buf_size Size of label buffer.
 * @return BOOTLE_OK on successful detection, BOOTLE_ERR_* on failure.
 */
bootle_error_t disk_probe_fs_magic(const char *dev_path, char *fs_buf, size_t fs_buf_size, char *label_buf, size_t label_buf_size);

/**
 * @brief Forensically unlock a LUKS1/LUKS2 encrypted target partition strictly READ-ONLY.
 *        Runs `cryptsetup open --readonly --key-file=-` without a shell; passphrase is passed on stdin.
 * @param dev_path Path to encrypted block device (e.g. /dev/nvme0n1p3).
 * @param mapper_name Mapper target name, must match [A-Za-z0-9_-]{1,63}.
 * @param passphrase Decryption passphrase (exact bytes, no trailing newline added).
 * @return BOOTLE_OK on success, BOOTLE_ERR_INVALID_ARG on bad mapper name,
 *         BOOTLE_ERR_PERMISSION_DENIED on bad passphrase or non-root, BOOTLE_ERR_IO on other failure.
 */
bootle_error_t disk_luks_open_ro(const char *dev_path, const char *mapper_name, const char *passphrase);

/**
 * @brief Safely close a decrypted LUKS mapper device (`cryptsetup close`, no shell).
 * @param mapper_name Mapper target name to close, must match [A-Za-z0-9_-]{1,63}.
 * @return BOOTLE_OK on success, BOOTLE_ERR_INVALID_ARG, BOOTLE_ERR_PERMISSION_DENIED if not root, BOOTLE_ERR_IO on failure.
 */
bootle_error_t disk_luks_close(const char *mapper_name);

/**
 * @brief Set a block device read-only at the kernel level (`ioctl(BLKROSET)`), opened O_RDONLY.
 * @return BOOTLE_OK, BOOTLE_ERR_INVALID_ARG for NULL, BOOTLE_ERR_IO if it cannot be opened or is not a block device.
 */
bootle_error_t disk_set_block_ro(const char *dev);

/**
 * @brief Parse whitespace-separated device paths from an LVM report (`vgs -o pv_name`, `lvs -o lv_path`)
 *        into paths, writing at most max. Modifies out in place.
 * @return Number of paths in out (may exceed max), or -1 if any entry is not a /dev path
 *         (e.g. a missing PV's "[unknown]"), is 128 bytes or longer, or contains "/../".
 */
int disk_lvm_parse_paths(char *out, char paths[][128], int max);

/**
 * @brief Activate the LVM volume group on pv_dev (e.g. an unlocked LUKS mapper) with every
 *        logical volume read-only, and list their device paths. Every PV of the group is first
 *        locked with BLKROSET; activation is refused if any cannot be locked. Each LV is locked
 *        with BLKROSET too, and one that cannot be is left out of lv_paths.
 * @return Number of paths written to lv_paths (at most max), or -1 on error.
 */
int disk_lvm_activate_ro(const char *pv_dev, char lv_paths[][128], int max);

#define MDADM_UUID_LEN     35  /* "xxxxxxxx:xxxxxxxx:xxxxxxxx:xxxxxxxx" */
#define MDADM_MAX_MEMBERS  32

/** @brief True for a Linux md device node: /dev/md0, /dev/md127, /dev/md0p1. */
bool disk_is_md_device(const char *dev);

/**
 * @brief Read the array UUID from `mdadm --examine --export` output (the MD_UUID= line).
 * @return BOOTLE_OK, BOOTLE_ERR_CORRUPT_DATA if absent or not 4 groups of 8 lowercase hex digits,
 *         BOOTLE_ERR_INVALID_ARG if size < MDADM_UUID_LEN + 1.
 */
bootle_error_t disk_mdadm_parse_uuid(const char *out, char *uuid, size_t size);

/**
 * @brief Assemble the Linux software RAID array that member_dev belongs to, read-only. Every member
 *        of the array is locked with BLKROSET before mdadm runs (`mdadm --assemble --readonly
 *        --no-degraded`: no superblock writes, no resync); assembly is refused if any cannot be
 *        locked. The resulting /dev/mdN is locked with BLKROSET too.
 * @param md_path Receives the md device path; at least 128 bytes.
 * @return BOOTLE_OK, BOOTLE_ERR_PERMISSION_DENIED (not root), BOOTLE_ERR_NOT_FOUND (no md superblock),
 *         BOOTLE_ERR_IO (a lock or the assembly failed, e.g. a member is missing).
 */
bootle_error_t disk_mdadm_assemble_ro(const char *member_dev, char *md_path, size_t md_path_size);

/**
 * @brief Run argv[0] via fork+execvp (no shell). If stdin_data != NULL, its exact stdin_len bytes are
 *        written to the child's stdin, then closed. Child stdout/stderr go to /dev/null.
 * @param exit_status Optional; receives the child exit code, or -1 if killed by signal / fork failed.
 * @return BOOTLE_OK on exit 0, BOOTLE_ERR_NOT_FOUND if exec failed (exit 127), otherwise BOOTLE_ERR_GENERIC.
 */
bootle_error_t disk_exec_argv(const char *const argv[], const char *stdin_data, size_t stdin_len, int *exit_status);

/**
 * @brief Run argv[0] via fork+execvp (no shell), feeding stdin_data (may be NULL) to its stdin while
 *        concurrently capturing its stdout (poll-driven, no pipe deadlock). Child stderr goes to /dev/null.
 *        The child is sandboxed for suspect input: 60 s CPU, 1 GiB address space, no file writes,
 *        no_new_privs, and uid/gid nobody when run as root.
 * @param out Receives a malloc'd buffer with the child's stdout (caller frees); NULL on error.
 * @param max_out Output cap; exceeding it kills the child (decompression-bomb guard).
 * @return BOOTLE_OK on exit 0, BOOTLE_ERR_NOT_FOUND if exec failed (exit 127), BOOTLE_ERR_CORRUPT_DATA on
 *         non-zero exit, signal death or output above max_out, BOOTLE_ERR_IO/OUT_OF_MEMORY/GENERIC otherwise.
 */
bootle_error_t disk_exec_capture(const char *const argv[], const uint8_t *stdin_data, size_t stdin_len,
                                uint8_t **out, size_t *out_len, size_t max_out);

/**
 * @brief Create directory with mode 0700 if missing; if it exists it must be a real directory
 *        (not a symlink) owned by geteuid() without group/other write bits.
 * @return BOOTLE_OK, BOOTLE_ERR_PERMISSION_DENIED if unsafe, BOOTLE_ERR_IO on other failure.
 */
bootle_error_t disk_ensure_private_dir(const char *path);

/**
 * @brief disk_ensure_private_dir(), then mode 0755: report folders on the Bootle stick stay readable
 *        by any user of a host it is plugged into; a passphrase, not the mode, guards an encrypted one.
 */
bootle_error_t disk_ensure_report_dir(const char *path);

/**
 * @brief Resolves rel inside the mounted target root as the target's own kernel would: ".." and absolute
 *        symlinks stay in root instead of reaching the live system. Writes the real path to out.
 * @param type S_IFREG or S_IFDIR the result must be (a FIFO or device is refused), or 0 for any.
 * @return BOOTLE_OK; BOOTLE_ERR_NOT_FOUND when absent; BOOTLE_ERR_CORRUPT_DATA for the wrong type; out is "" on error.
 */
bootle_error_t disk_resolve_in_root(const char *root, const char *rel, unsigned int type, char *out, size_t n);

/**
 * @brief Helper to format bytes into human-readable string (KB, MB, GB, TB).
 */
const char *disk_format_size(uint64_t bytes, char *buf, size_t buf_size);

/** Wall-clock limit in seconds for one disk_exec_capture child (300); tests shorten it. */
extern unsigned disk_capture_limit_s;

#define DISK_MAX_ESP 8

/**
 * @brief Pure parser: find EFI System Partitions in a GPT (validated incl. CRC32s) or classic MBR.
 * @param buf Disk bytes from LBA 0. @param sector_size Logical sector size.
 *        *n counts every ESP and may exceed max; part_numbers holds the first max.
 * @return BOOTLE_OK (*n may be 0 if no table), BOOTLE_ERR_CORRUPT_DATA on bad GPT / protective MBR without GPT.
 */
bootle_error_t disk_parse_esp_partitions(const uint8_t *buf, size_t len, uint32_t sector_size,
                                        uint32_t *part_numbers, int max, int *n);

/** @brief Read disk_path read-only (block device or image) and return ESP partition numbers. */
bootle_error_t disk_find_esp_partitions(const char *disk_path, uint32_t *part_numbers, int max, int *n);

/** @brief "/dev/nvme0n1p2" (or a dm-crypt mapping on it) -> "/dev/nvme0n1" via sysfs. BOOTLE_ERR_NOT_FOUND if a whole disk,
 *  BOOTLE_ERR_GENERIC if it spans several devices (RAID, LVM over two disks): it has no single disk. */
bootle_error_t disk_partition_parent(const char *part_dev, char *parent, size_t parent_size);

/** @brief "/dev/nvme0n1" + 1 -> "/dev/nvme0n1p1" via sysfs. BOOTLE_ERR_NOT_FOUND if absent. */
bootle_error_t disk_partition_by_number(const char *disk_dev, uint32_t number, char *out, size_t out_size);

/**
 * @brief Check if the current process has effective root / CAP_SYS_ADMIN privileges.
 */
bool disk_is_running_as_root(void);

#ifdef __cplusplus
}
#endif

#endif /* BOOTLE_DISK_MOUNT_H */
