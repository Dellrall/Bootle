/**
 * @file persistence_mgr.h
 * @brief Report storage on the boot USB: the BOOTLE_DATA partition, LUKS2-encrypted or plain ext4.
 */
#ifndef BOOTLE_PERSISTENCE_MGR_H
#define BOOTLE_PERSISTENCE_MGR_H

#include "bootle.h"

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>

#ifdef __cplusplus
extern "C" {
#endif

#define DEFAULT_PERSISTENCE_MOUNT "/persistence"
#define PERSISTENCE_MAPPER_NAME   "bootle_persistence"
#define PERSISTENCE_PART_LABEL    "BOOTLE_DATA"
#define PERSISTENCE_RAM_CASES_DIR "/tmp/bootle-cases" /* reported to bootle-gui while storage is locked */

typedef enum {
    PERSISTENCE_STATE_ABSENT = 0,    /**< No persistence partition detected */
    PERSISTENCE_STATE_LOCKED,        /**< Partition detected, not mounted */
    PERSISTENCE_STATE_UNLOCKED       /**< Partition mounted at DEFAULT_PERSISTENCE_MOUNT */
} persistence_state_t;

typedef struct {
    persistence_state_t state;
    bool encrypted;                  /**< LUKS header found (or device unreadable): needs a passphrase */
    char dev_path[128];
    char mount_path[256];
    char cases_dir[256];
    char rules_dir[256];
    char logs_dir[256];
    uint64_t total_bytes;
    uint64_t free_bytes;
} persistence_mgr_t;

/**
 * @brief Find the BOOTLE_DATA partition on the disk live-boot booted from.
 *
 * Only the disk holding the live medium (mounted at /run/live/medium) is searched, so a
 * suspect disk carrying a partition with the same name is never picked.
 * @param mountinfo_path Normally "/proc/self/mountinfo".
 * @param sysfs_root Normally "/sys".
 * @param out_dev Receives e.g. "/dev/sdb2".
 * @return BOOTLE_OK; BOOTLE_ERR_NOT_FOUND when not booted from a live medium or no such partition;
 *         BOOTLE_ERR_IO if mountinfo is unreadable.
 */
/**
 * @brief Find the sysfs directory of the disk Bootle booted from (the one mounted at /run/live/medium).
 * With toram that mount is a RAM copy: the disk with this build's ISO UUID on the pinned USB hardware is taken instead.
 * @param disk Receives the resolved sysfs path; len must be at least PATH_MAX.
 * @return BOOTLE_OK, or BOOTLE_ERR_NOT_FOUND when not booted from a live medium.
 */
bootle_error_t persistence_find_boot_disk(const char *mountinfo_path, const char *sysfs_root, char *disk, size_t len);

bootle_error_t persistence_find_data_partition(const char *mountinfo_path, const char *sysfs_root,
                                              char *out_dev, size_t out_len);

/**
 * @brief Initialize the manager: use preferred_dev or find the partition, then detect LUKS.
 * @param mgr Output manager structure; state ABSENT when no partition was found.
 * @param preferred_dev Optional device path under /dev/ (or NULL for auto-detection).
 * @return BOOTLE_OK on success, BOOTLE_ERR_INVALID_ARG if preferred_dev is not under /dev/.
 */
bootle_error_t persistence_init(persistence_mgr_t *mgr, const char *preferred_dev);

/**
 * @brief Mount the report partition, opening its LUKS container first when encrypted.
 * @param mgr Manager structure.
 * @param passphrase Decryption passphrase (ignored when not encrypted). NOT wiped by this module;
 *                   the caller owns the buffer and must clear it (e.g. explicit_bzero) after the call.
 * @return BOOTLE_OK on success; BOOTLE_ERR_NOT_FOUND when ABSENT; BOOTLE_ERR_PERMISSION_DENIED when
 *         not root or the passphrase is wrong; BOOTLE_ERR_IO / BOOTLE_ERR_MOUNT_FAILED otherwise.
 */
bootle_error_t persistence_unlock(persistence_mgr_t *mgr, const char *passphrase);

/**
 * @brief Unmount the report partition and close its LUKS container.
 * @param mgr Manager structure.
 * @return BOOTLE_OK on success or when not unlocked; BOOTLE_ERR_PERMISSION_DENIED when not root;
 *         BOOTLE_ERR_IO if unmount/close fails (state stays UNLOCKED).
 */
bootle_error_t persistence_lock(persistence_mgr_t *mgr);

/**
 * @brief True when DEFAULT_PERSISTENCE_MOUNT is mounted from dev_path or the bootle_persistence LUKS mapper,
 *        e.g. by an earlier `bootle --storage-unlock` in another process.
 * @param mountinfo_path Normally "/proc/self/mountinfo".
 */
bool persistence_mounted(const char *mountinfo_path, const char *dev_path);

/**
 * @brief Find mount point want in mountinfo: its major:minor into devnum and its mount source into src
 *        (src may be NULL). Returns BOOTLE_OK, BOOTLE_ERR_NOT_FOUND, or BOOTLE_ERR_IO when mountinfo is unreadable.
 */
bootle_error_t persistence_mountinfo_find(const char *mountinfo_path, const char *want, char devnum[32], char src[256]);

/**
 * @brief Write the storage state as one JSON object and a newline, for --storage-status and bootle-gui:
 *        {"state":"unlocked"|"locked"|"unavailable","dev","encrypted","mount_point","cases_dir","can_create"}.
 * @param can_create The caller's check that bootle-storage can make a BOOTLE_DATA partition here.
 */
void persistence_write_status_json(FILE *fp, const persistence_mgr_t *mgr, bool can_create);

/**
 * @brief Check if persistence is currently unlocked and ready for writes.
 */
bool persistence_is_unlocked(const persistence_mgr_t *mgr);

#ifdef __cplusplus
}
#endif

#endif /* BOOTLE_PERSISTENCE_MGR_H */
