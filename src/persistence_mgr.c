/**
 * @file persistence_mgr.c
 * @brief Implementation of Tails-style LUKS2 encrypted persistence subsystem.
 */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE
#endif

#include "persistence_mgr.h"
#include "disk_mount.h"
#include "logger.h"
#include "crypto_utils.h"
#include "usb_monitor.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <unistd.h>

/* live-boot mounts the medium it booted from here (live-media=removable keeps it off internal disks). */
#define LIVE_MEDIUM_MOUNT "/run/live/medium"

bool persistence_is_unlocked(const persistence_mgr_t *mgr) {
    return (mgr && mgr->state == PERSISTENCE_STATE_UNLOCKED);
}

/* Copies the value of "KEY=value" from a sysfs uevent file. */
static bool uevent_value(const char *path, const char *key, char *out, size_t out_len) {
    FILE *f = fopen(path, "re");
    if (!f) return false;
    char line[256];
    size_t klen = strlen(key);
    bool found = false;
    while (!found && fgets(line, sizeof(line), f)) {
        if (strncmp(line, key, klen) == 0 && line[klen] == '=') {
            line[strcspn(line, "\n")] = '\0';
            snprintf(out, out_len, "%s", line + klen + 1);
            found = true;
        }
    }
    fclose(f);
    return found;
}

bootle_error_t persistence_mountinfo_find(const char *mountinfo_path, const char *want, char devnum[32], char src[256]) {
    FILE *f = fopen(mountinfo_path, "re");
    if (!f) return BOOTLE_ERR_IO;
    char line[1024], mnt[512];
    unsigned maj, min;
    bootle_error_t ret = BOOTLE_ERR_NOT_FOUND;
    while (ret != BOOTLE_OK && fgets(line, sizeof(line), f)) {
        /* mountinfo: id parent major:minor root mountpoint options [optional...] - fstype source superopts */
        if (sscanf(line, "%*u %*u %u:%u %*s %511s", &maj, &min, mnt) != 3 || strcmp(mnt, want) != 0) continue;
        snprintf(devnum, 32, "%u:%u", maj, min);
        const char *sep = strstr(line, " - ");
        if (src && (!sep || sscanf(sep, " - %*s %255s", src) != 1)) src[0] = '\0';
        ret = BOOTLE_OK;
    }
    fclose(f);
    return ret;
}

bool persistence_mounted(const char *mountinfo_path, const char *dev_path) {
    char devnum[32], src[256];
    if (!mountinfo_path || !dev_path || !dev_path[0] ||
        persistence_mountinfo_find(mountinfo_path, DEFAULT_PERSISTENCE_MOUNT, devnum, src) != BOOTLE_OK)
        return false;
    return strcmp(src, dev_path) == 0 || strcmp(src, "/dev/mapper/" PERSISTENCE_MAPPER_NAME) == 0;
}

/* True when udev's record of block device <maj:min> has this filesystem UUID. */
static bool udev_uuid_is(const char *sysfs_root, const char *sysdir, const char *uuid) {
    char path[PATH_MAX], num[32] = "", got[64];
    snprintf(path, sizeof(path), "%.4000s/dev", sysdir);
    FILE *f = fopen(path, "re");
    if (!f) return false;
    bool ok = fscanf(f, "%31[0-9:]", num) == 1;
    fclose(f);
    snprintf(path, sizeof(path), "%.3800s/../run/udev/data/b%s", sysfs_root, num);
    return ok && uevent_value(path, "E:ID_FS_UUID", got, sizeof(got)) && strcmp(got, uuid) == 0;
}

/* toram: the medium is a RAM copy, so the boot stick is the one disk carrying this build's ISO UUID on the USB hardware
 * bootle-ram-lock pinned (no pin: VM disk, UUID alone). Two such disks cannot be told apart: neither is taken. */
static bootle_error_t find_toram_boot_disk(const char *sysfs_root, char *disk, size_t len) {
    char path[PATH_MAX], uuid[64] = "", text[1024], blocks[PATH_MAX];
    snprintf(path, sizeof(path), "%.4000s/../etc/bootle-live.uuid", sysfs_root);
    FILE *f = fopen(path, "re");
    if (!f) return BOOTLE_ERR_NOT_FOUND;
    if (!fgets(uuid, sizeof(uuid), f)) uuid[0] = '\0';
    fclose(f);
    uuid[strcspn(uuid, "\r\n")] = '\0';
    if (!uuid[0]) return BOOTLE_ERR_NOT_FOUND;

    usb_hw_id_t pin, hw;
    bool pinned = false;
    snprintf(path, sizeof(path), "%.4000s/../run/bootle-boot-usb.id", sysfs_root);
    if ((f = fopen(path, "re")) != NULL) {
        size_t n = fread(text, 1, sizeof(text), f);
        fclose(f);
        pinned = usb_monitor_parse_hw_id(text, n, &pin);
    }

    snprintf(blocks, sizeof(blocks), "%.4000s/block", sysfs_root);
    DIR *d = opendir(blocks);
    if (!d) return BOOTLE_ERR_NOT_FOUND;
    int matches = 0;
    struct dirent *e;
    while ((e = readdir(d)) != NULL) {
        if (e->d_name[0] == '.' || (pinned && !(usb_monitor_read_disk_hw_id(e->d_name, blocks, &hw) &&
                                                usb_monitor_hw_matches(&pin, &hw))))
            continue;
        char real[PATH_MAX], part[PATH_MAX];
        snprintf(path, sizeof(path), "%.3800s/%.255s", blocks, e->d_name);
        DIR *pd = realpath(path, real) ? opendir(real) : NULL;
        if (!pd) continue;
        bool match = udev_uuid_is(sysfs_root, real, uuid);
        struct dirent *pe;
        while (!match && (pe = readdir(pd)) != NULL) {
            if (strncmp(pe->d_name, e->d_name, strlen(e->d_name)) != 0) continue;
            snprintf(part, sizeof(part), "%.3800s/%.255s", real, pe->d_name);
            match = udev_uuid_is(sysfs_root, part, uuid);
        }
        closedir(pd);
        if (match && ++matches == 1) snprintf(disk, len, "%s", real);
    }
    closedir(d);
    if (matches > 1) LOG_WARN("%d plugged-in disks look like this Bootle USB; report storage stays off until one is left", matches);
    return matches == 1 ? BOOTLE_OK : BOOTLE_ERR_NOT_FOUND;
}

bootle_error_t persistence_find_boot_disk(const char *mountinfo_path, const char *sysfs_root, char *disk, size_t len) {
    if (!mountinfo_path || !sysfs_root || !disk || len < PATH_MAX) return BOOTLE_ERR_INVALID_ARG;

    char devnum[32];
    bootle_error_t found = persistence_mountinfo_find(mountinfo_path, LIVE_MEDIUM_MOUNT, devnum, NULL);
    if (found != BOOTLE_OK) return found;

    if (strncmp(devnum, "0:", 2) == 0) return find_toram_boot_disk(sysfs_root, disk, len);  /* tmpfs, not a disk */

    char path[PATH_MAX];
    snprintf(path, sizeof(path), "%s/dev/block/%s", sysfs_root, devnum);
    if (!realpath(path, disk)) return BOOTLE_ERR_NOT_FOUND;
    /* The medium is normally partition 1: its disk is the parent sysfs directory. */
    snprintf(path, sizeof(path), "%.4000s/partition", disk);
    if (access(path, F_OK) == 0) *strrchr(disk, '/') = '\0';
    return BOOTLE_OK;
}

bootle_error_t persistence_find_data_partition(const char *mountinfo_path, const char *sysfs_root,
                                              char *out_dev, size_t out_len) {
    if (!out_dev || out_len == 0) return BOOTLE_ERR_INVALID_ARG;
    char path[PATH_MAX], disk[PATH_MAX];
    bootle_error_t found = persistence_find_boot_disk(mountinfo_path, sysfs_root, disk, sizeof(disk));
    if (found != BOOTLE_OK) return found;

    DIR *d = opendir(disk);
    if (!d) return BOOTLE_ERR_NOT_FOUND;
    bootle_error_t ret = BOOTLE_ERR_NOT_FOUND;
    struct dirent *e;
    while (ret != BOOTLE_OK && (e = readdir(d)) != NULL) {
        if (e->d_name[0] == '.') continue;
        char name[64] = "", devname[64];
        snprintf(path, sizeof(path), "%.3800s/%.255s/uevent", disk, e->d_name);
        char maj[16], min[16];
        if (!uevent_value(path, "PARTNAME", name, sizeof(name)) &&
            uevent_value(path, "MAJOR", maj, sizeof(maj)) && uevent_value(path, "MINOR", min, sizeof(min))) {
            /* A partition added with partx (bootle-storage create) has no PARTNAME until reboot; udev's blkid
             * probe records the GPT name. <sysfs_root>/../run is /run on a live system and the fixture root in tests. */
            char db[PATH_MAX];
            snprintf(db, sizeof(db), "%.3800s/../run/udev/data/b%.15s:%.15s", sysfs_root, maj, min);
            if (!uevent_value(db, "E:ID_PART_ENTRY_NAME", name, sizeof(name))) continue;
        }
        if (strcmp(name, PERSISTENCE_PART_LABEL) != 0 && strcmp(name, "BOOTO_DATA") != 0) continue;
        if (!uevent_value(path, "DEVNAME", devname, sizeof(devname)) || !devname[0] || strchr(devname, '/')) continue;
        snprintf(out_dev, out_len, "/dev/%s", devname);
        ret = BOOTLE_OK;
    }
    closedir(d);
    return ret;
}

/* Unreadable counts as encrypted: an unidentified device is never mounted as plain ext4 by default. */
static bool has_luks_header(const char *dev) {
    unsigned char magic[6] = {0};
    int fd = open(dev, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return true;
    ssize_t n = read(fd, magic, sizeof(magic));
    close(fd);
    return n != (ssize_t)sizeof(magic) || memcmp(magic, "LUKS\xba\xbe", sizeof(magic)) == 0;
}

static void fill_usage(persistence_mgr_t *mgr) {
    struct statvfs vfs;
    if (statvfs(DEFAULT_PERSISTENCE_MOUNT, &vfs) == 0) {
        mgr->total_bytes = (uint64_t)vfs.f_blocks * (uint64_t)vfs.f_frsize;
        mgr->free_bytes = (uint64_t)vfs.f_bavail * (uint64_t)vfs.f_frsize;
    }
}

bootle_error_t persistence_init(persistence_mgr_t *mgr, const char *preferred_dev) {
    if (!mgr) return BOOTLE_ERR_INVALID_ARG;
    memset(mgr, 0, sizeof(*mgr));

    snprintf(mgr->mount_path, sizeof(mgr->mount_path), "%s", DEFAULT_PERSISTENCE_MOUNT);
    snprintf(mgr->cases_dir, sizeof(mgr->cases_dir), "%s/cases", DEFAULT_PERSISTENCE_MOUNT);
    snprintf(mgr->rules_dir, sizeof(mgr->rules_dir), "%s/rules", DEFAULT_PERSISTENCE_MOUNT);
    snprintf(mgr->logs_dir, sizeof(mgr->logs_dir), "%s/logs", DEFAULT_PERSISTENCE_MOUNT);

    if (preferred_dev && strlen(preferred_dev) > 0) {
        if (strncmp(preferred_dev, "/dev/", 5) != 0) {
            LOG_ERROR("Rejecting persistence device path outside /dev/: %.127s", preferred_dev);
            return BOOTLE_ERR_INVALID_ARG;
        }
        snprintf(mgr->dev_path, sizeof(mgr->dev_path), "%.127s", preferred_dev);
    } else if (persistence_find_data_partition("/proc/self/mountinfo", "/sys", mgr->dev_path,
                                               sizeof(mgr->dev_path)) != BOOTLE_OK) {
        LOG_INFO("No %s partition on the boot medium; reports stay in RAM", PERSISTENCE_PART_LABEL);
        return BOOTLE_OK;
    }

    mgr->state = PERSISTENCE_STATE_LOCKED;
    mgr->encrypted = has_luks_header(mgr->dev_path);
    LOG_INFO("Report storage found on %s (%s)", mgr->dev_path, mgr->encrypted ? "encrypted" : "no passphrase");
    /* Unlocked earlier by another process (bootle --storage-unlock, a previous TUI run): report it as such. */
    if (persistence_mounted("/proc/self/mountinfo", mgr->dev_path)) {
        mgr->state = PERSISTENCE_STATE_UNLOCKED;
        fill_usage(mgr);
    }
    return BOOTLE_OK;
}

static bool close_mapper(void) {
    const char *const argv[] = {"cryptsetup", "close", PERSISTENCE_MAPPER_NAME, NULL};
    if (disk_exec_argv(argv, NULL, 0, NULL) == BOOTLE_OK) return true;
    LOG_ERROR("Failed to close LUKS mapper '%s'", PERSISTENCE_MAPPER_NAME);
    return false;
}

bootle_error_t persistence_unlock(persistence_mgr_t *mgr, const char *passphrase) {
    if (!mgr) return BOOTLE_ERR_INVALID_ARG;
    if (mgr->state == PERSISTENCE_STATE_ABSENT) return BOOTLE_ERR_NOT_FOUND;

    LOG_INFO("Attempting to unlock persistence volume on %s...", mgr->dev_path);

    if (!disk_is_running_as_root()) {
        LOG_ERROR("Root privileges required to unlock persistence volume");
        return BOOTLE_ERR_PERMISSION_DENIED;
    }

    bootle_error_t err = disk_ensure_private_dir(DEFAULT_PERSISTENCE_MOUNT);
    if (err != BOOTLE_OK) {
        LOG_ERROR("Unsafe or unusable persistence mount point %s", DEFAULT_PERSISTENCE_MOUNT);
        return err;
    }

    const char *source = mgr->dev_path;
    if (mgr->encrypted) {
        const char *pass = passphrase ? passphrase : "";
        const char *const open_argv[] = {"cryptsetup", "open", "--type", "luks", "--key-file=-",
                                         mgr->dev_path, PERSISTENCE_MAPPER_NAME, NULL};
        int status = 0;
        err = disk_exec_argv(open_argv, pass, strlen(pass), &status);
        if (err != BOOTLE_OK) {
            if (status == 2) {
                LOG_ERROR("Failed to open LUKS container '%s': invalid passphrase", mgr->dev_path);
                return BOOTLE_ERR_PERMISSION_DENIED;
            }
            LOG_ERROR("Failed to open LUKS container '%s' (exit %d)", mgr->dev_path, status);
            return BOOTLE_ERR_IO;
        }
        source = "/dev/mapper/" PERSISTENCE_MAPPER_NAME;
    }

    if (mount(source, DEFAULT_PERSISTENCE_MOUNT, "ext4", MS_NODEV | MS_NOSUID | MS_NOEXEC, NULL) != 0) {
        LOG_ERROR("Failed to mount persistence volume %s: %s", source, strerror(errno));
        if (mgr->encrypted) close_mapper();
        return BOOTLE_ERR_MOUNT_FAILED;
    }

    if (disk_ensure_report_dir(mgr->cases_dir) != BOOTLE_OK ||
        disk_ensure_report_dir(mgr->rules_dir) != BOOTLE_OK ||
        disk_ensure_report_dir(mgr->logs_dir) != BOOTLE_OK) {
        LOG_WARN("Persistence subdirectories missing or unsafe under %s", DEFAULT_PERSISTENCE_MOUNT);
    }

    fill_usage(mgr);
    mgr->state = PERSISTENCE_STATE_UNLOCKED;
    LOG_INFO("Persistence volume mounted at %s", DEFAULT_PERSISTENCE_MOUNT);
    return BOOTLE_OK;
}

bootle_error_t persistence_lock(persistence_mgr_t *mgr) {
    if (!mgr) return BOOTLE_ERR_INVALID_ARG;
    if (mgr->state != PERSISTENCE_STATE_UNLOCKED) {
        /* A mapper left open without its mount (an unlock killed midway) still exposes the decrypted volume. */
        if (access("/dev/mapper/" PERSISTENCE_MAPPER_NAME, F_OK) == 0) close_mapper();
        return BOOTLE_OK;
    }

    LOG_INFO("Locking persistence volume...");

    if (!disk_is_running_as_root()) {
        LOG_ERROR("Root privileges required to lock persistence volume");
        return BOOTLE_ERR_PERMISSION_DENIED;
    }

    sync();

    if (umount2(DEFAULT_PERSISTENCE_MOUNT, 0) != 0 && errno != EINVAL) {
        LOG_ERROR("Failed to unmount %s: %s", DEFAULT_PERSISTENCE_MOUNT, strerror(errno));
        return BOOTLE_ERR_IO;
    }

    if (mgr->encrypted && !close_mapper()) return BOOTLE_ERR_IO;

    mgr->state = PERSISTENCE_STATE_LOCKED;
    LOG_INFO("Persistence volume cleanly detached and locked (Amnesic Mode restored)");
    return BOOTLE_OK;
}

void persistence_write_status_json(FILE *fp, const persistence_mgr_t *mgr, bool can_create) {
    bool open = persistence_is_unlocked(mgr);
    const char *state = open ? "unlocked" : mgr->state == PERSISTENCE_STATE_LOCKED ? "locked" : "unavailable";
    fprintf(fp, "{\"state\":\"%s\",\"dev\":", state);
    json_write_string(fp, mgr->dev_path);
    fprintf(fp, ",\"encrypted\":%s,\"mount_point\":", mgr->state != PERSISTENCE_STATE_ABSENT && mgr->encrypted ? "true" : "false");
    json_write_string(fp, open ? mgr->mount_path : "");
    fputs(",\"cases_dir\":", fp);
    json_write_string(fp, open ? mgr->cases_dir : PERSISTENCE_RAM_CASES_DIR);
    fprintf(fp, ",\"can_create\":%s}\n", can_create ? "true" : "false");
}
