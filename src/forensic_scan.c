/**
 * @file forensic_scan.c
 * @brief Runs every detection engine against one target; CLEAN only when every engine really ran OK.
 */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE
#endif

#include "forensic_scan.h"
#include "disk_mount.h"
#include "finding_slot.h"
#include "logger.h"
#include "quarantine.h"
#include "inspect.h"
#include "baseline.h"
#include "crypto_utils.h"
#include "scan_io.h"

#include <ctype.h>
#include <dirent.h>
#include <inttypes.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

/* Written by assets/harden/bootle-ram-lock when the live system does not match the hash its ISO was built with. */
#define LIVE_TAMPERED_FILE "/run/bootle-squashfs.tampered"
#define SCAN_MOUNT_POINT "/tmp/bootle_scan_target"
#define ESP_MOUNT_POINT "/tmp/bootle_esp_target"
#define BOOT_MOUNT_POINT "/tmp/bootle_boot_target"
#define MAX_INITRAMFS_IMAGES 8
#define INITRD_SCAN_NAMES 64
#define MAX_BOOT_SUBDIRS 1024
#define MULTI_DISK_NOTE "target spans several disks; scan each disk too"
#define MBR_EXPORT_BYTES (1024 * 1024)  /* MBR plus the post-MBR gap where bootkits hide their stage 2 */

static baseline_t *g_baseline;   /* NULL: no boot chain hash list wanted */

void forensic_scan_set_baseline(baseline_t *b) {
    g_baseline = b;
}

static const char *g_bodyfile;   /* NULL: no timeline wanted */

void forensic_scan_set_bodyfile(const char *path) {
    g_bodyfile = path;
}

static const char *g_hashlist;   /* NULL: no executable hash list wanted */

void forensic_scan_set_hashlist(const char *path) {
    g_hashlist = path;
}

typedef struct { baseline_t *b; size_t root_len; } core_ctx_t;

static void add_core(const char *path, void *user) {
    const core_ctx_t *c = user;
    char label[BASELINE_LABEL_MAX];
    snprintf(label, sizeof(label), "root%s", path + c->root_len);
    baseline_add_file(c->b, label, path);
}

static const char *err_name(bootle_error_t e) {
    switch (e) {
        case BOOTLE_OK:                    return "ok";
        case BOOTLE_ERR_INVALID_ARG:       return "invalid argument";
        case BOOTLE_ERR_OUT_OF_MEMORY:     return "out of memory";
        case BOOTLE_ERR_IO:                return "I/O error";
        case BOOTLE_ERR_MOUNT_FAILED:      return "mount failed";
        case BOOTLE_ERR_PERMISSION_DENIED: return "permission denied";
        case BOOTLE_ERR_NOT_FOUND:         return "not found";
        case BOOTLE_ERR_CORRUPT_DATA:      return "corrupt data";
        case BOOTLE_ERR_LUKS_LOCKED:       return "LUKS locked";
        case BOOTLE_ERR_CANCELLED:         return "cancelled";
        default:                          return "generic error";
    }
}

const char *forensic_scan_module_name(scan_module_id_t id) {
    static const char *names[SCAN_MOD_COUNT] = {"MBR/VBR", "UEFI ESP", "Kernel LKM", "Initramfs", "Preload/users", "Packages",
                                                     "Windows boot"};
    return ((unsigned)id < SCAN_MOD_COUNT) ? names[id] : "unknown";
}

const char *forensic_scan_status_str(scan_status_t s) {
    switch (s) {
        case SCAN_STATUS_OK:      return "OK";
        case SCAN_STATUS_ERROR:   return "ERROR";
        case SCAN_STATUS_SKIPPED: return "SKIPPED";
        case SCAN_STATUS_NA:      return "N/A";
        default:                  return "NOT_RUN";
    }
}

const char *forensic_scan_verdict_str(scan_verdict_t v) {
    switch (v) {
        case SCAN_VERDICT_CLEAN:   return "CLEAN";
        case SCAN_VERDICT_THREATS: return "THREATS";
        case SCAN_VERDICT_SUSPICIOUS: return "SUSPICIOUS";
        default:                   return "INCOMPLETE";
    }
}

int forensic_scan_module_threats(const forensic_scan_report_t *r, scan_module_id_t id) {
    switch (id) {
        case SCAN_MOD_MBR:       return r->mbr.threats_detected;
        case SCAN_MOD_UEFI:      return r->uefi.bootkits_detected;
        case SCAN_MOD_KERNEL:    return r->kernel.threats_detected;
        case SCAN_MOD_INITRAMFS: return r->initramfs.threats_detected;
        case SCAN_MOD_PRELOAD:   return r->preload.threats_detected;
        case SCAN_MOD_PKG:       return r->pkg.threats_detected;
        case SCAN_MOD_WINBOOT:   return r->winboot.threats_detected;
        default:                 return 0;
    }
}

/* Findings an engine kept: it counts past its array when it runs out of room. */
static int kept(int detected, int max) {
    return detected < 0 ? 0 : detected < max ? detected : max;
}

int forensic_scan_finding_count(const forensic_scan_report_t *r) {
    if (!r) return 0;
    return kept(r->mbr.threats_detected, MAX_MBR_THREATS) + kept(r->uefi.bootkits_detected, MAX_UEFI_THREATS) +
           kept(r->kernel.threats_detected, MAX_KERNEL_THREATS) + kept(r->initramfs.threats_detected, MAX_INITRAMFS_THREATS) +
           kept(r->preload.threats_detected, MAX_PRELOAD_THREATS) + kept(r->pkg.threats_detected, MAX_PKG_THREATS) +
           kept(r->winboot.threats_detected, MAX_WINBOOT_THREATS);
}

static void fill_finding(scan_finding_t *f, scan_module_id_t engine, bootle_severity_t sev, const char *name,
                         const char *hash, const char *detail) {
    f->engine = engine;
    f->severity = sev;
    snprintf(f->name, sizeof(f->name), "%s", name);
    snprintf(f->hash, sizeof(f->hash), "%s", hash);
    snprintf(f->detail, sizeof(f->detail), "%s", detail);
}

bool forensic_scan_finding(const forensic_scan_report_t *r, int i, scan_finding_t *f) {
    if (!r || !f || i < 0) return false;
    memset(f, 0, sizeof(*f));
    f->severity = SEVERITY_CRITICAL;
    int n = kept(r->mbr.threats_detected, MAX_MBR_THREATS);
    if (i < n) {
        const mbr_threat_finding_t *s = &r->mbr.findings[i];
        fill_finding(f, SCAN_MOD_MBR, s->severity, s->threat_name, s->sha256, s->description);
        snprintf(f->where, sizeof(f->where), "%.255s (LBA %llu)", s->target_device, (unsigned long long)s->sector_lba);
        snprintf(f->rule, sizeof(f->rule), "%s", s->rule_id);
        return true;
    }
    i -= n;
    n = kept(r->uefi.bootkits_detected, MAX_UEFI_THREATS);
    if (i < n) {
        const uefi_threat_finding_t *s = &r->uefi.findings[i];
        fill_finding(f, SCAN_MOD_UEFI, s->severity, s->threat_name, s->sha256, s->description);
        snprintf(f->where, sizeof(f->where), "%s", s->file_path);
        snprintf(f->rule, sizeof(f->rule), "%s", s->rule_id);
        return true;
    }
    i -= n;
    n = kept(r->kernel.threats_detected, MAX_KERNEL_THREATS);
    if (i < n) {
        const kernel_threat_finding_t *s = &r->kernel.findings[i];
        fill_finding(f, SCAN_MOD_KERNEL, s->severity, s->threat_name, s->sha256, s->description);
        snprintf(f->where, sizeof(f->where), "%s", s->file_path);
        snprintf(f->rule, sizeof(f->rule), "%s%s%s", s->detection_rule, s->matched_symbol[0] ? ": " : "", s->matched_symbol);
        return true;
    }
    i -= n;
    n = kept(r->initramfs.threats_detected, MAX_INITRAMFS_THREATS);
    if (i < n) {
        const initramfs_finding_t *s = &r->initramfs.findings[i];
        fill_finding(f, SCAN_MOD_INITRAMFS, s->severity, s->threat_name, "", s->description);
        snprintf(f->where, sizeof(f->where), "%.255s line %u", s->file_path, (unsigned)s->line_number);
        snprintf(f->rule, sizeof(f->rule), "Pattern: %s", s->matched_pattern);
        return true;
    }
    i -= n;
    n = kept(r->preload.threats_detected, MAX_PRELOAD_THREATS);
    if (i < n) {
        const preload_finding_t *s = &r->preload.findings[i];
        fill_finding(f, SCAN_MOD_PRELOAD, s->severity, s->threat_name, s->sha256, s->description);
        snprintf(f->where, sizeof(f->where), "%s", s->file_path);
        snprintf(f->rule, sizeof(f->rule), "%.60s -> %.95s", s->rule_id, s->target_library);
        return true;
    }
    i -= n;
    n = kept(r->pkg.threats_detected, MAX_PKG_THREATS);
    if (i < n) {
        const pkg_finding_t *s = &r->pkg.findings[i];
        fill_finding(f, SCAN_MOD_PKG, s->severity, "Modified package file", "", "");
        snprintf(f->where, sizeof(f->where), "%s", s->file_path);
        snprintf(f->rule, sizeof(f->rule), "%.47s (%.95s)", s->reason, s->package);
        if (s->actual_hash[0])
            snprintf(f->hash, sizeof(f->hash), "%s %s", strlen(s->actual_hash) == 32 ? "MD5" : "SHA-256", s->actual_hash);
        snprintf(f->detail, sizeof(f->detail), "Package manager recorded %s", s->expected_hash);
        return true;
    }
    i -= n;
    n = kept(r->winboot.threats_detected, MAX_WINBOOT_THREATS);
    if (i < n) {
        const winboot_finding_t *s = &r->winboot.findings[i];
        fill_finding(f, SCAN_MOD_WINBOOT, s->severity,
                     !s->rule_id[0]                   ? "Windows boot file"
                     : strstr(s->rule_id, "_RANSOM_") ? "Ransomware sign"
                     : strstr(s->rule_id, "_EVTX_")   ? "Event log tampering"
                                                      : "Windows persistence",
                     s->sha256, s->rule_id[0] ? s->reason : "");
        snprintf(f->where, sizeof(f->where), "%.299s", s->file_path);
        snprintf(f->rule, sizeof(f->rule), "%s", s->rule_id[0] ? s->rule_id : s->reason);
        return true;
    }
    return false;
}

static void set_status(forensic_scan_report_t *r, scan_module_id_t id, scan_status_t s, bootle_error_t e, const char *note) {
    r->status[id] = s;
    r->err[id] = e;
    snprintf(r->note[id], sizeof(r->note[id]), "%.95s", note);
}

static void set_result(forensic_scan_report_t *r, scan_module_id_t id, bootle_error_t e) {
    if (e == BOOTLE_OK) {
        set_status(r, id, SCAN_STATUS_OK, e, "");
    } else {
        set_status(r, id, SCAN_STATUS_ERROR, e, err_name(e));
        LOG_WARN("%s engine failed: %s", forensic_scan_module_name(id), err_name(e));
    }
}

/* Reports progress; returns false (and marks SKIPPED) when the module is disabled. */
static bool begin(forensic_scan_report_t *r, scan_module_id_t id, const bool *enabled,
                  forensic_scan_progress_cb cb, void *user) {
    if (cb) cb((int)id + 1, SCAN_MOD_COUNT, forensic_scan_module_name(id), user);
    if (enabled && !enabled[id]) {
        set_status(r, id, SCAN_STATUS_SKIPPED, BOOTLE_OK, "disabled");
        return false;
    }
    return true;
}

/* The first flagged file is captured for the Inspect view; the export is a no-op when quarantine is off.
 * Failures are logged and the scan goes on. */
/* begin() for a Linux rootfs engine: records why it cannot run (no root, or a Windows install) and returns false. */
static bool begin_linux_rootfs(forensic_scan_report_t *r, scan_module_id_t id, const bool *enabled,
                               forensic_scan_progress_cb cb, void *user, bool have_root, bool windows, const char *note) {
    if (!begin(r, id, enabled, cb, user)) return false;
    if (!have_root) set_status(r, id, SCAN_STATUS_ERROR, r->mount_err, note);
    else if (windows) set_status(r, id, SCAN_STATUS_NA, BOOTLE_OK, "Windows install: Linux engine does not apply");
    return have_root && !windows;
}

static void export_file(forensic_scan_report_t *out, quarantine_t *q, const char *prefix, const char *root,
                        const char *path, uint64_t max) {
    if (!path[0]) return;
    if (!out->inspect.path[0]) {
        bootle_error_t ie = inspect_capture(root, path, max, &out->inspect);
        if (ie != BOOTLE_OK) LOG_WARN("Inspect: could not read %s: %s", path, err_name(ie));
    }
    if (!q) return;
    bootle_error_t e = quarantine_add(q, prefix, root, path, max);
    if (e != BOOTLE_OK) LOG_WARN("Quarantine: could not export %s: %s", path, err_name(e));
}

/* Debian/Ubuntu initrd.img*, Fedora/RHEL/Arch initramfs-*, openSUSE initrd-*, Alpine initramfs-lts, initrd.gz,
 * Arch booster-*.img, kernel-install <machine-id>/<version>/initrd. */
static bool initramfs_name(const char *n) {
    return strncmp(n, "initramfs-", 10) == 0 || strncmp(n, "initrd.img", 10) == 0 || strncmp(n, "initrd-", 7) == 0 ||
           strcmp(n, "initrd.gz") == 0 || strcmp(n, "initrd") == 0 || strncmp(n, "booster-", 8) == 0;
}

static int name_desc(const void *a, const void *b) {
    return strcmp((const char *)b, (const char *)a);
}

typedef struct {
    char path[MAX_INITRAMFS_IMAGES][PATH_MAX];
    int n;      /* paths filled, at most MAX_INITRAMFS_IMAGES */
    int total;  /* distinct images found, unreadable ones included; past n they go unaudited */
    dev_t dev[INITRD_SCAN_NAMES];
    ino_t ino[INITRD_SCAN_NAMES];
    int seen;
} initrd_list_t;

/* Adds the initramfs images in <root><dir> to l, greatest name (newest kernel) first and each file once, so
 * initrd.img -> initrd.img-X is audited once. Each is resolved inside root: an absolute symlink cannot hand
 * the live system's initrd to the audit. */
static void list_initramfs(const char *root, const char *dir, initrd_list_t *l) {
    char dpath[PATH_MAX];
    bootle_error_t e = disk_resolve_in_root(root, dir, S_IFDIR, dpath, sizeof(dpath));
    if (e == BOOTLE_ERR_NOT_FOUND) return;
    DIR *d = e == BOOTLE_OK ? opendir(dpath) : NULL;
    if (!d) {
        LOG_WARN("Cannot list %s%s for initramfs images", root, dir);
        l->total++;  /* counted as not audited: never CLEAN */
        return;
    }
    char names[INITRD_SCAN_NAMES][256];
    size_t k = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (!initramfs_name(de->d_name)) continue;
        if (k == INITRD_SCAN_NAMES) l->total++;  /* past the name table: counted as not audited */
        else snprintf(names[k++], sizeof(names[0]), "%.255s", de->d_name);
    }
    closedir(d);
    qsort(names, k, sizeof(names[0]), name_desc);
    for (size_t i = 0; i < k; i++) {
        char rel[1024], p[PATH_MAX];
        struct stat st;
        if (snprintf(rel, sizeof(rel), "%s/%s", strcmp(dir, "/") == 0 ? "" : dir, names[i]) >= (int)sizeof(rel)) {
            l->total++;
            continue;
        }
        e = disk_resolve_in_root(root, rel, S_IFREG, p, sizeof(p));
        /* A dangling link (Debian's initrd.img.old) or a folder named initrd cannot boot. */
        if (e == BOOTLE_ERR_NOT_FOUND || e == BOOTLE_ERR_CORRUPT_DATA) continue;
        if (e != BOOTLE_OK || stat(p, &st) != 0) {
            LOG_WARN("Initramfs %s%s cannot be read", root, rel);
            l->total++;
            continue;
        }
        bool dup = false;
        for (int j = 0; j < l->seen && !dup; j++) dup = l->dev[j] == st.st_dev && l->ino[j] == st.st_ino;
        if (dup) continue;
        if (l->seen < INITRD_SCAN_NAMES) {
            l->dev[l->seen] = st.st_dev;
            l->ino[l->seen++] = st.st_ino;
        }
        if (l->n < MAX_INITRAMFS_IMAGES) snprintf(l->path[l->n++], sizeof(l->path[0]), "%s", p);
        l->total++;
    }
}

/* The images in <root><dir>, and those kernel-install puts in <dir>/<machine-id>/<version>/. */
static void list_boot_dir(const char *root, const char *dir, initrd_list_t *l) {
    list_initramfs(root, dir, l);
    char top[PATH_MAX];
    if (disk_resolve_in_root(root, dir, S_IFDIR, top, sizeof(top)) != BOOTLE_OK) return;
    DIR *d = opendir(top);
    if (!d) return;
    const char *base = strcmp(dir, "/") == 0 ? "" : dir;
    int budget = MAX_BOOT_SUBDIRS;
    struct dirent *de, *se;
    while ((de = readdir(d)) != NULL && budget > 0) {
        char sub[PATH_MAX], rel[1024];
        struct stat st;
        if (de->d_name[0] == '.' || snprintf(sub, sizeof(sub), "%s/%s", top, de->d_name) >= (int)sizeof(sub) ||
            lstat(sub, &st) != 0 || !S_ISDIR(st.st_mode))
            continue;
        DIR *s = opendir(sub);
        if (!s) {
            l->total++;  /* counted as not audited */
            continue;
        }
        while ((se = readdir(s)) != NULL && budget > 0) {
            if (se->d_name[0] == '.' || fstatat(dirfd(s), se->d_name, &st, AT_SYMLINK_NOFOLLOW) != 0 || !S_ISDIR(st.st_mode))
                continue;
            budget--;
            if (snprintf(rel, sizeof(rel), "%s/%s/%s", base, de->d_name, se->d_name) < (int)sizeof(rel)) list_initramfs(root, rel, l);
            else l->total++;
        }
        closedir(s);
    }
    closedir(d);
    if (budget == 0) l->total++;  /* folders left unread: counted as not audited */
}

/* Audits each listed image into out->initramfs, on top of earlier lists; a finding's path is prefixed with its
 * image's name. Returns the first error; the caller sets the engine's status. */
static bootle_error_t audit_initramfs_list(forensic_scan_report_t *out, quarantine_t *q, const char *root,
                                           const initrd_list_t *l) {
    initramfs_scan_result_t *t = malloc(sizeof(*t));
    if (!t) return BOOTLE_ERR_OUT_OF_MEMORY;
    initramfs_scan_result_t *r = &out->initramfs;
    bootle_error_t first = BOOTLE_OK;
    for (int i = 0; i < l->n; i++) {
        bootle_error_t e = initramfs_audit_file(l->path[i], t);
        if (e != BOOTLE_OK) {
            LOG_WARN("Initramfs %s not audited: %s", l->path[i], err_name(e));
            if (first == BOOTLE_OK) first = e;
        }
        const char *base = strrchr(l->path[i], '/');
        base = base ? base + 1 : l->path[i];
        if (e == BOOTLE_OK) r->images_audited++;
        r->segments_parsed += t->segments_parsed;
        r->files_extracted += t->files_extracted;
        r->scripts_audited += t->scripts_audited;
        snprintf(r->compression, sizeof(r->compression), "%s", t->compression);
        for (int j = 0; j < kept(t->threats_detected, MAX_INITRAMFS_THREATS); j++) {
            int slot = FINDING_SLOT(r, t->findings[j].severity);
            if (slot < 0) continue;
            initramfs_finding_t *f = &r->findings[slot];
            *f = t->findings[j];
            snprintf(f->file_path, sizeof(f->file_path), "%.80s:%.170s", base, t->findings[j].file_path);
        }
        // Past t's full table there are no rows to merge; r's table is full by now, so they are only counted.
        if (t->threats_detected > MAX_INITRAMFS_THREATS) r->threats_detected += t->threats_detected - MAX_INITRAMFS_THREATS;
        if (t->threats_detected > 0) export_file(out, q, "initramfs", root, l->path[i], QUARANTINE_MAX_ITEM);
    }
    free(t);
    r->images_skipped += l->total - l->n;
    return first;
}

/* Separate boot partitions (Fedora, RHEL, LUKS root, an ESP used as /boot): each FAT/ext/xfs/btrfs partition on
 * target_dev's disk, other than the target and not itself a root (no /etc), holding initramfs images; mounted
 * read-only, unmounted after. Always read: images in the root's own /boot may be a decoy the machine never boots.
 * where gets the last device with images; on error note says why. */
static bootle_error_t run_boot_partitions(forensic_scan_report_t *out, const char *target_dev, quarantine_t *q,
                                          initrd_list_t *l, char where[64], char note[96]) {
    char disk[128];
    bootle_error_t e = disk_partition_parent(target_dev, disk, sizeof(disk));
    if (e == BOOTLE_ERR_NOT_FOUND) snprintf(disk, sizeof(disk), "%.127s", target_dev);  /* already a whole disk */
    else if (e != BOOTLE_OK) {
        snprintf(note, 96, "boot partitions not read: %s", e == BOOTLE_ERR_GENERIC ? MULTI_DISK_NOTE : err_name(e));
        return e;
    }
    bootle_error_t first = BOOTLE_OK;
    for (uint32_t num = 1; num <= 128; num++) {
        char dev[128], fs[32], etc[PATH_MAX];
        if (disk_partition_by_number(disk, num, dev, sizeof(dev)) != BOOTLE_OK || strcmp(dev, target_dev) == 0) continue;
        if (disk_probe_fs_magic(dev, fs, sizeof(fs), NULL, 0) != BOOTLE_OK) continue;
        if (strncmp(fs, "ext", 3) != 0 && strcmp(fs, "xfs") != 0 && strcmp(fs, "btrfs") != 0 && strcmp(fs, "vfat") != 0) continue;
        if ((e = disk_mount_ro(dev, BOOT_MOUNT_POINT, NULL)) != BOOTLE_OK) {
            LOG_WARN("Cannot mount %s read-only to look for /boot: %s", dev, err_name(e));
            if (first == BOOTLE_OK) snprintf(note, 96, "%.40s not mounted to look for /boot: %s", dev, err_name(e));
            if (first == BOOTLE_OK) first = e;
            continue;
        }
        memset(l, 0, sizeof(*l));
        if (disk_resolve_in_root(BOOT_MOUNT_POINT, "/etc", S_IFDIR, etc, sizeof(etc)) != BOOTLE_OK)
            list_boot_dir(BOOT_MOUNT_POINT, "/", l);
        if (l->total > 0) {
            snprintf(where, 64, "%.63s", dev);
            e = audit_initramfs_list(out, q, BOOT_MOUNT_POINT, l);
            if (e != BOOTLE_OK && first == BOOTLE_OK) {
                snprintf(note, 96, "initramfs on %.40s: %s", dev, err_name(e));
                first = e;
            }
        }
        bootle_error_t ue = disk_unmount(BOOT_MOUNT_POINT);
        if (ue != BOOTLE_OK) LOG_WARN("Failed to unmount %s: %s", BOOT_MOUNT_POINT, err_name(ue));
    }
    return first;
}

/* Initramfs engine: the root's own /boot (and an ESP mounted under it), then every boot partition on its disk. */
static void run_initramfs(forensic_scan_report_t *out, const char *target_dev, quarantine_t *q) {
    initrd_list_t *l = calloc(1, sizeof(*l));
    if (!l) {
        set_result(out, SCAN_MOD_INITRAMFS, BOOTLE_ERR_OUT_OF_MEMORY);
        return;
    }
    char note[96] = "", where[64] = "";
    list_boot_dir(out->scan_root, "/boot", l);
    list_boot_dir(out->scan_root, "/boot/efi", l);
    list_boot_dir(out->scan_root, "/efi", l);
    list_initramfs(out->scan_root, "/", l);
    bootle_error_t e = audit_initramfs_list(out, q, out->scan_root, l);
    if (e != BOOTLE_OK) snprintf(note, sizeof(note), "%s", err_name(e));
    if (target_dev) {
        char pnote[96] = "";
        bootle_error_t pe = run_boot_partitions(out, target_dev, q, l, where, pnote);
        if (e == BOOTLE_OK && pe != BOOTLE_OK) {
            e = pe;
            memcpy(note, pnote, sizeof(note));
        }
    }
    free(l);
    const initramfs_scan_result_t *r = &out->initramfs;
    if (e != BOOTLE_OK) {
        set_status(out, SCAN_MOD_INITRAMFS, SCAN_STATUS_ERROR, e, note);
        return;
    }
    if (r->images_audited + r->images_skipped == 0) {
        set_status(out, SCAN_MOD_INITRAMFS, SCAN_STATUS_NA, BOOTLE_OK, "no initramfs found");
        return;
    }
    const char *on = where[0] ? " incl. " : "";
    if (r->images_skipped)
        snprintf(note, sizeof(note), "%d of %d images audited%s%s", r->images_audited, r->images_audited + r->images_skipped, on, where);
    else snprintf(note, sizeof(note), "%d image(s) audited%s%s", r->images_audited, on, where);
    set_status(out, SCAN_MOD_INITRAMFS, SCAN_STATUS_OK, BOOTLE_OK, note);
}

static void export_uefi(forensic_scan_report_t *out, quarantine_t *q, const uefi_scan_result_t *u, const char *esp_root) {
    for (int i = 0; i < u->bootkits_detected && i < MAX_UEFI_THREATS; i++)
        export_file(out, q, "uefi", esp_root, u->findings[i].file_path, QUARANTINE_MAX_ITEM);
}

/* The boot manager on the ESP against the newest boot log Windows saved: report only, never the verdict. */
static void check_measured(forensic_scan_report_t *out, const char *esp) {
    char path[512], log[64] = "";
    snprintf(path, sizeof(path), "%s/EFI/Microsoft/Boot/bootmgfw.efi", esp);
    pe_efi_info_t pe;
    memset(&pe, 0, sizeof(pe));
    if (uefi_parse_pe_file(path, &pe) != BOOTLE_OK || !pe.authenticode_sha256[0]) return;
    bool found = false;
    bootle_error_t e = winboot_measured_has(out->scan_root, pe.authenticode_sha256, &found, log, sizeof(log));
    char *m = out->measured_note;
    size_t n = sizeof(out->measured_note);
    if (e == BOOTLE_ERR_NOT_FOUND) snprintf(m, n, "no saved Windows boot log to compare bootmgfw.efi with");
    else if (e == BOOTLE_ERR_CORRUPT_DATA) snprintf(m, n, "Windows boot log %s is malformed", log);
    else if (e != BOOTLE_OK) snprintf(m, n, "Windows boot log %s unreadable: %s", log, err_name(e));
    else if (found) snprintf(m, n, "bootmgfw.efi is what the last Windows boot (%s) ran", log);
    else snprintf(m, n, "bootmgfw.efi is NOT what the last Windows boot (%s) ran: changed since, by an update or tampering", log);
    LOG_INFO("Measured boot: %s", m);
}

/* The UEFI engine note: where the ESP was, and how many PE files could not be read. */
static void uefi_note(char *note, size_t n, const uefi_scan_result_t *u, const char *esp, const char *how) {
    if (u->files_unreadable) snprintf(note, n, "ESP: %.50s%s; %d file(s) unreadable", esp, how, u->files_unreadable);
    else snprintf(note, n, "ESP: %.60s%s", esp, how);
}

/* UEFI engine: <root>/boot/efi, then every ESP on target_dev's disk, mounted read-only. Both: files under the root's
 * own /boot/efi are hidden below the mounted ESP, so they may be a decoy the firmware never boots. */
static void run_uefi(forensic_scan_report_t *out, const char *target_dev, bool have_root, quarantine_t *q) {
    char note[96];
    char path[PATH_MAX];
    /* Resolved inside the root: a planted /boot/efi -> /run/live/medium/EFI must not scan the live USB. */
    if (have_root && disk_resolve_in_root(out->scan_root, "/boot/efi", S_IFDIR, path, sizeof(path)) == BOOTLE_OK) {
        bootle_error_t e = uefi_inspect_esp_directory(path, &out->uefi);
        if (e == BOOTLE_OK && out->uefi.efi_files_scanned + out->uefi.files_unreadable > 0) {
            export_uefi(out, q, &out->uefi, path);
            snprintf(out->esp_dev, sizeof(out->esp_dev), "%s", path);
            out->esp_is_dir = true;
        }
        if (e != BOOTLE_OK) {
            set_status(out, SCAN_MOD_UEFI, SCAN_STATUS_ERROR, e,
                       e == BOOTLE_ERR_CORRUPT_DATA ? "DBX or YARA rules refused (unsigned or altered)" : err_name(e));
            return;
        }
    }
    if (!target_dev) {
        uefi_note(note, sizeof(note), &out->uefi, out->esp_dev, "");
        if (out->esp_is_dir) set_status(out, SCAN_MOD_UEFI, SCAN_STATUS_OK, BOOTLE_OK, note);
        else set_status(out, SCAN_MOD_UEFI, SCAN_STATUS_NA, BOOTLE_OK, "no EFI system partition found");
        return;
    }

    char disk[128];
    bootle_error_t e = disk_partition_parent(target_dev, disk, sizeof(disk));
    if (e == BOOTLE_ERR_NOT_FOUND) snprintf(disk, sizeof(disk), "%.127s", target_dev);  /* already a whole disk */
    else if (e != BOOTLE_OK) {
        snprintf(note, sizeof(note), "ESP not read: %s", e == BOOTLE_ERR_GENERIC ? MULTI_DISK_NOTE : err_name(e));
        set_status(out, SCAN_MOD_UEFI, SCAN_STATUS_ERROR, e, note);
        return;
    }

    uint32_t nums[DISK_MAX_ESP];
    int n = 0;
    e = disk_find_esp_partitions(disk, nums, DISK_MAX_ESP, &n);
    if (e == BOOTLE_ERR_CORRUPT_DATA) {
        set_status(out, SCAN_MOD_UEFI, SCAN_STATUS_ERROR, e, "partition table corrupt (GPT checksum mismatch)");
        return;
    }
    if (e != BOOTLE_OK) {
        snprintf(note, sizeof(note), "cannot read partition table: %s", err_name(e));
        set_status(out, SCAN_MOD_UEFI, SCAN_STATUS_ERROR, e, note);
        return;
    }

    /* Every ESP on the disk: a bootkit may sit on a second one the firmware boots from. */
    bootle_error_t last_err = BOOTLE_OK, scan_err = BOOTLE_OK;
    char last_dev[64] = "", first[128] = "";
    int scanned = 0;
    for (int i = 0; i < n && i < DISK_MAX_ESP; i++) {
        char esp[128];
        e = disk_partition_by_number(disk, nums[i], esp, sizeof(esp));
        if (e != BOOTLE_OK) {
            last_err = e;
            snprintf(last_dev, sizeof(last_dev), "partition %" PRIu32, nums[i]);
            continue;
        }
        /* The examiner pointed bootle at the ESP itself: it is already mounted read-only at scan_root. */
        bool direct = out->mounted && strcmp(esp, target_dev) == 0;
        const char *dir = direct ? out->scan_root : ESP_MOUNT_POINT;
        if (!direct && (e = disk_mount_ro(esp, ESP_MOUNT_POINT, "vfat")) != BOOTLE_OK) {
            LOG_WARN("Cannot mount ESP %s read-only: %s", esp, err_name(e));
            last_err = e;
            snprintf(last_dev, sizeof(last_dev), "%.63s", esp);
            continue;
        }
        int before = out->uefi.bootkits_detected;
        e = uefi_inspect_esp_directory(dir, &out->uefi);
        for (int k = before; e == BOOTLE_OK && k < out->uefi.bootkits_detected && k < MAX_UEFI_THREATS; k++)
            export_file(out, q, "uefi", dir, out->uefi.findings[k].file_path, QUARANTINE_MAX_ITEM);
        if (e != BOOTLE_OK && scan_err == BOOTLE_OK) scan_err = e;
        if (g_baseline) baseline_add_tree(g_baseline, "esp", dir);
        /* The BCD check later remounts one ESP: the one holding Windows' BCD store, else the first scanned. */
        char bcd[PATH_MAX];
        snprintf(bcd, sizeof(bcd), "%s/EFI/Microsoft/Boot/BCD", dir);
        if (!first[0] || access(bcd, F_OK) == 0) {
            snprintf(first, sizeof(first), "%s", esp);
            snprintf(out->esp_dev, sizeof(out->esp_dev), "%s", direct ? out->scan_root : esp);
            out->esp_is_dir = direct;
        }
        if (!direct) {
            if (have_root && winboot_is_windows_root(out->scan_root)) check_measured(out, ESP_MOUNT_POINT);
            bootle_error_t ue = disk_unmount(ESP_MOUNT_POINT);
            if (ue != BOOTLE_OK) LOG_WARN("Failed to unmount %s: %s", ESP_MOUNT_POINT, err_name(ue));
        }
        scanned++;
    }
    if (n > DISK_MAX_ESP) {
        snprintf(note, sizeof(note), "only %d of %d EFI system partitions read", DISK_MAX_ESP, n);
        set_status(out, SCAN_MOD_UEFI, SCAN_STATUS_ERROR, BOOTLE_ERR_GENERIC, note);
        return;
    }
    if (last_dev[0]) { /* one ESP left unscanned: never CLEAN */
        snprintf(note, sizeof(note), "ESP %.40s not mounted: %s", last_dev, err_name(last_err));
        set_status(out, SCAN_MOD_UEFI, SCAN_STATUS_ERROR, last_err, note);
        return;
    }
    if (scan_err != BOOTLE_OK) {
        set_result(out, SCAN_MOD_UEFI, scan_err);
        return;
    }
    if (scanned > 0) {
        uefi_note(note, sizeof(note), &out->uefi, first, scanned > 1 ? " + other ESPs" : " (auto-discovered)");
        set_status(out, SCAN_MOD_UEFI, SCAN_STATUS_OK, BOOTLE_OK, note);
        return;
    }
    if (out->esp_is_dir) { /* no ESP on this disk: only the root's /boot/efi */
        uefi_note(note, sizeof(note), &out->uefi, out->esp_dev, "");
        set_status(out, SCAN_MOD_UEFI, SCAN_STATUS_OK, BOOTLE_OK, note);
        return;
    }
    set_status(out, SCAN_MOD_UEFI, SCAN_STATUS_NA, BOOTLE_OK, "no EFI system partition found");
}

/* The BCD store on the ESP the UEFI engine found, mounted again read-only when it is a device. */
static void check_bcd(forensic_scan_report_t *out, quarantine_t *q) {
    if (!out->esp_dev[0]) return;
    bool dev = !out->esp_is_dir;
    const char *esp = dev ? ESP_MOUNT_POINT : out->esp_dev;
    if (dev && disk_mount_ro(out->esp_dev, ESP_MOUNT_POINT, "vfat") != BOOTLE_OK) {
        LOG_WARN("Windows boot: cannot mount %s again for its BCD store", out->esp_dev);
        out->winboot.not_checked++;
        return;
    }
    int before = out->winboot.threats_detected;
    bootle_error_t e = winboot_check_bcd(esp, &out->winboot);
    if (e != BOOTLE_OK && e != BOOTLE_ERR_NOT_FOUND) out->winboot.not_checked++;
    for (int i = before; i < out->winboot.threats_detected && i < MAX_WINBOOT_THREATS; i++)
        export_file(out, q, "windows", esp, out->winboot.findings[i].file_path, QUARANTINE_MAX_ITEM);
    if (dev) {
        bootle_error_t ue = disk_unmount(ESP_MOUNT_POINT);
        if (ue != BOOTLE_OK) LOG_WARN("Failed to unmount %s: %s", ESP_MOUNT_POINT, err_name(ue));
    }
}

/* True when <base>/<child> is a real directory (not a symlink). */
static bool is_real_dir(const char *base, const char *child) {
    char p[512];
    struct stat st;
    int n = snprintf(p, sizeof(p), "%s/%s", base, child);
    return n > 0 && (size_t)n < sizeof(p) && lstat(p, &st) == 0 && S_ISDIR(st.st_mode);
}

/* Fedora (root/), Ubuntu/Arch (@/), and Debian (@rootfs/) place the Linux root in a Btrfs subvolume.
 * When a mounted top-level lacks etc/usr/Windows but contains one of those real subdirectories with
 * etc/ or usr/ inside, descend into it so LKM, Preload, and Package engines see the real OS root. */
static bool resolve_btrfs_subvol_root(const char *base, char *out, size_t out_size) {
    if (is_real_dir(base, "etc") || is_real_dir(base, "usr") ||
        is_real_dir(base, "Windows") || is_real_dir(base, "WINDOWS") || is_real_dir(base, "windows"))
        return false;
    static const char *const subvols[] = {"root", "@", "@rootfs"};
    for (size_t i = 0; i < sizeof(subvols) / sizeof(subvols[0]); i++) {
        if (!is_real_dir(base, subvols[i])) continue;
        char cand[256];
        int n = snprintf(cand, sizeof(cand), "%s/%s", base, subvols[i]);
        if (n <= 0 || (size_t)n >= sizeof(cand)) continue;
        if (!is_real_dir(cand, "etc") && !is_real_dir(cand, "usr")) continue;
        snprintf(out, out_size, "%s", cand);
        LOG_INFO("Detected Btrfs root subvolume '%s' -> %s", subvols[i], out);
        return true;
    }
    return false;
}

bootle_error_t forensic_scan_run(const char *target_dev, const char *rootfs_dir, const bool *enabled,
                                const char *quarantine_dir, forensic_scan_progress_cb cb, void *user,
                                forensic_scan_report_t *out) {
    if (!out || (!target_dev && !rootfs_dir)) return BOOTLE_ERR_INVALID_ARG;
    memset(out, 0, sizeof(*out));
    if (target_dev) snprintf(out->target_dev, sizeof(out->target_dev), "%.127s", target_dev);
    int mount_errno = 0;

    if (rootfs_dir) {
        snprintf(out->scan_root, sizeof(out->scan_root), "%.255s", rootfs_dir);
    } else {
        snprintf(out->scan_root, sizeof(out->scan_root), "%s", SCAN_MOUNT_POINT);
        if (!sha256_head_hex(target_dev, SCAN_HEAD_BYTES, out->head_before)) out->head_before[0] = '\0';
        out->mount_err = disk_mount_ro(target_dev, SCAN_MOUNT_POINT, NULL);
        mount_errno = errno;
        out->mounted = (out->mount_err == BOOTLE_OK);
        if (!out->mounted) LOG_ERROR("Cannot mount %s read-only: %s", target_dev, err_name(out->mount_err));
    }

    if (target_dev && disk_probe_fs_magic(target_dev, out->target_fs, sizeof(out->target_fs), NULL, 0) != BOOTLE_OK)
        out->target_fs[0] = '\0';
    const char *fs = out->target_fs;
    char rootfs_note[96];
    if (out->mount_err == BOOTLE_ERR_MOUNT_FAILED && mount_errno)
        snprintf(rootfs_note, sizeof(rootfs_note), "rootfs not mounted: %s mount: %s", fs, strerror(mount_errno));
    else
        snprintf(rootfs_note, sizeof(rootfs_note), "rootfs not mounted: %s", err_name(out->mount_err));
    if (!out->mounted && strcmp(fs, "BitLocker") == 0)
        snprintf(rootfs_note, sizeof(rootfs_note), "BitLocker volume: locked, not scanned (F3 unlocks)");
    else if (!out->mounted && strcmp(fs, "ntfs") == 0 && mount_errno == ENODEV)
        snprintf(rootfs_note, sizeof(rootfs_note), "NTFS not mounted (no ntfs3 kernel driver or ntfs-3g installed)");
    else if (!out->mounted && strcmp(fs, "ntfs") == 0 && mount_errno)
        // ntfs3 refuses a volume left dirty by Fast Startup or hibernation, even read-only.
        snprintf(rootfs_note, sizeof(rootfs_note), "NTFS not mounted (%.24s): turn off Windows Fast Startup, shut down fully",
                 strerror(mount_errno));
    bool have_root = (out->mount_err == BOOTLE_OK);
    if (have_root && (strcmp(fs, "btrfs") == 0 || rootfs_dir)) {
        char subroot[sizeof(out->scan_root)];
        if (resolve_btrfs_subvol_root(out->scan_root, subroot, sizeof(subroot)))
            snprintf(out->scan_root, sizeof(out->scan_root), "%s", subroot);
    }
    bool windows = have_root && winboot_is_windows_root(out->scan_root);
    // A Windows scan reads the OS from the SOFTWARE hive winboot_scan_rootfs already loads (80-250 MB): no second read.
    bool os_from_winboot = windows && (!enabled || enabled[SCAN_MOD_WINBOOT]);
    if (have_root && !os_from_winboot)
        forensic_detect_target_os(out->scan_root, windows, out->target_os, sizeof(out->target_os), out->target_os_version,
                                  sizeof(out->target_os_version), out->target_os_build, sizeof(out->target_os_build));
    const char *root = out->scan_root;
    char path[512];
    quarantine_t *q = quarantine_dir ? quarantine_open(quarantine_dir) : NULL;
    if (quarantine_dir && !q) LOG_ERROR("Out of memory: quarantine export disabled");

    if (begin(out, SCAN_MOD_MBR, enabled, cb, user)) {
        if (!target_dev) set_status(out, SCAN_MOD_MBR, SCAN_STATUS_SKIPPED, BOOTLE_OK, "no raw device");
        else {
            // Sector 0 of a partition or an unlocked LUKS mapping is not an MBR: audit the disk under it.
            char disk[128];
            bootle_error_t e = disk_partition_parent(target_dev, disk, sizeof(disk));
            if (e == BOOTLE_ERR_NOT_FOUND) snprintf(disk, sizeof(disk), "%.127s", target_dev);  // already a whole disk
            if (e == BOOTLE_ERR_GENERIC) set_status(out, SCAN_MOD_MBR, SCAN_STATUS_ERROR, e, MULTI_DISK_NOTE);
            else set_result(out, SCAN_MOD_MBR, e == BOOTLE_OK || e == BOOTLE_ERR_NOT_FOUND ? mbr_audit_device(disk, &out->mbr) : e);
            if (out->mbr.threats_detected > 0) export_file(out, q, "mbr", NULL, disk, MBR_EXPORT_BYTES);
        }
    }

    if (begin(out, SCAN_MOD_UEFI, enabled, cb, user)) run_uefi(out, target_dev, have_root, q);

    if (begin_linux_rootfs(out, SCAN_MOD_KERNEL, enabled, cb, user, have_root, windows, rootfs_note)) {
        /* An absolute /lib -> /usr/lib symlink must not walk the live system's modules; absent -> empty walk. */
        bootle_error_t e = disk_resolve_in_root(root, "/lib/modules", S_IFDIR, path, sizeof(path));
        set_result(out, SCAN_MOD_KERNEL, e == BOOTLE_OK || e == BOOTLE_ERR_NOT_FOUND ? kernel_inspect_directory(root, path, &out->kernel) : e);
        for (int i = 0; i < out->kernel.threats_detected && i < MAX_KERNEL_THREATS; i++)
            export_file(out, q, "kernel", root, out->kernel.findings[i].file_path, QUARANTINE_MAX_ITEM);
    }

    if (begin_linux_rootfs(out, SCAN_MOD_INITRAMFS, enabled, cb, user, have_root, windows, rootfs_note)) {
        run_initramfs(out, target_dev, q);
    }

    if (begin_linux_rootfs(out, SCAN_MOD_PRELOAD, enabled, cb, user, have_root, windows, rootfs_note)) {
        set_result(out, SCAN_MOD_PRELOAD, preload_scan_rootfs(root, &out->preload));
        for (int i = 0; i < out->preload.threats_detected && i < MAX_PRELOAD_THREATS; i++) {
            const char *lib = out->preload.findings[i].target_library;
            snprintf(path, sizeof(path), "%.256s%s%.250s", root, lib[0] == '/' ? "" : "/", lib);
            export_file(out, q, "preload", root, lib[0] ? path : "", QUARANTINE_MAX_ITEM);
        }
    }

    if (begin_linux_rootfs(out, SCAN_MOD_PKG, enabled, cb, user, have_root, windows, rootfs_note)) {
        bootle_error_t e = pkg_integrity_scan_rootfs(root, &out->pkg);
        if (e == BOOTLE_ERR_NOT_FOUND) {
            set_status(out, SCAN_MOD_PKG, SCAN_STATUS_SKIPPED, BOOTLE_OK, "no dpkg, pacman or rpm database");
        } else if (e == BOOTLE_OK) {
            for (int i = 0; i < out->pkg.threats_detected && i < MAX_PKG_THREATS; i++) {
                snprintf(path, sizeof(path), "%.256s%.255s", root, out->pkg.findings[i].file_path);
                export_file(out, q, "pkg", root, path, QUARANTINE_MAX_ITEM);
            }
            char note[96];
            snprintf(note, sizeof(note), "%d files verified, %d listed files missing", out->pkg.files_checked,
                     out->pkg.files_missing);
            set_status(out, SCAN_MOD_PKG, SCAN_STATUS_OK, e, note);
        } else {
            set_result(out, SCAN_MOD_PKG, e);
        }
    }

    if (begin(out, SCAN_MOD_WINBOOT, enabled, cb, user)) {
        if (!have_root) {
            set_status(out, SCAN_MOD_WINBOOT, SCAN_STATUS_ERROR, out->mount_err, rootfs_note);
        } else if (!windows) {
            set_status(out, SCAN_MOD_WINBOOT, SCAN_STATUS_NA, BOOTLE_OK, "not a Windows install");
        } else {
            bootle_error_t e = winboot_scan_rootfs(root, &out->winboot);
            if (e == BOOTLE_OK) {
                snprintf(out->target_os, sizeof(out->target_os), "%s", out->winboot.os_name);
                snprintf(out->target_os_version, sizeof(out->target_os_version), "%s", out->winboot.os_version);
                snprintf(out->target_os_build, sizeof(out->target_os_build), "%s", out->winboot.os_build);
            } else {
                // stopped before the SOFTWARE hive (rules not loaded, no System32): read the OS on its own
                forensic_detect_target_os(root, true, out->target_os, sizeof(out->target_os), out->target_os_version,
                                          sizeof(out->target_os_version), out->target_os_build,
                                          sizeof(out->target_os_build));
            }
            for (int i = 0; i < out->winboot.threats_detected && i < MAX_WINBOOT_THREATS; i++)
                export_file(out, q, "windows", root, out->winboot.findings[i].file_path, QUARANTINE_MAX_ITEM);
            if (e == BOOTLE_OK) check_bcd(out, q);
            if (e == BOOTLE_OK) {
                char note[96];
                // core unverified first: the 96-byte note truncates the tail
                snprintf(note, sizeof(note), "%s%d files, %d boot-start; %d catalog-signed, %d unsigned, %d third-party",
                         out->winboot.core_unverified ? "core unverified; " : "", out->winboot.files_checked,
                         out->winboot.boot_start, out->winboot.catalog_signed, out->winboot.drivers_unsigned,
                         out->winboot.drivers_third_party);
                set_status(out, SCAN_MOD_WINBOOT, SCAN_STATUS_OK, e, note);
            } else {
                set_result(out, SCAN_MOD_WINBOOT, e);
            }
        }
    }

    if (g_baseline) {
        if (target_dev) baseline_add_device(g_baseline, "disk/first-1MiB", target_dev, MBR_EXPORT_BYTES);
        if (have_root) {
            disk_resolve_in_root(root, "/boot", S_IFDIR, path, sizeof(path));
            baseline_add_tree(g_baseline, "root/boot", path);
            core_ctx_t c = { g_baseline, strlen(root) };
            if (windows) winboot_each_core_file(root, add_core, &c);
        }
    }

    if (g_bodyfile && have_root) out->bodyfile_written = bodyfile_write(root, g_bodyfile) == BOOTLE_OK;
    if (g_hashlist && have_root) out->hashlist_written = hashlist_write(root, g_hashlist) == BOOTLE_OK;

    // Engines on an altered live system prove nothing: their findings stay, but none counts as run.
    if (access(LIVE_TAMPERED_FILE, F_OK) == 0) {
        for (int i = 0; i < SCAN_MOD_COUNT; i++)
            if (out->status[i] == SCAN_STATUS_OK)
                set_status(out, (scan_module_id_t)i, SCAN_STATUS_ERROR, BOOTLE_ERR_CORRUPT_DATA,
                           "Bootle USB failed its integrity check: write it again");
        LOG_ERROR("The Bootle live system failed its integrity check (%s); no engine result can be trusted", LIVE_TAMPERED_FILE);
    }

    if (q) out->quarantined = quarantine_close(q, out->quarantine_zip, sizeof(out->quarantine_zip));

    if (out->mounted) {
        bootle_error_t ue = disk_unmount(SCAN_MOUNT_POINT);
        if (ue != BOOTLE_OK) LOG_WARN("Failed to unmount %s: %s", SCAN_MOUNT_POINT, err_name(ue));
    }
    if (out->head_before[0] && !sha256_head_hex(target_dev, SCAN_HEAD_BYTES, out->head_after)) out->head_after[0] = '\0';

    if (target_dev) {
        firmware_audit(NULL, &out->firmware);
        out->firmware_ran = true;
        LOG_INFO("Firmware: %d issue(s), %d unknown", out->firmware.fail_count, out->firmware.unknown_count);
        if (out->firmware.chipset_unconfirmed)
            LOG_INFO("Firmware: this chipset is not confirmed yet; run 'bootle -c -t %s' for how to help", target_dev);
    }

    out->total_threats = 0;
    for (int i = 0; i < SCAN_MOD_COUNT; i++) out->total_threats += forensic_scan_module_threats(out, (scan_module_id_t)i);

    out->verdict = forensic_scan_verdict(out);
    return BOOTLE_OK;
}

static bootle_severity_t highest_severity(const forensic_scan_report_t *r) {
    bootle_severity_t max = SEVERITY_INFO;
    scan_finding_t f;
    for (int i = 0; forensic_scan_finding(r, i, &f); i++)
        if (f.severity > max) max = f.severity;
    return max;
}

scan_verdict_t forensic_scan_verdict(const forensic_scan_report_t *out) {
    bool any_ok = false, any_gap = false;
    for (int i = 0; i < SCAN_MOD_COUNT; i++) {
        if (out->status[i] == SCAN_STATUS_OK) any_ok = true;
        // A skipped engine left part of the boot chain unchecked, so CLEAN would overclaim.
        if (out->status[i] == SCAN_STATUS_ERROR || out->status[i] == SCAN_STATUS_SKIPPED) any_gap = true;
    }
    if (out->uefi.files_unreadable > 0) any_gap = true; // an EFI file nobody looked at may be the bootkit
    if (out->winboot.core_unverified > 0) any_gap = true; // nor is an unverified winload or ntoskrnl known clean
    if (out->winboot.not_checked > 0) any_gap = true;     // skipped tasks/hives/BCD leave gaps in Windows triage
    if (out->initramfs.images_skipped > 0) any_gap = true; // past the image cap: not audited
    // These engines drop findings past a full array whatever their severity: assume the worst. The others keep the worst.
    bool overflow = out->mbr.threats_detected > MAX_MBR_THREATS || out->uefi.bootkits_detected > MAX_UEFI_THREATS ||
                    out->winboot.threats_detected > MAX_WINBOOT_THREATS;
    if (out->total_threats > 0)
        return overflow || highest_severity(out) >= SEVERITY_HIGH ? SCAN_VERDICT_THREATS : SCAN_VERDICT_SUSPICIOUS;
    return any_gap || !any_ok ? SCAN_VERDICT_INCOMPLETE : SCAN_VERDICT_CLEAN;
}

/* In place: printable ASCII only (other bytes '?', tab/CR/LF ' '), runs of spaces collapsed, ends trimmed.
 * Target and firmware strings are hostile: no escape sequence may reach the TUI. */
static void clean_text(char *s) {
    size_t o = 0;
    for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
        char c = (*p == '\t' || *p == '\n' || *p == '\r') ? ' ' : (*p < 0x20 || *p > 0x7e) ? '?' : (char)*p;
        if (c == ' ' && (o == 0 || s[o - 1] == ' ')) continue;
        s[o++] = c;
    }
    while (o > 0 && s[o - 1] == ' ') o--;
    s[o] = '\0';
}

/* Whole small file into a NUL-terminated malloc'd buffer, or NULL. */
static char *read_text(const char *path, size_t cap) {
    uint8_t *buf = NULL;
    size_t len = 0;
    return scan_read_regular_file(path, cap, true, true, &buf, &len) == 0 ? (char *)buf : NULL;
}

/* Value of KEY=VALUE in an os-release or cpuinfo style text (sep '=' or ':'), quotes stripped, into out. */
static bool text_field(const char *text, const char *key, char sep, char *out, size_t n) {
    size_t klen = strlen(key);
    for (const char *line = text; line && *line; line = strchr(line, '\n'), line = line ? line + 1 : NULL) {
        if (strncmp(line, key, klen) != 0) continue;
        const char *p = line + klen;
        while (*p == ' ' || *p == '\t') p++;
        if (*p++ != sep) continue;
        while (*p == ' ' || *p == '\t') p++;
        size_t len = strcspn(p, "\n");
        if (len >= 2 && (p[0] == '"' || p[0] == '\'') && p[len - 1] == p[0]) { p++; len -= 2; }
        snprintf(out, n, "%.*s", (int)(len < n ? len : n - 1), p);
        clean_text(out);
        return true;
    }
    return false;
}

/* Natural order: digit runs compare as numbers, so 6.10 sorts after 6.9. */
static int version_cmp(const char *a, const char *b) {
    while (*a && *b) {
        if (isdigit((unsigned char)*a) && isdigit((unsigned char)*b)) {
            while (*a == '0') a++;
            while (*b == '0') b++;
            size_t la = strspn(a, "0123456789"), lb = strspn(b, "0123456789");
            if (la != lb) return la < lb ? -1 : 1;
            int c = strncmp(a, b, la);
            if (c) return c;
            a += la;
            b += lb;
        } else if (*a != *b) {
            return (unsigned char)*a < (unsigned char)*b ? -1 : 1;
        } else {
            a++;
            b++;
        }
    }
    return *a ? 1 : *b ? -1 : 0;
}

#define OS_RELEASE_CAP (64u << 10)

void forensic_detect_target_os(const char *root, bool is_windows, char *os, size_t os_cap, char *ver, size_t ver_cap,
                               char *build, size_t build_cap) {
    if (!os || !ver || !build || !os_cap || !ver_cap || !build_cap) return;
    os[0] = ver[0] = build[0] = '\0';
    if (!root) return;
    if (is_windows) {
        winboot_os_version(root, os, os_cap, ver, ver_cap, build, build_cap);
    } else {
        static const char *const releases[] = { "/etc/os-release", "/usr/lib/os-release" };
        char path[PATH_MAX];
        char *text = NULL;
        // Resolved inside root: /etc/os-release is usually a symlink to ../usr/lib/os-release.
        for (size_t i = 0; i < 2 && !text; i++)
            if (disk_resolve_in_root(root, releases[i], S_IFREG, path, sizeof(path)) == BOOTLE_OK)
                text = read_text(path, OS_RELEASE_CAP);
        if (text) {
            if (!text_field(text, "PRETTY_NAME", '=', os, os_cap) || !os[0]) text_field(text, "NAME", '=', os, os_cap);
            text_field(text, "VERSION_ID", '=', ver, ver_cap);
            free(text);
        }
        static const char *const mods[] = { "/lib/modules", "/usr/lib/modules" };
        char best[256] = "";
        for (size_t i = 0; i < 2 && !best[0]; i++) {
            if (disk_resolve_in_root(root, mods[i], S_IFDIR, path, sizeof(path)) != BOOTLE_OK) continue;
            DIR *d = opendir(path);
            struct dirent *de;
            while (d && (de = readdir(d)) != NULL) {
                if (de->d_name[0] == '.' || !isdigit((unsigned char)de->d_name[0]) || strlen(de->d_name) >= sizeof(best))
                    continue;
                if (version_cmp(de->d_name, best) > 0) snprintf(best, sizeof(best), "%s", de->d_name);
            }
            if (d) closedir(d);
        }
        if (best[0]) snprintf(build, build_cap, "kernel %s", best);
    }
    clean_text(os);
    clean_text(ver);
    clean_text(build);
}

/* One sysfs attribute of dir, cleaned; "" when absent. */
static void dmi_attr(const char *dir, const char *name, char *out, size_t n) {
    char path[PATH_MAX];
    out[0] = '\0';
    snprintf(path, sizeof(path), "%s/%s", dir, name);
    char *text = read_text(path, 4096);
    if (!text) return;
    snprintf(out, n, "%s", text);
    free(text);
    clean_text(out);
}

/* "a b" from two parts, either may be "". */
static void join2(char *out, size_t n, const char *a, const char *b) {
    snprintf(out, n, "%s%s%s", a, a[0] && b[0] ? " " : "", b);
}

#define CPUINFO_CAP (4u << 20) /* about 2 KiB per thread: hundreds of threads fit */

void forensic_collect_host_profile(const char *dmi_dir, const char *cpuinfo_path, const char *meminfo_path,
                                   forensic_case_summary_t *sum) {
    if (!sum) return;
    if (!dmi_dir) dmi_dir = "/sys/class/dmi/id";
    if (!cpuinfo_path) cpuinfo_path = "/proc/cpuinfo";
    if (!meminfo_path) meminfo_path = "/proc/meminfo";
    char a[64], b[64];
    dmi_attr(dmi_dir, "sys_vendor", a, sizeof(a));
    dmi_attr(dmi_dir, "product_name", b, sizeof(b));
    if (!a[0] && !b[0]) {
        dmi_attr(dmi_dir, "board_vendor", a, sizeof(a));
        dmi_attr(dmi_dir, "board_name", b, sizeof(b));
    }
    join2(sum->host_system, sizeof(sum->host_system), a, b);
    dmi_attr(dmi_dir, "bios_vendor", sum->host_bios_vendor, sizeof(sum->host_bios_vendor));
    dmi_attr(dmi_dir, "bios_version", sum->host_bios_version, sizeof(sum->host_bios_version));
    dmi_attr(dmi_dir, "bios_date", sum->host_bios_date, sizeof(sum->host_bios_date));

    sum->host_cpu[0] = '\0';
    char *text = read_text(cpuinfo_path, CPUINFO_CAP);
    if (text) {
        char model[96] = "";
        int threads = 0;
        text_field(text, "model name", ':', model, sizeof(model));
        for (const char *line = text; line; line = strchr(line, '\n'), line = line ? line + 1 : NULL) {
            const char *p = line + 9;
            if (strncmp(line, "processor", 9) != 0) continue;
            while (*p == ' ' || *p == '\t') p++;
            if (*p == ':') threads++;
        }
        free(text);
        if (model[0] && threads > 0) snprintf(sum->host_cpu, sizeof(sum->host_cpu), "%s (%d threads)", model, threads);
        else if (model[0]) snprintf(sum->host_cpu, sizeof(sum->host_cpu), "%s", model);
        else if (threads > 0) snprintf(sum->host_cpu, sizeof(sum->host_cpu), "%d threads", threads);
    }

    sum->host_ram_mib = 0;
    text = read_text(meminfo_path, 64u << 10);
    if (text) {
        char kb[32];
        if (text_field(text, "MemTotal", ':', kb, sizeof(kb))) sum->host_ram_mib = strtoull(kb, NULL, 10) / 1024u;
        free(text);
    }
}

/* Read a sysfs attribute of the disk behind /dev/<name>: a partition's own dir has no device/, its parent's has.
 * skip drops the 4-byte header of a SCSI VPD page 0x80. Keeps printable ASCII only, trimmed. */
static void disk_attr(const char *dev, const char *attr, size_t skip, char *out, size_t size) {
    out[0] = '\0';
    const char *name = strrchr(dev, '/');
    name = name ? name + 1 : dev;
    if (!name[0] || strchr(name, '.')) return;
    char path[256], buf[128];
    FILE *fp = NULL;
    for (int up = 0; up < 2 && !fp; up++) {
        snprintf(path, sizeof(path), "/sys/class/block/%.64s/%sdevice/%s", name, up ? "../" : "", attr);
        fp = fopen(path, "rb");
    }
    if (!fp) return;
    size_t n = fread(buf, 1, sizeof(buf), fp);
    fclose(fp);
    size_t o = 0;
    for (size_t i = skip; i < n && o + 1 < size; i++)
        if (buf[i] > 0x20 && buf[i] < 0x7f) out[o++] = buf[i];
        else if (buf[i] == ' ' && o > 0) out[o++] = ' ';
    while (o > 0 && out[o - 1] == ' ') o--;
    out[o] = '\0';
}

static void read_disk_identity(const char *dev, forensic_case_summary_t *sum) {
    disk_attr(dev, "model", 0, sum->target_model, sizeof(sum->target_model));
    disk_attr(dev, "serial", 0, sum->target_serial, sizeof(sum->target_serial));  // NVMe
    if (!sum->target_serial[0]) disk_attr(dev, "vpd_pg80", 4, sum->target_serial, sizeof(sum->target_serial));
}

void forensic_scan_fill_case_summary(const forensic_scan_report_t *r, const char *case_id, const char *examiner,
                                     forensic_case_summary_t *sum) {
    if (!r || !sum) return;
    memset(sum, 0, sizeof(*sum));
    time_t now = time(NULL);
    struct tm tm_utc;
    bool have_time = gmtime_r(&now, &tm_utc) != NULL;
    if (case_id) snprintf(sum->case_id, sizeof(sum->case_id), "%.63s", case_id);
    else if (!have_time || strftime(sum->case_id, sizeof(sum->case_id), "CASE-%Y%m%d-%H%M%S", &tm_utc) == 0)
        snprintf(sum->case_id, sizeof(sum->case_id), "CASE-unknown");
    if (!examiner) examiner = getenv("USER");
    snprintf(sum->examiner, sizeof(sum->examiner), "%.63s", (examiner && examiner[0]) ? examiner : "unknown");
    snprintf(sum->target_disk, sizeof(sum->target_disk), "%.127s", r->target_dev[0] ? r->target_dev : r->scan_root);
    snprintf(sum->target_fs, sizeof(sum->target_fs), "%s", r->target_fs[0] ? r->target_fs : "unknown");
    sum->scan = r;
    if (r->target_dev[0]) {
        char parent[128];
        read_disk_identity(r->target_dev, sum);
        if (!sum->target_model[0] && !sum->target_serial[0] &&
            disk_partition_parent(r->target_dev, parent, sizeof(parent)) == BOOTLE_OK)
            read_disk_identity(parent, sum);
    }

    if (have_time) strftime(sum->timestamp, sizeof(sum->timestamp), "%Y-%m-%d %H:%M:%S UTC", &tm_utc);

    sum->mbr_threats_count = r->mbr.threats_detected;
    sum->kernel_threats_count = r->kernel.threats_detected;
    sum->uefi_threats_count = r->uefi.bootkits_detected;
    sum->initramfs_threats_count = r->initramfs.threats_detected;
    sum->preload_threats_count = r->preload.threats_detected;
    sum->pkg_threats_count = r->pkg.threats_detected;
    sum->winboot_threats_count = r->winboot.threats_detected;
    sum->total_threats = r->total_threats;
    snprintf(sum->highest_severity, sizeof(sum->highest_severity), "%s", r->total_threats > 0 ? bootle_severity_str(highest_severity(r)) : "NONE");
    snprintf(sum->verdict, sizeof(sum->verdict), "%s", forensic_scan_verdict_str(r->verdict));
    for (int i = 0; i < SCAN_MOD_COUNT; i++) {
        snprintf(sum->module_status[i], sizeof(sum->module_status[i]), "%s", forensic_scan_status_str(r->status[i]));
        snprintf(sum->module_note[i], sizeof(sum->module_note[i]), "%s", r->note[i]);
    }
    sum->firmware_ran = r->firmware_ran;
    sum->firmware = r->firmware;
    snprintf(sum->head_before, sizeof(sum->head_before), "%s", r->head_before);
    snprintf(sum->head_after, sizeof(sum->head_after), "%s", r->head_after);
    snprintf(sum->target_os, sizeof(sum->target_os), "%s", r->target_os);
    snprintf(sum->target_os_version, sizeof(sum->target_os_version), "%s", r->target_os_version);
    snprintf(sum->target_os_build, sizeof(sum->target_os_build), "%s", r->target_os_build);
    forensic_collect_host_profile(NULL, NULL, NULL, sum);
}
