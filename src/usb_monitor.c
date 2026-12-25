/**
 * @file usb_monitor.c
 * @brief Block-device hotplug monitor over NETLINK_KOBJECT_UEVENT and Live USB medium tracking.
 */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE
#endif

#include "usb_monitor.h"

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/netlink.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#define LIVE_MEDIUM_MOUNT "/run/live/medium"
#define LIVE_ISO_LABEL_LINK "/dev/disk/by-label/BOOTLE_LIVE" /* -volid in build_iso.sh */
#define DISK_BY_UUID_DIR "/dev/disk/by-uuid"
#define BOOT_USB_ID_FILE "/run/bootle-boot-usb.id" /* written by bootle-ram-lock */
#define SYS_BLOCK_DIR "/sys/block"

/* Copies v[0..n) into out when it fits with its NUL; otherwise leaves out empty. */
static void copy_value(char *out, size_t out_len, const char *v, size_t n) {
    out[0] = '\0';
    if (n >= out_len) return;
    memcpy(out, v, n);
    out[n] = '\0';
}

bool usb_monitor_parse_uevent(const char *buf, size_t len, usb_uevent_t *out) {
    if (!buf || !out) return false;
    memset(out, 0, sizeof(*out));
    char action[16] = "";
    size_t i = 0;
    while (i < len) {
        const char *tok = buf + i;
        const char *nul = memchr(tok, '\0', len - i);
        size_t tlen = nul ? (size_t)(nul - tok) : len - i;
        i += tlen + 1;
        const char *eq = memchr(tok, '=', tlen);
        if (!eq) continue; /* the "add@/devices/..." header */
        size_t klen = (size_t)(eq - tok), vlen = tlen - klen - 1;
        const char *v = eq + 1;
        if (klen == 6 && memcmp(tok, "ACTION", 6) == 0) copy_value(action, sizeof(action), v, vlen);
        else if (klen == 9 && memcmp(tok, "SUBSYSTEM", 9) == 0) copy_value(out->subsystem, sizeof(out->subsystem), v, vlen);
        else if (klen == 7 && memcmp(tok, "DEVTYPE", 7) == 0) copy_value(out->devtype, sizeof(out->devtype), v, vlen);
        else if (klen == 7 && memcmp(tok, "DEVNAME", 7) == 0) copy_value(out->devname, sizeof(out->devname), v, vlen);
    }
    if (strcmp(action, "add") == 0) out->action = USB_EVT_ADD;
    else if (strcmp(action, "remove") == 0) out->action = USB_EVT_REMOVE;
    else if (strcmp(action, "change") == 0) out->action = USB_EVT_CHANGE;

    const char *d = out->devname;
    bool ok = out->action != USB_EVT_NONE && strcmp(out->subsystem, "block") == 0 && d[0] && !strchr(d, '/') &&
              strcmp(d, ".") != 0 && strcmp(d, "..") != 0 && strncmp(d, "loop", 4) != 0 && strncmp(d, "ram", 3) != 0 &&
              strncmp(d, "zram", 4) != 0;
    if (!ok) memset(out, 0, sizeof(*out));
    return ok;
}

bool usb_monitor_cmdline_has_toram(const char *cmdline) {
    if (!cmdline) return false;
    for (const char *p = cmdline; *p;) {
        while (*p && isspace((unsigned char)*p)) p++;
        size_t n = 0;
        while (p[n] && !isspace((unsigned char)p[n])) n++;
        if (n >= 5 && strncmp(p, "toram", 5) == 0 && (n == 5 || p[5] == '=')) return true;
        p += n;
    }
    return false;
}

bool usb_monitor_parse_live_mount(const char *mounts_content, char *dev_out, size_t dev_len) {
    if (!mounts_content || !dev_out || dev_len == 0) return false;
    dev_out[0] = '\0';
    for (const char *line = mounts_content; *line;) {
        size_t llen = strcspn(line, "\n");
        /* fields: source mountpoint fstype options dump pass */
        size_t slen = strcspn(line, " \t\n");
        const char *mp = line + slen;
        while (mp < line + llen && (*mp == ' ' || *mp == '\t')) mp++;
        size_t mlen = strcspn(mp, " \t\n");
        if (mp < line + llen && mlen == strlen(LIVE_MEDIUM_MOUNT) && strncmp(mp, LIVE_MEDIUM_MOUNT, mlen) == 0 &&
            slen > 5 && strncmp(line, "/dev/", 5) == 0 && slen < dev_len &&
            !(slen == 8 && strncmp(line, "/dev/shm", 8) == 0)) { /* live-boot's toram tmpfs, not a disk */
            memcpy(dev_out, line, slen);
            dev_out[slen] = '\0';
            return true;
        }
        line += llen;
        if (*line == '\n') line++;
    }
    return false;
}

bool usb_monitor_dev_matches_disk(const char *devname, const char *live_disk) {
    if (!devname || !live_disk) return false;
    if (strncmp(devname, "/dev/", 5) == 0) devname += 5;
    if (strncmp(live_disk, "/dev/", 5) == 0) live_disk += 5;
    size_t n = strlen(live_disk);
    if (n == 0 || strncmp(devname, live_disk, n) != 0) return false;
    const char *rest = devname + n;
    if (*rest == '\0') return true;
    /* nvme0n1 -> nvme0n1p1, mmcblk0 -> mmcblk0p1; sdb -> sdb1, sdb10 */
    if (isdigit((unsigned char)live_disk[n - 1])) {
        if (*rest != 'p') return false;
        rest++;
    }
    if (!*rest) return false;
    for (; *rest; rest++)
        if (!isdigit((unsigned char)*rest)) return false;
    return true;
}

/* Reads at most cap-1 bytes of path into buf as a string; false when unreadable. */
static bool read_text(const char *path, char *buf, size_t cap) {
    FILE *f = fopen(path, "re");
    if (!f) return false;
    size_t n = fread(buf, 1, cap - 1, f);
    buf[n] = '\0';
    fclose(f);
    return true;
}

/* Copies v[0..n) into out when it fits and every byte is in allowed; false otherwise. */
static bool copy_checked(char *out, size_t out_len, const char *v, size_t n, const char *allowed) {
    if (n == 0 || n >= out_len) return false;
    for (size_t i = 0; i < n; i++)
        if (!v[i] || !strchr(allowed, v[i])) return false;
    memcpy(out, v, n);
    out[n] = '\0';
    return true;
}

#define ALNUM "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"

bool usb_monitor_parse_meta(const char *text, size_t len, bootle_meta_t *out) {
    if (!text || !out) return false;
    memset(out, 0, sizeof(*out));
    size_t i = 0;
    while (i < len) {
        const char *line = text + i;
        const char *nl = memchr(line, '\n', len - i);
        size_t n = nl ? (size_t)(nl - line) : len - i;
        i += n + 1;
        if (n && line[n - 1] == '\r') n--;
        const char *eq = memchr(line, '=', n);
        if (!eq) continue;
        size_t k = (size_t)(eq - line), vn = n - k - 1;
        const char *v = eq + 1;
        if (k == 7 && memcmp(line, "version", 7) == 0) {
            if (!copy_checked(out->version, sizeof(out->version), v, vn, ALNUM ".-+~")) return false;
        } else if (k == 8 && memcmp(line, "iso_uuid", 8) == 0) {
            if (!copy_checked(out->iso_uuid, sizeof(out->iso_uuid), v, vn, ALNUM "-")) return false;
        } else if (k == 6 && memcmp(line, "schema", 6) == 0) {
            if (vn == 0 || vn > 3) return false;
            int s = 0;
            for (size_t j = 0; j < vn; j++) {
                if (v[j] < '0' || v[j] > '9') return false;
                s = s * 10 + (v[j] - '0');
            }
            out->schema = s;
        }
    }
    return out->version[0] || out->iso_uuid[0];
}

/* Keeps v's printable ASCII (0x20-0x7e), at most out_len - 1 bytes, then trims spaces: the rule bootle-ram-lock and bootle-ro
 * apply, so the pinned file and a fresh sysfs read compare equal. Device strings may carry terminal escapes. */
static void copy_printable(char *out, size_t out_len, const char *v, size_t n) {
    size_t o = 0, start = 0;
    for (size_t i = 0; i < n && o + 1 < out_len; i++)
        if (v[i] >= 0x20 && v[i] <= 0x7e) out[o++] = v[i];
    while (o > 0 && out[o - 1] == ' ') o--;
    while (start < o && out[start] == ' ') start++;
    memmove(out, out + start, o - start);
    out[o - start] = '\0';
}

bool usb_monitor_parse_hw_id(const char *text, size_t len, usb_hw_id_t *out) {
    if (!out) return false;
    memset(out, 0, sizeof(*out));
    if (!text) return false;
    size_t i = 0;
    while (i < len) {
        const char *line = text + i;
        const char *nl = memchr(line, '\n', len - i);
        size_t n = nl ? (size_t)(nl - line) : len - i;
        i += n + 1;
        const char *eq = memchr(line, '=', n);
        if (!eq) continue;
        size_t k = (size_t)(eq - line);
        char *dst = NULL;
        size_t cap = 0;
        if (k == 3 && memcmp(line, "vid", 3) == 0) dst = out->vid, cap = sizeof(out->vid);
        else if (k == 3 && memcmp(line, "pid", 3) == 0) dst = out->pid, cap = sizeof(out->pid);
        else if (k == 6 && memcmp(line, "serial", 6) == 0) dst = out->serial, cap = sizeof(out->serial);
        else if (k == 12 && memcmp(line, "manufacturer", 12) == 0) dst = out->manufacturer, cap = sizeof(out->manufacturer);
        else if (k == 7 && memcmp(line, "product", 7) == 0) dst = out->product, cap = sizeof(out->product);
        if (dst && !dst[0]) copy_printable(dst, cap, eq + 1, n - k - 1); /* the first line wins, as in bootle-ro */
    }
    return out->vid[0] && out->pid[0];
}

bool usb_monitor_read_disk_hw_id(const char *disk, const char *sys_block, usb_hw_id_t *out) {
    if (!out) return false;
    memset(out, 0, sizeof(*out));
    if (!disk || !sys_block) return false;
    if (strncmp(disk, "/dev/", 5) == 0) disk += 5;
    char name[64], path[PATH_MAX], cur[PATH_MAX];
    if (!copy_checked(name, sizeof(name), disk, strlen(disk), ALNUM)) return false;
    snprintf(path, sizeof(path), "%.3000s/%s/device", sys_block, name);
    if (!realpath(path, cur)) return false;
    /* scsi disk -> target -> host -> USB interface -> USB device: the device has idVendor; a virtio or SATA disk has none */
    for (int level = 0; level < 8 && strlen(cur) > 1; level++) {
        char vid[PATH_MAX + 32], pid[PATH_MAX + 32];
        snprintf(vid, sizeof(vid), "%s/idVendor", cur);
        snprintf(pid, sizeof(pid), "%s/idProduct", cur);
        if (access(vid, F_OK) == 0 && access(pid, F_OK) == 0) {
            const struct { const char *file; char *dst; size_t cap; } attrs[] = {
                {"idVendor", out->vid, sizeof(out->vid)}, {"idProduct", out->pid, sizeof(out->pid)},
                {"serial", out->serial, sizeof(out->serial)}, {"manufacturer", out->manufacturer, sizeof(out->manufacturer)},
                {"product", out->product, sizeof(out->product)}};
            for (size_t a = 0; a < sizeof(attrs) / sizeof(attrs[0]); a++) {
                snprintf(vid, sizeof(vid), "%s/%s", cur, attrs[a].file);
                FILE *f = fopen(vid, "re");
                if (!f) continue;
                char buf[256];
                size_t n = fread(buf, 1, sizeof(buf), f);
                fclose(f);
                copy_printable(attrs[a].dst, attrs[a].cap, buf, n);
            }
            if (out->vid[0] && out->pid[0]) return true;
            memset(out, 0, sizeof(*out));
            return false;
        }
        char *slash = strrchr(cur, '/');
        if (!slash) break;
        *slash = '\0';
    }
    return false;
}

bool usb_monitor_hw_matches(const usb_hw_id_t *orig, const usb_hw_id_t *cand) {
    return orig && cand && orig->vid[0] && orig->pid[0] && strcmp(orig->vid, cand->vid) == 0 &&
           strcmp(orig->pid, cand->pid) == 0 && (!orig->serial[0] || strcmp(orig->serial, cand->serial) == 0);
}

void usb_monitor_format_hw_label(const usb_hw_id_t *hw, char *out, size_t out_len) {
    if (!out || out_len == 0) return;
    out[0] = '\0';
    if (!hw || !hw->vid[0]) return;
    if (hw->manufacturer[0] || hw->product[0])
        snprintf(out, out_len, "%.63s%s%.63s (%.15s:%.15s)", hw->manufacturer, hw->manufacturer[0] && hw->product[0] ? " " : "",
                 hw->product, hw->vid, hw->pid);
    else
        snprintf(out, out_len, "%.15s:%.15s", hw->vid, hw->pid);
}

/* "v1.2.3-beta..." -> {1, 2, 3}; a missing patch is 0. */
static bool parse_semver(const char *s, unsigned long v[3]) {
    if (*s == 'v') s++;
    for (int part = 0; part < 3; part++) {
        v[part] = 0;
        if (part == 2 && *s != '.') return true;
        if (part && *s++ != '.') return false;
        if (!isdigit((unsigned char)*s)) return false;
        for (int d = 0; isdigit((unsigned char)*s); s++)
            if (++d > 6) return false;
            else v[part] = v[part] * 10 + (unsigned long)(*s - '0');
    }
    return true;
}

usb_compat_t usb_monitor_compare_meta(const bootle_meta_t *ram, const bootle_meta_t *usb) {
    if (!ram || !usb) return USB_COMPAT_UNKNOWN;
    if (ram->iso_uuid[0] && strcmp(ram->iso_uuid, usb->iso_uuid) == 0) return USB_COMPAT_EXACT;
    if (ram->schema > 0 && usb->schema > ram->schema) return USB_COMPAT_INCOMPATIBLE;
    unsigned long r[3], u[3];
    if (!parse_semver(ram->version, r) || !parse_semver(usb->version, u)) return USB_COMPAT_UNKNOWN;
    for (int i = 0; i < 3; i++)
        if (u[i] != r[i]) return u[i] < r[i] ? USB_COMPAT_OLDER : USB_COMPAT_NEWER;
    return ram->iso_uuid[0] && usb->iso_uuid[0] ? USB_COMPAT_OLDER : USB_COMPAT_UNKNOWN;
}

/* /dev/sdb1 -> "sdb": the parent sysfs directory of a partition, else the name with its partition suffix cut. */
static void whole_disk_of(const char *dev, char *out, size_t out_len) {
    char real[PATH_MAX], path[PATH_MAX];
    const char *name = strrchr(dev, '/');
    name = name ? name + 1 : dev;
    snprintf(out, out_len, "%s", name);
    snprintf(path, sizeof(path), "/sys/class/block/%.200s", name);
    if (realpath(path, real)) {
        char part[PATH_MAX + 16];
        snprintf(part, sizeof(part), "%s/partition", real);
        if (access(part, F_OK) != 0) return;
        char *slash = strrchr(real, '/');
        if (slash) *slash = '\0';
        slash = strrchr(real, '/');
        if (slash && slash[1]) snprintf(out, out_len, "%s", slash + 1);
        return;
    }
    size_t n = strlen(out);
    while (n > 0 && isdigit((unsigned char)out[n - 1])) n--;
    if (n == strlen(out)) return;
    if (n > 1 && out[n - 1] == 'p' && isdigit((unsigned char)out[n - 2])) n--; /* nvme0n1p1, mmcblk0p1 */
    out[n] = '\0';
}

/* Reads /proc/cmdline and /proc/mounts: the live mode, and the medium's whole disk into live_disk_out ("" if unknown). */
static live_medium_mode_t usb_monitor_detect_live_medium(char *live_disk_out, size_t live_disk_len) {
    if (!live_disk_out || live_disk_len == 0) return LIVE_MEDIUM_NONE;
    live_disk_out[0] = '\0';
    static char text[65536]; /* /proc/mounts: a live system has a few dozen lines */
    char dev[PATH_MAX] = "";
    bool toram = read_text("/proc/cmdline", text, 4096) && usb_monitor_cmdline_has_toram(text);
    bool mounted = read_text("/proc/mounts", text, sizeof(text)) && usb_monitor_parse_live_mount(text, dev, sizeof(dev));
    /* toram: live-boot may move a RAM copy onto /run/live/medium; the ISO label still names the stick. */
    if (!mounted && toram && realpath(LIVE_ISO_LABEL_LINK, dev)) mounted = true;
    if (mounted) whole_disk_of(dev, live_disk_out, live_disk_len);
    if (toram) return LIVE_MEDIUM_TORAM;
    return mounted ? LIVE_MEDIUM_BACKED : LIVE_MEDIUM_NONE;
}

bool usb_monitor_find_disk_uuid(const char *uuid_dir, const char *live_disk, char *out, size_t out_len) {
    if (!uuid_dir || !live_disk || !live_disk[0] || !out || out_len == 0) return false;
    DIR *d = opendir(uuid_dir);
    if (!d) return false;
    char best[48] = "", path[PATH_MAX], real[PATH_MAX], name[sizeof(best)];
    for (struct dirent *e; (e = readdir(d)) != NULL;) {
        if (!copy_checked(name, sizeof(name), e->d_name, strlen(e->d_name), ALNUM "-")) continue;
        snprintf(path, sizeof(path), "%s/%s", uuid_dir, name);
        if (!realpath(path, real)) continue;
        const char *base = strrchr(real, '/');
        /* lowest name wins, so readdir order does not pick between partitions of one stick */
        if (usb_monitor_dev_matches_disk(base ? base + 1 : real, live_disk) && (!best[0] || strcmp(name, best) < 0))
            memcpy(best, name, sizeof(best));
    }
    closedir(d);
    if (!best[0] || strlen(best) >= out_len) return false;
    snprintf(out, out_len, "%s", best);
    return true;
}

int usb_monitor_open(usb_monitor_t *mon) {
    if (!mon) return -1;
    memset(mon, 0, sizeof(*mon));
    mon->fd = -1;
    mon->live_mode = usb_monitor_detect_live_medium(mon->live_disk, sizeof(mon->live_disk));
    mon->live_present = mon->live_disk[0] != '\0';
    char meta[512];
    bootle_meta_t m;
    if (read_text("/etc/bootle-meta", meta, sizeof(meta)) && usb_monitor_parse_meta(meta, strlen(meta), &m) && m.iso_uuid[0])
        memcpy(mon->ram_uuid, m.iso_uuid, sizeof(mon->ram_uuid));
    else if (read_text("/etc/bootle-live.uuid", meta, sizeof(meta))) {
        meta[strcspn(meta, "\r\n")] = '\0';
        if (!copy_checked(mon->ram_uuid, sizeof(mon->ram_uuid), meta, strlen(meta), ALNUM "-")) mon->ram_uuid[0] = '\0';
    }
    /* Rufus / setup_usb.sh FAT32 sticks have a volume serial, not the ISO UUID: match the stick by that instead */
    char uuid_path[PATH_MAX];
    snprintf(uuid_path, sizeof(uuid_path), "%s/%s", DISK_BY_UUID_DIR, mon->ram_uuid);
    if (mon->live_mode == LIVE_MEDIUM_TORAM && mon->live_disk[0] && mon->ram_uuid[0] && access(uuid_path, F_OK) != 0)
        usb_monitor_find_disk_uuid(DISK_BY_UUID_DIR, mon->live_disk, mon->ram_uuid, sizeof(mon->ram_uuid));
    char hw[1024];
    if (!(read_text(BOOT_USB_ID_FILE, hw, sizeof(hw)) && usb_monitor_parse_hw_id(hw, strlen(hw), &mon->orig_hw)) &&
        mon->live_disk[0])
        usb_monitor_read_disk_hw_id(mon->live_disk, SYS_BLOCK_DIR, &mon->orig_hw);

    int fd = socket(AF_NETLINK, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, NETLINK_KOBJECT_UEVENT);
    if (fd < 0) return -1;
    struct sockaddr_nl sa;
    memset(&sa, 0, sizeof(sa));
    sa.nl_family = AF_NETLINK;
    sa.nl_groups = 1; /* kernel uevents, not udev's re-broadcast */
    if (bind(fd, (struct sockaddr *)&sa, sizeof(sa)) != 0) {
        close(fd);
        return -1;
    }
    mon->fd = fd;
    return 0;
}

void usb_monitor_close(usb_monitor_t *mon) {
    if (!mon) return;
    if (mon->fd >= 0) close(mon->fd);
    mon->fd = -1;
}

void usb_monitor_apply_event(usb_monitor_t *mon, const usb_uevent_t *ev, bool *drives_changed, bool *live_removed,
                             bool *live_reinserted) {
    if (!mon || !ev) return;
    if (drives_changed) *drives_changed = true;
    /* change: media re-inserted into the same device (VM optical drive, card reader) */
    if ((ev->action == USB_EVT_ADD || ev->action == USB_EVT_CHANGE) && mon->live_mode == LIVE_MEDIUM_TORAM &&
        !mon->live_present)
        mon->relabel_pending = true;
    /* A stick re-plugged under a new name (sdc) is found by its ISO label in usb_monitor_check_relabel. */
    if (!mon->live_disk[0] || !usb_monitor_dev_matches_disk(ev->devname, mon->live_disk)) return;
    if (ev->action == USB_EVT_REMOVE && mon->live_present) {
        mon->live_present = false;
        if (live_removed) *live_removed = true;
    } else if (ev->action == USB_EVT_ADD && mon->live_mode == LIVE_MEDIUM_TORAM && !mon->live_present &&
               !mon->ram_uuid[0] && !mon->orig_hw.vid[0] && strcmp(ev->devname, mon->live_disk) == 0) {
        /* with a known ISO UUID the name proves nothing (another stick can be sdb): check_relabel decides */
        /* backed: the dead squashfs loop is not remounted, so a re-plug never clears the warning */
        mon->live_present = true;
        if (live_reinserted) *live_reinserted = true;
    }
}

/* Lowest-named disk under sys_block (no loop, ram, zram, dm-) whose USB hardware matches orig, copied to out. */
static bool find_hw_disk(const char *sys_block, const usb_hw_id_t *orig, char *out, size_t out_len) {
    DIR *d = opendir(sys_block);
    if (!d) return false;
    char best[64] = "";
    usb_hw_id_t hw;
    for (struct dirent *e; (e = readdir(d)) != NULL;) {
        const char *n = e->d_name;
        size_t len = strlen(n);
        if (n[0] == '.' || len >= sizeof(best) || strncmp(n, "loop", 4) == 0 || strncmp(n, "ram", 3) == 0 ||
            strncmp(n, "zram", 4) == 0 || strncmp(n, "dm-", 3) == 0)
            continue;
        if (usb_monitor_read_disk_hw_id(n, sys_block, &hw) && usb_monitor_hw_matches(orig, &hw) &&
            (!best[0] || strcmp(n, best) < 0))
            memcpy(best, n, len + 1);
    }
    closedir(d);
    if (!best[0] || strlen(best) >= out_len) return false;
    memcpy(out, best, strlen(best) + 1);
    return true;
}

/* dev is another Bootle USB (bootle-ro keeps it read-only): flag it once per stick, with its USB hardware label. */
static void flag_foreign(usb_monitor_t *mon, const char *dev, const char *sys_block) {
    char disk[sizeof(mon->foreign_disk)];
    whole_disk_of(dev, disk, sizeof(disk));
    if (!disk[0] || strcmp(disk, mon->foreign_disk) == 0) return;
    memcpy(mon->foreign_disk, disk, sizeof(disk));
    usb_hw_id_t hw;
    usb_monitor_read_disk_hw_id(disk, sys_block, &hw);
    usb_monitor_format_hw_label(&hw, mon->foreign_hw_label, sizeof(mon->foreign_hw_label));
    mon->foreign_bootle_usb = true;
}

static bool take_live_disk(usb_monitor_t *mon, const char *disk, bool *live_reinserted) {
    if (!disk[0]) return false;
    mon->foreign_disk[0] = '\0';
    memcpy(mon->live_disk, disk, strlen(disk) + 1);
    mon->live_present = true;
    mon->relabel_pending = false;
    if (live_reinserted) *live_reinserted = true;
    return true;
}

bool usb_monitor_check_relabel(usb_monitor_t *mon, const char *uuid_dir, const char *label_link, const char *sys_block,
                               bool *live_reinserted) {
    if (!mon || !uuid_dir || !label_link || mon->live_mode != LIVE_MEDIUM_TORAM || mon->live_present || !mon->relabel_pending)
        return false;
    char path[PATH_MAX], dev[PATH_MAX], disk[sizeof(mon->live_disk)];
    snprintf(path, sizeof(path), "%s/%s", uuid_dir, mon->ram_uuid);
    bool by_uuid = mon->ram_uuid[0] && realpath(path, dev);
    if (mon->orig_hw.vid[0]) {
        /* Two sticks of one ISO share the UUID link and udev links whichever came last: the hardware decides. */
        if (sys_block && find_hw_disk(sys_block, &mon->orig_hw, disk, sizeof(disk)))
            return take_live_disk(mon, disk, live_reinserted);
        if (by_uuid || realpath(label_link, dev)) flag_foreign(mon, dev, sys_block); /* clone, spoof or another build */
        else mon->foreign_disk[0] = '\0';
        return false;
    }
    if (!by_uuid) {
        if (!realpath(label_link, dev)) {
            mon->foreign_disk[0] = '\0';
            return false;
        }
        if (mon->ram_uuid[0]) { /* another Bootle USB: bootle-ro keeps it read-only; report it once */
            flag_foreign(mon, dev, sys_block);
            return false;
        }
    }
    whole_disk_of(dev, disk, sizeof(disk));
    return take_live_disk(mon, disk, live_reinserted);
}

int usb_monitor_poll(usb_monitor_t *mon, bool *drives_changed, bool *live_removed, bool *live_reinserted) {
    if (!mon || mon->fd < 0) return 0;
    int events = 0;
    char buf[8192];
    for (int guard = 0; guard < 256; guard++) {
        struct sockaddr_nl from;
        socklen_t flen = sizeof(from);
        memset(&from, 0, sizeof(from));
        ssize_t n = recvfrom(mon->fd, buf, sizeof(buf), MSG_DONTWAIT | MSG_TRUNC, (struct sockaddr *)&from, &flen);
        if (n < 0) {
            if (errno == EINTR) continue;
            if (errno != ENOBUFS) break; /* EAGAIN: drained */
            /* Events lost: rescan anyway, and ask sysfs whether the live disk is still there. */
            if (drives_changed) *drives_changed = true;
            if (mon->live_mode == LIVE_MEDIUM_TORAM && !mon->live_present) mon->relabel_pending = true;
            if (mon->live_disk[0]) {
                char path[128];
                snprintf(path, sizeof(path), "/sys/class/block/%.60s", mon->live_disk);
                usb_uevent_t ev = {.action = access(path, F_OK) == 0 ? USB_EVT_ADD : USB_EVT_REMOVE};
                snprintf(ev.subsystem, sizeof(ev.subsystem), "block");
                snprintf(ev.devname, sizeof(ev.devname), "%s", mon->live_disk);
                usb_monitor_apply_event(mon, &ev, drives_changed, live_removed, live_reinserted);
            }
            continue;
        }
        /* Only the kernel (pid 0) is trusted; a truncated datagram is dropped. */
        if (flen < sizeof(from) || from.nl_pid != 0 || (size_t)n > sizeof(buf)) continue;
        usb_uevent_t ev;
        if (!usb_monitor_parse_uevent(buf, (size_t)n, &ev)) continue;
        events++;
        usb_monitor_apply_event(mon, &ev, drives_changed, live_removed, live_reinserted);
    }
    /* Armed by an add, checked every poll until found: udev makes the link after the kernel add has been read.
     * Not before an add: mid-unplug the link can still name the whole disk (isohybrid) between partition removes. */
    usb_monitor_check_relabel(mon, DISK_BY_UUID_DIR, LIVE_ISO_LABEL_LINK, SYS_BLOCK_DIR, live_reinserted);
    return events;
}
