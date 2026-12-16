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
            slen > 5 && strncmp(line, "/dev/", 5) == 0 && slen < dev_len) {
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
               !mon->ram_uuid[0] && strcmp(ev->devname, mon->live_disk) == 0) {
        /* with a known ISO UUID the name proves nothing (another stick can be sdb): check_relabel decides */
        /* backed: the dead squashfs loop is not remounted, so a re-plug never clears the warning */
        mon->live_present = true;
        if (live_reinserted) *live_reinserted = true;
    }
}

bool usb_monitor_check_relabel(usb_monitor_t *mon, const char *uuid_dir, const char *label_link, bool *live_reinserted) {
    if (!mon || !uuid_dir || !label_link || mon->live_mode != LIVE_MEDIUM_TORAM || mon->live_present || !mon->relabel_pending)
        return false;
    char path[PATH_MAX], dev[PATH_MAX], disk[sizeof(mon->live_disk)];
    snprintf(path, sizeof(path), "%s/%s", uuid_dir, mon->ram_uuid);
    if (!mon->ram_uuid[0] || !realpath(path, dev)) {
        if (!realpath(label_link, dev)) {
            mon->foreign_disk[0] = '\0';
            return false;
        }
        if (mon->ram_uuid[0]) { /* another Bootle USB: bootle-ro keeps it read-only; report it once */
            whole_disk_of(dev, disk, sizeof(disk));
            if (disk[0] && strcmp(disk, mon->foreign_disk) != 0) {
                memcpy(mon->foreign_disk, disk, sizeof(disk));
                mon->foreign_bootle_usb = true;
            }
            return false;
        }
    }
    whole_disk_of(dev, disk, sizeof(disk));
    if (!disk[0]) return false;
    mon->foreign_disk[0] = '\0';
    memcpy(mon->live_disk, disk, sizeof(disk));
    mon->live_present = true;
    mon->relabel_pending = false;
    if (live_reinserted) *live_reinserted = true;
    return true;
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
    usb_monitor_check_relabel(mon, DISK_BY_UUID_DIR, LIVE_ISO_LABEL_LINK, live_reinserted);
    return events;
}
