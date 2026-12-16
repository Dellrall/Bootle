/**
 * @file usb_monitor.h
 * @brief Block-device hotplug monitor (kernel uevents over netlink) and Live USB medium tracking.
 */
#ifndef BOOTLE_USB_MONITOR_H
#define BOOTLE_USB_MONITOR_H

#include <stdbool.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef enum { USB_EVT_NONE = 0, USB_EVT_ADD, USB_EVT_REMOVE, USB_EVT_CHANGE } usb_event_action_t;

/* How the live system reads its root: not a live boot, copied to RAM (toram), or still backed by the USB. */
typedef enum { LIVE_MEDIUM_NONE = 0, LIVE_MEDIUM_TORAM, LIVE_MEDIUM_BACKED } live_medium_mode_t;

typedef struct {
    usb_event_action_t action;
    char subsystem[32];
    char devtype[32];
    char devname[64];   /* kernel name without /dev/, e.g. "sdb1"; never holds '/' */
} usb_uevent_t;

/* A foreign Bootle USB against the running (RAM) build, from their bootle-meta files. */
typedef enum { USB_COMPAT_EXACT = 0, USB_COMPAT_OLDER, USB_COMPAT_NEWER, USB_COMPAT_INCOMPATIBLE, USB_COMPAT_UNKNOWN } usb_compat_t;

/* /etc/bootle-meta, /live/bootle-meta: "version=", "schema=", "iso_uuid=" lines (build_iso.sh). */
typedef struct {
    char version[32];
    int schema;         /* 0 when absent */
    char iso_uuid[48];  /* [A-Za-z0-9-] only, so safe in a /dev/disk/by-uuid path */
} bootle_meta_t;

typedef struct {
    int fd;                     /* netlink socket, -1 when unavailable */
    live_medium_mode_t live_mode;
    char live_disk[64];         /* whole disk the live medium is on, e.g. "sdb"; "" if unknown */
    bool live_present;
    bool relabel_pending;       /* toram, live USB gone, a block add/change seen: look for the label link */
    char ram_uuid[48];          /* this build's ISO UUID (/etc/bootle-meta or /etc/bootle-live.uuid); "" if unknown */
    bool foreign_bootle_usb;    /* toram: a BOOTLE_LIVE stick with another ISO UUID appeared; the caller clears it */
    char foreign_disk[64];      /* that stick's whole disk, e.g. "sdc"; "" once its label is gone */
} usb_monitor_t;

/** Parses bootle-meta text (bounded by len; unknown keys ignored). False when a known key has a bad value
 *  or neither version nor iso_uuid is present. */
bool usb_monitor_parse_meta(const char *text, size_t len, bootle_meta_t *out);

/** Same iso_uuid -> EXACT; higher schema -> INCOMPATIBLE; then major.minor.patch of usb vs ram -> OLDER / NEWER;
 *  equal versions of another build -> OLDER; unparsable -> UNKNOWN. */
usb_compat_t usb_monitor_compare_meta(const bootle_meta_t *ram, const bootle_meta_t *usb);

/** Parses one kernel uevent datagram (NUL-separated KEY=VALUE, any header token ignored).
 *  True for a block add/remove/change with a usable DEVNAME that is not loop/ram/zram. */
bool usb_monitor_parse_uevent(const char *buf, size_t len, usb_uevent_t *out);

/** True when cmdline holds the live-boot token "toram" (or "toram=..."). */
bool usb_monitor_cmdline_has_toram(const char *cmdline);

/** Finds the /run/live/medium mount in /proc/mounts text; copies its /dev source to dev_out. */
bool usb_monitor_parse_live_mount(const char *mounts_content, char *dev_out, size_t dev_len);

/** True when devname (with or without /dev/) is live_disk itself or one of its partitions. */
bool usb_monitor_dev_matches_disk(const char *devname, const char *live_disk);

/** Lowest-named uuid_dir entry ([A-Za-z0-9-] only) that resolves to live_disk or one of its partitions, copied to out.
 *  False (out untouched) when none. */
bool usb_monitor_find_disk_uuid(const char *uuid_dir, const char *live_disk, char *out, size_t out_len);

/** Detects the live medium and opens the uevent socket. Returns 0, or -1 with mon->fd = -1 (no netlink, no rights). */
int usb_monitor_open(usb_monitor_t *mon);
void usb_monitor_close(usb_monitor_t *mon);

/** Drains pending uevents without blocking, then checks the toram label link after a block add. Sets (never clears) the flags;
 *  returns the number of block events. A backed-mode re-plug never sets live_reinserted. */
int usb_monitor_poll(usb_monitor_t *mon, bool *drives_changed, bool *live_removed, bool *live_reinserted);

/** toram, live USB gone, relabel_pending (a block add or lost events since): when uuid_dir/<ram_uuid> resolves (or, with no
 *  ram_uuid, label_link /dev/disk/by-label/BOOTLE_LIVE), takes its whole disk as mon->live_disk (it may come back as sdc, not sdb),
 *  marks it present and sets *live_reinserted. A label without this build's UUID is another Bootle USB: sets foreign_bootle_usb. */
bool usb_monitor_check_relabel(usb_monitor_t *mon, const char *uuid_dir, const char *label_link, bool *live_reinserted);

/** Applies one parsed event to mon's live state and the flags (what usb_monitor_poll does per event). */
void usb_monitor_apply_event(usb_monitor_t *mon, const usb_uevent_t *ev, bool *drives_changed, bool *live_removed,
                             bool *live_reinserted);

#ifdef __cplusplus
}
#endif

#endif /* BOOTLE_USB_MONITOR_H */
