/**
 * @file forensic_scan.h
 * @brief Orchestrates every detection engine against one target and computes an honest verdict.
 */
#ifndef BOOTLE_FORENSIC_SCAN_H
#define BOOTLE_FORENSIC_SCAN_H

#include "bootle.h"
#include "case_reporter.h"
#include "mbr_auditor.h"
#include "uefi_analyzer.h"
#include "kernel_inspector.h"
#include "initramfs_auditor.h"
#include "preload_scanner.h"
#include "pkg_integrity.h"
#include "inspect.h"
#include "windows_boot.h"
#include "baseline.h"

#include <limits.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef enum { SCAN_MOD_MBR, SCAN_MOD_UEFI, SCAN_MOD_KERNEL, SCAN_MOD_INITRAMFS, SCAN_MOD_PRELOAD, SCAN_MOD_PKG, SCAN_MOD_WINBOOT, SCAN_MOD_COUNT } scan_module_id_t;
_Static_assert(sizeof(((forensic_case_summary_t *)0)->module_status) / sizeof(((forensic_case_summary_t *)0)->module_status[0]) == SCAN_MOD_COUNT,
               "forensic_case_summary_t.module_status must hold one entry per scan module");
typedef enum { SCAN_STATUS_NOT_RUN, SCAN_STATUS_OK, SCAN_STATUS_ERROR, SCAN_STATUS_SKIPPED, SCAN_STATUS_NA } scan_status_t;
/* SKIPPED = could have run but did not (disabled, no raw device, unsupported package db): verdict INCOMPLETE.
   NA = does not apply to this target (Windows engine on Linux, no initramfs, no ESP): verdict unaffected. */
#define SCAN_HEAD_BYTES (1024 * 1024) /* LBA 0-2047: MBR, GPT, VBR or superblock */

/* SUSPICIOUS: findings, all MEDIUM or lower; THREATS needs one HIGH or CRITICAL. */
typedef enum { SCAN_VERDICT_CLEAN, SCAN_VERDICT_THREATS, SCAN_VERDICT_INCOMPLETE, SCAN_VERDICT_SUSPICIOUS } scan_verdict_t;

typedef struct forensic_scan_report {
    char target_dev[128];
    char target_fs[32];                 /* superblock magic of target_dev; "" if unknown */
    char scan_root[256];
    bool mounted;                       /* we mounted target_dev at scan_root */
    bootle_error_t mount_err;            /* BOOTLE_OK if rootfs available */
    scan_status_t status[SCAN_MOD_COUNT];
    bootle_error_t err[SCAN_MOD_COUNT];
    char note[SCAN_MOD_COUNT][96];      /* human reason for SKIPPED/ERROR; may also annotate OK */
    char esp_dev[PATH_MAX];             /* ESP audited by the UEFI engine (a directory or a device), "" if none */
    bool esp_is_dir;                    /* esp_dev is a mounted directory, not a device to mount */
    mbr_scan_result_t mbr;
    uefi_scan_result_t uefi;
    kernel_scan_result_t kernel;
    initramfs_scan_result_t initramfs;
    preload_scan_result_t preload;
    pkg_scan_result_t pkg;
    winboot_scan_result_t winboot;
    int total_threats;
    scan_verdict_t verdict;
    bool bodyfile_written;      /* forensic_scan_set_bodyfile path holds the target timeline */
    bool hashlist_written;      /* forensic_scan_set_hashlist path holds the executable hashes */
    bool firmware_ran;          /* device mode only; describes this machine, never the verdict */
    firmware_report_t firmware;
    int quarantined;            /* files exported to quarantine_zip; -1 when the archive could not be finished */
    char quarantine_zip[512];   /* "" when quarantine was off or nothing was flagged */
    char measured_note[160];    /* Windows: ESP boot manager against the last saved boot log; "" when not checked */
    inspect_sample_t inspect;   /* first flagged file, read before unmount; path "" when none */
    char head_before[65];       /* SHA-256 of the target's first SCAN_HEAD_BYTES before mounting; "" when unreadable */
    char head_after[65];        /* the same after unmounting: equal proves the scan wrote nothing there */
    char target_os[128];        /* installed OS from os-release or the SOFTWARE hive; "" when unknown */
    char target_os_version[64]; /* VERSION_ID, or Windows DisplayVersion/ReleaseId */
    char target_os_build[64];   /* "kernel <ver>" from /lib/modules, or Windows CurrentBuild.UBR */
} forensic_scan_report_t;

/* step is 1..SCAN_MOD_COUNT, called before each module runs. */
typedef void (*forensic_scan_progress_cb)(int step, int total, const char *msg, void *user);

/* target_dev: raw device (may be NULL when rootfs_dir is given).
 * rootfs_dir: already-available root directory to inspect (e.g. -s path); when NULL, target_dev is mounted RO at
 *   /tmp/bootle_scan_target via disk_mount_ro(target_dev, ..., NULL) and unmounted at the end.
 * UEFI: <root>/boot/efi if it holds EFI files, else the ESP on target_dev's disk (GPT/MBR lookup) mounted RO at
 *   /tmp/bootle_esp_target and unmounted after the scan; no ESP anywhere -> UEFI SKIPPED.
 * enabled: NULL = all enabled. Disabled modules -> SKIPPED, note "disabled".
 * quarantine_dir: NULL = off; else every flagged file (MBR: first 1 MiB of target_dev) is exported to an
 *   encrypted ZIP in this existing directory before the target is unmounted (see quarantine.h).
 * out: caller-allocated (it is large; heap-allocate it). Returns BOOTLE_OK when the scan ran (whatever the verdict),
 * BOOTLE_ERR_INVALID_ARG if both target_dev and rootfs_dir are NULL or out is NULL. */
bootle_error_t forensic_scan_run(const char *target_dev, const char *rootfs_dir, const bool *enabled,
                                const char *quarantine_dir, forensic_scan_progress_cb cb, void *user,
                                forensic_scan_report_t *out);
/* b non-NULL: later scans also hash the boot chain into b (first 1 MiB of the device, <root>/boot, an auto-found
 * ESP, Windows core files) before unmounting. NULL turns it off. Not thread-safe; set it before the scan. */
void forensic_scan_set_baseline(baseline_t *b);
/* Next scans also write a TSK bodyfile of the target root to path (NULL: none). */
void forensic_scan_set_bodyfile(const char *path);
/* Next scans also write SHA-256 of every executable file under the target root to path (NULL: none). */
void forensic_scan_set_hashlist(const char *path);
const char *forensic_scan_module_name(scan_module_id_t id);
const char *forensic_scan_status_str(scan_status_t s);
const char *forensic_scan_verdict_str(scan_verdict_t v);
/* Verdict of a finished report: findings first (any HIGH or CRITICAL: THREATS, else SUSPICIOUS), then coverage. */
scan_verdict_t forensic_scan_verdict(const forensic_scan_report_t *r);
/* Threats found by one module. */
int forensic_scan_module_threats(const forensic_scan_report_t *r, scan_module_id_t id);
/* One finding of any engine, flattened for listing. Engines without a severity report CRITICAL. */
typedef struct {
    scan_module_id_t engine;
    bootle_severity_t severity;
    char name[96];
    char where[300];    /* file path, or device and LBA */
    char rule[160];     /* rule id, matched pattern, symbol or reason */
    char hash[80];      /* "" when none */
    char detail[256];
} scan_finding_t;
/* Findings stored in r (engine order); the i-th is copied by forensic_scan_finding, false past the end. */
int forensic_scan_finding_count(const forensic_scan_report_t *r);
bool forensic_scan_finding(const forensic_scan_report_t *r, int i, scan_finding_t *out);
/* Fill a case summary from a finished report (timestamp = now UTC).
 * case_id NULL: CASE-<UTC time>; examiner NULL: $USER, else "unknown". */
/* Installed OS of a target root: Linux os-release + newest /lib/modules entry, or the Windows SOFTWARE hive.
 * Every file is resolved inside root and read bounded, O_NOFOLLOW; outputs are printable ASCII, "" when unknown. */
void forensic_detect_target_os(const char *root, bool is_windows, char *os, size_t os_cap, char *ver, size_t ver_cap,
                               char *build, size_t build_cap);
/* This machine's DMI system/board, CPU, RAM and BIOS fields into sum (other fields untouched).
 * NULL paths: /sys/class/dmi/id, /proc/cpuinfo, /proc/meminfo. Missing files leave fields "" / 0. */
void forensic_collect_host_profile(const char *dmi_dir, const char *cpuinfo_path, const char *meminfo_path,
                                   forensic_case_summary_t *sum);
void forensic_scan_fill_case_summary(const forensic_scan_report_t *r, const char *case_id, const char *examiner,
                                     forensic_case_summary_t *sum);

#ifdef __cplusplus
}
#endif

#endif /* BOOTLE_FORENSIC_SCAN_H */
