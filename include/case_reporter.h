/**
 * @file case_reporter.h
 * @brief Structured cryptographic forensic case report generator (JSON, Markdown & HTML).
 */
#ifndef BOOTLE_CASE_REPORTER_H
#define BOOTLE_CASE_REPORTER_H

#include "bootle.h"
#include "firmware_auditor.h"

#include <stdbool.h>
#include <stdint.h>

struct forensic_scan_report;

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    char case_id[64];
    char timestamp[32];
    char target_disk[128];
    char target_fs[32];
    char examiner[64];
    char evidence_number[64];         /**< "" if not given */
    char notes[256];                  /**< "" if not given */
    char target_model[64];            /**< Disk model from sysfs; "" if unknown */
    char target_serial[64];           /**< Disk serial from sysfs; "" if unknown */
    int mbr_threats_count;
    int kernel_threats_count;
    int uefi_threats_count;
    int initramfs_threats_count;
    int preload_threats_count;
    int pkg_threats_count;
    int winboot_threats_count;
    char verdict[16];                 /**< "CLEAN" / "THREATS" / "SUSPICIOUS" / "INCOMPLETE" */
    char module_status[7][16];        /**< Per-module status, indexed by scan_module_id_t */
    int total_threats;
    char highest_severity[16];
    bool firmware_ran;                /**< Host firmware audit ran (device mode only) */
    firmware_report_t firmware;       /**< Machine running Bootle; not part of the verdict */
    char head_before[65];             /**< SHA-256 of the target's first 1 MiB before the scan; "" if not hashed */
    char head_after[65];              /**< The same after the scan */
    char volatility_file[128];        /**< --volatility input; "" if none */
    int volatility_rows;              /**< Suspicious rows in it; -1 if unreadable */
    char module_note[7][96];          /**< Per-module reason (mount error, skip cause); "" if none */
    char target_os[128];              /**< Installed OS on the target; "" if unknown */
    char target_os_version[64];
    char target_os_build[64];
    char host_system[128];            /**< Machine running Bootle: DMI vendor + product (or board); "" if unknown */
    char host_cpu[128];               /**< CPU model and thread count */
    uint64_t host_ram_mib;            /**< MemTotal in MiB; 0 if unknown */
    char host_bios_vendor[64];
    char host_bios_version[64];
    char host_bios_date[32];
    const struct forensic_scan_report *scan; /**< Source of the per-finding list; NULL lists none */
} forensic_case_summary_t;

/**
 * @brief Generate a machine-readable JSON forensic case report.
 * @param summary Aggregated scan results.
 * @param output_dir Destination directory (e.g. /persistence/cases).
 * @param saved_path Output buffer to receive full filepath of generated report.
 * @param max_path Max buffer length.
 * @return BOOTLE_OK on success.
 */
bootle_error_t case_report_generate_json(const forensic_case_summary_t *summary,
                                        const char *output_dir,
                                        char *saved_path,
                                        size_t max_path);

/**
 * @brief Generate a human-readable Markdown forensic case report.
 * @param summary Aggregated scan results.
 * @param output_dir Destination directory (e.g. /persistence/cases).
 * @param saved_path Output buffer to receive full filepath of generated report.
 * @param max_path Max buffer length.
 * @return BOOTLE_OK on success.
 */
bootle_error_t case_report_generate_markdown(const forensic_case_summary_t *summary,
                                            const char *output_dir,
                                            char *saved_path,
                                            size_t max_path);

/**
 * @brief Generate a self-contained, offline, print-friendly HTML forensic case report (case_<id>.html), sealed and
 *        signed like the JSON and Markdown reports. Every report string is HTML-escaped.
 * @param summary Aggregated scan results.
 * @param output_dir Destination directory (e.g. /persistence/cases).
 * @param saved_path Output buffer to receive full filepath of generated report.
 * @param max_path Max buffer length.
 * @return BOOTLE_OK on success.
 */
bootle_error_t case_report_generate_html(const forensic_case_summary_t *summary,
                                        const char *output_dir,
                                        char *saved_path,
                                        size_t max_path);

/**
 * @brief Compute SHA-256 integrity seal for an exported case report, written as <report>.sha256, and sign it:
 *        <report>.sig holds a raw Ed25519 signature by this USB's report key (made on first use in the key folder,
 *        /persistence/keys by default) and bootle_report_key.pub beside the report holds its public key. With no
 *        key folder the report is sealed but not signed.
 * @param report_path Full path to exported report.
 * @param sha256_seal 65-byte buffer to receive hex digest.
 * @return BOOTLE_OK on success.
 */
bootle_error_t case_report_sign_and_seal(const char *report_path, char sha256_seal[65]);

/** @brief Folder that holds the report signing key (NULL restores /persistence/keys); for tests. */
void case_report_set_key_dir(const char *dir);

/** @brief Override mountinfo file and required mountpoint for the signing key (NULL restores defaults); for tests. */
void case_report_set_mount_check(const char *mountinfo_path, const char *mountpoint);

#ifdef __cplusplus
}
#endif

#endif /* BOOTLE_CASE_REPORTER_H */
