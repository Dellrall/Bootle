/**
 * @file kernel_inspector.h
 * @brief Offline forensic analyzer for Linux kernel images (vmlinuz) and LKMs (.ko).
 */
#ifndef BOOTLE_KERNEL_INSPECTOR_H
#define BOOTLE_KERNEL_INSPECTOR_H

#include "bootle.h"
#include "elf_analyzer.h"

#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define MAX_KERNEL_THREATS 64

typedef struct {
    char threat_name[64];
    char file_path[256];
    char sha256[65];
    char detection_rule[64];
    char matched_symbol[64];
    uint64_t symbol_offset;
    bootle_severity_t severity;
    char description[256];
} kernel_threat_finding_t;

typedef struct {
    int modules_scanned;
    int files_unreadable; /**< modules, directories and links that could not be inspected */
    int threats_detected;
    kernel_threat_finding_t findings[MAX_KERNEL_THREATS];
} kernel_scan_result_t;

/**
 * @brief Inspect a single Linux Kernel Module (.ko) ELF file for rootkit hooks.
 * @param ko_path Filepath to the .ko module.
 * @param result Output structure to record findings.
 * @return BOOTLE_OK on success, negative error code on failure.
 */
bootle_error_t kernel_inspect_lkm_file(const char *ko_path, kernel_scan_result_t *result);

/** @brief True for a module's file name: .ko, .ko.xz, .ko.zst or .ko.gz. */
bool kernel_is_module_name(const char *name);

/**
 * @brief Inspect a module already in memory: symbol, modinfo and YARA rules. An unsigned module is not a finding here.
 * @param ko_path Name used in findings; its suffix selects the decompressor.
 * @param is_signed Set when a signature block ends the module.
 * @param sha256 Hex hash of the unpacked module; left alone when it could not be parsed.
 * @return BOOTLE_OK, BOOTLE_ERR_NOT_FOUND when the decompressor is missing, other negative codes on failure.
 */
bootle_error_t kernel_inspect_lkm_buffer(const char *ko_path, const uint8_t *data, size_t len, kernel_scan_result_t *result,
                                         bool *is_signed, char sha256[65]);

#define KERNEL_LKM_BATCH 64

/** One module of a batch: the caller sets the first three fields, the inspection the others. */
typedef struct {
    const char *path;    /**< names the module; its suffix selects the decompressor */
    const uint8_t *data; /**< the module's bytes, or NULL to read them from path */
    size_t len;

    bootle_error_t err; /**< as from kernel_inspect_lkm_buffer() */
    bool is_signed;
    char sha256[65]; /**< of the unpacked module; empty when it could not be parsed */
    kernel_scan_result_t found;
} kernel_lkm_job_t;

/**
 * @brief Inspect a batch of modules on several CPU cores. Each job has its own result, so nothing depends on timing.
 * @param missing_tools Decompressors found absent, kept between batches (0 at first): their modules are not tried again.
 */
void kernel_inspect_lkm_jobs(kernel_lkm_job_t *jobs, int count, unsigned *missing_tools);

/**
 * @brief Recursively scan a target /lib/modules/ directory.
 * @param root Target root that module symlinks resolve inside; NULL uses @p lib_modules_dir.
 * @param lib_modules_dir Target rootfs /lib/modules directory path.
 * @param result Output structure to record findings.
 * @return BOOTLE_OK on success or when lib_modules_dir is absent; BOOTLE_ERR_IO when anything in it could not be
 *         inspected (files_unreadable, findings kept); BOOTLE_ERR_NOT_FOUND when a decompressor is missing.
 */
bootle_error_t kernel_inspect_directory(const char *root, const char *lib_modules_dir, kernel_scan_result_t *result);

/**
 * @brief Inspect kernel image (vmlinuz) and symbol map for integrity anomalies.
 * @param vmlinuz_path Path to vmlinuz or extracted vmlinux binary.
 * @param result Output structure to record findings.
 * @return BOOTLE_OK on success, negative error code on failure.
 */
bootle_error_t kernel_inspect_vmlinuz(const char *vmlinuz_path, kernel_scan_result_t *result);

#ifdef __cplusplus
}
#endif

#endif /* BOOTLE_KERNEL_INSPECTOR_H */
