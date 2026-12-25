/**
 * @file initramfs_auditor.h
 * @brief In-memory CPIO decompressor and early-boot script security auditor.
 */
#ifndef BOOTLE_INITRAMFS_AUDITOR_H
#define BOOTLE_INITRAMFS_AUDITOR_H

#include "bootle.h"

#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define MAX_INITRAMFS_THREATS 32
#define MAX_CPIO_FILES        256

typedef struct {
    char file_path[256];
    char threat_name[64];
    char matched_pattern[64];
    uint32_t line_number;
    char description[256];
    bootle_severity_t severity;
} initramfs_finding_t;

typedef struct {
    int segments_parsed;   /**< newc archives parsed (early microcode + main, etc.) */
    char compression[16];  /**< last decompressor used ("gzip", "zstd", ...) or "none" */
    int files_extracted;
    int scripts_audited;
    int files_unreadable;  /**< entries a check could not finish on */
    int threats_detected;
    initramfs_finding_t findings[MAX_INITRAMFS_THREATS];
    int images_audited;    /**< set by the scan orchestrator: images merged into this result */
    int images_skipped;    /**< images found past the orchestrator's cap, not audited */
} initramfs_scan_result_t;

/**
 * @brief Parse and audit an in-memory initramfs: concatenated newc CPIO archives, optionally followed by a
 *        gzip/zstd/xz/lzma/lz4/bzip2-compressed archive (decompressed via the external tool, capped at 1 GiB
 *        and at 3/4 of the available memory). Data after a
 *        bzip2 archive is audited as further segments, after any other it is an error.
 *        Scripts get the script rules, ELF files YARA, kernel modules the module rules of kernel_inspector.
 * @param buf Pointer to archive buffer.
 * @param len Buffer length in bytes.
 * @param result Output structure to record findings.
 * @return BOOTLE_OK on success, BOOTLE_ERR_NOT_FOUND if a needed decompressor is missing,
 *         BOOTLE_ERR_IO when a check could not finish on an entry (files_unreadable, findings kept),
 *         BOOTLE_ERR_CORRUPT_DATA on malformed/unknown data, other negative codes on failure.
 */
bootle_error_t initramfs_audit_buffer(const uint8_t *buf, size_t len, initramfs_scan_result_t *result);

/** @brief Most bytes an image may unpack to: 3/4 of MemAvailable in meminfo_path (/proc/meminfo), 1 GiB at most. */
size_t initramfs_decomp_cap(const char *meminfo_path);

/** @brief Length of the bzip2 stream at the start of buf, padding included; len when it has no footer. */
size_t initramfs_bzip2_len(const uint8_t *buf, size_t len);

/**
 * @brief Audit an initramfs/initrd image file on disk.
 * @param initrd_path Path to the initrd image (e.g., /boot/initrd.img).
 * @param result Output structure to record findings.
 * @return BOOTLE_OK on success, negative error code on failure.
 */
bootle_error_t initramfs_audit_file(const char *initrd_path, initramfs_scan_result_t *result);

#ifdef __cplusplus
}
#endif

#endif /* BOOTLE_INITRAMFS_AUDITOR_H */
