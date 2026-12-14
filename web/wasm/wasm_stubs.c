/**
 * @file wasm_stubs.c
 * @brief Browser-sandbox stubs for native-only Bootle subsystems (PKCS#7 OpenSSL, libyara, subprocess exec, TPM log).
 */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE
#endif

#include "disk_mount.h"
#include "firmware_auditor.h"
#include "quarantine.h"
#include "uefi_analyzer.h"
#include "yara_scan.h"

#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

/* Synthetic demo certificate markers (only inside in-browser demo scenarios). */
#define DEMO_MS_SIG      "BOOTLE_DEMO_MS_SIGNED"
#define DEMO_TAMPER_SIG  "BOOTLE_DEMO_TAMPERED"
#define DEMO_SIGNER_CN   "CN=Microsoft Windows UEFI Driver Publisher"

static bool mem_contains(const uint8_t *buf, size_t len, const char *needle) {
    size_t nlen = strlen(needle);
    if (!buf || len < nlen) return false;
    for (size_t i = 0; i + nlen <= len; i++) {
        if (memcmp(buf + i, needle, nlen) == 0) return true;
    }
    return false;
}

void authenticode_verify(const uint8_t *buf, size_t len, pe_efi_info_t *info) {
    if (!info) return;
    info->authenticode_microsoft = false;
    if (!info->has_authenticode || !buf || info->cert_table_rva >= len ||
        info->cert_table_size > len - info->cert_table_rva) {
        info->authenticode_state = AUTHENTICODE_NONE;
        return;
    }
    const uint8_t *cert = buf + info->cert_table_rva;
    size_t clen = info->cert_table_size;
    if (mem_contains(cert, clen, DEMO_TAMPER_SIG)) {
        info->authenticode_state = AUTHENTICODE_HASH_MISMATCH;
    } else if (mem_contains(cert, clen, DEMO_MS_SIG)) {
        info->authenticode_state = AUTHENTICODE_VALID;
        info->authenticode_microsoft = true;
    } else {
        /* Honest verdict for real uploaded PE files: browser Wasm build omits OpenSSL PKCS#7 chain verification. */
        info->authenticode_state = AUTHENTICODE_UNSUPPORTED;
    }
}

void authenticode_signer(const uint8_t *table, size_t len, char *out, size_t out_len) {
    if (!out || out_len == 0) return;
    out[0] = '\0';
    if (mem_contains(table, len, DEMO_MS_SIG) || mem_contains(table, len, DEMO_TAMPER_SIG)) {
        snprintf(out, out_len, "%s", DEMO_SIGNER_CN);
    }
}

bool authenticode_chains_to(const uint8_t *buf, size_t len, const pe_efi_info_t *info,
                            const uint8_t *ca_der, size_t ca_len) {
    (void)buf; (void)len; (void)info; (void)ca_der; (void)ca_len;
    return false;
}

/* No PKCS#7 in the browser build: no catalog is trusted, so catalog-signed drivers stay counted as unsigned. */
int authenticode_catalog_hashes(const uint8_t *buf, size_t len, const uint8_t *ca_der, size_t ca_len,
                                uint8_t (*out)[32], int max) {
    (void)buf; (void)len; (void)ca_der; (void)ca_len; (void)out; (void)max;
    return -1;
}

bootle_error_t yara_rules_status(void) { return BOOTLE_OK; }

bootle_error_t yara_scan_buffer(const uint8_t *buf, size_t len, yara_match_t *out, int max, int *count) {
    (void)buf; (void)len; (void)out; (void)max;
    if (count) *count = 0;
    return BOOTLE_OK;
}

bootle_error_t yara_scan_file(const char *path, yara_match_t *out, int max, int *count) {
    (void)path; (void)out; (void)max;
    if (count) *count = 0;
    return BOOTLE_OK;
}

void yara_scan_reset(void) {}

bootle_error_t disk_resolve_in_root(const char *root, const char *rel, mode_t type, char *out, size_t out_len) {
    if (!root || !rel || !out || out_len == 0) return BOOTLE_ERR_INVALID_ARG;
    char joined[PATH_MAX];
    while (*rel == '/') rel++;
    if (strstr(rel, "..") != NULL) return BOOTLE_ERR_PERMISSION_DENIED;
    int w = snprintf(joined, sizeof(joined), "%s/%s", root, rel);
    if (w < 0 || (size_t)w >= sizeof(joined)) return BOOTLE_ERR_INVALID_ARG;
    struct stat st;
    if (stat(joined, &st) != 0) return BOOTLE_ERR_NOT_FOUND;
    if (type != 0 && (st.st_mode & S_IFMT) != type) return BOOTLE_ERR_NOT_FOUND;
    if ((size_t)snprintf(out, out_len, "%s", joined) >= out_len) return BOOTLE_ERR_INVALID_ARG;
    return BOOTLE_OK;
}

bootle_error_t disk_exec_capture(const char *const argv[], const uint8_t *in_buf, size_t in_len,
                                uint8_t **out_buf, size_t *out_len, size_t max_out) {
    (void)argv; (void)in_buf; (void)in_len; (void)out_buf; (void)out_len; (void)max_out;
    return BOOTLE_ERR_NOT_FOUND;
}

int firmware_tpm_log_apps(const uint8_t *buf, size_t len, uint8_t out[][32], int max) {
    (void)buf; (void)len; (void)out; (void)max;
    return 0;
}

bootle_error_t quarantine_resolve_inside(const char *root, const char *path, char resolved[PATH_MAX],
                                        const char **rel_out) {
    if (!path || !resolved) return BOOTLE_ERR_INVALID_ARG;
    if (strstr(path, "..") != NULL) return BOOTLE_ERR_PERMISSION_DENIED;
    if (root && strncmp(path, root, strlen(root)) != 0) return BOOTLE_ERR_PERMISSION_DENIED;
    if ((size_t)snprintf(resolved, PATH_MAX, "%s", path) >= PATH_MAX) return BOOTLE_ERR_INVALID_ARG;
    if (rel_out) *rel_out = root ? resolved + strlen(root) : resolved;
    return BOOTLE_OK;
}
