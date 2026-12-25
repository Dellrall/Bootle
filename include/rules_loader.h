/**
 * @file rules_loader.h
 * @brief Sealed JSON detection rules (DBX, LKM, MBR, rootkit files) with built-in fallback tables.
 *
 * Each rules file is searched in: $BOOTLE_RULES_DIR, /persistence/rules,
 * /usr/share/bootle/rules, ./rules (BOOTLE_RULES_DIR_ONLY=1 restricts the search to
 * $BOOTLE_RULES_DIR). The highest version among the validly signed copies wins; on a tie, the earlier directory.
 * A found file MUST have a matching "<file>.sha256" seal (sha256sum format; only
 * the hex digest is compared, the path column is ignored), otherwise loading fails
 * with BOOTLE_ERR_CORRUPT_DATA. A file absent everywhere selects the built-in table.
 */
#ifndef BOOTLE_RULES_LOADER_H
#define BOOTLE_RULES_LOADER_H

#include "bootle.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define RULES_MAX_ENTRIES 128
#define RULES_MAX_DBX_ENTRIES 1024 /* Microsoft's dbx lists ~680 image hashes */
#define RULES_MAX_SYMBOLS 8
#define RULES_MAX_PATTERNS 8
#define RULES_MAX_PATTERN_BYTES 64
#define RULES_MAX_IOC_PATHS 8

/* Anti-rollback floor: every signed rules file carries a version (JSON top-level "version": N; bootkits.yar first
 * line "// booto_rules_version: N"). A file with no version or one below this floor is refused even though its
 * signature verifies, so an older signed pack dropped in /persistence/rules cannot replace newer rules. Bump it with
 * RULES_VERSION in scripts/update_rules.sh whenever a rule is removed or narrowed. */
#define RULES_MIN_VERSION 2

typedef enum { RULES_SOURCE_BUILTIN, RULES_SOURCE_FILE } rules_source_t;

/* uefi_dbx_revocations.json: {"revocations":[{sha256,threat,cve,severity,description}]}
 * Generated from Microsoft's dbx list by scripts/gen_dbx_rules.py. */
typedef struct {
    char sha256[65]; /* Authenticode PE image hash, lowercase hex */
    char threat[96];
    char cve[32];
    char severity[16];
    char description[160];
} rules_dbx_entry_t;

typedef struct {
    rules_source_t source;
    char path[512];
    int count;
    rules_dbx_entry_t entries[RULES_MAX_DBX_ENTRIES];
} rules_dbx_set_t;

/* lkm_rootkit_signatures.json: {"signatures":[{name,rule_id,severity,description,symbols[]}]}
 * A rule fires for every ELF symbol whose name contains any of its symbol substrings. */
typedef struct {
    char name[64];
    char rule_id[64];
    char severity[16];
    char description[256];
    int symbol_count;
    char symbols[RULES_MAX_SYMBOLS][64];
} rules_lkm_entry_t;

typedef struct {
    rules_source_t source;
    char path[512];
    int count;
    rules_lkm_entry_t entries[RULES_MAX_ENTRIES];
} rules_lkm_set_t;

/* Region a byte-pattern rule is matched against. */
typedef enum {
    RULES_MBR_TARGET_BOOTSTRAP, /* "mbr_bootstrap": first 446 bytes of sector 0 */
    RULES_MBR_TARGET_VBR        /* "vbr_sector": whole 512-byte partition boot sector */
} rules_mbr_target_t;

/* mbr_bootkit_signatures.json: {"signatures":[{name,rule_id,target,severity,description,
 * unknown_bootloader_only,patterns_hex[]}]}. A rule fires once if any pattern occurs in its region;
 * unknown_bootloader_only rules fire only when no known bootloader was identified. */
typedef struct {
    char name[64];
    char rule_id[64];
    char severity[16];
    char description[256];
    rules_mbr_target_t target;
    bool unknown_bootloader_only;
    int pattern_count;
    size_t pattern_len[RULES_MAX_PATTERNS];
    uint8_t patterns[RULES_MAX_PATTERNS][RULES_MAX_PATTERN_BYTES];
} rules_mbr_entry_t;

typedef struct {
    rules_source_t source;
    char path[512];
    int count;
    rules_mbr_entry_t entries[RULES_MAX_ENTRIES];
} rules_mbr_set_t;

/* rootkit_file_iocs.json: {"files":[{name,rule_id,description,paths[]}]}. A rule fires for each of its
 * absolute paths (no "..") that exists under the target root; presence alone is the indicator. */
typedef struct {
    char name[64];
    char rule_id[64];
    char description[256];
    int path_count;
    char paths[RULES_MAX_IOC_PATHS][128];
} rules_ioc_entry_t;

typedef struct {
    rules_source_t source;
    char path[512];
    int count;
    rules_ioc_entry_t entries[RULES_MAX_ENTRIES];
} rules_ioc_set_t;

/* Lazily load once and cache (including a failed result). *out is never NULL on BOOTLE_OK. */
bootle_error_t rules_get_dbx(const rules_dbx_set_t **out); /* uefi_dbx_revocations.json */
bootle_error_t rules_get_lkm(const rules_lkm_set_t **out); /* lkm_rootkit_signatures.json */
bootle_error_t rules_get_mbr(const rules_mbr_set_t **out); /* mbr_bootkit_signatures.json */
bootle_error_t rules_get_ioc(const rules_ioc_set_t **out); /* rootkit_file_iocs.json */

/* Read the highest-version validly signed copy of `file` on the rules search path (NUL-terminated, at most 1 MiB).
 * BOOTLE_ERR_NOT_FOUND when absent everywhere; BOOTLE_ERR_CORRUPT_DATA when the first copy found is unsigned or
 * altered (a bad copy after a valid one is logged and skipped). Caller frees *buf. */
bootle_error_t rules_read_signed(const char *file, char **buf, size_t *len, char *path, size_t path_cap);

/* Copy a signed rules pack from src_dir into dst_dir (created 0700 if missing). Every known rules file present in
 * src_dir (uefi_dbx_revocations.json, lkm_rootkit_signatures.json, mbr_bootkit_signatures.json, rootkit_file_iocs.json,
 * bootkits.yar) needs a "<file>.sig" that verifies against the rules key, must parse, must meet RULES_MIN_VERSION
 * and must not be older than the installed copy; if any fails, nothing is written. Each file and its .sig are written atomically (temp file + rename, mode 0644).
 * BOOTLE_ERR_NOT_FOUND when src_dir holds none of them. *imported_out = files written; err_buf gets a reason. */
bootle_error_t rules_import_verified_dir(const char *src_dir, const char *dst_dir, int *imported_out, char *err_buf,
                                         size_t err_cap);

/* Version from the "// booto_rules_version: N" first line of bootkits.yar (untrusted bytes; only that line is read).
 * -1 when the line is missing or malformed. */
int rules_yara_version(const char *src, size_t len);

/* Tests: forget cached sets (and the YARA rules) so the next rules_get_* reloads. */
void rules_reset_cache(void);

/* Tests: trust this Ed25519 public key instead of the release key; NULL restores it. Resets the cache. */
void rules_set_signing_key(const uint8_t pubkey[32]);

/* Severity string ("INFO".."CRITICAL") -> 0..4, matching every engine's severity enum order; -1 if invalid.
 * Loaded entries are validated, so their severity always maps to 0..4. */
int rules_severity_level(const char *severity);

/* One flagged row of Volatility 3 "-r json" output: "Column=value, ..." with control bytes as '?'. */
typedef struct {
    char detail[256];
} volatility_row_t;

/**
 * @brief Parse Volatility 3 JSON renderer output (untrusted): an array of row objects whose
 *        "__children" arrays hold more rows. A row with a "Handler Symbol" column (check_syscall,
 *        check_idt) is flagged only when that symbol is "UNKNOWN"; any other row is flagged, since the
 *        linux.malware.* plugins print only what they find. The first max rows go to out.
 * @return BOOTLE_OK with *flagged set; BOOTLE_ERR_CORRUPT_DATA if text is not such JSON.
 */
bootle_error_t rules_parse_volatility(const char *text, size_t len, volatility_row_t *out, int max, int *flagged);

#endif /* BOOTLE_RULES_LOADER_H */
