/**
 * @file rules_loader.c
 * @brief Sealed JSON rules loader (strict bounded JSON reader) with built-in fallback tables.
 */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE
#endif

#include "rules_loader.h"
#include "crypto_utils.h"
#include "logger.h"
#include "yara_scan.h"

#include <errno.h>
#include <fcntl.h>
#ifndef __EMSCRIPTEN__
#include <openssl/evp.h>
#endif
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <unistd.h>

#define DBX_FILE "uefi_dbx_revocations.json"
#define LKM_FILE "lkm_rootkit_signatures.json"
#define MBR_FILE "mbr_bootkit_signatures.json"
#define IOC_FILE "rootkit_file_iocs.json"

#define JSON_MAX_DEPTH 16
#define RULES_MAX_FILE_BYTES (1024U * 1024U)
#define SIG_BYTES 64U

/* ========================================================================== */
/* Built-in tables (canonical content; the rules JSON files mirror them)      */
/* ========================================================================== */

typedef struct {
    const char *sha256;
    const char *threat;
    const char *cve;
    const char *severity;
    const char *description;
} builtin_dbx_t;

/* Microsoft's dbx image hashes; regenerate with scripts/update_rules.sh, never by hand. */
static const builtin_dbx_t G_BUILTIN_DBX[] = {
#include "dbx_builtin.inc"
};

typedef struct {
    const char *symbol;
    const char *rule_id;
    const char *name;
    const char *severity;
    const char *description;
} builtin_lkm_t;

static const builtin_lkm_t G_BUILTIN_LKM[] = {
#include "lkm_builtin.inc"
};

typedef struct {
    const char *name;
    const char *rule_id;
    const char *target;
    const char *severity;
    bool unknown_bootloader_only;
    const char *description;
    const char *patterns_hex[RULES_MAX_PATTERNS]; /* NULL-terminated */
} builtin_mbr_t;

static const builtin_mbr_t G_BUILTIN_MBR[] = {
#include "mbr_builtin.inc"
};

#define ARRAY_LEN(a) (sizeof(a) / sizeof((a)[0]))

/* ========================================================================== */
/* Field helpers shared by built-in and file loading                          */
/* ========================================================================== */

static const char *const LEVELS[] = { "INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL" };

const char *bootle_severity_str(bootle_severity_t severity) {
    return (unsigned)severity < ARRAY_LEN(LEVELS) ? LEVELS[severity] : "INFO";
}

int rules_severity_level(const char *severity) {
    if (!severity) return -1;
    for (size_t i = 0; i < ARRAY_LEN(LEVELS); i++) {
        if (strcmp(severity, LEVELS[i]) == 0) return (int)i;
    }
    return -1;
}

static bool copy_field(char *dst, size_t cap, const char *src) {
    size_t n = strlen(src);
    if (n >= cap) return false;
    memcpy(dst, src, n + 1);
    return true;
}

static int hex_nibble(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static bool is_lower_hex64(const char *s) {
    for (int i = 0; i < 64; i++) {
        if (!((s[i] >= '0' && s[i] <= '9') || (s[i] >= 'a' && s[i] <= 'f'))) return false;
    }
    return s[64] == '\0';
}

/* Decode a non-empty even-length hex string into at most RULES_MAX_PATTERN_BYTES bytes. */
static bool decode_pattern(const char *hex, uint8_t out[RULES_MAX_PATTERN_BYTES], size_t *out_len) {
    size_t n = strlen(hex);
    if (n == 0 || n % 2 != 0 || n / 2 > RULES_MAX_PATTERN_BYTES) return false;
    for (size_t i = 0; i < n / 2; i++) {
        int hi = hex_nibble(hex[2 * i]);
        int lo = hex_nibble(hex[2 * i + 1]);
        if (hi < 0 || lo < 0) return false;
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    *out_len = n / 2;
    return true;
}

static bool mbr_target_from_string(const char *s, rules_mbr_target_t *out) {
    if (strcmp(s, "mbr_bootstrap") == 0) { *out = RULES_MBR_TARGET_BOOTSTRAP; return true; }
    if (strcmp(s, "vbr_sector") == 0)    { *out = RULES_MBR_TARGET_VBR; return true; }
    return false;
}

typedef struct {
    const char *rule_id;
    const char *name;
    const char *description;
    const char *paths[RULES_MAX_IOC_PATHS + 1]; /* NULL-terminated */
} builtin_ioc_t;

/* Install paths named by each project's source or by public incident reports; presence alone is the IOC. */
static const builtin_ioc_t G_BUILTIN_IOC[] = {
#include "ioc_builtin.inc"
};

static bool dbx_entry_valid(const rules_dbx_entry_t *e) {
    return is_lower_hex64(e->sha256) && e->threat[0] && rules_severity_level(e->severity) >= 0;
}

static bool lkm_entry_valid(const rules_lkm_entry_t *e) {
    if (!e->name[0] || !e->rule_id[0] || e->symbol_count < 1 || rules_severity_level(e->severity) < 0) return false;
    for (int i = 0; i < e->symbol_count; i++) {
        if (!e->symbols[i][0]) return false; /* "" would match every symbol */
    }
    return true;
}

static bool ioc_entry_valid(const rules_ioc_entry_t *e) {
    if (!e->name[0] || !e->rule_id[0] || e->path_count < 1) return false;
    for (int i = 0; i < e->path_count; i++) {
        if (e->paths[i][0] != '/' || e->paths[i][1] == '\0' || strstr(e->paths[i], "..")) return false;
    }
    return true;
}

static bool mbr_entry_valid(const rules_mbr_entry_t *e) {
    return e->name[0] && e->rule_id[0] && e->pattern_count >= 1 && rules_severity_level(e->severity) >= 0;
}

static bool builtin_dbx(rules_dbx_set_t *set) {
    for (size_t i = 0; i < ARRAY_LEN(G_BUILTIN_DBX); i++) {
        const builtin_dbx_t *b = &G_BUILTIN_DBX[i];
        rules_dbx_entry_t *e = &set->entries[set->count++];
        if (!copy_field(e->sha256, sizeof(e->sha256), b->sha256) ||
            !copy_field(e->threat, sizeof(e->threat), b->threat) ||
            !copy_field(e->cve, sizeof(e->cve), b->cve) ||
            !copy_field(e->severity, sizeof(e->severity), b->severity) ||
            !copy_field(e->description, sizeof(e->description), b->description) ||
            !dbx_entry_valid(e)) return false;
    }
    return true;
}

static bool builtin_lkm(rules_lkm_set_t *set) {
    for (size_t i = 0; i < ARRAY_LEN(G_BUILTIN_LKM); i++) {
        const builtin_lkm_t *b = &G_BUILTIN_LKM[i];
        rules_lkm_entry_t *e = &set->entries[set->count++];
        e->symbol_count = 1;
        if (!copy_field(e->name, sizeof(e->name), b->name) ||
            !copy_field(e->rule_id, sizeof(e->rule_id), b->rule_id) ||
            !copy_field(e->severity, sizeof(e->severity), b->severity) ||
            !copy_field(e->description, sizeof(e->description), b->description) ||
            !copy_field(e->symbols[0], sizeof(e->symbols[0]), b->symbol) ||
            !lkm_entry_valid(e)) return false;
    }
    return true;
}

static bool builtin_ioc(rules_ioc_set_t *set) {
    for (size_t i = 0; i < ARRAY_LEN(G_BUILTIN_IOC); i++) {
        const builtin_ioc_t *b = &G_BUILTIN_IOC[i];
        rules_ioc_entry_t *e = &set->entries[set->count++];
        if (!copy_field(e->name, sizeof(e->name), b->name) ||
            !copy_field(e->rule_id, sizeof(e->rule_id), b->rule_id) ||
            !copy_field(e->description, sizeof(e->description), b->description)) return false;
        for (; e->path_count < RULES_MAX_IOC_PATHS && b->paths[e->path_count]; e->path_count++) {
            if (!copy_field(e->paths[e->path_count], sizeof(e->paths[0]), b->paths[e->path_count])) return false;
        }
        if (!ioc_entry_valid(e)) return false;
    }
    return true;
}

static bool builtin_mbr(rules_mbr_set_t *set) {
    for (size_t i = 0; i < ARRAY_LEN(G_BUILTIN_MBR); i++) {
        const builtin_mbr_t *b = &G_BUILTIN_MBR[i];
        rules_mbr_entry_t *e = &set->entries[set->count++];
        e->unknown_bootloader_only = b->unknown_bootloader_only;
        if (!copy_field(e->name, sizeof(e->name), b->name) ||
            !copy_field(e->rule_id, sizeof(e->rule_id), b->rule_id) ||
            !copy_field(e->severity, sizeof(e->severity), b->severity) ||
            !copy_field(e->description, sizeof(e->description), b->description) ||
            !mbr_target_from_string(b->target, &e->target)) return false;
        for (int p = 0; p < RULES_MAX_PATTERNS && b->patterns_hex[p]; p++) {
            if (!decode_pattern(b->patterns_hex[p], e->patterns[p], &e->pattern_len[p])) return false;
            e->pattern_count++;
        }
        if (!mbr_entry_valid(e)) return false;
    }
    return true;
}

/* ========================================================================== */
/* Strict, bounded JSON reader                                                */
/* ========================================================================== */

typedef struct {
    const char *s;
    size_t len;
    size_t pos;
    int depth;
} jp_t;

static void jp_ws(jp_t *p) {
    while (p->pos < p->len) {
        char c = p->s[p->pos];
        if (c != ' ' && c != '\t' && c != '\n' && c != '\r') break;
        p->pos++;
    }
}

/* Skip whitespace, then consume c if it is next. */
static bool jp_eat(jp_t *p, char c) {
    jp_ws(p);
    if (p->pos < p->len && p->s[p->pos] == c) {
        p->pos++;
        return true;
    }
    return false;
}

static bool jp_enter(jp_t *p, char open) {
    if (!jp_eat(p, open)) return false;
    return ++p->depth <= JSON_MAX_DEPTH;
}

static void jp_put(char *dst, size_t cap, size_t *n, bool *overflow, unsigned char c) {
    if (dst && *n + 1 < cap) dst[*n] = (char)c;
    else *overflow = true;
    (*n)++;
}

static bool jp_hex4(jp_t *p, unsigned *out) {
    if (p->len - p->pos < 4) return false;
    unsigned v = 0;
    for (int i = 0; i < 4; i++) {
        int h = hex_nibble(p->s[p->pos++]);
        if (h < 0) return false;
        v = (v << 4) | (unsigned)h;
    }
    *out = v;
    return true;
}

/* Parse a string into dst (NUL-terminated, cap bytes) or just consume it when dst is NULL.
 * Returns 0 ok, 1 too long for dst (fully consumed), -1 syntax error. */
static int jp_str(jp_t *p, char *dst, size_t cap) {
    if (!jp_eat(p, '"')) return -1;
    size_t n = 0;
    bool overflow = false;
    while (p->pos < p->len) {
        unsigned char c = (unsigned char)p->s[p->pos++];
        if (c == '"') {
            if (dst && cap > 0) dst[n < cap ? n : cap - 1] = '\0';
            return (dst && overflow) ? 1 : 0;
        }
        if (c < 0x20) return -1;
        if (c != '\\') {
            jp_put(dst, cap, &n, &overflow, c);
            continue;
        }
        if (p->pos >= p->len) return -1;
        char e = p->s[p->pos++];
        switch (e) {
            case '"':  jp_put(dst, cap, &n, &overflow, '"'); break;
            case '\\': jp_put(dst, cap, &n, &overflow, '\\'); break;
            case '/':  jp_put(dst, cap, &n, &overflow, '/'); break;
            case 'b':  jp_put(dst, cap, &n, &overflow, '\b'); break;
            case 'f':  jp_put(dst, cap, &n, &overflow, '\f'); break;
            case 'n':  jp_put(dst, cap, &n, &overflow, '\n'); break;
            case 'r':  jp_put(dst, cap, &n, &overflow, '\r'); break;
            case 't':  jp_put(dst, cap, &n, &overflow, '\t'); break;
            case 'u': {
                unsigned cp;
                if (!jp_hex4(p, &cp) || cp == 0 || (cp >= 0xDC00 && cp <= 0xDFFF)) return -1;
                if (cp >= 0xD800 && cp <= 0xDBFF) {
                    unsigned lo;
                    if (p->len - p->pos < 2 || p->s[p->pos] != '\\' || p->s[p->pos + 1] != 'u') return -1;
                    p->pos += 2;
                    if (!jp_hex4(p, &lo) || lo < 0xDC00 || lo > 0xDFFF) return -1;
                    cp = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00);
                }
                if (cp < 0x80) {
                    jp_put(dst, cap, &n, &overflow, (unsigned char)cp);
                } else if (cp < 0x800) {
                    jp_put(dst, cap, &n, &overflow, (unsigned char)(0xC0 | (cp >> 6)));
                    jp_put(dst, cap, &n, &overflow, (unsigned char)(0x80 | (cp & 0x3F)));
                } else if (cp < 0x10000) {
                    jp_put(dst, cap, &n, &overflow, (unsigned char)(0xE0 | (cp >> 12)));
                    jp_put(dst, cap, &n, &overflow, (unsigned char)(0x80 | ((cp >> 6) & 0x3F)));
                    jp_put(dst, cap, &n, &overflow, (unsigned char)(0x80 | (cp & 0x3F)));
                } else {
                    jp_put(dst, cap, &n, &overflow, (unsigned char)(0xF0 | (cp >> 18)));
                    jp_put(dst, cap, &n, &overflow, (unsigned char)(0x80 | ((cp >> 12) & 0x3F)));
                    jp_put(dst, cap, &n, &overflow, (unsigned char)(0x80 | ((cp >> 6) & 0x3F)));
                    jp_put(dst, cap, &n, &overflow, (unsigned char)(0x80 | (cp & 0x3F)));
                }
                break;
            }
            default: return -1;
        }
    }
    return -1; /* unterminated */
}

/* A string value that must fit dst exactly. */
static bool jp_str_field(jp_t *p, char *dst, size_t cap) {
    return jp_str(p, dst, cap) == 0;
}

static bool jp_digits(jp_t *p) {
    size_t start = p->pos;
    while (p->pos < p->len && p->s[p->pos] >= '0' && p->s[p->pos] <= '9') p->pos++;
    return p->pos > start;
}

static bool jp_number(jp_t *p) {
    if (p->pos < p->len && p->s[p->pos] == '-') p->pos++;
    if (p->pos < p->len && p->s[p->pos] == '0') p->pos++;
    else if (!jp_digits(p)) return false;
    if (p->pos < p->len && p->s[p->pos] == '.') {
        p->pos++;
        if (!jp_digits(p)) return false;
    }
    if (p->pos < p->len && (p->s[p->pos] == 'e' || p->s[p->pos] == 'E')) {
        p->pos++;
        if (p->pos < p->len && (p->s[p->pos] == '+' || p->s[p->pos] == '-')) p->pos++;
        if (!jp_digits(p)) return false;
    }
    return true;
}

static bool jp_literal(jp_t *p, const char *lit) {
    size_t n = strlen(lit);
    if (p->len - p->pos < n || memcmp(p->s + p->pos, lit, n) != 0) return false;
    p->pos += n;
    return true;
}

static bool jp_bool(jp_t *p, bool *out) {
    jp_ws(p);
    if (jp_literal(p, "true")) { *out = true; return true; }
    if (jp_literal(p, "false")) { *out = false; return true; }
    return false;
}

/* Object member iteration after jp_enter(p,'{'): 1 = key read (and ':' consumed), 0 = '}' consumed, -1 = error.
 * Keys longer than key_cap come back as "" (treated as unknown). */
static int jp_member(jp_t *p, bool *first, char *key, size_t key_cap) {
    if (jp_eat(p, '}')) {
        p->depth--;
        return 0;
    }
    if (!*first && !jp_eat(p, ',')) return -1;
    *first = false;
    int r = jp_str(p, key, key_cap);
    if (r < 0) return -1;
    if (r == 1) key[0] = '\0';
    return jp_eat(p, ':') ? 1 : -1;
}

/* Array element iteration after jp_enter(p,'['): 1 = element follows, 0 = ']' consumed, -1 = error. */
static int jp_element(jp_t *p, bool *first) {
    if (jp_eat(p, ']')) {
        p->depth--;
        return 0;
    }
    if (!*first && !jp_eat(p, ',')) return -1;
    *first = false;
    return 1;
}

/* Skip any value; recursion is bounded by JSON_MAX_DEPTH via jp_enter. */
static bool jp_skip(jp_t *p) {
    jp_ws(p);
    if (p->pos >= p->len) return false;
    char c = p->s[p->pos];
    int r;
    bool first = true;
    switch (c) {
        case '{': {
            char key[8];
            if (!jp_enter(p, '{')) return false;
            while ((r = jp_member(p, &first, key, sizeof(key))) == 1) {
                if (!jp_skip(p)) return false;
            }
            return r == 0;
        }
        case '[':
            if (!jp_enter(p, '[')) return false;
            while ((r = jp_element(p, &first)) == 1) {
                if (!jp_skip(p)) return false;
            }
            return r == 0;
        case '"': return jp_str(p, NULL, 0) == 0;
        case 't': return jp_literal(p, "true");
        case 'f': return jp_literal(p, "false");
        case 'n': return jp_literal(p, "null");
        default:  return jp_number(p);
    }
}

/* Array of strings into a fixed table; fails on overflow, over-long or duplicate key use. */
static bool jp_str_array(jp_t *p, char *base, size_t stride, int max, int *count) {
    if (!jp_enter(p, '[')) return false;
    bool first = true;
    int r;
    while ((r = jp_element(p, &first)) == 1) {
        if (*count >= max || !jp_str_field(p, base + (size_t)*count * stride, stride)) return false;
        (*count)++;
    }
    return r == 0;
}

/* One required key of a rules object: a string (count NULL), a string array (count set) or a bool (flag set). */
typedef struct {
    const char *key;
    char *str;
    size_t cap;
    int max;
    int *count;
    bool *flag;
} jp_field_t;
#define JP_STR(k, s)            { k, s, sizeof(s), 0, NULL, NULL }
#define JP_ARR(k, a, maxn, cnt) { k, &(a)[0][0], sizeof((a)[0]), maxn, cnt, NULL }
#define JP_BOOL(k, b)           { k, NULL, 0, 0, NULL, b }

/* Parse one object: every field exactly once (a repeated key is a schema error), unknown keys skipped. */
static bool jp_parse_object(jp_t *p, const jp_field_t *f, size_t n) {
    char key[32];
    bool first = true;
    unsigned seen = 0;
    int r;
    if (!jp_enter(p, '{')) return false;
    while ((r = jp_member(p, &first, key, sizeof(key))) == 1) {
        size_t i = 0;
        while (i < n && strcmp(key, f[i].key) != 0) i++;
        if (i == n) {
            if (!jp_skip(p)) return false;
            continue;
        }
        if (seen & (1u << i)) return false;
        seen |= 1u << i;
        bool ok = f[i].flag    ? jp_bool(p, f[i].flag)
                  : f[i].count ? jp_str_array(p, f[i].str, f[i].cap, f[i].max, f[i].count)
                               : jp_str_field(p, f[i].str, f[i].cap);
        if (!ok) return false;
    }
    return r == 0 && seen == (1u << n) - 1u;
}

static bool parse_dbx_entry(jp_t *p, void *vset) {
    rules_dbx_set_t *set = vset;
    if (set->count >= RULES_MAX_DBX_ENTRIES) return false;
    rules_dbx_entry_t *e = &set->entries[set->count];
    const jp_field_t f[] = { JP_STR("sha256", e->sha256), JP_STR("threat", e->threat), JP_STR("cve", e->cve),
                             JP_STR("severity", e->severity), JP_STR("description", e->description) };
    if (!jp_parse_object(p, f, ARRAY_LEN(f)) || !dbx_entry_valid(e)) return false;
    set->count++;
    return true;
}

static bool parse_lkm_entry(jp_t *p, void *vset) {
    rules_lkm_set_t *set = vset;
    if (set->count >= RULES_MAX_ENTRIES) return false;
    rules_lkm_entry_t *e = &set->entries[set->count];
    const jp_field_t f[] = { JP_STR("name", e->name), JP_STR("rule_id", e->rule_id), JP_STR("severity", e->severity),
                             JP_STR("description", e->description),
                             JP_ARR("symbols", e->symbols, RULES_MAX_SYMBOLS, &e->symbol_count) };
    if (!jp_parse_object(p, f, ARRAY_LEN(f)) || !lkm_entry_valid(e)) return false;
    set->count++;
    return true;
}

static bool parse_ioc_entry(jp_t *p, void *vset) {
    rules_ioc_set_t *set = vset;
    if (set->count >= RULES_MAX_ENTRIES) return false;
    rules_ioc_entry_t *e = &set->entries[set->count];
    const jp_field_t f[] = { JP_STR("name", e->name), JP_STR("rule_id", e->rule_id), JP_STR("description", e->description),
                             JP_ARR("paths", e->paths, RULES_MAX_IOC_PATHS, &e->path_count) };
    if (!jp_parse_object(p, f, ARRAY_LEN(f)) || !ioc_entry_valid(e)) return false;
    set->count++;
    return true;
}

static bool parse_mbr_entry(jp_t *p, void *vset) {
    rules_mbr_set_t *set = vset;
    if (set->count >= RULES_MAX_ENTRIES) return false;
    rules_mbr_entry_t *e = &set->entries[set->count];
    char target[32];
    char hex[RULES_MAX_PATTERNS][2 * RULES_MAX_PATTERN_BYTES + 1];
    int hex_count = 0;
    const jp_field_t f[] = { JP_STR("name", e->name), JP_STR("rule_id", e->rule_id), JP_STR("severity", e->severity),
                             JP_STR("description", e->description), JP_STR("target", target),
                             JP_ARR("patterns_hex", hex, RULES_MAX_PATTERNS, &hex_count),
                             JP_BOOL("unknown_bootloader_only", &e->unknown_bootloader_only) };
    if (!jp_parse_object(p, f, ARRAY_LEN(f)) || !mbr_target_from_string(target, &e->target)) return false;
    for (int i = 0; i < hex_count; i++) {
        if (!decode_pattern(hex[i], e->patterns[i], &e->pattern_len[i])) return false;
        e->pattern_count++;
    }
    if (!mbr_entry_valid(e)) return false;
    set->count++;
    return true;
}

typedef bool (*entry_parser_t)(jp_t *p, void *set);

/* Rules version at s[*pos]: 1 to 9 decimal digits, no sign, fraction or leading zero; -1 when malformed. */
static int read_version(const char *s, size_t len, size_t *pos) {
    size_t start = *pos;
    int v = 0;
    while (*pos < len && s[*pos] >= '0' && s[*pos] <= '9') {
        if (*pos - start >= 9) return -1;
        v = v * 10 + (s[*pos] - '0');
        (*pos)++;
    }
    if (*pos == start || (s[start] == '0' && *pos - start > 1)) return -1;
    return v;
}

int rules_yara_version(const char *src, size_t len) {
    static const char p_bootle[] = "// bootle_rules_version: ";
    static const char p_booto[] = "// booto_rules_version: ";
    size_t pos = 0;
    if (!src) return -1;
    if (len >= sizeof(p_bootle) - 1 && memcmp(src, p_bootle, sizeof(p_bootle) - 1) == 0) pos = sizeof(p_bootle) - 1;
    else if (len >= sizeof(p_booto) - 1 && memcmp(src, p_booto, sizeof(p_booto) - 1) == 0) pos = sizeof(p_booto) - 1;
    else return -1;
    int v = read_version(src, len, &pos);
    return pos < len && src[pos] == '\n' ? v : -1;
}

/* Document: one top-level object with an integer "version" and exactly one `array_key` array of entry objects.
 * *version stays -1 when the key is absent. */
static bool parse_document(const char *buf, size_t len, const char *array_key, entry_parser_t parse_entry, void *set,
                           int *version) {
    jp_t p = { buf, len, 0, 0 };
    char key[32];
    bool first = true;
    bool found = false;
    int r;
    *version = -1;
    if (!jp_enter(&p, '{')) return false;
    while ((r = jp_member(&p, &first, key, sizeof(key))) == 1) {
        if (strcmp(key, "version") == 0) {
            jp_ws(&p);
            if (*version >= 0 || (*version = read_version(p.s, p.len, &p.pos)) < 0) return false;
            continue;
        }
        if (strcmp(key, array_key) != 0) {
            if (!jp_skip(&p)) return false;
            continue;
        }
        if (found || !jp_enter(&p, '[')) return false;
        found = true;
        bool efirst = true;
        int er;
        while ((er = jp_element(&p, &efirst)) == 1) {
            if (!parse_entry(&p, set)) return false;
        }
        if (er != 0) return false;
    }
    if (r != 0 || !found) return false;
    jp_ws(&p);
    return p.pos == p.len; /* reject trailing garbage */
}

/* ========================================================================== */
/* File location, seal verification and caching                              */
/* ========================================================================== */

static bootle_error_t read_whole_file(const char *path, size_t max, char **out, size_t *out_len) {
    FILE *f = fopen(path, "rb");
    if (!f) return errno == ENOENT ? BOOTLE_ERR_NOT_FOUND : BOOTLE_ERR_IO;
    char *buf = malloc(max + 1);
    if (!buf) {
        fclose(f);
        return BOOTLE_ERR_OUT_OF_MEMORY;
    }
    size_t n = fread(buf, 1, max + 1, f);
    bool failed = ferror(f) != 0;
    fclose(f);
    if (failed || n > max) {
        free(buf);
        return failed ? BOOTLE_ERR_IO : BOOTLE_ERR_CORRUPT_DATA;
    }
    *out = buf;
    *out_len = n;
    return BOOTLE_OK;
}

#ifndef __EMSCRIPTEN__
/* Release key that signs rules/ (private half kept off the repo); tests swap it with rules_set_signing_key. */
static const uint8_t RELEASE_PUBKEY[32] = {
    0x2c, 0x73, 0xd9, 0x22, 0x61, 0x16, 0x69, 0x07, 0xa7, 0x1d, 0xa9, 0xc5, 0x51, 0xf5, 0xd8, 0x51,
    0x4f, 0xdf, 0x52, 0x10, 0xc7, 0xf7, 0xa6, 0x4e, 0x43, 0x27, 0xc6, 0x12, 0xc4, 0xb3, 0x3b, 0x41,
};

static uint8_t g_rules_pubkey[32];
static bool g_test_key;
#endif

void rules_set_signing_key(const uint8_t pubkey[32]) {
#ifdef __EMSCRIPTEN__
    (void)pubkey;
#else
    g_test_key = pubkey != NULL;
    if (pubkey) memcpy(g_rules_pubkey, pubkey, sizeof(g_rules_pubkey));
#endif
    rules_reset_cache();
}

#ifndef __EMSCRIPTEN__
/* Ed25519 check of sig (SIG_BYTES) over data against the trusted rules key. */
static bool sig_valid(const char *data, size_t len, const char *sig) {
    EVP_PKEY *key = EVP_PKEY_new_raw_public_key(EVP_PKEY_ED25519, NULL, g_test_key ? g_rules_pubkey : RELEASE_PUBKEY, 32);
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    bool ok = key && ctx && EVP_DigestVerifyInit(ctx, NULL, NULL, NULL, key) == 1 &&
              EVP_DigestVerify(ctx, (const unsigned char *)sig, SIG_BYTES, (const unsigned char *)data, len) == 1;
    EVP_MD_CTX_free(ctx);
    EVP_PKEY_free(key);
    return ok;
}
#endif

/* "<path>.sig" holds the raw 64-byte Ed25519 signature over the file's exact bytes. */
static bootle_error_t verify_signature(const char *path, const char *data, size_t len) {
#ifdef __EMSCRIPTEN__
    /* Browser demo rules are embedded directly into the Wasm bundle at build time. */
    (void)path; (void)data; (void)len;
    return BOOTLE_OK;
#else
    char sig_path[600];
    if ((size_t)snprintf(sig_path, sizeof(sig_path), "%s.sig", path) >= sizeof(sig_path)) {
        return BOOTLE_ERR_CORRUPT_DATA;
    }
    char *sig = NULL;
    size_t sig_len = 0;
    if (read_whole_file(sig_path, SIG_BYTES, &sig, &sig_len) != BOOTLE_OK || sig_len != SIG_BYTES) {
        free(sig);
        LOG_ERROR("Rules signature '%s' missing or malformed; refusing '%s'", sig_path, path);
        return BOOTLE_ERR_CORRUPT_DATA;
    }
    bool ok = sig_valid(data, len, sig);
    free(sig);
    if (!ok) {
        LOG_ERROR("Rules signature invalid for '%s'; refusing tampered or unsigned rules", path);
        return BOOTLE_ERR_CORRUPT_DATA;
    }
    return BOOTLE_OK;
#endif
}

/* Version of a rules file: the first line of bootkits.yar, the top-level "version" of the JSON files. -1 if none. */
static int file_version(const char *file, const char *buf, size_t len) {
    if (strcmp(file, YARA_RULES_FILE) == 0) return rules_yara_version(buf, len);
    jp_t p = { buf, len, 0, 0 };
    char key[32];
    bool first = true;
    if (!jp_enter(&p, '{')) return -1;
    while (jp_member(&p, &first, key, sizeof(key)) == 1) {
        if (strcmp(key, "version") == 0) {
            jp_ws(&p);
            return read_version(p.s, p.len, &p.pos);
        }
        if (!jp_skip(&p)) return -1;
    }
    return -1;
}

#define RULES_DIRS 4

/* i-th search directory, or NULL when that slot is unused. */
static const char *rules_dir(size_t i) {
    static const char *const FIXED[RULES_DIRS] = { NULL, "/persistence/rules", "/usr/share/bootle/rules", "./rules" };
    const char *env = getenv("BOOTLE_RULES_DIR");
    const char *only = getenv("BOOTLE_RULES_DIR_ONLY");
    if (i == 0) return env && *env ? env : NULL;
    return only && strcmp(only, "1") == 0 ? NULL : FIXED[i];
}

/* Read dir/file and check its signature. BOOTLE_ERR_NOT_FOUND only when the file is absent. */
static bootle_error_t read_signed_copy(const char *dir, const char *file, char **buf, size_t *len, char *path, size_t cap) {
    if ((size_t)snprintf(path, cap, "%s/%s", dir, file) >= cap) return BOOTLE_ERR_NOT_FOUND;
    struct stat st;
    // Anything other than "does not exist" counts as present, so unreadable rules fail closed.
    if (stat(path, &st) != 0 && (errno == ENOENT || errno == ENOTDIR)) return BOOTLE_ERR_NOT_FOUND;
    bootle_error_t err = read_whole_file(path, RULES_MAX_FILE_BYTES, buf, len);
    if (err != BOOTLE_OK) {
        LOG_ERROR("Cannot read rules file '%s' (err: %d)", path, err);
        return err == BOOTLE_ERR_NOT_FOUND ? BOOTLE_ERR_IO : err;
    }
    (*buf)[*len] = '\0'; // read_whole_file allocates max + 1 bytes
    err = verify_signature(path, *buf, *len);
    if (err != BOOTLE_OK) {
        free(*buf);
        *buf = NULL;
    }
    return err;
}

bootle_error_t rules_read_signed(const char *file, char **buf, size_t *len, char *path, size_t path_cap) {
    if (!file || !buf || !len || !path || path_cap == 0) return BOOTLE_ERR_INVALID_ARG;
    *buf = NULL;
    *len = 0;
    path[0] = '\0';
    int best = -1;
    for (size_t i = 0; i < RULES_DIRS; i++) {
        const char *dir = rules_dir(i);
        char *b = NULL, p[600];
        size_t n = 0;
        if (!dir) continue;
        bootle_error_t err = read_signed_copy(dir, file, &b, &n, p, path_cap < sizeof(p) ? path_cap : sizeof(p));
        if (err == BOOTLE_ERR_NOT_FOUND) continue;
        if (err != BOOTLE_OK) {
            if (*buf) continue; /* a valid copy was found before this one */
            snprintf(path, path_cap, "%s", p);
            return err;
        }
        int version = file_version(file, b, n);
        if (*buf && version <= best) {
            free(b);
            continue;
        }
        if (*buf) LOG_WARN("Rules '%s' (version %d) are older than '%s' (version %d); using the newer", path, best, p, version);
        free(*buf);
        *buf = b;
        *len = n;
        best = version;
        snprintf(path, path_cap, "%s", p);
    }
    return *buf ? BOOTLE_OK : BOOTLE_ERR_NOT_FOUND;
}

static bootle_error_t load_rules(const char *file, const char *array_key, entry_parser_t parse_entry, void *set,
                                rules_source_t *source, char *path, size_t path_cap, int *count) {
    char *buf = NULL;
    size_t len = 0;
    bootle_error_t err = rules_read_signed(file, &buf, &len, path, path_cap);
    *source = err == BOOTLE_ERR_NOT_FOUND ? RULES_SOURCE_BUILTIN : RULES_SOURCE_FILE;
    if (err == BOOTLE_ERR_NOT_FOUND) return BOOTLE_OK;
    if (err != BOOTLE_OK) return err;
    int version = -1;
    if (!parse_document(buf, len, array_key, parse_entry, set, &version)) {
        LOG_ERROR("Rules file '%s' is malformed or violates the schema", path);
        err = BOOTLE_ERR_CORRUPT_DATA;
    } else if (version < RULES_MIN_VERSION) {
        LOG_ERROR("Rules file '%s' has version %d, below the minimum %d; refusing rolled-back rules", path, version,
                  RULES_MIN_VERSION);
        err = BOOTLE_ERR_CORRUPT_DATA;
    }
    free(buf);
    if (err == BOOTLE_OK) LOG_INFO("Loaded %d signed rules from %s", *count, path);
    return err;
}

typedef struct {
    bool loaded;
    bootle_error_t err;
} rules_cache_t;

/* ---- Offline import of a signed rules pack ------------------------------------------------ */

#ifndef __EMSCRIPTEN__
typedef struct {
    const char *file;
    const char *array_key; /* NULL: bootkits.yar, versioned by its first line */
    entry_parser_t parser;
    size_t set_size;
} import_spec_t;

static const import_spec_t IMPORT_SPECS[] = {
    {DBX_FILE, "revocations", parse_dbx_entry, sizeof(rules_dbx_set_t)},
    {LKM_FILE, "signatures", parse_lkm_entry, sizeof(rules_lkm_set_t)},
    {MBR_FILE, "signatures", parse_mbr_entry, sizeof(rules_mbr_set_t)},
    {IOC_FILE, "files", parse_ioc_entry, sizeof(rules_ioc_set_t)},
    {YARA_RULES_FILE, NULL, NULL, 0},
};
#define IMPORT_N ARRAY_LEN(IMPORT_SPECS)

/* Write data to a fresh dir/.name.tmp and fsync it; nothing planted there is followed. */
static bool stage_file(const char *dir, const char *name, const char *data, size_t len) {
    char tmp[600];
    if ((size_t)snprintf(tmp, sizeof(tmp), "%s/.%s.tmp", dir, name) >= sizeof(tmp)) return false;
    unlink(tmp);
    int fd = open(tmp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0644);
    if (fd < 0) return false;
    bool ok = true;
    for (size_t off = 0; ok && off < len;) {
        ssize_t w = write(fd, data + off, len - off);
        if (w < 0 && errno == EINTR) continue;
        ok = w > 0;
        if (ok) off += (size_t)w;
    }
    ok = ok && fchmod(fd, 0644) == 0 && fsync(fd) == 0; /* fchmod: the umask may have narrowed 0644 */
    return close(fd) == 0 && ok;
}

/* Rename dir/.name.tmp over dir/name (a planted symlink is replaced, never followed), or just remove it. */
static bool finish_staged(const char *dir, const char *name, bool install) {
    char tmp[600], dst[600];
    if ((size_t)snprintf(tmp, sizeof(tmp), "%s/.%s.tmp", dir, name) >= sizeof(tmp) ||
        (size_t)snprintf(dst, sizeof(dst), "%s/%s", dir, name) >= sizeof(dst))
        return false;
    if (install && rename(tmp, dst) == 0) return true;
    unlink(tmp);
    return false;
}

/* Highest version among the validly signed copies of file on the search path and in dst_dir; -1 if none. */
static int installed_version(const char *file, const char *dst_dir) {
    int best = -1;
    for (size_t i = 0; i <= RULES_DIRS; i++) {
        const char *dir = i < RULES_DIRS ? rules_dir(i) : dst_dir;
        char *buf = NULL, path[600];
        size_t len = 0;
        if (!dir || read_signed_copy(dir, file, &buf, &len, path, sizeof(path)) != BOOTLE_OK) continue;
        int v = file_version(file, buf, len);
        if (v > best) best = v;
        free(buf);
    }
    return best;
}

/* Create dir 0700, or accept an existing one only if it is a real directory we own that nobody else can write:
 * /tmp/bootle_rules could have been planted by another user. */
static bool prepare_dest(const char *dir) {
    if (mkdir(dir, 0700) != 0 && errno != EEXIST) return false;
    struct stat st;
    return lstat(dir, &st) == 0 && S_ISDIR(st.st_mode) && st.st_uid == geteuid() &&
           (st.st_mode & (S_IWGRP | S_IWOTH)) == 0;
}
#endif

bootle_error_t rules_import_verified_dir(const char *src_dir, const char *dst_dir, int *imported_out, char *err_buf,
                                         size_t err_cap) {
    if (imported_out) *imported_out = 0;
    if (err_buf && err_cap) err_buf[0] = '\0';
    if (!src_dir || !dst_dir || !imported_out || !err_buf || err_cap == 0) return BOOTLE_ERR_INVALID_ARG;
#ifdef __EMSCRIPTEN__
    snprintf(err_buf, err_cap, "rule import is not available in this build");
    return BOOTLE_ERR_GENERIC;
#else
    char *data[IMPORT_N] = {0}, *sig[IMPORT_N] = {0};
    size_t len[IMPORT_N] = {0};
    int found = 0;
    bootle_error_t err = BOOTLE_OK;
    /* Pass 1: every present file must verify (signature, schema, version floor) before anything is written. */
    for (size_t i = 0; i < IMPORT_N && err == BOOTLE_OK; i++) {
        const import_spec_t *sp = &IMPORT_SPECS[i];
        char path[600], sig_path[608];
        if ((size_t)snprintf(path, sizeof(path), "%s/%s", src_dir, sp->file) >= sizeof(path)) {
            snprintf(err_buf, err_cap, "source path too long");
            err = BOOTLE_ERR_INVALID_ARG;
            break;
        }
        snprintf(sig_path, sizeof(sig_path), "%s.sig", path);
        err = read_whole_file(path, RULES_MAX_FILE_BYTES, &data[i], &len[i]);
        if (err == BOOTLE_ERR_NOT_FOUND) {
            err = BOOTLE_OK;
            continue;
        }
        if (err != BOOTLE_OK) {
            snprintf(err_buf, err_cap, "%s: cannot read (or larger than 1 MiB)", sp->file);
            break;
        }
        data[i][len[i]] = '\0'; /* read_whole_file allocates max + 1 bytes */
        found++;
        size_t sig_len = 0;
        if (read_whole_file(sig_path, SIG_BYTES, &sig[i], &sig_len) != BOOTLE_OK || sig_len != SIG_BYTES ||
            !sig_valid(data[i], len[i], sig[i])) {
            snprintf(err_buf, err_cap, "%s: signature missing or invalid", sp->file);
            err = BOOTLE_ERR_CORRUPT_DATA;
            break;
        }
        int version = -1;
        if (sp->array_key) {
            void *set = calloc(1, sp->set_size);
            if (!set) {
                snprintf(err_buf, err_cap, "out of memory");
                err = BOOTLE_ERR_OUT_OF_MEMORY;
                break;
            }
            bool parsed = parse_document(data[i], len[i], sp->array_key, sp->parser, set, &version);
            free(set);
            if (!parsed) {
                snprintf(err_buf, err_cap, "%s: malformed or violates the schema", sp->file);
                err = BOOTLE_ERR_CORRUPT_DATA;
                break;
            }
        } else {
            version = rules_yara_version(data[i], len[i]);
        }
        if (version < RULES_MIN_VERSION) {
            snprintf(err_buf, err_cap, "%s: version %d is below the minimum %d", sp->file, version, RULES_MIN_VERSION);
            err = BOOTLE_ERR_CORRUPT_DATA;
            break;
        }
        int installed = installed_version(sp->file, dst_dir);
        if (version < installed) {
            snprintf(err_buf, err_cap, "%s: version %d is older than the installed version %d", sp->file, version, installed);
            err = BOOTLE_ERR_CORRUPT_DATA;
        }
    }
    if (err == BOOTLE_OK && found == 0) {
        snprintf(err_buf, err_cap, "no Bootle rule files found");
        err = BOOTLE_ERR_NOT_FOUND;
    }
    if (err == BOOTLE_OK && !prepare_dest(dst_dir)) {
        snprintf(err_buf, err_cap, "destination is not a private directory owned by this user");
        err = BOOTLE_ERR_IO;
    }
    /* Pass 2: stage exactly the bytes that verified; pass 3 renames only when all of them are on disk. */
    char sig_name[IMPORT_N][64];
    bool staging = err == BOOTLE_OK;
    for (size_t i = 0; i < IMPORT_N; i++) snprintf(sig_name[i], sizeof(sig_name[i]), "%s.sig", IMPORT_SPECS[i].file);
    for (size_t i = 0; i < IMPORT_N && err == BOOTLE_OK; i++) {
        if (!data[i]) continue;
        if (!stage_file(dst_dir, IMPORT_SPECS[i].file, data[i], len[i]) ||
            !stage_file(dst_dir, sig_name[i], sig[i], SIG_BYTES)) {
            snprintf(err_buf, err_cap, "%s: cannot write to the destination; nothing was installed", IMPORT_SPECS[i].file);
            err = BOOTLE_ERR_IO;
        }
    }
    char installed[256] = "";
    for (size_t i = 0; i < IMPORT_N && err == BOOTLE_OK; i++) {
        if (!data[i]) continue;
        const char *file = IMPORT_SPECS[i].file;
        bool sig_done = finish_staged(dst_dir, sig_name[i], true);
        if (!sig_done || !finish_staged(dst_dir, file, true)) {
            snprintf(err_buf, err_cap, "%s: cannot replace it%s; installed %d of %d files: %s", file,
                     sig_done ? " (only its new signature was installed, so it will be refused; import again)" : "",
                     *imported_out, found, installed[0] ? installed : "none");
            err = BOOTLE_ERR_IO;
            break;
        }
        size_t n = strlen(installed);
        snprintf(installed + n, sizeof(installed) - n, "%s%s", n ? ", " : "", file);
        (*imported_out)++;
    }
    if (staging) {
        for (size_t i = 0; i < IMPORT_N && err != BOOTLE_OK; i++) {
            if (!data[i]) continue;
            finish_staged(dst_dir, IMPORT_SPECS[i].file, false);
            finish_staged(dst_dir, sig_name[i], false);
        }
        int dfd = open(dst_dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        if (dfd >= 0) {
            fsync(dfd); /* the renames themselves must survive pulling the stick */
            close(dfd);
        }
    }
    for (size_t i = 0; i < IMPORT_N; i++) {
        free(data[i]);
        free(sig[i]);
    }
    if (err == BOOTLE_OK) LOG_INFO("Imported %d signed rules files into %s", *imported_out, dst_dir);
    return err;
#endif
}

static rules_dbx_set_t g_dbx;
static rules_lkm_set_t g_lkm;
static rules_mbr_set_t g_mbr;
static rules_ioc_set_t g_ioc;
static rules_cache_t g_dbx_cache, g_lkm_cache, g_mbr_cache, g_ioc_cache;

/* Expands the shared lazy-load body for one rule family. */
#define RULES_GET(cache, set, file, key, parser, builtin, out)                                          \
    do {                                                                                                 \
        if (!(out)) return BOOTLE_ERR_INVALID_ARG;                                                        \
        if (!(cache).loaded) {                                                                           \
            memset(&(set), 0, sizeof(set));                                                              \
            (cache).err = load_rules(file, key, parser, &(set), &(set).source, (set).path,               \
                                     sizeof((set).path), &(set).count);                                  \
            if ((cache).err == BOOTLE_OK && (set).source == RULES_SOURCE_BUILTIN && !builtin(&(set))) {   \
                (cache).err = BOOTLE_ERR_CORRUPT_DATA;                                                    \
            }                                                                                            \
            (cache).loaded = true;                                                                       \
        }                                                                                                \
        *(out) = (cache).err == BOOTLE_OK ? &(set) : NULL;                                                \
        return (cache).err;                                                                              \
    } while (0)

bootle_error_t rules_get_dbx(const rules_dbx_set_t **out) {
    RULES_GET(g_dbx_cache, g_dbx, DBX_FILE, "revocations", parse_dbx_entry, builtin_dbx, out);
}

bootle_error_t rules_get_lkm(const rules_lkm_set_t **out) {
    RULES_GET(g_lkm_cache, g_lkm, LKM_FILE, "signatures", parse_lkm_entry, builtin_lkm, out);
}

bootle_error_t rules_get_mbr(const rules_mbr_set_t **out) {
    RULES_GET(g_mbr_cache, g_mbr, MBR_FILE, "signatures", parse_mbr_entry, builtin_mbr, out);
}

bootle_error_t rules_get_ioc(const rules_ioc_set_t **out) {
    RULES_GET(g_ioc_cache, g_ioc, IOC_FILE, "files", parse_ioc_entry, builtin_ioc, out);
}

void rules_reset_cache(void) {
    yara_scan_reset();
    g_ioc_cache.loaded = false;
    g_dbx_cache.loaded = false;
    g_lkm_cache.loaded = false;
    g_mbr_cache.loaded = false;
}

/* ---- Volatility 3 JSON renderer output ------------------------------------------------- */

typedef struct {
    volatility_row_t *out;
    int max, count, flagged;
} vol_ctx_t;

static bool vol_rows(jp_t *p, vol_ctx_t *c);

static bool vol_row(jp_t *p, vol_ctx_t *c) {
    if (!jp_enter(p, '{')) return false;
    volatility_row_t row = { "" };
    size_t n = 0;
    bool first = true, handler = false, unknown = false;
    char key[64];
    int r;
    while ((r = jp_member(p, &first, key, sizeof(key))) == 1) {
        if (strcmp(key, "__children") == 0) {
            if (!vol_rows(p, c)) return false;
            continue;
        }
        char val[128] = "";
        jp_ws(p);
        size_t start = p->pos;
        if (p->pos < p->len && p->s[p->pos] == '"') {
            if (jp_str(p, val, sizeof(val)) < 0) return false;
        } else {
            if (!jp_skip(p)) return false;
            size_t vlen = p->pos - start;   /* raw token: number, true/false/null */
            if (vlen >= sizeof(val)) vlen = sizeof(val) - 1;
            memcpy(val, p->s + start, vlen);
            val[vlen] = '\0';
        }
        if (strcmp(key, "Handler Symbol") == 0) {
            handler = true;
            unknown = strcmp(val, "UNKNOWN") == 0;
        }
        if (n < sizeof(row.detail)) {
            int w = snprintf(row.detail + n, sizeof(row.detail) - n, "%s%s=%s", n ? ", " : "", key, val);
            if (w > 0) n += (size_t)w;
        }
    }
    if (r != 0) return false;
    if (handler && !unknown) return true;
    for (char *s = row.detail; *s; s++)    /* hostile memory: no terminal escapes */
        if ((unsigned char)*s < 0x20 || *s == 0x7f) *s = '?';
    c->flagged++;
    if (c->count < c->max) c->out[c->count++] = row;
    return true;
}

static bool vol_rows(jp_t *p, vol_ctx_t *c) {
    if (!jp_enter(p, '[')) return false;
    bool first = true;
    int r;
    while ((r = jp_element(p, &first)) == 1)
        if (!vol_row(p, c)) return false;
    return r == 0;
}

bootle_error_t rules_parse_volatility(const char *text, size_t len, volatility_row_t *out, int max, int *flagged) {
    if (!text || !flagged || (max > 0 && !out)) return BOOTLE_ERR_INVALID_ARG;
    jp_t p = { text, len, 0, 0 };
    vol_ctx_t c = { out, max, 0, 0 };
    *flagged = 0;
    if (!vol_rows(&p, &c)) return BOOTLE_ERR_CORRUPT_DATA;
    jp_ws(&p);
    if (p.pos != p.len) return BOOTLE_ERR_CORRUPT_DATA;
    *flagged = c.flagged;
    return BOOTLE_OK;
}
