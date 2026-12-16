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
    // 1. Syscall Table Manipulation
    { "sys_call_table",      "LKM_HOOK_SYS_CALL_TABLE", "Syscall Table Hooking",
      "CRITICAL", "Direct reference or modification to the kernel sys_call_table" },
    { "kallsyms_lookup_name","LKM_KALLSYMS_LOOKUP",     "Dynamic Kernel Symbol Resolution",
      "MEDIUM",   "Resolves unexported kernel symbols at runtime (used for syscall hooking)" },

    // 2. Diamorphine & Derivatives
    { "diamorphine",         "LKM_DIAMORPHINE_CORE",    "Diamorphine Rootkit",
      "CRITICAL", "Matches Diamorphine rootkit core symbol signatures" },
    { "hacked_kill",         "LKM_HOOK_KILL",           "Kill Syscall Interceptor",
      "CRITICAL", "Hooks sys_kill to execute root backdoor signals (e.g. signal 64 root escalation)" },
    { "hacked_getdents",     "LKM_HOOK_GETDENTS",       "Directory Entry Hider",
      "CRITICAL", "Hooks sys_getdents to hide rootkit files and directories from userland" },
    { "hacked_getdents64",   "LKM_HOOK_GETDENTS64",     "Directory Entry Hider (64-bit)",
      "CRITICAL", "Hooks sys_getdents64 to hide rootkit files and directories from userland" },
    { "is_invisible",        "LKM_DKOM_HIDE_MODULE",    "LKM Kernel Object Hiding (DKOM)",
      "CRITICAL", "Unlinks module from the sysfs/lsmod list using Direct Kernel Object Manipulation" },
    { "hide_proc",           "LKM_DKOM_HIDE_PROC",      "Process Hiding Mechanism",
      "CRITICAL", "Hides malicious PID structures from /proc directory walks" },

    // 3. Ftrace / Kprobe Hooking (Reptile / Suterusu / Ftrace Hooks)
    { "fh_install_hook",     "LKM_FTRACE_HOOK_INSTALL", "Ftrace Syscall Hijack",
      "CRITICAL", "Uses Linux ftrace subsystem to redirect kernel execution flow" },
    { "fh_remove_hook",      "LKM_FTRACE_HOOK_REMOVE",  "Ftrace Hook Uninstaller",
      "HIGH",     "Ftrace hook removal routine" },
    { "khook_init",          "LKM_KHOOK_ENGINE",        "Khook In-Kernel Hooking Engine",
      "CRITICAL", "Generic kernel-mode inline function hooking framework" },
    { "rep_hook",            "LKM_REPTILE_HOOK",        "Reptile Rootkit Hook",
      "CRITICAL", "Matches Reptile Linux rootkit network and file hook signatures" },
    { "suterusu",            "LKM_SUTERUSU_SIGNATURE",  "Suterusu Rootkit",
      "CRITICAL", "Matches Suterusu LKM rootkit framework signatures" },

    // 4. Network Packet Interceptors
    { "tcp4_seq_show",       "LKM_NET_PORT_HIDER",      "TCP Network Port Hider",
      "CRITICAL", "Hooks tcp4_seq_show to hide listening reverse shell ports from netstat/ss" },
    { "udp4_seq_show",       "LKM_NET_PORT_HIDER",      "UDP Network Port Hider",
      "CRITICAL", "Hooks udp4_seq_show to hide UDP listening ports" }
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
    // Rovnix / Carberp: INT 13h hook setup redirecting to hidden sectors
    { "Rovnix / Carberp MBR Bootkit", "MBR_BOOTKIT_ROVNIX", "mbr_bootstrap", "CRITICAL", false,
      "Matches Rovnix/Carberp MBR bootstrap hook redirecting execution to hidden sectors before partition table",
      { "fa31c08ed88ed0bc007cfbcd13", NULL } },
    // Its stack setup prologue is also the start of legitimate MBRs, so it counts only in unrecognized code
    { "Rovnix / Carberp MBR Bootkit (shared prologue)", "MBR_BOOTKIT_ROVNIX", "mbr_bootstrap", "CRITICAL", true,
      "Matches the Rovnix/Carberp MBR setup prologue, which legitimate boot loaders share, in unrecognized MBR code",
      { "fa33c08ed08ed88ec0bc007c", NULL } },
    // TDL4 / Mebroot: overwrites INT 13h IVT vector at 0x0000:0x004c
    { "TDL4 / Sinowal (Mebroot) Bootkit", "MBR_BOOTKIT_TDL4_MEBROOT", "mbr_bootstrap", "CRITICAL", false,
      "Intercepts and rewires INT 13h BIOS disk handler to execute rootkit payload from reserved sectors",
      { "31c08ed889164c00", "8cc88ed8a14c00", NULL } },
    // Stoned / Michelangelo: "Your PC is now Stoned!" or relocation to 0x9FC0
    { "Stoned / Legacy MBR Bootkit", "MBR_BOOTKIT_STONED", "mbr_bootstrap", "CRITICAL", false,
      "Classic MBR bootkit hooking INT 13h and relocating original boot sector to high memory (0x9FC0)",
      { "596f7572205043206973206e6f772053746f6e656421", "cd137205ea0000c09f", NULL } },
    // HermeticWiper / ransomware: fake repair screens or destructive zeroing loop
    { "HermeticWiper / Ransomware MBR Payload", "MBR_WIPER_RANSOMWARE", "mbr_bootstrap", "CRITICAL", false,
      "Destructive MBR wiper or ransomware screen replacing standard OS bootloader with fake repair screen / wiper loop",
      { "526570616972696e672066696c6573797374656d",
        "596f757220616374696f6e61626c652066696c65732061726520656e63727970746564",
        "43484b44534b20697320726570616972696e67", "31c08ed8b9000231c0aa", NULL } },
    // Clean MBRs only read (INT 13h ah=02h/42h), never write (mov ah,03h/43h; int 13h)
    { "Anomalous Direct Disk Write in MBR Code", "MBR_HEURISTIC_DISK_WRITE", "mbr_bootstrap", "HIGH", true,
      "Unrecognized MBR bootstrap code invokes BIOS INT 13h disk write routines (suspicious self-propagating bootkit)",
      { "b403cd13", "b443cd13", NULL } },
    // GAPZ / Cidox: VBR jump into reserved clusters hooking INT 13h
    { "GAPZ / Cidox VBR Bootkit", "VBR_BOOTKIT_GAPZ", "vbr_sector", "CRITICAL", false,
      "Partition VBR contains GAPZ/Cidox bootloader hook hijacking control flow before Windows kernel initialization",
      { "eb58905657538cc8", NULL } }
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
    { "IOC_JYNX2", "Jynx2 LD_PRELOAD Rootkit", "Jynx2 installs its hooking libraries under /XxJynx",
      { "/XxJynx/jynx2.so", "/XxJynx/reality.so", NULL } },
    { "IOC_REPTILE", "Reptile Rootkit", "Reptile keeps its control tools in its default /reptile directory",
      { "/reptile/reptile_cmd", "/reptile/reptile_shell", "/reptile/reptile_start", NULL } },
    { "IOC_KINSING", "Kinsing Cryptojacker", "Kinsing drops libsystem.so (preloaded to hide its miner) and its kdevtmpfsi miner",
      { "/etc/libsystem.so", "/var/tmp/kinsing", "/var/tmp/kdevtmpfsi", "/tmp/kinsing", "/tmp/kdevtmpfsi", NULL } },
    { "IOC_EBURY_LIBNS2", "Ebury OpenSSH Backdoor", "Ebury (Operation Windigo) loads its backdoor from libns2.so",
      { "/lib/libns2.so", "/lib64/libns2.so", "/lib/x86_64-linux-gnu/libns2.so", "/usr/lib64/libns2.so", NULL } },
    { "IOC_SUCKIT", "SucKIT Rootkit", "SucKIT replaces init and hides its files under these paths",
      { "/sbin/initsk12", "/sbin/initxrk", "/usr/share/locale/sk/.sk12", NULL } },
    { "IOC_T0RN", "T0rn Rootkit", "T0rn keeps its tools in hidden directories under /usr",
      { "/usr/src/.puta", "/usr/info/.t0rn", NULL } },
    { "IOC_PHALANX2", "Phalanx2 Rootkit", "Phalanx2 stores its configuration in /etc/khubd.p2",
      { "/etc/khubd.p2", NULL } },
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

/* First search directory containing `file` -> path; false when absent everywhere. */
static bool locate_rules_file(const char *file, char *path, size_t cap) {
    const char *env = getenv("BOOTLE_RULES_DIR");
    const char *only = getenv("BOOTLE_RULES_DIR_ONLY");
    bool env_only = only && strcmp(only, "1") == 0;
    const char *dirs[] = { (env && *env) ? env : NULL, "/persistence/rules", "/usr/share/bootle/rules", "./rules" };
    size_t ndirs = env_only ? 1 : ARRAY_LEN(dirs);
    for (size_t i = 0; i < ndirs; i++) {
        if (!dirs[i]) continue;
        if ((size_t)snprintf(path, cap, "%s/%s", dirs[i], file) >= cap) continue;
        struct stat st;
        // Anything other than "does not exist" counts as present, so unreadable rules fail closed.
        if (stat(path, &st) == 0 || (errno != ENOENT && errno != ENOTDIR)) return true;
    }
    return false;
}

bootle_error_t rules_read_signed(const char *file, char **buf, size_t *len, char *path, size_t path_cap) {
    if (!file || !buf || !len || !path || path_cap == 0) return BOOTLE_ERR_INVALID_ARG;
    *buf = NULL;
    *len = 0;
    if (!locate_rules_file(file, path, path_cap)) {
        path[0] = '\0';
        return BOOTLE_ERR_NOT_FOUND;
    }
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

/* dir/name <- data through a fresh temp file and rename, so a planted symlink is replaced, never followed. */
static bool write_atomic(const char *dir, const char *name, const char *data, size_t len) {
    char tmp[600], dst[600];
    if ((size_t)snprintf(tmp, sizeof(tmp), "%s/.%s.tmp", dir, name) >= sizeof(tmp) ||
        (size_t)snprintf(dst, sizeof(dst), "%s/%s", dir, name) >= sizeof(dst))
        return false;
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
    ok = close(fd) == 0 && ok;
    if (ok && rename(tmp, dst) == 0) return true;
    unlink(tmp);
    return false;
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
    /* Pass 2: write exactly the bytes that verified. */
    for (size_t i = 0; i < IMPORT_N && err == BOOTLE_OK; i++) {
        if (!data[i]) continue;
        char sig_name[64];
        snprintf(sig_name, sizeof(sig_name), "%s.sig", IMPORT_SPECS[i].file);
        if (!write_atomic(dst_dir, IMPORT_SPECS[i].file, data[i], len[i]) ||
            !write_atomic(dst_dir, sig_name, sig[i], SIG_BYTES)) {
            snprintf(err_buf, err_cap, "%s: cannot write to the destination", IMPORT_SPECS[i].file);
            err = BOOTLE_ERR_IO;
            break;
        }
        (*imported_out)++;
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
