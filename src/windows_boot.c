/**
 * @file windows_boot.c
 * @brief Windows boot chain check: what bootkits such as FinSpy and ESPecter patch on the system partition.
 */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE
#endif

#include "windows_boot.h"
#include "uefi_analyzer.h"
#include "rules_loader.h"
#include "logger.h"
#include "firmware_auditor.h"
#include "reg_hive.h"
#include "crypto_utils.h"
#include "scan_io.h"

#include <ctype.h>
#include <errno.h>
#include <dirent.h>
#include <stdarg.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <unistd.h>

/* NTFS names are case-insensitive but ntfs3 lookups are not: find <dir>/<name> by any case. A symlink, or a path
 * that does not fit in out, is not found: a link planted on the target could lead outside it. */
static bool ci_child(const char *dir, const char *name, char *out, size_t n) {
    if (!name || !name[0] || strchr(name, '/') || strcmp(name, ".") == 0 || strcmp(name, "..") == 0) return false;
    struct stat st;
    int w = snprintf(out, n, "%s/%s", dir, name);
    if (w >= 0 && (size_t)w < n && lstat(out, &st) == 0) return !S_ISLNK(st.st_mode);
    DIR *d = opendir(dir);
    if (!d) return false;
    struct dirent *de;
    bool found = false;
    while (!found && (de = readdir(d)) != NULL) {
        if (strcasecmp(de->d_name, name) != 0) continue;
        w = snprintf(out, n, "%s/%s", dir, de->d_name);
        found = w >= 0 && (size_t)w < n && lstat(out, &st) == 0 && !S_ISLNK(st.st_mode);
    }
    closedir(d);
    return found;
}

/* <dir>/<rel> by any case, rel split on '\\' or '/'. Refuses "..", symlinks and a final non-regular file:
 * rel comes from a hive the attacker controls. */
static bool ci_walk(const char *dir, const char *rel, char *out, size_t n, bool want_dir) {
    char cur[PATH_MAX], next[PATH_MAX], part[256];
    if ((size_t)snprintf(cur, sizeof(cur), "%s", dir) >= sizeof(cur)) return false;
    struct stat st = {0};
    while (*rel) {
        size_t len = strcspn(rel, "\\/");
        if (len >= sizeof(part)) return false;
        memcpy(part, rel, len);
        part[len] = '\0';
        rel += len + (rel[len] != '\0');
        if (len == 0 || strcmp(part, ".") == 0) continue;
        if (strcmp(part, "..") == 0 || !ci_child(cur, part, next, sizeof(next))) return false;
        if (lstat(next, &st) != 0 || S_ISLNK(st.st_mode)) return false;
        memcpy(cur, next, sizeof(cur));
    }
    if (want_dir ? !S_ISDIR(st.st_mode) : !S_ISREG(st.st_mode)) return false;
    return (size_t)snprintf(out, n, "%s", cur) < n;
}

static bool ci_path(const char *dir, const char *rel, char *out, size_t n) { return ci_walk(dir, rel, out, n, false); }
static bool ci_dir(const char *dir, const char *rel, char *out, size_t n) { return ci_walk(dir, rel, out, n, true); }

#define HIVE_CAP (256u << 20)

/* path opened for reading only if it is a regular file, not a symlink, FIFO or device that could hang the read
 * or lead outside the target; NULL otherwise. */
static FILE *open_regular(const char *path) {
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0) return NULL;
    struct stat st;
    FILE *fp = fstat(fd, &st) == 0 && S_ISREG(st.st_mode) ? fdopen(fd, "rb") : NULL;
    if (!fp) close(fd);
    return fp;
}

/* Whole non-empty regular file (no symlink, FIFO or device) in a malloc'd buffer, or NULL. */
static uint8_t *read_file(const char *path, size_t cap, size_t *len) {
    uint8_t *buf;
    if (scan_read_regular_file(path, cap, true, false, &buf, len) != 0) return NULL;
    if (*len == 0) {
        free(buf);
        return NULL;
    }
    return buf;
}

/* A registry hive file parsed into h; the caller frees the returned buffer, NULL when unreadable or not a hive. */
static uint8_t *open_hive(const char *path, reg_hive_t *h, uint32_t *top) {
    size_t len = 0;
    uint8_t *buf = read_file(path, HIVE_CAP, &len);
    if (buf && (reg_hive_open(buf, len, h) != BOOTLE_OK || (*top = reg_hive_root(h)) == 0)) {
        free(buf);
        buf = NULL;
    }
    return buf;
}

static bool system32(const char *root, char *out, size_t n) {
    char win[512];
    return ci_child(root, "Windows", win, sizeof(win)) && ci_child(win, "System32", out, n);
}

bool winboot_is_windows_root(const char *root) {
    char s32[512], krnl[512];
    return root && system32(root, s32, sizeof(s32)) && ci_child(s32, "ntoskrnl.exe", krnl, sizeof(krnl));
}

/* Catalog bounds against a hostile CatRoot: real installs hold a few thousand catalogs and a few hundred thousand
 * member hashes. */
#define CAT_MAX_FILES 65536
#define CAT_MAX_SIZE (64u << 20)
#define CAT_MAX_HASHES ((size_t)1 << 21)

static const uint8_t *g_cat_ca;
static size_t g_cat_ca_len;

void winboot_set_catalog_ca(const uint8_t *ca_der, size_t ca_len) {
    g_cat_ca = ca_der;
    g_cat_ca_len = ca_len;
}

typedef struct {
    uint8_t (*h)[32]; // sorted SHA-256 Authenticode hashes from verified catalogs
    size_t n;
} cat_index_t;

static int cmp_hash(const void *a, const void *b) { return memcmp(a, b, 32); }

/* Hashes listed in the verified catalogs of <s32>/CatRoot/{F750E6C3-...}; a catalog that does not verify adds none. */
static void load_catalogs(const char *s32, cat_index_t *ix) {
    char dir[512], path[1024];
    if (!ci_dir(s32, "CatRoot/{F750E6C3-38EE-11D1-85E5-00C04FC295EE}", dir, sizeof(dir))) return;
    DIR *d = opendir(dir);
    if (!d) return;
    struct dirent *de;
    size_t cap = 0;
    int files = 0, rejected = 0;
    while (files < CAT_MAX_FILES && (de = readdir(d)) != NULL) {
        size_t nlen = strlen(de->d_name);
        if (nlen < 5 || strcasecmp(de->d_name + nlen - 4, ".cat") != 0) continue;
        int w = snprintf(path, sizeof(path), "%s/%s", dir, de->d_name);
        size_t len = 0;
        uint8_t *buf = w > 0 && (size_t)w < sizeof(path) ? read_file(path, CAT_MAX_SIZE, &len) : NULL;
        if (!buf) continue;
        files++;
        for (;;) {
            int room = (int)(cap - ix->n);
            int got = authenticode_catalog_hashes(buf, len, g_cat_ca, g_cat_ca_len, ix->h ? ix->h + ix->n : NULL, room);
            if (got == room && cap < CAT_MAX_HASHES) {  // may have been cut short: grow and parse again
                size_t ncap = cap ? cap * 2 : 4096;
                if (ncap > CAT_MAX_HASHES) ncap = CAT_MAX_HASHES;
                uint8_t (*h)[32] = realloc(ix->h, ncap * 32);
                if (!h) break;
                ix->h = h;
                cap = ncap;
                continue;
            }
            if (got > 0) ix->n += (size_t)got;
            rejected += got < 0;
            break;
        }
        free(buf);
    }
    closedir(d);
    if (ix->n) qsort(ix->h, ix->n, 32, cmp_hash);
    LOG_INFO("Windows boot: %d catalog(s), %d rejected, %zu hashes", files, rejected, ix->n);
}

static bool cat_has(const cat_index_t *ix, const char *hex) {
    uint8_t key[32];
    if (!ix->n || strlen(hex) != 64) return false;
    for (int i = 0; i < 32; i++) {
        unsigned v;
        if (sscanf(hex + i * 2, "%2x", &v) != 1) return false;
        key[i] = (uint8_t)v;
    }
    return bsearch(key, ix->h, ix->n, 32, cmp_hash) != NULL;
}

/* rule is a WIN_* ID for persistence and ransomware findings, NULL for boot chain findings. */
__attribute__((format(printf, 6, 7)))
static void add_findingf(winboot_scan_result_t *res, const char *path, const pe_efi_info_t *pe, bootle_severity_t sev,
                         const char *rule, const char *fmt, ...) {
    char reason[sizeof(res->findings[0].reason)];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(reason, sizeof(reason), fmt, ap);
    va_end(ap);
    LOG_WARN("Windows boot: %s %s", path, reason);
    // Count past a full table so the verdict knows a finding, maybe a worse one, was dropped.
    if (res->threats_detected++ >= MAX_WINBOOT_THREATS) return;
    winboot_finding_t *f = &res->findings[res->threats_detected - 1];
    snprintf(f->file_path, sizeof(f->file_path), "%s", path);
    snprintf(f->sha256, sizeof(f->sha256), "%s", pe ? pe->sha256 : "");
    snprintf(f->reason, sizeof(f->reason), "%s", reason);
    snprintf(f->rule_id, sizeof(f->rule_id), "%s", rule ? rule : "");
    f->severity = sev;
}

/* name in lc at or after from, as a program: after the start, a blank, a quote or a path separator, then ".exe" or
 * nothing, then the end, a blank or a quote. Returns the text after it, or NULL. */
static const char *program_at(const char *lc, const char *from, const char *name) {
    size_t n = strlen(name);
    for (const char *p = strstr(from, name); p; p = strstr(p + 1, name)) {
        if (p > lc && !strchr(" \t\"'\\/", p[-1])) continue;
        const char *e = p + n;
        if (strncmp(e, ".exe", 4) == 0) e += 4;
        if (!*e || strchr(" \t\"'", *e)) return e;
    }
    return NULL;
}

/* A lowercase command line that runs a script host, or a program from a folder any user (or a dropper) can write. */
static const char *suspect_lc(char *lc) {
    static const char *const hosts[] = { "powershell", "pwsh", "mshta", "wscript", "cscript" };
    static const char *const dirs[] = { "\\windows\\temp\\", "\\appdata\\local\\temp\\", "\\users\\public\\",
                                        "\\$recycle.bin\\", "\\perflogs\\", "%temp%", "%tmp%", "%public%", "%appdata%" };
    for (size_t k = 0; k < sizeof(hosts) / sizeof(hosts[0]); k++)
        if (program_at(lc, lc, hosts[k])) return "runs a script host";
    if (strstr(lc, "%comspec%")) return "runs a script host";
    for (const char *e = lc; (e = program_at(lc, e, "cmd")) != NULL;) {
        e += strspn(e, " \t\"'");
        if (e[0] == '/' && (e[1] == 'c' || e[1] == 'k')) return "runs a script host";
    }
    for (char *s = lc; (s = strchr(s, '/')) != NULL;) *s = '\\';
    for (size_t k = 0; k < sizeof(dirs) / sizeof(dirs[0]); k++)
        if (strstr(lc, dirs[k])) return "runs from a user-writable folder";
    return NULL;
}

const char *winboot_suspect_command(const char *cmd) {
    char *lc = strdup(cmd);
    if (!lc) return "could not be checked (out of memory)";
    for (char *s = lc; *s; s++) *s = (char)tolower((unsigned char)*s);
    const char *why = suspect_lc(lc);
    free(lc);
    return why;
}

static void check_file(winboot_scan_result_t *res, const cat_index_t *cat, const char *path, bool core) {
    pe_efi_info_t pe;
    memset(&pe, 0, sizeof(pe));
    bootle_error_t e = uefi_parse_pe_file(path, &pe);
    res->files_checked++;
    if (e == BOOTLE_ERR_CORRUPT_DATA) { add_findingf(res, path, NULL, SEVERITY_HIGH, NULL, "is not a valid PE image"); return; }
    if (e != BOOTLE_OK) { res->not_checked++; res->core_unverified += core; return; }
    switch (pe.authenticode_state) {
        case AUTHENTICODE_HASH_MISMATCH:
            add_findingf(res, path, &pe, SEVERITY_CRITICAL, NULL, "was changed after it was signed"); break;
        case AUTHENTICODE_INVALID:
            add_findingf(res, path, &pe, SEVERITY_HIGH, NULL, "has a signature that does not verify"); break;
        case AUTHENTICODE_UNSUPPORTED:
            res->not_checked++; res->core_unverified += core; break;
        case AUTHENTICODE_NONE:
            if (cat_has(cat, pe.authenticode_sha256)) res->catalog_signed++;
            else if (core) add_findingf(res, path, &pe, SEVERITY_HIGH, NULL, "has no embedded signature");
            else res->drivers_unsigned++;
            break;
        case AUTHENTICODE_VALID:
            if (pe.authenticode_microsoft) break;
            if (core) add_findingf(res, path, &pe, SEVERITY_CRITICAL, NULL, "is signed, but not by Microsoft");
            else res->drivers_third_party++;  // shortcut: legacy cross-signed drivers chain elsewhere; check against db later
            break;
    }
    for (int i = 0; i < pe.yara_count && !pe.authenticode_microsoft; i++) {
        add_findingf(res, path, &pe, pe.yara[i].severity, NULL, "matches YARA rule %.63s", pe.yara[i].rule);
    }
}

static const char *const CORE[] = { "winload.efi", "winload.exe", "winresume.efi", "winresume.exe",
                                   "ntoskrnl.exe", "hal.dll", "ci.dll" };

void winboot_each_core_file(const char *root, void (*fn)(const char *path, void *user), void *user) {
    char s32[512], path[512];
    if (!root || !fn || !system32(root, s32, sizeof(s32))) return;
    for (size_t i = 0; i < sizeof(CORE) / sizeof(CORE[0]); i++)
        if (ci_child(s32, CORE[i], path, sizeof(path))) fn(path, user);
}

/* ImagePath (or the default System32\\drivers\\<name>.sys) to a file under the install. */
static bool image_file(const char *root, const char *win, const char *img, char *out, size_t n) {
    const char *p = img, *base = win;
    if (strncmp(p, "\\??\\", 4) == 0) p += 4;
    if (strncasecmp(p, "\\SystemRoot\\", 12) == 0) p += 12;
    else if (strncasecmp(p, "%SystemRoot%\\", 13) == 0) p += 13;
    else if (isalpha((unsigned char)p[0]) && p[1] == ':') { p += 2; base = root; }  // shortcut: assumes the system drive
    else if (p[0] == '\\') base = root;
    return ci_path(base, p, out, n);
}

/* Boot-start services (Start = 0) in the SYSTEM hive, except the .sys files in System32\\drivers, which the caller
 * already checked. shortcut: changes still in the hive's .LOG1/.LOG2 transaction logs are not applied. */
static void check_boot_start(winboot_scan_result_t *res, const cat_index_t *cat, const char *root, const char *win,
                             const char *drv) {
    char path[PATH_MAX], hive[512], cs[16], name[256], def[300];
    reg_hive_t h;
    uint32_t cur = 0, svcs = 0, top = 0;
    uint8_t *buf = ci_path(win, "System32/config/SYSTEM", hive, sizeof(hive)) ? open_hive(hive, &h, &top) : NULL;
    if (buf && reg_hive_dword(&h, reg_hive_subkey(&h, top, "Select"), "Current", &cur) && cur > 0 && cur < 1000) {
        snprintf(cs, sizeof(cs), "ControlSet%03u", cur);
        svcs = reg_hive_subkey(&h, reg_hive_subkey(&h, top, cs), "Services");
    }
    if (!svcs) {
        LOG_WARN("Windows boot: cannot read the service list of %s", win);
        res->not_checked++;
        free(buf);
        return;
    }
    size_t dlen = strlen(drv);
    uint32_t svc, start;
    for (uint32_t i = 0; (svc = reg_hive_subkey_at(&h, svcs, i, name, sizeof(name))) != 0; i++) {
        if (!reg_hive_dword(&h, svc, "Start", &start) || start > 2) continue;
        char *img = reg_hive_string_dup(&h, svc, "ImagePath");
        const char *why = img ? winboot_suspect_command(img) : NULL;
        if (why) {
            add_findingf(res, hive, NULL, SEVERITY_HIGH, "WIN_SERVICE_COMMAND", "auto-start service %.30s %s: %.30s", name, why, img);
        }
        if (start != 0) {
            free(img);
            continue;
        }
        res->boot_start++;
        snprintf(def, sizeof(def), "System32\\drivers\\%s.sys", name);
        bool found = image_file(root, win, img ? img : def, path, sizeof(path));
        free(img);
        if (!found) {
            res->not_checked++;
            continue;
        }
        const char *slash = strrchr(path, '/');
        size_t blen = slash ? strlen(slash + 1) : 0;
        if (slash && (size_t)(slash - path) == dlen && strncmp(path, drv, dlen) == 0 && blen >= 5 &&
            strcasecmp(slash + 1 + blen - 4, ".sys") == 0)
            continue;
        check_file(res, cat, path, false);
    }
    res->not_checked += h.incomplete;
    free(buf);
}

/* BCD elements (bcdedit names) that switch off a boot protection when set on any object. */
static const struct {
    const char *type;
    bootle_severity_t sev;
    const char *reason;
} BCD_FLAGS[] = {
    { "16000049", SEVERITY_HIGH, "BCD: testsigning is on: drivers need no trusted signature" },
    { "16000048", SEVERITY_HIGH, "BCD: nointegritychecks is on: code integrity is off" },
    { "16000010", SEVERITY_MEDIUM, "BCD: the boot debugger is on" },
    { "260000a0", SEVERITY_MEDIUM, "BCD: the kernel debugger is on" },
};
#define BCD_APP_PATH "12000002"
#define BCD_OS_LOADER 0x10200003u

bootle_error_t winboot_check_bcd(const char *esp, winboot_scan_result_t *res) {
    if (!esp || !res) return BOOTLE_ERR_INVALID_ARG;
    char path[512];
    if (!ci_path(esp, "EFI/Microsoft/Boot/BCD", path, sizeof(path))) return BOOTLE_ERR_NOT_FOUND;
    size_t len = 0;
    uint8_t *buf = read_file(path, HIVE_CAP, &len);
    if (!buf) return BOOTLE_ERR_IO;
    reg_hive_t h;
    uint32_t objs = 0;
    if (reg_hive_open(buf, len, &h) == BOOTLE_OK) objs = reg_hive_subkey(&h, reg_hive_root(&h), "Objects");
    if (!objs) {
        free(buf);
        add_findingf(res, path, NULL, SEVERITY_HIGH, NULL, "BCD store is not a valid registry hive");
        return BOOTLE_OK;
    }
    char guid[64], app[512];
    uint32_t obj, type, blen;
    const uint8_t *d;
    for (uint32_t i = 0; (obj = reg_hive_subkey_at(&h, objs, i, guid, sizeof(guid))) != 0; i++) {
        uint32_t els = reg_hive_subkey(&h, obj, "Elements");
        for (size_t f = 0; f < sizeof(BCD_FLAGS) / sizeof(BCD_FLAGS[0]); f++)
            if (reg_hive_value(&h, reg_hive_subkey(&h, els, BCD_FLAGS[f].type), "Element", &type, &d, &blen) &&
                blen > 0 && d[0] != 0)
                add_findingf(res, path, NULL, BCD_FLAGS[f].sev, NULL, "%s", BCD_FLAGS[f].reason);
        if (reg_hive_value(&h, reg_hive_subkey(&h, els, "16000009"), "Element", &type, &d, &blen) && blen > 0 && d[0] == 0) {
            int before = res->threats_detected;
            add_findingf(res, path, NULL, SEVERITY_MEDIUM, NULL, "BCD: automatic recovery is off (bcdedit recoveryenabled No)");
            if (before < MAX_WINBOOT_THREATS)
                snprintf(res->findings[before].rule_id, sizeof(res->findings[before].rule_id), "WIN_RANSOM_RECOVERY_OFF");
        }
        uint32_t otype = 0;
        if (!reg_hive_dword(&h, reg_hive_subkey(&h, obj, "Description"), "Type", &otype) || otype != BCD_OS_LOADER ||
            !reg_hive_string(&h, reg_hive_subkey(&h, els, BCD_APP_PATH), "Element", app, sizeof(app)))
            continue;
        // WinRE and Windows Setup entries load winload from system32\boot.
        static const char *const loaders[] = { "\\Windows\\system32\\winload.efi", "\\Windows\\system32\\winload.exe",
                                               "\\Windows\\system32\\boot\\winload.efi",
                                               "\\Windows\\system32\\boot\\winload.exe" };
        size_t l = 0;
        while (l < 4 && strcasecmp(app, loaders[l]) != 0) l++;
        if (l == 4) {
            add_findingf(res, path, NULL, SEVERITY_CRITICAL, NULL, "BCD: Windows loads %.60s, not winload", app);
        }
    }
    res->not_checked += h.incomplete;
    free(buf);
    LOG_INFO("Windows boot: BCD store %s read", path);
    return BOOTLE_OK;
}

/* Registry key by a backslash path below key, or 0. */
static uint32_t key_path(const reg_hive_t *h, uint32_t key, const char *rel) {
    char part[128];
    while (key && *rel) {
        size_t len = strcspn(rel, "\\");
        if (len >= sizeof(part)) return 0;
        memcpy(part, rel, len);
        part[len] = '\0';
        rel += len + (rel[len] != '\0');
        key = reg_hive_subkey(h, key, part);
    }
    return key;
}

/* One entry (len bytes, maybe quoted) is exe by bare name or in the Windows or System32 folder, with no arguments:
 * "evil.exe \\explorer.exe" or C:\\Users\\Public\\explorer.exe is not. */
static bool system_entry(const char *v, size_t len, const char *exe) {
    static const char *const dirs[] = { "", "%SystemRoot%\\", "%SystemRoot%\\system32\\", "\\Windows\\",
                                        "\\Windows\\system32\\" };
    size_t first = 0, elen = strlen(exe);
    if (len >= 2 && v[0] == '"' && v[len - 1] == '"') { v++; len -= 2; }
    if (len >= 2 && isalpha((unsigned char)v[0]) && v[1] == ':') { v += 2; len -= 2; first = 3; }  // a drive only before \\Windows
    for (size_t k = first; k < sizeof(dirs) / sizeof(dirs[0]); k++) {
        size_t dlen = strlen(dirs[k]);
        if (len == dlen + elen && strncasecmp(v, dirs[k], dlen) == 0 && strncasecmp(v + dlen, exe, elen) == 0)
            return true;
    }
    return false;
}

/* Every comma-separated entry of v is exe (see system_entry). */
static bool only_entries(const char *v, const char *exe) {
    while (*v) {
        while (*v == ' ' || *v == ',') v++;
        size_t len = strcspn(v, ",");
        while (len > 0 && v[len - 1] == ' ') len--;
        if (len > 0 && !system_entry(v, len, exe)) return false;
        v += len;
        while (*v && *v != ',') v++;
    }
    return true;
}

static const char *const ACCESSIBILITY[] = { "sethc.exe", "utilman.exe", "osk.exe", "magnify.exe", "narrator.exe",
                                             "displayswitch.exe", "atbroker.exe" };

static bool is_accessibility(const char *exe) {
    for (size_t i = 0; i < sizeof(ACCESSIBILITY) / sizeof(ACCESSIBILITY[0]); i++)
        if (strcasecmp(exe, ACCESSIBILITY[i]) == 0) return true;
    return false;
}

/* Run and RunOnce values below base (the SOFTWARE root, or Software in NTUSER.DAT). */
static void check_run_keys(winboot_scan_result_t *res, const char *hive, const reg_hive_t *h, uint32_t base) {
    static const char *const keys[] = { "Microsoft\\Windows\\CurrentVersion\\Run", "Microsoft\\Windows\\CurrentVersion\\RunOnce",
                                        "Wow6432Node\\Microsoft\\Windows\\CurrentVersion\\Run",
                                        "Wow6432Node\\Microsoft\\Windows\\CurrentVersion\\RunOnce" };
    char name[256];  // value names up to reg_hive's 255 bytes
    for (size_t k = 0; k < sizeof(keys) / sizeof(keys[0]); k++) {
        uint32_t key = key_path(h, base, keys[k]);
        for (uint32_t i = 0; key && reg_hive_value_name_at(h, key, i, name, sizeof(name)); i++) {
            char *v = reg_hive_string_dup(h, key, name);
            const char *why = v ? winboot_suspect_command(v) : NULL;
            if (why)
                add_findingf(res, hive, NULL, SEVERITY_MEDIUM, "WIN_RUN_KEY", "Run value %.20s %s: %.30s", name, why, v);
            free(v);
        }
    }
}

/* OS name, release and build from a parsed SOFTWARE hive (see winboot_os_version). */
static void extract_os_from_hive(const reg_hive_t *h, uint32_t top, char *os, size_t os_cap, char *ver, size_t ver_cap,
                                 char *build, size_t build_cap) {
    char name[128] = "", cur[32] = "", rel[32] = "";
    uint32_t ubr = 0;
    uint32_t cv = key_path(h, top, "Microsoft\\Windows NT\\CurrentVersion");
    reg_hive_string(h, cv, "ProductName", name, sizeof(name));
    if (!reg_hive_string(h, cv, "DisplayVersion", rel, sizeof(rel)) || !rel[0])
        reg_hive_string(h, cv, "ReleaseId", rel, sizeof(rel));
    if (!reg_hive_string(h, cv, "CurrentBuild", cur, sizeof(cur)) || !cur[0])
        reg_hive_string(h, cv, "CurrentBuildNumber", cur, sizeof(cur));
    bool have_ubr = reg_hive_dword(h, cv, "UBR", &ubr);
    // Windows 11 still writes "Windows 10 ..." as ProductName; build 22000 is the first Windows 11 build.
    if (strtoul(cur, NULL, 10) >= 22000 && strncmp(name, "Windows 10", 10) == 0) name[9] = '1';
    snprintf(os, os_cap, "%s", name);
    snprintf(ver, ver_cap, "%s", rel);
    if (cur[0] && have_ubr) snprintf(build, build_cap, "%s.%u", cur, ubr);
    else snprintf(build, build_cap, "%s", cur);
}

bool winboot_os_version(const char *root, char *os, size_t os_cap, char *ver, size_t ver_cap, char *build,
                        size_t build_cap) {
    char win[512], hive[512];
    os[0] = ver[0] = build[0] = '\0';
    if (!root || !ci_child(root, "Windows", win, sizeof(win)) || !ci_path(win, "System32/config/SOFTWARE", hive, sizeof(hive)))
        return false;
    reg_hive_t h;
    uint32_t top = 0;
    uint8_t *buf = open_hive(hive, &h, &top);
    if (!buf) return false;
    extract_os_from_hive(&h, top, os, os_cap, ver, ver_cap, build, build_cap);
    free(buf);
    return true;
}

/* The Debugger value of key, an IFEO key for the program exe or one of its filter subkeys. */
static void check_debugger(winboot_scan_result_t *res, const char *hive, const reg_hive_t *h, uint32_t key, const char *exe) {
    char *v = reg_hive_string_dup(h, key, "Debugger");
    // Windows ships this sample key with Debugger "ntsd -d"; any other debugger under it is still reported.
    if (v && v[0] && !(strcasecmp(exe, "Your Image File Name Here without a path") == 0 && strcasecmp(v, "ntsd -d") == 0)) {
        bool acc = is_accessibility(exe);
        add_findingf(res, hive, NULL, acc ? SEVERITY_CRITICAL : SEVERITY_MEDIUM,
                     acc ? "WIN_IFEO_ACCESSIBILITY" : "WIN_IFEO_DEBUGGER", "IFEO starts %.45s instead of %.24s", v, exe);
    }
    free(v);
}

/* SOFTWARE hive: Winlogon Shell and Userinit, IFEO debuggers, AppInit_DLLs and the machine Run keys. */
static void check_software(winboot_scan_result_t *res, const char *win) {
    char hive[512], name[256];
    reg_hive_t h;
    uint32_t top = 0;
    uint8_t *buf = ci_path(win, "System32/config/SOFTWARE", hive, sizeof(hive)) ? open_hive(hive, &h, &top) : NULL;
    if (!buf) {
        res->not_checked++;
        return;
    }
    extract_os_from_hive(&h, top, res->os_name, sizeof(res->os_name), res->os_version, sizeof(res->os_version),
                         res->os_build, sizeof(res->os_build));
    uint32_t nt = key_path(&h, top, "Microsoft\\Windows NT\\CurrentVersion");
    uint32_t wl = reg_hive_subkey(&h, nt, "Winlogon");
    char *v = reg_hive_string_dup(&h, wl, "Shell");
    if (v && !only_entries(v, "explorer.exe")) {
        add_findingf(res, hive, NULL, SEVERITY_HIGH, "WIN_WINLOGON_SHELL", "Winlogon Shell is %.55s, not explorer.exe", v);
    }
    free(v);
    v = reg_hive_string_dup(&h, wl, "Userinit");
    if (v && !only_entries(v, "userinit.exe")) {
        add_findingf(res, hive, NULL, SEVERITY_HIGH, "WIN_WINLOGON_USERINIT", "Winlogon Userinit also runs: %.60s", v);
    }
    free(v);
    uint32_t ifeo = reg_hive_subkey(&h, nt, "Image File Execution Options"), sub;
    for (uint32_t i = 0; ifeo && (sub = reg_hive_subkey_at(&h, ifeo, i, name, sizeof(name))) != 0; i++) {
        check_debugger(res, hive, &h, sub, name);
        for (uint32_t j = 0, filter; (filter = reg_hive_subkey_at(&h, sub, j, NULL, 0)) != 0; j++)  // with UseFilter = 1
            check_debugger(res, hive, &h, filter, name);
    }
    static const char *const appinit[] = { "Microsoft\\Windows NT\\CurrentVersion\\Windows",
                                           "Wow6432Node\\Microsoft\\Windows NT\\CurrentVersion\\Windows" };
    for (size_t k = 0; k < 2; k++) {
        uint32_t wk = key_path(&h, top, appinit[k]), load = 0;
        if (!reg_hive_dword(&h, wk, "LoadAppInit_DLLs", &load) || !load) continue;
        v = reg_hive_string_dup(&h, wk, "AppInit_DLLs");
        if (v && v[0])
            add_findingf(res, hive, NULL, SEVERITY_HIGH, "WIN_APPINIT_DLLS", "AppInit_DLLs loads %.50s into every GUI process", v);
        free(v);
    }
    check_run_keys(res, hive, &h, top);
    res->not_checked += h.incomplete;
    free(buf);
}

/* Sticky keys backdoor: an accessibility program replaced by a copy of a shell, run from the logon screen. */
static void check_accessibility(winboot_scan_result_t *res, const char *s32) {
    static const char *const shells[] = { "cmd.exe", "WindowsPowerShell/v1.0/powershell.exe", "taskmgr.exe" };
    char hashes[3][65] = { "", "", "" }, path[512], hex[65];
    for (size_t i = 0; i < 3; i++)
        if (!ci_path(s32, shells[i], path, sizeof(path)) || !sha256_file_hex(path, hashes[i])) hashes[i][0] = '\0';
    for (size_t a = 0; a < sizeof(ACCESSIBILITY) / sizeof(ACCESSIBILITY[0]); a++) {
        if (!ci_path(s32, ACCESSIBILITY[a], path, sizeof(path))) continue;
        if (!sha256_file_hex(path, hex)) {
            res->not_checked++;
            continue;
        }
        for (size_t i = 0; i < 3; i++) {
            if (!hashes[i][0] || strcmp(hex, hashes[i]) != 0) continue;
            add_findingf(res, path, NULL, SEVERITY_CRITICAL, "WIN_ACCESSIBILITY_SWAP", "%.20s is a copy of %.40s: logon-screen shell",
                         ACCESSIBILITY[a], shells[i]);
            break;
        }
    }
}

/* lstat of <dir>/<name> with the path in out (PATH_MAX bytes); a name that does not fit or cannot be read counts as
 * not checked. */
static bool entry_stat(winboot_scan_result_t *res, const char *dir, const char *name, char *out, struct stat *st) {
    if ((size_t)snprintf(out, PATH_MAX, "%s/%s", dir, name) < PATH_MAX && lstat(out, st) == 0) return true;
    res->not_checked++;
    return false;
}

static bool ext_in(const char *ext, const char *const *list, size_t n) {
    for (size_t i = 0; i < n; i++)
        if (strcasecmp(ext, list[i]) == 0) return true;
    return false;
}

/* Programs and scripts in a Startup folder run at every logon; shortcuts (.lnk) are normal there. */
static void check_startup(winboot_scan_result_t *res, const char *dir) {
    static const char *const run[] = { "exe", "bat", "cmd", "vbs", "vbe", "js", "jse", "ps1", "hta", "scr", "wsf", "pif" };
    DIR *d = opendir(dir);
    if (!d) {
        res->not_checked++;
        return;
    }
    struct dirent *de;
    char path[PATH_MAX];
    struct stat st;
    while ((de = readdir(d)) != NULL) {
        const char *dot = strrchr(de->d_name, '.');
        if (!dot || !ext_in(dot + 1, run, sizeof(run) / sizeof(run[0])) || !entry_stat(res, dir, de->d_name, path, &st) ||
            !S_ISREG(st.st_mode))
            continue;
        add_findingf(res, path, NULL, SEVERITY_MEDIUM, "WIN_STARTUP_FILE", "Startup folder runs %.60s at logon", de->d_name);
    }
    closedir(d);
}

#define RANSOM_NOTE_MAX (256u << 10)
#define RANSOM_MIN_FILES 10
#define RANSOM_MAX_EXTS 16

/* The note names a Tor .onion site, in ASCII or UTF-16LE. */
static bool note_has_onion(const char *path) {
    FILE *fp = open_regular(path);
    if (!fp) return false;
    uint8_t *buf = malloc(RANSOM_NOTE_MAX);
    size_t len = buf ? fread(buf, 1, RANSOM_NOTE_MAX, fp) : 0;
    fclose(fp);
    bool hit = false;
    static const char onion[] = ".onion";
    for (size_t i = 0; buf && !hit && i + 6 <= len; i++) {
        bool a = true, w = i + 12 <= len;
        for (size_t j = 0; j < 6 && (a || w); j++) {
            a = a && tolower(buf[i + j]) == onion[j];
            w = w && tolower(buf[i + 2 * j]) == onion[j] && buf[i + 2 * j + 1] == 0;
        }
        hit = a || w;
    }
    free(buf);
    return hit;
}

/* One folder, not recursive: a ransom note, and many files renamed to <name>.<document type>.<new extension>.
 * shortcut: top level of the usual user folders only; a walk of the whole profile when that proves too narrow. */
static void check_ransom_dir(winboot_scan_result_t *res, const char *dir) {
    static const char *const docs[] = { "doc", "docx", "xls", "xlsx", "ppt", "pptx", "pdf", "jpg", "jpeg", "png", "txt",
                                        "csv", "rtf", "odt", "zip", "mp4", "mp3", "sql", "db" };
    static const char *const benign[] = { "lnk", "tmp", "bak", "old", "orig", "part", "crdownload", "download", "url",
                                          "sig", "asc", "gpg", "sha256", "md5", "7z", "gz", "rar", "xz", "ini",
                                          // sidecars, subtitles, metadata, signatures and archives beside real files
                                          "json", "xml", "xmp", "aae", "srt", "vtt", "sub", "ass", "nfo", "torrent",
                                          "meta", "import", "p7s", "p7m", "sha1", "sha512", "bz2", "zst", "lz4", "tar" };
    static const char *const note_words[] = { "decrypt", "restore", "recover", "ransom", "readme", "read_me", "how_to",
                                              "how-to", "unlock" };
    static const char *const note_ext[] = { "txt", "html", "htm", "hta" };
    DIR *d = opendir(dir);
    if (!d) {
        res->not_checked++;
        return;
    }
    char exts[RANSOM_MAX_EXTS][25];
    int counts[RANSOM_MAX_EXTS] = {0}, nexts = 0;
    char path[PATH_MAX], lc[256];
    struct stat st;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (!entry_stat(res, dir, de->d_name, path, &st) || !S_ISREG(st.st_mode)) continue;
        size_t i = 0;
        for (; de->d_name[i] && i + 1 < sizeof(lc); i++) lc[i] = (char)tolower((unsigned char)de->d_name[i]);
        lc[i] = '\0';
        char *ext2 = strrchr(lc, '.');
        if (!ext2) continue;
        bool word = false;
        for (size_t w = 0; w < sizeof(note_words) / sizeof(note_words[0]) && !word; w++) word = strstr(lc, note_words[w]);
        if (word && (uint64_t)st.st_size <= RANSOM_NOTE_MAX && ext_in(ext2 + 1, note_ext, 4) && note_has_onion(path)) {
            add_findingf(res, path, NULL, SEVERITY_HIGH, "WIN_RANSOM_NOTE", "ransom note %.50s names a Tor .onion site", de->d_name);
            continue;
        }
        *ext2 = '\0';
        char *inner = strrchr(lc, '.');
        size_t elen = strlen(ext2 + 1);
        if (!inner || elen < 2 || elen > 24 || !ext_in(inner + 1, docs, sizeof(docs) / sizeof(docs[0])) ||
            ext_in(ext2 + 1, docs, sizeof(docs) / sizeof(docs[0])) || ext_in(ext2 + 1, benign, sizeof(benign) / sizeof(benign[0])))
            continue;
        int e = 0;
        while (e < nexts && strcmp(exts[e], ext2 + 1) != 0) e++;
        if (e == nexts && nexts < RANSOM_MAX_EXTS) snprintf(exts[nexts++], sizeof(exts[0]), "%s", ext2 + 1);
        if (e < nexts) counts[e]++;
    }
    closedir(d);
    for (int e = 0; e < nexts; e++) {
        if (counts[e] < RANSOM_MIN_FILES) continue;
        add_findingf(res, dir, NULL, SEVERITY_HIGH, "WIN_RANSOM_ENCRYPTED", "%d documents renamed to <name>.<type>.%.20s, as ransomware does", counts[e], exts[e]);
    }
}

/* Per profile: NTUSER.DAT Run keys, the Startup folder, and ransomware signs in the usual folders. */
static void check_users(winboot_scan_result_t *res, const char *root) {
    char users[512], prof[PATH_MAX], path[PATH_MAX];
    if (!ci_child(root, "Users", users, sizeof(users))) return;
    DIR *d = opendir(users);
    if (!d) {
        res->not_checked++;
        return;
    }
    struct dirent *de;
    struct stat st;
    while ((de = readdir(d)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
        // "All Users" and "Default User" are links
        if (!entry_stat(res, users, de->d_name, prof, &st) || !S_ISDIR(st.st_mode)) continue;
        if (ci_path(prof, "NTUSER.DAT", path, sizeof(path))) {
            reg_hive_t h;
            uint32_t top = 0;
            uint8_t *buf = open_hive(path, &h, &top);
            if (buf) check_run_keys(res, path, &h, reg_hive_subkey(&h, top, "Software"));
            res->not_checked += !buf || h.incomplete;
            free(buf);
        }
        if (ci_dir(prof, "AppData/Roaming/Microsoft/Windows/Start Menu/Programs/Startup", path, sizeof(path)))
            check_startup(res, path);
        static const char *const folders[] = { "Desktop", "Documents", "Pictures", "Downloads" };
        for (size_t f = 0; f < 4; f++)
            if (ci_dir(prof, folders[f], path, sizeof(path))) check_ransom_dir(res, path);
    }
    closedir(d);
}

#define EVTX_HDR 4096u
#define EVTX_CHUNK 65536u

/* Event 1102 (Security) and 104 (System) carry <UserData><LogFileCleared>. BinXML keeps that element name as
 * UTF-16LE in the template or string table of each chunk holding such an event, so a byte search per chunk finds
 * them without decoding the template. Only the bytes before the chunk's FreeSpaceOffset hold records; the slack
 * after it can keep stale data from a recycled chunk.
 * shortcut: matches the name, not the EventID; decode BinXML templates if another event ever uses that name. */
static int evtx_chunk(const uint8_t *c, uint64_t *records) {
    static const char name[] = "LogFileCleared";
    uint8_t pat[2 * (sizeof(name) - 1)];
    for (size_t i = 0; i < sizeof(name) - 1; i++) {
        pat[2 * i] = (uint8_t)name[i];
        pat[2 * i + 1] = 0;
    }
    uint32_t free_off = 0;
    memcpy(&free_off, c + 48, 4);
    if (memcmp(c, "ElfChnk", 8) != 0 || free_off < 512 || free_off > EVTX_CHUNK || memcmp(c + 512, "**\0\0", 4) != 0)
        return 0;
    uint64_t first = 0, last = 0;
    memcpy(&first, c + 24, 8);
    memcpy(&last, c + 32, 8);
    if (records && last >= first)  // saturate: first = 0, last = UINT64_MAX would wrap to zero events
        *records = last - first >= UINT64_MAX - *records ? UINT64_MAX : *records + (last - first) + 1;
    for (size_t i = 512; i + sizeof(pat) <= free_off; i++)
        if (c[i] == pat[0] && memcmp(c + i, pat, sizeof(pat)) == 0) return 1;
    return 0;
}

int winboot_evtx_scan(const uint8_t *buf, size_t len, uint64_t *records) {
    if (records) *records = 0;
    if (!buf || len < EVTX_HDR || memcmp(buf, "ElfFile", 8) != 0) return -1;
    int cleared = 0;
    for (size_t off = EVTX_HDR; len - off >= EVTX_CHUNK; off += EVTX_CHUNK) cleared += evtx_chunk(buf + off, records);
    return cleared;
}

/* winboot_evtx_scan over a file read one chunk at a time, so a log of any size is scanned in 64 KiB of memory. */
static int evtx_scan_file(const char *path, uint64_t *records) {
    *records = 0;
    FILE *fp = open_regular(path);
    if (!fp) return -1;
    uint8_t *c = malloc(EVTX_CHUNK);
    int cleared = -1;
    if (c && fread(c, 1, EVTX_HDR, fp) == EVTX_HDR && memcmp(c, "ElfFile", 8) == 0)
        for (cleared = 0; fread(c, 1, EVTX_CHUNK, fp) == EVTX_CHUNK;) cleared += evtx_chunk(c, records);
    free(c);
    fclose(fp);
    return cleared;
}

/* A log cleared (1102/104), or Security.evtx deleted or emptied while the Logs folder is still there. */
static void check_evtx(winboot_scan_result_t *res, const char *s32) {
    char logs[512], path[512];
    if (!ci_dir(s32, "winevt/Logs", logs, sizeof(logs))) return;
    static const char *const LOGS[] = {"Security.evtx", "System.evtx"};
    for (size_t i = 0; i < 2; i++) {
        uint64_t n = 0;
        int cleared = ci_path(logs, LOGS[i], path, sizeof(path)) ? evtx_scan_file(path, &n) : -1;
        if (cleared > 0) {
            add_findingf(res, path, NULL, SEVERITY_MEDIUM, "WIN_EVTX_LOG_CLEARED", "log was cleared (event %s) in %d chunk(s)", i ? "104" : "1102", cleared);
        } else if (i == 0 && n == 0) {
            snprintf(path, sizeof(path), "%.480s/Security.evtx", logs);
            add_findingf(res, path, NULL, SEVERITY_MEDIUM, "WIN_EVTX_LOG_MISSING", "%s",
                         cleared < 0 ? "Security log is missing or unreadable" : "Security log holds no events");
        }
    }
}

#define TASK_FILE_CAP (256u << 10)
#define TASK_MAX_DEPTH 6
#define TASK_MAX_FILES 512

/* word in lc as a whole token: neither side touches a letter or digit ("iex(" and "&quot;iex" count). */
static bool has_word(const char *lc, const char *word) {
    size_t n = strlen(word);
    for (const char *p = strstr(lc, word); p; p = strstr(p + 1, word))
        if ((p == lc || !isalnum((unsigned char)p[-1])) && !isalnum((unsigned char)p[n])) return true;
    return false;
}

static bool any_in(const char *lc, const char *const *list, size_t n) {
    for (size_t i = 0; i < n; i++)
        if (strstr(lc, list[i])) return true;
    return false;
}

/* lc as Windows opens it: '/' is a separator and a run of separators is one. out holds strlen(lc) + 1 bytes. */
static void win_path(const char *lc, char *out) {
    size_t j = 0;
    for (; *lc; lc++) {
        char c = *lc == '/' ? '\\' : *lc;
        if (c != '\\' || j == 0 || out[j - 1] != '\\') out[j++] = c;
    }
    out[j] = '\0';
}

/* HIGH when p (see win_path) names a folder droppers use, MEDIUM for a per-user or shared application folder, which
 * ordinary updaters run from too, INFO for neither. OneDrive and Defender ship tasks that run from the latter. */
static bootle_severity_t writable_folder(const char *p) {
    static const char *const high[] = { "\\temp\\", "\\users\\public\\", "%temp%", "%tmp%", "%public%" };
    static const char *const medium[] = { "\\appdata\\", "\\programdata\\", "%appdata%", "%localappdata%", "%programdata%",
                                          "%allusersprofile%" };
    static const char *const stock[] = { "\\appdata\\local\\microsoft\\onedrive\\", "%localappdata%\\microsoft\\onedrive\\",
                                         "\\programdata\\microsoft\\windows defender\\",
                                         "%programdata%\\microsoft\\windows defender\\" };
    if (any_in(p, high, sizeof(high) / sizeof(high[0]))) return SEVERITY_HIGH;
    bool up = strstr(p, "\\..") != NULL;
    for (size_t i = 0; i < sizeof(medium) / sizeof(medium[0]); i++)
        for (const char *m = strstr(p, medium[i]); m; m = strstr(m + 1, medium[i])) {
            bool known = false;
            for (size_t k = 0; k < sizeof(stock) / sizeof(stock[0]) && !up; k++)
                known = known || strncmp(m, stock[k], strlen(stock[k])) == 0;
            if (!known) return SEVERITY_MEDIUM;
        }
    return SEVERITY_INFO;
}

/* PowerShell takes any unambiguous prefix of a switch, after '-' or '/': why line runs it encoded or hidden, or NULL.
 * What follows -File belongs to the script. */
static const char *powershell_switches(const char *line) {
    static const char sep[] = " \t\r\n\"'";
    const char *why = NULL;
    bool ps = false, script = false, command = false, style = false;
    for (const char *t = line + strspn(line, sep); *t; t += strspn(t, sep)) {
        size_t n = strcspn(t, sep);
        const char *base = t;
        for (const char *c = t; c < t + n; c++)
            if (*c == '\\' || *c == '/') base = c + 1;
        size_t bn = (size_t)(t + n - base);
        if (bn > 4 && strncmp(base + bn - 4, ".exe", 4) == 0) bn -= 4;
        if ((bn == 10 && strncmp(base, "powershell", 10) == 0) || (bn == 4 && strncmp(base, "pwsh", 4) == 0)) {
            ps = true;
            script = command = style = false;
        } else if (ps && !script && style && ((n <= 6 && strncmp(t, "hidden", n) == 0) || (n == 1 && *t == '1'))) {
            why = "runs hidden PowerShell";
            style = false;
        } else if (ps && !script && n > 1 && (*t == '-' || *t == '/')) {
            size_t k = n - 1;
            if ((k <= 14 && strncmp(t + 1, "encodedcommand", k) == 0) || (k == 2 && strncmp(t + 1, "ec", 2) == 0))
                return "runs encoded or downloaded PowerShell";
            style = k <= 11 && strncmp(t + 1, "windowstyle", k) == 0;
            command = command || (k <= 7 && strncmp(t + 1, "command", k) == 0);
            script = !command && k <= 4 && strncmp(t + 1, "file", k) == 0;
        } else {
            style = false;
        }
        t += n;
    }
    return why;
}

/* Why one Exec action (lowercase command, and command with arguments) looks hostile, or NULL; *sev gets its severity.
 * tmp holds strlen(line) + 1 bytes. */
static const char *task_exec_reason(const char *cmd, const char *line, char *tmp, bootle_severity_t *sev) {
    static const char *const ps_words[] = { "downloadstring", "downloadfile", "invoke-expression", "iex", "frombase64string" };
    static const char *const lolbins[] = { "mshta", "certutil", "bitsadmin", "regsvr32", "rundll32" };
    static const char *const hosts[] = { "powershell", "pwsh", "wscript", "cscript", "cmd" };
    *sev = SEVERITY_HIGH;
    if (program_at(line, line, "powershell") || program_at(line, line, "pwsh")) {
        for (size_t i = 0; i < sizeof(ps_words) / sizeof(ps_words[0]); i++)
            if (has_word(line, ps_words[i])) return "runs encoded or downloaded PowerShell";
        const char *why = powershell_switches(line);
        if (why) return why;
    }
    win_path(cmd, tmp);
    bootle_severity_t program = writable_folder(tmp);
    win_path(line, tmp);
    bootle_severity_t any = writable_folder(tmp);
    for (size_t i = 0; i < sizeof(lolbins) / sizeof(lolbins[0]); i++)
        if (program_at(line, line, lolbins[i]) && (strstr(line, "http://") || strstr(line, "https://") || any != SEVERITY_INFO))
            return "runs a script or download through a Windows tool";
    for (size_t i = 0; i < sizeof(hosts) / sizeof(hosts[0]); i++)
        if (any > program && program_at(line, line, hosts[i])) {
            *sev = any;
            return "runs a script from a user-writable folder";
        }
    *sev = program;
    return program != SEVERITY_INFO ? "runs a program from a user-writable folder" : NULL;
}

/* The character an XML entity at p (up to end) stands for, and *n its length; a '&' that starts none is itself. */
static char xml_entity(const char *p, const char *end, size_t *n) {
    static const struct { const char *name; char c; } named[] = {
        { "&amp;", '&' }, { "&lt;", '<' }, { "&gt;", '>' }, { "&quot;", '"' }, { "&apos;", '\'' } };
    for (size_t i = 0; i < sizeof(named) / sizeof(named[0]); i++) {
        *n = strlen(named[i].name);
        if ((size_t)(end - p) >= *n && memcmp(p, named[i].name, *n) == 0) return named[i].c;
    }
    *n = 1;
    if (end - p < 4 || p[1] != '#') return '&';
    const char *d = p + 2, *digits = "0123456789abcdef";
    unsigned base = 10, v = 0;
    if (*d == 'x') {
        base = 16;
        d++;
    }
    const char *first = d;
    for (const char *x; d < end && *d && (x = strchr(digits, tolower((unsigned char)*d))) && x < digits + base; d++)
        if (v < 0x110000) v = v * base + (unsigned)(x - digits);
    if (d == first || d == end || *d != ';') return '&';
    *n = (size_t)(d + 1 - p);
    return v >= 0x20 && v < 0x7F ? (char)v : v == '\t' || v == '\n' || v == '\r' ? ' ' : '?';
}

typedef struct {
    char *cmd, *args, *line, *tmp;
    size_t clen, alen;
    char *cmdline;
    size_t n;
    const char *why;
    bootle_severity_t sev;
} task_exec_t;

/* Judges the Exec action collected in x; the worst action of the task is kept. */
static void task_exec_done(task_exec_t *x) {
    x->cmd[x->clen] = x->args[x->alen] = '\0';
    size_t len = x->clen + 1 + x->alen;
    memcpy(x->line, x->cmd, x->clen);
    x->line[x->clen] = ' ';
    memcpy(x->line + x->clen + 1, x->args, x->alen + 1);
    for (size_t i = 0; i < len; i++) x->line[i] = (char)tolower((unsigned char)x->line[i]);
    char *lcmd = x->tmp + len + 1;
    memcpy(lcmd, x->line, x->clen);
    lcmd[x->clen] = '\0';
    bootle_severity_t sev;
    const char *why = task_exec_reason(lcmd, x->line, x->tmp, &sev);
    if (why && (!x->why || sev > x->sev)) {
        x->why = why;
        x->sev = sev;
        if (x->cmdline && x->n) snprintf(x->cmdline, x->n, "%s %s", x->cmd, x->args);
    }
}

const char *winboot_inspect_task(const uint8_t *buf, size_t len, char *cmdline, size_t n, bootle_severity_t *sev,
                                 bool *incomplete) {
    if (cmdline && n) cmdline[0] = '\0';
    *sev = SEVERITY_INFO;
    *incomplete = true;
    if (!buf || len == 0 || len > TASK_FILE_CAP) return NULL;
    // UTF-16: a BOM, or ASCII with every second byte NUL. Non-ASCII UTF-16 units become '?'.
    bool le = (len >= 2 && buf[0] == 0xFF && buf[1] == 0xFE) || (len >= 4 && buf[1] == 0 && buf[3] == 0);
    bool be = !le && ((len >= 2 && buf[0] == 0xFE && buf[1] == 0xFF) || (len >= 4 && buf[0] == 0 && buf[2] == 0));
    bool wide = le || be;
    size_t skip = wide && buf[0] >= 0xFE ? 2 : (len >= 3 && memcmp(buf, "\xEF\xBB\xBF", 3) == 0) ? 3 : 0;
    // Text t, then the command, the arguments and both as one line, none longer than t; tmp holds a line and a command.
    size_t room = len + 3;
    char *t = malloc(6 * room);
    if (!t) return NULL;
    task_exec_t x = { .cmd = t + room, .args = t + 2 * room, .line = t + 3 * room, .tmp = t + 4 * room,
                      .cmdline = cmdline, .n = n };
    size_t m = 0;
    for (size_t i = skip; wide ? i + 1 < len : i < len; i += wide ? 2 : 1) {
        char c = !wide ? (char)buf[i] : buf[be ? i : i + 1] ? '?' : (char)buf[be ? i + 1 : i];
        t[m++] = c ? c : ' ';  // a NUL must not end the search before a later <Exec>
    }
    t[m] = '\0';
    const char *end = t + m, *p = t;
    char *field = NULL;  // where text goes: x.cmd or x.args inside an Exec, else nowhere
    size_t *flen = NULL;
    bool exec = false;
    while (p < end) {
        if (*p != '<') {
            size_t used = 1;
            char c = *p == '&' ? xml_entity(p, end, &used) : *p;
            if (field) field[(*flen)++] = c;
            p += used;
            continue;
        }
        const char *stop;
        if (strncmp(p, "<!--", 4) == 0) {
            if (!(stop = strstr(p + 4, "-->"))) break;
            p = stop + 3;
            continue;
        }
        if (strncmp(p, "<![CDATA[", 9) == 0) {
            if (!(stop = strstr(p + 9, "]]>"))) break;
            if (field) {
                memcpy(field + *flen, p + 9, (size_t)(stop - p - 9));
                *flen += (size_t)(stop - p - 9);
            }
            p = stop + 3;
            continue;
        }
        if (p[1] == '!') break;  // a DOCTYPE could define entities; Task Scheduler writes none
        char quote = '\0';
        for (stop = p + 1; stop < end && (quote || *stop != '>'); stop++) {
            if (quote ? *stop == quote : (*stop == '"' || *stop == '\'')) quote = quote ? '\0' : *stop;
        }
        if (stop == end) break;
        bool closing = p[1] == '/', empty = stop[-1] == '/';
        const char *name = p + 1 + closing;
        size_t k = strcspn(name, " \t\r\n/>");
        const char *colon = memchr(name, ':', k);  // a namespace prefix
        if (colon) {
            k -= (size_t)(colon + 1 - name);
            name = colon + 1;
        }
        p = stop + 1;
        if (k == 4 && strncasecmp(name, "exec", 4) == 0) {
            if (exec) task_exec_done(&x);
            exec = !closing && !empty;
            field = NULL;
            x.clen = x.alen = 0;
        } else if (exec && ((k == 7 && strncasecmp(name, "command", 7) == 0) || (k == 9 && strncasecmp(name, "arguments", 9) == 0))) {
            field = closing || empty ? NULL : k == 7 ? x.cmd : x.args;
            flen = k == 7 ? &x.clen : &x.alen;
        }
    }
    *incomplete = p < end || exec;
    if (exec) task_exec_done(&x);
    free(t);
    *sev = x.sev;
    return x.why;
}

const char *winboot_inspect_task_xml(const uint8_t *buf, size_t len, char *cmdline, size_t n) {
    bootle_severity_t sev;
    bool incomplete;
    return winboot_inspect_task(buf, len, cmdline, n, &sev, &incomplete);
}

/* Every file under System32/Tasks is one scheduled task's XML; folders nest by task path. */
static void check_tasks(winboot_scan_result_t *res, const char *dir, int depth, int *files) {
    if (depth > TASK_MAX_DEPTH) {
        res->not_checked++;
        return;
    }
    DIR *d = opendir(dir);
    if (!d) {
        res->not_checked++;
        return;
    }
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
        char path[PATH_MAX];
        struct stat st;
        int w = snprintf(path, sizeof(path), "%s/%s", dir, de->d_name);
        if (w < 0 || (size_t)w >= sizeof(path)) {
            res->not_checked++;
            continue;
        }
        unsigned char type = de->d_type;
        if (type == DT_UNKNOWN) {
            if (fstatat(dirfd(d), de->d_name, &st, AT_SYMLINK_NOFOLLOW) != 0) {
                res->not_checked++;
                continue;
            }
            type = S_ISDIR(st.st_mode) ? DT_DIR : S_ISREG(st.st_mode) ? DT_REG : DT_UNKNOWN;
        }
        if (type == DT_DIR) {
            check_tasks(res, path, depth + 1, files);
            continue;
        }
        if (type != DT_REG) continue;  // a symlink could lead off the target
        // openat + fstat: one lookup per task file over ntfs-3g FUSE; O_NOFOLLOW still refuses a swapped-in symlink.
        int fd = openat(dirfd(d), de->d_name, O_RDONLY | O_NONBLOCK | O_CLOEXEC | O_NOFOLLOW);
        if (fd < 0) {
            if (errno != ELOOP) res->not_checked++;  // ELOOP: a symlink swapped in since readdir
            continue;
        }
        if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
            close(fd);
            continue;
        }
        if (++*files > TASK_MAX_FILES) {
            close(fd);
            res->not_checked++;
            break;
        }
        size_t len = 0;
        uint8_t *buf = NULL;
        if (st.st_size > (off_t)TASK_FILE_CAP || scan_read_fd_capped(fd, TASK_FILE_CAP, false, &buf, &len) != 0 || len == 0) {
            free(buf);
            buf = NULL;
        }
        close(fd);
        if (!buf) {
            if (st.st_size) res->not_checked++;
            continue;
        }
        char cmd[256];
        bootle_severity_t sev;
        bool incomplete;
        const char *why = winboot_inspect_task(buf, len, cmd, sizeof(cmd), &sev, &incomplete);
        free(buf);
        res->not_checked += incomplete;
        if (why) add_findingf(res, path, NULL, sev, "WIN_SCHED_TASK_SUSPICIOUS", "task %s: %.40s", why, cmd);
    }
    closedir(d);
}

bootle_error_t winboot_scan_rootfs(const char *root, winboot_scan_result_t *res) {
    if (!root || !res) return BOOTLE_ERR_INVALID_ARG;
    memset(res, 0, sizeof(*res));
    char s32[512], path[PATH_MAX];
    if (!system32(root, s32, sizeof(s32))) return BOOTLE_ERR_NOT_FOUND;
    const rules_dbx_set_t *dbx;
    bootle_error_t rules_err = rules_get_dbx(&dbx);
    if (rules_err == BOOTLE_OK) rules_err = yara_rules_status();
    if (rules_err != BOOTLE_OK) return rules_err;

    cat_index_t cat = { NULL, 0 };
    load_catalogs(s32, &cat);
    for (size_t i = 0; i < sizeof(CORE) / sizeof(CORE[0]); i++)
        if (ci_child(s32, CORE[i], path, sizeof(path))) check_file(res, &cat, path, true);

    char drv[512] = "";  // without System32/drivers the boot-start, persistence and log checks still run
    if (ci_child(s32, "drivers", drv, sizeof(drv))) {
        DIR *d = opendir(drv);
        if (!d) {
            free(cat.h);
            return BOOTLE_ERR_IO;
        }
        struct dirent *de;
        while ((de = readdir(d)) != NULL) {
            size_t len = strlen(de->d_name);
            if (len < 5 || strcasecmp(de->d_name + len - 4, ".sys") != 0) continue;
            struct stat st;
            if (!entry_stat(res, drv, de->d_name, path, &st)) continue;
            if (S_ISREG(st.st_mode)) check_file(res, &cat, path, false);
            else if (S_ISLNK(st.st_mode)) res->not_checked++;  // ntfs-3g shows a reparse point it cannot read as a link
        }
        closedir(d);
    }
    char win[512];
    if (ci_child(root, "Windows", win, sizeof(win))) {
        check_boot_start(res, &cat, root, win, drv);
        check_software(res, win);
    }
    free(cat.h);
    check_accessibility(res, s32);
    char dir[512];
    if (ci_dir(root, "ProgramData/Microsoft/Windows/Start Menu/Programs/StartUp", dir, sizeof(dir))) check_startup(res, dir);
    check_users(res, root);
    check_ransom_dir(res, root);
    check_evtx(res, s32);
    int task_files = 0;
    if (ci_dir(s32, "Tasks", dir, sizeof(dir))) check_tasks(res, dir, 0, &task_files);
    LOG_INFO("Windows boot: %d files, %d finding(s), %d catalog-signed, %d driver(s) unsigned", res->files_checked,
             res->threats_detected, res->catalog_signed, res->drivers_unsigned);
    return BOOTLE_OK;
}

#define MEASURED_LOG_CAP (4u << 20)
#define MEASURED_MAX_APPS 64

bootle_error_t winboot_measured_has(const char *root, const char *authenticode_hex, bool *found, char *log_name,
                                   size_t n) {
    if (!root || !authenticode_hex || !found) return BOOTLE_ERR_INVALID_ARG;
    *found = false;
    char win[512], logs[512], mb[512];
    if (!ci_child(root, "Windows", win, sizeof(win)) || !ci_child(win, "Logs", logs, sizeof(logs)) ||
        !ci_child(logs, "MeasuredBoot", mb, sizeof(mb)))
        return BOOTLE_ERR_NOT_FOUND;
    // Names are <boot count>-<resume count>.log, zero-padded, so the largest name is the newest boot.
    DIR *d = opendir(mb);
    if (!d) return BOOTLE_ERR_NOT_FOUND;
    char newest[256] = "";
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        size_t len = strlen(de->d_name);
        if (len > 4 && len < sizeof(newest) && strcasecmp(de->d_name + len - 4, ".log") == 0 &&
            strcmp(de->d_name, newest) > 0)
            snprintf(newest, sizeof(newest), "%s", de->d_name);
    }
    closedir(d);
    if (!newest[0]) return BOOTLE_ERR_NOT_FOUND;
    if (log_name) snprintf(log_name, n, "%s", newest);

    char path[800];
    snprintf(path, sizeof(path), "%s/%s", mb, newest);
    FILE *fp = open_regular(path);
    if (!fp) return BOOTLE_ERR_IO;
    uint8_t *buf = malloc(MEASURED_LOG_CAP);
    if (!buf) {
        fclose(fp);
        return BOOTLE_ERR_OUT_OF_MEMORY;
    }
    size_t len = fread(buf, 1, MEASURED_LOG_CAP, fp);
    fclose(fp);
    uint8_t apps[MEASURED_MAX_APPS][32];
    int napps = firmware_tpm_log_apps(buf, len, apps, MEASURED_MAX_APPS);
    free(buf);
    if (napps < 0) return BOOTLE_ERR_CORRUPT_DATA;
    for (int i = 0; i < napps && !*found; i++) {
        char hex[65];
        for (int j = 0; j < 32; j++) snprintf(hex + 2 * j, 3, "%02x", apps[i][j]);
        *found = strcasecmp(hex, authenticode_hex) == 0;
    }
    return BOOTLE_OK;
}
