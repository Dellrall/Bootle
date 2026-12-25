/**
 * @file preload_scanner.c
 * @brief Implementation of userland LD_PRELOAD and PAM interceptor scanner.
 */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE
#endif

#include "preload_scanner.h"
#include "crypto_utils.h"
#include "disk_mount.h"
#include "elf_analyzer.h"
#include "finding_slot.h"
#include "logger.h"
#include "rules_loader.h"
#include "scan_io.h"
#include "yara_scan.h"

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <fnmatch.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <unistd.h>

static void add_preload_threat(preload_scan_result_t *result,
                               const char *file_path,
                               const char *threat_name,
                               const char *target_lib,
                               const char *sha256,
                               const char *rule_id,
                               const char *description,
                               bootle_severity_t severity) {
    int slot = result ? FINDING_SLOT(result, severity) : -1;
    if (slot < 0) return;

    preload_finding_t *f = &result->findings[slot];
    snprintf(f->file_path, sizeof(f->file_path), "%.255s", file_path ? file_path : "");
    snprintf(f->threat_name, sizeof(f->threat_name), "%.63s", threat_name ? threat_name : "Preload Anomaly");
    snprintf(f->target_library, sizeof(f->target_library), "%.255s", target_lib ? target_lib : "");
    snprintf(f->sha256, sizeof(f->sha256), "%.64s", sha256 ? sha256 : "");
    snprintf(f->rule_id, sizeof(f->rule_id), "%.63s", rule_id ? rule_id : "RULE_UNKNOWN");
    snprintf(f->description, sizeof(f->description), "%.255s", description ? description : "");
    f->severity = severity;

    LOG_CRITICAL("[PRELOAD ALERT] %s in %s (Target: '%s', Rule: %s)",
                 f->threat_name, f->file_path, f->target_library, f->rule_id);
}

#define PRELOAD_MAX_FILE_BYTES (1024u * 1024u)

// Reads <rootfs><rel>, resolved inside rootfs, into a NUL-terminated heap buffer; absent -> NOT_FOUND,
// not a regular file (a planted FIFO would hang the read) -> IO, oversized -> CORRUPT_DATA.
static bootle_error_t read_config_file(const char *rootfs, const char *rel, char **out, size_t *out_len) {
    char path[PATH_MAX];
    bootle_error_t err = disk_resolve_in_root(rootfs, rel, S_IFREG, path, sizeof(path));
    if (err != BOOTLE_OK) return err == BOOTLE_ERR_NOT_FOUND ? err : BOOTLE_ERR_IO;
    int rc = scan_read_regular_file(path, PRELOAD_MAX_FILE_BYTES, false, true, (uint8_t **)out, out_len);
    return !rc ? BOOTLE_OK : rc == ENOENT ? BOOTLE_ERR_NOT_FOUND : rc == EFBIG ? BOOTLE_ERR_CORRUPT_DATA
         : rc == ENOMEM ? BOOTLE_ERR_OUT_OF_MEMORY : BOOTLE_ERR_IO;
}

// 1 when path is a regular file that starts with the ELF magic, 0 when it is something else, -1 when it cannot be read.
static int is_elf_file(const char *path) {
    int fd = open(path, O_RDONLY | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) return -1;
    struct stat st;
    unsigned char magic[4] = {0};
    ssize_t n = -1;
    if (fstat(fd, &st) == 0) n = S_ISREG(st.st_mode) ? read(fd, magic, 4) : 0;
    close(fd);
    return n < 0 ? -1 : n == 4 && memcmp(magic, "\x7f" "ELF", 4) == 0;
}

static void not_scanned(preload_scan_result_t *result, const char *path, const char *why) {
    result->files_unreadable++;
    LOG_WARN("'%s' not scanned: %s", path, why);
}

// End of a path segment inside a config line or command.
static bool is_path_end(char c) {
    return c == '\0' || strchr("/ \t\r\n\"';&|", c) != NULL;
}

static size_t segment_len(const char *p) {
    size_t n = 0;
    while (!is_path_end(p[n])) n++;
    return n;
}

// A segment that starts with '.' other than "." and "..": %p/.. in stock udev rules is a parent, /tmp/.x and /.../x hide.
static bool has_hidden_segment(const char *s) {
    for (const char *p = strstr(s, "/."); p; p = strstr(p + 1, "/.")) {
        size_t n = segment_len(p + 1);
        if (n > 2 || (n == 2 && p[2] != '.')) return true;
    }
    return false;
}

// dir as a whole path component: /tmp/x and "/tmp" count, /tmpfiles and /usr/sbin/tmpwatch do not.
static bool has_dir(const char *s, const char *dir) {
    size_t n = strlen(dir);
    for (const char *p = strstr(s, dir); p; p = strstr(p + 1, dir))
        if (is_path_end(p[n])) return true;
    return false;
}

static bool is_temp_path(const char *s) {
    return has_dir(s, "/tmp") || has_dir(s, "/dev/shm") || has_dir(s, "/var/tmp");
}

static bool is_suspicious_path(const char *s) {
    return is_temp_path(s) || has_hidden_segment(s);
}

static bool is_preload_separator(char c) {
    return c == ':' || c == '\0' || c == '"' || c == '\'' || isspace((unsigned char)c);
}

// Known preload libraries (Raspberry Pi libarmmem, snoopy, eatmydata, jemalloc, tcmalloc, faketime) in a library
// folder, present and YARA-clean: MEDIUM. Anything else, missing or matching a rule: CRITICAL. ld.so expands
// $PLATFORM (libarmmem-${PLATFORM}.so), so each platform name is tried and every one present must be clean.
static bootle_severity_t preload_severity(const char *rootfs, const char *lib) {
    static const char *const names[] = { "libarmmem-*.so", "libsnoopy.so", "libeatmydata.so", "libjemalloc.so*",
                                         "libtcmalloc*.so*", "libfaketime*.so*" };
    static const char *const platforms[] = { "v6l", "v7l", "v8l", "aarch64", "x86_64", "i686" };
    if ((strncmp(lib, "/lib", 4) != 0 && strncmp(lib, "/usr/lib", 8) != 0) || strstr(lib, "/..") ||
        is_suspicious_path(lib))
        return SEVERITY_CRITICAL;
    const char *base = strrchr(lib, '/') + 1;
    bool known = false;
    for (size_t i = 0; i < sizeof(names) / sizeof(names[0]); i++) known |= fnmatch(names[i], base, 0) == 0;
    if (!known || yara_rules_status() != BOOTLE_OK) return SEVERITY_CRITICAL;
    size_t var_len = 11;
    const char *var = strstr(lib, "${PLATFORM}");
    if (!var && (var = strstr(lib, "$PLATFORM"))) var_len = 9;
    bool present = false;
    for (size_t i = 0; i < (var ? sizeof(platforms) / sizeof(platforms[0]) : 1); i++) {
        char rel[512], full[PATH_MAX];
        if (var) snprintf(rel, sizeof(rel), "%.*s%s%s", (int)(var - lib), lib, platforms[i], var + var_len);
        else snprintf(rel, sizeof(rel), "%s", lib);
        if (disk_resolve_in_root(rootfs, rel, S_IFREG, full, sizeof(full)) != BOOTLE_OK) continue;
        yara_match_t m[YARA_MAX_MATCHES];
        int n = 0;
        if (yara_scan_file(full, m, YARA_MAX_MATCHES, &n) != BOOTLE_OK || n > 0) return SEVERITY_CRITICAL;
        present = true;
    }
    return present ? SEVERITY_MEDIUM : SEVERITY_CRITICAL;
}

// Hashes and reports every library in s[0..len): ld.so separates entries by whitespace or ':' and
// treats '#' as a comment to end of line.
static void report_preload_tokens(const char *rootfs, const char *cfg_path, const char *s, size_t len,
                                  const char *threat_name, const char *rule_id, const char *description,
                                  bool graded, preload_scan_result_t *result) {
    size_t i = 0;
    while (i < len) {
        if (s[i] == '#') {
            while (i < len && s[i] != '\n') i++;
            continue;
        }
        if (is_preload_separator(s[i])) {
            i++;
            continue;
        }
        size_t start = i;
        while (i < len && s[i] != '#' && !is_preload_separator(s[i])) i++;

        char lib[256];
        size_t tok_len = i - start < sizeof(lib) - 1 ? i - start : sizeof(lib) - 1;
        memcpy(lib, s + start, tok_len);
        lib[tok_len] = '\0';

        char target_full[PATH_MAX];
        char sha256[65] = "0000000000000000000000000000000000000000000000000000000000000000";
        if (disk_resolve_in_root(rootfs, lib, S_IFREG, target_full, sizeof(target_full)) == BOOTLE_OK)
            sha256_file_hex(target_full, sha256);

        add_preload_threat(result, cfg_path, threat_name, lib, sha256, rule_id, description,
                          graded ? preload_severity(rootfs, lib) : SEVERITY_CRITICAL);
    }
}

static bootle_error_t scan_ld_so_preload(const char *rootfs, preload_scan_result_t *result) {
    char preload_path[512];
    snprintf(preload_path, sizeof(preload_path), "%.400s/etc/ld.so.preload", rootfs);

    char *buf = NULL;
    size_t len = 0;
    bootle_error_t err = read_config_file(rootfs, "/etc/ld.so.preload", &buf, &len);
    if (err == BOOTLE_ERR_NOT_FOUND) return BOOTLE_OK;
    if (err != BOOTLE_OK) {
        LOG_ERROR("Cannot read '%s' (err: %d); preload hooks not audited", preload_path, err);
        return err;
    }

    result->files_scanned++;
    report_preload_tokens(rootfs, preload_path, buf, len,
                          "Active Userland LD_PRELOAD Rootkit", "PRELOAD_ACTIVE_HOOK",
                          "Active dynamic linker shared object hook configured in /etc/ld.so.preload", true, result);
    free(buf);
    return BOOTLE_OK;
}

// pam_env reads KEY=VALUE lines (optionally prefixed by "export") from /etc/environment.
static bootle_error_t scan_environment(const char *rootfs, preload_scan_result_t *result) {
    char env_path[512];
    snprintf(env_path, sizeof(env_path), "%.400s/etc/environment", rootfs);

    char *buf = NULL;
    size_t len = 0;
    bootle_error_t err = read_config_file(rootfs, "/etc/environment", &buf, &len);
    if (err == BOOTLE_ERR_NOT_FOUND) return BOOTLE_OK;
    if (err != BOOTLE_OK) {
        LOG_ERROR("Cannot read '%s' (err: %d); LD_PRELOAD environment not audited", env_path, err);
        return err;
    }

    result->files_scanned++;
    size_t pos = 0;
    while (pos < len) {
        const char *nl = memchr(buf + pos, '\n', len - pos);
        size_t eol = nl ? (size_t)(nl - buf) : len;
        size_t p = pos;
        while (p < eol && isspace((unsigned char)buf[p])) p++;
        if (eol - p > 7 && strncmp(buf + p, "export", 6) == 0 && isspace((unsigned char)buf[p + 6])) {
            p += 7;
            while (p < eol && isspace((unsigned char)buf[p])) p++;
        }
        // LD_AUDIT loads its libraries into every process just as LD_PRELOAD does.
        static const char *const keys[] = { "LD_PRELOAD=", "LD_AUDIT=" };
        for (size_t k = 0; k < 2; k++) {
            size_t key_len = strlen(keys[k]);
            if (eol - p >= key_len && strncmp(buf + p, keys[k], key_len) == 0)
                report_preload_tokens(rootfs, env_path, buf + p + key_len, eol - p - key_len,
                                      "Persistent LD_PRELOAD Environment Hook", "PRELOAD_ENV_HOOK",
                                      "LD_PRELOAD or LD_AUDIT library injected into every login session via /etc/environment",
                                      false, result);
        }
        pos = eol + 1;
    }
    free(buf);
    return BOOTLE_OK;
}

// Under a temp dir; prefixes, so /usr/sbin/tmpwatch is not a temp path.
static bool is_temp_prefix(const char *p) {
    return strncmp(p, "/tmp/", 5) == 0 || strncmp(p, "/var/tmp/", 9) == 0 || strncmp(p, "/dev/shm/", 9) == 0;
}

// A program run from a temp dir or a hidden (dot) path.
static bool is_suspicious_program(const char *p) { return is_temp_prefix(p) || has_hidden_segment(p); }

// Merged-/usr roots symlink /lib to usr/lib; walking a /lib/ dir too would report every hook twice.
static bool is_merged_lib(const char *rootfs, const char *rel_dir) {
    char lib[512];
    struct stat st;
    snprintf(lib, sizeof(lib), "%.400s/lib", rootfs);
    return strncmp(rel_dir, "/lib/", 5) == 0 && lstat(lib, &st) == 0 && S_ISLNK(st.st_mode);
}

// curl/wget/base64 output piped into a shell: the code that runs is fetched or unpacked at run time, never on disk.
static bool runs_hidden_code(const char *s) {
    if (!strstr(s, "curl") && !strstr(s, "wget") && !strstr(s, "base64")) return false;
    for (const char *p = strchr(s, '|'); p; p = strchr(p + 1, '|')) {
        if (p[1] == '|') {  // "a || b" runs b when a fails; nothing is piped into it
            p++;
            continue;
        }
        const char *q = p + 1;
        while (*q == ' ') q++;
        if (strncmp(q, "/usr", 4) == 0) q += 4;
        if (strncmp(q, "/bin/", 5) == 0) q += 5;
        size_t n = strncmp(q, "bash", 4) == 0 ? 4 : strncmp(q, "dash", 4) == 0 ? 4 : strncmp(q, "sh", 2) == 0 ? 2 : 0;
        if (n && !isalnum((unsigned char)q[n]) && q[n] != '_' && q[n] != '-') return true;
    }
    return false;
}

typedef void (*conf_line_fn)(const char *rootfs, const char *file, const char *line, preload_scan_result_t *result);
typedef void (*conf_file_fn)(const char *rootfs, const char *file, char *buf, size_t len, const void *arg,
                             preload_scan_result_t *result);

enum { JOIN_NONE, JOIN_SPACE, JOIN_DELETE };

// Next non-blank, non-comment line of [*cur, end), leading space trimmed, '\r' dropped, NUL-terminated in place
// (end must be writable). join: a line ending in '\' goes on into the next, the pair becoming a space (systemd, PAM)
// or nothing (shell); a comment line never continues, so "# x \" cannot swallow the line after it.
// shortcut: a comment line inside a systemd continuation ends it, where systemd skips it; fine for hand-written units.
static char *next_line(char **cur, char *end, int join) {
    while (*cur < end) {
        char *r = *cur;
        while (r < end && *r != '\n' && isspace((unsigned char)*r)) r++;
        char *line = r, *w = r;
        size_t bs = 0;  // backslashes that end the line so far: "\\" is an escaped one, not a continuation
        bool comment = r < end && *r == '#';
        for (; r < end && *r != '\n'; r++) {
            if (*r != '\r') {
                *w++ = *r;
                bs = *r == '\\' ? bs + 1 : 0;
            }
            if (r + 1 < end && r[1] == '\n' && join && !comment && bs % 2 == 1) {
                w--;
                bs--;
                if (join == JOIN_SPACE) {
                    *w++ = ' ';
                    bs = 0;
                }
                r++;  // the newline
            }
        }
        *cur = r < end ? r + 1 : end;
        *w = '\0';
        if (*line && !comment) return line;
    }
    return NULL;
}

typedef struct {
    conf_line_fn fn;
    int join;
} line_job_t;

static void feed_lines(const char *rootfs, const char *file, char *buf, size_t len, const void *arg,
                       preload_scan_result_t *result) {
    const line_job_t *job = arg;
    char *cur = buf, *line;
    while ((line = next_line(&cur, buf + len, job->join))) job->fn(rootfs, file, line, result);
}

// Hands every regular file <rootfs><rel_dir>/*<suffix>, read whole (1 MiB cap) inside rootfs, to fn. A file that
// resolves but cannot be read, or is oversized, counts in files_unreadable so the scan is INCOMPLETE, not CLEAN.
static void for_each_conf_file(const char *rootfs, const char *rel_dir, const char *suffix, conf_file_fn fn,
                               const void *arg, preload_scan_result_t *result) {
    char conf_dir[512], real_dir[PATH_MAX];
    snprintf(conf_dir, sizeof(conf_dir), "%.400s%s", rootfs, rel_dir);
    if (is_merged_lib(rootfs, rel_dir)) return;

    // Resolved inside rootfs: an absolute symlink (/etc/cron.d -> /x) must not swap in the live system's folder.
    if (disk_resolve_in_root(rootfs, rel_dir, S_IFDIR, real_dir, sizeof(real_dir)) != BOOTLE_OK) return;
    DIR *dir = opendir(real_dir);
    if (!dir) {
        not_scanned(result, conf_dir, strerror(errno));
        return;
    }

    size_t suffix_len = strlen(suffix);
    struct dirent *entry;
    while ((entry = readdir(dir)) != NULL) {
        size_t name_len = strlen(entry->d_name);
        if (entry->d_name[0] == '.' && (name_len == 1 || strcmp(entry->d_name, "..") == 0)) continue;
        if (name_len < suffix_len || strcmp(entry->d_name + name_len - suffix_len, suffix) != 0) continue;

        char full_file[1024], rel_file[700], real_file[PATH_MAX];
        snprintf(full_file, sizeof(full_file), "%.500s/%.255s", conf_dir, entry->d_name);
        snprintf(rel_file, sizeof(rel_file), "%.400s/%.255s", rel_dir, entry->d_name);
        // Masked units and generators (links to /dev/null) and dangling links are not files: skipped.
        if (disk_resolve_in_root(rootfs, rel_file, S_IFREG, real_file, sizeof(real_file)) != BOOTLE_OK) continue;

        char *buf = NULL;
        size_t len = 0;
        bootle_error_t err = read_config_file(rootfs, rel_file, &buf, &len);
        if (err != BOOTLE_OK) {
            LOG_ERROR("Cannot read '%s' (err: %d); its hooks are not audited", full_file, err);
            result->files_unreadable++;
            continue;
        }
        result->files_scanned++;
        fn(rootfs, full_file, buf, len, arg, result);
        free(buf);
    }
    closedir(dir);
}

static void scan_conf_dir_join(const char *rootfs, const char *rel_dir, const char *suffix, conf_line_fn fn, int join,
                               preload_scan_result_t *result) {
    line_job_t job = { fn, join };
    for_each_conf_file(rootfs, rel_dir, suffix, feed_lines, &job, result);
}

// Feeds every non-comment line (leading space trimmed, newline cut) of each <rootfs><rel_dir>/*<suffix> file to fn.
static void scan_conf_dir(const char *rootfs, const char *rel_dir, const char *suffix, conf_line_fn fn,
                          preload_scan_result_t *result) {
    scan_conf_dir_join(rootfs, rel_dir, suffix, fn, JOIN_NONE, result);
}

static void ld_conf_line(const char *rootfs, const char *file, const char *line, preload_scan_result_t *result) {
    (void)rootfs;
    if (is_suspicious_path(line)) {
        add_preload_threat(result, file, "Suspicious Dynamic Linker Path", line, "", "PRELOAD_SUSPICIOUS_CONF_PATH",
                           "ld.so.conf references temporary or hidden directory for library resolution", SEVERITY_CRITICAL);
    }
}

// Copies the first whitespace-delimited token of s into out and returns its basename.
static const char *first_program(const char *s, char *out, size_t out_len) {
    while (*s && isspace((unsigned char)*s)) s++;
    size_t n = strcspn(s, " \t;&|");
    if (n >= out_len) n = out_len - 1;
    memcpy(out, s, n);
    out[n] = '\0';
    const char *slash = strrchr(out, '/');
    return slash ? slash + 1 : out;
}

static void report_program(const char *rootfs, const char *file, const char *program, const char *threat_name,
                           const char *rule_id, const char *description, bootle_severity_t severity,
                           preload_scan_result_t *result) {
    char full[PATH_MAX];
    char sha256[65] = "0000000000000000000000000000000000000000000000000000000000000000";
    if (program[0] && disk_resolve_in_root(rootfs, program, S_IFREG, full, sizeof(full)) == BOOTLE_OK)
        sha256_file_hex(full, sha256);
    add_preload_threat(result, file, threat_name, program, sha256, rule_id, description, severity);
}

// Copies the first absolute path in s (the program a hook runs) into out; empty when there is none.
static void first_abs_path(const char *s, char *out, size_t out_len) {
    const char *p = s;
    while ((p = strchr(p, '/')) && ((p != s && !strchr(" \t\"'=-@+!:", p[-1])) || p[1] == '/'))
        p += p[1] == '/' ? 2 : 1;  // "//" is a URL (curl http://x/a), not a program path
    out[0] = '\0';
    if (p) first_program(p, out, out_len);
}

typedef enum { NOT_INTERP, INTERP_SHELL, INTERP_PYTHON, INTERP_PERL, INTERP_SOURCE } interp_t;

typedef struct {
    const char *p;
    bool cmd;   // next word is in command position
    interp_t interp; // last command runs a script
    bool payload; // an -c came: the next argument is a shell command
    int skip;     // option values before that
    bool script;  // the word returned is the script an interpreter runs, not a program
} cmd_iter_t;

static bool is_wrapper(const char *base) {
    static const char *const wrappers[] = { "exec", "nohup", "env", "nice", "setsid", "sudo", "command", "time",
                                            "if", "then", "else", "elif", "do", "while", "until", "!" };
    for (size_t i = 0; i < sizeof(wrappers) / sizeof(wrappers[0]); i++)
        if (strcmp(base, wrappers[i]) == 0) return true;
    return false;
}

static interp_t interpreter(const char *base) {
    if (strcmp(base, "sh") == 0 || strcmp(base, "bash") == 0 || strcmp(base, "dash") == 0) return INTERP_SHELL;
    if (strcmp(base, ".") == 0 || strcmp(base, "source") == 0) return INTERP_SOURCE;
    if (strncmp(base, "python", 6) == 0 && strspn(base + 6, "0123456789.") == strlen(base + 6)) return INTERP_PYTHON;
    return strncmp(base, "perl", 4) == 0 && strspn(base + 4, "0123456789.") == strlen(base + 4) ? INTERP_PERL : NOT_INTERP;
}

// One argument of an interpreter. True when it is the script to run; options that hold the program text (python -c,
// perl -e) or name a module end the search.
static bool interpreter_arg(cmd_iter_t *it, const char *arg) {
    if (it->skip > 0) {
        it->skip--;
    } else if (arg[0] == '-' || (arg[0] == '+' && it->interp == INTERP_SHELL)) {
        if (arg[1] == '-') return false;  // --login, --norc, --
        if (it->interp == INTERP_SHELL) {
            it->payload |= strchr(arg, 'c') != NULL;
            for (const char *o = arg; *o; o++) it->skip += *o == 'o' || *o == 'O';  // -euo pipefail, -O extglob
        } else if (it->interp == INTERP_PYTHON) {
            if (strcmp(arg, "-W") == 0 || strcmp(arg, "-X") == 0) it->skip = 1;
            else if (arg[1] != 'W' && arg[1] != 'X' && strpbrk(arg, "cm")) it->interp = NOT_INTERP;
        } else if (it->interp == INTERP_PERL) {
            if (strcmp(arg, "-I") == 0) it->skip = 1;
            else if (!strchr("IMmix", arg[1]) && strpbrk(arg, "eE")) it->interp = NOT_INTERP;
        }
    } else if (arg[0] && strcmp(arg, "<") != 0) {  // "sh < script" reads it from stdin
        return true;
    }
    return false;
}

// Copies the next word in command position of a shell (or Exec=) command into out: the first word, the first after
// ; & | ( ) { } or `, after VAR=val and wrappers (nohup, sudo, if, ...), and the -c payload of sh/bash/dash. The
// script given to a shell, python, perl, "." or source comes too, with it->script set. Quotes are dropped, so
// "/root/.acme.sh"/acme.sh is one word and sh -c '/tmp/.x' reaches /tmp/.x.
// shortcut: no real shell quoting (a ';' inside quotes splits) and wrapper options (sudo -u x) are not skipped.
static bool next_command_word(cmd_iter_t *it, char *out, size_t out_len) {
    it->script = false;
    for (;;) {
        while (*it->p && (isspace((unsigned char)*it->p) || *it->p == '"' || *it->p == '\'')) it->p++;
        if (!*it->p) return false;
        if (strchr(";&|(){}`", *it->p)) {
            it->cmd = true;
            it->interp = NOT_INTERP;
            it->payload = false;
            it->skip = 0;
            it->p++;
            continue;
        }
        size_t n = 0;
        for (; *it->p && !isspace((unsigned char)*it->p) && !strchr(";&|(){}`", *it->p); it->p++)
            if (*it->p != '"' && *it->p != '\'' && n + 1 < out_len) out[n++] = *it->p;
        out[n] = '\0';
        if (!it->cmd) {
            if (it->interp == NOT_INTERP || !interpreter_arg(it, out)) continue;
            bool payload = it->payload;
            it->payload = false;
            if (!payload) {
                it->script = true;
                if (out[0] == '<') memmove(out, out + 1, n);
                it->interp = NOT_INTERP;
                return true;
            }
            it->interp = NOT_INTERP;  // sh -c <command>: this word is in command position
        }
        size_t var = strspn(out, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_");
        if (var > 0 && !isdigit((unsigned char)out[0]) && out[var] == '=') continue;
        const char *slash = strrchr(out, '/');
        const char *base = slash ? slash + 1 : out;
        it->cmd = is_wrapper(base);
        if (it->cmd) continue;
        it->interp = interpreter(base);
        return true;
    }
}

// /usr/bin, /usr/sbin, /bin, /sbin: package-managed binaries, with no ".." to climb out of them.
static bool is_system_bin(const char *w) {
    return (strncmp(w, "/usr/bin/", 9) == 0 || strncmp(w, "/usr/sbin/", 10) == 0 || strncmp(w, "/bin/", 5) == 0 ||
            strncmp(w, "/sbin/", 6) == 0) && !strstr(w, "/..") && !has_hidden_segment(w);
}

// A program in a home's tool folder (~/.local/bin, ~/.acme.sh, ...): hidden by name, but where user-installed tools
// live. Nothing below the folder may be hidden or climb out of it.
static bool in_user_tool_dir(const char *w) {
    static const char *const dirs[] = { "/.acme.sh/", "/.local/bin/", "/.cargo/bin/", "/.nvm/", "/.pyenv/", "/.conda/",
                                        "/.nix-profile/" };
    const char *rest = NULL;
    if (strncmp(w, "/root/", 6) == 0) rest = w + 5;
    else if (strncmp(w, "/home/", 6) == 0 && w[6] != '.' && w[6] != '/') rest = strchr(w + 6, '/');
    if (!rest || strstr(w, "/..")) return false;
    for (size_t i = 0; i < sizeof(dirs) / sizeof(dirs[0]); i++) {
        size_t n = strlen(dirs[i]);
        if (strncmp(rest, dirs[i], n) == 0) return !has_hidden_segment(rest + n - 1);
    }
    return false;
}

// Reports cmd when a program it runs lives in a temp/hidden path or it pipes fetched code into a shell; MEDIUM when
// every such program is in a home's tool folder. Only programs and the scripts interpreters run are path-checked: units
// and cron jobs pass /tmp and dot-files as arguments all the time (rm -f /usr/lib/sysimage/rpm/.rebuilddb,
// find /tmp -delete). True when reported.
static bool check_command(const char *rootfs, const char *file, const char *cmd, const char *threat_name,
                          const char *rule_id, const char *description, preload_scan_result_t *result) {
    cmd_iter_t it = { .p = cmd, .cmd = true };
    char word[256], program[256] = "", tool[256] = "";
    bool hit = false, sourced = false;
    while (!hit && next_command_word(&it, word, sizeof(word))) {
        // Jobs source dotfiles (. $HOME/.profile) all the time: only a temp path counts there.
        bool suspicious = it.script && sourced ? is_temp_prefix(word) : is_suspicious_program(word);
        sourced = it.interp == INTERP_SOURCE;
        if (suspicious && in_user_tool_dir(word)) {
            if (!tool[0]) snprintf(tool, sizeof(tool), "%s", word);
            continue;
        }
        hit = suspicious;
        if (hit || (!program[0] && word[0] == '/')) snprintf(program, sizeof(program), "%s", word);
    }
    if (hit || runs_hidden_code(cmd))
        report_program(rootfs, file, program, threat_name, rule_id, description, SEVERITY_CRITICAL, result);
    else if (tool[0])
        report_program(rootfs, file, tool, threat_name, rule_id, description, SEVERITY_MEDIUM, result);
    return hit || tool[0] || runs_hidden_code(cmd);
}

// True when <rootfs><obj> parses as an EM_BPF ELF with kprobe/, fentry/, lsm/, tracepoint/, ... programs. An object
// that resolves but cannot be read counts in files_unreadable, so the scan is INCOMPLETE, not CLEAN.
static bool is_bpf_hook_object(const char *rootfs, const char *obj, preload_scan_result_t *result) {
    char full[PATH_MAX];
    if (disk_resolve_in_root(rootfs, obj, S_IFREG, full, sizeof(full)) != BOOTLE_OK) return false;
    elf_binary_info_t *info = calloc(1, sizeof(*info));
    if (!info) {
        result->files_unreadable++;
        return false;
    }
    bootle_error_t err = elf_parse_file(full, info);
    if (err == BOOTLE_ERR_IO || err == BOOTLE_ERR_OUT_OF_MEMORY) result->files_unreadable++;
    bool hook = err == BOOTLE_OK && info->is_ebpf && info->has_bpf_hook_sec;
    elf_free_info(info);
    free(info);
    return hook;
}

static bool ends_with(const char *s, const char *suffix) {
    size_t n = strlen(s), m = strlen(suffix);
    return n >= m && strcmp(s + n - m, suffix) == 0;
}

// bpftool, or any loader given a *.bpf.o, putting a BPF program into the kernel: how eBPF rootkits (TripleCross,
// ebpfkit, boopkit) persist. HIGH when bpftool runs from a temp/hidden path, when the object sits in a temp, hidden,
// /etc, /opt or home path, or when it is an EM_BPF object with kernel-hooking programs. Objects in the package
// folders (/usr/lib, /lib, /usr/share) are not read: distribution tools ship and load them there. An object bpftool
// loads by a relative path or variable is MEDIUM: which file it is depends on the working directory. rm and test load
// nothing.
static void check_bpf_loader(const char *rootfs, const char *file, const char *cmd, preload_scan_result_t *result) {
    static const char *const odd_dirs[] = { "/etc/", "/opt/", "/root/", "/home/" };
    static const char *const pkg_dirs[] = { "/usr/lib/", "/usr/lib64/", "/lib/", "/lib64/", "/usr/share/" };
    static const char sep[] = " \t\"'=;&|()`";
    static const char *const harmless[] = { "rm", "unlink", "test", "[" };
    bool bpftool = false, load = false, lead = true, skip = false;  // lead: the next word names the command
    char word[256], unresolved[256] = "";
    for (const char *p = cmd;;) {
        size_t n = strspn(p, sep);
        if (strcspn(p, ";&|()`") < n) {
            lead = true;
            skip = false;
        }
        p += n;
        if (!*p) break;
        n = strcspn(p, sep);
        snprintf(word, sizeof(word), "%.*s", (int)(n < sizeof(word) ? n : sizeof(word) - 1), p);
        p += n;
        const char *base = strrchr(word, '/');
        base = base ? base + 1 : word;
        const char *why = NULL;
        if (lead && word[0] != '-' && !is_wrapper(base) && interpreter(base) != INTERP_SHELL) {
            lead = false;
            for (size_t i = 0; i < sizeof(harmless) / sizeof(harmless[0]); i++)
                skip |= strcmp(base, harmless[i]) == 0 && (base == word || is_system_bin(word));
        }
        if (skip) continue;
        bool object = load;  // the word after load is the object, whatever its name
        load = bpftool && !object && n >= 2 && strncmp("loadall", word, n) == 0;  // bpftool takes "lo" for "load"
        if (strcmp(base, "bpftool") == 0) {
            bpftool = true;
            if (is_suspicious_program(word)) why = "bpftool runs from a temp or hidden path";
        } else if (object && word[0] != '/') {
            char abs[sizeof(word) + 1];
            snprintf(abs, sizeof(abs), "/%s", word);  // units start in /
            if (is_bpf_hook_object(rootfs, abs, result))
                why = "loads a BPF object that hooks kernel functions (kprobe, fentry, lsm, tracepoint)";
            else if (!unresolved[0]) snprintf(unresolved, sizeof(unresolved), "%s", word);
        } else if (word[0] == '/' && (object || ends_with(word, ".bpf.o") || (bpftool && ends_with(word, ".o")))) {
            bool odd = is_suspicious_program(word) || strstr(word, "/..");
            for (size_t i = 0; i < sizeof(odd_dirs) / sizeof(odd_dirs[0]); i++)
                odd |= strncmp(word, odd_dirs[i], strlen(odd_dirs[i])) == 0;
            bool pkg = false;
            for (size_t i = 0; i < sizeof(pkg_dirs) / sizeof(pkg_dirs[0]); i++)
                pkg |= strncmp(word, pkg_dirs[i], strlen(pkg_dirs[i])) == 0;
            if (odd) why = "loads a BPF object from a temp, hidden, /etc, /opt or home path";
            else if (!pkg && is_bpf_hook_object(rootfs, word, result))
                why = "loads a BPF object that hooks kernel functions (kprobe, fentry, lsm, tracepoint)";
        }
        if (why) {
            report_program(rootfs, file, word, "BPF Loader Hook", "PERSIST_BPF_LOADER", why, SEVERITY_HIGH, result);
            return;
        }
    }
    if (unresolved[0])
        report_program(rootfs, file, unresolved, "BPF Loader Hook", "PERSIST_BPF_LOADER",
                       "bpftool loads a BPF object by a relative path or variable, so it could not be read",
                       SEVERITY_MEDIUM, result);
}

static void bpf_line(const char *rootfs, const char *file, const char *line, preload_scan_result_t *result) {
    check_bpf_loader(rootfs, file, line, result);
}

// ExecStart=/ExecStartPre=/... run as the unit's user (root by default) at boot or on activation; Environment=
// LD_PRELOAD or LD_AUDIT loads a library into the service. A known allocator in a library folder (jemalloc for a
// database) is MEDIUM, as in ld.so.preload.
static void systemd_line(const char *rootfs, const char *file, const char *line, preload_scan_result_t *result) {
    const char *eq = strchr(line, '=');
    if (eq && strcspn(line, " \t=") == 11 && strncmp(line, "Environment", 11) == 0) {  // "Environment = ..." too
        static const char *const keys[] = { "LD_PRELOAD=", "LD_AUDIT=" };
        for (size_t k = 0; k < 2; k++)
            for (const char *p = strstr(eq, keys[k]); p; p = strstr(p + 1, keys[k])) {
                if (!strchr("= \t\"'", p[-1])) continue;  // OLD_LD_PRELOAD=
                const char *v = p + strlen(keys[k]);
                // "LD_PRELOAD=/a.so /b.so" in quotes is one assignment: its value runs to the closing quote.
                char quote[2] = { p[-1] == '"' || p[-1] == '\'' ? p[-1] : '\0', '\0' };
                if (!quote[0] && (*v == '"' || *v == '\'')) quote[0] = *v++;  // LD_AUDIT="/x.so"
                size_t vlen = strcspn(v, quote[0] ? quote : " \t\"'");
                report_preload_tokens(rootfs, file, v, vlen, "systemd Unit Preload Hook",
                                      "PERSIST_SYSTEMD_PRELOAD", "systemd unit loads a library into its service through "
                                      "LD_PRELOAD or LD_AUDIT", true, result);
                if (vlen > 0) p = v + vlen - 1;  // the value is reported whole
            }
        return;
    }
    if (strncmp(line, "Exec", 4) != 0 || !eq) return;
    const char *cmd = eq + 1;
    cmd += strspn(cmd, " \t-@+!:");  // systemd exec prefixes: ignore failure, argv0, full privileges, ...
    check_command(rootfs, file, cmd, "systemd Unit Execution Hook", "PERSIST_SYSTEMD_EXEC",
                  "systemd unit runs a temp/hidden-path program or fetched code", result);
    check_bpf_loader(rootfs, file, cmd, result);
}

static bool file_is(const char *path, const char *name) {
    const char *slash = strrchr(path, '/');
    return strcmp(slash ? slash + 1 : path, name) == 0;
}

static const char *skip_words(const char *s, int n) {
    for (int i = 0; i < n; i++) {
        s += strspn(s, " \t");
        s += strcspn(s, " \t");
    }
    return s;
}

// Crontab lines start with a schedule (5 fields or @word) and, in /etc/crontab and /etc/cron.d, a user; anacrontab
// with period, delay and job id. cron.daily scripts and rc.local are plain shell.
static void cron_line(const char *rootfs, const char *file, const char *line, preload_scan_result_t *result) {
    size_t root_len = strlen(rootfs);
    const char *rel = strlen(file) > root_len ? file + root_len : file;
    bool spool = strncmp(rel, "/var/spool/cron/", 16) == 0;
    bool system = strncmp(rel, "/etc/cron.d/", 12) == 0 || strcmp(rel, "/etc/crontab") == 0;
    bool schedule = *line == '@' || isdigit((unsigned char)*line) || *line == '*';
    const char *cmd = line;
    if (file_is(rel, "anacrontab") && schedule) cmd = skip_words(line, 3);
    else if ((spool || system) && schedule) cmd = skip_words(line, (*line == '@' ? 1 : 5) + (system ? 1 : 0));
    check_command(rootfs, file, cmd, "Scheduled Task Hook", "PERSIST_CRON",
                  "cron job or boot script runs a temp/hidden-path program or fetched code", result);
    check_bpf_loader(rootfs, file, cmd, result);
}

// <key><non-empty> (key "LD_PRELOAD=" or "LD_AUDIT=") before any comment; "unset LD_PRELOAD" and LD_PRELOAD=""
// clear it, they hook nothing.
static bool sets_ld_var(const char *line, const char *key) {
    const char *c = line;
    for (const char *p = strstr(line, key); p; p = strstr(p + 1, key)) {
        for (; c < p; c++)
            if (*c == '#' && (c == line || isspace((unsigned char)c[-1]))) return false;
        if (p > line && (isalnum((unsigned char)p[-1]) || p[-1] == '_')) continue;
        const char *v = p + strlen(key);
        if ((v[0] == '"' || v[0] == '\'') && v[1] == v[0]) v += 2;
        if (*v && !isspace((unsigned char)*v) && !strchr(";&|)", *v)) return true;
    }
    return false;
}

// Profiles source dotfiles and set TMPDIR=/tmp all the time: only a line that starts by running a temp-path
// program, fetched code, or LD_PRELOAD counts.
static void profile_line(const char *rootfs, const char *file, const char *line, preload_scan_result_t *result) {
    const char *p = line;
    static const char *const lead[] = { ". ", "source ", "nohup ", "exec " };
    for (size_t i = 0; i < sizeof(lead) / sizeof(lead[0]); i++)
        if (strncmp(p, lead[i], strlen(lead[i])) == 0) p += strlen(lead[i]);
    char program[256];
    first_program(p, program, sizeof(program));
    /* Temp dirs only: profiles source dotfiles (~/.cargo/env) all the time. */
    bool temp = is_temp_prefix(program);
    if (!temp && !runs_hidden_code(line) && !sets_ld_var(line, "LD_PRELOAD=") && !sets_ld_var(line, "LD_AUDIT="))
        return;
    first_abs_path(p, program, sizeof(program));
    report_program(rootfs, file, program, "Shell Login Hook", "PERSIST_SHELL_PROFILE",
                   "shell profile runs a temp-path program, fetched code or sets LD_PRELOAD/LD_AUDIT on every login",
                   SEVERITY_CRITICAL, result);
}

// command="..." forces a program on every login with that key: a backdoor when it runs from temp or fetches code.
static void ssh_key_line(const char *rootfs, const char *file, const char *line, preload_scan_result_t *result) {
    const char *cmd = strstr(line, "command=\"");
    if (!cmd) return;
    char value[512];
    snprintf(value, sizeof(value), "%.*s", (int)strcspn(cmd + 9, "\""), cmd + 9);  /* not the key's base64 */
    check_command(rootfs, file, value, "SSH Forced Command", "PERSIST_SSH_FORCED_COMMAND",
                      "authorized_keys entry forces a temp/hidden-path program or fetched code on login", result);
}

// sshd_config and sshd_config.d: "Keyword value" or "Keyword=value", keywords and yes/no case-insensitive.
static void sshd_line(const char *rootfs, const char *file, const char *line, preload_scan_result_t *result) {
    size_t k = strcspn(line, " \t=");
    const char *v = line + k + strspn(line + k, " \t");
    if (*v == '=') v += 1 + strspn(v + 1, " \t");
    char first[256];
    first_program(v, first, sizeof(first));
    if (k == 20 && strncasecmp(line, "PermitEmptyPasswords", k) == 0) {
        if (strcasecmp(first, "yes") == 0)
            add_preload_threat(result, file, "SSH Empty Password Login", "PermitEmptyPasswords yes", "",
                              "PERSIST_SSHD_EMPTY_PASSWORDS", "sshd lets accounts with an empty password log in",
                              SEVERITY_HIGH);
        return;
    }
    // AuthorizedKeysCommand hands sshd the keys to accept; SSSD, FreeIPA and cloud agents use one, so a system
    // helper is MEDIUM. ForceCommand runs instead of what the client asked for; internal-sftp is stock.
    bool akc = k == 21 && strncasecmp(line, "AuthorizedKeysCommand", k) == 0;
    bool force = k == 12 && strncasecmp(line, "ForceCommand", k) == 0;
    if ((!akc && !force) || !first[0] || strcasecmp(first, "none") == 0 || strcmp(first, "internal-sftp") == 0) return;
    const char *rule = akc ? "PERSIST_SSHD_AUTHKEYS_COMMAND" : "PERSIST_SSHD_FORCE_COMMAND";
    const char *name = akc ? "SSH Authorized Keys Command" : "SSH Forced Command";
    const char *desc = akc ? "sshd asks a program which keys may log in" : "sshd runs a fixed command on every login";
    if (!check_command(rootfs, file, v, name, rule, desc, result))
        report_program(rootfs, file, first, name, rule, desc, SEVERITY_MEDIUM, result);
}

// Copies colon field idx (0-based) of line into out; false when the line has fewer fields.
static bool colon_field(const char *line, int idx, char *out, size_t out_len) {
    for (int i = 0; i < idx; i++) {
        line = strchr(line, ':');
        if (!line) return false;
        line++;
    }
    snprintf(out, out_len, "%.*s", (int)strcspn(line, ":"), line);
    return true;
}

// A second UID 0 account is a root backdoor with a name that does not stand out.
static void passwd_line(const char *rootfs, const char *file, const char *line, preload_scan_result_t *result) {
    (void)rootfs;
    char name[64], uid[16];
    if (!file_is(file, "passwd") || !colon_field(line, 0, name, sizeof(name)) || !colon_field(line, 2, uid, sizeof(uid)))
        return;
    if (uid[0] && strspn(uid, "0") == strlen(uid) && strcmp(name, "root") != 0)
        add_preload_threat(result, file, "Second Root Account", name, "", "ACCT_UID0_ALIAS",
                          "account other than root has UID 0", SEVERITY_HIGH);
}

// An empty shadow password lets anyone log in as that account with no password.
static void shadow_line(const char *rootfs, const char *file, const char *line, preload_scan_result_t *result) {
    (void)rootfs;
    char name[64], hash[8];
    if (!file_is(file, "shadow") || !colon_field(line, 0, name, sizeof(name)) || !colon_field(line, 1, hash, sizeof(hash)))
        return;
    if (hash[0] == '\0')
        add_preload_threat(result, file, "Account Without Password", name, "", "ACCT_EMPTY_PASSWORD",
                          "shadow entry has an empty password field: login needs no password", SEVERITY_MEDIUM);
}

// "<who> ... NOPASSWD: ALL": full root with no password. Cloud images grant it to their default user, so MEDIUM.
static void sudoers_line(const char *rootfs, const char *file, const char *line, preload_scan_result_t *result) {
    (void)rootfs;
    const char *np = strstr(line, "NOPASSWD:");
    if (!np || strncmp(line, "Defaults", 8) == 0) return;
    np += 9;
    while (*np && isspace((unsigned char)*np)) np++;
    if (strcmp(np, "ALL") != 0) return;
    char who[64];
    snprintf(who, sizeof(who), "%.*s", (int)strcspn(line, " \t"), line);
    add_preload_threat(result, file, "Passwordless Full sudo", who, "", "ACCT_SUDO_NOPASSWD_ALL",
                      "sudoers grants every command as root with no password", SEVERITY_MEDIUM);
}

// One PAM field: a bracketed control ("[success=1 default=ignore]") is one field, spaces and all. Lowercased: Linux-PAM
// reads type and control case-insensitively.
static const char *pam_field(const char *p, char *out, size_t n) {
    p += strspn(p, " \t");
    const char *close = *p == '[' ? strchr(p, ']') : NULL;
    size_t len = close ? (size_t)(close - p) + 1 : strcspn(p, " \t");
    snprintf(out, n, "%.*s", (int)(len < n ? len : n - 1), p);
    for (char *c = out; *c; c++) *c = (char)tolower((unsigned char)*c);
    return p + len;
}

// Whether a success of this module ends or jumps the stack: "sufficient", or a bracket whose success action (default
// when success= is absent) is done or a jump. required/requisite/optional pam_permit can never skip another module.
static bool pam_can_skip(const char *ctl) {
    if (strcmp(ctl, "sufficient") == 0) return true;
    if (ctl[0] != '[') return false;
    const char *keys[] = { "success=", "default=" };
    for (size_t i = 0; i < 2; i++) {
        size_t k = strlen(keys[i]);
        for (const char *p = strstr(ctl, keys[i]); p; p = strstr(p + k, keys[i])) {
            if (p[-1] != '[' && !isspace((unsigned char)p[-1])) continue;
            p += k;
            return strncmp(p, "done", 4) == 0 || (isdigit((unsigned char)*p) && *p != '0');
        }
    }
    return false;
}

// Distro PAM module folders: /lib/security, /usr/lib64/security, /usr/lib/x86_64-linux-gnu/security, ...
static bool is_pam_module_dir(const char *m) {
    const char *slash = strrchr(m, '/');
    return (strncmp(m, "/lib", 4) == 0 || strncmp(m, "/usr/lib", 8) == 0) && slash - m >= 9 &&
           strncmp(slash - 9, "/security", 9) == 0 && !strstr(m, "/..") && !has_hidden_segment(m);
}

// pam_exec.so [options] <command>: options end at the first word that is not one. A command of system binaries and
// plain names only (the logger or notify hooks admins add) is MEDIUM; any other program or fetched code is CRITICAL.
static void pam_exec_args(const char *rootfs, const char *file, const char *p, preload_scan_result_t *result) {
    static const char *const opts[] = { "debug", "expose_authtok", "quiet", "quiet_log", "seteuid", "stdout", "log=",
                                        "type=" };
    for (bool opt = true; opt;) {
        p += strspn(p, " \t");
        size_t n = strcspn(p, " \t");
        opt = false;
        for (size_t i = 0; i < sizeof(opts) / sizeof(opts[0]); i++) {
            size_t m = strlen(opts[i]);
            opt |= opts[i][m - 1] == '=' ? n >= m && strncmp(p, opts[i], m) == 0 : n == m && strncmp(p, opts[i], m) == 0;
        }
        if (opt) p += n;
    }
    cmd_iter_t it = { .p = p, .cmd = true };
    char word[256], program[256] = "";
    bool plain = true;
    while (next_command_word(&it, word, sizeof(word))) {
        if (!program[0]) snprintf(program, sizeof(program), "%s", word);
        plain &= it.script ? !is_suspicious_program(word) : is_system_bin(word) || strcspn(word, "/$`") == strlen(word);
    }
    if (!program[0]) return;
    report_program(rootfs, file, program, "PAM Exec Hook", "PERSIST_PAM_EXEC",
                   "PAM stack runs an external program on authentication or login",
                   plain && !runs_hidden_code(p) ? SEVERITY_MEDIUM : SEVERITY_CRITICAL, result);
}

// /etc/pam.d/<service>: "type control module args", '#' to end of line a comment, '\' continuing a line.
static void pam_file(const char *rootfs, const char *file, char *buf, size_t len, const void *arg,
                     preload_scan_result_t *result) {
    (void)arg;
    // Services whose auth stack, left with pam_permit alone, lets anyone in as anyone.
    static const char *const gated[] = { "sshd", "login", "sudo", "su", "common-auth", "system-auth", "password-auth" };
    const char *slash = strrchr(file, '/');
    const char *service = slash ? slash + 1 : file;
    bool permit = false, other_auth = false, reported = false;
    char *cur = buf, *line;
    while ((line = next_line(&cur, buf + len, JOIN_SPACE))) {
        line[strcspn(line, "#")] = '\0';
        if (line[0] == '@') {  // Debian "@include common-auth"
            other_auth = true;
            continue;
        }
        char type[32], ctl[128], module[256];
        const char *args = pam_field(pam_field(pam_field(line, type, sizeof(type)), ctl, sizeof(ctl)), module,
                                     sizeof(module));
        bool auth = strcmp(type[0] == '-' ? type + 1 : type, "auth") == 0;
        // include/substack name another service file, not a module.
        if (strcmp(ctl, "include") == 0 || strcmp(ctl, "substack") == 0 || !module[0]) {
            other_auth |= auth;
            continue;
        }
        const char *ms = strrchr(module, '/');
        const char *base = ms ? ms + 1 : module;
        if (ms && !is_pam_module_dir(module)) {
            bool bad = module[0] != '/' || is_suspicious_program(module) || strstr(module, "/..");
            report_program(rootfs, file, module, "PAM Module Outside Library Folder", "PERSIST_PAM_MODULE_PATH",
                           "PAM loads a module by a path outside the system security library folders",
                           bad ? SEVERITY_CRITICAL : SEVERITY_MEDIUM, result);
        }
        if (strcmp(base, "pam_exec.so") == 0) pam_exec_args(rootfs, file, args, result);
        if (!auth) continue;
        if (strcmp(base, "pam_permit.so") != 0) {
            // sufficient/optional modules never stop a failed login, so only these keep pam_permit from deciding.
            other_auth |= strcmp(ctl, "required") == 0 || strcmp(ctl, "requisite") == 0 || ctl[0] == '[';
            continue;
        }
        permit = true;
        if (pam_can_skip(ctl)) {
            // Fedora's anaconda installer stack ships "auth sufficient pam_permit.so", Arch's system-services too.
            bool stock = strcmp(service, "anaconda") == 0 || strcmp(service, "system-services") == 0;
            add_preload_threat(result, file, "PAM Authentication Bypass", module, "", "PERSIST_PAM_PERMIT",
                              "pam_permit lets authentication succeed without checking a password",
                              stock ? SEVERITY_MEDIUM : SEVERITY_HIGH);
            reported = true;
        }
    }
    bool is_gated = false;
    for (size_t i = 0; i < sizeof(gated) / sizeof(gated[0]); i++) is_gated |= strcmp(service, gated[i]) == 0;
    if (permit && !other_auth && !reported && is_gated)
        add_preload_threat(result, file, "PAM Authentication Bypass", "pam_permit.so", "", "PERSIST_PAM_PERMIT",
                          "auth stack has nothing but pam_permit: any password logs in", SEVERITY_HIGH);
}

/* <rootfs><rel> with every component but the last resolved inside rootfs, so a /var -> / or absolute /lib link stays in
 * the target; the last is never followed (callers lstat it). False when the parent is missing or the path too long. */
static bool path_in_root(const char *rootfs, const char *rel, char *out, size_t n) {
    const char *slash = strrchr(rel, '/');
    char parent[PATH_MAX], dir[PATH_MAX];
    if (!slash || !slash[1] || (size_t)(slash - rel) >= sizeof(parent)) return false;
    snprintf(parent, sizeof(parent), "%.*s", (int)(slash - rel), rel);
    if (disk_resolve_in_root(rootfs, parent[0] ? parent : "/", S_IFDIR, dir, sizeof(dir)) != BOOTLE_OK) return false;
    int w = snprintf(out, n, "%s%s", strcmp(dir, "/") != 0 ? dir : "", slash);
    return w >= 0 && (size_t)w < n;
}

#define UTMP_RECORD_BYTES 384u  /* struct utmp on x86_64 glibc */
#define WTMP_MAX_BYTES (256u * 1024u * 1024u)

// Log wipers (zap, wipe, mig-logcleaner) overwrite a login record with zeros; login, reboot and logrotate never do.
static void scan_wtmp(const char *rootfs, preload_scan_result_t *result) {
    char path[PATH_MAX];
    struct stat st;
    if (!path_in_root(rootfs, "/var/log/wtmp", path, sizeof(path)) || lstat(path, &st) != 0 || !S_ISREG(st.st_mode) || (uint64_t)st.st_size > WTMP_MAX_BYTES) return;
    FILE *fp = fopen(path, "rb");
    if (!fp) return;
    result->files_scanned++;
    unsigned char rec[UTMP_RECORD_BYTES];
    static const unsigned char zero[UTMP_RECORD_BYTES];
    unsigned zeroed = 0;
    while (fread(rec, 1, sizeof(rec), fp) == sizeof(rec)) zeroed += memcmp(rec, zero, sizeof(rec)) == 0;
    fclose(fp);
    if (zeroed == 0) return;
    char what[64];
    snprintf(what, sizeof(what), "%u zeroed record(s)", zeroed);
    add_preload_threat(result, path, "Wiped Login Record", what, "", "ACCT_WTMP_ZEROED",
                      "wtmp has login records overwritten with zeros: a log wiper erased logins", SEVERITY_HIGH);
}

// Shell history linked to /dev/null: nothing typed in that account is ever kept.
static void check_history(const char *rootfs, const char *home_rel, preload_scan_result_t *result) {
    static const char *const names[] = { ".bash_history", ".zsh_history", ".ash_history" };
    for (size_t i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
        char rel[PATH_MAX], path[PATH_MAX], target[64];
        snprintf(rel, sizeof(rel), "%.256s/%s", home_rel, names[i]);
        if (!path_in_root(rootfs, rel, path, sizeof(path))) continue;
        ssize_t n = readlink(path, target, sizeof(target) - 1);
        if (n <= 0) continue;
        target[n] = '\0';
        if (strcmp(target, "/dev/null") == 0)
            add_preload_threat(result, path, "Shell History Disabled", target, "", "ACCT_HISTORY_DEVNULL",
                              "shell history is a symlink to /dev/null, so commands leave no trace", SEVERITY_MEDIUM);
    }
}

// Per-user dotfiles. /home is resolved inside rootfs (a /home -> / link stays in the target) and entries must be real
// directories; d_type is DT_UNKNOWN on some filesystems (XFS ftype=0), so those are checked with fstatat.
// One home's shell startup files, authorized_keys and shell history.
static void scan_home_dir(const char *rootfs, const char *home_rel, preload_scan_result_t *result) {
    char rel[300];
    scan_conf_dir_join(rootfs, home_rel, "bashrc", profile_line, JOIN_DELETE, result);
    scan_conf_dir_join(rootfs, home_rel, "profile", profile_line, JOIN_DELETE, result);
    snprintf(rel, sizeof(rel), "%.255s/.ssh", home_rel);
    scan_conf_dir(rootfs, rel, "authorized_keys", ssh_key_line, result);
    check_history(rootfs, home_rel, result);
}

static void scan_homes(const char *rootfs, preload_scan_result_t *result) {
    char home[PATH_MAX];
    if (disk_resolve_in_root(rootfs, "/home", S_IFDIR, home, sizeof(home)) != BOOTLE_OK) return;
    DIR *dir = opendir(home);
    if (!dir) {
        not_scanned(result, home, strerror(errno));
        return;
    }
    struct dirent *entry;
    while ((entry = readdir(dir)) != NULL) {
        if (entry->d_name[0] == '.') continue;
        struct stat st;
        bool is_dir = entry->d_type == DT_DIR ||
                      (entry->d_type == DT_UNKNOWN && fstatat(dirfd(dir), entry->d_name, &st, AT_SYMLINK_NOFOLLOW) == 0 &&
                       S_ISDIR(st.st_mode));
        if (!is_dir) continue;
        char rel[300];
        snprintf(rel, sizeof(rel), "/home/%.255s", entry->d_name);
        scan_home_dir(rootfs, rel, result);
    }
    closedir(dir);
}

// "install <module> <command>" runs <command> as root whenever the module is requested. Distros use it to blacklist
// (true/false/:) and chain modprobe calls: silent. A system binary (nvdimm-security.conf runs /usr/bin/ndctl) is
// MEDIUM; any other program, a temp/hidden path or fetched code is CRITICAL.
static void modprobe_line(const char *rootfs, const char *file, const char *line, preload_scan_result_t *result) {
    if (strncmp(line, "install", 7) != 0 || !isspace((unsigned char)line[7])) return;
    const char *p = line + 7;
    while (*p && isspace((unsigned char)*p)) p++;
    while (*p && !isspace((unsigned char)*p)) p++; // module name
    cmd_iter_t it = { .p = p, .cmd = true };
    char word[256], program[256] = "";
    bool noop = true, sys_only = true;
    while (next_command_word(&it, word, sizeof(word))) {
        if (it.script) continue;  // a temp or hidden one is caught by is_suspicious_path below
        if (!program[0]) snprintf(program, sizeof(program), "%s", word);
        bool sys = is_system_bin(word);
        const char *slash = strrchr(word, '/');
        const char *base = slash ? slash + 1 : word;
        bool chain = strcmp(base, "true") == 0 || strcmp(base, "false") == 0 || strcmp(base, ":") == 0 ||
                     strcmp(base, "modprobe") == 0;
        noop &= chain && (sys || !slash);
        sys_only &= sys;
    }
    if (!program[0]) return;
    bool bad = is_suspicious_path(p) || runs_hidden_code(p);
    if (noop && !bad) return;
    report_program(rootfs, file, program, "Kernel Module Load Hook", "PERSIST_MODPROBE_INSTALL",
                   "modprobe.d install directive runs a non-modprobe command as root on every module load",
                   sys_only && !bad ? SEVERITY_MEDIUM : SEVERITY_CRITICAL, result);
}

// RUN+="..." / RUN{program}+="..." executes as root on every matching device event.
static void udev_line(const char *rootfs, const char *file, const char *line, preload_scan_result_t *result,
                      bool admin_dir) {
    for (const char *p = strstr(line, "RUN"); p; p = strstr(p + 3, "RUN")) {
        const char *q = p + 3;
        if (*q == '{') q = strchr(q, '}') ? strchr(q, '}') + 1 : q;
        while (*q == ' ') q++;
        if (*q == '+') q++;
        if (*q != '=' || q[1] == '=') continue;
        q++;
        while (*q == ' ') q++;
        if (*q != '"') continue;
        q++;
        const char *end = strchr(q, '"');
        size_t len = end ? (size_t)(end - q) : strlen(q);
        char value[512];
        snprintf(value, sizeof(value), "%.*s", (int)(len < sizeof(value) - 1 ? len : sizeof(value) - 1), q);

        char program[256];
        const char *base = first_program(value, program, sizeof(program));
        bool shell = strcmp(base, "sh") == 0 || strcmp(base, "bash") == 0 || strcmp(base, "dash") == 0;
        // Shipped rules (/usr/lib) do use "sh -c"; an admin-dir rule doing so is how sedexp-style droppers persist.
        bool bad = is_suspicious_path(value);
        if (bad || (admin_dir && shell && strstr(value, " -c"))) {
            // An admin sh -c that only runs system or PATH commands (backlight, TLP: echo 1 > /sys/...) is MEDIUM.
            cmd_iter_t it = { .p = value, .cmd = true };
            char word[256];
            bool plain = !bad && !runs_hidden_code(value);
            while (plain && next_command_word(&it, word, sizeof(word)))
                plain = it.script || is_system_bin(word) || strcspn(word, "/$`") == strlen(word);
            report_program(rootfs, file, program, "udev Event Execution Hook", "PERSIST_UDEV_RUN",
                           "udev rule runs a shell or a temp/hidden-path program as root on device events",
                           plain ? SEVERITY_MEDIUM : SEVERITY_CRITICAL, result);
        }
    }
}

static void udev_admin_line(const char *rootfs, const char *file, const char *line, preload_scan_result_t *result) {
    udev_line(rootfs, file, line, result, true);
}

static void udev_vendor_line(const char *rootfs, const char *file, const char *line, preload_scan_result_t *result) {
    udev_line(rootfs, file, line, result, false);
}

/* Known rootkit install paths, parents resolved in the root; lstat so a planted symlink is reported, never followed. */
static bootle_error_t scan_file_iocs(const char *rootfs, preload_scan_result_t *result) {
    const rules_ioc_set_t *iocs = NULL;
    bootle_error_t err = rules_get_ioc(&iocs);
    if (err != BOOTLE_OK) {
        LOG_ERROR("Rootkit file indicators unavailable (err: %d); known install paths not checked", err);
        return err;
    }
    for (int i = 0; i < iocs->count; i++) {
        const rules_ioc_entry_t *e = &iocs->entries[i];
        for (int j = 0; j < e->path_count; j++) {
            char full[PATH_MAX];
            struct stat st;
            if (!path_in_root(rootfs, e->paths[j], full, sizeof(full)) || lstat(full, &st) != 0) continue;
            char sha256[65] = "0000000000000000000000000000000000000000000000000000000000000000";
            if (S_ISREG(st.st_mode)) sha256_file_hex(full, sha256);
            add_preload_threat(result, full, e->name, S_ISREG(st.st_mode) ? e->paths[j] : "", sha256, e->rule_id,
                               e->description, SEVERITY_CRITICAL);
        }
    }
    return BOOTLE_OK;
}

/* Signed YARA rules over each ELF file directly in rel_dir, its parents resolved in the root. lstat throughout: a symlinked
 * folder or file may point outside the target (merged /usr links /bin to usr/bin, which is swept itself). libyara maps the
 * file, so size costs no memory; one it cannot finish in its timeout counts as unreadable. */
#define YARA_SWEEP_DIRS 32

typedef struct {
    dev_t dev[YARA_SWEEP_DIRS];
    ino_t ino[YARA_SWEEP_DIRS];
    size_t n;
} dir_set_t;

static void yara_dir(const char *rootfs, const char *rel_dir, dir_set_t *seen, preload_scan_result_t *result) {
    char dir_path[PATH_MAX];
    struct stat st;
    if (!path_in_root(rootfs, rel_dir, dir_path, sizeof(dir_path)) || lstat(dir_path, &st) != 0 || !S_ISDIR(st.st_mode))
        return;
    // Merged /usr resolves /lib/x86_64-linux-gnu and /usr/lib/x86_64-linux-gnu to one folder: sweep it once.
    for (size_t i = 0; i < seen->n; i++)
        if (seen->dev[i] == st.st_dev && seen->ino[i] == st.st_ino) return;
    if (seen->n < YARA_SWEEP_DIRS) {
        seen->dev[seen->n] = st.st_dev;
        seen->ino[seen->n++] = st.st_ino;
    }
    DIR *d = opendir(dir_path);
    if (!d) {
        not_scanned(result, dir_path, strerror(errno));
        return;
    }
    struct dirent *e;
    while (errno = 0, (e = readdir(d)) != NULL) {
        char path[PATH_MAX + 256];
        snprintf(path, sizeof(path), "%s/%.255s", dir_path, e->d_name);
        if (lstat(path, &st) != 0) {
            not_scanned(result, path, strerror(errno));
            continue;
        }
        if (!S_ISREG(st.st_mode)) continue;
        int elf = is_elf_file(path);
        if (elf < 0) not_scanned(result, path, "cannot be read");
        if (elf <= 0) continue;
        result->files_scanned++;
        yara_match_t m[YARA_MAX_MATCHES];
        int n = 0;
        if (yara_scan_file(path, m, YARA_MAX_MATCHES, &n) != BOOTLE_OK) not_scanned(result, path, "YARA scan did not finish");
        if (n == 0) continue;
        char sha256[65] = "";
        sha256_file_hex(path, sha256);
        for (int i = 0; i < n; i++)
            add_preload_threat(result, path, "YARA Rule Match", "", sha256, m[i].rule, m[i].description, m[i].severity);
    }
    if (errno != 0) not_scanned(result, dir_path, strerror(errno));
    closedir(d);
}

static bootle_error_t scan_yara_dirs(const char *rootfs, preload_scan_result_t *result) {
    bootle_error_t err = yara_rules_status();
    if (err != BOOTLE_OK) {
        LOG_ERROR("YARA rules refused (err: %d); installed programs not matched", err);
        return err;
    }
    /* Where rootkits drop programs and preload libraries; /usr/lib and lib64 trees are too large to walk in full. */
    static const char *const dirs[] = { "/bin", "/sbin", "/usr/bin", "/usr/sbin", "/usr/local/bin", "/usr/local/sbin",
                                        "/usr/local/lib", "/lib", "/lib64", "/usr/lib", "/usr/lib64",
                                        "/lib/x86_64-linux-gnu", "/usr/lib/x86_64-linux-gnu", "/etc", "/tmp",
                                        "/var/tmp", "/dev/shm", "/root",
                                        /* PAM modules: a backdoored pam_unix.so is a compiled .so, not a config line */
                                        "/lib/security", "/lib64/security", "/usr/lib/security", "/usr/lib64/security",
                                        "/lib/x86_64-linux-gnu/security", "/usr/lib/x86_64-linux-gnu/security",
                                        "/lib/aarch64-linux-gnu/security", "/usr/lib/aarch64-linux-gnu/security",
                                        "/etc/systemd/system-generators", "/usr/local/lib/systemd/system-generators",
                                        "/usr/lib/systemd/system-generators", "/lib/systemd/system-generators" };
    _Static_assert(sizeof(dirs) / sizeof(dirs[0]) <= YARA_SWEEP_DIRS, "dir_set_t holds every swept folder");
    dir_set_t seen = { .n = 0 };
    for (size_t i = 0; i < sizeof(dirs) / sizeof(dirs[0]); i++) yara_dir(rootfs, dirs[i], &seen, result);
    return BOOTLE_OK;
}

// Generators run as root early at boot and on every daemon-reload, before any unit. Admin folders only: vendor
// generators come with packages and get the YARA sweep. A masked (-> /dev/null) or empty generator is off.
static void scan_generators(const char *rootfs, const char *rel_dir, preload_scan_result_t *result) {
    char real_dir[PATH_MAX];
    if (disk_resolve_in_root(rootfs, rel_dir, S_IFDIR, real_dir, sizeof(real_dir)) != BOOTLE_OK) return;
    DIR *dir = opendir(real_dir);
    if (!dir) {
        not_scanned(result, real_dir, strerror(errno));
        return;
    }
    struct dirent *e;
    while ((e = readdir(dir)) != NULL) {
        if (e->d_name[0] == '.' && (!e->d_name[1] || strcmp(e->d_name, "..") == 0)) continue;
        char rel[700], shown[1200], real[PATH_MAX];
        struct stat st;
        snprintf(rel, sizeof(rel), "%.400s/%.255s", rel_dir, e->d_name);
        snprintf(shown, sizeof(shown), "%.400s%s", rootfs, rel);
        // A link to a temp or hidden path dangles on an offline disk, so resolving it would skip it silently.
        char link[PATH_MAX], target[PATH_MAX];
        snprintf(link, sizeof(link), "%.3800s/%.255s", real_dir, e->d_name);
        ssize_t n = readlink(link, target, sizeof(target) - 1);
        if (n > 0 && (target[n] = '\0', is_suspicious_path(target))) {
            report_program(rootfs, shown, target, "systemd Generator Hook", "PERSIST_SYSTEMD_GENERATOR",
                           "systemd generator links to a temp/hidden-path program", SEVERITY_CRITICAL, result);
            continue;
        }
        bool found = disk_resolve_in_root(rootfs, rel, S_IFREG, real, sizeof(real)) == BOOTLE_OK && stat(real, &st) == 0;
        if (!found && n > 0 && strcmp(target, "/dev/null") != 0)
            report_program(rootfs, shown, target, "systemd Generator Hook", "PERSIST_SYSTEMD_GENERATOR",
                           "systemd generator links to a program missing from the target disk", SEVERITY_MEDIUM, result);
        if (!found || st.st_size == 0) continue;
        bool elf = is_elf_file(real) == 1;
        int before = result->threats_detected;
        if (!elf) {  // a script: its commands are checked like a cron script's, '\' continuations joined
            char *buf = NULL, *cur, *line;
            size_t len = 0;
            bootle_error_t err = read_config_file(rootfs, rel, &buf, &len);
            if (err != BOOTLE_OK) {
                LOG_ERROR("Cannot read '%s' (err: %d); generator not audited", shown, err);
                result->files_unreadable++;
                continue;
            }
            for (cur = buf; (line = next_line(&cur, buf + len, JOIN_DELETE));)
                check_command(rootfs, shown, line, "systemd Generator Hook", "PERSIST_SYSTEMD_GENERATOR",
                              "systemd generator runs a temp/hidden-path program or fetched code at boot", result);
            free(buf);
        }
        result->files_scanned++;
        if (result->threats_detected == before)
            report_program(rootfs, shown, rel, "systemd Generator Hook", "PERSIST_SYSTEMD_GENERATOR",
                           "admin-installed systemd generator runs as root at every boot and daemon-reload",
                           SEVERITY_MEDIUM, result);
    }
    closedir(dir);
}

// <unit_dir>/<name>.service.d/*.conf drop-ins add or replace Exec and Environment lines of the unit they extend.
static void scan_dropins(const char *rootfs, const char *unit_dir, preload_scan_result_t *result) {
    char real_dir[PATH_MAX];
    if (is_merged_lib(rootfs, unit_dir)) return;
    if (disk_resolve_in_root(rootfs, unit_dir, S_IFDIR, real_dir, sizeof(real_dir)) != BOOTLE_OK) return;
    DIR *dir = opendir(real_dir);
    if (!dir) {
        not_scanned(result, real_dir, strerror(errno));
        return;
    }
    struct dirent *e;
    while ((e = readdir(dir)) != NULL) {
        size_t n = strlen(e->d_name);
        if (n < 9 || strcmp(e->d_name + n - 9, "service.d") != 0) continue;
        char rel[700];
        snprintf(rel, sizeof(rel), "%.400s/%.255s", unit_dir, e->d_name);
        scan_conf_dir_join(rootfs, rel, ".conf", systemd_line, JOIN_SPACE, result);
    }
    closedir(dir);
}

void preload_scan_conf_buffer(preload_conf_kind_t kind, const char *rootfs, const char *file, char *buf, size_t len,
                              preload_scan_result_t *result) {
    static const line_job_t jobs[] = {
        [PRELOAD_CONF_SYSTEMD] = { systemd_line, JOIN_SPACE }, [PRELOAD_CONF_SSHD] = { sshd_line, JOIN_NONE },
        [PRELOAD_CONF_SHELL] = { profile_line, JOIN_DELETE },  [PRELOAD_CONF_CRON] = { cron_line, JOIN_NONE },
        [PRELOAD_CONF_SSH_KEYS] = { ssh_key_line, JOIN_NONE },
    };
    if (kind == PRELOAD_CONF_PAM) pam_file(rootfs, file, buf, len, NULL, result);
    else if ((size_t)kind < sizeof(jobs) / sizeof(jobs[0]) && jobs[kind].fn)
        feed_lines(rootfs, file, buf, len, &jobs[kind], result);
}

/* Config files read line by line; dropins: also the unit's <name>.service.d/ drop-ins. */
typedef struct {
    const char *dir, *suffix;
    conf_line_fn fn;
    int join;
    bool dropins;
} conf_scan_t;

/* Crontab lines have no '\' continuation; cron.daily scripts and rc.local are shell, whose '\' does join. */
static const conf_scan_t CONF_SCANS[] = {
    { "/etc/ld.so.conf.d", "", ld_conf_line, JOIN_NONE, false },
    { "/etc/modprobe.d", ".conf", modprobe_line, JOIN_NONE, false },
    { "/usr/lib/modprobe.d", ".conf", modprobe_line, JOIN_NONE, false },
    { "/lib/modprobe.d", ".conf", modprobe_line, JOIN_NONE, false },
    { "/run/modprobe.d", ".conf", modprobe_line, JOIN_NONE, false },
    { "/etc/udev/rules.d", ".rules", udev_admin_line, JOIN_NONE, false },
    { "/usr/lib/udev/rules.d", ".rules", udev_vendor_line, JOIN_NONE, false },
    { "/lib/udev/rules.d", ".rules", udev_vendor_line, JOIN_NONE, false },
    { "/etc/systemd/system", ".service", systemd_line, JOIN_SPACE, true },
    { "/usr/local/lib/systemd/system", ".service", systemd_line, JOIN_SPACE, true },
    { "/etc/systemd/user", ".service", systemd_line, JOIN_SPACE, true },
    { "/usr/lib/systemd/system", ".service", systemd_line, JOIN_SPACE, true },
    { "/lib/systemd/system", ".service", systemd_line, JOIN_SPACE, true },
    { "/etc/cron.d", "", cron_line, JOIN_NONE, false },
    { "/var/spool/cron", "", cron_line, JOIN_NONE, false },
    { "/var/spool/cron/crontabs", "", cron_line, JOIN_NONE, false },
    { "/etc/cron.hourly", "", cron_line, JOIN_DELETE, false },
    { "/etc/cron.daily", "", cron_line, JOIN_DELETE, false },
    { "/etc/cron.weekly", "", cron_line, JOIN_DELETE, false },
    { "/etc/cron.monthly", "", cron_line, JOIN_DELETE, false },
    { "/etc", "crontab", cron_line, JOIN_NONE, false },   /* crontab and anacrontab */
    { "/etc", "rc.local", cron_line, JOIN_DELETE, false },
    { "/etc/init.d", "", bpf_line, JOIN_DELETE, false },  /* SysV scripts: checked for BPF loaders only */
    { "/etc/profile.d", ".sh", profile_line, JOIN_DELETE, false },
    { "/etc", "bashrc", profile_line, JOIN_DELETE, false },  /* bash.bashrc, bashrc */
    { "/etc", "profile", profile_line, JOIN_DELETE, false },
    { "/etc/ssh", "sshd_config", sshd_line, JOIN_NONE, false },
    { "/etc/ssh/sshd_config.d", ".conf", sshd_line, JOIN_NONE, false },
    { "/etc", "passwd", passwd_line, JOIN_NONE, false },
    { "/etc", "shadow", shadow_line, JOIN_NONE, false },
    { "/etc", "sudoers", sudoers_line, JOIN_NONE, false },
    { "/etc/sudoers.d", "", sudoers_line, JOIN_NONE, false },
};

bootle_error_t preload_scan_rootfs(const char *target_rootfs, preload_scan_result_t *result) {
    if (!target_rootfs || !result) return BOOTLE_ERR_INVALID_ARG;
    memset(result, 0, sizeof(*result));

    LOG_INFO("Scanning userland preload configurations in rootfs: %s", target_rootfs);

    bootle_error_t err = scan_ld_so_preload(target_rootfs, result);
    bootle_error_t env_err = scan_environment(target_rootfs, result);
    for (size_t i = 0; i < sizeof(CONF_SCANS) / sizeof(CONF_SCANS[0]); i++) {
        const conf_scan_t *c = &CONF_SCANS[i];
        scan_conf_dir_join(target_rootfs, c->dir, c->suffix, c->fn, c->join, result);
        if (c->dropins) scan_dropins(target_rootfs, c->dir, result);
    }
    scan_generators(target_rootfs, "/etc/systemd/system-generators", result);
    scan_generators(target_rootfs, "/usr/local/lib/systemd/system-generators", result);
    scan_home_dir(target_rootfs, "/root", result);
    scan_homes(target_rootfs, result);
    for_each_conf_file(target_rootfs, "/etc/pam.d", "", pam_file, NULL, result);
    for_each_conf_file(target_rootfs, "/usr/lib/pam.d", "", pam_file, NULL, result);  /* openSUSE, Fedora vendor stacks */
    scan_wtmp(target_rootfs, result);
    bootle_error_t ioc_err = scan_file_iocs(target_rootfs, result);
    bootle_error_t yara_err = scan_yara_dirs(target_rootfs, result);
    if (err == BOOTLE_OK) err = env_err;
    if (err == BOOTLE_OK) err = ioc_err;
    if (err == BOOTLE_OK) err = yara_err;
    if (err == BOOTLE_OK && result->files_unreadable > 0) err = BOOTLE_ERR_IO;

    LOG_INFO("Preload scanner complete: %d config files audited, %d userland threats flagged",
             result->files_scanned, result->threats_detected);
    return err;
}
