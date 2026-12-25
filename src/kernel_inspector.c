/**
 * @file kernel_inspector.c
 * @brief Offline forensic inspection of Linux Kernel Modules (.ko) and vmlinuz.
 */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE
#endif

#include "kernel_inspector.h"
#include "bin_io.h"
#include "crypto_utils.h"
#include "disk_mount.h"
#include "finding_slot.h"
#include "logger.h"
#include "rules_loader.h"
#include "scan_io.h"
#include "yara_scan.h"

#include <dirent.h>
#include <errno.h>
#include <limits.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static void add_threat_finding(kernel_scan_result_t *result,
                               const char *threat_name,
                               const char *file_path,
                               const char *sha256,
                               const char *rule_id,
                               const char *matched_sym,
                               uint64_t offset,
                               bootle_severity_t severity,
                               const char *description) {
    int slot = result ? FINDING_SLOT(result, severity) : -1;
    if (slot < 0) return;

    kernel_threat_finding_t *f = &result->findings[slot];
    snprintf(f->threat_name, sizeof(f->threat_name), "%s", threat_name ? threat_name : "Kernel Anomaly");
    snprintf(f->file_path, sizeof(f->file_path), "%s", file_path ? file_path : "");
    snprintf(f->sha256, sizeof(f->sha256), "%s", sha256 ? sha256 : "");
    snprintf(f->detection_rule, sizeof(f->detection_rule), "%s", rule_id ? rule_id : "RULE_UNKNOWN");
    snprintf(f->matched_symbol, sizeof(f->matched_symbol), "%s", matched_sym ? matched_sym : "");
    f->symbol_offset = offset;
    f->severity = severity;
    snprintf(f->description, sizeof(f->description), "%s", description ? description : "");

    LOG_CRITICAL("[ALERT] %s in %s (Rule: %s, Symbol: %s, Severity: %s)",
                 f->threat_name, f->file_path, f->detection_rule, f->matched_symbol,
                 bootle_severity_str(f->severity));
}

#define LKM_DECOMP_CAP ((size_t)256 * 1024 * 1024)
#define LKM_PACKED_CAP ((size_t)64 * 1024 * 1024)
#define LKM_RAW_CAP    ((size_t)100 * 1024 * 1024) /* matches elf_parse_file() 100 MiB cap */

typedef struct {
    const char *suffix;
    const char *tool;
} lkm_codec_t;

static const lkm_codec_t G_LKM_CODECS[] = {
    { ".ko.xz",  "xz" },
    { ".ko.zst", "zstd" },
    { ".ko.gz",  "gzip" }
};

#define LKM_CODEC_COUNT (sizeof(G_LKM_CODECS) / sizeof(G_LKM_CODECS[0]))

/* scripts/sign-file appends the PKCS#7 blob, a module_signature struct, then this marker. */
#define LKM_SIG_MAGIC "~Module signature appended~\n"
#define LKM_SIG_MAGIC_LEN (sizeof(LKM_SIG_MAGIC) - 1)
#define LKM_UNSIGNED_CAP MAX_KERNEL_THREATS /* a group past it fills the result table, so the rest is only counted */

/* The marker alone proves nothing: anyone can append it. Before it must sit a module_signature struct
 * (algo, hash, id_type, signer_len, key_id_len, pad[3], be32 sig_len) and a DER blob of exactly sig_len bytes.
 * shortcut: the signature is not verified against the kernel's keys (they live inside vmlinuz); add when
 * Bootle extracts the builtin keyring. */
#define LKM_SIG_INFO_LEN 12
static bool lkm_tail_signed(const uint8_t *buf, size_t len) {
    static const uint8_t pkcs7_info[8] = { 0, 0, 2 /* PKEY_ID_PKCS7 */, 0, 0, 0, 0, 0 };
    if (len < LKM_SIG_MAGIC_LEN + LKM_SIG_INFO_LEN ||
        memcmp(buf + len - LKM_SIG_MAGIC_LEN, LKM_SIG_MAGIC, LKM_SIG_MAGIC_LEN) != 0) {
        return false;
    }
    const uint8_t *info = buf + len - LKM_SIG_MAGIC_LEN - LKM_SIG_INFO_LEN;
    size_t sig_len = rd32_be(info + 8);
    if (memcmp(info, pkcs7_info, sizeof(pkcs7_info)) != 0 || sig_len < 6 || sig_len > (size_t)(info - buf)) return false;
    const uint8_t *sig = info - sig_len;
    // DER SEQUENCE whose stated length fills the blob (long form, as every real signature is over 127 bytes).
    size_t n = sig[1] & 0x7f, body = 0;
    if (sig[0] != 0x30 || !(sig[1] & 0x80) || n < 1 || n > 4) return false;
    for (size_t i = 0; i < n; i++) body = (body << 8) | sig[2 + i];
    return 2 + n + body == sig_len;
}

/* Read a regular file (no FIFO, no device) bounded by cap; over_cap_err when larger. */
static bootle_error_t read_regular_capped(const char *path, size_t cap, bootle_error_t over_cap_err,
                                         uint8_t **out_buf, size_t *out_len) {
    int err = scan_read_regular_file(path, cap, false, false, out_buf, out_len);
    return !err ? BOOTLE_OK : err == EFBIG ? over_cap_err : err == ENOMEM ? BOOTLE_ERR_OUT_OF_MEMORY : BOOTLE_ERR_IO;
}

/* Directory walk state: unsigned modules are held back until we know whether their kernel signs modules at all.
 * Each /lib/modules/<kver>/ is one kernel and is judged alone; files directly under /lib/modules form one more group. */
typedef struct {
    int signed_count;
    int unsigned_count;
    char unsigned_paths[LKM_UNSIGNED_CAP][256];
    char unsigned_sha[LKM_UNSIGNED_CAP][65];
    bool unsigned_oot[LKM_UNSIGNED_CAP];
} lkm_group_t;

#define LKM_LINKED_DIRS_CAP 64
#define LKM_MAX_THREADS 8

typedef struct {
    char path[512];
    lkm_group_t *group;
    bool out_of_tree; /* sits in an out-of-tree dir of its kver */
} lkm_queued_t;

typedef struct {
    kernel_scan_result_t *result;
    unsigned missing_tools; /* see kernel_inspect_lkm_jobs() */
    int job_count;
    lkm_queued_t queued[KERNEL_LKM_BATCH];
    kernel_lkm_job_t jobs[KERNEL_LKM_BATCH];
    char root[PATH_MAX];    /* target root: module symlinks resolve inside it, as the target's own kernel would */
    char base[PATH_MAX];    /* the modules dir itself: links back into it are walked by their real path */
    lkm_group_t *group;     /* the kernel being walked */
    int linked_count;       /* symlinked dirs already walked: a link cycle ends at the second visit */
    struct { dev_t dev; ino_t ino; } linked[LKM_LINKED_DIRS_CAP];
} lkm_walk_t;

static void note_signature(const lkm_queued_t *q, const kernel_lkm_job_t *job) {
    lkm_group_t *g = q->group;
    if (job->is_signed) {
        g->signed_count++;
        return;
    }
    int slot = g->unsigned_count++;
    if (slot >= LKM_UNSIGNED_CAP) {
        // Full: an in-tree module (HIGH) takes the place of an out-of-tree one (MEDIUM).
        if (q->out_of_tree) return;
        for (slot = 0; slot < LKM_UNSIGNED_CAP && !g->unsigned_oot[slot]; slot++) {}
        if (slot == LKM_UNSIGNED_CAP) return;
    }
    snprintf(g->unsigned_paths[slot], sizeof(g->unsigned_paths[0]), "%.255s", q->path);
    snprintf(g->unsigned_sha[slot], sizeof(g->unsigned_sha[0]), "%s", job->sha256);
    g->unsigned_oot[slot] = q->out_of_tree;
}

/* Out-of-tree builds (DKMS, akmods, RHEL weak-updates, Arch extramodules, VirtualBox/ZFS/NVIDIA) land in these
 * dirs directly under <kver>/; the in-tree kernel/drivers/misc/ does not count. */
static bool lkm_out_of_tree_dir(const char *rel) {
    static const char *const dirs[] = { "extra/", "extramodules/", "weak-updates/", "misc/", "updates/dkms/" };
    for (size_t i = 0; i < sizeof(dirs) / sizeof(dirs[0]); i++)
        if (strncmp(rel, dirs[i], strlen(dirs[i])) == 0) return true;
    return false;
}

/* A kernel that signs its modules (every distro kernel) never ships an unsigned one; a self-built kernel signs none. */
static void flush_unsigned(const lkm_group_t *g, kernel_scan_result_t *result) {
    if (g->signed_count > 0) {
        int shown = g->unsigned_count < LKM_UNSIGNED_CAP ? g->unsigned_count : LKM_UNSIGNED_CAP;
        for (int i = 0; i < shown; i++) {
            add_threat_finding(result, "Unsigned Kernel Module", g->unsigned_paths[i], g->unsigned_sha[i], "LKM_UNSIGNED",
                               "", 0, g->unsigned_oot[i] ? SEVERITY_MEDIUM : SEVERITY_HIGH,
                               "Module has no signature while the kernel's own modules are signed: added after install "
                               "(rootkit, or a DKMS driver built without the MOK key)");
        }
        if (g->unsigned_count > shown) {
            result->threats_detected += g->unsigned_count - shown;
            LOG_WARN("%d more unsigned kernel modules not listed", g->unsigned_count - shown);
        }
    }
}

/* Signed YARA rules over the module's bytes already in memory. An error keeps the matches found before it. */
static bootle_error_t yara_lkm(const char *ko_path, const char *sha256, const uint8_t *buf, size_t len, kernel_scan_result_t *result) {
    yara_match_t m[YARA_MAX_MATCHES];
    int n = 0;
    bootle_error_t err = yara_scan_buffer(buf, len, m, YARA_MAX_MATCHES, &n);
    for (int i = 0; i < n; i++)
        add_threat_finding(result, "YARA Rule Match", ko_path, sha256, m[i].rule, "", 0, m[i].severity, m[i].description);
    return err;
}

/* Rule + modinfo checks on a parsed module; frees elf's symbol table. */
static void analyze_lkm(const char *ko_path, const rules_lkm_set_t *rules, elf_binary_info_t *elf, kernel_scan_result_t *result) {
    // 1. Symbol Table Signature Matching
    for (int i = 0; i < elf->symbol_count; i++) {
        const elf_symbol_info_t *sym = &elf->symbols[i];

        for (int r = 0; r < rules->count; r++) {
            const rules_lkm_entry_t *rule = &rules->entries[r];
            for (int s = 0; s < rule->symbol_count; s++) {
                if (strstr(sym->name, rule->symbols[s]) == NULL) continue;
                add_threat_finding(result,
                                   rule->name,
                                   ko_path,
                                   elf->sha256,
                                   rule->rule_id,
                                   sym->name,
                                   sym->value,
                                   (bootle_severity_t)rules_severity_level(rule->severity),
                                   rule->description);
                break; // one finding per (symbol, rule)
            }
        }
    }

    // 2. Modinfo Checks (Unusual or suspicious attributes)
    if (elf->modinfo.has_modinfo) {
        if (strlen(elf->modinfo.license) == 0) {
            add_threat_finding(result,
                               "Unlicensed Kernel Module",
                               ko_path,
                               elf->sha256,
                               "LKM_MISSING_LICENSE",
                               ".modinfo",
                               0,
                               SEVERITY_LOW,
                               "Kernel module lacks a declared license attribute");
        }
    }

    elf_free_info(elf);
}

/* The codec a module's name calls for (NULL: plain .ko) in *codec; false when the name is no module's. */
static bool lkm_name(const char *name, const lkm_codec_t **codec) {
    size_t n = strlen(name);
    *codec = NULL;
    if (n > 3 && strcmp(name + n - 3, ".ko") == 0) return true;
    for (size_t c = 0; c < LKM_CODEC_COUNT; c++) {
        size_t m = strlen(G_LKM_CODECS[c].suffix);
        if (n > m && strcmp(name + n - m, G_LKM_CODECS[c].suffix) == 0) *codec = &G_LKM_CODECS[c];
    }
    return *codec != NULL;
}

bool kernel_is_module_name(const char *name) {
    const lkm_codec_t *codec;
    return name && lkm_name(name, &codec);
}

bootle_error_t kernel_inspect_lkm_buffer(const char *ko_path, const uint8_t *data, size_t len, kernel_scan_result_t *result,
                                         bool *is_signed, char sha256[65]) {
    if (!ko_path || !data || !result || !is_signed || !sha256) return BOOTLE_ERR_INVALID_ARG;
    const lkm_codec_t *codec;
    lkm_name(ko_path, &codec);
    const rules_lkm_set_t *rules;
    bootle_error_t err = rules_get_lkm(&rules);
    if (err != BOOTLE_OK) return err;

    result->modules_scanned++;

    uint8_t *raw = NULL;
    if (codec) {
        const char *const argv[] = {codec->tool, "-dc", NULL};
        size_t raw_len = 0;
        err = disk_exec_capture(argv, data, len, &raw, &raw_len, LKM_DECOMP_CAP);
        if (err != BOOTLE_OK) {
            if (err == BOOTLE_ERR_NOT_FOUND) {
                LOG_ERROR("Decompressor '%s' not available; cannot inspect compressed module '%s'", codec->tool, ko_path);
            } else {
                LOG_WARN("Could not decompress kernel module '%s' (err: %d)", ko_path, err);
            }
            return err;
        }
        data = raw;
        len = raw_len;
    }

    elf_binary_info_t elf;
    err = data ? elf_parse_buffer(data, len, &elf) : BOOTLE_ERR_CORRUPT_DATA;
    *is_signed = data && lkm_tail_signed(data, len);
    bootle_error_t yara_err = err == BOOTLE_OK ? yara_lkm(ko_path, elf.sha256, data, len, result) : BOOTLE_OK;
    free(raw);
    if (err != BOOTLE_OK) {
        LOG_WARN("Could not parse %sELF binary '%s' (err: %d)", codec ? "decompressed " : "", ko_path, err);
        return err;
    }
    snprintf(elf.file_path, sizeof(elf.file_path), "%s", ko_path);
    snprintf(sha256, 65, "%s", elf.sha256);
    analyze_lkm(ko_path, rules, &elf, result);
    return yara_err;
}

/* One module file. Read here, not by the decompressor: that runs as nobody and could not open a 0600 module. */
static bootle_error_t inspect_lkm(const char *ko_path, kernel_scan_result_t *result, bool *is_signed, char sha256[65]) {
    const lkm_codec_t *codec;
    lkm_name(ko_path, &codec);
    uint8_t *data = NULL;
    size_t len = 0;
    bootle_error_t err = codec ? read_regular_capped(ko_path, LKM_PACKED_CAP, BOOTLE_ERR_IO, &data, &len)
                               : read_regular_capped(ko_path, LKM_RAW_CAP, BOOTLE_ERR_CORRUPT_DATA, &data, &len);
    if (err != BOOTLE_OK) {
        LOG_WARN("Could not read kernel module '%s' (missing, unreadable or too large, err: %d)", ko_path, err);
        result->modules_scanned++;
        return err;
    }
    err = data ? kernel_inspect_lkm_buffer(ko_path, data, len, result, is_signed, sha256) : BOOTLE_ERR_CORRUPT_DATA;
    free(data);
    return err;
}

bootle_error_t kernel_inspect_lkm_file(const char *ko_path, kernel_scan_result_t *result) {
    if (!ko_path || !result) return BOOTLE_ERR_INVALID_ARG;
    bool is_signed;
    char sha256[65];
    return inspect_lkm(ko_path, result, &is_signed, sha256);
}

typedef struct {
    kernel_lkm_job_t *jobs;
    int count;
    atomic_int next;
    atomic_uint missing_tools; /* bitmask over G_LKM_CODECS of decompressors found absent */
} lkm_pool_t;

static void *lkm_worker(void *arg) {
    lkm_pool_t *p = arg;
    for (int i; (i = atomic_fetch_add(&p->next, 1)) < p->count;) {
        kernel_lkm_job_t *job = &p->jobs[i];
        job->is_signed = false;
        job->sha256[0] = '\0';
        memset(&job->found, 0, sizeof(job->found));
        const lkm_codec_t *codec;
        lkm_name(job->path, &codec);
        unsigned bit = codec ? 1U << (codec - G_LKM_CODECS) : 0;
        if (atomic_load(&p->missing_tools) & bit) {
            job->err = BOOTLE_ERR_NOT_FOUND;
            continue;
        }
        job->err = job->data ? kernel_inspect_lkm_buffer(job->path, job->data, job->len, &job->found, &job->is_signed, job->sha256)
                             : inspect_lkm(job->path, &job->found, &job->is_signed, job->sha256);
        if (job->err == BOOTLE_ERR_NOT_FOUND) atomic_fetch_or(&p->missing_tools, bit);
    }
    return NULL;
}

/* Each thread can hold a 64 MiB packed and a 256 MiB unpacked module: one thread per GiB leaves room on a RAM-booted USB. */
static long lkm_threads(void) {
    long cpus = sysconf(_SC_NPROCESSORS_ONLN), page = sysconf(_SC_PAGESIZE), pages = sysconf(_SC_PHYS_PAGES);
    long gib = page > 0 && pages > 0 ? pages / (1024L * 1024 * 1024 / page) : 1;
    long n = cpus < gib ? cpus : gib;
    return n < 1 ? 1 : n > LKM_MAX_THREADS ? LKM_MAX_THREADS : n;
}

void kernel_inspect_lkm_jobs(kernel_lkm_job_t *jobs, int count, unsigned *missing_tools) {
    lkm_pool_t p = { .jobs = jobs, .count = count };
    atomic_init(&p.next, 0);
    atomic_init(&p.missing_tools, *missing_tools);
    pthread_t tid[LKM_MAX_THREADS];
    const rules_lkm_set_t *rules;
    // The first call loads the rules without a lock, so it must not happen on two threads. Unusable rules: one thread reports it.
    long threads = rules_get_lkm(&rules) == BOOTLE_OK ? lkm_threads() : 1;
    int started = 0;
    // This thread works too, so a failed pthread_create only costs speed.
    while (started < threads - 1 && started < count - 1 && pthread_create(&tid[started], NULL, lkm_worker, &p) == 0) started++;
    lkm_worker(&p);
    for (int i = 0; i < started; i++) pthread_join(tid[i], NULL);
    *missing_tools = atomic_load(&p.missing_tools);
}

/* Inspect the queued modules and merge their results in walk order. */
static void run_jobs(lkm_walk_t *w) {
    kernel_inspect_lkm_jobs(w->jobs, w->job_count, &w->missing_tools);
    kernel_scan_result_t *result = w->result;
    for (int i = 0; i < w->job_count; i++) {
        const kernel_lkm_job_t *job = &w->jobs[i];
        result->modules_scanned += job->found.modules_scanned;
        int stored = job->found.threats_detected < MAX_KERNEL_THREATS ? job->found.threats_detected : MAX_KERNEL_THREATS;
        for (int f = 0; f < stored; f++) {
            int slot = FINDING_SLOT(result, job->found.findings[f].severity);
            if (slot >= 0) result->findings[slot] = job->found.findings[f];
        }
        result->threats_detected += job->found.threats_detected - stored;
        if (job->sha256[0]) note_signature(&w->queued[i], job);
        // A missing decompressor fails the scan as a whole, not file by file.
        if (job->err != BOOTLE_OK && job->err != BOOTLE_ERR_NOT_FOUND) result->files_unreadable++;
    }
    w->job_count = 0;
}

typedef enum { LINK_FOLLOW, LINK_SKIP, LINK_UNREADABLE } lkm_link_t;

/* Swap a symlink at @p path for what it names inside the target root; stat() would follow it on the live system. */
static lkm_link_t resolve_link(lkm_walk_t *w, char *path, size_t cap, struct stat *st) {
    size_t rl = strcmp(w->root, "/") == 0 ? 0 : strlen(w->root), bl = strlen(w->base);
    char real[PATH_MAX];
    if (strncmp(path, w->root, rl) != 0 || path[rl] != '/' ||
        disk_resolve_in_root(w->root, path + rl, 0, real, sizeof(real)) != BOOTLE_OK || lstat(real, st) != 0 ||
        (size_t)snprintf(path, cap, "%s", real) >= cap)
        return LINK_UNREADABLE;
    if (!S_ISDIR(st->st_mode)) return LINK_FOLLOW;
    if (strncmp(real, w->base, bl) == 0 && (real[bl] == '/' || real[bl] == '\0')) return LINK_SKIP;
    for (int i = 0; i < w->linked_count; i++)
        if (w->linked[i].dev == st->st_dev && w->linked[i].ino == st->st_ino) return LINK_SKIP;
    if (w->linked_count >= LKM_LINKED_DIRS_CAP) return LINK_UNREADABLE;
    w->linked[w->linked_count].dev = st->st_dev;
    w->linked[w->linked_count++].ino = st->st_ino;
    return LINK_FOLLOW;
}

static void not_inspected(kernel_scan_result_t *result, const char *path, const char *why) {
    result->files_unreadable++;
    LOG_WARN("Kernel module path '%s' not inspected: %s", path, why);
}

/* rel: base_path below its kver dir ("" at the kver dir itself, NULL above it), to grade out-of-tree modules. */
static void scan_dir_recursive(const char *base_path, const char *rel, kernel_scan_result_t *result, int depth,
                               lkm_walk_t *w) {
    if (depth > 16) {  // distro modules sit 7-9 levels under /lib/modules/<kver>/
        not_inspected(result, base_path, "nested too deep");
        return;
    }

    DIR *dir = opendir(base_path);
    if (!dir) {
        if (depth > 0 || errno != ENOENT) not_inspected(result, base_path, strerror(errno));
        return;
    }

    struct dirent *entry;
    while (errno = 0, (entry = readdir(dir)) != NULL) {
        if (strcmp(entry->d_name, ".") == 0 || strcmp(entry->d_name, "..") == 0) {
            continue;
        }

        char full_path[512];
        if ((size_t)snprintf(full_path, sizeof(full_path), "%s/%s", base_path, entry->d_name) >= sizeof(full_path)) {
            not_inspected(result, full_path, "path too long");
            continue;
        }

        // Taken before resolve_link rewrites full_path to the link target.
        char sub[512] = "";
        if (rel) snprintf(sub, sizeof(sub), "%s%s/", rel, entry->d_name);

        struct stat st;
        // lstat first: a link is only followed inside the target root.
        if (lstat(full_path, &st) != 0) {
            not_inspected(result, full_path, strerror(errno));
            continue;
        }
        if (S_ISLNK(st.st_mode)) {
            // Links to the kernel headers, dangling when those are not installed; depmod ignores them too.
            if (rel && !*rel && (strcmp(entry->d_name, "build") == 0 || strcmp(entry->d_name, "source") == 0)) continue;
            lkm_link_t link = resolve_link(w, full_path, sizeof(full_path), &st);
            if (link == LINK_UNREADABLE) not_inspected(result, full_path, "link does not resolve inside the target");
            if (link != LINK_FOLLOW) continue;
        }
        if (S_ISDIR(st.st_mode)) {
            if (depth > 0) {
                scan_dir_recursive(full_path, rel ? sub : NULL, result, depth + 1, w);
                continue;
            }
            // A kver dir: judge it alone, keeping the loose top-level group's counts aside.
            lkm_group_t *loose = w->group;
            w->group = calloc(1, sizeof(*w->group));
            if (w->group) {
                scan_dir_recursive(full_path, "", result, depth + 1, w);
                run_jobs(w);
                flush_unsigned(w->group, result);
                free(w->group);
            } else {
                not_inspected(result, full_path, "out of memory");
            }
            w->group = loose;
        } else if (S_ISREG(st.st_mode)) {
            if (!kernel_is_module_name(entry->d_name)) continue;
            lkm_queued_t *q = &w->queued[w->job_count];
            snprintf(q->path, sizeof(q->path), "%s", full_path);
            q->group = w->group;
            q->out_of_tree = rel && lkm_out_of_tree_dir(sub);
            w->jobs[w->job_count++].path = q->path;  // data stays NULL: read from the path
            if (w->job_count == KERNEL_LKM_BATCH) run_jobs(w);
        }
    }
    if (errno != 0) not_inspected(result, base_path, strerror(errno));
    closedir(dir);
}

bootle_error_t kernel_inspect_directory(const char *root, const char *lib_modules_dir, kernel_scan_result_t *result) {
    if (!lib_modules_dir || !result) return BOOTLE_ERR_INVALID_ARG;

    // Per-file errors do not stop the walk, they fail it at the end; unusable rules fail it at once.
    const rules_lkm_set_t *rules;
    bootle_error_t err = rules_get_lkm(&rules);
    if (err == BOOTLE_OK) err = yara_rules_status();
    if (err != BOOTLE_OK) return err;

    LOG_INFO("Scanning kernel modules in directory: %s", lib_modules_dir);
    lkm_walk_t *w = calloc(1, sizeof(*w));
    lkm_group_t *loose = calloc(1, sizeof(*loose));
    if (!w || !loose) {
        free(w);
        free(loose);
        return BOOTLE_ERR_OUT_OF_MEMORY;
    }
    w->group = loose;
    w->result = result;
    // Canonical paths on both sides, so each walked path starts with the root it resolves in.
    char dir[PATH_MAX];
    if (!realpath(lib_modules_dir, dir) || !realpath(root ? root : dir, w->root)) {
        snprintf(dir, sizeof(dir), "%s", lib_modules_dir);
        w->root[0] = '\0';  // no link resolves against an empty root
    }
    snprintf(w->base, sizeof(w->base), "%s", dir);
    scan_dir_recursive(dir, NULL, result, 0, w);
    run_jobs(w);
    flush_unsigned(loose, result);
    unsigned missing_tools = w->missing_tools;
    free(loose);
    free(w);

    LOG_INFO("Kernel module scan complete: %d modules inspected, %d threats flagged",
             result->modules_scanned, result->threats_detected);
    if (missing_tools != 0) {
        LOG_ERROR("Compressed kernel modules were left uninspected because a decompressor is missing");
        return BOOTLE_ERR_NOT_FOUND;
    }
    if (result->files_unreadable > 0) {
        LOG_ERROR("%d kernel modules or directories could not be inspected", result->files_unreadable);
        return BOOTLE_ERR_IO;
    }
    return BOOTLE_OK;
}

bootle_error_t kernel_inspect_vmlinuz(const char *vmlinuz_path, kernel_scan_result_t *result) {
    if (!vmlinuz_path || !result) return BOOTLE_ERR_INVALID_ARG;

    (void)result;
    LOG_INFO("Inspecting kernel image: %s", vmlinuz_path);

    char sha256[65];
    if (sha256_file_hex(vmlinuz_path, sha256)) {
        LOG_INFO("Kernel image %s SHA-256: %s", vmlinuz_path, sha256);
    } else {
        LOG_WARN("Could not read kernel image '%s'", vmlinuz_path);
    }

    return BOOTLE_OK;
}
