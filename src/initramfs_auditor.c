/**
 * @file initramfs_auditor.c
 * @brief In-memory CPIO archive unpacker and initramfs script security auditor.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE /* memmem */
#endif
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE
#endif

#include "initramfs_auditor.h"
#include "bin_io.h"
#include "disk_mount.h"
#include "finding_slot.h"
#include "kernel_inspector.h"
#include "logger.h"
#include "scan_io.h"
#include "yara_scan.h"

#include <ctype.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

typedef struct {
    const char *pattern;
    const char *threat_name;
    const char *description;
    bool needs_shell_pipe; /* also needs "| sh" / "| bash" on the line: a download alone is normal (dracut livenet) */
    bootle_severity_t severity;
} script_audit_rule_t;

static const script_audit_rule_t G_SCRIPT_RULES[] = {
    { "/dev/tcp/",               "Reverse Shell Payload",           "Network socket redirection (/dev/tcp/) in boot script", false, SEVERITY_CRITICAL },
    { "/dev/udp/",               "Reverse Shell Payload",           "Network socket redirection (/dev/udp/) in boot script", false, SEVERITY_CRITICAL },
    { "bash -i",                 "Interactive Reverse Shell",       "Spawning interactive bash shell in initramfs", false, SEVERITY_CRITICAL },
    { "nc -e",                   "Netcat Backdoor",                 "Netcat executable execution flag in boot script", false, SEVERITY_CRITICAL },
    { "mkfifo /tmp/",            "FIFO Pipe Shell Backdoor",        "Named pipe allocation in temp space for reverse shell", false, SEVERITY_CRITICAL },
    { "curl ",                   "Remote Payload Fetcher",          "Boot script downloads a script and runs it in a shell", true, SEVERITY_CRITICAL },
    { "wget ",                   "Remote Payload Fetcher",          "Boot script downloads a script and runs it in a shell", true, SEVERITY_CRITICAL },
    { "insmod /dev/shm",         "Ramdisk LKM Injection",           "Direct kernel module loading from shared memory", false, SEVERITY_CRITICAL },
    { "insmod /tmp",             "Temp LKM Injection",              "Direct kernel module loading from temporary directory", false, SEVERITY_CRITICAL },
    // kdump and fast-reboot setups also load a kernel with kexec -l: worth a look, not proof of a bootkit.
    { "kexec -l",                "Untrusted Kernel Re-execution",   "kexec dynamic kernel swap during boot sequence", false, SEVERITY_MEDIUM }
};

static const size_t G_SCRIPT_RULES_COUNT = sizeof(G_SCRIPT_RULES) / sizeof(G_SCRIPT_RULES[0]);

#define CPIO_HDR_LEN        110U
#define CPIO_MAX_SEGMENTS   64
/* The kernel unpacks one compression layer per segment (init/initramfs.c); one layer also caps RAM at one INITRD_DECOMP_CAP. */
#define CPIO_MAX_DECOMP_DEPTH 1
#define INITRD_DECOMP_CAP   ((size_t)1024 * 1024 * 1024)
/* Dracut images with GPU firmware pass 150 MiB; 512 MiB read plus one INITRD_DECOMP_CAP, or 3/4 of the free memory when
 * that is less, bounds the RAM used. */
#define INITRD_FILE_CAP     ((size_t)512 * 1024 * 1024)

typedef struct {
    uint8_t magic[6];
    size_t magic_len;
    const char *name;
    const char *argv[5];
} initrd_codec_t;

static const initrd_codec_t G_CODECS[] = {
    { {0x1f, 0x8b},                         2, "gzip",  {"gzip", "-dc", "-", NULL, NULL} },
    { {0x28, 0xb5, 0x2f, 0xfd},             4, "zstd",  {"zstd", "-dc", "-", NULL, NULL} },
    { {0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00}, 6, "xz",    {"xz", "-dc", "-", NULL, NULL} },
    { {0x5d, 0x00, 0x00},                   3, "lzma",  {"xz", "--format=lzma", "-dc", "-", NULL} },
    { {0x02, 0x21, 0x4c, 0x18},             4, "lz4",   {"lz4", "-dc", "-", NULL, NULL} },
    { {0x42, 0x5a, 0x68},                   3, "bzip2", {"bzip2", "-dc", "-", NULL, NULL} }
};

/* Strict newc field: exactly 8 hex digits, nothing else. */
static bool parse_hex8(const char *hex, uint32_t *out) {
    uint32_t v = 0;
    for (int i = 0; i < 8; i++) {
        int d = hex_nibble(hex[i]);
        if (d < 0) return false;
        v = (v << 4) | (uint32_t)d;
    }
    *out = v;
    return true;
}

static void add_initramfs_threat(initramfs_scan_result_t *result,
                                bootle_severity_t severity,
                                const char *file_path,
                                const char *threat_name,
                                const char *pattern,
                                uint32_t line_num,
                                const char *description) {
    int slot = result ? FINDING_SLOT(result, severity) : -1;
    if (slot < 0) return;

    initramfs_finding_t *f = &result->findings[slot];
    f->severity = severity;
    snprintf(f->file_path, sizeof(f->file_path), "%s", file_path ? file_path : "");
    snprintf(f->threat_name, sizeof(f->threat_name), "%s", threat_name ? threat_name : "Initramfs Anomaly");
    snprintf(f->matched_pattern, sizeof(f->matched_pattern), "%s", pattern ? pattern : "");
    f->line_number = line_num;
    snprintf(f->description, sizeof(f->description), "%s", description ? description : "");

    LOG_CRITICAL("[INITRAMFS ALERT] %s in %s (Pattern: '%s', Line: %u)",
                 f->threat_name, f->file_path, f->matched_pattern, f->line_number);
}

// True when the line pipes into sh or bash ("| sh", "|/bin/bash -s"), not into sha256sum or shuf.
static bool pipes_to_shell(const char *line, size_t len) {
    for (size_t i = 0; i < len; i++) {
        if (line[i] != '|' || (i + 1 < len && line[i + 1] == '|') || (i > 0 && line[i - 1] == '|')) continue;
        size_t j = i + 1;
        while (j < len && (line[j] == ' ' || line[j] == '\t')) j++;
        if (len - j >= 5 && memcmp(&line[j], "/bin/", 5) == 0) j += 5;
        else if (len - j >= 9 && memcmp(&line[j], "/usr/bin/", 9) == 0) j += 9;
        size_t n = (len - j >= 4 && memcmp(&line[j], "bash", 4) == 0) ? 4 : (len - j >= 2 && memcmp(&line[j], "sh", 2) == 0) ? 2 : 0;
        if (n && (j + n == len || !isalnum((unsigned char)line[j + n]))) return true;
    }
    return false;
}

static void audit_script_content(const char *file_name, const char *content, size_t len, initramfs_scan_result_t *result) {
    // A compiled binary (ELF goes to YARA) is not a script. A NUL only marks one when there is no "#!": dash and
    // busybox ash run past NUL bytes, so "#!/bin/sh\n\0..." stays a script.
    if (len >= 4 && memcmp(content, "\x7f" "ELF", 4) == 0) return;
    if (!(len >= 2 && content[0] == '#' && content[1] == '!') && memchr(content, '\0', len < 512 ? len : 512)) return;
    result->scripts_audited++;

    const char *ptr = content;
    const char *end = content + len;
    uint32_t line_no = 1;

    // Lines are matched in full (no fixed-size copy), so padding cannot push a pattern out of view.
    while (ptr < end) {
        const char *next = (const char *)memchr(ptr, '\n', (size_t)(end - ptr));
        size_t line_len = next ? (size_t)(next - ptr) : (size_t)(end - ptr);

        size_t lead = 0;
        while (lead < line_len && isspace((unsigned char)ptr[lead])) lead++;
        if (lead < line_len && ptr[lead] != '#') {
            for (size_t r = 0; r < G_SCRIPT_RULES_COUNT; r++) {
                const script_audit_rule_t *rule = &G_SCRIPT_RULES[r];
                if (rule->pattern[0] && memmem(ptr, line_len, rule->pattern, strlen(rule->pattern)) &&
                    (!rule->needs_shell_pipe || pipes_to_shell(ptr, line_len))) {
                    add_initramfs_threat(result, rule->severity, file_name, rule->threat_name, rule->pattern, line_no, rule->description);
                }
            }
        }

        if (!next) break;
        ptr = next + 1;
        line_no++;
    }
}

static size_t align4(size_t v) {
    return (v + 3U) & ~(size_t)3U;
}

/* Modules seen in one image. As in /lib/modules, an unsigned one counts only beside signed ones; MEDIUM here, as DKMS
 * drivers (NVIDIA, ZFS) are packed into initramfs images too. */
typedef struct {
    int signed_count;
    int unsigned_count;
    char unsigned_paths[MAX_INITRAMFS_THREATS][256];
    unsigned missing_tools;
    int job_count;
    kernel_lkm_job_t jobs[KERNEL_LKM_BATCH]; /* modules waiting for inspection; their bytes stay in the image buffer */
} lkm_audit_t;

/* Inspect the queued modules. Runs before the image buffer they point into is freed. */
static void audit_modules(lkm_audit_t *mods, initramfs_scan_result_t *result) {
    kernel_inspect_lkm_jobs(mods->jobs, mods->job_count, &mods->missing_tools);
    for (int j = 0; j < mods->job_count; j++) {
        const kernel_lkm_job_t *job = &mods->jobs[j];
        const kernel_scan_result_t *k = &job->found;
        if (job->err != BOOTLE_OK) result->files_unreadable++;
        for (int i = 0; i < k->threats_detected && i < MAX_KERNEL_THREATS; i++)
            add_initramfs_threat(result, k->findings[i].severity, job->path, k->findings[i].threat_name,
                                 k->findings[i].detection_rule, 0, k->findings[i].description);
        if (!job->sha256[0]) continue;
        if (job->is_signed) mods->signed_count++;
        else if (mods->unsigned_count++ < MAX_INITRAMFS_THREATS)
            snprintf(mods->unsigned_paths[mods->unsigned_count - 1], sizeof(mods->unsigned_paths[0]), "%s", job->path);
    }
    mods->job_count = 0;
}

static void flush_unsigned(const lkm_audit_t *mods, initramfs_scan_result_t *result) {
    if (mods->signed_count == 0) return;
    for (int i = 0; i < mods->unsigned_count && i < MAX_INITRAMFS_THREATS; i++)
        add_initramfs_threat(result, SEVERITY_MEDIUM, mods->unsigned_paths[i], "Unsigned Kernel Module", "LKM_UNSIGNED", 0,
                             "Module has no signature while others in this image are signed: a rootkit, or a DKMS driver "
                             "built without the MOK key");
    if (mods->unsigned_count > MAX_INITRAMFS_THREATS)
        result->threats_detected += mods->unsigned_count - MAX_INITRAMFS_THREATS;
}

/* Parse one newc archive starting at buf up to and including TRAILER!!!; *consumed gets its padded length. */
static bootle_error_t parse_cpio_archive(const uint8_t *buf, size_t len, size_t base, lkm_audit_t *mods,
                                         initramfs_scan_result_t *result, size_t *consumed) {
    size_t off = 0;
    for (;;) {
        if (len - off < CPIO_HDR_LEN) {
            LOG_ERROR("Truncated CPIO archive (no TRAILER!!!) at offset %zu", base + off);
            return BOOTLE_ERR_CORRUPT_DATA;
        }
        const char *hdr = (const char *)(buf + off);
        if (memcmp(hdr, "070701", 6) != 0 && memcmp(hdr, "070702", 6) != 0) {
            LOG_ERROR("Invalid CPIO header magic at offset %zu", base + off);
            return BOOTLE_ERR_CORRUPT_DATA;
        }

        uint32_t fields[13];
        for (int i = 0; i < 13; i++) {
            if (!parse_hex8(hdr + 6 + 8 * i, &fields[i])) {
                LOG_ERROR("Malformed CPIO header field at offset %zu", base + off);
                return BOOTLE_ERR_CORRUPT_DATA;
            }
        }
        uint32_t filesize = fields[6];
        uint32_t namesize = fields[11];

        size_t avail = len - off - CPIO_HDR_LEN;
        if (namesize == 0 || namesize > avail || hdr[(size_t)CPIO_HDR_LEN + namesize - 1] != '\0') {
            LOG_ERROR("Invalid CPIO name field at offset %zu", base + off);
            return BOOTLE_ERR_CORRUPT_DATA;
        }
        const char *file_name = hdr + CPIO_HDR_LEN;

        size_t data_offset = align4(off + CPIO_HDR_LEN + namesize);
        if (data_offset > len || filesize > len - data_offset) {
            LOG_ERROR("Truncated CPIO file entry '%s' at offset %zu", file_name, base + off);
            return BOOTLE_ERR_CORRUPT_DATA;
        }
        size_t next = align4(data_offset + filesize);
        if (next > len) next = len;

        if (strcmp(file_name, "TRAILER!!!") == 0) {
            *consumed = next;
            return BOOTLE_OK;
        }

        result->files_extracted++;

        const uint8_t *data = buf + data_offset;
        yara_match_t m[YARA_MAX_MATCHES];
        int n = 0;
        bool regular = (fields[1] & 0170000U) == 0100000U;
        if (regular && filesize > 0 && kernel_is_module_name(file_name)) {
            kernel_lkm_job_t *job = &mods->jobs[mods->job_count++];  // YARA runs on it there
            job->path = file_name;
            job->data = data;
            job->len = filesize;
            if (mods->job_count == KERNEL_LKM_BATCH) audit_modules(mods, result);
        } else if (filesize >= 4 && memcmp(data, "\x7f" "ELF", 4) == 0 &&
            yara_scan_buffer(data, filesize, m, YARA_MAX_MATCHES, &n) != BOOTLE_OK) {
            result->files_unreadable++;
        }
        for (int k = 0; k < n; k++) add_initramfs_threat(result, m[k].severity, file_name, "YARA Rule Match", m[k].rule, 0, m[k].description);

        if (strstr(file_name, "init") || strstr(file_name, ".sh") ||
            strstr(file_name, "scripts/") || strstr(file_name, "conf/")) {
            audit_script_content(file_name, (const char *)(buf + data_offset), filesize, result);
        }

        off = next;
    }
}

/* Most bytes an image may unpack to: a live USB runs from RAM, where 1 GiB can be all there is. */
size_t initramfs_decomp_cap(const char *meminfo_path) {
    FILE *f = fopen(meminfo_path, "r");
    char line[128];
    unsigned long long kib = INITRD_DECOMP_CAP;  // no such line: the fixed cap decides
    while (f && fgets(line, sizeof(line), f))
        if (sscanf(line, "MemAvailable: %20llu kB", &kib) == 1) break;
    if (f) fclose(f);
    return kib / 4 * 3 < INITRD_DECOMP_CAP / 1024 ? (size_t)(kib / 4 * 3 * 1024) : INITRD_DECOMP_CAP;
}

/* bzip2 exits 0 on data after its stream (gzip, zstd, xz and lz4 fail), so its stream is cut out first. The footer magic
 * sits at any bit offset, a CRC follows, then padding to a byte. A chance match inside a block cuts too early, which bzip2
 * refuses. */
size_t initramfs_bzip2_len(const uint8_t *buf, size_t len) {
    uint64_t w = 0;
    for (size_t i = 0; i < len; i++) {
        w = (w << 8) | buf[i];
        for (unsigned pad = 8; i >= 6 && pad-- > 0;) {
            if (((w >> pad) & 0xFFFFFFFFFFFFULL) != 0x177245385090ULL) continue;
            size_t end = i + 1 + 4;  // the CRC keeps the bit offset, so it ends in the 4th byte on
            return end < len ? end : len;
        }
    }
    return len;
}

/* Forking a decompressor per module copies the page tables of a 300 MiB image each time (30 ms); the children never read
 * it, so MADV_DONTFORK leaves its whole pages out. MADV_DOFORK before the memory goes back to malloc. */
static void image_fork_advice(uint8_t *buf, size_t len, int advice) {
    size_t page = (size_t)sysconf(_SC_PAGESIZE), lead = (page - (uintptr_t)buf % page) % page;
    if (len > lead + page) madvise(buf + lead, (len - lead) / page * page, advice);
}

/* Walk concatenated segments: newc archives, zero padding, and a trailing compressed archive (as the kernel does). */
static bootle_error_t audit_segments(const uint8_t *buf, size_t len, int depth, lkm_audit_t *mods, initramfs_scan_result_t *result) {
    size_t off = 0;
    int packed = 0;
    while (off < len) {
        if (buf[off] == 0) {
            off++;
            continue;
        }

        if (len - off >= 6 && (memcmp(buf + off, "070701", 6) == 0 || memcmp(buf + off, "070702", 6) == 0)) {
            if ((off & 3U) != 0) {
                LOG_ERROR("Misaligned CPIO archive at offset %zu", off);
                return BOOTLE_ERR_CORRUPT_DATA;
            }
            if (result->segments_parsed >= CPIO_MAX_SEGMENTS) {
                LOG_ERROR("Initramfs exceeds %d CPIO segments", CPIO_MAX_SEGMENTS);
                return BOOTLE_ERR_CORRUPT_DATA;
            }
            size_t consumed = 0;
            bootle_error_t err = parse_cpio_archive(buf + off, len - off, off, mods, result, &consumed);
            audit_modules(mods, result);
            if (err != BOOTLE_OK) return err;
            result->segments_parsed++;
            off += consumed;
            continue;
        }

        const initrd_codec_t *codec = NULL;
        for (size_t c = 0; c < sizeof(G_CODECS) / sizeof(G_CODECS[0]); c++) {
            if (len - off >= G_CODECS[c].magic_len && memcmp(buf + off, G_CODECS[c].magic, G_CODECS[c].magic_len) == 0) {
                codec = &G_CODECS[c];
                break;
            }
        }
        if (!codec) {
            LOG_ERROR("Unrecognised initramfs data at offset %zu (neither CPIO nor known compression)", off);
            return BOOTLE_ERR_CORRUPT_DATA;
        }
        if (depth >= CPIO_MAX_DECOMP_DEPTH) {
            LOG_ERROR("Initramfs segment at offset %zu is compressed twice; the kernel cannot boot it", off);
            return BOOTLE_ERR_CORRUPT_DATA;
        }

        if (++packed > CPIO_MAX_SEGMENTS) {
            LOG_ERROR("Initramfs exceeds %d compressed segments", CPIO_MAX_SEGMENTS);
            return BOOTLE_ERR_CORRUPT_DATA;
        }

        // shortcut: only data after a bzip2 stream is audited; after another codec the tool fails and so does the audit.
        size_t seg = strcmp(codec->name, "bzip2") == 0 ? initramfs_bzip2_len(buf + off, len - off) : len - off;
        uint8_t *plain = NULL;
        size_t plain_len = 0;
        bootle_error_t err = disk_exec_capture(codec->argv, buf + off, seg, &plain, &plain_len, initramfs_decomp_cap("/proc/meminfo"));
        if (err == BOOTLE_ERR_NOT_FOUND) {
            LOG_ERROR("Decompressor '%s' not available; cannot audit %s-compressed initramfs segment", codec->argv[0], codec->name);
            return err;
        }
        if (err != BOOTLE_OK) {
            LOG_ERROR("Failed to decompress %s initramfs segment at offset %zu (err: %d)", codec->name, off, err);
            return err;
        }
        snprintf(result->compression, sizeof(result->compression), "%s", codec->name);
        image_fork_advice(plain, plain_len, MADV_DONTFORK);
        err = audit_segments(plain, plain_len, depth + 1, mods, result);
        image_fork_advice(plain, plain_len, MADV_DOFORK);
        free(plain);
        if (err != BOOTLE_OK) return err;
        off += seg;
    }
    return BOOTLE_OK;
}

bootle_error_t initramfs_audit_buffer(const uint8_t *buf, size_t len, initramfs_scan_result_t *result) {
    if (!buf || !result) return BOOTLE_ERR_INVALID_ARG;

    memset(result, 0, sizeof(*result));
    snprintf(result->compression, sizeof(result->compression), "none");

    bootle_error_t err = yara_rules_status();
    if (err != BOOTLE_OK) return err;
    lkm_audit_t *mods = calloc(1, sizeof(*mods));
    if (!mods) return BOOTLE_ERR_OUT_OF_MEMORY;
    err = audit_segments(buf, len, 0, mods, result);
    flush_unsigned(mods, result);
    free(mods);
    if (err != BOOTLE_OK) return err;
    if (result->segments_parsed == 0) {
        LOG_ERROR("Initramfs image contains no CPIO archive");
        return BOOTLE_ERR_CORRUPT_DATA;
    }

    LOG_INFO("Initramfs audit complete: %d CPIO segments (compression: %s), %d files unpacked in RAM, %d scripts analyzed, %d threats found",
             result->segments_parsed, result->compression, result->files_extracted, result->scripts_audited, result->threats_detected);
    if (result->files_unreadable > 0) {
        LOG_ERROR("%d initramfs entries could not be fully checked", result->files_unreadable);
        return BOOTLE_ERR_IO;
    }
    return BOOTLE_OK;
}

bootle_error_t initramfs_audit_file(const char *initrd_path, initramfs_scan_result_t *result) {
    if (!initrd_path || !result) return BOOTLE_ERR_INVALID_ARG;

    memset(result, 0, sizeof(*result));  // an unreadable image leaves no findings of an earlier one behind
    LOG_INFO("Auditing in-memory initramfs image: %s", initrd_path);

    uint8_t *buf;
    size_t len;
    int err = scan_read_regular_file(initrd_path, INITRD_FILE_CAP, false, false, &buf, &len);
    if (err == EFBIG || (!err && len == 0)) {
        free(buf);
        return BOOTLE_ERR_CORRUPT_DATA;
    }
    if (err == ENOMEM) return BOOTLE_ERR_OUT_OF_MEMORY;
    if (err) return BOOTLE_ERR_IO;

    bootle_error_t ret = initramfs_audit_buffer(buf, len, result);
    free(buf);
    return ret;
}
