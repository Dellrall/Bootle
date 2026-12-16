/**
 * @file case_reporter.c
 * @brief Implementation of cryptographic forensic case report generator.
 */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE
#endif

#include "case_reporter.h"
#include "forensic_scan.h"
#include "inspect.h"
#include "crypto_utils.h"
#include "logger.h"
#include "version.h"
#include "persistence_mgr.h"

#include <fcntl.h>
#include <inttypes.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <sys/stat.h>
#include <unistd.h>

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>

/* case_id becomes part of the report filename: allow only [A-Za-z0-9_-]{1,50}. */
static bool case_id_is_safe(const char *id) {
    size_t n = strlen(id);
    if (n == 0 || n > 50) return false;
    for (size_t i = 0; i < n; i++) {
        char c = id[i];
        if (!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '-')) {
            return false;
        }
    }
    return true;
}

/* Emit s inside a Markdown table code span: backticks, pipes and control chars would break the cell. */
static void md_put_cell(FILE *fp, const char *s) {
    fputc('`', fp);
    for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
        if (*p == '`') fputc('\'', fp);
        else if (*p == '|') fputs("\\|", fp);
        else if (*p < 0x20) fputc(' ', fp);
        else fputc(*p, fp);
    }
    fputc('`', fp);
}

/* Close fp and report any buffered write error so truncated reports are never reported as OK. */
/* "**title:** `a`, k2 `b`, k3 `c`" paragraph of the non-empty values; nothing when all are empty. */
static void md_fields(FILE *fp, const char *title, const char *a, const char *k2, const char *b, const char *k3,
                      const char *c) {
    if (!a[0] && !b[0] && !c[0]) return;
    fprintf(fp, "\n\n**%s:** ", title);
    const char *keys[] = { NULL, k2, k3 }, *vals[] = { a, b, c };
    bool first = true;
    for (int i = 0; i < 3; i++) {
        if (!vals[i][0]) continue;
        if (!first) fputs(", ", fp);
        if (keys[i]) fprintf(fp, "%s ", keys[i]);
        md_put_cell(fp, vals[i]);
        first = false;
    }
}

static bootle_error_t finish_report(FILE *fp, const char *filename) {
    bool write_err = ferror(fp) != 0;
    if (fclose(fp) != 0 || write_err) {
        LOG_ERROR("Failed to write case report '%s'", filename);
        return BOOTLE_ERR_IO;
    }
    return BOOTLE_OK;
}

/* O_EXCL | O_NOFOLLOW: an existing report or a planted symlink is refused, never followed or replaced. */
static FILE *open_report_file(const char *filename, mode_t mode, const char *what) {
    int fd = open(filename, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, mode);
    FILE *fp = fd >= 0 ? fdopen(fd, "w") : NULL;
    if (!fp) {
        int e = errno;
        if (fd >= 0) close(fd);
        LOG_ERROR("Failed to create %s '%s': %s", what, filename, strerror(e));
    }
    return fp;
}

static char g_key_dir[256] = DEFAULT_PERSISTENCE_MOUNT "/keys";
static char g_mountinfo_path[256] = "/proc/self/mountinfo";
static char g_key_mountpoint[256] = DEFAULT_PERSISTENCE_MOUNT;

void case_report_set_key_dir(const char *dir) {
    snprintf(g_key_dir, sizeof(g_key_dir), "%s", dir ? dir : DEFAULT_PERSISTENCE_MOUNT "/keys");
    snprintf(g_key_mountpoint, sizeof(g_key_mountpoint), "%s", dir ? "" : DEFAULT_PERSISTENCE_MOUNT);
}

void case_report_set_mount_check(const char *mountinfo_path, const char *mountpoint) {
    snprintf(g_mountinfo_path, sizeof(g_mountinfo_path), "%s",
             mountinfo_path ? mountinfo_path : "/proc/self/mountinfo");
    snprintf(g_key_mountpoint, sizeof(g_key_mountpoint), "%s",
             mountpoint ? mountpoint : DEFAULT_PERSISTENCE_MOUNT);
}

// The USB's Ed25519 report key, made on first use. Kept outside the cases folder so sharing reports never leaks it.
static EVP_PKEY *report_key(void) {
    // On the live ISO, /persistence exists as an empty directory in RAM even when BOOTLE_DATA is unmounted:
    // never generate an ephemeral RAM key that will fail verification against the USB's bootle_report_key.pub.
    char devnum[32];
    if (g_key_mountpoint[0] && persistence_mountinfo_find(g_mountinfo_path, g_key_mountpoint, devnum, NULL) != BOOTLE_OK)
        return NULL;
    char path[300];
    snprintf(path, sizeof(path), "%.255s/report_ed25519.pem", g_key_dir);
    FILE *fp = fopen(path, "r");
    if (fp) {
        EVP_PKEY *key = PEM_read_PrivateKey(fp, NULL, NULL, NULL);
        fclose(fp);
        return key;
    }
    if (mkdir(g_key_dir, 0700) != 0 && errno != EEXIST) return NULL;  // no Bootle data partition: seal only
    EVP_PKEY *key = EVP_PKEY_Q_keygen(NULL, NULL, "ED25519");
    int fd = key ? open(path, O_WRONLY | O_CREAT | O_EXCL, 0600) : -1;
    fp = fd >= 0 ? fdopen(fd, "w") : NULL;
    bool ok = fp && PEM_write_PrivateKey(fp, key, NULL, NULL, 0, NULL, NULL) == 1;
    if (fp) ok = fclose(fp) == 0 && ok;
    else if (fd >= 0) close(fd);
    if (!ok) {
        if (fd >= 0) unlink(path);
        EVP_PKEY_free(key);
        return NULL;
    }
    return key;
}

#define REPORT_SIGN_MAX_BYTES (16u * 1024u * 1024u)

// Writes <report>.sig (raw 64-byte Ed25519 signature, the rules' format) and bootle_report_key.pub beside it.
static bool sign_report(const char *report_path) {
    EVP_PKEY *key = report_key();
    if (!key) return false;
    unsigned char *data = malloc(REPORT_SIGN_MAX_BYTES);
    FILE *fp = data ? fopen(report_path, "rb") : NULL;
    size_t len = fp ? fread(data, 1, REPORT_SIGN_MAX_BYTES, fp) : 0;
    bool ok = fp && !ferror(fp) && feof(fp);
    if (fp) fclose(fp);
    unsigned char sig[64];
    size_t sig_len = sizeof(sig);
    EVP_MD_CTX *ctx = ok ? EVP_MD_CTX_new() : NULL;
    ok = ctx && EVP_DigestSignInit(ctx, NULL, NULL, NULL, key) == 1 &&
         EVP_DigestSign(ctx, sig, &sig_len, data, len) == 1 && sig_len == sizeof(sig);
    EVP_MD_CTX_free(ctx);
    free(data);

    char path[600];
    snprintf(path, sizeof(path), "%.500s.sig", report_path);
    fp = ok ? fopen_output(path, false) : NULL;
    ok = fp && fwrite(sig, 1, sizeof(sig), fp) == sizeof(sig);
    if (fp) ok = fclose(fp) == 0 && ok;

    const char *slash = strrchr(report_path, '/');
    snprintf(path, sizeof(path), "%.*s/bootle_report_key.pub", slash ? (int)(slash - report_path) : 1,
             slash ? report_path : ".");
    fp = ok ? fopen_output(path, false) : NULL;
    ok = fp && PEM_write_PUBKEY(fp, key) == 1;
    if (fp) ok = fclose(fp) == 0 && ok;
    EVP_PKEY_free(key);
    return ok;
}

bootle_error_t case_report_sign_and_seal(const char *report_path, char sha256_seal[65]) {
    if (!report_path || !sha256_seal) return BOOTLE_ERR_INVALID_ARG;

    if (!sha256_file_hex(report_path, sha256_seal)) {
        LOG_ERROR("Failed to compute SHA-256 seal on report '%s'", report_path);
        return BOOTLE_ERR_IO;
    }

    // Write companion .sha256 file
    char seal_file[512];
    snprintf(seal_file, sizeof(seal_file), "%.500s.sha256", report_path);

    FILE *fp = fopen_output(seal_file, false);
    if (!fp) {
        LOG_ERROR("Failed to create seal file '%s'", seal_file);
        return BOOTLE_ERR_IO;
    }
    // Bare file name, so `sha256sum -c` works from the cases directory wherever it is mounted.
    const char *base = strrchr(report_path, '/');
    fprintf(fp, "%s  %s\n", sha256_seal, base ? base + 1 : report_path);
    bootle_error_t err = finish_report(fp, seal_file);
    if (err != BOOTLE_OK) return err;
    if (!sign_report(report_path))
        LOG_WARN("Report '%s' not signed (no report key under %s); the SHA-256 seal still applies", report_path, g_key_dir);

    LOG_INFO("Case report integrity seal generated: %s (Seal: %.16s...)", report_path, sha256_seal);
    return BOOTLE_OK;
}

/* Close a finished report, hand back its path and seal it. */
static bootle_error_t close_and_seal_report(FILE *fp, const char *filename, char *saved_path, size_t max_path) {
    bootle_error_t err = finish_report(fp, filename);
    if (err != BOOTLE_OK) return err;
    snprintf(saved_path, max_path, "%s", filename);
    char seal[65];
    return case_report_sign_and_seal(filename, seal);
}

/* case_<id>_inspect.json beside the report: the first flagged file's bytes for bootle-gui's inspector.
 * Returns its bare name in name, or "" when there is nothing to write or it cannot be written. */
static void write_inspect_file(const forensic_case_summary_t *summary, const char *output_dir, char name[80]) {
    name[0] = '\0';
    const inspect_sample_t *s = summary->scan ? &summary->scan->inspect : NULL;
    if (!s || !s->path[0]) return;
    char base[80], filename[512];
    snprintf(base, sizeof(base), "case_%.50s_inspect.json", summary->case_id);
    snprintf(filename, sizeof(filename), "%.400s/%s", output_dir, base);
    FILE *fp = open_report_file(filename, 0600, "inspect file");  // 0600: raw bytes of a suspect file
    if (!fp) return;
    inspect_write_json(s, fp);
    char seal[65];
    if (finish_report(fp, filename) == BOOTLE_OK && case_report_sign_and_seal(filename, seal) == BOOTLE_OK)
        snprintf(name, 80, "%s", base);
}

/* What the scan read, as on the TUI's Evidence page. */
static void write_evidence(FILE *fp, const struct forensic_scan_report *r) {
    fputs("\"target_dev\":", fp); json_write_string(fp, r->target_dev);
    fputs(",\"scan_root\":", fp); json_write_string(fp, r->scan_root);
    fprintf(fp, ",\"mounted\":%s,\"esp_dev\":", r->mounted ? "true" : "false");
    json_write_string(fp, r->esp_dev);
    fprintf(fp, ",\"quarantined\":%d,\"quarantine_zip\":", r->quarantined);
    json_write_string(fp, r->quarantine_zip);
    fputs(",\"measured_note\":", fp); json_write_string(fp, r->measured_note);
    fprintf(fp, ",\"engines_read\":{\"MBR/VBR\":{\"sectors\":%d,\"vbrs\":%d,\"bootloader_name\":",
            r->mbr.sectors_scanned, r->mbr.vbr_scanned);
    json_write_string(fp, r->mbr.mbr_info.bootloader_name ? r->mbr.mbr_info.bootloader_name : "");
    fprintf(fp, "},\"UEFI ESP\":{\"efi_files\":%d},\"Kernel LKM\":{\"modules\":%d}", r->uefi.efi_files_scanned,
            r->kernel.modules_scanned);
    fprintf(fp, ",\"Initramfs\":{\"segments\":%d,\"compression\":", r->initramfs.segments_parsed);
    json_write_string(fp, r->initramfs.compression);
    fprintf(fp, ",\"files\":%d,\"scripts\":%d},\"Preload/users\":{\"files\":%d}", r->initramfs.files_extracted,
            r->initramfs.scripts_audited, r->preload.files_scanned);
    fprintf(fp, ",\"Packages\":{\"packages_checked\":%d,\"files_checked\":%d,\"files_missing\":%d,\"files_unreadable\":%d}",
            r->pkg.packages_checked, r->pkg.files_checked, r->pkg.files_missing, r->pkg.files_unreadable);
    fprintf(fp, ",\"Windows boot\":{\"files_checked\":%d,\"boot_start\":%d,\"unsigned\":%d,\"third_party\":%d,"
                "\"not_checked\":%d}}",
            r->winboot.files_checked, r->winboot.boot_start, r->winboot.drivers_unsigned, r->winboot.drivers_third_party,
            r->winboot.not_checked);
}

bootle_error_t case_report_generate_json(const forensic_case_summary_t *summary,
                                        const char *output_dir,
                                        char *saved_path,
                                        size_t max_path) {
    if (!summary || !output_dir || !saved_path || max_path == 0) return BOOTLE_ERR_INVALID_ARG;
    if (!case_id_is_safe(summary->case_id)) {
        LOG_ERROR("Rejected unsafe case ID '%.64s' (allowed: A-Z a-z 0-9 _ -)", summary->case_id);
        return BOOTLE_ERR_INVALID_ARG;
    }

    char filename[512];
    snprintf(filename, sizeof(filename), "%.400s/case_%.50s.json", output_dir, summary->case_id);

    char inspect_name[80];
    write_inspect_file(summary, output_dir, inspect_name);

    // "x": an existing report is evidence and is never replaced.
    FILE *fp = open_report_file(filename, 0666, "JSON case report");
    if (!fp) return BOOTLE_ERR_IO;

    // One line, no indentation: the Markdown file is the human-readable copy.
    fprintf(fp, "{\"generator\":\"Bootle\",\"version\":\"%s\",\"git_hash\":\"%s\",\"case_metadata\":{",
            BOOTLE_VERSION_STRING, BOOTLE_GIT_HASH);
    fputs("\"case_id\":", fp); json_write_string(fp, summary->case_id);
    fputs(",\"timestamp\":", fp); json_write_string(fp, summary->timestamp);
    fputs(",\"examiner\":", fp); json_write_string(fp, summary->examiner);
    fputs(",\"evidence_number\":", fp); json_write_string(fp, summary->evidence_number);
    fputs(",\"notes\":", fp); json_write_string(fp, summary->notes);
    fputs(",\"target_disk\":", fp); json_write_string(fp, summary->target_disk);
    fputs(",\"target_model\":", fp); json_write_string(fp, summary->target_model);
    fputs(",\"target_serial\":", fp); json_write_string(fp, summary->target_serial);
    fputs(",\"target_fs\":", fp); json_write_string(fp, summary->target_fs);
    fputs(",\"target_os\":", fp); json_write_string(fp, summary->target_os);
    fputs(",\"target_os_version\":", fp); json_write_string(fp, summary->target_os_version);
    fputs(",\"target_os_build\":", fp); json_write_string(fp, summary->target_os_build);
    fputs(",\"host_system\":", fp); json_write_string(fp, summary->host_system);
    fputs(",\"host_cpu\":", fp); json_write_string(fp, summary->host_cpu);
    fprintf(fp, ",\"host_ram_mib\":%" PRIu64, summary->host_ram_mib);
    fputs(",\"host_bios_vendor\":", fp); json_write_string(fp, summary->host_bios_vendor);
    fputs(",\"host_bios_version\":", fp); json_write_string(fp, summary->host_bios_version);
    fputs(",\"host_bios_date\":", fp); json_write_string(fp, summary->host_bios_date);
    fputs(",\"target_first_mib_sha256_before\":", fp); json_write_string(fp, summary->head_before);
    fputs(",\"target_first_mib_sha256_after\":", fp); json_write_string(fp, summary->head_after);
    fputs(",\"volatility_file\":", fp); json_write_string(fp, summary->volatility_file);
    fprintf(fp, ",\"volatility_suspicious_rows\":%d", summary->volatility_file[0] ? summary->volatility_rows : 0);
    fprintf(fp, "},\"findings_summary\":{\"total_threats\":%d,\"highest_severity\":", summary->total_threats);
    json_write_string(fp, summary->highest_severity);
    fprintf(fp, ",\"mbr_bootkit_threats\":%d,\"kernel_lkm_threats\":%d,\"uefi_bootkit_threats\":%d,"
                "\"initramfs_script_threats\":%d,\"userland_preload_threats\":%d,\"package_integrity_threats\":%d,"
                "\"windows_boot_threats\":%d},",
            summary->mbr_threats_count, summary->kernel_threats_count, summary->uefi_threats_count,
            summary->initramfs_threats_count, summary->preload_threats_count, summary->pkg_threats_count,
            summary->winboot_threats_count);
    fputs("\"verdict\":", fp); json_write_string(fp, summary->verdict);
    fputs(",\"module_status\":{", fp);
    for (int i = 0; i < SCAN_MOD_COUNT; i++) {
        if (i) fputc(',', fp);
        json_write_string(fp, forensic_scan_module_name((scan_module_id_t)i));
        fputc(':', fp);
        json_write_string(fp, summary->module_status[i]);
    }
    fputs("},\"module_notes\":{", fp);
    for (int i = 0; i < SCAN_MOD_COUNT; i++) {
        if (i) fputc(',', fp);
        json_write_string(fp, forensic_scan_module_name((scan_module_id_t)i));
        fputc(':', fp);
        json_write_string(fp, summary->module_note[i]);
    }
    fputs("},\"findings\":[", fp);
    scan_finding_t f;
    for (int i = 0; summary->scan && forensic_scan_finding(summary->scan, i, &f); i++) {
        fputs(i ? ",{\"engine\":" : "{\"engine\":", fp); json_write_string(fp, forensic_scan_module_name(f.engine));
        fputs(",\"severity\":", fp); json_write_string(fp, bootle_severity_str(f.severity));
        fputs(",\"name\":", fp); json_write_string(fp, f.name);
        fputs(",\"where\":", fp); json_write_string(fp, f.where);
        fputs(",\"rule\":", fp); json_write_string(fp, f.rule);
        fputs(",\"hash\":", fp); json_write_string(fp, f.hash);
        fputs(",\"detail\":", fp); json_write_string(fp, f.detail);
        fputc('}', fp);
    }
    fputs("],\"host_firmware\":", fp);
    if (!summary->firmware_ran) {
        fputs("null", fp);
    } else {
        fprintf(fp, "{\"scope\":\"machine running Bootle\",\"uefi_boot\":%s,\"checks\":[",
                summary->firmware.uefi_boot ? "true" : "false");
        for (int i = 0; i < FW_CHECK_COUNT; i++) {
            const fw_check_t *c = &summary->firmware.checks[i];
            fputs(i ? ",{\"name\":" : "{\"name\":", fp); json_write_string(fp, firmware_check_name((fw_check_id_t)i));
            fputs(",\"result\":", fp); json_write_string(fp, firmware_result_str(c->result));
            fputs(",\"detail\":", fp); json_write_string(fp, c->detail);
            fputc('}', fp);
        }
        fputs("]}", fp);
    }
    fputs(",\"evidence\":", fp);
    if (summary->scan) {
        fputc('{', fp);
        write_evidence(fp, summary->scan);
        fputc('}', fp);
    } else {
        fputs("null", fp);
    }
    fputs(",\"inspect_file\":", fp); json_write_string(fp, inspect_name);
    fputs("}\n", fp);

    return close_and_seal_report(fp, filename, saved_path, max_path);
}

static int summary_module_threats(const forensic_case_summary_t *s, scan_module_id_t id) {
    switch (id) {
        case SCAN_MOD_MBR:       return s->mbr_threats_count;
        case SCAN_MOD_UEFI:      return s->uefi_threats_count;
        case SCAN_MOD_KERNEL:    return s->kernel_threats_count;
        case SCAN_MOD_INITRAMFS: return s->initramfs_threats_count;
        case SCAN_MOD_PRELOAD:   return s->preload_threats_count;
        case SCAN_MOD_PKG:       return s->pkg_threats_count;
        case SCAN_MOD_WINBOOT:   return s->winboot_threats_count;
        default:                 return 0;
    }
}

bootle_error_t case_report_generate_markdown(const forensic_case_summary_t *summary,
                                            const char *output_dir,
                                            char *saved_path,
                                            size_t max_path) {
    if (!summary || !output_dir || !saved_path || max_path == 0) return BOOTLE_ERR_INVALID_ARG;
    if (!case_id_is_safe(summary->case_id)) {
        LOG_ERROR("Rejected unsafe case ID '%.64s' (allowed: A-Z a-z 0-9 _ -)", summary->case_id);
        return BOOTLE_ERR_INVALID_ARG;
    }

    char filename[512];
    snprintf(filename, sizeof(filename), "%.400s/case_%.50s.md", output_dir, summary->case_id);

    FILE *fp = open_report_file(filename, 0666, "Markdown case report");
    if (!fp) return BOOTLE_ERR_IO;

    fputs("# Bootle case ", fp); md_put_cell(fp, summary->case_id);
    fputs("\n\n", fp); md_put_cell(fp, summary->timestamp);
    fputs(", examiner ", fp); md_put_cell(fp, summary->examiner);
    fprintf(fp, ", Bootle `%s` (`%s`)\n\n", BOOTLE_VERSION_STRING, BOOTLE_GIT_HASH);
    fputs("**Verdict:** ", fp); md_put_cell(fp, summary->verdict);
    fprintf(fp, ", **threats:** %d (", summary->total_threats); md_put_cell(fp, summary->highest_severity);
    fputs("), **target:** ", fp); md_put_cell(fp, summary->target_disk);
    if (summary->target_model[0] || summary->target_serial[0]) {
        fputs(" (model ", fp); md_put_cell(fp, summary->target_model[0] ? summary->target_model : "unknown");
        fputs(", serial ", fp); md_put_cell(fp, summary->target_serial[0] ? summary->target_serial : "unknown");
        fputc(')', fp);
    }
    md_fields(fp, "Target OS", summary->target_os, "version", summary->target_os_version, "build", summary->target_os_build);
    char ram[32] = "";
    if (summary->host_ram_mib) snprintf(ram, sizeof(ram), "%" PRIu64 " MiB", summary->host_ram_mib);
    md_fields(fp, "Host hardware", summary->host_system, "CPU", summary->host_cpu, "RAM", ram);
    md_fields(fp, "Host BIOS/UEFI firmware", summary->host_bios_vendor, "version", summary->host_bios_version, "date",
              summary->host_bios_date);
    if (summary->evidence_number[0]) { fputs("\n\n**Evidence number:** ", fp); md_put_cell(fp, summary->evidence_number); }
    if (summary->notes[0]) { fputs("\n\n**Notes:** ", fp); md_put_cell(fp, summary->notes); }
    if (summary->head_before[0])
        fprintf(fp, "\n\n**First 1 MiB of the target, SHA-256:** before `%s`, after `%s` (%s)", summary->head_before,
                summary->head_after[0] ? summary->head_after : "unreadable",
                strcmp(summary->head_before, summary->head_after) == 0 ? "unchanged" : "CHANGED");
    if (summary->volatility_file[0]) {
        fputs("\n\n**Memory (Volatility 3):** ", fp); md_put_cell(fp, summary->volatility_file);
        if (summary->volatility_rows < 0) fputs(", unreadable", fp);
        else fprintf(fp, ", %d suspicious row(s)", summary->volatility_rows);
    }
    fputs("\n\n| Engine | Threats | Status | Note |\n| :--- | ---: | :--- | :--- |\n", fp);
    for (int i = 0; i < SCAN_MOD_COUNT; i++) {
        fprintf(fp, "| %s | %d | ", forensic_scan_module_name((scan_module_id_t)i),
                summary_module_threats(summary, (scan_module_id_t)i));
        md_put_cell(fp, summary->module_status[i]);
        fputs(" | ", fp);
        if (summary->module_note[i][0]) md_put_cell(fp, summary->module_note[i]);
        fputs(" |\n", fp);
    }

    scan_finding_t f;
    for (int i = 0; summary->scan && forensic_scan_finding(summary->scan, i, &f); i++) {
        if (i == 0) fputs("\n## Findings\n", fp);
        fprintf(fp, "\n%d. **%s** %s: ", i + 1, bootle_severity_str(f.severity), forensic_scan_module_name(f.engine));
        md_put_cell(fp, f.name);
        fputs("\n   - where: ", fp); md_put_cell(fp, f.where);
        if (f.rule[0]) { fputs("\n   - rule: ", fp); md_put_cell(fp, f.rule); }
        if (f.hash[0]) { fputs("\n   - hash: ", fp); md_put_cell(fp, f.hash); }
        if (f.detail[0]) { fputs("\n   - detail: ", fp); md_put_cell(fp, f.detail); }
        fputc('\n', fp);
    }

    fputs("\n## Host firmware\n\n", fp);
    if (!summary->firmware_ran) {
        fputs("Not run (no raw target device).\n", fp);
    } else {
        fputs("Describes the machine Bootle booted on; these checks do not affect the disk verdict.\n\n", fp);
        fputs("| Check | Result | Detail |\n| :--- | :--- | :--- |\n", fp);
        for (int i = 0; i < FW_CHECK_COUNT; i++) {
            const fw_check_t *c = &summary->firmware.checks[i];
            fputs("| ", fp); md_put_cell(fp, firmware_check_name((fw_check_id_t)i));
            fputs(" | ", fp); md_put_cell(fp, firmware_result_str(c->result));
            fputs(" | ", fp); md_put_cell(fp, c->detail);
            fputs(" |\n", fp);
        }
    }

    return close_and_seal_report(fp, filename, saved_path, max_path);
}

/* Emit s as HTML text: every untrusted byte that can open a tag or attribute is an entity, control chars a space. */
static void html_put(FILE *fp, const char *s) {
    for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
        switch (*p) {
            case '&':  fputs("&amp;", fp); break;
            case '<':  fputs("&lt;", fp); break;
            case '>':  fputs("&gt;", fp); break;
            case '"':  fputs("&quot;", fp); break;
            case '\'': fputs("&#39;", fp); break;
            default:   fputc(*p < 0x20 ? ' ' : *p, fp);
        }
    }
}

/* CSS class from a fixed set, never from report text: unknown values get "na". */
static const char *html_class(const char *s) {
    static const char *const known[] = {"clean", "threats", "suspicious", "incomplete", "critical", "high", "medium",
                                        "low", "info", "ok", "error", "pass", "fail", "skipped"};
    for (size_t i = 0; i < sizeof(known) / sizeof(known[0]); i++)
        if (strcasecmp(s, known[i]) == 0) return known[i];
    return "na";
}

static void html_badge(FILE *fp, const char *s) {
    fprintf(fp, "<span class=\"b %s\">", html_class(s));
    html_put(fp, s);
    fputs("</span>", fp);
}

static void html_td(FILE *fp, const char *s) {
    fputs("<td>", fp);
    html_put(fp, s);
    fputs("</td>", fp);
}

static void html_row(FILE *fp, const char *k, const char *v) {
    if (!v[0]) return;
    fprintf(fp, "<tr><th>%s</th>", k);
    html_td(fp, v);
    fputs("</tr>\n", fp);
}

static const char HTML_CSS[] =
    ":root{--bg:#0d1117;--fg:#e6edf3;--mut:#8b949e;--card:#161b22;--line:#30363d;--ok:#3fb950;--bad:#f85149;"
    "--warn:#d29922;--info:#58a6ff}"
    "*{box-sizing:border-box}body{margin:0;padding:24px;background:var(--bg);color:var(--fg);"
    "font:14px/1.5 system-ui,sans-serif}main{max-width:1100px;margin:auto}"
    "h1{margin:0 0 4px;font-size:24px}h2{margin:28px 0 8px;font-size:17px;border-bottom:1px solid var(--line)}"
    ".sub{color:var(--mut)}table{width:100%;border-collapse:collapse;background:var(--card);margin:8px 0}"
    "th,td{padding:6px 10px;border:1px solid var(--line);text-align:left;vertical-align:top;word-break:break-word}"
    "th{color:var(--mut);font-weight:600;width:1%;white-space:nowrap}thead th{width:auto}"
    "code,.mono{font-family:ui-monospace,Consolas,monospace;font-size:12px}"
    ".b{display:inline-block;padding:1px 8px;border-radius:10px;font-size:12px;font-weight:700;border:1px solid}"
    ".v{font-size:16px;padding:3px 14px}"
    ".clean,.ok,.pass{color:var(--ok)}.threats,.critical,.high,.fail,.error{color:var(--bad)}"
    ".suspicious,.medium,.incomplete{color:var(--warn)}.low,.info,.skipped,.na{color:var(--info)}"
    "@media print{body{background:#fff;color:#000;padding:0}table{background:#fff}th,td{border-color:#999}"
    ".sub,th{color:#333}.b{border-color:#000;color:#000!important}h2{border-color:#000}}";

bootle_error_t case_report_generate_html(const forensic_case_summary_t *summary,
                                        const char *output_dir,
                                        char *saved_path,
                                        size_t max_path) {
    if (!summary || !output_dir || !saved_path || max_path == 0) return BOOTLE_ERR_INVALID_ARG;
    if (!case_id_is_safe(summary->case_id)) {
        LOG_ERROR("Rejected unsafe case ID '%.64s' (allowed: A-Z a-z 0-9 _ -)", summary->case_id);
        return BOOTLE_ERR_INVALID_ARG;
    }

    char filename[512];
    snprintf(filename, sizeof(filename), "%.400s/case_%.50s.html", output_dir, summary->case_id);

    FILE *fp = open_report_file(filename, 0644, "HTML case report");
    if (!fp) return BOOTLE_ERR_IO;

    // No script, no external URL: one file that opens offline and prints cleanly.
    fputs("<!doctype html>\n<html lang=\"en\"><head><meta charset=\"utf-8\">"
          "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">"
          "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'\">"
          "<title>Bootle case ", fp);
    html_put(fp, summary->case_id);
    fprintf(fp, "</title>\n<style>%s</style></head><body><main>\n<h1>Bootle case ", HTML_CSS);
    html_put(fp, summary->case_id);
    fputs("</h1>\n<p class=\"sub\">", fp);
    html_put(fp, summary->timestamp);
    fputs(", examiner ", fp); html_put(fp, summary->examiner);
    fprintf(fp, ", Bootle %s (%s)</p>\n<p>", BOOTLE_VERSION_STRING, BOOTLE_GIT_HASH);
    fprintf(fp, "<span class=\"b v %s\">", html_class(summary->verdict));
    html_put(fp, summary->verdict);
    fprintf(fp, "</span> %d threat(s), highest severity ", summary->total_threats);
    html_put(fp, summary->highest_severity);
    fputs("</p>\n<h2>Case</h2>\n<table>\n", fp);
    html_row(fp, "Target", summary->target_disk);
    html_row(fp, "Model", summary->target_model);
    html_row(fp, "Serial", summary->target_serial);
    html_row(fp, "Filesystem", summary->target_fs);
    html_row(fp, "Target OS", summary->target_os);
    html_row(fp, "OS version", summary->target_os_version);
    html_row(fp, "OS build", summary->target_os_build);
    html_row(fp, "Host system", summary->host_system);
    html_row(fp, "Host CPU", summary->host_cpu);
    char ram[32] = "";
    if (summary->host_ram_mib) snprintf(ram, sizeof(ram), "%" PRIu64 " MiB", summary->host_ram_mib);
    html_row(fp, "Host RAM", ram);
    html_row(fp, "BIOS/UEFI vendor", summary->host_bios_vendor);
    html_row(fp, "BIOS/UEFI version", summary->host_bios_version);
    html_row(fp, "BIOS/UEFI date", summary->host_bios_date);
    html_row(fp, "Evidence number", summary->evidence_number);
    html_row(fp, "Notes", summary->notes);
    if (summary->head_before[0]) {
        fputs("<tr><th>First 1 MiB SHA-256</th><td class=\"mono\">before ", fp);
        html_put(fp, summary->head_before);
        fputs("<br>after ", fp);
        html_put(fp, summary->head_after[0] ? summary->head_after : "unreadable");
        fprintf(fp, "<br>%s</td></tr>\n", strcmp(summary->head_before, summary->head_after) == 0 ? "unchanged" : "CHANGED");
    }
    if (summary->volatility_file[0]) {
        fputs("<tr><th>Memory (Volatility 3)</th><td>", fp);
        html_put(fp, summary->volatility_file);
        if (summary->volatility_rows < 0) fputs(", unreadable", fp);
        else fprintf(fp, ", %d suspicious row(s)", summary->volatility_rows);
        fputs("</td></tr>\n", fp);
    }
    fputs("</table>\n<h2>Engines</h2>\n<table>\n<thead><tr><th>Engine</th><th>Threats</th><th>Status</th>"
          "<th>Note</th></tr></thead>\n", fp);
    for (int i = 0; i < SCAN_MOD_COUNT; i++) {
        fprintf(fp, "<tr><td>%s</td><td>%d</td><td>", forensic_scan_module_name((scan_module_id_t)i),
                summary_module_threats(summary, (scan_module_id_t)i));
        html_badge(fp, summary->module_status[i]);
        fputs("</td>", fp);
        html_td(fp, summary->module_note[i]);
        fputs("</tr>\n", fp);
    }
    fputs("</table>\n<h2>Findings</h2>\n", fp);

    scan_finding_t f;
    int n = 0;
    for (int i = 0; summary->scan && forensic_scan_finding(summary->scan, i, &f); i++) {
        if (n++ == 0)
            fputs("<table>\n<thead><tr><th>Severity</th><th>Engine</th><th>Finding</th><th>Where</th><th>Rule</th>"
                  "<th>Hash</th><th>Detail</th></tr></thead>\n", fp);
        fputs("<tr><td>", fp);
        html_badge(fp, bootle_severity_str(f.severity));
        fprintf(fp, "</td><td>%s</td>", forensic_scan_module_name(f.engine));
        html_td(fp, f.name);
        html_td(fp, f.where);
        html_td(fp, f.rule);
        fputs("<td class=\"mono\">", fp); html_put(fp, f.hash); fputs("</td>", fp);
        html_td(fp, f.detail);
        fputs("</tr>\n", fp);
    }
    fputs(n ? "</table>\n" : "<p>No findings.</p>\n", fp);

    fputs("<h2>Host firmware</h2>\n", fp);
    if (!summary->firmware_ran) {
        fputs("<p>Not run (no raw target device).</p>\n", fp);
    } else {
        fputs("<p class=\"sub\">Describes the machine Bootle booted on; these checks do not affect the disk verdict.</p>\n"
              "<table>\n<thead><tr><th>Check</th><th>Result</th><th>Detail</th></tr></thead>\n", fp);
        for (int i = 0; i < FW_CHECK_COUNT; i++) {
            const fw_check_t *c = &summary->firmware.checks[i];
            fprintf(fp, "<tr><td>%s</td><td>", firmware_check_name((fw_check_id_t)i));
            html_badge(fp, firmware_result_str(c->result));
            fputs("</td>", fp);
            html_td(fp, c->detail);
            fputs("</tr>\n", fp);
        }
        fputs("</table>\n", fp);
    }
    fputs("</main></body></html>\n", fp);

    return close_and_seal_report(fp, filename, saved_path, max_path);
}
