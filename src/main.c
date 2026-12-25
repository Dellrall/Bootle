/**
 * @file main.c
 * @brief Bootle main entry point and CLI / TUI option dispatcher.
 */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE
#endif

#include "bootle.h"
#include "crypto_utils.h"
#include "logger.h"
#include "version.h"
#include "persistence_mgr.h"
#include "disk_mount.h"
#include "disk_image.h"
#include "ntfs_undelete.h"
#include "forensic_scan.h"
#include "health_map.h"
#include "inspect.h"
#include "quarantine.h"
#include "rules_loader.h"
#include "tui/tui_app.h"
#include "tui/pane.h"

#include <ctype.h>
#include <errno.h>
#include <getopt.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>

#define EXIT_CLEAN 0
#define EXIT_THREATS 1
#define EXIT_INCOMPLETE 2
#define EXIT_SUSPICIOUS 3

static void print_banner(void) {
    static const char *const logo[] = {
        "######    #####    #####   ########   ##### ",
        "##   ##  ##   ##  ##   ##     ##     ##   ##",
        "######   ##   ##  ##   ##     ##     ##   ##",
        "##   ##  ##   ##  ##   ##     ##     ##   ##",
        "######    #####    #####      ##      ##### ",
    };
    const char *ascii = getenv("BOOTLE_ASCII");
    const char *block = (ascii && ascii[0] == '1') ? "#" : "\u2588"; // full block, also in the console's CP437 font
    int color = logger_use_color(stdout);
    if (color) printf("\033[1m"); // bold in the terminal's own text color: white on dark themes, still readable on light ones
    for (size_t i = 0; i < sizeof(logo) / sizeof(logo[0]); i++) {
        printf(" ");
        for (const char *c = logo[i]; *c; c++) fputs(*c == '#' ? block : " ", stdout);
        printf("\n");
    }
    if (color) printf("\033[0m");
    printf(" Live Linux Forensic Rootkit & Bootkit Detection Suite\n");
    printf(" Version: %s (Git: %s, Built: %s)\n\n",
           BOOTLE_VERSION_STRING, BOOTLE_GIT_HASH, BOOTLE_BUILD_TIMESTAMP);
}

static void print_help(const char *prog_name) {
    print_banner();
    printf("Usage: %s [OPTIONS]\n\n", prog_name);
    printf("Options:\n");
    printf("  -h, --help                 Show this help menu\n");
    printf("  -v, --version              Show version and build details\n");
    printf("  -c, --cli                  Run in headless CLI mode (default: TUI)\n");
    printf("  -d, --dry-run              Print the planned scan and exit without touching any disk\n");
    printf("  -m, --mock-drives          Inject virtual mock drives for TUI testing\n");
    printf("      --no-mouse             TUI: keyboard only; no mouse tracking, so the terminal's own text\n");
    printf("                             selection works (also BOOTLE_NO_MOUSE=1)\n");
    printf("      --expert               TUI: open in the Expert view (engines, log, pane layout)\n");
    printf("      --list-drives          Print the drives as one JSON object on stdout and exit (with -m: mock drives)\n");
    printf("      --storage-status       Print the report storage (BOOTLE_DATA) state as one JSON object and exit\n");
    printf("      --storage-unlock       As root: mount the report storage at /persistence (an encrypted one reads\n");
    printf("                             its passphrase as one line on stdin), then print its state as JSON\n");
    printf("      --storage-lock         As root: unmount /persistence and close its LUKS mapping, print the state\n");
    printf("      --inspect-file <path>  Print one file's (or block device's) Binary Inspector data as JSON and exit:\n");
    printf("                             hashes, section map, entropy, first 256 KiB as Base64\n");
    printf("      --inspect-offset <n>   With --inspect-file: the 256 KiB page at byte n (decimal or 0x hex),\n");
    printf("                             without hashes\n");
    printf("      --disk-map <dev>       Read-only surface scan of a block device or file: one JSON object of\n");
    printf("                             per-cell read health (ok, slow, dead, skipped) on stdout, then exit\n");
    printf("      --map-full             With --disk-map: read every byte instead of 64 KiB per cell\n");
    printf("      --ram-map <MiB>        Pattern-test MiB (4-2048, at most half of MemAvailable) of free RAM\n");
    printf("                             in userspace, print one JSON object and exit\n");
    printf("      --map-cells <n>        Grid cells for --disk-map / --ram-map (16-1024, default 256)\n");
    printf("      --assemble-raid <dev>  As root: assemble the RAID array that member <dev> belongs to, read-only,\n");
    printf("                             and print its md device as JSON\n");
    printf("      --close-luks <name>    As root: close the LUKS mapping /dev/mapper/<name>, print JSON\n");
    printf("      --import-rules <dir>   Copy the signed rule files in <dir> to <-p dir>/rules, /persistence/rules\n");
    printf("                             or /tmp/bootle_rules; refuses the lot if any signature fails\n");
    printf("  -t, --target <dev>         Raw block device to scan (mounted read-only)\n");
    printf("  -s, --scan-dir <path>      Specify local rootfs path to inspect\n");
    printf("  -p, --persistence-dir <dir>Write JSON+Markdown case reports to <dir>\n");
    printf("  -u, --update-rules         Regenerate rule files (scripts/update_rules.sh)\n");
    printf("  -x, --expert-firmware      CLI, as root: also scan UEFI variables for hidden code and\n");
    printf("                             dump the SPI flash read-only with flashrom (slower; off by default)\n");
    printf("  -q, --quarantine           CLI, with -p: copy flagged files into a password-locked ZIP (password\n");
    printf("                             \"infected\") under <dir>/quarantine for analysis elsewhere\n");
    printf("      --baseline <file>      CLI: also write the boot chain hashes (first 1 MiB, /boot, ESP,\n");
    printf("                             Windows core files) to <file>; run it on a known-good machine\n");
    printf("      --compare <file>       CLI: list what changed in the boot chain since that baseline\n");
    printf("      --bodyfile <file>      CLI: write a Sleuth Kit bodyfile of the scanned root to <file>,\n");
    printf("                             for a timeline with mactime(1)\n");
    printf("      --hashlist <file>      CLI: write SHA-256 of every executable file in the scanned root\n");
    printf("                             to <file> (sha256sum format), to check against NSRL\n");
    printf("      --volatility <file>    CLI: add Volatility 3 JSON output (vol -r json linux.malware.*)\n");
    printf("                             from the suspect's memory image; flagged rows are threats\n");
    printf("      --acquire <image>      CLI, with -t: first copy the raw device to <image> read-only,\n");
    printf("                             with its SHA-256 in <image>.sha256 and bad blocks in <image>.log\n");
    printf("      --undelete <dir>       CLI, with -t on an NTFS partition: copy deleted files into <dir>\n");
    printf("                             read-only, as <record>_<name>.recovered; not part of the verdict\n");
    printf("      --case-id <id>         With -p: report name and case ID (A-Z a-z 0-9 _ -; default CASE-<time>)\n");
    printf("      --examiner <name>      With -p: examiner on the report (default $USER)\n");
    printf("      --evidence-number <n>  With -p: exhibit or evidence tag on the report\n");
    printf("      --notes <text>         With -p: free-text notes on the report\n");
    printf("  -V, --verbose              Enable verbose/debug logging\n\n");
    printf("CLI exit codes:\n");
    printf("  0  CLEAN       every engine that applies ran and found nothing\n");
    printf("  1  THREATS     at least one finding is HIGH or CRITICAL\n");
    printf("  2  INCOMPLETE  an engine failed or was skipped, nothing ran, the scan could not start,\n");
    printf("                 the report could not be saved, or an option is wrong\n");
    printf("  3  SUSPICIOUS  findings, all MEDIUM or lower: check them against what the owner installed\n\n");
}

#define STORAGE_HELPER "/usr/local/sbin/bootle-storage"
#define PASSPHRASE_MAX 512

/* One line from stdin, never argv, so the passphrase stays out of ps and shell history. False if too long. */
static bool read_passphrase(char *buf, size_t len) {
    size_t n = 0;
    char c = 0;
    ssize_t r;
    while ((r = read(STDIN_FILENO, &c, 1)) == 1 && c != '\n') {
        if (n + 1 >= len) {
            c = 0;
            return false;
        }
        buf[n++] = c;
    }
    c = 0;
    if (r < 0) return false;
    if (n && buf[n - 1] == '\r') n--;
    buf[n] = '\0';
    return true;
}

/* --storage-status / --storage-unlock / --storage-lock: stdout carries only the JSON, errors go to stderr. */
static int run_storage(int action) {
    persistence_mgr_t p;
    if (persistence_init(&p, NULL) != BOOTLE_OK) return 1;
    bootle_error_t e = BOOTLE_OK;
    if (action == 'U' && p.state == PERSISTENCE_STATE_ABSENT) {
        fprintf(stderr, "bootle: no %s partition on the boot USB (create one with bootle-storage)\n", PERSISTENCE_PART_LABEL);
        return 1;
    }
    if (action == 'U' && p.state == PERSISTENCE_STATE_LOCKED) {
        char pass[PASSPHRASE_MAX + 1] = "";
        if (p.encrypted && !read_passphrase(pass, sizeof(pass))) {
            explicit_bzero(pass, sizeof(pass));
            fprintf(stderr, "bootle: cannot read the passphrase from stdin (one line, at most %d bytes)\n", PASSPHRASE_MAX);
            return 1;
        }
        e = persistence_unlock(&p, p.encrypted ? pass : NULL);
        explicit_bzero(pass, sizeof(pass));
    } else if (action == 'K') {
        e = persistence_lock(&p);
    }
    if (e != BOOTLE_OK) {
        fprintf(stderr, "bootle: cannot %s report storage on %s: %s\n", action == 'U' ? "unlock" : "lock", p.dev_path,
                e == BOOTLE_ERR_PERMISSION_DENIED ? (geteuid() ? "needs root" : "wrong passphrase")
                                                 : "mount or cryptsetup failed (busy?), see the log above");
        return 1;
    }
    char disk[PATH_MAX];
    bool can_create = p.state == PERSISTENCE_STATE_ABSENT && access(STORAGE_HELPER, X_OK) == 0 &&
                      persistence_find_boot_disk("/proc/self/mountinfo", "/sys", disk, sizeof(disk)) == BOOTLE_OK;
    persistence_write_status_json(stdout, &p, can_create);
    return fflush(stdout) == 0 ? 0 : 1;
}

/* --inspect-file: the Binary Inspector view of one file for bootle-gui; read-only, JSON on stdout. */
/* {"ok":false,"error":msg} on stdout; exit status 1. */
static int json_fail(const char *msg) {
    fputs("{\"ok\":false,\"error\":", stdout);
    json_write_string(stdout, msg);
    fputs("}\n", stdout);
    return 1;
}

static int run_assemble_raid(const char *dev) {
    if (strncmp(dev, "/dev/", 5) != 0 || strstr(dev, "..")) return json_fail("device must be a /dev path");
    char md[128];
    bootle_error_t e = disk_mdadm_assemble_ro(dev, md, sizeof(md));
    if (e == BOOTLE_ERR_PERMISSION_DENIED) return json_fail("must run as root");
    if (e == BOOTLE_ERR_NOT_FOUND) return json_fail("no RAID superblock found");
    if (e != BOOTLE_OK) return json_fail("read-only RAID assembly failed (see log)");
    fputs("{\"ok\":true,\"device\":", stdout);
    json_write_string(stdout, md);
    fputs("}\n", stdout);
    return 0;
}

static int run_close_luks(const char *name) {
    // A leading '-' would reach cryptsetup as an option.
    if (!name[0] || name[0] == '-' || strchr(name, '/') || strstr(name, "..")) return json_fail("invalid mapper name");
    bootle_error_t e = disk_luks_close(name);
    if (e == BOOTLE_ERR_INVALID_ARG) return json_fail("invalid mapper name");
    if (e == BOOTLE_ERR_PERMISSION_DENIED) return json_fail("must run as root");
    if (e != BOOTLE_OK) return json_fail("cryptsetup close failed (unmount it first; see log)");
    puts("{\"ok\":true}");
    return 0;
}

/* Into <-p dir>/rules, else the mounted report storage's rules/ (on the search path), else /tmp/bootle_rules. */
static int run_import_rules(const char *src, const char *persist_dir) {
    char dst[PATH_MAX];
    persistence_mgr_t p;
    if (persist_dir[0]) snprintf(dst, sizeof(dst), "%s/rules", persist_dir);
    else if (persistence_init(&p, NULL) == BOOTLE_OK && persistence_is_unlocked(&p))
        snprintf(dst, sizeof(dst), "%s/rules", p.mount_path);
    else snprintf(dst, sizeof(dst), "/tmp/bootle_rules");
    int n = 0;
    char why[640];
    if (rules_import_verified_dir(src, dst, &n, why, sizeof(why)) != BOOTLE_OK) return json_fail(why);
    printf("{\"ok\":true,\"imported\":%d,\"dest\":", n);
    json_write_string(stdout, dst);
    fputs("}\n", stdout);
    return 0;
}

static int run_inspect_file(const char *path, uint64_t offset) {
    inspect_sample_t *s = malloc(sizeof(*s));
    // Hash as far as a scan does, so sha256 matches the finding's hash; only the first 256 KiB are kept.
    bootle_error_t e = s ? inspect_capture_at(NULL, path, offset, QUARANTINE_MAX_ITEM, s) : BOOTLE_ERR_OUT_OF_MEMORY;
    if (e != BOOTLE_OK) {
        fprintf(stderr, "bootle: cannot inspect %s: %s\n", path,
                e == BOOTLE_ERR_IO ? "not a readable regular file or block device" : "out of memory or bad path");
        free(s);
        return 1;
    }
    inspect_write_json(s, stdout);
    free(s);
    return fflush(stdout) == 0 ? 0 : 1;
}

/* Decimal in [lo, hi], or 0 when s is not one. */
static unsigned long parse_range(const char *s, unsigned long lo, unsigned long hi) {
    char *rest = NULL;
    errno = 0;
    unsigned long v = strtoul(s, &rest, 10);
    if (!isdigit((unsigned char)s[0]) || *rest || errno == ERANGE || v < lo || v > hi) return 0;
    return v;
}

/* --disk-map / --ram-map: the block health grid for bootle-gui; JSON on stdout, reasons on stderr. */
static int run_health_map(const char *disk, const char *ram, const char *cells_arg, bool full) {
    unsigned long cells = HEALTH_MAP_CELLS_DEFAULT;
    if (disk && ram) {
        fprintf(stderr, "bootle: give --disk-map or --ram-map, not both\n");
        return 1;
    }
    if (full && !disk) {
        fprintf(stderr, "bootle: --map-full needs --disk-map\n");
        return 1;
    }
    if (cells_arg && !(cells = parse_range(cells_arg, HEALTH_MAP_CELLS_MIN, HEALTH_MAP_CELLS_MAX))) {
        fprintf(stderr, "bootle: --map-cells: not a number in 16..1024: %s\n", cells_arg);
        return 1;
    }
    int rc = 1;
    if (disk) {
        health_disk_map_t *m = malloc(sizeof(*m));
        if (m && health_map_disk_scan(disk, (unsigned)cells, full, m) == 0) {
            health_map_disk_write_json(m, disk, full, stdout);
            rc = 0;
        } else {
            fprintf(stderr, "bootle: --disk-map %s: %s\n", disk,
                    errno == EINVAL ? "not a regular file or block device" : strerror(errno));
        }
        free(m);
    } else {
        unsigned long mib = parse_range(ram, HEALTH_MAP_RAM_MIB_MIN, HEALTH_MAP_RAM_MIB_MAX);
        health_ram_map_t *m = mib ? malloc(sizeof(*m)) : NULL;
        if (!mib) {
            fprintf(stderr, "bootle: --ram-map: not a number of MiB in 4..2048: %s\n", ram);
        } else if (m && health_map_ram_scan(mib, (unsigned)cells, NULL, NULL, m) == 0) {
            health_map_ram_write_json(m, stdout);
            rc = 0;
        } else {
            fprintf(stderr, "bootle: --ram-map: %s\n", strerror(errno));
        }
        free(m);
    }
    return rc == 0 && fflush(stdout) == 0 ? 0 : 1;
}

static void scan_progress(int step, int total, const char *msg, void *user) {
    (void)user;
    LOG_INFO("[%d/%d] Running %s engine", step, total, msg);
}

/* Pick the target: -t, else -s alone, else the first auto-discovered partition marked is_target. */
static bool resolve_target(bootle_context_t *ctx) {
    if (ctx->target_dev[0] || ctx->target_rootfs[0]) return true;
    disk_discovery_result_t *res = calloc(1, sizeof(*res));
    if (!res) return false;
    bool found = false;
    if (disk_discover_partitions(res, ctx->mock_drives) == BOOTLE_OK) {
        for (int i = 0; i < res->count; i++) {
            if (res->partitions[i].is_target) {
                snprintf(ctx->target_dev, sizeof(ctx->target_dev), "%.127s", res->partitions[i].dev_path);
                found = true;
                break;
            }
        }
    }
    free(res);
    return found;
}

/* vol: rows from ingest_volatility (-1 unreadable), ignored without --volatility. False when any report was not written. */
static bool write_reports(const bootle_context_t *ctx, const forensic_scan_report_t *rep, const char *dir, int vol) {
    forensic_case_summary_t sum;
    forensic_scan_fill_case_summary(rep, ctx->case_id[0] ? ctx->case_id : NULL, ctx->examiner[0] ? ctx->examiner : NULL, &sum);
    snprintf(sum.evidence_number, sizeof(sum.evidence_number), "%s", ctx->evidence_number);
    snprintf(sum.notes, sizeof(sum.notes), "%s", ctx->notes);
    if (ctx->volatility_in[0]) {
        snprintf(sum.volatility_file, sizeof(sum.volatility_file), "%.127s", ctx->volatility_in);
        sum.volatility_rows = vol;
        // Same rule as the exit status: memory evidence of a threat wins, unreadable input is a coverage gap.
        if (vol > 0) snprintf(sum.verdict, sizeof(sum.verdict), "THREATS");
        else if (vol < 0 && strcmp(sum.verdict, "CLEAN") == 0) snprintf(sum.verdict, sizeof(sum.verdict), "INCOMPLETE");
    }

    static const struct {
        bootle_error_t (*gen)(const forensic_case_summary_t *, const char *, char *, size_t);
        const char *label, *name;
    } REPORTS[] = {
        {case_report_generate_json, "JSON report:     ", "JSON"},
        {case_report_generate_markdown, "Markdown report: ", "Markdown"},
        {case_report_generate_html, "HTML report:     ", "HTML"},
    };
    bool ok = true;
    for (size_t i = 0; i < sizeof(REPORTS) / sizeof(REPORTS[0]); i++) {
        char path[512];
        bootle_error_t e = REPORTS[i].gen(&sum, dir, path, sizeof(path));
        if (e == BOOTLE_OK) printf("%s%s\n", REPORTS[i].label, path);
        else {
            fprintf(stderr, "Failed to write %s report to %s (error %d)\n", REPORTS[i].name, dir, e);
            ok = false;
        }
    }
    return ok;
}

#define VOL_MAX_BYTES (64u * 1024u * 1024u)
#define VOL_SHOW 20

/* Volatility 3 JSON from a memory image of the suspect host: flagged rows count as threats.
 * Returns rows flagged, or -1 if the file is unreadable or not Volatility JSON. */
static int ingest_volatility(const char *path) {
    FILE *fp = fopen_regular(path);
    char *buf = fp ? malloc(VOL_MAX_BYTES + 1) : NULL;
    size_t len = buf ? fread(buf, 1, VOL_MAX_BYTES + 1, fp) : 0;
    bool bad = !buf || ferror(fp) || len > VOL_MAX_BYTES;
    if (fp) fclose(fp);
    volatility_row_t rows[VOL_SHOW];
    int n = 0;
    if (bad || rules_parse_volatility(buf, len, rows, VOL_SHOW, &n) != BOOTLE_OK) {
        free(buf);
        fprintf(stderr, "Cannot read %s as Volatility 3 JSON (run vol with -r json)\n", path);
        return -1;
    }
    free(buf);
    printf("\nVolatility: %d suspicious row(s) in %s\n", n, path);
    for (int i = 0; i < n && i < VOL_SHOW; i++) printf("  %s\n", rows[i].detail);
    if (n > VOL_SHOW) printf("  ... %d more\n", n - VOL_SHOW);
    if (n) printf("  Memory evidence: exit status is THREATS whatever the disk verdict above\n");
    return n;
}

/* Host-machine checks like firmware_audit, so they are reported but never change the verdict. */
static void run_expert_firmware(const char *dir) {
    printf("\nExpert firmware (this machine, not part of the verdict)\n");
    fw_hv_report_t hv;
    firmware_hv_probe(NULL, &hv);
    switch (firmware_hv_classify(&hv)) {
    case FW_HV_ANNOUNCED:
        printf("Hypervisor: running inside a VM (%s); expected in VirtualBox, QEMU or VMware\n",
               hv.vendor[0] ? hv.vendor : hv.sys_type[0] ? hv.sys_type : "CPUID hypervisor bit");
        break;
    case FW_HV_HIDDEN:
        printf("Hypervisor: SUSPICIOUS (medium): none announced, but CPUID takes %u ticks (bare metal stays under %u); "
               "a firmware implant may be running Bootle inside a hidden hypervisor. Re-run to confirm\n",
               hv.cpuid_ticks, FW_HV_SLOW_TICKS);
        break;
    case FW_HV_NONE:
        if (hv.cpuid_ticks) printf("Hypervisor: none seen (CPUID %u ticks)\n", hv.cpuid_ticks);
        else printf("Hypervisor: not checked on this CPU type\n");
        break;
    }
    fw_nvram_report_t *nv = calloc(1, sizeof(*nv));
    if (!nv) {
        LOG_ERROR("Out of memory allocating NVRAM report");
        return;
    }
    if (firmware_nvram_scan(NULL, nv) != BOOTLE_OK) {
        printf("NVRAM: no UEFI variables to scan (BIOS boot, or efivarfs not mounted)\n");
    } else {
        printf("NVRAM: %d variable(s) read, %d unreadable, %d suspicious\n", nv->vars_scanned, nv->unreadable, nv->count);
        for (int i = 0; i < nv->count; i++)
            printf("  %s (%zu bytes): %s\n", nv->findings[i].name, nv->findings[i].size, nv->findings[i].reason);
    }
    free(nv);

    char image[600], hex[65];
    snprintf(image, sizeof(image), "%s/spi_flash.bin", dir[0] ? dir : "/tmp/bootle_spi");
    bool bios_only = false;
    struct stat st;
    // No -p: a root-owned 0700 dir, so no other user can pre-plant a symlink at the dump path.
    if (!dir[0] && (disk_ensure_private_dir("/tmp/bootle_spi") != BOOTLE_OK ||
                    (unlink(image) != 0 && errno != ENOENT) || lstat(image, &st) == 0 || errno != ENOENT)) {
        printf("SPI flash: refusing unsafe dump path %s\n", image);
        return;
    }
    bootle_error_t e = firmware_spi_dump(image, hex, &bios_only);
    if (e == BOOTLE_OK)
        printf("SPI flash: saved %s%s\n  SHA-256 %s\n  Compare it with the vendor's firmware image for this model.\n", image,
               bios_only ? " (BIOS region only: the chipset locks the rest)" : "", hex);
    if (e == BOOTLE_OK) {
        fw_spi_report_t spi;
        if (firmware_spi_analyze(image, &spi) == BOOTLE_OK) {
            printf("  %d firmware volume(s), %d/%d LZMA section(s) inflated, %d PE image(s)\n", spi.volumes,
                   spi.lzma_inflated, spi.lzma_sections, spi.pe_images);
            if (spi.windows_pe)
                printf("  SUSPICIOUS (medium): %d Windows executable(s) inside the firmware; implants drop OS payloads "
                       "this way (some vendor tools do too)\n", spi.windows_pe);
            if (spi.descriptor_writable == 1)
                printf("  Flash descriptor is writable by the host CPU: malware can unlock the ME region "
                       "(fwupd Spi.Descriptor)\n");
            else if (spi.descriptor_writable == 0)
                printf("  Flash descriptor is read-only to the host CPU\n");
            for (int i = 0; i < spi.yara_count; i++)
                printf("  %s (%s): %s\n", spi.yara[i].rule, bootle_severity_str(spi.yara[i].severity),
                       spi.yara[i].description);
        }
    }
    else if (e == BOOTLE_ERR_NOT_FOUND)
        printf("SPI flash: flashrom is not installed\n");
    else
        printf("SPI flash: flashrom could not read the chip (needs root and iomem=relaxed; some chipsets block reads)\n");
}

static int run_cli(bootle_context_t *ctx) {
    LOG_INFO("Bootle CLI Mode initialized (Version: %s)", BOOTLE_VERSION_STRING);
    if (ctx->acquire_out[0]) {  // image before the scan mounts anything
        if (!ctx->target_dev[0]) {
            LOG_ERROR("--acquire needs -t <dev>: the device to image");
            return EXIT_INCOMPLETE;
        }
        disk_image_result_t img;
        bootle_error_t ie = disk_image_acquire(ctx->target_dev, ctx->acquire_out, &img);
        if (ie != BOOTLE_OK) {
            LOG_ERROR("Imaging %s to %s failed (%d); an existing image is never overwritten", ctx->target_dev,
                      ctx->acquire_out, ie);
            return EXIT_INCOMPLETE;
        }
        printf("Image: %s, %llu bytes, SHA-256 %s", ctx->acquire_out, (unsigned long long)img.bytes, img.sha256);
        if (img.bad_bytes) printf(", %llu unreadable bytes zero-filled (see %s.log)", (unsigned long long)img.bad_bytes,
                                  ctx->acquire_out);
        printf("\n");
    }
    if (ctx->undelete_out[0]) {  // raw MFT read, before any mount
        ntfs_undelete_result_t ur;
        bootle_error_t ue = ctx->target_dev[0] ? ntfs_undelete(ctx->target_dev, ctx->undelete_out, &ur) : BOOTLE_ERR_INVALID_ARG;
        if (ue == BOOTLE_OK)
            printf("Undelete: %llu MFT records, %llu deleted files, %llu recovered to %s, %llu skipped\n",
                   (unsigned long long)ur.records, (unsigned long long)ur.deleted, (unsigned long long)ur.recovered,
                   ctx->undelete_out, (unsigned long long)ur.skipped);
        else
            fprintf(stderr, "Undelete failed (%d): needs -t <NTFS partition> and an existing folder off that device\n", ue);
    }
    if (!resolve_target(ctx)) {
        LOG_ERROR("No scan target: pass -t <dev> or -s <dir> (auto-discovery found no target partition)");
        return EXIT_INCOMPLETE;
    }
    char qdir[600] = "";
    if (ctx->quarantine) {
        if (!ctx->persistence_dir[0]) {
            LOG_ERROR("-q needs -p <dir>: the quarantine archive is written under <dir>/quarantine");
            return EXIT_INCOMPLETE;
        }
        snprintf(qdir, sizeof(qdir), "%s/quarantine", ctx->persistence_dir);
        if (disk_ensure_report_dir(qdir) != BOOTLE_OK) {
            LOG_ERROR("Unsafe or unusable quarantine directory %s", qdir);
            return EXIT_INCOMPLETE;
        }
    }
    bool want_hashes = ctx->baseline_out[0] || ctx->baseline_in[0];
    baseline_t *old = ctx->baseline_in[0] ? calloc(1, sizeof(*old)) : NULL;
    baseline_t *cur = want_hashes ? calloc(1, sizeof(*cur)) : NULL;
    forensic_scan_report_t *rep = calloc(1, sizeof(*rep));
    if (!rep || (want_hashes && !cur) || (ctx->baseline_in[0] && !old)) {
        LOG_ERROR("Out of memory allocating scan report");
        free(rep), free(cur), free(old);
        return EXIT_INCOMPLETE;
    }
    if (old) {
        bootle_error_t le = baseline_load(ctx->baseline_in, old);
        if (le != BOOTLE_OK) {
            LOG_ERROR("Cannot read baseline %s: %s", ctx->baseline_in,
                      le == BOOTLE_ERR_CORRUPT_DATA ? "not a Bootle baseline file" : "unreadable");
            free(rep), free(cur), free(old);
            return EXIT_INCOMPLETE;
        }
    }
    forensic_scan_set_baseline(cur);
    forensic_scan_set_bodyfile(ctx->bodyfile_out[0] ? ctx->bodyfile_out : NULL);
    forensic_scan_set_hashlist(ctx->hashlist_out[0] ? ctx->hashlist_out : NULL);
    bootle_error_t e = forensic_scan_run(ctx->target_dev[0] ? ctx->target_dev : NULL,
                                        ctx->target_rootfs[0] ? ctx->target_rootfs : NULL,
                                        NULL, qdir[0] ? qdir : NULL, scan_progress, NULL, rep);
    forensic_scan_set_baseline(NULL);
    forensic_scan_set_bodyfile(NULL);
    forensic_scan_set_hashlist(NULL);
    if (e != BOOTLE_OK) {
        LOG_ERROR("Scan could not run (error %d)", e);
        free(rep), free(cur), free(old);
        return EXIT_INCOMPLETE;
    }

    printf("\nTarget: %s  Root: %s\n\n", rep->target_dev[0] ? rep->target_dev : "(none)", rep->scan_root);
    printf("%-12s | %-8s | %-7s | %s\n", "Module", "Status", "Threats", "Note");
    printf("-------------+----------+---------+------------------------------\n");
    for (int i = 0; i < SCAN_MOD_COUNT; i++) {
        printf("%-12s | %-8s | %7d | %s\n", forensic_scan_module_name((scan_module_id_t)i),
               forensic_scan_status_str(rep->status[i]), forensic_scan_module_threats(rep, (scan_module_id_t)i),
               rep->note[i]);
    }
    printf("\nVerdict: %s\n", forensic_scan_verdict_str(rep->verdict));
    if (rep->verdict == SCAN_VERDICT_CLEAN)
        printf("CLEAN means no known threat in the disk parts above; it does not clear the firmware.\n");
    if (rep->firmware_ran) {
        printf("\nHost firmware (this machine, not part of the verdict)\n");
        printf("%-30s | %-7s | %s\n", "Check", "Result", "Detail");
        for (int i = 0; i < FW_CHECK_COUNT; i++) {
            printf("%-30s | %-7s | %s\n", firmware_check_name((fw_check_id_t)i),
                   firmware_result_str(rep->firmware.checks[i].result), rep->firmware.checks[i].detail);
        }
        if (rep->firmware.chipset_unconfirmed) printf("\n%s", FW_CHIPSET_HELP);
    }

    if (rep->measured_note[0]) printf("\nMeasured boot (not part of the verdict): %s\n", rep->measured_note);

    if (rep->quarantine_zip[0])
        printf("\nQuarantine: %d file(s) in %s\n  Password \"infected\". Unpack only on an isolated analysis machine.\n",
               rep->quarantined, rep->quarantine_zip);
    else if (rep->quarantined < 0)
        printf("\nQuarantine: the archive could not be finished; see the log\n");

    if (cur && cur->truncated) printf("\nBaseline: more than %d boot files; the rest were not hashed\n", BASELINE_MAX);
    if (ctx->baseline_out[0]) {
        if (baseline_write(cur, ctx->baseline_out) == BOOTLE_OK)
            printf("\nBaseline: %d boot file hash(es) written to %s\n", cur->count, ctx->baseline_out);
        else
            fprintf(stderr, "Failed to write baseline %s\n", ctx->baseline_out);
    }
    if (ctx->bodyfile_out[0]) {
        if (rep->bodyfile_written)
            printf("\nBodyfile: %s timeline written to %s (mactime -b %s)\n", rep->scan_root, ctx->bodyfile_out,
                   ctx->bodyfile_out);
        else
            fprintf(stderr, "Failed to write bodyfile %s\n", ctx->bodyfile_out);
    }
    if (ctx->hashlist_out[0]) {
        if (rep->hashlist_written)
            printf("\nHash list: SHA-256 of %s executables written to %s\n", rep->scan_root, ctx->hashlist_out);
        else
            fprintf(stderr, "Failed to write hash list %s\n", ctx->hashlist_out);
    }
    if (old) {
        printf("\nBoot chain since baseline %s\n", ctx->baseline_in);
        int n = baseline_compare(old, cur, stdout);
        if (n == 0 && (old->truncated || cur->truncated))
            printf("  no change in the %d file(s) recorded; the baseline is capped at %d, so files past it were not compared\n",
                   cur->count, BASELINE_MAX);
        else if (n == 0) printf("  no change (%d file(s) compared)\n", cur->count);
        else printf("  %d change(s): expected after an OS or boot loader update, suspicious otherwise\n", n);
    }
    free(cur), free(old);

    if (ctx->expert_firmware) run_expert_firmware(ctx->persistence_dir);
    int v = ctx->volatility_in[0] ? ingest_volatility(ctx->volatility_in) : 0;  // before the reports, which carry it
    bool saved = !ctx->persistence_dir[0] || write_reports(ctx, rep, ctx->persistence_dir, v);

    int code = rep->verdict == SCAN_VERDICT_CLEAN ? EXIT_CLEAN
             : rep->verdict == SCAN_VERDICT_THREATS ? EXIT_THREATS
             : rep->verdict == SCAN_VERDICT_SUSPICIOUS ? EXIT_SUSPICIOUS : EXIT_INCOMPLETE;
    free(rep);
    if (v > 0) code = EXIT_THREATS;
    else if ((v < 0 || !saved) && code == EXIT_CLEAN) code = EXIT_INCOMPLETE;
    if (!saved) {
        fflush(stdout);
        fprintf(stderr, "The case report was NOT saved to %s\n", ctx->persistence_dir);
    }
    return code;
}

static void print_dry_run(const bootle_context_t *ctx) {
    printf("Dry-run: no disk will be touched.\n");
    if (ctx->target_dev[0]) printf("  Target device : %s\n", ctx->target_dev);
    else if (ctx->target_rootfs[0]) printf("  Target device : (none, rootfs only)\n");
    else printf("  Target device : auto-discover first target partition%s\n", ctx->mock_drives ? " (mock drives included)" : "");
    if (ctx->target_rootfs[0]) printf("  Rootfs        : %s\n", ctx->target_rootfs);
    else printf("  Rootfs        : device mounted read-only at /tmp/bootle_scan_target\n");
    printf("  ESP           : %s/boot/efi, else auto-discover on the target's disk (mounted read-only at /tmp/bootle_esp_target)\n",
           ctx->target_rootfs[0] ? ctx->target_rootfs : "/tmp/bootle_scan_target");
    printf("  Modules       :");
    for (int i = 0; i < SCAN_MOD_COUNT; i++) printf(" %s%s", forensic_scan_module_name((scan_module_id_t)i), i + 1 < SCAN_MOD_COUNT ? "," : "\n");
    printf("  Firmware      : Secure Boot keys, dbx and DMA protection of this machine (device mode only)\n");
    printf("  Expert fw     : %s\n", ctx->expert_firmware ? "NVRAM scan and read-only SPI flash dump (CLI, root)" : "off");
    printf("  Quarantine    : %s\n", ctx->quarantine ? "flagged files to <report dir>/quarantine, password-locked ZIP" : "off");
    printf("  Report dir    : %s\n", ctx->persistence_dir[0] ? ctx->persistence_dir : "(none)");
}

int main(int argc, char *argv[]) {
    bootle_context_t ctx = {.mode = BOOTLE_MODE_TUI};
    const char *no_mouse = getenv("BOOTLE_NO_MOUSE");
    ctx.no_mouse = no_mouse && strcmp(no_mouse, "1") == 0;
    bool list_drives = false;
    int storage = 0;
    const char *inspect_file = NULL;
    const char *inspect_offset = NULL;
    const char *disk_map = NULL;
    const char *ram_map = NULL;
    const char *map_cells = NULL;
    bool map_full = false;
    const char *assemble_raid = NULL;
    const char *close_luks = NULL;
    const char *import_rules = NULL;

    static struct option long_options[] = {
        {"help",            no_argument,       0, 'h'},
        {"version",         no_argument,       0, 'v'},
        {"cli",             no_argument,       0, 'c'},
        {"dry-run",         no_argument,       0, 'd'},
        {"mock-drives",     no_argument,       0, 'm'},
        {"target",          required_argument, 0, 't'},
        {"scan-dir",        required_argument, 0, 's'},
        {"persistence-dir", required_argument, 0, 'p'},
        {"update-rules",    no_argument,       0, 'u'},
        {"verbose",         no_argument,       0, 'V'},
        {"expert-firmware", no_argument,       0, 'x'},
        {"quarantine",      no_argument,       0, 'q'},
        {"baseline",        required_argument, 0, 'B'},
        {"compare",         required_argument, 0, 'C'},
        {"bodyfile",        required_argument, 0, 'F'},
        {"hashlist",        required_argument, 0, 'H'},
        {"volatility",      required_argument, 0, 'L'},
        {"acquire",         required_argument, 0, 'A'},
        {"undelete",        required_argument, 0, 'D'},
        {"case-id",         required_argument, 0, 'I'},
        {"examiner",        required_argument, 0, 'E'},
        {"evidence-number", required_argument, 0, 'N'},
        {"notes",           required_argument, 0, 'O'},
        {"no-mouse",        no_argument,       0, 'M'},
        {"expert",          no_argument,       0, 'X'},
        {"list-drives",     no_argument,       0, 'J'},
        {"storage-status",  no_argument,       0, 'S'},
        {"storage-unlock",  no_argument,       0, 'U'},
        {"storage-lock",    no_argument,       0, 'K'},
        {"inspect-file",    required_argument, 0, 256},
        {"inspect-offset",  required_argument, 0, 257},
        {"disk-map",        required_argument, 0, 258},
        {"ram-map",         required_argument, 0, 259},
        {"map-cells",       required_argument, 0, 260},
        {"map-full",        no_argument,       0, 261},
        {"assemble-raid",   required_argument, 0, 262},
        {"close-luks",      required_argument, 0, 263},
        {"import-rules",    required_argument, 0, 264},
        {0, 0, 0, 0}
    };

    /* Options that only copy their argument into a ctx field. */
    const struct { int opt; char *dst; size_t len; } str_opts[] = {
        {'t', ctx.target_dev, sizeof(ctx.target_dev)},
        {'s', ctx.target_rootfs, sizeof(ctx.target_rootfs)},
        {'p', ctx.persistence_dir, sizeof(ctx.persistence_dir)},
        {'B', ctx.baseline_out, sizeof(ctx.baseline_out)},
        {'C', ctx.baseline_in, sizeof(ctx.baseline_in)},
        {'F', ctx.bodyfile_out, sizeof(ctx.bodyfile_out)},
        {'H', ctx.hashlist_out, sizeof(ctx.hashlist_out)},
        {'L', ctx.volatility_in, sizeof(ctx.volatility_in)},
        {'A', ctx.acquire_out, sizeof(ctx.acquire_out)},
        {'D', ctx.undelete_out, sizeof(ctx.undelete_out)},
        {'I', ctx.case_id, sizeof(ctx.case_id)},
        {'E', ctx.examiner, sizeof(ctx.examiner)},
        {'N', ctx.evidence_number, sizeof(ctx.evidence_number)},
        {'O', ctx.notes, sizeof(ctx.notes)},
    };

    int opt;
    int option_index = 0;
    while ((opt = getopt_long(argc, argv, "hvcdmt:s:p:uVxq", long_options, &option_index)) != -1) {
        size_t k = 0;
        while (k < sizeof(str_opts) / sizeof(str_opts[0]) && str_opts[k].opt != opt) k++;
        if (k < sizeof(str_opts) / sizeof(str_opts[0])) {
            snprintf(str_opts[k].dst, str_opts[k].len, "%s", optarg);
            continue;
        }
        switch (opt) {
            case 'h':
                print_help(argv[0]);
                return 0;
            case 'v':
                printf("Bootle version %s (commit %s, built %s)\n",
                       BOOTLE_VERSION_STRING, BOOTLE_GIT_HASH, BOOTLE_BUILD_TIMESTAMP);
                return 0;
            case 'u':
                logger_init(LOG_LEVEL_INFO, NULL);
                LOG_INFO("Triggering Bootle forensic rules and DBX updater...");
                /* The generator and its sources live in the source tree, not on the live USB. */
                if (access("./scripts/update_rules.sh", X_OK) != 0) {
                    fprintf(stderr, "bootle: --update-rules needs the Bootle source tree: run it from the repository root.\n"
                                    "On the live USB, copy new rule files and their .sig signatures to /persistence/rules instead.\n");
                    logger_shutdown();
                    return 1;
                }
                int res = system("./scripts/update_rules.sh");
                logger_shutdown();
                if (res == -1 || !WIFEXITED(res)) return 1;
                return WEXITSTATUS(res);
            case 'c':
                if (ctx.mode != BOOTLE_MODE_DRY_RUN) ctx.mode = BOOTLE_MODE_CLI;   /* dry-run must never be upgraded */
                break;
            case 'd':
                ctx.mode = BOOTLE_MODE_DRY_RUN;
                break;
            case 'm':
                ctx.mock_drives = true;
                break;
            case 'V':
                ctx.verbose = true;
                break;
            case 'x':
                ctx.expert_firmware = true;
                break;
            case 'q':
                ctx.quarantine = true;
                break;
            case 'M':
                ctx.no_mouse = true;
                break;
            case 'X':
                ctx.start_expert = true;
                break;
            case 'J':
                list_drives = true;
                break;
            case 'S':
            case 'U':
            case 'K':
                storage = opt;
                break;
            case 256:
                inspect_file = optarg;
                break;
            case 257:
                inspect_offset = optarg;
                break;
            case 258:
                disk_map = optarg;
                break;
            case 259:
                ram_map = optarg;
                break;
            case 260:
                map_cells = optarg;
                break;
            case 261:
                map_full = true;
                break;
            case 262:
                assemble_raid = optarg;
                break;
            case 263:
                close_luks = optarg;
                break;
            case 264:
                import_rules = optarg;
                break;
            default:
                print_help(argv[0]);
                return EXIT_INCOMPLETE; /* 1 means THREATS */
        }
    }

    if (list_drives) { /* for bootle-gui: stdout carries only the JSON, logs go to stderr */
        disk_discovery_result_t *res = calloc(1, sizeof(*res));
        if (!res) return 2;
        if (disk_discover_partitions(res, ctx.mock_drives) != BOOTLE_OK) res->count = 0;
        pane_write_drives_json(stdout, res);
        free(res);
        return fflush(stdout) == 0 ? 0 : 2;
    }

    /* After the loop, so -p counts wherever it appears. stdout carries only the JSON. */
    if (assemble_raid) return run_assemble_raid(assemble_raid);
    if (close_luks) return run_close_luks(close_luks);
    if (import_rules) return run_import_rules(import_rules, ctx.persistence_dir);

    if (disk_map || ram_map) return run_health_map(disk_map, ram_map, map_cells, map_full);
    if (map_full || map_cells) {
        fprintf(stderr, "bootle: --map-full and --map-cells need --disk-map or --ram-map\n");
        return 1;
    }
    if (storage) return run_storage(storage);
    if (inspect_offset && !inspect_file) {
        fprintf(stderr, "bootle: --inspect-offset needs --inspect-file\n");
        return 1;
    }
    if (inspect_file) {
        uint64_t offset = 0;
        if (inspect_offset) {
            char *rest = NULL;
            errno = 0;
            unsigned long long v = strtoull(inspect_offset, &rest, 0);
            // strtoull takes "-1" as ULLONG_MAX and skips spaces: only digits are an offset.
            if (!isdigit((unsigned char)inspect_offset[0]) || *rest || errno == ERANGE) {
                fprintf(stderr, "bootle: --inspect-offset: not a byte offset: %s\n", inspect_offset);
                return 1;
            }
            offset = v;
        }
        return run_inspect_file(inspect_file, offset);
    }

    logger_init(ctx.verbose ? LOG_LEVEL_DEBUG : LOG_LEVEL_INFO, NULL);
    // On the report partition when it is mounted (also after a later F4 unlock), else in RAM.
    logger_install_crash_handler(BOOTLE_VERSION_STRING " (" BOOTLE_GIT_HASH ")",
                                 DEFAULT_PERSISTENCE_MOUNT "/logs/bootle-crash.txt", "/tmp/bootle-crash.txt");
    int rc;
    if (ctx.mode == BOOTLE_MODE_DRY_RUN) {
        LOG_INFO("Bootle Engine initialized (Version: %s, Mode: Dry-Run)", BOOTLE_VERSION_STRING);
        print_dry_run(&ctx);
        rc = 0;
    } else if (ctx.mode == BOOTLE_MODE_CLI) {
        rc = run_cli(&ctx);
    } else {
        rc = tui_app_run(&ctx);
    }
    logger_shutdown();
    return rc;
}
