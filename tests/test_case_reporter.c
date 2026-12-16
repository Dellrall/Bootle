/**
 * @file test_case_reporter.c
 * @brief Unit tests for forensic case report generation (JSON, Markdown & HTML).
 */
#include "test_framework.h"
#include "case_reporter.h"
#include "forensic_scan.h"
#include "crypto_utils.h"
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <sys/stat.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static char g_dir[] = "/tmp/test_bootle_cases_XXXXXX";

static void fill_summary(forensic_case_summary_t *sum, const char *case_id) {
    memset(sum, 0, sizeof(*sum));
    snprintf(sum->case_id, sizeof(sum->case_id), "%s", case_id);
    snprintf(sum->timestamp, sizeof(sum->timestamp), "2026-09-01 23:30:00 UTC");
    snprintf(sum->target_disk, sizeof(sum->target_disk), "/dev/nvme0n1p2");
    snprintf(sum->target_fs, sizeof(sum->target_fs), "ext4");
    snprintf(sum->examiner, sizeof(sum->examiner), "Unit Test Examiner");
    sum->mbr_threats_count = 1;
    sum->total_threats = 1;
    snprintf(sum->highest_severity, sizeof(sum->highest_severity), "CRITICAL");
    snprintf(sum->verdict, sizeof(sum->verdict), "THREATS");
    for (int i = 0; i < SCAN_MOD_COUNT; i++) snprintf(sum->module_status[i], sizeof(sum->module_status[i]), "OK");
    snprintf(sum->module_status[SCAN_MOD_PKG], sizeof(sum->module_status[SCAN_MOD_PKG]), "SKIPPED");
}

static void slurp(const char *path, char *buf, size_t size) {
    buf[0] = '\0';
    FILE *fp = fopen(path, "r");
    if (!fp) return;
    size_t n = fread(buf, 1, size - 1, fp);
    buf[n] = '\0';
    fclose(fp);
}

static void test_report_generation(void) {
    TEST_START("test_report_generation");
    forensic_case_summary_t sum;
    fill_summary(&sum, "TEST-CASE-001");

    char json_path[512];
    ASSERT_INT_EQ(case_report_generate_json(&sum, g_dir, json_path, sizeof(json_path)), BOOTLE_OK, "JSON generation must return BOOTLE_OK");
    ASSERT_TRUE(strstr(json_path, "case_TEST-CASE-001.json") != NULL, "JSON filename must match Case ID");
    char buf[4096];
    slurp(json_path, buf, sizeof(buf));
    ASSERT_TRUE(strstr(buf, "\"verdict\":\"THREATS\"") != NULL, "JSON must carry the verdict");
    ASSERT_TRUE(strstr(buf, "\"Packages\":\"SKIPPED\"") != NULL, "JSON must carry per-module status");

    char md_path[512];
    ASSERT_INT_EQ(case_report_generate_markdown(&sum, g_dir, md_path, sizeof(md_path)), BOOTLE_OK, "Markdown generation must return BOOTLE_OK");
    slurp(md_path, buf, sizeof(buf));
    ASSERT_TRUE(strstr(buf, "| Packages | 0 | `SKIPPED` |") != NULL, "Markdown must show module status");
    ASSERT_TRUE(strstr(buf, "| MBR/VBR | 1 | `OK` |") != NULL, "Markdown must show per-engine threat counts");
    ASSERT_TRUE(strstr(buf, "**Verdict:** `THREATS`") != NULL, "Markdown must show the verdict");
    char seal_path[600];
    snprintf(seal_path, sizeof(seal_path), "%s.sha256", md_path);
    slurp(seal_path, buf, sizeof(buf));
    ASSERT_TRUE(strstr(buf, "  case_TEST-CASE-001.md\n") != NULL && !strchr(buf, '/'),
                "Seal names the bare file so sha256sum -c works from the cases directory");

    char seal[65];
    ASSERT_INT_EQ(case_report_sign_and_seal(md_path, seal), BOOTLE_OK, "Seal computation must return BOOTLE_OK");
    ASSERT_TRUE(strlen(seal) == 64, "SHA-256 seal must be 64 characters");
    TEST_PASS("test_report_generation");
}

/* Each finding and each module's reason (the NTFS mount error) must reach both reports, not only the counts. */
static void test_findings_and_notes_listed(void) {
    TEST_START("test_findings_and_notes_listed");
    forensic_scan_report_t *r = calloc(1, sizeof(*r));
    ASSERT_TRUE(r != NULL, "alloc");
    r->mbr.threats_detected = 1;
    snprintf(r->mbr.findings[0].threat_name, sizeof(r->mbr.findings[0].threat_name), "Rovnix VBR");
    snprintf(r->mbr.findings[0].target_device, sizeof(r->mbr.findings[0].target_device), "/dev/sda");
    snprintf(r->mbr.findings[0].rule_id, sizeof(r->mbr.findings[0].rule_id), "MBR_ROVNIX");
    r->mbr.findings[0].severity = SEVERITY_HIGH;
    forensic_case_summary_t sum;
    fill_summary(&sum, "TEST-FINDINGS");
    sum.scan = r;
    snprintf(sum.module_note[SCAN_MOD_KERNEL], sizeof(sum.module_note[0]), "NTFS not mounted (Invalid argument)");

    char path[512], buf[8192];
    ASSERT_INT_EQ(case_report_generate_json(&sum, g_dir, path, sizeof(path)), BOOTLE_OK, "JSON");
    slurp(path, buf, sizeof(buf));
    ASSERT_TRUE(strstr(buf, "\"findings\":[{\"engine\":\"MBR/VBR\",\"severity\":\"HIGH\",\"name\":\"Rovnix VBR\"") != NULL,
                "JSON lists the finding");
    ASSERT_TRUE(strstr(buf, "\"NTFS not mounted (Invalid argument)\"") != NULL, "JSON carries the module note");
    ASSERT_INT_EQ(case_report_generate_markdown(&sum, g_dir, path, sizeof(path)), BOOTLE_OK, "Markdown");
    slurp(path, buf, sizeof(buf));
    ASSERT_TRUE(strstr(buf, "## Findings") != NULL && strstr(buf, "1. **HIGH** MBR/VBR: `Rovnix VBR`") != NULL,
                "Markdown lists the finding");
    ASSERT_TRUE(strstr(buf, "`NTFS not mounted (Invalid argument)` |") != NULL, "Markdown carries the module note");
    free(r);
    TEST_PASS("test_findings_and_notes_listed");
}

static void test_report_signature(void) {
    TEST_START("test_report_signature");
    forensic_case_summary_t sum;
    fill_summary(&sum, "SIG-1");
    char path[512], sig_path[600], pub_path[600];
    ASSERT_INT_EQ(case_report_generate_json(&sum, g_dir, path, sizeof(path)), BOOTLE_OK, "JSON generation must succeed");
    snprintf(sig_path, sizeof(sig_path), "%s.sig", path);
    snprintf(pub_path, sizeof(pub_path), "%s/bootle_report_key.pub", g_dir);

    unsigned char sig[64], data[4096];
    FILE *fp = fopen(sig_path, "rb");
    ASSERT_TRUE(fp && fread(sig, 1, sizeof(sig), fp) == sizeof(sig), "Signature file holds 64 bytes");
    fclose(fp);
    fp = fopen(path, "rb");
    size_t len = fp ? fread(data, 1, sizeof(data), fp) : 0;
    if (fp) fclose(fp);
    fp = fopen(pub_path, "r");
    EVP_PKEY *pub = fp ? PEM_read_PUBKEY(fp, NULL, NULL, NULL) : NULL;
    if (fp) fclose(fp);
    ASSERT_TRUE(pub != NULL, "Public key written beside the report");

    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    bool good = EVP_DigestVerifyInit(ctx, NULL, NULL, NULL, pub) == 1 && EVP_DigestVerify(ctx, sig, 64, data, len) == 1;
    data[0] ^= 1;  /* one flipped bit in the report must fail */
    bool forged = EVP_DigestVerifyInit(ctx, NULL, NULL, NULL, pub) == 1 && EVP_DigestVerify(ctx, sig, 64, data, len) == 1;
    EVP_MD_CTX_free(ctx);
    EVP_PKEY_free(pub);
    ASSERT_TRUE(good, "Signature verifies against the published key");
    ASSERT_TRUE(!forged, "An edited report fails verification");

    char key_path[600];
    snprintf(key_path, sizeof(key_path), "%s/keys/report_ed25519.pem", g_dir);
    struct stat st;
    ASSERT_TRUE(stat(key_path, &st) == 0 && (st.st_mode & 077) == 0, "Private key is owner-only, outside the cases folder");
    TEST_PASS("test_report_signature");
}

static void test_json_and_markdown_escaping(void) {
    TEST_START("test_json_and_markdown_escaping");
    forensic_case_summary_t sum;
    fill_summary(&sum, "ESC-1");
    snprintf(sum.examiner, sizeof(sum.examiner), "a\"b\\c\nd|e`f");
    snprintf(sum.evidence_number, sizeof(sum.evidence_number), "EX-07");
    snprintf(sum.notes, sizeof(sum.notes), "seized|laptop");
    snprintf(sum.target_serial, sizeof(sum.target_serial), "S4EVNX0N");

    char path[512], buf[4096];
    ASSERT_INT_EQ(case_report_generate_json(&sum, g_dir, path, sizeof(path)), BOOTLE_OK, "JSON generation must succeed");
    slurp(path, buf, sizeof(buf));
    ASSERT_TRUE(strstr(buf, "\"examiner\":\"a\\\"b\\\\c\\nd|e`f\"") != NULL, "JSON must escape quote, backslash and newline");
    ASSERT_TRUE(strstr(buf, "\"evidence_number\":\"EX-07\",\"notes\":\"seized|laptop\"") != NULL, "JSON carries evidence number and notes");
    ASSERT_TRUE(strstr(buf, "\"target_serial\":\"S4EVNX0N\"") != NULL, "JSON carries the disk serial");

    ASSERT_INT_EQ(case_report_generate_markdown(&sum, g_dir, path, sizeof(path)), BOOTLE_OK, "Markdown generation must succeed");
    slurp(path, buf, sizeof(buf));
    ASSERT_TRUE(strstr(buf, "`a\"b\\c d\\|e'f`") != NULL, "Markdown cell must neutralise newline, pipe and backtick");
    ASSERT_TRUE(strstr(buf, "**Evidence number:** `EX-07`") != NULL && strstr(buf, "serial `S4EVNX0N`") != NULL,
                "Markdown carries evidence number and serial");
    TEST_PASS("test_json_and_markdown_escaping");
}

static void test_html_report(void) {
    TEST_START("test_html_report");
    forensic_scan_report_t *r = calloc(1, sizeof(*r));
    char *buf = malloc(65536);
    ASSERT_TRUE(r && buf, "alloc");
    r->mbr.threats_detected = 1;
    snprintf(r->mbr.findings[0].threat_name, sizeof(r->mbr.findings[0].threat_name), "<script>alert(1)</script>");
    snprintf(r->mbr.findings[0].target_device, sizeof(r->mbr.findings[0].target_device), "/dev/sda\"onload=\"x");
    snprintf(r->mbr.findings[0].rule_id, sizeof(r->mbr.findings[0].rule_id), "MBR_ROVNIX");
    r->mbr.findings[0].severity = SEVERITY_HIGH;
    forensic_case_summary_t sum;
    fill_summary(&sum, "HTML-1");
    sum.scan = r;
    sum.firmware_ran = true;
    for (int i = 0; i < FW_CHECK_COUNT; i++) sum.firmware.checks[i].result = FW_RESULT_PASS;
    sum.firmware.checks[FW_CHECK_SECURE_BOOT].result = FW_RESULT_FAIL;
    snprintf(sum.examiner, sizeof(sum.examiner), "<script>&\"'");
    snprintf(sum.notes, sizeof(sum.notes), "a<b>&c\"d'e");
    snprintf(sum.head_before, sizeof(sum.head_before), "aa");
    snprintf(sum.head_after, sizeof(sum.head_after), "bb");

    char path[512], sha[65], seal_path[600], sig_path[600], line[200];
    ASSERT_INT_EQ(case_report_generate_html(&sum, g_dir, path, sizeof(path)), BOOTLE_OK, "HTML generation");
    ASSERT_TRUE(strstr(path, "case_HTML-1.html") != NULL, "HTML filename matches the case ID");
    slurp(path, buf, 65536);
    ASSERT_TRUE(strstr(buf, "<script") == NULL && strstr(buf, "\"onload=\"") == NULL, "No raw tag or attribute breakout");
    ASSERT_TRUE(strstr(buf, "&lt;script&gt;&amp;&quot;&#39;") != NULL, "Examiner escaped");
    ASSERT_TRUE(strstr(buf, "a&lt;b&gt;&amp;c&quot;d&#39;e") != NULL, "Notes escaped");
    ASSERT_TRUE(strstr(buf, "&lt;script&gt;alert(1)&lt;/script&gt;") != NULL, "Finding name escaped");
    ASSERT_TRUE(strstr(buf, "http://") == NULL && strstr(buf, "https://") == NULL, "No external resources");
    ASSERT_TRUE(strstr(buf, "@media print") != NULL, "Print stylesheet present");
    ASSERT_TRUE(strstr(buf, "<span class=\"b v threats\">THREATS</span>") != NULL, "Verdict badge");
    ASSERT_TRUE(strstr(buf, "<span class=\"b high\">HIGH</span>") != NULL, "Severity badge");
    ASSERT_TRUE(strstr(buf, "<h2>Host firmware</h2>") != NULL && strstr(buf, "<span class=\"b fail\">fail</span>") != NULL,
                "Firmware table rendered");
    ASSERT_TRUE(strstr(buf, "CHANGED") != NULL, "Before/after proof shown");

    snprintf(seal_path, sizeof(seal_path), "%s.sha256", path);
    snprintf(sig_path, sizeof(sig_path), "%s.sig", path);
    slurp(seal_path, line, sizeof(line));
    ASSERT_TRUE(sha256_file_hex(path, sha) && strncmp(line, sha, 64) == 0 && strstr(line, "  case_HTML-1.html\n") != NULL,
                "Seal matches the report");
    struct stat st;
    ASSERT_TRUE(stat(sig_path, &st) == 0 && st.st_size == 64, "64-byte Ed25519 signature written");

    ASSERT_INT_EQ(case_report_generate_html(&sum, g_dir, path, sizeof(path)), BOOTLE_ERR_IO, "Existing HTML report kept");
    char link[512], victim[512];
    snprintf(victim, sizeof(victim), "%s/html_victim", g_dir);
    snprintf(link, sizeof(link), "%s/case_HTML-2.html", g_dir);
    ASSERT_TRUE(symlink(victim, link) == 0, "Symlink planted at the report path");
    snprintf(sum.case_id, sizeof(sum.case_id), "HTML-2");
    ASSERT_INT_EQ(case_report_generate_html(&sum, g_dir, path, sizeof(path)), BOOTLE_ERR_IO, "Symlink refused");
    ASSERT_TRUE(access(victim, F_OK) != 0, "Symlink target never created");
    snprintf(sum.case_id, sizeof(sum.case_id), "../x");
    ASSERT_INT_EQ(case_report_generate_html(&sum, g_dir, path, sizeof(path)), BOOTLE_ERR_INVALID_ARG, "Unsafe case ID rejected");
    free(buf);
    free(r);
    TEST_PASS("test_html_report");
}

static void test_host_firmware_section(void) {
    TEST_START("test_host_firmware_section");
    forensic_case_summary_t sum;
    fill_summary(&sum, "FW-1");
    char path[512], buf[8192];

    ASSERT_INT_EQ(case_report_generate_json(&sum, g_dir, path, sizeof(path)), BOOTLE_OK, "JSON generation must succeed");
    slurp(path, buf, sizeof(buf));
    ASSERT_TRUE(strstr(buf, "\"host_firmware\":null") != NULL, "JSON must carry null firmware when not run");
    ASSERT_INT_EQ(case_report_generate_markdown(&sum, g_dir, path, sizeof(path)), BOOTLE_OK, "Markdown generation must succeed");
    slurp(path, buf, sizeof(buf));
    ASSERT_TRUE(strstr(buf, "Not run (no raw target device).") != NULL, "Markdown must say firmware not run");

    snprintf(sum.case_id, sizeof(sum.case_id), "FW-2"); // reports are never overwritten
    sum.firmware_ran = true;
    sum.firmware.uefi_boot = true;
    for (int i = 0; i < FW_CHECK_COUNT; i++) sum.firmware.checks[i].result = FW_RESULT_PASS;
    sum.firmware.checks[FW_CHECK_SECURE_BOOT].result = FW_RESULT_FAIL;
    snprintf(sum.firmware.checks[FW_CHECK_SECURE_BOOT].detail, sizeof(sum.firmware.checks[0].detail), "say \"hi\" a|b");

    ASSERT_INT_EQ(case_report_generate_json(&sum, g_dir, path, sizeof(path)), BOOTLE_OK, "JSON generation must succeed");
    slurp(path, buf, sizeof(buf));
    ASSERT_TRUE(strstr(buf, "\"scope\":\"machine running Bootle\"") != NULL, "JSON must carry firmware scope");
    ASSERT_TRUE(strstr(buf, "\"uefi_boot\":true") != NULL, "JSON must carry uefi_boot");
    ASSERT_TRUE(strstr(buf, "\"result\":\"fail\",\"detail\":\"say \\\"hi\\\" a|b\"") != NULL, "JSON must escape firmware detail");
    ASSERT_TRUE(strstr(buf, "\"verdict\":\"THREATS\"") != NULL, "Verdict must be untouched");

    ASSERT_INT_EQ(case_report_generate_markdown(&sum, g_dir, path, sizeof(path)), BOOTLE_OK, "Markdown generation must succeed");
    slurp(path, buf, sizeof(buf));
    ASSERT_TRUE(strstr(buf, "## Host firmware") != NULL, "Markdown must have firmware section");
    ASSERT_TRUE(strstr(buf, "do not affect the disk verdict") != NULL, "Markdown must state scope");
    ASSERT_TRUE(strstr(buf, "| `fail` | `say \"hi\" a\\|b` |") != NULL, "Markdown must escape firmware detail");

    snprintf(sum.case_id, sizeof(sum.case_id), "VOL-1");
    snprintf(sum.volatility_file, sizeof(sum.volatility_file), "mem.json");
    sum.volatility_rows = 3;
    ASSERT_INT_EQ(case_report_generate_json(&sum, g_dir, path, sizeof(path)), BOOTLE_OK, "JSON generation must succeed");
    slurp(path, buf, sizeof(buf));
    ASSERT_TRUE(strstr(buf, "\"volatility_file\":\"mem.json\",\"volatility_suspicious_rows\":3") != NULL,
                "JSON must carry the Volatility evidence");
    ASSERT_INT_EQ(case_report_generate_markdown(&sum, g_dir, path, sizeof(path)), BOOTLE_OK, "Markdown generation must succeed");
    slurp(path, buf, sizeof(buf));
    ASSERT_TRUE(strstr(buf, "**Memory (Volatility 3):** `mem.json`, 3 suspicious row(s)") != NULL,
                "Markdown must carry the Volatility evidence");
    TEST_PASS("test_host_firmware_section");
}

static void test_unsafe_case_id_rejected(void) {
    TEST_START("test_unsafe_case_id_rejected");
    const char *bad[] = {"../../etc/x", "a/b", "", "has space"};
    char path[512];
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        forensic_case_summary_t sum;
        fill_summary(&sum, bad[i]);
        ASSERT_INT_EQ(case_report_generate_json(&sum, g_dir, path, sizeof(path)), BOOTLE_ERR_INVALID_ARG, "Unsafe case ID must be rejected (JSON)");
        ASSERT_INT_EQ(case_report_generate_markdown(&sum, g_dir, path, sizeof(path)), BOOTLE_ERR_INVALID_ARG, "Unsafe case ID must be rejected (MD)");
    }
    TEST_PASS("test_unsafe_case_id_rejected");
}

static void test_unwritable_dir_fails(void) {
    TEST_START("test_unwritable_dir_fails");
    forensic_case_summary_t sum;
    fill_summary(&sum, "NODIR");
    char path[512];
    ASSERT_INT_EQ(case_report_generate_json(&sum, "/nonexistent/bootle", path, sizeof(path)), BOOTLE_ERR_IO, "Missing output dir must return BOOTLE_ERR_IO");
    TEST_PASS("test_unwritable_dir_fails");
}

static void test_existing_report_kept(void) {
    TEST_START("test_existing_report_kept");
    forensic_case_summary_t sum;
    fill_summary(&sum, "KEEP-1");
    char path[512], before[8192], after[8192];
    ASSERT_INT_EQ(case_report_generate_json(&sum, g_dir, path, sizeof(path)), BOOTLE_OK, "First report is written");
    slurp(path, before, sizeof(before));
    snprintf(sum.verdict, sizeof(sum.verdict), "CLEAN");
    ASSERT_INT_EQ(case_report_generate_json(&sum, g_dir, path, sizeof(path)), BOOTLE_ERR_IO, "Same case ID must not overwrite");
    ASSERT_INT_EQ(case_report_generate_markdown(&sum, g_dir, path, sizeof(path)), BOOTLE_OK, "Markdown is a separate file");
    ASSERT_INT_EQ(case_report_generate_markdown(&sum, g_dir, path, sizeof(path)), BOOTLE_ERR_IO, "Markdown must not overwrite");
    snprintf(path, sizeof(path), "%s/case_KEEP-1.json", g_dir);
    slurp(path, after, sizeof(after));
    ASSERT_STR_EQ(after, before, "Existing report is unchanged");
    TEST_PASS("test_existing_report_kept");
}

static void test_planted_symlink_not_followed(void) {
    TEST_START("test_planted_symlink_not_followed");
    char victim[512], link[512], got[64];
    snprintf(victim, sizeof(victim), "%s/victim", g_dir);
    snprintf(link, sizeof(link), "%s/case_LINK-1.json.sha256", g_dir);
    FILE *fp = fopen(victim, "w");
    if (fp) fputs("keep", fp), fclose(fp);
    ASSERT_TRUE(symlink(victim, link) == 0, "Symlink planted at the seal path");
    forensic_case_summary_t sum;
    fill_summary(&sum, "LINK-1");
    char path[512];
    ASSERT_INT_EQ(case_report_generate_json(&sum, g_dir, path, sizeof(path)), BOOTLE_ERR_IO, "Seal through a symlink fails");
    slurp(victim, got, sizeof(got));
    ASSERT_STR_EQ(got, "keep", "Symlink target is not overwritten");
    TEST_PASS("test_planted_symlink_not_followed");
}

/* The evidence object mirrors the TUI's Evidence page; the captured file goes to a sealed case_<id>_inspect.json. */
static void test_evidence_and_inspect_file(void) {
    TEST_START("test_evidence_and_inspect_file");
    forensic_scan_report_t *r = calloc(1, sizeof(*r));
    ASSERT_TRUE(r != NULL, "alloc");
    snprintf(r->target_dev, sizeof(r->target_dev), "/dev/sda2");
    snprintf(r->scan_root, sizeof(r->scan_root), "/tmp/bootle_scan_target");
    r->mounted = true;
    snprintf(r->esp_dev, sizeof(r->esp_dev), "/dev/sda1");
    r->quarantined = 2;
    snprintf(r->quarantine_zip, sizeof(r->quarantine_zip), "/persistence/cases/q.zip");
    r->mbr.sectors_scanned = 63;
    r->mbr.mbr_info.bootloader_name = "GRUB \"2\"";
    snprintf(r->initramfs.compression, sizeof(r->initramfs.compression), "zstd");
    r->winboot.drivers_unsigned = 3;
    forensic_case_summary_t sum;
    fill_summary(&sum, "TEST-EVIDENCE");
    sum.scan = r;

    char path[512], buf[8192], ipath[600];
    ASSERT_INT_EQ(case_report_generate_json(&sum, g_dir, path, sizeof(path)), BOOTLE_OK, "JSON without a capture");
    slurp(path, buf, sizeof(buf));
    ASSERT_TRUE(strstr(buf, ",\"evidence\":{\"target_dev\":\"/dev/sda2\",\"scan_root\":\"/tmp/bootle_scan_target\","
                            "\"mounted\":true,\"esp_dev\":\"/dev/sda1\",\"quarantined\":2,"
                            "\"quarantine_zip\":\"/persistence/cases/q.zip\",\"measured_note\":\"\",") != NULL,
                "evidence: target, mount, ESP, quarantine");
    ASSERT_TRUE(strstr(buf, "\"MBR/VBR\":{\"sectors\":63,\"vbrs\":0,\"bootloader_name\":\"GRUB \\\"2\\\"\"}") != NULL,
                "engines_read: MBR, name escaped");
    ASSERT_TRUE(strstr(buf, "\"compression\":\"zstd\"") && strstr(buf, "\"unsigned\":3,"), "engines_read: initramfs, Windows");
    ASSERT_TRUE(strstr(buf, "\"inspect_file\":\"\"}") != NULL, "no capture: no inspect file");
    ASSERT_TRUE(strstr(buf, "\"verdict\":\"THREATS\"") != NULL, "existing fields kept");

    ASSERT_INT_EQ(inspect_capture(NULL, "/proc/self/exe", 4096, &r->inspect), BOOTLE_OK, "capture");
    fill_summary(&sum, "TEST-INSPECT");
    sum.scan = r;
    ASSERT_INT_EQ(case_report_generate_json(&sum, g_dir, path, sizeof(path)), BOOTLE_OK, "JSON with a capture");
    slurp(path, buf, sizeof(buf));
    ASSERT_TRUE(strstr(buf, "\"inspect_file\":\"case_TEST-INSPECT_inspect.json\"}") != NULL, "report names the inspect file");
    snprintf(ipath, sizeof(ipath), "%s/case_TEST-INSPECT_inspect.json", g_dir);
    struct stat st;
    ASSERT_TRUE(stat(ipath, &st) == 0 && (st.st_mode & 0777) == 0600, "inspect file is private");
    slurp(ipath, buf, sizeof(buf));
    ASSERT_TRUE(strncmp(buf, "{\"path\":\"/proc/self/exe\",\"format\":\"ELF64", 40) == 0, "inspect file holds the capture");
    snprintf(ipath, sizeof(ipath), "%s/case_TEST-INSPECT_inspect.json.sha256", g_dir);
    ASSERT_TRUE(access(ipath, F_OK) == 0, "inspect file is sealed");

    fill_summary(&sum, "TEST-NOSCAN");
    ASSERT_INT_EQ(case_report_generate_json(&sum, g_dir, path, sizeof(path)), BOOTLE_OK, "JSON without a scan");
    slurp(path, buf, sizeof(buf));
    ASSERT_TRUE(strstr(buf, ",\"evidence\":null,\"inspect_file\":\"\"}") != NULL, "no scan: evidence null");
    free(r);
    TEST_PASS("test_evidence_and_inspect_file");
}

/* Unmounted /persistence directory in RAM must never get an ephemeral signing key; mounted /persistence signs normally. */
static void test_mountpoint_required_for_signing_key(void) {
    TEST_START("test_mountpoint_required_for_signing_key");
    char sub[] = "/tmp/test_bootle_mntsig_XXXXXX";
    ASSERT_TRUE(mkdtemp(sub) != NULL, "Create temp dir");
    char keys[300], cases[300], minfo[300], pem[360];
    snprintf(keys, sizeof(keys), "%s/keys", sub);
    snprintf(cases, sizeof(cases), "%s/cases", sub);
    snprintf(minfo, sizeof(minfo), "%s/mountinfo", sub);
    snprintf(pem, sizeof(pem), "%s/report_ed25519.pem", keys);
    ASSERT_INT_EQ(mkdir(cases, 0700), 0, "mkdir cases");

    FILE *fp = fopen(minfo, "w");
    ASSERT_TRUE(fp != NULL, "write mountinfo without /persistence");
    fprintf(fp, "20 1 0:20 / / rw - overlay overlay rw\n");
    fclose(fp);

    case_report_set_key_dir(keys);
    case_report_set_mount_check(minfo, "/persistence");

    forensic_case_summary_t sum;
    fill_summary(&sum, "UNMOUNTED-1");
    char path[512], sig_path[600], pub_path[600], seal_path[600];
    ASSERT_INT_EQ(case_report_generate_json(&sum, cases, path, sizeof(path)), BOOTLE_OK, "Unmounted JSON succeeds");
    snprintf(sig_path, sizeof(sig_path), "%s.sig", path);
    snprintf(seal_path, sizeof(seal_path), "%s.sha256", path);
    snprintf(pub_path, sizeof(pub_path), "%s/bootle_report_key.pub", cases);
    ASSERT_TRUE(access(seal_path, F_OK) == 0, "SHA-256 seal written when unmounted");
    ASSERT_TRUE(access(sig_path, F_OK) != 0, "No bogus RAM .sig when /persistence is unmounted");
    ASSERT_TRUE(access(pub_path, F_OK) != 0, "No bootle_report_key.pub written when unmounted");
    ASSERT_TRUE(access(pem, F_OK) != 0, "No ephemeral keypair created when /persistence is unmounted");

    /* Now mount /persistence in mountinfo: signing must succeed. */
    fp = fopen(minfo, "w");
    ASSERT_TRUE(fp != NULL, "write mountinfo with /persistence");
    fprintf(fp, "20 1 0:20 / / rw - overlay overlay rw\n"
                "55 20 8:18 / /persistence rw,nosuid,nodev,noexec - ext4 /dev/sdb2 rw\n");
    fclose(fp);

    fill_summary(&sum, "MOUNTED-1");
    ASSERT_INT_EQ(case_report_generate_json(&sum, cases, path, sizeof(path)), BOOTLE_OK, "Mounted JSON succeeds");
    snprintf(sig_path, sizeof(sig_path), "%s.sig", path);
    ASSERT_TRUE(access(sig_path, F_OK) == 0, "Ed25519 .sig written once /persistence is mounted");
    ASSERT_TRUE(access(pub_path, F_OK) == 0, "bootle_report_key.pub written once /persistence is mounted");
    ASSERT_TRUE(access(pem, F_OK) == 0, "Persistent keypair created once /persistence is mounted");

    /* Restore test suite default key dir */
    char key_dir[128];
    snprintf(key_dir, sizeof(key_dir), "%s/keys", g_dir);
    case_report_set_key_dir(key_dir);
    char cmd[400];
    snprintf(cmd, sizeof(cmd), "rm -rf '%s'", sub);
    if (system(cmd) != 0) fprintf(stderr, "warning: cleanup failed\n");
    TEST_PASS("test_mountpoint_required_for_signing_key");
}

static void test_system_fields(void) {
    TEST_START("test_system_fields");
    forensic_case_summary_t sum;
    fill_summary(&sum, "SYS-1");
    snprintf(sum.target_os, sizeof(sum.target_os), "Windows 11 Pro");
    snprintf(sum.target_os_version, sizeof(sum.target_os_version), "23H2");
    snprintf(sum.target_os_build, sizeof(sum.target_os_build), "22631.4602");
    snprintf(sum.host_system, sizeof(sum.host_system), "LENOVO <21CB>");
    snprintf(sum.host_cpu, sizeof(sum.host_cpu), "Intel i7 (8 threads)");
    sum.host_ram_mib = 15921;
    snprintf(sum.host_bios_vendor, sizeof(sum.host_bios_vendor), "LENOVO");
    snprintf(sum.host_bios_version, sizeof(sum.host_bios_version), "N3AET75W");
    snprintf(sum.host_bios_date, sizeof(sum.host_bios_date), "08/21/2023");
    char path[512];
    char *buf = malloc(65536);
    ASSERT_TRUE(buf != NULL, "alloc");
    ASSERT_INT_EQ(case_report_generate_json(&sum, g_dir, path, sizeof(path)), BOOTLE_OK, "JSON");
    slurp(path, buf, 65536);
    ASSERT_TRUE(strstr(buf, "\"target_os\":\"Windows 11 Pro\",\"target_os_version\":\"23H2\",\"target_os_build\":\"22631.4602\"")
                && strstr(buf, "\"host_system\":\"LENOVO <21CB>\",\"host_cpu\":\"Intel i7 (8 threads)\",\"host_ram_mib\":15921")
                && strstr(buf, "\"host_bios_vendor\":\"LENOVO\",\"host_bios_version\":\"N3AET75W\",\"host_bios_date\":\"08/21/2023\""),
                "JSON carries target OS, host hardware and BIOS");
    ASSERT_INT_EQ(case_report_generate_markdown(&sum, g_dir, path, sizeof(path)), BOOTLE_OK, "Markdown");
    slurp(path, buf, 65536);
    ASSERT_TRUE(strstr(buf, "**Target OS:** `Windows 11 Pro`, version `23H2`, build `22631.4602`")
                && strstr(buf, "**Host hardware:** `LENOVO <21CB>`, CPU `Intel i7 (8 threads)`, RAM `15921 MiB`")
                && strstr(buf, "**Host BIOS/UEFI firmware:** `LENOVO`, version `N3AET75W`, date `08/21/2023`"),
                "Markdown carries target OS, host hardware and BIOS");
    ASSERT_INT_EQ(case_report_generate_html(&sum, g_dir, path, sizeof(path)), BOOTLE_OK, "HTML");
    slurp(path, buf, 65536);
    ASSERT_TRUE(strstr(buf, "<tr><th>Target OS</th><td>Windows 11 Pro</td></tr>")
                && strstr(buf, "<tr><th>Host system</th><td>LENOVO &lt;21CB&gt;</td></tr>")
                && strstr(buf, "<tr><th>Host RAM</th><td>15921 MiB</td></tr>")
                && strstr(buf, "<tr><th>BIOS/UEFI date</th><td>08/21/2023</td></tr>") && !strstr(buf, "<21CB>"),
                "HTML carries escaped target OS, host hardware and BIOS rows");

    fill_summary(&sum, "SYS-2");
    ASSERT_INT_EQ(case_report_generate_markdown(&sum, g_dir, path, sizeof(path)), BOOTLE_OK, "Markdown, no system data");
    slurp(path, buf, 65536);
    ASSERT_TRUE(!strstr(buf, "**Target OS:**") && !strstr(buf, "**Host hardware:**"), "Empty fields leave no rows");
    ASSERT_INT_EQ(case_report_generate_json(&sum, g_dir, path, sizeof(path)), BOOTLE_OK, "JSON, no system data");
    slurp(path, buf, 65536);
    ASSERT_TRUE(strstr(buf, "\"target_os\":\"\"") && strstr(buf, "\"host_ram_mib\":0"), "JSON always carries the keys");
    free(buf);
    TEST_PASS("test_system_fields");
}

int main(void) {
    printf("\n--- Running Forensic Case Reporter Tests ---\n");
    if (!mkdtemp(g_dir)) {
        perror("mkdtemp");
        return 1;
    }
    char key_dir[128];
    snprintf(key_dir, sizeof(key_dir), "%s/keys", g_dir);
    case_report_set_key_dir(key_dir);
    test_report_generation();
    test_findings_and_notes_listed();
    test_report_signature();
    test_json_and_markdown_escaping();
    test_evidence_and_inspect_file();
    test_html_report();
    test_system_fields();
    test_host_firmware_section();
    test_unsafe_case_id_rejected();
    test_unwritable_dir_fails();
    test_existing_report_kept();
    test_planted_symlink_not_followed();
    test_mountpoint_required_for_signing_key();
    char cmd[128];
    snprintf(cmd, sizeof(cmd), "rm -rf '%s'", g_dir);
    if (system(cmd) != 0) fprintf(stderr, "warning: cleanup of %s failed\n", g_dir);
    TEST_SUMMARY();
    return 0;
}
