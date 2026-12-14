/**
 * @file test_yara_scan.c
 * @brief Unit tests for signed YARA rules: matches, refusal of unsigned or invalid rules, and the shipped rules.
 */
#include "test_framework.h"
#include "rules_fixture.h"
#include "yara_scan.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static char g_dir[64];
static char g_path[128];

/* Write text as the rules file, exactly as given. */
static void write_raw(const char *text, bool sign) {
    snprintf(g_path, sizeof(g_path), "%s/%s", g_dir, YARA_RULES_FILE);
    FILE *f = fopen(g_path, "wb");
    if (f) {
        fwrite(text, 1, strlen(text), f);
        fclose(f);
    }
    char sig[160];
    snprintf(sig, sizeof(sig), "%s.sig", g_path);
    unlink(sig);
    if (sign) rules_fixture_sign(g_path, text, strlen(text));
    else rules_fixture_init();
    rules_reset_cache();
}

/* Write rules behind a version line at the floor. */
static void write_rules(const char *text, bool sign) {
    static char buf[4096];
    snprintf(buf, sizeof(buf), "// booto_rules_version: %d\n%s", RULES_MIN_VERSION, text);
    write_raw(buf, sign);
}

static const char *RULE_OK =
    "rule TEST_EVIL { meta: severity = \"HIGH\" description = \"evil marker\" "
    "strings: $a = \"EVILMARK\" condition: $a }";

static const uint8_t SAMPLE[] = "MZ....EVILMARK....";
static const uint8_t CLEAN[] = "MZ....nothing here";

static void test_signed_rules_match(void) {
    TEST_START("signed rules match the marked buffer only");
    write_rules(RULE_OK, true);
    yara_match_t m[YARA_MAX_MATCHES];
    int n = -1;
    ASSERT_INT_EQ(yara_scan_buffer(SAMPLE, sizeof(SAMPLE), m, YARA_MAX_MATCHES, &n), BOOTLE_OK, "scan ok");
    ASSERT_INT_EQ(n, 1, "one match");
    ASSERT_STR_EQ(m[0].rule, "TEST_EVIL", "rule id");
    ASSERT_STR_EQ(m[0].description, "evil marker", "description");
    ASSERT_INT_EQ(m[0].severity, SEVERITY_HIGH, "severity");
    ASSERT_INT_EQ(yara_scan_buffer(CLEAN, sizeof(CLEAN), m, YARA_MAX_MATCHES, &n), BOOTLE_OK, "clean scan ok");
    ASSERT_INT_EQ(n, 0, "no match on clean buffer");
    TEST_PASS("signed rules match the marked buffer only");
}

static void test_unsigned_rules_refused(void) {
    TEST_START("unsigned rules are refused, not ignored");
    write_rules(RULE_OK, false);
    yara_match_t m[YARA_MAX_MATCHES];
    int n = -1;
    ASSERT_INT_EQ(yara_rules_status(), BOOTLE_ERR_CORRUPT_DATA, "status refused");
    ASSERT_INT_EQ(yara_scan_buffer(SAMPLE, sizeof(SAMPLE), m, YARA_MAX_MATCHES, &n), BOOTLE_ERR_CORRUPT_DATA,
                  "scan refused");
    ASSERT_INT_EQ(n, 0, "no matches");
    TEST_PASS("unsigned rules are refused, not ignored");
}

static void test_rule_without_metas_refused(void) {
    TEST_START("a rule without severity/description metas is refused");
    write_rules("rule NO_META { strings: $a = \"EVILMARK\" condition: $a }", true);
    ASSERT_INT_EQ(yara_rules_status(), BOOTLE_ERR_CORRUPT_DATA, "missing metas");
    write_rules("rule BAD_SEV { meta: severity = \"SCARY\" description = \"x\" condition: true }", true);
    ASSERT_INT_EQ(yara_rules_status(), BOOTLE_ERR_CORRUPT_DATA, "invalid severity");
    write_rules("rule BROKEN { condition: $nope }", true);
    ASSERT_INT_EQ(yara_rules_status(), BOOTLE_ERR_CORRUPT_DATA, "does not compile");
    TEST_PASS("a rule without severity/description metas is refused");
}

/* Anti-rollback: a correctly signed rules file without a version, or below RULES_MIN_VERSION, is refused. */
static void test_rolled_back_rules_refused(void) {
    TEST_START("signed rules without a version or below the floor are refused");
    static char buf[1024];
    write_raw(RULE_OK, true);
    ASSERT_INT_EQ(yara_rules_status(), BOOTLE_ERR_CORRUPT_DATA, "no version line");
    snprintf(buf, sizeof(buf), "// booto_rules_version: %d\n%s", RULES_MIN_VERSION - 1, RULE_OK);
    write_raw(buf, true);
    ASSERT_INT_EQ(yara_rules_status(), BOOTLE_ERR_CORRUPT_DATA, "older version");
    yara_match_t m[YARA_MAX_MATCHES];
    int n = -1;
    ASSERT_INT_EQ(yara_scan_buffer(SAMPLE, sizeof(SAMPLE), m, YARA_MAX_MATCHES, &n), BOOTLE_ERR_CORRUPT_DATA,
                  "scan refused, not silently clean");
    snprintf(buf, sizeof(buf), "// booto_rules_version: 99999999999999999999\n%s", RULE_OK);
    write_raw(buf, true);
    ASSERT_INT_EQ(yara_rules_status(), BOOTLE_ERR_CORRUPT_DATA, "huge version");
    snprintf(buf, sizeof(buf), "// booto_rules_version: %d\n%s", RULES_MIN_VERSION + 1, RULE_OK);
    write_raw(buf, true);
    ASSERT_INT_EQ(yara_rules_status(), BOOTLE_OK, "newer version loads");
    TEST_PASS("signed rules without a version or below the floor are refused");
}

static void test_absent_rules_match_nothing(void) {
    TEST_START("no rules file: scans match nothing");
    unlink(g_path);
    rules_reset_cache();
    yara_match_t m[YARA_MAX_MATCHES];
    int n = -1;
    ASSERT_INT_EQ(yara_scan_buffer(SAMPLE, sizeof(SAMPLE), m, YARA_MAX_MATCHES, &n), BOOTLE_OK, "scan ok");
    ASSERT_INT_EQ(n, 0, "no matches");
    TEST_PASS("no rules file: scans match nothing");
}

/* The committed rules/bootkits.yar verifies against the release key and meets the version floor. */
static void test_release_signature(void) {
    TEST_START("committed rules carry a valid release signature");
    rules_fixture_done();
    setenv("BOOTLE_RULES_DIR", "rules", 1);
    rules_reset_cache();
    ASSERT_INT_EQ(yara_rules_status(), BOOTLE_OK, "release-signed rules load (re-sign with scripts/update_rules.sh)");
    TEST_PASS("committed rules carry a valid release signature");
}

/* Minimal PE at img+off: MZ, DOS stub, e_lfanew 0x80, "PE\0\0" and the optional-header subsystem. */
static void put_pe(uint8_t *img, size_t off, uint16_t subsystem) {
    static const char stub[] = "This program cannot be run in DOS mode";
    memcpy(img + off, "MZ", 2);
    img[off + 0x3C] = 0x80;
    memcpy(img + off + 0x4E, stub, sizeof(stub) - 1);
    memcpy(img + off + 0x80, "PE\0\0", 4);
    img[off + 0x80 + 0x5C] = (uint8_t)subsystem;
    img[off + 0x80 + 0x5D] = (uint8_t)(subsystem >> 8);
}

/* Match count for buf, or -1 when the scan fails. */
static int scan_one(const void *buf, size_t len, yara_match_t *m) {
    int n = -1;
    return yara_scan_buffer(buf, len, m, YARA_MAX_MATCHES, &n) == BOOTLE_OK ? n : -1;
}

/* The committed rules/bootkits.yar, signed with the test key so its logic is checked even before a re-sign. */
static void test_shipped_rules(void) {
    TEST_START("shipped rules load and flag an embedded PE");
    rules_fixture_sign_copy(YARA_RULES_FILE, g_dir);
    setenv("BOOTLE_RULES_DIR", g_dir, 1);
    rules_reset_cache();
    ASSERT_INT_EQ(yara_rules_status(), BOOTLE_OK, "test-signed shipped rules load");
    static uint8_t img[0x1000];
    yara_match_t m[YARA_MAX_MATCHES];
    int n = -1;
    put_pe(img, 0, 10); /* EFI application */
    ASSERT_INT_EQ(scan_one(img, sizeof(img), m), 0, "own DOS stub is not an embedded PE");
    memcpy(img + 0x800, "MZ", 2);
    memcpy(img + 0x84E, "This program cannot be run in DOS mode", 38);
    ASSERT_INT_EQ(scan_one(img, sizeof(img), m), 0, "stub without a PE header is not an embedded PE");
    put_pe(img, 0x800, 0);
    ASSERT_INT_EQ(scan_one(img, sizeof(img), m), 1, "EFI app carrying a PE flagged");
    ASSERT_STR_EQ(m[0].rule, "BOOTO_YARA_EMBEDDED_PE", "rule id");
    put_pe(img, 0, 1); /* Native .sys driver with a resource image */
    ASSERT_INT_EQ(scan_one(img, sizeof(img), m), 0, "native driver with an embedded PE not flagged");

    /* e_type at offset 16: 1 = ET_REL (kernel module), 3 = ET_DYN (program or library). */
#define ELF_HDR(t) "\x7f" "ELF\0\0\0\0\0\0\0\0\0\0\0\0" t "\0"
    static const char ko[] = ELF_HDR("\x01") "author=x\0description=LKM rootkit\0";
    ASSERT_INT_EQ(scan_one(ko, sizeof(ko), m), 1, "rootkit module info flagged");
    ASSERT_STR_EQ(m[0].rule, "BOOTO_YARA_LKM_ROOTKIT_MODINFO", "Linux rule id");
    static const char anti[] = ELF_HDR("\x03") "description=anti-rootkit scanner\0";
    ASSERT_INT_EQ(scan_one(anti, sizeof(anti), m), 0, "anti-rootkit program not flagged");
    static const char kitty[] = ELF_HDR("\x03") "Copyright Kovid Goyal\0";
    ASSERT_INT_EQ(scan_one(kitty, sizeof(kitty), m), 0, "kitty naming Kovid Goyal not flagged");
    static const char kovid[] = ELF_HDR("\x01") "kovid\0vermagic=6.1.0 SMP mod_unload\0";
    ASSERT_INT_EQ(scan_one(kovid, sizeof(kovid), m), 1, "KoviD kernel module flagged");
    ASSERT_STR_EQ(m[0].rule, "BOOTO_YARA_LINUX_ROOTKIT_FAMILY", "KoviD rule id");
    static const char diamorphine[] = ELF_HDR("\x03") "diamorphine\0";
    ASSERT_INT_EQ(scan_one(diamorphine, sizeof(diamorphine), m), 1, "other family names still flagged");
#undef ELF_HDR
    static const char net[] = "\x7f" "ELF\0\0\0\0\0\0\0\0\0\0\0\0\x01\0" "tcp4_seq_show\0";
    ASSERT_INT_EQ(yara_scan_buffer((const uint8_t *)net, sizeof(net), m, YARA_MAX_MATCHES, &n), BOOTLE_OK, "scan ok");
    ASSERT_INT_EQ(n, 0, "tcp4_seq_show alone is not a hook");
    static const char hook[] = "\x7f" "ELF\0\0\0\0\0\0\0\0\0\0\0\0\x01\0" "tcp4_seq_show\0register_kprobe\0";
    ASSERT_INT_EQ(yara_scan_buffer((const uint8_t *)hook, sizeof(hook), m, YARA_MAX_MATCHES, &n), BOOTLE_OK, "scan ok");
    ASSERT_INT_EQ(n, 1, "connection-hiding module flagged");
    ASSERT_STR_EQ(m[0].rule, "BOOTO_YARA_LKM_NET_HIDE", "net hide rule id");
    static const char xinetd[] = "\x7f" "ELF\0/var/run/xinetd.lock\0";
    ASSERT_INT_EQ(yara_scan_buffer((const uint8_t *)xinetd, sizeof(xinetd), m, YARA_MAX_MATCHES, &n), BOOTLE_OK, "scan ok");
    ASSERT_INT_EQ(n, 0, "xinetd lock path alone is not BPFDoor");
    static const char bpf[] = "\x7f" "ELF\0/var/run/xinetd.lock\0/dev/shm/kdmtmpflush\0";
    ASSERT_INT_EQ(yara_scan_buffer((const uint8_t *)bpf, sizeof(bpf), m, YARA_MAX_MATCHES, &n), BOOTLE_OK, "scan ok");
    ASSERT_INT_EQ(n, 1, "BPFDoor flagged");
    ASSERT_STR_EQ(m[0].rule, "BOOTO_YARA_BPFDOOR", "BPFDoor rule id");
    TEST_PASS("shipped rules load and flag an embedded PE");
}

int main(void) {
    printf("\n--- Running YARA Rules Tests ---\n");
    snprintf(g_dir, sizeof(g_dir), "/tmp/bootle_yara_XXXXXX");
    if (!mkdtemp(g_dir)) return 1;
    setenv("BOOTLE_RULES_DIR", g_dir, 1);
    setenv("BOOTLE_RULES_DIR_ONLY", "1", 1);
    test_signed_rules_match();
    test_unsigned_rules_refused();
    test_rule_without_metas_refused();
    test_rolled_back_rules_refused();
    test_absent_rules_match_nothing();
    test_shipped_rules();
    char sig[160];
    snprintf(sig, sizeof(sig), "%s.sig", g_path);
    unlink(g_path);
    unlink(sig);
    rmdir(g_dir);
    test_release_signature();
    unsetenv("BOOTLE_RULES_DIR");
    unsetenv("BOOTLE_RULES_DIR_ONLY");
    yara_scan_reset();
    TEST_SUMMARY();
    return 0;
}
