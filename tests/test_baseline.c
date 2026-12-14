/**
 * @file test_baseline.c
 * @brief Boot chain baseline: a scan records /boot, a later scan reports changed, missing and new files.
 */
#include "test_framework.h"
#include "baseline.h"
#include "forensic_scan.h"
#include "logger.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static char g_root[] = "/tmp/test_bootle_baseline_XXXXXX";

static void put(const char *rel, const char *data) {
    char p[512];
    snprintf(p, sizeof(p), "%s/%s", g_root, rel);
    FILE *fp = fopen(p, "w");
    if (fp) {
        fputs(data, fp);
        fclose(fp);
    }
}

static int scan_into(baseline_t *b) {
    forensic_scan_report_t *r = calloc(1, sizeof(*r));
    if (!r) return -1;
    forensic_scan_set_baseline(b);
    bootle_error_t e = forensic_scan_run(NULL, g_root, NULL, NULL, NULL, NULL, r);
    forensic_scan_set_baseline(NULL);
    free(r);
    return e == BOOTLE_OK ? 0 : -1;
}

static void test_scan_records_and_compares(void) {
    TEST_START("test_scan_records_and_compares");
    char p[512];
    snprintf(p, sizeof(p), "%s/boot", g_root);
    mkdir(p, 0700);
    snprintf(p, sizeof(p), "%s/boot/grub", g_root);
    mkdir(p, 0700);
    put("boot/vmlinuz", "kernel v1");
    put("boot/grub/grub.cfg", "menuentry");
    put("boot/old.img", "gone soon");

    baseline_t *a = calloc(1, sizeof(*a)), *b = calloc(1, sizeof(*b)), *c = calloc(1, sizeof(*c));
    ASSERT_TRUE(a && b && c, "Allocate baselines");
    ASSERT_INT_EQ(scan_into(a), 0, "First scan runs");
    ASSERT_INT_EQ(a->count, 3, "Every file under /boot is hashed");

    char file[512];
    snprintf(file, sizeof(file), "%s/base.txt", g_root);
    ASSERT_INT_EQ(baseline_write(a, file), BOOTLE_OK, "Baseline written");
    ASSERT_INT_EQ(baseline_load(file, c), BOOTLE_OK, "Baseline read back");
    ASSERT_INT_EQ(baseline_compare(a, c, NULL), 0, "Read-back equals what was written");

    put("boot/vmlinuz", "kernel v2 patched");
    snprintf(p, sizeof(p), "%s/boot/old.img", g_root);
    unlink(p);
    put("boot/grub/evil.mod", "implant");
    ASSERT_INT_EQ(scan_into(b), 0, "Second scan runs");
    ASSERT_INT_EQ(baseline_compare(c, b, NULL), 3, "One changed, one missing, one new");

    unlink(file);
    snprintf(p, sizeof(p), "%s/boot/grub/evil.mod", g_root); unlink(p);
    snprintf(p, sizeof(p), "%s/boot/grub/grub.cfg", g_root); unlink(p);
    snprintf(p, sizeof(p), "%s/boot/vmlinuz", g_root); unlink(p);
    snprintf(p, sizeof(p), "%s/boot/grub", g_root); rmdir(p);
    snprintf(p, sizeof(p), "%s/boot", g_root); rmdir(p);
    free(a), free(b), free(c);
    TEST_PASS("test_scan_records_and_compares");
}

static void test_parse_rejects_bad_lines(void) {
    TEST_START("test_parse_rejects_bad_lines");
    baseline_t *b = calloc(1, sizeof(*b));
    ASSERT_TRUE(b, "Allocate baseline");
    static const char *const bad[] = { "abc  short-hash\n", "unreadable\n", "unreadable label-one-space\n",
                                       "0123456789ABCDEF0123456789abcdef0123456789abcdef0123456789abcdef  upper\n" };
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++)
        ASSERT_INT_EQ(baseline_parse(bad[i], strlen(bad[i]), b), BOOTLE_ERR_CORRUPT_DATA, bad[i]);
    ASSERT_INT_EQ(baseline_parse("\n\n", 2, b), BOOTLE_OK, "Blank lines are fine");
    ASSERT_INT_EQ(b->count, 0, "Blank file has no entries");

    baseline_add_hash(b, "esp/evil\nname", "unreadable");
    ASSERT_STR_EQ(b->e[0].label, "esp/evil?name", "A newline in a file name cannot split the line");

    static char full[BASELINE_MAX * 72];
    size_t len = 0;
    for (int i = 0; i < BASELINE_MAX; i++) len += (size_t)snprintf(full + len, sizeof(full) - len, "%064d  f%d\n", 0, i);
    ASSERT_INT_EQ(baseline_parse(full, len, b), BOOTLE_OK, "Full baseline parses");
    ASSERT_TRUE(b->truncated, "A baseline at the cap stays marked incomplete after reload");
    ASSERT_INT_EQ(baseline_parse(full, len - 72, b), BOOTLE_OK, "Baseline below the cap parses");
    free(b);
    TEST_PASS("test_parse_rejects_bad_lines");
}

static void test_bodyfile(void) {
    TEST_START("test_bodyfile");
    char p[512], out[600];
    snprintf(p, sizeof(p), "%s/etc", g_root);
    mkdir(p, 0755);
    put("etc/a|b\nc", "x");
    snprintf(p, sizeof(p), "%s/etc/a|b\nc", g_root);
    chmod(p, 04755);
    snprintf(out, sizeof(out), "%s.body", g_root);

    forensic_scan_report_t *r = calloc(1, sizeof(*r));
    ASSERT_TRUE(r != NULL, "alloc");
    if (!r) return;
    forensic_scan_set_bodyfile(out);
    forensic_scan_run(NULL, g_root, NULL, NULL, NULL, NULL, r);
    forensic_scan_set_bodyfile(NULL);
    ASSERT_TRUE(r->bodyfile_written, "scan wrote the bodyfile");
    free(r);

    char text[2048] = "";
    FILE *fp = fopen(out, "r");
    size_t n = fp ? fread(text, 1, sizeof(text) - 1, fp) : 0;
    if (fp) fclose(fp);
    text[n] = '\0';
    ASSERT_TRUE(strstr(text, "0|/etc|") != NULL, "directory is /-rooted");
    const char *line = strstr(text, "0|/etc/a\\x7cb\\x0ac|");
    ASSERT_TRUE(line != NULL, "pipe and newline escaped");
    ASSERT_TRUE(line && strstr(line, "|r/rrwsr-xr-x|") != NULL, "setuid shown in mode");
    int pipes = 0;
    for (const char *s = line; s && *s && *s != '\n'; s++) pipes += *s == '|';
    ASSERT_INT_EQ(pipes, 10, "eleven fields on one line");
    ASSERT_INT_EQ(bodyfile_write("/nonexistent-bootle", out), BOOTLE_ERR_IO, "missing root fails");

    /* Hash list: executables only, sha256sum format, same name escaping. */
    put("etc/plain", "y");
    ASSERT_INT_EQ(hashlist_write(g_root, out), BOOTLE_OK, "hash list written");
    fp = fopen(out, "r");
    n = fp ? fread(text, 1, sizeof(text) - 1, fp) : 0;
    if (fp) fclose(fp);
    text[n] = '\0';
    ASSERT_TRUE(strstr(text, "2d711642b726b04401627ca9fbac32f5c8530fb1903cc4db02258717921a4881  /etc/a\\x7cb\\x0ac\n") != NULL,
                "executable hashed with escaped name");
    ASSERT_TRUE(strstr(text, "plain") == NULL, "non-executable file left out");
    /* A trailing-slash root and a one-character relative root still print /-rooted names. */
    char slash_root[600], cwd[4096];
    snprintf(slash_root, sizeof(slash_root), "%s/", g_root);
    ASSERT_INT_EQ(hashlist_write(slash_root, out), BOOTLE_OK, "trailing-slash root written");
    fp = fopen(out, "r");
    n = fp ? fread(text, 1, sizeof(text) - 1, fp) : 0;
    if (fp) fclose(fp);
    text[n] = '\0';
    ASSERT_TRUE(strstr(text, "  /etc/a\\x7cb") != NULL && strstr(text, "//etc") == NULL, "no double slash");
    bool moved = getcwd(cwd, sizeof(cwd)) != NULL && chdir(g_root) == 0;
    ASSERT_TRUE(moved, "chdir into root");
    ASSERT_INT_EQ(hashlist_write(".", out), BOOTLE_OK, "relative root written");
    if (moved && chdir(cwd) != 0) return;
    fp = fopen(out, "r");
    n = fp ? fread(text, 1, sizeof(text) - 1, fp) : 0;
    if (fp) fclose(fp);
    text[n] = '\0';
    ASSERT_TRUE(strstr(text, "  /etc/a\\x7cb") != NULL && strstr(text, "./etc") == NULL, "relative root prints /etc");

    char plain[512];
    snprintf(plain, sizeof(plain), "%s/etc/plain", g_root);
    unlink(plain);

    unlink(out);
    unlink(p);
    snprintf(p, sizeof(p), "%s/etc", g_root);
    rmdir(p);
    TEST_PASS("test_bodyfile");
}

int main(void) {
    logger_init(LOG_LEVEL_CRITICAL, NULL);
    printf("\n--- Running Boot Chain Baseline Tests ---\n");
    if (!mkdtemp(g_root)) return 1;
    test_scan_records_and_compares();
    test_parse_rejects_bad_lines();
    test_bodyfile();
    rmdir(g_root);
    TEST_SUMMARY();
    return 0;
}
