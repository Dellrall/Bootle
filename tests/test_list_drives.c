/**
 * @file test_list_drives.c
 * @brief --list-drives JSON: escaping of hostile labels, schema keys, and the TUI's target/kind.
 */
#include "test_framework.h"
#include "tui/pane.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static char g_buf[1 << 16];

static const char *to_json(const disk_discovery_result_t *res) {
    FILE *fp = fmemopen(g_buf, sizeof(g_buf), "w");
    if (!fp) return "";
    pane_write_drives_json(fp, res);
    fclose(fp);
    return g_buf;
}

static void test_escaping(void) {
    TEST_START("test_escaping");
    static disk_discovery_result_t res;
    memset(&res, 0, sizeof(res));
    res.count = 1;
    snprintf(res.partitions[0].dev_path, sizeof(res.partitions[0].dev_path), "/dev/sdz1");
    snprintf(res.partitions[0].fs_type, sizeof(res.partitions[0].fs_type), "crypto_luks");
    snprintf(res.partitions[0].label, sizeof(res.partitions[0].label), "a\"b\\c\x01\nd\xff" "\xc3\xa9");
    const char *j = to_json(&res);
    ASSERT_TRUE(strstr(j, "\"label\":\"a\\\"b\\\\c\\u0001\\u000ad\\ufffd\xc3\xa9\"") != NULL,
                "Quotes, backslashes and control bytes are escaped, bad UTF-8 replaced, good UTF-8 kept");
    ASSERT_TRUE(strstr(j, "\"is_encrypted\":true") != NULL, "crypto_LUKS in any case is encrypted");
    for (const unsigned char *p = (const unsigned char *)j; *p; p++)
        if (*p < 0x20 && *p != '\n') ASSERT_TRUE(false, "No raw control byte reaches the JSON");
    TEST_PASS("test_escaping");
}

static void test_mock_schema(void) {
    TEST_START("test_mock_schema");
    static disk_discovery_result_t res;
    ASSERT_INT_EQ(disk_discover_partitions(&res, true), BOOTLE_OK, "Mock discovery succeeds");
    ASSERT_TRUE(res.count > 0, "Mock drives are listed");
    const char *j = to_json(&res);
    ASSERT_TRUE(strncmp(j, "{\"drives\":[\n{", 13) == 0 && strcmp(j + strlen(j) - 4, "\n]}\n") == 0,
                "One object holding the drives array");
    static const char *const keys[] = {"dev", "name", "fs_type", "size", "size_bytes", "label", "uuid",
                                       "is_target", "is_boot_media", "is_removable", "is_encrypted", "kind"};
    int entries = 0;
    for (const char *e = strstr(j, "\n{"); e; e = strstr(e + 1, "\n{")) entries++;
    ASSERT_INT_EQ(entries, res.count, "One entry per drive");
    for (size_t k = 0; k < sizeof(keys) / sizeof(keys[0]); k++) {
        char needle[32];
        snprintf(needle, sizeof(needle), "\"%s\":", keys[k]);
        int seen = 0;
        for (const char *p = strstr(j, needle); p; p = strstr(p + 1, needle)) seen++;
        ASSERT_INT_EQ(seen, res.count, "Every entry has every schema key once");
    }
    /* Same target and kind as the TUI. */
    drive_item_t d[MAX_DRIVES];
    int n = res.count < MAX_DRIVES ? res.count : MAX_DRIVES, targets = 0;
    memset(d, 0, sizeof(d));
    for (int i = 0; i < n; i++) {
        snprintf(d[i].name, sizeof(d[i].name), "%s", res.partitions[i].dev_path);
        snprintf(d[i].fs_type, sizeof(d[i].fs_type), "%s", res.partitions[i].fs_type);
        d[i].is_boot_media = res.partitions[i].is_boot_media;
    }
    int pick = pane_pick_target(d, n);
    ASSERT_TRUE(pick >= 0, "The mock set has a default target");
    char want[300];
    snprintf(want, sizeof(want), "{\"dev\":\"%s\"", res.partitions[pick].dev_path);
    const char *entry = strstr(j, want);
    ASSERT_TRUE(entry != NULL, "The target is listed");
    const char *next = strstr(entry + 1, "\n{");
    const char *flag = strstr(entry, "\"is_target\":true");
    ASSERT_TRUE(flag && (!next || flag < next), "is_target marks the drive the TUI preselects");
    for (const char *p = strstr(j, "\"is_target\":true"); p; p = strstr(p + 1, "\"is_target\":true")) targets++;
    ASSERT_INT_EQ(targets, 1, "Exactly one target");
    snprintf(want, sizeof(want), "\"kind\":\"%s\"}", pane_drive_kind(&d[pick]));
    ASSERT_TRUE(strstr(entry, want) != NULL, "kind is the TUI's drive kind");
    TEST_PASS("test_mock_schema");
}

int main(void) {
    test_escaping();
    test_mock_schema();
    TEST_SUMMARY();
    return 0;
}
