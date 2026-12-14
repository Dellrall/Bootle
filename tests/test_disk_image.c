/**
 * @file test_disk_image.c
 * @brief Tests for read-only raw disk imaging (--acquire).
 */
#include "test_framework.h"
#include "crypto_utils.h"
#include "disk_image.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static char g_dir[] = "/tmp/test_bootle_image_XXXXXX";

static void test_image_matches_source(void) {
    TEST_START("Image is a byte copy with a matching SHA-256 and seal file");
    char src[128], dst[128], seal[160], line[200], want[65];
    snprintf(src, sizeof(src), "%s/disk.raw", g_dir);
    snprintf(dst, sizeof(dst), "%s/disk.img", g_dir);
    FILE *fp = fopen(src, "wb");
    ASSERT_TRUE(fp != NULL, "create source");
    for (int i = 0; i < 3 * 1024 * 1024 + 123; i++) fputc(i * 7 & 0xff, fp);  // not a multiple of the chunk
    fclose(fp);

    disk_image_result_t r;
    ASSERT_INT_EQ(disk_image_acquire(src, dst, &r), BOOTLE_OK, "acquire succeeds");
    ASSERT_TRUE(r.bytes == 3u * 1024 * 1024 + 123 && r.bad_bytes == 0, "all bytes copied, none bad");
    ASSERT_TRUE(sha256_file_hex(src, want), "hash source");
    ASSERT_STR_EQ(r.sha256, want, "image hash equals source hash");
    ASSERT_TRUE(sha256_file_hex(dst, want), "hash image");
    ASSERT_STR_EQ(r.sha256, want, "image file hash equals reported hash");
    snprintf(seal, sizeof(seal), "%s.sha256", dst);
    fp = fopen(seal, "r");
    ASSERT_TRUE(fp && fgets(line, sizeof(line), fp), "seal file written");
    fclose(fp);
    ASSERT_TRUE(strncmp(line, r.sha256, 64) == 0 && strstr(line, "  disk.img"), "seal in sha256sum format");

    ASSERT_TRUE(disk_image_acquire(src, dst, &r) != BOOTLE_OK, "an existing image is never overwritten");
    ASSERT_TRUE(disk_image_acquire("/nonexistent/bootle", "/tmp/x", &r) != BOOTLE_OK, "missing source fails");
    TEST_PASS("Image is a byte copy with a matching SHA-256 and seal file");
}

static void test_not_a_disk(void) {
    TEST_START("A directory or FIFO source is refused without imaging");
    char fifo[128], dst[128];
    snprintf(fifo, sizeof(fifo), "%s/pipe", g_dir);
    snprintf(dst, sizeof(dst), "%s/bad.img", g_dir);
    ASSERT_TRUE(mkfifo(fifo, 0600) == 0, "plant FIFO");
    disk_image_result_t r;
    ASSERT_INT_EQ(disk_image_acquire(fifo, dst, &r), BOOTLE_ERR_INVALID_ARG, "FIFO refused, not blocked on");
    ASSERT_INT_EQ(disk_image_acquire(g_dir, dst, &r), BOOTLE_ERR_INVALID_ARG, "directory refused");
    ASSERT_TRUE(access(dst, F_OK) != 0, "no image created");
    TEST_PASS("A directory or FIFO source is refused without imaging");
}

/* A destination near PATH_MAX keeps its sidecar names whole instead of truncating them to another file. */
static void test_long_dst(void) {
    TEST_START("Sidecar files keep long destination names");
    char src[128], dir[600], dst[700], seal[720];
    snprintf(src, sizeof(src), "%s/small.raw", g_dir);
    FILE *fp = fopen(src, "wb");
    ASSERT_TRUE(fp && fputs("data", fp) >= 0, "create source");
    fclose(fp);
    snprintf(dir, sizeof(dir), "%s/%0200d/%0200d/%0100d", g_dir, 0, 0, 0);
    char cmd[700];
    snprintf(cmd, sizeof(cmd), "mkdir -p %s", dir);
    ASSERT_TRUE(system(cmd) == 0, "make deep folder");
    snprintf(dst, sizeof(dst), "%s/disk.img", dir);  // over 500 characters
    snprintf(seal, sizeof(seal), "%s.sha256", dst);
    disk_image_result_t r;
    ASSERT_INT_EQ(disk_image_acquire(src, dst, &r), BOOTLE_OK, "acquire succeeds");
    ASSERT_TRUE(strlen(dst) > 500 && access(seal, F_OK) == 0, "seal written next to the image");
    TEST_PASS("Sidecar files keep long destination names");
}

int main(void) {
    printf("\n--- Running Disk Image Tests ---\n");
    if (!mkdtemp(g_dir)) return 1;
    test_image_matches_source();
    test_not_a_disk();
    test_long_dst();
    char cmd[160];
    snprintf(cmd, sizeof(cmd), "rm -rf %s", g_dir);
    if (system(cmd) != 0) printf("cleanup failed\n");
    TEST_SUMMARY();
}
