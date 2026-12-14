/**
 * @file test_health_map.c
 * @brief Disk surface map (coverage, JSON, read-only, refusals) and RAM map (cells, meminfo cap, EDAC,
 *        bit-flip detection).
 */
#include "test_framework.h"
#include "crypto_utils.h"
#include "health_map.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static char g_dir[] = "/tmp/bootle_hm_XXXXXX";
static health_disk_map_t g_disk;
static health_ram_map_t g_ram;

static void write_text(const char *path, const char *s) {
    FILE *f = fopen(path, "w");
    if (f) { fputs(s, f); fclose(f); }
}

/* Cells tile [0, size) with no gap or overlap, and the counts add up. */
static bool disk_covers(const health_disk_map_t *m) {
    uint64_t next = 0;
    unsigned sum = 0;
    for (unsigned i = 0; i < m->ncells; i++) {
        if (m->cell[i].offset != next) return false;
        if ((m->cell[i].length == 0) != (m->cell[i].status == HM_SKIPPED)) return false;
        next += m->cell[i].length;
    }
    for (int s = 0; s < 5; s++) sum += m->count[s];
    return next == m->size_bytes && sum == m->ncells;
}

static void test_disk_map_file(void) {
    TEST_START("disk map: sampled and full cover a file, JSON shape, file unchanged");
    char path[64], before[65], after[65];
    snprintf(path, sizeof(path), "%s/disk.img", g_dir);
    size_t n = 3 * 1024 * 1024 + 123;
    uint8_t *b = malloc(n);
    ASSERT_TRUE(b != NULL, "alloc");
    for (size_t i = 0; i < n; i++) b[i] = (uint8_t)(i * 31u);
    FILE *f = fopen(path, "wb");
    ASSERT_TRUE(f && fwrite(b, 1, n, f) == n && fclose(f) == 0, "write image");
    free(b);
    ASSERT_TRUE(sha256_file_hex(path, before), "hash before");

    for (int full = 0; full < 2; full++) {
        ASSERT_INT_EQ(health_map_disk_scan(path, 64, full, &g_disk), 0, "scan");
        ASSERT_TRUE(g_disk.size_bytes == n, "size");
        ASSERT_TRUE(disk_covers(&g_disk), "coverage");
        ASSERT_INT_EQ(g_disk.count[HM_DEAD], 0, "no dead cells");
        ASSERT_TRUE(g_disk.bad_bytes == 0, "no bad bytes");
        char *json = NULL;
        size_t jl = 0;
        FILE *mf = open_memstream(&json, &jl);
        ASSERT_TRUE(mf != NULL, "memstream");
        health_map_disk_write_json(&g_disk, path, full, mf);
        fclose(mf);
        ASSERT_TRUE(strncmp(json, "{\"kind\":\"disk\",\"device\":\"", 25) == 0, "JSON head");
        ASSERT_TRUE(strstr(json, full ? "\"mode\":\"full\"" : "\"mode\":\"sampled\"") != NULL, "mode");
        ASSERT_TRUE(strstr(json, "\"cells\":64,") != NULL, "cells");
        ASSERT_TRUE(strstr(json, "{\"i\":63,") != NULL && strstr(json, "{\"i\":64,") == NULL, "64 blocks");
        ASSERT_TRUE(strcmp(json + jl - 3, "]}\n") == 0, "JSON tail");
        free(json);
    }
    ASSERT_TRUE(sha256_file_hex(path, after) && strcmp(before, after) == 0, "SHA-256 unchanged");
    TEST_PASS("disk map: file");
}

static void test_disk_map_tiny(void) {
    TEST_START("disk map: a file smaller than the cell count leaves empty cells skipped");
    char path[64];
    snprintf(path, sizeof(path), "%s/tiny.img", g_dir);
    write_text(path, "0123456789");
    ASSERT_INT_EQ(health_map_disk_scan(path, 16, false, &g_disk), 0, "scan");
    ASSERT_TRUE(disk_covers(&g_disk), "coverage");
    ASSERT_INT_EQ(g_disk.count[HM_SKIPPED], 6, "6 empty cells");
    ASSERT_INT_EQ(g_disk.count[HM_OK] + g_disk.count[HM_SLOW], 10, "10 one-byte cells read");
    TEST_PASS("disk map: tiny");
}

static void test_disk_map_refusals(void) {
    TEST_START("disk map: refuses directories, FIFOs, char devices and bad cell counts");
    char fifo[64];
    snprintf(fifo, sizeof(fifo), "%s/fifo", g_dir);
    ASSERT_TRUE(mkfifo(fifo, 0600) == 0, "plant FIFO");
    ASSERT_INT_EQ(health_map_disk_scan(g_dir, 64, false, &g_disk), -1, "directory");
    ASSERT_INT_EQ(health_map_disk_scan(fifo, 64, false, &g_disk), -1, "FIFO");
    ASSERT_INT_EQ(health_map_disk_scan("/dev/null", 64, false, &g_disk), -1, "char device");
    ASSERT_INT_EQ(health_map_disk_scan("/nonexistent/x", 64, false, &g_disk), -1, "missing");
    ASSERT_INT_EQ(health_map_disk_scan("/dev/null", 8, false, &g_disk), -1, "too few cells");
    ASSERT_INT_EQ(health_map_disk_scan("/dev/null", 2048, false, &g_disk), -1, "too many cells");
    unlink(fifo);
    TEST_PASS("disk map: refusals");
}

static void test_meminfo_cap(void) {
    TEST_START("meminfo: MemTotal / MemAvailable parsed, test capped at half of MemAvailable");
    char path[64];
    uint64_t total = 0, avail = 0;
    snprintf(path, sizeof(path), "%s/meminfo", g_dir);
    write_text(path, "MemTotal:        1048576 kB\nMemFree:          100 kB\nMemAvailable:     4096 kB\n");
    ASSERT_TRUE(health_map_read_meminfo(path, &total, &avail), "parse");
    ASSERT_TRUE(total == 1024ull * 1024 * 1024 && avail == 4ull * 1024 * 1024, "bytes");
    ASSERT_TRUE(health_map_ram_cap(64ull << 20, avail) == 2ull << 20, "capped at half");
    ASSERT_TRUE(health_map_ram_cap(1ull << 20, avail) == 1ull << 20, "request below cap");
    write_text(path, "MemTotal: 1024 kB\n");
    ASSERT_TRUE(!health_map_read_meminfo(path, &total, &avail), "no MemAvailable");
    TEST_PASS("meminfo cap");
}

static void test_edac(void) {
    TEST_START("EDAC: counts summed over mc*, -1 when absent");
    char edac[64], p[128];
    int64_t ce = 0, ue = 0;
    snprintf(edac, sizeof(edac), "%s/edac", g_dir);
    ASSERT_TRUE(mkdir(edac, 0700) == 0, "mkdir");
    snprintf(p, sizeof(p), "%s/power", edac);
    ASSERT_TRUE(mkdir(p, 0700) == 0, "non-mc dir");
    health_map_read_edac(edac, &ce, &ue);
    ASSERT_TRUE(ce == -1 && ue == -1, "absent");
    health_map_read_edac("/nonexistent/edac", &ce, &ue);
    ASSERT_TRUE(ce == -1 && ue == -1, "missing dir");
    for (int i = 0; i < 2; i++) {
        snprintf(p, sizeof(p), "%s/mc%d", edac, i);
        ASSERT_TRUE(mkdir(p, 0700) == 0, "mc dir");
        snprintf(p, sizeof(p), "%s/mc%d/ce_count", edac, i);
        write_text(p, i ? "5\n" : "2\n");
        snprintf(p, sizeof(p), "%s/mc%d/ue_count", edac, i);
        write_text(p, i ? "1\n" : "0\n");
    }
    health_map_read_edac(edac, &ce, &ue);
    ASSERT_TRUE(ce == 7 && ue == 1, "summed");
    TEST_PASS("EDAC");
}

static void test_bit_flip(void) {
    TEST_START("RAM patterns: clean buffer passes, one flipped bit is caught in every pattern");
    size_t n = 4096 + 5;
    uint8_t *b = malloc(n);
    ASSERT_TRUE(b != NULL, "alloc");
    ASSERT_TRUE(health_map_verify_buffer(b, n, 42) == 0, "clean");
    for (int p = 0; p < HEALTH_MAP_NPATTERNS; p++) {
        health_map_fill(b, n, p, 42);
        ASSERT_TRUE(health_map_check(b, n, p, 42) == 0, "fill matches");
        b[1000] ^= 0x10;
        b[n - 1] ^= 0x01;
        ASSERT_TRUE(health_map_check(b, n, p, 42) == 2, "two flipped bytes caught");
    }
    /* The xorshift pattern depends on the address: a word copied from elsewhere (aliasing) is caught. */
    health_map_fill(b, n, 4, 42);
    memcpy(b + 8, b + 16, 8);
    ASSERT_TRUE(health_map_check(b, n, 4, 42) > 0, "aliasing caught");
    free(b);
    TEST_PASS("bit flip");
}

static void test_ram_map(void) {
    TEST_START("RAM map: 4 MiB test, tested + reserved = cells, lengths sum to tested_bytes, JSON shape");
    char mi[64], edac[64];
    snprintf(mi, sizeof(mi), "%s/meminfo2", g_dir);
    snprintf(edac, sizeof(edac), "%s/edac", g_dir);
    write_text(mi, "MemTotal:        1048576 kB\nMemAvailable:     524288 kB\n");
    ASSERT_INT_EQ(health_map_ram_scan(4, 256, mi, edac, &g_ram), 0, "scan");
    ASSERT_TRUE(g_ram.tested_bytes == 4ull << 20, "tested 4 MiB");
    ASSERT_TRUE(g_ram.edac_ce == 7 && g_ram.edac_ue == 1, "EDAC from fake sysfs");
    ASSERT_INT_EQ(g_ram.count[HM_RESERVED], 255, "255 reserved");
    ASSERT_INT_EQ(g_ram.count[HM_OK] + g_ram.count[HM_SLOW] + g_ram.count[HM_DEAD] + g_ram.count[HM_RESERVED], 256,
                  "counts sum to cells");
    ASSERT_TRUE(g_ram.errors == 0, "no errors");
    uint64_t sum = 0;
    for (unsigned i = 0; i < g_ram.ncells; i++)
        if (g_ram.cell[i].status != HM_RESERVED) sum += g_ram.cell[i].length;
    ASSERT_TRUE(sum == g_ram.tested_bytes, "tested lengths sum");

    /* 64 MiB of 128 MiB total, 16 cells: 8 tested cells. */
    write_text(mi, "MemTotal: 131072 kB\nMemAvailable: 131072 kB\n");
    ASSERT_INT_EQ(health_map_ram_scan(64, 16, mi, "/nonexistent", &g_ram), 0, "scan 2");
    ASSERT_INT_EQ(g_ram.count[HM_RESERVED], 8, "half reserved");
    ASSERT_TRUE(g_ram.edac_ce == -1, "no EDAC");

    char *json = NULL;
    size_t jl = 0;
    FILE *mf = open_memstream(&json, &jl);
    ASSERT_TRUE(mf != NULL, "memstream");
    health_map_ram_write_json(&g_ram, mf);
    fclose(mf);
    ASSERT_TRUE(strncmp(json, "{\"kind\":\"ram\",\"total_bytes\":134217728,", 38) == 0, "JSON head");
    ASSERT_TRUE(strstr(json, "\"edac_ce\":-1,\"edac_ue\":-1,\"cells\":16,") != NULL, "EDAC + cells");
    ASSERT_TRUE(strstr(json, "\"reserved\":8,") != NULL, "reserved count");
    ASSERT_TRUE(strstr(json, "{\"i\":15,") != NULL && strcmp(json + jl - 3, "]}\n") == 0, "blocks");
    free(json);

    write_text(mi, "MemTotal: 131072 kB\nMemAvailable: 0 kB\n");
    ASSERT_INT_EQ(health_map_ram_scan(4, 16, mi, NULL, &g_ram), -1, "nothing available");
    ASSERT_INT_EQ(health_map_ram_scan(3, 16, mi, NULL, &g_ram), -1, "below 4 MiB");
    ASSERT_INT_EQ(health_map_ram_scan(4096, 16, mi, NULL, &g_ram), -1, "above 2048 MiB");
    TEST_PASS("RAM map");
}

int main(void) {
    printf("--- health_map ---\n");
    if (!mkdtemp(g_dir)) return 1;
    test_disk_map_file();
    test_disk_map_tiny();
    test_disk_map_refusals();
    test_meminfo_cap();
    test_edac();
    test_bit_flip();
    test_ram_map();
    char cmd[128];
    snprintf(cmd, sizeof(cmd), "rm -rf %s", g_dir);
    if (system(cmd) != 0) return 1;
    TEST_SUMMARY();
    return 0;
}
