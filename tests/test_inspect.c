/**
 * @file test_inspect.c
 * @brief Inspect capture: hashes, PE/ELF/MBR maps, hex rows, containment, truncated PE headers, paging, and
 *        arch / entry point / imports / signer metadata.
 */
#include "test_framework.h"
#include "crypto_utils.h"
#include "inspect.h"
#include "inspect_fixture.h"
#include "pe_fixture.h"

#include <openssl/evp.h>

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static inspect_sample_t g_s;

static void put32(uint8_t *p, uint32_t v) { p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24); }

static bool write_file(const char *path, const uint8_t *b, size_t n) {
    FILE *f = fopen(path, "wb");
    if (!f) return false;
    bool ok = fwrite(b, 1, n, f) == n;
    return fclose(f) == 0 && ok;
}

/* PE32+ x86-64 with .text (code, random bytes) and .data (zeros). */
static size_t make_pe(uint8_t *b, size_t cap) {
    memset(b, 0, cap);
    b[0] = 'M'; b[1] = 'Z';
    put32(b + 0x3c, 0x80);
    memcpy(b + 0x80, "PE\0\0", 4);
    b[0x84] = 0x64; b[0x85] = 0x86;          /* machine x86-64 */
    b[0x86] = 2;                             /* two sections */
    b[0x94] = 0xf0;                          /* optional header size */
    b[0x98] = 0x0b; b[0x99] = 0x02;          /* PE32+ */
    uint8_t *sec = b + 0x98 + 0xf0;
    memcpy(sec, ".text", 5);
    put32(sec + 16, 0x1000); put32(sec + 20, 0x400); put32(sec + 36, 0x60000020);
    memcpy(sec + 40, ".data", 5);
    put32(sec + 56, 0x200); put32(sec + 60, 0x1400); put32(sec + 76, 0xC0000040);
    srand(7);
    for (size_t i = 0x400; i < 0x1400; i++) b[i] = (uint8_t)rand();
    return 0x1600;
}

static void test_pe_map_and_hashes(void) {
    TEST_START("test_pe_map_and_hashes");
    static uint8_t b[0x1600];
    size_t n = make_pe(b, sizeof(b));
    char path[] = "/tmp/bootle_inspect_pe_XXXXXX";
    int fd = mkstemp(path);
    ASSERT_TRUE(fd >= 0 && write_file(path, b, n), "write PE fixture");
    close(fd);
    bootle_error_t e = inspect_capture(NULL, path, 1u << 20, &g_s);
    char want[65];
    sha256_buffer_hex(b, n, want);
    unlink(path);
    ASSERT_INT_EQ(e, BOOTLE_OK, "capture succeeds");
    ASSERT_STR_EQ(g_s.format, "PE32+ x86-64", "format");
    ASSERT_TRUE(g_s.len == n && g_s.file_size == n && g_s.hashed_len == n, "whole file kept and hashed");
    ASSERT_STR_EQ(g_s.sha256, want, "SHA-256 matches");
    ASSERT_INT_EQ(g_s.region_count, 2, "two sections");
    ASSERT_STR_EQ(g_s.regions[0].name, ".text", "first section name");
    ASSERT_TRUE(g_s.regions[0].exec && !g_s.regions[1].exec, "only .text is code");
    ASSERT_TRUE(g_s.regions[0].entropy > 7.5 && g_s.regions[1].entropy < 0.01, "random code high, zeros low");
    ASSERT_TRUE(inspect_entropy_char(g_s.regions[0].entropy) == '@' && inspect_entropy_char(0) == ' ', "scale ends");
    TEST_PASS("test_pe_map_and_hashes");
}

static void test_hex_row(void) {
    TEST_START("test_hex_row");
    char row[128];
    inspect_hex_row(&g_s, 0, row, sizeof(row));
    ASSERT_TRUE(strncmp(row, "00000000  4d 5a 00 00 00 00 00 00  00 00", 40) == 0, "offset and bytes");
    ASSERT_TRUE(strstr(row, "|MZ..............|") != NULL, "printable column");
    inspect_hex_row(&g_s, g_s.len, row, sizeof(row));
    ASSERT_STR_EQ(row, "", "past the end is empty");
    TEST_PASS("test_hex_row");
}

static void test_elf_and_mbr(void) {
    TEST_START("test_elf_and_mbr");
    ASSERT_INT_EQ(inspect_capture(NULL, "/proc/self/exe", 1u << 20, &g_s), BOOTLE_OK, "capture own binary");
    ASSERT_TRUE(strncmp(g_s.format, "ELF64", 5) == 0, "ELF format");
    bool code = false;
    for (int i = 0; i < g_s.region_count; i++) code |= strcmp(g_s.regions[i].name, ".text") == 0 && g_s.regions[i].exec;
    ASSERT_TRUE(code, ".text found as code");

    static uint8_t m[4096];
    memset(m, 0, sizeof(m));
    m[510] = 0x55; m[511] = 0xAA;
    char path[] = "/tmp/bootle_inspect_mbr_XXXXXX";
    int fd = mkstemp(path);
    ASSERT_TRUE(fd >= 0 && write_file(path, m, sizeof(m)), "write MBR fixture");
    close(fd);
    bootle_error_t e = inspect_capture(NULL, path, sizeof(m), &g_s);
    unlink(path);
    ASSERT_INT_EQ(e, BOOTLE_OK, "capture MBR");
    ASSERT_STR_EQ(g_s.format, "MBR boot sector", "MBR format");
    ASSERT_INT_EQ(g_s.region_count, 4, "boot code, table, signature, gap");
    TEST_PASS("test_elf_and_mbr");
}

static void test_symlink_escape_refused(void) {
    TEST_START("test_symlink_escape_refused");
    char dir[] = "/tmp/bootle_inspect_root_XXXXXX";
    ASSERT_TRUE(mkdtemp(dir) != NULL, "make root");
    char link[64];
    snprintf(link, sizeof(link), "%s/evil", dir);
    ASSERT_TRUE(symlink("/etc/hostname", link) == 0, "plant symlink");
    bootle_error_t e = inspect_capture(dir, link, 4096, &g_s);
    unlink(link);
    rmdir(dir);
    ASSERT_INT_EQ(e, BOOTLE_ERR_PERMISSION_DENIED, "symlink out of the target is refused");
    TEST_PASS("test_symlink_escape_refused");
}

static void test_read_error_leaves_slot_free(void) {
    TEST_START("test_read_error_leaves_slot_free");
    /* /proc/self/mem is a regular file whose page 0 is unmapped: pread fails with EIO. */
    ASSERT_INT_EQ(inspect_capture(NULL, "/proc/self/mem", 4096, &g_s), BOOTLE_ERR_IO, "unreadable file fails");
    ASSERT_TRUE(g_s.path[0] == '\0', "failed capture leaves no path behind");
    ASSERT_INT_EQ(inspect_capture(NULL, "/proc/self/exe", 4096, &g_s), BOOTLE_OK, "next file still captured");
    ASSERT_STR_EQ(g_s.path, "/proc/self/exe", "slot holds the readable file");
    TEST_PASS("test_read_error_leaves_slot_free");
}

/* Every truncation and a hostile section count / header offset must stay inside the sample (ASan in CI). */
static void test_truncated_pe(void) {
    TEST_START("test_truncated_pe");
    static uint8_t b[0x1600];
    char path[] = "/tmp/bootle_inspect_cut_XXXXXX";
    int fd = mkstemp(path);
    ASSERT_TRUE(fd >= 0, "temp file");
    close(fd);
    for (int variant = 0; variant < 3; variant++) {
        size_t n = make_pe(b, sizeof(b));
        if (variant == 1) { b[0x86] = 0xff; b[0x87] = 0xff; }
        if (variant == 2) put32(b + 0x3c, 0xfffffff0u);
        for (size_t cut = 0; cut <= 0x300; cut += 3) {
            ASSERT_TRUE(write_file(path, b, cut < n ? cut : n), "write cut");
            ASSERT_INT_EQ(inspect_capture(NULL, path, 1u << 20, &g_s), BOOTLE_OK, "capture never fails on bad headers");
            ASSERT_TRUE(g_s.region_count <= INSPECT_MAX_REGIONS, "region cap holds");
        }
    }
    unlink(path);
    TEST_PASS("test_truncated_pe");
}

/* Serialize to a heap buffer: a full 256 KiB sample is about 350 KiB of Base64. */
static char *to_json(const inspect_sample_t *s) {
    char *buf = NULL;
    size_t n = 0;
    FILE *fp = open_memstream(&buf, &n);
    if (!fp) return NULL;
    inspect_write_json(s, fp);
    fclose(fp);
    return buf;
}

/* data_b64 decodes back to exactly the sample bytes. */
static bool b64_round_trips(const char *j, const inspect_sample_t *s) {
    const char *b = strstr(j, "\"data_b64\":\"");
    if (!b) return false;
    b += 12;
    const char *e = strchr(b, '"');
    size_t n = e ? (size_t)(e - b) : 0;
    unsigned char *out = malloc(n / 4 * 3 + 3);
    int got = out && n % 4 == 0 ? EVP_DecodeBlock(out, (const unsigned char *)b, (int)n) : -1;
    size_t pad = (size_t)(n >= 2 && b[n - 1] == '=') + (size_t)(n >= 2 && b[n - 2] == '='); /* EVP_DecodeBlock keeps the pad bytes */
    bool ok = got >= 0 && (size_t)got - pad == s->len && memcmp(out, s->data, s->len) == 0;
    free(out);
    return ok;
}

static void test_json(void) {
    TEST_START("test_json");
    static uint8_t b[0x1600];
    size_t n = make_pe(b, sizeof(b));
    char path[] = "/tmp/bootle_inspect_json_XXXXXX";
    int fd = mkstemp(path);
    ASSERT_TRUE(fd >= 0 && write_file(path, b, n), "write PE fixture");
    close(fd);
    bootle_error_t e = inspect_capture(NULL, path, 1u << 20, &g_s);
    unlink(path);
    ASSERT_INT_EQ(e, BOOTLE_OK, "capture PE");
    snprintf(g_s.path, sizeof(g_s.path), "/esp/a\"b\\c\x01\xff.efi");
    char *j = to_json(&g_s);
    ASSERT_TRUE(j != NULL, "serialize");
    ASSERT_TRUE(strncmp(j, "{\"path\":\"/esp/a\\\"b\\\\c\\u0001\\ufffd.efi\",\"format\":\"PE32+ x86-64\",", 63) == 0,
                "path escaped, bad UTF-8 replaced");
    ASSERT_TRUE(strstr(j, "\"file_size\":5632,\"hashed_len\":5632,") != NULL, "sizes");
    ASSERT_TRUE(strstr(j, g_s.sha256) && strstr(j, g_s.md5), "hashes");
    ASSERT_TRUE(strstr(j, "\"regions_total\":2,\"regions\":[{\"name\":\".text\",\"offset\":1024,\"size\":4096,\"exec\":true,") != NULL,
                "section map");
    ASSERT_TRUE(strstr(j, "\"block_size\":4096,\"block_entropy\":[") != NULL && strstr(j, "\"sample_len\":5632,") != NULL,
                "two entropy blocks for 5632 bytes");
    ASSERT_TRUE(strcmp(j + strlen(j) - 3, "\"}\n") == 0, "one object, one line");
    ASSERT_TRUE(b64_round_trips(j, &g_s), "Base64 decodes to the sample");
    for (const unsigned char *p = (const unsigned char *)j; *p; p++)
        if (*p < 0x20 && p[1]) ASSERT_TRUE(false, "no raw control byte before the final newline");
    free(j);

    ASSERT_INT_EQ(inspect_capture(NULL, "/proc/self/exe", 1u << 20, &g_s), BOOTLE_OK, "capture ELF");
    j = to_json(&g_s);
    ASSERT_TRUE(j && strstr(j, "\"format\":\"ELF64") && strstr(j, "\"name\":\".text\""), "ELF format and sections");
    ASSERT_TRUE(j && g_s.len == INSPECT_MAX_BYTES && b64_round_trips(j, &g_s), "a full 256 KiB sample round-trips");
    free(j);

    memset(&g_s, 0, sizeof(g_s));
    snprintf(g_s.format, sizeof(g_s.format), "MBR boot sector");
    g_s.len = 1;
    j = to_json(&g_s);
    ASSERT_TRUE(j && strstr(j, "\"MBR boot sector\"") && strstr(j, "\"regions\":[],") && strstr(j, "\"data_b64\":\"AA==\""),
                "empty map and a one-byte sample");
    ASSERT_TRUE(j && strstr(j, "\"sample_offset\":0,\"arch\":\"\",\"entry_offset\":0,\"signer\":\"\",\"imports_total\":0,\"imports\":[],"),
                "metadata keys with nothing found");
    free(j);

    static uint8_t p[0x600];
    inspect_parse_meta(p, ifx_pe_imports(p, sizeof(p)), &g_s);
    j = to_json(&g_s);
    ASSERT_TRUE(j && strstr(j, "\"arch\":\"x86_64\",\"entry_offset\":528,\"signer\":\"\",\"imports_total\":2,"
                               "\"imports\":[\"KERNEL32.dll!ExitProcess\",\"KERNEL32.dll!#7\"],"),
                "metadata keys");
    free(j);
    TEST_PASS("test_json");
}

static bool write_temp(char *path, const uint8_t *b, size_t n) {
    int fd = mkstemp(path);
    if (fd < 0) return false;
    close(fd);
    return write_file(path, b, n);
}

static void test_pe_meta(void) {
    TEST_START("test_pe_meta");
    static uint8_t b[0x600];
    size_t n = ifx_pe_imports(b, sizeof(b));
    char path[] = "/tmp/bootle_inspect_imp_XXXXXX";
    ASSERT_TRUE(write_temp(path, b, n), "write PE fixture");
    bootle_error_t e = inspect_capture(NULL, path, 1u << 20, &g_s);
    unlink(path);
    ASSERT_INT_EQ(e, BOOTLE_OK, "capture PE");
    ASSERT_STR_EQ(g_s.arch, "x86_64", "arch");
    ASSERT_TRUE(g_s.entry_offset == 0x210, "entry RVA 0x1010 is file offset 0x210");
    ASSERT_TRUE(g_s.import_count == 2 && g_s.imports_total == 2, "two imports");
    ASSERT_STR_EQ(g_s.imports[0], "KERNEL32.dll!ExitProcess", "import by name");
    ASSERT_STR_EQ(g_s.imports[1], "KERNEL32.dll!#7", "import by ordinal");
    ASSERT_STR_EQ(g_s.signer, "", "unsigned");

    /* A descriptor pointing outside every section and a name RVA past the end add nothing. */
    ifx_le(b + 0x98 + 120, 0x9000, 4);
    inspect_parse_meta(b, n, &g_s);
    ASSERT_TRUE(g_s.imports_total == 0 && g_s.entry_offset == 0x210, "unmapped import table ignored");
    ifx_pe_imports(b, sizeof(b));
    ifx_le(b + 0x30c, 0xfffffff0u, 4);
    inspect_parse_meta(b, n, &g_s);
    ASSERT_INT_EQ(g_s.imports_total, 0, "unmapped DLL name stops the walk");
    TEST_PASS("test_pe_meta");
}

static void test_elf_meta(void) {
    TEST_START("test_elf_meta");
    static uint8_t b[0x440];
    for (int is64 = 0; is64 < 2; is64++) {
        size_t n = ifx_elf(b, sizeof(b), is64);
        inspect_parse_meta(b, n, &g_s);
        ASSERT_STR_EQ(g_s.arch, is64 ? "x86_64" : "i386", "arch");
        ASSERT_TRUE(g_s.entry_offset == 0x100, "entry vaddr maps through PT_LOAD");
        ASSERT_TRUE(g_s.import_count == 2 && g_s.imports_total == 2, "needed library and one undefined symbol");
        ASSERT_STR_EQ(g_s.imports[0], "libc.so.6", "DT_NEEDED");
        ASSERT_STR_EQ(g_s.imports[1], "puts", "undefined symbol; defined main left out");
    }
    /* max_bytes bounds the metadata read too: an ASan build keeps its dynamic tables past 1 MiB. */
    ASSERT_INT_EQ(inspect_capture(NULL, "/proc/self/exe", 64u << 20, &g_s), BOOTLE_OK, "capture own binary");
    ASSERT_TRUE(strcmp(g_s.arch, "") != 0 && g_s.entry_offset > 0 && g_s.import_count > 0, "own binary has metadata");

    static uint8_t m[512];
    memset(m, 0, sizeof(m));
    m[510] = 0x55; m[511] = 0xAA;
    inspect_parse_meta(m, sizeof(m), &g_s);
    ASSERT_TRUE(strcmp(g_s.arch, "mbr16") == 0 && g_s.entry_offset == 0, "MBR runs from byte 0");
    m[511] = 0;
    inspect_parse_meta(m, sizeof(m), &g_s);
    ASSERT_TRUE(strcmp(g_s.arch, "") == 0 && g_s.entry_offset == -1 && g_s.imports_total == 0, "plain data has none");
    TEST_PASS("test_elf_meta");
}

static void test_signer(void) {
    TEST_START("test_signer");
    static uint8_t b[0x1000];
    size_t n = sign_pe(b, sizeof(b));
    char path[] = "/tmp/bootle_inspect_sig_XXXXXX";
    ASSERT_TRUE(n > 0 && write_temp(path, b, n), "write signed PE");
    bootle_error_t e = inspect_capture(NULL, path, 1u << 20, &g_s);
    unlink(path);
    ASSERT_INT_EQ(e, BOOTLE_OK, "capture signed PE");
    ASSERT_STR_EQ(g_s.signer, "CN=Bootle Test", "signer subject");
    memset(b + 0x308, 0xC5, n - 0x308);
    inspect_parse_meta(b, n, &g_s);
    ASSERT_STR_EQ(g_s.signer, "", "garbage signature has no signer");
    TEST_PASS("test_signer");
}

/* Pages of a 300 KiB file: PE headers first, then a byte pattern. */
static void test_paging(void) {
    TEST_START("test_paging");
    enum { SZ = 300 * 1024 };
    static uint8_t b[SZ];
    for (size_t i = 0; i < SZ; i++) b[i] = (uint8_t)(i * 7 + (i >> 10));
    ifx_pe_imports(b, 0x600);
    char path[] = "/tmp/bootle_inspect_page_XXXXXX";
    ASSERT_TRUE(write_temp(path, b, SZ), "write paged fixture");

    ASSERT_INT_EQ(inspect_capture_at(NULL, path, 0, 1u << 20, &g_s), BOOTLE_OK, "page 0");
    ASSERT_TRUE(g_s.sample_offset == 0 && g_s.len == INSPECT_MAX_BYTES && g_s.hashed_len == SZ && g_s.sha256[0],
                "page 0 is today's capture");

    ASSERT_INT_EQ(inspect_capture_at(NULL, path, 0x1000, 1u << 20, &g_s), BOOTLE_OK, "mid-file page");
    ASSERT_TRUE(g_s.sample_offset == 0x1000 && g_s.len == INSPECT_MAX_BYTES && memcmp(g_s.data, b + 0x1000, g_s.len) == 0,
                "256 KiB from the offset");
    ASSERT_TRUE(g_s.hashed_len == 0 && g_s.sha256[0] == '\0' && g_s.md5[0] == '\0' && g_s.file_size == SZ, "no hashes");
    ASSERT_STR_EQ(g_s.format, "PE32+ x86-64", "format from the headers");
    ASSERT_TRUE(g_s.region_count == 1 && g_s.entry_offset == 0x210 && g_s.import_count == 2, "map and metadata kept");
    char row[128];
    inspect_hex_row(&g_s, 16, row, sizeof(row));
    ASSERT_TRUE(strncmp(row, "00001010  ", 10) == 0, "hex rows show file offsets");

    ASSERT_INT_EQ(inspect_capture_at(NULL, path, SZ - 100, 1u << 20, &g_s), BOOTLE_OK, "last page");
    ASSERT_TRUE(g_s.len == 100 && memcmp(g_s.data, b + SZ - 100, 100) == 0, "short tail");
    for (int k = 0; k < 2; k++) {
        uint64_t off = k ? UINT64_MAX : SZ;
        ASSERT_INT_EQ(inspect_capture_at(NULL, path, off, 1u << 20, &g_s), BOOTLE_OK, "page past the end");
        ASSERT_TRUE(g_s.len == 0 && g_s.sample_offset == off && g_s.file_size == SZ, "empty page, sizes kept");
        ASSERT_STR_EQ(g_s.format, "PE32+ x86-64", "format past the end");
    }
    char *j = to_json(&g_s);
    ASSERT_TRUE(j && strstr(j, "\"sample_offset\":18446744073709551615,") && strstr(j, "\"sample_len\":0,"),
                "JSON page fields");
    free(j);
    unlink(path);
    TEST_PASS("test_paging");
}

int main(void) {
    printf("--- Inspect ---\n");
    test_pe_map_and_hashes();
    test_hex_row();
    test_elf_and_mbr();
    test_symlink_escape_refused();
    test_read_error_leaves_slot_free();
    test_truncated_pe();
    test_json();
    test_pe_meta();
    test_elf_meta();
    test_signer();
    test_paging();
    TEST_SUMMARY();
}
