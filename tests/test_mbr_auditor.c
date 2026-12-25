/**
 * @file test_mbr_auditor.c
 * @brief Unit tests for MBR, Track 0 Slack Gap, and VBR bootkit forensic analyzer.
 */
#include "test_framework.h"
#include "mbr_auditor.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static void test_clean_grub2_mbr(void) {
    TEST_START("test_clean_grub2_mbr");

    uint8_t mbr[512];
    memset(mbr, 0, sizeof(mbr));

    // GRUB2 jump & string
    mbr[0] = 0xEB;
    mbr[1] = 0x63;
    mbr[2] = 0x90;
    memcpy(&mbr[0x180], "Welcome to GRUB!", 16);

    // Boot signature
    mbr[510] = 0x55;
    mbr[511] = 0xAA;

    // Partition 1: Linux Rootfs at LBA 2048 (size 1000000 sectors), Active
    mbr_partition_record_t *p1 = (mbr_partition_record_t *)&mbr[MBR_PARTITION_TABLE_OFFSET];
    p1->status = 0x80;
    p1->partition_type = 0x83; // Linux
    p1->lba_start = 2048;
    p1->sector_count = 1000000;

    // Partition 2: Linux Swap at LBA 1002048
    mbr_partition_record_t *p2 = (mbr_partition_record_t *)&mbr[MBR_PARTITION_TABLE_OFFSET + 16];
    p2->status = 0x00;
    p2->partition_type = 0x82; // Linux Swap
    p2->lba_start = 1002048;
    p2->sector_count = 8000;

    mbr_scan_result_t res;
    memset(&res, 0, sizeof(res));

    bootle_error_t err = mbr_audit_buffer(mbr, sizeof(mbr), "/dev/sda", &res);
    ASSERT_INT_EQ(err, BOOTLE_OK, "MBR audit buffer must return OK");
    ASSERT_TRUE(res.mbr_info.has_valid_signature, "Boot signature 0x55AA must be valid");
    ASSERT_INT_EQ(res.mbr_info.detected_bootloader, BOOTLOADER_GRUB2, "Bootloader must be identified as GRUB2");
    ASSERT_INT_EQ(res.mbr_info.valid_partition_count, 2, "Must detect 2 valid partitions");
    ASSERT_INT_EQ(res.mbr_info.active_partition_count, 1, "Must detect 1 active partition");
    ASSERT_INT_EQ(res.mbr_info.first_partition_lba, 2048, "First partition LBA must be 2048");
    ASSERT_INT_EQ(res.mbr_info.mbr_gap_sectors, 2047, "MBR gap must be 2047 sectors");
    ASSERT_INT_EQ(res.threats_detected, 0, "Clean GRUB2 MBR must have 0 threats");

    TEST_PASS("test_clean_grub2_mbr");
}

static void test_clean_windows_mbr(void) {
    TEST_START("test_clean_windows_mbr");

    uint8_t mbr[512];
    memset(mbr, 0, sizeof(mbr));

    mbr[0] = 0x33;
    mbr[1] = 0xC0;
    mbr[2] = 0x8E;
    memcpy(&mbr[0x100], "Invalid partition table\x00Missing operating system", 48);

    mbr[510] = 0x55;
    mbr[511] = 0xAA;

    mbr_partition_record_t *p1 = (mbr_partition_record_t *)&mbr[MBR_PARTITION_TABLE_OFFSET];
    p1->status = 0x80;
    p1->partition_type = 0x07; // NTFS
    p1->lba_start = 2048;
    p1->sector_count = 5000000;

    mbr_scan_result_t res;
    memset(&res, 0, sizeof(res));

    bootle_error_t err = mbr_audit_buffer(mbr, sizeof(mbr), "/dev/nvme0n1", &res);
    ASSERT_INT_EQ(err, BOOTLE_OK, "MBR audit buffer must return OK");
    ASSERT_INT_EQ(res.mbr_info.detected_bootloader, BOOTLOADER_WINDOWS_NT, "Must identify Windows NT bootloader");
    ASSERT_INT_EQ(res.threats_detected, 0, "Clean Windows MBR must have 0 threats");

    TEST_PASS("test_clean_windows_mbr");
}

static void test_rovnix_bootkit_detection(void) {
    TEST_START("test_rovnix_bootkit_detection");

    uint8_t mbr[512];
    memset(mbr, 0, sizeof(mbr));

    // Inject Rovnix bootkit signature
    uint8_t rovnix_code[] = { 0xFA, 0x33, 0xC0, 0x8E, 0xD0, 0x8E, 0xD8, 0x8E, 0xC0, 0xBC, 0x00, 0x7C, 0xCD, 0x13 };
    memcpy(&mbr[0], rovnix_code, sizeof(rovnix_code));

    mbr[510] = 0x55;
    mbr[511] = 0xAA;

    mbr_partition_record_t *p1 = (mbr_partition_record_t *)&mbr[MBR_PARTITION_TABLE_OFFSET];
    p1->status = 0x80;
    p1->partition_type = 0x83;
    p1->lba_start = 2048;
    p1->sector_count = 1000;

    mbr_scan_result_t res;
    memset(&res, 0, sizeof(res));

    bootle_error_t err = mbr_audit_buffer(mbr, sizeof(mbr), "/dev/sda", &res);
    ASSERT_INT_EQ(err, BOOTLE_OK, "Audit buffer must succeed");
    ASSERT_TRUE(res.threats_detected > 0, "Rovnix bootkit must be detected");
    ASSERT_STR_EQ(res.findings[0].rule_id, "MBR_BOOTKIT_ROVNIX", "Must match MBR_BOOTKIT_ROVNIX rule");
    ASSERT_INT_EQ(res.findings[0].severity, SEVERITY_CRITICAL, "Rovnix severity must be CRITICAL");

    TEST_PASS("test_rovnix_bootkit_detection");
}

static void test_tdl4_bootkit_detection(void) {
    TEST_START("test_tdl4_bootkit_detection");

    uint8_t mbr[512];
    memset(mbr, 0, sizeof(mbr));

    // Inject TDL4 IVT overwrite hook
    uint8_t tdl4_code[] = { 0x31, 0xC0, 0x8E, 0xD8, 0x89, 0x16, 0x4C, 0x00, 0xEB, 0x10 };
    memcpy(&mbr[0], tdl4_code, sizeof(tdl4_code));

    mbr[510] = 0x55;
    mbr[511] = 0xAA;

    mbr_scan_result_t res;
    memset(&res, 0, sizeof(res));

    mbr_audit_buffer(mbr, sizeof(mbr), "/dev/sdb", &res);
    ASSERT_TRUE(res.threats_detected > 0, "TDL4 bootkit must be detected");
    ASSERT_STR_EQ(res.findings[0].rule_id, "MBR_BOOTKIT_TDL4_MEBROOT", "Must match MBR_BOOTKIT_TDL4_MEBROOT");

    TEST_PASS("test_tdl4_bootkit_detection");
}

static void test_wiper_ransomware_detection(void) {
    TEST_START("test_wiper_ransomware_detection");

    uint8_t mbr[512];
    memset(mbr, 0, sizeof(mbr));

    memcpy(&mbr[0x20], "Repairing filesystem... CHKDSK is repairing bad sectors", 55);
    mbr[510] = 0x55;
    mbr[511] = 0xAA;

    mbr_scan_result_t res;
    memset(&res, 0, sizeof(res));

    mbr_audit_buffer(mbr, sizeof(mbr), "/dev/sdc", &res);
    ASSERT_TRUE(res.threats_detected > 0, "Wiper payload must be detected");
    ASSERT_STR_EQ(res.findings[0].rule_id, "MBR_WIPER_RANSOMWARE", "Must match MBR_WIPER_RANSOMWARE");

    TEST_PASS("test_wiper_ransomware_detection");
}

// Deterministic xorshift32 fill: stands in for packed/encrypted (or LZMA-compressed) bytes.
static void fill_random(uint8_t *buf, size_t len, uint32_t seed) {
    uint32_t x = seed;
    for (size_t i = 0; i < len; i++) {
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        buf[i] = (uint8_t)(x >> 24);
    }
}

static void test_mbr_gap_hidden_payload(void) {
    TEST_START("test_mbr_gap_hidden_payload");

    uint8_t gap[2048]; // 4 sectors
    memset(gap, 0, sizeof(gap));

    // Real-mode INT 13h hooking stub in sector 1 (LBA 2): stack/segment setup, IVT hook, chain to 0000:7C00
    static const uint8_t stub[] = {
        0xFA,                               // cli
        0x31, 0xC0,                         // xor ax,ax
        0x8E, 0xD0,                         // mov ss,ax
        0xBC, 0x00, 0x7C,                   // mov sp,7C00h
        0xFB,                               // sti
        0x8E, 0xD8,                         // mov ds,ax
        0xA1, 0x4C, 0x00,                   // mov ax,[004Ch] (save INT 13h vector)
        0xC7, 0x06, 0x4C, 0x00, 0x40, 0x7E, // mov word [004Ch],7E40h (install hook)
        0xB8, 0x01, 0x02,                   // mov ax,0201h
        0xCD, 0x13,                         // int 13h
        0xEA, 0x00, 0x7C, 0x00, 0x00,       // jmp 0000:7C00
    };
    memcpy(&gap[512], stub, sizeof(stub));

    mbr_scan_result_t res;
    memset(&res, 0, sizeof(res));

    bootle_error_t err = mbr_audit_gap_buffer(gap, sizeof(gap), 1, "/dev/sda", &res);
    ASSERT_INT_EQ(err, BOOTLE_OK, "Gap buffer audit must succeed");
    ASSERT_TRUE(res.threats_detected > 0, "Hidden gap payload must be detected");
    ASSERT_STR_EQ(res.findings[0].rule_id, "MBR_GAP_ANOMALOUS_PAYLOAD", "Must match MBR_GAP_ANOMALOUS_PAYLOAD");
    ASSERT_TRUE(res.mbr_info.has_mbr_gap_payload, "MBR gap payload flag must be set");

    TEST_PASS("test_mbr_gap_hidden_payload");
}

static void test_mbr_gap_grub_string_evasion(void) {
    TEST_START("test_mbr_gap_grub_string_evasion");

    uint8_t gap[4096];
    fill_random(gap, sizeof(gap), 0xC0FFEEu);
    // Strings that used to allow-list the whole gap, embedded inside the packed payload
    memcpy(&gap[64], "GRUB ", 5);
    memcpy(&gap[600], "grub_core", 9);
    memcpy(&gap[1200], "SYSLINUX ldlinux", 16);

    mbr_scan_result_t res;
    memset(&res, 0, sizeof(res));
    ASSERT_INT_EQ(mbr_audit_gap_buffer(gap, sizeof(gap), 1, "/dev/sda", &res), BOOTLE_OK, "Gap audit must succeed");
    ASSERT_INT_EQ(res.threats_detected, 1, "Embedded loader strings must not suppress the packed-payload finding");
    ASSERT_STR_EQ(res.findings[0].rule_id, "MBR_GAP_ANOMALOUS_PAYLOAD", "Rule ID");

    TEST_PASS("test_mbr_gap_grub_string_evasion");
}

static void test_mbr_gap_grub_core_clean(void) {
    TEST_START("test_mbr_gap_grub_core_clean");

    uint8_t gap[8192];
    fill_random(gap, sizeof(gap), 0x1234567u); // LZMA-compressed GRUB kernel after diskboot.img
    memset(gap, 0, MBR_SECTOR_SIZE);
    // diskboot.img: push dx; push si; mov si,811Bh; call message; pop si; mov di,81F4h; mov ebp,[di]
    static const uint8_t diskboot[] = { 0x52, 0x56, 0xBE, 0x1B, 0x81, 0xE8, 0x39, 0x01,
                                        0x5E, 0xBF, 0xF4, 0x81, 0x66, 0x8B, 0x2D };
    memcpy(gap, diskboot, sizeof(diskboot));
    memcpy(&gap[0x11B], "loading", 8);
    // firstlist blocklist: start LBA 2, 15 sectors, load segment 0x0820
    static const uint8_t blocklist[] = { 0x02, 0, 0, 0, 0, 0, 0, 0, 0x0F, 0x00, 0x20, 0x08 };
    memcpy(&gap[0x1F4], blocklist, sizeof(blocklist));
    // lzma_decompress.img real-mode startup does INT 13h / segment setup legitimately
    static const uint8_t startup[] = { 0xFA, 0x31, 0xC0, 0x8E, 0xD8, 0x8E, 0xD0, 0xCD, 0x13 };
    memcpy(&gap[512], startup, sizeof(startup));

    mbr_scan_result_t res;
    memset(&res, 0, sizeof(res));
    ASSERT_INT_EQ(mbr_audit_gap_buffer(gap, sizeof(gap), 1, "/dev/sda", &res), BOOTLE_OK, "Gap audit must succeed");
    ASSERT_INT_EQ(res.threats_detected, 0, "Structurally recognised GRUB core.img must not be flagged");
    ASSERT_TRUE(!res.mbr_info.has_mbr_gap_payload, "Payload flag must stay clear");

    TEST_PASS("test_mbr_gap_grub_core_clean");
}

static void test_mbr_gap_jump_byte_text_clean(void) {
    TEST_START("test_mbr_gap_jump_byte_text_clean");

    static const char text[] = "Partition tool scratch log: resized volume, moved extents, verified table. ";
    uint8_t gap[2048];
    for (size_t i = 0; i < sizeof(gap); i++) gap[i] = (uint8_t)text[i % (sizeof(text) - 1)];
    for (size_t s = 0; s < sizeof(gap); s += MBR_SECTOR_SIZE) gap[s] = 0xEB; // every sector starts with "jmp short"

    mbr_scan_result_t res;
    memset(&res, 0, sizeof(res));
    ASSERT_INT_EQ(mbr_audit_gap_buffer(gap, sizeof(gap), 1, "/dev/sda", &res), BOOTLE_OK, "Gap audit must succeed");
    ASSERT_INT_EQ(res.threats_detected, 0, "Low-entropy data whose sectors start with 0xEB must not be flagged");

    TEST_PASS("test_mbr_gap_jump_byte_text_clean");
}

static void test_mbr_gap_all_zero_clean(void) {
    TEST_START("test_mbr_gap_all_zero_clean");

    uint8_t gap[4096];
    memset(gap, 0, sizeof(gap));

    mbr_scan_result_t res;
    memset(&res, 0, sizeof(res));
    ASSERT_INT_EQ(mbr_audit_gap_buffer(gap, sizeof(gap), 1, "/dev/sda", &res), BOOTLE_OK, "Gap audit must succeed");
    ASSERT_INT_EQ(res.threats_detected, 0, "All-zero gap is clean");
    ASSERT_TRUE(!res.mbr_info.has_mbr_gap_payload, "Payload flag must stay clear");

    TEST_PASS("test_mbr_gap_all_zero_clean");
}

static bootle_severity_t gap_severity(const uint8_t *gap, size_t len) {
    mbr_scan_result_t res;
    memset(&res, 0, sizeof(res));
    if (mbr_audit_gap_buffer(gap, len, 1, "/dev/sda", &res) != BOOTLE_OK) return SEVERITY_CRITICAL;
    return res.threats_detected ? res.findings[0].severity : SEVERITY_INFO;
}

/* Only the sectors a loader names as its own are trusted, not the whole gap behind it. */
static void test_gap_after_loader(void) {
    TEST_START("test_gap_after_loader");
    static const uint8_t diskboot[] = { 0x52, 0x56, 0xBE, 0x1B, 0x81, 0xE8, 0x39, 0x01, 0x5E, 0xBF, 0xF4, 0x81 };
    static const uint8_t blocks[] = { 0x08, 0, 0, 0, 0, 0, 0, 0, 0x04, 0x00, 0xE0, 0x08,    // LBA 8, 4 sectors
                                      0x02, 0, 0, 0, 0, 0, 0, 0, 0x05, 0x00, 0x20, 0x08 };  // LBA 2, 5 sectors
    static const uint8_t ldlinux[] = "\r\nSYSLINUX 6.04 \0\r\n\x1a\0\0\0\0\xFE\x02\xB2\x3E" "id#1\x09\0\x02";  // 9 data + 2 ADV
    static const uint8_t stub[] = { 0xFA, 0x31, 0xC0, 0x8E, 0xD0, 0xBC, 0x00, 0x7C, 0xB8, 0x01, 0x02, 0xCD, 0x13 };
    static uint8_t gap[64 * 512];
    for (int sys = 0; sys < 2; sys++) {
        memset(gap, 0, sizeof(gap));
        fill_random(&gap[512], 10 * 512, 0x1234567u);        // LBA 2-11: the loader's compressed body
        memcpy(&gap[512], stub, sizeof(stub));               // which starts with real-mode code
        if (!sys) memset(&gap[6 * 512], 0, 512);             // LBA 7: in no block
        if (sys) memcpy(gap, ldlinux, sizeof(ldlinux));
        else memcpy(gap, diskboot, sizeof(diskboot)), memcpy(&gap[0x1E8], blocks, sizeof(blocks));
        ASSERT_INT_EQ(gap_severity(gap, sizeof(gap)), SEVERITY_INFO, "Loader followed by zeros is clean");
        fill_random(&gap[11 * 512], 20 * 512, 0xC0FFEEu);
        ASSERT_INT_EQ(gap_severity(gap, sizeof(gap)), SEVERITY_MEDIUM, "Packed rest of an older loader is MEDIUM");
        memset(&gap[11 * 512], 0, 20 * 512);
        memcpy(&gap[40 * 512], stub, sizeof(stub));
        ASSERT_INT_EQ(gap_severity(gap, sizeof(gap)), SEVERITY_HIGH, "Boot code behind the loader is HIGH");
    }
    memset(gap, 0, sizeof(gap));
    memcpy(gap, diskboot, sizeof(diskboot));
    gap[0x1FE] = 0x20; gap[0x1FF] = 0x08;
    fill_random(&gap[512], 20 * 512, 0xC0FFEEu);
    memcpy(&gap[512], stub, sizeof(stub));
    memset(&gap[512 + sizeof(stub)], 0x90, 400);
    ASSERT_INT_EQ(gap_severity(gap, sizeof(gap)), SEVERITY_HIGH, "Copied diskboot bytes without a block list trust nothing");
    TEST_PASS("test_gap_after_loader");
}

static void test_vbr_gapz_detection(void) {
    TEST_START("test_vbr_gapz_detection");

    uint8_t vbr[512];
    memset(vbr, 0, sizeof(vbr));

    memcpy(&vbr[3], "NTFS    ", 8);
    // GAPZ hook signature
    uint8_t gapz_hook[] = { 0xEB, 0x58, 0x90, 0x56, 0x57, 0x53, 0x8C, 0xC8 };
    memcpy(&vbr[0], gapz_hook, sizeof(gapz_hook));
    vbr[510] = 0x55;
    vbr[511] = 0xAA;

    mbr_scan_result_t res;
    memset(&res, 0, sizeof(res));

    bootle_error_t err = mbr_audit_vbr_buffer(vbr, sizeof(vbr), 2048, "/dev/sda1", &res);
    ASSERT_INT_EQ(err, BOOTLE_OK, "VBR audit must succeed");
    ASSERT_TRUE(res.threats_detected > 0, "GAPZ VBR bootkit must be detected");
    ASSERT_STR_EQ(res.findings[0].rule_id, "VBR_BOOTKIT_GAPZ", "Must match VBR_BOOTKIT_GAPZ");

    TEST_PASS("test_vbr_gapz_detection");
}

static void test_corrupt_signature_and_partitions(void) {
    TEST_START("test_corrupt_signature_and_partitions");

    uint8_t mbr[512];
    memset(mbr, 0, sizeof(mbr));

    // Missing 0x55AA (leaves zeroes at 510-511)
    mbr_partition_record_t *p1 = (mbr_partition_record_t *)&mbr[MBR_PARTITION_TABLE_OFFSET];
    p1->status = 0x33; // Invalid status byte
    p1->partition_type = 0x83;
    p1->lba_start = 2048;
    p1->sector_count = 5000;

    mbr_scan_result_t res;
    memset(&res, 0, sizeof(res));

    mbr_audit_buffer(mbr, sizeof(mbr), "/dev/sda", &res);
    ASSERT_TRUE(res.threats_detected >= 2, "Must detect invalid signature and corrupt partition table");

    TEST_PASS("test_corrupt_signature_and_partitions");
}

static void test_device_open_failure_is_error(void) {
    TEST_START("test_device_open_failure_is_error");
    mbr_scan_result_t res;
    ASSERT_INT_EQ(mbr_audit_device("/nonexistent/bootle_disk", &res), BOOTLE_ERR_NOT_FOUND,
                  "Unreadable device must fail instead of reporting a clean mock");
    ASSERT_INT_EQ(res.threats_detected, 0, "No findings may be fabricated");
    ASSERT_INT_EQ(res.sectors_scanned, 0, "No sectors were scanned");
    TEST_PASS("test_device_open_failure_is_error");
}

/* Disk image: GRUB2 MBR, partition 1 at LBA 2048, INT 13h hook stub hidden at LBA 500 (past the old 63-sector cap). */
static void write_gap_image(const char *path, long size) {
    uint8_t *img = calloc(1, 2049 * 512);
    img[0] = 0xEB; img[1] = 0x63; img[2] = 0x90;
    memcpy(&img[0x180], "Welcome to GRUB!", 16);
    img[510] = 0x55; img[511] = 0xAA;
    mbr_partition_record_t *p1 = (mbr_partition_record_t *)&img[MBR_PARTITION_TABLE_OFFSET];
    p1->status = 0x80;
    p1->partition_type = 0x83;
    p1->lba_start = 2048;
    p1->sector_count = 1000;
    static const uint8_t stub[] = { 0xFA, 0x31, 0xC0, 0x8E, 0xD0, 0xBC, 0x00, 0x7C, 0xFB, 0x8E, 0xD8, 0xA1, 0x4C, 0x00,
                                    0xC7, 0x06, 0x4C, 0x00, 0x40, 0x7E, 0xB8, 0x01, 0x02, 0xCD, 0x13, 0xEA, 0x00, 0x7C,
                                    0x00, 0x00 };
    memcpy(&img[500 * 512], stub, sizeof(stub));
    FILE *fp = fopen(path, "wb");
    if (fp) {
        fwrite(img, 1, (size_t)size, fp);
        fclose(fp);
    }
    free(img);
}

/* Audit an image with a first partition of the given sectors at first_lba, a boot code stub at stub_lba (0: none) and optionally a one-sector
 * decoy partition at LBA 2. */
static bootle_error_t audit_gap(uint32_t first_lba, uint32_t stub_lba, bool decoy, uint32_t sectors, mbr_scan_result_t *res) {
    static const uint8_t stub[] = { 0xFA, 0x31, 0xC0, 0x8E, 0xD0, 0xBC, 0x00, 0x7C, 0xB8, 0x01, 0x02, 0xCD, 0x13 };
    uint8_t mbr[512] = {0};
    memcpy(&mbr[0x180], "Welcome to GRUB!", 16);
    mbr[510] = 0x55; mbr[511] = 0xAA;
    mbr_partition_record_t *p = (mbr_partition_record_t *)&mbr[MBR_PARTITION_TABLE_OFFSET];
    p[0].partition_type = 0x83;
    p[0].lba_start = first_lba;
    p[0].sector_count = sectors;
    if (decoy) {
        p[1].partition_type = 0x83;
        p[1].lba_start = 2;
        p[1].sector_count = 1;
    }
    char path[] = "/tmp/test_bootle_gap_XXXXXX";
    int fd = mkstemp(path);
    if (fd < 0) return BOOTLE_ERR_NOT_FOUND;
    bool ok = ftruncate(fd, (off_t)(first_lba + 1) * 512) == 0 && pwrite(fd, mbr, sizeof(mbr), 0) == (ssize_t)sizeof(mbr) &&
              (!stub_lba || pwrite(fd, stub, sizeof(stub), (off_t)stub_lba * 512) == (ssize_t)sizeof(stub));
    close(fd);
    bootle_error_t err = ok ? mbr_audit_device(path, res) : BOOTLE_ERR_NOT_FOUND;
    unlink(path);
    return err;
}

/* The gap runs to the first real partition, whatever a decoy entry says and however long it is. */
static void test_device_gap_extent(void) {
    TEST_START("test_device_gap_extent");
    mbr_scan_result_t res;
    ASSERT_INT_EQ(audit_gap(2048, 0, true, 4096, &res), BOOTLE_OK, "Decoy, empty gap");
    ASSERT_INT_EQ(res.threats_detected, 0, "Tiny partition alone is no finding");
    ASSERT_INT_EQ(audit_gap(2048, 500, true, 4096, &res), BOOTLE_OK, "Decoy, payload");
    ASSERT_TRUE(res.threats_detected == 1 && res.findings[0].severity == SEVERITY_HIGH, "Decoy does not hide the payload");
    ASSERT_INT_EQ(audit_gap(2048, 500, true, 1024, &res), BOOTLE_OK, "Decoy, payload, first partition under 1 MiB");
    ASSERT_INT_EQ(res.threats_detected, 1, "The larger entry ends the gap");
    ASSERT_INT_EQ(audit_gap(9000, 0, false, 4096, &res), BOOTLE_OK, "Long empty gap");
    ASSERT_INT_EQ(res.threats_detected, 0, "Long empty gap is clean");
    ASSERT_INT_EQ(audit_gap(9000, 8999, false, 4096, &res), BOOTLE_OK, "Long gap, payload at its end");
    ASSERT_TRUE(res.threats_detected == 1 && res.findings[0].severity == SEVERITY_MEDIUM && res.findings[0].sector_lba == 8192,
                "Payload past LBA 2047 is MEDIUM: a deleted partition looks the same");
    ASSERT_INT_EQ(audit_gap(MBR_GAP_MAX_LBA, 0, false, 4096, &res), BOOTLE_OK, "Longest gap that is read whole");
    ASSERT_INT_EQ(audit_gap(MBR_GAP_MAX_LBA + 1, 0, false, 4096, &res), BOOTLE_ERR_IO, "A gap read in part is incomplete");
    TEST_PASS("test_device_gap_extent");
}

static void test_device_deep_gap_and_short_read(void) {
    TEST_START("test_device_deep_gap_and_short_read");
    char path[] = "/tmp/test_bootle_mbr_XXXXXX";
    int fd = mkstemp(path);
    ASSERT_TRUE(fd >= 0, "temp image created");
    close(fd);
    mbr_scan_result_t res;

    write_gap_image(path, 2049 * 512);
    ASSERT_INT_EQ(mbr_audit_device(path, &res), BOOTLE_OK, "Full image audits cleanly");
    ASSERT_TRUE(res.threats_detected > 0, "Payload at LBA 500 must be found");
    ASSERT_STR_EQ(res.findings[0].rule_id, "MBR_GAP_ANOMALOUS_PAYLOAD", "Deep gap payload rule");

    write_gap_image(path, 2048 * 512); // VBR sector missing
    ASSERT_INT_EQ(mbr_audit_device(path, &res), BOOTLE_ERR_IO, "Unreadable VBR must be an error, never clean");
    ASSERT_TRUE(res.threats_detected > 0, "Findings from readable sectors are kept");

    unlink(path);
    TEST_PASS("test_device_deep_gap_and_short_read");
}

static void mbr_with(uint8_t *mbr, const uint8_t *code, size_t n) {
    memset(mbr, 0, 512);
    memcpy(mbr, code, n);
    mbr[510] = 0x55;
    mbr[511] = 0xAA;
    mbr_partition_record_t *p1 = (mbr_partition_record_t *)&mbr[MBR_PARTITION_TABLE_OFFSET];
    p1->status = 0x80;
    p1->partition_type = 0x83;
    p1->lba_start = 2048;
    p1->sector_count = 1000;
}

/* GRUB Legacy is told from GRUB 2 by its jump; a bare real-mode prologue no longer counts as a known loader. */
static void test_bootloader_classification(void) {
    TEST_START("test_bootloader_classification");
    uint8_t mbr[512];
    mbr_scan_result_t res;
    static const uint8_t grub_str[] = "GRUB \0Geom\0Hard Disk\0Read\0 Error";

    static const uint8_t legacy[] = { 0xEB, 0x48, 0x90 };
    mbr_with(mbr, legacy, sizeof(legacy));
    memcpy(&mbr[0x17C], grub_str, sizeof(grub_str));
    memset(&res, 0, sizeof(res));
    ASSERT_INT_EQ(mbr_audit_buffer(mbr, sizeof(mbr), "/dev/sda", &res), BOOTLE_OK, "audit");
    ASSERT_INT_EQ(res.mbr_info.detected_bootloader, BOOTLOADER_GRUB_LEGACY, "EB 48 90 + GRUB strings is GRUB Legacy");

    static const uint8_t grub2[] = { 0xEB, 0x63, 0x90 };
    mbr_with(mbr, grub2, sizeof(grub2));
    memcpy(&mbr[0x17C], grub_str, sizeof(grub_str));
    memset(&res, 0, sizeof(res));
    ASSERT_INT_EQ(mbr_audit_buffer(mbr, sizeof(mbr), "/dev/sda", &res), BOOTLE_OK, "audit");
    ASSERT_INT_EQ(res.mbr_info.detected_bootloader, BOOTLOADER_GRUB2, "GRUB 2 boot.img stays GRUB 2");

    // Benign: a custom loader with a standard prologue that only reads the disk (INT 13h AH=42h).
    static const uint8_t reader[] = { 0xFA, 0x33, 0xC0, 0x8E, 0xD0, 0xBC, 0x00, 0x7C, 0xB4, 0x42, 0xCD, 0x13 };
    mbr_with(mbr, reader, sizeof(reader));
    memset(&res, 0, sizeof(res));
    ASSERT_INT_EQ(mbr_audit_buffer(mbr, sizeof(mbr), "/dev/sda", &res), BOOTLE_OK, "audit");
    ASSERT_INT_EQ(res.mbr_info.detected_bootloader, BOOTLOADER_UNKNOWN, "Bare prologue is not a known loader");
    ASSERT_INT_EQ(res.threats_detected, 0, "A disk read is not flagged");

    // Malicious: the same prologue, or a bare jmp short; nop, writing the disk (INT 13h AH=03h).
    static const uint8_t writer_cli[] = { 0xFA, 0x33, 0xC0, 0x8E, 0xD0, 0xBC, 0x00, 0x7C, 0xB4, 0x03, 0xCD, 0x13 };
    static const uint8_t writer_jmp[] = { 0xEB, 0x3C, 0x90, 0x00, 0x00, 0xB4, 0x03, 0xCD, 0x13 };
    const uint8_t *writers[] = { writer_cli, writer_jmp };
    const size_t wlen[] = { sizeof(writer_cli), sizeof(writer_jmp) };
    for (int i = 0; i < 2; i++) {
        mbr_with(mbr, writers[i], wlen[i]);
        memset(&res, 0, sizeof(res));
        ASSERT_INT_EQ(mbr_audit_buffer(mbr, sizeof(mbr), "/dev/sda", &res), BOOTLE_OK, "audit");
        ASSERT_TRUE(res.threats_detected > 0, "INT 13h write behind a bare prologue is flagged");
        ASSERT_STR_EQ(res.findings[0].rule_id, "MBR_HEURISTIC_DISK_WRITE", "disk write rule");
    }

    // A gap shorter than a sector at LBA 0 must not wrap the logged end LBA.
    static const uint8_t zero[100] = { 0 };
    memset(&res, 0, sizeof(res));
    ASSERT_INT_EQ(mbr_audit_gap_buffer(zero, sizeof(zero), 0, "/dev/sda", &res), BOOTLE_OK, "short gap");
    TEST_PASS("test_bootloader_classification");
}

#define PROBE_LEN 0x10048

/* Unpartitioned whole-disk LUKS/XFS/ext/Btrfs: noise where a partition table would be is not an MBR finding. */
static void test_whole_disk_superfloppy(void) {
    TEST_START("test_whole_disk_superfloppy");
    uint8_t *disk = calloc(1, PROBE_LEN);
    ASSERT_TRUE(disk != NULL, "alloc");
    static const struct { size_t off; const char *magic; size_t len; } fs[] = {
        { 0, "LUKS\xba\xbe", 6 }, { 0, "XFSB", 4 }, { 1080, "\x53\xEF", 2 }, { 0x10040, "_BHRfS_M", 8 },
    };
    mbr_scan_result_t res;
    for (size_t i = 0; i < sizeof(fs) / sizeof(fs[0]); i++) {
        memset(disk, 0, PROBE_LEN);
        fill_random(&disk[8], 504, (uint32_t)(0x1234 + i)); // keyslots/salts where status bytes and LBAs would sit
        disk[510] = 0x00;                                   // no 0x55AA: BIOS would not boot this sector
        memcpy(&disk[fs[i].off], fs[i].magic, fs[i].len);
        memset(&res, 0, sizeof(res));
        ASSERT_INT_EQ(mbr_audit_buffer(disk, PROBE_LEN, "/dev/sdb", &res), BOOTLE_OK, "audit");
        ASSERT_TRUE(res.mbr_info.whole_disk_fs != NULL, "Whole-disk filesystem recognized");
        ASSERT_INT_EQ(res.threats_detected, 0, "Whole-disk filesystem is not an MBR bootkit");
    }

    // Malicious: the same noise behind a boot signature is a real (corrupt) MBR, magic or not.
    disk[510] = 0x55;
    disk[511] = 0xAA;
    memcpy(disk, "LUKS\xba\xbe", 6);
    disk[MBR_PARTITION_TABLE_OFFSET] = 0x42;
    memset(&res, 0, sizeof(res));
    ASSERT_INT_EQ(mbr_audit_buffer(disk, PROBE_LEN, "/dev/sdb", &res), BOOTLE_OK, "audit");
    ASSERT_TRUE(res.mbr_info.whole_disk_fs == NULL, "Bootable sector 0 is never a superfloppy");
    ASSERT_STR_EQ(res.findings[0].rule_id, "MBR_CORRUPT_PARTITION_TABLE", "Corrupt table still flagged");
    ASSERT_INT_EQ(res.findings[0].severity, SEVERITY_HIGH, "and HIGH");

    // Device path: a whole-disk Btrfs image is read deep enough to see its magic; no gap or VBR reads follow.
    disk[510] = disk[511] = 0;
    memset(disk, 0, 8);
    char path[] = "/tmp/test_bootle_sfd_XXXXXX";
    int fd = mkstemp(path);
    ASSERT_TRUE(fd >= 0, "temp image created");
    ASSERT_TRUE(write(fd, disk, PROBE_LEN) == PROBE_LEN, "image written");
    close(fd);
    ASSERT_INT_EQ(mbr_audit_device(path, &res), BOOTLE_OK, "Whole-disk Btrfs audits");
    ASSERT_INT_EQ(res.threats_detected, 0, "Whole-disk Btrfs device is clean");
    ASSERT_INT_EQ(res.vbr_scanned, 0, "Noise is not read as partitions");
    unlink(path);
    free(disk);
    TEST_PASS("test_whole_disk_superfloppy");
}

/* A VeraCrypt/TrueCrypt MBR keeps its loader in the gap: MEDIUM. Other gap code and bootkit signatures stay HIGH/CRITICAL. */
static void test_veracrypt_gap_medium(void) {
    TEST_START("test_veracrypt_gap_medium");
    static const uint8_t stub[] = { 0xFA, 0x31, 0xC0, 0x8E, 0xD0, 0xBC, 0x00, 0x7C, 0xFB, 0x8E, 0xD8, 0xA1, 0x4C, 0x00,
                                    0xC7, 0x06, 0x4C, 0x00, 0x40, 0x7E, 0xB8, 0x01, 0x02, 0xCD, 0x13, 0xEA, 0x00, 0x7C,
                                    0x00, 0x00 };
    uint8_t gap[2048];
    memset(gap, 0, sizeof(gap));
    memcpy(&gap[512], stub, sizeof(stub));
    fill_random(&gap[1024], 1024, 0xC0FFEE); // compressed loader

    uint8_t mbr[512];
    mbr_scan_result_t res;
    const char *loaders[] = { "\xEB\x3C\x90 VeraCrypt Boot Loader\r\n", "\xEB\x3C\x90 TrueCrypt Boot Loader\r\n" };
    for (int i = 0; i < 2; i++) {
        mbr_with(mbr, (const uint8_t *)loaders[i], strlen(loaders[i]));
        memset(&res, 0, sizeof(res));
        ASSERT_INT_EQ(mbr_audit_buffer(mbr, sizeof(mbr), "/dev/sda", &res), BOOTLE_OK, "audit");
        ASSERT_INT_EQ(res.mbr_info.detected_bootloader, BOOTLOADER_VERACRYPT, "VeraCrypt/TrueCrypt loader recognized");
        ASSERT_INT_EQ(res.threats_detected, 0, "Loader MBR itself is clean");
        ASSERT_INT_EQ(mbr_audit_gap_buffer(gap, sizeof(gap), 1, "/dev/sda", &res), BOOTLE_OK, "gap audit");
        ASSERT_INT_EQ(res.threats_detected, 1, "Gap payload still reported");
        ASSERT_INT_EQ(res.findings[0].severity, SEVERITY_MEDIUM, "Gap behind VeraCrypt MBR is MEDIUM");
    }

    // Malicious: the same gap behind an unknown MBR stays HIGH.
    static const uint8_t prologue[] = { 0xFA, 0x33, 0xC0, 0x8E, 0xD0 };
    mbr_with(mbr, prologue, sizeof(prologue));
    memset(&res, 0, sizeof(res));
    ASSERT_INT_EQ(mbr_audit_buffer(mbr, sizeof(mbr), "/dev/sda", &res), BOOTLE_OK, "audit");
    ASSERT_INT_EQ(mbr_audit_gap_buffer(gap, sizeof(gap), 1, "/dev/sda", &res), BOOTLE_OK, "gap audit");
    ASSERT_INT_EQ(res.findings[res.threats_detected - 1].severity, SEVERITY_HIGH, "Gap behind unknown MBR is HIGH");

    // Malicious: a bootkit that carries the VeraCrypt string is still CRITICAL by its hook signature.
    static const uint8_t rovnix[] = { 0xFA, 0x31, 0xC0, 0x8E, 0xD8, 0x8E, 0xD0, 0xBC, 0x00, 0x7C, 0xFB, 0xCD, 0x13 };
    mbr_with(mbr, rovnix, sizeof(rovnix));
    memcpy(&mbr[0x100], "VeraCrypt Boot Loader", 21);
    memset(&res, 0, sizeof(res));
    ASSERT_INT_EQ(mbr_audit_buffer(mbr, sizeof(mbr), "/dev/sda", &res), BOOTLE_OK, "audit");
    ASSERT_STR_EQ(res.findings[0].rule_id, "MBR_BOOTKIT_ROVNIX", "Bootkit signature still matches");
    ASSERT_INT_EQ(res.findings[0].severity, SEVERITY_CRITICAL, "and stays CRITICAL");
    TEST_PASS("test_veracrypt_gap_medium");
}

/* The Rovnix setup prologue is shared with legitimate MBRs: it counts only in unrecognized code; the hook always. */
static void test_rovnix_prologue_unknown_only(void) {
    TEST_START("test_rovnix_prologue_unknown_only");
    static const uint8_t prologue[] = { 0xFA, 0x33, 0xC0, 0x8E, 0xD0, 0x8E, 0xD8, 0x8E, 0xC0, 0xBC, 0x00, 0x7C };
    static const uint8_t hook[] = { 0xFA, 0x31, 0xC0, 0x8E, 0xD8, 0x8E, 0xD0, 0xBC, 0x00, 0x7C, 0xFB, 0xCD, 0x13 };
    uint8_t mbr[512];
    mbr_scan_result_t res;

    // Benign: a recognized loader (Syslinux) that starts with the prologue.
    mbr_with(mbr, prologue, sizeof(prologue));
    memcpy(&mbr[0x100], "SYSLINUX", 8);
    memset(&res, 0, sizeof(res));
    ASSERT_INT_EQ(mbr_audit_buffer(mbr, sizeof(mbr), "/dev/sda", &res), BOOTLE_OK, "audit");
    ASSERT_INT_EQ(res.mbr_info.detected_bootloader, BOOTLOADER_SYSLINUX, "Syslinux recognized");
    ASSERT_INT_EQ(res.threats_detected, 0, "Prologue in a known loader is not Rovnix");

    // Malicious: the same prologue in unrecognized code.
    mbr_with(mbr, prologue, sizeof(prologue));
    memset(&res, 0, sizeof(res));
    ASSERT_INT_EQ(mbr_audit_buffer(mbr, sizeof(mbr), "/dev/sda", &res), BOOTLE_OK, "audit");
    ASSERT_STR_EQ(res.findings[0].rule_id, "MBR_BOOTKIT_ROVNIX", "Prologue in unknown code is Rovnix");
    ASSERT_INT_EQ(res.findings[0].severity, SEVERITY_CRITICAL, "CRITICAL");

    // Malicious: the hook pattern inside a recognized loader still matches.
    mbr_with(mbr, hook, sizeof(hook));
    memcpy(&mbr[0x100], "SYSLINUX", 8);
    memset(&res, 0, sizeof(res));
    ASSERT_INT_EQ(mbr_audit_buffer(mbr, sizeof(mbr), "/dev/sda", &res), BOOTLE_OK, "audit");
    ASSERT_INT_EQ(res.mbr_info.detected_bootloader, BOOTLOADER_SYSLINUX, "Syslinux recognized");
    ASSERT_STR_EQ(res.findings[0].rule_id, "MBR_BOOTKIT_ROVNIX", "Hook matches in any MBR");
    ASSERT_INT_EQ(res.findings[0].severity, SEVERITY_CRITICAL, "CRITICAL");
    TEST_PASS("test_rovnix_prologue_unknown_only");
}

int main(void) {
    printf("\n--- Running MBR/VBR Bootkit Auditor Tests ---\n");
    test_clean_grub2_mbr();
    test_clean_windows_mbr();
    test_rovnix_bootkit_detection();
    test_rovnix_prologue_unknown_only();
    test_tdl4_bootkit_detection();
    test_wiper_ransomware_detection();
    test_mbr_gap_hidden_payload();
    test_mbr_gap_grub_string_evasion();
    test_mbr_gap_grub_core_clean();
    test_mbr_gap_jump_byte_text_clean();
    test_mbr_gap_all_zero_clean();
    test_gap_after_loader();
    test_vbr_gapz_detection();
    test_corrupt_signature_and_partitions();
    test_device_open_failure_is_error();
    test_device_deep_gap_and_short_read();
    test_device_gap_extent();
    test_bootloader_classification();
    test_whole_disk_superfloppy();
    test_veracrypt_gap_medium();
    TEST_SUMMARY();
    return 0;
}
