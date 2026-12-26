/**
 * @file test_disk_discovery.c
 * @brief Unit tests for storage discovery and forensic read-only mounter.
 */
#include "test_framework.h"
#include "disk_mount.h"
#include "crypto_utils.h"

#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

static const char *const MOCK_UUIDS[] = {"e4a2c1f9-90b1-4f8a-a92c-8123ef459a01", "B849-1A2E", "7A4C89E14C899723"};

static int count_mock_entries(const disk_discovery_result_t *res) {
    int n = 0;
    for (int i = 0; i < res->count; i++) {
        for (size_t j = 0; j < sizeof(MOCK_UUIDS) / sizeof(MOCK_UUIDS[0]); j++) {
            if (strcmp(res->partitions[i].uuid, MOCK_UUIDS[j]) == 0) n++;
        }
    }
    return n;
}

static void test_size_formatting(void) {
    TEST_START("test_size_formatting");
    char buf[32];

    disk_format_size(500ULL, buf, sizeof(buf));
    ASSERT_STR_EQ(buf, "500 B", "Format bytes");

    disk_format_size(1024ULL * 1024ULL * 50ULL, buf, sizeof(buf));
    ASSERT_STR_EQ(buf, "50.0 MB", "Format MB");

    disk_format_size(1024ULL * 1024ULL * 1024ULL * 512ULL, buf, sizeof(buf));
    ASSERT_STR_EQ(buf, "512.0 GB", "Format GB");

    TEST_PASS("test_size_formatting");
}

static void test_disk_enumeration(void) {
    TEST_START("test_disk_enumeration");
    disk_discovery_result_t res;
    bootle_error_t err = disk_discover_partitions(&res, true);
    ASSERT_INT_EQ(err, BOOTLE_OK, "Discovery must return BOOTLE_OK");
    ASSERT_TRUE(res.count > 0, "Discovered partition count must be > 0");
    ASSERT_INT_EQ(count_mock_entries(&res), 3, "include_mock must append the full mock set");

    bool has_target = false;
    for (int i = 0; i < res.count; i++) {
        if (res.partitions[i].is_target) {
            has_target = true;
            break;
        }
    }
    ASSERT_TRUE(has_target, "At least one target partition must be flagged");
    TEST_PASS("test_disk_enumeration");
}

static void test_discovery_without_mock(void) {
    TEST_START("test_discovery_without_mock");
    disk_discovery_result_t res;
    bootle_error_t err = disk_discover_partitions(&res, false);
    ASSERT_INT_EQ(err, BOOTLE_OK, "Discovery must return BOOTLE_OK");
    // Real hosts may legitimately have /dev/sda1 etc., so identify mocks by their fixed UUIDs.
    ASSERT_INT_EQ(count_mock_entries(&res), 0, "No mock partitions without include_mock");
    TEST_PASS("test_discovery_without_mock");
}

static void test_nonroot_denied(void) {
    TEST_START("test_nonroot_denied");
    if (geteuid() == 0) {
        printf("    [SKIP] running as root\n");
        return;
    }
    ASSERT_INT_EQ(disk_mount_ro("/dev/nvme0n1p2", "/tmp/bootle_never_created", "ext4"), BOOTLE_ERR_PERMISSION_DENIED,
                  "Non-root mount must be denied");
    ASSERT_INT_EQ(disk_unmount("/tmp/bootle_never_created"), BOOTLE_ERR_PERMISSION_DENIED, "Non-root unmount must be denied");
    ASSERT_INT_EQ(disk_luks_open_ro("/dev/nvme0n1p3", "bootle_mock_luks", "pw"), BOOTLE_ERR_PERMISSION_DENIED,
                  "Non-root LUKS open must be denied");
    char lvs[2][128];
    ASSERT_INT_EQ(disk_lvm_activate_ro("/dev/mapper/bootle_mock_luks", lvs, 2), -1, "Non-root LVM activation must be denied");
    TEST_PASS("test_nonroot_denied");
}

static void test_fs_magic_probing(void) {
    TEST_START("test_fs_magic_probing");

    const char *tmp_img = "/tmp/test_bootle_fs_probe.img";
    char fs_type[32];
    char label[64];

    // 1. Test Ext4 Superblock Probing
    {
        FILE *fp = fopen(tmp_img, "wb");
        ASSERT_TRUE(fp != NULL, "Create test probe image");
        uint8_t zero[1024] = {0};
        fwrite(zero, 1, sizeof(zero), fp); // Offset 0..1023

        uint8_t ext4_sb[1024] = {0};
        ext4_sb[56] = 0x53; // Magic 0xEF53 at offset 56
        ext4_sb[57] = 0xEF;
        memcpy(&ext4_sb[120], "RootUbuntu", 10); // Volume label
        fwrite(ext4_sb, 1, sizeof(ext4_sb), fp); // Offset 1024..2047
        fclose(fp);

        bootle_error_t err = disk_probe_fs_magic(tmp_img, fs_type, sizeof(fs_type), label, sizeof(label));
        ASSERT_INT_EQ(err, BOOTLE_OK, "Ext4 probe return");
        ASSERT_STR_EQ(fs_type, "ext4", "Ext4 filesystem type");
        ASSERT_STR_EQ(label, "RootUbuntu", "Ext4 volume label");
    }

    // 1b. LVM physical volume label in sector 1 (LVM inside LUKS on Debian/Ubuntu installs)
    {
        FILE *fp = fopen(tmp_img, "wb");
        ASSERT_TRUE(fp != NULL, "Create test probe image");
        uint8_t img[2048] = {0};
        memcpy(&img[512], "LABELONE", 8);
        memcpy(&img[512 + 24], "LVM2 001", 8);
        fwrite(img, 1, sizeof(img), fp);
        fclose(fp);

        bootle_error_t err = disk_probe_fs_magic(tmp_img, fs_type, sizeof(fs_type), label, sizeof(label));
        ASSERT_INT_EQ(err, BOOTLE_OK, "LVM probe return");
        ASSERT_STR_EQ(fs_type, "LVM2_member", "LVM physical volume type");
    }

    // 2. Test FAT32 OEM Probing
    {
        FILE *fp = fopen(tmp_img, "wb");
        ASSERT_TRUE(fp != NULL, "Create test probe image");
        uint8_t fat32[512] = {0};
        fat32[510] = 0x55;
        fat32[511] = 0xAA;
        memcpy(&fat32[82], "FAT32   ", 8);
        memcpy(&fat32[71], "BOOT_ESP   ", 11);
        fwrite(fat32, 1, sizeof(fat32), fp);
        fclose(fp);

        bootle_error_t err = disk_probe_fs_magic(tmp_img, fs_type, sizeof(fs_type), label, sizeof(label));
        ASSERT_INT_EQ(err, BOOTLE_OK, "FAT32 probe return");
        ASSERT_STR_EQ(fs_type, "vfat", "FAT32 filesystem type");
        ASSERT_STR_EQ(label, "BOOT_ESP", "FAT32 volume label");
    }

    // 3. Test NTFS OEM Probing
    {
        FILE *fp = fopen(tmp_img, "wb");
        ASSERT_TRUE(fp != NULL, "Create test probe image");
        uint8_t ntfs[512] = {0};
        memcpy(&ntfs[3], "NTFS    ", 8);
        ntfs[510] = 0x55;
        ntfs[511] = 0xAA;
        fwrite(ntfs, 1, sizeof(ntfs), fp);
        fclose(fp);

        bootle_error_t err = disk_probe_fs_magic(tmp_img, fs_type, sizeof(fs_type), label, sizeof(label));
        ASSERT_INT_EQ(err, BOOTLE_OK, "NTFS probe return");
        ASSERT_STR_EQ(fs_type, "ntfs", "NTFS filesystem type");
    }

    // 3b. BitLocker volume: NTFS OEM ID replaced
    {
        FILE *fp = fopen(tmp_img, "wb");
        ASSERT_TRUE(fp != NULL, "Create test probe image");
        uint8_t bl[512] = {0};
        memcpy(&bl[3], "-FVE-FS-", 8);
        bl[510] = 0x55;
        bl[511] = 0xAA;
        fwrite(bl, 1, sizeof(bl), fp);
        fclose(fp);

        bootle_error_t err = disk_probe_fs_magic(tmp_img, fs_type, sizeof(fs_type), label, sizeof(label));
        ASSERT_INT_EQ(err, BOOTLE_OK, "BitLocker probe return");
        ASSERT_STR_EQ(fs_type, "BitLocker", "BitLocker detected");
        ASSERT_STR_EQ(label, "Encrypted Volume (BitLocker)", "BitLocker label");
    }

    // 4. Test XFS Superblock Probing
    {
        FILE *fp = fopen(tmp_img, "wb");
        ASSERT_TRUE(fp != NULL, "Create test probe image");
        uint8_t xfs[512] = {0};
        memcpy(&xfs[0], "XFSB", 4);
        memcpy(&xfs[108], "XfsData     ", 12);
        fwrite(xfs, 1, sizeof(xfs), fp);
        fclose(fp);

        bootle_error_t err = disk_probe_fs_magic(tmp_img, fs_type, sizeof(fs_type), label, sizeof(label));
        ASSERT_INT_EQ(err, BOOTLE_OK, "XFS probe return");
        ASSERT_STR_EQ(fs_type, "xfs", "XFS filesystem type");
        ASSERT_STR_EQ(label, "XfsData", "XFS volume label");
    }

    // 5. Test Btrfs Superblock Probing
    {
        FILE *fp = fopen(tmp_img, "wb");
        ASSERT_TRUE(fp != NULL, "Create test probe image");
        // Seek to 65536
        fseek(fp, 65536, SEEK_SET);
        uint8_t btrfs[1024] = {0};
        memcpy(&btrfs[64], "_BHRfS_M", 8);
        memcpy(&btrfs[299], "BtrfsRaid", 9);
        fwrite(btrfs, 1, sizeof(btrfs), fp);
        fclose(fp);

        bootle_error_t err = disk_probe_fs_magic(tmp_img, fs_type, sizeof(fs_type), label, sizeof(label));
        ASSERT_INT_EQ(err, BOOTLE_OK, "Btrfs probe return");
        ASSERT_STR_EQ(fs_type, "btrfs", "Btrfs filesystem type");
        ASSERT_STR_EQ(label, "BtrfsRaid", "Btrfs volume label");
    }

    // 6. Test ISO9660 Volume Descriptor Probing
    {
        FILE *fp = fopen(tmp_img, "wb");
        ASSERT_TRUE(fp != NULL, "Create test probe image");
        // Seek to 32768
        fseek(fp, 32768, SEEK_SET);
        uint8_t iso[2048] = {0};
        iso[0] = 0x01; // Primary volume descriptor
        memcpy(&iso[1], "CD001", 5);
        memcpy(&iso[40], "BOOTLE_LIVE                      ", 32);
        fwrite(iso, 1, sizeof(iso), fp);
        fclose(fp);

        bootle_error_t err = disk_probe_fs_magic(tmp_img, fs_type, sizeof(fs_type), label, sizeof(label));
        ASSERT_INT_EQ(err, BOOTLE_OK, "ISO9660 probe return");
        ASSERT_STR_EQ(fs_type, "iso9660", "ISO9660 filesystem type");
        ASSERT_STR_EQ(label, "BOOTLE_LIVE", "ISO9660 volume label");
    }

    // 7. Test LUKS2 Header Probing
    {
        FILE *fp = fopen(tmp_img, "wb");
        ASSERT_TRUE(fp != NULL, "Create test probe image");
        uint8_t luks2[512] = {0};
        memcpy(luks2, "LUKS\xba\xbe", 6);
        luks2[6] = 0x00; // Big-endian version 2
        luks2[7] = 0x02;
        fwrite(luks2, 1, sizeof(luks2), fp);
        fclose(fp);

        bootle_error_t err = disk_probe_fs_magic(tmp_img, fs_type, sizeof(fs_type), label, sizeof(label));
        ASSERT_INT_EQ(err, BOOTLE_OK, "LUKS2 probe return");
        ASSERT_STR_EQ(fs_type, "crypto_LUKS", "LUKS2 filesystem type");
        ASSERT_STR_EQ(label, "Encrypted Volume (LUKS2)", "LUKS2 volume label");
    }

    // 8. Unknown / Raw Zero Disk
    {
        FILE *fp = fopen(tmp_img, "wb");
        ASSERT_TRUE(fp != NULL, "Create test probe image");
        uint8_t zero[512] = {0};
        fwrite(zero, 1, sizeof(zero), fp);
        fclose(fp);

        bootle_error_t err = disk_probe_fs_magic(tmp_img, fs_type, sizeof(fs_type), label, sizeof(label));
        ASSERT_INT_EQ(err, BOOTLE_OK, "Raw disk probe return");
        ASSERT_STR_EQ(fs_type, "unknown", "Unknown filesystem type");
    }

    remove(tmp_img);
    TEST_PASS("test_fs_magic_probing");
}

static void test_label_control_scrub(void) {
    TEST_START("test_label_control_scrub");
    const char *tmp_img = "/tmp/test_bootle_label_scrub.img";
    FILE *fp = fopen(tmp_img, "wb");
    ASSERT_TRUE(fp != NULL, "Create scrub probe image");
    uint8_t img[2048] = {0};
    img[1024 + 56] = 0x53; // ext4 magic 0xEF53
    img[1024 + 57] = 0xEF;
    memcpy(&img[1024 + 120], "ev\x1b]0;pwn\x07il", 12); // OSC title-set in the volume label
    fwrite(img, 1, sizeof(img), fp);
    fclose(fp);
    char fs_type[32], label[64];
    ASSERT_INT_EQ(disk_probe_fs_magic(tmp_img, fs_type, sizeof(fs_type), label, sizeof(label)), BOOTLE_OK,
                  "Hostile-label probe return");
    ASSERT_STR_EQ(label, "ev?]0;pwn?il", "Escape bytes in label replaced");
    remove(tmp_img);

    char s[] = "a\tb\nc\x7f d\x9b e\xc2\x9b f\xc3\xa9 g\xe2\x80\x94";
    str_scrub_controls(s);
    ASSERT_STR_EQ(s, "a\tb?c? d? e?? f\xc3\xa9 g\xe2\x80\x94", "C0/C1 scrubbed, tab and UTF-8 kept");
    TEST_PASS("test_label_control_scrub");
}

static void test_luks_invalid_mapper_name(void) {
    TEST_START("test_luks_invalid_mapper_name");
    ASSERT_INT_EQ(disk_luks_open_ro("/dev/nvme0n1p3", "a b;rm", "pw"), BOOTLE_ERR_INVALID_ARG, "Shell metachar name rejected");
    ASSERT_INT_EQ(disk_luks_open_ro("/dev/nvme0n1p3", "", "pw"), BOOTLE_ERR_INVALID_ARG, "Empty name rejected");
    ASSERT_INT_EQ(disk_luks_close("a b;rm"), BOOTLE_ERR_INVALID_ARG, "Close rejects bad name");
    TEST_PASS("test_luks_invalid_mapper_name");
}

static void test_exec_argv_stdin_verbatim(void) {
    TEST_START("test_exec_argv_stdin_verbatim");
    char dir[] = "/tmp/bootle_exec_XXXXXX";
    ASSERT_TRUE(mkdtemp(dir) != NULL, "mkdtemp");

    char payload[128];
    snprintf(payload, sizeof(payload), "x'; touch /tmp/bootle_pwned_%ld; '\"$(id)", (long)getpid());
    char pwned[64];
    snprintf(pwned, sizeof(pwned), "/tmp/bootle_pwned_%ld", (long)getpid());
    char file[64];
    snprintf(file, sizeof(file), "%s/payload", dir);

    FILE *fp = fopen(file, "wb");
    bool wrote = fp && fwrite(payload, 1, strlen(payload), fp) == strlen(payload);
    if (fp) fclose(fp);

    const char *const argv[] = {"cmp", "-s", "-", file, NULL};
    int status = -1;
    bootle_error_t same = disk_exec_argv(argv, payload, strlen(payload), &status);
    bootle_error_t diff = disk_exec_argv(argv, "different", 9, NULL);
    bool pwned_exists = access(pwned, F_OK) == 0;

    remove(file);
    rmdir(dir);
    remove(pwned);

    ASSERT_TRUE(wrote, "Payload file written");
    ASSERT_INT_EQ(same, BOOTLE_OK, "Identical stdin bytes must match");
    ASSERT_INT_EQ(status, 0, "Exit status 0 reported");
    ASSERT_TRUE(diff != BOOTLE_OK, "Different stdin bytes must not match");
    ASSERT_TRUE(!pwned_exists, "Shell metacharacters must never be interpreted");
    TEST_PASS("test_exec_argv_stdin_verbatim");
}

static char g_big[1 << 20]; /* larger than a pipe buffer, so writing to an exited child hits EPIPE */

static void *slow_reader(void *arg) {
    const char *const argv[] = {"sleep", "0.3", NULL};
    *(bootle_error_t *)arg = disk_exec_argv(argv, g_big, sizeof(g_big), NULL);
    return NULL;
}

static void test_exec_sigpipe_thread_local(void) {
    TEST_START("test_exec_sigpipe_thread_local");
    memset(g_big, 'A', sizeof(g_big));
    /* CI runners (e.g. Node.js) often start jobs with SIGPIPE already ignored: establish SIG_DFL first. */
    struct sigaction dfl = {0}, orig;
    dfl.sa_handler = SIG_DFL;
    sigemptyset(&dfl.sa_mask);
    sigaction(SIGPIPE, &dfl, &orig);

    /* While another thread is blocked feeding a child, a fork here must still inherit SIG_DFL. */
    bootle_error_t slow = BOOTLE_ERR_GENERIC;
    pthread_t t;
    bool ignored = false;
    ASSERT_TRUE(pthread_create(&t, NULL, slow_reader, &slow) == 0, "start writer thread");
    for (int i = 0; i < 60; i++) {
        struct sigaction cur;
        sigaction(SIGPIPE, NULL, &cur);
        ignored |= cur.sa_handler == SIG_IGN;
        usleep(10000);
    }
    pthread_join(t, NULL);
    ASSERT_TRUE(!ignored, "SIGPIPE never ignored process-wide while a write is in flight");
    ASSERT_INT_EQ(slow, BOOTLE_OK, "Writer thread survives EPIPE");

    const char *const argv[] = {"true", NULL};
    sigset_t before, after, pending;
    pthread_sigmask(SIG_SETMASK, NULL, &before);
    bootle_error_t err = disk_exec_argv(argv, g_big, sizeof(g_big), NULL);
    pthread_sigmask(SIG_SETMASK, NULL, &after);
    sigpending(&pending);
    struct sigaction sa;
    sigaction(SIGPIPE, NULL, &sa);

    ASSERT_INT_EQ(err, BOOTLE_OK, "Child exiting before reading stdin is not fatal to us");
    ASSERT_TRUE(sa.sa_handler == SIG_DFL, "Process-wide SIGPIPE disposition never changes");
    ASSERT_TRUE(sigismember(&after, SIGPIPE) == sigismember(&before, SIGPIPE), "Thread mask restored");
    ASSERT_TRUE(!sigismember(&pending, SIGPIPE), "Raised SIGPIPE consumed, not left pending");
    sigaction(SIGPIPE, &orig, NULL);
    TEST_PASS("test_exec_sigpipe_thread_local");
}

static void test_exec_argv_not_found(void) {
    TEST_START("test_exec_argv_not_found");
    const char *const argv[] = {"bootle_definitely_missing_binary_xyz", NULL};
    int status = 0;
    ASSERT_INT_EQ(disk_exec_argv(argv, NULL, 0, &status), BOOTLE_ERR_NOT_FOUND, "Missing binary -> NOT_FOUND");
    ASSERT_INT_EQ(status, 127, "Exit status 127");
    TEST_PASS("test_exec_argv_not_found");
}

/* A child that leaves a daemon behind (ntfs-3g forks its FUSE server) must not keep disk_exec_argv waiting. */
static void test_exec_argv_background_child(void) {
    TEST_START("test_exec_argv_background_child");
    const char *const argv[] = {"sh", "-c", "sleep 5 &", NULL};
    struct timespec t0, t1;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    bootle_error_t err = disk_exec_argv(argv, NULL, 0, NULL);
    clock_gettime(CLOCK_MONOTONIC, &t1);
    double secs = (double)(t1.tv_sec - t0.tv_sec) + (double)(t1.tv_nsec - t0.tv_nsec) / 1e9;
    ASSERT_INT_EQ(err, BOOTLE_OK, "sh exits 0");
    ASSERT_TRUE(secs < 1.0, "Backgrounded child does not stall disk_exec_argv");
    TEST_PASS("test_exec_argv_background_child");
}

/* Failed captures over n calls, each made about one page deeper in the stack. */
static int capture_failures_by_depth(int n) {
    volatile char pad[4608];
    pad[0] = 0;
    const char *const argv[] = {"cat", NULL};
    uint8_t *out = NULL;
    size_t len = 0;
    int failed = disk_exec_capture(argv, (const uint8_t *)"hi", 2, &out, &len, 16) != BOOTLE_OK;
    free(out);
    return n > 1 ? failed + capture_failures_by_depth(n - 1) : failed + pad[0];
}

/* A scan that already maps more than the child's address space limit can still start a decompressor. */
static void test_exec_capture_large_parent(void) {
    TEST_START("test_exec_capture_large_parent");
    size_t size = (size_t)2 << 30;
    void *big = mmap(NULL, size, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
    ASSERT_TRUE(big != MAP_FAILED, "mmap");
    int failed = capture_failures_by_depth(64);
    munmap(big, size);
    ASSERT_INT_EQ(failed, 0, "Every capture succeeds, whatever the stack depth");
    TEST_PASS("test_exec_capture_large_parent");
}

static void test_ensure_private_dir(void) {
    TEST_START("test_ensure_private_dir");
    char parent[] = "/tmp/bootle_privdir_XXXXXX";
    ASSERT_TRUE(mkdtemp(parent) != NULL, "mkdtemp");

    char created[96], link[96], open_dir[96];
    snprintf(created, sizeof(created), "%s/new", parent);
    snprintf(link, sizeof(link), "%s/link", parent);
    snprintf(open_dir, sizeof(open_dir), "%s/open", parent);

    bootle_error_t c_err = disk_ensure_private_dir(created);
    struct stat st;
    bool is_0700 = lstat(created, &st) == 0 && S_ISDIR(st.st_mode) && (st.st_mode & 07777) == 0700;
    bootle_error_t again = disk_ensure_private_dir(created);
    bool is_0755 = disk_ensure_report_dir(created) == BOOTLE_OK && lstat(created, &st) == 0 && (st.st_mode & 07777) == 0755;

    bool link_ok = symlink(created, link) == 0;
    bootle_error_t l_err = disk_ensure_private_dir(link);

    bool open_ok = mkdir(open_dir, 0700) == 0 && chmod(open_dir, 0777) == 0;
    bootle_error_t o_err = disk_ensure_private_dir(open_dir);

    remove(link);
    rmdir(created);
    rmdir(open_dir);
    rmdir(parent);

    ASSERT_INT_EQ(c_err, BOOTLE_OK, "Creates missing dir");
    ASSERT_TRUE(is_0700, "Created dir has mode 0700");
    ASSERT_TRUE(is_0755, "Report dir is made readable (0755)");
    ASSERT_INT_EQ(again, BOOTLE_OK, "Existing private dir accepted");
    ASSERT_TRUE(link_ok && open_ok, "Fixture setup");
    ASSERT_INT_EQ(l_err, BOOTLE_ERR_PERMISSION_DENIED, "Symlink rejected");
    ASSERT_INT_EQ(o_err, BOOTLE_ERR_PERMISSION_DENIED, "0777 dir rejected");
    TEST_PASS("test_ensure_private_dir");
}

// Benign: Debian's relative /initrd.img symlink resolves. Malicious: absolute and ".." symlinks stay in the root
// (never reach the live system), and a planted FIFO is refused.
static void test_resolve_in_root(void) {
    TEST_START("test_resolve_in_root");
    char root[] = "/tmp/bootle_resolve_XXXXXX";
    ASSERT_TRUE(mkdtemp(root) != NULL, "mkdtemp");
    char p[160], q[160], out[4096];
    snprintf(p, sizeof(p), "%s/boot", root);
    mkdir(p, 0755);
    snprintf(p, sizeof(p), "%s/boot/initrd.img-6.1", root);
    FILE *fp = fopen(p, "w");
    if (fp) fclose(fp);
    snprintf(q, sizeof(q), "%s/initrd.img", root);
    bool fixtures = symlink("boot/initrd.img-6.1", q) == 0;
    snprintf(q, sizeof(q), "%s/abs", root);
    fixtures = fixtures && symlink("/boot/initrd.img-6.1", q) == 0;
    snprintf(q, sizeof(q), "%s/up", root);
    fixtures = fixtures && symlink("../../../../etc/hostname", q) == 0;
    snprintf(q, sizeof(q), "%s/fifo", root);
    fixtures = fixtures && mkfifo(q, 0644) == 0;

    bootle_error_t rel_err = disk_resolve_in_root(root, "/initrd.img", S_IFREG, out, sizeof(out));
    bool rel_ok = rel_err == BOOTLE_OK && strcmp(out, p) == 0;
    bootle_error_t abs_err = disk_resolve_in_root(root, "/abs", S_IFREG, out, sizeof(out));
    bool abs_ok = abs_err == BOOTLE_OK && strcmp(out, p) == 0;
    bootle_error_t up_err = disk_resolve_in_root(root, "/up", 0, out, sizeof(out));
    bootle_error_t fifo_err = disk_resolve_in_root(root, "/fifo", S_IFREG, out, sizeof(out));
    bootle_error_t dir_err = disk_resolve_in_root(root, "/boot", S_IFREG, out, sizeof(out));

    char cmd[96];
    snprintf(cmd, sizeof(cmd), "rm -rf '%s'", root);
    if (system(cmd) != 0) perror("rm");

    ASSERT_TRUE(fixtures, "Fixture setup");
    ASSERT_TRUE(rel_ok, "Relative symlink resolves to the target's file");
    ASSERT_TRUE(abs_ok, "Absolute symlink resolves inside the target root");
    ASSERT_INT_EQ(up_err, BOOTLE_ERR_NOT_FOUND, ".. cannot climb out to the live system's /etc/hostname");
    ASSERT_INT_EQ(fifo_err, BOOTLE_ERR_CORRUPT_DATA, "FIFO refused");
    ASSERT_INT_EQ(dir_err, BOOTLE_ERR_CORRUPT_DATA, "Wrong type refused");
    ASSERT_TRUE(out[0] == '\0', "Output cleared on error");
    TEST_PASS("test_resolve_in_root");
}

static void test_set_block_ro_refuses_non_block(void) {
    TEST_START("test_set_block_ro_refuses_non_block");
    ASSERT_INT_EQ(disk_set_block_ro(NULL), BOOTLE_ERR_INVALID_ARG, "NULL rejected");
    ASSERT_INT_EQ(disk_set_block_ro("/nonexistent/bootle-pv"), BOOTLE_ERR_IO, "Missing device fails");
    char tmp[] = "/tmp/bootle_blkro_XXXXXX";
    int fd = mkstemp(tmp);
    ASSERT_TRUE(fd >= 0, "Temp file created");
    close(fd);
    /* BLKROSET on a regular file fails (ENOTTY), so a PV that is not a block device is never trusted. */
    ASSERT_INT_EQ(disk_set_block_ro(tmp), BOOTLE_ERR_IO, "Regular file is not lockable");
    unlink(tmp);
    TEST_PASS("test_set_block_ro_refuses_non_block");
}

static void test_lvm_parse_paths(void) {
    TEST_START("test_lvm_parse_paths");
    char paths[2][128];
    char ok[] = "  /dev/sda2\n  /dev/mapper/luks-1\n";
    ASSERT_INT_EQ(disk_lvm_parse_paths(ok, paths, 2), 2, "Two PVs parsed");
    ASSERT_STR_EQ(paths[0], "/dev/sda2", "First PV");
    ASSERT_STR_EQ(paths[1], "/dev/mapper/luks-1", "Second PV");
    char empty[] = "  \n";
    ASSERT_INT_EQ(disk_lvm_parse_paths(empty, paths, 2), 0, "Empty report");
    char over[] = "/dev/a /dev/b /dev/c";
    ASSERT_INT_EQ(disk_lvm_parse_paths(over, paths, 2), 3, "Count past max reported");
    ASSERT_STR_EQ(paths[1], "/dev/b", "Only max written");
    char missing[] = "  /dev/sda2\n  [unknown]\n";
    ASSERT_INT_EQ(disk_lvm_parse_paths(missing, paths, 2), -1, "Missing PV refused");
    char rel[] = "sda2";
    ASSERT_INT_EQ(disk_lvm_parse_paths(rel, paths, 2), -1, "Non-/dev path refused");
    char up[] = "/dev/../etc/passwd";
    ASSERT_INT_EQ(disk_lvm_parse_paths(up, paths, 2), -1, "Path escaping /dev refused");
    char lng[200];
    memcpy(lng, "/dev/", 5);
    memset(lng + 5, 'a', sizeof(lng) - 6);
    lng[sizeof(lng) - 1] = '\0';
    ASSERT_INT_EQ(disk_lvm_parse_paths(lng, paths, 2), -1, "Overlong path refused");
    ASSERT_INT_EQ(disk_lvm_parse_paths(NULL, paths, 2), -1, "NULL report rejected");
    TEST_PASS("test_lvm_parse_paths");
}

static void test_mdadm_helpers(void) {
    TEST_START("test_mdadm_helpers");
    ASSERT_TRUE(disk_is_md_device("/dev/md0"), "md0");
    ASSERT_TRUE(disk_is_md_device("/dev/md127"), "md127");
    ASSERT_TRUE(disk_is_md_device("/dev/md0p2"), "md partition");
    ASSERT_TRUE(!disk_is_md_device("/dev/md"), "No number");
    ASSERT_TRUE(!disk_is_md_device("/dev/md/bootle_x"), "Symlink name is not a node");
    ASSERT_TRUE(!disk_is_md_device("/dev/mapper/md0"), "LVM/LUKS mapper is not md");
    ASSERT_TRUE(!disk_is_md_device("/dev/md0p"), "Dangling partition suffix");
    ASSERT_TRUE(!disk_is_md_device("/dev/md0/../sda"), "Trailing path refused");
    ASSERT_TRUE(!disk_is_md_device(NULL), "NULL");

    char uuid[MDADM_UUID_LEN + 1];
    ASSERT_INT_EQ(disk_mdadm_parse_uuid("MD_LEVEL=raid1\nMD_UUID=a1b2c3d4:e5f60718:293a4b5c:6d7e8f90\nMD_DEVICES=2\n", uuid, sizeof(uuid)),
                  BOOTLE_OK, "UUID parsed");
    ASSERT_STR_EQ(uuid, "a1b2c3d4:e5f60718:293a4b5c:6d7e8f90", "UUID value");
    ASSERT_INT_EQ(disk_mdadm_parse_uuid("MD_UUID=a1b2c3d4:e5f60718:293a4b5c:6d7e8f90", uuid, sizeof(uuid)), BOOTLE_OK, "No trailing newline");
    ASSERT_INT_EQ(disk_mdadm_parse_uuid("X_MD_UUID=a1b2c3d4:e5f60718:293a4b5c:6d7e8f90\n", uuid, sizeof(uuid)),
                  BOOTLE_ERR_CORRUPT_DATA, "Key must start a line");
    ASSERT_INT_EQ(disk_mdadm_parse_uuid("MD_UUID=A1B2C3D4:e5f60718:293a4b5c:6d7e8f90\n", uuid, sizeof(uuid)),
                  BOOTLE_ERR_CORRUPT_DATA, "Uppercase refused");
    ASSERT_INT_EQ(disk_mdadm_parse_uuid("MD_UUID=a1b2c3d4:e5f60718:293a4b5c:6d7e8f9;rm\n", uuid, sizeof(uuid)),
                  BOOTLE_ERR_CORRUPT_DATA, "Shell/argv junk refused");
    ASSERT_INT_EQ(disk_mdadm_parse_uuid("MD_UUID=a1b2c3d4:e5f60718:293a4b5c:6d7e8f90extra\n", uuid, sizeof(uuid)),
                  BOOTLE_ERR_CORRUPT_DATA, "Overlong refused");
    ASSERT_INT_EQ(disk_mdadm_parse_uuid("MD_UUID=a1b2\n", uuid, sizeof(uuid)), BOOTLE_ERR_CORRUPT_DATA, "Short refused");
    ASSERT_INT_EQ(disk_mdadm_parse_uuid("", uuid, sizeof(uuid)), BOOTLE_ERR_CORRUPT_DATA, "Empty refused");
    ASSERT_INT_EQ(disk_mdadm_parse_uuid("MD_UUID=a1b2c3d4:e5f60718:293a4b5c:6d7e8f90\n", uuid, 10), BOOTLE_ERR_INVALID_ARG, "Small buffer");
    ASSERT_INT_EQ(disk_mdadm_parse_uuid(NULL, uuid, sizeof(uuid)), BOOTLE_ERR_INVALID_ARG, "NULL");

    char md[128];
    if (geteuid() != 0) {
        ASSERT_INT_EQ(disk_mdadm_assemble_ro("/dev/sda1", md, sizeof(md)), BOOTLE_ERR_PERMISSION_DENIED, "Non-root assembly denied");
    }
    ASSERT_INT_EQ(disk_mdadm_assemble_ro(NULL, md, sizeof(md)), BOOTLE_ERR_INVALID_ARG, "NULL member");
    ASSERT_INT_EQ(disk_mdadm_assemble_ro("/dev/sda1", md, 8), BOOTLE_ERR_INVALID_ARG, "Small output buffer");

    /* md v1.2 superblock (magic at 4 KiB, set_name at +32) and v1.1 (offset 0) are recognised as RAID members. */
    char tmp[] = "/tmp/bootle_md_XXXXXX";
    int fd = mkstemp(tmp);
    ASSERT_TRUE(fd >= 0, "Temp image created");
    uint8_t img[8192] = {0};
    memcpy(&img[4096], "\xfc\x4e\x2b\xa9", 4);
    memcpy(&img[4096 + 32], "host:data0", 10);
    ASSERT_TRUE(write(fd, img, sizeof(img)) == (ssize_t)sizeof(img), "v1.2 image written");
    close(fd);
    char fs_type[32] = "", label[64] = "";
    ASSERT_INT_EQ(disk_probe_fs_magic(tmp, fs_type, sizeof(fs_type), label, sizeof(label)), BOOTLE_OK, "v1.2 probe return");
    ASSERT_STR_EQ(fs_type, "linux_raid_member", "v1.2 member type");
    ASSERT_STR_EQ(label, "host:data0", "Array name as label");
    fd = open(tmp, O_WRONLY | O_TRUNC);
    memset(img, 0, sizeof(img));
    memcpy(img, "\xfc\x4e\x2b\xa9", 4);
    ASSERT_TRUE(write(fd, img, sizeof(img)) == (ssize_t)sizeof(img), "v1.1 image written");
    close(fd);
    fs_type[0] = '\0';
    ASSERT_INT_EQ(disk_probe_fs_magic(tmp, fs_type, sizeof(fs_type), NULL, 0), BOOTLE_OK, "v1.1 probe return");
    ASSERT_STR_EQ(fs_type, "linux_raid_member", "v1.1 member type");
    fd = open(tmp, O_WRONLY | O_TRUNC);
    memset(img, 0, sizeof(img));
    ASSERT_TRUE(write(fd, img, sizeof(img)) == (ssize_t)sizeof(img), "Blank image written");
    close(fd);
    ASSERT_INT_EQ(disk_probe_fs_magic(tmp, fs_type, sizeof(fs_type), NULL, 0), BOOTLE_OK, "Blank probe return");
    ASSERT_TRUE(strcmp(fs_type, "linux_raid_member") != 0, "Blank disk is not a RAID member");
    unlink(tmp);
    TEST_PASS("test_mdadm_helpers");
}

int main(void) {
    printf("\n--- Running Storage Discovery & Mount Tests ---\n");
    test_size_formatting();
    test_disk_enumeration();
    test_discovery_without_mock();
    test_nonroot_denied();
    test_fs_magic_probing();
    test_label_control_scrub();
    test_luks_invalid_mapper_name();
    test_exec_argv_stdin_verbatim();
    test_exec_sigpipe_thread_local();
    test_exec_argv_not_found();
    test_exec_argv_background_child();
    test_exec_capture_large_parent();
    test_ensure_private_dir();
    test_resolve_in_root();
    test_set_block_ro_refuses_non_block();
    test_lvm_parse_paths();
    test_mdadm_helpers();
    TEST_SUMMARY();
    return 0;
}
