/**
 * @file test_pkg_integrity.c
 * @brief MD5 vectors and the offline dpkg md5sums / pacman mtree integrity check.
 */
#include "test_framework.h"
#include "crypto_utils.h"
#include "pkg_integrity.h"

#include <sqlite3.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static char g_root[64];

static void md5_hex(const char *s, char out[33]) {
    md5_ctx_t ctx;
    uint8_t d[16];
    md5_init(&ctx);
    md5_update(&ctx, (const uint8_t *)s, strlen(s));
    md5_final(&ctx, d);
    for (int i = 0; i < 16; i++) snprintf(out + i * 2, 3, "%02x", d[i]);
}

static void put(const char *rel, const char *content) {
    char p[256];
    snprintf(p, sizeof(p), "%s/%s", g_root, rel);
    for (char *s = strchr(p + strlen(g_root) + 1, '/'); s; s = strchr(s + 1, '/')) {
        *s = '\0';
        mkdir(p, 0755);
        *s = '/';
    }
    FILE *fp = fopen(p, "w");
    if (fp) {
        fputs(content, fp);
        fclose(fp);
    }
}

static void make_root(void) {
    snprintf(g_root, sizeof(g_root), "/tmp/bootle_pkg_XXXXXX");
    if (!mkdtemp(g_root)) {
        perror("mkdtemp");
        exit(1);
    }
}

static void test_md5_vectors(void) {
    TEST_START("test_md5_vectors");
    char h[33];
    md5_hex("", h);
    ASSERT_STR_EQ(h, "d41d8cd98f00b204e9800998ecf8427e", "MD5 of empty string");
    md5_hex("The quick brown fox jumps over the lazy dog", h);
    ASSERT_STR_EQ(h, "9e107d9d372bb6826bd81d3542a419d6", "MD5 of pangram");
    md5_hex("12345678901234567890123456789012345678901234567890123456789012345678901234567890", h);
    ASSERT_STR_EQ(h, "57edf4a22be3c955ac49da2e2107b67a", "MD5 of 80 bytes (two blocks)");
    TEST_PASS("test_md5_vectors");
}

static void test_detects_modified_files(void) {
    TEST_START("test_detects_modified_files");
    make_root();
    char good[33], list[1024];
    md5_hex("ls binary\n", good);
    put("usr/bin/ls", "ls binary\n");
    put("usr/bin/ps", "trojaned ps\n");          /* listed with the hash of the original */
    put("usr/sbin/sshd", "diverted sshd\n");     /* diverted: content legitimately differs */
    put("usr/share/doc/x/README", "edited doc\n"); /* not a system directory: ignored */
    snprintf(list, sizeof(list), "%s/usr/bin/login", g_root);
    ASSERT_TRUE(symlink("/etc/hostname", list) == 0, "symlink failed"); /* absolute target would escape the root if followed */
    char orig_ps[33];
    md5_hex("original ps\n", orig_ps);
    snprintf(list, sizeof(list),
             "%s  usr/bin/ls\n%s  usr/bin/ps\n%s  usr/sbin/sshd\n%s  usr/share/doc/x/README\n%s  usr/bin/login\n"
             "%s  usr/bin/removed\nnot a valid line\n",
             good, orig_ps, orig_ps, orig_ps, orig_ps, orig_ps);
    put("var/lib/dpkg/info/coreutils:amd64.md5sums", list);
    put("var/lib/dpkg/diversions", "/usr/sbin/sshd\n/usr/sbin/sshd.distrib\nlocal\n");

    pkg_scan_result_t *res = calloc(1, sizeof(*res));
    bootle_error_t err = pkg_integrity_scan_rootfs(g_root, res);
    ASSERT_INT_EQ(err, BOOTLE_OK, "Scan succeeds");
    ASSERT_INT_EQ(res->packages_checked, 1, "One md5sums list");
    ASSERT_INT_EQ(res->files_checked, 2, "ls and ps hashed; diverted, doc, symlink and missing are not");
    ASSERT_INT_EQ(res->files_missing, 1, "Removed file counted as missing, not a threat");
    ASSERT_INT_EQ(res->threats_detected, 2, "Trojaned ps and symlinked login flagged");
    bool saw_ps = false, saw_login = false;
    for (int i = 0; i < res->threats_detected; i++) {
        if (strcmp(res->findings[i].file_path, "/usr/bin/ps") == 0) {
            saw_ps = true;
            ASSERT_STR_EQ(res->findings[i].package, "coreutils:amd64", "Package from list name");
            ASSERT_STR_EQ(res->findings[i].expected_hash, orig_ps, "Expected hash recorded");
        }
        if (strcmp(res->findings[i].file_path, "/usr/bin/login") == 0) saw_login = true;
    }
    ASSERT_TRUE(saw_ps && saw_login, "Both findings present");
    free(res);
    TEST_PASS("test_detects_modified_files");
}

/* Debian 12 usrmerge: md5sums say bin/sh while dpkg-divert recorded /usr/bin/sh, and the reverse. */
static void test_dpkg_usrmerge_diversion(void) {
    TEST_START("test_dpkg_usrmerge_diversion");
    make_root();
    char orig[33], list[512], cmd[300];
    md5_hex("original\n", orig);
    put("usr/bin/sh", "diverted to bash\n");
    put("usr/sbin/ldconfig", "diverted ldconfig\n");
    put("usr/bin/sudo", "trojaned sudo\n");
    put("lib/libx.so", "trojaned lib\n");
    snprintf(list, sizeof(list), "%s  bin/sh\n%s  usr/sbin/ldconfig\n%s  usr/bin/sudo\n%s  lib/libx.so\n", orig, orig,
             orig, orig);
    put("var/lib/dpkg/info/dash.md5sums", list);
    put("var/lib/dpkg/diversions", "/usr/bin/sh\n/usr/bin/sh.distrib\ndash\n"
                                   "/sbin/ldconfig\n/sbin/ldconfig.real\nlibc-bin\n"
                                   "/usr/bin/sud\n/usr/bin/sud.x\n:\n"
                                   "/usr/lib/libx.so.1\n/usr/lib/x\n:\n");
    pkg_scan_result_t *res = calloc(1, sizeof(*res));
    ASSERT_INT_EQ(pkg_integrity_scan_rootfs(g_root, res), BOOTLE_OK, "Scan succeeds");
    ASSERT_INT_EQ(res->threats_detected, 2, "Diverted sh and ldconfig skipped across usr/; sudo and libx not");
    ASSERT_STR_EQ(res->findings[0].file_path, "/usr/bin/sudo", "A diversion of a prefix does not cover sudo");
    ASSERT_STR_EQ(res->findings[1].file_path, "/lib/libx.so", "A diversion of a longer name does not cover libx.so");
    ASSERT_INT_EQ(res->findings[0].severity, SEVERITY_CRITICAL, "Trojaned binary CRITICAL");
    free(res);
    snprintf(cmd, sizeof(cmd), "rm -rf '%s'", g_root);
    ASSERT_INT_EQ(system(cmd), 0, "cleanup");
    TEST_PASS("test_dpkg_usrmerge_diversion");
}

static void test_no_dpkg_database(void) {
    TEST_START("test_no_dpkg_database");
    make_root();
    pkg_scan_result_t *res = calloc(1, sizeof(*res));
    ASSERT_INT_EQ(pkg_integrity_scan_rootfs(g_root, res), BOOTLE_ERR_NOT_FOUND, "No dpkg or pacman database -> NOT_FOUND");
    free(res);
    TEST_PASS("test_no_dpkg_database");
}

/* A database emptied of its packages verified nothing; an empty one beside a real one is a tool installed unused. */
static void test_empty_database_incomplete(void) {
    TEST_START("test_empty_database_incomplete");
    pkg_scan_result_t res;
    make_root();
    put("var/lib/dpkg/info/format", "1\n");
    ASSERT_INT_EQ(pkg_integrity_scan_rootfs(g_root, &res), BOOTLE_ERR_IO, "dpkg without packages");
    char md5[33], list[128];
    md5_hex("ls binary\n", md5);
    put("usr/bin/ls", "ls binary\n");
    snprintf(list, sizeof(list), "%s  usr/bin/ls\n", md5);
    put("var/lib/pacman/local/ALPM_DB_VERSION", "9\n");
    ASSERT_INT_EQ(pkg_integrity_scan_rootfs(g_root, &res), BOOTLE_ERR_IO, "Both without packages");
    put("var/lib/dpkg/info/coreutils.md5sums", list);
    ASSERT_INT_EQ(pkg_integrity_scan_rootfs(g_root, &res), BOOTLE_OK, "Empty pacman database beside a real dpkg one");
    char cmd[128];
    snprintf(cmd, sizeof(cmd), "rm -rf '%s'", g_root);
    ASSERT_INT_EQ(system(cmd), 0, "cleanup");
    TEST_PASS("test_empty_database_incomplete");
}

static void test_pacman_mtree(void) {
    TEST_START("test_pacman_mtree");
    make_root();
    char good[65], orig[65], mtree[2048], cmd[256];
    sha256_buffer_hex((const uint8_t *)"bash binary\n", 12, good);
    sha256_buffer_hex((const uint8_t *)"original sudo\n", 14, orig);
    put("usr/bin/bash", "bash binary\n");
    put("usr/bin/sudo", "trojaned sudo\n");
    put("usr/lib/my lib.so", "trojaned lib\n");
    put("usr/share/doc/x", "edited doc\n");
    snprintf(mtree, sizeof(mtree),
             "#mtree\n/set type=file uid=0 gid=0 mode=644\n"
             "./.BUILDINFO time=1.0 size=1 sha256digest=%s\n"
             "./usr time=1.0 mode=755 type=dir\n"
             "./usr/bin/bash time=1.0 mode=755 size=12 md5digest=0 sha256digest=%s\n"
             "./usr/bin/sudo time=1.0 mode=4755 sha256digest=%s\n"
             "./usr/lib/my\\040lib.so time=1.0 sha256digest=%s\n"
             "./usr/lib/libx.so time=1.0 type=link link=libx.so.1\n"
             "./usr/share/doc/x time=1.0 sha256digest=%s\n"
             "./usr/bin/gone time=1.0 sha256digest=%s\n",
             orig, good, orig, orig, orig, orig);
    put("var/lib/pacman/local/sudo-1.9-1/mtree.txt", mtree);
    put("var/lib/pacman/local/ALPM_DB_VERSION", "9\n");
    snprintf(cmd, sizeof(cmd), "gzip -nc '%s/var/lib/pacman/local/sudo-1.9-1/mtree.txt' > '%s/var/lib/pacman/local/sudo-1.9-1/mtree'",
             g_root, g_root);
    ASSERT_INT_EQ(system(cmd), 0, "gzip mtree");

    pkg_scan_result_t *res = calloc(1, sizeof(*res));
    bootle_error_t err = pkg_integrity_scan_rootfs(g_root, res);
    ASSERT_INT_EQ(err, BOOTLE_OK, "Scan succeeds");
    ASSERT_INT_EQ(res->packages_checked, 1, "One pacman package");
    ASSERT_INT_EQ(res->files_checked, 3, "bash, sudo and the escaped-name lib hashed");
    ASSERT_INT_EQ(res->files_missing, 1, "Removed file counted as missing");
    ASSERT_INT_EQ(res->threats_detected, 2, "Trojaned sudo and lib flagged");
    ASSERT_STR_EQ(res->findings[0].file_path, "/usr/bin/sudo", "sudo first in mtree order");
    ASSERT_STR_EQ(res->findings[0].package, "sudo-1.9-1", "Package from directory name");
    ASSERT_STR_EQ(res->findings[0].expected_hash, orig, "Expected SHA-256 recorded");
    ASSERT_STR_EQ(res->findings[1].file_path, "/usr/lib/my lib.so", "Octal escape decoded");
    free(res);
    snprintf(cmd, sizeof(cmd), "rm -rf '%s'", g_root);
    ASSERT_INT_EQ(system(cmd), 0, "cleanup");
    TEST_PASS("test_pacman_mtree");
}

/* pacman %BACKUP% (desc): an edited syslinux.cfg is MEDIUM; a trojaned binary beside it stays CRITICAL. */
static void test_pacman_backup(void) {
    TEST_START("test_pacman_backup");
    make_root();
    char orig[65], mtree[1024], cmd[400], desc[512];
    sha256_buffer_hex((const uint8_t *)"original\n", 9, orig);
    put("boot/syslinux/syslinux.cfg", "admin edit\n");
    put("usr/bin/extlinux", "trojaned\n");
    put("usr/lib/syslinux/bios/ldlinux.c32", "trojaned\n");
    snprintf(mtree, sizeof(mtree),
             "#mtree\n./boot/syslinux/syslinux.cfg sha256digest=%s\n./usr/bin/extlinux sha256digest=%s\n"
             "./usr/lib/syslinux/bios/ldlinux.c32 sha256digest=%s\n",
             orig, orig, orig);
    put("var/lib/pacman/local/syslinux-6-1/mtree.txt", mtree);
    /* ldlinux.c32 follows the blank line ending %BACKUP%; extlinux is only a prefix of a listed path. */
    snprintf(desc, sizeof(desc),
             "%%NAME%%\nsyslinux\n\n%%BACKUP%%\nboot/syslinux/syslinux.cfg\t0123\nusr/bin/extlinux.conf\tab\n\n"
             "usr/lib/syslinux/bios/ldlinux.c32\tab\n");
    put("var/lib/pacman/local/syslinux-6-1/desc", desc);
    snprintf(cmd, sizeof(cmd), "gzip -nc '%s/var/lib/pacman/local/syslinux-6-1/mtree.txt' > '%s/var/lib/pacman/local/syslinux-6-1/mtree'",
             g_root, g_root);
    ASSERT_INT_EQ(system(cmd), 0, "gzip mtree");

    pkg_scan_result_t *res = calloc(1, sizeof(*res));
    ASSERT_INT_EQ(pkg_integrity_scan_rootfs(g_root, res), BOOTLE_OK, "Scan succeeds");
    ASSERT_INT_EQ(res->threats_detected, 3, "All three changed files reported");
    ASSERT_INT_EQ(res->findings[0].severity, SEVERITY_MEDIUM, "Backup config file MEDIUM");
    ASSERT_INT_EQ(res->findings[1].severity, SEVERITY_CRITICAL, "Prefix of a backup path is not a backup: CRITICAL");
    ASSERT_INT_EQ(res->findings[2].severity, SEVERITY_CRITICAL, "Path past the BACKUP section: CRITICAL");

    /* Hostile desc files: no section, section at EOF without newline, no tab. Parsed in bounds (ASan). */
    static const char *const hostile[] = {"", "%BACKUP%", "%BACKUP%\n", "%BACKUP%\nboot/syslinux/syslinux.cfg",
                                          "x\n%BACKUP%\n/boot/syslinux/syslinux.cfg\t"};
    for (size_t i = 0; i < sizeof(hostile) / sizeof(hostile[0]); i++) {
        put("var/lib/pacman/local/syslinux-6-1/desc", hostile[i]);
        ASSERT_INT_EQ(pkg_integrity_scan_rootfs(g_root, res), BOOTLE_OK, "Hostile desc scanned");
        ASSERT_INT_EQ(res->findings[0].severity, i == 4 ? SEVERITY_MEDIUM : SEVERITY_CRITICAL,
                      "Only a tab-terminated backup path downgrades; a leading slash is accepted");
    }
    free(res);
    snprintf(cmd, sizeof(cmd), "rm -rf '%s'", g_root);
    ASSERT_INT_EQ(system(cmd), 0, "cleanup");
    TEST_PASS("test_pacman_backup");
}

typedef struct {
    uint8_t index[16 * 12], data[2048];
    uint32_t il, dl;
} hdr_t;

static void put32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
}

/* Appends one tag; strings arrive as one buffer of NUL-terminated strings (count of them). */
static void hdr_add(hdr_t *h, uint32_t tag, uint32_t type, uint32_t count, const void *data, size_t len) {
    uint8_t *e = h->index + h->il++ * 16;
    put32(e, tag);
    put32(e + 4, type);
    put32(e + 8, h->dl);
    put32(e + 12, count);
    memcpy(h->data + h->dl, data, len);
    h->dl += (uint32_t)len;
}

static size_t hdr_blob(const hdr_t *h, uint8_t *out) {
    put32(out, h->il);
    put32(out + 4, h->dl);
    memcpy(out + 8, h->index, h->il * 16u);
    memcpy(out + 8 + h->il * 16u, h->data, h->dl);
    return 8 + h->il * 16u + h->dl;
}

static void write_rpmdb(const char *rel, const uint8_t *blob, size_t len) {
    char p[256];
    put(rel, "");
    snprintf(p, sizeof(p), "%s/%s", g_root, rel);
    unlink(p);
    sqlite3 *db = NULL;
    sqlite3_stmt *st = NULL;
    sqlite3_open(p, &db);
    sqlite3_exec(db, "CREATE TABLE Packages (hnum INTEGER PRIMARY KEY AUTOINCREMENT, blob BLOB NOT NULL)", NULL, NULL,
                 NULL);
    sqlite3_prepare_v2(db, "INSERT INTO Packages (blob) VALUES (?)", -1, &st, NULL);
    sqlite3_bind_blob(st, 1, blob, (int)len, SQLITE_STATIC);
    sqlite3_step(st);
    sqlite3_finalize(st);
    sqlite3_close(db);
}

static size_t sudo_header(uint8_t *blob, const char *sudo_sha, const char *ls_sha, uint32_t algo_id) {
    hdr_t h = {0};
    hdr_add(&h, 1000, 6, 1, "sudo", 5);
    char digests[200];
    int n = snprintf(digests, sizeof(digests), "%s%c%s%c%c", sudo_sha, 0, ls_sha, 0, 0);
    hdr_add(&h, 1035, 8, 3, digests, (size_t)n);
    uint8_t idx[12];
    put32(idx, 0);
    put32(idx + 4, 0);
    put32(idx + 8, 1);
    hdr_add(&h, 1116, 4, 3, idx, sizeof(idx));
    hdr_add(&h, 1117, 8, 3, "sudo\0ls\0doc", 12);
    hdr_add(&h, 1118, 8, 2, "/usr/bin/\0/usr/share/\0", 22);
    uint8_t algo[4];
    put32(algo, algo_id);
    hdr_add(&h, 5011, 4, 1, algo, sizeof(algo));
    return hdr_blob(&h, blob);
}

static void test_rpm_sqlite(void) {
    TEST_START("test_rpm_sqlite");
    make_root();
    char good[65], orig[65], cmd[320];
    sha256_buffer_hex((const uint8_t *)"ls binary\n", 10, good);
    sha256_buffer_hex((const uint8_t *)"original sudo\n", 14, orig);
    put("usr/bin/ls", "ls binary\n");
    put("usr/bin/sudo", "trojaned sudo\n");
    uint8_t blob[2048];
    size_t len = sudo_header(blob, orig, good, 8);
    write_rpmdb("usr/lib/sysimage/rpm/rpmdb.sqlite", blob, len);

    pkg_scan_result_t *res = calloc(1, sizeof(*res));
    ASSERT_INT_EQ(pkg_integrity_scan_rootfs(g_root, res), BOOTLE_OK, "Scan succeeds");
    ASSERT_INT_EQ(res->packages_checked, 1, "One rpm package");
    ASSERT_INT_EQ(res->files_checked, 2, "sudo and ls hashed; digest-less doc skipped");
    ASSERT_INT_EQ(res->threats_detected, 1, "Trojaned sudo flagged");
    ASSERT_STR_EQ(res->findings[0].file_path, "/usr/bin/sudo", "Path from dirname + basename");
    ASSERT_STR_EQ(res->findings[0].package, "sudo", "Package from NAME tag");
    ASSERT_STR_EQ(res->findings[0].expected_hash, orig, "Expected SHA-256 recorded");
    ASSERT_INT_EQ(res->files_unreadable, 0, "SHA-256 package is fully verified");

    write_rpmdb("usr/lib/sysimage/rpm/rpmdb.sqlite", blob, sudo_header(blob, orig, good, 2));
    ASSERT_INT_EQ(pkg_integrity_scan_rootfs(g_root, res), BOOTLE_ERR_IO, "SHA-1 package: engine error, scan INCOMPLETE");
    ASSERT_INT_EQ(res->files_checked, 0, "SHA-1 digests are not compared");
    ASSERT_INT_EQ(res->files_unreadable, 1, "Unsupported digest counts unreadable");
    len = sudo_header(blob, orig, good, 8);

    /* Every truncation and single-byte corruption must be rejected or parsed in bounds (ASan job checks). */
    for (size_t cut = 0; cut < len; cut += 3) {
        write_rpmdb("usr/lib/sysimage/rpm/rpmdb.sqlite", blob, cut ? cut : 1);
        pkg_integrity_scan_rootfs(g_root, res);
    }
    for (size_t i = 0; i < len; i++) {
        uint8_t bad[2048];
        memcpy(bad, blob, len);
        bad[i] ^= 0xA5;
        write_rpmdb("usr/lib/sysimage/rpm/rpmdb.sqlite", bad, len);
        pkg_integrity_scan_rootfs(g_root, res);
    }

    snprintf(cmd, sizeof(cmd), "rm -rf '%s/usr/lib/sysimage' && ln -s /usr/lib/sysimage '%s/usr/lib/sysimage'", g_root,
             g_root);
    ASSERT_INT_EQ(system(cmd), 0, "plant escaping symlink");
    ASSERT_INT_EQ(pkg_integrity_scan_rootfs(g_root, res), BOOTLE_ERR_NOT_FOUND,
                  "Absolute symlink out of the root is not followed to the live rpmdb");
    free(res);
    snprintf(cmd, sizeof(cmd), "rm -rf '%s'", g_root);
    ASSERT_INT_EQ(system(cmd), 0, "cleanup");
    TEST_PASS("test_rpm_sqlite");
}

/* Files past 1 GiB are not hashed: a recorded size that differs is a finding, else the scan is incomplete. */
static void test_oversized_files_not_hashed(void) {
    TEST_START("test_oversized_files_not_hashed");
    const long long big = 20LL << 30;
    char orig[65], text[512], cmd[400], path[160];
    sha256_buffer_hex((const uint8_t *)"original sudo\n", 14, orig);
    for (int db = 0; db < 3; db++) {  // pacman, rpm, dpkg
        for (int same = 0; same < 2; same++) {
            make_root();
            put("usr/bin/sudo", "");
            snprintf(path, sizeof(path), "%s/usr/bin/sudo", g_root);
            ASSERT_INT_EQ(truncate(path, big), 0, "sparse 20 GiB file");
            if (db == 0) {
                snprintf(text, sizeof(text), "#mtree\n./usr/bin/sudo type=file size=%lld sha256digest=%s\n", same ? big : 14LL, orig);
                put("var/lib/pacman/local/sudo-1-1/mtree.txt", text);
                snprintf(cmd, sizeof(cmd), "cd '%s/var/lib/pacman/local/sudo-1-1' && gzip -nc mtree.txt > mtree", g_root);
                ASSERT_INT_EQ(system(cmd), 0, "gzip mtree");
            } else if (db == 1) {
                hdr_t h = {0};
                uint8_t blob[2048], v[4];
                hdr_add(&h, 1000, 6, 1, "sudo", 5);
                put32(v, 14);
                if (!same) hdr_add(&h, 1028, 4, 1, v, 4);  // same: no size recorded, as rpm does past 4 GiB
                hdr_add(&h, 1035, 8, 1, orig, 65);
                put32(v, 0);
                hdr_add(&h, 1116, 4, 1, v, 4);
                hdr_add(&h, 1117, 8, 1, "sudo", 5);
                hdr_add(&h, 1118, 8, 1, "/usr/bin/", 10);
                put32(v, 8);
                hdr_add(&h, 5011, 4, 1, v, 4);
                write_rpmdb("usr/lib/sysimage/rpm/rpmdb.sqlite", blob, hdr_blob(&h, blob));
            } else {
                put("var/lib/dpkg/info/sudo.md5sums", "00000000000000000000000000000000  usr/bin/sudo\n");
            }
            bool finding = db < 2 && !same;  // dpkg records no size
            pkg_scan_result_t res;
            ASSERT_INT_EQ(pkg_integrity_scan_rootfs(g_root, &res), finding ? BOOTLE_OK : BOOTLE_ERR_IO, "Scan result");
            ASSERT_INT_EQ(res.files_checked, 0, "Nothing hashed");
            ASSERT_INT_EQ(res.files_unreadable, finding ? 0 : 1, "Not hashed counts as unreadable");
            ASSERT_INT_EQ(res.threats_detected, finding ? 1 : 0, "Another size than recorded is a finding");
            if (finding) ASSERT_INT_EQ((int)res.findings[0].severity, SEVERITY_CRITICAL, "Changed program is CRITICAL");
            snprintf(cmd, sizeof(cmd), "rm -rf '%s'", g_root);
            ASSERT_INT_EQ(system(cmd), 0, "cleanup");
        }
    }
    TEST_PASS("test_oversized_files_not_hashed");
}

/* Stock Fedora: multilib WRONGCOLOR copies, %ghost, %config, %verify(not md5) caches and alternatives symlinks are
 * not tampering; a trojaned binary and an alternatives link into /tmp or a hidden path still are. */
static void test_rpm_file_flags(void) {
    TEST_START("test_rpm_file_flags");
    make_root();
    static const char *const names[] = {"sudo", "gdbus", "gconv-modules.cache", "macros", "ld", "cc1", "as", "grubenv"};
    static const char *const dirs_of[] = {"/usr/bin/", "/usr/bin/", "/usr/lib64/gconv/", "/usr/lib/rpm/redhat/",
                                          "/usr/bin/", "/usr/bin/", "/usr/bin/", "/boot/grub2/"};
    /* state, flags (CONFIG 0x1, GHOST 0x40), verify flags (FILEDIGEST 0x1) */
    static const uint8_t state[] = {0, 4, 0, 0, 0, 0, 0, 0};
    static const uint32_t fflag[] = {0, 0, 0x1, 0x1, 0, 0, 0, 0x41};
    static const uint32_t vflag[] = {~0u, ~0u, ~0x1u, ~0u, ~0x1u, ~0x1u, ~0x1u, ~0x1u};
    enum { N = 8 };
    char orig[65], cmd[512];
    sha256_buffer_hex((const uint8_t *)"original\n", 9, orig);
    put("usr/bin/sudo", "trojaned sudo\n");
    put("usr/bin/gdbus", "x86_64 build\n");
    put("usr/lib64/gconv/gconv-modules.cache", "regenerated cache\n");
    put("usr/lib/rpm/redhat/macros", "admin edit\n");
    put("boot/grub2/grubenv", "saved_entry=1\n");
    put("etc/alternatives/.keep", "");
    snprintf(cmd, sizeof(cmd),
             "cd '%s' && ln -s /etc/alternatives/ld usr/bin/ld && ln -s /usr/bin/ld.bfd etc/alternatives/ld && "
             "ln -s /etc/alternatives/cc1 usr/bin/cc1 && ln -s /tmp/.evil etc/alternatives/cc1 && "
             "ln -s /tmp/.evil usr/bin/as",
             g_root);
    ASSERT_INT_EQ(system(cmd), 0, "plant symlinks");

    hdr_t h = {0};
    hdr_add(&h, 1000, 6, 1, "pkgs", 5);
    char strs[1024];
    size_t o = 0;
    for (int i = 0; i < N; i++) o += (size_t)snprintf(strs + o, sizeof(strs) - o, "%s%c", orig, 0);
    hdr_add(&h, 1035, 8, N, strs, o);
    uint8_t idx[N * 4], ff[N * 4], vf[N * 4];
    o = 0;
    for (int i = 0; i < N; i++) {
        put32(idx + i * 4, (uint32_t)i);
        put32(ff + i * 4, fflag[i]);
        put32(vf + i * 4, vflag[i]);
        o += (size_t)snprintf(strs + o, sizeof(strs) - o, "%s%c", names[i], 0);
    }
    hdr_add(&h, 1116, 4, N, idx, sizeof(idx));
    hdr_add(&h, 1117, 8, N, strs, o);
    o = 0;
    for (int i = 0; i < N; i++) o += (size_t)snprintf(strs + o, sizeof(strs) - o, "%s%c", dirs_of[i], 0);
    hdr_add(&h, 1118, 8, N, strs, o);
    hdr_add(&h, 1029, 1, N, state, sizeof(state));
    hdr_add(&h, 1037, 4, N, ff, sizeof(ff));
    hdr_add(&h, 1045, 4, N, vf, sizeof(vf));
    uint8_t algo[4];
    put32(algo, 8);
    hdr_add(&h, 5011, 4, 1, algo, sizeof(algo));
    uint8_t blob[4096];
    size_t len = hdr_blob(&h, blob);
    write_rpmdb("usr/lib/sysimage/rpm/rpmdb.sqlite", blob, len);

    pkg_scan_result_t *res = calloc(1, sizeof(*res));
    ASSERT_INT_EQ(pkg_integrity_scan_rootfs(g_root, res), BOOTLE_OK, "Scan succeeds");
    ASSERT_INT_EQ(res->files_checked, 2, "sudo and the %config macros hashed; nothing else");
    ASSERT_INT_EQ(res->threats_detected, 4, "sudo, macros, cc1 and as flagged");
    const char *want[] = {"/usr/bin/sudo", "/usr/lib/rpm/redhat/macros", "/usr/bin/cc1", "/usr/bin/as"};
    const bootle_severity_t sev[] = {SEVERITY_CRITICAL, SEVERITY_MEDIUM, SEVERITY_CRITICAL, SEVERITY_CRITICAL};
    for (int i = 0; i < 4; i++) {
        ASSERT_STR_EQ(res->findings[i].file_path, want[i], "Finding in header order");
        ASSERT_INT_EQ(res->findings[i].severity, sev[i], "Trojan and temp-path symlinks CRITICAL, %config MEDIUM");
    }

    /* ASan job: every truncation and byte flip of the flagged header is rejected or parsed in bounds. */
    for (size_t cut = 1; cut < len; cut += 5) {
        write_rpmdb("usr/lib/sysimage/rpm/rpmdb.sqlite", blob, cut);
        pkg_integrity_scan_rootfs(g_root, res);
    }
    for (size_t i = 0; i < len; i++) {
        uint8_t bad[4096];
        memcpy(bad, blob, len);
        bad[i] ^= 0xA5;
        write_rpmdb("usr/lib/sysimage/rpm/rpmdb.sqlite", bad, len);
        pkg_integrity_scan_rootfs(g_root, res);
    }

    /* Without the flag tags every file is verified in full: an absent or malformed tag never hides a change. */
    h.il -= 4;
    hdr_add(&h, 5011, 4, 1, algo, sizeof(algo));
    write_rpmdb("usr/lib/sysimage/rpm/rpmdb.sqlite", blob, hdr_blob(&h, blob));
    ASSERT_INT_EQ(pkg_integrity_scan_rootfs(g_root, res), BOOTLE_OK, "Scan succeeds");
    ASSERT_INT_EQ(res->threats_detected, 8, "All eight files flagged");
    for (int i = 0; i < res->threats_detected && i < MAX_PKG_THREATS; i++)
        ASSERT_INT_EQ(res->findings[i].severity, SEVERITY_CRITICAL, "No flags: CRITICAL");

    free(res);
    snprintf(cmd, sizeof(cmd), "rm -rf '%s'", g_root);
    ASSERT_INT_EQ(system(cmd), 0, "cleanup");
    TEST_PASS("test_rpm_file_flags");
}

/* 40 edited pacman backup files (MEDIUM) before a trojaned binary must not crowd it out of the 32-row table. */
static void test_flood_keeps_critical(void) {
    TEST_START("test_flood_keeps_critical");
    for (int evil = 0; evil < 2; evil++) {
        make_root();
        char orig[65], name[64], cmd[400];
        char *mtree = calloc(1, 8192), *desc = calloc(1, 4096);
        ASSERT_TRUE(mtree && desc, "alloc");
        sha256_buffer_hex((const uint8_t *)"original\n", 9, orig);
        size_t m = (size_t)snprintf(mtree, 8192, "#mtree\n"), d = (size_t)snprintf(desc, 4096, "%%BACKUP%%\n");
        for (int i = 0; i < 40; i++) {
            snprintf(name, sizeof(name), "boot/c%d.cfg", i);
            put(name, "admin edit\n");
            m += (size_t)snprintf(mtree + m, 8192 - m, "./%s sha256digest=%s\n", name, orig);
            d += (size_t)snprintf(desc + d, 4096 - d, "%s\t0\n", name);
        }
        snprintf(mtree + m, 8192 - m, "./usr/bin/sshd sha256digest=%s\n", orig);
        put("usr/bin/sshd", evil ? "trojaned\n" : "original\n");
        put("var/lib/pacman/local/a-1-1/mtree.txt", mtree);
        put("var/lib/pacman/local/a-1-1/desc", desc);
        free(mtree);
        free(desc);
        snprintf(cmd, sizeof(cmd), "cd '%s/var/lib/pacman/local/a-1-1' && gzip -nc mtree.txt > mtree", g_root);
        ASSERT_INT_EQ(system(cmd), 0, "gzip mtree");
        pkg_scan_result_t res;
        ASSERT_INT_EQ(pkg_integrity_scan_rootfs(g_root, &res), BOOTLE_OK, "Scan succeeds");
        ASSERT_INT_EQ(res.threats_detected, 40 + evil, "Findings past the table are counted");
        int critical = 0;
        for (int i = 0; i < MAX_PKG_THREATS; i++) critical += res.findings[i].severity == SEVERITY_CRITICAL;
        ASSERT_INT_EQ(critical, evil, "Only the trojaned sshd is CRITICAL, and it is kept");
        snprintf(cmd, sizeof(cmd), "rm -rf '%s'", g_root);
        ASSERT_INT_EQ(system(cmd), 0, "cleanup");
    }
    TEST_PASS("test_flood_keeps_critical");
}

/* Planted FIFOs, an overlong md5sums line and an escaping intermediate symlink: no hang, no host DB, no silent pass. */
static void test_hostile_db_files(void) {
    TEST_START("test_hostile_db_files");
    make_root();
    char good[33], p[300], cmd[320];
    md5_hex("ls binary\n", good);
    put("usr/bin/ls", "ls binary\n");
    char *list = malloc(20000);
    ASSERT_TRUE(list != NULL, "alloc");
    memset(list, 'a', 10000);
    snprintf(list + 10000, 10000, "\n%s  usr/bin/ls\n", good);
    put("var/lib/dpkg/info/coreutils.md5sums", list);
    free(list);
    snprintf(p, sizeof(p), "%s/var/lib/dpkg/info/evil.md5sums", g_root);
    ASSERT_INT_EQ(mkfifo(p, 0600), 0, "mkfifo md5sums");
    put("usr/lib/sysimage/rpm/x", "");
    snprintf(p, sizeof(p), "%s/usr/lib/sysimage/rpm/rpmdb.sqlite", g_root);
    ASSERT_INT_EQ(mkfifo(p, 0600), 0, "mkfifo rpmdb");

    pkg_scan_result_t *res = calloc(1, sizeof(*res));
    ASSERT_INT_EQ(pkg_integrity_scan_rootfs(g_root, res), BOOTLE_ERR_IO, "FIFOs make the engine error, not hang");
    ASSERT_INT_EQ(res->files_checked, 1, "Line after a 10000-byte line still checked");
    ASSERT_INT_EQ(res->threats_detected, 0, "Clean ls passes");
    ASSERT_INT_EQ(res->files_unreadable, 2, "FIFO md5sums and FIFO rpmdb counted unreadable");

    snprintf(cmd, sizeof(cmd), "rm -rf '%s/var' '%s/usr' && ln -s /var '%s/var'", g_root, g_root, g_root);
    ASSERT_INT_EQ(system(cmd), 0, "plant /var -> /var");
    memset(res, 0, sizeof(*res));
    pkg_integrity_scan_rootfs(g_root, res);
    ASSERT_INT_EQ(res->packages_checked, 0, "Intermediate symlink never reaches the live dpkg/pacman database");
    free(res);
    snprintf(cmd, sizeof(cmd), "rm -rf '%s'", g_root);
    ASSERT_INT_EQ(system(cmd), 0, "cleanup");
    TEST_PASS("test_hostile_db_files");
}

int main(void) {
    printf("\n--- Running Package Integrity Tests ---\n");
    test_md5_vectors();
    test_detects_modified_files();
    test_dpkg_usrmerge_diversion();
    test_no_dpkg_database();
    test_empty_database_incomplete();
    test_pacman_mtree();
    test_pacman_backup();
    test_rpm_sqlite();
    test_oversized_files_not_hashed();
    test_rpm_file_flags();
    test_flood_keeps_critical();
    test_hostile_db_files();
    TEST_SUMMARY();
    return 0;
}
