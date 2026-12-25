/**
 * @file test_elf_analyzer.c
 * @brief Unit tests for SHA-256 crypto, ELF parser, and Kernel LKM Rootkit detection.
 */
#include "test_framework.h"
#include "crypto_utils.h"
#include "elf_analyzer.h"
#include "kernel_inspector.h"

#include <elf.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static void test_sha256_known_vector(void) {
    TEST_START("test_sha256_known_vector");
    const char *msg = "hello world";
    char hex[65];
    sha256_buffer_hex((const uint8_t *)msg, strlen(msg), hex);

    // NIST FIPS-180-4 standard test vector for "hello world"
    ASSERT_STR_EQ(hex, "b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9",
                  "SHA-256 of 'hello world' must match NIST standard vector");
    TEST_PASS("test_sha256_known_vector");
}

static void test_elf_parser_on_binary(void) {
    TEST_START("test_elf_parser_on_binary");
    elf_binary_info_t info;
    bootle_error_t err = elf_parse_file("/proc/self/exe", &info);
    ASSERT_INT_EQ(err, BOOTLE_OK, "Parsing valid ELF binary must succeed");
    ASSERT_TRUE(info.is_64bit, "Target ELF binary must be 64-bit");
    ASSERT_TRUE(info.is_little_endian, "Target ELF binary must be Little Endian");
    ASSERT_TRUE(info.section_count > 0, "ELF section count must be > 0");
    ASSERT_TRUE(strlen(info.sha256) == 64, "Binary SHA-256 must be 64 hex characters");

    // Test symbol lookup
    const elf_symbol_info_t *sym = elf_find_symbol(&info, "main");
    (void)sym;

    elf_free_info(&info);
    TEST_PASS("test_elf_parser_on_binary");
}

static void test_rootkit_lkm_detection(void) {
    TEST_START("test_rootkit_lkm_detection");

    // Create a mock directory with a mock .ko file
    ASSERT_TRUE(system("mkdir -p /tmp/mock_lkm_test") == 0, "mkdir failed");
    FILE *fp = fopen("/tmp/mock_lkm_test/fake_diamorphine.ko", "w");
    if (fp) {
        fprintf(fp, "fake payload");
        fclose(fp);
    }

    kernel_scan_result_t res;
    memset(&res, 0, sizeof(res));

    bootle_error_t err = kernel_inspect_lkm_file("/tmp/mock_lkm_test/fake_diamorphine.ko", &res);
    (void)err;

    kernel_inspect_directory(NULL, "/tmp/mock_lkm_test", &res);
    kernel_inspect_vmlinuz("/tmp/mock_lkm_test/vmlinuz", &res);

    const char *sev_str = bootle_severity_str(SEVERITY_CRITICAL);
    ASSERT_TRUE(sev_str != NULL, "Severity string must not be null");

    ASSERT_TRUE(system("rm -rf /tmp/mock_lkm_test") == 0, "cleanup failed");
    TEST_PASS("test_rootkit_lkm_detection");
}

static void test_elf_wrapping_shoff_rejected(void) {
    TEST_START("test_elf_wrapping_shoff_rejected");
    uint8_t buf[sizeof(Elf64_Ehdr) + 64];
    memset(buf, 0, sizeof(buf));
    Elf64_Ehdr *eh = (Elf64_Ehdr *)buf;
    memcpy(eh->e_ident, ELFMAG, SELFMAG);
    eh->e_ident[EI_CLASS] = ELFCLASS64;
    eh->e_shentsize = sizeof(Elf64_Shdr);
    eh->e_shnum = 4;
    eh->e_shoff = UINT64_MAX - 0xFF; // e_shoff + 4*64 wraps to a small value
    elf_binary_info_t info;
    ASSERT_INT_EQ(elf_parse_buffer(buf, sizeof(buf), &info), BOOTLE_ERR_CORRUPT_DATA, "Wrapping e_shoff must be rejected");
    elf_free_info(&info);
    TEST_PASS("test_elf_wrapping_shoff_rejected");
}

static void test_elf_unterminated_shstrtab(void) {
    TEST_START("test_elf_unterminated_shstrtab");
    // Ehdr | 2 section headers | 4-byte .shstrtab "AAAA" with no NUL, ending exactly at the buffer end.
    size_t len = sizeof(Elf64_Ehdr) + 2 * sizeof(Elf64_Shdr) + 4;
    uint8_t *buf = calloc(1, len);
    ASSERT_TRUE(buf != NULL, "alloc");
    Elf64_Ehdr *eh = (Elf64_Ehdr *)buf;
    memcpy(eh->e_ident, ELFMAG, SELFMAG);
    eh->e_ident[EI_CLASS] = ELFCLASS64;
    eh->e_shentsize = sizeof(Elf64_Shdr);
    eh->e_shnum = 2;
    eh->e_shoff = sizeof(Elf64_Ehdr);
    eh->e_shstrndx = 1;
    Elf64_Shdr *sh = (Elf64_Shdr *)(buf + eh->e_shoff);
    sh[1].sh_type = SHT_STRTAB;
    sh[1].sh_offset = len - 4;
    sh[1].sh_size = 4;
    memcpy(buf + len - 4, "AAAA", 4);

    elf_binary_info_t info;
    bootle_error_t err = elf_parse_buffer(buf, len, &info);
    free(buf);
    ASSERT_INT_EQ(err, BOOTLE_OK, "Unterminated string table must parse without over-read");
    ASSERT_STR_EQ(info.sections[0].name, "AAAA", "Name must be bounded by the table size");
    elf_free_info(&info);
    TEST_PASS("test_elf_unterminated_shstrtab");
}

/* Ehdr | 2 section headers | .shstrtab "\0<sec>\0": section 0 is named sec. */
static size_t build_one_section_elf(uint8_t *buf, size_t cap, uint16_t machine, const char *sec) {
    size_t nlen = strlen(sec) + 2, len = sizeof(Elf64_Ehdr) + 2 * sizeof(Elf64_Shdr) + nlen;
    if (len > cap) return 0;
    memset(buf, 0, len);
    Elf64_Ehdr *eh = (Elf64_Ehdr *)buf;
    memcpy(eh->e_ident, ELFMAG, SELFMAG);
    eh->e_ident[EI_CLASS] = ELFCLASS64;
    eh->e_ident[EI_DATA] = ELFDATA2LSB;
    eh->e_type = ET_REL;
    eh->e_machine = machine;
    eh->e_shentsize = sizeof(Elf64_Shdr);
    eh->e_shnum = 2;
    eh->e_shoff = sizeof(Elf64_Ehdr);
    eh->e_shstrndx = 1;
    Elf64_Shdr *sh = (Elf64_Shdr *)(buf + eh->e_shoff);
    sh[0].sh_type = SHT_PROGBITS;
    sh[0].sh_name = 1;
    sh[1].sh_type = SHT_STRTAB;
    sh[1].sh_offset = len - nlen;
    sh[1].sh_size = nlen;
    memcpy(buf + len - nlen + 1, sec, nlen - 1);
    return len;
}

static void test_ebpf_hook_sections(void) {
    TEST_START("test_ebpf_hook_sections");
    static const struct { uint16_t machine; const char *sec; bool ebpf, hook; } cases[] = {
        { 247, "kprobe/__x64_sys_getdents64", true, true },  // TripleCross-style file hiding
        { 247, "fentry/tcp_v4_rcv", true, true },
        { 247, "lsm/bpf", true, true },
        { 247, "tracepoint/syscalls/sys_enter_read", true, true },
        { 247, "xdp", true, false },                          // packet filter: no kernel-function hook
        { 247, "socket", true, false },
        { 247, "kprobe", true, false },                       // no '/': not a libbpf hook section
        { 62, "kprobe/x", false, false },                     // x86-64 module: name alone is not BPF
    };
    uint8_t buf[512];
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        size_t len = build_one_section_elf(buf, sizeof(buf), cases[i].machine, cases[i].sec);
        elf_binary_info_t info;
        ASSERT_INT_EQ(elf_parse_buffer(buf, len, &info), BOOTLE_OK, cases[i].sec);
        ASSERT_TRUE(info.is_ebpf == cases[i].ebpf, cases[i].sec);
        ASSERT_TRUE(info.has_bpf_hook_sec == cases[i].hook, cases[i].sec);
        elf_free_info(&info);
    }
    TEST_PASS("test_ebpf_hook_sections");
}

/* A compressed module is read by Bootle and piped to the sandboxed decompressor, so a 0600 file still scans. */
static void test_compressed_lkm_piped(void) {
    TEST_START("test_compressed_lkm_piped");
    char dir[] = "/tmp/bootle_lkm_gz_XXXXXX";
    ASSERT_TRUE(mkdtemp(dir) != NULL, "mkdtemp");
    char cmd[256];
    /* /bin/true plus a .modinfo without license= : parsing it yields LKM_MISSING_LICENSE. */
    snprintf(cmd, sizeof(cmd),
             "cd %s && printf 'author=x\\0' > mi && objcopy --add-section .modinfo=mi /bin/true m.ko && "
             "gzip m.ko && chmod 600 m.ko.gz && rm mi", dir);
    if (system(cmd) != 0) {
        printf("    [SKIP] objcopy, gzip or /bin/true unavailable\n");
        return;
    }

    kernel_scan_result_t res;
    memset(&res, 0, sizeof(res));
    kernel_inspect_directory(NULL, dir, &res);
    ASSERT_INT_EQ(res.modules_scanned, 1, "Compressed module scanned");
    ASSERT_TRUE(res.threats_detected >= 1, "Decompressed ELF parsed: missing license flagged");

    snprintf(cmd, sizeof(cmd), "rm -rf %s", dir);
    ASSERT_TRUE(system(cmd) == 0, "cleanup");
    TEST_PASS("test_compressed_lkm_piped");
}

static int count_rule(const kernel_scan_result_t *r, const char *rule) {
    int n = 0;
    for (int i = 0; i < r->threats_detected; i++) n += strcmp(r->findings[i].detection_rule, rule) == 0;
    return n;
}

/* Append a 300-byte DER blob, module_signature (id_type 2, sig_len 300) and marker, as scripts/sign-file does. */
static bool append_sig(const char *dir, const char *rel) {
    char cmd[512];
    snprintf(cmd, sizeof(cmd), "{ printf '\\060\\202\\001\\050'; head -c 296 /dev/zero; "
             "printf '\\000\\000\\002\\000\\000\\000\\000\\000\\000\\000\\001\\054"
             "~Module signature appended~\\n'; } >> %s/%s", dir, rel);
    return system(cmd) == 0;
}

/* Severity of the LKM_UNSIGNED finding whose path contains @p frag, or -1 if none. */
static int unsigned_severity(const kernel_scan_result_t *r, const char *frag) {
    for (int i = 0; i < r->threats_detected; i++)
        if (strcmp(r->findings[i].detection_rule, "LKM_UNSIGNED") == 0 && strstr(r->findings[i].file_path, frag))
            return (int)r->findings[i].severity;
    return -1;
}

/* Unsigned modules count only when the kernel signs its modules: a self-built kernel signs none. */
static void test_unsigned_lkm_flagged(void) {
    TEST_START("test_unsigned_lkm_flagged");
    char dir[] = "/tmp/bootle_lkm_sig_XXXXXX";
    ASSERT_TRUE(mkdtemp(dir) != NULL, "mkdtemp");
    char cmd[512];
    snprintf(cmd, sizeof(cmd),
             "cd %s && mkdir 6.1 && printf 'license=GPL\\0' > mi && objcopy --add-section .modinfo=mi /bin/true 6.1/a.ko && "
             "cp 6.1/a.ko 6.1/b.ko && rm mi", dir);
    if (system(cmd) != 0) {
        printf("    [SKIP] objcopy or /bin/true unavailable\n");
        return;
    }

    kernel_scan_result_t res;
    memset(&res, 0, sizeof(res));
    kernel_inspect_directory(NULL, dir, &res);
    ASSERT_INT_EQ(res.modules_scanned, 2, "Both modules scanned");
    ASSERT_INT_EQ(count_rule(&res, "LKM_UNSIGNED"), 0, "No module signed: kernel does not sign, nothing flagged");

    // Marker alone, as a rootkit would fake it: still unsigned, so the kernel still looks like it signs nothing.
    snprintf(cmd, sizeof(cmd), "printf 'SIG~Module signature appended~\\n' >> %s/6.1/b.ko", dir);
    ASSERT_TRUE(system(cmd) == 0, "append bare marker");
    memset(&res, 0, sizeof(res));
    kernel_inspect_directory(NULL, dir, &res);
    ASSERT_INT_EQ(count_rule(&res, "LKM_UNSIGNED"), 0, "A bare marker does not count as a signature");

    ASSERT_TRUE(append_sig(dir, "6.1/a.ko"), "append signature");
    memset(&res, 0, sizeof(res));
    kernel_inspect_directory(NULL, dir, &res);
    ASSERT_INT_EQ(count_rule(&res, "LKM_UNSIGNED"), 1, "Kernel signs modules: the unsigned one is flagged");
    ASSERT_INT_EQ(unsigned_severity(&res, "/6.1/b.ko"), SEVERITY_HIGH, "Unsigned module outside DKMS is HIGH");

    // DKMS builds land in updates/dkms/ unsigned unless MOK-signed: still flagged, but MEDIUM.
    snprintf(cmd, sizeof(cmd), "mkdir -p %s/6.1/updates/dkms && mv %s/6.1/b.ko %s/6.1/updates/dkms/", dir, dir, dir);
    ASSERT_TRUE(system(cmd) == 0, "move to dkms");
    memset(&res, 0, sizeof(res));
    kernel_inspect_directory(NULL, dir, &res);
    ASSERT_INT_EQ(count_rule(&res, "LKM_UNSIGNED"), 1, "DKMS module still flagged");
    ASSERT_INT_EQ(unsigned_severity(&res, "/updates/dkms/b.ko"), SEVERITY_MEDIUM, "Unsigned DKMS module is MEDIUM");

    snprintf(cmd, sizeof(cmd), "rm -rf %s", dir);
    ASSERT_TRUE(system(cmd) == 0, "cleanup");
    TEST_PASS("test_unsigned_lkm_flagged");
}

/* Each /lib/modules/<kver>/ is judged alone; out-of-tree dirs right under <kver>/ are MEDIUM, in-tree stays HIGH. */
static void test_unsigned_lkm_per_kver(void) {
    TEST_START("test_unsigned_lkm_per_kver");
    char dir[] = "/tmp/bootle_lkm_kver_XXXXXX";
    ASSERT_TRUE(mkdtemp(dir) != NULL, "mkdtemp");
    char cmd[1024];
    // 6.1-distro: signed in-tree module plus unsigned ones; 6.9-custom: a self-built kernel, nothing signed.
    snprintf(cmd, sizeof(cmd),
             "cd %s && printf 'license=GPL\\0' > mi && objcopy --add-section .modinfo=mi /bin/true m.ko && rm mi && "
             "d=6.1-distro && mkdir -p $d/kernel/fs $d/kernel/drivers/misc $d/extra/vbox $d/extramodules $d/weak-updates/zfs "
             "$d/misc $d/updates/dkms 6.9-custom/kernel/fs && "
             "for p in kernel/fs/ok kernel/drivers/misc/rk extra/vbox/vboxdrv extramodules/nv weak-updates/zfs/zfs misc/vmmon "
             "updates/dkms/wl; do cp m.ko $d/$p.ko; done && cp m.ko 6.9-custom/kernel/fs/a.ko && "
             "cp m.ko 6.9-custom/kernel/fs/b.ko && rm m.ko", dir);
    if (system(cmd) != 0) {
        printf("    [SKIP] objcopy or /bin/true unavailable\n");
        return;
    }
    ASSERT_TRUE(append_sig(dir, "6.1-distro/kernel/fs/ok.ko"), "sign distro module");

    kernel_scan_result_t res;
    memset(&res, 0, sizeof(res));
    kernel_inspect_directory(NULL, dir, &res);
    ASSERT_INT_EQ(res.modules_scanned, 9, "All modules scanned");
    ASSERT_INT_EQ(count_rule(&res, "LKM_UNSIGNED"), 6, "Only the signed kernel's unsigned modules are flagged");
    ASSERT_INT_EQ(unsigned_severity(&res, "/6.9-custom/"), -1, "Unsigned custom kernel beside a signed one: not flagged");
    ASSERT_INT_EQ(unsigned_severity(&res, "/kernel/drivers/misc/rk.ko"), SEVERITY_HIGH, "In-tree kernel/drivers/misc stays HIGH");
    const char *oot[] = { "/extra/vbox/vboxdrv.ko", "/extramodules/nv.ko", "/weak-updates/zfs/zfs.ko", "/misc/vmmon.ko",
                          "/updates/dkms/wl.ko" };
    for (size_t i = 0; i < sizeof(oot) / sizeof(oot[0]); i++)
        ASSERT_INT_EQ(unsigned_severity(&res, oot[i]), SEVERITY_MEDIUM, "Out-of-tree unsigned module is MEDIUM");

    // Malicious: once the custom kernel signs a module, its unsigned in-tree one is HIGH.
    ASSERT_TRUE(append_sig(dir, "6.9-custom/kernel/fs/a.ko"), "sign custom module");
    memset(&res, 0, sizeof(res));
    kernel_inspect_directory(NULL, dir, &res);
    ASSERT_INT_EQ(unsigned_severity(&res, "/6.9-custom/kernel/fs/b.ko"), SEVERITY_HIGH, "Unsigned in-tree on a signed kernel is HIGH");

    snprintf(cmd, sizeof(cmd), "rm -rf %s", dir);
    ASSERT_TRUE(system(cmd) == 0, "cleanup");
    TEST_PASS("test_unsigned_lkm_per_kver");
}

/* Real modules sit 7-9 levels under /lib/modules/<kver>/ (brcmfmac/wcc); a rootkit planted there is still read. */
static void test_deep_lkm_scanned(void) {
    TEST_START("test_deep_lkm_scanned");
    char dir[] = "/tmp/bootle_lkm_deep_XXXXXX";
    ASSERT_TRUE(mkdtemp(dir) != NULL, "mkdtemp");
    char cmd[512];
    snprintf(cmd, sizeof(cmd),
             "cd %s && mkdir -p a/b/c/d/e/f/g/h && printf 'author=x\\0' > mi && "
             "objcopy --add-section .modinfo=mi /bin/true a/b/c/d/e/f/g/h/rk.ko && rm mi && "
             "printf 'license=GPL\\0' > mi && objcopy --add-section .modinfo=mi /bin/true a/b/ok.ko && rm mi", dir);
    if (system(cmd) != 0) {
        printf("    [SKIP] objcopy or /bin/true unavailable\n");
        return;
    }
    kernel_scan_result_t res;
    memset(&res, 0, sizeof(res));
    kernel_inspect_directory(NULL, dir, &res);
    ASSERT_INT_EQ(res.modules_scanned, 2, "Shallow and depth-8 modules both scanned");
    ASSERT_INT_EQ(count_rule(&res, "LKM_MISSING_LICENSE"), 1, "Only the deep module lacks a license");
    snprintf(cmd, sizeof(cmd), "rm -rf %s", dir);
    ASSERT_TRUE(system(cmd) == 0, "cleanup");
    TEST_PASS("test_deep_lkm_scanned");
}

/* An absolute module symlink resolves inside the target, as its own kernel would, not on the live system. */
static void test_lkm_symlink_in_root(void) {
    TEST_START("test_lkm_symlink_in_root");
    char dir[] = "/tmp/bootle_lkm_link_XXXXXX";
    ASSERT_TRUE(mkdtemp(dir) != NULL, "mkdtemp");
    char cmd[512], mods[96];
    snprintf(cmd, sizeof(cmd),
             "cd %s && mkdir -p lib/modules/6.1 var/tmp/.x && printf 'author=x\\0' > mi && "
             "objcopy --add-section .modinfo=mi /bin/true var/tmp/.x/rk.ko && rm mi && "
             "ln -s /var/tmp/.x/rk.ko lib/modules/6.1/rk.ko && ln -s /nowhere.ko lib/modules/6.1/gone.ko", dir);
    if (system(cmd) != 0) {
        printf("    [SKIP] objcopy or /bin/true unavailable\n");
        return;
    }
    snprintf(mods, sizeof(mods), "%s/lib/modules", dir);

    kernel_scan_result_t res;
    memset(&res, 0, sizeof(res));
    kernel_inspect_directory(dir, mods, &res);
    ASSERT_INT_EQ(res.modules_scanned, 1, "Linked module inside the target scanned; dangling link skipped");
    ASSERT_TRUE(res.threats_detected >= 1 && strstr(res.findings[0].file_path, "/var/tmp/.x/rk.ko") != NULL,
                "Finding names the real file inside the target");

    memset(&res, 0, sizeof(res));
    kernel_inspect_directory(mods, mods, &res);
    ASSERT_INT_EQ(res.modules_scanned, 0, "Link target outside the given root is not read from the live system");

    snprintf(cmd, sizeof(cmd), "rm -rf %s", dir);
    ASSERT_TRUE(system(cmd) == 0, "cleanup");
    TEST_PASS("test_lkm_symlink_in_root");
}

/* Whatever the walk cannot inspect fails the engine and keeps the findings; stock layouts stay OK. A symlinked kver
 * or module subdirectory is walked inside the target. */
static void test_lkm_walk_gaps(void) {
    TEST_START("test_lkm_walk_gaps");
    char dir[] = "/tmp/bootle_lkm_gap_XXXXXX";
    ASSERT_TRUE(mkdtemp(dir) != NULL, "mkdtemp");
    char cmd[1024], mods[96];
    snprintf(cmd, sizeof(cmd),
             "cd %s && mkdir -p m/6.1/kernel m/6.2 opt/6.3 && printf 'license=GPL\\0' > mi && "
             "objcopy --add-section .modinfo=mi /bin/true m/6.1/kernel/ok.ko && printf 'author=x\\0' > mi && "
             "objcopy --add-section .modinfo=mi /bin/true opt/6.3/rk.ko && gzip -k m/6.1/kernel/ok.ko && "
             "ln -s /usr/src/linux m/6.1/build && ln -s build m/6.1/source && ln -s ../6.1/kernel m/6.2/kernel", dir);
    if (system(cmd) != 0) {
        printf("    [SKIP] objcopy, gzip or /bin/true unavailable\n");
        return;
    }
    snprintf(mods, sizeof(mods), "%s/m", dir);
    static const struct { const char *cmd; int modules, unreadable, unlicensed; } cases[] = {
        {"true", 2, 0, 0},                                                     // dangling build and source: stock
        {"ln -s /opt/6.3 m/6.3", 3, 0, 1},                                     // symlinked kver
        {"rm m/6.3; ln -s /opt/6.3 m/6.1/extra", 3, 0, 1},                     // symlinked dir inside a kver
        {"ln -s /opt m/6.1/all && ln -s /opt opt/loop", 4, 0, 2},              // a link cycle ends
        {"rm opt/loop m/6.1/all m/6.1/extra; ln -s /gone m/6.4", 2, 1, 0},     // dangling kver
        {"rm m/6.4; ln -s /gone.ko m/6.1/gone.ko", 2, 1, 0},                   // dangling module
        {"rm m/6.1/gone.ko; ln -s /gone m/build", 2, 1, 0},                    // build is only special inside a kver
        {"rm m/build; head -c 900 m/6.1/kernel/ok.ko.gz > m/6.1/cut.ko.gz", 3, 1, 0},
        {"rm m/6.1/cut.ko.gz; cp opt/6.3/rk.ko m/6.1/; truncate -s 101M m/6.1/big.ko", 4, 1, 1},
        {"rm m/6.1/big.ko; mkdir -p m/6.1/$(printf '%017d' 0 | sed 's,0,d/,g')", 3, 1, 1},
        {"rm -r m/6.1/d; cd m/6.1; for i in 1 2 3; do n=$(printf '%0200d' $i); mkdir $n; cd $n; done", 3, 1, 1},
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        snprintf(cmd, sizeof(cmd), "cd %s && { %s; }", dir, cases[i].cmd);
        ASSERT_TRUE(system(cmd) == 0, cases[i].cmd);
        kernel_scan_result_t res;
        memset(&res, 0, sizeof(res));
        ASSERT_INT_EQ(kernel_inspect_directory(dir, mods, &res), cases[i].unreadable ? BOOTLE_ERR_IO : BOOTLE_OK, cases[i].cmd);
        ASSERT_INT_EQ(res.modules_scanned, cases[i].modules, cases[i].cmd);
        ASSERT_INT_EQ(res.files_unreadable, cases[i].unreadable, cases[i].cmd);
        ASSERT_INT_EQ(count_rule(&res, "LKM_MISSING_LICENSE"), cases[i].unlicensed, cases[i].cmd);
    }
    kernel_scan_result_t res;
    memset(&res, 0, sizeof(res));
    ASSERT_INT_EQ(kernel_inspect_directory(dir, "", &res), BOOTLE_OK, "a target without /lib/modules is not a gap");

    snprintf(cmd, sizeof(cmd), "rm -rf %s", dir);
    ASSERT_TRUE(system(cmd) == 0, "cleanup");
    TEST_PASS("test_lkm_walk_gaps");
}

/* 70 unsigned DKMS modules (MEDIUM) must not crowd an unsigned in-tree module (HIGH) out of the result table. */
static void test_unsigned_flood_keeps_high(void) {
    TEST_START("test_unsigned_flood_keeps_high");
    char dir[] = "/tmp/bootle_lkm_flood_XXXXXX";
    ASSERT_TRUE(mkdtemp(dir) != NULL, "mkdtemp");
    char cmd[512];
    snprintf(cmd, sizeof(cmd),
             "cd %s && mkdir -p 6.1/kernel 6.1/extra && printf 'license=GPL\\0' > mi && "
             "objcopy --add-section .modinfo=mi /bin/true b.ko && cp b.ko 6.1/kernel/s.ko && "
             "for i in $(seq 70); do cp b.ko 6.1/extra/d$i.ko; done", dir);
    if (system(cmd) != 0 || !append_sig(dir, "6.1/kernel/s.ko")) {
        printf("    [SKIP] objcopy or /bin/true unavailable\n");
        return;
    }
    static kernel_scan_result_t res, again;
    snprintf(cmd, sizeof(cmd), "cd %s && mv b.ko 6.1/kernel/evil.ko", dir);
    for (int evil = 0; evil < 2; evil++) {
        memset(&res, 0, sizeof(res));
        ASSERT_INT_EQ(kernel_inspect_directory(dir, dir, &res), BOOTLE_OK, "Walk ok");
        ASSERT_INT_EQ(res.threats_detected, 70 + evil, "Findings past the table are counted");
        ASSERT_INT_EQ(res.modules_scanned, 72, "Every queued module is inspected");
        memset(&again, 0, sizeof(again));
        kernel_inspect_directory(dir, dir, &again);
        ASSERT_TRUE(memcmp(&res, &again, sizeof(res)) == 0, "Threads do not change the findings or their order");
        int high = 0;
        for (int i = 0; i < MAX_KERNEL_THREATS; i++) high += res.findings[i].severity >= SEVERITY_HIGH;
        ASSERT_INT_EQ(high, evil, "Only the in-tree module is HIGH, and it is kept");
        if (!evil) ASSERT_TRUE(system(cmd) == 0, "plant evil.ko");
    }
    snprintf(cmd, sizeof(cmd), "rm -rf %s", dir);
    ASSERT_TRUE(system(cmd) == 0, "cleanup");
    TEST_PASS("test_unsigned_flood_keeps_high");
}

/* A target symlink to /dev/zero or a FIFO must be refused, not read forever. */
static void test_fopen_regular_refuses_special(void) {
    TEST_START("test_fopen_regular_refuses_special");
    char dir[] = "/tmp/bootle_fopenreg_XXXXXX";
    ASSERT_TRUE(mkdtemp(dir) != NULL, "temp dir");
    char lnk[64], fifo[64], reg[64];
    snprintf(lnk, sizeof(lnk), "%s/zero", dir);
    snprintf(fifo, sizeof(fifo), "%s/fifo", dir);
    snprintf(reg, sizeof(reg), "%s/reg", dir);
    ASSERT_TRUE(symlink("/dev/zero", lnk) == 0, "symlink");
    ASSERT_TRUE(mkfifo(fifo, 0600) == 0, "fifo");
    FILE *f = fopen(reg, "wb");
    ASSERT_TRUE(f != NULL, "regular file");
    if (f) { fputs("x", f); fclose(f); }
    char hex[65];
    ASSERT_TRUE(fopen_regular(lnk) == NULL && !sha256_file_hex(lnk, hex), "symlink to a device refused");
    ASSERT_TRUE(fopen_regular(fifo) == NULL, "FIFO refused without blocking");
    ASSERT_TRUE(sha256_file_hex(reg, hex), "regular file still hashes");
    ASSERT_TRUE(!sha256_head_hex("/tmp", 512, hex), "read error (a directory) is no hash");
    unlink(lnk); unlink(fifo); unlink(reg); rmdir(dir);
    TEST_PASS("test_fopen_regular_refuses_special");
}


/* Ehdr | nsec section headers | .shstrtab | .modinfo | symbol names | nsym symbols. Symbol i is "s<i>". */
static uint8_t *build_big_ko(int nsec, int nsym, const char *strtab_name, size_t *out_len) {
    static const char modinfo[] = "author=x\0\0\0\0license=GPL\0";
    char shstr[64];
    int sn = snprintf(shstr, sizeof(shstr), "%c.shstrtab%c.symtab%c.modinfo%c%s", 0, 0, 0, 0, strtab_name) + 1;
    size_t names_sz = 1 + (size_t)nsym * 8;
    size_t off_sh = sizeof(Elf64_Ehdr), off_shstr = off_sh + (size_t)nsec * sizeof(Elf64_Shdr);
    size_t off_mi = off_shstr + (size_t)sn, off_names = off_mi + sizeof(modinfo);
    size_t off_syms = (off_names + names_sz + 7) & ~(size_t)7, len = off_syms + (size_t)nsym * sizeof(Elf64_Sym);
    uint8_t *b = calloc(1, len);
    if (!b) return NULL;
    Elf64_Ehdr *eh = (Elf64_Ehdr *)b;
    memcpy(eh->e_ident, ELFMAG, SELFMAG);
    eh->e_ident[EI_CLASS] = ELFCLASS64;
    eh->e_ident[EI_DATA] = ELFDATA2LSB;
    eh->e_type = ET_REL;
    eh->e_shentsize = sizeof(Elf64_Shdr);
    eh->e_shnum = (uint16_t)nsec;
    eh->e_shoff = off_sh;
    eh->e_shstrndx = 1;
    Elf64_Shdr *sh = (Elf64_Shdr *)(b + off_sh);
    int s_sym = nsec - 3, s_mi = nsec - 2, s_str = nsec - 1;  // the tables sit last, past MAX_ELF_SECTIONS when nsec is big
    sh[1] = (Elf64_Shdr){.sh_name = 1, .sh_type = SHT_STRTAB, .sh_offset = off_shstr, .sh_size = (uint64_t)sn};
    sh[s_sym] = (Elf64_Shdr){.sh_name = 11, .sh_type = SHT_SYMTAB, .sh_offset = off_syms,
                             .sh_size = (uint64_t)nsym * sizeof(Elf64_Sym), .sh_link = (uint32_t)s_str,
                             .sh_entsize = sizeof(Elf64_Sym)};
    sh[s_mi] = (Elf64_Shdr){.sh_name = 19, .sh_type = SHT_PROGBITS, .sh_offset = off_mi, .sh_size = sizeof(modinfo)};
    sh[s_str] = (Elf64_Shdr){.sh_name = 28, .sh_type = SHT_STRTAB, .sh_offset = off_names, .sh_size = names_sz};
    memcpy(b + off_shstr, shstr, (size_t)sn);
    memcpy(b + off_mi, modinfo, sizeof(modinfo));
    for (int i = 0; i < nsym; i++) {
        snprintf((char *)b + off_names + 1 + (size_t)i * 8, 8, "s%d", i % 1000000);  // bound for -Wformat-truncation
        Elf64_Sym *sym = (Elf64_Sym *)(b + off_syms + (size_t)i * sizeof(Elf64_Sym));
        sym->st_name = (uint32_t)(1 + (size_t)i * 8);
        sym->st_info = ELF64_ST_INFO(STB_GLOBAL, STT_FUNC);
    }
    *out_len = len;
    return b;
}

/* Tables past section 128, a renamed string table, symbols past 2048 and padded .modinfo are all still read. */
static void test_elf_tables_not_hidden(void) {
    TEST_START("test_elf_tables_not_hidden");
    struct { int nsec, nsym; const char *strtab; } cases[] = {
        {8, 16, ".strtab"},       // benign: a small, ordinary module
        {200, 16, ".strtab"},     // tables past MAX_ELF_SECTIONS
        {8, 16, ".rodata.x"},     // .strtab renamed: found through symtab.sh_link
        {200, 3000, ".zz"},       // all three, and more symbols than the old 2048 cap
        {8, 70000, ".strtab"},    // past the old 65536 cap
    };
    for (size_t c = 0; c < sizeof(cases) / sizeof(cases[0]); c++) {
        size_t len = 0;
        uint8_t *b = build_big_ko(cases[c].nsec, cases[c].nsym, cases[c].strtab, &len);
        ASSERT_TRUE(b != NULL, "alloc");
        elf_binary_info_t info;
        ASSERT_INT_EQ(elf_parse_buffer(b, len, &info), BOOTLE_OK, "module parses");
        free(b);
        char last[16];
        snprintf(last, sizeof(last), "s%d", cases[c].nsym - 1);
        ASSERT_INT_EQ(info.section_count, cases[c].nsec > MAX_ELF_SECTIONS ? MAX_ELF_SECTIONS : cases[c].nsec,
                      "stored sections stay capped");
        ASSERT_INT_EQ(info.symbol_count, cases[c].nsym, "every symbol read");
        ASSERT_TRUE(elf_find_symbol(&info, last) != NULL, "last symbol named from the linked string table");
        ASSERT_TRUE(info.modinfo.has_modinfo, ".modinfo found");
        ASSERT_STR_EQ(info.modinfo.license, "GPL", "license= after NUL padding is read");
        elf_free_info(&info);
    }
    TEST_PASS("test_elf_tables_not_hidden");
}

/* An ELF32 module gets the same symbol and modinfo rules as an ELF64 one; a cut or oversized table is an error. */
static void test_elf32_and_truncated_symbols(void) {
    TEST_START("test_elf32_and_truncated_symbols");
    const char *const names[] = {"ext4_fill_super", "sys_call_table"};  // benign, malicious
    char path[] = "/tmp/bootle_ko32_XXXXXX";
    int fd = mkstemp(path);
    ASSERT_TRUE(fd >= 0, "temp file");
    close(fd);
    struct { Elf32_Ehdr eh; Elf32_Shdr sh[4]; Elf32_Sym sym[2]; char shstr[24], str[24], mi[12]; } m;
    for (int c = 0; c < 2; c++) {
        memset(&m, 0, sizeof(m));
        memcpy(m.eh.e_ident, ELFMAG, SELFMAG);
        m.eh.e_ident[EI_CLASS] = ELFCLASS32;
        m.eh.e_ident[EI_DATA] = ELFDATA2LSB;
        m.eh.e_type = ET_REL;
        m.eh.e_machine = EM_386;
        m.eh.e_shoff = offsetof(__typeof__(m), sh);
        m.eh.e_shentsize = sizeof(Elf32_Shdr);
        m.eh.e_shnum = 4;
        m.eh.e_shstrndx = 1;
        memcpy(m.shstr, "\0.modinfo", 10);
        memcpy(m.mi, "license=GPL", 12);
        snprintf(m.str + 1, sizeof(m.str) - 1, "%s", names[c]);
        m.sym[1].st_name = 1;
        m.sh[1] = (Elf32_Shdr){.sh_type = SHT_STRTAB, .sh_offset = offsetof(__typeof__(m), shstr), .sh_size = sizeof(m.shstr)};
        m.sh[2] = (Elf32_Shdr){.sh_type = SHT_SYMTAB, .sh_offset = offsetof(__typeof__(m), sym), .sh_size = sizeof(m.sym), .sh_link = 3};
        m.sh[3] = (Elf32_Shdr){.sh_type = SHT_STRTAB, .sh_offset = offsetof(__typeof__(m), str), .sh_size = sizeof(m.str)};
        m.sh[0] = (Elf32_Shdr){.sh_name = 1, .sh_type = SHT_PROGBITS, .sh_offset = offsetof(__typeof__(m), mi), .sh_size = sizeof(m.mi)};
        elf_binary_info_t info;
        ASSERT_INT_EQ(elf_parse_buffer((const uint8_t *)&m, sizeof(m), &info), BOOTLE_OK, "ELF32 module parses");
        ASSERT_TRUE(!info.is_64bit && info.symbol_count == 2, "both ELF32 symbols read");
        ASSERT_STR_EQ(info.modinfo.license, "GPL", "ELF32 .modinfo read");
        elf_free_info(&info);

        FILE *f = fopen(path, "wb");
        ASSERT_TRUE(f != NULL && fwrite(&m, sizeof(m), 1, f) == 1, "write module");
        fclose(f);
        static kernel_scan_result_t res;
        memset(&res, 0, sizeof(res));
        ASSERT_INT_EQ(kernel_inspect_lkm_file(path, &res), BOOTLE_OK, "ELF32 module inspected");
        ASSERT_INT_EQ(res.threats_detected, c, "only the sys_call_table hook is flagged");
    }
    unlink(path);
    elf_binary_info_t info;
    m.sh[2].sh_size = sizeof(m);
    ASSERT_INT_EQ(elf_parse_buffer((const uint8_t *)&m, sizeof(m), &info), BOOTLE_ERR_CORRUPT_DATA, "cut symbol table is an error");

    size_t len = 0;
    uint8_t *b = build_big_ko(8, MAX_ELF_SYMBOLS + 1, ".strtab", &len);
    ASSERT_TRUE(b != NULL, "alloc");
    ASSERT_INT_EQ(elf_parse_buffer(b, len, &info), BOOTLE_ERR_CORRUPT_DATA, "symbols past the cap are an error, not dropped");
    free(b);
    TEST_PASS("test_elf32_and_truncated_symbols");
}

int main(void) {
    printf("\n--- Running ELF Parser & Kernel Rootkit Scanner Tests ---\n");
    test_sha256_known_vector();
    test_elf_parser_on_binary();
    test_rootkit_lkm_detection();
    test_compressed_lkm_piped();
    test_unsigned_lkm_flagged();
    test_unsigned_lkm_per_kver();
    test_lkm_symlink_in_root();
    test_lkm_walk_gaps();
    test_unsigned_flood_keeps_high();
    test_deep_lkm_scanned();
    test_elf_wrapping_shoff_rejected();
    test_elf_unterminated_shstrtab();
    test_ebpf_hook_sections();
    test_elf_tables_not_hidden();
    test_elf32_and_truncated_symbols();
    test_fopen_regular_refuses_special();
    TEST_SUMMARY();
    return 0;
}
