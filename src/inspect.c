/**
 * @file inspect.c
 * @brief Captures one flagged file's bytes, hashes and section map while the target is still mounted.
 */
#include "inspect.h"
#include "crypto_utils.h"
#include "elf_analyzer.h"
#include "quarantine.h"
#include "uefi_analyzer.h"

#include <fcntl.h>
#ifndef __EMSCRIPTEN__
#include <openssl/evp.h>
#endif
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define CHUNK (64u * 1024)
#define SCN_MEM_EXECUTE 0x20000000u
#define SHF_EXEC        0x4u
#define SHT_NOBITS_     8u
#define ELF_MAP_MAX     (100u * 1024 * 1024) /* matches elf_parse_file() 100 MiB cap */
#define META_MAX        (64u * 1024 * 1024)  /* PE/ELF bytes read for imports and signer */
#define META_STEPS      65536u               /* import/symbol entries walked at most */

static uint16_t rd16(const uint8_t *p) { return (uint16_t)(p[0] | p[1] << 8); }
static uint32_t rd32(const uint8_t *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }
static uint64_t rd64(const uint8_t *p) { return rd32(p) | (uint64_t)rd32(p + 4) << 32; }

static const char *machine_name(uint16_t m) {
    switch (m) {
        case 0x8664: case 62: return "x86-64";
        case 0x14c: case 3: return "i386";
        case 0xaa64: case 183: return "ARM64";
        case 0x1c0: case 0x1c4: case 40: return "ARM";
        case 0x5064: case 243: return "RISC-V";
        default: return "unknown machine";
    }
}

static void add_region(inspect_sample_t *s, const char *name, uint64_t off, uint64_t size, bool exec) {
    s->regions_total++;
    if (s->region_count >= INSPECT_MAX_REGIONS) return;
    inspect_region_t *r = &s->regions[s->region_count++];
    snprintf(r->name, sizeof(r->name), "%s", name);
    r->offset = off;
    r->size = size;
    r->exec = exec;
}

/* PE headers sit at the front of the file, so the sample holds them; every read is checked against s->len. */
static bool map_pe(inspect_sample_t *s) {
    const uint8_t *d = s->data;
    if (s->len < 0x40 || d[0] != 'M' || d[1] != 'Z') return false;
    uint32_t pe = rd32(d + 0x3c);
    if (pe > s->len - 24 || memcmp(d + pe, "PE\0\0", 4) != 0) return false;
    uint16_t machine = rd16(d + pe + 4), nsec = rd16(d + pe + 6), opt = rd16(d + pe + 20);
    uint16_t magic = s->len - (pe + 24) >= 2 ? rd16(d + pe + 24) : 0;
    snprintf(s->format, sizeof(s->format), "%s %s", magic == 0x20b ? "PE32+" : "PE32", machine_name(machine));
    size_t tab = (size_t)pe + 24 + opt;
    for (uint16_t i = 0; i < nsec && tab <= s->len && (s->len - tab) / 40 > i; i++) {
        const uint8_t *h = d + tab + (size_t)i * 40;
        char name[9] = {0};
        for (int k = 0; k < 8 && h[k]; k++) name[k] = (h[k] >= 0x20 && h[k] < 0x7f) ? (char)h[k] : '?';
        add_region(s, name[0] ? name : "(unnamed)", rd32(h + 20), rd32(h + 16), (rd32(h + 36) & SCN_MEM_EXECUTE) != 0);
    }
    return true;
}

/* ELF section headers usually sit at the end of the file, past the sample: parse from one bounded read of fd. */
static bool map_elf_buf(inspect_sample_t *s, const uint8_t *buf, size_t len) {
    if (s->len < 4 || memcmp(s->data, "\x7f" "ELF", 4) != 0) return false;
    elf_binary_info_t *e = calloc(1, sizeof(*e));
    if (!e) return true;
    if (buf && len > 0 && elf_parse_buffer(buf, len, e) == BOOTLE_OK) {
        snprintf(s->format, sizeof(s->format), "ELF%s %s", e->is_64bit ? "64" : "32", machine_name(e->machine_type));
        for (int i = 0; i < e->section_count && i < MAX_ELF_SECTIONS; i++) {
            const elf_section_info_t *c = &e->sections[i];
            if (c->type == 0 || c->type == SHT_NOBITS_ || c->size == 0) continue;
            add_region(s, c->name[0] ? c->name : "(unnamed)", c->offset, c->size, (c->flags & SHF_EXEC) != 0);
        }
    } else {
        snprintf(s->format, sizeof(s->format), "ELF (section table unreadable)");
    }
    elf_free_info(e);
    free(e);
    return true;
}

static bool map_mbr(inspect_sample_t *s) {
    if (s->len < 512 || s->data[510] != 0x55 || s->data[511] != 0xAA) return false;
    snprintf(s->format, sizeof(s->format), "MBR boot sector");
    add_region(s, "boot code", 0, 446, true);
    add_region(s, "partition table", 446, 64, false);
    add_region(s, "signature 55AA", 510, 2, false);
    if (s->hashed_len > 512) add_region(s, "post-MBR gap", 512, s->hashed_len - 512, false);
    return true;
}

/* ---- arch, entry point, imports, signer: every offset comes from the file and is checked against len ---- */

static const char *arch_tag(uint16_t m) {
    switch (m) {
        case 0x8664: case 62: return "x86_64";
        case 0x14c: case 3: return "i386";
        case 0xaa64: case 183: return "arm64";
        case 0x1c0: case 0x1c4: case 40: return "arm";
        case 0x5032: case 0x5064: case 0x5128: case 243: return "riscv";
        default: return "";
    }
}

/* The NUL-terminated string at off as printable ASCII ('?' for other bytes), cut to n - 1; false when empty. */
static bool cstr(const uint8_t *buf, size_t len, uint64_t off, char *dst, size_t n) {
    size_t k = 0;
    for (; off < len && buf[off] && k + 1 < n; off++) dst[k++] = buf[off] >= 0x20 && buf[off] < 0x7f ? (char)buf[off] : '?';
    dst[k] = '\0';
    return k > 0;
}

static void add_import(inspect_sample_t *s, const char *a, const char *b) {
    s->imports_total++;
    if (s->import_count >= INSPECT_MAX_IMPORTS) return;
    char *d = s->imports[s->import_count++];
    if (b) snprintf(d, sizeof(s->imports[0]), "%.40s!%.54s", a, b);
    else snprintf(d, sizeof(s->imports[0]), "%.95s", a);
}

typedef struct {
    const uint8_t *buf;
    size_t len, tab;    /* section table offset */
    uint16_t nsec;
    uint32_t hdr_size;  /* SizeOfHeaders: RVAs below it map 1:1 */
} pe_t;

static bool pe_off(const pe_t *p, uint64_t rva, uint64_t *off) {
    if (rva < p->hdr_size && rva < p->len) return *off = rva, true;
    for (uint16_t i = 0; i < p->nsec && (p->len - p->tab) / 40 > i; i++) {
        const uint8_t *h = p->buf + p->tab + (size_t)i * 40;
        uint64_t va = rd32(h + 12), raw = rd32(h + 16), ptr = rd32(h + 20);
        if (rva < va || rva - va >= raw) continue;
        if (ptr + (rva - va) >= p->len) return false;
        return *off = ptr + (rva - va), true;
    }
    return false;
}

static void pe_imports(inspect_sample_t *s, const pe_t *p, uint32_t rva, bool pe64) {
    uint64_t d;
    unsigned steps = 0;
    for (uint32_t i = 0; steps++ < META_STEPS && pe_off(p, (uint64_t)rva + (uint64_t)i * 20, &d) && p->len - d >= 20; i++) {
        const uint8_t *e = p->buf + d;
        uint32_t oft = rd32(e), name = rd32(e + 12), ft = rd32(e + 16);
        if (name == 0) break;
        char dll[64], fn[64];
        uint64_t o;
        if (!pe_off(p, name, &o) || !cstr(p->buf, p->len, o, dll, sizeof(dll))) break;
        size_t w = pe64 ? 8 : 4;
        int nfn = 0;
        uint64_t t;
        for (uint64_t at = oft ? oft : ft; ++steps < META_STEPS && pe_off(p, at, &t) && p->len - t >= w; at += w) {
            uint64_t v = pe64 ? rd64(p->buf + t) : rd32(p->buf + t);
            if (v == 0) break;
            nfn++;
            if (v >> (pe64 ? 63 : 31)) {
                snprintf(fn, sizeof(fn), "#%u", (unsigned)(v & 0xffff));
                add_import(s, dll, fn);
            } else if (pe_off(p, (v & 0x7fffffff) + 2, &o) && cstr(p->buf, p->len, o, fn, sizeof(fn))) {
                add_import(s, dll, fn);
            } else {
                add_import(s, dll, "?");
            }
        }
        if (nfn == 0) add_import(s, dll, NULL);
    }
}

static bool meta_pe(const uint8_t *buf, size_t len, inspect_sample_t *s) {
    if (len < 0x40 || buf[0] != 'M' || buf[1] != 'Z') return false;
    uint32_t pe = rd32(buf + 0x3c);
    if (pe > len - 24 || memcmp(buf + pe, "PE\0\0", 4) != 0) return false;
    snprintf(s->arch, sizeof(s->arch), "%s", arch_tag(rd16(buf + pe + 4)));
    size_t opt = (size_t)pe + 24, optlen = rd16(buf + pe + 20);
    pe_t p = { buf, len, opt + optlen, rd16(buf + pe + 6), 0 };
    if (p.tab > len || optlen < 64 || len - opt < 64) return true;
    bool pe64 = rd16(buf + opt) == 0x20b;
    p.hdr_size = rd32(buf + opt + 60);
    uint64_t off;
    if (pe_off(&p, rd32(buf + opt + 16), &off)) s->entry_offset = (int64_t)off;
    size_t dirs = opt + (pe64 ? 112 : 96);
    if (dirs > opt + optlen || dirs > len) return true;
    uint32_t ndir = rd32(buf + dirs - 4);
    if (ndir > 1 && dirs + 16 <= opt + optlen && dirs + 16 <= len && rd32(buf + dirs + 8))
        pe_imports(s, &p, rd32(buf + dirs + 8), pe64);
    if (ndir > 4 && dirs + 40 <= opt + optlen && dirs + 40 <= len) {
        uint32_t cert = rd32(buf + dirs + 32), size = rd32(buf + dirs + 36); /* a file offset, not an RVA */
        if (cert && cert < len && size <= len - cert) authenticode_signer(buf + cert, size, s->signer, sizeof(s->signer));
    }
    return true;
}

typedef struct {
    const uint8_t *buf;
    size_t len;
    bool is64;
    uint64_t phoff;
    uint16_t phent, phnum;
} elf_t;

/* Field f of 32-bit layout at o32 / 64-bit at o64, read as the class's word size. */
static uint64_t ew(const elf_t *e, const uint8_t *p, size_t o32, size_t o64) { return e->is64 ? rd64(p + o64) : rd32(p + o32); }

static const uint8_t *elf_phdr(const elf_t *e, uint16_t i) {
    uint64_t at = e->phoff + (uint64_t)i * e->phent;
    return e->phent >= (e->is64 ? 56 : 32) && e->phoff < e->len && at >= e->phoff && at < e->len &&
           e->len - at >= e->phent ? e->buf + at : NULL;
}

static bool elf_off(const elf_t *e, uint64_t va, uint64_t *off) {
    for (uint16_t i = 0; i < e->phnum; i++) {
        const uint8_t *ph = elf_phdr(e, i);
        if (!ph) return false;
        uint64_t o = ew(e, ph, 4, 8), v = ew(e, ph, 8, 16), fsz = ew(e, ph, 16, 32);
        if (rd32(ph) != 1 || va < v || va - v >= fsz || o + (va - v) < o || o + (va - v) >= e->len) continue;
        return *off = o + (va - v), true;
    }
    return false;
}

static void elf_needed(inspect_sample_t *s, const elf_t *e) {
    for (uint16_t i = 0; i < e->phnum; i++) {
        const uint8_t *ph = elf_phdr(e, i);
        if (!ph) return;
        if (rd32(ph) != 2) continue; /* PT_DYNAMIC */
        uint64_t o = ew(e, ph, 4, 8), size = ew(e, ph, 16, 32), ent = e->is64 ? 16 : 8, strtab = 0, strsz = 0, so;
        if (o >= e->len) return;
        if (size > e->len - o) size = e->len - o;
        for (uint64_t k = 0; k + ent <= size && k / ent < META_STEPS; k += ent) { /* DT_STRTAB may follow DT_NEEDED */
            uint64_t tag = ew(e, e->buf + o + k, 0, 0), val = ew(e, e->buf + o + k, 4, 8);
            if (tag == 0) break;
            if (tag == 5) strtab = val;
            if (tag == 10) strsz = val;
        }
        if (!elf_off(e, strtab, &so)) return;
        if (strsz > e->len - so) strsz = e->len - so;
        for (uint64_t k = 0; k + ent <= size && k / ent < META_STEPS; k += ent) {
            uint64_t tag = ew(e, e->buf + o + k, 0, 0), val = ew(e, e->buf + o + k, 4, 8);
            char lib[96];
            if (tag == 0) break;
            if (tag == 1 && val < strsz && cstr(e->buf, so + strsz, so + val, lib, sizeof(lib))) add_import(s, lib, NULL);
        }
        return;
    }
}

/* Undefined symbols of .dynsym (SHT_DYNSYM), named through its linked string table. */
static void elf_undef(inspect_sample_t *s, const elf_t *e) {
    const uint8_t *b = e->buf;
    uint64_t shoff = ew(e, b, 32, 40);
    uint16_t shent = rd16(b + (e->is64 ? 58 : 46)), shnum = rd16(b + (e->is64 ? 60 : 48));
    if (shent < (e->is64 ? 64 : 40) || shoff >= e->len || (e->len - shoff) / shent < shnum) return;
    for (uint16_t i = 0; i < shnum; i++) {
        const uint8_t *sh = b + shoff + (size_t)i * shent;
        if (rd32(sh + 4) != 11) continue;
        uint64_t off = ew(e, sh, 16, 24), size = ew(e, sh, 20, 32), link = rd32(sh + (e->is64 ? 40 : 24));
        uint64_t ent = e->is64 ? 24 : 16;
        if (link >= shnum || off >= e->len || size > e->len - off) return;
        const uint8_t *st = b + shoff + (size_t)link * shent;
        uint64_t stoff = ew(e, st, 16, 24), stsize = ew(e, st, 20, 32);
        if (stoff >= e->len || stsize > e->len - stoff) return;
        for (uint64_t k = ent; k + ent <= size && k / ent < META_STEPS; k += ent) {
            const uint8_t *sym = b + off + k;
            uint32_t name = rd32(sym);
            char nm[96];
            if (rd16(sym + (e->is64 ? 6 : 14)) == 0 && name && name < stsize &&
                cstr(b, stoff + stsize, stoff + name, nm, sizeof(nm)))
                add_import(s, nm, NULL);
        }
        return;
    }
}

/* shortcut: little-endian ELF only (every arch_tag target is LE); add a byte-order flag if BE images matter. */
static bool meta_elf(const uint8_t *buf, size_t len, inspect_sample_t *s) {
    if (len < 52 || memcmp(buf, "\x7f" "ELF", 4) != 0) return false;
    elf_t e = { buf, len, buf[4] == 2, 0, 0, 0 };
    if (buf[5] != 1 || (e.is64 && len < 64)) return true;
    snprintf(s->arch, sizeof(s->arch), "%s", arch_tag(rd16(buf + 18)));
    e.phoff = ew(&e, buf, 28, 32);
    e.phent = rd16(buf + (e.is64 ? 54 : 42));
    e.phnum = rd16(buf + (e.is64 ? 56 : 44));
    uint64_t off;
    if (elf_off(&e, ew(&e, buf, 24, 24), &off)) s->entry_offset = (int64_t)off;
    elf_needed(s, &e);
    elf_undef(s, &e);
    return true;
}

void inspect_parse_meta(const uint8_t *buf, size_t len, inspect_sample_t *out) {
    if (!out) return;
    out->arch[0] = out->signer[0] = '\0';
    out->entry_offset = -1;
    out->import_count = out->imports_total = 0;
    if (!buf || meta_pe(buf, len, out) || meta_elf(buf, len, out)) return;
    if (len >= 512 && buf[510] == 0x55 && buf[511] == 0xAA) {
        snprintf(out->arch, sizeof(out->arch), "mbr16");
        out->entry_offset = 0;
    }
}

/* Entropy of each region over the bytes the capture read (offsets past hashed_len count nothing). */
static void region_entropy(inspect_sample_t *s, int fd, uint8_t *buf, const uint8_t *cached, size_t cached_len) {
    for (int i = 0; i < s->region_count; i++) {
        inspect_region_t *r = &s->regions[i];
        size_t hist[256] = {0}, n = 0;
        uint64_t end = r->offset + r->size < r->offset ? s->hashed_len : r->offset + r->size;
        if (end > s->hashed_len) end = s->hashed_len;
        if (cached && end <= cached_len) {
            for (uint64_t off = r->offset; off < end; off++) hist[cached[off]]++;
            n = end > r->offset ? (size_t)(end - r->offset) : 0;
        } else {
            for (uint64_t off = r->offset; off < end;) {
                size_t want = end - off < CHUNK ? (size_t)(end - off) : CHUNK;
                ssize_t got = pread(fd, buf, want, (off_t)off);
                if (got <= 0) break;
                for (ssize_t k = 0; k < got; k++) hist[buf[k]]++;
                n += (size_t)got;
                off += (uint64_t)got;
            }
        }
        r->entropy = entropy_bits(hist, n);
    }
}

/* pread until n bytes or end of file; -1 on a read error. */
static ssize_t read_at(int fd, uint8_t *dst, size_t n, uint64_t off) {
    size_t got = 0;
    while (got < n) {
        ssize_t r = pread(fd, dst + got, n - got, (off_t)(off + got));
        if (r < 0) return -1;
        if (r == 0) break;
        got += (size_t)r;
    }
    return (ssize_t)got;
}

static void fmt_hex(const uint8_t *in, size_t n, char *out) {
    static const char HEX[] = "0123456789abcdef";
    for (size_t i = 0; i < n; i++) {
        out[i * 2] = HEX[in[i] >> 4];
        out[i * 2 + 1] = HEX[in[i] & 0x0fu];
    }
    out[n * 2] = '\0';
}

bootle_error_t inspect_capture(const char *root, const char *path, uint64_t max_bytes, inspect_sample_t *out) {
    return inspect_capture_at(root, path, 0, max_bytes, out);
}

bootle_error_t inspect_capture_at(const char *root, const char *path, uint64_t offset, uint64_t max_bytes,
                                 inspect_sample_t *out) {
    if (!path || !out) return BOOTLE_ERR_INVALID_ARG;
    char resolved[PATH_MAX];
    const char *rel;
    bootle_error_t e = quarantine_resolve_inside(root, path, resolved, &rel);
    if (e != BOOTLE_OK) return e;
    int fd = open(resolved, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0) return BOOTLE_ERR_IO;
    struct stat st;
    uint8_t *buf = malloc(CHUNK);
    if (!buf || fstat(fd, &st) != 0 || !(S_ISREG(st.st_mode) || S_ISBLK(st.st_mode))) {
        free(buf);
        close(fd);
        return buf ? BOOTLE_ERR_IO : BOOTLE_ERR_OUT_OF_MEMORY;
    }

    memset(out, 0, offsetof(inspect_sample_t, data));
    snprintf(out->path, sizeof(out->path), "%.255s", path);
    off_t end = S_ISBLK(st.st_mode) ? lseek(fd, 0, SEEK_END) : st.st_size;
    out->file_size = end > 0 ? (uint64_t)end : 0;

#ifdef __EMSCRIPTEN__
    sha256_ctx_t sh;
    md5_ctx_t m5;
    if (offset == 0) {
        sha256_init(&sh);
        md5_init(&m5);
    }
#else
    EVP_MD_CTX *sh = NULL, *m5 = NULL;
    if (offset == 0) {
        sh = EVP_MD_CTX_new();
        m5 = EVP_MD_CTX_new();
        if (!sh || !m5 || EVP_DigestInit_ex(sh, EVP_sha256(), NULL) != 1 ||
            EVP_DigestInit_ex(m5, EVP_md5(), NULL) != 1) {
            EVP_MD_CTX_free(sh);
            EVP_MD_CTX_free(m5);
            free(buf);
            close(fd);
            out->path[0] = '\0';
            return BOOTLE_ERR_OUT_OF_MEMORY;
        }
    }
#endif

    // A page skips hashing: only the headers are read here, the page itself after the map is built.
    uint64_t limit = offset == 0 ? max_bytes : max_bytes < INSPECT_MAX_BYTES ? max_bytes : INSPECT_MAX_BYTES;
    while (out->hashed_len < limit) {
        uint64_t left = limit - out->hashed_len;
        ssize_t got = pread(fd, buf, left < CHUNK ? (size_t)left : CHUNK, (off_t)out->hashed_len);
        if (got < 0) goto io_error;
        if (got == 0) break;
        if (out->len < INSPECT_MAX_BYTES) {
            size_t keep = INSPECT_MAX_BYTES - out->len < (size_t)got ? INSPECT_MAX_BYTES - out->len : (size_t)got;
            memcpy(out->data + out->len, buf, keep);
            out->len += keep;
        }
#ifdef __EMSCRIPTEN__
        if (offset == 0) {
            sha256_update(&sh, buf, (size_t)got);
            md5_update(&m5, buf, (size_t)got);
        }
#else
        if (offset == 0 && (EVP_DigestUpdate(sh, buf, (size_t)got) != 1 || EVP_DigestUpdate(m5, buf, (size_t)got) != 1))
            goto io_error;
#endif
        out->hashed_len += (uint64_t)got;
    }
    if (offset == 0) {
        uint8_t h[32];
#ifdef __EMSCRIPTEN__
        sha256_final(&sh, h);
        fmt_hex(h, 32, out->sha256);
        md5_final(&m5, h);
        fmt_hex(h, 16, out->md5);
#else
        unsigned int hlen = 0;
        if (EVP_DigestFinal_ex(sh, h, &hlen) != 1 || hlen != 32) goto io_error;
        fmt_hex(h, 32, out->sha256);
        if (EVP_DigestFinal_ex(m5, h, &hlen) != 1 || hlen != 16) goto io_error;
        fmt_hex(h, 16, out->md5);
        EVP_MD_CTX_free(sh);
        EVP_MD_CTX_free(m5);
        sh = m5 = NULL;
#endif
    } else {
        out->hashed_len = out->file_size < max_bytes ? out->file_size : max_bytes; /* same map as page 0 */
    }

    /* Read the executable once from the already-opened O_NOFOLLOW fd for both ELF mapping and metadata. */
    bool is_pe = out->len >= 2 && out->data[0] == 'M' && out->data[1] == 'Z';
    bool is_elf = out->len >= 4 && memcmp(out->data, "\x7f" "ELF", 4) == 0;
    uint64_t meta_want = out->file_size < max_bytes ? out->file_size : max_bytes;
    if (meta_want > META_MAX) meta_want = META_MAX;
    uint64_t elf_want = (is_elf && out->file_size > 0 && out->file_size <= ELF_MAP_MAX) ? out->file_size : 0;
    uint64_t full_want = elf_want > meta_want ? elf_want : meta_want;
    uint8_t *full_alloc = NULL;
    const uint8_t *full_buf = out->data;
    size_t full_len = out->len;
    if ((is_pe || is_elf) && full_want > out->len) {
        full_alloc = malloc((size_t)full_want);
        ssize_t got = full_alloc ? read_at(fd, full_alloc, (size_t)full_want, 0) : -1;
        if (got > 0) {
            full_buf = full_alloc;
            full_len = (size_t)got;
        }
    }

    snprintf(out->format, sizeof(out->format), "data");
    if (!map_pe(out)) {
        bool mapped_elf = false;
        if (is_elf) {
            const uint8_t *ebuf = (elf_want > 0 && (uint64_t)full_len == elf_want) ? full_buf : NULL;
            mapped_elf = map_elf_buf(out, ebuf, ebuf ? (size_t)elf_want : 0);
        }
        if (!mapped_elf) map_mbr(out);
    }
    size_t meta_len = full_len < (size_t)meta_want ? full_len : (size_t)meta_want;
    inspect_parse_meta(full_buf, meta_len, out);

    if (offset == 0) {
        region_entropy(out, fd, buf, full_buf, full_len);
    } else {
        out->hashed_len = 0;
        out->sha256[0] = out->md5[0] = '\0';
        out->sample_offset = offset;
        out->len = 0;
        if (offset < out->file_size) {
            uint64_t n = out->file_size - offset < INSPECT_MAX_BYTES ? out->file_size - offset : INSPECT_MAX_BYTES;
            ssize_t got = read_at(fd, out->data, (size_t)n, offset);
            if (got < 0) {
                free(full_alloc);
                goto io_error;
            }
            out->len = (size_t)got;
        }
    }
    free(full_alloc);
    free(buf);
    close(fd);
    return BOOTLE_OK;

io_error:
#ifndef __EMSCRIPTEN__
    EVP_MD_CTX_free(sh);
    EVP_MD_CTX_free(m5);
#endif
    free(buf);
    close(fd);
    out->path[0] = '\0'; /* an empty path lets the scan capture the next flagged file */
    return BOOTLE_ERR_IO;
}

double inspect_block_entropy(const inspect_sample_t *s, size_t block) {
    size_t off = block * INSPECT_BLOCK;
    if (!s || off >= s->len) return 0;
    size_t n = s->len - off < INSPECT_BLOCK ? s->len - off : INSPECT_BLOCK;
    size_t hist[256] = {0};
    for (size_t i = 0; i < n; i++) hist[s->data[off + i]]++;
    return entropy_bits(hist, n);
}

void inspect_hex_row(const inspect_sample_t *s, size_t off, char *out, size_t out_len) {
    if (!out || out_len == 0) return;
    out[0] = '\0';
    if (!s || off >= s->len) return;
    size_t n = s->len - off < 16 ? s->len - off : 16, p = 0;
    char hex[3 * 16 + 2] = {0}, txt[17] = {0};
    for (size_t i = 0; i < 16; i++) {
        if (i < n) snprintf(hex + p, sizeof(hex) - p, "%02x ", s->data[off + i]);
        else snprintf(hex + p, sizeof(hex) - p, "   ");
        p += 3;
        if (i == 7) hex[p++] = ' ';
        if (i < n) txt[i] = (s->data[off + i] >= 0x20 && s->data[off + i] < 0x7f) ? (char)s->data[off + i] : '.';
    }
    snprintf(out, out_len, "%08llx  %s |%s|", (unsigned long long)(s->sample_offset + off), hex, txt);
}

char inspect_entropy_char(double bits) {
    static const char scale[] = " .:-=+*#%@";
    int i = (int)(bits * 10.0 / 8.0);
    if (i < 0) i = 0;
    if (i > 9) i = 9;
    return scale[i];
}

void inspect_write_json(const inspect_sample_t *s, FILE *fp) {
    size_t len = s->len < INSPECT_MAX_BYTES ? s->len : INSPECT_MAX_BYTES;
    int nreg = s->region_count < 0 ? 0 : s->region_count > INSPECT_MAX_REGIONS ? INSPECT_MAX_REGIONS : s->region_count;
    fputs("{\"path\":", fp), json_write_string(fp, s->path);
    fputs(",\"format\":", fp), json_write_string(fp, s->format);
    fprintf(fp, ",\"file_size\":%llu,\"hashed_len\":%llu,\"sha256\":", (unsigned long long)s->file_size,
            (unsigned long long)s->hashed_len);
    json_write_string(fp, s->sha256);
    fputs(",\"md5\":", fp), json_write_string(fp, s->md5);
    fprintf(fp, ",\"sample_offset\":%llu,\"arch\":", (unsigned long long)s->sample_offset);
    json_write_string(fp, s->arch);
    fprintf(fp, ",\"entry_offset\":%lld,\"signer\":", (long long)s->entry_offset);
    json_write_string(fp, s->signer);
    fprintf(fp, ",\"imports_total\":%d,\"imports\":[", s->imports_total);
    int nimp = s->import_count < 0 ? 0 : s->import_count > INSPECT_MAX_IMPORTS ? INSPECT_MAX_IMPORTS : s->import_count;
    for (int i = 0; i < nimp; i++) fputs(i ? "," : "", fp), json_write_string(fp, s->imports[i]);
    fputs("]", fp);
    fprintf(fp, ",\"regions_total\":%d,\"regions\":[", s->regions_total);
    for (int i = 0; i < nreg; i++) {
        const inspect_region_t *r = &s->regions[i];
        fputs(i ? ",{\"name\":" : "{\"name\":", fp), json_write_string(fp, r->name);
        fprintf(fp, ",\"offset\":%llu,\"size\":%llu,\"exec\":%s,\"entropy\":%.3f}", (unsigned long long)r->offset,
                (unsigned long long)r->size, r->exec ? "true" : "false", r->entropy);
    }
    fprintf(fp, "],\"block_size\":%u,\"block_entropy\":[", INSPECT_BLOCK);
    for (size_t b = 0; b * INSPECT_BLOCK < len; b++) fprintf(fp, b ? ",%.3f" : "%.3f", inspect_block_entropy(s, b));
    fprintf(fp, "],\"sample_len\":%zu,\"data_b64\":\"", len);
    unsigned char out[4 * 1024 + 1]; /* 3 KiB in -> 4 KiB out; whole 3-byte groups concatenate cleanly */
    for (size_t off = 0; off < len; off += 3 * 1024) {
        size_t n = len - off < 3 * 1024 ? len - off : 3 * 1024;
#ifdef __EMSCRIPTEN__
        static const char B64[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        size_t w = 0;
        const uint8_t *src = s->data + off;
        for (size_t i = 0; i < n; i += 3) {
            uint32_t v = (uint32_t)src[i] << 16;
            if (i + 1 < n) v |= (uint32_t)src[i + 1] << 8;
            if (i + 2 < n) v |= (uint32_t)src[i + 2];
            out[w++] = (unsigned char)B64[(v >> 18) & 63u];
            out[w++] = (unsigned char)B64[(v >> 12) & 63u];
            out[w++] = (i + 1 < n) ? (unsigned char)B64[(v >> 6) & 63u] : '=';
            out[w++] = (i + 2 < n) ? (unsigned char)B64[v & 63u] : '=';
        }
        if (w > 0) fwrite(out, 1, w, fp);
#else
        int w = EVP_EncodeBlock(out, s->data + off, (int)n);
        if (w > 0) fwrite(out, 1, (size_t)w, fp);
#endif
    }
    fputs("\"}\n", fp);
}
