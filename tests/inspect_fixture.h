/**
 * @file inspect_fixture.h
 * @brief Synthetic images for the inspector's metadata parser: a PE32+ with an import table, and ELF32/ELF64
 *        with PT_DYNAMIC (DT_NEEDED) and a .dynsym holding one undefined and one defined symbol.
 */
#ifndef BOOTLE_INSPECT_FIXTURE_H
#define BOOTLE_INSPECT_FIXTURE_H

#include <stdbool.h>
#include <stdint.h>
#include <string.h>

static void ifx_le(uint8_t *p, uint64_t v, size_t width) {
    for (size_t i = 0; i < width; i++) p[i] = (uint8_t)(v >> (8 * i));
}

/* 0x600 bytes: one .text section (RVA 0x1000 at file 0x200), entry RVA 0x1010 (file 0x210), imports
 * KERNEL32.dll!ExitProcess and KERNEL32.dll!#7. cap must be at least 0x600. */
static size_t ifx_pe_imports(uint8_t *b, size_t cap) {
    memset(b, 0, cap);
    b[0] = 'M'; b[1] = 'Z';
    ifx_le(b + 0x3c, 0x80, 4);
    memcpy(b + 0x80, "PE\0\0", 4);
    ifx_le(b + 0x84, 0x8664, 2);              /* machine x86-64 */
    ifx_le(b + 0x86, 1, 2);                   /* one section */
    ifx_le(b + 0x94, 0xf0, 2);                /* optional header size */
    size_t opt = 0x98;
    ifx_le(b + opt, 0x20b, 2);                /* PE32+ */
    ifx_le(b + opt + 16, 0x1010, 4);          /* AddressOfEntryPoint */
    ifx_le(b + opt + 60, 0x200, 4);           /* SizeOfHeaders */
    ifx_le(b + opt + 108, 16, 4);             /* NumberOfRvaAndSizes */
    ifx_le(b + opt + 120, 0x1100, 4);         /* import directory RVA */
    ifx_le(b + opt + 124, 40, 4);
    uint8_t *sec = b + opt + 0xf0;
    memcpy(sec, ".text", 5);
    ifx_le(sec + 8, 0x1000, 4);
    ifx_le(sec + 12, 0x1000, 4);
    ifx_le(sec + 16, 0x400, 4);
    ifx_le(sec + 20, 0x200, 4);
    ifx_le(sec + 36, 0x60000020, 4);
    ifx_le(b + 0x300, 0x1200, 4);             /* descriptor: OriginalFirstThunk */
    ifx_le(b + 0x30c, 0x1180, 4);             /* Name */
    ifx_le(b + 0x310, 0x1200, 4);             /* FirstThunk; the next descriptor is all zero */
    memcpy(b + 0x380, "KERNEL32.dll", 12);
    ifx_le(b + 0x400, 0x1240, 8);             /* by name */
    ifx_le(b + 0x408, 0x8000000000000007ull, 8); /* by ordinal */
    memcpy(b + 0x442, "ExitProcess", 11);     /* after the 2-byte hint */
    return 0x600;
}

/* 0x440 bytes, little-endian, vaddr = file offset + 0x400000: entry at file 0x100, needs libc.so.6, imports puts,
 * defines main. cap must be at least 0x440. */
static size_t ifx_elf(uint8_t *b, size_t cap, bool is64) {
    memset(b, 0, cap);
    const uint64_t base = 0x400000, size = 0x440;
    size_t w = is64 ? 8 : 4, phent = is64 ? 56 : 32, shent = is64 ? 64 : 40, dent = is64 ? 16 : 8, sent = is64 ? 24 : 16;
    memcpy(b, "\x7f" "ELF", 4);
    b[4] = is64 ? 2 : 1; b[5] = 1; b[6] = 1;
    ifx_le(b + 16, 3, 2);                     /* ET_DYN */
    ifx_le(b + 18, is64 ? 62 : 3, 2);         /* x86-64 / i386 */
    ifx_le(b + 20, 1, 4);
    ifx_le(b + 24, base + 0x100, w);          /* e_entry */
    ifx_le(b + (is64 ? 32 : 28), is64 ? 64 : 52, w); /* e_phoff */
    ifx_le(b + (is64 ? 40 : 32), 0x380, w);   /* e_shoff */
    ifx_le(b + (is64 ? 52 : 40), is64 ? 64 : 52, 2);
    ifx_le(b + (is64 ? 54 : 42), phent, 2);
    ifx_le(b + (is64 ? 56 : 44), 2, 2);
    ifx_le(b + (is64 ? 58 : 46), shent, 2);
    ifx_le(b + (is64 ? 60 : 48), 3, 2);
    for (int i = 0; i < 2; i++) {             /* PT_LOAD of the whole file, then PT_DYNAMIC */
        uint8_t *ph = b + (is64 ? 64 : 52) + (size_t)i * phent;
        uint64_t off = i ? 0x240 : 0, sz = i ? 4 * dent : size;
        ifx_le(ph, i ? 2 : 1, 4);
        ifx_le(ph + (is64 ? 4 : 24), 5, 4);   /* p_flags R+X */
        ifx_le(ph + (is64 ? 8 : 4), off, w);
        ifx_le(ph + (is64 ? 16 : 8), base + off, w);
        ifx_le(ph + (is64 ? 32 : 16), sz, w);
        ifx_le(ph + (is64 ? 40 : 20), sz, w);
    }
    b[0x100] = 0xc3;
    memcpy(b + 0x200, "\0libc.so.6\0puts\0main", 21);
    static const uint64_t dyn[4][2] = { { 1, 1 }, { 5, 0x400200 }, { 10, 0x20 }, { 0, 0 } }; /* NEEDED, STRTAB, STRSZ */
    for (size_t i = 0; i < 4; i++) {
        ifx_le(b + 0x240 + i * dent, dyn[i][0], w);
        ifx_le(b + 0x240 + i * dent + w, dyn[i][1], w);
    }
    ifx_le(b + 0x300 + sent, 11, 4);          /* puts, st_shndx 0: undefined */
    ifx_le(b + 0x300 + 2 * sent, 16, 4);      /* main, defined in section 1 */
    ifx_le(b + 0x300 + 2 * sent + (is64 ? 6 : 14), 1, 2);
    uint8_t *sh = b + 0x380 + shent;          /* [1] .dynsym linked to [2] .dynstr */
    ifx_le(sh + 4, 11, 4);
    ifx_le(sh + (is64 ? 24 : 16), 0x300, w);
    ifx_le(sh + (is64 ? 32 : 20), 3 * sent, w);
    ifx_le(sh + (is64 ? 40 : 24), 2, 4);
    sh += shent;
    ifx_le(sh + 4, 3, 4);
    ifx_le(sh + (is64 ? 24 : 16), 0x200, w);
    ifx_le(sh + (is64 ? 32 : 20), 0x20, w);
    return (size_t)size;
}

#endif
