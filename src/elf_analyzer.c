/**
 * @file elf_analyzer.c
 * @brief Defensive ELF binary and kernel module parser (64-bit, and 32-bit widened to it).
 */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE
#endif

#include "elf_analyzer.h"
#include "bin_io.h"
#include "crypto_utils.h"
#include "logger.h"
#include "scan_io.h"

#include <elf.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Copy a string table entry, never reading past the end of its table (entries may lack a NUL). */
static void copy_table_string(char *dst, size_t dst_size, const char *table, size_t table_size, size_t idx) {
    size_t avail = table_size - idx;
    int n = (int)strnlen(table + idx, avail < dst_size ? avail : dst_size - 1);
    snprintf(dst, dst_size, "%.*s", n, table + idx);
}

#ifndef EM_BPF
#define EM_BPF 247
#endif

/* name starts with prefix p (len bytes). snprintf and strcmp, not a loop of our own: the CBMC proof of
 * elf_parse_buffer bounds every loop in it. */
static bool section_prefix(const char *name, const char *p, size_t len) {
    char head[16];
    snprintf(head, sizeof(head), "%.*s", (int)len, name);
    return strcmp(head, p) == 0;
}

#define HOOK(p) section_prefix(name, p, sizeof(p) - 1)
/* libbpf section names of programs that attach to kernel functions, tracepoints or LSM hooks: what BPF
 * rootkits (TripleCross, ebpfkit, boopkit) use to hide files and processes or tamper with syscalls. */
static bool bpf_hook_section(const char *name) {
    return HOOK("kprobe/") || HOOK("kretprobe/") || HOOK("fentry/") || HOOK("fexit/") || HOOK("tracepoint/") ||
           HOOK("tp/") || HOOK("raw_tp/") || HOOK("raw_tracepoint/") || HOOK("lsm/");
}
#undef HOOK

size_t elf_modinfo_entry(const char *p, size_t rem, elf_modinfo_t *out) {
    size_t slen = strnlen(p, rem);
    if (slen == 0 || slen >= rem) return 0;
    if (strncmp(p, "license=", 8) == 0) {
        snprintf(out->license, sizeof(out->license), "%.63s", p + 8);
    } else if (strncmp(p, "author=", 7) == 0) {
        snprintf(out->author, sizeof(out->author), "%.127s", p + 7);
    } else if (strncmp(p, "description=", 12) == 0) {
        snprintf(out->description, sizeof(out->description), "%.255s", p + 12);
    } else if (strncmp(p, "vermagic=", 9) == 0) {
        snprintf(out->vermagic, sizeof(out->vermagic), "%.127s", p + 9);
    } else if (strncmp(p, "srcversion=", 11) == 0) {
        snprintf(out->srcversion, sizeof(out->srcversion), "%.63s", p + 11);
    } else if (strncmp(p, "depends=", 8) == 0) {
        snprintf(out->depends, sizeof(out->depends), "%.255s", p + 8);
    }
    return slen + 1;
}

void elf_parse_modinfo(const char *data, size_t size, elf_modinfo_t *out) {
    out->has_modinfo = true;
    /* elf_modinfo_entry returns 0 or at most size - off, so off never passes size. */
    size_t off = 0, n;
    while (off < size) {
        if (data[off] == '\0') {  // alignment padding between entries (\0\0), not the end of the section
            off++;
            continue;
        }
        if ((n = elf_modinfo_entry(data + off, size - off, out)) == 0) break;
        off += n;
    }
}

/* ELF32 structs are widened to their ELF64 form on read, so the parser below knows one layout. */
static Elf64_Ehdr read_ehdr(const uint8_t *p, bool is64) {
    Elf64_Ehdr e;
    Elf32_Ehdr n;
    if (is64) {
        memcpy(&e, p, sizeof(e));
        return e;
    }
    memcpy(&n, p, sizeof(n));
    e = (Elf64_Ehdr){ .e_type = n.e_type, .e_machine = n.e_machine, .e_version = n.e_version, .e_entry = n.e_entry,
                      .e_shoff = n.e_shoff, .e_shentsize = n.e_shentsize, .e_shnum = n.e_shnum,
                      .e_shstrndx = n.e_shstrndx };
    memcpy(e.e_ident, n.e_ident, sizeof(e.e_ident));
    return e;
}

static Elf64_Shdr read_shdr(const uint8_t *table, size_t i, bool is64) {
    Elf64_Shdr s;
    Elf32_Shdr n;
    if (is64) {
        memcpy(&s, table + i * sizeof(s), sizeof(s));
        return s;
    }
    memcpy(&n, table + i * sizeof(n), sizeof(n));
    s = (Elf64_Shdr){ .sh_name = n.sh_name, .sh_type = n.sh_type, .sh_flags = n.sh_flags, .sh_addr = n.sh_addr,
                      .sh_offset = n.sh_offset, .sh_size = n.sh_size, .sh_link = n.sh_link };
    return s;
}

static Elf64_Sym read_sym(const uint8_t *table, size_t i, bool is64) {
    Elf64_Sym s;
    Elf32_Sym n;
    if (is64) {
        memcpy(&s, table + i * sizeof(s), sizeof(s));
        return s;
    }
    memcpy(&n, table + i * sizeof(n), sizeof(n));
    s = (Elf64_Sym){ .st_name = n.st_name, .st_info = n.st_info, .st_shndx = n.st_shndx, .st_value = n.st_value,
                     .st_size = n.st_size }; /* st_info packs type and bind alike in both classes */
    return s;
}

bootle_error_t elf_parse_buffer(const uint8_t *buf, size_t len, elf_binary_info_t *info) {
    if (!buf || !info) return BOOTLE_ERR_INVALID_ARG;
    if (len < sizeof(Elf32_Ehdr)) return BOOTLE_ERR_CORRUPT_DATA;

    memset(info, 0, sizeof(*info));
    sha256_buffer_hex(buf, len, info->sha256);

    // 1. Verify Magic
    if (buf[EI_MAG0] != ELFMAG0 || buf[EI_MAG1] != ELFMAG1 || buf[EI_MAG2] != ELFMAG2 || buf[EI_MAG3] != ELFMAG3) {
        return BOOTLE_ERR_CORRUPT_DATA;
    }

    const bool is64 = info->is_64bit = buf[EI_CLASS] == ELFCLASS64;
    if (is64 && len < sizeof(Elf64_Ehdr)) return BOOTLE_ERR_CORRUPT_DATA;

    // Input offsets are attacker-controlled and need not be aligned: the read_* helpers copy structs out with memcpy.
    const Elf64_Ehdr eh = read_ehdr(buf, is64);
    const Elf64_Ehdr *ehdr = &eh;
    const size_t shdr_size = is64 ? sizeof(Elf64_Shdr) : sizeof(Elf32_Shdr);
    const size_t sym_size = is64 ? sizeof(Elf64_Sym) : sizeof(Elf32_Sym);

    info->is_little_endian = (ehdr->e_ident[EI_DATA] == ELFDATA2LSB);
    info->machine_type = ehdr->e_machine;
    info->elf_type = ehdr->e_type;
    info->entry_point = ehdr->e_entry;
    info->is_ebpf = ehdr->e_machine == EM_BPF;

    // 2. Validate Section Headers Bounds
    if (ehdr->e_shoff == 0 || ehdr->e_shnum == 0 || ehdr->e_shentsize != shdr_size) {
        return BOOTLE_OK; // No section headers (stripped)
    }

    uint64_t sh_total_size = (uint64_t)ehdr->e_shnum * (uint64_t)shdr_size;
    if (!in_bounds(len, ehdr->e_shoff, sh_total_size)) {
        LOG_ERROR("ELF Section headers exceed file bounds");
        return BOOTLE_ERR_CORRUPT_DATA;
    }

    const uint8_t *shdr_base = buf + ehdr->e_shoff;

    // 3. Extract Section Header String Table (.shstrtab)
    const char *shstrtab = NULL;
    size_t shstrtab_size = 0;
    if (ehdr->e_shstrndx < ehdr->e_shnum) {
        Elf64_Shdr shstr_hdr = read_shdr(shdr_base, ehdr->e_shstrndx, is64);
        if (in_bounds(len, shstr_hdr.sh_offset, shstr_hdr.sh_size)) {
            shstrtab = (const char *)(buf + shstr_hdr.sh_offset);
            shstrtab_size = shstr_hdr.sh_size;
        }
    }

    // 4. Record Section Headers: walk all of them, so tables past MAX_ELF_SECTIONS are still found.
    info->section_count = (ehdr->e_shnum > MAX_ELF_SECTIONS) ? MAX_ELF_SECTIONS : (int)ehdr->e_shnum;

    Elf64_Shdr symtab_copy, strtab_copy, modinfo_copy;
    const Elf64_Shdr *symtab_hdr = NULL;
    const Elf64_Shdr *strtab_hdr = NULL;
    const Elf64_Shdr *modinfo_hdr = NULL;

    for (int i = 0; i < (int)ehdr->e_shnum; i++) {
        const Elf64_Shdr sh_copy = read_shdr(shdr_base, (size_t)i, is64);
        const Elf64_Shdr *sh = &sh_copy;
        char name[sizeof(info->sections[0].name)];

        if (shstrtab && sh->sh_name < shstrtab_size) {
            copy_table_string(name, sizeof(name), shstrtab, shstrtab_size, sh->sh_name);
        } else {
            snprintf(name, sizeof(name), "section_%d", i);
        }

        if (info->is_ebpf && !info->has_bpf_hook_sec) info->has_bpf_hook_sec = bpf_hook_section(name);

        if (i < MAX_ELF_SECTIONS) {
            elf_section_info_t *sec = &info->sections[i];
            sec->type = sh->sh_type;
            sec->flags = sh->sh_flags;
            sec->offset = sh->sh_offset;
            sec->size = sh->sh_size;
            sec->addr = sh->sh_addr;
            memcpy(sec->name, name, sizeof(sec->name));
        }

        if (sh->sh_type == SHT_SYMTAB) {
            symtab_copy = sh_copy;
            symtab_hdr = &symtab_copy;
        } else if (sh->sh_type == SHT_STRTAB && strcmp(name, ".strtab") == 0) {
            strtab_copy = sh_copy;
            strtab_hdr = &strtab_copy;
        } else if (strcmp(name, ".modinfo") == 0) {
            modinfo_copy = sh_copy;
            modinfo_hdr = &modinfo_copy;
        }
    }

    // The kernel's module loader takes the symbol names from symtab.sh_link, whatever that section is called.
    if (symtab_hdr && symtab_hdr->sh_link != 0 && symtab_hdr->sh_link < ehdr->e_shnum) {
        Elf64_Shdr linked = read_shdr(shdr_base, symtab_hdr->sh_link, is64);
        if (linked.sh_type == SHT_STRTAB) {
            strtab_copy = linked;
            strtab_hdr = &strtab_copy;
        }
    }

    // A table cut off by the end of the file is unread, not empty: the caller must not call the module checked.
    if ((modinfo_hdr && !in_bounds(len, modinfo_hdr->sh_offset, modinfo_hdr->sh_size)) ||
        (symtab_hdr && !in_bounds(len, symtab_hdr->sh_offset, symtab_hdr->sh_size)) ||
        (symtab_hdr && strtab_hdr && !in_bounds(len, strtab_hdr->sh_offset, strtab_hdr->sh_size)) ||
        (symtab_hdr && symtab_hdr->sh_size / sym_size > MAX_ELF_SYMBOLS)) {
        LOG_WARN("ELF symbol or modinfo table is truncated or has over %d symbols", MAX_ELF_SYMBOLS);
        return BOOTLE_ERR_CORRUPT_DATA;
    }

    // 5. Parse .modinfo (for Linux .ko kernel modules)
    if (modinfo_hdr) {
        elf_parse_modinfo((const char *)(buf + modinfo_hdr->sh_offset), modinfo_hdr->sh_size, &info->modinfo);
    }

    // 6. Parse Symbol Table (.symtab + .strtab)
    if (symtab_hdr && strtab_hdr && symtab_hdr->sh_size >= sym_size) {
        const uint8_t *syms = buf + symtab_hdr->sh_offset;
        const char *strtab = (const char *)(buf + strtab_hdr->sh_offset);
        size_t strtab_sz = strtab_hdr->sh_size;
        int want = (int)(symtab_hdr->sh_size / sym_size);
        info->symbols = (elf_symbol_info_t *)calloc((size_t)want, sizeof(elf_symbol_info_t));
        if (!info->symbols) return BOOTLE_ERR_OUT_OF_MEMORY;

        info->symbol_count = want; // only publish the count once the array exists
        for (int i = 0; i < info->symbol_count; i++) {
            const Elf64_Sym s = read_sym(syms, (size_t)i, is64);
            elf_symbol_info_t *si = &info->symbols[i];

            si->value = s.st_value;
            si->size = s.st_size;
            si->type = ELF64_ST_TYPE(s.st_info);
            si->bind = ELF64_ST_BIND(s.st_info);
            si->shndx = s.st_shndx;

            if (s.st_name < strtab_sz) {
                copy_table_string(si->name, sizeof(si->name), strtab, strtab_sz, s.st_name);
            } else {
                snprintf(si->name, sizeof(si->name), "sym_%d", i);
            }
        }
    }

    return BOOTLE_OK;
}

bootle_error_t elf_parse_file(const char *path, elf_binary_info_t *info) {
    if (!path || !info) return BOOTLE_ERR_INVALID_ARG;

    uint8_t *buf;
    size_t len;
    int err = scan_read_regular_file(path, 100u * 1024u * 1024u, false, false, &buf, &len); // Max 100 MB per binary
    if (err == EFBIG || (!err && len == 0)) {
        free(buf);
        return BOOTLE_ERR_CORRUPT_DATA;
    }
    if (err == ENOMEM) return BOOTLE_ERR_OUT_OF_MEMORY;
    if (err) {
        LOG_ERROR("Failed to open binary file '%s'", path);
        return BOOTLE_ERR_IO;
    }

    bootle_error_t ret = elf_parse_buffer(buf, len, info);
    snprintf(info->file_path, sizeof(info->file_path), "%s", path);
    free(buf);

    return ret;
}

const elf_symbol_info_t *elf_find_symbol(const elf_binary_info_t *info, const char *name) {
    if (!info || !info->symbols || !name) return NULL;

    for (int i = 0; i < info->symbol_count; i++) {
        if (strcmp(info->symbols[i].name, name) == 0) {
            return &info->symbols[i];
        }
    }
    return NULL;
}

void elf_free_info(elf_binary_info_t *info) {
    if (!info) return;
    if (info->symbols) {
        free(info->symbols);
        info->symbols = NULL;
    }
    info->symbol_count = 0;
}
