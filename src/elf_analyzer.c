/**
 * @file elf_analyzer.c
 * @brief Defensive 64-bit ELF binary and kernel module parser.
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

bootle_error_t elf_parse_buffer(const uint8_t *buf, size_t len, elf_binary_info_t *info) {
    if (!buf || !info) return BOOTLE_ERR_INVALID_ARG;
    if (len < sizeof(Elf64_Ehdr)) return BOOTLE_ERR_CORRUPT_DATA;

    memset(info, 0, sizeof(*info));
    sha256_buffer_hex(buf, len, info->sha256);

    // Input offsets are attacker-controlled and need not be aligned: copy structs out with memcpy.
    Elf64_Ehdr eh;
    memcpy(&eh, buf, sizeof(eh));
    const Elf64_Ehdr *ehdr = &eh;

    // 1. Verify Magic
    if (ehdr->e_ident[EI_MAG0] != ELFMAG0 ||
        ehdr->e_ident[EI_MAG1] != ELFMAG1 ||
        ehdr->e_ident[EI_MAG2] != ELFMAG2 ||
        ehdr->e_ident[EI_MAG3] != ELFMAG3) {
        return BOOTLE_ERR_CORRUPT_DATA;
    }

    info->is_64bit = (ehdr->e_ident[EI_CLASS] == ELFCLASS64);
    if (!info->is_64bit) {
        LOG_WARN("32-bit ELF binary detected (only ELF64 deep parsing supported)");
        return BOOTLE_OK;
    }

    info->is_little_endian = (ehdr->e_ident[EI_DATA] == ELFDATA2LSB);
    info->machine_type = ehdr->e_machine;
    info->elf_type = ehdr->e_type;
    info->entry_point = ehdr->e_entry;
    info->is_ebpf = ehdr->e_machine == EM_BPF;

    // 2. Validate Section Headers Bounds
    if (ehdr->e_shoff == 0 || ehdr->e_shnum == 0 || ehdr->e_shentsize != sizeof(Elf64_Shdr)) {
        return BOOTLE_OK; // No section headers (stripped)
    }

    uint64_t sh_total_size = (uint64_t)ehdr->e_shnum * (uint64_t)sizeof(Elf64_Shdr);
    if (!in_bounds(len, ehdr->e_shoff, sh_total_size)) {
        LOG_ERROR("ELF Section headers exceed file bounds");
        return BOOTLE_ERR_CORRUPT_DATA;
    }

    const uint8_t *shdr_base = buf + ehdr->e_shoff;

    // 3. Extract Section Header String Table (.shstrtab)
    const char *shstrtab = NULL;
    size_t shstrtab_size = 0;
    if (ehdr->e_shstrndx < ehdr->e_shnum) {
        Elf64_Shdr shstr_hdr;
        memcpy(&shstr_hdr, shdr_base + (size_t)ehdr->e_shstrndx * sizeof(Elf64_Shdr), sizeof(shstr_hdr));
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
        Elf64_Shdr sh_copy;
        memcpy(&sh_copy, shdr_base + (size_t)i * sizeof(Elf64_Shdr), sizeof(sh_copy));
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
        Elf64_Shdr linked;
        memcpy(&linked, shdr_base + (size_t)symtab_hdr->sh_link * sizeof(Elf64_Shdr), sizeof(linked));
        if (linked.sh_type == SHT_STRTAB) {
            strtab_copy = linked;
            strtab_hdr = &strtab_copy;
        }
    }

    // 5. Parse .modinfo (for Linux .ko kernel modules)
    if (modinfo_hdr && in_bounds(len, modinfo_hdr->sh_offset, modinfo_hdr->sh_size)) {
        elf_parse_modinfo((const char *)(buf + modinfo_hdr->sh_offset), modinfo_hdr->sh_size, &info->modinfo);
    }

    // 6. Parse Symbol Table (.symtab + .strtab)
    if (symtab_hdr && strtab_hdr &&
        in_bounds(len, symtab_hdr->sh_offset, symtab_hdr->sh_size) &&
        in_bounds(len, strtab_hdr->sh_offset, strtab_hdr->sh_size)) {

        const uint8_t *syms = buf + symtab_hdr->sh_offset;
        const char *strtab = (const char *)(buf + strtab_hdr->sh_offset);
        size_t strtab_sz = strtab_hdr->sh_size;
        int total_syms = (int)(symtab_hdr->sh_size / sizeof(Elf64_Sym));

        int want = (total_syms > MAX_ELF_SYMBOLS) ? MAX_ELF_SYMBOLS : total_syms;
        info->symbols = (elf_symbol_info_t *)calloc((size_t)want, sizeof(elf_symbol_info_t));

        if (info->symbols) {
            info->symbol_count = want; // only publish the count once the array exists
            for (int i = 0; i < info->symbol_count; i++) {
                Elf64_Sym sym_copy;
                memcpy(&sym_copy, syms + (size_t)i * sizeof(Elf64_Sym), sizeof(sym_copy));
                const Elf64_Sym *s = &sym_copy;
                elf_symbol_info_t *si = &info->symbols[i];

                si->value = s->st_value;
                si->size = s->st_size;
                si->type = ELF64_ST_TYPE(s->st_info);
                si->bind = ELF64_ST_BIND(s->st_info);
                si->shndx = s->st_shndx;

                if (s->st_name < strtab_sz) {
                    copy_table_string(si->name, sizeof(si->name), strtab, strtab_sz, s->st_name);
                } else {
                    snprintf(si->name, sizeof(si->name), "sym_%d", i);
                }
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
