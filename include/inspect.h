/**
 * @file inspect.h
 * @brief Read-only byte view of one flagged file: its first bytes, hashes, and a map of what lies where.
 */
#ifndef BOOTLE_INSPECT_H
#define BOOTLE_INSPECT_H

#include "bootle.h"

#include <stddef.h>
#include <stdio.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define INSPECT_MAX_BYTES   (256u * 1024)  /* bytes kept for the hex view and the map */
#define INSPECT_BLOCK       4096u          /* entropy strip granularity */
#define INSPECT_MAX_REGIONS 32
#define INSPECT_MAX_IMPORTS 128

typedef struct {
    char name[40];
    uint64_t offset;
    uint64_t size;          /* bytes in the file */
    bool exec;
    double entropy;         /* bits per byte over the region, up to the hashed length */
} inspect_region_t;

typedef struct {
    char path[256];         /* "" = nothing captured */
    char format[40];        /* "PE32+ x86-64", "ELF64 x86-64", "MBR boot sector" or "data" */
    int region_count;
    int regions_total;      /* regions found; more than region_count when the list was cut */
    inspect_region_t regions[INSPECT_MAX_REGIONS];
    uint64_t file_size;     /* whole file, or device size */
    uint64_t hashed_len;    /* bytes the hashes cover: the whole file up to the capture limit */
    char sha256[65];
    char md5[33];
    uint64_t sample_offset; /* file offset of data[0]: 0 unless a page was asked for */
    char arch[16];          /* "x86_64", "i386", "arm64", "arm", "riscv", "mbr16" or "" */
    int64_t entry_offset;   /* file offset of the entry point, -1 when unknown */
    char signer[128];       /* first Authenticode signer's subject as written (not verified), or "" */
    int import_count;
    int imports_total;      /* imports found; more than import_count when the list was cut */
    char imports[INSPECT_MAX_IMPORTS][96]; /* PE "DLL!Func" / "DLL!#ordinal"; ELF needed libraries then undefined symbols */
    size_t len;             /* bytes in data */
    uint8_t data[INSPECT_MAX_BYTES];
} inspect_sample_t;

/**
 * @brief Read path into out: keeps its first INSPECT_MAX_BYTES, hashes its first max_bytes, maps its sections
 * (PE and ELF section tables, or the parts of an MBR boot track).
 * root non-NULL: path must resolve inside root (symlinks followed). Only regular files and block devices are read.
 */
bootle_error_t inspect_capture(const char *root, const char *path, uint64_t max_bytes, inspect_sample_t *out);

/**
 * @brief inspect_capture, but data holds up to INSPECT_MAX_BYTES starting at offset (0 = inspect_capture).
 * offset > 0: nothing is hashed (hashed_len 0, sha256 and md5 ""), region entropy is 0, and len is 0 at or past
 * the end; format, regions, arch, entry_offset, imports and signer still come from the file's headers.
 */
bootle_error_t inspect_capture_at(const char *root, const char *path, uint64_t offset, uint64_t max_bytes,
                                 inspect_sample_t *out);

/**
 * @brief Fill out's arch, entry_offset, imports and signer from the PE, ELF or MBR image in buf (len bytes).
 * Every read is bounds-checked; hostile tables are cut, never trusted. Clears those fields first.
 */
void inspect_parse_meta(const uint8_t *buf, size_t len, inspect_sample_t *out);

/** @brief Entropy in bits per byte of sample block i (INSPECT_BLOCK bytes each; the last may be shorter). */
double inspect_block_entropy(const inspect_sample_t *s, size_t block);

/** @brief One hex view row for the 16 bytes at off: "00000010  4d 5a ..  |MZ..|"; "" past the sample. */
void inspect_hex_row(const inspect_sample_t *s, size_t off, char *out, size_t out_len);

/** @brief One character for an entropy value: ' ' (0 bits) through '@' (8 bits, packed or encrypted). */
char inspect_entropy_char(double bits);

/**
 * @brief Write s as one JSON object and a newline, for bootle-gui's inspector (--inspect-file, case_<id>_inspect.json):
 * path, format, file_size, hashed_len, sha256, md5, sample_offset, arch, entry_offset, signer, imports_total,
 * imports [strings], regions_total, regions [{name, offset, size, exec, entropy}],
 * block_size, block_entropy [one per INSPECT_BLOCK of the sample], sample_len, data_b64 (standard Base64 of the sample).
 */
void inspect_write_json(const inspect_sample_t *s, FILE *fp);

#ifdef __cplusplus
}
#endif

#endif /* BOOTLE_INSPECT_H */
