/**
 * @file reg_hive.h
 * @brief Read-only Windows registry hive (regf) reader: keys, subkeys and values, every offset bounds-checked.
 */
#ifndef BOOTLE_REG_HIVE_H
#define BOOTLE_REG_HIVE_H

#include "bootle.h"

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define REG_SZ        1u
#define REG_EXPAND_SZ 2u
#define REG_BINARY    3u
#define REG_DWORD     4u

typedef struct {
    const uint8_t *d;
    size_t len;
    uint32_t work;   /* cells and name bytes read so far, see reg_hive.c */
    bool incomplete; /* the work budget ran out, or an entry that was asked for is corrupt: some lookups found
                      * nothing without having looked, so the caller must not call the hive checked */
} reg_hive_t;

/* Checks the "regf" base block. The buffer is borrowed; it must outlive h. */
bootle_error_t reg_hive_open(const uint8_t *buf, size_t len, reg_hive_t *h);
/* Key handles are cell offsets; 0 means none. */
uint32_t reg_hive_root(const reg_hive_t *h);
/* Child key by name, case-insensitive (ASCII). */
uint32_t reg_hive_subkey(const reg_hive_t *h, uint32_t key, const char *name);
/* Handle of a broken child entry: lookups on it fail, so callers skip it and keep iterating. */
#define REG_HIVE_BAD_KEY 0xFFFFFFFFu
/* i-th child: its handle, name in `name` (non-ASCII characters become '?'). 0 when i is past the end;
 * REG_HIVE_BAD_KEY with name "" when entry i is corrupt. */
uint32_t reg_hive_subkey_at(const reg_hive_t *h, uint32_t key, uint32_t i, char *name, size_t n);
/* Value by name (case-insensitive; "" is the default value). Data points into the hive. */
bool reg_hive_value(const reg_hive_t *h, uint32_t key, const char *name, uint32_t *type, const uint8_t **data,
                    uint32_t *len);
/* Name of the i-th value of key ("" for a broken entry); false past the last value. */
bool reg_hive_value_name_at(const reg_hive_t *h, uint32_t key, uint32_t i, char *name, size_t n);
/* REG_DWORD value, or false. */
bool reg_hive_dword(const reg_hive_t *h, uint32_t key, const char *name, uint32_t *out);
/* REG_SZ / REG_EXPAND_SZ value as ASCII ('?' for other characters), or false. */
bool reg_hive_string(const reg_hive_t *h, uint32_t key, const char *name, char *out, size_t n);
/* As reg_hive_string, but the whole value in a malloc'd buffer the caller frees; NULL when there is none. */
char *reg_hive_string_dup(const reg_hive_t *h, uint32_t key, const char *name);

#ifdef __cplusplus
}
#endif

#endif /* BOOTLE_REG_HIVE_H */
