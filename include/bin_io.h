/**
 * @file bin_io.h
 * @brief Endian-safe integer readers and bounds/hex helpers for the parsers (no alignment or host-order assumptions).
 */
#ifndef BOOTLE_BIN_IO_H
#define BOOTLE_BIN_IO_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

static inline uint16_t rd16_le(const uint8_t *p) { return (uint16_t)(p[0] | (p[1] << 8)); }

static inline uint32_t rd32_le(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static inline uint64_t rd64_le(const uint8_t *p) { return (uint64_t)rd32_le(p) | ((uint64_t)rd32_le(p + 4) << 32); }

static inline uint32_t rd32_be(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

/* [off, off + n) lies inside a buffer of len bytes, without overflow. */
static inline bool in_bounds(size_t len, uint64_t off, uint64_t n) { return off <= len && n <= len - off; }

/* 0-15, or -1 for a non-hex character. */
static inline int hex_nibble(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

/* Decodes exactly 2 * n hex characters into out; false on any non-hex character. */
static inline bool hex_to_bytes(const char *hex, uint8_t *out, size_t n) {
    for (size_t i = 0; i < n; i++) {
        int hi = hex_nibble(hex[2 * i]), lo = hi < 0 ? -1 : hex_nibble(hex[2 * i + 1]);
        if (lo < 0) return false;
        out[i] = (uint8_t)(hi << 4 | lo);
    }
    return true;
}

#endif /* BOOTLE_BIN_IO_H */
