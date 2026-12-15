/**
 * @file crypto_utils.h
 * @brief Self-contained, zero-dependency SHA-256 cryptographic hash implementation.
 */
#ifndef BOOTLE_CRYPTO_UTILS_H
#define BOOTLE_CRYPTO_UTILS_H

#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>
#include <stdio.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    uint32_t state[8];
    uint64_t count;
    uint8_t buffer[64];
} sha256_ctx_t;

/**
 * @brief Initialize SHA-256 context.
 */
void sha256_init(sha256_ctx_t *ctx);

/**
 * @brief Update SHA-256 context with input bytes.
 */
void sha256_update(sha256_ctx_t *ctx, const uint8_t *data, size_t len);

/**
 * @brief Finalize SHA-256 calculation and output 32-byte digest.
 */
void sha256_final(sha256_ctx_t *ctx, uint8_t hash[32]);

/**
 * @brief Compute SHA-256 of a memory buffer and return hex string (64 chars + null).
 */
void sha256_buffer_hex(const uint8_t *data, size_t len, char hex_out[65]);

/**
 * @brief Lowercase hex of n bytes into out (2n chars + NUL).
 */
void bytes_to_hex(const uint8_t *in, size_t n, char *out);

/**
 * @brief write() all len bytes to fd, retrying on EINTR and short writes. False on any error.
 */
bool fd_write_all(int fd, const uint8_t *buf, size_t len);

/**
 * @brief fopen(path, "rb") that refuses anything but a regular file, so a symlink on a target
 *        that points at /dev/zero, a FIFO or a device cannot hang or flood a scan.
 */
FILE *fopen_regular(const char *path);

/**
 * @brief Open an output file for writing ("wb") or appending ("ab") without following a symlink
 *        or writing into a FIFO or device planted at that path.
 */
FILE *fopen_output(const char *path, bool append);

/**
 * @brief Compute SHA-256 of a file path and return hex string (64 chars + null).
 */
bool sha256_file_hex(const char *file_path, char hex_out[65]);

/**
 * @brief SHA-256 of the first `bytes` bytes of a file or block device (fewer if it is shorter).
 * @return false if it cannot be opened or nothing could be read.
 */
bool sha256_head_hex(const char *path, size_t bytes, char hex_out[65]);

/**
 * @brief CRC-32 (IEEE 802.3, reflected, polynomial 0xEDB88320) over data, continuing from crc.
 *        No pre/post inversion: start with 0xFFFFFFFF and invert the final value.
 */
uint32_t crc32_update(uint32_t crc, const uint8_t *data, size_t len);

/**
 * @brief Shannon entropy in bits per byte of n bytes whose byte-value counts are hist (0 when n == 0).
 */
double entropy_bits(const size_t hist[256], size_t n);

typedef struct {
    uint32_t state[4];
    uint64_t count;
    uint8_t buffer[64];
} md5_ctx_t;

/**
 * @brief MD5 (RFC 1321). Only for matching dpkg's md5sums lists; never trust it alone as a security hash.
 */
void md5_init(md5_ctx_t *ctx);
void md5_update(md5_ctx_t *ctx, const uint8_t *data, size_t len);
void md5_final(md5_ctx_t *ctx, uint8_t hash[16]);

/**
 * @brief Write s as a quoted RFC 8259 JSON string: '"', '\\' and control bytes escaped, bad UTF-8 as U+FFFD.
 *        For text that comes from disk bytes (labels, paths, section names).
 */
void json_write_string(FILE *fp, const char *s);

/**
 * @brief Replace terminal control bytes in s in place with '?': C0 (but tab), DEL, and C1 as a bare
 *        byte or as UTF-8 U+0080..U+009F. Valid UTF-8 text is kept.
 */
void str_scrub_controls(char *s);

#ifdef __cplusplus
}
#endif

#endif /* BOOTLE_CRYPTO_UTILS_H */
