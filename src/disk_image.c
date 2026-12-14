/**
 * @file disk_image.c
 * @brief Read-only raw disk imaging with an inline SHA-256 and a bad-block log.
 */
#include "disk_image.h"
#include "crypto_utils.h"
#include "logger.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <openssl/evp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define IMG_CHUNK (1u << 20)
#define IMG_BLOCK 4096u

static bool write_all(int fd, const uint8_t *buf, size_t len) {
    while (len > 0) {
        ssize_t n = write(fd, buf, len);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return false;
        buf += n, len -= (size_t)n;
    }
    return true;
}

// Fills buf[0..len) from offset; a failed read retries per 4 KiB block and zero-fills what stays unreadable.
// *log_bad is set when an unreadable range could not be written to the log.
static void read_chunk(int fd, uint8_t *buf, size_t len, off_t off, FILE **log, const char *dst, uint64_t *bad,
                       bool *log_bad) {
    ssize_t n = pread(fd, buf, len, off);
    if (n == (ssize_t)len) return;
    for (size_t pos = 0; pos < len; pos += IMG_BLOCK) {
        size_t blk = len - pos < IMG_BLOCK ? len - pos : IMG_BLOCK;
        if (pread(fd, buf + pos, blk, off + (off_t)pos) == (ssize_t)blk) continue;
        memset(buf + pos, 0, blk);
        *bad += blk;
        if (!*log) {
            char path[PATH_MAX + 8];
            snprintf(path, sizeof(path), "%s.log", dst);
            *log = fopen_output(path, false);
            if (*log) fprintf(*log, "# unreadable ranges, zero-filled in the image: offset length (bytes)\n");
        }
        if (!*log || fprintf(*log, "%lld %zu\n", (long long)(off + (off_t)pos), blk) < 0) *log_bad = true;
    }
}

bootle_error_t disk_image_acquire(const char *src, const char *dst, disk_image_result_t *res) {
    if (!src || !dst || !res) return BOOTLE_ERR_INVALID_ARG;
    memset(res, 0, sizeof(*res));
    int in = open(src, O_RDONLY | O_CLOEXEC | O_NONBLOCK);  // never O_RDWR: the evidence stays untouched
    if (in < 0) return errno == EACCES ? BOOTLE_ERR_PERMISSION_DENIED : BOOTLE_ERR_NOT_FOUND;
    struct stat st;  // a directory seeks to 8 EiB and a FIFO blocks: image only files and block devices
    if (fstat(in, &st) != 0 || !(S_ISREG(st.st_mode) || S_ISBLK(st.st_mode))) {
        close(in);
        return BOOTLE_ERR_INVALID_ARG;
    }
    off_t size = lseek(in, 0, SEEK_END);
    int out = size >= 0 ? open(dst, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600) : -1;  // never overwrite
    uint8_t *buf = out >= 0 ? malloc(IMG_CHUNK) : NULL;
    if (!buf) {
        if (out >= 0) close(out), unlink(dst);
        close(in);
        return out < 0 ? BOOTLE_ERR_IO : BOOTLE_ERR_OUT_OF_MEMORY;
    }
    EVP_MD_CTX *sha = EVP_MD_CTX_new();
    if (!sha || EVP_DigestInit_ex(sha, EVP_sha256(), NULL) != 1) {
        EVP_MD_CTX_free(sha);
        free(buf);
        close(out);
        unlink(dst);
        close(in);
        return BOOTLE_ERR_OUT_OF_MEMORY;
    }
    FILE *log = NULL;
    bool ok = true, log_bad = false;
    for (off_t off = 0; ok && off < size; off += IMG_CHUNK) {
        size_t len = (uint64_t)(size - off) < IMG_CHUNK ? (size_t)(size - off) : IMG_CHUNK;
        read_chunk(in, buf, len, off, &log, dst, &res->bad_bytes, &log_bad);
        ok = EVP_DigestUpdate(sha, buf, len) == 1 && write_all(out, buf, len);
        res->bytes += len;
        if (res->bytes % (1ull << 30) == 0) LOG_INFO("Imaged %llu GiB of %s", (unsigned long long)(res->bytes >> 30), src);
    }
    free(buf);
    close(in);
    if (log && (ferror(log) | fclose(log))) log_bad = true;
    ok = fsync(out) == 0 && ok;
    ok = close(out) == 0 && ok;
    uint8_t digest[32];
    unsigned int dlen = 0;
    if (ok && !log_bad) ok = EVP_DigestFinal_ex(sha, digest, &dlen) == 1 && dlen == 32;
    EVP_MD_CTX_free(sha);
    // Zero-filled ranges the log does not name are indistinguishable from evidence, so the image fails too.
    if (!ok || log_bad) return BOOTLE_ERR_IO;  // partial image kept for the examiner, but no .sha256 vouches for it

    static const char HEX[] = "0123456789abcdef";
    for (int i = 0; i < 32; i++) {
        res->sha256[i * 2] = HEX[digest[i] >> 4];
        res->sha256[i * 2 + 1] = HEX[digest[i] & 0x0fu];
    }
    res->sha256[64] = '\0';
    char path[PATH_MAX + 8];
    snprintf(path, sizeof(path), "%s.sha256", dst);
    FILE *fp = fopen_output(path, false);
    const char *base = strrchr(dst, '/');
    ok = fp && fprintf(fp, "%s  %s\n", res->sha256, base ? base + 1 : dst) > 0;
    if (fp) ok = fclose(fp) == 0 && ok;
    return ok ? BOOTLE_OK : BOOTLE_ERR_IO;
}
