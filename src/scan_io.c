/**
 * @file scan_io.c
 * @brief Bounded whole-file reads shared by the scan engines.
 */
#include "scan_io.h"

#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <unistd.h>

int scan_read_fd_capped(int fd, size_t cap, bool nul_term, uint8_t **out, size_t *out_len) {
    *out = NULL;
    *out_len = 0;
    struct stat st;
    bool sized = fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && st.st_size > 0;
    if (sized && (uint64_t)st.st_size > cap) return EFBIG;
    // Size hint only: sysfs reports 4096 and /proc 0, so the loop below still grows the buffer up to cap.
    size_t alloc = sized ? (size_t)st.st_size : 4096u;
    if (alloc > cap) alloc = cap;
    alloc++; // one spare byte: detects a file past cap and holds the NUL
    uint8_t *buf = malloc(alloc);
    if (!buf) return ENOMEM;
    size_t n = 0;
    int err = 0;
    for (;;) {
        if (n == alloc) {
            if (n > cap) {
                err = EFBIG;
                break;
            }
            size_t next = alloc <= (cap + 1u) / 2u ? alloc * 2u : cap + 1u;
            uint8_t *grown = realloc(buf, next);
            if (!grown) {
                err = ENOMEM;
                break;
            }
            buf = grown;
            alloc = next;
        }
        ssize_t r = read(fd, buf + n, alloc - n);
        if (r < 0) {
            if (errno == EINTR) continue;
            err = errno;
            break;
        }
        if (r == 0) break;
        n += (size_t)r;
    }
    if (!err && n > cap) err = EFBIG;
    if (err) {
        free(buf);
        return err;
    }
    if (nul_term) buf[n] = '\0';
    *out = buf;
    *out_len = n;
    return 0;
}

int scan_read_regular_file(const char *path, size_t cap, bool nofollow, bool nul_term, uint8_t **out,
                           size_t *out_len) {
    *out = NULL;
    *out_len = 0;
    int fd = open(path, O_RDONLY | O_NONBLOCK | O_CLOEXEC | (nofollow ? O_NOFOLLOW : 0));
    if (fd < 0) return errno;
    struct stat st;
    int err = fstat(fd, &st) != 0 ? errno : !S_ISREG(st.st_mode) ? EINVAL : 0;
    if (!err) err = scan_read_fd_capped(fd, cap, nul_term, out, out_len);
    close(fd);
    return err;
}
