/**
 * @file scan_io.h
 * @brief Bounded whole-file reads shared by the scan engines.
 */
#ifndef BOOTLE_SCAN_IO_H
#define BOOTLE_SCAN_IO_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* Reads fd to EOF without seeking (efivarfs, sysfs and /proc cannot seek), at most cap bytes.
 * nul_term appends a '\0' past *out_len. Returns 0, EFBIG past cap, ENOMEM, or the read errno.
 * Does not close fd. */
int scan_read_fd_capped(int fd, size_t cap, bool nul_term, uint8_t **out, size_t *out_len);

/* Opens path O_RDONLY | O_NONBLOCK | O_CLOEXEC (plus O_NOFOLLOW when nofollow), refuses anything but a
 * regular file (EINVAL: a planted FIFO would hang the read), then scan_read_fd_capped. Returns 0 or an errno. */
int scan_read_regular_file(const char *path, size_t cap, bool nofollow, bool nul_term, uint8_t **out,
                           size_t *out_len);

#endif /* BOOTLE_SCAN_IO_H */
