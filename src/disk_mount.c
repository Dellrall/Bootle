/**
 * @file disk_mount.c
 * @brief Implementation of target storage discovery and forensic read-only mounter.
 */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE
#endif
#define _GNU_SOURCE /* O_PATH */

#include "disk_mount.h"
#include "logger.h"
#include "crypto_utils.h"
#include "persistence_mgr.h"

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/fs.h>
#include <linux/openat2.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <grp.h>
#include <linux/sched.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

/* Block SIGPIPE in this thread only, so an early-exiting child yields EPIPE. The process-wide
   disposition stays untouched: a concurrent fork in another thread never execs with SIG_IGN. */
static void sigpipe_block(sigset_t *old) {
    sigset_t s;
    sigemptyset(&s);
    sigaddset(&s, SIGPIPE);
    pthread_sigmask(SIG_BLOCK, &s, old);
}

/* Drop any SIGPIPE our writes raised, then restore the caller's mask. */
static void sigpipe_restore(const sigset_t *old) {
    if (!sigismember(old, SIGPIPE)) {
        sigset_t s;
        sigemptyset(&s);
        sigaddset(&s, SIGPIPE);
        const struct timespec zero = {0, 0};
        while (sigtimedwait(&s, NULL, &zero) == SIGPIPE) {}
    }
    pthread_sigmask(SIG_SETMASK, old, NULL);
}

bootle_error_t disk_exec_argv(const char *const argv[], const char *stdin_data, size_t stdin_len, int *exit_status) {
    if (exit_status) *exit_status = -1;
    if (!argv || !argv[0]) return BOOTLE_ERR_INVALID_ARG;

    int pfd[2] = {-1, -1};
    if (stdin_data && pipe2(pfd, O_CLOEXEC) != 0) return BOOTLE_ERR_IO;

    pid_t pid = fork();
    if (pid < 0) {
        if (stdin_data) { close(pfd[0]); close(pfd[1]); }
        return BOOTLE_ERR_GENERIC;
    }
    if (pid == 0) {
        if (stdin_data) {
            close(pfd[1]);
            if (dup2(pfd[0], STDIN_FILENO) < 0) _exit(126);
            close(pfd[0]);
        }
        int devnull = open("/dev/null", O_RDWR);
        if (devnull >= 0) {
            dup2(devnull, STDOUT_FILENO);
            dup2(devnull, STDERR_FILENO);
            if (devnull > STDERR_FILENO) close(devnull);
        }
        execvp(argv[0], (char *const *)argv);
        _exit(127);
    }

    if (stdin_data) {
        close(pfd[0]);
        sigset_t old;
        sigpipe_block(&old);
        size_t off = 0;
        while (off < stdin_len) {
            ssize_t w = write(pfd[1], stdin_data + off, stdin_len - off);
            if (w < 0) {
                if (errno == EINTR) continue;
                break;
            }
            off += (size_t)w;
        }
        close(pfd[1]);
        sigpipe_restore(&old);
    }

    int status = 0;
    pid_t r;
    do {
        r = waitpid(pid, &status, 0);
    } while (r < 0 && errno == EINTR);
    if (r < 0) return BOOTLE_ERR_GENERIC;

    if (!WIFEXITED(status)) return BOOTLE_ERR_GENERIC;
    int code = WEXITSTATUS(status);
    if (exit_status) *exit_status = code;
    if (code == 0) return BOOTLE_OK;
    if (code == 127) return BOOTLE_ERR_NOT_FOUND;
    return BOOTLE_ERR_GENERIC;
}

/* Limits for a child that parses suspect data: CPU time, address space, no files written, no core,
   no privilege gain, no network, and not root. Returns false if any step fails; the child must then not exec. */
#define EXEC_SANDBOX_CPU_SECONDS 60
#define EXEC_SANDBOX_MEMORY_BYTES (1024UL * 1024 * 1024)
#define EXEC_SANDBOX_UID 65534 /* nobody */
static bool exec_sandbox_child(void) {
    struct rlimit cpu = { EXEC_SANDBOX_CPU_SECONDS, EXEC_SANDBOX_CPU_SECONDS };
    struct rlimit mem = { EXEC_SANDBOX_MEMORY_BYTES, EXEC_SANDBOX_MEMORY_BYTES };
    struct rlimit none = { 0, 0 };
    if (setrlimit(RLIMIT_CPU, &cpu) != 0 || setrlimit(RLIMIT_AS, &mem) != 0 ||
        setrlimit(RLIMIT_FSIZE, &none) != 0 || setrlimit(RLIMIT_CORE, &none) != 0) return false;
    // Own empty network namespace (loopback down): a hostile parser cannot phone home. Needs root.
    if (geteuid() == 0 && syscall(SYS_unshare, CLONE_NEWNET) != 0) return false;
    if (geteuid() == 0 && (setgroups(0, NULL) != 0 || setgid(EXEC_SANDBOX_UID) != 0 ||
                           setuid(EXEC_SANDBOX_UID) != 0)) return false;
    return prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == 0;
}

static bootle_error_t exec_capture(const char *const argv[], const uint8_t *stdin_data, size_t stdin_len,
                                  uint8_t **out, size_t *out_len, size_t max_out, bool sandbox) {
    if (out) *out = NULL;
    if (out_len) *out_len = 0;
    if (!argv || !argv[0] || !out || !out_len || (!stdin_data && stdin_len > 0)) return BOOTLE_ERR_INVALID_ARG;

    int in_pfd[2], out_pfd[2];
    if (pipe2(in_pfd, O_CLOEXEC) != 0) return BOOTLE_ERR_IO;
    if (pipe2(out_pfd, O_CLOEXEC) != 0) {
        close(in_pfd[0]); close(in_pfd[1]);
        return BOOTLE_ERR_IO;
    }

    pid_t pid = fork();
    if (pid < 0) {
        close(in_pfd[0]); close(in_pfd[1]); close(out_pfd[0]); close(out_pfd[1]);
        return BOOTLE_ERR_GENERIC;
    }
    if (pid == 0) {
        if (dup2(in_pfd[0], STDIN_FILENO) < 0 || dup2(out_pfd[1], STDOUT_FILENO) < 0) _exit(126);
        close(in_pfd[0]); close(in_pfd[1]); close(out_pfd[0]); close(out_pfd[1]);
        int devnull = open("/dev/null", O_WRONLY);
        if (devnull >= 0) {
            dup2(devnull, STDERR_FILENO);
            if (devnull > STDERR_FILENO) close(devnull);
        }
        if (sandbox && !exec_sandbox_child()) _exit(126);
        execvp(argv[0], (char *const *)argv);
        _exit(127);
    }

    close(in_pfd[0]);
    close(out_pfd[1]);
    int wfd = in_pfd[1];
    int rfd = out_pfd[0];

    sigset_t old;
    sigpipe_block(&old);

    if (stdin_len == 0) {
        close(wfd);
        wfd = -1;
    } else {
        /* Non-blocking so a partial pipe never stalls us while the child waits for stdout to drain. */
        int fl = fcntl(wfd, F_GETFL);
        if (fl >= 0) fcntl(wfd, F_SETFL, fl | O_NONBLOCK);
    }

    size_t limit = max_out < SIZE_MAX ? max_out + 1 : SIZE_MAX;
    uint8_t *buf = NULL;
    size_t cap = 0, used = 0, woff = 0;
    bootle_error_t err = BOOTLE_OK;

    while (rfd >= 0) {
        struct pollfd pfds[2];
        nfds_t n = 0;
        pfds[n].fd = rfd; pfds[n].events = POLLIN; pfds[n].revents = 0; n++;
        if (wfd >= 0) { pfds[n].fd = wfd; pfds[n].events = POLLOUT; pfds[n].revents = 0; n++; }

        if (poll(pfds, n, -1) < 0) {
            if (errno == EINTR) continue;
            err = BOOTLE_ERR_IO;
            break;
        }

        if (wfd >= 0 && pfds[1].revents) {
            ssize_t w = (pfds[1].revents & POLLOUT) ? write(wfd, stdin_data + woff, stdin_len - woff) : -1;
            if (w > 0) woff += (size_t)w;
            /* Child stopped reading (EPIPE/POLLERR): stop feeding; its exit status decides the outcome. */
            if (woff == stdin_len || (w < 0 && errno != EINTR && errno != EAGAIN) || !(pfds[1].revents & POLLOUT)) {
                close(wfd);
                wfd = -1;
            }
        }

        if (pfds[0].revents) {
            if (used == cap) {
                size_t ncap = cap == 0 ? 65536 : (cap > limit / 2 ? limit : cap * 2);
                if (ncap > limit) ncap = limit;
                uint8_t *nb = (uint8_t *)realloc(buf, ncap);
                if (!nb) {
                    err = BOOTLE_ERR_OUT_OF_MEMORY;
                    break;
                }
                buf = nb;
                cap = ncap;
            }
            ssize_t r = read(rfd, buf + used, cap - used);
            if (r > 0) {
                used += (size_t)r;
                if (used > max_out) {
                    LOG_ERROR("'%s' output exceeds %zu byte limit; aborting (decompression bomb guard)", argv[0], max_out);
                    err = BOOTLE_ERR_CORRUPT_DATA;
                    break;
                }
            } else if (r == 0) {
                close(rfd);
                rfd = -1;
            } else if (errno != EINTR && errno != EAGAIN) {
                err = BOOTLE_ERR_IO;
                break;
            }
        }
    }

    if (wfd >= 0) close(wfd);
    if (rfd >= 0) close(rfd);
    if (err != BOOTLE_OK) kill(pid, SIGKILL);

    int status = 0;
    pid_t wr;
    do {
        wr = waitpid(pid, &status, 0);
    } while (wr < 0 && errno == EINTR);
    sigpipe_restore(&old);

    if (err == BOOTLE_OK) {
        if (wr < 0) err = BOOTLE_ERR_GENERIC;
        else if (WIFEXITED(status) && WEXITSTATUS(status) == 127) err = BOOTLE_ERR_NOT_FOUND;
        else if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) err = BOOTLE_ERR_CORRUPT_DATA;
    }
    if (err != BOOTLE_OK) {
        free(buf);
        return err;
    }
    *out = buf;
    *out_len = used;
    return BOOTLE_OK;
}

bootle_error_t disk_exec_capture(const char *const argv[], const uint8_t *stdin_data, size_t stdin_len,
                                uint8_t **out, size_t *out_len, size_t max_out) {
    return exec_capture(argv, stdin_data, stdin_len, out, out_len, max_out, true);
}

bootle_error_t disk_ensure_private_dir(const char *path) {
    if (!path || !path[0]) return BOOTLE_ERR_INVALID_ARG;
    if (mkdir(path, 0700) == 0) return BOOTLE_OK;
    if (errno != EEXIST) {
        LOG_ERROR("Failed to create directory '%s': %s", path, strerror(errno));
        return BOOTLE_ERR_IO;
    }
    struct stat st;
    if (lstat(path, &st) != 0) return BOOTLE_ERR_IO;
    if (!S_ISDIR(st.st_mode) || st.st_uid != geteuid() || (st.st_mode & (S_IWGRP | S_IWOTH))) {
        LOG_ERROR("Refusing unsafe directory '%s' (symlink, foreign owner or group/world-writable)", path);
        return BOOTLE_ERR_PERMISSION_DENIED;
    }
    return BOOTLE_OK;
}

bootle_error_t disk_ensure_report_dir(const char *path) {
    bootle_error_t err = disk_ensure_private_dir(path);
    if (err == BOOTLE_OK && chmod(path, 0755) != 0) err = BOOTLE_ERR_IO;
    return err;
}

bootle_error_t disk_resolve_in_root(const char *root, const char *rel, unsigned int type, char *out, size_t n) {
    if (!root || !rel || !out || n == 0) return BOOTLE_ERR_INVALID_ARG;
    out[0] = '\0';
    int rootfd = open(root, O_PATH | O_DIRECTORY | O_CLOEXEC);
    if (rootfd < 0) return errno == ENOENT ? BOOTLE_ERR_NOT_FOUND : BOOTLE_ERR_IO;
    struct open_how how = {.flags = O_PATH | O_CLOEXEC, .resolve = RESOLVE_IN_ROOT | RESOLVE_NO_MAGICLINKS};
    int fd = (int)syscall(SYS_openat2, rootfd, rel, &how, sizeof(how));
    int open_errno = errno;
    close(rootfd);
    if (fd < 0) return open_errno == ENOENT || open_errno == ENOTDIR ? BOOTLE_ERR_NOT_FOUND : BOOTLE_ERR_IO;
    bootle_error_t err = BOOTLE_OK;
    struct stat st;
    char link[64];
    snprintf(link, sizeof(link), "/proc/self/fd/%d", fd);
    if (fstat(fd, &st) != 0) err = BOOTLE_ERR_IO;
    else if (type && (st.st_mode & S_IFMT) != type) err = BOOTLE_ERR_CORRUPT_DATA;
    else {
        ssize_t len = readlink(link, out, n);
        if (len <= 0 || (size_t)len >= n) err = BOOTLE_ERR_IO;
        else out[len] = '\0';
    }
    close(fd);
    if (err != BOOTLE_OK) out[0] = '\0';
    return err;
}

static bool valid_mapper_name(const char *name) {
    size_t n = strlen(name);
    if (n == 0 || n > 63) return false;
    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char)name[i];
        if (!isalnum(c) && c != '_' && c != '-') return false;
    }
    return true;
}

bool disk_is_running_as_root(void) {
    return (geteuid() == 0);
}

const char *disk_format_size(uint64_t bytes, char *buf, size_t buf_size) {
    if (!buf || buf_size == 0) return "";

    const char *units[] = {"B", "KB", "MB", "GB", "TB", "PB"};
    int unit_idx = 0;
    double size = (double)bytes;

    while (size >= 1024.0 && unit_idx < 5) {
        size /= 1024.0;
        unit_idx++;
    }

    if (unit_idx == 0) {
        snprintf(buf, buf_size, "%llu B", (unsigned long long)bytes);
    } else {
        snprintf(buf, buf_size, "%.1f %s", size, units[unit_idx]);
    }
    return buf;
}

static void trim_trailing_spaces(char *str) {
    if (!str) return;
    int len = (int)strlen(str);
    while (len > 0 && isspace((unsigned char)str[len - 1])) {
        str[len - 1] = '\0';
        len--;
    }
}

bootle_error_t disk_probe_fs_magic(const char *dev_path, char *fs_buf, size_t fs_buf_size, char *label_buf, size_t label_buf_size) {
    if (!dev_path || !fs_buf || fs_buf_size == 0) return BOOTLE_ERR_INVALID_ARG;
    fs_buf[0] = '\0';
    if (label_buf && label_buf_size > 0) label_buf[0] = '\0';

    char full_dev[256];
    if (dev_path[0] == '/') {
        snprintf(full_dev, sizeof(full_dev), "%s", dev_path);
    } else {
        snprintf(full_dev, sizeof(full_dev), "/dev/%s", dev_path);
    }

    int fd = open(full_dev, O_RDONLY);
    if (fd < 0) {
        return BOOTLE_ERR_IO;
    }

    // LVM physical volume: "LABELONE" label in sector 1, type "LVM2 001" at byte 24 of it
    uint8_t sec1[32];
    if (pread(fd, sec1, sizeof(sec1), 512) == (ssize_t)sizeof(sec1) &&
        memcmp(sec1, "LABELONE", 8) == 0 && memcmp(&sec1[24], "LVM2 001", 8) == 0) {
        snprintf(fs_buf, fs_buf_size, "LVM2_member");
        if (label_buf && label_buf_size > 0) snprintf(label_buf, label_buf_size, "LVM Physical Volume");
        close(fd);
        return BOOTLE_OK;
    }

    // Linux md RAID member, superblock v1.1 (offset 0) or v1.2 (offset 4 KiB): magic 0xa92b4efc, set_name at 32.
    // shortcut: v0.90 and v1.0 keep the superblock at the end of the device and are not probed; add them if seen.
    for (off_t md_off = 0; md_off <= 4096; md_off += 4096) {
        uint8_t md[64];
        if (pread(fd, md, sizeof(md), md_off) == (ssize_t)sizeof(md) && memcmp(md, "\xfc\x4e\x2b\xa9", 4) == 0) {
            snprintf(fs_buf, fs_buf_size, "linux_raid_member");
            if (label_buf && label_buf_size > 0) snprintf(label_buf, label_buf_size, "%.32s", (const char *)&md[32]);
            close(fd);
            return BOOTLE_OK;
        }
    }

    // 1. Probe Sector 0 (512 bytes): LUKS, XFS, NTFS, FAT
    uint8_t sec0[512];
    ssize_t n0 = pread(fd, sec0, sizeof(sec0), 0);
    if (n0 == (ssize_t)sizeof(sec0)) {
        // Check LUKS / LUKS2 container magic at offset 0 ("LUKS\xba\xbe")
        if (memcmp(sec0, "LUKS\xba\xbe", 6) == 0) {
            uint16_t luks_ver = (uint16_t)(((uint16_t)sec0[6] << 8) | (uint16_t)sec0[7]);
            snprintf(fs_buf, fs_buf_size, "crypto_LUKS");
            if (label_buf && label_buf_size > 0) {
                snprintf(label_buf, label_buf_size, (luks_ver == 2) ? "Encrypted Volume (LUKS2)" : "Encrypted Volume (LUKS1)");
            }
            close(fd);
            return BOOTLE_OK;
        }

        // Check XFS at offset 0 ("XFSB")
        if (memcmp(sec0, "XFSB", 4) == 0) {
            snprintf(fs_buf, fs_buf_size, "xfs");
            if (label_buf && label_buf_size > 0) {
                snprintf(label_buf, label_buf_size, "%.12s", (const char *)&sec0[108]);
                trim_trailing_spaces(label_buf);
            }
            close(fd);
            return BOOTLE_OK;
        }

        // BitLocker replaces the NTFS OEM ID with "-FVE-FS-"; the volume cannot be read without its key.
        if (memcmp(&sec0[3], "-FVE-FS-", 8) == 0) {
            snprintf(fs_buf, fs_buf_size, "BitLocker");
            if (label_buf && label_buf_size > 0) snprintf(label_buf, label_buf_size, "Encrypted Volume (BitLocker)");
            close(fd);
            return BOOTLE_OK;
        }

        // Check NTFS at offset 3 ("NTFS    ")
        if (memcmp(&sec0[3], "NTFS    ", 8) == 0) {
            snprintf(fs_buf, fs_buf_size, "ntfs");
            close(fd);
            return BOOTLE_OK;
        }

        // Check FAT / VFAT
        if (sec0[510] == 0x55 && sec0[511] == 0xAA) {
            if (memcmp(&sec0[54], "FAT12   ", 8) == 0 || memcmp(&sec0[54], "FAT16   ", 8) == 0) {
                snprintf(fs_buf, fs_buf_size, "vfat");
                if (label_buf && label_buf_size > 0) {
                    snprintf(label_buf, label_buf_size, "%.11s", (const char *)&sec0[43]);
                    trim_trailing_spaces(label_buf);
                }
                close(fd);
                return BOOTLE_OK;
            }
            if (memcmp(&sec0[82], "FAT32   ", 8) == 0) {
                snprintf(fs_buf, fs_buf_size, "vfat");
                if (label_buf && label_buf_size > 0) {
                    snprintf(label_buf, label_buf_size, "%.11s", (const char *)&sec0[71]);
                    trim_trailing_spaces(label_buf);
                }
                close(fd);
                return BOOTLE_OK;
            }
        }
    }

    // 2. Probe Ext2 / Ext3 / Ext4 at offset 1024 (magic 0xEF53 at byte 56 inside superblock)
    uint8_t ext_sb[1024];
    ssize_t n_ext = pread(fd, ext_sb, sizeof(ext_sb), 1024);
    if (n_ext == (ssize_t)sizeof(ext_sb)) {
        uint16_t magic = (uint16_t)((uint16_t)ext_sb[56] | (uint16_t)((uint16_t)ext_sb[57] << 8));
        if (magic == 0xEF53) {
            snprintf(fs_buf, fs_buf_size, "ext4");
            if (label_buf && label_buf_size > 0) {
                snprintf(label_buf, label_buf_size, "%.16s", (const char *)&ext_sb[120]);
                trim_trailing_spaces(label_buf);
            }
            close(fd);
            return BOOTLE_OK;
        }
    }

    // 3. Probe ISO9660 at offset 32768 (32 KB, Volume Descriptor "CD001" at byte 1)
    uint8_t iso_buf[2048];
    ssize_t n_iso = pread(fd, iso_buf, sizeof(iso_buf), 32768);
    if (n_iso == (ssize_t)sizeof(iso_buf)) {
        if (memcmp(&iso_buf[1], "CD001", 5) == 0) {
            snprintf(fs_buf, fs_buf_size, "iso9660");
            if (label_buf && label_buf_size > 0) {
                snprintf(label_buf, label_buf_size, "%.32s", (const char *)&iso_buf[40]);
                trim_trailing_spaces(label_buf);
            }
            close(fd);
            return BOOTLE_OK;
        }
    }

    // 4. Probe Btrfs at offset 65536 (64 KB, magic "_BHRfS_M" at byte 64)
    uint8_t btrfs_sb[1024];
    ssize_t n_btrfs = pread(fd, btrfs_sb, sizeof(btrfs_sb), 65536);
    if (n_btrfs == (ssize_t)sizeof(btrfs_sb)) {
        if (memcmp(&btrfs_sb[64], "_BHRfS_M", 8) == 0) {
            snprintf(fs_buf, fs_buf_size, "btrfs");
            if (label_buf && label_buf_size > 0) {
                snprintf(label_buf, label_buf_size, "%.255s", (const char *)&btrfs_sb[299]);
                trim_trailing_spaces(label_buf);
            }
            close(fd);
            return BOOTLE_OK;
        }
    }

    close(fd);
    snprintf(fs_buf, fs_buf_size, "unknown");
    return BOOTLE_OK;
}

static void add_mock_partitions(disk_discovery_result_t *result) {
    if (!result) return;

    if (result->count < MAX_DISCOVERED_PARTITIONS) {
        disk_partition_t *p = &result->partitions[result->count++];
        snprintf(p->dev_path, sizeof(p->dev_path), "/dev/nvme0n1p2");
        snprintf(p->name, sizeof(p->name), "nvme0n1p2");
        p->size_bytes = 482575360ULL * 1024ULL;
        disk_format_size(p->size_bytes, p->size_str, sizeof(p->size_str));
        snprintf(p->fs_type, sizeof(p->fs_type), "ext4");
        snprintf(p->label, sizeof(p->label), "Ubuntu 22.04 LTS (Target)");
        snprintf(p->uuid, sizeof(p->uuid), "e4a2c1f9-90b1-4f8a-a92c-8123ef459a01");
        p->is_target = true;
        p->is_mounted_ro = false;
        p->is_removable = false;
    }

    if (result->count < MAX_DISCOVERED_PARTITIONS) {
        disk_partition_t *p = &result->partitions[result->count++];
        snprintf(p->dev_path, sizeof(p->dev_path), "/dev/nvme0n1p1");
        snprintf(p->name, sizeof(p->name), "nvme0n1p1");
        p->size_bytes = 999424ULL * 1024ULL;
        disk_format_size(p->size_bytes, p->size_str, sizeof(p->size_str));
        snprintf(p->fs_type, sizeof(p->fs_type), "vfat");
        snprintf(p->label, sizeof(p->label), "EFI System Partition");
        snprintf(p->uuid, sizeof(p->uuid), "B849-1A2E");
        p->is_target = false;
        p->is_mounted_ro = false;
        p->is_removable = false;
    }

    if (result->count < MAX_DISCOVERED_PARTITIONS) {
        disk_partition_t *p = &result->partitions[result->count++];
        snprintf(p->dev_path, sizeof(p->dev_path), "/dev/sda1");
        snprintf(p->name, sizeof(p->name), "sda1");
        p->size_bytes = 976760832ULL * 1024ULL;
        disk_format_size(p->size_bytes, p->size_str, sizeof(p->size_str));
        snprintf(p->fs_type, sizeof(p->fs_type), "ntfs");
        snprintf(p->label, sizeof(p->label), "Data Archive");
        snprintf(p->uuid, sizeof(p->uuid), "7A4C89E14C899723");
        p->is_target = false;
        p->is_mounted_ro = false;
        p->is_removable = false;
    }
}

bootle_error_t disk_discover_partitions(disk_discovery_result_t *result, bool include_mock) {
    if (!result) return BOOTLE_ERR_INVALID_ARG;
    memset(result, 0, sizeof(*result));

    FILE *fp = fopen("/proc/partitions", "r");
    if (!fp) {
        LOG_WARN("Unable to open /proc/partitions");
        if (include_mock) add_mock_partitions(result);
        return BOOTLE_OK;
    }

    char line[256];
    if (!fgets(line, sizeof(line), fp)) {
        fclose(fp);
        if (include_mock) add_mock_partitions(result);
        return BOOTLE_OK;
    }

    while (fgets(line, sizeof(line), fp) && result->count < MAX_DISCOVERED_PARTITIONS) {
        int major, minor;
        unsigned long long blocks;
        char name[32];

        if (sscanf(line, "%d %d %llu %31s", &major, &minor, &blocks, name) == 4) {
            if (strncmp(name, "loop", 4) == 0 || strncmp(name, "ram", 3) == 0) {
                continue;
            }

            disk_partition_t *p = &result->partitions[result->count];
            snprintf(p->name, sizeof(p->name), "%s", name);
            snprintf(p->dev_path, sizeof(p->dev_path), "/dev/%s", name);
            p->size_bytes = blocks * 1024ULL;
            disk_format_size(p->size_bytes, p->size_str, sizeof(p->size_str));

            // Direct Superblock Magic Probing
            char probed_fs[32] = {0};
            char probed_label[64] = {0};

            bootle_error_t probe_err = disk_probe_fs_magic(p->dev_path, probed_fs, sizeof(probed_fs), probed_label, sizeof(probed_label));
            if (probe_err == BOOTLE_OK) {
                snprintf(p->fs_type, sizeof(p->fs_type), "%s", probed_fs);
                if (probed_label[0] != '\0') {
                    snprintf(p->label, sizeof(p->label), "%s", probed_label);
                } else {
                    if (strcmp(probed_fs, "vfat") == 0) {
                        snprintf(p->label, sizeof(p->label), "EFI / System Volume");
                    } else if (strcmp(probed_fs, "ext4") == 0) {
                        snprintf(p->label, sizeof(p->label), "Linux Rootfs");
                    } else if (strcmp(probed_fs, "crypto_LUKS") == 0) {
                        snprintf(p->label, sizeof(p->label), "Encrypted Volume (LUKS)");
                    } else if (strcmp(probed_fs, "ntfs") == 0) {
                        snprintf(p->label, sizeof(p->label), "Windows (NTFS)");
                    } else if (strcmp(probed_fs, "xfs") == 0 || strcmp(probed_fs, "btrfs") == 0) {
                        snprintf(p->label, sizeof(p->label), "Linux Filesystem");
                    } else if (strcmp(probed_fs, "linux_raid_member") == 0) {
                        snprintf(p->label, sizeof(p->label), "Linux RAID member");
                    } else if (strcmp(probed_fs, "unknown") == 0) {
                        p->label[0] = '\0';
                    } else {
                        snprintf(p->label, sizeof(p->label), "Storage Volume");
                    }
                }

                if (strcmp(probed_fs, "ext4") == 0 || strcmp(probed_fs, "xfs") == 0 || strcmp(probed_fs, "btrfs") == 0 ||
                    strcmp(probed_fs, "crypto_LUKS") == 0 || strcmp(probed_fs, "ntfs") == 0 ||
                    strcmp(probed_fs, "BitLocker") == 0) {
                    p->is_target = true;
                }
            } else {
                // Device unreadable (e.g. non-root): name-based guess only for explicit pN partition suffixes
                size_t nlen = strlen(name);
                bool part_suffix = nlen >= 2 && name[nlen - 2] == 'p' && isdigit((unsigned char)name[nlen - 1]);
                if (strstr(name, "efi") || (part_suffix && name[nlen - 1] == '1')) {
                    snprintf(p->fs_type, sizeof(p->fs_type), "vfat");
                    snprintf(p->label, sizeof(p->label), "ESP / Boot");
                } else if (part_suffix && name[nlen - 1] == '2') {
                    snprintf(p->fs_type, sizeof(p->fs_type), "ext4");
                    snprintf(p->label, sizeof(p->label), "Linux Rootfs");
                    p->is_target = true;
                } else {
                    snprintf(p->fs_type, sizeof(p->fs_type), "unknown");
                    snprintf(p->label, sizeof(p->label), "Storage Volume");
                }
            }

            p->is_mounted_ro = false;
            result->count++;
        }
    }

    fclose(fp);

    // Bootle's own stick is not evidence: keep it out of the default target choice (-t can still name it).
    char boot_disk[PATH_MAX];
    if (persistence_find_boot_disk("/proc/self/mountinfo", "/sys", boot_disk, sizeof(boot_disk)) == BOOTLE_OK) {
        size_t blen = strlen(boot_disk);
        for (int i = 0; i < result->count; i++) {
            disk_partition_t *p = &result->partitions[i];
            char link[PATH_MAX], real[PATH_MAX];
            snprintf(link, sizeof(link), "/sys/class/block/%s", p->name);
            if (!realpath(link, real) || strncmp(real, boot_disk, blen) != 0 || (real[blen] != '/' && real[blen] != '\0'))
                continue;
            p->is_boot_media = true;
            p->is_target = false;
            snprintf(p->label, sizeof(p->label), "Bootle runs from here");
        }
    }

    if (include_mock) add_mock_partitions(result);

    // Guarantee default target selection
    if (result->count > 0) {
        bool has_target = false;
        int largest_idx = -1;
        uint64_t max_size = 0;
        for (int i = 0; i < result->count; i++) {
            if (result->partitions[i].is_target) {
                has_target = true;
                break;
            }
            if (!result->partitions[i].is_boot_media && result->partitions[i].size_bytes > max_size) {
                max_size = result->partitions[i].size_bytes;
                largest_idx = i;
            }
        }
        if (!has_target && largest_idx >= 0) {
            result->partitions[largest_idx].is_target = true;
        }
    }

    LOG_INFO("Discovered %d storage block devices/partitions", result->count);
    return BOOTLE_OK;
}

/* Journal/log replay options: a journaled fs must never be mounted without these. */
static const char *fs_noreplay_opts(const char *fs) {
    if (strcmp(fs, "ext4") == 0 || strcmp(fs, "ext3") == 0) return "noload";
    if (strcmp(fs, "xfs") == 0) return "norecovery";
    if (strcmp(fs, "btrfs") == 0) return "nologreplay";
    return NULL;
}

static void build_dev_path(const char *dev_path, char *out, size_t out_size) {
    if (dev_path[0] == '/') {
        snprintf(out, out_size, "%.255s", dev_path);
    } else {
        snprintf(out, out_size, "/dev/%.250s", dev_path);
    }
}

bootle_error_t disk_set_block_ro(const char *dev) {
    if (!dev) return BOOTLE_ERR_INVALID_ARG;
    int fd = open(dev, O_RDONLY | O_CLOEXEC);
    int one = 1;
    if (fd < 0 || ioctl(fd, BLKROSET, &one) != 0) {
        LOG_ERROR("Failed to set block device %s read-only (BLKROSET): %s", dev, strerror(errno));
        if (fd >= 0) close(fd);
        return BOOTLE_ERR_IO;
    }
    close(fd);
    return BOOTLE_OK;
}

bootle_error_t disk_mount_ro(const char *dev_path, const char *mount_point, const char *fs_type) {
    if (!dev_path || !mount_point) return BOOTLE_ERR_INVALID_ARG;

    char full_dev[256];
    build_dev_path(dev_path, full_dev, sizeof(full_dev));

    LOG_INFO("Attempting forensic read-only mount: %s -> %s", full_dev, mount_point);

    if (!disk_is_running_as_root()) {
        LOG_ERROR("Read-only mount of %s requires root privileges", full_dev);
        return BOOTLE_ERR_PERMISSION_DENIED;
    }

    bootle_error_t dir_err = disk_ensure_private_dir(mount_point);
    if (dir_err != BOOTLE_OK) return dir_err;

    // Block-level RO flag: MS_RDONLY alone does not stop the kernel writing to the evidence device.
    if (disk_set_block_ro(full_dev) != BOOTLE_OK) return BOOTLE_ERR_IO;

    unsigned long flags = MS_RDONLY | MS_NODEV | MS_NOEXEC | MS_NOSUID;

    // If specific filesystem requested
    bool want_ntfs = false;
    if (fs_type && strlen(fs_type) > 0 && strcmp(fs_type, "unknown") != 0) {
        want_ntfs = strcmp(fs_type, "ntfs") == 0 || strcmp(fs_type, "ntfs3") == 0 || strcmp(fs_type, "ntfs-3g") == 0;
        if (strcmp(fs_type, "ntfs-3g") != 0 &&
            mount(full_dev, mount_point, fs_type, flags, fs_noreplay_opts(fs_type)) == 0) {
            LOG_INFO("Successfully mounted %s at %s (%s) strictly READ-ONLY", full_dev, mount_point, fs_type);
            return BOOTLE_OK;
        }
    }

    // Try common filesystems for unknown/auto detection
    // ntfs3 is the in-kernel NTFS driver; "ntfs" only names it on Linux 6.9 and later.
    const char *candidate_fs[] = {"ext4", "vfat", "ntfs3", "ntfs", "iso9660", "btrfs", "xfs"};
    size_t num_fs = sizeof(candidate_fs) / sizeof(candidate_fs[0]);

    // Keep the kernel's error for the filesystem the superblock names: the last candidate's errno says nothing.
    char probed[32] = "";
    if (disk_probe_fs_magic(full_dev, probed, sizeof(probed), NULL, 0) != BOOTLE_OK) probed[0] = '\0';
    bool probed_ntfs = strcmp(probed, "ntfs") == 0;
    if (probed_ntfs) snprintf(probed, sizeof(probed), "ntfs3");
    int probed_errno = 0;
    for (size_t i = 0; i < num_fs; i++) {
        if (mount(full_dev, mount_point, candidate_fs[i], flags, fs_noreplay_opts(candidate_fs[i])) == 0) {
            LOG_INFO("Successfully mounted %s at %s (%s) strictly READ-ONLY", full_dev, mount_point, candidate_fs[i]);
            return BOOTLE_OK;
        }
        if (strcmp(candidate_fs[i], probed) == 0) probed_errno = errno;
    }

    // Debian 12's kernel disables CONFIG_NTFS3_FS (ENODEV): fall back to FUSE ntfs-3g strictly read-only.
    // BLKROSET is already active on full_dev, and norecover refuses journal replay even on dirty volumes.
    if (probed_ntfs || want_ntfs) {
        const char *const argv[] = {"ntfs-3g", "-o", "ro,nodev,noexec,nosuid,norecover", full_dev, mount_point, NULL};
        int status = -1;
        if (disk_exec_argv(argv, NULL, 0, &status) == BOOTLE_OK && status == 0) {
            LOG_INFO("Successfully mounted %s at %s (ntfs-3g) strictly READ-ONLY", full_dev, mount_point);
            return BOOTLE_OK;
        }
        if (status != 127 && probed_errno == ENODEV) probed_errno = EIO;
    }

    // If all fail, the disk is an unformatted or raw partition table (e.g. fresh VM disk)
    if (probed_errno) LOG_WARN("%s: %s mount failed: %s", full_dev, probed, strerror(probed_errno));
    LOG_WARN("%s could not be mounted read-only (no supported filesystem). Direct raw sector inspection is still possible.", full_dev);
    errno = probed_errno;
    return BOOTLE_ERR_MOUNT_FAILED;
}

bootle_error_t disk_unmount(const char *mount_point) {
    if (!mount_point) return BOOTLE_ERR_INVALID_ARG;

    LOG_INFO("Unmounting %s...", mount_point);

    if (!disk_is_running_as_root()) {
        LOG_ERROR("Unmount of %s requires root privileges", mount_point);
        return BOOTLE_ERR_PERMISSION_DENIED;
    }

    if (umount2(mount_point, MNT_DETACH) != 0) {
        LOG_ERROR("Failed to unmount %s: %s", mount_point, strerror(errno));
        return BOOTLE_ERR_IO;
    }

    LOG_INFO("Cleanly unmounted %s", mount_point);
    return BOOTLE_OK;
}

bootle_error_t disk_luks_open_ro(const char *dev_path, const char *mapper_name, const char *passphrase) {
    if (!dev_path || !mapper_name) return BOOTLE_ERR_INVALID_ARG;
    if (!valid_mapper_name(mapper_name)) {
        LOG_ERROR("Invalid LUKS mapper name (allowed: [A-Za-z0-9_-]{1,63})");
        return BOOTLE_ERR_INVALID_ARG;
    }

    char full_dev[256];
    build_dev_path(dev_path, full_dev, sizeof(full_dev));

    LOG_INFO("Attempting forensic read-only LUKS open: %s -> /dev/mapper/%s", full_dev, mapper_name);

    if (!disk_is_running_as_root()) {
        LOG_ERROR("LUKS unlock of %s requires root privileges", full_dev);
        return BOOTLE_ERR_PERMISSION_DENIED;
    }

    const char *pass = passphrase ? passphrase : "";
    // cryptsetup opens BitLocker (BITLK) with its password or 48-digit recovery key, but only when told the type.
    char fs[32] = "";
    bool bitlk = disk_probe_fs_magic(full_dev, fs, sizeof(fs), NULL, 0) == BOOTLE_OK && strcmp(fs, "BitLocker") == 0;
    const char *const argv[] = {"cryptsetup", "open", "--readonly", "--key-file=-", "--type", bitlk ? "bitlk" : "luks",
                                full_dev, mapper_name, NULL};
    int status = -1;
    bootle_error_t err = disk_exec_argv(argv, pass, strlen(pass), &status);
    if (err == BOOTLE_OK) {
        LOG_INFO("Successfully unlocked LUKS volume '%s' as /dev/mapper/%s (READ-ONLY)", full_dev, mapper_name);
        return BOOTLE_OK;
    }
    if (err == BOOTLE_ERR_GENERIC && status == 2) {
        LOG_ERROR("Failed to unlock LUKS volume '%s': Invalid passphrase", full_dev);
        return BOOTLE_ERR_PERMISSION_DENIED;
    }
    LOG_ERROR("Failed to unlock LUKS volume '%s' (cryptsetup exit %d)", full_dev, status);
    return BOOTLE_ERR_IO;
}

bootle_error_t disk_luks_close(const char *mapper_name) {
    if (!mapper_name) return BOOTLE_ERR_INVALID_ARG;
    if (!valid_mapper_name(mapper_name)) return BOOTLE_ERR_INVALID_ARG;

    LOG_INFO("Closing LUKS mapper device /dev/mapper/%s...", mapper_name);

    if (!disk_is_running_as_root()) {
        LOG_ERROR("Closing LUKS mapper %s requires root privileges", mapper_name);
        return BOOTLE_ERR_PERMISSION_DENIED;
    }

    const char *const argv[] = {"cryptsetup", "close", mapper_name, NULL};
    if (disk_exec_argv(argv, NULL, 0, NULL) != BOOTLE_OK) {
        LOG_WARN("Failed to close LUKS mapper device '%s'", mapper_name);
        return BOOTLE_ERR_IO;
    }

    return BOOTLE_OK;
}

/* Run an LVM report command as root (it must open the PV) and return its output, NUL-terminated. */
static char *lvm_report(const char *const argv[]) {
    uint8_t *raw = NULL;
    size_t len = 0;
    if (exec_capture(argv, NULL, 0, &raw, &len, 64 * 1024, false) != BOOTLE_OK) return NULL;
    char *txt = (char *)realloc(raw, len + 1);
    if (!txt) { free(raw); return NULL; }
    txt[len] = '\0';
    return txt;
}

int disk_lvm_parse_paths(char *out, char paths[][128], int max) {
    if (!out || !paths || max <= 0) return -1;
    int n = 0;
    for (char *save = NULL, *tok = strtok_r(out, " \t\n", &save); tok; tok = strtok_r(NULL, " \t\n", &save)) {
        /* "[unknown]" (a missing PV) and anything not under /dev or too long to copy is rejected. */
        if (strncmp(tok, "/dev/", 5) != 0 || strlen(tok) >= 128 || strstr(tok, "/../")) return -1;
        if (n < max) snprintf(paths[n], 128, "%s", tok);
        n++;
    }
    return n;
}

int disk_lvm_activate_ro(const char *pv_dev, char lv_paths[][128], int max) {
    if (!pv_dev || !lv_paths || max <= 0) return -1;
    if (!disk_is_running_as_root()) {
        LOG_ERROR("LVM activation of %s requires root privileges", pv_dev);
        return -1;
    }

    /* Lock pv_dev before any LVM tool opens it. */
    if (disk_set_block_ro(pv_dev) != BOOTLE_OK) {
        LOG_ERROR("Refusing LVM activation: %s could not be locked read-only", pv_dev);
        return -1;
    }

    const char *const pvs[] = {"pvs", "--noheadings", "-o", "vg_name", pv_dev, NULL};
    char *out = lvm_report(pvs);
    char vg[128] = "";
    if (out) sscanf(out, " %127s", vg);
    free(out);
    /* LVM's own VG name charset; anything else would break the --config string below. */
    if (!vg[0] || strspn(vg, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+_.-") != strlen(vg)) {
        LOG_ERROR("No volume group found on %s", pv_dev);
        return -1;
    }

    /* Lock every PV of the VG at the block level before activation: vgchange can otherwise write
     * metadata (e.g. a repair or commit) to an evidence device. */
    const char *const vgs[] = {"vgs", "--noheadings", "-o", "pv_name", vg, NULL};
    out = lvm_report(vgs);
    char pv_paths[64][128];
    int npv = out ? disk_lvm_parse_paths(out, pv_paths, 64) : -1;
    free(out);
    if (npv <= 0 || npv > 64) {
        LOG_ERROR("Refusing to activate volume group %s: its physical volumes could not be listed", vg);
        return -1;
    }
    for (int i = 0; i < npv; i++) {
        if (disk_set_block_ro(pv_paths[i]) != BOOTLE_OK) {
            LOG_ERROR("Refusing to activate volume group %s: PV %s could not be locked read-only", vg, pv_paths[i]);
            return -1;
        }
    }

    /* read_only_volume_list makes every LV of the VG a read-only device-mapper table. */
    char cfg[192];
    snprintf(cfg, sizeof(cfg), "activation { read_only_volume_list = [ \"%s\" ] }", vg);
    const char *const act[] = {"vgchange", "-ay", "--config", cfg, vg, NULL};
    if (disk_exec_argv(act, NULL, 0, NULL) != BOOTLE_OK) {
        LOG_ERROR("Failed to activate volume group %s read-only", vg);
        return -1;
    }

    const char *const lvs[] = {"lvs", "--noheadings", "-o", "lv_path", vg, NULL};
    out = lvm_report(lvs);
    int found = out ? disk_lvm_parse_paths(out, lv_paths, max) : 0;
    free(out);
    if (found > max) found = max;
    /* Belt and braces over read_only_volume_list: an LV that cannot be locked is not handed out. */
    int n = 0;
    for (int i = 0; i < found; i++) {
        if (disk_set_block_ro(lv_paths[i]) != BOOTLE_OK) {
            LOG_WARN("Skipping logical volume %s: could not be locked read-only", lv_paths[i]);
            continue;
        }
        if (n != i) memcpy(lv_paths[n], lv_paths[i], 128);
        n++;
    }
    LOG_INFO("Activated volume group %s read-only: %d logical volume(s)", vg, n);
    return n;
}

bool disk_is_md_device(const char *dev) {
    if (!dev || strncmp(dev, "/dev/md", 7) != 0) return false;
    const char *p = dev + 7;
    size_t d = strspn(p, "0123456789");
    if (d == 0) return false;
    p += d;
    if (*p == 'p') {
        p++;
        d = strspn(p, "0123456789");
        if (d == 0) return false;
        p += d;
    }
    return *p == '\0';
}

bootle_error_t disk_mdadm_parse_uuid(const char *out, char *uuid, size_t size) {
    if (!out || !uuid || size < MDADM_UUID_LEN + 1) return BOOTLE_ERR_INVALID_ARG;
    const char *v = strstr(out, "MD_UUID=");
    if (!v || (v != out && v[-1] != '\n')) return BOOTLE_ERR_CORRUPT_DATA;
    v += 8;
    /* "a1b2c3d4:e5f60718:293a4b5c:6d7e8f90": 4 groups of 8 hex digits, nothing else (it ends up in argv). */
    for (size_t i = 0; i < MDADM_UUID_LEN; i++) {
        bool colon = i == 8 || i == 17 || i == 26;
        if (colon ? v[i] != ':' : !((v[i] >= '0' && v[i] <= '9') || (v[i] >= 'a' && v[i] <= 'f')))
            return BOOTLE_ERR_CORRUPT_DATA;
    }
    if (v[MDADM_UUID_LEN] != '\0' && v[MDADM_UUID_LEN] != '\n') return BOOTLE_ERR_CORRUPT_DATA;
    memcpy(uuid, v, MDADM_UUID_LEN);
    uuid[MDADM_UUID_LEN] = '\0';
    return BOOTLE_OK;
}

/* Array UUID of an md member via `mdadm --examine` (opens the member O_RDONLY and never writes). */
static bool mdadm_member_uuid(const char *dev, char uuid[MDADM_UUID_LEN + 1]) {
    const char *const ex[] = {"mdadm", "--examine", "--export", dev, NULL};
    char *out = lvm_report(ex);
    bool ok = out && disk_mdadm_parse_uuid(out, uuid, MDADM_UUID_LEN + 1) == BOOTLE_OK;
    free(out);
    return ok;
}

bootle_error_t disk_mdadm_assemble_ro(const char *member_dev, char *md_path, size_t md_path_size) {
    if (!member_dev || !md_path || md_path_size < 128) return BOOTLE_ERR_INVALID_ARG;
    if (!disk_is_running_as_root()) {
        LOG_ERROR("RAID assembly of %s requires root privileges", member_dev);
        return BOOTLE_ERR_PERMISSION_DENIED;
    }
    /* Lock the member before any mdadm process opens it. */
    if (disk_set_block_ro(member_dev) != BOOTLE_OK) {
        LOG_ERROR("Refusing RAID assembly: %s could not be locked read-only", member_dev);
        return BOOTLE_ERR_IO;
    }
    char uuid[MDADM_UUID_LEN + 1];
    if (!mdadm_member_uuid(member_dev, uuid)) {
        LOG_ERROR("No RAID superblock found on %s", member_dev);
        return BOOTLE_ERR_NOT_FOUND;
    }

    /* Every member of this array is locked with BLKROSET first: assembly can otherwise update superblocks. */
    char members[MDADM_MAX_MEMBERS][128];
    int nmem = 0;
    FILE *fp = fopen("/proc/partitions", "r");
    if (!fp) return BOOTLE_ERR_IO;
    char line[256];
    bool fail = !fgets(line, sizeof(line), fp);
    while (!fail && fgets(line, sizeof(line), fp)) {
        int major, minor;
        unsigned long long blocks;
        char name[32], dev[64], fs[32] = "", u[MDADM_UUID_LEN + 1];
        if (sscanf(line, "%d %d %llu %31s", &major, &minor, &blocks, name) != 4 || strncmp(name, "md", 2) == 0 ||
            strncmp(name, "loop", 4) == 0 || strncmp(name, "ram", 3) == 0) continue;
        snprintf(dev, sizeof(dev), "/dev/%s", name);
        if (disk_probe_fs_magic(dev, fs, sizeof(fs), NULL, 0) != BOOTLE_OK || strcmp(fs, "linux_raid_member") != 0 ||
            !mdadm_member_uuid(dev, u) || strcmp(u, uuid) != 0) continue;
        if (nmem >= MDADM_MAX_MEMBERS || disk_set_block_ro(dev) != BOOTLE_OK) {
            LOG_ERROR("Refusing RAID assembly: member %s could not be locked read-only", dev);
            fail = true;
        } else {
            snprintf(members[nmem++], 128, "%s", dev);
        }
    }
    fclose(fp);
    if (fail || nmem == 0) return nmem == 0 && !fail ? BOOTLE_ERR_NOT_FOUND : BOOTLE_ERR_IO;

    /* --readonly: no writes, resync, recovery or reshape. --no-degraded: a partial array is not started. */
    char name[40];
    snprintf(name, sizeof(name), "/dev/md/bootle_%.8s", uuid);
    const char *argv[MDADM_MAX_MEMBERS + 6] = {"mdadm", "--assemble", "--readonly", "--no-degraded", name};
    for (int i = 0; i < nmem; i++) argv[5 + i] = members[i];
    argv[5 + nmem] = NULL;
    if (disk_exec_argv(argv, NULL, 0, NULL) != BOOTLE_OK) {
        LOG_ERROR("Failed to assemble RAID array %s read-only (missing members?)", uuid);
        return BOOTLE_ERR_IO;
    }

    char real[PATH_MAX];
    if (!realpath(name, real) || !disk_is_md_device(real) || strlen(real) >= 128 || disk_set_block_ro(real) != BOOTLE_OK) {
        LOG_ERROR("Assembled RAID array %s could not be locked read-only; not using it", name);
        return BOOTLE_ERR_IO;
    }
    snprintf(md_path, md_path_size, "%s", real);
    LOG_INFO("Assembled RAID array %s read-only from %d member(s) as %s", uuid, nmem, real);
    return BOOTLE_OK;
}

/* ---- ESP discovery (GPT / MBR) ---- */

static const uint8_t ESP_TYPE_GUID[16] = {0x28, 0x73, 0x2A, 0xC1, 0x1F, 0xF8, 0xD2, 0x11,
                                          0xBA, 0x4B, 0x00, 0xA0, 0xC9, 0x3E, 0xC9, 0x3B};
#define GPT_MAX_ENTRIES   1024u
#define GPT_MAX_READ      (1024u * 1024u)

static uint32_t esp_crc32(const uint8_t *p, size_t len) {
    return ~crc32_update(0xFFFFFFFFu, p, len);
}

static uint32_t rd_le32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static uint64_t rd_le64(const uint8_t *p) {
    return (uint64_t)rd_le32(p) | ((uint64_t)rd_le32(p + 4) << 32);
}

static bool has_gpt_sig(const uint8_t *buf, size_t len, uint32_t ss) {
    return ss >= 512 && len >= (size_t)ss * 2 && memcmp(buf + ss, "EFI PART", 8) == 0;
}

/* Validates the GPT header at LBA 1 and returns entry-array location; does not need the array itself. */
static bootle_error_t gpt_header(const uint8_t *buf, uint32_t ss, uint64_t *arr_off, uint32_t *count, uint32_t *esize) {
    const uint8_t *h = buf + ss;
    uint32_t hsize = rd_le32(h + 12);
    if (hsize < 92 || hsize > ss) return BOOTLE_ERR_CORRUPT_DATA;
    /* CRC of the header with its own CRC field (bytes 16..19) taken as zero. */
    static const uint8_t zero_crc[4];
    uint32_t crc = crc32_update(0xFFFFFFFFu, h, 16);
    crc = crc32_update(crc, zero_crc, sizeof(zero_crc));
    crc = ~crc32_update(crc, h + 20, hsize - 20);
    if (crc != rd_le32(h + 16)) return BOOTLE_ERR_CORRUPT_DATA;
    uint64_t lba = rd_le64(h + 72);
    *count = rd_le32(h + 80);
    *esize = rd_le32(h + 84);
    if (*count > GPT_MAX_ENTRIES || *esize < 128 || *esize % 8 != 0 || *esize > 4096) return BOOTLE_ERR_CORRUPT_DATA;
    if (lba > GPT_MAX_READ / ss) return BOOTLE_ERR_CORRUPT_DATA;
    *arr_off = lba * ss;
    return BOOTLE_OK;
}

bootle_error_t disk_parse_esp_partitions(const uint8_t *buf, size_t len, uint32_t sector_size,
                                        uint32_t *part_numbers, int max, int *n) {
    if (!buf || !part_numbers || !n || max < 0 || sector_size < 512 || sector_size > 65536) return BOOTLE_ERR_INVALID_ARG;
    *n = 0;
    if (has_gpt_sig(buf, len, sector_size)) {
        uint64_t off;
        uint32_t count, esize;
        bootle_error_t err = gpt_header(buf, sector_size, &off, &count, &esize);
        if (err != BOOTLE_OK) return err;
        size_t arr = (size_t)count * esize;
        if (off > len || arr > len - (size_t)off) return BOOTLE_ERR_CORRUPT_DATA;
        const uint8_t *e = buf + off;
        if (esp_crc32(e, arr) != rd_le32(buf + sector_size + 88)) return BOOTLE_ERR_CORRUPT_DATA;
        for (uint32_t i = 0; i < count && *n < max; i++) {
            if (memcmp(e + (size_t)i * esize, ESP_TYPE_GUID, 16) == 0) part_numbers[(*n)++] = i + 1;
        }
        return BOOTLE_OK;
    }
    if (len < 512 || buf[510] != 0x55 || buf[511] != 0xAA) return BOOTLE_OK;
    for (uint32_t i = 0; i < 4; i++) {
        uint8_t type = buf[446 + 16 * i + 4];
        if (type == 0xEE) { *n = 0; return BOOTLE_ERR_CORRUPT_DATA; }
        if (type == 0xEF && *n < max) part_numbers[(*n)++] = i + 1;
    }
    return BOOTLE_OK;
}

bootle_error_t disk_find_esp_partitions(const char *disk_path, uint32_t *part_numbers, int max, int *n) {
    if (!disk_path || !part_numbers || !n || max < 0) return BOOTLE_ERR_INVALID_ARG;
    *n = 0;
    int fd = open(disk_path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        if (errno == EACCES || errno == EPERM) return BOOTLE_ERR_PERMISSION_DENIED;
        if (errno == ENOENT || errno == ENOTDIR) return BOOTLE_ERR_NOT_FOUND;
        return BOOTLE_ERR_IO;
    }
    uint32_t ss = 0;
    struct stat st;
    int bss = 0;
    if (fstat(fd, &st) == 0 && S_ISBLK(st.st_mode) && ioctl(fd, BLKSSZGET, &bss) == 0 && bss >= 512 && bss <= 65536)
        ss = (uint32_t)bss;

    /* Probe LBA 0..1 at the known size, else at 512 then 4096 (images have no BLKSSZGET). */
    uint8_t *buf = malloc(GPT_MAX_READ);
    if (!buf) { close(fd); return BOOTLE_ERR_OUT_OF_MEMORY; }
    ssize_t got = pread(fd, buf, 8192, 0);
    if (got < 0) { free(buf); close(fd); return BOOTLE_ERR_IO; }
    size_t len = (size_t)got;
    if (ss == 0) ss = (!has_gpt_sig(buf, len, 512) && has_gpt_sig(buf, len, 4096)) ? 4096 : 512;
    if (len > (size_t)ss * 2) len = (size_t)ss * 2;

    bootle_error_t err = BOOTLE_OK;
    if (has_gpt_sig(buf, len, ss)) {
        uint64_t off;
        uint32_t count, esize;
        err = gpt_header(buf, ss, &off, &count, &esize);
        if (err == BOOTLE_OK) {
            uint64_t need = off + (uint64_t)count * esize;
            if (need > GPT_MAX_READ) {
                err = BOOTLE_ERR_CORRUPT_DATA;
            } else if (need > len) {
                got = pread(fd, buf + len, (size_t)need - len, (off_t)len);
                if (got < 0) err = BOOTLE_ERR_IO;
                else len += (size_t)got;
            }
        }
    }
    if (err == BOOTLE_OK) err = disk_parse_esp_partitions(buf, len, ss, part_numbers, max, n);
    free(buf);
    close(fd);
    return err;
}

/* "/dev/<name>" -> name, rejecting path tricks. */
static bootle_error_t dev_name(const char *dev, const char **name) {
    if (!dev || strncmp(dev, "/dev/", 5) != 0) return BOOTLE_ERR_INVALID_ARG;
    const char *nm = dev + 5;
    if (*nm == '\0' || strchr(nm, '/') || strstr(nm, "..")) return BOOTLE_ERR_INVALID_ARG;
    *name = nm;
    return BOOTLE_OK;
}

static bool read_partition_number(const char *dir, uint32_t *num) {
    char p[PATH_MAX];
    if (snprintf(p, sizeof(p), "%s/partition", dir) >= (int)sizeof(p)) return false;
    FILE *f = fopen(p, "re");
    if (!f) return false;
    unsigned long v = 0;
    int ok = fscanf(f, "%lu", &v);
    fclose(f);
    if (ok != 1 || v > UINT32_MAX) return false;
    *num = (uint32_t)v;
    return true;
}

/* The one device under a device-mapper node (/sys/class/block/dm-0/slaves/nvme0n1p5), else false. */
static bool dm_single_slave(const char *sysdir, char *out, size_t out_size) {
    char p[PATH_MAX];
    if (snprintf(p, sizeof(p), "%s/slaves", sysdir) >= (int)sizeof(p)) return false;
    DIR *d = opendir(p);
    if (!d) return false;
    int count = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] == '.') continue;
        if (++count == 1 && snprintf(out, out_size, "/dev/%s", de->d_name) >= (int)out_size) count = 2;
    }
    closedir(d);
    return count == 1;
}

bootle_error_t disk_partition_parent(const char *part_dev, char *parent, size_t parent_size) {
    // A path outside /dev (e.g. a disk image file) has no sysfs entry: it is a whole disk, not a partition.
    if (part_dev && strncmp(part_dev, "/dev/", 5) != 0) return BOOTLE_ERR_NOT_FOUND;
    if (!parent || parent_size == 0) return BOOTLE_ERR_INVALID_ARG;
    // /dev/mapper/name links to /dev/dm-N, the name sysfs knows.
    char dev[PATH_MAX], real[PATH_MAX];
    snprintf(dev, sizeof(dev), "%s", part_dev ? part_dev : "");
    if (part_dev && realpath(part_dev, real) && strncmp(real, "/dev/", 5) == 0) snprintf(dev, sizeof(dev), "%s", real);
    // An unlocked LUKS target (dm-crypt) sits on one partition: walk down to it, then to its disk.
    for (int depth = 0; depth < 4; depth++) {
        const char *nm;
        bootle_error_t err = dev_name(dev, &nm);
        if (err != BOOTLE_OK) return err;
        char link[PATH_MAX], resolved[PATH_MAX];
        if (snprintf(link, sizeof(link), "/sys/class/block/%s", nm) >= (int)sizeof(link)) return BOOTLE_ERR_INVALID_ARG;
        if (!realpath(link, resolved)) return BOOTLE_ERR_NOT_FOUND;
        uint32_t num;
        if (!read_partition_number(resolved, &num)) {
            char slave[PATH_MAX];
            if (!dm_single_slave(resolved, slave, sizeof(slave))) {
                if (depth == 0) return BOOTLE_ERR_NOT_FOUND;
                // dm-crypt straight on a whole disk: that disk is the parent.
                return snprintf(parent, parent_size, "%s", dev) >= (int)parent_size ? BOOTLE_ERR_INVALID_ARG : BOOTLE_OK;
            }
            snprintf(dev, sizeof(dev), "%s", slave);
            continue;
        }
        char *slash = strrchr(resolved, '/');
        if (!slash || slash == resolved) return BOOTLE_ERR_NOT_FOUND;
        *slash = '\0';
        const char *pname = strrchr(resolved, '/');
        pname = pname ? pname + 1 : resolved;
        if (*pname == '\0') return BOOTLE_ERR_NOT_FOUND;
        if (snprintf(parent, parent_size, "/dev/%s", pname) >= (int)parent_size) return BOOTLE_ERR_INVALID_ARG;
        return BOOTLE_OK;
    }
    return BOOTLE_ERR_NOT_FOUND;
}

bootle_error_t disk_partition_by_number(const char *disk_dev, uint32_t number, char *out, size_t out_size) {
    const char *nm;
    bootle_error_t err = dev_name(disk_dev, &nm);
    if (err != BOOTLE_OK) return err;
    if (!out || out_size == 0) return BOOTLE_ERR_INVALID_ARG;
    char dir[PATH_MAX];
    if (snprintf(dir, sizeof(dir), "/sys/class/block/%s", nm) >= (int)sizeof(dir)) return BOOTLE_ERR_INVALID_ARG;
    DIR *d = opendir(dir);
    if (!d) return BOOTLE_ERR_NOT_FOUND;
    err = BOOTLE_ERR_NOT_FOUND;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] == '.') continue;
        char child[PATH_MAX];
        uint32_t num;
        if (snprintf(child, sizeof(child), "%s/%s", dir, de->d_name) >= (int)sizeof(child)) continue;
        if (read_partition_number(child, &num) && num == number) {
            err = snprintf(out, out_size, "/dev/%s", de->d_name) >= (int)out_size ? BOOTLE_ERR_INVALID_ARG : BOOTLE_OK;
            break;
        }
    }
    closedir(d);
    return err;
}
