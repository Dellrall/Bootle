/**
 * @file health_map.c
 * @brief Block health maps for bootle-gui: a read-only disk surface scan and a userspace RAM pattern test.
 */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE
#endif

#include "health_map.h"
#include "crypto_utils.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <linux/fs.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define SUB_BLOCK 4096u
#define FULL_CHUNK (1024u * 1024u)

static const char *const status_name[] = {"ok", "slow", "dead", "skipped", "reserved"};

static double now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec * 1000.0 + (double)ts.tv_nsec / 1e6;
}

/* Cell i of n equal cells over size bytes; the first size % n cells are one byte longer. No size*i overflow. */
static void cell_span(uint64_t size, unsigned n, unsigned i, uint64_t *off, uint64_t *len) {
    uint64_t base = size / n, rem = size % n;
    *off = base * i + (i < rem ? i : rem);
    *len = base + (i < rem ? 1 : 0);
}

static health_status_t classify(uint64_t len, uint64_t bad, double ms) {
    if (len == 0) return HM_SKIPPED;
    if (bad > 0) return HM_DEAD;
    return ms >= HEALTH_MAP_SLOW_MS ? HM_SLOW : HM_OK;
}

/* Reads [off, off+len) in chunk-sized preads; a failed chunk is retried in 4 KiB sub-blocks. Returns bad bytes. */
static uint64_t read_range(int fd, uint8_t *buf, uint64_t off, uint64_t len, size_t chunk, double *worst) {
    uint64_t bad = 0;
    while (len > 0) {
        size_t n = len < chunk ? (size_t)len : chunk;
        double t0 = now_ms();
        ssize_t r = pread(fd, buf, n, (off_t)off);
        double dt = now_ms() - t0;
        if (dt > *worst) *worst = dt;
        if (r != (ssize_t)n) {
            if (chunk > SUB_BLOCK) bad += read_range(fd, buf, off, n, SUB_BLOCK, worst);
            else bad += n - (r > 0 ? (size_t)r : 0);
        }
        off += n;
        len -= n;
    }
    return bad;
}

int health_map_disk_scan(const char *dev, unsigned ncells, bool full, health_disk_map_t *m) {
    if (!dev || !m || ncells < HEALTH_MAP_CELLS_MIN || ncells > HEALTH_MAP_CELLS_MAX) {
        errno = EINVAL;
        return -1;
    }
    memset(m, 0, sizeof(*m));
    int fd = open(dev, O_RDONLY | O_CLOEXEC | O_NONBLOCK);
    if (fd < 0) return -1;
    struct stat st;
    uint64_t size = 0;
    if (fstat(fd, &st) != 0) goto fail;
    if (S_ISREG(st.st_mode)) {
        size = (uint64_t)st.st_size;
    } else if (S_ISBLK(st.st_mode)) {
        if (ioctl(fd, BLKGETSIZE64, &size) != 0) goto fail;
    } else {
        errno = EINVAL; /* FIFO, socket, char device, directory: refused */
        goto fail;
    }
    size_t chunk = full ? FULL_CHUNK : HEALTH_MAP_SAMPLE_BYTES;
    uint8_t *buf = malloc(chunk);
    if (!buf) goto fail;

    double t0 = now_ms();
    m->size_bytes = size;
    m->ncells = ncells;
    for (unsigned i = 0; i < ncells; i++) {
        health_cell_t *c = &m->cell[i];
        cell_span(size, ncells, i, &c->offset, &c->length);
        uint64_t want = full || c->length < HEALTH_MAP_SAMPLE_BYTES ? c->length : HEALTH_MAP_SAMPLE_BYTES;
        if (want > 0) c->bad = read_range(fd, buf, c->offset, want, chunk, &c->ms);
        c->status = classify(c->length, c->bad, c->ms);
        m->count[c->status]++;
        m->bad_bytes += c->bad;
    }
    m->elapsed_ms = (uint64_t)(now_ms() - t0);
    free(buf);
    close(fd);
    return 0;
fail:;
    int saved = errno;
    close(fd);
    errno = saved;
    return -1;
}

void health_map_disk_write_json(const health_disk_map_t *m, const char *dev, bool full, FILE *fp) {
    fputs("{\"kind\":\"disk\",\"device\":", fp);
    json_write_string(fp, dev);
    fprintf(fp, ",\"mode\":\"%s\",\"size_bytes\":%" PRIu64 ",\"cells\":%u,\"ok\":%u,\"slow\":%u,\"dead\":%u,"
            "\"skipped\":%u,\"bad_bytes\":%" PRIu64 ",\"elapsed_ms\":%" PRIu64 ",\"blocks\":[",
            full ? "full" : "sampled", m->size_bytes, m->ncells, m->count[HM_OK], m->count[HM_SLOW],
            m->count[HM_DEAD], m->count[HM_SKIPPED], m->bad_bytes, m->elapsed_ms);
    for (unsigned i = 0; i < m->ncells; i++) {
        const health_cell_t *c = &m->cell[i];
        fprintf(fp, "%s{\"i\":%u,\"offset\":%" PRIu64 ",\"length\":%" PRIu64 ",\"status\":\"%s\",\"ms\":%.2f,"
                "\"bad_bytes\":%" PRIu64 "}", i ? "," : "", i, c->offset, c->length, status_name[c->status], c->ms, c->bad);
    }
    fputs("]}\n", fp);
}

bool health_map_read_meminfo(const char *path, uint64_t *total, uint64_t *avail) {
    FILE *f = fopen(path, "re");
    if (!f) return false;
    char line[256];
    bool have_total = false, have_avail = false;
    while (fgets(line, sizeof(line), f)) {
        unsigned long long kb;
        if (sscanf(line, "MemTotal: %llu", &kb) == 1 && kb <= UINT64_MAX / 1024) {
            *total = (uint64_t)kb * 1024;
            have_total = true;
        } else if (sscanf(line, "MemAvailable: %llu", &kb) == 1 && kb <= UINT64_MAX / 1024) {
            *avail = (uint64_t)kb * 1024;
            have_avail = true;
        }
    }
    fclose(f);
    return have_total && have_avail;
}

static int64_t read_count(const char *dir, const char *mc, const char *name) {
    char path[512];
    long long v = 0;
    snprintf(path, sizeof(path), "%s/%s/%s", dir, mc, name);
    FILE *f = fopen(path, "re");
    if (!f) return 0;
    if (fscanf(f, "%lld", &v) != 1 || v < 0) v = 0;
    fclose(f);
    return (int64_t)v;
}

void health_map_read_edac(const char *dir, int64_t *ce, int64_t *ue) {
    *ce = *ue = -1;
    DIR *d = opendir(dir);
    if (!d) return;
    struct dirent *e;
    while ((e = readdir(d)) != NULL) {
        const char *n = e->d_name;
        if (strncmp(n, "mc", 2) != 0 || !n[2] || strspn(n + 2, "0123456789") != strlen(n + 2)) continue;
        if (*ce < 0) *ce = *ue = 0;
        *ce += read_count(dir, n, "ce_count");
        *ue += read_count(dir, n, "ue_count");
    }
    closedir(d);
}

uint64_t health_map_ram_cap(uint64_t request, uint64_t avail) {
    return request < avail / 2 ? request : avail / 2;
}

static uint64_t pattern_word(int p, uint64_t seed, size_t idx) {
    switch (p) {
    case 0: return 0;
    case 1: return UINT64_MAX;
    case 2: return idx & 1 ? 0x5555555555555555ull : 0xAAAAAAAAAAAAAAAAull;
    case 3: return idx & 1 ? 0xAAAAAAAAAAAAAAAAull : 0x5555555555555555ull;
    default: {
        uint64_t x = seed ^ ((uint64_t)idx * 0x9E3779B97F4A7C15ull);
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        return x;
    }
    }
}

/* volatile: the stores and loads must reach memory, not be folded away. buf is 8-byte aligned (mmap / malloc). */
void health_map_fill(uint8_t *buf, size_t len, int p, uint64_t seed) {
    volatile uint64_t *w = (volatile uint64_t *)(void *)buf;
    size_t words = len / 8;
    for (size_t i = 0; i < words; i++) w[i] = pattern_word(p, seed, i);
    uint64_t tail = pattern_word(p, seed, words);
    for (size_t j = 0; j < len % 8; j++) ((volatile uint8_t *)buf)[words * 8 + j] = (uint8_t)(tail >> (8 * j));
}

uint64_t health_map_check(const uint8_t *buf, size_t len, int p, uint64_t seed) {
    const volatile uint64_t *w = (const volatile uint64_t *)(const void *)buf;
    size_t words = len / 8;
    uint64_t bad = 0;
    for (size_t i = 0; i < words; i++) {
        uint64_t diff = w[i] ^ pattern_word(p, seed, i);
        for (; diff; diff >>= 8) bad += (diff & 0xff) != 0;
    }
    uint64_t tail = pattern_word(p, seed, words);
    for (size_t j = 0; j < len % 8; j++)
        bad += ((const volatile uint8_t *)buf)[words * 8 + j] != (uint8_t)(tail >> (8 * j));
    return bad;
}

uint64_t health_map_verify_buffer(uint8_t *buf, size_t len, uint64_t seed) {
    uint64_t bad = 0;
    for (int p = 0; p < HEALTH_MAP_NPATTERNS; p++) {
        health_map_fill(buf, len, p, seed);
        bad += health_map_check(buf, len, p, seed);
    }
    return bad;
}

int health_map_ram_scan(uint64_t mib, unsigned ncells, const char *meminfo, const char *edac_dir,
                        health_ram_map_t *m) {
    if (!m || mib < HEALTH_MAP_RAM_MIB_MIN || mib > HEALTH_MAP_RAM_MIB_MAX ||
        ncells < HEALTH_MAP_CELLS_MIN || ncells > HEALTH_MAP_CELLS_MAX) {
        errno = EINVAL;
        return -1;
    }
    memset(m, 0, sizeof(*m));
    if (!health_map_read_meminfo(meminfo ? meminfo : "/proc/meminfo", &m->total_bytes, &m->available_bytes) ||
        m->total_bytes == 0) {
        errno = ENOENT;
        return -1;
    }
    health_map_read_edac(edac_dir ? edac_dir : "/sys/devices/system/edac/mc", &m->edac_ce, &m->edac_ue);
    m->tested_bytes = health_map_ram_cap(mib * 1024 * 1024, m->available_bytes);
    if (m->tested_bytes == 0) {
        errno = ENOMEM;
        return -1;
    }
    m->ncells = ncells;
    /* Cells in proportion to the share tested; the rest is live OS memory userspace must not overwrite. */
    unsigned k = ncells;
    if (m->tested_bytes < m->total_bytes) {
        uint64_t want = (m->tested_bytes * ncells + m->total_bytes - 1) / m->total_bytes;
        k = want < 1 ? 1 : want > ncells - 1 ? ncells - 1 : (unsigned)want;
    }
    double t_all = now_ms();
    for (unsigned i = 0; i < ncells; i++) {
        health_cell_t *c = &m->cell[i];
        cell_span(m->total_bytes, ncells, i, &c->offset, &c->length);
        if (i >= k) {
            c->status = HM_RESERVED;
            m->count[HM_RESERVED]++;
            continue;
        }
        c->length = m->tested_bytes / k + (i < m->tested_bytes % k ? 1 : 0);
        if (c->length > 0) {
            double t0 = now_ms();
            void *p = mmap(NULL, (size_t)c->length, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
            if (p == MAP_FAILED) return -1;
            c->bad = health_map_verify_buffer(p, (size_t)c->length, 0x9E3779B97F4A7C15ull * (i + 1));
            munmap(p, (size_t)c->length);
            c->ms = now_ms() - t0;
        }
        /* Scale slow threshold with tested slice size (~25 ms/MiB across 5 pattern passes, min 50 ms). */
        double slow_ms = (double)c->length / (1024.0 * 1024.0) * 25.0;
        if (slow_ms < HEALTH_MAP_SLOW_MS) slow_ms = HEALTH_MAP_SLOW_MS;
        c->status = c->bad ? HM_DEAD : c->ms >= slow_ms ? HM_SLOW : HM_OK;
        m->count[c->status]++;
        m->errors += c->bad;
    }
    m->elapsed_ms = (uint64_t)(now_ms() - t_all);
    return 0;
}

void health_map_ram_write_json(const health_ram_map_t *m, FILE *fp) {
    fprintf(fp, "{\"kind\":\"ram\",\"total_bytes\":%" PRIu64 ",\"available_bytes\":%" PRIu64 ",\"tested_bytes\":%" PRIu64
            ",\"edac_ce\":%" PRId64 ",\"edac_ue\":%" PRId64 ",\"cells\":%u,\"ok\":%u,\"slow\":%u,\"dead\":%u,"
            "\"reserved\":%u,\"errors\":%" PRIu64 ",\"elapsed_ms\":%" PRIu64 ",\"blocks\":[",
            m->total_bytes, m->available_bytes, m->tested_bytes, m->edac_ce, m->edac_ue, m->ncells,
            m->count[HM_OK], m->count[HM_SLOW], m->count[HM_DEAD], m->count[HM_RESERVED], m->errors, m->elapsed_ms);
    for (unsigned i = 0; i < m->ncells; i++) {
        const health_cell_t *c = &m->cell[i];
        fprintf(fp, "%s{\"i\":%u,\"offset\":%" PRIu64 ",\"length\":%" PRIu64 ",\"status\":\"%s\",\"ms\":%.2f,"
                "\"errors\":%" PRIu64 "}", i ? "," : "", i, c->offset, c->length, status_name[c->status], c->ms, c->bad);
    }
    fputs("]}\n", fp);
}
