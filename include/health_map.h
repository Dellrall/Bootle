/**
 * @file health_map.h
 * @brief Read-only disk surface map (--disk-map) and non-destructive userspace RAM test (--ram-map),
 *        each printed as one JSON object for bootle-gui's block health grid.
 */
#ifndef BOOTLE_HEALTH_MAP_H
#define BOOTLE_HEALTH_MAP_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

#define HEALTH_MAP_CELLS_DEFAULT 256u
#define HEALTH_MAP_CELLS_MIN 16u
#define HEALTH_MAP_CELLS_MAX 1024u
#define HEALTH_MAP_RAM_MIB_MIN 4u
#define HEALTH_MAP_RAM_MIB_MAX 2048u
#define HEALTH_MAP_SLOW_MS 50.0
#define HEALTH_MAP_SAMPLE_BYTES (64u * 1024u)
#define HEALTH_MAP_NPATTERNS 5

typedef enum { HM_OK, HM_SLOW, HM_DEAD, HM_SKIPPED, HM_RESERVED } health_status_t;

typedef struct {
    uint64_t offset;
    uint64_t length;
    double ms;           /* disk: slowest single read in the cell; RAM: whole cell test */
    uint64_t bad;        /* disk: unreadable bytes; RAM: mismatched bytes */
    health_status_t status;
} health_cell_t;

typedef struct {
    uint64_t size_bytes;
    unsigned ncells;
    unsigned count[5];   /* indexed by health_status_t */
    uint64_t bad_bytes;
    uint64_t elapsed_ms;
    health_cell_t cell[HEALTH_MAP_CELLS_MAX];
} health_disk_map_t;

typedef struct {
    uint64_t total_bytes;
    uint64_t available_bytes;
    uint64_t tested_bytes;
    int64_t edac_ce;     /* -1: no EDAC memory controller */
    int64_t edac_ue;
    unsigned ncells;
    unsigned count[5];
    uint64_t errors;
    uint64_t elapsed_ms;
    health_cell_t cell[HEALTH_MAP_CELLS_MAX];
} health_ram_map_t;

/**
 * @brief Read-only scan of a regular file or block device: O_RDONLY, never written. FIFOs, sockets,
 *        char devices and directories are refused. full = read every byte (4 KiB retries on error),
 *        else 64 KiB at the start of each cell.
 * @return 0, or -1 with errno set.
 */
int health_map_disk_scan(const char *dev, unsigned ncells, bool full, health_disk_map_t *m);
void health_map_disk_write_json(const health_disk_map_t *m, const char *dev, bool full, FILE *fp);

/** @brief MemTotal / MemAvailable in bytes from a /proc/meminfo format file. */
bool health_map_read_meminfo(const char *path, uint64_t *total, uint64_t *avail);
/** @brief Sum ce_count / ue_count over <dir>/mc[0-9]*; both -1 when no such directory exists. */
void health_map_read_edac(const char *dir, int64_t *ce, int64_t *ue);
/** @brief Bytes to test: the request, capped at half of MemAvailable. */
uint64_t health_map_ram_cap(uint64_t request, uint64_t avail);

/** @brief Fill buf with pattern p (0..HEALTH_MAP_NPATTERNS-1); the last is address-dependent xorshift64. */
void health_map_fill(uint8_t *buf, size_t len, int p, uint64_t seed);
/** @return mismatched bytes against what health_map_fill wrote. */
uint64_t health_map_check(const uint8_t *buf, size_t len, int p, uint64_t seed);
/** @return mismatched bytes over every pattern's fill + check. */
uint64_t health_map_verify_buffer(uint8_t *buf, size_t len, uint64_t seed);

/**
 * @brief Test min(mib MiB, MemAvailable/2) of anonymous private memory, one mmap per cell, unmapped
 *        right after. meminfo / edac_dir may be NULL for the live /proc and /sys paths.
 * @return 0, or -1 with errno set.
 */
int health_map_ram_scan(uint64_t mib, unsigned ncells, const char *meminfo, const char *edac_dir,
                        health_ram_map_t *m);
void health_map_ram_write_json(const health_ram_map_t *m, FILE *fp);

#endif /* BOOTLE_HEALTH_MAP_H */
