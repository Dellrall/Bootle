/**
 * @file mbr_auditor.c
 * @brief Implementation of MBR, Track 0 Slack Gap, and VBR bootkit forensic analyzer.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE /* memmem */
#endif
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE
#endif

#include "mbr_auditor.h"
#include "bin_io.h"
#include "crypto_utils.h"
#include "logger.h"
#include "rules_loader.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static const char *mbr_bootloader_to_string(bootloader_type_t type) {
    switch (type) {
        case BOOTLOADER_GRUB2:          return "GRUB 2 (GNU GRUB)";
        case BOOTLOADER_GRUB_LEGACY:   return "GRUB Legacy (0.9x)";
        case BOOTLOADER_SYSLINUX:       return "Syslinux / ISOLINUX";
        case BOOTLOADER_WINDOWS_NT:     return "Windows Boot Manager (NT 6+)";
        case BOOTLOADER_WINDOWS_LEGACY: return "Windows Legacy MBR (NT 5 / XP)";
        case BOOTLOADER_LILO:           return "LILO Bootloader";
        case BOOTLOADER_VERACRYPT:      return "VeraCrypt / TrueCrypt Boot Loader";
        default:                        return "Unknown / Custom Bootstrap";
    }
}

static void add_mbr_threat(mbr_scan_result_t *result,
                           const char *threat_name,
                           const char *dev_path,
                           const char *sha256,
                           const char *rule_id,
                           uint64_t sector_lba,
                           bootle_severity_t severity,
                           const char *description) {
    // Count past a full table so the verdict knows a finding, maybe a worse one, was dropped.
    if (!result || result->threats_detected++ >= MAX_MBR_THREATS) return;

    mbr_threat_finding_t *f = &result->findings[result->threats_detected - 1];
    snprintf(f->threat_name, sizeof(f->threat_name), "%.63s", threat_name ? threat_name : "MBR Anomaly");
    snprintf(f->target_device, sizeof(f->target_device), "%.255s", dev_path ? dev_path : "Disk");
    snprintf(f->sha256, sizeof(f->sha256), "%.64s", sha256 ? sha256 : "");
    snprintf(f->rule_id, sizeof(f->rule_id), "%.63s", rule_id ? rule_id : "MBR_UNKNOWN");
    f->sector_lba = sector_lba;
    f->severity = severity;
    snprintf(f->description, sizeof(f->description), "%.255s", description ? description : "");

    LOG_CRITICAL("[MBR ALERT] %s on %s (LBA %llu, Rule: %s)",
                 f->threat_name, f->target_device, (unsigned long long)f->sector_lba, f->rule_id);
}

static bool mem_search(const uint8_t *haystack, size_t haystack_len, const uint8_t *needle, size_t needle_len) {
    return needle_len != 0 && memmem(haystack, haystack_len, needle, needle_len) != NULL;
}

// Report every rule for `target` whose patterns (any of them) occur in buf[0..len).
static void apply_pattern_rules(const rules_mbr_set_t *rules, rules_mbr_target_t target,
                                const uint8_t *buf, size_t len, bool bootloader_known,
                                const char *dev_path, const char *sha256, uint64_t sector_lba,
                                mbr_scan_result_t *result) {
    for (int r = 0; r < rules->count; r++) {
        const rules_mbr_entry_t *rule = &rules->entries[r];
        if (rule->target != target || (rule->unknown_bootloader_only && bootloader_known)) continue;
        for (int p = 0; p < rule->pattern_count; p++) {
            if (!mem_search(buf, len, rule->patterns[p], rule->pattern_len[p])) continue;
            add_mbr_threat(result, rule->name, dev_path, sha256, rule->rule_id, sector_lba,
                           (bootle_severity_t)rules_severity_level(rule->severity), rule->description);
            break;
        }
    }
}

static bootloader_type_t detect_known_bootloader(const uint8_t *code, size_t len) {
    if (len < MBR_BOOTSTRAP_SIZE) return BOOTLOADER_UNKNOWN;

    // 1. GRUB Legacy stage1 opens with jmp 0x4A (EB 48 90); GRUB 2 boot.img carries the same strings after EB 63 90.
    bool grub_strings = mem_search(code, len, (const uint8_t *)"GRUB \x00", 6) ||
                        mem_search(code, len, (const uint8_t *)"Geom\x00Hard Disk", 14);
    if (grub_strings && code[0] == 0xEB && code[1] == 0x48 && code[2] == 0x90) {
        return BOOTLOADER_GRUB_LEGACY;
    }

    // 2. Check GRUB 2: a string, never the jump alone, which any bootkit can copy.
    if (grub_strings || mem_search(code, len, (const uint8_t *)"GRUB ", 5) ||
        mem_search(code, len, (const uint8_t *)"Welcome to GRUB!", 16)) {
        return BOOTLOADER_GRUB2;
    }

    // 3. Check Syslinux
    if (mem_search(code, len, (const uint8_t *)"SYSLINUX", 8) ||
        mem_search(code, len, (const uint8_t *)"ISOLINUX", 8) ||
        mem_search(code, len, (const uint8_t *)"EXTLINUX", 8)) {
        return BOOTLOADER_SYSLINUX;
    }

    // 4. Check Windows NT 6.x (Vista / 7 / 8 / 10 / 11)
    if (mem_search(code, len, (const uint8_t *)"Invalid partition table", 23) ||
        mem_search(code, len, (const uint8_t *)"Missing operating system", 24)) {
        return BOOTLOADER_WINDOWS_NT;
    }

    // 5. Check Windows Legacy (NT 5.x / XP)
    if (mem_search(code, len, (const uint8_t *)"A disk read error occurred", 26)) {
        return BOOTLOADER_WINDOWS_LEGACY;
    }

    // 6. VeraCrypt / TrueCrypt system encryption: its decompressor and loader live in the gap after this sector.
    if (mem_search(code, len, (const uint8_t *)"VeraCrypt Boot Loader", 21) ||
        mem_search(code, len, (const uint8_t *)"TrueCrypt Boot Loader", 21)) {
        return BOOTLOADER_VERACRYPT;
    }

    // 7. Check LILO
    if (mem_search(code, len, (const uint8_t *)"LILO", 4)) {
        return BOOTLOADER_LILO;
    }

    // A bare real-mode prologue (cli; xor ax,ax / jmp short; nop) opens bootkits too: it stays UNKNOWN.
    return BOOTLOADER_UNKNOWN;
}

// Bytes from LBA 0 that reach the Btrfs superblock magic (0x10040), the deepest whole-disk magic checked.
#define MBR_PROBE_SIZE 0x10048

// Unpartitioned whole-disk filesystem or LUKS container ("superfloppy"): sector 0 is not an MBR.
static const char *whole_disk_fs(const uint8_t *buf, size_t len) {
    if (memcmp(buf, "LUKS\xba\xbe", 6) == 0) return "Whole-disk LUKS container (no MBR)";
    if (memcmp(buf, "XFSB", 4) == 0) return "Whole-disk XFS filesystem (no MBR)";
    if (len >= 1082 && buf[1080] == 0x53 && buf[1081] == 0xEF) return "Whole-disk ext2/3/4 filesystem (no MBR)";
    if (len >= MBR_PROBE_SIZE && memcmp(&buf[0x10040], "_BHRfS_M", 8) == 0) return "Whole-disk Btrfs filesystem (no MBR)";
    return NULL;
}

bootle_error_t mbr_audit_buffer(const uint8_t *buffer, size_t len, const char *device_path, mbr_scan_result_t *result) {
    if (!buffer || len < MBR_SECTOR_SIZE || !result) return BOOTLE_ERR_INVALID_ARG;

    const rules_mbr_set_t *rules;
    bootle_error_t err = rules_get_mbr(&rules);
    if (err != BOOTLE_OK) return err;

    result->sectors_scanned++;
    result->mbr_inspected = true;

    mbr_analysis_info_t *info = &result->mbr_info;
    memset(info, 0, sizeof(*info));
    snprintf(info->device_path, sizeof(info->device_path), "%.255s", device_path ? device_path : "/dev/unknown");

    // Compute checksums
    sha256_buffer_hex(buffer, MBR_SECTOR_SIZE, info->mbr_sha256);
    sha256_buffer_hex(buffer, MBR_BOOTSTRAP_SIZE, info->bootstrap_sha256);

    // 1. Verify MBR Boot Signature 0x55AA (at offset 510-511)
    uint16_t sig = rd16_le(buffer + MBR_SIGNATURE_OFFSET);
    info->has_valid_signature = (sig == MBR_BOOT_SIGNATURE);
    // BIOS boots no sector 0 without 0x55AA, so a filesystem magic there means its bytes are no partition table.
    if (!info->has_valid_signature) info->whole_disk_fs = whole_disk_fs(buffer, len);

    // 2. Parse MBR Disk Signature (at offset 440 / 0x1B8, 4 bytes)
    info->disk_signature = rd32_le(buffer + 0x1B8);

    // 3. Parse and Validate Partition Table (at offset 446 / 0x1BE)
    const mbr_partition_record_t *ptable = (const mbr_partition_record_t *)(const void *)&buffer[MBR_PARTITION_TABLE_OFFSET];
    uint32_t lowest_partition_lba = 0xFFFFFFFFU, tiny_lba = 0xFFFFFFFFU, tiny_sectors = 0;
    bool has_partition_corruption = false;

    for (int i = 0; i < MBR_PARTITION_COUNT && !info->whole_disk_fs; i++) {
        const mbr_partition_record_t *entry = &ptable[i];

        // Check active / bootable flag: standard values are 0x00 (inactive) or 0x80 (active)
        if (entry->status == 0x80) {
            info->active_partition_count++;
        } else if (entry->status != 0x00) {
            has_partition_corruption = true;
        }

        if (entry->partition_type != 0x00 && entry->sector_count > 0) {
            info->valid_partition_count++;
            // An entry under 1 MiB holds no system: as a decoy at LBA 2 it would end the gap before a hidden payload.
            if (entry->lba_start > 0 && entry->sector_count >= MBR_TRACK_SECTORS) {
                if (entry->lba_start < lowest_partition_lba) lowest_partition_lba = entry->lba_start;
            } else if (entry->lba_start > 0 && entry->sector_count > tiny_sectors) {
                tiny_lba = entry->lba_start;
                tiny_sectors = entry->sector_count;
            }
        }
    }
    if (lowest_partition_lba == 0xFFFFFFFFU) lowest_partition_lba = tiny_lba;

    if (lowest_partition_lba != 0xFFFFFFFFU) {
        info->first_partition_lba = lowest_partition_lba;
        if (lowest_partition_lba > 1) {
            info->mbr_gap_sectors = lowest_partition_lba - 1;
        }
    }

    // 4. Identify Standard Bootloader
    info->detected_bootloader = detect_known_bootloader(buffer, MBR_BOOTSTRAP_SIZE);
    info->bootloader_name = info->whole_disk_fs ? info->whole_disk_fs : mbr_bootloader_to_string(info->detected_bootloader);

    LOG_INFO("MBR on %s audited (Sig: 0x%04X, Bootloader: %s, Partitions: %d, Gap: %u sectors)",
             info->device_path, sig, info->bootloader_name, info->valid_partition_count, info->mbr_gap_sectors);

    // --- Threat Detections & Heuristic Analysis ---

    // A. Check for Missing / Invalid Boot Signature
    if (!info->has_valid_signature && info->valid_partition_count > 0) {
        add_mbr_threat(result, "Invalid MBR Boot Signature", info->device_path, info->mbr_sha256,
                       "MBR_INVALID_BOOT_SIGNATURE", 0, SEVERITY_HIGH,
                       "Partitioned storage sector 0 lacks standard 0x55AA boot signature (possible corrupt or wiped MBR)");
    }

    // B. Check Partition Table Corruptions
    if (has_partition_corruption) {
        add_mbr_threat(result, "Corrupted Partition Table Status Bytes", info->device_path, info->mbr_sha256,
                       "MBR_CORRUPT_PARTITION_TABLE", 0, SEVERITY_HIGH,
                       "MBR partition table status byte contains invalid active/boot flags (not 0x00 or 0x80)");
    }

    if (info->active_partition_count > 1) {
        add_mbr_threat(result, "Multiple Active MBR Partitions", info->device_path, info->mbr_sha256,
                       "MBR_MULTIPLE_ACTIVE_PARTITIONS", 0, SEVERITY_MEDIUM,
                       "More than one partition flagged as active/bootable (0x80) in MBR table");
    }

    // C. Known Bootkit Signatures and bootstrap heuristics (rules_loader: mbr_bootkit_signatures.json)
    apply_pattern_rules(rules, RULES_MBR_TARGET_BOOTSTRAP, buffer, MBR_BOOTSTRAP_SIZE,
                        info->detected_bootloader != BOOTLOADER_UNKNOWN || info->whole_disk_fs,
                        info->device_path, info->bootstrap_sha256, 0, result);

    return BOOTLE_OK;
}

// GRUB 2 diskboot.img (core.img sector 0): push dx; push si; mov si,imm16; call rel16; pop si;
// mov di,0x81F4 (firstlist); first blocklist segment 0x0820 in the last word of the sector.
static bool gap_starts_with_grub_core(const uint8_t *g, size_t len) {
    return len >= MBR_SECTOR_SIZE &&
           g[0] == 0x52 && g[1] == 0x56 && g[2] == 0xBE && g[5] == 0xE8 && g[8] == 0x5E &&
           g[9] == 0xBF && g[10] == 0xF4 && g[11] == 0x81 &&
           g[0x1FE] == 0x20 && g[0x1FF] == 0x08;
}

// Syslinux ldlinux.sys: "\r\n<NAME>LINUX " banner, then LDLINUX_MAGIC (0x3EB202FE) 8-byte aligned: its offset, or 0.
static size_t ldlinux_magic(const uint8_t *g, size_t len) {
    if (len < MBR_SECTOR_SIZE || g[0] != '\r' || g[1] != '\n' || memcmp(&g[5], "LINUX ", 6) != 0) return 0;
    static const uint8_t magic[4] = { 0xFE, 0x02, 0xB2, 0x3E };
    for (size_t off = 8; off + sizeof(magic) <= 64; off += 8) {
        if (memcmp(&g[off], magic, sizeof(magic)) == 0) return off;
    }
    return 0;
}

static void blank_sectors(uint8_t *g, size_t len, uint64_t first, uint64_t count) {
    uint64_t have = len / MBR_SECTOR_SIZE;
    if (first >= have) return;
    if (count > have - first) count = have - first;
    memset(g + first * MBR_SECTOR_SIZE, 0, (size_t)count * MBR_SECTOR_SIZE);
}

// Zeroes the sectors that a recognised loader at the gap start names as its own; what follows them is not the loader.
static bool blank_loader(uint8_t *g, size_t len, uint64_t start_lba) {
    if (gap_starts_with_grub_core(g, len)) {
        // Block list { u64 start LBA; u16 sectors; u16 segment }, growing down; grub-install lists every sector it wrote.
        for (size_t off = 0x1F4; off >= 12; off -= 12) {
            uint64_t start = rd64_le(g + off);
            uint16_t count = rd16_le(g + off + 8);
            if (count == 0) break;
            if (start > start_lba) blank_sectors(g, len, start - start_lba, count);
        }
        blank_sectors(g, len, 0, 1);
        return true;
    }
    size_t magic = ldlinux_magic(g, len);
    if (magic == 0) return false;
    // Patch area: magic, u32 instance, u16 data sectors (this one included), u16 ADV sectors
    blank_sectors(g, len, 0, (uint64_t)rd16_le(g + magic + 8) + rd16_le(g + magic + 10));
    return true;
}

typedef struct {
    const char *bytes;
    size_t len;
} gap_pattern_t;
#define GAP_PATTERN(s) { s, sizeof(s) - 1 }

// INT 13h call, INT 13h IVT vector overwrite (0000:004C), far jump to the relocated MBR at 0000:7C00.
static const gap_pattern_t k_gap_hook_patterns[] = {
    GAP_PATTERN("\xCD\x13"), GAP_PATTERN("\xA3\x4C\x00"), GAP_PATTERN("\xC7\x06\x4C\x00"),
    GAP_PATTERN("\xEA\x00\x7C\x00\x00"),
};
// Real-mode segment/stack setup: mov ss,ax / mov ds,ax / mov es,ax / mov sp,7C00h.
static const gap_pattern_t k_gap_setup_patterns[] = {
    GAP_PATTERN("\x8E\xD0"), GAP_PATTERN("\x8E\xD8"), GAP_PATTERN("\x8E\xC0"), GAP_PATTERN("\xBC\x00\x7C"),
};

static bool gap_has_any(const uint8_t *buf, size_t len, const gap_pattern_t *pats, size_t count) {
    for (size_t i = 0; i < count; i++) {
        if (mem_search(buf, len, (const uint8_t *)pats[i].bytes, pats[i].len)) return true;
    }
    return false;
}

// Shannon entropy (bits/byte) over the sectors holding any non-zero byte; *region_len gets their size.
static double gap_nonzero_entropy(const uint8_t *g, size_t len, size_t *region_len) {
    size_t hist[256] = { 0 };
    size_t n = 0;
    for (size_t off = 0; off < len; off += MBR_SECTOR_SIZE) {
        size_t chunk = (len - off < MBR_SECTOR_SIZE) ? len - off : MBR_SECTOR_SIZE;
        bool nonzero = false;
        for (size_t i = 0; i < chunk && !nonzero; i++) nonzero = g[off + i] != 0;
        if (!nonzero) continue;
        for (size_t i = 0; i < chunk; i++) hist[g[off + i]]++;
        n += chunk;
    }
    *region_len = n;
    return entropy_bits(hist, n);
}

#define GAP_PACKED_ENTROPY_BITS 7.2

static bool gap_is_code(const uint8_t *g, size_t len) {
    return gap_has_any(g, len, k_gap_hook_patterns, sizeof(k_gap_hook_patterns) / sizeof(k_gap_hook_patterns[0])) &&
           gap_has_any(g, len, k_gap_setup_patterns, sizeof(k_gap_setup_patterns) / sizeof(k_gap_setup_patterns[0]));
}

// One sector with both a hook and a segment setup; compressed data, where the short patterns occur by chance, is not code.
static bool gap_has_code_sector(const uint8_t *g, size_t len) {
    size_t n;
    for (size_t off = 0; off + MBR_SECTOR_SIZE <= len; off += MBR_SECTOR_SIZE)
        if (gap_is_code(g + off, MBR_SECTOR_SIZE) && gap_nonzero_entropy(g + off, MBR_SECTOR_SIZE, &n) < GAP_PACKED_ENTROPY_BITS)
            return true;
    return false;
}

bootle_error_t mbr_audit_gap_buffer(const uint8_t *gap_data, size_t gap_len, uint64_t start_lba, const char *device_path, mbr_scan_result_t *result) {
    if (!gap_data || gap_len == 0 || !result) return BOOTLE_ERR_INVALID_ARG;

    char dev_str[256];
    snprintf(dev_str, sizeof(dev_str), "%.255s", device_path ? device_path : "/dev/unknown");

    uint8_t *rest = malloc(gap_len);
    if (!rest) return BOOTLE_ERR_OUT_OF_MEMORY;
    memcpy(rest, gap_data, gap_len);
    // Allow-list only what a structurally recognised loader at the gap start claims; strings elsewhere are attacker-controlled.
    bool loader = blank_loader(rest, gap_len, start_lba);
    if (loader) LOG_INFO("MBR gap starts with a GRUB core.img or Syslinux stage; auditing what follows it");

    size_t region_len = 0;
    double entropy = gap_nonzero_entropy(rest, gap_len, &region_len);
    if (region_len == 0) {
        LOG_INFO("MBR gap (LBA %llu..%llu) holds nothing%s",
                 (unsigned long long)start_lba, (unsigned long long)(start_lba + (gap_len + MBR_SECTOR_SIZE - 1) / MBR_SECTOR_SIZE - 1),
                 loader ? " but the boot loader" : "");
        free(rest);
        return BOOTLE_OK;
    }

    bool code_like = gap_is_code(rest, gap_len);
    bool packed = region_len >= MBR_SECTOR_SIZE && entropy >= GAP_PACKED_ENTROPY_BITS;

    if (code_like || packed) {
        char gap_sha256[65];
        sha256_buffer_hex(gap_data, gap_len, gap_sha256);
        result->mbr_info.has_mbr_gap_payload = true;

        // A VeraCrypt/TrueCrypt MBR loads its compressed loader from here; still shown for the owner to confirm.
        bool fde = result->mbr_info.detected_bootloader == BOOTLOADER_VERACRYPT;
        bool deep = start_lba >= MBR_TRACK_SECTORS;                      // a deleted partition leaves its data here
        bool stale = loader && !gap_has_code_sector(rest, gap_len);      // so does an older, larger core.img
        add_mbr_threat(result, "Hidden Executable Payload in MBR Gap", dev_str, gap_sha256,
                       "MBR_GAP_ANOMALOUS_PAYLOAD", start_lba, fde || deep || stale ? SEVERITY_MEDIUM : SEVERITY_HIGH,
                       fde ? "Track 0 slack space holds a payload behind a VeraCrypt/TrueCrypt MBR: expected for its "
                             "system encryption loader; confirm the disk is VeraCrypt/TrueCrypt encrypted"
                       : deep ? "Unpartitioned space past LBA 2047 and before the first partition holds code or packed data: "
                                "a deleted partition leaves such data, a hidden payload looks the same"
                       : stale ? "Packed data follows the boot loader in Track 0 slack space and is not part of it: an older, "
                                 "larger core.img leaves such data, a hidden payload looks the same"
                       : code_like
                           ? "Unpartitioned Track 0 slack space contains unrecognized real-mode code with INT 13h / IVT hook patterns"
                           : "Unpartitioned Track 0 slack space contains unrecognized high-entropy (packed/encrypted) payload");
    }

    free(rest);
    return BOOTLE_OK;
}

bootle_error_t mbr_audit_vbr_buffer(const uint8_t *buffer, size_t len, uint64_t vbr_lba, const char *device_path, mbr_scan_result_t *result) {
    if (!buffer || len < MBR_SECTOR_SIZE || !result) return BOOTLE_ERR_INVALID_ARG;

    const rules_mbr_set_t *rules;
    bootle_error_t err = rules_get_mbr(&rules);
    if (err != BOOTLE_OK) return err;

    result->sectors_scanned++;
    result->vbr_scanned++;

    char dev_str[256];
    snprintf(dev_str, sizeof(dev_str), "%.255s", device_path ? device_path : "Partition");

    char vbr_sha256[65];
    sha256_buffer_hex(buffer, MBR_SECTOR_SIZE, vbr_sha256);

    // 1. Verify VBR signature (0x55AA at offset 510)
    uint16_t sig = rd16_le(buffer + MBR_SIGNATURE_OFFSET);
    if (sig != MBR_BOOT_SIGNATURE) {
        // Some filesystems (like ext4) don't have 0x55AA at sector 0; only flag if NTFS/FAT OEM ID present
        if (memcmp(&buffer[3], "NTFS    ", 8) == 0 ||
            memcmp(&buffer[3], "MSDOS5.0", 8) == 0 ||
            memcmp(&buffer[3], "FAT32   ", 8) == 0) {
            add_mbr_threat(result, "Invalid VBR Boot Signature", dev_str, vbr_sha256,
                           "VBR_INVALID_SIGNATURE", vbr_lba, SEVERITY_HIGH,
                           "Partition Volume Boot Record contains Microsoft OEM ID but lacks 0x55AA signature");
        }
        return BOOTLE_OK;
    }

    // 2. Validate BPB (BIOS Parameter Block)
    uint16_t bytes_per_sector = rd16_le(buffer + 11);
    if (bytes_per_sector != 0 && bytes_per_sector != 512 && bytes_per_sector != 1024 &&
        bytes_per_sector != 2048 && bytes_per_sector != 4096) {
        add_mbr_threat(result, "Corrupted BPB Sector Geometry", dev_str, vbr_sha256,
                       "VBR_CORRUPTED_BPB", vbr_lba, SEVERITY_HIGH,
                       "Volume Boot Record BPB contains invalid sector geometry (possible bootkit hook or tamper)");
    }

    // 3. VBR bootkit signatures (e.g. GAPZ / Cidox jump into reserved clusters hooking INT 13h)
    apply_pattern_rules(rules, RULES_MBR_TARGET_VBR, buffer, MBR_SECTOR_SIZE, false,
                        dev_str, vbr_sha256, vbr_lba, result);

    return BOOTLE_OK;
}

bootle_error_t mbr_audit_device(const char *block_dev, mbr_scan_result_t *result) {
    if (!block_dev || !result) return BOOTLE_ERR_INVALID_ARG;
    memset(result, 0, sizeof(*result));

    LOG_INFO("Initiating offline MBR/VBR boot sector inspection on: %s", block_dev);

    int fd = open(block_dev, O_RDONLY);
    if (fd < 0) {
        int e = errno;
        LOG_ERROR("Cannot open block device '%s': %s", block_dev, strerror(e));
        if (e == EACCES || e == EPERM) return BOOTLE_ERR_PERMISSION_DENIED;
        return e == ENOENT ? BOOTLE_ERR_NOT_FOUND : BOOTLE_ERR_IO;
    }

    // 1. Read Master Boot Record (Sector 0), plus what lies up to the Btrfs magic on a disk large enough
    uint8_t *probe = malloc(MBR_PROBE_SIZE);
    if (!probe) {
        close(fd);
        return BOOTLE_ERR_OUT_OF_MEMORY;
    }
    ssize_t bytes_read = pread(fd, probe, MBR_PROBE_SIZE, 0);
    if (bytes_read < MBR_SECTOR_SIZE) {
        LOG_ERROR("Failed to read Sector 0 from '%s'", block_dev);
        free(probe);
        close(fd);
        return BOOTLE_ERR_IO;
    }
    uint8_t mbr_buf[MBR_SECTOR_SIZE];
    memcpy(mbr_buf, probe, sizeof(mbr_buf));

    bootle_error_t err = mbr_audit_buffer(probe, (size_t)bytes_read, block_dev, result);
    free(probe);
    if (err != BOOTLE_OK) {
        close(fd);
        return err;
    }

    // A sector we could not read is reported as an error: an unread region must never count as clean.
    bootle_error_t read_err = BOOTLE_OK;

    // 2. Audit the gap before the first partition, in 1 MiB pieces (one piece when it starts at the usual LBA 2048)
    uint32_t gap_end = result->mbr_info.mbr_gap_sectors > 0 ? result->mbr_info.first_partition_lba : 0;
    if (gap_end > MBR_GAP_MAX_LBA) {
        LOG_WARN("Gap before the first partition of '%s' is audited up to LBA %u of %u only", block_dev, MBR_GAP_MAX_LBA, gap_end);
        gap_end = MBR_GAP_MAX_LBA;
        read_err = BOOTLE_ERR_IO;
    }
    uint8_t *gap_buf = gap_end > 1 ? malloc(MBR_TRACK_SECTORS * MBR_SECTOR_SIZE) : NULL;
    if (gap_end > 1 && !gap_buf) read_err = BOOTLE_ERR_OUT_OF_MEMORY;
    for (uint32_t lba = 1, next; gap_buf && lba < gap_end; lba = next) {
        next = (lba / MBR_TRACK_SECTORS + 1) * MBR_TRACK_SECTORS;
        if (next > gap_end) next = gap_end;
        size_t n = (size_t)(next - lba) * MBR_SECTOR_SIZE;
        if (pread(fd, gap_buf, n, (off_t)lba * MBR_SECTOR_SIZE) != (ssize_t)n) {
            LOG_ERROR("Failed to read MBR gap (LBA %u..%u) from '%s'", lba, next - 1, block_dev);
            read_err = BOOTLE_ERR_IO;
            continue;
        }
        int before = result->threats_detected;
        bootle_error_t gap_err = mbr_audit_gap_buffer(gap_buf, n, lba, block_dev, result);
        if (gap_err != BOOTLE_OK) read_err = gap_err;
        // One finding stands for all the data of a deleted partition.
        if (lba >= MBR_TRACK_SECTORS && result->threats_detected > before) break;
    }
    free(gap_buf);

    // 3. Audit VBRs of discovered partitions
    const mbr_partition_record_t *ptable = (const mbr_partition_record_t *)(const void *)&mbr_buf[MBR_PARTITION_TABLE_OFFSET];
    for (int i = 0; i < MBR_PARTITION_COUNT && !result->mbr_info.whole_disk_fs; i++) {
        if (ptable[i].partition_type != 0x00 && ptable[i].lba_start > 0) {
            uint8_t vbr_buf[MBR_SECTOR_SIZE];
            off_t offset = (off_t)ptable[i].lba_start * MBR_SECTOR_SIZE;
            if (pread(fd, vbr_buf, sizeof(vbr_buf), offset) == (ssize_t)sizeof(vbr_buf)) {
                char part_name[300];
                snprintf(part_name, sizeof(part_name), "%s#part%d", block_dev, i + 1);
                mbr_audit_vbr_buffer(vbr_buf, sizeof(vbr_buf), ptable[i].lba_start, part_name, result);
            } else {
                LOG_ERROR("Failed to read VBR of partition %d (LBA %u) on '%s'", i + 1, ptable[i].lba_start, block_dev);
                read_err = BOOTLE_ERR_IO;
            }
        }
    }

    close(fd);
    LOG_INFO("MBR/VBR audit complete for %s: %d sectors scanned, %d threats detected",
             block_dev, result->sectors_scanned, result->threats_detected);
    return read_err;
}
