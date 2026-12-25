/**
 * @file uefi_analyzer.c
 * @brief Implementation of UEFI PE/COFF binary parser and ESP bootkit scanner.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE /* strcasestr */
#endif
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE
#endif

#include "uefi_analyzer.h"
#include "bin_io.h"
#include "crypto_utils.h"
#include "rules_loader.h"
#include "logger.h"
#include "scan_io.h"

#include <dirent.h>
#include <errno.h>
#include <limits.h>
#include <strings.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

#define PE_SCN_MEM_EXECUTE 0x20000000u

typedef struct { uint32_t ptr; uint32_t size; } raw_section_t;

// shim names its CA section ".vendor_cert", too long for the header: the name is "/<n>", an offset into the
// COFF string table right after the symbol table.
static bool section_is_vendor_cert(const uint8_t *buf, size_t len, size_t coff, const uint8_t *e) {
    if (e[0] != '/') return false;
    // COFF long name "/<decimal offset>"; a digit loop, not strtoul, so CBMC can check it.
    uint64_t off = 0;
    size_t digits = 0;
    while (digits < 7 && e[1 + digits] >= '0' && e[1 + digits] <= '9') off = off * 10 + (uint64_t)(e[1 + digits++] - '0');
    uint32_t symtab = rd32_le(buf + coff + 8);
    static const char name[] = ".vendor_cert";
    uint64_t at = (uint64_t)symtab + (uint64_t)rd32_le(buf + coff + 12) * 18 + off;
    return digits > 0 && symtab != 0 && in_bounds(len, at, sizeof(name)) && memcmp(buf + at, name, sizeof(name)) == 0;
}

static int cmp_section(const void *a, const void *b) {
    uint32_t x = ((const raw_section_t *)a)->ptr, y = ((const raw_section_t *)b)->ptr;
    return (x > y) - (x < y);
}

bootle_error_t uefi_parse_pe_buffer(const uint8_t *buf, size_t len, pe_efi_info_t *info) {
    if (!buf || !info) return BOOTLE_ERR_INVALID_ARG;
    if (len < 0x200) return BOOTLE_ERR_CORRUPT_DATA; // Minimum PE size

    memset(info, 0, sizeof(*info));
    sha256_buffer_hex(buf, len, info->sha256);
    // Linux x86 boot protocol header magic: an EFI-stub kernel (bzImage) carries "HdrS" at 0x202.
    info->is_linux_kernel = in_bounds(len, 0x202, 4) && memcmp(buf + 0x202, "HdrS", 4) == 0;

    // 1. Validate DOS Header ("MZ")
    if (buf[0] != 'M' || buf[1] != 'Z') return BOOTLE_ERR_CORRUPT_DATA;

    uint32_t pe_offset = rd32_le(buf + 0x3C);
    if (!in_bounds(len, pe_offset, 24)) {
        LOG_ERROR("PE header offset out of bounds: 0x%x", pe_offset);
        return BOOTLE_ERR_CORRUPT_DATA;
    }

    // 2. Validate PE Signature ("PE\0\0")
    if (buf[pe_offset] != 'P' || buf[pe_offset + 1] != 'E' ||
        buf[pe_offset + 2] != 0 || buf[pe_offset + 3] != 0) {
        return BOOTLE_ERR_CORRUPT_DATA;
    }

    // 3. COFF File Header
    size_t coff = (size_t)pe_offset + 4;
    info->machine_type = rd16_le(buf + coff);
    uint16_t num_sections = rd16_le(buf + coff + 2);
    uint16_t opt_hdr_size = rd16_le(buf + coff + 16);
    size_t opt = coff + 20;
    if (!in_bounds(len, opt, opt_hdr_size)) return BOOTLE_ERR_CORRUPT_DATA;

    // 4. Optional Header
    if (opt_hdr_size < 2) return BOOTLE_ERR_CORRUPT_DATA;
    uint16_t opt_magic = rd16_le(buf + opt);
    if (opt_magic != 0x10b && opt_magic != 0x20b) return BOOTLE_ERR_CORRUPT_DATA;
    info->is_pe32_plus = (opt_magic == 0x20b);
    size_t num_rva_off = info->is_pe32_plus ? 108 : 92;
    size_t dirs_off = info->is_pe32_plus ? 112 : 96;
    if (opt_hdr_size < dirs_off) return BOOTLE_ERR_CORRUPT_DATA;

    info->entry_point = rd32_le(buf + opt + 16);
    info->subsystem = rd16_le(buf + opt + 68);
    info->dll_characteristics = rd16_le(buf + opt + 70);
    uint32_t size_of_headers = rd32_le(buf + opt + 60);
    uint32_t num_rva = rd32_le(buf + opt + num_rva_off);
    size_t checksum_off = opt + 64;
    size_t cert_dir_off = opt + dirs_off + 4 * 8;
    bool has_cert_dir = num_rva > 4 && cert_dir_off + 8 <= opt + opt_hdr_size;

    if (has_cert_dir) {
        info->cert_table_rva = rd32_le(buf + cert_dir_off);  // file offset, not an RVA
        info->cert_table_size = rd32_le(buf + cert_dir_off + 4);
        info->has_authenticode = info->cert_table_size > 0 && info->cert_table_rva > 0 &&
                                 in_bounds(len, info->cert_table_rva, info->cert_table_size);
    }

    // 5. Authenticode image hash (Microsoft PE/Authenticode spec)
    if (size_of_headers > len || size_of_headers < (has_cert_dir ? cert_dir_off + 8 : checksum_off + 4)) {
        return BOOTLE_ERR_CORRUPT_DATA;
    }
    sha256_ctx_t ctx;
    sha256_init(&ctx);
    sha256_update(&ctx, buf, checksum_off);
    if (has_cert_dir) {
        sha256_update(&ctx, buf + checksum_off + 4, cert_dir_off - (checksum_off + 4));
        sha256_update(&ctx, buf + cert_dir_off + 8, size_of_headers - (cert_dir_off + 8));
    } else {
        sha256_update(&ctx, buf + checksum_off + 4, size_of_headers - (checksum_off + 4));
    }

    size_t sect_tbl = opt + opt_hdr_size;
    if (!in_bounds(len, sect_tbl, (uint64_t)num_sections * 40)) return BOOTLE_ERR_CORRUPT_DATA;
    raw_section_t *secs = NULL;
    size_t n = 0;
    uint64_t sum_of_bytes = size_of_headers;
    if (num_sections > 0) {
        secs = calloc(num_sections, sizeof(*secs));
        if (!secs) return BOOTLE_ERR_OUT_OF_MEMORY;
    }
    for (size_t i = 0; i < num_sections; i++) {
        const uint8_t *e = buf + sect_tbl + i * 40;
        uint32_t size = rd32_le(e + 16), ptr = rd32_le(e + 20);
        if (size == 0) continue;
        if (!in_bounds(len, ptr, size)) {
            free(secs);
            return BOOTLE_ERR_CORRUPT_DATA;
        }
        if ((rd32_le(e + 36) & PE_SCN_MEM_EXECUTE) && size > info->exec_size) {
            info->exec_ptr = ptr;
            info->exec_size = size;
        }
        if (memcmp(e, ".linux\0", 7) == 0) info->is_linux_kernel = true; // Unified Kernel Image (UKI)
        if (memcmp(e, ".sbat\0", 6) == 0) {
            info->sbat_ptr = ptr;
            info->sbat_size = size;
        }
        if (size >= 16 && section_is_vendor_cert(buf, len, coff, e)) {
            // cert_table: authorized size, deauthorized size, authorized offset, deauthorized offset (section-relative)
            uint32_t a_size = rd32_le(buf + ptr), a_off = rd32_le(buf + ptr + 8);
            if (a_size && a_off <= size && a_size <= size - a_off) {
                info->vendor_cert_ptr = ptr + a_off;
                info->vendor_cert_size = a_size;
            }
        }
        secs[n].ptr = ptr;
        secs[n].size = size;
        n++;
        sum_of_bytes += size;
    }
    if (sum_of_bytes > len) { // overlapping sections: thousands of them would hash the same bytes for minutes
        free(secs);
        return BOOTLE_ERR_CORRUPT_DATA;
    }
    if (n > 1) qsort(secs, n, sizeof(*secs), cmp_section);
    for (size_t i = 0; i < n; i++) sha256_update(&ctx, buf + secs[i].ptr, secs[i].size);
    free(secs);

    // Trailing data, excluding the certificate table
    if (sum_of_bytes < len) {
        uint64_t extra = len - sum_of_bytes;
        if (info->has_authenticode) {
            extra = info->cert_table_size > extra ? 0 : extra - info->cert_table_size;
        }
        sha256_update(&ctx, buf + sum_of_bytes, (size_t)extra);
    }
    uint8_t digest[32];
    sha256_final(&ctx, digest);
    for (size_t i = 0; i < 32; i++) {
        snprintf(info->authenticode_sha256 + i * 2, 3, "%02x", digest[i]);
    }

    // 6. Compare with Secure Boot DBX revocations
    const rules_dbx_set_t *dbx = NULL;
    bootle_error_t err = rules_get_dbx(&dbx);
    if (err != BOOTLE_OK) return err;
    for (int i = 0; i < dbx->count; i++) {
        if (strcasecmp(info->authenticode_sha256, dbx->entries[i].sha256) == 0) {
            info->is_revoked_dbx = true;
            snprintf(info->matched_threat, sizeof(info->matched_threat), "%s", dbx->entries[i].threat);
            info->matched_severity = (bootle_severity_t)rules_severity_level(dbx->entries[i].severity);
            break;
        }
    }

    return BOOTLE_OK;
}

// shim's cumulative SbatLevel 2025051000 (grub,5 for the 2025 GRUB CVEs): firmware with this SbatLevel refuses older
// generations, so a loader below it is a known-vulnerable build (the downgrade BlackLotus-style bootkits rely on) or a
// stale leftover.
// shortcut: table is fixed at 2025051000, update when shim ships a newer SbatLevel.
static const struct { const char *component; int generation; } SBAT_LEVEL[] = {
    { "shim", 4 }, { "grub", 5 }, { "grub.debian", 4 }, { "grub.peimage", 2 }, { "grub.proxmox", 2 },
};

// Writes the first "<component>,<generation>" row of a .sbat CSV that is below SBAT_LEVEL into out.
static void sbat_check(const uint8_t *sbat, uint32_t size, char *out, size_t out_len) {
    char csv[4096];
    size_t n = size < sizeof(csv) - 1 ? size : sizeof(csv) - 1;
    memcpy(csv, sbat, n);
    csv[n] = '\0';
    out[0] = '\0';
    char *save = NULL;
    for (char *line = strtok_r(csv, "\n", &save); line; line = strtok_r(NULL, "\n", &save)) {
        char *comma = strchr(line, ',');
        if (!comma) continue;
        *comma = '\0';
        int gen = atoi(comma + 1);
        for (size_t i = 0; i < sizeof(SBAT_LEVEL) / sizeof(SBAT_LEVEL[0]); i++) {
            if (strcmp(line, SBAT_LEVEL[i].component) == 0 && gen < SBAT_LEVEL[i].generation) {
                snprintf(out, out_len, "%.40s,%d", line, gen);
                return;
            }
        }
    }
}

// Read a whole EFI binary (at most 64 MB) into a malloc'd buffer, never through a symlink. Larger files fail with
// BOOTLE_ERR_IO: too large is unread, not corrupt (a 100 MB GPU driver, nvlddmkm.sys, is not "not a valid PE").
static bootle_error_t read_efi(const char *path, uint8_t **out, long *out_len) {
    size_t len = 0;
    int err = scan_read_regular_file(path, 64u * 1024u * 1024u, true, false, out, &len);
    if (err == ENOMEM) return BOOTLE_ERR_OUT_OF_MEMORY;
    if (err) return BOOTLE_ERR_IO;
    if (len == 0) {
        free(*out);
        *out = NULL;
        return BOOTLE_ERR_CORRUPT_DATA;
    }
    *out_len = (long)len;
    return BOOTLE_OK;
}

bootle_error_t uefi_parse_pe_file(const char *path, pe_efi_info_t *info) {
    if (!path || !info) return BOOTLE_ERR_INVALID_ARG;
    uint8_t *buf = NULL;
    long fsize = 0;
    bootle_error_t rd = read_efi(path, &buf, &fsize);
    if (rd != BOOTLE_OK) return rd;

    bootle_error_t ret = uefi_parse_pe_buffer(buf, (size_t)fsize, info);
    if (ret == BOOTLE_OK && info->exec_size) { // range already bounds-checked by the parser
        size_t hist[256] = { 0 };
        for (uint32_t i = 0; i < info->exec_size; i++) hist[buf[info->exec_ptr + i]]++;
        info->exec_entropy = entropy_bits(hist, info->exec_size);
    }
    if (ret == BOOTLE_OK && info->sbat_size) sbat_check(buf + info->sbat_ptr, info->sbat_size, info->sbat_revoked,
                                                       sizeof(info->sbat_revoked));
    if (ret == BOOTLE_OK) authenticode_verify(buf, (size_t)fsize, info);
    // Callers ignore YARA hits on Microsoft-signed binaries; still check rule load status so missing rules stay INCOMPLETE.
    if (ret == BOOTLE_OK) {
        if (info->authenticode_microsoft) ret = yara_rules_status();
        else ret = yara_scan_buffer(buf, (size_t)fsize, info->yara, YARA_MAX_MATCHES, &info->yara_count);
    }
    snprintf(info->file_path, sizeof(info->file_path), "%s", path);
    free(buf);

    return ret;
}

#define UEFI_PACKED_ENTROPY_BITS 7.2
#define UEFI_PACKED_MIN_BYTES 4096u

static void add_uefi_threat(uefi_scan_result_t *result,
                            const char *threat_name,
                            const char *file_path,
                            const char *sha256,
                            const char *rule_id,
                            bootle_severity_t severity,
                            const char *description) {
    // Count past a full table so the verdict knows a finding, maybe a worse one, was dropped.
    if (!result || result->bootkits_detected++ >= MAX_UEFI_THREATS) return;

    uefi_threat_finding_t *f = &result->findings[result->bootkits_detected - 1];
    snprintf(f->threat_name, sizeof(f->threat_name), "%s", threat_name ? threat_name : "UEFI Anomaly");
    snprintf(f->file_path, sizeof(f->file_path), "%s", file_path ? file_path : "");
    snprintf(f->sha256, sizeof(f->sha256), "%s", sha256 ? sha256 : "");
    snprintf(f->rule_id, sizeof(f->rule_id), "%s", rule_id ? rule_id : "RULE_UNKNOWN");
    f->severity = severity;
    snprintf(f->description, sizeof(f->description), "%s", description ? description : "");

    LOG_CRITICAL("[BOOTKIT ALERT] %s in %s (Rule: %s, Severity: %s)",
                 f->threat_name, f->file_path, f->rule_id, bootle_severity_str(f->severity));
}

// The first shim with a built-in distro CA in dir, read and parsed: the caller frees *shim. False when there is none.
static bool load_shim(const char *dir, uint8_t **shim, pe_efi_info_t *sh) {
    static const char *const names[] = { "shimx64.efi", "shim.efi", "bootx64.efi", "shimaa64.efi", "bootaa64.efi",
                                         "shimia32.efi", "bootia32.efi" };
    DIR *dp = opendir(dir);
    if (!dp) return false;
    bool found = false;
    struct dirent *de;
    while (!found && (de = readdir(dp)) != NULL) {
        bool named = false;
        for (size_t i = 0; i < sizeof(names) / sizeof(names[0]); i++) named = named || strcasecmp(de->d_name, names[i]) == 0;
        char path[PATH_MAX];
        if (!named || (size_t)snprintf(path, sizeof(path), "%s/%s", dir, de->d_name) >= sizeof(path)) continue;
        // A symlinked shim on a non-FAT ESP or --scan-dir target could point at a host or live-USB file.
        struct stat st;
        long len = 0;
        if (lstat(path, &st) != 0 || !S_ISREG(st.st_mode)) continue;
        if (read_efi(path, shim, &len) != BOOTLE_OK) continue;
        found = uefi_parse_pe_buffer(*shim, (size_t)len, sh) == BOOTLE_OK && sh->vendor_cert_size;
        if (!found) free(*shim);
    }
    closedir(dp);
    return found;
}

// Whether a shim in any EFI/<vendor> folder of the ESP trusts the image (a kernel or UKI in EFI/Linux has none beside it).
static bool other_shim_trusts(const char *efi_path, const uint8_t *img, size_t img_len, const pe_efi_info_t *pe) {
    char efi[PATH_MAX], dir[PATH_MAX];
    if ((size_t)snprintf(efi, sizeof(efi), "%s", efi_path) >= sizeof(efi)) return false;
    char *last = NULL;
    for (char *p = efi; (p = strcasestr(p, "/EFI/")) != NULL; p += 4) last = p;
    if (!last) return false;
    last[4] = '\0';
    DIR *dp = opendir(efi);
    if (!dp) return false;
    bool ok = false;
    struct dirent *de;
    struct stat st;
    while (!ok && (de = readdir(dp)) != NULL) {
        uint8_t *shim;
        pe_efi_info_t sh;
        if (de->d_name[0] == '.' || (size_t)snprintf(dir, sizeof(dir), "%s/%s", efi, de->d_name) >= sizeof(dir) ||
            lstat(dir, &st) != 0 || !S_ISDIR(st.st_mode) || !load_shim(dir, &shim, &sh))
            continue;
        ok = authenticode_chains_to(img, img_len, pe, shim + sh.vendor_cert_ptr, sh.vendor_cert_size);
        free(shim);
    }
    closedir(dp);
    return ok;
}

// OEM tools (BIOS update, diagnostics) are signed by the OEM, whose key only its own firmware knows.
static bool oem_folder(const char *path) {
    static const char *const vendors[] = { "EFI/HP/", "EFI/Dell/", "EFI/Lenovo/", "EFI/APPLE/" };
    for (size_t i = 0; i < sizeof(vendors) / sizeof(vendors[0]); i++)
        if (strcasestr(path, vendors[i])) return true;
    return false;
}

// A later-stage loader next to a shim (grubx64.efi, mmx64.efi, a kernel) must be signed by the distro CA built into
// that shim, or shim refuses it unless the owner enrolled the key as a MOK. Shim's own signer is judged separately.
// With no shim beside it only the firmware's own keys count, and the signer is not one a stock machine has.
// shortcut: the shim's deauthorized (vendor dbx) list is not checked, add it if a revoked distro build shows up.
static void check_later_stage_signer(const char *efi_path, const pe_efi_info_t *pe, uefi_scan_result_t *result) {
    char dir[PATH_MAX];
    snprintf(dir, sizeof(dir), "%s", efi_path);
    char *slash = strrchr(dir, '/');
    if (!slash) return;
    *slash = '\0';
    uint8_t *img = NULL, *shim = NULL;
    long img_len = 0;
    pe_efi_info_t now, sh; // now is parsed from this read: the file may have changed since pe was filled
    bool valid = false;
    if (read_efi(efi_path, &img, &img_len) == BOOTLE_OK && uefi_parse_pe_buffer(img, (size_t)img_len, &now) == BOOTLE_OK) {
        authenticode_verify(img, (size_t)img_len, &now);
        valid = now.authenticode_state == AUTHENTICODE_VALID;
    }
    if (valid && load_shim(dir, &shim, &sh)) {
        if (!authenticode_chains_to(img, (size_t)img_len, &now, shim + sh.vendor_cert_ptr, sh.vendor_cert_size))
            add_uefi_threat(result, "Loader Not Signed By Its Shim's Distro", efi_path, pe->sha256,
                            "UEFI_LOADER_NOT_SHIM_VENDOR", SEVERITY_MEDIUM,
                            "Validly signed, but not by the distro CA built into the shim beside it: expected only if the "
                            "owner signed it with an enrolled MOK key");
        free(shim);
    } else if (valid && pe->subsystem >= 10 && pe->subsystem <= 13 &&
               !other_shim_trusts(efi_path, img, (size_t)img_len, &now)) {
        bool oem = oem_folder(efi_path);
        add_uefi_threat(result, "Loader Signed By An Unknown Key", efi_path, pe->sha256, "UEFI_LOADER_UNKNOWN_SIGNER",
                        oem ? SEVERITY_LOW : SEVERITY_MEDIUM,
                        oem ? "OEM tool signed by neither Microsoft nor a distro whose shim is on this ESP: normally the "
                              "OEM's own key"
                            : "Validly signed, but by neither Microsoft nor a distro whose shim is on this ESP: expected only "
                              "if the owner enrolled their own Secure Boot keys (sbctl)");
    }
    free(img);
}

static bool has_ext(const char *name, const char *ext) {
    size_t n = strlen(name), e = strlen(ext);
    return n >= e && strcasecmp(name + n - e, ext) == 0;
}

// Only by its name a first-stage loader: the removable-media fallback EFI/BOOT/BOOT*.EFI (systemd-boot, rEFInd and
// Ventoy install unsigned ones there) or an OEM tool under EFI/<vendor>/. bootmgfw and shim are not.
static bool fallback_loader(const char *path, const char *base) {
    return strncasecmp(base, "boot", 4) == 0 && strncasecmp(base, "bootmgfw", 8) != 0 && strcasestr(path, "EFI/BOOT/") &&
           !strcasestr(path, "Microsoft/Boot/");
}

static bool oem_loader(const char *path, const char *base) {
    return strncasecmp(base, "boot", 4) == 0 && oem_folder(path);
}

bootle_error_t uefi_inspect_efi_file(const char *efi_path, uefi_scan_result_t *result) {
    if (!efi_path || !result) return BOOTLE_ERR_INVALID_ARG;

    pe_efi_info_t pe;
    bootle_error_t err = uefi_parse_pe_file(efi_path, &pe);
    if (err != BOOTLE_OK) {
        LOG_WARN("Could not parse PE/COFF file '%s' (err: %d)", efi_path, err);
        result->files_unreadable++;
        return err;
    }
    result->efi_files_scanned++;

    // 1. Check if binary is explicitly revoked in Secure Boot DBX
    if (pe.is_revoked_dbx) {
        add_uefi_threat(result,
                        pe.matched_threat,
                        efi_path,
                        pe.sha256,
                        "UEFI_DBX_REVOCATION_MATCH",
                        pe.matched_severity,
                        "EFI executable matches a known revoked bootkit or vulnerable loader in the Secure Boot DBX");
    }

    // First-stage loaders (BOOTX64.EFI, shim, bootmgfw) are what the firmware itself runs, and on a stock machine
    // only Microsoft's keys are trusted there. Later stages (grub, kernels) must chain to their shim's distro CA.
    const char *base = strrchr(efi_path, '/');
    base = base ? base + 1 : efi_path;
    bool first_stage = strncasecmp(base, "boot", 4) == 0 || strncasecmp(base, "shim", 4) == 0;
    bool oem = oem_loader(efi_path, base);

    // 2. Unsigned image the firmware would run. Resource-only PEs (Windows bootres.dll.mui,
    // subsystem 2/3) are never loaded by firmware, so a missing signature there is not a finding.
    if (!pe.has_authenticode && pe.subsystem >= 10 && pe.subsystem <= 13) {
        add_uefi_threat(result,
                        "Unsigned EFI Bootloader / Driver",
                        efi_path,
                        pe.sha256,
                        "UEFI_MISSING_AUTHENTICODE",
                        // memtest, systemd-boot, rEFInd, Ventoy ship unsigned; so do 32-bit shims (Fedora shimia32),
                        // which x86-64 firmware never runs
                        first_stage && pe.machine_type != 0x14c && !oem && !fallback_loader(efi_path, base)
                            ? SEVERITY_HIGH : SEVERITY_MEDIUM,
                        pe.machine_type == 0x14c ? "32-bit (IA32) EFI executable has no embedded Authenticode signature: "
                                                   "only 32-bit UEFI firmware would run it"
                                                 : "EFI executable does not contain an embedded Authenticode signature table");
    }

    if (pe.authenticode_state == AUTHENTICODE_HASH_MISMATCH) {
        add_uefi_threat(result,
                        has_ext(base, ".efi") ? "Tampered Signed EFI Image"
                                         : "Signed Non-EFI Image Hash Mismatch",
                        efi_path,
                        pe.sha256,
                        "UEFI_AUTHENTICODE_HASH_MISMATCH",
                        // Firmware boots .efi files; a PE under another name (Dell BIOS_CUR.rcv recovery capsules)
                        // is an update payload whose signed layout differs
                        has_ext(base, ".efi") ? SEVERITY_CRITICAL : SEVERITY_MEDIUM,
                        has_ext(base, ".efi") ? "Authenticode signature is intact but the image was modified after signing (patched loader)"
                                         : "Signed PE that is not a .efi file fails its image hash: firmware update capsules "
                                           "(Dell .rcv) do; a patched loader renamed to hide does too");
    } else if (pe.authenticode_state == AUTHENTICODE_UNSUPPORTED && pe.subsystem >= 10 && pe.subsystem <= 13) {
        // Only a SHA-1 (or SHA-384) signature: bootle cannot check it covers this image, so it vouches for nothing.
        add_uefi_threat(result,
                        "Unverifiable Authenticode Signature",
                        efi_path,
                        pe.sha256,
                        "UEFI_AUTHENTICODE_UNSUPPORTED",
                        first_stage && pe.machine_type != 0x14c ? SEVERITY_HIGH : SEVERITY_MEDIUM,
                        "Signed only with a digest bootle does not re-hash (SHA-1 or SHA-384): the signature is not "
                        "known to cover this image");
    } else if (pe.authenticode_state == AUTHENTICODE_INVALID) {
        add_uefi_threat(result,
                        "Invalid Authenticode Signature",
                        efi_path,
                        pe.sha256,
                        "UEFI_AUTHENTICODE_INVALID",
                        // OEM firmware capsules (Dell .rcv, .cap) wrap a signed layout bootle does not parse
                        has_ext(base, ".rcv") || has_ext(base, ".cap") ? SEVERITY_MEDIUM : SEVERITY_HIGH,
                        "Certificate table is malformed or its PKCS#7 signature does not verify");
    }

    if (pe.authenticode_state == AUTHENTICODE_VALID && !pe.authenticode_microsoft && first_stage) {
        add_uefi_threat(result,
                        "First-Stage Loader Not Signed By Microsoft",
                        efi_path,
                        pe.sha256,
                        "UEFI_FIRST_STAGE_NOT_MICROSOFT",
                        oem ? SEVERITY_MEDIUM : SEVERITY_HIGH, // OEM tools (EFI/HP, EFI/Dell) are signed by the OEM
                        "Validly signed, but not by a Microsoft key: expected only if the owner enrolled their own Secure Boot keys");
    }
    if (pe.authenticode_state == AUTHENTICODE_VALID && !pe.authenticode_microsoft && !first_stage)
        check_later_stage_signer(efi_path, &pe, result);

    // 3. Heuristic: compressed or encrypted code (packer / loader stub). Normal x86-64 code is about 6 bits/byte.
    // A Linux EFI-stub kernel or UKI holds a compressed kernel by design.
    if (!pe.is_linux_kernel && pe.exec_size >= UEFI_PACKED_MIN_BYTES && pe.exec_entropy >= UEFI_PACKED_ENTROPY_BITS) {
        add_uefi_threat(result,
                        "Packed EFI Executable",
                        efi_path,
                        pe.sha256,
                        "UEFI_PACKED_CODE_SECTION",
                        SEVERITY_MEDIUM,
                        "Executable section is high-entropy (compressed or encrypted code), typical of packed bootkit loaders");
    }

    // Microsoft signs only NX-compatible third-party loaders since 2024; an old or rebuilt loader lacks the flag.
    if (first_stage && pe.subsystem == 10 && !(pe.dll_characteristics & 0x0100)) {
        add_uefi_threat(result, "Boot Loader Not NX-Compatible", efi_path, pe.sha256, "UEFI_NO_NX_COMPAT", SEVERITY_LOW,
                        "First-stage loader lacks the NX_COMPAT flag: older builds do too, but Microsoft no longer signs such loaders");
    }

    if (pe.sbat_revoked[0]) {
        char desc[256];
        snprintf(desc, sizeof(desc), "SBAT entry %s is below the current SbatLevel: a revoked, known-vulnerable loader",
                 pe.sbat_revoked);
        add_uefi_threat(result, "SBAT-Revoked Boot Loader", efi_path, pe.sha256, "UEFI_SBAT_REVOKED", SEVERITY_MEDIUM,
                        desc);
    }

    // A valid Microsoft signature outranks a heuristic rule: genuine Windows loaders are not YARA-reported.
    for (int i = 0; i < pe.yara_count && !pe.authenticode_microsoft; i++) {
        add_uefi_threat(result, "YARA Rule Match", efi_path, pe.sha256, pe.yara[i].rule, pe.yara[i].severity,
                        pe.yara[i].description);
    }

    return BOOTLE_OK;
}

// Where a file sits on the ESP, not what it contains: layouts used by known bootkits. rel is relative to the ESP root.
static void check_esp_layout(const char *full_path, const char *rel, uefi_scan_result_t *result) {
    const char *base = strrchr(rel, '/');
    base = base ? base + 1 : rel;
    // BlackLotus: a vulnerable Windows boot manager chain in ESP:/system32, and its payload as
    // EFI/Microsoft/Boot/grubx64.efi so the shim it installs as bootmgfw.efi runs it.
    if (strncasecmp(rel, "system32/", 9) == 0)
        add_uefi_threat(result, "Windows Boot Files Outside EFI/Microsoft", full_path, "", "UEFI_ESP_SYSTEM32",
                        SEVERITY_HIGH, "Executable in ESP:/system32, where BlackLotus stages its vulnerable boot chain");
    if (strcasestr(rel, "EFI/Microsoft/") && (strncasecmp(base, "grub", 4) == 0 || strncasecmp(base, "shim", 4) == 0))
        add_uefi_threat(result, "Linux Loader In Windows Boot Directory", full_path, "", "UEFI_ESP_FOREIGN_LOADER",
                        SEVERITY_HIGH, "GRUB or shim inside EFI/Microsoft, the BlackLotus payload layout");
    // A loader renamed aside so a replacement can chainload it (bootmgfw.efi.bak, grubx64-real.efi).
    static const char *const loaders[] = { "bootmgfw", "bootx64", "grubx64", "shimx64" };
    static const char *const aside[] = { "real", ".bak", ".old", "orig" };
    for (size_t i = 0; i < sizeof(loaders) / sizeof(loaders[0]); i++) {
        if (!strcasestr(base, loaders[i])) continue;
        for (size_t j = 0; j < sizeof(aside) / sizeof(aside[0]); j++) {
            if (!strcasestr(base, aside[j])) continue;
            add_uefi_threat(result, "Shadowed Boot Loader", full_path, "", "UEFI_ESP_SHADOW_LOADER", SEVERITY_MEDIUM,
                            "Copy of a boot loader renamed aside, how a replacement loader chainloads the original");
            return;
        }
    }
}

#define ESP_MAX_DEPTH 32

static void scan_esp_dir_recursive(const char *base_path, size_t root_len, uefi_scan_result_t *result, int depth) {
    DIR *dir = depth <= ESP_MAX_DEPTH ? opendir(base_path) : NULL;
    if (!dir) {
        LOG_WARN("ESP: folder %s not read (%s)", base_path, depth > ESP_MAX_DEPTH ? "too deep" : strerror(errno));
        result->files_unreadable++;
        return;
    }

    struct dirent *entry;
    while ((entry = readdir(dir)) != NULL) {
        if (strcmp(entry->d_name, ".") == 0 || strcmp(entry->d_name, "..") == 0) {
            continue;
        }

        char full_path[PATH_MAX];
        int w = snprintf(full_path, sizeof(full_path), "%s/%s", base_path, entry->d_name);
        struct stat st;
        // FAT has no symlinks; one on an ext4 /boot/efi can point outside the target, so none is followed.
        if (w < 0 || (size_t)w >= sizeof(full_path) || lstat(full_path, &st) != 0) {
            LOG_WARN("ESP: cannot read %s", full_path);
            result->files_unreadable++;
            continue;
        }
        if (S_ISLNK(st.st_mode)) {
            LOG_WARN("ESP: symlink %s not followed", full_path);
        } else if (S_ISDIR(st.st_mode)) {
            scan_esp_dir_recursive(full_path, root_len, result, depth + 1);
        } else if (S_ISREG(st.st_mode)) {
            // By content, not name: a renamed payload (grubx64.bak) or a systemd-boot kernel is still a PE.
            char magic[2] = { 0 };
            FILE *fp = fopen_regular(full_path);
            if (!fp) {
                LOG_WARN("ESP: cannot open %s", full_path);
                result->files_unreadable++;
            } else {
                size_t got = fread(magic, 1, sizeof(magic), fp);
                if (ferror(fp)) result->files_unreadable++;
                fclose(fp);
                if (got == 2 && magic[0] == 'M' && magic[1] == 'Z') {
                    uefi_inspect_efi_file(full_path, result);
                    check_esp_layout(full_path, full_path + root_len + 1, result);
                }
            }
        }
    }
    closedir(dir);
}

bootle_error_t uefi_inspect_esp_directory(const char *esp_dir, uefi_scan_result_t *result) {
    if (!esp_dir || !result) return BOOTLE_ERR_INVALID_ARG;
    // Per-file errors are counted during the walk; unusable rules fail the whole engine.
    const rules_dbx_set_t *dbx;
    bootle_error_t rules_err = rules_get_dbx(&dbx);
    if (rules_err == BOOTLE_OK) rules_err = yara_rules_status();
    if (rules_err != BOOTLE_OK) return rules_err;

    // Without trailing slashes, so a file's path relative to the ESP never starts with '/' (UEFI_ESP_SYSTEM32).
    char root[PATH_MAX];
    size_t len = strlen(esp_dir);
    if (len >= sizeof(root)) return BOOTLE_ERR_INVALID_ARG;
    while (len > 1 && esp_dir[len - 1] == '/') len--;
    memcpy(root, esp_dir, len);
    root[len] = '\0';
    LOG_INFO("Scanning EFI System Partition (ESP) at: %s", root);
    scan_esp_dir_recursive(root, len, result, 0);

    LOG_INFO("ESP scan complete: %d EFI files inspected, %d unreadable, %d bootkits/anomalies flagged",
             result->efi_files_scanned, result->files_unreadable, result->bootkits_detected);
    return BOOTLE_OK;
}
