/**
 * @file windows_boot.h
 * @brief Windows boot chain on a mounted NTFS root: Authenticode of the loader, kernel and boot drivers.
 */
#ifndef BOOTLE_WINDOWS_BOOT_H
#define BOOTLE_WINDOWS_BOOT_H

#include "bootle.h"

#ifdef __cplusplus
extern "C" {
#endif

#define MAX_WINBOOT_THREATS 32

typedef struct {
    char file_path[512];
    char sha256[65];              /* whole file; "" when it could not be read */
    char reason[96];
    char rule_id[32];             /* WIN_* for persistence and ransomware findings; "" for boot chain findings */
    bootle_severity_t severity;
} winboot_finding_t;

typedef struct {
    int files_checked;
    int drivers_unsigned;         /* no embedded signature and no hash in a verified Microsoft catalog */
    int catalog_signed;           /* no embedded signature, hash listed in a verified Microsoft catalog (CatRoot) */
    int drivers_third_party;      /* intact signature, signer not under a Microsoft root */
    int not_checked;              /* SHA-1/SHA-384 signed, too large or failed to read, a boot-start file not found, a
                                   * registry hive missing or damaged, or a scheduled task past the 512-file /
                                   * depth-6 cap, unreadable or malformed */
    int core_unverified;          /* core boot files (winload, ntoskrnl, ...) not read or SHA-1/SHA-384 signed */
    int boot_start;               /* services with Start = 0 in the SYSTEM hive */
    int threats_detected;
    winboot_finding_t findings[MAX_WINBOOT_THREATS];
    char os_name[128];            /* as winboot_os_version, read from the SOFTWARE hive the scan already loads; */
    char os_version[64];          /* "" when that hive was not read */
    char os_build[64];
} winboot_scan_result_t;

/* <root>/Windows/System32/ntoskrnl.exe exists (names matched case-insensitively). */
bool winboot_is_windows_root(const char *root);
/* SOFTWARE hive Microsoft\Windows NT\CurrentVersion: ProductName (Windows 10 -> 11 from build 22000),
 * DisplayVersion or ReleaseId, CurrentBuild[.UBR]. False when the hive is absent or unreadable. */
bool winboot_os_version(const char *root, char *os, size_t os_cap, char *ver, size_t ver_cap, char *build,
                        size_t build_cap);

/* Core files (winload, winresume, ntoskrnl, hal, ci) must carry an intact signature chaining to Microsoft;
 * a driver in System32/drivers, or a boot-start driver (SYSTEM hive) elsewhere, is flagged when its embedded
 * signature is broken. */
bootle_error_t winboot_scan_rootfs(const char *root, winboot_scan_result_t *res);
/* Tests only: trust catalogs whose signer chains to ca_der (DER X.509) instead of Microsoft's roots; NULL restores
 * them. The bytes are not copied. */
void winboot_set_catalog_ca(const uint8_t *ca_der, size_t ca_len);
/* <esp>/EFI/Microsoft/Boot/BCD: flags testsigning, nointegritychecks, the boot and kernel debuggers, and a Windows
 * loader entry whose path is not winload. Findings are appended to res. BOOTLE_ERR_NOT_FOUND: no BCD store. */
bootle_error_t winboot_check_bcd(const char *esp, winboot_scan_result_t *res);
/* Calls fn with the path of each core file present (winload, winresume, ntoskrnl, hal, ci). */
/* Newest TCG log Windows saved at boot under <root>/Windows/Logs/MeasuredBoot: *found = the Authenticode hash
 * (hex) is among the EFI applications that boot loaded. log_name gets the log's name. BOOTLE_ERR_NOT_FOUND: no
 * log; BOOTLE_ERR_CORRUPT_DATA: malformed log. */
bootle_error_t winboot_measured_has(const char *root, const char *authenticode_hex, bool *found, char *log_name,
                                   size_t n);
/* EVTX buffer: number of chunks holding a log-clear event (1102/104), -1 when it is not an EVTX file.
 * *records gets the event count summed over valid chunks; only bytes before a chunk's FreeSpaceOffset are searched. */
int winboot_evtx_scan(const uint8_t *buf, size_t len, uint64_t *records);
/* Why a Run value or service ImagePath looks hostile ("runs a script host", "runs from a user-writable folder"),
 * or NULL. Script hosts count only as a whole program name, so a folder named powershell_notes does not. */
const char *winboot_suspect_command(const char *cmd);
/* One Task Scheduler XML file (UTF-8, or UTF-16 with or without a BOM, at most 256 KiB): why an <Exec> action
 * looks hostile (encoded or hidden PowerShell, mshta/certutil/bitsadmin/regsvr32/rundll32 with a URL or a
 * user-writable path, a script host with a user-writable path, a program in Temp, AppData, Users\Public or
 * ProgramData), or NULL. The worst action counts: *sev gets its severity (MEDIUM for AppData or ProgramData alone),
 * cmdline its Command and Arguments. *incomplete: malformed XML, so an action may have been missed. buf need not be
 * NUL-terminated. */
const char *winboot_inspect_task(const uint8_t *buf, size_t len, char *cmdline, size_t n, bootle_severity_t *sev,
                                 bool *incomplete);
/* As winboot_inspect_task, reason only. */
const char *winboot_inspect_task_xml(const uint8_t *buf, size_t len, char *cmdline, size_t n);
void winboot_each_core_file(const char *root, void (*fn)(const char *path, void *user), void *user);

#ifdef __cplusplus
}
#endif

#endif /* BOOTLE_WINDOWS_BOOT_H */
