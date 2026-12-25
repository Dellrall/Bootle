/**
 * @file preload_scanner.h
 * @brief Offline forensic scanner for LD_PRELOAD rootkits and PAM interceptors.
 */
#ifndef BOOTLE_PRELOAD_SCANNER_H
#define BOOTLE_PRELOAD_SCANNER_H

#include "bootle.h"

#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define MAX_PRELOAD_THREATS 32

typedef struct {
    char file_path[256];
    char threat_name[64];
    char target_library[256];
    char sha256[65];
    char rule_id[64];
    char description[256];
    bootle_severity_t severity; /* CRITICAL, except YARA matches (their rule's severity) and ACCT_* rules */
} preload_finding_t;

typedef struct {
    int files_scanned;
    int files_unreadable; /* config files unreadable or over 1 MiB, folders and ELF files the YARA sweep could not read or finish */
    int threats_detected;
    preload_finding_t findings[MAX_PRELOAD_THREATS];
} preload_scan_result_t;

/**
 * @brief Audit every library listed in <root>/etc/ld.so.preload (whitespace/':' separated, '#' comments),
 *        LD_PRELOAD and LD_AUDIT in <root>/etc/environment, suspicious ld.so.conf.d search paths, modprobe.d
 *        install hooks (PERSIST_MODPROBE_INSTALL), udev RUN hooks (PERSIST_UDEV_RUN), systemd Exec lines of units and
 *        *.service.d drop-ins (PERSIST_SYSTEMD_EXEC), their LD_PRELOAD/LD_AUDIT (PERSIST_SYSTEMD_PRELOAD), admin systemd
 *        generators (PERSIST_SYSTEMD_GENERATOR), cron jobs and rc.local (PERSIST_CRON), shell profiles (PERSIST_SHELL_PROFILE)
 *        authorized_keys forced commands (PERSIST_SSH_FORCED_COMMAND), PAM stacks (PERSIST_PAM_PERMIT, PERSIST_PAM_EXEC,
 *        PERSIST_PAM_MODULE_PATH), sshd_config (PERSIST_SSHD_EMPTY_PASSWORDS,
 *        PERSIST_SSHD_AUTHKEYS_COMMAND, PERSIST_SSHD_FORCE_COMMAND) that run temp/hidden-path programs
 *        or code fetched at run time (curl/wget/base64 piped into a shell), and known rootkit install
 *        paths from rootkit_file_iocs.json (IOC_*), and the signed YARA rules over every ELF file directly in the
 *        program, library, PAM module and temp folders (bin, sbin, lib, lib/security, usr/local, tmp, ...).
 *        Account triage: a second UID 0
 *        account (ACCT_UID0_ALIAS), an empty shadow password (ACCT_EMPTY_PASSWORD), sudoers NOPASSWD: ALL
 *        (ACCT_SUDO_NOPASSWD_ALL), zeroed wtmp records (ACCT_WTMP_ZEROED) and shell history linked to /dev/null
 *        (ACCT_HISTORY_DEVNULL).
 * @param target_rootfs Path to mounted target rootfs (e.g. /tmp/bootle_target_mnt).
 * @param result Output structure to record findings.
 * @return BOOTLE_OK on success; BOOTLE_ERR_IO if a present preload/environment file or any audited config file cannot be
 *         read (files_unreadable counts the latter),
 *         BOOTLE_ERR_CORRUPT_DATA if it exceeds 1 MiB or the IOC or YARA rules fail their seal, other negative codes on failure.
 */
bootle_error_t preload_scan_rootfs(const char *target_rootfs, preload_scan_result_t *result);

typedef enum {
    PRELOAD_CONF_SYSTEMD,  /* unit or drop-in */
    PRELOAD_CONF_PAM,      /* /etc/pam.d/<service> */
    PRELOAD_CONF_SSHD,     /* sshd_config */
    PRELOAD_CONF_SHELL,    /* profile, bashrc */
    PRELOAD_CONF_CRON,     /* crontab */
    PRELOAD_CONF_SSH_KEYS  /* authorized_keys */
} preload_conf_kind_t;

/**
 * @brief Audit one in-memory config file as preload_scan_rootfs would, for the fuzzer.
 * @param buf File bytes; buf[0..len] must be writable (lines are cut in place, a NUL lands at buf[len]).
 * @param file Path reported in findings; its last component names the PAM service.
 */
void preload_scan_conf_buffer(preload_conf_kind_t kind, const char *rootfs, const char *file, char *buf, size_t len,
                              preload_scan_result_t *result);

#ifdef __cplusplus
}
#endif

#endif /* BOOTLE_PRELOAD_SCANNER_H */
