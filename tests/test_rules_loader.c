/**
 * @file test_rules_loader.c
 * @brief Unit tests for signed JSON rules loading and built-in fallback.
 */
#include "test_framework.h"
#include "rules_loader.h"
#include "rules_fixture.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/stat.h>

static const char *const RULE_FILES[] = {
    "uefi_dbx_revocations.json", "lkm_rootkit_signatures.json", "mbr_bootkit_signatures.json"
};

static void write_file(const char *dir, const char *name, const char *data, size_t len) {
    char path[512];
    snprintf(path, sizeof(path), "%s/%s", dir, name);
    FILE *f = fopen(path, "wb");
    if (!f) return;
    fwrite(data, 1, len, f);
    fclose(f);
}

/* Write <name> and, when sign is true, its Ed25519 signature over the given bytes. */
static void write_rules(const char *dir, const char *name, const char *json, bool sign) {
    write_file(dir, name, json, strlen(json));
    if (!sign) return;
    char path[512];
    snprintf(path, sizeof(path), "%s/%s", dir, name);
    rules_fixture_sign(path, json, strlen(json));
}

/* Fresh temp dir as the only rules search location. */
static void use_temp_dir(char *dir_template) {
    if (!mkdtemp(dir_template)) return;
    setenv("BOOTLE_RULES_DIR", dir_template, 1);
    setenv("BOOTLE_RULES_DIR_ONLY", "1", 1);
    rules_reset_cache();
}

static void cleanup_dir(const char *dir) {
    char path[512];
    for (size_t i = 0; i < sizeof(RULE_FILES) / sizeof(RULE_FILES[0]); i++) {
        snprintf(path, sizeof(path), "%s/%s", dir, RULE_FILES[i]);
        unlink(path);
        snprintf(path, sizeof(path), "%s/%s.sig", dir, RULE_FILES[i]);
        unlink(path);
    }
    rmdir(dir);
    rules_fixture_done();
}

static const char *VALID_LKM =
    "{ \"version\": 3, \"meta\": {\"nested\": [1, -2.5e3, true, false, null]},\n"
    "  \"signatures\": [\n"
    "    {\"name\": \"Test \\\"Kit\\\" \\u00e9\", \"rule_id\": \"LKM_T1\", \"severity\": \"HIGH\",\n"
    "     \"description\": \"line\\nbreak\", \"symbols\": [\"evil_a\", \"evil_b\"], \"extra\": {}},\n"
    "    {\"name\": \"Second\", \"rule_id\": \"LKM_T2\", \"severity\": \"LOW\",\n"
    "     \"description\": \"d\", \"symbols\": [\"x\"]}\n"
    "  ]\n}\n";

static const char *VALID_MBR =
    "{\"version\": 2, \"signatures\": [{\"name\": \"T\", \"rule_id\": \"MBR_T\", \"target\": \"vbr_sector\", \"severity\": \"CRITICAL\",\n"
    "  \"unknown_bootloader_only\": true, \"description\": \"d\", \"patterns_hex\": [\"DEad\", \"00ff10\"]}]}";

static void test_valid_signed_file(void) {
    TEST_START("test_valid_signed_file");
    char dir[] = "/tmp/bootle_rules_XXXXXX";
    use_temp_dir(dir);
    write_rules(dir, "lkm_rootkit_signatures.json", VALID_LKM, true);
    write_rules(dir, "mbr_bootkit_signatures.json", VALID_MBR, true);

    const rules_lkm_set_t *lkm = NULL;
    bootle_error_t err = rules_get_lkm(&lkm);
    const rules_mbr_set_t *mbr = NULL;
    bootle_error_t merr = rules_get_mbr(&mbr);
    cleanup_dir(dir);

    ASSERT_INT_EQ(err, BOOTLE_OK, "Sealed LKM rules must load");
    ASSERT_TRUE(lkm != NULL, "Set must not be NULL");
    ASSERT_INT_EQ(lkm->source, RULES_SOURCE_FILE, "Source must be FILE");
    ASSERT_INT_EQ(lkm->count, 2, "Two LKM entries expected");
    ASSERT_STR_EQ(lkm->entries[0].name, "Test \"Kit\" \xc3\xa9", "Escapes and \\u decode");
    ASSERT_STR_EQ(lkm->entries[0].description, "line\nbreak", "\\n decodes");
    ASSERT_INT_EQ(lkm->entries[0].symbol_count, 2, "Two symbols");
    ASSERT_STR_EQ(lkm->entries[0].symbols[1], "evil_b", "Second symbol");
    ASSERT_STR_EQ(lkm->entries[1].rule_id, "LKM_T2", "Second rule id");
    ASSERT_INT_EQ(rules_severity_level(lkm->entries[1].severity), 1, "LOW maps to 1");

    ASSERT_INT_EQ(merr, BOOTLE_OK, "Sealed MBR rules must load");
    ASSERT_INT_EQ(mbr->count, 1, "One MBR entry");
    ASSERT_INT_EQ(mbr->entries[0].target, RULES_MBR_TARGET_VBR, "vbr_sector target");
    ASSERT_TRUE(mbr->entries[0].unknown_bootloader_only, "Flag parsed");
    ASSERT_INT_EQ(mbr->entries[0].pattern_count, 2, "Two patterns");
    ASSERT_INT_EQ((int)mbr->entries[0].pattern_len[1], 3, "Pattern length");
    ASSERT_TRUE(mbr->entries[0].patterns[0][0] == 0xDE && mbr->entries[0].patterns[0][1] == 0xAD, "Hex decoded");
    TEST_PASS("test_valid_signed_file");
}

static void test_missing_signature(void) {
    TEST_START("test_missing_signature");
    char dir[] = "/tmp/bootle_rules_XXXXXX";
    use_temp_dir(dir);
    write_rules(dir, "lkm_rootkit_signatures.json", VALID_LKM, false);
    const rules_lkm_set_t *lkm = NULL;
    bootle_error_t err = rules_get_lkm(&lkm);
    cleanup_dir(dir);
    ASSERT_INT_EQ(err, BOOTLE_ERR_CORRUPT_DATA, "Unsigned rules must be refused");
    ASSERT_TRUE(lkm == NULL, "No set on failure");
    TEST_PASS("test_missing_signature");
}

static void test_signature_mismatch(void) {
    TEST_START("test_signature_mismatch");
    char dir[] = "/tmp/bootle_rules_XXXXXX";
    use_temp_dir(dir);
    write_rules(dir, "lkm_rootkit_signatures.json", VALID_LKM, true);
    char tampered[1024];
    snprintf(tampered, sizeof(tampered), "%s", VALID_LKM);
    tampered[strlen(tampered) - 3] = ' '; /* flip one byte after signing */
    write_file(dir, "lkm_rootkit_signatures.json", tampered, strlen(tampered));
    const rules_lkm_set_t *lkm = NULL;
    bootle_error_t err = rules_get_lkm(&lkm);
    cleanup_dir(dir);
    ASSERT_INT_EQ(err, BOOTLE_ERR_CORRUPT_DATA, "Tampered rules must be refused");
    TEST_PASS("test_signature_mismatch");
}

static void test_malformed_json(void) {
    TEST_START("test_malformed_json");
    static const char *const BAD[] = {
        /* truncated */
        "{\"signatures\": [{\"name\": \"a\", \"rule_id\": \"b\", \"severity\": \"HIGH\", \"descr",
        /* trailing garbage */
        "{\"signatures\": []} x",
        /* name longer than its 64-byte field */
        "{\"signatures\": [{\"name\": \"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\", \"rule_id\": \"b\", \"severity\": \"HIGH\", \"description\": \"d\", \"symbols\": [\"s\"]}]}",
        /* nesting deeper than 16 */
        "{\"x\": [[[[[[[[[[[[[[[[[[1]]]]]]]]]]]]]]]]]], \"signatures\": []}",
        /* invalid severity */
        "{\"signatures\": [{\"name\": \"a\", \"rule_id\": \"b\", \"severity\": \"SEVERE\", \"description\": \"d\", \"symbols\": [\"s\"]}]}",
        /* empty symbol would match everything */
        "{\"signatures\": [{\"name\": \"a\", \"rule_id\": \"b\", \"severity\": \"HIGH\", \"description\": \"d\", \"symbols\": [\"\"]}]}",
        /* trailing comma */
        "{\"signatures\": [],}",
        /* missing rules array */
        "{\"version\": 2, \"rules\": []}",
        /* anti-rollback: missing version */
        "{\"signatures\": []}",
        /* older signed version below RULES_MIN_VERSION */
        "{\"version\": 1, \"signatures\": []}",
        /* version 0, negative, fraction, exponent, leading zero, string, null */
        "{\"version\": 0, \"signatures\": []}",
        "{\"version\": -3, \"signatures\": []}",
        "{\"version\": 2.5, \"signatures\": []}",
        "{\"version\": 2e3, \"signatures\": []}",
        "{\"version\": 02, \"signatures\": []}",
        "{\"version\": \"2\", \"signatures\": []}",
        "{\"version\": null, \"signatures\": []}",
        /* huge: more digits than fit, must not overflow */
        "{\"version\": 99999999999999999999999, \"signatures\": []}",
        /* duplicate version: a low second value must not slip past the first */
        "{\"version\": 2, \"version\": 1, \"signatures\": []}",
        /* truncated right after the version */
        "{\"version\": 2",
    };
    for (size_t i = 0; i < sizeof(BAD) / sizeof(BAD[0]); i++) {
        char dir[] = "/tmp/bootle_rules_XXXXXX";
        use_temp_dir(dir);
        write_rules(dir, "lkm_rootkit_signatures.json", BAD[i], true);
        const rules_lkm_set_t *lkm = NULL;
        bootle_error_t err = rules_get_lkm(&lkm);
        cleanup_dir(dir);
        if (err != BOOTLE_ERR_CORRUPT_DATA) printf("    malformed case %zu accepted\n", i);
        ASSERT_INT_EQ(err, BOOTLE_ERR_CORRUPT_DATA, "Malformed JSON must be refused");
    }
    TEST_PASS("test_malformed_json");
}

static void test_absent_uses_builtin(void) {
    TEST_START("test_absent_uses_builtin");
    char dir[] = "/tmp/bootle_rules_XXXXXX";
    use_temp_dir(dir);
    const rules_dbx_set_t *dbx = NULL;
    const rules_lkm_set_t *lkm = NULL;
    const rules_mbr_set_t *mbr = NULL;
    const rules_ioc_set_t *ioc = NULL;
    bootle_error_t e1 = rules_get_dbx(&dbx);
    bootle_error_t e2 = rules_get_lkm(&lkm);
    bootle_error_t e3 = rules_get_mbr(&mbr);
    bootle_error_t e4 = rules_get_ioc(&ioc);
    cleanup_dir(dir);
    ASSERT_TRUE(e1 == BOOTLE_OK && e2 == BOOTLE_OK && e3 == BOOTLE_OK && e4 == BOOTLE_OK, "Absent rules fall back to built-ins");
    ASSERT_TRUE(ioc->source == RULES_SOURCE_BUILTIN && ioc->count > 0, "IOC built-in non-empty");
    ASSERT_INT_EQ(dbx->source, RULES_SOURCE_BUILTIN, "DBX built-in");
    ASSERT_INT_EQ(lkm->source, RULES_SOURCE_BUILTIN, "LKM built-in");
    ASSERT_INT_EQ(mbr->source, RULES_SOURCE_BUILTIN, "MBR built-in");
    ASSERT_TRUE(dbx->count > 0 && lkm->count > 0 && mbr->count > 0, "Built-in tables non-empty");
    /* Real data, not placeholders: Ubuntu's shim 15 (revoked 2021, Authenticode hash verified against
     * Microsoft's list) must be present; the old fabricated "0123ef"-filler hashes must not. */
    bool real = false, fake = false;
    for (int i = 0; i < dbx->count; i++) {
        if (strcmp(dbx->entries[i].sha256, "007f4c95125713b112093e21663e2d23e3c1ae9ce4b5de0d58a297332336a2d8") == 0)
            real = true;
        if (strstr(dbx->entries[i].sha256, "0123ef89")) fake = true;
    }
    ASSERT_TRUE(real, "Revoked Ubuntu shim 15 is in the built-in dbx");
    ASSERT_TRUE(!fake, "No fabricated dbx hashes");
    TEST_PASS("test_absent_uses_builtin");
}

/* Committed rules/ must verify against the release key and equal the built-in tables exactly. */
static void test_repo_rules_match_builtin(void) {
    TEST_START("test_repo_rules_match_builtin");
    static rules_dbx_set_t file_dbx;
    static rules_lkm_set_t file_lkm;
    static rules_mbr_set_t file_mbr;
    static rules_ioc_set_t file_ioc;
    const rules_dbx_set_t *dbx = NULL;
    const rules_lkm_set_t *lkm = NULL;
    const rules_mbr_set_t *mbr = NULL;
    const rules_ioc_set_t *ioc = NULL;

    setenv("BOOTLE_RULES_DIR", "rules", 1);
    setenv("BOOTLE_RULES_DIR_ONLY", "1", 1);
    rules_reset_cache();
    ASSERT_INT_EQ(rules_get_dbx(&dbx), BOOTLE_OK, "Repo DBX rules load");
    ASSERT_INT_EQ(rules_get_lkm(&lkm), BOOTLE_OK, "Repo LKM rules load");
    ASSERT_INT_EQ(rules_get_mbr(&mbr), BOOTLE_OK, "Repo MBR rules load");
    ASSERT_INT_EQ(rules_get_ioc(&ioc), BOOTLE_OK, "Repo IOC rules load");
    ASSERT_INT_EQ(ioc->source, RULES_SOURCE_FILE, "IOC from file");
    file_ioc = *ioc;
    ASSERT_INT_EQ(dbx->source, RULES_SOURCE_FILE, "DBX from file");
    ASSERT_INT_EQ(lkm->source, RULES_SOURCE_FILE, "LKM from file");
    ASSERT_INT_EQ(mbr->source, RULES_SOURCE_FILE, "MBR from file");
    file_dbx = *dbx;
    file_lkm = *lkm;
    file_mbr = *mbr;

    char dir[] = "/tmp/bootle_rules_XXXXXX";
    use_temp_dir(dir);
    bootle_error_t e1 = rules_get_dbx(&dbx);
    bootle_error_t e2 = rules_get_lkm(&lkm);
    bootle_error_t e3 = rules_get_mbr(&mbr);
    bootle_error_t e4 = rules_get_ioc(&ioc);
    cleanup_dir(dir);
    unsetenv("BOOTLE_RULES_DIR");
    unsetenv("BOOTLE_RULES_DIR_ONLY");
    ASSERT_TRUE(e1 == BOOTLE_OK && e2 == BOOTLE_OK && e3 == BOOTLE_OK, "Built-ins load");

    ASSERT_INT_EQ(file_dbx.count, dbx->count, "DBX counts equal");
    ASSERT_INT_EQ(file_lkm.count, lkm->count, "LKM counts equal");
    ASSERT_INT_EQ(file_mbr.count, mbr->count, "MBR counts equal");
    ASSERT_TRUE(memcmp(file_dbx.entries, dbx->entries, sizeof(dbx->entries)) == 0, "DBX entries identical");
    ASSERT_TRUE(memcmp(file_lkm.entries, lkm->entries, sizeof(lkm->entries)) == 0, "LKM entries identical");
    ASSERT_TRUE(memcmp(file_mbr.entries, mbr->entries, sizeof(mbr->entries)) == 0, "MBR entries identical");
    ASSERT_INT_EQ(e4, BOOTLE_OK, "IOC built-ins load");
    ASSERT_INT_EQ(file_ioc.count, ioc->count, "IOC counts equal");
    ASSERT_TRUE(memcmp(file_ioc.entries, ioc->entries, sizeof(ioc->entries)) == 0, "IOC entries identical");
    TEST_PASS("test_repo_rules_match_builtin");
}

static void test_yara_version_line(void) {
    TEST_START("test_yara_version_line");
    static const char ok[] = "// booto_rules_version: 2\nrule X { condition: true }";
    ASSERT_INT_EQ(rules_yara_version(ok, sizeof(ok) - 1), 2, "version line read");
    ASSERT_INT_EQ(rules_yara_version(ok, 25), -1, "no newline in bounds");
    static const char *const bad[] = {
        "rule X { condition: true }", "/* booto_rules_version: 2 */\n", "// booto_rules_version: \n",
        "// booto_rules_version: 2x\n", "// booto_rules_version: 02\n", "// booto_rules_version: -2\n",
        "// booto_rules_version: 9999999999\n", " // booto_rules_version: 2\n", "",
    };
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        ASSERT_INT_EQ(rules_yara_version(bad[i], strlen(bad[i])), -1, "malformed version line rejected");
    }
    ASSERT_INT_EQ(rules_yara_version(NULL, 0), -1, "NULL rejected");
    TEST_PASS("test_yara_version_line");
}

static void test_volatility(void) {
    TEST_START("test_volatility");
    static const char json[] =
        "[{\"Table Address\": 18446744071, \"Index\": 0, \"Handler Symbol\": \"sys_read\", \"__children\": []},\n"
        " {\"Index\": 1, \"Handler Symbol\": \"UNKNOWN\", \"__children\": []},\n"
        " {\"Address\": 1, \"Name\": \"diamorphine\\u001b[2J\", \"__children\": [\n"
        "   {\"Name\": \"child\", \"Live\": true, \"Note\": null, \"__children\": []}]}]\n";
    volatility_row_t rows[2];
    int n = -1;
    ASSERT_INT_EQ(rules_parse_volatility(json, sizeof(json) - 1, rows, 2, &n), BOOTLE_OK, "Volatility JSON parsed");
    ASSERT_INT_EQ(n, 3, "known syscall handler not flagged; UNKNOWN, module and child flagged");
    ASSERT_STR_EQ(rows[0].detail, "Index=1, Handler Symbol=UNKNOWN", "UNKNOWN handler row");
    ASSERT_STR_EQ(rows[1].detail, "Name=child, Live=true, Note=null", "children come before their parent");
    ASSERT_INT_EQ(rules_parse_volatility("[]", 2, rows, 2, &n), BOOTLE_OK, "empty output is clean");
    ASSERT_INT_EQ(n, 0, "nothing flagged");
    ASSERT_INT_EQ(rules_parse_volatility("Volatility 3 Framework", 22, rows, 2, &n), BOOTLE_ERR_CORRUPT_DATA,
                  "text renderer output rejected");
    ASSERT_INT_EQ(rules_parse_volatility("[{\"a\": 1}] x", 13, rows, 2, &n), BOOTLE_ERR_CORRUPT_DATA, "trailing junk");
    /* The module row (third) is past max: counted, not stored; its escape byte would be '?'. */
    volatility_row_t one[3];
    ASSERT_INT_EQ(rules_parse_volatility(json, sizeof(json) - 1, one, 3, &n), BOOTLE_OK, "parsed again");
    ASSERT_TRUE(strchr(one[2].detail, 0x1b) == NULL && strstr(one[2].detail, "diamorphine?[2J") != NULL,
                "control bytes replaced");
    static const char c1[] = "[{\"Name\": \"a\\u009b2Jb\x9b" "2Jc\\u00e9\"}]"; /* CSI as an escape and as a bare byte */
    ASSERT_INT_EQ(rules_parse_volatility(c1, sizeof(c1) - 1, one, 3, &n), BOOTLE_OK, "C1 row parsed");
    ASSERT_STR_EQ(one[0].detail, "Name=a??2Jb?2Jc\xc3\xa9", "C1 controls replaced, UTF-8 text kept");
    TEST_PASS("test_volatility");
}

/* Read dir/name into buf (NUL-terminated); -1 when absent. */
static long slurp(const char *dir, const char *name, char *buf, size_t cap) {
    char path[512];
    snprintf(path, sizeof(path), "%s/%s", dir, name);
    FILE *f = fopen(path, "rb");
    if (!f) return -1;
    size_t n = fread(buf, 1, cap - 1, f);
    fclose(f);
    buf[n] = '\0';
    return (long)n;
}

static void rm_tree(const char *dir) {
    char cmd[600];
    snprintf(cmd, sizeof(cmd), "rm -rf '%s'", dir);
    if (system(cmd) != 0) fprintf(stderr, "cleanup of %s failed\n", dir);
}

/* Import src into a fresh <tmp>/out; *dst receives that path. */
static bootle_error_t import_into(const char *src, char *tmp, char *dst, size_t dst_cap, int *n, char *why, size_t why_cap) {
    if (!mkdtemp(tmp)) return BOOTLE_ERR_IO;
    snprintf(dst, dst_cap, "%s/out", tmp);
    return rules_import_verified_dir(src, dst, n, why, why_cap);
}

static void test_import_verified(void) {
    TEST_START("test_import_verified");
    char src[] = "/tmp/bootle_import_src_XXXXXX", tmp[] = "/tmp/bootle_import_dst_XXXXXX", dst[256], why[160];
    if (!mkdtemp(src)) return;
    write_rules(src, "lkm_rootkit_signatures.json", VALID_LKM, true);
    write_rules(src, "mbr_bootkit_signatures.json", VALID_MBR, true);
    write_file(src, "README", "not a rules file", 16);
    int n = -1;
    bootle_error_t err = import_into(src, tmp, dst, sizeof(dst), &n, why, sizeof(why));
    static char got[4096];
    long lkm_len = slurp(dst, "lkm_rootkit_signatures.json", got, sizeof(got));
    bool lkm_same = lkm_len >= 0 && strcmp(got, VALID_LKM) == 0;
    long sig_len = slurp(dst, "mbr_bootkit_signatures.json.sig", got, sizeof(got));
    bool readme = slurp(dst, "README", got, sizeof(got)) >= 0;
    struct stat st;
    bool private_dir = stat(dst, &st) == 0 && (st.st_mode & 0777) == 0700;
    char lkm_path[300];
    snprintf(lkm_path, sizeof(lkm_path), "%s/lkm_rootkit_signatures.json", dst);
    bool file_0644 = stat(lkm_path, &st) == 0 && (st.st_mode & 0777) == 0644;
    /* The imported pack loads from its new home. */
    setenv("BOOTLE_RULES_DIR", dst, 1);
    setenv("BOOTLE_RULES_DIR_ONLY", "1", 1);
    rules_reset_cache();
    const rules_lkm_set_t *lkm = NULL;
    bootle_error_t lerr = rules_get_lkm(&lkm);
    rm_tree(src);
    rm_tree(tmp);
    rules_fixture_done();
    ASSERT_INT_EQ(err, BOOTLE_OK, "signed pack imports");
    ASSERT_INT_EQ(n, 2, "two rule files imported");
    ASSERT_TRUE(lkm_same, "file written byte for byte");
    ASSERT_INT_EQ((int)sig_len, 64, "signature copied alongside");
    ASSERT_TRUE(!readme, "unknown files are not copied");
    ASSERT_TRUE(private_dir, "destination created 0700");
    ASSERT_TRUE(file_0644, "rule files are 0644");
    ASSERT_INT_EQ(lerr, BOOTLE_OK, "imported rules load");
    TEST_PASS("test_import_verified");
}

/* Each bad pack is refused and the destination is never created. */
static void test_import_rejects(void) {
    TEST_START("test_import_rejects");
    static const char *OLD_LKM =
        "{\"version\": 1, \"signatures\": [{\"name\": \"a\", \"rule_id\": \"LKM_A\", \"severity\": \"HIGH\","
        " \"description\": \"d\", \"symbols\": [\"s\"]}]}";
    for (int c = 0; c < 4; c++) {
        char src[] = "/tmp/bootle_import_src_XXXXXX", tmp[] = "/tmp/bootle_import_dst_XXXXXX", dst[256], why[160];
        if (!mkdtemp(src)) return;
        if (c == 0) { /* one valid file, one tampered after signing */
            write_rules(src, "lkm_rootkit_signatures.json", VALID_LKM, true);
            write_rules(src, "mbr_bootkit_signatures.json", VALID_MBR, true);
            write_file(src, "mbr_bootkit_signatures.json", VALID_MBR, strlen(VALID_MBR) - 1);
        } else if (c == 1) { /* unsigned */
            write_rules(src, "lkm_rootkit_signatures.json", VALID_LKM, false);
        } else if (c == 2) { /* signed but rolled back below RULES_MIN_VERSION */
            write_rules(src, "lkm_rootkit_signatures.json", OLD_LKM, true);
        } /* c == 3: empty */
        int n = -1;
        bootle_error_t err = import_into(src, tmp, dst, sizeof(dst), &n, why, sizeof(why));
        bool created = access(dst, F_OK) == 0;
        rm_tree(src);
        rm_tree(tmp);
        rules_fixture_done();
        ASSERT_INT_EQ(err, c == 3 ? BOOTLE_ERR_NOT_FOUND : BOOTLE_ERR_CORRUPT_DATA, "bad pack refused");
        ASSERT_INT_EQ(n, 0, "nothing imported");
        ASSERT_TRUE(!created, "nothing written");
        ASSERT_TRUE(why[0] != '\0', "reason given");
    }
    TEST_PASS("test_import_rejects");
}

#define LKM_V(v, id) \
    "{\"version\": " v ", \"signatures\": [{\"name\": \"a\", \"rule_id\": \"" id "\", \"severity\": \"HIGH\"," \
    " \"description\": \"d\", \"symbols\": [\"s\"]}]}"

/* The highest signed version on the search path wins; a bad first copy still fails closed. */
static void test_newest_copy_wins(void) {
    TEST_START("test_newest_copy_wins");
    static const struct {
        const char *first, *second; /* $BOOTLE_RULES_DIR, ./rules */
        bool sign_first, sign_second;
        bootle_error_t err;
        const char *rule_id;
    } CASES[] = {
        {LKM_V("2", "LKM_OLD"), LKM_V("4", "LKM_NEW"), true, true, BOOTLE_OK, "LKM_NEW"},
        {LKM_V("4", "LKM_NEW"), LKM_V("2", "LKM_OLD"), true, true, BOOTLE_OK, "LKM_NEW"},
        {LKM_V("3", "LKM_1ST"), LKM_V("3", "LKM_2ND"), true, true, BOOTLE_OK, "LKM_1ST"},
        {LKM_V("2", "LKM_OLD"), LKM_V("4", "LKM_NEW"), true, false, BOOTLE_OK, "LKM_OLD"},
        {LKM_V("2", "LKM_OLD"), LKM_V("4", "LKM_NEW"), false, true, BOOTLE_ERR_CORRUPT_DATA, NULL},
    };
    char cwd[512];
    if (!getcwd(cwd, sizeof(cwd))) return;
    for (size_t i = 0; i < sizeof(CASES) / sizeof(CASES[0]); i++) {
        char first[] = "/tmp/bootle_rules_a_XXXXXX", second[] = "/tmp/bootle_rules_b_XXXXXX", rules[64];
        if (!mkdtemp(first) || !mkdtemp(second)) return;
        snprintf(rules, sizeof(rules), "%s/rules", second);
        bool ready = mkdir(rules, 0700) == 0 && chdir(second) == 0;
        write_rules(first, "lkm_rootkit_signatures.json", CASES[i].first, CASES[i].sign_first);
        write_rules(rules, "lkm_rootkit_signatures.json", CASES[i].second, CASES[i].sign_second);
        rules_fixture_init();
        setenv("BOOTLE_RULES_DIR", first, 1);
        unsetenv("BOOTLE_RULES_DIR_ONLY");
        rules_reset_cache();
        const rules_lkm_set_t *lkm = NULL;
        bootle_error_t err = rules_get_lkm(&lkm);
        bool right = CASES[i].rule_id ? lkm && strcmp(lkm->entries[0].rule_id, CASES[i].rule_id) == 0 : lkm == NULL;
        ready = chdir(cwd) == 0 && ready;
        rm_tree(first);
        rm_tree(second);
        rules_fixture_done();
        ASSERT_TRUE(ready, "search directories set up");
        ASSERT_INT_EQ(err, CASES[i].err, "load result");
        ASSERT_TRUE(right, "highest valid version loaded");
    }
    TEST_PASS("test_newest_copy_wins");
}

/* A pack older than the installed one is refused whole; the same version may be imported again. */
static void test_import_refuses_downgrade(void) {
    TEST_START("test_import_refuses_downgrade");
    char src[] = "/tmp/bootle_import_src_XXXXXX", tmp[] = "/tmp/bootle_import_dst_XXXXXX", dst[256], why[160];
    if (!mkdtemp(src)) return;
    setenv("BOOTLE_RULES_DIR_ONLY", "1", 1);
    static const char YARA_V4[] = "// bootle_rules_version: 4\n", YARA_V3[] = "// bootle_rules_version: 3\n";
    static char got[4096];
    int n = -1;
    write_rules(src, "lkm_rootkit_signatures.json", LKM_V("4", "LKM_NEW"), true);
    write_rules(src, "bootkits.yar", YARA_V4, true);
    bootle_error_t first = import_into(src, tmp, dst, sizeof(dst), &n, why, sizeof(why));
    bootle_error_t again = rules_import_verified_dir(src, dst, &n, why, sizeof(why));
    write_rules(src, "lkm_rootkit_signatures.json", LKM_V("3", "LKM_OLD"), true);
    bootle_error_t old_json = rules_import_verified_dir(src, dst, &n, why, sizeof(why));
    bool named = strstr(why, "older than the installed version 4") != NULL;
    write_rules(src, "lkm_rootkit_signatures.json", LKM_V("5", "LKM_NEWER"), true);
    write_rules(src, "bootkits.yar", YARA_V3, true);
    bootle_error_t old_yara = rules_import_verified_dir(src, dst, &n, why, sizeof(why));
    bool kept = slurp(dst, "lkm_rootkit_signatures.json", got, sizeof(got)) > 0 && strstr(got, "LKM_NEW\"") != NULL;
    rm_tree(src);
    rm_tree(tmp);
    rules_fixture_done();
    ASSERT_INT_EQ(first, BOOTLE_OK, "first import");
    ASSERT_INT_EQ(again, BOOTLE_OK, "same version imports again");
    ASSERT_INT_EQ(old_json, BOOTLE_ERR_CORRUPT_DATA, "older JSON rules refused");
    ASSERT_TRUE(named, "reason names the installed version");
    ASSERT_INT_EQ(old_yara, BOOTLE_ERR_CORRUPT_DATA, "older YARA rules refused");
    ASSERT_INT_EQ(n, 0, "nothing imported");
    ASSERT_TRUE(kept, "installed rules untouched");
    TEST_PASS("test_import_refuses_downgrade");
}

/* A directory squatting on a target name makes one step fail: staging installs nothing, renaming says what it did. */
static void test_import_reports_partial(void) {
    TEST_START("test_import_reports_partial");
    static const struct {
        const char *squat;
        int n;
        bool lkm;
        const char *why;
    } CASES[] = {
        {".mbr_bootkit_signatures.json.tmp", 0, false, "nothing was installed"},
        {"mbr_bootkit_signatures.json.sig", 1, true, "installed 1 of 2 files: lkm_rootkit_signatures.json"},
        {"mbr_bootkit_signatures.json", 1, true, "only its new signature was installed"},
    };
    setenv("BOOTLE_RULES_DIR_ONLY", "1", 1);
    for (size_t i = 0; i < sizeof(CASES) / sizeof(CASES[0]); i++) {
        char src[] = "/tmp/bootle_import_src_XXXXXX", tmp[] = "/tmp/bootle_import_dst_XXXXXX", dst[256], squat[400], why[640];
        if (!mkdtemp(src) || !mkdtemp(tmp)) return;
        write_rules(src, "lkm_rootkit_signatures.json", VALID_LKM, true);
        write_rules(src, "mbr_bootkit_signatures.json", VALID_MBR, true);
        snprintf(dst, sizeof(dst), "%s/out", tmp);
        snprintf(squat, sizeof(squat), "%s/%s", dst, CASES[i].squat);
        bool ready = mkdir(dst, 0700) == 0 && mkdir(squat, 0700) == 0;
        int n = -1;
        bootle_error_t err = rules_import_verified_dir(src, dst, &n, why, sizeof(why));
        static char got[4096];
        bool lkm = slurp(dst, "lkm_rootkit_signatures.json", got, sizeof(got)) >= 0;
        bool leftover = slurp(dst, ".lkm_rootkit_signatures.json.tmp", got, sizeof(got)) >= 0 ||
                        slurp(dst, ".mbr_bootkit_signatures.json.sig.tmp", got, sizeof(got)) >= 0;
        rm_tree(src);
        rm_tree(tmp);
        rules_fixture_done();
        ASSERT_TRUE(ready, "destination set up");
        ASSERT_INT_EQ(err, BOOTLE_ERR_IO, "import fails");
        ASSERT_INT_EQ(n, CASES[i].n, "files installed");
        ASSERT_TRUE(lkm == CASES[i].lkm, "installed exactly what was reported");
        ASSERT_TRUE(strstr(why, CASES[i].why) != NULL, "reason says what was installed");
        ASSERT_TRUE(!leftover, "no temp files left");
    }
    TEST_PASS("test_import_reports_partial");
}

int main(void) {
    printf("\n--- Running Rules Loader Tests ---\n");
    test_repo_rules_match_builtin(); /* first: the other tests swap in a throwaway key */
    test_volatility();
    test_yara_version_line();
    test_valid_signed_file();
    test_missing_signature();
    test_signature_mismatch();
    test_malformed_json();
    test_absent_uses_builtin();
    test_import_verified();
    test_import_rejects();
    test_newest_copy_wins();
    test_import_refuses_downgrade();
    test_import_reports_partial();
    unsetenv("BOOTLE_RULES_DIR");
    unsetenv("BOOTLE_RULES_DIR_ONLY");
    TEST_SUMMARY();
    return 0;
}
