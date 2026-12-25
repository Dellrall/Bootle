/**
 * @file test_reg_hive.c
 * @brief Registry hive reader: key walk by any case, "ri" indirect lists, inline and cell values, bad input.
 */
#include "test_framework.h"
#include "hive_fixture.h"
#include "reg_hive.h"

static uint8_t g_buf[0x2000];

static void test_walk(void) {
    TEST_START("test_walk");
    hv_t h;
    hv_init(&h, g_buf, sizeof(g_buf));
    uint32_t vals[] = { hv_dword(&h, "Start", 0), hv_string(&h, "ImagePath", "\\SystemRoot\\evil.sys"),
                        hv_string(&h, "", "default") };
    uint32_t svc = hv_key(&h, "Evil", NULL, 0, vals, 3);
    uint32_t svcs = hv_key(&h, "Services", &svc, 1, NULL, 0);
    uint32_t cur = hv_dword(&h, "Current", 1);
    uint32_t top[] = { hv_key(&h, "Select", NULL, 0, &cur, 1), hv_key(&h, "ControlSet001", &svcs, 1, NULL, 0) };
    size_t len = hv_root(&h, hv_key(&h, "ROOT", top, 2, NULL, 0));

    reg_hive_t hv;
    ASSERT_INT_EQ(reg_hive_open(g_buf, len, &hv), BOOTLE_OK, "Hive opens");
    uint32_t root = reg_hive_root(&hv);
    uint32_t k = reg_hive_subkey(&hv, reg_hive_subkey(&hv, reg_hive_subkey(&hv, root, "controlset001"), "SERVICES"),
                                 "evil");
    ASSERT_TRUE(k != 0, "Path found in any case");
    uint32_t x = 9;
    ASSERT_TRUE(reg_hive_dword(&hv, k, "start", &x) && x == 0, "Inline DWORD read");
    char s[64];
    ASSERT_TRUE(reg_hive_string(&hv, k, "ImagePath", s, sizeof(s)), "String read");
    ASSERT_STR_EQ(s, "\\SystemRoot\\evil.sys", "UTF-16 string decoded");
    ASSERT_TRUE(reg_hive_string(&hv, k, "", s, sizeof(s)), "Default value read");
    ASSERT_STR_EQ(s, "default", "Default value decoded");
    ASSERT_TRUE(!reg_hive_dword(&hv, k, "ImagePath", &x), "String is not a DWORD");
    ASSERT_TRUE(!reg_hive_string(&hv, k, "Missing", s, sizeof(s)), "Missing value");
    ASSERT_INT_EQ(reg_hive_subkey(&hv, root, "Nope"), 0, "Missing key");
    char name[8];
    ASSERT_INT_EQ(reg_hive_subkey_at(&hv, root, 1, name, sizeof(name)), top[1], "Second child by index");
    ASSERT_STR_EQ(name, "Control", "Name truncated to the buffer");
    ASSERT_INT_EQ(reg_hive_subkey_at(&hv, root, 2, name, sizeof(name)), 0, "Index past the end");
    TEST_PASS("test_walk");
}

static void test_indirect(void) {
    TEST_START("test_indirect");
    hv_t h;
    hv_init(&h, g_buf, sizeof(g_buf));
    uint32_t a = hv_key(&h, "A", NULL, 0, NULL, 0), b = hv_key(&h, "B", NULL, 0, NULL, 0),
             c = hv_key(&h, "C", NULL, 0, NULL, 0);
    uint32_t li1, li2, ri;
    uint8_t *l = hv_cell(&h, 12, &li1);
    l[0] = 'l'; l[1] = 'i'; hv_put16(l + 2, 2); hv_put32(l + 4, a); hv_put32(l + 8, b);
    l = hv_cell(&h, 8, &li2);
    l[0] = 'l'; l[1] = 'i'; hv_put16(l + 2, 1); hv_put32(l + 4, c);
    l = hv_cell(&h, 12, &ri);
    l[0] = 'r'; l[1] = 'i'; hv_put16(l + 2, 2); hv_put32(l + 4, li1); hv_put32(l + 8, li2);
    uint32_t top = hv_key(&h, "ROOT", NULL, 0, NULL, 0);
    hv_put32(g_buf + 0x1000 + top + 4 + 0x14, 3);
    hv_put32(g_buf + 0x1000 + top + 4 + 0x1C, ri);
    size_t len = hv_root(&h, top);

    reg_hive_t hv;
    ASSERT_INT_EQ(reg_hive_open(g_buf, len, &hv), BOOTLE_OK, "Hive opens");
    ASSERT_INT_EQ(reg_hive_subkey(&hv, top, "c"), c, "Key in the second list found");
    hv_put32(l + 8, ri); // the ri now points to itself
    ASSERT_INT_EQ(reg_hive_subkey(&hv, top, "c"), 0, "Self-referencing ri is not followed");
    TEST_PASS("test_indirect");
}

static void test_corrupt(void) {
    TEST_START("test_corrupt");
    hv_t h;
    hv_init(&h, g_buf, sizeof(g_buf));
    uint32_t v = hv_string(&h, "Long", "a value stored in its own cell");
    uint32_t k = hv_key(&h, "ROOT", NULL, 0, &v, 1);
    size_t len = hv_root(&h, k);
    reg_hive_t hv;
    ASSERT_INT_EQ(reg_hive_open(g_buf, 100, &hv), BOOTLE_ERR_CORRUPT_DATA, "Too short");
    ASSERT_INT_EQ(reg_hive_open(NULL, len, &hv), BOOTLE_ERR_INVALID_ARG, "No buffer");
    ASSERT_INT_EQ(reg_hive_open(g_buf, len, &hv), BOOTLE_OK, "Hive opens");
    char s[64];
    hv_put32(g_buf + 0x1000 + v + 4 + 4, 0x7FFFFFF0u); // data size past its cell
    ASSERT_TRUE(!reg_hive_string(&hv, k, "Long", s, sizeof(s)), "Oversized data rejected");
    hv_put32(g_buf + 0x24, 0x7FFFFFF0u);
    ASSERT_INT_EQ(reg_hive_open(g_buf, len, &hv), BOOTLE_ERR_CORRUPT_DATA, "Root past the end");
    g_buf[0] = 'x';
    ASSERT_INT_EQ(reg_hive_open(g_buf, len, &hv), BOOTLE_ERR_CORRUPT_DATA, "No regf signature");
    TEST_PASS("test_corrupt");
}

/* One corrupt child must not hide the valid ones after it. */
static void test_bad_child(void) {
    TEST_START("test_bad_child");
    hv_t h;
    hv_init(&h, g_buf, sizeof(g_buf));
    uint32_t kids[] = { hv_key(&h, "A", NULL, 0, NULL, 0), 0x7FFFFFF0u, hv_key(&h, "Evil", NULL, 0, NULL, 0) };
    uint32_t top = hv_key(&h, "ROOT", kids, 3, NULL, 0);
    size_t len = hv_root(&h, top);
    reg_hive_t hv;
    ASSERT_INT_EQ(reg_hive_open(g_buf, len, &hv), BOOTLE_OK, "Hive opens");
    char name[16];
    ASSERT_INT_EQ(reg_hive_subkey_at(&hv, top, 0, name, sizeof(name)), kids[0], "Valid first child");
    ASSERT_INT_EQ(reg_hive_subkey_at(&hv, top, 1, name, sizeof(name)), REG_HIVE_BAD_KEY, "Corrupt child flagged");
    ASSERT_STR_EQ(name, "", "Corrupt child has no name");
    ASSERT_INT_EQ(reg_hive_subkey_at(&hv, top, 2, name, sizeof(name)), kids[2], "Child after the corrupt one");
    ASSERT_INT_EQ(reg_hive_subkey(&hv, top, "evil"), kids[2], "Lookup walks past the corrupt child");
    ASSERT_INT_EQ(reg_hive_subkey(&hv, top, ""), 0, "Corrupt child never matches by name");
    TEST_PASS("test_bad_child");
}

/* A forged count over an "ri" of aliased lists stops at what the hive can hold, in bounded work. */
static void test_alias_dos(void) {
    TEST_START("test_alias_dos");
    static uint8_t big[0x1000 + 0x40000];
    hv_t h;
    hv_init(&h, big, sizeof(big));
    uint32_t kid = hv_key(&h, "K", NULL, 0, NULL, 0), lh, ri, empty;
    uint8_t *l = hv_cell(&h, 4 + 8 * 4096, &lh);
    l[0] = 'l'; l[1] = 'h'; hv_put16(l + 2, 4096);
    for (uint32_t i = 0; i < 4096; i++) hv_put32(l + 4 + 8 * i, kid);
    l = hv_cell(&h, 4, &empty);
    l[0] = 'l'; l[1] = 'i';
    l = hv_cell(&h, 4 + 4 * 8192, &ri);
    l[0] = 'r'; l[1] = 'i'; hv_put16(l + 2, 8192);
    for (uint32_t i = 0; i < 8192; i++) hv_put32(l + 4 + 4 * i, lh);
    uint32_t top = hv_key(&h, "ROOT", NULL, 0, NULL, 0);
    hv_put32(big + 0x1000 + top + 4 + 0x14, 0xFFFFFFFFu);
    hv_put32(big + 0x1000 + top + 4 + 0x1C, ri);
    size_t len = hv_root(&h, top);
    reg_hive_t hv;
    ASSERT_INT_EQ(reg_hive_open(big, len, &hv), BOOTLE_OK, "Hive opens");
    uint32_t n = 0;
    while (reg_hive_subkey_at(&hv, top, n, NULL, 0)) n++;
    ASSERT_TRUE(n == len / 0x50, "Iteration capped by the hive size");
    ASSERT_INT_EQ(reg_hive_subkey(&hv, top, "missing"), 0, "Lookup over aliased lists ends");
    hv_put32(l + 4, empty); // an empty sublist first
    ASSERT_INT_EQ(reg_hive_subkey_at(&hv, top, 0, NULL, 0), REG_HIVE_BAD_KEY, "Empty ri sublist rejected");
    TEST_PASS("test_alias_dos");
}

/* A small hive whose lists alias each other runs out of work and says so; a large ordinary one does not. */
static void test_work_budget(void) {
    TEST_START("test_work_budget");
    static uint8_t big[8u << 20];
    hv_t h;
    hv_init(&h, big, sizeof(big));
    uint32_t leaf = hv_key(&h, "a", NULL, 0, NULL, 0), li, ri, pad;
    uint8_t *l = hv_cell(&h, 8, &li);
    l[0] = 'l'; l[1] = 'i'; hv_put16(l + 2, 1); hv_put32(l + 4, leaf);
    l = hv_cell(&h, 4 + 4 * 10000, &ri);
    l[0] = 'r'; l[1] = 'i'; hv_put16(l + 2, 10000);
    for (uint32_t i = 0; i < 10000; i++) hv_put32(l + 4 + 4 * i, li);
    uint32_t top = hv_key(&h, "ROOT", &leaf, 1, NULL, 0);
    hv_put32(big + 0x1000 + top + 4 + 0x14, 10000);
    hv_put32(big + 0x1000 + top + 4 + 0x1C, ri);
    hv_cell(&h, 1u << 20, &pad);
    size_t len = hv_root(&h, top);
    reg_hive_t hv;
    ASSERT_INT_EQ(reg_hive_open(big, len, &hv), BOOTLE_OK, "Hive opens");
    ASSERT_INT_EQ(reg_hive_subkey(&hv, top, "missing"), 0, "Lookup ends");
    ASSERT_TRUE(hv.incomplete, "Aliased lists use up the budget");
    ASSERT_INT_EQ(reg_hive_open(big, len, &hv), BOOTLE_OK, "Hive opens again");
    ASSERT_TRUE(!hv.incomplete, "A new handle starts with a full budget");

    static uint32_t svc[20000];
    hv_init(&h, big, sizeof(big));
    uint32_t vals[] = { hv_dword(&h, "Start", 0), hv_string(&h, "ImagePath", "System32\\drivers\\x.sys") };
    char name[16];
    for (uint32_t i = 0; i < 20000; i++) {
        snprintf(name, sizeof(name), "svc%u", i);
        svc[i] = hv_key(&h, name, NULL, 0, vals, 2);
    }
    top = hv_key(&h, "ROOT", svc, 20000, NULL, 0);
    len = hv_root(&h, top);
    ASSERT_INT_EQ(reg_hive_open(big, len, &hv), BOOTLE_OK, "Large hive opens");
    uint32_t n = 0, x;
    char s[64];
    for (uint32_t k; (k = reg_hive_subkey_at(&hv, top, n, name, sizeof(name))) != 0; n++)
        if (!reg_hive_dword(&hv, k, "Start", &x) || !reg_hive_string(&hv, k, "ImagePath", s, sizeof(s))) break;
    ASSERT_INT_EQ(n, 20000, "20000 services read, 20 times a real install");
    ASSERT_TRUE(!hv.incomplete && !reg_hive_dword(&hv, svc[0], "Missing", &x) && !hv.incomplete, "Within the budget");
    TEST_PASS("test_work_budget");
}

/* A value whose entry or data is damaged is told apart from one that is not there; an empty value is fine. */
static void test_incomplete(void) {
    TEST_START("test_incomplete");
    hv_t h;
    hv_init(&h, g_buf, sizeof(g_buf));
    uint32_t vals[] = { hv_string(&h, "Long", "0123456789"), hv_string(&h, "Empty", "0123456789"), 0x7FFFFFF0u };
    hv_put32(g_buf + 0x1000 + vals[0] + 4 + 4, 0x10000);  // data size past the cell
    hv_put32(g_buf + 0x1000 + vals[1] + 4 + 4, 0);
    hv_put32(g_buf + 0x1000 + vals[1] + 4 + 8, 0xFFFFFFFFu);
    uint32_t k = hv_key(&h, "ROOT", NULL, 0, vals, 2), broken = hv_key(&h, "b", NULL, 0, vals + 1, 2);
    size_t len = hv_root(&h, k);
    reg_hive_t hv;
    char *s;
    ASSERT_INT_EQ(reg_hive_open(g_buf, len, &hv), BOOTLE_OK, "Hive opens");
    ASSERT_TRUE((s = reg_hive_string_dup(&hv, k, "Empty")) != NULL && !s[0], "Empty value read");
    free(s);
    ASSERT_TRUE(!reg_hive_string_dup(&hv, k, "Missing") && !hv.incomplete, "Missing value is no damage");
    ASSERT_TRUE(!reg_hive_string_dup(&hv, k, "Long") && hv.incomplete, "Oversized data marks the hive");
    ASSERT_INT_EQ(reg_hive_open(g_buf, len, &hv), BOOTLE_OK, "Hive opens");
    ASSERT_TRUE(!reg_hive_string_dup(&hv, broken, "Missing") && hv.incomplete, "Broken value entry marks the hive");
    TEST_PASS("test_incomplete");
}

int main(void) {
    printf("\n--- Running Registry Hive Tests ---\n");
    test_walk();
    test_indirect();
    test_corrupt();
    test_bad_child();
    test_alias_dos();
    test_work_budget();
    test_incomplete();
    TEST_SUMMARY();
    return 0;
}
