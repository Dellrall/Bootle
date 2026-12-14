/**
 * @file test_screensaver.c
 * @brief Tests for the screensaver frame renderer and the bootle-screensaver binary.
 */
#include "test_framework.h"
#include "screensaver.h"

#include <sys/wait.h>
#include <unistd.h>

#define BIG (1u << 20)
static char g_buf[BIG];

static size_t render(int rows, int cols, uint32_t frame, int effect, bool ascii, bool no_color) {
    return screensaver_render_frame(rows, cols, frame, effect, ascii, no_color, g_buf, sizeof(g_buf));
}

static bool has_high_bytes(const char *s, size_t n) {
    for (size_t i = 0; i < n; i++)
        if ((unsigned char)s[i] >= 0x80) return true;
    return false;
}

static void test_effect_names(void) {
    TEST_START("test_effect_names");
    ASSERT_INT_EQ(screensaver_effect_from_name("cycle"), SCREENSAVER_CYCLE, "cycle");
    ASSERT_INT_EQ(screensaver_effect_from_name("beam"), SCREENSAVER_BEAM, "beam");
    ASSERT_INT_EQ(screensaver_effect_from_name("rain"), SCREENSAVER_RAIN, "rain");
    ASSERT_INT_EQ(screensaver_effect_from_name("wave"), SCREENSAVER_WAVE, "wave");
    ASSERT_INT_EQ(screensaver_effect_from_name("pulse"), SCREENSAVER_PULSE, "pulse");
    ASSERT_INT_EQ(screensaver_effect_from_name("fire"), -2, "unknown name");
    ASSERT_INT_EQ(screensaver_effect_from_name(NULL), -2, "NULL name");
    TEST_PASS("test_effect_names");
}

static void test_all_effects_standard(void) {
    TEST_START("test_all_effects_standard");
    for (int e = SCREENSAVER_CYCLE; e < SCREENSAVER_EFFECT_COUNT; e++) {
        for (uint32_t f = 0; f < 2 * SCREENSAVER_EFFECT_FRAMES; f += 7) {
            size_t n = render(34, 120, f, e, false, false);
            ASSERT_TRUE(n > 0 && n < sizeof(g_buf), "frame rendered");
            ASSERT_TRUE(strlen(g_buf) == n, "NUL-terminated at the returned length");
            ASSERT_TRUE(n >= 4 && memcmp(g_buf + n - 4, "\033[0m", 4) == 0, "frame ends with a reset");
        }
    }
    /* Landed rain, steady wave: the logo's block glyphs and the subtitle are on screen. */
    size_t n = render(34, 120, SCREENSAVER_EFFECT_FRAMES - 1, SCREENSAVER_RAIN, false, false);
    ASSERT_TRUE(strstr(g_buf, "\xe2\x96\x88") != NULL, "full block in the logo");
    ASSERT_TRUE(strstr(g_buf, "\xe2\x96\x80") != NULL && strstr(g_buf, "\xe2\x96\x84") != NULL, "half blocks");
    ASSERT_TRUE(strstr(g_buf, "PRESS") != NULL && strstr(g_buf, "SCANNER") != NULL, "subtitle shown");
    ASSERT_TRUE(strstr(g_buf, "\033[0;36m") != NULL, "landed logo is cyan");
    ASSERT_TRUE(n > 0, "rain frame");
    render(34, 120, 0, SCREENSAVER_RAIN, false, false);
    ASSERT_TRUE(strstr(g_buf, "\xe2\x96\x88") == NULL, "rain starts with the logo above the screen");
    TEST_PASS("test_all_effects_standard");
}

static void test_ascii_and_no_color(void) {
    TEST_START("test_ascii_and_no_color");
    for (int e = 0; e < SCREENSAVER_EFFECT_COUNT; e++) {
        size_t n = render(34, 120, 100, e, true, false);
        ASSERT_TRUE(!has_high_bytes(g_buf, n), "ASCII only");
        ASSERT_TRUE(strchr(g_buf, '#') != NULL, "ASCII logo uses #");
        n = render(34, 120, 100, e, false, true);
        ASSERT_TRUE(n > 0, "no-color frame");
        ASSERT_TRUE(strstr(g_buf, ";3") == NULL && strstr(g_buf, ";9") == NULL, "NO_COLOR: no color codes");
    }
    TEST_PASS("test_ascii_and_no_color");
}

static void test_tiny_and_large(void) {
    TEST_START("test_tiny_and_large");
    static const int sizes[][2] = {{1, 1}, {6, 20}, {10, 20}, {3, 45}, {4, 46}, {60, 220}, {2, 300}};
    for (size_t i = 0; i < sizeof(sizes) / sizeof(sizes[0]); i++)
        for (int e = SCREENSAVER_CYCLE; e < SCREENSAVER_EFFECT_COUNT; e++)
            for (uint32_t f = 0; f < 600; f += 37) {
                size_t n = render(sizes[i][0], sizes[i][1], f, e, (f & 1) != 0, (f & 2) != 0);
                ASSERT_TRUE(n > 0 && strlen(g_buf) == n, "clamped frame rendered");
            }
    render(6, 20, SCREENSAVER_EFFECT_FRAMES - 1, SCREENSAVER_WAVE, false, false);
    ASSERT_TRUE(strstr(g_buf, "BOOTLE") != NULL, "narrow screen shows the plain word");
    ASSERT_INT_EQ((int)render(0, 80, 0, 0, false, false), 0, "zero rows draws nothing");
    ASSERT_INT_EQ((int)render(24, -5, 0, 0, false, false), 0, "negative cols draws nothing");
    TEST_PASS("test_tiny_and_large");
}

static void test_small_buffer(void) {
    TEST_START("test_small_buffer");
    char small[300];
    for (size_t cap = 0; cap <= sizeof(small) - 16; cap++) {
        memset(small, 'Z', sizeof(small));
        size_t n = screensaver_render_frame(34, 120, 50, SCREENSAVER_WAVE, false, false, small, cap);
        ASSERT_TRUE(cap == 0 || n < cap, "fits the buffer");
        if (cap > 0) ASSERT_TRUE(small[n] == '\0', "NUL-terminated");
        for (size_t i = cap; i < sizeof(small); i++) ASSERT_TRUE(small[i] == 'Z', "nothing past the buffer");
    }
    ASSERT_INT_EQ((int)screensaver_render_frame(34, 120, 0, 0, false, false, NULL, 100), 0, "NULL buffer");
    TEST_PASS("test_small_buffer");
}

static int run_binary(const char *a1, const char *a2, const char *a3) {
    fflush(stdout);
    pid_t pid = fork();
    if (pid < 0) return -1;
    if (pid == 0) {
        if (!freopen("/dev/null", "w", stdout)) _exit(126);
        if (!freopen("/dev/null", "r", stdin)) _exit(126);
        execl("bin/bootle-screensaver", "bootle-screensaver", a1, a2, a3, (char *)NULL);
        _exit(127);
    }
    int st = 0;
    if (waitpid(pid, &st, 0) != pid || !WIFEXITED(st)) return -1;
    return WEXITSTATUS(st);
}

static void test_binary(void) {
    TEST_START("test_binary");
    ASSERT_INT_EQ(run_binary("--help", NULL, NULL), 0, "--help exits 0");
    ASSERT_INT_EQ(run_binary("--frames", "3", NULL), 0, "--frames 3 exits 0 without a terminal");
    ASSERT_INT_EQ(run_binary("--frames", "3", "--effect"), 2, "--effect without a name is an error");
    ASSERT_INT_EQ(run_binary("--effect", "fire", NULL), 2, "unknown effect is an error");
    ASSERT_INT_EQ(run_binary("--frames", "x", NULL), 2, "bad frame count is an error");
    ASSERT_INT_EQ(run_binary(NULL, NULL, NULL), 1, "interactive mode needs a terminal");
    TEST_PASS("test_binary");
}

int main(void) {
    printf("--- Running screensaver tests ---\n");
    test_effect_names();
    test_all_effects_standard();
    test_ascii_and_no_color();
    test_tiny_and_large();
    test_small_buffer();
    test_binary();
    TEST_SUMMARY();
}
