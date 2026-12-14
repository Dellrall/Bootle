/**
 * @file test_vbox_resize.c
 * @brief Tests for the bootle-vbox-resize helpers and binary.
 */
#include "test_framework.h"
#include "vbox_resize.h"

#include <sys/wait.h>
#include <unistd.h>

static void test_validate_dims(void) {
    TEST_START("test_validate_dims");
    ASSERT_TRUE(vbox_resize_validate_dims(1920, 1080), "1920x1080 valid");
    ASSERT_TRUE(vbox_resize_validate_dims(320, 200), "lower bound valid");
    ASSERT_TRUE(vbox_resize_validate_dims(8192, 8192), "upper bound valid");
    ASSERT_TRUE(!vbox_resize_validate_dims(319, 600), "too narrow");
    ASSERT_TRUE(!vbox_resize_validate_dims(800, 199), "too short");
    ASSERT_TRUE(!vbox_resize_validate_dims(8193, 1080), "too wide");
    ASSERT_TRUE(!vbox_resize_validate_dims(1920, 8193), "too tall");
    ASSERT_TRUE(!vbox_resize_validate_dims(0, 0), "zero");
    TEST_PASS("test_validate_dims");
}

static void test_cvt_rb(void) {
    TEST_START("test_cvt_rb");
    static const uint32_t sizes[][2] = {{1920, 1080}, {1280, 720}, {1366, 768}, {800, 600}};
    for (size_t i = 0; i < sizeof(sizes) / sizeof(sizes[0]); i++) {
        vbox_modeline_t m;
        ASSERT_TRUE(vbox_resize_cvt_rb(sizes[i][0], sizes[i][1], &m), "modeline computed");
        ASSERT_TRUE(m.clock_mhz > 0, "positive clock");
        ASSERT_TRUE(m.hdisp == sizes[i][0] && m.vdisp == sizes[i][1], "display size kept");
        ASSERT_TRUE(m.hdisp < m.hsync_start && m.hsync_start < m.hsync_end && m.hsync_end < m.htotal, "h ordering");
        ASSERT_TRUE(m.vdisp < m.vsync_start && m.vsync_start < m.vsync_end && m.vsync_end < m.vtotal, "v ordering");
        double hz = m.clock_mhz * 1e6 / ((double)m.htotal * m.vtotal);
        ASSERT_TRUE(hz > 59.5 && hz < 60.5, "about 60 Hz");
    }
    // Matches `cvt -r 1920 1080`: 138.50  1920 1968 2000 2080  1080 1083 1088 1111 +hsync -vsync
    vbox_modeline_t m;
    ASSERT_TRUE(vbox_resize_cvt_rb(1920, 1080, &m), "1920x1080");
    ASSERT_TRUE(m.clock_mhz > 138.49 && m.clock_mhz < 138.51, "1920x1080 clock 138.50");
    ASSERT_TRUE(m.hsync_start == 1968 && m.hsync_end == 2000 && m.htotal == 2080, "1920x1080 horizontal");
    ASSERT_TRUE(m.vsync_start == 1083 && m.vsync_end == 1088 && m.vtotal == 1111, "1920x1080 vertical");
    ASSERT_STR_EQ(m.name, "bootle_1920x1080", "mode name");
    ASSERT_TRUE(!vbox_resize_cvt_rb(100, 100, &m), "invalid size refused");
    TEST_PASS("test_cvt_rb");
}

static void test_parse_xrandr_output(void) {
    TEST_START("test_parse_xrandr_output");
    char name[32];
    ASSERT_TRUE(vbox_resize_parse_xrandr_output(
                    "Screen 0: minimum 1 x 1, current 1024 x 768, maximum 8192 x 8192\n"
                    "Virtual1 connected primary 1024x768+0+0 0mm x 0mm\n   1024x768 60.00*+\n",
                    name, sizeof(name)), "Virtual1");
    ASSERT_STR_EQ(name, "Virtual1", "Virtual1 name");
    ASSERT_TRUE(vbox_resize_parse_xrandr_output("Virtual-1 connected 800x600+0+0\n", name, sizeof(name)), "Virtual-1");
    ASSERT_STR_EQ(name, "Virtual-1", "Virtual-1 name");
    ASSERT_TRUE(vbox_resize_parse_xrandr_output("HDMI-1 disconnected (normal)\neDP-1 connected", name, sizeof(name)),
                "eDP-1 after disconnected HDMI-1");
    ASSERT_STR_EQ(name, "eDP-1", "eDP-1 name");
    ASSERT_TRUE(!vbox_resize_parse_xrandr_output("HDMI-1 disconnected\n", name, sizeof(name)), "none connected");
    ASSERT_TRUE(!vbox_resize_parse_xrandr_output("", name, sizeof(name)), "empty input");
    ASSERT_TRUE(!vbox_resize_parse_xrandr_output("Virtual1 connectedx\n", name, sizeof(name)), "not a connected token");
    ASSERT_TRUE(!vbox_resize_parse_xrandr_output("V;rm$(id) connected\n", name, sizeof(name)), "shell chars refused");
    ASSERT_TRUE(!vbox_resize_parse_xrandr_output("--auto connected\n", name, sizeof(name)), "option-like name refused");
    ASSERT_TRUE(!vbox_resize_parse_xrandr_output("   1024x768 connected\n", name, sizeof(name)), "indented mode line");
    ASSERT_TRUE(!vbox_resize_parse_xrandr_output("Virtual1 connected\n", name, 8), "name longer than buffer");
    ASSERT_TRUE(vbox_resize_parse_xrandr_output("a`b connected\nVGA-1 connected\n", name, sizeof(name)),
                "hostile line skipped");
    ASSERT_STR_EQ(name, "VGA-1", "VGA-1 after hostile line");
    TEST_PASS("test_parse_xrandr_output");
}

static void test_binary_help(void) {
    TEST_START("test_binary_help");
    fflush(stdout); // or the child flushes the parent's buffered output again
    pid_t pid = fork();
    ASSERT_TRUE(pid >= 0, "fork");
    if (pid == 0) {
        if (!freopen("/dev/null", "w", stdout)) _exit(126);
        execl("bin/bootle-vbox-resize", "bootle-vbox-resize", "--help", (char *)NULL);
        _exit(127);
    }
    int st = 0;
    ASSERT_TRUE(waitpid(pid, &st, 0) == pid, "waitpid");
    ASSERT_TRUE(WIFEXITED(st) && WEXITSTATUS(st) == 0, "bin/bootle-vbox-resize --help exits 0");
    TEST_PASS("test_binary_help");
}

int main(void) {
    printf("--- Running vbox_resize tests ---\n");
    test_validate_dims();
    test_cvt_rb();
    test_parse_xrandr_output();
    test_binary_help();
    TEST_SUMMARY();
    return 0;
}
