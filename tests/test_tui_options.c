/**
 * @file test_tui_options.c
 * @brief bin/bootle TUI start-up options (--no-mouse, BOOTLE_NO_MOUSE, --expert), run in a pseudo-terminal.
 */
#define _XOPEN_SOURCE 700
#include "test_framework.h"

#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/wait.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>

#define BOOTLE_BIN "bin/bootle"
#define MOUSE_ON "\033[?1000h"

static char g_out[1 << 18];

static long now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (long)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

/* Starts bin/bootle with args in a 100x30 pty, keeps what it draws until it goes quiet, then ends it with SIGTERM
 * (never through the F10 modal, whose keys can power off the host). Returns bytes kept. */
static size_t run_tui(char *const argv[], bool env_no_mouse) {
    size_t len = 0;
    int m = posix_openpt(O_RDWR | O_NOCTTY);
    if (m < 0 || grantpt(m) != 0 || unlockpt(m) != 0) return 0;
    const char *sn = ptsname(m);
    if (!sn) return 0;
    char slave[128];
    snprintf(slave, sizeof(slave), "%s", sn);
    pid_t pid = fork();
    if (pid == 0) {
        setsid();
        int s = open(slave, O_RDWR);
        if (s < 0) _exit(127);
        struct winsize ws = {.ws_row = 30, .ws_col = 100};
        ioctl(s, TIOCSWINSZ, &ws);
        dup2(s, 0), dup2(s, 1), dup2(s, 2);
        if (s > 2) close(s);
        close(m);
        if (env_no_mouse) setenv("BOOTLE_NO_MOUSE", "1", 1);
        else unsetenv("BOOTLE_NO_MOUSE");
        execv(BOOTLE_BIN, argv);
        _exit(127);
    }
    long start = now_ms(), last = start;
    while (pid > 0 && now_ms() - start < 5000 && (len == 0 || now_ms() - last < 700)) {
        struct pollfd p = {.fd = m, .events = POLLIN};
        if (poll(&p, 1, 100) <= 0) continue;
        ssize_t n = read(m, g_out + len, sizeof(g_out) - 1 - len);
        if (n <= 0) break;
        len += (size_t)n;
        last = now_ms();
    }
    g_out[len] = '\0';
    if (pid > 0) {
        kill(pid, SIGTERM);
        waitpid(pid, NULL, 0);
    }
    close(m);
    return len;
}

static bool has(size_t len, const char *needle) {
    size_t k = strlen(needle);
    for (size_t i = 0; i + k <= len; i++)
        if (memcmp(g_out + i, needle, k) == 0) return true;
    return false;
}

static void test_mouse_options(void) {
    TEST_START("test_mouse_options");
    char *plain[] = {BOOTLE_BIN, "-m", NULL};
    char *no_mouse[] = {BOOTLE_BIN, "-m", "--no-mouse", NULL};
    size_t n = run_tui(plain, false);
    ASSERT_TRUE(n > 0 && has(n, MOUSE_ON), "The TUI turns on mouse tracking by default");
    n = run_tui(no_mouse, false);
    ASSERT_TRUE(n > 0 && has(n, "Bootle") && !has(n, MOUSE_ON) && !has(n, "\033[?1006h"),
                "--no-mouse draws the TUI without mouse tracking");
    n = run_tui(plain, true);
    ASSERT_TRUE(n > 0 && has(n, "Bootle") && !has(n, MOUSE_ON), "BOOTLE_NO_MOUSE=1 draws the TUI without mouse tracking");
    TEST_PASS("test_mouse_options");
}

static void test_expert_option(void) {
    TEST_START("test_expert_option");
    char *plain[] = {BOOTLE_BIN, "-m", NULL};
    char *expert[] = {BOOTLE_BIN, "-m", "--expert", NULL};
    size_t n = run_tui(plain, false);
    ASSERT_TRUE(n > 0 && !has(n, "Simple view"), "The TUI opens in the Simple view (E offers the Expert view)");
    n = run_tui(expert, false);
    ASSERT_TRUE(n > 0 && has(n, "Simple view"), "--expert opens in the Expert view (E offers the Simple view)");
    TEST_PASS("test_expert_option");
}

int main(void) {
    if (access(BOOTLE_BIN, X_OK) != 0) {
        printf("  [SKIP] %s not built\n", BOOTLE_BIN);
        return 0;
    }
    test_mouse_options();
    test_expert_option();
    TEST_SUMMARY();
    return 0;
}
