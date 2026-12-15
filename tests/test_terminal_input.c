/**
 * @file test_terminal_input.c
 * @brief Terminal input and output: SGR mouse decoding and SGR attribute encoding.
 */
#define _XOPEN_SOURCE 700 /* posix_openpt, grantpt, unlockpt, ptsname */
#include "test_framework.h"
#include "tui/terminal.h"

#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <unistd.h>

static input_event_t parse(const char *seq) {
    input_event_t e = {.type = KEY_NONE};
    term_parse_csi((const unsigned char *)seq, strlen(seq), &e);
    return e;
}

static void test_sgr_mouse(void) {
    TEST_START("test_sgr_mouse");
    input_event_t e = parse("\033[<0;10;5M");
    ASSERT_INT_EQ(e.type, KEY_MOUSE_CLICK, "Left press is a click");
    ASSERT_INT_EQ(e.mouse_x, 9, "Column is zero-based");
    ASSERT_INT_EQ(e.mouse_y, 4, "Row is zero-based");
    ASSERT_INT_EQ(parse("\033[<64;1;1M").type, KEY_MOUSE_WHEEL_UP, "Button 64 is wheel up");
    ASSERT_INT_EQ(parse("\033[<65;1;1M").type, KEY_MOUSE_WHEEL_DOWN, "Button 65 is wheel down");
    ASSERT_INT_EQ(parse("\033[<0;10;5m").type, KEY_MOUSE_RELEASE, "Left release");
    ASSERT_INT_EQ(parse("\033[<2;10;5m").type, KEY_NONE, "Right release is ignored");
    e = parse("\033[<32;12;6M");
    ASSERT_TRUE(e.type == KEY_MOUSE_DRAG && e.mouse_x == 11 && e.mouse_y == 5, "Left-button motion is a drag at its cell");
    ASSERT_INT_EQ(parse("\033[<34;10;5M").type, KEY_NONE, "Right-button motion is ignored");
    ASSERT_INT_EQ(parse("\033[<35;20;7M").type, KEY_NONE, "Button-less motion (mode 1003) is not an event");
    int px, py;
    ASSERT_TRUE(term_get_pointer(&px, &py) && px == 19 && py == 6, "Button-less motion moves the hover cell");
    ASSERT_INT_EQ(parse("\033[<0;x;5M").type, KEY_NONE, "Malformed sequence is ignored");
    TEST_PASS("test_sgr_mouse");
}

static void test_sgr_attrs(void) {
    TEST_START("test_sgr_attrs");
    char b[64];
    term_sgr(MAKE_ATTR(COLOR_DEFAULT, COLOR_DEFAULT, ATTR_NONE), b, sizeof(b));
    ASSERT_TRUE(strcmp(b, "\033[0m") == 0, "Plain text resets only");
    term_sgr(MAKE_ATTR(COLOR_RED, COLOR_DEFAULT, ATTR_BOLD | ATTR_DIM | ATTR_UNDERLINE), b, sizeof(b));
    ASSERT_TRUE(strcmp(b, "\033[0;1;2;4;31m") == 0, "Bold, dim, underline and red fg");
    term_sgr(MAKE_ATTR(COLOR_BRIGHT_WHITE, COLOR_BLUE, ATTR_REVERSE), b, sizeof(b));
    ASSERT_TRUE(strcmp(b, "\033[0;7;97;44m") == 0, "Reverse, bright fg, normal bg");
    setenv("NO_COLOR", "1", 1);
    term_sgr(MAKE_ATTR(COLOR_RED, COLOR_BLUE, ATTR_BOLD | ATTR_REVERSE), b, sizeof(b));
    ASSERT_STR_EQ(b, "\033[0;1;7m", "NO_COLOR keeps attributes and drops colors");
    term_sgr(MAKE_ATTR(COLOR_BLACK, COLOR_CYAN, ATTR_NONE), b, sizeof(b));
    ASSERT_STR_EQ(b, "\033[0;7m", "NO_COLOR shows a background band as reverse");
    unsetenv("NO_COLOR");
    ASSERT_INT_EQ((int)term_sgr(MAKE_ATTR(COLOR_RED, COLOR_BLUE, ATTR_BOLD), b, 4), 0, "Too-small buffer writes nothing usable");
    TEST_PASS("test_sgr_attrs");
}

/* Feeds bytes through stdin to the real reader, as the Linux console would send them. */
static input_event_t feed(const char *bytes, size_t len) {
    int fds[2];
    input_event_t e = {.type = KEY_NONE};
    if (pipe(fds) != 0) return e;
    dup2(fds[0], STDIN_FILENO);
    close(fds[0]);
    if (write(fds[1], bytes, len) != (ssize_t)len) e.type = KEY_NONE;
    close(fds[1]);
    term_poll_event(&e, 100);
    return e;
}

static void test_x10_mouse(void) {
    TEST_START("test_x10_mouse");
    input_event_t e = feed("\033[M *%", 6);
    ASSERT_INT_EQ(e.type, KEY_MOUSE_CLICK, "Console left press is a click");
    ASSERT_INT_EQ(e.mouse_x, 9, "Column is zero-based");
    ASSERT_INT_EQ(e.mouse_y, 4, "Row is zero-based");
    ASSERT_INT_EQ(feed("\033[M#*%", 6).type, KEY_MOUSE_RELEASE, "Console release");
    ASSERT_INT_EQ(feed("\033[M`!!", 6).type, KEY_MOUSE_WHEEL_UP, "Button 64 is wheel up");
    ASSERT_INT_EQ(feed("\033[Ma!!", 6).type, KEY_MOUSE_WHEEL_DOWN, "Button 65 is wheel down");
    ASSERT_INT_EQ(feed("\033[M@!!", 6).type, KEY_MOUSE_DRAG, "Console left drag");
    ASSERT_INT_EQ(feed("\033[21~", 5).type, KEY_F10, "F10 decodes to KEY_F10");
    ASSERT_INT_EQ(feed("\033OQ", 3).type, KEY_F2, "xterm F2 decodes to KEY_F2");
    ASSERT_INT_EQ(feed("\033[12~", 5).type, KEY_F2, "rxvt F2 decodes to KEY_F2");
    ASSERT_INT_EQ(feed("\033[[B", 4).type, KEY_F2, "Console F2 decodes to KEY_F2");
    ASSERT_INT_EQ(feed("\033[A", 3).type, KEY_UP, "Up arrow decodes to KEY_UP");
    ASSERT_INT_EQ(feed("\r", 1).type, KEY_ENTER, "Enter decodes to KEY_ENTER");
    TEST_PASS("test_x10_mouse");
}

static void test_no_mouse(void) {
    TEST_START("test_no_mouse");
    term_set_mouse_enabled(false);
    ASSERT_INT_EQ(parse("\033[<0;10;5M").type, KEY_NONE, "SGR click is dropped with the mouse off");
    ASSERT_INT_EQ(feed("\033[M *%", 6).type, KEY_NONE, "Console click is dropped with the mouse off");
    ASSERT_INT_EQ(feed("\033[A", 3).type, KEY_UP, "Keys still decode with the mouse off");
    term_set_mouse_enabled(true);
    ASSERT_INT_EQ(parse("\033[<0;10;5M").type, KEY_MOUSE_CLICK, "Turning the mouse back on decodes clicks");
    TEST_PASS("test_no_mouse");
}

static void test_click_zones(void) {
    TEST_START("test_click_zones");
    term_clear();
    term_add_click_zone(10, 20, 3, KEY_F5, 0);
    term_add_click_zone(15, 25, 3, KEY_CHAR, 'p');
    input_event_t e = {.type = KEY_MOUSE_CLICK, .mouse_x = 12, .mouse_y = 3};
    ASSERT_TRUE(term_apply_click_zone(&e) && e.type == KEY_F5, "Click inside a zone becomes its key");
    e = (input_event_t){.type = KEY_MOUSE_CLICK, .mouse_x = 17, .mouse_y = 3};
    ASSERT_TRUE(term_apply_click_zone(&e) && e.type == KEY_CHAR && e.ch == 'p', "Later zone wins on overlap");
    e = (input_event_t){.type = KEY_MOUSE_CLICK, .mouse_x = 25, .mouse_y = 3};
    ASSERT_TRUE(!term_apply_click_zone(&e) && e.type == KEY_MOUSE_CLICK, "End column is outside the zone");
    e = (input_event_t){.type = KEY_MOUSE_CLICK, .mouse_x = 12, .mouse_y = 3, .mouse_btn = 2};
    ASSERT_TRUE(!term_apply_click_zone(&e), "Right click is not a button press");
    term_clear();
    e = (input_event_t){.type = KEY_MOUSE_CLICK, .mouse_x = 12, .mouse_y = 3};
    ASSERT_TRUE(!term_apply_click_zone(&e), "term_clear drops last frame's zones");
    term_add_click_zone(10, 20, 3, KEY_F10, 0);
    term_clear_click_zones();
    term_add_click_zone(30, 40, 3, KEY_ENTER, 0);
    e = (input_event_t){.type = KEY_MOUSE_CLICK, .mouse_x = 12, .mouse_y = 3};
    ASSERT_TRUE(!term_apply_click_zone(&e), "A zone dropped before a modal no longer acts");
    e = (input_event_t){.type = KEY_MOUSE_CLICK, .mouse_x = 32, .mouse_y = 3};
    ASSERT_TRUE(term_apply_click_zone(&e) && e.type == KEY_ENTER, "The modal's own zone still acts");
    TEST_PASS("test_click_zones");
}

static uint32_t first_cp(const char *str, size_t *used) {
    const unsigned char *s = (const unsigned char *)str;
    uint32_t cp = term_next_codepoint(&s);
    if (used) *used = (size_t)(s - (const unsigned char *)str);
    return cp;
}

static void test_control_sanitizing(void) {
    TEST_START("test_control_sanitizing");
    ASSERT_INT_EQ((int)first_cp("\033[2J", NULL), '?', "ESC cannot start an escape sequence");
    ASSERT_INT_EQ((int)first_cp("\r", NULL), '?', "CR is replaced");
    ASSERT_INT_EQ((int)first_cp("\n", NULL), '?', "LF is replaced");
    ASSERT_INT_EQ((int)first_cp("\x7f", NULL), '?', "DEL is replaced");
    size_t used = 0;
    ASSERT_INT_EQ((int)first_cp("\xc2\x9b" "2J", &used), '?', "UTF-8 U+009B (one-byte CSI) is replaced");
    ASSERT_INT_EQ((int)used, 2, "The whole C1 sequence is consumed");
    ASSERT_INT_EQ((int)first_cp("\xc2\x80", NULL), '?', "U+0080 is replaced");
    ASSERT_INT_EQ((int)first_cp("\xc2\xa0", NULL), 0xA0, "U+00A0 is printable and kept");
    ASSERT_INT_EQ((int)first_cp("A", NULL), 'A', "Plain ASCII is kept");
    ASSERT_INT_EQ((int)first_cp("\xe2\x94\x80", NULL), 0x2500, "Box drawing is kept");
    TEST_PASS("test_control_sanitizing");
}

static void test_f8_key(void) {
    TEST_START("test_f8_key");
    ASSERT_INT_EQ((int)parse("\033[19~").type, (int)KEY_F8, "CSI 19~ is F8");
    ASSERT_INT_EQ((int)parse("\033[18~").type, (int)KEY_F7, "CSI 18~ stays F7");
    ASSERT_INT_EQ((int)parse("\033[20~").type, (int)KEY_F9, "CSI 20~ is F9");
    TEST_PASS("test_f8_key");
}

static size_t read_file(const char *path, char *buf, size_t n) {
    FILE *f = fopen(path, "rb");
    if (!f) return 0;
    size_t got = fread(buf, 1, n - 1, f);
    fclose(f);
    buf[got] = '\0';
    return got;
}

/* Draws on a 3x12 pty (term_init needs a tty), then saves the screen as text. */
static void test_text_snapshot(void) {
    TEST_START("test_text_snapshot");
    ASSERT_INT_EQ(term_save_text_snapshot("/nonexistent"), -1, "No screen buffer before term_init");
    int master = posix_openpt(O_RDWR | O_NOCTTY);
    ASSERT_TRUE(master >= 0 && grantpt(master) == 0 && unlockpt(master) == 0, "pty opened");
    int slave = open(ptsname(master), O_RDWR | O_NOCTTY);
    ASSERT_TRUE(slave >= 0, "pty slave opened");
    struct winsize ws = {.ws_row = 3, .ws_col = 12};
    ioctl(slave, TIOCSWINSZ, &ws);
    fflush(stdout); /* buffered test output must not land on the pty */
    int saved_in = dup(STDIN_FILENO), saved_out = dup(STDOUT_FILENO);
    dup2(slave, STDIN_FILENO);
    dup2(slave, STDOUT_FILENO);

    char dir[] = "/tmp/bootle_snapXXXXXX";
    char path[64], link[64], target[64];
    int rc_init = -1, rc_save = -1, rc_again = 0, rc_link = 0;
    if (mkdtemp(dir)) {
        snprintf(path, sizeof(path), "%s/shot.txt", dir);
        snprintf(link, sizeof(link), "%s/link.txt", dir);
        snprintf(target, sizeof(target), "%s/target.txt", dir);
        term_set_mouse_enabled(false);
        rc_init = term_init();
        if (rc_init == 0) {
            term_clear();
            term_puts(0, 0, "Hi", 0);
            term_puts(2, 1, "\xe2\x94\x80x", 0);
            term_present();
            rc_save = term_save_text_snapshot(path);
            rc_again = term_save_text_snapshot(path);
            rc_link = symlink(target, link) == 0 ? term_save_text_snapshot(link) : 0;
            term_shutdown();
        }
        term_set_mouse_enabled(true); /* later tests decode mouse reports */
    }
    dup2(saved_in, STDIN_FILENO);
    dup2(saved_out, STDOUT_FILENO);
    close(saved_in);
    close(saved_out);
    close(slave);
    close(master);

    ASSERT_INT_EQ(rc_init, 0, "term_init on the pty");
    ASSERT_INT_EQ(rc_save, 0, "Snapshot written");
    char buf[256];
    read_file(path, buf, sizeof(buf));
    ASSERT_STR_EQ(buf, "Hi\n  \xe2\x94\x80x\n\n", "UTF-8 lines, trailing spaces trimmed");
    ASSERT_INT_EQ(rc_again, -1, "An existing file is never overwritten (O_EXCL)");
    ASSERT_INT_EQ(rc_link, -1, "A symlink is never followed (O_NOFOLLOW)");
    ASSERT_INT_EQ(access(target, F_OK), -1, "The symlink target was not created");
    unlink(path);
    unlink(link);
    rmdir(dir);
    TEST_PASS("test_text_snapshot");
}

int main(void) {
    test_f8_key();
    test_control_sanitizing();
    test_click_zones();
    test_sgr_mouse();
    test_sgr_attrs();
    test_x10_mouse();
    test_no_mouse();
    test_text_snapshot(); /* last: leaves the screen size at the 3x12 pty */
    TEST_SUMMARY();
    return 0;
}
