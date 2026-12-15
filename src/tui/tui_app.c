/**
 * @file tui_app.c
 * @brief Implementation of the main interactive TUI application loop.
 */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE
#endif

#include "tui/tui_app.h"
#include "tui/terminal.h"
#include "tui/wm.h"
#include "tui/pane.h"
#include "case_reporter.h"
#include "disk_mount.h"
#include "forensic_scan.h"
#include "logger.h"
#include "screensaver.h"
#include "usb_monitor.h"
#include "version.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <sys/reboot.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static tui_app_state_t *g_current_app = NULL;

#define CTRL_R 18 /* raw-mode byte for Ctrl+R */
#define DOUBLE_CLICK_MS 400

static void tui_logger_hook(log_level_t level, const char *timestamp, const char *msg, void *user_data) {
    (void)user_data;
    if (g_current_app) {
        tui_app_append_log(g_current_app, level, timestamp, msg);
    }
}

/* Draws s at (*x, y) clipped to end (exclusive) and advances *x. */
static void put_clip(int *x, int y, int end, const char *s, uint32_t attr) {
    if (*x < end) *x += term_puts_clip(*x, y, end - *x, s, attr);
}

static const drive_item_t *target_drive(const tui_app_state_t *app) {
    for (int i = 0; i < app->drive_count; i++)
        if (app->drives[i].is_target) return &app->drives[i];
    return NULL;
}

static void render_top_bar(tui_app_state_t *app, int cols) {
    char scan[32] = "";
    if (atomic_load(&app->scan_active)) {
        struct timespec ts;
        clock_gettime(CLOCK_MONOTONIC, &ts);
        snprintf(scan, sizeof(scan), "%c Scanning %d/%d", "|/-\\"[(ts.tv_nsec / 125000000L) % 4],
                 atomic_load(&app->scan_step), (int)SCAN_MOD_COUNT);
    }
    /* Only a machine with an encrypted drive has anything to unlock: say nothing otherwise. */
    const char *luks = app->luks_unlocked ? "LUKS unlocked" : "";
    for (int i = 0; i < app->drive_count && !luks[0]; i++)
        if (strcmp(app->drives[i].fs_type, "crypto_LUKS") == 0 && strcmp(app->drives[i].name, app->persist.dev_path) != 0)
            luks = "LUKS locked"; /* the boot USB's report partition is not a target */
    const char *ram = app->live_usb_removed ? "Live USB removed"
                      : persistence_is_unlocked(&app->persist) ? "Reports on USB" : "RAM only";

    /* Right side: scan status, "RAM only", LUKS state, two spaces apart. Drop items until "Bootle" still fits. */
    int min_left = 1 + 6 + 2;
    int scan_w = scan[0] ? (int)strlen(scan) + 2 : 0;
    int ram_w = (int)strlen(ram) + 2;
    int luks_w = (int)strlen(luks);
    if (min_left + scan_w + ram_w + luks_w > cols - 1) ram_w = 0;
    if (min_left + scan_w + ram_w + luks_w > cols - 1) scan_w = 0;
    if (min_left + scan_w + ram_w + luks_w > cols - 1) luks_w = 0;
    int rw = scan_w + ram_w + luks_w;

    int x = cols - 1 - rw;
    if (scan_w) x += term_puts(x, 0, scan, A_WARN) + 2;
    if (ram_w) x += term_puts(x, 0, ram, app->live_usb_removed ? A_BAD : A_MUTED) + 2;
    if (luks_w) term_puts(x, 0, luks, app->luks_unlocked ? A_OK : A_STRONG); /* locked is the normal start state, not a failure */

    int end = cols - 1 - rw - (rw ? 2 : 0);
    x = 1;
    put_clip(&x, 0, end, "Bootle", A_STRONG);
    x++;
    put_clip(&x, 0, end, BOOTLE_VERSION_STRING, A_MUTED);

    const drive_item_t *t = target_drive(app);
    x += 2;
    if (!t) {
        put_clip(&x, 0, end, "No target selected", A_MUTED);
        return;
    }
    int head_w = 9; /* "Target ♦ " */
    if (end - x < head_w + 4) return;
    int path_w = (int)strlen(t->name);
    char meta[80];
    snprintf(meta, sizeof(meta), "%.31s %.31s", t->fs_type, t->size);
    bool show_meta = x + head_w + path_w + 2 + (int)strlen(meta) <= end;
    put_clip(&x, 0, end, "Target ", A_MUTED);
    term_put_glyph(x, 0, TERM_G_TARGET, A_TARGET);
    x += 2;
    put_clip(&x, 0, end, t->name, A_TARGET);
    if (show_meta) {
        x += 2;
        put_clip(&x, 0, end, meta, A_MUTED);
    }
}

static void render_bottom_bar(tui_app_state_t *app, int rows, int cols) {
    const struct {
        const char *key;
        const char *label;
        key_type_t type;
        int ch;
    } hints[] = {
        {" F5 ", " Scan", KEY_F5, 0},        {" F6 ", " Export", KEY_F6, 0},   {" F3 ", " Unlock", KEY_F3, 0},
        {" F4 ", " Storage", KEY_F4, 0},     {" Tab ", " Next pane", KEY_TAB, 0}, {" Alt+Z ", " Zoom", KEY_ALT_Z, 0},
        {" ^R ", " Resize", KEY_CHAR, CTRL_R},
        {" E ", app->expert ? " Simple view" : " Expert view", KEY_CHAR, 'e'},
        {" ? ", " Help", KEY_CHAR, '?'},
        {" F10 ", " Exit", KEY_F10, 0},
    };
    enum { HINT_COUNT = (int)(sizeof(hints) / sizeof(hints[0])) };
    static const int drop_order[] = {6, 5, 4, 2, 3, 8, 1}; /* Resize, Zoom, Tab, F3, F4, Help, F6; F5, E and F10 always stay */
    bool shown[HINT_COUNT];
    int hw = -2;
    for (int i = 0; i < HINT_COUNT; i++) {
        shown[i] = app->expert || i < 4 || i > 6; /* pane layout keys (4-6) only in the expert view */
        if (shown[i]) hw += (int)(strlen(hints[i].key) + strlen(hints[i].label)) + 2;
    }
    int status_w = (int)strlen(app->status_msg);
    for (size_t d = 0; d < sizeof(drop_order) / sizeof(drop_order[0]); d++) {
        if (1 + status_w + 2 + hw <= cols - 1) break;
        int i = drop_order[d];
        if (!shown[i]) continue;
        shown[i] = false;
        hw -= (int)(strlen(hints[i].key) + strlen(hints[i].label)) + 2;
    }

    int y = rows - 1;
    int hx = cols - 1 - hw;
    if (hx < 1) hx = 1;
    int x = 1;
    put_clip(&x, y, hx - 2, app->status_msg, A_TEXT);

    x = hx;
    for (int i = 0; i < HINT_COUNT; i++) {
        if (!shown[i]) continue;
        int x0 = x;
        put_clip(&x, y, cols - 1, hints[i].key, A_KEYCAP);
        put_clip(&x, y, cols - 1, hints[i].label, A_TEXT);
        term_add_click_zone(x0, x, y, hints[i].type, hints[i].ch);
        x += 2;
    }
}

/* Row 1: one tab per page; a click acts as its digit key. */
static void render_tab_strip(const tui_app_state_t *app, int cols) {
    char findings[32];
    snprintf(findings, sizeof(findings), " 2 Findings (%d) ", forensic_scan_finding_count(app->last_scan));
    const char *tabs[] = {" 1 Panes ", findings, " 3 Firmware ", " 4 Evidence "};
    int x = 1;
    for (int i = 0; i < 4 && x < cols - 1; i++) {
        int x0 = x;
        put_clip(&x, 1, cols - 1, tabs[i], i == app->page ? A_CURSOR : A_MUTED);
        term_add_click_zone(x0, x, 1, KEY_CHAR, '1' + i);
        x++;
    }

    /* Right of the tabs: the four steps, the current one highlighted; dropped when it does not fit. */
    static const struct { const char *label; key_type_t key; } steps[] = {
        {" 1 Pick a drive ", KEY_NONE}, {" 2 Scan F5 ", KEY_F5}, {" 3 Read findings ", KEY_CHAR}, {" 4 Save F6 ", KEY_F6}};
    int cur = !target_drive(app) ? 0 : !app->last_scan ? 1 : !app->exported ? 2 : 3;
    int w = 0;
    for (int i = 0; i < 4; i++) w += (int)strlen(steps[i].label) + (i ? 1 : 0);
    int sx = cols - 1 - w;
    if (sx < x + 2) return;
    for (int i = 0; i < 4; i++) {
        int x0 = sx;
        put_clip(&sx, 1, cols - 1, steps[i].label, i == cur ? A_KEYCAP : i < cur ? A_OK : A_MUTED);
        if (steps[i].key == KEY_CHAR) term_add_click_zone(x0, sx, 1, KEY_CHAR, '2'); /* opens the Findings page */
        else if (steps[i].key != KEY_NONE) term_add_click_zone(x0, sx, 1, steps[i].key, 0);
        sx++;
    }
}

/* Centres a w x h modal (clamped to the screen), clears it and draws its frame. */
static void modal_frame(int rows, int cols, int w, int h, const char *title, int *mx, int *my, int *mw, int *mh) {
    if (w > cols) w = cols;
    if (h > rows) h = rows;
    if (w < 1) w = 1;
    if (h < 1) h = 1;
    *mx = (cols - w) / 2;
    *my = (rows - h) / 2;
    *mw = w;
    if (mh) *mh = h;
    term_fill(*mx, *my, w, h, A_TEXT);
    term_draw_box(*mx, *my, w, h, title, A_FRAME, A_STRONG);
}

/* Draws a keycap and its label at (x, y), clipped to end; returns the x after the label. */
static int modal_key(int x, int y, int end, const char *key, const char *label, key_type_t type) {
    int x0 = x;
    put_clip(&x, y, end, key, A_KEYCAP);
    put_clip(&x, y, end, label, A_TEXT);
    term_add_click_zone(x0, x, y, type, 0);
    return x;
}

#define BOOTLE_DESKTOP "/usr/local/bin/bootle-desktop"

/* Live ISO booted with bootle.mode=tui: the console TUI can hand over to the XFCE desktop. */
static bool desktop_available(void) { return !getenv("DISPLAY") && access(BOOTLE_DESKTOP, X_OK) == 0; }

static void render_exit_modal(tui_app_state_t *app, int rows, int cols) {
    int mx, my, mw, mh;
    if (app->exit_confirm) {
        bool off = app->exit_confirm == 'p';
        modal_frame(rows, cols, 40, 7, off ? "Power off" : "Reboot", &mx, &my, &mw, &mh);
        int end = mx + mw - 2, btn_y = my + mh - 2, x = mx + 3;
        if (my + 2 < btn_y) put_clip(&x, my + 2, end, off ? "Power off this computer?" : "Reboot this computer?", A_STRONG);
        if (btn_y > my) {
            x = modal_key(mx + 3, btn_y, end, " Enter ", off ? " Power off" : " Reboot", KEY_ENTER);
            modal_key(x + 3, btn_y, end, " Esc ", " Back", KEY_ESC);
        }
        return;
    }
    bool desktop = desktop_available();
    modal_frame(rows, cols, 40, desktop ? 10 : 9, "Exit", &mx, &my, &mw, &mh);
    int end = mx + mw - 2, max_y = my + mh - 1;
    static const struct {
        const char *key;
        const char *label;
        int dy;
        key_type_t type;
        int ch;
    } items[] = {
        {" P ", "Power off", 2, KEY_CHAR, 'p'},
        {" R ", "Reboot", 3, KEY_CHAR, 'r'},
        {" S ", "Open a root shell", 4, KEY_CHAR, 's'},
        {" G ", "Graphical desktop", 5, KEY_CHAR, 'g'},
        {" Esc ", "Back to Bootle", 6, KEY_ESC, 0},
    };
    for (size_t i = 0; i < sizeof(items) / sizeof(items[0]); i++) {
        if (items[i].ch == 'g' && !desktop) continue;
        int dy = items[i].dy + (desktop && items[i].type == KEY_ESC);
        if (my + dy >= max_y) continue;
        int x = mx + 3;
        put_clip(&x, my + dy, end, items[i].key, A_KEYCAP);
        x = mx + 3 + 7; /* labels aligned after the widest keycap (" Esc ") */
        put_clip(&x, my + dy, end, items[i].label, A_TEXT);
        term_add_click_zone(mx + 3, x, my + dy, items[i].type, items[i].ch);
    }
}

/* Right-click menu: the focused pane's own actions first, then layout. Each row acts as its key. */
typedef struct {
    const char *label, *key;
    key_type_t type;
    int ch;
} menu_item_t;
#define MENU_MAX 10

static int menu_items(pane_type_t t, menu_item_t *out) {
    int n = 0;
    if (t == PANE_STORAGE_DEVICES) {
        out[n++] = (menu_item_t){"Mount / unlock", "Enter", KEY_ENTER, 0};
        out[n++] = (menu_item_t){"Toggle target", "Space", KEY_CHAR, ' '};
        out[n++] = (menu_item_t){"Scan", "F5", KEY_F5, 0};
    } else if (t == PANE_SCANNER_MODULES) {
        out[n++] = (menu_item_t){"Toggle engine", "Space", KEY_CHAR, ' '};
        out[n++] = (menu_item_t){"Scan", "F5", KEY_F5, 0};
    } else if (t == PANE_THREAT_INSPECTOR) {
        out[n++] = (menu_item_t){"Inspect", "Enter", KEY_ENTER, 0};
        out[n++] = (menu_item_t){"Export report", "F6", KEY_F6, 0};
    }
    out[n++] = (menu_item_t){"Zoom", "Alt+Z", KEY_ALT_Z, 0};
    out[n++] = (menu_item_t){"Split side by side", "Alt+V", KEY_ALT_V, 0};
    out[n++] = (menu_item_t){"Split top / bottom", "Alt+H", KEY_ALT_H, 0};
    out[n++] = (menu_item_t){"Swap with next", "Alt+M", KEY_ALT_M, 0};
    out[n++] = (menu_item_t){"Resize", "^R", KEY_CHAR, CTRL_R};
    return n;
}

/* Draws the menu with its corner at (*mx, *my), moved to fit the screen; row i clicks as KEY_CHAR -1 - i. */
static void render_menu(const menu_item_t *it, int n, int cur, int *mx, int *my, int rows, int cols) {
    int lw = 0, kw = 0;
    for (int i = 0; i < n; i++) {
        if ((int)strlen(it[i].label) > lw) lw = (int)strlen(it[i].label);
        if ((int)strlen(it[i].key) > kw) kw = (int)strlen(it[i].key);
    }
    int w = lw + kw + 6, h = n + 2;
    if (w > cols) w = cols;
    if (h > rows - 2 && rows > 2) h = rows - 2;
    if (h > rows) h = rows;
    if (*mx + w > cols) *mx = cols - w;
    if (*my + h > rows - 1) *my = rows - 1 - h; /* keep the bottom bar visible */
    if (*mx < 0) *mx = 0;
    if (*my < 1) *my = 1;
    term_fill(*mx, *my, w, h, A_TEXT);
    term_draw_box(*mx, *my, w, h, NULL, A_FRAME, A_STRONG);
    for (int i = 0; i < n && i < h - 2; i++) {
        int y = *my + 1 + i, x = *mx + 2, end = *mx + w - 1;
        uint32_t a = i == cur ? A_CURSOR : A_TEXT;
        term_fill(*mx + 1, y, w - 2, 1, a);
        put_clip(&x, y, end, it[i].label, a);
        x = end - 1 - (int)strlen(it[i].key);
        put_clip(&x, y, end, it[i].key, i == cur ? A_CURSOR : A_MUTED);
        term_add_click_zone(*mx + 1, end, y, KEY_CHAR, -1 - i);
    }
}

/* Lines of the Inspect tab: Map = facts, section table and entropy strip; Hex = 16 bytes per line. */
static int inspect_lines(const inspect_sample_t *s, int tab, int width) {
    if (tab == 1) return (int)((s->len + 15) / 16);
    int per = width > 0 ? width : 1;
    int blocks = (int)((s->len + INSPECT_BLOCK - 1) / INSPECT_BLOCK);
    return 7 + 2 + s->region_count + (s->regions_total > s->region_count) + 2 + (blocks + per - 1) / per + 1;
}

static void render_inspect_modal(tui_app_state_t *app, int rows, int cols) {
    const inspect_sample_t *s = &app->last_scan->inspect;
    int mx, my, mw, mh;
    int want_h = rows > 2 ? rows - 2 : rows;
    modal_frame(rows, cols, cols, want_h, "Inspect (read-only)", &mx, &my, &mw, &mh); /* covers every pane, keeps both bars */
    int x0 = mx + 2, end = mx + mw - 2, iw = end - x0;
    int x = x0;
    x = modal_key(x, my + 1, end, " 1 ", " Map ", KEY_CHAR);
    term_add_click_zone(x0, x, my + 1, KEY_CHAR, '1');
    int hx = x + 2;
    x = modal_key(hx, my + 1, end, " 2 ", " Hex ", KEY_CHAR);
    term_add_click_zone(hx, x, my + 1, KEY_CHAR, '2');
    term_puts_clip(app->inspect_tab == 0 ? x0 + 3 : hx + 3, my + 1, 5, app->inspect_tab == 0 ? " Map " : " Hex ",
                   A_CURSOR);
    modal_key(x + 2, my + 1, end, " Esc ", " Close", KEY_ESC);

    int top = my + 3, vis = my + mh - 1 - top;
    if (vis < 1) return;
    int total = inspect_lines(s, app->inspect_tab, iw);
    if (app->inspect_scroll > total - vis) app->inspect_scroll = total - vis;
    if (app->inspect_scroll < 0) app->inspect_scroll = 0;
    int first = app->inspect_scroll;
    char line[256];
#define LINE(i, text, attr) do { int r_ = (i) - first; if (r_ >= 0 && r_ < vis) term_puts_clip(x0, top + r_, iw, text, attr); } while (0)
    if (app->inspect_tab == 1) {
        for (int r = 0; r < vis && first + r < total; r++) {
            inspect_hex_row(s, (size_t)(first + r) * 16, line, sizeof(line));
            term_puts_clip(x0, top + r, iw, line, A_TEXT);
        }
    } else {
        int i = 0;
        snprintf(line, sizeof(line), "File     %.200s", s->path);
        LINE(i, line, A_STRONG); i++;
        snprintf(line, sizeof(line), "Format   %s", s->format);
        LINE(i, line, A_TEXT); i++;
        snprintf(line, sizeof(line), "Size     %llu bytes", (unsigned long long)s->file_size);
        LINE(i, line, A_TEXT); i++;
        snprintf(line, sizeof(line), "SHA-256  %s", s->sha256);
        LINE(i, line, A_TEXT); i++;
        snprintf(line, sizeof(line), "MD5      %s", s->md5);
        LINE(i, line, A_TEXT); i++;
        if (s->hashed_len < s->file_size)
            snprintf(line, sizeof(line), "Hashes cover the first %llu bytes only.", (unsigned long long)s->hashed_len);
        else
            snprintf(line, sizeof(line), "Hashes cover the whole file.");
        LINE(i, line, A_MUTED); i++;
        i++;
        LINE(i, "Sections", A_MUTED); i++;
        LINE(i, "Name                 Offset      Size        Entropy  Code", A_MUTED); i++;
        for (int k = 0; k < s->region_count; k++, i++) {
            const inspect_region_t *g = &s->regions[k];
            snprintf(line, sizeof(line), "%-20.20s %08llx    %-10llu  %4.2f     %s", g->name,
                     (unsigned long long)g->offset, (unsigned long long)g->size, g->entropy, g->exec ? "yes" : "");
            /* Over 7.2 bits/byte is packed or encrypted data; in code that is how bootkits hide a payload. */
            LINE(i, line, g->entropy > 7.2 ? A_WARN : A_TEXT);
        }
        if (s->region_count == 0) { LINE(i, "No section table: raw data.", A_TEXT); i++; }
        if (s->regions_total > s->region_count) {
            snprintf(line, sizeof(line), "+%d more not shown", s->regions_total - s->region_count);
            LINE(i, line, A_MUTED); i++;
        }
        i++;
        snprintf(line, sizeof(line), "Entropy map: one cell per %u KiB of the first %zu KiB (' ' = 0 bits, '@' = 8 bits)",
                 INSPECT_BLOCK / 1024, (s->len + 1023) / 1024);
        LINE(i, line, A_MUTED); i++;
        size_t blocks = (s->len + INSPECT_BLOCK - 1) / INSPECT_BLOCK, per = (size_t)(iw > 0 ? iw : 1);
        for (size_t b = 0; b < blocks; b += per, i++) {
            int r = i - first;
            if (r < 0 || r >= vis) continue;
            for (size_t c = 0; c < per && b + c < blocks; c++) {
                double e = inspect_block_entropy(s, b + c);
                term_putc(x0 + (int)c, top + r, inspect_entropy_char(e), e > 7.2 ? A_WARN : A_TEXT);
            }
        }
    }
#undef LINE
    if (first > 0) term_puts_clip(end - 1, top, 1, "^", A_MUTED);
    if (first + vis < total) term_puts_clip(end - 1, top + vis - 1, 1, "v", A_MUTED);
}

/* Inspect keys: 1/2/Tab switch tabs, arrows or j/k scroll a line, PgUp/PgDn a page, Home/End or g/G the ends. */
static void inspect_input(tui_app_state_t *app, const input_event_t *ev, int rows) {
    int page = rows - 6 > 1 ? rows - 6 : 1, c = ev->type == KEY_CHAR ? ev->ch : 0;
    if (ev->type == KEY_ESC || c == 'q') app->show_inspect = false;
    else if (c == '1' || c == '2') { app->inspect_tab = c - '1'; app->inspect_scroll = 0; }
    else if (ev->type == KEY_TAB) { app->inspect_tab ^= 1; app->inspect_scroll = 0; }
    else if (ev->type == KEY_UP || ev->type == KEY_MOUSE_WHEEL_UP || c == 'k') app->inspect_scroll -= ev->type == KEY_MOUSE_WHEEL_UP ? 3 : 1;
    else if (ev->type == KEY_DOWN || ev->type == KEY_MOUSE_WHEEL_DOWN || c == 'j') app->inspect_scroll += ev->type == KEY_MOUSE_WHEEL_DOWN ? 3 : 1;
    else if (ev->type == KEY_PGUP) app->inspect_scroll -= page;
    else if (ev->type == KEY_PGDN || c == ' ') app->inspect_scroll += page;
    else if (ev->type == KEY_HOME || c == 'g') app->inspect_scroll = 0;
    else if (ev->type == KEY_END || c == 'G') app->inspect_scroll = 1 << 30; /* clamped at the next render */
}

static void render_encrypted_modal(tui_app_state_t *app, int rows, int cols) {
    const drive_item_t *t = target_drive(app);
    bool luks = t && strcmp(t->fs_type, "crypto_LUKS") == 0;
    int mx, my, mw, mh;
    modal_frame(rows, cols, 60, 9, "Target is encrypted", &mx, &my, &mw, &mh);
    int end = mx + mw - 2, btn_y = my + mh - 2, x = mx + 3;
    char line[96];
    snprintf(line, sizeof(line), "%.40s is %s.", t ? t->name : "The target", luks ? "a locked LUKS volume" : "BitLocker-encrypted");
    if (my + 2 < btn_y) put_clip(&x, my + 2, end, line, A_WARN);
    x = mx + 3;
    if (my + 3 < btn_y) put_clip(&x, my + 3, end, "Unlock it first. A scan of the locked volume sees only", A_TEXT);
    x = mx + 3;
    if (my + 4 < btn_y) put_clip(&x, my + 4, end, "ciphertext and may not produce correct results.", A_TEXT);
    if (btn_y > my) {
        x = mx + 3;
        x = modal_key(x, btn_y, end, " F3 ", " Unlock", KEY_F3) + 3;
        x = modal_key(x, btn_y, end, " Enter ", " Scan anyway", KEY_ENTER) + 3;
        modal_key(x, btn_y, end, " Esc ", " Cancel", KEY_ESC);
    }
}

/* The squashfs root still reads from the unplugged stick: say so, never power off from here.
 * A re-plug does not remount the dead squashfs loop device, so only a restart recovers. */
static void render_live_usb_modal(int rows, int cols) {
    static const char *const lines[] = {
        "The Bootle Live USB was unplugged while this system",
        "still reads its programs from it. Uncached programs",
        "and scans may fail with I/O errors or freeze.",
        "",
        "Restart required: re-inserting the USB does not",
        "restore the running system. Next time, boot the",
        "\"Copy to RAM (toram)\" entry to unplug the USB freely.",
    };
    enum { N = (int)(sizeof(lines) / sizeof(lines[0])) };
    int mx, my, mw, mh;
    modal_frame(rows, cols, 62, N + 5, "Live USB Removed", &mx, &my, &mw, &mh);
    int end = mx + mw - 2, btn_y = my + mh - 2;
    for (int i = 0; i < N && my + 2 + i < btn_y; i++) {
        int x = mx + 3;
        put_clip(&x, my + 2 + i, end, lines[i], i < 3 ? A_BAD : A_TEXT);
    }
    if (btn_y > my) {
        int x = modal_key(mx + 3, btn_y, end, " Enter ", " Continue in RAM (risky)", KEY_ENTER) + 3;
        modal_key(x, btn_y, end, " F10 ", " Exit / Reboot", KEY_F10);
    }
}

static void render_welcome_modal(int rows, int cols) {
    static const char *const lines[] = {
        "Bootle checks this computer for bootkits and rootkits.",
        "It only reads the disks: nothing on them is changed.",
        "",
        "1  Pick the drive to scan. Bootle already picked the likeliest.",
        "2  Press F5 to scan it.",
        "3  Read the findings: red is a threat, yellow is worth a look.",
        "4  Press F6 to save the report.",
    };
    int mx, my, mw, mh;
    modal_frame(rows, cols, 68, 12, "Welcome to Bootle", &mx, &my, &mw, &mh);
    int end = mx + mw - 2, btn_y = my + mh - 2;
    for (int i = 0; i < 7 && my + 2 + i < btn_y; i++) {
        int x = mx + 3;
        put_clip(&x, my + 2 + i, end, lines[i], i < 2 ? A_STRONG : A_TEXT);
    }
    if (btn_y > my) {
        int x = modal_key(mx + 3, btn_y, end, " Enter ", " Start", KEY_ENTER) + 3;
        int x0 = x;
        put_clip(&x, btn_y, end, " ? ", A_KEYCAP);
        put_clip(&x, btn_y, end, " Help", A_TEXT);
        term_add_click_zone(x0, x, btn_y, KEY_CHAR, '?');
        x += 3;
        x0 = x;
        put_clip(&x, btn_y, end, " E ", A_KEYCAP);
        put_clip(&x, btn_y, end, " Expert view", A_TEXT);
        term_add_click_zone(x0, x, btn_y, KEY_CHAR, 'e');
    }
}

static void render_help_modal(int rows, int cols) {
    static const char *const keys[][2] = {
        {"Arrows, j k", "Move in a list"},           {"Space", "Select the drive to scan"},
        {"Enter", "Mount a drive read-only; inspect a finding"}, {"F5", "Scan the selected drive"},
        {"F3", "Unlock an encrypted drive (read-only)"}, {"F6", "Save the report"},
        {"F4", "Bootle storage: where reports are kept"}, {"1 2 3 4", "Panes, Findings, Firmware, Evidence pages"},
        {"f  /", "Findings: show only MEDIUM or HIGH; search by word"}, {"E", "Expert view: engines, log, pane layout"},
        {"Mouse", "Click to select, double-click to open, wheel to scroll"}, {"F10", "Power off, reboot, shell, desktop or quit"},
        {"F8", "Screenshot now or in 5 s (USB storage when unlocked)"},
        {"F9", "Idle screensaver on/off (starts after 5 min idle)"},
        {"F2", "Refresh the drive list (USB changes refresh it too)"},
        {"Root shell", "bootle --acquire / --undelete / --hashlist (page 4)"},
    };
    enum { N = (int)(sizeof(keys) / sizeof(keys[0])) };
    int mx, my, mw, mh;
    modal_frame(rows, cols, 74, N + 6, "Help", &mx, &my, &mw, &mh);
    int end = mx + mw - 2, btn_y = my + mh - 2, note_y = btn_y - 1;
    int body_limit = mh >= N + 6 ? note_y : btn_y;
    for (int i = 0; i < N && my + 2 + i < body_limit; i++) {
        int x = mx + 3;
        put_clip(&x, my + 2 + i, end, keys[i][0], A_STRONG);
        x = mx + 17;
        put_clip(&x, my + 2 + i, end, keys[i][1], A_TEXT);
    }
    if (mh >= N + 6 && note_y > my) {
        int x = mx + 3;
        put_clip(&x, note_y, end, "man bootle in the root shell has every option and finding.", A_MUTED);
    }
    if (btn_y > my) modal_key(mx + 3, btn_y, end, " Esc ", " Close", KEY_ESC);
}

static void render_luks_modal(tui_app_state_t *app, int rows, int cols) {
    bool persist = app->luks_modal_for_persist;
    int mx, my, mw, mh;
    modal_frame(rows, cols, 60, 11, persist ? "Unlock report storage" : "Unlock encrypted volume (read-only)", &mx, &my, &mw, &mh);
    int end = mx + mw - 2, btn_y = my + mh - 2;

    int x = mx + 3;
    if (my + 2 < btn_y) {
        put_clip(&x, my + 2, end, "Device ", A_MUTED);
        put_clip(&x, my + 2, end, app->luks_target_dev, A_STRONG);
    }

    /* Passphrase field: muted underline row, one '*' per character, block cursor. */
    int fx = mx + 3;
    int fw = end - fx;
    int field_y = my + 4 < btn_y ? my + 4 : btn_y - 1;
    if (fw > 0 && field_y > my) {
        term_hline(fx, field_y, fw, A_MUTED);
        int stars = app->luks_passphrase_len < fw - 1 ? app->luks_passphrase_len : fw - 1;
        for (int i = 0; i < stars; i++) term_putc(fx + i, field_y, '*', A_STRONG);
        term_put_glyph(fx + stars, field_y, TERM_G_BLOCK, A_STRONG);
    }

    if (my + 6 < btn_y) {
        if (app->luks_status_msg[0] != '\0') {
            x = mx + 3;
            put_clip(&x, my + 6, end, app->luks_status_msg, A_BAD);
        } else if (!persist && app->luks_bitlocker) {
            x = mx + 3;
            put_clip(&x, my + 6, end, "BitLocker: its password or 48-digit recovery key", A_MUTED);
        }
    }

    if (btn_y > my) {
        x = modal_key(mx + 3, btn_y, end, " Enter ", persist ? " Unlock" : " Unlock read-only", KEY_ENTER);
        modal_key(x + 3, btn_y, end, " Esc ", persist ? " Skip (reports stay in RAM)" : " Cancel", KEY_ESC);
    }
}

static void render_unfocused_leaves(wm_node_t *node, wm_node_t *focused, tui_app_state_t *app) {
    if (!node) return;
    if (node->type == NODE_LEAF) {
        if (node != focused) pane_render(node, false, app);
    } else {
        render_unfocused_leaves(node->left, focused, app);
        render_unfocused_leaves(node->right, focused, app);
    }
}

static void scan_progress_cb(int step, int total, const char *msg, void *user) {
    tui_app_state_t *app = user;
    atomic_store(&app->scan_step, step);
    char log_buf[256];
    snprintf(log_buf, sizeof(log_buf), "[%d/%d] %.200s", step, total, msg ? msg : "");
    tui_app_append_log(app, LOG_LEVEL_INFO, NULL, log_buf);
}

static scan_module_id_t pane_module_to_scan_id(const char *name) {
    if (strncmp(name, "MBR", 3) == 0) return SCAN_MOD_MBR;
    if (strncmp(name, "UEFI", 4) == 0) return SCAN_MOD_UEFI;
    if (strncmp(name, "Kernel", 6) == 0) return SCAN_MOD_KERNEL;
    if (strstr(name, "Initramfs")) return SCAN_MOD_INITRAMFS;
    if (strncmp(name, "Preload", 7) == 0) return SCAN_MOD_PRELOAD;
    if (strncmp(name, "Package", 7) == 0) return SCAN_MOD_PKG;
    if (strncmp(name, "Windows", 7) == 0) return SCAN_MOD_WINBOOT;
    return SCAN_MOD_COUNT;
}

/* Worker thread: touches only its own pending_* / scan_* inputs, the log (locked) and the atomics. */
static void *scan_worker(void *arg) {
    tui_app_state_t *app = arg;
    app->pending_err = forensic_scan_run(app->scan_target, NULL, app->scan_enabled,
                                         app->scan_quarantine_dir[0] ? app->scan_quarantine_dir : NULL, scan_progress_cb, app,
                                         app->pending_scan);
    atomic_store(&app->scan_done, true);
    return NULL;
}

static void start_forensic_scan(tui_app_state_t *app) {
    if (atomic_load(&app->scan_active)) {
        snprintf(app->status_msg, sizeof(app->status_msg), "A scan is already running.");
        return;
    }
    const drive_item_t *target = target_drive(app);
    if (!target) {
        tui_app_append_log(app, LOG_LEVEL_ERROR, NULL, "No target drive selected; scan not started");
        snprintf(app->status_msg, sizeof(app->status_msg), "No target selected. Mark a target in Storage first.");
        return;
    }

    app->pending_scan = calloc(1, sizeof(*app->pending_scan));
    if (!app->pending_scan) {
        tui_app_append_log(app, LOG_LEVEL_ERROR, NULL, "Out of memory allocating scan report");
        snprintf(app->status_msg, sizeof(app->status_msg), "Scan failed: out of memory.");
        return;
    }
    // Copy inputs so the UI may keep editing drives/modules while the worker runs.
    snprintf(app->scan_target, sizeof(app->scan_target), "%s", target->name);
    memset(app->scan_enabled, 0, sizeof(app->scan_enabled));
    for (int i = 0; i < app->module_count; i++) {
        scan_module_id_t id = pane_module_to_scan_id(app->modules[i].name);
        if (id < SCAN_MOD_COUNT) app->scan_enabled[id] = app->modules[i].enabled;
    }

    char log_buf[256];
    app->scan_quarantine_dir[0] = '\0';
    if (app->quarantine) {
        if (!persistence_is_unlocked(&app->persist)) {
            tui_app_append_log(app, LOG_LEVEL_WARN, NULL, "Quarantine needs report storage (F4); scanning without it");
        } else {
            snprintf(app->scan_quarantine_dir, sizeof(app->scan_quarantine_dir), "%s/quarantine", app->persist.mount_path);
            if (disk_ensure_report_dir(app->scan_quarantine_dir) != BOOTLE_OK) {
                snprintf(log_buf, sizeof(log_buf), "Unsafe or unusable quarantine directory %.150s; scanning without it",
                         app->scan_quarantine_dir);
                tui_app_append_log(app, LOG_LEVEL_WARN, NULL, log_buf);
                app->scan_quarantine_dir[0] = '\0';
            }
        }
    }
    snprintf(log_buf, sizeof(log_buf), "Scan started on %.120s (read-only).", app->scan_target);
    tui_app_append_log(app, LOG_LEVEL_INFO, NULL, log_buf);

    atomic_store(&app->scan_step, 0);
    atomic_store(&app->scan_done, false);
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    app->scan_started_ms = ts.tv_sec * 1000L + ts.tv_nsec / 1000000L;
    atomic_store(&app->scan_active, true);
    int rc = pthread_create(&app->scan_thread, NULL, scan_worker, app);
    if (rc != 0) {
        atomic_store(&app->scan_active, false);
        free(app->pending_scan);
        app->pending_scan = NULL;
        snprintf(log_buf, sizeof(log_buf), "Could not start scan thread (%s)", strerror(rc));
        tui_app_append_log(app, LOG_LEVEL_ERROR, NULL, log_buf);
        snprintf(app->status_msg, sizeof(app->status_msg), "Scan failed to start (%.200s).", strerror(rc));
        return;
    }
    snprintf(app->status_msg, sizeof(app->status_msg), "Scanning %.120s.", app->scan_target);
}

/* Main thread only: joins the worker (blocking if it is still running) and publishes its report. */
static void finish_forensic_scan(tui_app_state_t *app) {
    pthread_join(app->scan_thread, NULL);
    atomic_store(&app->scan_done, false);
    atomic_store(&app->scan_active, false);

    forensic_scan_report_t *r = app->pending_scan;
    app->pending_scan = NULL;
    app->exported = false;
    char log_buf[256];
    bootle_error_t err = app->pending_err;
    if (err != BOOTLE_OK) {
        free(r);
        snprintf(log_buf, sizeof(log_buf), "Forensic scan could not run (error %d)", (int)err);
        tui_app_append_log(app, LOG_LEVEL_ERROR, NULL, log_buf);
        snprintf(app->status_msg, sizeof(app->status_msg), "Scan failed to run (error %d).", (int)err);
        return;
    }
    free(app->last_scan);
    app->last_scan = r;
    for (int t = PANE_THREAT_INSPECTOR; t < PANE_COUNT; t++) app->pane_scroll[t] = 0;
    app->finding_cursor = 0;
    app->show_inspect = false;
    if (r->quarantine_zip[0]) {
        snprintf(log_buf, sizeof(log_buf), "Quarantined %d file%s to %.180s (ZIP password \"infected\").", r->quarantined,
                 r->quarantined == 1 ? "" : "s", r->quarantine_zip);
        tui_app_append_log(app, LOG_LEVEL_WARN, NULL, log_buf);
    } else if (r->quarantined < 0) {
        tui_app_append_log(app, LOG_LEVEL_ERROR, NULL, "Quarantine archive could not be finished");
    }

    int ok_count = 0;
    for (int m = 0; m < SCAN_MOD_COUNT; m++) {
        if (r->status[m] == SCAN_STATUS_OK || r->status[m] == SCAN_STATUS_NA) ok_count++;
    }

    if (r->verdict == SCAN_VERDICT_THREATS) {
        snprintf(log_buf, sizeof(log_buf), "Scan finished: %d threat%s found.", r->total_threats, r->total_threats == 1 ? "" : "s");
        tui_app_append_log(app, LOG_LEVEL_CRITICAL, NULL, log_buf);
        snprintf(app->status_msg, sizeof(app->status_msg), "Scan finished: %d threat%s found. Press 2 to list them.",
                 r->total_threats, r->total_threats == 1 ? "" : "s");
    } else if (r->verdict == SCAN_VERDICT_SUSPICIOUS) {
        snprintf(log_buf, sizeof(log_buf), "Scan finished: %d suspicious finding%s, none high.", r->total_threats,
                 r->total_threats == 1 ? "" : "s");
        tui_app_append_log(app, LOG_LEVEL_WARN, NULL, log_buf);
        snprintf(app->status_msg, sizeof(app->status_msg), "Scan finished: %d suspicious finding%s. Press 2 to review them.",
                 r->total_threats, r->total_threats == 1 ? "" : "s");
    } else if (r->verdict == SCAN_VERDICT_INCOMPLETE) {
        int failed = SCAN_MOD_COUNT - ok_count;
        snprintf(log_buf, sizeof(log_buf), "Scan incomplete: %d of %d engines could not run.", failed, (int)SCAN_MOD_COUNT);
        tui_app_append_log(app, LOG_LEVEL_WARN, NULL, log_buf);
        snprintf(app->status_msg, sizeof(app->status_msg), "Scan incomplete: %d engine%s could not run. Press E for the log.",
                 failed, failed == 1 ? "" : "s");
    } else {
        tui_app_append_log(app, LOG_LEVEL_INFO, NULL, "Scan finished: no known threats in the disk parts checked. Firmware is not part of this verdict.");
        snprintf(app->status_msg, sizeof(app->status_msg), "Scan finished: no known threats in the disk parts checked. Firmware is not part of this verdict.");
    }
}

static long mono_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (long)ts.tv_sec * 1000L + ts.tv_nsec / 1000000L;
}

/* USB storage when unlocked, else RAM. */
static void screenshot_dir(const tui_app_state_t *app, char *out, size_t n) {
    if (persistence_is_unlocked(&app->persist)) snprintf(out, n, "%s/screenshots", app->persist.mount_path);
    else snprintf(out, n, "/tmp/bootle_screenshots");
}

/* Runs argv[0] from PATH with stdio on /dev/null; true when it exits 0 and path then exists. */
static bool run_capture_tool(char *const argv[], const char *path) {
    pid_t pid = fork();
    if (pid < 0) return false;
    if (pid == 0) {
        int fd = open("/dev/null", O_RDWR);
        if (fd >= 0) {
            dup2(fd, STDIN_FILENO);
            dup2(fd, STDOUT_FILENO);
            dup2(fd, STDERR_FILENO);
            if (fd > STDERR_FILENO) close(fd);
        }
        execvp(argv[0], argv);
        _exit(127);
    }
    int st = 0;
    while (waitpid(pid, &st, 0) < 0) {
        if (errno != EINTR) return false;
    }
    struct stat sb;
    return WIFEXITED(st) && WEXITSTATUS(st) == 0 && lstat(path, &sb) == 0 && S_ISREG(sb.st_mode);
}

static void take_tui_screenshot(tui_app_state_t *app) {
    bool on_usb = persistence_is_unlocked(&app->persist);
    char dir[300];
    screenshot_dir(app, dir, sizeof(dir));
    bootle_error_t err = disk_ensure_report_dir(dir);
    if (err != BOOTLE_OK) {
        snprintf(app->status_msg, sizeof(app->status_msg), "Screenshot failed: cannot create %.150s (error %d)", dir, (int)err);
        tui_app_append_log(app, LOG_LEVEL_ERROR, NULL, app->status_msg);
        return;
    }
    char stamp[32] = "unknown";
    time_t now = time(NULL);
    struct tm tm;
    if (localtime_r(&now, &tm)) strftime(stamp, sizeof(stamp), "%Y%m%d_%H%M%S", &tm);
    char base[360], path[370];
    snprintf(base, sizeof(base), "%s/bootle_screenshot_%s", dir, stamp);

    bool saved = false;
    struct stat sb;
    if (getenv("DISPLAY")) {
        snprintf(path, sizeof(path), "%s.png", base);
        if (lstat(path, &sb) != 0) { /* the tools overwrite or follow: never hand them an existing name */
            char *xfce[] = {"xfce4-screenshooter", "-f", "-s", path, NULL};
            char *scrot[] = {"scrot", path, NULL};
            saved = run_capture_tool(xfce, path) || run_capture_tool(scrot, path);
        }
    }
    if (!saved) {
        snprintf(path, sizeof(path), "%s.txt", base);
        saved = term_save_text_snapshot(path) == 0;
    }
    if (!saved) {
        snprintf(app->status_msg, sizeof(app->status_msg), "Screenshot failed: could not write %.180s", path);
        tui_app_append_log(app, LOG_LEVEL_ERROR, NULL, app->status_msg);
        return;
    }
    snprintf(app->status_msg, sizeof(app->status_msg), "Screenshot saved to %.170s%s", path,
             on_usb ? "." : " (RAM only: lost at power-off, press F4 to unlock storage).");
    tui_app_append_log(app, LOG_LEVEL_INFO, NULL, app->status_msg);
}

static void render_screenshot_modal(tui_app_state_t *app, int rows, int cols) {
    char dir[300];
    screenshot_dir(app, dir, sizeof(dir));
    bool on_usb = persistence_is_unlocked(&app->persist);
    int mx, my, mw, mh;
    modal_frame(rows, cols, 64, 10, "Screenshot", &mx, &my, &mw, &mh);
    int end = mx + mw - 2, btn_y = my + mh - 2, x;
    const struct {
        const char *text;
        uint32_t attr;
    } lines[] = {
        {"Save to:", A_STRONG},
        {dir, A_TEXT},
        {on_usb ? "USB storage: kept across reboots." : "RAM only: press F4 to unlock USB storage.", on_usb ? A_OK : A_WARN},
        {getenv("DISPLAY") ? "PNG via xfce4-screenshooter/scrot" : "UTF-8 screen snapshot (.txt)", A_MUTED},
    };
    for (int i = 0; i < 4 && my + 2 + i < btn_y; i++) {
        x = mx + 3;
        put_clip(&x, my + 2 + i, end, lines[i].text, lines[i].attr);
    }
    if (btn_y > my) {
        x = modal_key(mx + 3, btn_y, end, " Enter ", " Capture now", KEY_ENTER) + 3;
        int x0 = x;
        put_clip(&x, btn_y, end, " 5 ", A_KEYCAP);
        put_clip(&x, btn_y, end, " Wait 5 seconds", A_TEXT);
        term_add_click_zone(x0, x, btn_y, KEY_CHAR, '5');
        modal_key(x + 3, btn_y, end, " Esc ", " Cancel", KEY_ESC);
    }
}

static void export_case_report(tui_app_state_t *app) {
    if (!app->last_scan) {
        snprintf(app->status_msg, sizeof(app->status_msg), "Nothing to export yet. Run a scan first.");
        return;
    }
    forensic_case_summary_t sum;
    forensic_scan_fill_case_summary(app->last_scan, NULL, NULL, &sum);

    bool on_usb = persistence_is_unlocked(&app->persist);
    const char *out_dir = app->persist.cases_dir;
    bootle_error_t err = disk_ensure_report_dir(out_dir);
    if (err != BOOTLE_OK) {
        snprintf(app->status_msg, sizeof(app->status_msg), "Export failed: cannot create %.150s (error %d)", out_dir, (int)err);
        tui_app_append_log(app, LOG_LEVEL_ERROR, NULL, app->status_msg);
        return;
    }

    char saved_json[512] = "";
    char saved_md[512] = "";
    bootle_error_t jerr = case_report_generate_json(&sum, out_dir, saved_json, sizeof(saved_json));
    bootle_error_t merr = case_report_generate_markdown(&sum, out_dir, saved_md, sizeof(saved_md));
    char saved_html[512] = "";
    bootle_error_t herr = case_report_generate_html(&sum, out_dir, saved_html, sizeof(saved_html));
    if (jerr != BOOTLE_OK || merr != BOOTLE_OK || herr != BOOTLE_OK) {
        snprintf(app->status_msg, sizeof(app->status_msg), "Export failed: JSON error %d, Markdown error %d, HTML error %d",
                 (int)jerr, (int)merr, (int)herr);
        tui_app_append_log(app, LOG_LEVEL_ERROR, NULL, app->status_msg);
        return;
    }
    app->exported = true;
    char log_buf[512];
    snprintf(log_buf, sizeof(log_buf), "Exported case report %.63s to %.200s", sum.case_id, saved_md);
    tui_app_append_log(app, LOG_LEVEL_INFO, NULL, log_buf);
    snprintf(app->status_msg, sizeof(app->status_msg), "Report saved to %.180s%s", saved_md,
             on_usb ? "." : " (RAM only: lost at power-off, press F4 to unlock storage).");
}

static void open_persist_modal(tui_app_state_t *app) {
    snprintf(app->luks_target_dev, sizeof(app->luks_target_dev), "%s", app->persist.dev_path);
    app->luks_passphrase_len = 0;
    app->luks_passphrase_input[0] = '\0';
    app->luks_status_msg[0] = '\0';
    app->luks_modal_for_persist = true;
    app->show_luks_modal = true;
}

static void report_persist_result(tui_app_state_t *app, bootle_error_t err) {
    if (err == BOOTLE_OK) {
        snprintf(app->status_msg, sizeof(app->status_msg), "Report storage ready: %.150s, %llu MiB free.",
                 app->persist.cases_dir, (unsigned long long)(app->persist.free_bytes >> 20));
        tui_app_append_log(app, LOG_LEVEL_INFO, NULL, app->status_msg);
    } else {
        snprintf(app->status_msg, sizeof(app->status_msg), "Report storage %s not mounted (error %d); reports stay in RAM.",
                 app->persist.dev_path, (int)err);
        tui_app_append_log(app, LOG_LEVEL_ERROR, NULL, app->status_msg);
    }
}

/* Runs an interactive shell (cmd NULL) or a bash command on a clean screen and returns to the TUI when it
 * exits; scans keep running. */
static bool run_shell(const char *cmd) {
    term_shutdown();
    const char *banner = cmd ? "\033[2J\033[H" : "\033[2J\033[HBootle root shell. Type 'exit' to return to Bootle.\n\n";
    ssize_t w = write(STDOUT_FILENO, banner, strlen(banner));
    (void)w;

    /* Like system(): the shell owns Ctrl-C while it runs, so Bootle must not die from it. */
    struct sigaction ign, old_int, old_quit, old_ttou;
    memset(&ign, 0, sizeof(ign));
    ign.sa_handler = SIG_IGN;
    sigemptyset(&ign.sa_mask);
    sigaction(SIGINT, &ign, &old_int);
    sigaction(SIGQUIT, &ign, &old_quit);

    pid_t pid = fork();
    if (pid == 0) {
        signal(SIGINT, SIG_DFL);
        signal(SIGQUIT, SIG_DFL);
        signal(SIGTTOU, SIG_DFL);
        /* getty sends Bootle's stderr to the journal; bash -i draws its prompt and echo on stderr. */
        dup2(STDOUT_FILENO, STDERR_FILENO);
        if (cmd) execl("/bin/bash", "bash", "-c", cmd, (char *)NULL);
        else execl("/bin/bash", "bash", "-i", (char *)NULL);
        execl("/bin/sh", "sh", "-i", (char *)NULL);
        _exit(127);
    }
    if (pid > 0) {
        while (waitpid(pid, NULL, 0) < 0 && errno == EINTR) {}
    }
    /* bash -i makes itself the terminal's foreground group; take it back or the next tty read stops Bootle. */
    sigaction(SIGTTOU, &ign, &old_ttou);
    tcsetpgrp(STDIN_FILENO, getpgrp());
    sigaction(SIGTTOU, &old_ttou, NULL);
    sigaction(SIGINT, &old_int, NULL);
    sigaction(SIGQUIT, &old_quit, NULL);
    return term_init() == 0; /* re-entering resets the front buffer, so the next frame repaints fully */
}

/* Logo screensaver on a clean screen until any key; scans keep running behind it. */
static bool run_screensaver(void) {
    term_shutdown();
    screensaver_run_interactive(SCREENSAVER_CYCLE);
    return term_init() == 0;
}

/* Seconds of no input before the screensaver starts: BOOTLE_SCREENSAVER_IDLE, default 300, 0 = never. */
static long screensaver_idle_ms(void) {
    const char *v = getenv("BOOTLE_SCREENSAVER_IDLE");
    char *end = NULL;
    long s = v && *v ? strtol(v, &end, 10) : 300;
    if (v && *v && (*end || s < 0 || s > 86400)) s = 300;
    return s * 1000L;
}

/* Report storage: encrypted -> ask for the passphrase now (Esc skips); plain -> mount without asking. */
static void attach_storage(tui_app_state_t *app) {
    if (persistence_init(&app->persist, NULL) == BOOTLE_OK && app->persist.state == PERSISTENCE_STATE_LOCKED) {
        if (app->persist.encrypted) open_persist_modal(app);
        else report_persist_result(app, persistence_unlock(&app->persist, NULL));
    }
}

/* Quit/power paths: never exit (or free last_scan) under a running worker; block until it finishes,
 * then unmount report storage so no report is lost when the USB is pulled. */
static void prepare_exit(tui_app_state_t *app, int rows, int cols) {
    if (atomic_load(&app->scan_active)) {
        snprintf(app->status_msg, sizeof(app->status_msg), "Waiting for the running scan to finish before exiting...");
        render_bottom_bar(app, rows, cols);
        term_present();
        finish_forensic_scan(app);
    }
    persistence_lock(&app->persist);
}

int tui_app_run(bootle_context_t *ctx) {
    term_set_mouse_enabled(!(ctx && ctx->no_mouse));
    if (term_init() != 0) {
        fprintf(stderr, "Error: Terminal initialization failed (requires interactive TTY)\n");
        return -1;
    }

    int rows, cols;
    term_get_dimensions(&rows, &cols);

    tui_app_state_t app;
    tui_app_state_init(&app, ctx);
    app.wm = wm_tree_create_simple(cols, rows);
    wm_tree_t *other_wm = wm_tree_create_default(cols, rows); /* the layout E switches to */
    bool start_desktop = false; /* F10 then G: hand the console over to bootle-desktop on exit */
    if (ctx && ctx->start_expert) {
        wm_tree_t *t = app.wm;
        app.wm = other_wm;
        other_wm = t;
        app.expert = true;
    }

    g_current_app = &app;
    logger_set_callback(tui_logger_hook, NULL);

    attach_storage(&app);
    app.show_welcome = true;

    bool resize_mode = false;
    wm_node_t *drag_split = NULL; /* split whose border the mouse is dragging */
    int drag_dx = 0, drag_dy = 0; /* border minus grab cell: a grab beside the border must not jump it */
    wm_node_t *last_click_leaf = NULL; /* compared, never dereferenced: a double-click needs the same leaf and row */
    int last_click_y = -1;
    long last_click_ms = 0;
    menu_item_t menu[MENU_MAX];
    int menu_n = 0, menu_cur = 0, menu_x = 0, menu_y = 0; /* menu_n > 0 = right-click menu open */
    bool shoot = false; /* capture right after the next frame is drawn */
    long idle_ms = screensaver_idle_ms();
    app.screensaver_enabled = idle_ms > 0;
    long last_input_ms = mono_ms();
    usb_monitor_t usb_mon = {.fd = -1};
    if (!(ctx && ctx->mock_drives) && usb_monitor_open(&usb_mon) != 0)
        tui_app_append_log(&app, LOG_LEVEL_WARN, NULL, "USB hotplug watch unavailable: press F2 to refresh the drive list.");
    long drive_refresh_at = 0; /* mono_ms of the debounced rescan after a block event; 0 = none */
    while (app.running) {
        if (atomic_load(&app.scan_done)) {
            finish_forensic_scan(&app);
            if (app.pending_drive_refresh) {
                app.pending_drive_refresh = false;
                pane_refresh_drives(&app, ctx);
            }
        }
        bool drives_changed = false, live_removed = false, live_reinserted = false;
        usb_monitor_poll(&usb_mon, &drives_changed, &live_removed, &live_reinserted);
        if (drives_changed) drive_refresh_at = mono_ms() + 400; /* let new partitions settle */
        if (drive_refresh_at && mono_ms() >= drive_refresh_at) {
            drive_refresh_at = 0;
            if (atomic_load(&app.scan_active)) {
                app.pending_drive_refresh = true;
            } else {
                pane_refresh_drives(&app, ctx);
                snprintf(app.status_msg, sizeof(app.status_msg), "USB change detected: %d drive%s.", app.drive_count,
                         app.drive_count == 1 ? "" : "s");
            }
        }
        if (live_removed && usb_mon.live_mode == LIVE_MEDIUM_BACKED) {
            app.live_usb_removed = true;
            app.show_live_usb_modal = true;
            tui_app_append_log(&app, LOG_LEVEL_CRITICAL, NULL,
                               "Bootle Live USB removed while the system still reads from it: restart required.");
        } else if (live_removed && usb_mon.live_mode == LIVE_MEDIUM_TORAM) {
            snprintf(app.status_msg, sizeof(app.status_msg),
                     "Bootle USB unplugged - running in RAM (safe to continue; BOOTLE_DATA unavailable)");
            tui_app_append_log(&app, LOG_LEVEL_INFO, NULL, app.status_msg);
        }
        if (live_reinserted) { /* toram only: a backed-mode warning stays until restart */
            snprintf(app.status_msg, sizeof(app.status_msg), "Bootle Live USB re-inserted as /dev/%s.", usb_mon.live_disk);
            tui_app_append_log(&app, LOG_LEVEL_INFO, NULL, app.status_msg);
        }
        if (app.screenshot_due_ms) {
            long left = app.screenshot_due_ms - mono_ms();
            if (left <= 0) {
                app.screenshot_due_ms = 0;
                app.status_msg[0] = '\0';
                shoot = true;
            } else {
                snprintf(app.status_msg, sizeof(app.status_msg), "Screenshot in %lds...", (left + 999) / 1000);
            }
        }

        term_get_dimensions(&rows, &cols);
        int body_h = rows > 3 ? rows - 3 : 1;
        wm_recalculate_layout(app.wm, 0, 2, cols, body_h);
        /* Pages 2-4 show one pane over the whole body instead of the tiled panes. */
        static const pane_type_t PAGE_PANE[] = {PANE_COUNT, PANE_FINDINGS_LIST, PANE_FIRMWARE, PANE_EVIDENCE};
        wm_node_t page_node = {.type = NODE_LEAF, .pane_type = PAGE_PANE[app.page], .x = 0, .y = 2, .w = cols, .h = body_h};
        wm_node_t *page = app.page ? &page_node : NULL;

        term_clear();

        // 1. Render Top & Bottom Bars
        render_top_bar(&app, cols);
        render_bottom_bar(&app, rows, cols);
        render_tab_strip(&app, cols);

        // 2. Render the page, or the BSP window tree
        if (page) {
            pane_render(page, true, &app);
        } else if (app.wm->zoomed_leaf) {
            pane_render(app.wm->zoomed_leaf, true, &app);
        } else {
            // Focused pane last so its border wins on shared edges.
            render_unfocused_leaves(app.wm->root, app.wm->focused_leaf, &app);
            if (app.wm->focused_leaf) pane_render(app.wm->focused_leaf, true, &app);
        }

        // Border under the pointer: <-> or up-down arrow pointer; the dragged one also lights up.
        bool modal = app.show_exit_modal || app.show_live_usb_modal || app.show_luks_modal || app.show_encrypted_modal || app.show_inspect || app.show_welcome || app.show_help || app.show_screenshot_modal || menu_n > 0;
        int px, py;
        wm_node_t *hover = drag_split;
        if (!hover && !modal && !page && !app.wm->zoomed_leaf && term_get_pointer(&px, &py))
            hover = wm_find_divider_at(app.wm->root, px, py);
        if (drag_split) {
            const wm_node_t *a = drag_split->left;
            if (drag_split->split_dir == SPLIT_VERTICAL) term_vline(a->x + a->w - 1, drag_split->y, drag_split->h, A_DRAG);
            else term_hline(drag_split->x, a->y + a->h - 1, drag_split->w, A_DRAG);
        }
        term_set_pointer_glyph(!hover ? 0 : hover->split_dir == SPLIT_VERTICAL ? TERM_G_ARROW_LR : TERM_G_ARROW_UD);

        /* Behind a modal or the / search, a click on a tab or bar hint must not act (power off, type into a passphrase). */
        if (modal || app.finding_searching) term_clear_click_zones();

        // 3. Render Modal Overlays if active
        if (app.show_exit_modal) {
            render_exit_modal(&app, rows, cols);
        } else if (app.show_live_usb_modal) {
            render_live_usb_modal(rows, cols);
        } else if (app.show_luks_modal) {
            render_luks_modal(&app, rows, cols);
        } else if (app.show_encrypted_modal) {
            render_encrypted_modal(&app, rows, cols);
        } else if (app.show_welcome) {
            render_welcome_modal(rows, cols);
        } else if (app.show_help) {
            render_help_modal(rows, cols);
        } else if (app.show_screenshot_modal) {
            render_screenshot_modal(&app, rows, cols);
        } else if (app.show_inspect) {
            render_inspect_modal(&app, rows, cols);
        } else if (menu_n > 0) {
            render_menu(menu, menu_n, menu_cur, &menu_x, &menu_y, rows, cols);
        }

        // 4. Differential screen flush
        term_present();
        if (shoot) {
            shoot = false;
            take_tui_screenshot(&app);
        }

        // 5. Input event polling (the timeout keeps the loop redrawing ~20x/s while a scan runs)
        input_event_t event;
        if (!term_poll_event(&event, 50)) {
            if (app.screensaver_enabled && !modal && !atomic_load(&app.scan_active) && mono_ms() - last_input_ms >= idle_ms) {
                if (!run_screensaver()) app.running = false;
                last_input_ms = mono_ms();
            }
        } else {
            if (event.type != KEY_NONE && event.type != KEY_RESIZE) last_input_ms = mono_ms();
            term_apply_click_zone(&event); /* bottom-bar hints and modal buttons act as their keys */
            if (app.show_exit_modal && app.exit_confirm) {
                char c = app.exit_confirm;
                if (event.type == KEY_ENTER || (event.type == KEY_CHAR && (event.ch == 'y' || event.ch == 'Y' || event.ch == c || event.ch == c - 32))) {
                    prepare_exit(&app, rows, cols);
                    term_shutdown();
                    /* systemd takes a few seconds to stop services: say so instead of a frozen screen */
                    printf(c == 'p' ? "Powering off...\n" : "Rebooting...\n");
                    fflush(stdout);
                    int res = system(c == 'p' ? "systemctl poweroff -i 2>/dev/null || poweroff -f 2>/dev/null || halt -p 2>/dev/null"
                                              : "systemctl reboot -i 2>/dev/null || reboot -f 2>/dev/null");
                    /* All of those live on the squashfs: with the backed Live USB pulled they fail with EIO.
                     * The reboot syscall needs nothing from disk. Never in mock mode. */
                    /* a signal (systemd stopping us mid-shutdown) is not a failure */
                    bool failed = res == -1 || (WIFEXITED(res) && WEXITSTATUS(res) != 0);
                    if (failed && !(ctx && ctx->mock_drives)) {
                        sync();
                        reboot(c == 'p' ? RB_POWER_OFF : RB_AUTOBOOT);
                    }
                    exit(0);
                } else if (event.type == KEY_ESC || event.type == KEY_F10 || (event.type == KEY_CHAR && (event.ch == 'n' || event.ch == 'N'))) {
                    app.exit_confirm = 0;
                }
                continue;
            }
            if (app.show_exit_modal) {
                if (event.type == KEY_CHAR && (event.ch == 'p' || event.ch == 'P' || event.ch == '1')) {
                    app.exit_confirm = 'p';
                } else if (event.type == KEY_CHAR && (event.ch == 'r' || event.ch == 'R' || event.ch == '2')) {
                    app.exit_confirm = 'r';
                } else if (event.type == KEY_CHAR && (event.ch == 's' || event.ch == 'S' || event.ch == '3')) {
                    app.show_exit_modal = false;
                    if (!run_shell(NULL)) app.running = false;
                } else if (event.type == KEY_CHAR && (event.ch == 'q' || event.ch == 'Q')) {
                    app.running = false;
                } else if (event.type == KEY_CHAR && (event.ch == 'g' || event.ch == 'G') && desktop_available()) {
                    start_desktop = true; /* exec'd after the same cleanup as q */
                    app.running = false;
                } else if (event.type == KEY_ESC || event.type == KEY_F10 || (event.type == KEY_CHAR && (event.ch == 'c' || event.ch == 'C'))) {
                    app.show_exit_modal = false;
                }
                continue;
            }

            if (app.show_live_usb_modal) {
                if (event.type == KEY_ENTER || event.type == KEY_ESC || (event.type == KEY_CHAR && (event.ch == 'c' || event.ch == 'C'))) {
                    app.show_live_usb_modal = false;
                    snprintf(app.status_msg, sizeof(app.status_msg), "Live USB removed: restart required (F10); re-inserting it does not help.");
                } else if (event.type == KEY_F10 || (event.type == KEY_CHAR && (event.ch == 'r' || event.ch == 'R'))) {
                    app.show_live_usb_modal = false; /* the exit menu still asks before rebooting */
                    app.show_exit_modal = true;
                    app.exit_confirm = 0;
                }
                continue;
            }

            if (app.show_luks_modal) {
                if (event.type == KEY_ESC) {
                    app.show_luks_modal = false;
                    memset(app.luks_passphrase_input, 0, sizeof(app.luks_passphrase_input));
                    app.luks_passphrase_len = 0;
                    if (app.luks_modal_for_persist) {
                        snprintf(app.status_msg, sizeof(app.status_msg),
                                 "Report storage locked: reports stay in RAM. Press F4 to unlock it.");
                    }
                } else if (event.type == KEY_BACKSPACE) {
                    if (app.luks_passphrase_len > 0) {
                        app.luks_passphrase_len--;
                        app.luks_passphrase_input[app.luks_passphrase_len] = '\0';
                    }
                } else if (event.type == KEY_CHAR && event.ch >= 32 && event.ch <= 126) {
                    if (app.luks_passphrase_len < (int)sizeof(app.luks_passphrase_input) - 1) {
                        app.luks_passphrase_input[app.luks_passphrase_len++] = (char)event.ch;
                        app.luks_passphrase_input[app.luks_passphrase_len] = '\0';
                    }
                } else if (event.type == KEY_ENTER && app.luks_modal_for_persist) {
                    bootle_error_t err = persistence_unlock(&app.persist, app.luks_passphrase_input);
                    explicit_bzero(app.luks_passphrase_input, sizeof(app.luks_passphrase_input));
                    app.luks_passphrase_len = 0;
                    if (err == BOOTLE_ERR_PERMISSION_DENIED && disk_is_running_as_root()) {
                        snprintf(app.luks_status_msg, sizeof(app.luks_status_msg), "Could not unlock: wrong passphrase.");
                    } else {
                        app.show_luks_modal = false;
                        report_persist_result(&app, err);
                    }
                } else if (event.type == KEY_ENTER) {
                    bootle_error_t err = disk_luks_open_ro(app.luks_target_dev, "bootle_target_luks", app.luks_passphrase_input);
                    explicit_bzero(app.luks_passphrase_input, sizeof(app.luks_passphrase_input));
                    app.luks_passphrase_len = 0;
                    if (err == BOOTLE_OK) {
                        app.luks_unlocked = true;
                        tui_app_append_log(&app, LOG_LEVEL_INFO, NULL, "Unlocked the encrypted target volume (READ-ONLY)");
                        snprintf(app.status_msg, sizeof(app.status_msg), "Target unlocked: /dev/mapper/bootle_target_luks");

                        // Add the decrypted volume (or the LVM volumes inside it) with their real filesystem; target the first scannable one
                        char vols[8][128] = {"/dev/mapper/bootle_target_luks"};
                        int nvol = 1;
                        char fs[32] = "";
                        if (disk_probe_fs_magic(vols[0], fs, sizeof(fs), NULL, 0) == BOOTLE_OK && strcmp(fs, "LVM2_member") == 0) {
                            nvol = disk_lvm_activate_ro(vols[0], vols, 8);
                            tui_app_append_log(&app, nvol > 0 ? LOG_LEVEL_INFO : LOG_LEVEL_ERROR, NULL,
                                               nvol > 0 ? "Activated the LVM volumes inside the LUKS volume (READ-ONLY)"
                                                        : "LUKS volume holds LVM, but its volumes could not be activated (see Logs)");
                            if (nvol < 0) nvol = 0;
                        }
                        int target = -1;
                        for (int v = 0; v < nvol && app.drive_count < MAX_DRIVES; v++) {
                            int idx = app.drive_count++;
                            char label[64] = "";
                            fs[0] = '\0';
                            if (disk_probe_fs_magic(vols[v], fs, sizeof(fs), label, sizeof(label)) != BOOTLE_OK) snprintf(fs, sizeof(fs), "unknown");
                            snprintf(app.drives[idx].name, sizeof(app.drives[idx].name), "%.127s", vols[v]);
                            snprintf(app.drives[idx].size, sizeof(app.drives[idx].size), "Decrypted");
                            snprintf(app.drives[idx].fs_type, sizeof(app.drives[idx].fs_type), "%s", fs);
                            snprintf(app.drives[idx].label, sizeof(app.drives[idx].label), "%s", label[0] ? label : "Decrypted Volume");
                            app.drives[idx].is_target = false;
                            if (target < 0 && (strcmp(fs, "ext4") == 0 || strcmp(fs, "xfs") == 0 || strcmp(fs, "btrfs") == 0 ||
                                               strcmp(fs, "ntfs") == 0)) target = idx;
                        }
                        if (target >= 0) {
                            for (int d = 0; d < app.drive_count; d++) app.drives[d].is_target = (d == target);
                            app.drive_cursor = target;
                        }
                        app.show_luks_modal = false;
                    } else if (err == BOOTLE_ERR_PERMISSION_DENIED && disk_is_running_as_root()) {
                        snprintf(app.luks_status_msg, sizeof(app.luks_status_msg), "Could not unlock: wrong passphrase.");
                    } else if (err == BOOTLE_ERR_PERMISSION_DENIED) {
                        snprintf(app.luks_status_msg, sizeof(app.luks_status_msg), "Could not unlock: Bootle must run as root.");
                    } else {
                        snprintf(app.luks_status_msg, sizeof(app.luks_status_msg), "Could not unlock: cryptsetup failed (see Logs).");
                    }
                }
                continue;
            }

            if (app.show_inspect) {
                inspect_input(&app, &event, rows);
                continue;
            }

            if (app.show_encrypted_modal) {
                const drive_item_t *t = target_drive(&app);
                if (event.type == KEY_ENTER) {
                    app.show_encrypted_modal = false;
                    char warn[200];
                    snprintf(warn, sizeof(warn), "Scanning encrypted %.120s without unlocking it: results may be incomplete or wrong",
                             t ? t->name : "target");
                    tui_app_append_log(&app, LOG_LEVEL_WARN, NULL, warn);
                    start_forensic_scan(&app);
                    if (atomic_load(&app.scan_active))
                        snprintf(app.status_msg, sizeof(app.status_msg), "Scanning a locked volume: results may not be correct.");
                } else if (event.type == KEY_ESC) {
                    app.show_encrypted_modal = false;
                    snprintf(app.status_msg, sizeof(app.status_msg), "Scan cancelled. Press F3 to unlock the target first.");
                } else if (event.type == KEY_F3 && t) {
                    app.show_encrypted_modal = false;
                    app.drive_cursor = (int)(t - app.drives); /* the F3 handler below unlocks the drive under the cursor */
                }
                if (app.show_encrypted_modal || event.type != KEY_F3) continue;
            }

            if (app.show_welcome) {
                /* Any key or click closes it; Enter, Esc and clicks stop there, other keys (E, F5) then act. */
                key_type_t t = event.type;
                if (t == KEY_NONE || t == KEY_RESIZE || t == KEY_MOUSE_DRAG || t == KEY_MOUSE_RELEASE ||
                    t == KEY_MOUSE_WHEEL_UP || t == KEY_MOUSE_WHEEL_DOWN)
                    continue;
                app.show_welcome = false;
                if (t == KEY_ENTER || t == KEY_ESC || t == KEY_MOUSE_CLICK) continue;
            }

            if (app.show_screenshot_modal) {
                if (event.type == KEY_ENTER || (event.type == KEY_CHAR && event.ch == '1')) {
                    app.show_screenshot_modal = false;
                    app.screenshot_due_ms = 0;
                    shoot = true;
                } else if (event.type == KEY_CHAR && event.ch == '5') {
                    app.show_screenshot_modal = false;
                    app.screenshot_due_ms = mono_ms() + 5000;
                } else if (event.type == KEY_ESC || event.type == KEY_F8) {
                    app.show_screenshot_modal = false;
                }
                continue;
            }

            if (app.show_help) {
                /* Any key or click closes it. */
                key_type_t t = event.type;
                if (t != KEY_NONE && t != KEY_RESIZE && t != KEY_MOUSE_DRAG && t != KEY_MOUSE_RELEASE) app.show_help = false;
                continue;
            }

            if (menu_n > 0) {
                /* Up/Down move, Enter or a click picks (then runs as its key); any other key or click closes it. */
                int pick = event.type == KEY_ENTER ? menu_cur
                         : event.type == KEY_CHAR && event.ch < 0 && -1 - event.ch < menu_n ? -1 - event.ch : -1;
                if (event.type == KEY_UP || event.type == KEY_DOWN) {
                    menu_cur = (menu_cur + (event.type == KEY_UP ? menu_n - 1 : 1)) % menu_n;
                    continue;
                }
                if (event.type == KEY_NONE || event.type == KEY_MOUSE_DRAG || event.type == KEY_MOUSE_RELEASE) continue;
                menu_n = 0;
                if (pick < 0) continue;
                event = (input_event_t){.type = menu[pick].type, .ch = menu[pick].ch};
            }

            bool mouse = event.type == KEY_MOUSE_CLICK || event.type == KEY_MOUSE_WHEEL_UP ||
                         event.type == KEY_MOUSE_WHEEL_DOWN || event.type == KEY_MOUSE_DRAG || event.type == KEY_MOUSE_RELEASE;
            if (!mouse) drag_split = NULL; /* a key may split panes; never hold a split pointer across it */
            if (resize_mode && !mouse) {
                /* Ctrl+R mode: h/j/k/l or arrows move the focused pane's border 1 cell, H/J/K/L by 5. */
                int c = event.type == KEY_CHAR ? event.ch : 0;
                key_type_t dir = c == 'h' || c == 'H' ? KEY_LEFT : c == 'l' || c == 'L' ? KEY_RIGHT
                               : c == 'k' || c == 'K' ? KEY_UP : c == 'j' || c == 'J' ? KEY_DOWN
                               : (event.type >= KEY_UP && event.type <= KEY_RIGHT) ? event.type : KEY_NONE;
                if (dir != KEY_NONE) {
                    if (!wm_resize_focused(app.wm, dir, c >= 'A' && c <= 'Z' ? 5 : 1))
                        snprintf(app.status_msg, sizeof(app.status_msg), "No border to move that way%s.",
                                 app.wm->zoomed_leaf ? " while zoomed (Alt+Z)" : "");
                } else if (event.type == KEY_ESC || event.type == KEY_ENTER || c == CTRL_R || c == 'q') {
                    resize_mode = false;
                    snprintf(app.status_msg, sizeof(app.status_msg), "Layout kept.");
                }
                continue;
            }

            if (app.finding_searching && !mouse && event.type != KEY_NONE && event.type != KEY_RESIZE) {
                /* / on Findings: printable keys type the search; Enter keeps it, Esc clears it. */
                char *q = app.finding_query;
                size_t len = strlen(q);
                if (event.type == KEY_BACKSPACE) {
                    if (len) q[len - 1] = '\0';
                } else if (event.type == KEY_CHAR && event.ch >= 32 && event.ch <= 126) {
                    if (len < sizeof(app.finding_query) - 1) q[len] = (char)event.ch, q[len + 1] = '\0';
                } else if (event.type == KEY_ESC) {
                    q[0] = '\0';
                    app.finding_searching = false;
                    snprintf(app.status_msg, sizeof(app.status_msg), "Search cleared.");
                } else if (event.type == KEY_ENTER) {
                    app.finding_searching = false;
                }
                app.finding_cursor = 0;
                continue;
            }

            if (event.type == KEY_CHAR && event.ch == '?') {
                app.show_help = true;
                continue;
            }

            if (event.type == KEY_CHAR && (event.ch == 'e' || event.ch == 'E')) {
                wm_tree_t *t = app.wm;
                app.wm = other_wm;
                other_wm = t;
                app.expert = !app.expert;
                drag_split = NULL;
                last_click_leaf = NULL;
                snprintf(app.status_msg, sizeof(app.status_msg), "%s",
                         app.expert ? "Expert view: engines and log shown; Tab, Alt+Z and Ctrl+R arrange the panes. E goes back."
                                    : "Simple view: pick a drive and press F5. E shows the engines and log.");
            } else if (event.type == KEY_CHAR && event.ch >= '1' && event.ch <= '4') {
                app.page = event.ch - '1';
            } else if (event.type == KEY_ESC && app.finding_query[0]) {
                app.finding_query[0] = '\0';
                app.finding_cursor = 0;
                snprintf(app.status_msg, sizeof(app.status_msg), "Search cleared.");
            } else if (page && event.type == KEY_ESC) {
                app.page = 0;
            } else if (page && (event.type == KEY_MOUSE_WHEEL_UP || event.type == KEY_MOUSE_WHEEL_DOWN)) {
                pane_handle_input(page, &(input_event_t){.type = event.type == KEY_MOUSE_WHEEL_UP ? KEY_UP : KEY_DOWN}, &app);
            } else if (page && mouse) {
                if (event.type == KEY_MOUSE_CLICK && event.mouse_btn == 0) pane_handle_click(page, event.mouse_x, event.mouse_y, &app);
            } else if (page && ((event.type == KEY_CHAR && event.ch == CTRL_R) || event.type == KEY_TAB ||
                                (event.type >= KEY_ALT_H && event.type <= KEY_ALT_RIGHT))) {
                snprintf(app.status_msg, sizeof(app.status_msg), "Pages fill the screen; press 1 for the panes to arrange them.");
            } else if (event.type == KEY_CHAR && event.ch == CTRL_R) {
                resize_mode = true;
                snprintf(app.status_msg, sizeof(app.status_msg),
                         "Resize: h/j/k/l move the border, H/J/K/L by 5, Esc when done.");
            } else if (event.type == KEY_F10 || (event.type == KEY_CHAR && (event.ch == 'q' || event.ch == 'Q'))) {
                app.show_exit_modal = true;
                app.exit_confirm = 0;
            } else if (event.type == KEY_F3 && atomic_load(&app.scan_active)) {
                snprintf(app.status_msg, sizeof(app.status_msg), "Unlocking is disabled while a scan runs.");
            } else if (event.type == KEY_F3 && app.luks_unlocked) {
                snprintf(app.status_msg, sizeof(app.status_msg), "A volume is already unlocked at /dev/mapper/bootle_target_luks.");
            } else if (event.type == KEY_F3 && app.drive_count == 0) {
                snprintf(app.status_msg, sizeof(app.status_msg), "No drives found to unlock.");
            } else if (event.type == KEY_F3 && strcmp(app.drives[app.drive_cursor].fs_type, "crypto_LUKS") != 0 &&
                       strcmp(app.drives[app.drive_cursor].fs_type, "BitLocker") != 0) {
                snprintf(app.status_msg, sizeof(app.status_msg), "%.200s is not an encrypted (LUKS or BitLocker) volume.", app.drives[app.drive_cursor].name);
            } else if (event.type == KEY_F3) {
                app.luks_bitlocker = strcmp(app.drives[app.drive_cursor].fs_type, "BitLocker") == 0;
                snprintf(app.luks_target_dev, sizeof(app.luks_target_dev), "%s", app.drives[app.drive_cursor].name);
                app.luks_passphrase_len = 0;
                app.luks_passphrase_input[0] = '\0';
                app.luks_status_msg[0] = '\0';
                app.luks_modal_for_persist = false;
                app.show_luks_modal = true;
            } else if (event.type == KEY_F4) {
                if (persistence_is_unlocked(&app.persist)) {
                    snprintf(app.status_msg, sizeof(app.status_msg), "Report storage is already mounted at %.150s.", app.persist.mount_path);
                } else if (app.persist.state == PERSISTENCE_STATE_ABSENT) {
                    /* Tails-style: make one in the boot USB's free space; the script asks before writing. */
                    if (!run_shell("bootle-storage create; read -rp 'Press Enter to return to Bootle. ' _")) app.running = false;
                    attach_storage(&app);
                } else if (app.persist.encrypted) {
                    open_persist_modal(&app);
                } else {
                    report_persist_result(&app, persistence_unlock(&app.persist, NULL));
                }
            } else if (event.type == KEY_TAB) {
                wm_focus_next(app.wm);
            } else if (event.type == KEY_ALT_LEFT || event.type == KEY_ALT_RIGHT ||
                       event.type == KEY_ALT_UP || event.type == KEY_ALT_DOWN) {
                wm_focus_direction(app.wm, event.type);
            } else if (event.type == KEY_ALT_Z) {
                wm_toggle_zoom(app.wm);
            } else if (event.type == KEY_ALT_M) {
                // Alt+M carries no direction: swap the focused pane with the next leaf in Tab order.
                wm_node_t *orig = app.wm->focused_leaf;
                wm_focus_next(app.wm);
                wm_node_t *next = app.wm->focused_leaf;
                if (orig && next && next != orig) {
                    pane_type_t tmp_type = orig->pane_type;
                    void *tmp_data = orig->pane_data;
                    orig->pane_type = next->pane_type;
                    orig->pane_data = next->pane_data;
                    next->pane_type = tmp_type;
                    next->pane_data = tmp_data;
                    tui_app_append_log(&app, LOG_LEVEL_INFO, NULL, "Swapped focused pane with next pane (Alt+M)");
                }
            } else if (event.type == KEY_ALT_H) {
                pane_type_t next_type = (pane_type_t)((app.wm->focused_leaf->pane_type + 1) % PANE_COUNT);
                wm_split_focused(app.wm, SPLIT_HORIZONTAL, next_type);
                tui_app_append_log(&app, LOG_LEVEL_INFO, NULL, "Split pane horizontally (Alt+H)");
            } else if (event.type == KEY_ALT_V) {
                pane_type_t next_type = (pane_type_t)((app.wm->focused_leaf->pane_type + 1) % PANE_COUNT);
                wm_split_focused(app.wm, SPLIT_VERTICAL, next_type);
                tui_app_append_log(&app, LOG_LEVEL_INFO, NULL, "Split pane vertically (Alt+V)");
            } else if (event.type == KEY_ALT_LBRACKET) {
                wm_adjust_split_ratio(app.wm, -0.05f);
            } else if (event.type == KEY_ALT_RBRACKET) {
                wm_adjust_split_ratio(app.wm, +0.05f);
            } else if (event.type == KEY_F5) {
                const drive_item_t *t = target_drive(&app);
                if (t && pane_drive_is_locked(t) && !atomic_load(&app.scan_active)) app.show_encrypted_modal = true;
                else start_forensic_scan(&app);
            } else if (event.type == KEY_F2) {
                if (atomic_load(&app.scan_active)) snprintf(app.status_msg, sizeof(app.status_msg), "Refresh is disabled while a scan runs.");
                else pane_refresh_drives(&app, ctx);
            } else if (event.type == KEY_F8) {
                app.show_screenshot_modal = true;
            } else if (event.type == KEY_F9) {
                app.screensaver_enabled = !app.screensaver_enabled;
                if (app.screensaver_enabled) {
                    if (idle_ms <= 0) idle_ms = 300 * 1000L;
                    last_input_ms = mono_ms();
                    snprintf(app.status_msg, sizeof(app.status_msg), "Idle screensaver on (%ld %s idle).",
                             idle_ms % 60000 ? idle_ms / 1000 : idle_ms / 60000, idle_ms % 60000 ? "s" : "min");
                } else {
                    snprintf(app.status_msg, sizeof(app.status_msg), "Idle screensaver off.");
                }
            } else if (event.type == KEY_F7) {
                app.quarantine = !app.quarantine;
                snprintf(app.status_msg, sizeof(app.status_msg), "Quarantine %s for the next scan.",
                         app.quarantine ? "on: flagged files go to a password-locked ZIP on report storage" : "off");
            } else if (event.type == KEY_F6) {
                if (atomic_load(&app.scan_active)) {
                    snprintf(app.status_msg, sizeof(app.status_msg), "Export is disabled while a scan runs.");
                } else {
                    export_case_report(&app);
                }
            } else if (event.type == KEY_MOUSE_DRAG || event.type == KEY_MOUSE_RELEASE) {
                /* Live drag where the terminal reports motion; the Linux console sends only the release, which still lands it. */
                if (drag_split) wm_move_divider(app.wm, drag_split, event.mouse_x + drag_dx, event.mouse_y + drag_dy);
                if (event.type == KEY_MOUSE_RELEASE) drag_split = NULL;
            } else if (mouse) {
                wm_node_t *border = event.type == KEY_MOUSE_CLICK && event.mouse_btn == 0 && !app.wm->zoomed_leaf
                                        ? wm_find_divider_at(app.wm->root, event.mouse_x, event.mouse_y) : NULL;
                /* Zoomed, the other leaves keep stale tiled coordinates: only the zoomed one is on screen. */
                wm_node_t *hit = border ? NULL : wm_find_leaf_at(app.wm->zoomed_leaf ? app.wm->zoomed_leaf : app.wm->root,
                                                                 event.mouse_x, event.mouse_y);
                drag_split = border;
                if (border) {
                    const wm_node_t *a = border->left;
                    bool vert = border->split_dir == SPLIT_VERTICAL;
                    drag_dx = vert ? a->x + a->w - 1 - event.mouse_x : 0;
                    drag_dy = vert ? 0 : a->y + a->h - 1 - event.mouse_y;
                }
                if (hit) {
                    app.wm->focused_leaf = hit;
                    if (event.type != KEY_MOUSE_CLICK) {
                        input_event_t step = {.type = event.type == KEY_MOUSE_WHEEL_UP ? KEY_UP : KEY_DOWN};
                        pane_handle_input(hit, &step, &app);
                    } else if (event.mouse_btn == 2) {
                        /* Right-click selects the row (never its checkbox, never the Inspect hint) and opens the menu there. */
                        if (hit->pane_type != PANE_THREAT_INSPECTOR)
                            pane_handle_click(hit, event.mouse_x == hit->x + 2 ? hit->x + 3 : event.mouse_x, event.mouse_y, &app);
                        menu_n = menu_items(hit->pane_type, menu);
                        menu_cur = 0;
                        menu_x = event.mouse_x;
                        menu_y = event.mouse_y;
                    } else if (event.mouse_btn == 0) {
                        /* Double-click on a row's label acts on it: Enter on drives (mount / unlock), Space on engines. */
                        struct timespec ts;
                        clock_gettime(CLOCK_MONOTONIC, &ts);
                        long now_ms = (long)ts.tv_sec * 1000L + ts.tv_nsec / 1000000L;
                        bool row = pane_handle_click(hit, event.mouse_x, event.mouse_y, &app);
                        bool dbl = row && event.mouse_x != hit->x + 2 && hit == last_click_leaf &&
                                   event.mouse_y == last_click_y && now_ms - last_click_ms <= DOUBLE_CLICK_MS;
                        last_click_leaf = row && !dbl ? hit : NULL; /* a third click starts over */
                        last_click_y = event.mouse_y;
                        last_click_ms = now_ms;
                        if (dbl && hit->pane_type == PANE_SCANNER_MODULES) {
                            pane_handle_input(hit, &(input_event_t){.type = KEY_CHAR, .ch = ' '}, &app);
                        } else if (dbl && atomic_load(&app.scan_active)) {
                            snprintf(app.status_msg, sizeof(app.status_msg), "Mount and LUKS unlock are disabled while a scan runs.");
                        } else if (dbl) {
                            pane_handle_input(hit, &(input_event_t){.type = KEY_ENTER}, &app);
                        }
                    }
                }
            } else if (page) {
                pane_handle_input(page, &event, &app);
            } else if (atomic_load(&app.scan_active) && event.type == KEY_ENTER && app.wm->focused_leaf &&
                       app.wm->focused_leaf->pane_type == PANE_STORAGE_DEVICES) {
                snprintf(app.status_msg, sizeof(app.status_msg), "Mount and LUKS unlock are disabled while a scan runs.");
            } else {
                if (app.wm->focused_leaf) {
                    pane_handle_input(app.wm->focused_leaf, &event, &app);
                }
            }
        }
    }

    prepare_exit(&app, rows, cols);
    usb_monitor_close(&usb_mon);
    logger_set_callback(NULL, NULL);
    g_current_app = NULL;

    wm_tree_destroy(app.wm);
    wm_tree_destroy(other_wm);
    free(app.last_scan);
    pthread_mutex_destroy(&app.log_lock);
    term_shutdown();
    if (start_desktop) {
        logger_shutdown();
        execl(BOOTLE_DESKTOP, "bootle-desktop", (char *)NULL);
        fprintf(stderr, "bootle: cannot start %s: %s\n", BOOTLE_DESKTOP, strerror(errno));
    }
    return 0;
}
