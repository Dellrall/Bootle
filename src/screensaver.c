/**
 * @file screensaver.c
 * @brief BOOTLE logo screensaver: a pure frame renderer plus a raw-mode terminal loop.
 */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE
#endif

#include "screensaver.h"
#include "tui/evdev_ptr.h"

#include <errno.h>
#include <linux/kd.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/select.h>
#include <termios.h>
#include <unistd.h>

/* ---------- logo ---------- */

/* 6x8 pixel letters; two pixel rows make one text row of half blocks. */
#define LETTER_W 6
#define LETTER_GAP 2
#define LETTER_PX_H 8
#define BIG_W (6 * LETTER_W + 5 * LETTER_GAP)
#define BIG_H (LETTER_PX_H / 2)

static const char *const LETTERS[4][LETTER_PX_H] = {
    {"#####.", "##...#", "##...#", "#####.", "##...#", "##...#", "#####.", "......"}, /* B */
    {".####.", "##..##", "##..##", "##..##", "##..##", "##..##", ".####.", "......"}, /* O */
    {"######", "..##..", "..##..", "..##..", "..##..", "..##..", "..##..", "......"}, /* T */
    {"##....", "##....", "##....", "##....", "##....", "##....", "######", "......"}, /* L */
};
static const char *const LETTER_E[LETTER_PX_H] = {"######", "##....", "##....", "#####.", "##....", "##....", "######", "......"};
static const char WORD[] = "BOOTLE";
static const char SUBTITLE[] = "OFFLINE FORENSIC SCANNER * PRESS ANY KEY"; /* '*' = middle dot */
#define SUBTITLE_W ((int)sizeof(SUBTITLE) - 1)

enum { G_SPACE, G_FULL, G_UPPER, G_LOWER, G_BAR, G_DOT, G_STAR, G_CHAR };

static const char *const *letter_rows(char c) {
    switch (c) {
    case 'B': return LETTERS[0];
    case 'O': return LETTERS[1];
    case 'T': return LETTERS[2];
    case 'L': return LETTERS[3];
    default: return LETTER_E;
    }
}

/* Glyph of the big logo at text row lr, column lc (both in range). */
static int big_glyph(int lr, int lc) {
    int letter = lc / (LETTER_W + LETTER_GAP), x = lc % (LETTER_W + LETTER_GAP);
    if (x >= LETTER_W) return G_SPACE;
    const char *const *px = letter_rows(WORD[letter]);
    bool top = px[2 * lr][x] == '#', bot = px[2 * lr + 1][x] == '#';
    return top && bot ? G_FULL : top ? G_UPPER : bot ? G_LOWER : G_SPACE;
}

/* ---------- styles ---------- */

enum { S_NONE, S_GRAY, S_CYAN, S_BCYAN, S_BLUE, S_WHITE, S_GREEN, S_DGREEN, S_COUNT };
static const char *const SGR_COLOR[S_COUNT] = {"\033[0m", "\033[0;90m", "\033[0;36m", "\033[0;1;96m",
                                               "\033[0;94m", "\033[0;1;97m", "\033[0;32m", "\033[0;2;32m"};
/* NO_COLOR: keep only bold for the highlights. */
static const char *const SGR_PLAIN[S_COUNT] = {"\033[0m", "\033[0m", "\033[0m", "\033[0;1m",
                                               "\033[0m", "\033[0;1m", "\033[0m", "\033[0m"};

static uint32_t mix(uint32_t x) {
    x ^= x >> 16;
    x *= 0x7feb352du;
    x ^= x >> 15;
    x *= 0x846ca68bu;
    x ^= x >> 16;
    return x;
}

/* ---------- bounded writer ---------- */

#define RESERVE 5 /* final "\033[0m" plus NUL */

typedef struct {
    char *out;
    size_t cap, len;
    bool full;
} writer_t;

static bool put(writer_t *w, const char *s, size_t n) {
    if (w->full || w->len + n + RESERVE > w->cap) {
        w->full = true;
        return false;
    }
    memcpy(w->out + w->len, s, n);
    w->len += n;
    return true;
}

static bool put_str(writer_t *w, const char *s) { return put(w, s, strlen(s)); }

/* ---------- frame ---------- */

typedef struct {
    int rows, cols, effect, t;
    bool big;
    int logo_w, logo_h, x0, y0, sub_x, sub_y; /* sub_y < 0: no subtitle */
} layout_t;

/* Logo glyph at logo row lr, column lc; G_SPACE outside the logo. */
static int logo_glyph(const layout_t *L, int lr, int lc, char *ch) {
    if (lr < 0 || lr >= L->logo_h || lc < 0 || lc >= L->logo_w) return G_SPACE;
    if (L->big) return big_glyph(lr, lc);
    *ch = WORD[lc];
    return G_CHAR;
}

/* Rain: rows the column at lc still has to fall. */
static int rain_offset(const layout_t *L, int lc) {
    int dist = L->y0 + L->logo_h;
    int delay = (int)(mix((uint32_t)lc + 77u) % 32u);
    int fallen = L->t - delay;
    if (fallen <= 0) return dist;
    return fallen >= dist ? 0 : dist - fallen;
}

static void cell(const layout_t *L, int y, int x, int *glyph, char *ch, int *style) {
    int lr = y - L->y0, lc = x - L->x0;
    *glyph = G_SPACE;
    *style = S_NONE;
    if (L->sub_y >= 0 && y == L->sub_y && x >= L->sub_x && x < L->sub_x + SUBTITLE_W) {
        char c = SUBTITLE[x - L->sub_x];
        if (c == '*') *glyph = G_DOT;
        else if (c != ' ') { *glyph = G_CHAR; *ch = c; }
        *style = S_GRAY;
        return;
    }
    int t = L->t;
    switch (L->effect) {
    case SCREENSAVER_BEAM: {
        int span = L->logo_w + 16;
        int bx = t * span / SCREENSAVER_EFFECT_FRAMES - 8;
        *glyph = logo_glyph(L, lr, lc, ch);
        if (*glyph != G_SPACE) *style = lc < bx - 1 ? S_CYAN : lc <= bx + 1 ? S_WHITE : S_GRAY;
        else if (lc == bx && lr >= -1 && lr <= L->logo_h) { *glyph = G_BAR; *style = S_BLUE; }
        return;
    }
    case SCREENSAVER_RAIN: {
        if (lc < 0 || lc >= L->logo_w) return;
        int off = rain_offset(L, lc), r = lr + off;
        *glyph = logo_glyph(L, r, lc, ch);
        if (*glyph != G_SPACE) {
            *style = off > 0 ? S_WHITE : S_CYAN;
        } else if (off > 0 && r >= -4 && r < 0) {
            bool col_has_glyph = false;
            for (int i = 0; i < L->logo_h && !col_has_glyph; i++) col_has_glyph = logo_glyph(L, i, lc, ch) != G_SPACE;
            if (col_has_glyph) { *glyph = G_BAR; *style = r == -1 ? S_GREEN : S_DGREEN; }
        }
        return;
    }
    case SCREENSAVER_WAVE: {
        *glyph = logo_glyph(L, lr, lc, ch);
        if (*glyph == G_SPACE) return;
        int phase = ((lc - 2 * lr - 2 * t) % 24 + 24) % 24;
        *style = phase < 2 ? S_WHITE : phase < 4 ? S_BCYAN : phase < 8 ? S_CYAN : S_BLUE;
        return;
    }
    default: { /* pulse */
        *glyph = logo_glyph(L, lr, lc, ch);
        if (*glyph != G_SPACE) {
            int b = t % 32, tri = b < 16 ? b : 31 - b;
            *style = tri < 5 ? S_BLUE : tri < 11 ? S_CYAN : tri < 14 ? S_BCYAN : S_WHITE;
            return;
        }
        uint32_t h = mix((uint32_t)x * 7919u ^ (uint32_t)y * 104729u);
        if (h % 61u != 0) return;
        int ph = (int)((h >> 8) % 24u + (uint32_t)t) % 24;
        if (ph < 2) { *glyph = G_STAR; *style = S_WHITE; }
        else if (ph < 6) { *glyph = G_DOT; *style = S_GRAY; }
        return;
    }
    }
}

static const char *glyph_text(int glyph, char ch, bool ascii, char *one) {
    switch (glyph) {
    case G_FULL: return ascii ? "#" : "\xe2\x96\x88";
    case G_UPPER: return ascii ? "=" : "\xe2\x96\x80";
    case G_LOWER: return ascii ? "-" : "\xe2\x96\x84";
    case G_BAR: return ascii ? "|" : "\xe2\x94\x82";
    case G_DOT: return ascii ? "-" : "\xc2\xb7";
    case G_STAR: return "*";
    default:
        one[0] = ch;
        one[1] = '\0';
        return one;
    }
}

int screensaver_effect_from_name(const char *name) {
    static const char *const NAMES[] = {"beam", "rain", "wave", "pulse"};
    if (!name) return -2;
    if (strcmp(name, "cycle") == 0) return SCREENSAVER_CYCLE;
    for (int i = 0; i < SCREENSAVER_EFFECT_COUNT; i++)
        if (strcmp(name, NAMES[i]) == 0) return i;
    return -2;
}

size_t screensaver_render_frame(int rows, int cols, uint32_t frame, int effect, bool ascii_only, bool no_color,
                                char *out, size_t out_sz) {
    if (!out || out_sz == 0) return 0;
    out[0] = '\0';
    if (out_sz < RESERVE || rows < 1 || cols < 1) return 0;
    if (rows > 1000) rows = 1000;
    if (cols > 4000) cols = 4000;

    layout_t L;
    memset(&L, 0, sizeof(L));
    L.rows = rows;
    L.cols = cols;
    L.t = (int)(frame % SCREENSAVER_EFFECT_FRAMES);
    L.effect = effect >= 0 && effect < SCREENSAVER_EFFECT_COUNT
                   ? effect : (int)((frame / SCREENSAVER_EFFECT_FRAMES) % SCREENSAVER_EFFECT_COUNT);
    L.big = cols >= BIG_W && rows >= BIG_H;
    L.logo_w = L.big ? BIG_W : (int)sizeof(WORD) - 1;
    L.logo_h = L.big ? BIG_H : 1;
    bool sub = cols >= SUBTITLE_W && rows >= L.logo_h + 2;
    int block_h = L.logo_h + (sub ? 2 : 0);
    L.y0 = (rows - block_h) / 2;
    L.x0 = (cols - L.logo_w) / 2;
    L.sub_y = sub ? L.y0 + L.logo_h + 1 : -1;
    L.sub_x = (cols - SUBTITLE_W) / 2;

    const char *const *sgr = no_color ? SGR_PLAIN : SGR_COLOR;
    static const char SPACES[] = "                                ";
    writer_t w = {out, out_sz, 0, false};
    put_str(&w, "\033[0m");
    int cur = S_NONE;
    for (int y = 0; y < rows && !w.full; y++) {
        char pos[24] = {0};
        int pn = snprintf(pos, sizeof(pos), "\033[%d;1H", y + 1);
        if (!put(&w, pos, (size_t)pn)) break;
        int pending = 0; /* spaces held back: a row ends with an erase instead */
        for (int x = 0; x < cols && !w.full; x++) {
            int glyph = G_SPACE, style = S_NONE;
            char ch = ' ';
            cell(&L, y, x, &glyph, &ch, &style);
            if (glyph == G_SPACE) {
                pending++;
                continue;
            }
            while (pending > 0 && !w.full) {
                int n = pending < (int)sizeof(SPACES) - 1 ? pending : (int)sizeof(SPACES) - 1;
                if (put(&w, SPACES, (size_t)n)) pending -= n;
            }
            if (style != cur && put_str(&w, sgr[style])) cur = style;
            char one[2] = {0};
            put_str(&w, glyph_text(glyph, ch, ascii_only, one));
        }
        if (cur != S_NONE && put_str(&w, sgr[S_NONE])) cur = S_NONE;
        put_str(&w, "\033[K");
    }
    /* RESERVE kept room for this reset and the NUL. */
    memcpy(out + w.len, "\033[0m", 4);
    w.len += 4;
    out[w.len] = '\0';
    return w.len;
}

/* ---------- interactive loop ---------- */

/* 1003: report every pointer motion too, so moving the mouse wakes the screen. */
static const char SS_ENTER[] = "\033[?1049h\033[?25l\033[?1000h\033[?1003h\033[?1006h\033[2J";
static const char SS_LEAVE[] = "\033[?1006l\033[?1003l\033[?1000l\033[0m\033[?25h\033[?1049l";
/* First frames (~300 ms) ignore pointer reports: jitter as the screensaver opens must not dismiss it. */
#define GRACE_FRAMES ((SCREENSAVER_FPS * 3 + 9) / 10)
#define MAX_PTRS 8
static struct termios g_saved_termios;
static volatile sig_atomic_t g_dirty = 0, g_stop = 0, g_winch = 0;
static bool g_atexit = false;

static void write_all(const char *s, size_t n) {
    while (n > 0) {
        ssize_t r = write(STDOUT_FILENO, s, n);
        if (r < 0 && errno == EINTR) continue;
        if (r <= 0) return;
        s += r;
        n -= (size_t)r;
    }
}

static void ss_restore(void) {
    if (!g_dirty) return;
    g_dirty = 0;
    write_all(SS_LEAVE, sizeof(SS_LEAVE) - 1);
    tcsetattr(STDIN_FILENO, TCSAFLUSH, &g_saved_termios); /* drops a click's release report too */
}

static void on_stop(int sig) { g_stop = sig; }
static void on_winch(int sig) { (void)sig; g_winch = 1; }

static void term_size(int *rows, int *cols) {
    struct winsize ws;
    memset(&ws, 0, sizeof(ws));
    *rows = 24;
    *cols = 80;
    if (ioctl(STDOUT_FILENO, TIOCGWINSZ, &ws) == 0 && ws.ws_row > 0 && ws.ws_col > 0) {
        *rows = ws.ws_row > 512 ? 512 : ws.ws_row;
        *cols = ws.ws_col > 1024 ? 1024 : ws.ws_col;
    }
}

int screensaver_run_interactive(int effect) {
    if (!isatty(STDIN_FILENO) || !isatty(STDOUT_FILENO)) return -1;
    if (tcgetattr(STDIN_FILENO, &g_saved_termios) != 0) return -1;
    const char *a = getenv("BOOTLE_ASCII"), *nc = getenv("NO_COLOR");
    bool ascii = a && a[0] == '1', no_color = nc && *nc;

    static const int STOP_SIGNALS[] = {SIGINT, SIGTERM, SIGHUP, SIGQUIT};
    enum { N_STOP = (int)(sizeof(STOP_SIGNALS) / sizeof(STOP_SIGNALS[0])) };
    struct sigaction sa, old_stop[N_STOP], old_winch;
    memset(&sa, 0, sizeof(sa));
    memset(old_stop, 0, sizeof(old_stop));
    memset(&old_winch, 0, sizeof(old_winch));
    sigemptyset(&sa.sa_mask);
    g_stop = 0;
    g_winch = 0;
    sa.sa_handler = on_stop; /* no SA_RESTART: select() wakes up at once */
    for (int i = 0; i < N_STOP; i++) sigaction(STOP_SIGNALS[i], &sa, &old_stop[i]);
    sa.sa_handler = on_winch;
    sigaction(SIGWINCH, &sa, &old_winch);
    if (!g_atexit) g_atexit = atexit(ss_restore) == 0;

    struct termios raw = g_saved_termios;
    raw.c_iflag &= ~(tcflag_t)(BRKINT | ICRNL | INPCK | ISTRIP | IXON);
    raw.c_oflag &= ~(tcflag_t)OPOST;
    raw.c_lflag &= ~(tcflag_t)(ECHO | ICANON | IEXTEN | ISIG); /* Ctrl-C is a key like any other */
    raw.c_cc[VMIN] = 0;
    raw.c_cc[VTIME] = 0;
    g_dirty = 1;
    tcsetattr(STDIN_FILENO, TCSAFLUSH, &raw);
    write_all(SS_ENTER, sizeof(SS_ENTER) - 1);

    /* Only on a Linux console: grabbing in a desktop terminal would steal the machine's own pointer. */
    term_abs_ptr_t ptrs[MAX_PTRS];
    memset(ptrs, 0, sizeof(ptrs));
    char kb = 0;
    int nptrs = ioctl(STDIN_FILENO, KDGKBTYPE, &kb) == 0 ? evdev_ptr_open_all(ptrs, MAX_PTRS) : 0;

    char *buf = NULL;
    size_t cap = 0;
    int rows = 0, cols = 0;
    bool sized = false;
    for (uint32_t frame = 0; !g_stop; frame++) {
        if (!sized || g_winch) {
            g_winch = 0;
            sized = true;
            term_size(&rows, &cols);
            size_t need = (size_t)rows * (size_t)cols * 16u + (size_t)rows * 16u + 64u;
            if (need > cap) {
                char *nb = realloc(buf, need);
                if (!nb) break;
                buf = nb;
                cap = need;
            }
            write_all("\033[2J", 4);
        }
        size_t n = screensaver_render_frame(rows, cols, frame, effect, ascii, no_color, buf, cap);
        write_all(buf, n);

        bool grace = frame < GRACE_FRAMES;
        fd_set rd;
        FD_ZERO(&rd);
        FD_SET(STDIN_FILENO, &rd);
        int maxfd = STDIN_FILENO;
        for (int i = 0; i < nptrs; i++)
            if (ptrs[i].fd >= 0 && ptrs[i].fd < FD_SETSIZE) {
                FD_SET(ptrs[i].fd, &rd);
                if (ptrs[i].fd > maxfd) maxfd = ptrs[i].fd;
            }
        struct timeval tv = {0, 1000000 / SCREENSAVER_FPS};
        int r = select(maxfd + 1, &rd, NULL, NULL, &tv);
        if (r < 0 && errno != EINTR) break;
        if (r <= 0) continue;
        bool wake = false;
        if (FD_ISSET(STDIN_FILENO, &rd)) {
            char junk[64] = {0};
            ssize_t got = read(STDIN_FILENO, junk, sizeof(junk));
            /* shortcut: a read that starts with a mouse report counts as all mouse; a key typed in the same 60 ms is lost to the grace. */
            bool mouse = got >= 3 && junk[0] == '\033' && junk[1] == '[' && (junk[2] == '<' || junk[2] == 'M');
            wake = !grace || !mouse; /* a key, a click, motion, or a hangup (got <= 0) */
        }
        for (int i = 0; i < nptrs; i++) {
            if (ptrs[i].fd < 0 || ptrs[i].fd >= FD_SETSIZE || !FD_ISSET(ptrs[i].fd, &rd)) continue;
            if (grace) (void)evdev_ptr_read(&ptrs[i], rows, cols); /* drain the jitter */
            else wake = true;
        }
        if (wake) break;
    }
    for (int i = 0; i < nptrs; i++)
        if (ptrs[i].fd >= 0) close(ptrs[i].fd); /* closing drops the grab: the TUI gets the console mouse back */
    free(buf);
    ss_restore();
    sigaction(SIGWINCH, &old_winch, NULL);
    for (int i = 0; i < N_STOP; i++) sigaction(STOP_SIGNALS[i], &old_stop[i], NULL);
    if (g_stop) raise((int)g_stop); /* hand the signal on to the old handler: bootle must still stop on SIGTERM */
    return 0;
}
