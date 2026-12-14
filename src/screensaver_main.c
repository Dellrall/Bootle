/**
 * @file screensaver_main.c
 * @brief bootle-screensaver: animated BOOTLE logo until any key or click.
 */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE
#endif

#include "screensaver.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <unistd.h>

static int usage(FILE *f, int code) {
    fprintf(f, "Usage: bootle-screensaver [--effect cycle|beam|rain|wave|pulse] [--frames N]\n"
               "Animated BOOTLE logo; any key or mouse click exits.\n"
               "  --effect E   animation (default cycle: each effect for 8 seconds)\n"
               "  --frames N   write N frames to stdout and exit (no terminal needed)\n"
               "BOOTLE_ASCII=1 draws ASCII only; NO_COLOR drops colors.\n");
    return code;
}

int main(int argc, char **argv) {
    int effect = SCREENSAVER_CYCLE;
    long frames = -1;
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0) return usage(stdout, 0);
        if (strcmp(argv[i], "--effect") == 0 && i + 1 < argc) {
            effect = screensaver_effect_from_name(argv[++i]);
            if (effect < SCREENSAVER_CYCLE) return usage(stderr, 2);
        } else if (strcmp(argv[i], "--frames") == 0 && i + 1 < argc) {
            char *end = NULL;
            frames = strtol(argv[++i], &end, 10);
            if (!end || *end || end == argv[i] || frames < 0 || frames > 1000000) return usage(stderr, 2);
        } else {
            return usage(stderr, 2);
        }
    }
    if (frames < 0) {
        if (screensaver_run_interactive(effect) != 0) {
            fprintf(stderr, "bootle-screensaver: needs a terminal on stdin and stdout\n");
            return 1;
        }
        return 0;
    }

    int rows = 24, cols = 80;
    struct winsize ws;
    memset(&ws, 0, sizeof(ws));
    if (ioctl(STDOUT_FILENO, TIOCGWINSZ, &ws) == 0 && ws.ws_row > 0 && ws.ws_col > 0 && ws.ws_row <= 512 &&
        ws.ws_col <= 1024) {
        rows = ws.ws_row;
        cols = ws.ws_col;
    }
    const char *a = getenv("BOOTLE_ASCII"), *nc = getenv("NO_COLOR");
    size_t cap = (size_t)rows * (size_t)cols * 16u + (size_t)rows * 16u + 64u;
    char *buf = calloc(cap, 1);
    if (!buf) return 1;
    for (long f = 0; f < frames; f++) {
        size_t n = screensaver_render_frame(rows, cols, (uint32_t)f, effect, a && a[0] == '1', nc && *nc, buf, cap);
        if (fwrite(buf, 1, n, stdout) != n) break;
    }
    free(buf);
    return fflush(stdout) == 0 ? 0 : 1;
}
