/**
 * @file screensaver.h
 * @brief bootle-screensaver: animated BOOTLE logo for idle terminals (TUI F9, live desktop).
 */
#ifndef BOOTLE_SCREENSAVER_H
#define BOOTLE_SCREENSAVER_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

enum {
    SCREENSAVER_CYCLE = -1, /* each effect in turn, SCREENSAVER_EFFECT_FRAMES frames apiece */
    SCREENSAVER_BEAM = 0,
    SCREENSAVER_RAIN,
    SCREENSAVER_WAVE,
    SCREENSAVER_PULSE,
    SCREENSAVER_EFFECT_COUNT
};

#define SCREENSAVER_FPS 16
#define SCREENSAVER_EFFECT_FRAMES 128 /* 8 s at 16 FPS */

/** Effect for "cycle", "beam", "rain", "wave" or "pulse"; -2 for anything else. */
int screensaver_effect_from_name(const char *name);

/**
 * @brief Writes one full frame for a rows x cols terminal: cursor-addressed rows, each ending in an erase.
 *
 * Never writes past out[out_sz - 1]; output is NUL-terminated whenever out_sz > 0. A buffer too small for
 * the frame gets a prefix that ends on a whole escape sequence or glyph. rows/cols below 1 draw nothing.
 * @return bytes written, excluding the NUL.
 */
size_t screensaver_render_frame(int rows, int cols, uint32_t frame, int effect, bool ascii_only, bool no_color,
                                char *out, size_t out_sz);

/**
 * @brief Runs the screensaver on the controlling terminal (stdin/stdout) until a key, click or SIGINT/SIGTERM.
 *
 * Enters raw mode and the alternate screen, follows SIGWINCH, and restores the terminal and the previous
 * signal handlers before returning. A stop signal is raised again once they are restored, so its old handler
 * (default: terminate) still runs. Honors BOOTLE_ASCII=1 and NO_COLOR.
 * @return 0 after a key, -1 if stdin/stdout is not a terminal.
 */
int screensaver_run_interactive(int effect);

#ifdef __cplusplus
}
#endif

#endif /* BOOTLE_SCREENSAVER_H */
