/**
 * @file vbox_resize.h
 * @brief Pure helpers of bootle-vbox-resize: size checks, CVT-RB modelines, xrandr output parsing.
 */
#ifndef VBOX_RESIZE_H
#define VBOX_RESIZE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef struct {
    double clock_mhz;
    uint32_t hdisp, hsync_start, hsync_end, htotal;
    uint32_t vdisp, vsync_start, vsync_end, vtotal;
    char name[32];
} vbox_modeline_t;

/** True iff 320 <= w <= 8192 and 200 <= h <= 8192. */
bool vbox_resize_validate_dims(uint32_t w, uint32_t h);

/** 60 Hz VESA CVT reduced-blanking (v1) modeline for w x h, named "bootle_<w>x<h>". False on invalid dims. */
bool vbox_resize_cvt_rb(uint32_t w, uint32_t h, vbox_modeline_t *out);

/** First connected output of `xrandr --query` whose name is [A-Za-z0-9._-] and does not start with '-'. */
bool vbox_resize_parse_xrandr_output(const char *xrandr_stdout, char *out_name, size_t out_sz);

#endif
