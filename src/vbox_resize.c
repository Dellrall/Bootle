/**
 * @file vbox_resize.c
 * @brief Pure helpers of bootle-vbox-resize (see vbox_resize_main.c for the daemon).
 */
#include "vbox_resize.h"

#include <stdio.h>
#include <string.h>

bool vbox_resize_validate_dims(uint32_t w, uint32_t h) {
    return w >= 320 && w <= 8192 && h >= 200 && h <= 8192;
}

bool vbox_resize_cvt_rb(uint32_t w, uint32_t h, vbox_modeline_t *out) {
    if (!out || !vbox_resize_validate_dims(w, h)) return false;
    memset(out, 0, sizeof(*out));
    // CVT vsync width by aspect ratio; 10 for non-standard ratios.
    uint32_t vsync = (w * 3 == h * 4) ? 4 : (w * 9 == h * 16) ? 5 : (w * 10 == h * 16) ? 6
                   : (w * 4 == h * 5 || w * 9 == h * 15) ? 7 : 10;
    // VBI lines: floor(460 us / ((1e6/60 - 460) us / h)) + 1, in integers (1e6/60 = 50000/3).
    uint32_t vbi = (uint32_t)((1380ULL * h) / 48620ULL) + 1;
    if (vbi < 3 + vsync + 6) vbi = 3 + vsync + 6;
    out->hdisp = w; // kept exact (not cell-rounded) so the guest fills the VM window
    out->htotal = ((w + 7) / 8) * 8 + 160;
    out->hsync_end = out->htotal - 80;
    out->hsync_start = out->hsync_end - 32;
    out->vdisp = h;
    out->vsync_start = h + 3;
    out->vsync_end = out->vsync_start + vsync;
    out->vtotal = h + vbi;
    uint64_t khz = (60ULL * out->htotal * out->vtotal) / 1000ULL;
    khz -= khz % 250; // CVT clock step 0.25 MHz
    out->clock_mhz = (double)khz / 1000.0;
    snprintf(out->name, sizeof(out->name), "bootle_%ux%u", w, h);
    return true;
}

static bool safe_char(char c) {
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
           c == '.' || c == '_' || c == '-';
}

bool vbox_resize_parse_xrandr_output(const char *s, char *out_name, size_t out_sz) {
    if (!s || !out_name || out_sz == 0) return false;
    out_name[0] = '\0';
    while (*s) {
        const char *eol = strchr(s, '\n');
        size_t line_len = eol ? (size_t)(eol - s) : strlen(s);
        size_t n = 0;
        while (n < line_len && s[n] != ' ') n++;
        static const char tag[] = " connected";
        bool connected = n > 0 && line_len - n >= sizeof(tag) - 1 && memcmp(s + n, tag, sizeof(tag) - 1) == 0 &&
                         (line_len - n == sizeof(tag) - 1 || s[n + sizeof(tag) - 1] == ' ');
        bool ok = connected && n < out_sz && s[0] != '-';
        for (size_t i = 0; ok && i < n; i++) ok = safe_char(s[i]);
        if (ok) {
            memcpy(out_name, s, n);
            out_name[n] = '\0';
            return true;
        }
        if (!eol) break;
        s = eol + 1;
    }
    return false;
}
