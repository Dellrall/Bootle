/**
 * @file vbox_resize_main.c
 * @brief bootle-vbox-resize: follows VirtualBox "Auto-resize Guest Display" hints through the upstream
 *        vboxguest driver and applies them with xrandr, without the Guest Additions' VBoxClient.
 */
#include "vbox_resize.h"

#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/wait.h>
#include <unistd.h>

#include <linux/vbox_vmmdev_types.h>
#include <linux/vboxguest.h>

// Kernel-internal in drivers/virt/vboxguest/vmmdev.h, not exported to uapi.
#define VMMDEV_EVENT_DISPLAY_CHANGE_REQUEST (1u << 2)
#define VMMDEV_GUEST_SUPPORTS_GRAPHICS (1u << 2)

// VMMDevDisplayChangeRequest2 / Ex: the ioctl header mirrors vmmdev_request_header.
struct disp_req2 {
    struct vbg_ioctl_hdr hdr;
    uint32_t xres, yres, bpp, event_ack, display;
};
struct disp_req_ex {
    struct vbg_ioctl_hdr hdr;
    uint32_t xres, yres, bpp, event_ack, display, cx_origin, cy_origin;
    uint8_t enabled, change_origin, pad[2];
};
_Static_assert(sizeof(struct disp_req2) == 24 + 20, "VMMDevDisplayChangeRequest2 size");
_Static_assert(sizeof(struct disp_req_ex) == 24 + 32, "VMMDevDisplayChangeRequestEx size");

static volatile sig_atomic_t g_stop;
static void on_signal(int sig) { (void)sig; g_stop = 1; }

static void hdr_init(struct vbg_ioctl_hdr *h, uint32_t type, uint32_t size_in, uint32_t size_out) {
    memset(h, 0, sizeof(*h));
    h->size_in = size_in;
    h->version = VBG_IOCTL_HDR_VERSION;
    h->type = type;
    h->size_out = size_out;
}

static int set_filter(int fd, uint32_t or_mask, uint32_t not_mask) {
    struct vbg_ioctl_change_filter r;
    hdr_init(&r.hdr, VBG_IOCTL_HDR_TYPE_DEFAULT, sizeof(r), sizeof(r.hdr));
    r.u.in.or_mask = or_mask;
    r.u.in.not_mask = not_mask;
    return ioctl(fd, VBG_IOCTL_CHANGE_FILTER_MASK, &r) < 0 || r.hdr.rc < 0 ? -1 : 0;
}

static int set_caps(int fd, uint32_t or_mask, uint32_t not_mask) {
    struct vbg_ioctl_set_guest_caps r;
    hdr_init(&r.hdr, VBG_IOCTL_HDR_TYPE_DEFAULT, sizeof(r), sizeof(r));
    r.u.in.or_mask = or_mask;
    r.u.in.not_mask = not_mask;
    return ioctl(fd, VBG_IOCTL_CHANGE_GUEST_CAPABILITIES, &r) < 0 || r.hdr.rc < 0 ? -1 : 0;
}

/* Asks the host for display 0's wanted size and acks the event. 0 on success. */
static int query_size(int fd, uint32_t *w, uint32_t *h) {
    static bool no_ex;
    if (!no_ex) {
        struct disp_req_ex r;
        memset(&r, 0, sizeof(r));
        hdr_init(&r.hdr, VMMDEVREQ_GET_DISPLAY_CHANGE_REQEX, sizeof(r), sizeof(r));
        r.event_ack = VMMDEV_EVENT_DISPLAY_CHANGE_REQUEST;
        if (ioctl(fd, VBG_IOCTL_VMMDEV_REQUEST(sizeof(r)), &r) == 0 && r.hdr.rc >= 0) {
            *w = r.xres, *h = r.yres;
            return 0;
        }
        no_ex = true; // hosts before 4.2.4 answer VERR_NOT_SUPPORTED: use REQ2 from now on
    }
    struct disp_req2 r;
    memset(&r, 0, sizeof(r));
    hdr_init(&r.hdr, VMMDEVREQ_GET_DISPLAY_CHANGE_REQ2, sizeof(r), sizeof(r));
    r.event_ack = VMMDEV_EVENT_DISPLAY_CHANGE_REQUEST;
    if (ioctl(fd, VBG_IOCTL_VMMDEV_REQUEST(sizeof(r)), &r) < 0 || r.hdr.rc < 0) return -1;
    *w = r.xres, *h = r.yres;
    return 0;
}

/* fork/execvp argv with stdin/stderr on /dev/null; stdout into out (capped) when out is set. Exit status or -1. */
static int run(char *const argv[], char *out, size_t out_sz) {
    int pfd[2] = {-1, -1};
    if (out && pipe(pfd) < 0) return -1;
    pid_t pid = fork();
    if (pid < 0) {
        if (out) close(pfd[0]), close(pfd[1]);
        return -1;
    }
    if (pid == 0) {
        int nul = open("/dev/null", O_RDWR);
        if (nul >= 0) dup2(nul, 0), dup2(nul, 2);
        dup2(out ? pfd[1] : nul, 1);
        if (out) close(pfd[0]), close(pfd[1]);
        execvp(argv[0], argv);
        _exit(127);
    }
    if (out) {
        close(pfd[1]);
        size_t len = 0;
        char drain[4096] = {0};
        for (;;) {
            char *dst = len + 1 < out_sz ? out + len : drain;
            size_t room = len + 1 < out_sz ? out_sz - 1 - len : sizeof(drain);
            ssize_t n = read(pfd[0], dst, room);
            if (n < 0 && errno == EINTR) continue;
            if (n <= 0) break;
            if (dst == out + len) len += (size_t)n;
        }
        out[len] = '\0';
        close(pfd[0]);
    }
    int st;
    while (waitpid(pid, &st, 0) < 0)
        if (errno != EINTR) return -1;
    return WIFEXITED(st) ? WEXITSTATUS(st) : -1;
}

/* Applies w x h to the first connected output. -1 when xrandr cannot reach X (session over). */
static int apply_size(uint32_t w, uint32_t h) {
    static char query[65536];
    char output[64];
    vbox_modeline_t m;
    char *q[] = {"xrandr", "--query", NULL};
    if (run(q, query, sizeof(query)) != 0) return -1;
    if (!vbox_resize_parse_xrandr_output(query, output, sizeof(output)) || !vbox_resize_cvt_rb(w, h, &m)) return 0;
    char v[9][16];
    snprintf(v[0], sizeof(v[0]), "%.2f", m.clock_mhz);
    const uint32_t t[8] = {m.hdisp, m.hsync_start, m.hsync_end, m.htotal, m.vdisp, m.vsync_start, m.vsync_end, m.vtotal};
    for (int i = 0; i < 8; i++) snprintf(v[i + 1], sizeof(v[i + 1]), "%u", t[i]);
    char *newmode[] = {"xrandr", "--newmode", m.name, v[0], v[1], v[2], v[3], v[4], v[5], v[6], v[7], v[8],
                       "+hsync", "-vsync", NULL};
    (void)run(newmode, NULL, 0); // fails harmlessly when the mode already exists
    char *addmode[] = {"xrandr", "--addmode", output, m.name, NULL};
    (void)run(addmode, NULL, 0);
    char *setmode[] = {"xrandr", "--output", output, "--mode", m.name, NULL};
    if (run(setmode, NULL, 0) != 0) {
        char *autom[] = {"xrandr", "--output", output, "--auto", NULL};
        (void)run(autom, NULL, 0);
    }
    char *root[] = {"xsetroot", "-solid", "#0f1419", NULL};
    (void)run(root, NULL, 0);
    return 0;
}

int main(int argc, char **argv) {
    bool check = false;
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0) {
            printf("Usage: bootle-vbox-resize [--check]\n"
                   "Follows VirtualBox \"Auto-resize Guest Display\" requests via /dev/vboxguest and\n"
                   "applies them to the first connected X output with xrandr. Exits 0 when not in VirtualBox.\n"
                   "  --check  exit 0 if /dev/vboxguest is accessible, 1 otherwise\n");
            return 0;
        }
        if (strcmp(argv[i], "--check") == 0) {
            check = true;
            continue;
        }
        fprintf(stderr, "bootle-vbox-resize: unknown option %s\n", argv[i]);
        return 2;
    }
    int fd = open("/dev/vboxguest", O_RDWR | O_CLOEXEC);
    if (fd < 0) {
        if (check) return 1;
        if (errno == ENOENT || errno == ENODEV || errno == ENXIO) return 0;
        fprintf(stderr, "bootle-vbox-resize: /dev/vboxguest: %s\n", strerror(errno));
        return 1;
    }
    if (check) {
        close(fd);
        return 0;
    }
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = on_signal; // no SA_RESTART: a signal ends the pending wait with EINTR
    sigemptyset(&sa.sa_mask);
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);

    int rc = 0;
    if (set_filter(fd, VMMDEV_EVENT_DISPLAY_CHANGE_REQUEST, 0) < 0 || set_caps(fd, VMMDEV_GUEST_SUPPORTS_GRAPHICS, 0) < 0) {
        fprintf(stderr, "bootle-vbox-resize: vboxguest refused the event filter or graphics capability\n");
        rc = 1;
        g_stop = 1;
    }
    uint32_t last_w = 0, last_h = 0;
    bool pending = true; // initial query at startup
    while (!g_stop) {
        uint32_t w = 0, h = 0;
        if (pending && query_size(fd, &w, &h) == 0 && vbox_resize_validate_dims(w, h) && (w != last_w || h != last_h)) {
            if (apply_size(w, h) < 0) break;
            last_w = w, last_h = h;
        }
        if (g_stop) break; // a signal during apply_size must not wait out the 5 s timeout
        struct vbg_ioctl_wait_for_events ev;
        hdr_init(&ev.hdr, VBG_IOCTL_HDR_TYPE_DEFAULT, sizeof(ev), sizeof(ev.hdr) + sizeof(ev.u.out));
        ev.u.in.timeout_ms = 5000;
        ev.u.in.events = VMMDEV_EVENT_DISPLAY_CHANGE_REQUEST;
        if (ioctl(fd, VBG_IOCTL_WAIT_FOR_EVENTS, &ev) < 0) {
            pending = false;
            if (errno == EINTR || errno == ETIMEDOUT) continue;
            fprintf(stderr, "bootle-vbox-resize: wait for events: %s\n", strerror(errno));
            rc = 1;
            break;
        }
        pending = (ev.u.out.events & VMMDEV_EVENT_DISPLAY_CHANGE_REQUEST) != 0;
    }
    (void)set_caps(fd, 0, VMMDEV_GUEST_SUPPORTS_GRAPHICS);
    (void)set_filter(fd, 0, VMMDEV_EVENT_DISPLAY_CHANGE_REQUEST);
    close(fd);
    return rc;
}
