#!/usr/bin/env python3
"""bootle-splash: full-screen Bootle logo and loading bar shown while the X session starts.

xinitrc starts it before XFCE; bootle-gui dismisses it (ready file or SIGUSR1) once its window is up.
It also quits on SIGTERM/SIGINT, Escape, a click, or after --timeout seconds, so it never stays
over the desktop. GTK is imported only in run(), so --help and the helpers work without a display.
"""

import argparse
import os
import signal
import sys

GUI_DIR = os.path.dirname(os.path.realpath(__file__))
# Keep in sync with bootle_gui_core.SPLASH_* (checked by tests/test_bootle_splash.py); avoids importing core at boot.
SPLASH_READY_FILE = "/tmp/bootle-gui.ready"
SPLASH_PID_FILE = "/tmp/bootle-splash.pid"

LOGO_PATHS = ("/usr/local/share/bootle/logo.png", "/usr/share/plymouth/themes/bootle/logo.png",
              os.path.join(os.path.dirname(GUI_DIR), "assets", "plymouth", "logo.png"))
BG = "#0f1419"
ACCENT = (0x58 / 255, 0xa6 / 255, 0xff / 255)  # #58a6ff
BAR_W, BAR_H = 352, 6  # logo width, as in assets/plymouth/bootle.script
STEPS = 60  # one sweep = STEPS frames of 50 ms (20 FPS, 3.0 s)


def positive_float(text):
    v = float(text)
    if not 0 < v <= 3600:
        raise argparse.ArgumentTypeError("must be between 0 and 3600 seconds")
    return v


def parse_args(argv):
    p = argparse.ArgumentParser(prog="bootle-splash", description="Bootle splash shown while the desktop starts.")
    p.add_argument("--ready-file", default=SPLASH_READY_FILE, help="quit when this file appears (default %(default)s)")
    p.add_argument("--pid-file", default=SPLASH_PID_FILE, help="write our pid here (default %(default)s)")
    p.add_argument("--timeout", type=positive_float, default=12.0, help="quit after this many seconds (default 12)")
    p.add_argument("--message", default="Starting Bootle desktop...", help="text under the loading bar")
    return p.parse_args(argv)


def find_logo(paths=LOGO_PATHS):
    return next((p for p in paths if os.path.isfile(p)), None)


def bar_segment(t, bar_w=BAR_W):
    """(left, width) of the sliding segment at frame t; same sweep as bootle.script."""
    seg_w = bar_w // 4
    pos = (bar_w + seg_w) * (t % STEPS) // STEPS - seg_w
    left = max(pos, 0)
    return left, max(min(pos + seg_w, bar_w) - left, 1)


def write_pid(path, pid=None):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o644)
    with os.fdopen(fd, "w") as f:
        f.write("%d\n" % (pid or os.getpid()))


def remove_pid(path, pid=None):
    """Remove the pid file only while it still names us (a newer splash may own it)."""
    try:
        with open(path) as f:
            if int(f.read(32).strip()) != (pid or os.getpid()):
                return
        os.unlink(path)
    except (OSError, ValueError):
        pass


def run(opts):
    if os.path.exists(opts.ready_file):
        return 0

    import gi

    gi.require_version("Gtk", "3.0")
    gi.require_version("Gdk", "3.0")
    from gi.repository import Gdk, GLib, Gtk

    ok, _ = Gtk.init_check(sys.argv[:1])
    if not ok:
        print("bootle-splash: no display", file=sys.stderr)
        return 1

    def quit_once(*_):
        if Gtk.main_level():
            Gtk.main_quit()
        return GLib.SOURCE_REMOVE

    # GLib handlers, not signal.signal: Python handlers do not run while Gtk.main() waits in C.
    for sig in (signal.SIGTERM, signal.SIGINT, signal.SIGUSR1):
        GLib.unix_signal_add(GLib.PRIORITY_DEFAULT, sig, quit_once)
    try:
        write_pid(opts.pid_file)
    except OSError as e:
        print("bootle-splash: cannot write %s: %s" % (opts.pid_file, e.strerror), file=sys.stderr)

    css = Gtk.CssProvider()
    css.load_from_data(("window { background-color: %s; }\n"
                        "label { color: #8b949e; }\n"
                        "label.title { color: #ffffff; font-size: 40pt; font-weight: bold; }" % BG).encode())
    Gtk.StyleContext.add_provider_for_screen(Gdk.Screen.get_default(), css,
                                             Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION)

    win = Gtk.Window(title="Bootle")
    win.set_decorated(False)
    win.set_keep_above(True)
    win.set_type_hint(Gdk.WindowTypeHint.SPLASHSCREEN)
    win.set_skip_taskbar_hint(True)
    win.set_skip_pager_hint(True)
    # Before xfwm4 runs nothing honours fullscreen(), so also cover the screen by hand.
    screen = Gdk.Screen.get_default()
    win.move(0, 0)
    win.set_default_size(screen.get_width(), screen.get_height())
    win.fullscreen()

    box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=40, halign=Gtk.Align.CENTER,
                  valign=Gtk.Align.CENTER)
    logo = find_logo()
    if logo:
        box.pack_start(Gtk.Image.new_from_file(logo), False, False, 0)
    else:
        title = Gtk.Label(label="BOOTLE")
        title.get_style_context().add_class("title")
        box.pack_start(title, False, False, 0)

    frame = [0]
    bar = Gtk.DrawingArea()
    bar.set_size_request(BAR_W, BAR_H)
    bar.set_halign(Gtk.Align.CENTER)

    def draw(_w, cr):
        cr.set_source_rgba(1, 1, 1, 0.25)
        cr.rectangle(0, 0, BAR_W, BAR_H)
        cr.fill()
        left, width = bar_segment(frame[0])
        cr.set_source_rgb(*ACCENT)
        cr.rectangle(left, 0, width, BAR_H)
        cr.fill()
        return False

    def tick():
        frame[0] = (frame[0] + 1) % STEPS
        bar.queue_draw()
        return GLib.SOURCE_CONTINUE

    def poll_ready():
        if os.path.exists(opts.ready_file):
            return quit_once()
        return GLib.SOURCE_CONTINUE

    bar.connect("draw", draw)
    box.pack_start(bar, False, False, 0)
    box.pack_start(Gtk.Label(label=opts.message), False, False, 0)
    win.add(box)

    win.add_events(Gdk.EventMask.BUTTON_PRESS_MASK | Gdk.EventMask.KEY_PRESS_MASK)
    win.connect("button-press-event", quit_once)
    win.connect("key-press-event", lambda _w, ev: quit_once() if ev.keyval == Gdk.KEY_Escape else False)
    win.connect("delete-event", quit_once)

    GLib.timeout_add(50, tick)
    GLib.timeout_add(250, poll_ready)
    GLib.timeout_add(int(opts.timeout * 1000), quit_once)
    win.show_all()
    if not os.path.exists(opts.ready_file):
        Gtk.main()
    return 0


def main(argv=None):
    opts = parse_args(sys.argv[1:] if argv is None else argv)
    try:
        return run(opts)
    finally:
        remove_pid(opts.pid_file)


if __name__ == "__main__":
    sys.exit(main())
