#!/usr/bin/env python3
"""bootle-gui: GTK 3 desktop front end for the bootle scanner.

It never mounts or reads a suspect disk itself: drives come from `bootle --list-drives`,
scans run `bootle -c ... -p <dir>`, and results are read from the case report bootle writes.
Logic lives in bootle_gui_core (tested headless); this file is widgets only.
"""

import argparse
import collections
import errno
import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time

import gi

gi.require_version("Gtk", "3.0")
gi.require_version("Gdk", "3.0")
gi.require_version("Pango", "1.0")
gi.require_version("GdkPixbuf", "2.0")
from gi.repository import Gdk, GdkPixbuf, GLib, Gtk, Pango  # noqa: E402

GUI_DIR = os.path.dirname(os.path.realpath(__file__))
sys.path.insert(0, GUI_DIR)
import bootle_gui_core as core  # noqa: E402

LOGO_PATHS = (os.path.join(os.path.dirname(GUI_DIR), "assets", "plymouth", "logo.png"),
              "/usr/share/plymouth/themes/bootle/logo.png", "/usr/local/share/bootle/logo.png")
SEV_COLOURS = {"CRITICAL": "#f85149", "HIGH": "#f85149", "MEDIUM": "#d29922", "LOW": "#58a6ff", "INFO": "#8b949e"}
STATUS_COLOURS = {"OK": "#2ea043", "pass": "#2ea043", "ERROR": "#f85149", "fail": "#f85149",
                  "SKIPPED": "#d29922", "NOT_RUN": "#d29922", "unknown": "#d29922"}
MAX_LOG_LINES = 5000
ENTROPY_COLOURS = {"low": "#8b949e", "mid": "#58a6ff", "high": "#d29922", "packed": "#f85149"}
# (key, button, tooltip, builder, needs a device, pick a folder, default file name)
TOOLS = (
    ("acquire", "Acquire Disk Image...", "Copy the whole selected drive, read-only, into an image file (--acquire)",
     core.build_acquire_args, True, False, "disk.img"),
    ("undelete", "NTFS Deleted Files...", "Copy deleted files from the selected NTFS partition into a folder "
     "(--undelete)", core.build_undelete_args, True, True, None),
    ("hashlist", "Executable Hash List...", "SHA-256 of every executable, NSRL style, for lookup (--hashlist)",
     core.build_hashlist_args, False, False, "hashlist.txt"),
    ("bodyfile", "Timeline Bodyfile...", "Sleuth Kit bodyfile for mactime (--bodyfile)",
     core.build_bodyfile_args, False, False, "bodyfile.txt"),
    ("baseline", "Save Boot Baseline...", "Hashes of the boot chain to compare a later scan against (--baseline)",
     core.build_baseline_args, False, False, "baseline.json"),
)

HELP_PAGES = (
    ("Steps", "<b>1. Pick drive.</b> Bootle lists the disks it found and preselects the installed system "
              "(marked <i>Recommended</i>). Encrypted drives need <b>Unlock Read-Only</b> first.\n\n"
              "<b>2. Scan.</b> Bootle mounts the drive read-only and runs seven checks: boot sectors, UEFI boot "
              "files, kernel modules, initramfs, startup hooks and accounts, package files and the Windows boot "
              "chain. Nothing on the drive is changed; the fingerprint pill proves the first 1 MiB is unchanged.\n\n"
              "<b>3. Findings.</b> Filter by severity or search. Select a finding to see what it means and "
              "what to do next.\n\n"
              "<b>4. Save report.</b> Export the sealed JSON, Markdown and HTML report to USB storage "
              "or a folder you choose.\n\n"
              "<b>USB storage (F4).</b> The pill at the top shows where reports are kept. <i>USB Storage</i>: "
              "on the Bootle stick's BOOTLE_DATA partition. <i>Unlock Storage</i>: that partition is encrypted; "
              "click to enter its passphrase. <i>RAM Only</i>: reports are lost at shutdown unless you export "
              "them; click to create USB storage when the stick has room.\n\n"
              "<b>Inspect Captured Binary.</b> When a scan flags a file, Bootle keeps its first 256 KiB. The button "
              "under the finding opens it in the Binary Inspector: hashes, signer, sections, an entropy map, imports, "
              "hex, disassembly and strings. The search button in the header (or <tt>bootle-gui --inspect FILE</tt>) "
              "opens any local file or disk image the same way.\n\n"
              "<b>Hex viewer.</b> <i>Go to offset</i> takes decimal or <tt>0x</tt> hex and pages a large file 256 KiB "
              "at a time through <tt>bootle --inspect-file --inspect-offset</tt>. <i>Find</i> searches hex bytes "
              "(<tt>55 aa</tt>) or ASCII text. The bar below the hex shows the byte under the cursor as u8, i8, "
              "u16/u32/u64 little-endian and ASCII. Double-click a section or a string to jump to it in Hex. "
              "<b>Disasm</b> decodes the captured bytes in memory with Capstone; nothing is run."),
    ("Verdicts", "<b><span foreground='#2ea043'>CLEAN</span></b>: every check that applies ran and found nothing.\n\n"
                 "<b><span foreground='#d29922'>SUSPICIOUS</span></b>: only MEDIUM or lower findings. Legitimate "
                 "setups (DKMS drivers, custom boot loaders) also cause these; check them with the owner.\n\n"
                 "<b><span foreground='#f85149'>THREATS DETECTED</span></b>: at least one HIGH or CRITICAL "
                 "finding, the kind of thing a rootkit or bootkit does.\n\n"
                 "<b><span foreground='#58a6ff'>INCOMPLETE</span></b>: a check failed or could not run, so Bootle "
                 "will not call the system clean. The Expert view shows which one and why."),
    ("Expert", "<b>Engines</b> and <b>Firmware</b>: the status of each of the seven checks and of the host "
               "firmware checks.\n\n"
               "<b>Evidence</b>: what the scan read, as on the TUI's Evidence page: the target, where it was mounted "
               "read-only, the EFI partition, the first 1 MiB fingerprint before and after, quarantine and how much "
               "each engine read.\n\n"
               "<b>Case &amp; Tools</b>: examiner, evidence number, notes, a custom case ID, a baseline to compare "
               "against and Volatility 3 output, all sent with the next scan. The forensic tools image a drive "
               "(--acquire), recover deleted NTFS files (--undelete), write an executable hash list (--hashlist), "
               "a timeline bodyfile (--bodyfile) or a boot baseline (--baseline), and inspect any local file in the "
               "Binary Inspector. Each writes only where you choose, never to the drive being examined.\n\n"
               "<b>Compare Reports</b> sets an earlier case report beside the current one (or two saved reports): "
               "verdict change, whether the disk's first 1 MiB changed, new and resolved findings and firmware "
               "changes. <b>View Timeline</b> runs Sleuth Kit <tt>mactime</tt> on a bodyfile, with search, a MACB "
               "filter and Save CSV. <b>Disk Health (SMART)</b> reads the selected drive's health with "
               "<tt>smartctl -i -H -A</tt> (or <tt>nvme smart-log</tt>): read-only, no self-tests, no settings.\n\n"
               "<b>Live Log</b>: bootle's output while a scan or tool runs."),
    ("Shortcuts", "<tt>F5</tt>        Scan\n<tt>F6</tt>        Export report\n<tt>F4</tt>        USB storage\n"
                  "<tt>Ctrl+F</tt>    Search findings\n<tt>Ctrl+Shift+S</tt> / <tt>Print</tt>  Take screenshot\n"
                  "<tt>F9</tt>        Toggle idle screensaver on/off\n"
                  "<tt>Ctrl+E</tt>    Toggle Expert view\n<tt>F1</tt>        Help\n<tt>Ctrl+Q</tt>    Quit"),
    ("Why offline?", "A rootkit runs with the same power as the system it hides in, so a program running "
                     "inside an infected system can be lied to: files, processes, network traffic and GPU use "
                     "can all be hidden. Bootle runs from its own USB stick instead and reads the installed "
                     "system as plain data while it is switched off, so nothing on it gets a chance to hide.\n\n"
                     "That is also why Bootle does not watch live internet or GPU usage: those numbers come "
                     "from the system being checked, and an infected system can fake them."),
)


def card(title=None, step=None):
    box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=10)
    box.get_style_context().add_class("card")
    if title:
        head = Gtk.Box(spacing=8)
        if step:
            n = Gtk.Label(label=str(step))
            n.get_style_context().add_class("step-num")
            head.pack_start(n, False, False, 0)
        lab = Gtk.Label(label=title, xalign=0)
        lab.get_style_context().add_class("heading")
        head.pack_start(lab, False, False, 0)
        box.pack_start(head, False, False, 0)
        box.header = head
    return box


def label(text="", css=None, wrap=False, selectable=False, xalign=0.0):
    lab = Gtk.Label(label=text, xalign=xalign)
    if wrap:
        lab.set_line_wrap(True)
        lab.set_line_wrap_mode(Pango.WrapMode.WORD_CHAR)
    lab.set_selectable(selectable)
    for c in (css or "").split():
        lab.get_style_context().add_class(c)
    return lab


def _decorate(b, on_click, tip, css, sensitive=True):
    if tip:
        b.set_tooltip_text(tip)
    if css:
        b.get_style_context().add_class(css)
    if on_click:
        b.connect("clicked", lambda *_: on_click())
    b.set_sensitive(sensitive)
    return b


def button(text, on_click=None, tip=None, css=None, sensitive=True):
    return _decorate(Gtk.Button(label=text), on_click, tip, css, sensitive)


def icon_button(icon, tooltip, css=None, on_click=None):
    b = Gtk.Button.new_from_icon_name(icon, Gtk.IconSize.BUTTON)
    b.get_accessible().set_name(tooltip)
    return _decorate(b, on_click, tooltip, css)


def scrolled(child, hscroll=True, min_height=None, vexpand=False):
    sw = Gtk.ScrolledWindow(vexpand=vexpand,
                            hscrollbar_policy=Gtk.PolicyType.AUTOMATIC if hscroll else Gtk.PolicyType.NEVER)
    if min_height:
        sw.set_min_content_height(min_height)
    sw.add(child)
    return sw


def combo(items, active=0, tip=None, name=None, hexpand=False):
    """ComboBoxText of plain strings or (id, title) pairs."""
    c = Gtk.ComboBoxText(hexpand=hexpand)
    for it in items:
        if isinstance(it, tuple):
            c.append(*it)
        else:
            c.append_text(it)
    c.set_active(active)
    if tip:
        c.set_tooltip_text(tip)
    if name:
        c.get_accessible().set_name(name)
    return c


def log_view(text=None, **props):
    tv = Gtk.TextView(editable=False, monospace=True, **props)
    tv.get_style_context().add_class("log")
    if text is not None:
        tv.get_buffer().set_text(text)
    return tv


def make_table(store, cols, min_height=90, wrap=False, mono=False, vexpand=False):
    """TreeView of (title, text column, colour column or None) in a ScrolledWindow; sw.get_child() is the view.
    Wide columns (Note, Detail) ellipsize, or wrap when wrap is set."""
    tv = Gtk.TreeView(model=store)
    for title, text_col, colour_col in cols:
        wide = title in ("Note", "Detail")
        cell = Gtk.CellRendererText(ellipsize=Pango.EllipsizeMode.END if wide and not wrap else
                                    Pango.EllipsizeMode.NONE)
        cell.set_property("single-paragraph-mode", not (wide and wrap))  # a newline in a file name fakes no row
        if mono:
            cell.set_property("family", "monospace")
        if wide and wrap:
            cell.set_property("wrap-mode", Pango.WrapMode.WORD_CHAR)
            cell.set_property("wrap-width", 420)
        attrs = {"text": text_col}
        if colour_col is not None:
            attrs["foreground"] = colour_col
            cell.set_property("weight", Pango.Weight.BOLD)
        col = Gtk.TreeViewColumn(title, cell, **attrs)
        col.set_resizable(True)
        col.set_expand(wide)
        tv.append_column(col)
    return scrolled(tv, min_height=min_height, vexpand=vexpand)


def refill_store(tv, store, rows, model=None):
    """Detach the model while refilling so a large list does not redraw per row."""
    tv.set_model(None)
    store.clear()
    for r in rows:
        store.append(r)
    tv.set_model(model or store)


def kv_grid(rows, grid=None, css="mono"):
    """Muted key / selectable value rows, each (key, value[, extra css]); returns the grid and value labels."""
    grid = grid or Gtk.Grid(column_spacing=12, row_spacing=4)
    vals = []
    for r, (key, value, *extra) in enumerate(rows):
        grid.attach(label(key, css="muted"), 0, r, 1, 1)
        v = label(value, css=" ".join([css] + extra), wrap=True, selectable=True)
        v.set_hexpand(True)
        grid.attach(v, 1, r, 1, 1)
        vals.append(v)
    return grid, vals


def set_classes(widget, prefix, key):
    ctx = widget.get_style_context()
    for c in ctx.list_classes():
        if c.startswith(prefix):
            ctx.remove_class(c)
    ctx.add_class(prefix + key)


def spawn(argv):
    """Start a helper program detached; False if it is not installed."""
    try:
        subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                         stderr=subprocess.DEVNULL, start_new_session=True)
        return True
    except OSError:
        return False


def in_thread(work, done):
    """Run work() off the GTK thread; done(result) runs back on it."""
    def run():
        try:
            res = work()
        except Exception as e:  # reported in the UI, never lost
            res = e
        GLib.idle_add(done, res)
    threading.Thread(target=run, daemon=True).start()

MAP_COLOURS = {"ok": "#2ea043", "slow": "#d29922", "dead": "#f85149", "skipped": "#30363d", "reserved": "#388bfd"}
MAP_LEGEND = (("ok", "Healthy"), ("slow", "Slow / degraded (>= 50 ms)"), ("dead", "Dead / unreadable / bit error"),
              ("skipped", "Skipped"), ("reserved", "Reserved (live OS RAM)"))
MAP_RESPONSE = 1001


def _rgba(hexcol):
    c = Gdk.RGBA()
    c.parse(hexcol)
    return c


class BlockMapView(Gtk.DrawingArea):
    """Cairo grid of blocks; hover or arrow keys select one and call on_select(index or None)."""

    def __init__(self, on_select):
        super().__init__(hexpand=True, vexpand=True, can_focus=True)
        self.data, self.cols, self.rows, self.sel, self.on_select = None, 1, 1, None, on_select
        self.set_size_request(180, 180)
        self.get_accessible().set_name("Block health map")
        self.add_events(Gdk.EventMask.POINTER_MOTION_MASK | Gdk.EventMask.LEAVE_NOTIFY_MASK |
                        Gdk.EventMask.BUTTON_PRESS_MASK | Gdk.EventMask.KEY_PRESS_MASK)
        self.colours = {k: _rgba(v) for k, v in MAP_COLOURS.items()}
        self.connect("draw", self.on_draw)
        self.connect("motion-notify-event", lambda _w, e: self.select(self.cell_at(e.x, e.y)))
        self.connect("button-press-event", lambda _w, e: (self.grab_focus(), self.select(self.cell_at(e.x, e.y))))
        self.connect("leave-notify-event", lambda *_: self.select(None))
        self.connect("key-press-event", self.on_key)

    def set_data(self, data):
        self.data = data
        self.cols, self.rows = core.health_map_grid_dims(data["cells"] if data else 0)
        self.select(None)
        self.queue_draw()

    def cell_at(self, x, y):
        if not self.data:
            return None
        return core.health_map_cell_at(x, y, self.get_allocated_width(), self.get_allocated_height(),
                                       self.cols, self.rows, self.data["cells"])

    def select(self, i):
        if i != self.sel:
            self.sel = i
            self.queue_draw()
            self.on_select(i)

    def on_key(self, _w, e):
        if not self.data or not self.data["cells"]:
            return False
        step = {Gdk.KEY_Left: -1, Gdk.KEY_Right: 1, Gdk.KEY_Up: -self.cols, Gdk.KEY_Down: self.cols}.get(e.keyval)
        if step is None:
            return False
        self.select(min(max((self.sel or 0) + step if self.sel is not None else 0, 0), self.data["cells"] - 1))
        return True

    def on_draw(self, _w, cr):
        w, h = self.get_allocated_width(), self.get_allocated_height()
        Gdk.cairo_set_source_rgba(cr, _rgba("#0f1419"))
        cr.paint()
        if not self.data:
            return False
        cw, ch = w / self.cols, h / self.rows
        for b in self.data["blocks"]:
            x, y = (b["i"] % self.cols) * cw, (b["i"] // self.cols) * ch
            Gdk.cairo_set_source_rgba(cr, self.colours[b["status"]])
            cr.rectangle(x + 1, y + 1, cw - 2, ch - 2)
            cr.fill()
        if self.sel is not None:
            Gdk.cairo_set_source_rgba(cr, _rgba("#e6edf3"))
            cr.set_line_width(2)
            cr.rectangle((self.sel % self.cols) * cw + 1, (self.sel // self.cols) * ch + 1, cw - 2, ch - 2)
            cr.stroke()
        return False


class HealthMapPanel(Gtk.Box):
    """One tab of the Hardware Health Map: controls, grid, inspector bar and counters for 'disk' or 'ram'."""

    def __init__(self, win, kind, dev=None):
        super().__init__(orientation=Gtk.Orientation.VERTICAL, spacing=8, margin=10)
        self.win, self.kind, self.dev, self.data, self.proc, self.cancelled, self.closed = \
            win, kind, dev, None, None, False, False
        top = Gtk.Box(spacing=8)
        if kind == "disk":
            top.pack_start(label("Device", css="muted"), False, False, 0)
            top.pack_start(label(dev or "no drive selected", css="mono pill pill-unavailable"), False, False, 0)
            self.opt = combo(("Quick Sampled", "Full Read-Only Scan"), name="Test mode",
                             tip="Quick samples each block; Full reads the whole surface (can take hours)")
        else:
            top.pack_start(label("Test size", css="muted"), False, False, 0)
            self.opt = combo(("64 MiB", "256 MiB", "512 MiB"), tip="How much free RAM to test", name="Test size")
        top.pack_start(self.opt, False, False, 0)
        top.pack_start(label("Blocks", css="muted"), False, False, 0)
        self.density = combo(("256", "512"), name="Grid density")
        top.pack_start(self.density, False, False, 0)
        self.run_btn = button("Run Surface Map" if kind == "disk" else "Run RAM Block Test", self.run,
                              css="primary", sensitive=kind == "ram" or bool(dev))
        self.cancel_btn = button("Cancel", self.cancel, sensitive=False)
        self.save_btn = button("Save Map Report...", self.save, sensitive=False)
        actions = Gtk.Box(spacing=8)
        actions.pack_start(self.run_btn, False, False, 0)
        actions.pack_start(self.cancel_btn, False, False, 0)
        actions.pack_end(self.save_btn, False, False, 0)
        self.pack_start(top, False, False, 0)
        self.pack_start(actions, False, False, 0)
        if kind == "ram":
            self.pack_start(label("Userspace testing verifies free RAM only. Reserved blocks hold the live OS and "
                                  "kernel and are not tested.", css="muted", wrap=True), False, False, 0)
        legend = Gtk.Box(spacing=14)
        for key, text in MAP_LEGEND:
            if key == ("skipped" if kind == "ram" else "reserved"):
                continue
            sw = Gtk.DrawingArea()
            sw.set_size_request(14, 14)
            sw.connect("draw", lambda _w, cr, k=key: (Gdk.cairo_set_source_rgba(cr, _rgba(MAP_COLOURS[k])),
                                                      cr.paint(), False)[2])
            legend.pack_start(sw, False, False, 0)
            legend.pack_start(label(text, css="muted"), False, False, 0)
        self.pack_start(legend, False, False, 0)
        self.view = BlockMapView(self.on_select)
        self.pack_start(self.view, True, True, 0)
        self.inspector = label("Hover or click a block, or use the arrow keys, to inspect it.",
                               css="mono hm-inspector", wrap=True, selectable=True)
        self.pack_start(self.inspector, False, False, 0)
        self.counters = Gtk.Box(spacing=18)
        self.pack_start(self.counters, False, False, 0)
        self.status = label("", css="muted", wrap=True)
        self.pack_start(self.status, False, False, 0)

    def on_select(self, i):
        self.inspector.set_text(core.health_map_block_text(self.data, i) if i is not None and self.data else
                                "Hover or click a block, or use the arrow keys, to inspect it.")

    def show_result(self, data):
        self.data = data
        self.view.set_data(data)
        for c in self.counters.get_children():
            c.destroy()
        for title, value in core.health_map_summary(data):
            box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL)
            box.pack_start(label(value, css="heading mono"), False, False, 0)
            box.pack_start(label(title, css="muted"), False, False, 0)
            self.counters.pack_start(box, False, False, 0)
        self.counters.show_all()
        self.save_btn.set_sensitive(True)

    def set_running(self, running):
        self.run_btn.set_sensitive(not running and (self.kind == "ram" or bool(self.dev)))
        self.cancel_btn.set_sensitive(running)

    def run(self):
        cells = int(self.density.get_active_text())
        full = self.kind == "disk" and self.opt.get_active() == 1
        mib = (64, 256, 512)[max(self.opt.get_active(), 0)] if self.kind == "ram" else 64
        try:
            args = core.build_disk_map_args(self.win.bootle, self.dev, cells, full) if self.kind == "disk" else \
                core.build_ram_map_args(self.win.bootle, mib, cells)
        except ValueError as e:
            self.status.set_text(str(e))
            return
        self.cancelled = False
        self.set_running(True)
        mock = self.win.mock
        self.status.set_text("Running demo (mock data) ..." if mock else "Running %s ..." % " ".join(args))
        if mock:
            def work():
                d = core.mock_disk_health_map(self.dev, cells, full) if self.kind == "disk" else \
                    core.mock_ram_health_map(mib, cells)
                return core.parse_health_map_json(json.dumps(d))
        else:
            def work():
                return self.run_bootle(args)
        in_thread(work, self.on_done)

    def run_bootle(self, args):
        """bootle reads the device itself; the GUI only reads its capped JSON output (cancel kills it)."""
        with tempfile.TemporaryFile() as err:
            self.proc = subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=err,
                                         cwd=self.win._bootle_cwd)
            if self.cancelled:  # Cancel came before there was a process to kill
                self.proc.kill()
            out = self.proc.stdout.read(core.HEALTH_MAP_MAX_BYTES + 1)
            if len(out) > core.HEALTH_MAP_MAX_BYTES:
                self.proc.kill()
            rc = self.proc.wait()
            self.proc.stdout.close()
            self.proc = None
            if self.cancelled:
                raise core.BootleDataError("Cancelled.")
            if rc != 0 and not out.strip():
                err.seek(0)
                raise core.BootleDataError("bootle exited with status %d\n%s" % (
                    rc, err.read(2048).decode("utf-8", errors="replace").strip()))
        return core.parse_health_map_json(out)

    def cancel(self):
        self.cancelled = True
        proc = self.proc  # the worker thread clears it
        if proc:
            proc.kill()

    def close(self):
        self.closed = True
        self.cancel()

    def on_done(self, res):
        if self.closed:
            return False
        self.set_running(False)
        if isinstance(res, Exception):
            self.status.set_text(str(res))
        else:
            self.status.set_text("Finished. Read-only: nothing was written to the device.")
            self.show_result(res)
        return False

    def save(self):
        if self.data:
            stem = core.safe_filename_stem(self.dev if self.kind == "disk" else "ram", self.kind)
            self.win.save_text_artifact("Save Map Report", "healthmap_%s.txt" % stem,
                                        core.format_health_map_report(self.data))


class BootleWindow(Gtk.ApplicationWindow):
    def __init__(self, app, opts):
        super().__init__(application=app, title="Bootle")
        self.get_style_context().add_class("bootle-main")
        self.opts = opts
        self.bootle = opts.bootle_bin
        self._bootle_cwd = core.bootle_cwd(self.bootle)
        self.mock = opts.mock_drives
        self.scan_dir = opts.scan_dir
        self.report = None
        self.case_id = None
        self.work_dir = None
        self.proc = None
        self.cancelled = False
        self.sev_filter = "all"
        self._search_query = ""
        self._log_queue = collections.deque()
        self._log_lock = threading.Lock()
        self._log_scheduled = False
        self.inspect = None
        self.storage = core.unknown_storage()
        self._outer_paned = None
        self._left_scroll = None
        self._open_dialogs = []
        idle = core.screensaver_idle_seconds()
        self.screensaver_enabled = idle > 0
        self._screensaver_idle_sec = idle or 300
        self._screensaver_proc = None
        self._last_activity = time.monotonic()
        self._last_pointer = None
        self._live = {"mode": "none", "live_disk": None} if self.mock else core.detect_live_medium()
        self._live_gone = False
        self._ram_uuid = "" if self.mock else core.read_ram_uuid()
        if (self._ram_uuid and self._live["mode"] == "toram" and self._live["live_disk"]
                and not os.path.exists(os.path.join("/dev/disk/by-uuid", self._ram_uuid))):
            self._ram_uuid = core.find_disk_uuid(self._live["live_disk"]) or self._ram_uuid  # FAT32 stick
        self._orig_usb_hw = {} if self.mock else self._load_orig_usb_hw()
        self._toram_poll_timer = None
        self._foreign_dev = None
        self._pending_drive_refresh = False
        self._keep_dev = None
        self._drives_gen = 0
        self._hotplug_timer = None
        self._usb_stop = threading.Event()
        self.set_icon_name("security-high")
        self.set_default_size(*self._apply_window_size()[2:])

        self.build_header()
        root = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=12, margin=12)
        self.add(root)
        root.pack_start(self.build_live_usb_banner(), False, False, 0)
        root.pack_start(self.build_banner(), False, False, 0)

        outer = Gtk.Paned(orientation=Gtk.Orientation.HORIZONTAL)
        self._outer_paned = outer
        root.pack_start(outer, True, True, 0)
        left = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=12, margin_end=12)
        left.pack_start(self.build_drives(), True, True, 0)
        left.pack_start(self.build_scan(), False, False, 0)
        left.pack_start(self.build_export(), False, False, 0)
        self._left_scroll = scrolled(left, hscroll=False)
        outer.pack1(self._left_scroll, False, False)
        self._apply_window_size()

        self.right = Gtk.Paned(orientation=Gtk.Orientation.VERTICAL, margin_start=12)
        self.right.pack1(self.build_findings(), True, False)
        self.expert_box = self.build_expert()
        self.right.pack2(self.expert_box, False, True)
        outer.pack2(self.right, True, False)

        self.build_accels()
        self.add_events(Gdk.EventMask.KEY_PRESS_MASK | Gdk.EventMask.BUTTON_PRESS_MASK
                        | Gdk.EventMask.POINTER_MOTION_MASK)
        for sig in ("key-press-event", "button-press-event", "motion-notify-event"):
            self.connect(sig, self._note_activity)
        self.connect("destroy", self._stop_screensaver)
        self.connect("destroy", lambda *_: self.on_cancel())  # a running bootle must not outlive the window
        self.connect("destroy", lambda *_: self._usb_stop.set())
        self.connect("destroy", lambda *_: self._toram_poll_timer and GLib.source_remove(self._toram_poll_timer))
        GLib.timeout_add_seconds(5, self._check_screensaver_idle)
        if not opts.expert:
            self.expert_box.set_no_show_all(True)
            self.expert_fw.set_no_show_all(True)
        screen = self.get_screen()
        if screen is not None:
            screen.connect("size-changed", self.on_screen_resized)
            screen.connect("monitors-changed", self.on_screen_resized)
        self.show_all()
        self.maximize()
        GLib.idle_add(core.dismiss_splash)
        if opts.inspect:
            GLib.idle_add(self.on_inspect_local, opts.inspect)
        self.expert_btn.set_active(opts.expert)
        self.on_mode_toggled(None)
        self.refresh_report_view()
        self.set_storage(self.storage)
        self.refresh_drives()
        in_thread(self.read_version, self.on_version)
        if not self.mock:
            self.run_storage("status", auto=True)
            self._start_usb_monitor()

    def monitor_workarea(self):
        """Usable (width, height) of the active monitor (excluding desktop panels), or a safe fallback."""
        disp = Gdk.Display.get_default()
        if disp is None:
            return 1200, 740
        mon = None
        gdk_win = self.get_window()
        if gdk_win is not None and hasattr(disp, "get_monitor_at_window"):
            mon = disp.get_monitor_at_window(gdk_win)
        if mon is None and hasattr(disp, "get_primary_monitor"):
            mon = disp.get_primary_monitor()
        if mon is None and hasattr(disp, "get_monitor") and disp.get_n_monitors() > 0:
            mon = disp.get_monitor(0)
        if mon is None:
            return 1200, 740
        rect = mon.get_workarea() if hasattr(mon, "get_workarea") else mon.get_geometry()
        if rect.width <= 0 or rect.height <= 0:
            rect = mon.get_geometry()
        return (rect.width, rect.height) if rect.width > 0 and rect.height > 0 else (1200, 740)

    def fit_dialog(self, dlg, want_w, want_h, min_w=360, min_h=260):
        """Size a modal/sub-dialog to fit cleanly inside the current monitor workarea and re-fit on VM resize."""
        mon_w, mon_h = self.monitor_workarea()
        w, h = core.fit_window_size(want_w, want_h, mon_w, mon_h, margin_w=32, margin_h=56, min_w=min_w, min_h=min_h)
        dlg.set_resizable(True)
        dlg.set_default_size(w, h)
        entry = (dlg, want_w, want_h, min_w, min_h)
        self._open_dialogs.append(entry)
        dlg.connect("destroy", lambda *_: entry in self._open_dialogs and self._open_dialogs.remove(entry))

    def make_dialog(self, title, buttons=(), size=None, spacing=None, border=None, modal=True):
        """Dialog on this window; size=(want_w, want_h[, min_w, min_h]) fits it to the monitor. Returns (dlg, area)."""
        dlg = Gtk.Dialog(title=title, transient_for=self, modal=modal)
        if buttons:
            dlg.add_buttons(*buttons)
        if size:
            self.fit_dialog(dlg, *size)
        area = dlg.get_content_area()
        if spacing is not None:
            area.set_spacing(spacing)
        if border is not None:
            area.set_border_width(border)
        return dlg, area

    @staticmethod
    def run_dialog(dlg, read=None):
        """Show, run and destroy dlg; with read, returns (response, read()) taken before the widgets go."""
        dlg.show_all()
        resp = dlg.run()
        value = read() if read else None
        dlg.destroy()
        return (resp, value) if read else resp

    def _apply_window_size(self):
        """Fit the size request and pane split to the monitor workarea; returns (wa_w, wa_h, win_w, win_h)."""
        wa_w, wa_h = self.monitor_workarea()
        win_w, win_h = core.fit_window_size(wa_w, wa_h, wa_w, wa_h, margin_w=0, margin_h=0, min_w=640, min_h=420)
        self.set_size_request(min(640, win_w), min(420, win_h))
        if self._left_scroll is not None:
            self._left_scroll.set_size_request(min(260, max(180, win_w // 3)), -1)
        if self._outer_paned is not None:
            self._outer_paned.set_position(core.initial_pane_width(win_w))
        return wa_w, wa_h, win_w, win_h

    def on_screen_resized(self, *_args):
        """Re-fit the main window, pane split and any open dialogs when a VM window or display changes size."""
        wa_w, wa_h, win_w, win_h = self._apply_window_size()
        if not self.is_maximized():
            cur_w, cur_h = self.get_size()
            if cur_w > wa_w or cur_h > wa_h:
                self.resize(win_w, win_h)
        for dlg, want_w, want_h, min_w, min_h in list(self._open_dialogs):
            w, h = core.fit_window_size(want_w, want_h, wa_w, wa_h, margin_w=32, margin_h=56, min_w=min_w, min_h=min_h)
            dlg.resize(w, h)

    # ---------- header ----------
    def build_header(self):
        hb = Gtk.HeaderBar(show_close_button=True)
        hb.set_title("Bootle")
        hb.set_subtitle("Offline rootkit & bootkit scanner" + ("  (demo: mock drives)" if self.mock else ""))
        self.header = hb
        logo = self.load_logo()
        if logo:
            hb.pack_start(logo)
        modes = Gtk.Box()
        modes.get_style_context().add_class("linked")
        simple = Gtk.RadioButton(label="Simple", draw_indicator=False)
        self.expert_btn = Gtk.RadioButton(label="Expert", group=simple, draw_indicator=False)
        simple.set_tooltip_text("Guided view for everyone")
        self.expert_btn.set_tooltip_text("Engine status, firmware checks and the live log (Ctrl+E)")
        self.expert_btn.connect("toggled", self.on_mode_toggled)
        modes.pack_start(simple, False, False, 0)
        modes.pack_start(self.expert_btn, False, False, 0)
        hb.pack_start(modes)

        for icon, tip, css, cb in (
                ("system-shutdown-symbolic", "Exit or power off", "danger", self.on_power),
                ("help-browser-symbolic", "Help (F1)", None, self.on_help),
                ("system-search-symbolic", "Inspect local file or disk image (Hex / Map / Disasm)", None,
                 self.on_inspect_local),
                ("camera-photo-symbolic", "Take Screenshot (Ctrl+Shift+S / Print)", None, self.on_screenshot)):
            hb.pack_end(icon_button(icon, tip, css, cb))
        hb.pack_end(button("Switch to TUI", self.on_tui, "Open the keyboard-driven text interface in a terminal"))
        self.storage_btn = button("", self.on_storage, css="storage")
        self.storage_btn.set_valign(Gtk.Align.CENTER)
        hb.pack_end(self.storage_btn)
        self.airgap_label = label(css="pill")
        self.airgap_label.set_valign(Gtk.Align.CENTER)
        hb.pack_end(self.airgap_label)
        self.set_titlebar(hb)
        self.refresh_airgap()
        self._airgap_timer = GLib.timeout_add_seconds(10, self.refresh_airgap)
        self.connect("destroy", lambda *_: GLib.source_remove(self._airgap_timer))

    def refresh_airgap(self):
        st = {"airgapped": True, "up_ifaces": []} if self.mock else core.check_airgap_status()
        ctx = self.airgap_label.get_style_context()
        ctx.remove_class("airgap-ok" if not st["airgapped"] else "airgap-warn")
        ctx.add_class("airgap-ok" if st["airgapped"] else "airgap-warn")
        if st["airgapped"]:
            self.airgap_label.set_text("AIR-GAPPED")
            self.airgap_label.set_tooltip_text("No network interface other than loopback is up: "
                                               "nothing can leave or reach this machine over the network.")
        elif st["airgapped"] is None:
            self.airgap_label.set_text("NET UNKNOWN")
            self.airgap_label.set_tooltip_text("The state of the network interfaces could not be read. Unplug the "
                                               "cable and turn off Wi-Fi to keep the examination isolated.")
        else:
            ifaces = ", ".join(st["up_ifaces"])
            self.airgap_label.set_text("NET UP: " + ifaces)
            self.airgap_label.set_tooltip_text("Network interface(s) up: %s. Unplug the cable or turn off Wi-Fi "
                                               "to keep the examination isolated." % ifaces)
        return True

    def load_logo(self):
        for p in LOGO_PATHS:
            try:
                pb = GdkPixbuf.Pixbuf.new_from_file_at_scale(p, -1, 26, True)
                return Gtk.Image.new_from_pixbuf(pb)
            except GLib.Error:
                continue
        return None

    def read_version(self):
        out = subprocess.run([self.bootle, "-v"], capture_output=True, text=True, errors="replace",
                             timeout=10, cwd=self._bootle_cwd)
        return core.parse_version(out.stdout + out.stderr)

    def on_version(self, version):
        if isinstance(version, str) and version:
            self.header.set_title("Bootle " + version)
        elif isinstance(version, Exception):
            self.banner_text.set_text("bootle was not found at %s. Start bootle-gui with --bootle-bin <path>." % self.bootle)

    # ---------- banner ----------
    def build_banner(self):
        self.banner = Gtk.Box(spacing=16)
        self.banner.get_style_context().add_class("banner")
        text = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=4)
        self.banner_title = label(css="verdict-title")
        self.banner_text = label(wrap=True)
        self.banner_counts = label(css="muted")
        for w in (self.banner_title, self.banner_text, self.banner_counts):
            text.pack_start(w, False, False, 0)
        self.banner.pack_start(text, True, True, 0)
        self.fp_pill = label(css="pill")
        self.fp_pill.set_valign(Gtk.Align.CENTER)
        self.banner.pack_end(self.fp_pill, False, False, 0)
        return self.banner

    # ---------- USB hotplug and live USB removal ----------
    def build_live_usb_banner(self):
        self.live_banner = Gtk.Box(spacing=12)
        self.live_banner.get_style_context().add_class("live-usb-banner")
        self.live_banner_text = label(wrap=True)
        self.live_banner.pack_start(self.live_banner_text, True, True, 0)
        self.live_power_btn = button("Restart / Power", self.on_power, css="danger")
        dismiss = button("Dismiss", self.live_banner.hide)
        for b in (self.live_power_btn, dismiss):
            b.set_valign(Gtk.Align.CENTER)
            self.live_banner.pack_end(b, False, False, 0)
        self.live_banner.show_all()
        self.live_banner.set_no_show_all(True)
        self.live_banner.hide()
        return self.live_banner

    def _start_usb_monitor(self):
        """Kernel block uevents on a daemon thread; without netlink (no permission, old kernel) hotplug is just off."""
        try:
            sock = socket.socket(socket.AF_NETLINK, socket.SOCK_DGRAM, 15)  # NETLINK_KOBJECT_UEVENT
            sock.bind((os.getpid(), 1))
            sock.settimeout(1.0)  # so the destroy stop flag is seen; close() does not wake a blocked recv
        except (OSError, AttributeError):
            return

        def listen():
            with sock:
                while not self._usb_stop.is_set():
                    try:
                        raw = sock.recv(core.MAX_UEVENT_BYTES)
                    except socket.timeout:
                        continue
                    except OSError as e:
                        if e.errno != errno.ENOBUFS:
                            return
                        raw = b"ACTION=change\0SUBSYSTEM=block\0DEVNAME=?\0"  # events were dropped: refresh anyway
                    ev = core.parse_block_uevent(raw)
                    if ev:
                        GLib.idle_add(self._on_block_uevent, ev)
        threading.Thread(target=listen, daemon=True).start()

    def _on_block_uevent(self, ev):
        info = core.classify_usb_event(ev, self._live)
        if info["live_removed"] and not self._live_gone:  # one unplug sends remove for each partition, then the disk
            self._live_gone = True
            self.show_live_removed(info["toram"])
        elif (info["live_reinserted"] and self._live_gone and not self._ram_uuid
              and not self._orig_usb_hw.get("vid")):  # toram; the name alone proves nothing
            self._toram_back(self._live["live_disk"])
        if info["refresh_drives"]:
            if self._hotplug_timer:
                GLib.source_remove(self._hotplug_timer)
            self._hotplug_timer = GLib.timeout_add(450, self._on_hotplug_settled)
        return False

    def _toram_back(self, dev):
        if self._toram_poll_timer:
            GLib.source_remove(self._toram_poll_timer)
            self._toram_poll_timer = None
        self._live["live_disk"] = dev
        self._live_gone = False
        self._foreign_dev = None
        self.live_banner.get_style_context().remove_class("live-usb-compat")
        self.live_banner.get_style_context().remove_class("live-usb-backed")
        self.live_banner.hide()
        self.append_log("[bootle-gui] Bootle Live USB re-inserted as %s\n" % dev)

    def _on_hotplug_settled(self):
        self._hotplug_timer = None
        if self._live_gone and self._live["mode"] == "toram":
            self._check_toram_return()
        self._refresh_after_hotplug()
        return False

    def _load_orig_usb_hw(self):
        """Boot stick's USB descriptor pinned by bootle-ram-lock, else read now; {} on a VM disk without one."""
        try:
            with open(core.BOOT_USB_ID_FILE, encoding="utf-8", errors="replace") as f:
                hw = core.parse_usb_hw_id(f.read(4096))
        except OSError:
            hw = {}
        if not (hw.get("vid") and hw.get("pid")) and self._live["live_disk"]:
            hw = core.read_disk_usb_hw_id(self._live["live_disk"])
        return hw if hw.get("vid") and hw.get("pid") else {}

    def _check_toram_return(self):
        """True once the original stick is back; udev may still be making its links (often 0.7-2.5 s on real USB)."""
        state, dev, hw_label = core.check_toram_usb_identity(self._ram_uuid, self._orig_usb_hw)
        if state == "exact":
            self._toram_back(dev)
        elif state in ("different", "spoof") and dev != self._foreign_dev:
            self._show_foreign_usb(dev, spoof=state == "spoof", hw_label=hw_label)
        elif state == "absent":
            self._foreign_dev = None
        return state == "exact"

    def _poll_toram_return(self):
        if not (self._live_gone and self._live["mode"] == "toram"):
            self._toram_poll_timer = None
            return False
        if not self._check_toram_return():
            return True
        self._refresh_after_hotplug()  # _toram_back removed this timer
        return False

    def _refresh_after_hotplug(self):
        if self.proc is not None:
            self._pending_drive_refresh = True
        else:
            self._hotplug_refresh()

    def _run_pending_refresh(self):
        if self._pending_drive_refresh:
            self._pending_drive_refresh = False
            self._hotplug_refresh()

    def _hotplug_refresh(self):
        # bootle runs from the squashfs on the stick: exec it with the backed medium gone and it can hang in I/O
        if self._live_gone and self._live["mode"] == "backed":
            return
        self.refresh_drives()
        if not self.mock:
            in_thread(self._fetch_storage, lambda st: None if st is None or isinstance(st, Exception)
                      else self.set_storage(st))

    def _show_foreign_usb(self, dev, spoof=False, hw_label=""):
        self._foreign_dev = dev
        ctx = self.live_banner.get_style_context()
        ctx.remove_class("live-usb-toram")
        ctx.remove_class("live-usb-compat" if spoof else "live-usb-backed")
        ctx.add_class("live-usb-backed" if spoof else "live-usb-compat")
        self.live_power_btn.set_visible(not spoof)  # never offer to restart into a clone
        if spoof:  # same ISO UUID, other hardware: a clone or a spoofed stick
            seen = " (%s)" % hw_label if hw_label else ""
            orig = core.format_usb_hw_label(self._orig_usb_hw) or "unknown"
            self.live_banner_text.set_text("Cloned or spoofed Bootle USB on %s%s \u2014 original is %s. Kept read-only "
                                           "by write-blocker." % (dev, seen, orig))
            self.live_banner.show()
            self.append_log("[bootle-gui] Cloned or spoofed Bootle USB on %s%s; original is %s (kept read-only)\n"
                            % (dev, seen, orig))
            return
        self.live_banner_text.set_text("Different Bootle USB detected (%s) \u2014 kept read-only by write-blocker. "
                                       "Re-insert the original Bootle USB for report storage, or restart into the "
                                       "new USB." % dev)
        self.live_banner.show()
        self.append_log("[bootle-gui] Different Bootle USB on %s (kept read-only)\n" % dev)

    def show_live_removed(self, toram):
        ctx = self.live_banner.get_style_context()
        ctx.remove_class("live-usb-backed" if toram else "live-usb-toram")
        ctx.remove_class("live-usb-compat")
        ctx.add_class("live-usb-toram" if toram else "live-usb-backed")
        self.live_power_btn.set_visible(not toram)
        if toram:
            self.live_banner_text.set_text("Bootle Live USB unplugged \u2014 running fully in RAM. Safe to continue "
                                           "scanning; BOOTLE_DATA report storage is unavailable until re-inserted.")
        else:
            self.live_banner_text.set_text("Bootle Live USB was unplugged while the system is still reading from it. "
                                           "Restart required: re-inserting the stick does not restore the running "
                                           "system.")
        self.live_banner.show()
        self.append_log("[bootle-gui] Bootle Live USB unplugged (%s)\n" % ("running in RAM" if toram else "backed"))
        if toram:
            if not self._toram_poll_timer:
                self._toram_poll_timer = GLib.timeout_add_seconds(1, self._poll_toram_return)
            return
        dlg = Gtk.MessageDialog(transient_for=self, modal=True, message_type=Gtk.MessageType.WARNING,
                                buttons=Gtk.ButtonsType.NONE, text="Bootle Live USB unplugged")
        dlg.format_secondary_text(
            "The running system still reads programs and files from the USB stick. Re-inserting it does not "
            "restore the running filesystem: uncached programs and scans may fail with I/O errors or freeze. "
            "Restart is required.\n\n"
            "To unplug the stick freely, boot the \"Copy to RAM (toram)\" GRUB option next time.")
        dlg.add_buttons("Continue in RAM (Risky)", Gtk.ResponseType.CANCEL, "Restart / Power", Gtk.ResponseType.OK)
        resp = dlg.run()
        dlg.destroy()
        if resp == Gtk.ResponseType.OK:
            self.on_power()

    # ---------- step 1: drives ----------
    def build_drives(self):
        c = card("Pick a drive", 1)
        self.drive_list = Gtk.ListBox()
        self.drive_list.set_selection_mode(Gtk.SelectionMode.SINGLE)
        self.drive_list.connect("row-selected", self.on_drive_selected)
        self.drive_list.set_placeholder(label("Looking for drives...", css="muted", wrap=True))
        c.pack_start(scrolled(self.drive_list, hscroll=False, min_height=110), True, True, 0)
        row = Gtk.Box(spacing=6)
        self.unlock_btn = button("Unlock Read-Only", self.on_drive_action, sensitive=False)
        for b in (button("Refresh", self.refresh_drives),
                  button("Scan Folder...", self.on_pick_folder,
                         "Scan an already-mounted system folder instead of a drive"),
                  self.unlock_btn):
            row.pack_start(b, True, True, 0)
        c.pack_start(row, False, False, 0)
        self.target_label = label(css="muted", wrap=True)
        c.pack_start(self.target_label, False, False, 0)
        return c

    def refresh_drives(self):
        self._drives_gen += 1
        gen = self._drives_gen

        def work():
            out = subprocess.run(core.build_list_drives_args(self.bootle, self.mock), capture_output=True,
                                 timeout=60, cwd=self._bootle_cwd)
            try:
                return core.parse_drives(out.stdout)
            except core.BootleDataError:
                raise core.BootleDataError("this bootle build cannot list drives (--list-drives); "
                                          "use Scan Folder... or the TUI") from None
        in_thread(work, lambda res: self.on_drives(res, gen))

    def on_drives(self, res, gen):
        if gen != self._drives_gen:  # a later refresh is on its way
            return
        d = self.selected_drive()
        if d:
            self._keep_dev = d["dev"]
        for r in self.drive_list.get_children():
            self.drive_list.remove(r)
        if isinstance(res, Exception):
            msg = res if isinstance(res, core.BootleDataError) else "could not run bootle: %s" % res
            ph = label("No drives: %s" % msg, css="muted", wrap=True)
            ph.show()
            self.drive_list.set_placeholder(ph)
            self.update_target()
            return
        ph = label("No drives found. Plug in the disk and press Refresh.", css="muted", wrap=True)
        ph.show()
        self.drive_list.set_placeholder(ph)
        rec = core.recommended_drive(res)
        for i, d in enumerate(res):
            self.drive_list.add(self.drive_row(d, i == rec))
            if d["is_boot_media"] and not self._live["live_disk"] and self._live["mode"] == "toram":
                self._live["live_disk"] = d["dev"]  # toram often leaves /run/live/medium unmounted
        self.drive_list.show_all()
        keep = next((i for i, d in enumerate(res) if d["dev"] == self._keep_dev), None)
        pick = rec if self._keep_dev is None else keep  # a drive that is gone is never swapped for another one
        if pick is not None and not self.scan_dir:
            self.drive_list.select_row(self.drive_list.get_row_at_index(pick))
        self.update_target()

    def drive_row(self, d, recommended):
        row = Gtk.ListBoxRow()
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=3)
        top = Gtk.Box(spacing=8)
        top.pack_start(label(d["kind"], css="heading"), False, False, 0)
        if recommended:
            top.pack_start(label("Recommended", css="pill badge-recommended"), False, False, 0)
        if d["is_encrypted"]:
            top.pack_start(label("Locked", css="pill badge-encrypted"), False, False, 0)
        if d["is_boot_media"]:
            top.pack_start(label("Bootle USB", css="pill pill-unavailable"), False, False, 0)
        top.pack_end(label(d["size"], css="muted"), False, False, 0)
        box.pack_start(top, False, False, 0)
        extra = "  ".join(x for x in (d["label"] and '"%s"' % d["label"], d["fs_type"],
                                      "removable" if d["is_removable"] else "") if x)
        box.pack_start(label("%s   %s" % (d["dev"], extra), css="muted mono", wrap=True), False, False, 0)
        row.add(box)
        row.drive = d
        return row

    def current_target(self):
        """Device the output must never land on: the selected drive, or None when scanning a folder."""
        d = self.selected_drive()
        return None if self.scan_dir else (d["dev"] if d else None)

    def selected_drive(self):
        row = self.drive_list.get_selected_row()
        return row.drive if row else None

    def on_drive_selected(self, _lb, row):
        if row:
            self.scan_dir = None
        self.update_target()

    def update_target(self):
        d = self.selected_drive()
        action = self.drive_action(d)
        self.unlock_btn.set_label({"raid": "Assemble RAID (RO)", "close": "Lock Target"}.get(action,
                                                                                            "Unlock Read-Only"))
        self.unlock_btn.set_tooltip_text({
            "raid": "Assemble this RAID member's array read-only (bootle --assemble-raid)",
            "close": "Close this unlocked target volume (bootle --close-luks)"}.get(
                action, "Open a LUKS or BitLocker drive read-only with its passphrase"))
        self.unlock_btn.set_sensitive(action is not None and self.proc is None)
        if self.scan_dir:
            self.target_label.set_text("Will scan folder: " + self.scan_dir)
        elif d:
            self.target_label.set_text("Will scan: %s (%s)" % (d["dev"], d["kind"]))
        else:
            self.target_label.set_text("Select a drive, or use Scan Folder...")
        self.scan_btn.set_sensitive(self.proc is None and bool(self.scan_dir or d))
        for b in self.tool_btns:
            b.set_sensitive(self.proc is None)
        self.health_btn.set_sensitive(self.proc is None and not self.mock and bool(d) and not self.scan_dir)

    def on_pick_folder(self):
        dlg = Gtk.FileChooserDialog(title="Choose a system folder to scan", transient_for=self,
                                    action=Gtk.FileChooserAction.SELECT_FOLDER)
        dlg.add_buttons("Cancel", Gtk.ResponseType.CANCEL, "Select", Gtk.ResponseType.OK)
        if dlg.run() == Gtk.ResponseType.OK:
            self.scan_dir = dlg.get_filename()
            self.drive_list.unselect_all()
        dlg.destroy()
        self.update_target()

    # ---------- unlock ----------
    @staticmethod
    def drive_action(d):
        """What the Unlock button does for drive d: 'raid', 'close', 'unlock' or None."""
        if not d:
            return None
        if core.is_raid_member(d):
            return "raid"
        if d["dev"].startswith("/dev/mapper/") and d["label"] != "BOOTLE_DATA" and not d["is_boot_media"]:
            return "close"
        return "unlock" if d["is_encrypted"] else None

    def on_drive_action(self):
        d = self.selected_drive()
        action = self.drive_action(d)
        if action == "unlock":
            return self.on_unlock()
        if action is None:
            return
        if self.mock:
            self.message("Demo mode", "In mock-drive mode nothing is assembled or closed.")
            return
        try:
            args = core.build_assemble_raid_args(self.bootle, d["dev"]) if action == "raid" else \
                core.build_close_luks_args(self.bootle, os.path.basename(d["dev"]))
        except ValueError as e:
            self.message("Cannot do that", str(e))
            return
        title = "Assemble RAID" if action == "raid" else "Lock Target"

        def work():
            r = subprocess.run(args, capture_output=True, text=True, errors="replace", timeout=120,
                               cwd=self._bootle_cwd, stdin=subprocess.DEVNULL)
            return r.returncode, (r.stdout + r.stderr).strip()
        self.unlock_btn.set_sensitive(False)

        def done(res):
            if isinstance(res, Exception):
                self.message(title + " failed", "Could not run bootle: %s" % res)
            elif res[0] != 0:
                self.message(title + " failed", res[1] or "bootle exited with status %d" % res[0])
            else:
                self.message(title, res[1] or ("Array assembled read-only." if action == "raid"
                                               else "%s is closed." % d["dev"]))
            self.refresh_drives()
        in_thread(work, done)

    def on_unlock(self):
        d = self.selected_drive()
        if not d:
            return
        if self.mock:
            self.message("Demo mode", "In mock-drive mode nothing is unlocked. On a real machine Bootle would set "
                         "%s read-only and open it with cryptsetup --readonly." % d["dev"])
            return
        secret = self.ask_passphrase("Unlock %s read-only" % d["dev"],
                                     "Enter the passphrase or BitLocker recovery key for %s.\nThe drive is opened "
                                     "read-only; nothing is written to it." % d["dev"])
        if not secret:
            return
        setro, crypt, mapped = core.build_unlock_commands(d)

        def work():
            r = subprocess.run(setro, capture_output=True, text=True, errors="replace", timeout=30)
            if r.returncode != 0:
                return "Could not set %s read-only, so it was not unlocked:\n%s" % (d["dev"], r.stderr.strip())
            # Passphrase only on stdin (--key-file=-), never on argv.
            r = subprocess.run(crypt, input=core.passphrase_stdin(secret), capture_output=True, timeout=120)
            if r.returncode != 0:
                return "cryptsetup could not open %s:\n%s" % (d["dev"], r.stderr.decode(errors="replace").strip())
            return None
        self.unlock_btn.set_sensitive(False)

        def done(err):
            if isinstance(err, Exception):
                err = "Unlock failed: %s" % err
            if err:
                self.message("Unlock failed", err)
            else:
                self.message("Unlocked", "%s is open read-only as %s." % (d["dev"], mapped))
            self.refresh_drives()
        in_thread(work, done)

    def ask_passphrase(self, title, text):
        """Masked entry; the text only ever reaches a subprocess on stdin. '' when cancelled."""
        dlg, area = self.make_dialog(title, ("Cancel", Gtk.ResponseType.CANCEL, "Unlock", Gtk.ResponseType.OK),
                                     spacing=10, border=16)
        dlg.set_default_response(Gtk.ResponseType.OK)
        area.add(label(text, wrap=True))
        entry = Gtk.Entry(visibility=False, activates_default=True, input_purpose=Gtk.InputPurpose.PASSWORD)
        entry.get_accessible().set_name("Passphrase")
        area.add(entry)
        resp, secret = self.run_dialog(dlg, entry.get_text)
        return secret if resp == Gtk.ResponseType.OK else ""

    # ---------- USB report storage (BOOTLE_DATA) ----------
    def run_storage(self, action, secret=None, auto=False):
        """bootle --storage-<action> off the GTK thread; the passphrase goes on stdin only."""
        args = core.build_storage_args(self.bootle, action)
        try:
            data = core.storage_passphrase_stdin(secret) if secret else b""
        except ValueError as e:
            self.message("USB storage", str(e))
            return

        def work():
            return core.parse_storage_status(_run_bootle_json(args, self._bootle_cwd, data))
        self.storage_btn.set_sensitive(False)

        def done(res):
            self.storage_btn.set_sensitive(True)
            if isinstance(res, Exception):
                if not auto:
                    self.message("USB storage", str(res))
                return
            self.set_storage(res)
            if action == "status" and auto and core.should_auto_unlock(res):
                self.run_storage("unlock", auto=True)
        in_thread(work, done)

    def set_storage(self, storage):
        self.storage = storage
        key, text, hint = core.storage_display(storage)
        set_classes(self.storage_btn, "storage-", key)
        self.storage_btn.set_label(text)
        self.storage_btn.set_tooltip_text("Where reports are kept (F4)")
        self.export_hint.set_text("Saves to " + self.opts.report_dir if self.opts.report_dir else hint)

    def refresh_storage(self):
        """Re-read the USB storage state (TUI or a terminal may have locked or unlocked it since the last look)."""
        if self.mock:
            return
        st = self._fetch_storage()
        if st is not None:
            self.set_storage(st)

    def _fetch_storage(self):
        st = core.fetch_storage_status(self.bootle, self._bootle_cwd)
        if st is not None and core.should_auto_unlock(st):  # plain BOOTLE_DATA mounts without asking, as at start-up
            st = core.fetch_storage_status(self.bootle, self._bootle_cwd, action="unlock") or st
        return st

    def storage_unlocked(self):
        return not self.mock and self.storage["state"] == "unlocked"

    def on_storage(self):
        if self.mock:
            self.message("Demo mode", "With mock drives Bootle leaves USB storage alone. On the live USB this button "
                         "unlocks the BOOTLE_DATA partition where reports are kept.")
            return
        st = self.storage
        if st["state"] == "locked":
            if not st["encrypted"]:
                self.run_storage("unlock")
                return
            secret = self.ask_passphrase("Unlock USB storage", "Enter the passphrase of the encrypted Bootle report "
                                         "storage on %s." % (st["dev"] or "the Bootle USB"))
            if secret:
                self.run_storage("unlock", secret)
            return
        dlg, area = self.make_dialog("USB storage", spacing=8, border=16)
        if st["state"] == "unlocked":
            area.add(label("Reports are kept on the Bootle USB stick.", css="heading", wrap=True))
            area.add(kv_grid([(k, v or "-") for k, v in (("Partition", st["dev"]), ("Mounted at", st["mount_point"]),
                                                         ("Reports folder", st["cases_dir"]))])[0])
            dlg.add_button("Open Reports Folder", 1)
            lock = dlg.add_button("Lock USB Storage", 2)
            if self.proc is not None:
                lock.set_sensitive(False)
                lock.set_tooltip_text("Wait for the running scan or tool to finish")
        else:
            area.add(label("RAM only", css="heading"))
            area.add(label("Reports are lost at shutdown unless you export them to a folder.", wrap=True))
            if st["can_create"]:
                area.add(label("This USB stick has free space for a BOOTLE_DATA report partition. Create it in the "
                               "terminal that opens, then press Refresh.", css="muted", wrap=True))
                dlg.add_button("Create USB Storage", 3)
            dlg.add_button("Refresh", 4)
        dlg.add_buttons("Close", Gtk.ResponseType.CLOSE)
        resp = self.run_dialog(dlg)
        if resp == 1:
            self.open_folder(st["cases_dir"])
        elif resp == 2:
            self.run_storage("lock")
        elif resp == 3:
            argv = core.build_create_storage_args()
            if not argv or not spawn(argv):
                self.message("No terminal", "Press Ctrl+Alt+F2 and run:\n\n    %s create" % core.STORAGE_HELPER)
        elif resp == 4:
            self.run_storage("status")

    def output_dir(self):
        """Default folder for tool output: USB storage when unlocked, else RAM."""
        if self.storage_unlocked() and self.storage["cases_dir"]:
            return self.storage["cases_dir"]
        os.makedirs("/tmp/bootle-reports", exist_ok=True)
        return "/tmp/bootle-reports"

    # ---------- step 2: scan ----------
    def build_scan(self):
        c = card("Scan", 2)
        self.scan_btn = button("Scan Selected Drive", self.on_scan, "Run all checks read-only (F5)", "primary")
        c.pack_start(self.scan_btn, False, False, 0)
        self.quarantine = Gtk.CheckButton(label="Save quarantined files (.zip)")
        self.quarantine.set_tooltip_text("Copy flagged files into a ZIP locked with the password \"infected\"")
        c.pack_start(self.quarantine, False, False, 0)
        self.expert_fw = Gtk.CheckButton(label="Deep firmware audit (-x)")
        self.expert_fw.set_tooltip_text("Also scan UEFI variables and dump the SPI flash read-only (slower, root)")
        c.pack_start(self.expert_fw, False, False, 0)
        self.progress = Gtk.ProgressBar(show_text=False)
        c.pack_start(self.progress, False, False, 0)
        row = Gtk.Box(spacing=8)
        self.progress_label = label("Not started", css="muted", wrap=True)
        row.pack_start(self.progress_label, True, True, 0)
        self.cancel_btn = button("Cancel", self.on_cancel, sensitive=False)
        row.pack_end(self.cancel_btn, False, False, 0)
        c.pack_start(row, False, False, 0)
        return c

    def on_scan(self):
        if self.proc is not None:
            return
        d = self.selected_drive()
        if not (self.scan_dir or d):
            return
        case_id = self.meta["case_id"].get_text().strip() or core.make_case_id()
        if not core.is_safe_case_id(case_id):
            self.message("Cannot start the scan", "A case ID may only use letters, digits, _ and - (up to 50).")
            return
        self.refresh_storage()
        work_dir = tempfile.mkdtemp(prefix="bootle-gui-")
        try:
            args = core.build_scan_args(self.bootle, work_dir, case_id,
                                        target=self.current_target(), scan_dir=self.scan_dir,
                                        quarantine=self.quarantine.get_active(),
                                        expert_firmware=self.expert_btn.get_active() and self.expert_fw.get_active(),
                                        mock=self.mock, examiner=self.meta["examiner"].get_text(),
                                        evidence_number=self.meta["evidence_number"].get_text(),
                                        notes=self.meta["notes"].get_text(),
                                        compare_baseline=self.pickers["compare"].get_filename(),
                                        volatility_in=self.pickers["volatility"].get_filename())
        except ValueError as e:
            os.rmdir(work_dir)
            self.message("Cannot start the scan", str(e))
            return
        self.case_id, self.work_dir, self.inspect = case_id, work_dir, None
        err = self.start_bootle(args, self.on_scan_done)
        if err:
            self.report = core.incomplete_report("could not start bootle: %s" % err.strerror)
            self.refresh_report_view()
            return
        self.report = None
        self.refresh_report_view()
        self.banner_title.set_text("SCANNING...")
        self.banner_text.set_text("Bootle is reading the drive read-only. This can take a few minutes.")

    def start_bootle(self, args, done):
        """One bootle process at a time, its output streamed into the Live Log; done(rc) runs on the GTK thread.
        Returns the OSError when bootle could not start."""
        with self._log_lock:
            self._log_queue.clear()
        self.log_buf.set_text("$ %s\n" % " ".join(args))
        try:
            self.proc = subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                         stderr=subprocess.STDOUT, text=True, errors="replace", bufsize=1,
                                         cwd=self._bootle_cwd)
        except OSError as e:
            self.proc = None
            return e
        self.cancelled = False
        self.progress.set_fraction(0.0)
        self.progress_label.set_text("Starting...")
        self.cancel_btn.set_sensitive(True)
        self.update_target()
        proc = self.proc

        def reader():
            for line in proc.stdout:
                with self._log_lock:
                    self._log_queue.append(line)
                    need = not self._log_scheduled
                    if need:
                        self._log_scheduled = True
                if need:
                    GLib.timeout_add(50, self._flush_log)
            rc = proc.wait()
            GLib.idle_add(self._finish_bootle, done, rc)
        threading.Thread(target=reader, daemon=True).start()
        return None

    def _flush_log(self):
        with self._log_lock:
            lines = list(self._log_queue)
            self._log_queue.clear()
            self._log_scheduled = False
        if not lines:
            return False
        self.append_log("".join(lines))
        last_prog = None
        for line in lines:
            p = core.parse_progress(line)
            if p:
                last_prog = p
        if last_prog:
            step, total, engine = last_prog
            self.progress.set_fraction((step - 1) / total)
            self.progress_label.set_text(core.progress_text(step, total, engine))
        return False

    def _finish_bootle(self, done, rc):
        self._flush_log()
        return done(rc)

    def _end_bootle_run(self, settle):
        """Shared end of a bootle run; settle() updates state and returns (progress text, log line)."""
        self.proc = None
        self.cancel_btn.set_sensitive(False)
        self.progress.set_fraction(1.0)
        text, log = settle()
        self.progress_label.set_text(text)
        self.append_log(log)
        self.update_target()
        self._run_pending_refresh()
        return False

    def on_scan_done(self, rc):
        def settle():
            if self.cancelled:
                self.report = core.incomplete_report("cancelled")
            else:
                try:
                    self.report = core.load_report(self.work_dir, self.case_id)
                except core.BootleDataError as e:
                    self.report = core.incomplete_report("no report (bootle exit %d: %s)" % (rc, e))
                if self.report.get("inspect_file"):
                    try:
                        self.inspect = core.load_inspect(self.work_dir, self.report["inspect_file"])
                    except core.BootleDataError as e:
                        self.append_log("[bootle-gui] captured binary unreadable: %s\n" % e)
            self.refresh_report_view()
            return ("Finished: %s" % core.verdict_display(self.report)[1],
                    "\n[bootle-gui] bootle exited with status %d\n" % rc)
        return self._end_bootle_run(settle)

    def on_tool_done(self, rc, name):
        """A forensic tool run ends: the current report stays as it was."""
        state = "cancelled" if self.cancelled else "finished" if rc == 0 else "ended with status %d" % rc
        return self._end_bootle_run(lambda: ("%s %s" % (name, state), "\n[bootle-gui] %s %s\n" % (name, state)))

    def on_cancel(self):
        if self.proc is not None:
            self.cancelled = True
            self.proc.terminate()
            self.progress_label.set_text("Cancelling...")

    # ---------- step 3: findings ----------
    def build_findings(self):
        c = card("Findings", 3)
        bar = Gtk.Box(spacing=8)
        filt = Gtk.Box()
        filt.get_style_context().add_class("linked")
        self.filter_btns = {}
        group = None
        for key in core.FILTERS:
            b = Gtk.RadioButton(group=group, draw_indicator=False)
            group = group or b
            b.connect("toggled", self.on_filter, key)
            self.filter_btns[key] = b
            filt.pack_start(b, False, False, 0)
        bar.pack_start(filt, False, False, 0)
        self.search = Gtk.SearchEntry(placeholder_text="Search findings (Ctrl+F)")
        self.search.connect("search-changed", self.on_search_changed)
        bar.pack_end(self.search, True, True, 0)
        c.pack_start(bar, False, False, 0)

        self.store = Gtk.ListStore(str, str, str, str, str, int)  # sev, colour, name, where, engine, index
        self.findings_filter = self.store.filter_new()
        self.findings_filter.set_visible_func(self.finding_visible)
        tv = Gtk.TreeView(model=self.findings_filter, headers_visible=True)
        tv.set_enable_search(False)
        sev = Gtk.CellRendererText(weight=Pango.Weight.BOLD, xpad=8)
        col = Gtk.TreeViewColumn("Severity", sev, text=0, foreground=1)
        tv.append_column(col)
        for i, (title, expand) in enumerate((("Finding", True), ("Location", True), ("Engine", False)), 2):
            column = Gtk.TreeViewColumn(title, Gtk.CellRendererText(), text=i)
            column.set_expand(expand)
            column.set_resizable(True)
            tv.append_column(column)
        tv.get_selection().connect("changed", self.on_finding_selected)
        tv.connect("row-activated", lambda *_: self.on_finding_activated())
        self.tree = tv

        details = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8, margin_top=4)
        self.d_title = label(css="heading", wrap=True)
        self.d_what = label(wrap=True, selectable=True)
        self.d_next = label(wrap=True, selectable=True)
        details.pack_start(self.d_title, False, False, 0)
        details.pack_start(label("What Bootle found", css="muted"), False, False, 0)
        details.pack_start(self.d_what, False, False, 0)
        details.pack_start(label("Suggested next step", css="muted"), False, False, 0)
        details.pack_start(self.d_next, False, False, 0)
        self.inspect_btn = button("Inspect Captured Binary", lambda: self.inspect and self.show_inspector(self.inspect))
        self.inspect_btn.set_halign(Gtk.Align.START)
        self.inspect_btn.set_no_show_all(True)
        details.pack_start(self.inspect_btn, False, False, 0)
        exp = Gtk.Expander(label="Technical details")
        keys = ("Location", "Engine", "Rule ID", "SHA-256")
        grid, vals = kv_grid([(k, "") for k in keys], Gtk.Grid(column_spacing=12, row_spacing=4, margin_top=6))
        self.d_tech = dict(zip(keys, vals))
        self.copy_hash = button("Copy SHA-256", lambda: self.copy(self.d_tech["SHA-256"].get_text()))
        grid.attach(self.copy_hash, 1, 4, 1, 1)
        self.copy_hash.set_halign(Gtk.Align.START)
        exp.add(grid)
        details.pack_start(exp, False, False, 0)
        split = Gtk.Paned(orientation=Gtk.Orientation.VERTICAL)
        split.pack1(scrolled(tv, min_height=100), True, False)
        split.pack2(scrolled(details, hscroll=False), True, False)
        split.set_position(220)
        c.pack_start(split, True, True, 0)
        return c

    def on_search_changed(self, entry):
        self._search_query = entry.get_text()
        self.findings_filter.refilter()

    def finding_visible(self, model, it, _data):
        if not self.report:
            return False
        f = self.report["findings"][model[it][5]]
        return core.finding_matches(f, self.sev_filter, self._search_query)

    def on_filter(self, btn, key):
        if btn.get_active():
            self.sev_filter = key
            self.findings_filter.refilter()

    def selected_finding(self):
        model, it = self.tree.get_selection().get_selected()
        return self.report["findings"][model[it][5]] if it and self.report else None

    def on_finding_selected(self, _sel):
        self.show_finding(self.selected_finding())

    def on_finding_activated(self):
        """Enter or double-click opens the captured binary when it is this finding's file."""
        if core.inspect_matches(self.selected_finding(), self.inspect):
            self.show_inspector(self.inspect)

    def show_finding(self, f):
        if not f:
            self.d_title.set_text("Select a finding to see what it means and what to do next."
                                  if self.report and self.report["findings"] else "")
            for w in [self.d_what, self.d_next] + list(self.d_tech.values()):
                w.set_text("")
            self.copy_hash.set_sensitive(False)
            return
        self.d_title.set_markup('<span foreground="%s">%s</span>  %s' % (
            SEV_COLOURS[f["severity"]], f["severity"], GLib.markup_escape_text(f["name"] or f["rule"])))
        self.d_what.set_text(core.explain_finding(f))
        self.d_next.set_text(core.next_step(f))
        for key, val in (("Location", f["where"]), ("Engine", f["engine"]), ("Rule ID", f["rule"]),
                         ("SHA-256", f["hash"])):
            self.d_tech[key].set_text(val or "-")
        self.copy_hash.set_sensitive(bool(f["hash"]))

    # ---------- step 4: export ----------
    def build_export(self):
        c = card("Save report", 4)
        self.export_btn = button("Export Signed Report", self.on_export,
                                 "Copy the sealed JSON and Markdown report (F6)")
        row = Gtk.Box(spacing=6)
        row.pack_start(self.export_btn, True, True, 0)
        self.compare_btn = button("Compare...", self.on_compare_reports,
                                  "Compare this report with an earlier case report")
        self.compare_btn.set_no_show_all(True)  # shown only once a report is loaded
        row.pack_start(self.compare_btn, False, False, 0)
        c.pack_start(row, False, False, 0)
        self.export_hint = label(css="muted", wrap=True)
        c.pack_start(self.export_hint, False, False, 0)
        self.export_status = label(css="muted mono", wrap=True, selectable=True)
        c.pack_start(self.export_status, False, False, 0)
        row = Gtk.Box(spacing=6)
        self.open_folder_btn = button("Open Folder", self.on_open_folder)
        self.view_md_btn = button("View Markdown Report", self.on_view_markdown)
        row.pack_start(self.open_folder_btn, True, True, 0)
        row.pack_start(self.view_md_btn, True, True, 0)
        c.pack_start(row, False, False, 0)
        self.export_dir = None
        return c

    def on_export(self):
        if not self.has_report_files():
            return
        self.refresh_storage()
        dest = core.default_export_dir(self.opts.report_dir, self.storage["cases_dir"]) \
            if self.storage_unlocked() else core.default_export_dir(self.opts.report_dir)
        if dest is None:
            dest = self.pick_path("Choose where to save the report", folder=True)
            if not dest:
                return
        try:
            res = core.export_report(self.work_dir, self.case_id, dest)
        except OSError as e:
            self.message("Export failed", "Could not save to %s: %s" % (dest, e.strerror))
            return
        self.export_dir = dest
        self.export_status.set_text("Saved to %s\n" % dest + "\n".join("%s: %s" % r for r in res))
        self.refresh_export_buttons()

    def has_report_files(self):
        return bool(self.case_id and self.work_dir and self.proc is None and
                    os.path.isfile(os.path.join(self.work_dir, "case_%s.json" % self.case_id)))

    def refresh_export_buttons(self):
        ok = self.has_report_files()
        self.export_btn.set_sensitive(ok)
        self.view_md_btn.set_sensitive(ok)
        self.open_folder_btn.set_sensitive(ok)
        self.compare_btn.set_visible(ok and self.report is not None)

    def on_open_folder(self):
        self.open_folder(self.export_dir or self.work_dir)

    def open_folder(self, folder):
        if not any(spawn([prog, folder]) for prog in ("thunar", "xdg-open")):
            self.message("No file manager", "Folder: %s" % folder)

    def on_view_markdown(self):
        path = os.path.join(self.work_dir, "case_%s.md" % self.case_id)
        try:
            text = core.read_capped(path, 4 * 1024 * 1024).decode("utf-8", errors="replace")
        except core.BootleDataError as e:
            self.message("Report unavailable", str(e))
            return
        dlg, area = self.make_dialog("case_%s.md" % self.case_id, ("Close", Gtk.ResponseType.CLOSE), (820, 640))
        tv = log_view(text, wrap_mode=Gtk.WrapMode.WORD_CHAR, left_margin=12, right_margin=12, top_margin=12)
        area.pack_start(scrolled(tv, vexpand=True), True, True, 0)
        self.run_dialog(dlg)

    # ---------- expert ----------
    def build_expert(self):
        nb = Gtk.Notebook(margin_top=12, scrollable=True)
        nb.get_style_context().add_class("card")
        self.expert_nb = nb

        eng = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8, margin=8)
        self.mod_store = Gtk.ListStore(str, str, str, str, str)  # engine, status, colour, threats, note
        eng.pack_start(make_table(self.mod_store, (("Engine", 0, None), ("Status", 1, 2), ("Threats", 3, None),
                                                   ("Note", 4, None)), 120), True, True, 0)
        nb.append_page(eng, Gtk.Label(label="Engines"))

        fw = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8, margin=8)
        self.fw_label = label(css="muted", wrap=True)
        fw.pack_start(self.fw_label, False, False, 0)
        self.fw_store = Gtk.ListStore(str, str, str, str)  # check, result, colour, detail
        fw.pack_start(make_table(self.fw_store, (("Host firmware check", 0, None), ("Result", 1, 2),
                                                 ("Detail", 3, None)), wrap=True), True, True, 0)
        fw.pack_start(label("Deep firmware audit (-x) is under Scan.", css="muted"), False, False, 0)
        nb.append_page(fw, Gtk.Label(label="Firmware"))

        nb.append_page(self.build_evidence(), Gtk.Label(label="Evidence"))
        nb.append_page(self.build_case_tools(), Gtk.Label(label="Case & Tools"))

        logbox = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8, margin=8)
        self.log_view = log_view(cursor_visible=False, wrap_mode=Gtk.WrapMode.CHAR, left_margin=8)
        self.log_buf = self.log_view.get_buffer()
        self._log_end = self.log_buf.create_mark("end", self.log_buf.get_end_iter(), False)
        logbox.pack_start(scrolled(self.log_view, vexpand=True), True, True, 0)
        row = Gtk.Box(spacing=8)
        row.pack_start(button("Open Root Forensic Shell", self.on_shell, "Open a terminal on the live system"),
                       False, False, 0)
        row.pack_end(button("Copy Log", lambda: self.copy(self.log_buf.get_text(
            self.log_buf.get_start_iter(), self.log_buf.get_end_iter(), False))), False, False, 0)
        logbox.pack_start(row, False, False, 0)
        self.log_page = nb.append_page(logbox, Gtk.Label(label="Live Log"))
        nb.set_size_request(-1, 180)
        return nb

    def build_evidence(self):
        """TUI Page 4: what the scan read and how the target was handled."""
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=10, margin=8)
        self.ev_note = label(css="muted", wrap=True)
        box.pack_start(self.ev_note, False, False, 0)
        self.ev_grid = Gtk.Grid(column_spacing=12, row_spacing=4)
        box.pack_start(self.ev_grid, False, False, 0)
        self.ev_store = Gtk.ListStore(str, str, str, str)  # engine, status, colour, what it read
        box.pack_start(make_table(self.ev_store, (("Engine", 0, None), ("Status", 1, 2), ("Detail", 3, None)),
                                  170, wrap=True), True, True, 0)
        return scrolled(box, hscroll=False)

    def refresh_evidence(self):
        for w in self.ev_grid.get_children():
            w.destroy()
        rows = core.evidence_rows(self.report)
        if not self.report:
            self.ev_note.set_text("Run a scan to see what Bootle read from the drive.")
        elif not rows:
            self.ev_note.set_text("This report has no evidence data (written by an older bootle).")
        else:
            self.ev_note.set_text("What this scan read, and proof the drive was left unchanged.")
        kv_grid([(key, value, "tone-" + tone) for key, value, tone in rows], self.ev_grid)
        for r, (key, value, _tone) in enumerate(rows):
            if key.startswith("SHA-256") and value != "-":
                self.ev_grid.attach(button("Copy", lambda v=value: self.copy(v)), 2, r, 1, 1)
            elif key == "Target" and value.startswith("/dev/") and not self.mock:
                self.ev_grid.attach(button("Disk Health (SMART)", lambda v=value: self.on_disk_health(v),
                                           "Read this drive's SMART health, read-only"), 2, r, 1, 1)
            if key == "Target" and value.startswith("/dev/"):
                self.ev_grid.attach(button("Hardware Health Map", lambda v=value: self.on_health_map(v),
                                           "Block health map of this drive, read-only"), 3, r, 1, 1)
        self.ev_grid.show_all()
        self.ev_store.clear()
        for name, status, text in core.evidence_engine_rows(self.report):
            self.ev_store.append([name, status, STATUS_COLOURS.get(status, "#8b949e"), text])

    def build_case_tools(self):
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=10, margin=8)
        box.pack_start(label("Case details and scan extras", css="heading"), False, False, 0)
        box.pack_start(label("Sent with the next scan and written into its report.", css="muted", wrap=True),
                       False, False, 0)
        grid = Gtk.Grid(column_spacing=12, row_spacing=6)
        self.meta = {}
        for r, (key, title, hint, limit) in enumerate((
                ("case_id", "Case ID", "automatic", 50), ("examiner", "Examiner", "", core.MAX_META["--examiner"]),
                ("evidence_number", "Evidence #", "", core.MAX_META["--evidence-number"]),
                ("notes", "Notes", "", core.MAX_META["--notes"]))):
            grid.attach(label(title, css="muted"), 0, r, 1, 1)
            e = Gtk.Entry(placeholder_text=hint, max_length=limit, hexpand=True)
            e.get_accessible().set_name(title)
            grid.attach(e, 1, r, 2, 1)
            self.meta[key] = e
        self.pickers = {}
        for r, (key, title, tip) in enumerate((
                ("compare", "Compare baseline", "A baseline saved earlier with Save Boot Baseline (--compare)"),
                ("volatility", "Volatility 3 JSON", "Memory analysis output to add to the report (--volatility)")), 4):
            grid.attach(label(title, css="muted"), 0, r, 1, 1)
            fc = Gtk.FileChooserButton(title=title, action=Gtk.FileChooserAction.OPEN, hexpand=True)
            fc.set_tooltip_text(tip)
            grid.attach(fc, 1, r, 1, 1)
            grid.attach(icon_button("edit-clear-symbolic", "Clear " + title, on_click=fc.unselect_all), 2, r, 1, 1)
            self.pickers[key] = fc
        box.pack_start(grid, False, False, 0)

        box.pack_start(Gtk.Separator(), False, False, 4)
        box.pack_start(label("Forensic tools", css="heading"), False, False, 0)
        box.pack_start(label("Each tool runs bootle -c on the drive or folder picked in step 1, which also runs a "
                             "full read-only scan; follow it in Live Log. Output goes only where you choose, never "
                             "onto the drive being examined.", css="muted", wrap=True), False, False, 0)
        tools = Gtk.Grid(column_spacing=6, row_spacing=6, column_homogeneous=True)
        # (title, callback, tooltip, role): "tool" buttons are disabled while bootle runs; "health" is the SMART one
        extras = {
            "acquire": (("Disk Health (SMART)...", self.on_disk_health, "Read the selected drive's SMART health with "
                         "smartctl -i -H -A (read-only: no self-test, no settings)", "health"),
                        ("Hardware Health Map...", self.on_health_map, "Block health map of the selected drive's "
                         "surface and of free RAM (bootle --disk-map / --ram-map, read-only)", "tool")),
            "bodyfile": (("View Timeline (mactime)...", self.on_view_timeline,
                          "Open a bodyfile as a filesystem timeline (mactime -d -b)", None),)}
        specs = []
        for key, title, tip, *_rest in TOOLS:
            specs.append((title, lambda k=key: self.on_tool(k), tip, "tool"))
            specs.extend(extras.get(key, ()))
        specs += [("Inspect Local File...", self.on_inspect_local,
                   "Open any file or disk image in the Binary Inspector, read-only (--inspect-file)", None),
                  ("Compare Reports...", self.on_compare_reports,
                   "What changed between two case reports (case_*.json)", None),
                  ("Take Screenshot...", self.on_screenshot,
                   "Save a PNG of the screen, a window or a region (Ctrl+Shift+S / Print)", None),
                  ("Import Signed Rules...", self.on_import_rules,
                   "Import rule updates from a folder (USB stick); only Ed25519-verified files are accepted "
                   "(--import-rules)", "tool")]
        self.tool_btns = []
        for i, (title, cb, tip, role) in enumerate(specs):
            b = button(title, cb, tip, sensitive=role != "health")  # refresh enables SMART for a real drive
            if role == "tool":
                self.tool_btns.append(b)
            elif role == "health":
                self.health_btn = b
            tools.attach(b, i % 2, i // 2, 1, 1)
        box.pack_start(tools, False, False, 0)
        sec = self._screensaver_idle_sec
        self.screensaver_check = Gtk.CheckButton(
            label="Idle screensaver (%s)" % ("%d min" % (sec // 60) if sec % 60 == 0 else "%d s" % sec))
        self.screensaver_check.set_tooltip_text("BOOTLE logo animation after this long without input, "
                                                "never during a scan; any key returns (F9)")
        self.screensaver_check.set_active(self.screensaver_enabled)
        self.screensaver_check.connect("toggled", self.on_screensaver_toggled)
        box.pack_start(self.screensaver_check, False, False, 0)
        return scrolled(box, hscroll=False)

    # ---------- forensic tools ----------
    def on_tool(self, key):
        _key, title, _tip, builder, needs_dev, folder, name = next(t for t in TOOLS if t[0] == key)
        title = title.rstrip(".")
        if self.proc is not None:
            return
        if self.mock:
            self.message("Demo mode", "Forensic tools are off with mock drives: there is no real disk to read.")
            return
        target = self.current_target()
        if needs_dev and not target:
            self.message(title, "Pick a drive in step 1 first; this tool reads a device, not a folder.")
            return
        if not (target or self.scan_dir):
            self.message(title, "Pick a drive or a folder in step 1 first.")
            return
        path = self.pick_path(title, folder=folder, name=name)
        if not path:
            return
        try:
            args = builder(self.bootle, target, path) if needs_dev else \
                builder(self.bootle, path, target=target, scan_dir=None if target else self.scan_dir)
        except ValueError as e:
            self.message(title, str(e))
            return
        if key == "acquire" and not self.confirm(
                "Image %s?" % target, "Bootle copies the whole drive, read-only, into %s. This needs as much free "
                "space as the drive is large and can take a long time. A full scan runs afterwards." % args[-1]):
            return
        done = (lambda rc: self.on_bodyfile_done(rc, title, args[-1])) if key == "bodyfile" else \
            (lambda rc: self.on_tool_done(rc, title))
        err = self.start_bootle(args, done)
        if err:
            self.message(title, "Could not start bootle: %s" % err.strerror)
            return
        self.expert_nb.set_current_page(self.log_page)

    def on_import_rules(self):
        if self.proc is not None:
            return
        if self.mock:
            self.message("Demo mode", "Rule import is off with mock drives.")
            return
        dlg = Gtk.FileChooserDialog(title="Choose the folder with signed rule files", transient_for=self,
                                    action=Gtk.FileChooserAction.SELECT_FOLDER)
        dlg.add_buttons("Cancel", Gtk.ResponseType.CANCEL, "Import", Gtk.ResponseType.OK)
        src = dlg.get_filename() if dlg.run() == Gtk.ResponseType.OK else None
        dlg.destroy()
        if not src:
            return
        args = core.build_import_rules_args(self.bootle, src, self.storage["mount_point"]
                                            if self.storage_unlocked() else None)

        def work():
            r = subprocess.run(args, capture_output=True, text=True, errors="replace", timeout=120,
                               cwd=self._bootle_cwd, stdin=subprocess.DEVNULL)
            return r

        def done(res):
            if isinstance(res, Exception):
                self.message("Rule import failed", "Could not run bootle: %s" % res)
            elif res.returncode != 0:
                self.message("Rule import failed", core.import_rules_error(res.returncode, res.stdout, res.stderr))
            else:
                self.message("Rules imported", (res.stdout + res.stderr).strip()[-4000:]
                             or "Ed25519-verified rule files imported.")
        in_thread(work, done)

    def on_bodyfile_done(self, rc, title, path):
        """bootle exits non-zero when the scan finds threats, so offer the timeline whenever a bodyfile was written."""
        self.on_tool_done(rc, title)
        try:
            written = not self.cancelled and os.path.getsize(path) > 0
        except OSError:
            written = False
        if written and self.confirm("Open the timeline?", "The bodyfile is saved at %s. Open it in the Timeline "
                                    "Viewer (mactime)?" % path):
            self.on_view_timeline(path)
        return False

    def pick_path(self, title, folder=False, name=None):
        """File chooser starting in output_dir() (USB storage when unlocked); name set -> save a new file,
        folder -> pick a folder, neither -> open an existing file."""
        action = Gtk.FileChooserAction.SELECT_FOLDER if folder else \
            Gtk.FileChooserAction.SAVE if name else Gtk.FileChooserAction.OPEN
        dlg = Gtk.FileChooserDialog(title=title, transient_for=self, action=action)
        dlg.add_buttons("Cancel", Gtk.ResponseType.CANCEL, "Select", Gtk.ResponseType.OK)
        if name:
            dlg.set_do_overwrite_confirmation(True)
            dlg.set_current_name(name)
        if action != Gtk.FileChooserAction.OPEN or self.storage_unlocked() or self.opts.report_dir:
            start = self.opts.report_dir if (action == Gtk.FileChooserAction.OPEN and self.opts.report_dir
                                             and os.path.isdir(self.opts.report_dir)) else self.output_dir()
            dlg.set_current_folder(start)
        path = dlg.get_filename() if dlg.run() == Gtk.ResponseType.OK else None
        dlg.destroy()
        return path

    # ---------- screenshot ----------
    def on_screenshot(self):
        """Capture the screen, a window or a region to a PNG in USB storage (RAM when locked), hashed."""
        self.refresh_storage()
        usb_dir = core.default_screenshot_dir(self.storage["mount_point"] or "/persistence") \
            if self.storage_unlocked() else core.SCREENSHOT_RAM_DIR
        state = {"dir": usb_dir}
        dlg, area = self.make_dialog("Take Screenshot", size=(460, 280), spacing=8, border=16)
        grid = Gtk.Grid(column_spacing=12, row_spacing=8)
        mode = combo((("fullscreen", "Full Screen"), ("window", "Active Window"), ("region", "Select Region")),
                     name="Capture mode", hexpand=True)
        grid.attach(label("Capture", css="muted"), 0, 0, 1, 1)
        grid.attach(mode, 1, 0, 2, 1)
        wait = Gtk.CheckButton(label="Wait 5 seconds before capture")
        grid.attach(wait, 1, 1, 2, 1)
        where = label("", css="mono", wrap=True, selectable=True)
        where.set_hexpand(True)
        note = label("", css="muted", wrap=True)
        choose = button("Choose Folder...", lambda: pick())
        grid.attach(label("Save to", css="muted"), 0, 2, 1, 1)
        grid.attach(where, 1, 2, 1, 1)
        grid.attach(choose, 2, 2, 1, 1)
        grid.attach(note, 1, 3, 2, 1)
        area.add(grid)

        def show_dir():
            d = state["dir"]
            usb = d == usb_dir and d != core.SCREENSHOT_RAM_DIR
            where.set_text("USB Storage (%s)" % d if usb else d)
            note.set_text("RAM only \u2014 unlock USB Storage to keep across reboots"
                          if d == core.SCREENSHOT_RAM_DIR else "")

        def pick():
            d = self.pick_path("Screenshot folder", folder=True)
            if d:
                state["dir"] = d
                show_dir()
        show_dir()
        dlg.add_button("Cancel", Gtk.ResponseType.CANCEL)
        dlg.add_button("Capture", Gtk.ResponseType.OK).get_style_context().add_class("primary")
        dlg.set_default_response(Gtk.ResponseType.OK)
        # destroyed before capture, so the dialog is not in the picture
        resp, (mode_id, delay) = self.run_dialog(dlg, lambda: (mode.get_active_id(), 5 if wait.get_active() else 0))
        if resp != Gtk.ResponseType.OK:
            return
        target = self.current_target()
        dest = state["dir"]
        try:
            core.validate_output_path(dest, target, self.scan_dir)  # never mkdir on the evidence
            os.makedirs(dest, exist_ok=True)
            args = core.build_screenshot_args(os.path.join(dest, core.screenshot_filename()), mode_id, delay,
                                              target_dev=target, scan_dir=self.scan_dir)
        except (ValueError, OSError) as e:
            self.message("Screenshot not taken", str(e))
            return
        out = args[-1]

        def capture():
            return subprocess.run(args, stdin=subprocess.DEVNULL, capture_output=True, timeout=delay + 600)

        def start():
            in_thread(capture, lambda res: self.on_screenshot_done(res, out))
            return False
        GLib.timeout_add(150 if delay == 0 else 1, start)  # let GTK unmap the dialog first

    def on_screenshot_done(self, res, out):
        if isinstance(res, Exception) or not os.path.isfile(out):
            err = str(res) if isinstance(res, Exception) else \
                (res.stderr.decode("utf-8", errors="replace").strip() or "capture cancelled, no file written")
            self.append_log("[bootle-gui] screenshot not saved: %s\n" % err)
            self.message("Screenshot not saved", err[:500])
            return
        try:
            digest = core.sha256_file(out)
        except OSError as e:
            self.message("Screenshot unreadable", str(e))
            return
        self.append_log("[bootle-gui] screenshot %s sha256 %s\n" % (out, digest))
        dlg, area = self.make_dialog("Screenshot saved", ("Open Folder", 1, "Close", Gtk.ResponseType.CLOSE),
                                     spacing=8, border=16)
        area.add(label("Screenshot saved", css="heading"))
        area.add(kv_grid((("File", out), ("SHA-256", digest)))[0])
        if self.run_dialog(dlg) == 1:
            self.open_folder(os.path.dirname(out))

    def save_text_artifact(self, title, default_name, text):
        """Save a text/Markdown summary into USB storage (or a user-chosen folder), never to a suspect disk."""
        path = self.pick_path(title, name=default_name)
        if not path:
            return
        target = self.current_target()
        try:
            dest, digest = core.write_report_text(path, text, target_dev=target, scan_dir=self.scan_dir)
            self.message(title, "Saved to %s\n\nSHA-256: %s" % (dest, digest))
        except ValueError as e:
            self.message("Cannot save file", str(e))
        except OSError as e:
            self.message("Cannot save file", "Could not write %s: %s" % (path, e.strerror))

    # ---------- binary inspector ----------
    def on_inspect_local(self, path=None):
        """--inspect, the header button and Case & Tools: bootle reads the file the user named, read-only."""
        path = path or self.pick_path("Choose a file or disk image to inspect")
        if not path:
            return
        try:
            args = core.build_inspect_file_args(self.bootle, path)
        except ValueError as e:
            self.message("Cannot inspect file", str(e))
            return

        def done(res):
            if isinstance(res, Exception):
                self.message("Cannot inspect file", str(res))
            else:
                self.show_inspector(res, os.path.abspath(path))
        in_thread(lambda: run_inspect(self.bootle, args), done)

    def show_inspector(self, ins, local_path=None):
        Inspector(self, ins, local_path).run()

    # ---------- compare reports ----------
    def on_compare_reports(self):
        """The current report against an earlier one; with no scan yet, two saved reports."""
        try:
            if self.report is not None and self.has_report_files():
                path = self.pick_path("Choose an earlier case report (case_*.json)")
                if not path:
                    return
                old, new = core.load_report_file(path), self.report
            else:
                path = self.pick_path("Choose the earlier case report (case_*.json)")
                if not path:
                    return
                old = core.load_report_file(path)
                path = self.pick_path("Choose the later case report (case_*.json)")
                if not path:
                    return
                new = core.load_report_file(path)
        except ValueError as e:
            self.message("Cannot compare reports", str(e))
            return
        self.show_compare(core.diff_reports(old, new))

    def show_compare(self, d):
        dlg, area = self.make_dialog("Compare Case Reports", ("Close", Gtk.ResponseType.CLOSE), (900, 600))
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=10, margin=12)
        top = Gtk.Box(spacing=12)
        top.pack_start(label("Earlier: %s  %s\nLater:   %s  %s" % (
            d["old_case_id"] or "-", d["old_time"], d["new_case_id"] or "-", d["new_time"]), css="muted mono",
            selectable=True), True, True, 0)
        default_name = "diff_%s_vs_%s.md" % (core.safe_filename_stem(d["old_case_id"], "earlier"),
                                             core.safe_filename_stem(d["new_case_id"], "later"))
        top.pack_end(button("Save Diff...", lambda: self.save_text_artifact("Save Report Comparison", default_name,
                                                                            core.format_diff_report(d))),
                     False, False, 0)
        box.pack_start(top, False, False, 0)
        strip = Gtk.Box(spacing=8, homogeneous=True)
        strip.get_style_context().add_class("diff-strip")
        verdict = "%s → %s" % (d["old_verdict"], d["new_verdict"]) if d["verdict_changed"] else \
            "%s (unchanged)" % d["new_verdict"]
        disk = {None: ("Not compared", "muted"), False: ("Unchanged", "ok"), True: ("CHANGED", "bad")}[d["disk_changed"]]
        added, removed = len(d["added_findings"]), len(d["removed_findings"])
        for title, value, tone in (
                ("Verdict", verdict, "warn" if d["verdict_changed"] else "text"),
                ("Disk first 1 MiB", disk[0], disk[1]),
                ("Findings", "+%d new   -%d resolved   %d unchanged" % (added, removed, d["unchanged_count"]),
                 "bad" if added else "ok" if removed else "text")):
            cell = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=2)
            cell.get_style_context().add_class("diff-cell")
            cell.pack_start(label(title, css="muted"), False, False, 0)
            cell.pack_start(label(value, css="diff-value tone-" + tone, wrap=True, selectable=True), False, False, 0)
            strip.pack_start(cell, True, True, 0)
        box.pack_start(strip, False, False, 0)
        nb = Gtk.Notebook()
        for title, findings in (("New Findings", d["added_findings"]), ("Resolved Findings", d["removed_findings"])):
            store = Gtk.ListStore(str, str, str, str, str)  # severity, colour, finding, rule, where
            for f in findings:
                store.append([f["severity"], SEV_COLOURS[f["severity"]], f["name"] or f["rule"], f["rule"], f["where"]])
            nb.append_page(make_table(store, (("Severity", 0, 1), ("Finding", 2, None), ("Rule", 3, None),
                                              ("Detail", 4, None)), 200),
                           Gtk.Label(label="%s (%d)" % (title, len(findings))))
        store = Gtk.ListStore(str, str, str, str, str, str)  # check, before, colour, after, colour, detail
        for c in d["firmware_changes"]:
            old, new = c["old_status"] or "not checked", c["new_status"] or "not checked"
            store.append([c["name"], old, STATUS_COLOURS.get(old, "#8b949e"), new, STATUS_COLOURS.get(new, "#8b949e"),
                          c["new_detail"] or c["old_detail"]])
        nb.append_page(make_table(store, (("Host firmware check", 0, None), ("Before", 1, 2), ("After", 3, 4),
                                          ("Detail", 5, None)), 200),
                       Gtk.Label(label="Firmware Changes (%d)" % len(d["firmware_changes"])))
        box.pack_start(nb, True, True, 0)
        area.pack_start(box, True, True, 0)
        self.run_dialog(dlg)

    # ---------- timeline viewer ----------
    def on_view_timeline(self, path=None):
        path = path or self.pick_path("Choose a bodyfile (from Timeline Bodyfile)")
        if not path:
            return
        try:
            args = core.build_mactime_args(path)
        except ValueError as e:
            self.message("Cannot open the timeline", str(e))
            return

        def work():
            with tempfile.TemporaryFile() as err:
                proc = subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=err)
                rows, truncated = core.parse_mactime_stream(proc.stdout)
                if truncated:
                    proc.terminate()
                proc.stdout.close()
                try:
                    rc = proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    rc = proc.wait()
                if rc != 0 and not truncated and not rows:
                    err.seek(0)
                    msg = err.read(4096).decode(errors="replace").strip()[-600:]
                    raise core.BootleDataError(msg or "mactime exited with status %d" % rc)
            return rows, truncated

        def done(res):
            if isinstance(res, Exception):
                self.message("Cannot open the timeline", str(res))
            else:
                self.show_timeline(path, *res)
        in_thread(work, done)

    def show_timeline(self, path, rows, truncated):
        dlg, area = self.make_dialog("Filesystem Timeline: %s" % os.path.basename(path),
                                     ("Close", Gtk.ResponseType.CLOSE), (1040, 620))
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8, margin=12)
        top = Gtk.Box(spacing=8)
        search = Gtk.SearchEntry(placeholder_text="File / date")
        search.get_accessible().set_name("Filter timeline")
        top.pack_start(search, True, True, 0)
        macb = combo((("", "All"), ("m", "Modified"), ("a", "Accessed"), ("c", "Changed"), ("b", "Born")),
                      tip="Only rows where this time is set (MACB)")
        top.pack_start(macb, False, False, 0)
        shown = []
        top.pack_start(button("Save CSV...", lambda: self.save_timeline_csv(shown), "Save the rows shown as CSV"),
                       False, False, 0)
        box.pack_start(top, False, False, 0)
        count = label(css="muted", wrap=True)
        box.pack_start(count, False, False, 0)
        store = Gtk.ListStore(str, str, str, str, str)
        sw = make_table(store, [(t, i, None) for i, t in enumerate(("Date", "Size", "MACB", "Mode", "File"))],
                        min_height=None, mono=True, vexpand=True)
        tv = sw.get_child()

        def fill(*_):
            shown[:] = core.filter_timeline_rows(rows, search.get_text(), macb.get_active_id() or "")
            refill_store(tv, store, ([r["date"], r["size"], r["macb"], r["mode"], r["file"]] for r in shown))
            count.set_text("%d of %d rows%s" % (len(shown), len(rows), (
                "; only the first %d timeline rows are loaded, use mactime in a terminal for the rest"
                % len(rows)) if truncated else ""))
        search.connect("search-changed", fill)
        macb.connect("changed", fill)
        fill()
        box.pack_start(sw, True, True, 0)
        area.pack_start(box, True, True, 0)
        self.run_dialog(dlg)

    def save_timeline_csv(self, rows):
        path = self.pick_path("Save timeline CSV", name="timeline.csv")
        if not path:
            return
        try:
            # O_NOFOLLOW + 0600: a symlink swapped in after the chooser cannot redirect the write
            core.write_report_text(path, core.timeline_csv_text(rows), target_dev=self.current_target(),
                                   scan_dir=self.scan_dir)
        except ValueError as e:
            self.message("Cannot save the timeline", str(e))
        except OSError as e:
            self.message("Cannot save the timeline", "Could not write %s: %s" % (path, e.strerror))

    # ---------- disk health ----------
    def on_disk_health(self, dev=None):
        if self.mock:
            self.message("Demo mode", "Disk health is off with mock drives: there is no real disk to read.")
            return
        if dev is None:
            dev = self.current_target()
            if not dev:
                self.message("Disk Health", "Pick a drive in step 1 first; SMART health is read from a device.")
                return
        try:
            args = core.build_disk_health_args(dev)
        except ValueError as e:
            self.message("Disk Health", "%s\n\nHardware Health Map (block map) does not need smartctl." % e)
            return

        def work():
            r = subprocess.run(args, stdin=subprocess.DEVNULL, capture_output=True, timeout=60)
            text = r.stdout[:core.SMART_MAX_TEXT].decode("utf-8", errors="replace")
            summary = core.parse_smart_summary(text)
            err = core.disk_health_error(args, r.returncode, summary)
            if err:
                tail = (text + r.stderr[:4096].decode(errors="replace")).strip()[-600:]
                raise core.BootleDataError(err + ("\n\n" + tail if tail else ""))
            return text, summary, r.returncode

        def done(res):
            if isinstance(res, Exception):
                self.message("Disk Health", str(res))
            else:
                self.show_disk_health(args, *res)
        in_thread(work, done)

    def show_disk_health(self, args, text, s, rc):
        dlg, area = self.make_dialog("Disk Health (Read-Only)", ("Block Map...", MAP_RESPONSE,
                                                                 "Close", Gtk.ResponseType.CLOSE), (820, 560))
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=10, margin=12)
        head = Gtk.Box(spacing=12)
        badge = label(s["health"], css="health-badge health-" + s["health"].lower())
        head.pack_start(badge, False, False, 0)
        note = "SMART overall health of %s, read with %s" % (args[-1], os.path.basename(args[0]))
        if rc:
            note += " (exit status %d: the drive reports warnings, see the raw output)" % rc
        head.pack_start(label(note, css="muted", wrap=True), True, True, 0)
        default_name = "smart_%s.txt" % core.safe_filename_stem(args[-1], "disk")
        head.pack_end(button("Save Report...", lambda: self.save_text_artifact(
            "Save Disk Health Report", default_name, core.format_smart_report(args, s, text, rc))), False, False, 0)
        box.pack_start(head, False, False, 0)
        wear = " / ".join(v for v in (s["media_errors"], s["percentage_used"] and s["percentage_used"] + " used") if v)
        sectors = " / ".join(v or "-" for v in (s["reallocated_sectors"], s["pending_sectors"])) \
            if s["reallocated_sectors"] or s["pending_sectors"] else ""
        box.pack_start(kv_grid([(key, value or "-") for key, value in (
            ("Device", args[-1]), ("Model", s["model"]), ("Serial", s["serial"]),
            ("Temperature", s["temperature"]), ("Power-On Hours", s["power_on_hours"]),
            ("Reallocated / Pending Sectors", sectors), ("Media Errors / Wear", wear))])[0], False, False, 0)
        exp = Gtk.Expander(label="Raw SMART Output")
        raw = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=6)
        tv = log_view("$ %s\n%s" % (" ".join(args), text), cursor_visible=False, left_margin=8, top_margin=8)
        raw.pack_start(scrolled(tv, min_height=140, vexpand=True), True, True, 0)
        raw.pack_start(button("Copy", lambda: self.copy(text)), False, False, 0)
        exp.add(raw)
        box.pack_start(exp, True, True, 0)
        area.pack_start(box, True, True, 0)
        if self.run_dialog(dlg) == MAP_RESPONSE:
            self.on_health_map(args[-1])

    def on_health_map(self, dev=None):
        """Storage + RAM block maps; works without smartctl, and the RAM tab needs no drive."""
        if dev is None:
            dev = self.current_target() or ("/dev/sda" if self.mock else None)
        if dev is not None and not core.is_safe_dev(dev):
            dev = None
        dlg, area = self.make_dialog("Hardware Health Map (Read-Only)", ("Close", Gtk.ResponseType.CLOSE), (860, 720))
        nb = Gtk.Notebook()
        panels = (HealthMapPanel(self, "disk", dev), HealthMapPanel(self, "ram"))
        nb.append_page(panels[0], Gtk.Label(label="Storage Block Map (ROM/Disk)"))
        nb.append_page(panels[1], Gtk.Label(label="RAM Block Map"))
        area.pack_start(nb, True, True, 0)
        self.run_dialog(dlg, lambda: [p.close() for p in panels])  # stop the runs before the widgets go

    def append_log(self, text):
        buf = self.log_buf
        buf.insert(buf.get_end_iter(), text)
        if buf.get_line_count() > MAX_LOG_LINES + 500:
            buf.delete(buf.get_start_iter(), buf.get_iter_at_line(buf.get_line_count() - MAX_LOG_LINES))
        self.log_view.scroll_to_mark(self._log_end, 0.0, False, 0, 0)

    def on_mode_toggled(self, _btn):
        expert = self.expert_btn.get_active()
        if expert and self.expert_box.get_no_show_all():
            self.expert_box.set_no_show_all(False)
            self.expert_box.show_all()
            self.expert_fw.set_no_show_all(False)
        self.expert_box.set_visible(expert)
        self.expert_fw.set_visible(expert)

    def on_shell(self):
        argv = core.build_terminal_args(None)
        if not argv or not spawn(argv):
            self.message("No terminal", "No terminal emulator is installed (xfce4-terminal, x-terminal-emulator "
                         "or xterm). Press Ctrl+Alt+F2 for a text console.")

    # ---------- report view ----------
    def refresh_report_view(self):
        key, title, text, counts = core.verdict_display(self.report)
        set_classes(self.banner, "banner-", key)
        self.banner_title.set_text(title)
        self.banner_text.set_text(text)
        meta = (self.report or {}).get("metadata", {})
        if self.report:
            target = meta.get("target_disk")
            self.banner_counts.set_text(counts + ("   |   Target: " + target if target else ""))
            state, pill = core.fingerprint_status(meta.get("target_first_mib_sha256_before"),
                                                  meta.get("target_first_mib_sha256_after"))
            set_classes(self.fp_pill, "pill-", state)
            self.fp_pill.set_text(pill)
            self.fp_pill.show()
        else:
            self.banner_counts.set_text("Bootle never writes to the drive it scans.")
            self.fp_pill.hide()

        findings = (self.report or {}).get("findings", [])
        indexed = sorted(enumerate(findings),
                         key=lambda pair: core.SEVERITY_RANK.get(pair[1].get("severity"), len(core.SEVERITIES)))
        refill_store(self.tree, self.store, ([f["severity"], SEV_COLOURS[f["severity"]], f["name"] or f["rule"],
                                              f["where"], f["engine"], i] for i, f in indexed), self.findings_filter)
        counts = core.filter_counts(findings)
        names = {"all": "All", "high": "Critical & High", "medium": "Medium", "low": "Low"}
        for k, b in self.filter_btns.items():
            b.set_label("%s (%d)" % (names[k], counts[k]))
        self.show_finding(None)

        self.mod_store.clear()
        for m in (self.report or {}).get("modules", []):
            self.mod_store.append([m["name"], m["status"], STATUS_COLOURS.get(m["status"], "#8b949e"),
                                   str(m["threats"]), m["note"]])
        self.fw_store.clear()
        fw = (self.report or {}).get("firmware")
        if fw:
            self.fw_label.set_text("Host firmware (the machine running Bootle, %s boot)" %
                                   ("UEFI" if fw["uefi_boot"] else "legacy BIOS"))
            for c in fw["checks"]:
                self.fw_store.append([c["name"], c["result"], STATUS_COLOURS.get(c["result"], "#8b949e"),
                                      c["detail"]])
        else:
            self.fw_label.set_text("Host firmware: not checked in this scan.")
        self.refresh_evidence()
        self.inspect_btn.set_visible(bool(self.inspect))
        if self.inspect:
            self.inspect_btn.set_tooltip_text("The first flagged file Bootle captured: %s" % self.inspect["path"])
        self.refresh_export_buttons()

    # ---------- header actions ----------
    def on_tui(self):
        argv = core.build_tui_args(self.bootle, self.mock, expert=self.expert_btn.get_active())
        if not argv or not spawn(argv):
            self.message("No terminal", "No terminal emulator is installed. Press Ctrl+Alt+F2 and run:\n\n"
                         "    %s%s" % (self.bootle, " -m" if self.mock else ""))

    def on_screensaver_toggled(self, btn):
        self.screensaver_enabled = btn.get_active()
        self._last_activity = time.monotonic()
        self.append_log("Idle screensaver %s.\n" % ("enabled" if self.screensaver_enabled else "disabled"))

    def _note_activity(self, *_):
        self._last_activity = time.monotonic()
        return False

    def _check_screensaver_idle(self):
        now = time.monotonic()
        try:  # pointer moves anywhere on the desktop count as activity, not only over this window
            _scr, x, y = Gdk.Display.get_default().get_default_seat().get_pointer().get_position()
            if (x, y) != self._last_pointer:
                self._last_pointer = (x, y)
                self._last_activity = now
        except (AttributeError, TypeError):
            pass
        if self._screensaver_proc is not None:
            if self._screensaver_proc.poll() is None:
                return True
            self._screensaver_proc = None
            self._last_activity = now
        if self.screensaver_enabled and self.proc is None and now - self._last_activity >= self._screensaver_idle_sec:
            sibling = os.path.join(os.path.dirname(os.path.abspath(self.bootle)), "bootle-screensaver")
            argv = core.build_screensaver_args(sibling)
            try:
                if argv:
                    self._screensaver_proc = subprocess.Popen(argv, stdin=subprocess.DEVNULL,
                                                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            except OSError:
                pass
            self._last_activity = now  # missing screensaver or terminal: retry after another idle period
        return True

    def _stop_screensaver(self, *_):
        if self._screensaver_proc is not None and self._screensaver_proc.poll() is None:
            self._screensaver_proc.terminate()

    def on_help(self):
        dlg, area = self.make_dialog("Bootle help", ("Close", Gtk.ResponseType.CLOSE), (620, 460))
        nb = Gtk.Notebook()
        for title, text in HELP_PAGES:
            lab = Gtk.Label(xalign=0, yalign=0, margin=16)
            lab.set_markup(text)
            lab.set_line_wrap(True)
            nb.append_page(scrolled(lab, hscroll=False), Gtk.Label(label=title))
        area.pack_start(nb, True, True, 0)
        self.run_dialog(dlg)

    def on_power(self):
        dlg, area = self.make_dialog("Exit Bootle", spacing=8, border=16)
        area.add(label("What would you like to do?", css="heading"))
        if self.mock:
            area.add(label("Demo mode: Reboot and Power Off are disabled so a test run cannot turn off this "
                           "computer.", css="muted", wrap=True))
        actions = (("Close GUI", "close", None), ("Switch to TUI", "tui", None),
                   ("Reboot", "reboot", "danger"), ("Power Off", "poweroff", "danger"))
        for i, (text, key, css) in enumerate(actions):
            off = key in ("reboot", "poweroff") and core.power_args(key, self.mock) is None
            area.add(button(text, lambda i=i: dlg.response(i), "Disabled in --mock-drives mode" if off else None,
                            css, sensitive=not off))
        lock = Gtk.CheckButton(label="Lock USB storage first (not for Switch to TUI)")
        if self.storage_unlocked():
            lock.set_active(self.proc is None)
            lock.set_sensitive(self.proc is None)
            area.add(lock)
        dlg.add_buttons("Cancel", Gtk.ResponseType.CANCEL)
        resp, want_lock = self.run_dialog(dlg, lambda: self.storage_unlocked() and lock.get_active())
        if resp < 0:
            return
        key = actions[resp][1]
        if key == "close":
            if want_lock:
                self.lock_storage_now()
            self.close()
        elif key == "tui":
            self.on_tui()
        else:
            argv = core.power_args(key, self.mock)
            verb = "restart" if key == "reboot" else "turn off"
            if argv and self.confirm("%s this computer?" % verb.capitalize(),
                                     "Save the report first. Unsaved scan results are lost."):
                if self.proc is not None:
                    self.on_cancel()
                elif want_lock:
                    self.lock_storage_now()
                try:
                    # negative: killed by a signal, i.e. the shutdown is already under way
                    ok = subprocess.run(argv, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                        stderr=subprocess.DEVNULL, timeout=30).returncode <= 0
                except (OSError, subprocess.TimeoutExpired):
                    ok = False
                if not ok and not self.mock:  # systemctl lives on the squashfs: EIO once the backed USB is pulled
                    try:
                        core.kernel_power_fallback(key)
                    except OSError as e:
                        self.message("Could not %s" % verb, str(e))

    def lock_storage_now(self):
        """Lock BOOTLE_DATA before leaving; waits, since a power-off right after must not race the unmount."""
        try:
            r = subprocess.run(core.build_storage_args(self.bootle, "lock"), input=b"", capture_output=True,
                               timeout=60, cwd=self._bootle_cwd)
            err = r.stderr.decode(errors="replace").strip()[-600:] if r.returncode else ""
        except (OSError, subprocess.TimeoutExpired) as e:
            err = str(e)
        if err:
            self.message("Could not lock USB storage", err)

    # ---------- shortcuts & helpers ----------
    def build_accels(self):
        acc = Gtk.AccelGroup()
        self.add_accel_group(acc)
        ctrl = Gdk.ModifierType.CONTROL_MASK
        binds = (("F5", 0, self.on_scan), ("F6", 0, self.on_export), ("F1", 0, self.on_help),
                 ("F4", 0, self.on_storage),
                 ("s", ctrl | Gdk.ModifierType.SHIFT_MASK, self.on_screenshot), ("Print", 0, self.on_screenshot),
                 ("F9", 0, lambda: self.screensaver_check.set_active(not self.screensaver_check.get_active())),
                 ("f", ctrl, self.search.grab_focus),
                 ("e", ctrl, lambda: self.expert_btn.set_active(not self.expert_btn.get_active())),
                 ("q", ctrl, self.close))
        for key, mods, fn in binds:
            acc.connect(Gdk.keyval_from_name(key), mods, 0, lambda *_a, fn=fn: fn() or True)

    def copy(self, text):
        if text and text != "-":
            Gtk.Clipboard.get(Gdk.SELECTION_CLIPBOARD).set_text(text, -1)

    def _alert(self, title, text, kind, buttons):
        dlg = Gtk.MessageDialog(transient_for=self, modal=True, message_type=kind, buttons=buttons, text=title)
        dlg.format_secondary_text(text)
        resp = dlg.run()
        dlg.destroy()
        return resp

    def message(self, title, text):
        self._alert(title, text, Gtk.MessageType.INFO, Gtk.ButtonsType.OK)

    def confirm(self, title, text):
        return self._alert(title, text, Gtk.MessageType.WARNING, Gtk.ButtonsType.OK_CANCEL) == Gtk.ResponseType.OK


def _run_bootle_json(args, cwd, stdin=None):
    """Run bootle (off the GTK thread) and return its stdout; a failure raises BootleDataError with its stderr."""
    r = subprocess.run(args, input=stdin, stdin=None if stdin is not None else subprocess.DEVNULL,
                       capture_output=True, timeout=120, cwd=cwd)
    if r.returncode != 0:
        err = r.stderr.decode(errors="replace").strip()[-600:]
        raise core.BootleDataError(err or "bootle exited with status %d" % r.returncode)
    return r.stdout


def run_inspect(bootle, args):
    """Run bootle --inspect-file (off the GTK thread) and parse its JSON."""
    return core.parse_inspect(_run_bootle_json(args, core.bootle_cwd(bootle)))


class Inspector:
    """Binary Inspector: Map | Hex | Disasm | Strings over one 256 KiB sample, all decoded in memory.

    local_path is a file the user picked (--inspect, Inspect Local File). Only then do other pages load, through
    `bootle --inspect-file <local_path> --inspect-offset <n>`; it is never taken from ins["path"], so a sample a
    scan captured never makes anything read the suspect disk again.
    """
    MAP, HEX, DISASM, STRINGS = range(4)

    def __init__(self, win, ins, local_path=None):
        self.win, self.first, self.ins, self.local_path = win, ins, ins, local_path
        self.matches, self.match_i, self.match_key = [], -1, None
        self._dirty = {"hex": True, "disasm": True, "strings": True}
        self._str_rows = None
        self._last_rel = None
        self._active_span = None
        self._disasm_target = ins["sample_offset"]
        self.dlg, area = win.make_dialog("Binary Inspector: %s" % (os.path.basename(ins["path"]) or "sample"),
                                         size=(1020, 680), modal=False)
        save_btn = self.dlg.add_button("Save Summary...", Gtk.ResponseType.NONE)
        default_name = "inspect_%s.md" % core.safe_filename_stem(ins["path"], "sample")
        save_btn.connect("clicked", lambda *_: win.save_text_artifact("Save Inspector Summary", default_name,
                                                                      core.format_inspect_report(self.first)))
        self.dlg.add_buttons("Close", Gtk.ResponseType.CLOSE)
        self.dlg.connect("response", lambda d, r: d.destroy() if r != Gtk.ResponseType.NONE else None)
        self.nb = Gtk.Notebook()
        self.nb.get_style_context().add_class("inspector")
        for build, title in ((self.build_map, "Map"), (self.build_hex, "Hex"), (self.build_disasm, "Disasm"),
                             (self.build_strings, "Strings")):
            self.nb.append_page(build(), Gtk.Label(label=title))
        self.nb.connect("switch-page", self.on_switch_page)
        area.pack_start(self.nb, True, True, 0)
        self.show_page()

    def run(self):
        self.dlg.show_all()
        self.disasm_banner.set_visible(bool(self.disasm_banner.get_text()))

    # ----- paging -----
    def pageable(self):
        return bool(self.local_path) and self.first["file_size"] > core.INSPECT_MAX_BYTES

    def in_page(self, abs_off):
        return 0 <= abs_off - self.ins["sample_offset"] < len(self.ins["data"])

    def update_page_label(self):
        so, n = self.ins["sample_offset"], len(self.ins["data"])
        text = "0x%08x – 0x%08x of %d bytes" % (so, so + max(0, n - 1), self.first["file_size"])
        self.page_lab.set_text(text)
        self.range_lab.set_text(text)

    def load_page(self, offset, then=None):
        """Fetch the 256 KiB page at offset from bootle; then() runs once it is shown."""
        try:
            args = core.build_inspect_file_args(self.win.bootle, self.local_path, offset)
        except ValueError as e:
            self.win.message("Cannot load page", str(e))
            return
        self.page_lab.set_text("Loading 0x%08x..." % offset)

        def done(res):
            if isinstance(res, Exception):
                self.win.message("Cannot load page", str(res))
                self.update_page_label()
                return
            self.ins = res
            self.show_page()
            if then:
                then()
        in_thread(lambda: run_inspect(self.win.bootle, args), done)

    def reach(self, abs_off, then):
        """then() once abs_off is in the shown page, loading its page first when it can."""
        if self.in_page(abs_off):
            then()
        elif self.local_path and 0 <= abs_off < self.first["file_size"]:
            self.load_page(core.page_offset_for(abs_off), then)
        else:
            self.win.message("Offset not captured", "0x%x is outside the %s Bootle captured%s." % (
                abs_off, core.human_size(len(self.ins["data"])),
                "" if self.local_path else "; open the file with Inspect Local File to page through all of it"))

    def on_switch_page(self, _nb, _page, page_num):
        self.ensure_tab(page_num)

    def ensure_tab(self, page_num, goto_zero=True):
        if page_num == self.HEX and self._dirty["hex"]:
            ins = self.ins
            self._dirty["hex"] = False
            self._active_span = None
            self._last_rel = None
            self.buf.set_text("\n".join(core.format_hex_lines(ins["data"], base_offset=ins["sample_offset"]))
                              or "No bytes captured.")
            if goto_zero:
                self.goto_rel(0)
        elif page_num == self.DISASM and self._dirty["disasm"]:
            self._dirty["disasm"] = False
            self.disassemble(self._disasm_target)
        elif page_num == self.STRINGS and self._dirty["strings"]:
            self._dirty["strings"] = False
            self.fill_strings()

    def show_page(self):
        """Update header/map for the current page; Hex, Disasm and Strings populate lazily when opened."""
        ins = self.ins
        so, n = ins["sample_offset"], len(ins["data"])
        self.addr_w = core.hex_addr_width(so, n)
        self.update_page_label()
        for b in (self.prev_btn, self.next_btn, self.page_lab):
            b.set_visible(self.pageable())
            b.set_no_show_all(not self.pageable())
        self.prev_btn.set_sensitive(so > 0)
        self.next_btn.set_sensitive(so + core.INSPECT_MAX_BYTES < self.first["file_size"])
        self.matches, self.match_i, self.match_key = [], -1, None
        self.match_lab.set_text("")
        self._str_rows = None
        self._last_rel = None
        self._active_span = None
        self._dirty = {"hex": True, "disasm": True, "strings": True}
        self.fill_strip()
        entry = self.first["entry_offset"]
        self._disasm_target = entry if entry >= 0 and self.in_page(entry) else so
        self.dis_entry.set_text("0x%x" % self._disasm_target)
        self.ensure_tab(self.nb.get_current_page())

    # ----- Map -----
    def build_map(self):
        ins = self.first
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=10, margin=12)
        size = "%s, %d bytes (%s hashed)" % (core.human_size(ins["file_size"]), ins["file_size"],
                                             core.human_size(ins["hashed_len"]))
        entry = "0x%x" % ins["entry_offset"] if ins["entry_offset"] >= 0 else "unknown"
        rows = [("Path", ins["path"] or "-"), ("Format", ins["format"]), ("Arch", ins["arch"] or "unknown"),
                ("Entry offset", entry), ("File size", size), ("Page", ""), ("SHA-256", ins["sha256"] or "-"),
                ("MD5", ins["md5"] or "-")]
        if ins["signer"]:
            rows.append(("Signer", ins["signer"] + "  (as written, not verified)"))
        grid, vals = kv_grid(rows)
        for r, ((key, value), v) in enumerate(zip(rows, vals)):
            if key == "Page":
                self.range_lab = v
            if key in ("SHA-256", "MD5") and value != "-":
                grid.attach(button("Copy", lambda v=value: self.win.copy(v)), 2, r, 1, 1)
            if key == "Entry offset" and ins["entry_offset"] >= 0:
                grid.attach(button("Disassemble Entry", self.on_entry), 2, r, 1, 1)
        box.pack_start(grid, False, False, 0)

        self.ent_head = label(css="heading")
        box.pack_start(self.ent_head, False, False, 0)
        self.strip = Gtk.Box(spacing=1, homogeneous=True)
        box.pack_start(self.strip, False, False, 0)
        legend = Gtk.Box(spacing=6)
        for level, text in (("low", "low (< 4)"), ("mid", "mixed (4-6)"), ("high", "code or compressed (6-7.2)"),
                            ("packed", "packed or encrypted (> 7.2)")):
            legend.pack_start(label(css="ent ent-key ent-" + level), False, False, 0)
            legend.pack_start(label(text, css="muted"), False, False, 6)
        box.pack_start(legend, False, False, 0)

        box.pack_start(label("Sections and regions (%d of %d): double-click or Enter opens one in Hex" % (
            len(ins["regions"]), ins["regions_total"]), css="heading"), False, False, 0)
        store = Gtk.ListStore(str, str, str, str, str, str, str)  # name, offset, size, exec, colour, entropy, colour
        for reg in ins["regions"]:
            store.append([reg["name"] or "-", "0x%08x" % reg["offset"], core.human_size(reg["size"]),
                          "exec" if reg["exec"] else "", "#58a6ff", "%.2f" % reg["entropy"],
                          ENTROPY_COLOURS[core.entropy_level(reg["entropy"])]])
        table = make_table(store, (("Name", 0, None), ("Offset", 1, None), ("Size", 2, None),
                                   ("Exec", 3, 4), ("Entropy", 5, 6)), 160)
        table.get_child().connect("row-activated", lambda _tv, path, _c: self.jump_hex(
            ins["regions"][path.get_indices()[0]]["offset"]))
        box.pack_start(table, True, True, 0)

        if ins["imports"]:
            box.pack_start(label("Imports and symbols", css="heading"), False, False, 0)
            top = Gtk.Box(spacing=8)
            search = Gtk.SearchEntry(placeholder_text="Filter imports")
            top.pack_start(search, True, True, 0)
            count = label(css="muted")
            top.pack_end(count, False, False, 0)
            box.pack_start(top, False, False, 0)
            imp_store = Gtk.ListStore(str)
            imp = make_table(imp_store, (("DLL!Function / library / symbol", 0, None),), 160)
            imp_tv = imp.get_child()
            imports_lc = [(i, i.lower()) for i in ins["imports"]]

            def fill(*_):
                q = search.get_text().strip().lower()
                shown = [orig for orig, low in imports_lc if not q or q in low]
                refill_store(imp_tv, imp_store, ([i] for i in shown))
                count.set_text("%d of %d imports" % (len(shown), max(ins["imports_total"], len(ins["imports"]))))
            search.connect("search-changed", fill)
            fill()
            box.pack_start(imp, True, True, 0)
        return scrolled(box, hscroll=False)

    def fill_strip(self):
        ins = self.ins
        so = ins["sample_offset"]
        self.ent_head.set_text("Entropy of 0x%08x – 0x%08x, one block per %s" % (
            so, so + max(0, len(ins["data"]) - 1), core.human_size(ins["block_size"])))
        for c in self.strip.get_children():
            c.destroy()
        for i, bits in enumerate(ins["block_entropy"]):
            level = core.entropy_level(bits)
            cell = label(css="ent ent-" + level)
            cell.set_tooltip_text("0x%08x: %.2f bits/byte (%s)" % (so + i * ins["block_size"], bits, level))
            self.strip.pack_start(cell, True, True, 0)
        if not ins["block_entropy"]:
            self.strip.pack_start(label("No bytes captured.", css="muted"), False, False, 0)
        self.strip.show_all()

    # ----- Hex -----
    def build_hex(self):
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8, margin=12)
        nav = Gtk.Box(spacing=8)
        nav.pack_start(label("Go to offset:", css="muted"), False, False, 0)
        self.goto_entry = Gtk.Entry(placeholder_text="0x7c00 or 512", width_chars=14)
        self.goto_entry.connect("activate", lambda *_: self.on_goto())
        nav.pack_start(self.goto_entry, False, False, 0)
        nav.pack_start(button("Go", self.on_goto), False, False, 0)
        self.next_btn = icon_button("go-next-symbolic", "Next 256 KiB page")
        self.next_btn.connect("clicked", lambda *_: self.load_page(self.ins["sample_offset"] + core.INSPECT_MAX_BYTES))
        nav.pack_end(self.next_btn, False, False, 0)
        self.page_lab = label(css="mono muted")
        nav.pack_end(self.page_lab, False, False, 0)
        self.prev_btn = icon_button("go-previous-symbolic", "Previous 256 KiB page")
        self.prev_btn.connect("clicked", lambda *_: self.load_page(
            max(0, self.ins["sample_offset"] - core.INSPECT_MAX_BYTES)))
        nav.pack_end(self.prev_btn, False, False, 0)
        box.pack_start(nav, False, False, 0)

        find = Gtk.Box(spacing=8)
        find.pack_start(label("Find:", css="muted"), False, False, 0)
        self.find_entry = Gtk.Entry(placeholder_text="55 aa  or  text", width_chars=24)
        self.find_entry.connect("activate", lambda *_: self.on_find(1))
        find.pack_start(self.find_entry, False, False, 0)
        modes = Gtk.Box()
        modes.get_style_context().add_class("linked")
        self.hex_mode = Gtk.RadioButton(label="Hex", draw_indicator=False)
        ascii_mode = Gtk.RadioButton(label="ASCII", group=self.hex_mode, draw_indicator=False)
        self.hex_mode.set_tooltip_text("Byte pattern, like 4d 5a or 0x55,0xaa")
        ascii_mode.set_tooltip_text("Text, case-insensitive")
        modes.pack_start(self.hex_mode, False, False, 0)
        modes.pack_start(ascii_mode, False, False, 0)
        find.pack_start(modes, False, False, 0)
        for icon, tip, step in (("go-up-symbolic", "Previous match", -1), ("go-down-symbolic", "Next match", 1)):
            b = icon_button(icon, tip)
            b.connect("clicked", lambda _b, s=step: self.on_find(s))
            find.pack_start(b, False, False, 0)
        self.match_lab = label(css="muted")
        find.pack_start(self.match_lab, False, False, 0)
        box.pack_start(find, False, False, 0)

        self.hex_tv = log_view(cursor_visible=True, left_margin=12, top_margin=8)
        self.buf = self.hex_tv.get_buffer()
        self.buf.create_tag("active", background="#d29922", foreground="#0f1419")
        self.buf.connect("notify::cursor-position", lambda *_: self.on_cursor())
        box.pack_start(scrolled(self.hex_tv, vexpand=True), True, True, 0)
        bar = Gtk.Box(spacing=8)
        bar.get_style_context().add_class("data-inspector")
        self.decode_lab = label(css="mono", wrap=True, selectable=True)
        bar.pack_start(self.decode_lab, True, True, 0)
        box.pack_start(bar, False, False, 0)
        return box

    def rel_iter(self, rel, ascii_col=False):
        line, hcol, acol = core.rel_offset_to_hex_cursor(rel, self.addr_w)
        it = self.buf.get_iter_at_line(line)
        it.set_line_offset(min(acol if ascii_col else hcol, max(0, it.get_chars_in_line() - 1)))
        return it

    def goto_rel(self, rel):
        if not self.ins["data"]:
            self.on_cursor()
            return
        it = self.rel_iter(rel)
        self.buf.place_cursor(it)
        self.hex_tv.scroll_to_iter(it, 0.1, True, 0.0, 0.3)

    def jump_hex(self, abs_off):
        """Show abs_off in the Hex tab, paging to it when it lies outside this page."""
        def go():
            self.ensure_tab(self.HEX, goto_zero=False)
            self.goto_rel(abs_off - self.ins["sample_offset"])
        if self.nb.get_current_page() != self.HEX:
            self.nb.set_current_page(self.HEX)
        self.reach(abs_off, go)

    def on_goto(self):
        try:
            off = core.parse_offset(self.goto_entry.get_text())
        except ValueError as e:
            self.win.message("Cannot go to offset", str(e))
            return
        self.jump_hex(off)

    def on_cursor(self):
        data = self.ins["data"]
        if not data:
            self._last_rel = None
            self.decode_lab.set_text("No bytes captured.")
            return
        it = self.buf.get_iter_at_mark(self.buf.get_insert())
        rel = core.hex_cursor_to_rel_offset(it.get_line(), it.get_line_offset(), len(data), self.addr_w)
        if rel == self._last_rel:
            return
        self._last_rel = rel
        d = core.decode_at_offset(data, rel, self.ins["sample_offset"], self.first["regions"])
        self.decode_lab.set_text("Offset: 0x%08x   Section: %s   u8: %s   i8: %s   ASCII: %s\n"
                                 "u16 LE: %s   u32 LE: %s   u64 LE: %s" % (
                                     d["offset"], d["section"] or "-", d["uint8"], d["int8"], d["ascii"],
                                     d["uint16_le"], d["uint32_le"], d["uint64_le"]))

    def on_find(self, step):
        """Search this page; a new query starts at the first match, the same one moves by step."""
        self.ensure_tab(self.HEX, goto_zero=False)
        key = (self.find_entry.get_text(), self.hex_mode.get_active())
        if key != self.match_key:
            try:
                self.matches, truncated = core.find_bytes(self.ins["data"], key[0], hex_mode=key[1],
                                                          base_offset=self.ins["sample_offset"])
            except ValueError as e:
                self.matches, self.match_i, self.match_key = [], -1, None
                self.match_lab.set_text(str(e))
                return
            self.match_key, self.match_i, self.truncated = key, -1 if step > 0 else 0, truncated
        if self._active_span is not None:
            sline, eline = self._active_span
            a = self.buf.get_iter_at_line(sline)
            b = self.buf.get_iter_at_line(eline)
            b.forward_to_line_end()
            self.buf.remove_tag_by_name("active", a, b)
            self._active_span = None
        if not self.matches:
            self.match_lab.set_text("0 matches in this page")
            return
        self.match_i = (self.match_i + step) % len(self.matches)
        off, length = self.matches[self.match_i]
        rel = off - self.ins["sample_offset"]
        end_rel = rel + length - 1
        start_line, end_line = rel // 16, end_rel // 16
        for line in range(start_line, end_line + 1):
            first_b = max(rel, line * 16)
            last_b = min(end_rel, line * 16 + 15)
            a, b = self.rel_iter(first_b, False), self.rel_iter(last_b, False)
            b.forward_chars(2)
            self.buf.apply_tag_by_name("active", a, b)
            a, b = self.rel_iter(first_b, True), self.rel_iter(last_b, True)
            b.forward_chars(1)
            self.buf.apply_tag_by_name("active", a, b)
        self._active_span = (start_line, end_line)
        self.match_lab.set_text("%d/%d%s in this page" % (self.match_i + 1, len(self.matches),
                                                          "+" if self.truncated else ""))
        self.goto_rel(rel)

    # ----- Disasm -----
    def build_disasm(self):
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8, margin=12)
        top = Gtk.Box(spacing=8)
        top.pack_start(label("Arch: %s" % (self.first["arch"] or "unknown"), css="mono"), False, False, 0)
        top.pack_start(label("Offset:", css="muted"), False, False, 12)
        self.dis_entry = Gtk.Entry(width_chars=14)
        self.dis_entry.connect("activate", lambda *_: self.on_disassemble())
        top.pack_start(self.dis_entry, False, False, 0)
        top.pack_start(button("Disassemble", self.on_disassemble), False, False, 0)
        top.pack_start(button("Entry Point", self.on_entry, sensitive=self.first["entry_offset"] >= 0),
                       False, False, 0)
        top.pack_end(label("Read-only, from the captured bytes", css="muted"), False, False, 0)
        box.pack_start(top, False, False, 0)
        self.disasm_banner = label(css="disasm-banner", wrap=True)
        self.disasm_banner.set_no_show_all(True)
        box.pack_start(self.disasm_banner, False, False, 0)
        self.dis_store = Gtk.ListStore(str, str, str, str)
        box.pack_start(make_table(self.dis_store, [(t, i, None) for i, t in enumerate(
            ("Address", "Bytes", "Mnemonic", "Operands"))], None, mono=True, vexpand=True), True, True, 0)
        return box

    def disassemble(self, abs_off):
        self._dirty["disasm"] = False
        res = core.disassemble_sample(self.ins["data"], self.ins["arch"] or self.first["arch"],
                                      self.ins["sample_offset"], abs_off)
        self.dis_store.clear()
        for r in res["rows"]:
            self.dis_store.append([r["addr"], r["bytes"], r["mnemonic"], r["op_str"]])
        self.disasm_banner.set_text(res["error"])
        self.disasm_banner.set_visible(bool(res["error"]))

    def on_disassemble(self):
        try:
            off = core.parse_offset(self.dis_entry.get_text())
        except ValueError as e:
            self.disasm_banner.set_text(str(e))
            self.disasm_banner.set_visible(True)
            return
        self.reach(off, lambda: (self.dis_entry.set_text("0x%x" % off), self.disassemble(off)))

    def on_entry(self):
        self._dirty["disasm"] = False
        self.nb.set_current_page(self.DISASM)
        self.dis_entry.set_text("0x%x" % self.first["entry_offset"])
        self.on_disassemble()

    # ----- Strings -----
    def build_strings(self):
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8, margin=12)
        top = Gtk.Box(spacing=8)
        self.str_search = Gtk.SearchEntry(placeholder_text="Filter strings")
        self.str_search.connect("search-changed", lambda *_: self.fill_strings())
        top.pack_start(self.str_search, True, True, 0)
        self.str_count = label(css="muted")
        top.pack_end(self.str_count, False, False, 0)
        box.pack_start(top, False, False, 0)
        self.str_store = Gtk.ListStore(str, str)
        sw = make_table(self.str_store, (("Offset", 0, None), ("String", 1, None)), None, mono=True, vexpand=True)
        self.str_tv = sw.get_child()
        self.str_tv.set_tooltip_text("Double-click a string to open it in Hex")
        self.str_tv.connect("row-activated", lambda _tv, path, _c: self.jump_hex(int(self.str_store[path][0], 16)))
        box.pack_start(sw, True, True, 0)
        return box

    def fill_strings(self):
        self._dirty["strings"] = False
        if self._str_rows is None:
            self._str_rows = core.extract_strings(self.ins["data"], base_offset=self.ins["sample_offset"])
        rows = self._str_rows
        shown = core.filter_strings(rows, self.str_search.get_text())
        refill_store(self.str_tv, self.str_store, (["0x%08x" % off, text] for off, text in shown))
        self.str_count.set_text("%d of %d strings (4+ printable characters)" % (len(shown), len(rows)))


def parse_args(argv):
    p = argparse.ArgumentParser(prog="bootle-gui", description="GTK desktop front end for the bootle scanner.")
    p.add_argument("--bootle-bin", default=core.default_bootle_bin(GUI_DIR), help="bootle binary to run")
    p.add_argument("-m", "--mock-drives", action="store_true", help="demo mode: mock drives, power actions disabled")
    p.add_argument("--scan-dir", help="preselect a local folder to scan (bootle -s)")
    p.add_argument("--expert", action="store_true", help="start in the Expert view")
    p.add_argument("--report-dir", help="where Export saves reports (default /persistence/cases or ask)")
    p.add_argument("--inspect", metavar="FILE", help="open FILE (or a disk image) in the Binary Inspector at start")
    return p.parse_args(argv)


def main(argv=None):
    opts = parse_args(sys.argv[1:] if argv is None else argv)
    if opts.scan_dir:
        opts.scan_dir = os.path.abspath(opts.scan_dir)
    if opts.inspect:
        opts.inspect = os.path.abspath(opts.inspect)
    css = Gtk.CssProvider()
    css.load_from_path(os.path.join(GUI_DIR, "bootle_gui.css"))
    Gtk.StyleContext.add_provider_for_screen(Gdk.Screen.get_default(), css,
                                             Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION)
    settings = Gtk.Settings.get_default()
    if settings:
        settings.set_property("gtk-application-prefer-dark-theme", True)
    app = Gtk.Application(application_id="org.bootle.Gui")
    app.connect("activate", lambda a: BootleWindow(a, opts))
    return app.run([sys.argv[0]])


if __name__ == "__main__":
    sys.exit(main())
