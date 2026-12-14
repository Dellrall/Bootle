"""Headless tests for gui/bootle_splash.py: arguments, pid file, bar maths, --help without a display."""

import os
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
GUI = os.path.join(os.path.dirname(HERE), "gui")
sys.path.insert(0, GUI)

import bootle_gui_core as core  # noqa: E402
import bootle_splash as splash  # noqa: E402


class SplashTests(unittest.TestCase):
    def test_defaults_and_options(self):
        self.assertEqual(splash.SPLASH_READY_FILE, core.SPLASH_READY_FILE)
        self.assertEqual(splash.SPLASH_PID_FILE, core.SPLASH_PID_FILE)
        o = splash.parse_args([])
        self.assertEqual((o.ready_file, o.pid_file, o.timeout), ("/tmp/bootle-gui.ready", "/tmp/bootle-splash.pid", 12.0))
        self.assertEqual(o.message, "Starting Bootle desktop...")
        o = splash.parse_args(["--timeout", "3.5", "--message", "Hi", "--ready-file", "/r", "--pid-file", "/p"])
        self.assertEqual((o.timeout, o.message, o.ready_file, o.pid_file), (3.5, "Hi", "/r", "/p"))
        for bad in ("0", "-1", "nan", "inf", "x", "4000"):
            with self.assertRaises(SystemExit):
                splash.parse_args(["--timeout", bad])

    def test_help_without_display(self):
        env = {k: v for k, v in os.environ.items() if k not in ("DISPLAY", "WAYLAND_DISPLAY")}
        r = subprocess.run([sys.executable, os.path.join(GUI, "bootle_splash.py"), "--help"],
                           env=env, capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("--ready-file", r.stdout)

    def test_find_logo(self):
        self.assertTrue(splash.find_logo().endswith("logo.png"))  # the repo logo at least
        self.assertIsNone(splash.find_logo(("/nonexistent/logo.png",)))

    def test_bar_segment_stays_inside_bar(self):
        seen = set()
        for t in range(splash.STEPS * 2):
            left, width = splash.bar_segment(t)
            self.assertTrue(0 <= left and width >= 1 and left + width <= splash.BAR_W, (t, left, width))
            seen.add(left)
        self.assertEqual(min(seen), 0)
        self.assertGreater(max(seen), splash.BAR_W * 3 // 4)

    def test_pid_file_lifecycle(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "pid")
            splash.write_pid(p)
            with open(p) as f:
                self.assertEqual(int(f.read()), os.getpid())
            splash.remove_pid(p, pid=os.getpid() + 1)  # someone else's: kept
            self.assertTrue(os.path.exists(p))
            splash.remove_pid(p)
            self.assertFalse(os.path.exists(p))
            splash.remove_pid(p)  # already gone: no error
            os.symlink(os.path.join(d, "target"), p)
            with self.assertRaises(OSError):
                splash.write_pid(p)  # never follows a planted symlink
            self.assertFalse(os.path.exists(os.path.join(d, "target")))

    def test_ready_file_exits_before_gtk(self):
        with tempfile.TemporaryDirectory() as d:
            ready = os.path.join(d, "ready")
            open(ready, "w").close()
            opts = splash.parse_args(["--ready-file", ready, "--pid-file", os.path.join(d, "pid")])
            self.assertEqual(splash.run(opts), 0)

    def test_no_display_exits_and_cleans_up(self):
        try:
            import gi  # noqa: F401
        except ImportError:
            self.skipTest("python3-gi not installed")
        with tempfile.TemporaryDirectory() as d:
            env = {k: v for k, v in os.environ.items() if k not in ("DISPLAY", "WAYLAND_DISPLAY")}
            pid = os.path.join(d, "pid")
            r = subprocess.run([sys.executable, os.path.join(GUI, "bootle_splash.py"), "--pid-file", pid,
                                "--ready-file", os.path.join(d, "ready"), "--timeout", "2"],
                               env=env, capture_output=True, text=True, timeout=20)
            self.assertEqual(r.returncode, 1)
            self.assertFalse(os.path.exists(pid))


if __name__ == "__main__":
    unittest.main()
