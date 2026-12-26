// What the computers in the 3D scene show: each entry of SCREENS paints one 1024x640 canvas.
import { GRUB_ENTRIES } from "./guide-data.js";

export const W = 1024, H = 640;
const SANS = '"Segoe UI", system-ui, Roboto, "DejaVu Sans", sans-serif';
const MONO = '"DejaVu Sans Mono", ui-monospace, Menlo, monospace';

function text(c, s, x, y, size = 24, color = "#e6edf3", font = SANS, align = "left", weight = "") {
  c.font = `${weight} ${size}px ${font}`;
  c.fillStyle = color;
  c.textAlign = align;
  c.fillText(s, x, y);
}
function box(c, x, y, w, h, fill, stroke, r = 8) {
  c.beginPath();
  c.roundRect(x, y, w, h, r);
  if (fill) { c.fillStyle = fill; c.fill(); }
  if (stroke) { c.strokeStyle = stroke; c.lineWidth = 3; c.stroke(); }
}
function fill(c, color) { c.fillStyle = color; c.fillRect(0, 0, W, H); }
function win(c, title, x, y, w, h) {
  fill(c, "#1b3a5c");
  box(c, x, y, w, h, "#f3f4f6", null, 12);
  text(c, title, x + 24, y + 40, 24, "#1f2937", SANS, "left", "600");
  text(c, "✕", x + w - 40, y + 40, 24, "#6b7280");
}
function field(c, label, value, x, y, w, hot) {
  text(c, label, x, y, 20, "#4b5563");
  box(c, x, y + 10, w, 46, "#fff", hot ? "#2563eb" : "#c4c9d1", 6);
  text(c, value, x + 14, y + 41, 22, "#111827");
}
function image(c, img, name) {
  fill(c, "#0f1419");
  if (!img) { text(c, `Loading ${name}`, W / 2, H / 2, 28, "#8b949e", SANS, "center"); return; }
  const k = Math.min(W / img.width, H / img.height);
  c.drawImage(img, (W - img.width * k) / 2, (H - img.height * k) / 2, img.width * k, img.height * k);
}

export const SCREENS = {
  off(c) { fill(c, "#050709"); },
  ready(c) {
    fill(c, "#12385c");
    text(c, "Your trusted computer", W / 2, H / 2 + 14, 52, "#fff", SANS, "center", "600");
  },
  download(c) {
    fill(c, "#0d1117");
    box(c, 0, 0, W, 64, "#1c2430", null, 0);
    box(c, 90, 13, 700, 38, "#0d1117", null, 19);
    text(c, "github.com/Dellrall/Bootle/releases", 112, 40, 20, "#8b949e");
    text(c, "Bootle: latest release", 60, 140, 42, "#e6edf3", SANS, "left", "600");
    text(c, "Assets", 60, 200, 24, "#8b949e");
    ["bootle-<version>-amd64.iso", "bootle-<version>-amd64.iso.sha256"].forEach((f, i) => {
      box(c, 60, 220 + i * 84, 904, 70, "#16263a", "#58a6ff");
      text(c, f, 90, 264 + i * 84, 27, "#58a6ff", MONO);
      text(c, "↓", 920, 266 + i * 84, 32, "#58a6ff");
    });
    text(c, "Then compare the checksum:", 60, 440, 24, "#8b949e");
    box(c, 60, 460, 904, 120, "#050709", "#253040");
    text(c, "> sha256sum -c bootle-<version>-amd64.iso.sha256", 84, 505, 23, "#e6edf3", MONO);
    text(c, "bootle-<version>-amd64.iso: OK", 84, 550, 23, "#3fb950", MONO);
  },
  rufus(c) {
    win(c, "Rufus", 90, 24, 844, 592);
    field(c, "Device", "USB stick (16 GB)", 124, 100, 776);
    field(c, "Boot selection", "bootle-<version>-amd64.iso", 124, 186, 776);
    box(c, 190, 290, 644, 214, "#fff", "#6b7280", 10);
    text(c, "How do you want to write this image?", 220, 332, 23, "#111827", SANS, "left", "600");
    text(c, "○  Write in ISO Image mode", 224, 384, 24, "#6b7280");
    box(c, 212, 404, 600, 48, "#dbeafe", "#2563eb", 6);
    text(c, "◉  Write in DD Image mode", 224, 436, 24, "#1d4ed8", SANS, "left", "600");
    text(c, "Choose this one", 796, 436, 20, "#1d4ed8", SANS, "right");
    box(c, 684, 460, 128, 36, "#2563eb", null, 6);
    text(c, "OK", 748, 485, 20, "#fff", SANS, "center");
    box(c, 124, 540, 560, 44, "#22c55e", null, 6);
    text(c, "READY", 404, 570, 22, "#fff", SANS, "center", "600");
    box(c, 704, 540, 196, 44, "#e5e7eb", "#9ca3af", 6);
    text(c, "START", 802, 570, 22, "#111827", SANS, "center");
  },
  etcher(c) {
    fill(c, "#3b4252");
    text(c, "balenaEtcher", W / 2, 80, 34, "#fff", SANS, "center", "600");
    [["1", "Flash from file", "bootle-<version>.iso"], ["2", "Select target", "USB stick (16 GB)"], ["3", "Flash!", "Then it checks"]]
      .forEach(([n, a, b], i) => {
        const x = 180 + i * 332;
        c.beginPath(); c.arc(x, 220, 54, 0, 7); c.fillStyle = "#00aeef"; c.fill();
        text(c, n, x, 238, 50, "#fff", SANS, "center", "600");
        box(c, x - 135, 320, 270, 68, i === 2 ? "#22c55e" : "#00aeef", null, 34);
        text(c, a, x, 364, 28, "#fff", SANS, "center", "600");
        text(c, b, x, 430, 23, "#d8dee9", SANS, "center");
      });
    text(c, "Tick only the USB stick, never an internal disk.", W / 2, 560, 28, "#ffd580", SANS, "center");
  },
  dd(c) {
    fill(c, "#0b0f14");
    [["$ lsblk -d -o NAME,SIZE,MODEL,TRAN"], ["NAME     SIZE   MODEL        TRAN", "#8b949e"],
      ["nvme0n1  476G   Internal     nvme", "#8b949e"], ["sdX      14.9G  USB stick    usb", "#3fb950"], [""],
      ["$ sudo dd if=bootle-<version>-amd64.iso \\"], ["    of=/dev/sdX bs=4M conv=fsync \\"], ["    status=progress"],
      ["copied, 100 %", "#3fb950"]]
      .forEach(([s, col], i) => text(c, s, 50, 90 + i * 56, 32, col || "#e6edf3", MONO));
  },
  bitlocker(c) {
    fill(c, "#0c0c0c");
    box(c, 0, 0, W, 52, "#1f2937", null, 0);
    text(c, "Administrator: Command Prompt", 24, 35, 22, "#d1d5db");
    text(c, "C:\\> manage-bde -protectors -get C:", 36, 120, 31, "#e6edf3", MONO);
    text(c, "Numerical Password:", 36, 220, 31, "#8b949e", MONO);
    text(c, "ID: {1A2B3C4D-...}", 90, 275, 31, "#8b949e", MONO);
    box(c, 74, 310, 876, 130, "#2a2207", "#d29922");
    text(c, "000000-111111-222222-333333-", 100, 362, 38, "#ffd580", MONO);
    text(c, "444444-555555-666666-777777", 100, 415, 38, "#ffd580", MONO);
    text(c, "Example. Write down your own 48 digits.", 74, 500, 28, "#d29922");
  },
  shutdown(c) {
    fill(c, "#0b2a4a");
    text(c, "Shutting down", W / 2, H / 2 + 12, 50, "#fff", SANS, "center");
  },
  bootmenu(c, m) {
    fill(c, "#0a0f16");
    if (m.keys[0] === "Option") {
      ["Macintosh HD", "EFI Boot"].forEach((n, i) => {
        const x = 340 + i * 344;
        box(c, x - 90, 180, 180, 180, i ? "#e8912d" : "#9aa3ad", i ? "#fff" : null, 20);
        text(c, i ? "USB" : "SSD", x, 288, 46, "#fff", SANS, "center", "600");
        text(c, n, x, 420, 32, i ? "#fff" : "#9aa3ad", SANS, "center");
      });
      text(c, "↑", 684, 490, 50, "#fff", SANS, "center");
      return;
    }
    box(c, 120, 90, 784, 460, "#101b2b", "#58a6ff", 4);
    text(c, "Boot menu", W / 2, 150, 38, "#fff", SANS, "center", "600");
    text(c, "Internal disk (your normal system)", 170, 240, 32, "#8b949e");
    box(c, 146, 270, 732, 66, "#1f6feb", null, 4);
    text(c, "UEFI: USB stick", 170, 314, 34, "#fff", SANS, "left", "600");
    text(c, "Choose this", 850, 313, 25, "#dbeafe", SANS, "right");
    text(c, "Network boot", 170, 390, 32, "#8b949e");
    text(c, "↑ ↓ to move, Enter to start", W / 2, 510, 26, "#8b949e", SANS, "center");
  },
  firmware(c) {
    fill(c, "#10203a");
    box(c, 0, 0, W, 76, "#0b1629", null, 0);
    ["Main", "Security", "Boot", "Exit"].forEach((t, i) => {
      if (i === 2) box(c, 50 + i * 200, 14, 150, 50, "#1f6feb", null, 6);
      text(c, t, 125 + i * 200, 48, 28, i === 2 ? "#fff" : "#8fa3bf", SANS, "center");
    });
    text(c, "Firmware setup (example)", 60, 140, 26, "#8fa3bf");
    [["USB boot", "Enabled", "#3fb950"], ["Microsoft 3rd Party UEFI CA", "Allowed", "#3fb950"],
      ["Secure Boot", "Off only as a last resort", "#ffd580"], ["Boot order", "USB first", "#e6edf3"]]
      .forEach(([a, b, col], i) => {
        box(c, 50, 175 + i * 92, 924, 74, "#172c4e", null, 6);
        text(c, a, 80, 222 + i * 92, 30);
        text(c, b, 944, 222 + i * 92, 30, col, SANS, "right", "600");
      });
    text(c, "Save and exit: usually F10", W / 2, 600, 27, "#8fa3bf", SANS, "center");
  },
  grub(c) {
    fill(c, "#0b0f14");
    text(c, "BOOTLE", W / 2, 96, 60, "#fff", MONO, "center", "700");
    box(c, 26, 130, 972, 420, null, "#253040", 4);
    GRUB_ENTRIES.forEach((e, i) => {
      if (i === 0) box(c, 38, 148, 948, 56, "#1f6feb", null, 3);
      text(c, e.replace("Bootle - ", ""), 58, 186 + i * 64, 28, i === 0 ? "#fff" : "#8b949e");
    });
    text(c, "The first entry starts by itself. Use ↑ ↓ and Enter for another.", W / 2, 600, 25, "#8b949e", SANS, "center");
  },
  tui(c, m, imgs) { image(c, imgs.tui, "Bootle"); },
  gui(c, m, imgs) { image(c, imgs.gui, "Bootle"); },
  poweroff(c) {
    fill(c, "#0f1419");
    text(c, "Report saved to the USB stick", W / 2, 270, 48, "#3fb950", SANS, "center", "600");
    text(c, "Now power off and take the stick out", W / 2, 350, 34, "#e6edf3", SANS, "center");
  },
};
