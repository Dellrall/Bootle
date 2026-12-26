// Content of the USB guide (guide.html): machines and steps. No DOM and no three.js, so it can be checked on its own.
// Every string here is written by us and rendered as HTML; nothing from the page URL or the search box reaches it.

export const RELEASES = "https://github.com/Dellrall/Bootle/releases/latest";

// The boot menu of the ISO, copied from scripts/build_iso.sh (tests/test_web_demo.py compares them).
export const GRUB_ENTRIES = [
  "Bootle - Graphical Desktop (Copy to RAM - Safe to Unplug USB)",
  "Bootle - Graphical Desktop (Live USB - Low RAM < 2 GB)",
  "Bootle - Console TUI Only (Fast / Low RAM / Safe Graphics)",
  "Bootle - USB not detected (non-removable USB drive)",
  "Bootle - Live Rootkit & Bootkit Forensic System (Debug Verbose)",
  "Bootle - Check the USB for corruption (reboots when done)",
];

export const GROUPS = [
  { id: "laptop", name: "Laptops and tablets" },
  { id: "desktop", name: "Ready-built desktops" },
  { id: "board", name: "Motherboards (custom PCs)" },
];

const THIRD_PARTY_CA = "Some newer business models (\"Secured-core\") only trust Windows. In the firmware setup, turn on <b>Allow Microsoft 3rd Party UEFI CA</b>.";
const USB_C = "Many models only have USB-C ports. Use a USB-C stick or a plain USB-C to USB-A adapter.";
const MAC = [
  "Only Intel Macs work. Macs with an Apple chip (M1 and later) cannot start Bootle.",
  "Bootle does not read macOS (APFS) disks. On a Mac it can check a Windows or Linux partition and the EFI partition.",
  "Macs with a T2 chip (2018 to 2020): start with <kbd>Command</kbd>+<kbd>R</kbd> held, open <b>Utilities &gt; Startup Security Utility</b>, choose <b>No Security</b> and <b>Allow booting from external media</b>. Set both back afterwards.",
  "The built-in keyboard and trackpad of T2 MacBooks may not work in Linux. Have a USB keyboard and mouse ready.",
];

// form: which 3D model. keys: what to press for the boot menu, in order. how: the full instruction. setup: key for
// the firmware setup. secure: where the Secure Boot switch usually is.
export const MACHINES = [
  { id: "acer-laptop", group: "laptop", name: "Acer", sub: "Aspire, Swift, Nitro, Predator", form: "laptop", keys: ["F12"], setup: "F2",
    secure: "Boot &gt; Secure Boot (set a supervisor password first, or the switch stays grey)",
    notes: ["The boot menu is often off from the factory. Press <kbd>F2</kbd> at power-on, open <b>Main</b>, set <b>F12 Boot Menu</b> to <b>Enabled</b>, then save with <kbd>F10</kbd>."] },
  { id: "asus-laptop", group: "laptop", name: "ASUS", sub: "Vivobook, Zenbook, ROG, TUF", form: "laptop", keys: ["Esc"], setup: "F2",
    secure: "Security &gt; Secure Boot", notes: [] },
  { id: "dell-laptop", group: "laptop", name: "Dell and Alienware", sub: "XPS, Latitude, Inspiron, G series", form: "laptop", keys: ["F12"], setup: "F2",
    secure: "Boot Configuration &gt; Secure Boot", notes: [THIRD_PARTY_CA] },
  { id: "dynabook", group: "laptop", name: "Dynabook / Toshiba", sub: "Portégé, Tecra, Satellite", form: "laptop", keys: ["F12"], setup: "F2",
    secure: "Security &gt; Secure Boot", notes: [] },
  { id: "framework", group: "laptop", name: "Framework", sub: "Laptop 12, 13, 16", form: "laptop", keys: ["F12"], setup: "F2",
    secure: "Administer Secure Boot", notes: ["Put a USB-A expansion card in the slot you want to use, or use a USB-C stick."] },
  { id: "fujitsu", group: "laptop", name: "Fujitsu", sub: "Lifebook", form: "laptop", keys: ["F12"], setup: "F2",
    secure: "Security &gt; Secure Boot", notes: [] },
  { id: "gigabyte-laptop", group: "laptop", name: "Gigabyte / AORUS", sub: "AORUS, AERO, G series", form: "laptop", keys: ["F12"], setup: "F2",
    secure: "Security &gt; Secure Boot", notes: [] },
  { id: "hp-laptop", group: "laptop", name: "HP", sub: "Pavilion, Envy, Omen, EliteBook", form: "laptop", keys: ["Esc", "F9"], setup: "F10",
    secure: "Security or System Configuration &gt; Secure Boot", notes: [THIRD_PARTY_CA] },
  { id: "huawei", group: "laptop", name: "Huawei / Honor", sub: "MateBook, MagicBook", form: "laptop", keys: ["F12"], setup: "F2",
    secure: "Secure Boot", notes: [USB_C] },
  { id: "lenovo-idea", group: "laptop", name: "Lenovo IdeaPad, Legion, Yoga", sub: "Also LOQ", form: "laptop", keys: ["F12"], setup: "F2",
    secure: "Security &gt; Secure Boot",
    notes: ["Some models have a tiny <b>Novo</b> button or pinhole on the side. With the machine off, press it and choose <b>Boot Menu</b>."] },
  { id: "thinkpad", group: "laptop", name: "Lenovo ThinkPad", sub: "T, X, L, E, P series", form: "laptop", keys: ["F12"], setup: "F1",
    secure: "Security &gt; Secure Boot", notes: [THIRD_PARTY_CA] },
  { id: "lg", group: "laptop", name: "LG", sub: "gram", form: "laptop", keys: ["F10"], setup: "F2",
    secure: "Security &gt; Secure Boot", notes: [] },
  { id: "macbook", group: "laptop", name: "Apple MacBook (Intel)", sub: "Air and Pro, 2020 and older", form: "macbook", keys: ["Option"], setup: null,
    how: "Press the power button, then hold <kbd>Option</kbd> until drive icons appear. Pick the orange <b>EFI Boot</b> icon.",
    secure: "Startup Security Utility (T2 models only)", notes: [...MAC, USB_C] },
  { id: "msi-laptop", group: "laptop", name: "MSI", sub: "Katana, Stealth, Raider, Modern", form: "laptop", keys: ["F11"], setup: "Del",
    secure: "Security &gt; Secure Boot", notes: [] },
  { id: "razer", group: "laptop", name: "Razer", sub: "Blade", form: "laptop", keys: ["F12"], setup: "F1",
    secure: "Security &gt; Secure Boot", notes: ["Older Blades open the firmware setup with <kbd>Del</kbd>."] },
  { id: "samsung", group: "laptop", name: "Samsung", sub: "Galaxy Book, Notebook", form: "laptop", keys: ["F10"], setup: "F2",
    secure: "Boot &gt; Secure Boot Control", notes: [USB_C, "Galaxy Book models with a Snapdragon chip cannot start Bootle."] },
  { id: "surface", group: "laptop", name: "Microsoft Surface", sub: "Pro, Go, Laptop, Book", form: "tablet", keys: ["Volume down"], setup: "Volume up",
    how: "Hold the <kbd>Volume down</kbd> button, press and release the power button, and keep holding until the spinning dots appear.",
    secure: "Security &gt; Secure Boot",
    notes: ["If the stick is refused, open the UEFI settings (hold <kbd>Volume up</kbd> at power-on) and set Secure Boot to <b>Microsoft &amp; 3rd party CA</b>.",
      "Under <b>Boot configuration</b>, check that booting from USB is allowed.", USB_C,
      "Surface models with a Snapdragon or SQ chip cannot start Bootle."] },
  { id: "other-laptop", group: "laptop", name: "Other laptop", sub: "Not sure, or not listed", form: "laptop", keys: ["F12"], setup: "F2", generic: true,
    secure: "Security or Boot &gt; Secure Boot", notes: [] },

  { id: "acer-desktop", group: "desktop", name: "Acer", sub: "Aspire, Predator Orion, Veriton", form: "tower", keys: ["F12"], setup: "Del",
    secure: "Authentication or Boot &gt; Secure Boot", notes: ["If <kbd>F12</kbd> does nothing, turn on <b>F12 Boot Menu</b> in the firmware setup."] },
  { id: "asus-desktop", group: "desktop", name: "ASUS", sub: "ROG, TUF, ExpertCenter", form: "tower", keys: ["Del", "F8"], setup: "Del",
    how: "Press <kbd>Del</kbd> repeatedly to open the firmware setup, then press <kbd>F8</kbd> there for the boot menu.",
    secure: "Boot &gt; Secure Boot &gt; OS Type: Other OS", notes: [] },
  { id: "dell-desktop", group: "desktop", name: "Dell and Alienware", sub: "OptiPlex, Precision, Aurora", form: "tower", keys: ["F12"], setup: "F2",
    secure: "Boot Configuration &gt; Secure Boot", notes: [THIRD_PARTY_CA] },
  { id: "hp-desktop", group: "desktop", name: "HP", sub: "Pavilion, Omen, ProDesk, EliteDesk", form: "tower", keys: ["Esc", "F9"], setup: "F10",
    secure: "Security &gt; Secure Boot Configuration", notes: [THIRD_PARTY_CA] },
  { id: "lenovo-desktop", group: "desktop", name: "Lenovo", sub: "ThinkCentre, ThinkStation, Legion", form: "tower", keys: ["F12"], setup: "F1",
    secure: "Security &gt; Secure Boot", notes: [THIRD_PARTY_CA] },
  { id: "nuc", group: "desktop", name: "Intel / ASUS NUC", sub: "Mini PCs", form: "mini", keys: ["F10"], setup: "F2",
    secure: "Boot &gt; Secure Boot", notes: [] },
  { id: "aio", group: "desktop", name: "All-in-one PC", sub: "Dell, HP, Lenovo, Acer, ASUS", form: "aio", keys: ["F12"], setup: "F2", generic: true,
    secure: "Security or Boot &gt; Secure Boot", notes: ["Use the key of the brand on the case: the laptop entry for the same brand usually fits."] },
  { id: "imac", group: "desktop", name: "Apple iMac, Mac mini (Intel)", sub: "2020 and older", form: "aio", keys: ["Option"], setup: null,
    how: "Press the power button, then hold <kbd>Option</kbd> (<kbd>Alt</kbd> on a PC keyboard) until drive icons appear. Pick the orange <b>EFI Boot</b> icon.",
    secure: "Startup Security Utility (T2 models only)", notes: [...MAC.slice(0, 3), "Use a wired keyboard: a Bluetooth one may connect too late."] },
  { id: "other-desktop", group: "desktop", name: "Other desktop", sub: "Not sure, or not listed", form: "tower", keys: ["F12"], setup: "Del", generic: true,
    secure: "Security or Boot &gt; Secure Boot", notes: [] },

  { id: "asrock", group: "board", name: "ASRock", sub: "Phantom Gaming, Steel Legend, Taichi", form: "tower", keys: ["F11"], setup: "Del",
    secure: "Security &gt; Secure Boot", notes: [] },
  { id: "asus-board", group: "board", name: "ASUS", sub: "ROG, TUF Gaming, Prime, ProArt", form: "tower", keys: ["Del", "F8"], setup: "Del",
    how: "Press <kbd>Del</kbd> repeatedly to open the firmware setup, then press <kbd>F8</kbd> there for the boot menu.",
    secure: "Boot &gt; Secure Boot &gt; OS Type: Other OS", notes: [] },
  { id: "biostar", group: "board", name: "Biostar", sub: "Racing, Valkyrie", form: "tower", keys: ["F9"], setup: "Del",
    secure: "Security &gt; Secure Boot", notes: [] },
  { id: "gigabyte", group: "board", name: "Gigabyte / AORUS", sub: "AORUS, Gaming X, Eagle, UD", form: "tower", keys: ["F12"], setup: "Del",
    secure: "Boot &gt; Secure Boot", notes: [] },
  { id: "msi", group: "board", name: "MSI", sub: "MAG, MPG, MEG, PRO", form: "tower", keys: ["F11"], setup: "Del",
    secure: "Settings &gt; Security &gt; Secure Boot", notes: [] },
  { id: "supermicro", group: "board", name: "Supermicro", sub: "Workstation and server boards", form: "tower", keys: ["F11"], setup: "Del",
    secure: "Security &gt; Secure Boot", notes: ["Servers check their memory first, so the key prompt can take a few minutes to appear."] },
  { id: "other-board", group: "board", name: "Other motherboard", sub: "Not sure, or not listed", form: "tower", keys: ["F12"], setup: "Del", generic: true,
    secure: "Security or Boot &gt; Secure Boot", notes: [] },
];

const kbd = (k) => `<kbd>${k}</kbd>`;
const list = (items) => "<ol>" + items.map((i) => `<li>${i}</li>`).join("") + "</ol>";
const cmd = (text) => `<pre tabindex="0"><code>${text}</code></pre>`;
const warn = (text) => `<p class="callout callout-warn">${text}</p>`;
const tip = (text) => `<p class="callout">${text}</p>`;

export function bootInstruction(m) {
  if (m.how) return m.how;
  if (m.keys.length > 1) return `Tap ${kbd(m.keys[0])} repeatedly until a menu appears, then press ${kbd(m.keys[1])}.`;
  return `Tap ${kbd(m.keys[0])} repeatedly, about twice a second, until the boot menu appears.`;
}

export const TOOLS = [
  { id: "rufus", name: "Windows: Rufus" },
  { id: "etcher", name: "Any system: Etcher" },
  { id: "dd", name: "Linux: terminal" },
];

const WRITE = {
  rufus: list([
    'Open <a href="https://rufus.ie/" target="_blank" rel="noopener">Rufus</a>. Under <b>Device</b>, pick your USB stick.',
    "Click <b>SELECT</b> and choose the Bootle ISO.",
    "Click <b>START</b>. When Rufus asks, choose <b>Write in DD Image mode</b>, not ISO Image mode.",
    "Wait for <b>READY</b>, then eject the stick safely.",
  ]),
  etcher: list([
    'Open <a href="https://etcher.balena.io/" target="_blank" rel="noopener">balenaEtcher</a> and click <b>Flash from file</b>. Choose the Bootle ISO.',
    "Click <b>Select target</b> and tick only your USB stick.",
    "Click <b>Flash!</b> and wait until it has also checked the stick.",
  ]),
  dd: list([
    "Find the stick. Its <code>TRAN</code> column says <code>usb</code>:" + cmd("lsblk -d -o NAME,SIZE,MODEL,TRAN"),
    "Write the ISO. Replace <code>/dev/sdX</code> with your stick, without a partition number:" +
      cmd("sudo dd if=bootle-&lt;version&gt;-amd64.iso of=/dev/sdX \\\n  bs=4M conv=fsync status=progress"),
  ]),
};

// view: what the 3D stage shows. who: trusted | suspect | both. cam: front | screen | keys | port. usb: air | near | in.
// screen: what the visible computer displays. mark: the part to point at (port, key, power) with a label.
export const STEPS = [
  { id: "need", part: "Prepare", title: "What you need",
    view: () => ({ who: "both", cam: "both", usb: "air", screen: "off", trustedScreen: "ready" }),
    body: (m) => list([
      "A <b>computer you trust</b> to prepare the stick. Do not use the suspect one: malware on it could change the stick.",
      "A <b>USB stick of 4 GB or more</b>. Everything on it will be erased.",
      `The <b>suspect machine</b>: ${m.name}. It needs a 64-bit Intel or AMD processor and 2 GB of memory.`,
    ]) + tip("Not your machine? Pick another one from the list. The keys and pictures change with it.") },
  { id: "download", part: "Prepare", title: "Download Bootle and check it",
    view: () => ({ who: "trusted", cam: "screen", usb: "air", trustedScreen: "download" }),
    body: () => list([
      `On the trusted computer, open the <a href="${RELEASES}" target="_blank" rel="noopener">latest release</a>. Download the <code>.iso</code> file and the <code>.iso.sha256</code> file.`,
      "Work out the checksum of the ISO. In Windows PowerShell:" + cmd("Get-FileHash .\\bootle-&lt;version&gt;-amd64.iso"),
      "On Linux, one command compares it for you and prints <code>OK</code>:" + cmd("sha256sum -c bootle-&lt;version&gt;-amd64.iso.sha256"),
    ]) + warn("If the checksum differs from the one in the <code>.sha256</code> file, delete the ISO and download it again.") },
  { id: "write", part: "Prepare", title: "Write it to the USB stick", tools: true,
    view: (m, tool) => ({ who: "trusted", cam: "desk", usb: "in", trustedScreen: tool }),
    body: (m, tool) => warn("This erases the whole stick. Check twice that you picked the stick and not another drive.") + WRITE[tool] +
      tip("Windows may then say the drive must be formatted. Click <b>Cancel</b>: it cannot read the stick, and that is normal.") },
  { id: "key", part: "Prepare", title: "Get the disk key first",
    view: () => ({ who: "suspect", cam: "screen", usb: "air", screen: "bitlocker" }),
    body: () => "<p>If the suspect disk is encrypted, get its key while the machine still runs. A locked disk gives the result INCOMPLETE.</p>" + list([
      "<b>Windows (BitLocker):</b> open Command Prompt as administrator and run the command below. Write down the 48 digits under <b>Numerical Password</b>." + cmd("manage-bde -protectors -get C:"),
      'You can also find it at <a href="https://aka.ms/myrecoverykey" target="_blank" rel="noopener">aka.ms/myrecoverykey</a>, or ask your IT department.',
      "<b>Linux (LUKS):</b> you need the passphrase typed at start-up.",
    ]) + warn("Do this before you change any firmware setting. Windows may ask for this key at its next start.") },
  { id: "shutdown", part: "Boot", title: "Shut it down fully",
    view: () => ({ who: "suspect", cam: "power", usb: "air", screen: "shutdown", mark: "power" }),
    body: (m) => list([
      m.keys[0] === "Option" ? "Choose <b>Apple menu &gt; Shut Down</b>. Do not use Sleep."
        : "On Windows, hold <kbd>Shift</kbd> while you click <b>Shut down</b>. A normal shutdown keeps part of Windows on the disk.",
      "Do not use sleep, hibernate or restart.",
      "Wait until the fans and lights are off.",
    ]) + tip("Malware that lives only in memory is lost now. If you need it, capture memory first: see the <a href=\"docs.html#setup\">setup guide</a>.") },
  { id: "plug", part: "Boot", title: "Plug in the stick",
    view: () => ({ who: "suspect", cam: "port", usb: "in", screen: "off", mark: "port" }),
    body: (m) => list([
      m.form === "tower" ? "Use a USB port on the <b>back</b>, directly on the motherboard. Front ports sometimes start too late."
        : m.form === "aio" ? "Use a USB port on the back or the edge of the screen."
        : "Use a USB port on the machine itself, not on a dock or hub.",
      "Unplug other USB drives, so there is only one to choose.",
      m.form === "laptop" || m.form === "macbook" || m.form === "tablet" ? "Connect the charger." : "Check that a keyboard is plugged in by cable.",
    ]) },
  { id: "bootmenu", part: "Boot", title: "Open the boot menu",
    view: (m) => ({ who: "suspect", cam: "keys", usb: "in", screen: "bootmenu", mark: "key" }),
    body: (m) => list([
      "Press the power button.",
      bootInstruction(m),
      m.keys[0] === "Option" ? "Press <kbd>Enter</kbd> to start from it."
        : "Choose the entry with your USB stick. If it is there twice, take the one that starts with <b>UEFI</b>.",
    ]) + (m.generic ? tip("Keys differ by brand. Try <kbd>F12</kbd>, <kbd>F11</kbd>, <kbd>F10</kbd>, <kbd>F9</kbd>, <kbd>F8</kbd> or <kbd>Esc</kbd>, one per start. The first screen often names the key for a moment.")
        : tip("Keys can differ between models. The first screen often names the right one for a moment.")) +
      (m.form === "laptop" ? tip("If the function keys do nothing, hold <kbd>Fn</kbd> as well.") : "") },
  { id: "trouble", part: "Boot", title: "If the stick is missing or refused",
    view: (m) => ({ who: "suspect", cam: "screen", usb: "in", screen: m.setup ? "firmware" : "bootmenu" }),
    body: (m) => "<p>Skip this step if the stick started.</p>" + list([
      "Try another USB port, then start again.",
      ...(m.setup ? [`Open the firmware setup with ${kbd(m.setup)} at power-on. Check that <b>USB boot</b> is on.`] : []),
      ...m.notes,
      ...(m.setup ? [`As a last resort, turn Secure Boot off for this visit. It is usually under <b>${m.secure}</b>.`] : []),
    ]) + (m.setup ? warn("Bootle starts with Secure Boot on, so try the other points first. If you turn it off, turn it on again when you are done.") : "") },
  { id: "grub", part: "Boot", title: "Choose how to start",
    view: () => ({ who: "suspect", cam: "screen", usb: "in", screen: "grub" }),
    body: () => list([
      "<b>Copy to RAM</b> is the normal choice and starts by itself. Bootle runs from memory, so the machine no longer needs the stick once the desktop is open.",
      "<b>Live USB - Low RAM</b> is for machines with little memory. Leave the stick in.",
      "<b>Console TUI Only</b> is for a black or broken screen.",
      "<b>USB not detected</b> is for USB drives that act like internal disks.",
    ]) },
  { id: "storage", part: "Scan", title: "Make a place for reports",
    view: () => ({ who: "suspect", cam: "screen", usb: "in", screen: "tui" }),
    body: () => list([
      "Leave the stick in. Reports go to it, and without this step they are lost at power-off.",
      "Press <kbd>F4</kbd>, or click the <b>RAM Only</b> button in the desktop app.",
      "Choose a size, then set a passphrase. Write it down: nobody can recover it.",
    ]) + tip("You do this once per stick. Next time, Bootle only asks for the passphrase.") },
  { id: "scan", part: "Scan", title: "Scan the disk",
    view: () => ({ who: "suspect", cam: "screen", usb: "in", screen: "gui" }),
    body: () => list([
      "Pick the drive marked <b>Recommended</b>. If it is locked, click <b>Unlock Read-Only</b> and enter the key.",
      "Click <b>Scan Selected Drive</b>, or press <kbd>F5</kbd>. Bootle only reads the disk.",
      "Read the result:",
    ]) + `<dl class="verdicts">
      <dt class="v-clean">CLEAN</dt><dd>Every check ran and found nothing.</dd>
      <dt class="v-sus">SUSPICIOUS</dt><dd>Something unusual. Compare it with what the owner installed.</dd>
      <dt class="v-threat">THREATS</dt><dd>Strong signs of a rootkit or bootkit. Do not trust this system.</dd>
      <dt class="v-inc">INCOMPLETE</dt><dd>A check could not run, so nothing is proven.</dd></dl>` },
  { id: "finish", part: "Scan", title: "Save the report and finish",
    view: () => ({ who: "suspect", cam: "front", usb: "near", screen: "poweroff", mark: "usb" }),
    body: (m) => list([
      "If you unplugged the stick, plug the same one back in.",
      "Click <b>Export Signed Report</b>, or press <kbd>F6</kbd> in the text interface.",
      "Click the red power button, or press <kbd>F10</kbd> then <kbd>P</kbd>. Bootle locks the report storage and powers off.",
      "Take the stick out. The machine then starts from its own disk again.",
      ...(m.setup ? ["If you changed a firmware setting, such as Secure Boot, change it back now."] : ["If you changed Startup Security Utility, change it back now."]),
    ]) + tip('Try the scanner in your browser first: <a href="index.html">open the live demo</a>.') },
];
