#!/usr/bin/env python3
"""Build Bootle's self-updating WebAssembly demo + static Docs site into build/web-dist/.

Runs in CI (.github/workflows/web-demo.yml) on every push to main and on every release,
compiling Bootle's real C11 engines with Emscripten and regenerating docs.html straight
from docs/SETUP.md, docs/FAQ.md, man/bootle.1, and man/bootle-checks.7.
"""

import argparse
import html
import os
import re
import shutil
import subprocess
import sys

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEFAULT_OUT = os.path.join(REPO_ROOT, "build", "web-dist")

WASM_SOURCES = [
    "src/logger.c",
    "src/crypto_utils.c",
    "src/scan_io.c",
    "src/rules_loader.c",
    "src/mbr_auditor.c",
    "src/elf_analyzer.c",
    "src/uefi_analyzer.c",
    "src/kernel_inspector.c",
    "src/preload_scanner.c",
    "src/reg_hive.c",
    "src/windows_boot.c",
    "src/inspect.c",
    "web/wasm/wasm_stubs.c",
    "web/wasm/bootle_wasm.c",
]


def detect_version():
    try:
        out = subprocess.check_output(
            ["git", "describe", "--tags", "--always"], cwd=REPO_ROOT, stderr=subprocess.DEVNULL
        ).decode().strip()
        return out.lstrip("v") or "0.0.0-dev"
    except Exception:
        return "0.0.0-dev"


def ensure_version_header(version):
    gen = os.path.join(REPO_ROOT, "scripts", "gen_version.sh")
    subprocess.run(
        [gen, "include/version.h.in", "include/version.h", version],
        cwd=REPO_ROOT,
        check=True,
    )


def compile_wasm(out_dir):
    emcc = shutil.which("emcc")
    if not emcc:
        raise RuntimeError("emcc not found in PATH (install Emscripten / emsdk or run with --docs-only)")

    rules_stage = os.path.join(REPO_ROOT, "build", "wasm-rules")
    if os.path.exists(rules_stage):
        shutil.rmtree(rules_stage)
    os.makedirs(rules_stage, exist_ok=True)
    for fn in os.listdir(os.path.join(REPO_ROOT, "rules")):
        if fn.endswith(".json"):
            shutil.copy2(os.path.join(REPO_ROOT, "rules", fn), os.path.join(rules_stage, fn))

    exported_fns = [
        "_bootle_wasm_version",
        "_bootle_wasm_list_scenarios",
        "_bootle_wasm_scan_scenario",
        "_bootle_wasm_analyze_file",
        "_malloc",
        "_free",
    ]
    exported_rt = ["UTF8ToString", "stringToNewUTF8", "HEAPU8"]

    cmd = [
        emcc,
        "-std=c11",
        "-O2",
        "-Wall",
        "-Wextra",
        "-Werror",
        "-Wno-unused-function",
        "-D_POSIX_C_SOURCE=200809L",
        "-D_DEFAULT_SOURCE",
        "-Iinclude",
        *WASM_SOURCES,
        "--embed-file", f"{rules_stage}@/rules",
        "-sMODULARIZE=1",
        "-sEXPORT_NAME=createBootleWasm",
        "-sALLOW_MEMORY_GROWTH=1",
        "-sINITIAL_MEMORY=33554432",
        "-sENVIRONMENT=web,node",
        "-sEXPORTED_FUNCTIONS=" + ",".join(exported_fns),
        "-sEXPORTED_RUNTIME_METHODS=" + ",".join(exported_rt),
        "-o", os.path.join(out_dir, "bootle_wasm.js"),
    ]
    print("Running:", " ".join(cmd[:12]), "... ->", os.path.join(out_dir, "bootle_wasm.js"))
    subprocess.run(cmd, cwd=REPO_ROOT, check=True)


# ---------- Lightweight stdlib Markdown & roff -> HTML renderers ----------

def render_inline_md(text):
    esc = html.escape(text)
    def _img(m):
        alt, target = m.group(1), m.group(2)
        fn = os.path.basename(target)
        if target.startswith("screenshots/") and os.path.isfile(os.path.join(REPO_ROOT, "docs", "screenshots", fn)):
            return f'<img src="assets/{fn}" alt="{alt}" style="max-width:100%;border-radius:6px;border:1px solid #253040;margin:8px 0">'
        return f'<em>[{alt}]</em>'
    esc = re.sub(r"!\[([^\]]*)\]\(([^)]+)\)", _img, esc)
    esc = re.sub(r"`([^`]+)`", r"<code>\1</code>", esc)
    esc = re.sub(r"\*\*([^*]+)\*\*", r"<strong>\1</strong>", esc)
    esc = re.sub(r"\[([^\]]+)\]\((https?://[^)]+)\)", r'<a href="\2" target="_blank" rel="noopener">\1</a>', esc)
    esc = re.sub(r"\[([^\]]+)\]\(([^)]+)\)", r"\1", esc)
    return esc


def md_to_html(md_text):
    lines = md_text.splitlines()
    out = []
    in_code = False
    in_list = False
    in_table = False
    code_buf = []

    def close_blocks():
        nonlocal in_list, in_table
        if in_list:
            out.append("</ul>")
            in_list = False
        if in_table:
            out.append("</tbody></table>")
            in_table = False

    i = 0
    while i < len(lines):
        line = lines[i]
        if line.startswith("```"):
            if in_code:
                out.append("<pre><code>" + html.escape("\n".join(code_buf)) + "</code></pre>")
                code_buf = []
                in_code = False
            else:
                close_blocks()
                in_code = True
            i += 1
            continue
        if in_code:
            code_buf.append(line)
            i += 1
            continue

        stripped = line.strip()
        if not stripped:
            close_blocks()
            i += 1
            continue

        if stripped.startswith("|") and stripped.endswith("|"):
            cells = [c.strip() for c in stripped.strip("|").split("|")]
            if not in_table:
                close_blocks()
                out.append("<table><thead><tr>" + "".join(f"<th>{render_inline_md(c)}</th>" for c in cells) + "</tr></thead><tbody>")
                in_table = True
                if i + 1 < len(lines) and re.fullmatch(r"\|[\s:|-]+\|", lines[i + 1].strip()):
                    i += 1
            else:
                out.append("<tr>" + "".join(f"<td>{render_inline_md(c)}</td>" for c in cells) + "</tr>")
            i += 1
            continue

        if in_table:
            close_blocks()

        m = re.match(r"^(#{1,4})\s+(.*)$", stripped)
        if m:
            close_blocks()
            lvl = min(4, len(m.group(1)) + 1)
            out.append(f"<h{lvl}>{render_inline_md(m.group(2))}</h{lvl}>")
            i += 1
            continue

        if stripped.startswith(("- ", "* ")):
            if not in_list:
                out.append("<ul>")
                in_list = True
            out.append(f"<li>{render_inline_md(stripped[2:])}</li>")
            i += 1
            continue

        close_blocks()
        if stripped.startswith("> "):
            out.append(f"<p class=\"muted\">{render_inline_md(stripped[2:])}</p>")
        else:
            out.append(f"<p>{render_inline_md(stripped)}</p>")
        i += 1

    close_blocks()
    if in_code:
        out.append("<pre><code>" + html.escape("\n".join(code_buf)) + "</code></pre>")
    return "\n".join(out)


def clean_roff(s):
    s = s.replace("\\-", "-").replace("\\&", "").replace("\\\\", "\\")
    s = re.sub(r"\\fB(.*?)\\f[RP]", r"<code>\1</code>", s)
    s = re.sub(r"\\fI(.*?)\\f[RP]", r"<em>\1</em>", s)
    return s


def parse_checks_man(man_path):
    """Extract (rule_id, section, description) rows from man/bootle-checks.7."""
    text = open(man_path, encoding="utf-8", errors="replace").read()
    section = "General"
    rules = []
    lines = text.splitlines()
    i = 0
    while i < len(lines):
        ln = lines[i].strip()
        if ln.startswith(".SH "):
            section = ln[4:].strip('" ')
            i += 1
            continue
        if ln == ".TP" and i + 1 < len(lines):
            hdr = lines[i + 1].strip()
            m = re.match(r'^\.(?:B|BR|BI)\s+"?([A-Z][A-Z0-9_]{2,})"?(.*)$', hdr)
            if m:
                rule_id = m.group(1)
                extra = m.group(2).strip().strip('"')
                desc_lines = []
                j = i + 2
                while j < len(lines):
                    nxt = lines[j].strip()
                    if nxt.startswith((".TP", ".SH", ".SS")):
                        break
                    if not nxt.startswith("."):
                        desc_lines.append(nxt)
                    elif nxt.startswith((".B ", ".I ", ".BR ", ".IR ")):
                        desc_lines.append(nxt.split(" ", 1)[1].strip('"'))
                    j += 1
                desc = clean_roff(html.escape(" ".join(desc_lines).strip()))
                if extra:
                    desc = f"<em>{html.escape(extra.replace(chr(92) + '-', '-'))}</em> — {desc}" if desc else html.escape(extra)
                rules.append((rule_id, section, desc))
                i = j
                continue
        i += 1
    return rules


def parse_cli_options(man_path):
    """Extract CLI options from man/bootle.1."""
    text = open(man_path, encoding="utf-8", errors="replace").read()
    opts = []
    lines = text.splitlines()
    i = 0
    while i < len(lines):
        if lines[i].strip() == ".TP" and i + 1 < len(lines):
            hdr = lines[i + 1].strip()
            if "\\-" in hdr:
                flag = re.sub(r"^\.[A-Z]+\s+", "", hdr).replace("\\-", "-").replace('"', "").strip()
                desc = []
                j = i + 2
                while j < len(lines):
                    nxt = lines[j].strip()
                    if nxt.startswith((".TP", ".SH", ".SS")):
                        break
                    if not nxt.startswith("."):
                        desc.append(nxt)
                    elif nxt.startswith((".B ", ".I ", ".BR ", ".IR ")):
                        desc.append(nxt.split(" ", 1)[1].strip('"'))
                    j += 1
                opts.append((flag, clean_roff(html.escape(" ".join(desc).strip()))))
                i = j
                continue
        i += 1
    return opts


def build_docs_html(out_dir, version):
    setup_md = open(os.path.join(REPO_ROOT, "docs", "SETUP.md"), encoding="utf-8").read()
    faq_md = open(os.path.join(REPO_ROOT, "docs", "FAQ.md"), encoding="utf-8").read()
    rules = parse_checks_man(os.path.join(REPO_ROOT, "man", "bootle-checks.7"))
    cli_opts = parse_cli_options(os.path.join(REPO_ROOT, "man", "bootle.1"))

    rules_rows = "\n".join(
        f'<tr data-rule="{html.escape((r + " " + s + " " + d).lower())}">'
        f'<td class="mono"><strong>{html.escape(r)}</strong></td>'
        f'<td>{html.escape(s)}</td><td>{d}</td></tr>'
        for r, s, d in rules
    )
    cli_rows = "\n".join(
        f'<tr><td class="mono"><strong>{html.escape(flag)}</strong></td><td>{desc}</td></tr>'
        for flag, desc in cli_opts
    )

    page = f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>Bootle {html.escape(version)} — Documentation</title>
  <link rel="stylesheet" href="style.css">
</head>
<body>
  <header class="topbar">
    <div class="topbar-left">
      <a class="brand" href="index.html">
        <img src="assets/logo.png" alt="Bootle" class="brand-logo" onerror="this.style.display='none'">
        <span class="brand-fallback">BOOTLE</span>
      </a>
      <span class="pill pill-wasm">Docs &middot; v{html.escape(version)}</span>
    </div>
    <div class="topbar-center">
      <div class="app-title">Bootle Documentation</div>
      <div class="app-sub">Auto-generated from README, SETUP, FAQ &amp; man pages on every build</div>
    </div>
    <div class="topbar-right">
      <a href="demo.html" class="btn btn-primary-outline">Launch WebAssembly Demo</a>
      <a href="guide.html" class="btn">3D USB Guide</a>
      <a href="https://github.com/Dellrall/Bootle/releases/latest" target="_blank" rel="noopener" class="btn">Download Live ISO</a>
      <a href="https://github.com/Dellrall/Bootle" target="_blank" rel="noopener" class="btn">GitHub</a>
    </div>
  </header>

  <div class="docs-layout">
    <nav class="docs-nav">
      <h3>On this page</h3>
      <a href="#overview">Overview</a>
      <a href="#web-vs-usb">Live USB vs. Web Demo</a>
      <a href="#rules">Detection Rules ({len(rules)})</a>
      <a href="#cli">CLI Options ({len(cli_opts)})</a>
      <a href="#setup">USB Setup &amp; Boot</a>
      <a href="#faq">FAQ &amp; Verdicts</a>
    </nav>

    <main class="docs-content">
      <section id="overview" class="doc-section">
        <h1>Bootle v{html.escape(version)}</h1>
        <p><strong>Bootle</strong> is a C11 offline rootkit and bootkit detection framework built to boot from an amnesic Debian 12 Live USB and inspect suspect systems strictly read-only, without executing the suspect OS kernel or userland.</p>
        <table>
          <thead><tr><th>Graphical Desktop (<code>bootle-gui</code>)</th><th>Console TUI (<code>bootle</code>)</th></tr></thead>
          <tbody><tr>
            <td><img src="assets/bootle-gui.png" alt="Bootle GUI" style="width:100%;border-radius:6px;border:1px solid #253040"></td>
            <td><img src="assets/bootle-tui.png" alt="Bootle TUI" style="width:100%;border-radius:6px;border:1px solid #253040"></td>
          </tr></tbody>
        </table>
      </section>

      <section id="web-vs-usb" class="doc-section">
        <h2>Live USB vs. WebAssembly Demo</h2>
        <p>The <a href="demo.html">WebAssembly demo</a> compiles Bootle's real C11 parsers with Emscripten and executes them 100% locally in your browser's memory (<code>MEMFS</code>). Hardware and kernel-level features that browsers cannot access are intentionally stripped from the web build:</p>
        <table>
          <thead><tr><th>Capability</th><th>WebAssembly Demo</th><th>Bootle Live USB ISO</th></tr></thead>
          <tbody>
            <tr><td>MBR &amp; Track-0 Gap Bootkit Scanner (<code>mbr_auditor.c</code>)</td><td class="st-OK">Included (real C11 Wasm)</td><td class="st-OK">Included</td></tr>
            <tr><td>UEFI / PE32+ Parser, DBX Revocations, SBAT &amp; Packed Entropy</td><td class="st-OK">Included (real C11 Wasm)</td><td class="st-OK">Included + OpenSSL PKCS#7 chain verify</td></tr>
            <tr><td>ELF64 &amp; Kernel Module (<code>.ko</code>) Rootkit Inspector</td><td class="st-OK">Included (real C11 Wasm)</td><td class="st-OK">Included + compressed <code>.ko.&#123;xz,zst,gz&#125;</code> &amp; YARA</td></tr>
            <tr><td>Linux Persistence &amp; Account Triage (<code>preload_scanner.c</code>)</td><td class="st-OK">Included (real C11 Wasm)</td><td class="st-OK">Included + YARA sweep</td></tr>
            <tr><td>Windows Boot &amp; Binary Registry Hive (<code>regf</code>) Parser</td><td class="st-OK">Included (real C11 Wasm)</td><td class="st-OK">Included + EVTX &amp; Authenticode</td></tr>
            <tr><td>Binary Inspector (Map, Entropy Strip, Hex Viewer, Strings)</td><td class="st-OK">Included (drag &amp; drop any file)</td><td class="st-OK">Included + 256 KiB paging &amp; Capstone Disasm</td></tr>
            <tr><td>Read-Only Physical Disk Mounts, LUKS/BitLocker &amp; LVM</td><td class="muted">Stripped (browser sandbox)</td><td class="st-OK">Included (udev write blocker)</td></tr>
            <tr><td>Host Firmware Audit (SPI Flash, SMRAM/MSR, UEFI vars, TPM)</td><td class="muted">Stripped (browser sandbox)</td><td class="st-OK">Included</td></tr>
            <tr><td>Forensic Disk Tools (<code>--acquire</code>, <code>--undelete</code>, SMART, <code>mactime</code>)</td><td class="muted">Stripped (browser sandbox)</td><td class="st-OK">Included</td></tr>
          </tbody>
        </table>
      </section>

      <section id="rules" class="doc-section">
        <h2>Detection Rules Reference ({len(rules)} rules)</h2>
        <p class="muted small">Auto-extracted from <code>man/bootle-checks.7</code> at build time.</p>
        <input id="rule-filter" class="search-input" type="search" placeholder="Filter rules by ID, engine, or keyword (e.g. UEFI_, LKM_, WIN_, DBX)..." style="width:100%;margin-bottom:10px">
        <div class="table-wrap" style="max-height:460px">
          <table>
            <thead><tr><th style="width:240px">Rule ID</th><th style="width:160px">Section</th><th>Description</th></tr></thead>
            <tbody id="rules-tbody">{rules_rows}</tbody>
          </table>
        </div>
      </section>

      <section id="cli" class="doc-section">
        <h2>CLI Reference</h2>
        <p class="muted small">Auto-extracted from <code>man/bootle.1</code> at build time.</p>
        <table>
          <thead><tr><th style="width:250px">Option</th><th>Description</th></tr></thead>
          <tbody>{cli_rows}</tbody>
        </table>
      </section>

      <section id="setup" class="doc-section">
        <h2>USB Setup &amp; Boot Guide</h2>
        <p>Prefer pictures? The <a href="guide.html">3D USB guide</a> shows each step for your make of laptop, desktop or motherboard.</p>
        {md_to_html(setup_md)}
      </section>

      <section id="faq" class="doc-section">
        <h2>Frequently Asked Questions</h2>
        {md_to_html(faq_md)}
      </section>
    </main>
  </div>

  <script>
    const rf = document.getElementById("rule-filter");
    const rows = Array.from(document.querySelectorAll("#rules-tbody tr"));
    rf.addEventListener("input", () => {{
      const q = rf.value.trim().toLowerCase();
      rows.forEach((tr) => tr.classList.toggle("hidden", !!q && !tr.dataset.rule.includes(q)));
    }});
  </script>
</body>
</html>
"""
    with open(os.path.join(out_dir, "docs.html"), "w", encoding="utf-8") as f:
        f.write(page)
    print(f"Generated docs.html ({len(rules)} rules, {len(cli_opts)} CLI options)")


def copy_static(out_dir):
    for fn in ("index.html", "home.css", "home-hero.webp", "demo.html", "style.css", "app.js", "tui.js", "guide.html", "guide.css", "guide.js",
               "guide-data.js", "guide-models.js", "guide-scene.js", "guide-screens.js"):
        shutil.copy2(os.path.join(REPO_ROOT, "web", fn), os.path.join(out_dir, fn))
    shutil.copytree(os.path.join(REPO_ROOT, "web", "vendor"), os.path.join(out_dir, "vendor"), dirs_exist_ok=True)
    assets_out = os.path.join(out_dir, "assets")
    os.makedirs(assets_out, exist_ok=True)
    shutil.copy2(os.path.join(REPO_ROOT, "assets", "plymouth", "logo.png"), os.path.join(assets_out, "logo.png"))
    shots_dir = os.path.join(REPO_ROOT, "docs", "screenshots")
    if os.path.isdir(shots_dir):
        for img in sorted(os.listdir(shots_dir)):
            if img.endswith((".png", ".jpg", ".jpeg", ".webp")):
                shutil.copy2(os.path.join(shots_dir, img), os.path.join(assets_out, img))
    open(os.path.join(out_dir, ".nojekyll"), "w").close()


def main():
    ap = argparse.ArgumentParser(description="Build Bootle WebAssembly demo and static Docs site.")
    ap.add_argument("--out", default=DEFAULT_OUT, help="output directory (default build/web-dist)")
    ap.add_argument("--version", default=None, help="override version string")
    ap.add_argument("--docs-only", action="store_true", help="skip emcc compilation and build static files + docs only")
    args = ap.parse_args()

    version = args.version or detect_version()
    os.makedirs(args.out, exist_ok=True)
    copy_static(args.out)
    build_docs_html(args.out, version)

    if not args.docs_only:
        ensure_version_header(version)
        compile_wasm(args.out)
    print("Web demo built at:", args.out)


if __name__ == "__main__":
    main()
