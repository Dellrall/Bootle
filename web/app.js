/* Bootle Live WebAssembly Demo controller (GUI + Binary Inspector + Drag & Drop + TUI toggle). */
(function () {
  const SEV_RANK = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3, INFO: 4 };
  const VERDICT_META = {
    READY: ["ready", "READY TO SCAN", "Pick a scenario (or drop a local file) and run Bootle's real C11 WebAssembly engines."],
    CLEAN: ["clean", "CLEAN", "Every WebAssembly check that applies ran and found no sign of a rootkit or bootkit."],
    SUSPICIOUS: ["suspicious", "SUSPICIOUS", "Bootle found unusual settings that legitimate software also makes; review each one."],
    THREATS: ["threats", "THREATS DETECTED", "Bootle found signs of a rootkit, bootkit or backdoor; do not trust this system."],
    INCOMPLETE: ["incomplete", "INCOMPLETE", "A check could not finish cleanly, so Bootle will not call this target clean."],
  };

  let wasm = null;
  let version = "";
  let scenarios = [];
  let selectedScenarioId = null;
  let currentReport = null;
  let sevFilter = "all";
  let selectedFindingIdx = -1;
  let tuiMode = false;
  let hexBytes = new Uint8Array(0);
  let hexMatches = [];
  let hexMatchIdx = -1;
  let hexMode = true;
  let extractedStrings = [];

  const $ = (id) => document.getElementById(id);
  const esc = (s) => String(s == null ? "" : s)
    .replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");

  function humanSize(n) {
    const units = ["bytes", "KiB", "MiB", "GiB"];
    let v = Number(n) || 0;
    for (let i = 0; i < units.length; i++) {
      if (v < 1024 || i === units.length - 1) return i === 0 ? `${v} ${units[i]}` : `${v.toFixed(1)} ${units[i]}`;
      v /= 1024;
    }
    return `${n} bytes`;
  }

  function explainFinding(f) {
    const where = f.where || "an unnamed location";
    let text = `${f.name || f.rule}, in ${where} (${f.engine}).`;
    if (f.detail && f.detail !== f.name) text += `\n\n${f.detail}`;
    return text;
  }

  function nextStep(f) {
    if (f.severity === "CRITICAL" || f.severity === "HIGH") {
      if (f.engine === "MBR/VBR" || f.engine === "UEFI ESP" || /^(MBR_|UEFI_)/.test(f.rule || "")) {
        return "Treat this machine as compromised below the OS. Export the report, back up personal files from the Bootle Live USB, wipe and reinstall the OS, recreate the EFI partition, and enable Secure Boot.";
      }
      if (f.engine === "Kernel LKM" || /^LKM_/.test(f.rule || "")) {
        return "A kernel-level rootkit can hide files and processes from the running OS. Export the report, recover personal files offline from the Live USB, rotate passwords from a clean device, and reinstall.";
      }
      if (f.engine === "Windows boot" || /^WIN_/.test(f.rule || "")) {
        return "Do not boot Windows until cleaned. Export the report, back up files offline from the Live USB, and reinstall Windows from official media.";
      }
      return "An attacker persistence mechanism or backdoor was found. Export the report, back up personal data offline, change passwords from a clean device, and reinstall.";
    }
    if (f.severity === "MEDIUM") {
      return "Legitimate setups also produce this (e.g. DKMS drivers, custom bootloaders, admin sudo rules). Verify whether the owner installed it intentionally.";
    }
    return "Low-severity or informational finding; review if correlated with other alerts.";
  }

  function wasmCallString(fnName, argStr) {
    let ptr = 0;
    try {
      if (argStr !== undefined) ptr = wasm.stringToNewUTF8(argStr);
      const resPtr = argStr !== undefined ? wasm[fnName](ptr) : wasm[fnName]();
      return wasm.UTF8ToString(resPtr);
    } finally {
      if (ptr) wasm._free(ptr);
    }
  }

  function wasmAnalyzeBytes(filename, bytes) {
    const namePtr = wasm.stringToNewUTF8(filename);
    const dataPtr = wasm._malloc(bytes.length);
    try {
      wasm.HEAPU8.set(bytes, dataPtr);
      const resPtr = wasm._bootle_wasm_analyze_file(namePtr, dataPtr, bytes.length);
      return JSON.parse(wasm.UTF8ToString(resPtr));
    } finally {
      wasm._free(namePtr);
      wasm._free(dataPtr);
    }
  }

  /* ---------- TUI bridge ---------- */
  const tui = window.BootleWebTui.create($("tui-screen"), {
    onSelectScenario(id) {
      selectedScenarioId = id;
      renderScenarios();
    },
    onScan() {
      runScenarioScan();
    },
    onSwitchGui() {
      setTuiMode(false);
    },
  });

  function setTuiMode(on) {
    tuiMode = !!on;
    $("gui-view").classList.toggle("hidden", tuiMode);
    $("tui-view").classList.toggle("hidden", !tuiMode);
    $("btn-toggle-tui").textContent = tuiMode ? "Switch to GUI" : "Switch to TUI";
    if (tuiMode) {
      tui.sync({ version, scenarios, selectedId: selectedScenarioId, report: currentReport });
      tui.focus();
    }
  }

  /* ---------- GUI Rendering ---------- */
  function renderScenarios() {
    const list = $("scenario-list");
    list.innerHTML = "";
    scenarios.forEach((s) => {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "scenario-row" + (s.id === selectedScenarioId ? " selected" : "");
      const badgeCls = s.expected === "CLEAN" ? "badge-clean" : "badge-threat";
      btn.innerHTML =
        `<div class="scenario-top">` +
          `<span class="scenario-name">${esc(s.title)}</span>` +
          `<span class="pill ${badgeCls}">${esc(s.expected)}</span>` +
        `</div>` +
        `<div class="scenario-meta mono">${esc(s.device)} &middot; ${esc(s.os)} &middot; ${esc(s.size)}</div>` +
        `<div class="scenario-meta">${esc(s.summary)}</div>`;
      btn.addEventListener("click", () => {
        selectedScenarioId = s.id;
        renderScenarios();
        tui.sync({ selectedId: selectedScenarioId });
      });
      list.appendChild(btn);
    });
    const cur = scenarios.find((s) => s.id === selectedScenarioId);
    $("target-label").textContent = cur ? `Selected: ${cur.title} (${cur.device})` : "Select a scenario above.";
  }

  function setBanner(rep) {
    const key = rep ? (VERDICT_META[rep.verdict] ? rep.verdict : "INCOMPLETE") : "READY";
    const [cssKey, title, text] = VERDICT_META[key];
    const el = $("verdict-banner");
    el.className = `banner banner-${cssKey}`;
    $("banner-title").textContent = title;
    $("banner-text").textContent = text;
    if (rep) {
      const c = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 };
      (rep.findings || []).forEach((f) => { if (c[f.severity] !== undefined) c[f.severity]++; });
      $("banner-counts").textContent =
        `${c.CRITICAL} critical, ${c.HIGH} high, ${c.MEDIUM} medium, ${c.LOW} low   |   Target: ${rep.target || "-"}`;
    } else {
      $("banner-counts").textContent = "100% client-side WebAssembly — files never leave your browser.";
    }
  }

  function filterFindings() {
    if (!currentReport) return [];
    const q = $("finding-search").value.trim().toLowerCase();
    const words = q ? q.split(/\s+/) : [];
    return currentReport.findings
      .map((f, idx) => ({ f, idx }))
      .filter(({ f }) => {
        if (sevFilter === "high" && f.severity !== "CRITICAL" && f.severity !== "HIGH") return false;
        if (sevFilter === "medium" && f.severity !== "MEDIUM") return false;
        if (sevFilter === "low" && f.severity !== "LOW" && f.severity !== "INFO") return false;
        if (!words.length) return true;
        const hay = `${f.name} ${f.where} ${f.rule} ${f.engine} ${f.detail} ${f.hash} ${f.severity}`.toLowerCase();
        return words.every((w) => hay.includes(w));
      })
      .sort((a, b) => (SEV_RANK[a.f.severity] ?? 9) - (SEV_RANK[b.f.severity] ?? 9));
  }

  function renderFindings() {
    const all = (currentReport && currentReport.findings) || [];
    const counts = { all: all.length, high: 0, medium: 0, low: 0 };
    all.forEach((f) => {
      if (f.severity === "CRITICAL" || f.severity === "HIGH") counts.high++;
      else if (f.severity === "MEDIUM") counts.medium++;
      else counts.low++;
    });
    const labels = { all: "All", high: "Critical & High", medium: "Medium", low: "Low" };
    document.querySelectorAll("#sev-filters .seg").forEach((b) => {
      const k = b.dataset.sev;
      b.textContent = `${labels[k]} (${counts[k]})`;
    });

    const tbody = $("findings-body");
    const rows = filterFindings();
    if (!currentReport) {
      tbody.innerHTML = `<tr><td colspan="4" class="empty-cell">Select a scenario and click Scan Selected Scenario.</td></tr>`;
      renderFindingDetail(null);
      return;
    }
    if (!rows.length) {
      tbody.innerHTML = `<tr><td colspan="4" class="empty-cell">${all.length ? "No findings match this filter." : "No threats found — target is clean."}</td></tr>`;
      renderFindingDetail(null);
      return;
    }
    tbody.innerHTML = "";
    rows.forEach(({ f, idx }) => {
      const tr = document.createElement("tr");
      if (idx === selectedFindingIdx) tr.className = "selected";
      tr.innerHTML =
        `<td class="sev-${esc(f.severity)}">${esc(f.severity)}</td>` +
        `<td>${esc(f.name || f.rule)}</td>` +
        `<td class="mono">${esc(f.where)}</td>` +
        `<td>${esc(f.engine)}</td>`;
      tr.addEventListener("click", () => {
        selectedFindingIdx = idx;
        renderFindings();
        renderFindingDetail(f);
      });
      tbody.appendChild(tr);
    });
    const active = rows.find((r) => r.idx === selectedFindingIdx) || rows[0];
    if (active && selectedFindingIdx !== active.idx) {
      selectedFindingIdx = active.idx;
      tbody.querySelector("tr")?.classList.add("selected");
    }
    renderFindingDetail(active ? active.f : null);
  }

  function renderFindingDetail(f) {
    if (!f) {
      $("d-title").textContent = currentReport && currentReport.findings.length
        ? "Select a finding to see what Bootle found and what to do next."
        : "No threats to review.";
      $("d-title").className = "detail-title muted";
      $("d-body").classList.add("hidden");
      return;
    }
    $("d-title").className = "detail-title";
    $("d-title").innerHTML = `<span class="sev-${esc(f.severity)}">${esc(f.severity)}</span> &nbsp; ${esc(f.name || f.rule)}`;
    $("d-what").textContent = explainFinding(f);
    $("d-next").textContent = nextStep(f);
    $("dt-where").textContent = f.where || "-";
    $("dt-engine").textContent = f.engine || "-";
    $("dt-rule").textContent = f.rule || "-";
    $("dt-hash").textContent = f.hash || "-";
    $("btn-copy-hash").classList.toggle("hidden", !f.hash);
    $("btn-open-inspector").classList.toggle("hidden", !(currentReport && currentReport.inspect));
    $("d-body").classList.remove("hidden");
  }

  function renderExpert() {
    const mods = (currentReport && currentReport.modules) || [];
    $("engines-body").innerHTML = mods.length
      ? mods.map((m) =>
          `<tr><td>${esc(m.name)}</td><td class="st-${esc(m.status)}">${esc(m.status)}</td>` +
          `<td>${m.threats}</td><td>${esc(m.note)}</td></tr>`
        ).join("")
      : `<tr><td colspan="4" class="empty-cell">Run a scan to see per-engine status.</td></tr>`;

    const logs = (currentReport && currentReport.logs) || [];
    $("live-log").textContent = logs.length
      ? logs.map((l) => `[${l.ts}] [${l.level.padEnd(8)}] ${l.msg}`).join("\n")
      : "Engine log will appear here when a scan runs.";

    renderInspector(currentReport ? currentReport.inspect : null);
  }

  /* ---------- Binary Inspector (Map + Entropy + Hex + Decoder + Strings) ---------- */
  function b64ToBytes(b64) {
    if (!b64) return new Uint8Array(0);
    const bin = atob(b64);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }

  function entLevel(bits) {
    if (bits > 7.2) return "packed";
    if (bits >= 6.0) return "high";
    if (bits >= 4.0) return "mid";
    return "low";
  }

  function renderInspector(ins) {
    $("insp-empty").classList.toggle("hidden", !!ins);
    $("insp-content").classList.toggle("hidden", !ins);
    if (!ins) {
      hexBytes = new Uint8Array(0);
      extractedStrings = [];
      return;
    }
    hexBytes = b64ToBytes(ins.data_b64 || "");
    hexMatches = [];
    hexMatchIdx = -1;
    $("hex-match-info").textContent = "";

    const metaRows = [
      ["Path", ins.path || "-"],
      ["Format", ins.format || "data"],
      ["Architecture", ins.arch || "unknown"],
      ["Entry offset", ins.entry_offset >= 0 ? `0x${ins.entry_offset.toString(16)}` : "unknown"],
      ["File size", `${humanSize(ins.file_size)} (${ins.file_size} bytes)`],
      ["SHA-256", ins.sha256 || "-"],
      ["MD5", ins.md5 || "-"],
    ];
    if (ins.signer) metaRows.push(["Signer", `${ins.signer} (demo marker)`]);
    $("insp-meta").innerHTML = metaRows.map(([k, v]) => `<dt>${esc(k)}</dt><dd class="mono">${esc(v)}</dd>`).join("");

    const strip = $("insp-entropy");
    const blocks = ins.block_entropy || [];
    strip.innerHTML = blocks.length
      ? blocks.map((b, i) => `<div class="ent-cell ent-${entLevel(b)}" title="0x${(i * (ins.block_size || 4096)).toString(16)}: ${b.toFixed(2)} bits/byte"></div>`).join("")
      : `<span class="muted small">No entropy blocks</span>`;

    const secBody = $("insp-sections");
    const regs = ins.regions || [];
    secBody.innerHTML = regs.length
      ? regs.map((r) =>
          `<tr data-off="${r.offset}"><td class="mono">${esc(r.name)}</td><td class="mono">0x${r.offset.toString(16).padStart(8, "0")}</td>` +
          `<td>${esc(humanSize(r.size))}</td><td class="${r.exec ? "sev-LOW" : "muted"}">${r.exec ? "exec" : ""}</td>` +
          `<td class="${r.entropy > 7.2 ? "sev-HIGH" : ""}">${r.entropy.toFixed(2)}</td></tr>`
        ).join("")
      : `<tr><td colspan="5" class="empty-cell">No sections parsed</td></tr>`;
    secBody.querySelectorAll("tr[data-off]").forEach((tr) => {
      tr.addEventListener("click", () => jumpHex(Number(tr.dataset.off)));
    });

    const imps = ins.imports || [];
    $("insp-imports-wrap").classList.toggle("hidden", !imps.length);
    $("insp-imports").innerHTML = imps.map((x) => `<span>${esc(x)}</span>`).join("");

    renderHex();
    extractStrings();
    renderStrings();
  }

  function renderHex(highlightRow = -1, matchRange = null) {
    const view = $("hex-view");
    if (!hexBytes.length) {
      view.textContent = "No bytes captured.";
      return;
    }
    const maxDisplay = Math.min(hexBytes.length, 65536); // cap DOM lines for snappy browser rendering
    const frag = document.createDocumentFragment();
    for (let off = 0; off < maxDisplay; off += 16) {
      const row = document.createElement("span");
      const rowIdx = off >> 4;
      row.className = "hex-line" + (rowIdx === highlightRow ? " active-row" : "");
      row.dataset.off = String(off);
      let hexPart = "";
      let ascPart = "";
      for (let i = 0; i < 16; i++) {
        if (off + i < maxDisplay) {
          const b = hexBytes[off + i];
          const hx = b.toString(16).padStart(2, "0");
          const ch = (b >= 0x20 && b < 0x7f) ? esc(String.fromCharCode(b)) : ".";
          const hit = matchRange && (off + i >= matchRange[0] && off + i < matchRange[1]);
          hexPart += hit ? `<span class="hex-hit">${hx}</span> ` : `${hx} `;
          ascPart += hit ? `<span class="hex-hit">${ch}</span>` : ch;
        } else {
          hexPart += "   ";
        }
        if (i === 7) hexPart += " ";
      }
      row.innerHTML = `${off.toString(16).padStart(8, "0")}  ${hexPart} |${ascPart}|`;
      row.addEventListener("click", () => decodeAt(off));
      frag.appendChild(row);
    }
    view.innerHTML = "";
    view.appendChild(frag);
    if (hexBytes.length > maxDisplay) {
      const note = document.createElement("div");
      note.className = "muted small";
      note.textContent = `Showing first ${humanSize(maxDisplay)} of ${humanSize(hexBytes.length)} captured bytes.`;
      view.appendChild(note);
    }
    if (highlightRow >= 0) {
      const el = view.children[highlightRow];
      if (el) el.scrollIntoView({ block: "center" });
      decodeAt(highlightRow * 16);
    } else {
      decodeAt(0);
    }
  }

  function decodeAt(off) {
    if (!hexBytes.length || off < 0 || off >= hexBytes.length) return;
    const dv = new DataView(hexBytes.buffer, hexBytes.byteOffset, hexBytes.byteLength);
    const u8 = hexBytes[off];
    const i8 = dv.getInt8(off);
    const u16 = off + 2 <= hexBytes.length ? dv.getUint16(off, true) : null;
    const u32 = off + 4 <= hexBytes.length ? dv.getUint32(off, true) : null;
    const u64 = off + 8 <= hexBytes.length ? dv.getBigUint64(off, true) : null;
    const asc = (u8 >= 0x20 && u8 < 0x7f) ? String.fromCharCode(u8) : ".";
    $("hex-decoder").textContent =
      `Offset: 0x${off.toString(16).padStart(8, "0")}   u8: ${u8} (0x${u8.toString(16).padStart(2, "0")})   ` +
      `i8: ${i8}   ASCII: ${asc}   u16 LE: ${u16 ?? "-"}   u32 LE: ${u32 ?? "-"}   u64 LE: ${u64 !== null ? u64.toString() : "-"}`;
  }

  function jumpHex(off) {
    setExpertMode(true);
    selectExpertTab("inspector");
    selectInspTab("hex");
    const clamped = Math.max(0, Math.min(Math.max(0, hexBytes.length - 1), off));
    renderHex(clamped >> 4);
    decodeAt(clamped);
  }

  function findInHex(step) {
    const q = $("hex-find").value.trim();
    if (!q || !hexBytes.length) return;
    let needle = [];
    if (hexMode) {
      const clean = q.replace(/0x/gi, "").replace(/[\s,:]+/g, "");
      if (!/^[0-9a-fA-F]+$/.test(clean) || clean.length % 2 !== 0) {
        $("hex-match-info").textContent = "Enter hex byte pairs like 4d 5a";
        return;
      }
      for (let i = 0; i < clean.length; i += 2) needle.push(parseInt(clean.slice(i, i + 2), 16));
    } else {
      for (let i = 0; i < q.length; i++) needle.push(q.toLowerCase().charCodeAt(i));
    }
    hexMatches = [];
    for (let i = 0; i + needle.length <= hexBytes.length && hexMatches.length < 500; i++) {
      let ok = true;
      for (let j = 0; j < needle.length; j++) {
        let b = hexBytes[i + j];
        if (!hexMode && b >= 65 && b <= 90) b += 32;
        if (b !== needle[j]) { ok = false; break; }
      }
      if (ok) hexMatches.push([i, i + needle.length]);
    }
    if (!hexMatches.length) {
      $("hex-match-info").textContent = "0 matches";
      renderHex();
      return;
    }
    hexMatchIdx = (hexMatchIdx + step + hexMatches.length) % hexMatches.length;
    const range = hexMatches[hexMatchIdx];
    $("hex-match-info").textContent = `${hexMatchIdx + 1}/${hexMatches.length}`;
    renderHex(range[0] >> 4, range);
    decodeAt(range[0]);
  }

  function extractStrings() {
    extractedStrings = [];
    let start = -1;
    let buf = "";
    for (let i = 0; i < hexBytes.length && extractedStrings.length < 1000; i++) {
      const b = hexBytes[i];
      if (b >= 0x20 && b < 0x7f) {
        if (start < 0) start = i;
        buf += String.fromCharCode(b);
      } else {
        if (buf.length >= 4) extractedStrings.push([start, buf.slice(0, 200)]);
        start = -1;
        buf = "";
      }
    }
    if (buf.length >= 4) extractedStrings.push([start, buf.slice(0, 200)]);
  }

  function renderStrings() {
    const q = $("str-search").value.trim().toLowerCase();
    const shown = q ? extractedStrings.filter(([, s]) => s.toLowerCase().includes(q)) : extractedStrings;
    $("str-count").textContent = `${shown.length} of ${extractedStrings.length} strings (4+ ASCII)`;
    const tbody = $("str-body");
    tbody.innerHTML = shown.length
      ? shown.map(([off, s]) => `<tr data-off="${off}"><td class="mono">0x${off.toString(16).padStart(8, "0")}</td><td class="mono">${esc(s)}</td></tr>`).join("")
      : `<tr><td colspan="2" class="empty-cell">No matching printable strings.</td></tr>`;
    tbody.querySelectorAll("tr[data-off]").forEach((tr) => {
      tr.addEventListener("click", () => jumpHex(Number(tr.dataset.off)));
    });
  }

  /* ---------- Actions ---------- */
  function setExpertMode(expert) {
    $("btn-gui-simple").classList.toggle("active", !expert);
    $("btn-gui-expert").classList.toggle("active", expert);
    $("expert-panel").classList.toggle("hidden", !expert);
  }

  function selectExpertTab(name) {
    document.querySelectorAll("#expert-tabs .tab").forEach((b) => b.classList.toggle("active", b.dataset.tab === name));
    document.querySelectorAll("#expert-panel .tab-pane").forEach((p) => p.classList.toggle("active", p.id === `tab-${name}`));
  }

  function selectInspTab(name) {
    document.querySelectorAll("#insp-tabs .tab").forEach((b) => b.classList.toggle("active", b.dataset.itab === name));
    document.querySelectorAll("#insp-content .itab-pane").forEach((p) => p.classList.toggle("active", p.id === `itab-${name}`));
  }

  function applyReport(rep) {
    currentReport = rep;
    selectedFindingIdx = 0;
    setBanner(rep);
    renderFindings();
    renderExpert();
    $("btn-dl-json").disabled = !rep;
    $("btn-dl-md").disabled = !rep;
    $("progress-fill").style.width = "100%";
    $("progress-label").textContent = rep ? `Finished: ${rep.verdict} (${rep.total_threats} findings)` : "Ready";
    tui.sync({ report: currentReport });
  }

  function runScenarioScan() {
    if (!wasm || !selectedScenarioId) return;
    $("progress-fill").style.width = "35%";
    $("progress-label").textContent = "Running C11 WebAssembly engines...";
    setTimeout(() => {
      try {
        const raw = wasmCallString("_bootle_wasm_scan_scenario", selectedScenarioId);
        applyReport(JSON.parse(raw));
      } catch (err) {
        $("progress-label").textContent = `Error: ${err.message}`;
      }
    }, 30);
  }

  async function analyzeLocalFile(file) {
    if (!wasm || !file) return;
    if (file.size > 16 * 1024 * 1024) {
      $("progress-label").textContent = "File exceeds the 16 MiB browser sandbox limit.";
      return;
    }
    $("progress-fill").style.width = "40%";
    $("progress-label").textContent = `Analyzing ${file.name} locally in WebAssembly...`;
    const buf = new Uint8Array(await file.arrayBuffer());
    const rep = wasmAnalyzeBytes(file.name, buf);
    applyReport(rep);
    setExpertMode(true);
    selectExpertTab("inspector");
    selectInspTab("map");
  }

  function downloadText(name, text, mime) {
    const blob = new Blob([text], { type: mime });
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = name;
    a.click();
    URL.revokeObjectURL(a.href);
  }

  function reportToMarkdown(rep) {
    const lines = [
      `# Bootle WebAssembly Scan Report`,
      ``,
      `- **Version:** ${rep.version}`,
      `- **Scenario / Target:** ${rep.scenario} (\`${rep.target}\`)`,
      `- **Verdict:** **${rep.verdict}**`,
      `- **Total Findings:** ${rep.total_threats}`,
      ``,
      `## Findings`,
    ];
    if (!rep.findings.length) lines.push("- None (CLEAN)");
    rep.findings.forEach((f) => {
      lines.push(`- **[${f.severity}]** \`${f.rule}\` — ${f.name || f.rule} (\`${f.where}\`): ${f.detail}`);
    });
    return lines.join("\n") + "\n";
  }

  /* ---------- Wire UI events ---------- */
  $("btn-gui-simple").addEventListener("click", () => setExpertMode(false));
  $("btn-gui-expert").addEventListener("click", () => setExpertMode(true));
  $("btn-toggle-tui").addEventListener("click", () => setTuiMode(!tuiMode));
  $("btn-scan").addEventListener("click", runScenarioScan);
  $("finding-search").addEventListener("input", renderFindings);
  $("str-search").addEventListener("input", renderStrings);

  document.querySelectorAll("#sev-filters .seg").forEach((b) => {
    b.addEventListener("click", () => {
      sevFilter = b.dataset.sev;
      document.querySelectorAll("#sev-filters .seg").forEach((x) => x.classList.toggle("active", x === b));
      renderFindings();
    });
  });

  document.querySelectorAll("#expert-tabs .tab").forEach((b) => {
    b.addEventListener("click", () => selectExpertTab(b.dataset.tab));
  });
  document.querySelectorAll("#insp-tabs .tab").forEach((b) => {
    b.addEventListener("click", () => selectInspTab(b.dataset.itab));
  });

  $("btn-open-inspector").addEventListener("click", () => {
    setExpertMode(true);
    selectExpertTab("inspector");
    $("expert-panel").scrollIntoView({ behavior: "smooth", block: "nearest" });
  });
  $("btn-copy-hash").addEventListener("click", () => {
    const h = $("dt-hash").textContent;
    if (h && h !== "-" && navigator.clipboard) navigator.clipboard.writeText(h);
  });

  $("btn-hex-go").addEventListener("click", () => {
    const raw = $("hex-goto").value.trim().toLowerCase();
    const n = raw.startsWith("0x") ? parseInt(raw.slice(2), 16) : parseInt(raw, 10);
    if (!Number.isNaN(n)) jumpHex(n);
  });
  $("hex-mode-hex").addEventListener("click", () => {
    hexMode = true;
    $("hex-mode-hex").classList.add("active");
    $("hex-mode-ascii").classList.remove("active");
  });
  $("hex-mode-ascii").addEventListener("click", () => {
    hexMode = false;
    $("hex-mode-ascii").classList.add("active");
    $("hex-mode-hex").classList.remove("active");
  });
  $("btn-hex-next").addEventListener("click", () => findInHex(1));
  $("btn-hex-prev").addEventListener("click", () => findInHex(-1));
  $("hex-find").addEventListener("keydown", (e) => { if (e.key === "Enter") findInHex(1); });

  $("btn-dl-json").addEventListener("click", () => {
    if (currentReport) downloadText(`bootle_${currentReport.scenario}.json`, JSON.stringify(currentReport, null, 2), "application/json");
  });
  $("btn-dl-md").addEventListener("click", () => {
    if (currentReport) downloadText(`bootle_${currentReport.scenario}.md`, reportToMarkdown(currentReport), "text/markdown");
  });

  const dz = $("dropzone");
  const fi = $("file-input");
  dz.addEventListener("click", () => fi.click());
  dz.addEventListener("keydown", (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); fi.click(); } });
  fi.addEventListener("change", () => { if (fi.files[0]) analyzeLocalFile(fi.files[0]); fi.value = ""; });
  dz.addEventListener("dragover", (e) => { e.preventDefault(); dz.classList.add("dragover"); });
  dz.addEventListener("dragleave", () => dz.classList.remove("dragover"));
  dz.addEventListener("drop", (e) => {
    e.preventDefault(); dz.classList.remove("dragover");
    if (e.dataTransfer.files[0]) analyzeLocalFile(e.dataTransfer.files[0]);
  });

  /* ---------- Bootstrap WebAssembly ---------- */
  async function boot() {
    try {
      wasm = await window.createBootleWasm();
      version = wasmCallString("_bootle_wasm_version");
      scenarios = JSON.parse(wasmCallString("_bootle_wasm_list_scenarios"));
      selectedScenarioId = scenarios[0] ? scenarios[0].id : null;
      $("app-version").textContent = version;
      $("btn-scan").disabled = false;
      renderScenarios();
      setBanner(null);
      $("progress-label").textContent = "Wasm engine ready — click Scan or drop a local file.";
      tui.sync({ version, scenarios, selectedId: selectedScenarioId, report: null });
      // Auto-run the flagship UEFI + LKM scenario on first load so visitors immediately see real live results
      runScenarioScan();
    } catch (err) {
      $("banner-title").textContent = "FAILED TO LOAD WEBASSEMBLY";
      $("banner-text").textContent = String(err);
    }
  }

  boot();
})();
