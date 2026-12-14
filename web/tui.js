/* Bootle interactive web TUI — mirrors the raw ANSI/Zellij pane layout, driven live by bootle_wasm. */
window.BootleWebTui = (function () {
  function esc(s) {
    return String(s == null ? "" : s)
      .replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
  }

  function create(container, callbacks) {
    const state = {
      scenarios: [],
      cursor: 0,
      expert: true,
      page: 0, // 0 = Panes, 1 = Findings, 2 = Inspect
      findingCursor: 0,
      report: null,
      version: "",
    };

    function currentScenario() {
      return state.scenarios[state.cursor] || null;
    }

    function verdictBand(rep) {
      if (!rep) return { cls: "tui-band-ready", text: "NOT SCANNED   Press F5 to scan the selected scenario" };
      if (rep.verdict === "CLEAN") return { cls: "tui-band-clean", text: "CLEAN         All WebAssembly checks ran and found no threats" };
      if (rep.verdict === "SUSPICIOUS") return { cls: "tui-band-suspicious", text: `SUSPICIOUS    ${rep.total_threats} finding(s), MEDIUM or lower` };
      return { cls: "tui-band-threats", text: `THREATS       ${rep.total_threats} finding(s) — highest: ${rep.highest_severity}` };
    }

    function render() {
      const sc = currentScenario();
      const rep = state.report;
      const band = verdictBand(rep);
      const fcount = rep ? rep.findings.length : 0;

      let body = "";
      if (state.page === 0) {
        const storageRows = state.scenarios.map((s, i) => {
          const sel = i === state.cursor ? " selected" : "";
          const badge = s.expected === "CLEAN" ? "clean" : "infected";
          return `<div class="tui-row${sel}" data-sc="${i}">` +
            `<span>${i === state.cursor ? "&#9830; " : "  "}${esc(s.device)} &nbsp; ${esc(s.title)}</span>` +
            `<span class="muted">${esc(s.fs)} ${esc(s.size)} [${badge}]</span></div>`;
        }).join("");

        const engines = (rep && rep.modules && rep.modules.length)
          ? rep.modules
          : [
              { name: "MBR/VBR", status: "ready", threats: 0 },
              { name: "UEFI ESP", status: "ready", threats: 0 },
              { name: "Kernel LKM", status: "ready", threats: 0 },
              { name: "Preload/users", status: "ready", threats: 0 },
              { name: "Windows boot", status: "ready", threats: 0 },
            ];
        const engRows = engines.map((m) => {
          const stCls = m.threats > 0 ? "sev-HIGH" : m.status === "OK" ? "st-OK" : "muted";
          const right = m.threats > 0 ? `${m.threats} threat(s)` : m.status;
          return `<div class="tui-row"><span>&#9632; ${esc(m.name)}</span><span class="${stCls}">${esc(right)}</span></div>`;
        }).join("");

        const findingPreview = !rep
          ? `<div class="muted" style="margin-top:8px">Target &nbsp; &#9830; ${esc(sc ? sc.device : "-")} &nbsp; ${esc(sc ? sc.os : "")}<br>` +
            `Scenario: ${esc(sc ? sc.summary : "")}<br><br>Wasm engines run 100% client-side in MEMFS.</div>`
          : rep.findings.length === 0
            ? `<div class="st-OK" style="margin-top:8px">No bootkit, rootkit or persistence threats detected.</div>`
            : rep.findings.slice(0, 7).map((f, idx) =>
                `<div class="tui-row" data-find="${idx}"><span><span class="sev-${esc(f.severity)}">${esc(f.severity.padEnd(8))}</span> ${esc(f.name || f.rule)}</span><span class="muted">${esc(f.where)}</span></div>`
              ).join("") + (rep.findings.length > 7 ? `<div class="muted">... ${rep.findings.length - 7} more (press 2 for Findings)</div>` : "");

        const logLines = rep && rep.logs && rep.logs.length
          ? rep.logs.slice(-6).map((l) => `<div><span class="muted">${esc(l.ts.slice(-8))} ${esc(l.level.toLowerCase())}</span> ${esc(l.msg)}</div>`).join("")
          : `<div class="muted">Bootle Wasm ready. Select a scenario and press F5 to run the C11 engines.</div>`;

        body = `<div class="tui-grid">` +
          `<div style="display:flex;flex-direction:column;gap:8px">` +
            `<div class="tui-pane focused"><div class="tui-pane-title">Scenarios (Wasm MEMFS)</div>${storageRows}</div>` +
            (state.expert ? `<div class="tui-pane"><div class="tui-pane-title">Engines</div>${engRows}</div>` : "") +
          `</div>` +
          `<div style="display:flex;flex-direction:column;gap:8px">` +
            `<div class="tui-pane"><div class="tui-pane-title">Findings</div>` +
              `<div class="tui-band ${band.cls}">${esc(band.text)}</div>${findingPreview}</div>` +
            (state.expert ? `<div class="tui-pane"><div class="tui-pane-title">Log (${rep ? rep.logs.length : 0})</div>${logLines}</div>` : "") +
          `</div></div>`;
      } else if (state.page === 1) {
        const list = (rep && rep.findings) || [];
        const rows = list.length === 0
          ? `<div class="muted">No findings. Press 1 then F5 to scan a scenario.</div>`
          : list.map((f, i) => {
              const sel = i === state.findingCursor ? " selected" : "";
              return `<div class="tui-row${sel}" data-find="${i}">` +
                `<span><span class="sev-${esc(f.severity)}">[${esc(f.severity)}]</span> ${esc(f.name || f.rule)} &mdash; ${esc(f.where)}</span>` +
                `<span class="muted">${esc(f.rule)}</span></div>`;
            }).join("");
        const selF = list[state.findingCursor];
        const detail = selF
          ? `<div style="margin-top:10px;border-top:1px solid #3c4a5e;padding-top:8px">` +
            `<div><strong>${esc(selF.name || selF.rule)}</strong> (${esc(selF.engine)} / ${esc(selF.rule)})</div>` +
            `<div class="muted">${esc(selF.detail)}</div>` +
            (selF.hash ? `<div class="muted">SHA-256: ${esc(selF.hash)}</div>` : "") + `</div>`
          : "";
        body = `<div class="tui-pane focused" style="min-height:320px"><div class="tui-pane-title">Findings (${list.length})</div>${rows}${detail}</div>`;
      } else {
        const ins = rep && rep.inspect;
        if (!ins) {
          body = `<div class="tui-pane focused" style="min-height:320px"><div class="tui-pane-title">Binary Inspector</div>` +
            `<div class="muted">No captured binary yet. Press 1 then F5 to run a scan.</div></div>`;
        } else {
          const regs = (ins.regions || []).map((r) =>
            `<div class="tui-row"><span>${esc(r.name)} (${r.exec ? "EXEC" : "data"})</span>` +
            `<span class="muted">off=0x${r.offset.toString(16)} size=${r.size}B ent=${r.entropy.toFixed(2)}</span></div>`
          ).join("");
          body = `<div class="tui-pane focused" style="min-height:320px"><div class="tui-pane-title">Binary Inspector — ${esc(ins.path)}</div>` +
            `<div>Format: <strong>${esc(ins.format)}</strong> &nbsp; Arch: ${esc(ins.arch || "-")} &nbsp; Size: ${ins.file_size} bytes</div>` +
            `<div class="muted">SHA-256: ${esc(ins.sha256 || "-")}</div>` +
            `<div class="muted">MD5: ${esc(ins.md5 || "-")}</div>` +
            `<div style="margin-top:8px"><strong>Sections (${(ins.regions || []).length}):</strong></div>${regs}</div>`;
        }
      }

      container.innerHTML =
        `<div class="tui-top">` +
          `<span><strong>Bootle</strong> <span class="muted">${esc(state.version)}</span> &nbsp; Target &#9830; <strong>${esc(sc ? sc.device : "-")}</strong> <span class="muted">${esc(sc ? sc.os : "")}</span></span>` +
          `<span class="muted">Wasm Sandbox (MEMFS)</span>` +
        `</div>` +
        `<div class="tui-tabs">` +
          `<div>` +
            `<span class="tui-tab${state.page === 0 ? " active" : ""}" data-page="0">1 Panes</span> ` +
            `<span class="tui-tab${state.page === 1 ? " active" : ""}" data-page="1">2 Findings (${fcount})</span> ` +
            `<span class="tui-tab${state.page === 2 ? " active" : ""}" data-page="2">3 Inspect</span>` +
          `</div>` +
          `<div class="muted">Arrow keys / Click to select &middot; F5 to scan &middot; G for GUI</div>` +
        `</div>` +
        body +
        `<div class="tui-bar">` +
          `<span class="muted">${esc(sc ? sc.title + " selected. Press F5 to scan." : "")}</span>` +
          `<div>` +
            `<button class="keycap" data-act="scan">F5</button><span class="muted" style="margin-right:10px">Scan</span>` +
            `<button class="keycap" data-act="expert">E</button><span class="muted" style="margin-right:10px">${state.expert ? "Simple view" : "Expert view"}</span>` +
            `<button class="keycap" data-act="gui">G</button><span class="muted">Switch to GUI</span>` +
          `</div>` +
        `</div>`;
    }

    container.addEventListener("click", (ev) => {
      const scEl = ev.target.closest("[data-sc]");
      if (scEl) {
        state.cursor = Number(scEl.dataset.sc);
        callbacks.onSelectScenario(state.scenarios[state.cursor].id);
        render();
        return;
      }
      const pEl = ev.target.closest("[data-page]");
      if (pEl) { state.page = Number(pEl.dataset.page); render(); return; }
      const fEl = ev.target.closest("[data-find]");
      if (fEl) { state.page = 1; state.findingCursor = Number(fEl.dataset.find); render(); return; }
      const actEl = ev.target.closest("[data-act]");
      if (actEl) {
        const a = actEl.dataset.act;
        if (a === "scan") callbacks.onScan();
        else if (a === "expert") { state.expert = !state.expert; render(); }
        else if (a === "gui") callbacks.onSwitchGui();
      }
    });

    container.addEventListener("keydown", (ev) => {
      if (ev.key === "F5") { ev.preventDefault(); callbacks.onScan(); }
      else if (ev.key === "ArrowDown" || ev.key === "j") {
        ev.preventDefault();
        if (state.page === 0 && state.scenarios.length) {
          state.cursor = (state.cursor + 1) % state.scenarios.length;
          callbacks.onSelectScenario(state.scenarios[state.cursor].id);
        } else if (state.page === 1 && state.report && state.report.findings.length) {
          state.findingCursor = Math.min(state.report.findings.length - 1, state.findingCursor + 1);
        }
        render();
      } else if (ev.key === "ArrowUp" || ev.key === "k") {
        ev.preventDefault();
        if (state.page === 0 && state.scenarios.length) {
          state.cursor = (state.cursor - 1 + state.scenarios.length) % state.scenarios.length;
          callbacks.onSelectScenario(state.scenarios[state.cursor].id);
        } else if (state.page === 1) {
          state.findingCursor = Math.max(0, state.findingCursor - 1);
        }
        render();
      } else if (ev.key === "1") { state.page = 0; render(); }
      else if (ev.key === "2") { state.page = 1; render(); }
      else if (ev.key === "3") { state.page = 2; render(); }
      else if (ev.key === "e" || ev.key === "E") { state.expert = !state.expert; render(); }
      else if (ev.key === "g" || ev.key === "G") { callbacks.onSwitchGui(); }
    });

    return {
      sync(data) {
        if (data.version !== undefined) state.version = data.version;
        if (data.scenarios) state.scenarios = data.scenarios;
        if (data.selectedId) {
          const idx = state.scenarios.findIndex((s) => s.id === data.selectedId);
          if (idx >= 0) state.cursor = idx;
        }
        if (data.report !== undefined) {
          state.report = data.report;
          state.findingCursor = 0;
        }
        render();
      },
      focus() { container.focus(); },
    };
  }

  return { create };
})();
