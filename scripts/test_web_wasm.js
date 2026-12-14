#!/usr/bin/env node
"use strict";

const path = require("path");

const wasmJsPath = path.resolve(process.argv[2] || "build/web-dist/bootle_wasm.js");
const createBootleWasm = require(wasmJsPath);

function assert(cond, msg) {
  if (!cond) {
    console.error("ASSERT FAILED:", msg);
    process.exit(1);
  }
}

(async () => {
  const m = await createBootleWasm();
  const ver = m.UTF8ToString(m._bootle_wasm_version());
  assert(ver && ver.length > 0, "version string non-empty");
  console.log("Wasm version:", ver);

  const scenarios = JSON.parse(m.UTF8ToString(m._bootle_wasm_list_scenarios()));
  assert(Array.isArray(scenarios) && scenarios.length >= 4, "expected >= 4 scenarios");

  for (const s of scenarios) {
    const p = m.stringToNewUTF8(s.id);
    const rep = JSON.parse(m.UTF8ToString(m._bootle_wasm_scan_scenario(p)));
    m._free(p);
    console.log(`Scenario ${s.id}: verdict=${rep.verdict}, findings=${rep.findings.length}, inspect=${rep.inspect ? rep.inspect.format : "none"}`);
    assert(rep.verdict === s.expected, `${s.id}: got verdict ${rep.verdict}, expected ${s.expected}`);
    if (s.expected === "THREATS") {
      assert(rep.findings.length > 0, `${s.id}: expected findings`);
    } else if (s.expected === "CLEAN") {
      assert(rep.findings.length === 0, `${s.id}: expected 0 findings`);
    }
    assert(rep.inspect && rep.inspect.sha256 && rep.inspect.sha256.length === 64, `${s.id}: expected captured binary with SHA-256`);
    assert(Array.isArray(rep.logs) && rep.logs.length > 0, `${s.id}: expected captured engine logs`);
  }

  // Test custom file analysis (Rovnix MBR 512 bytes)
  const mbr = new Uint8Array(512);
  mbr.set([0xfa, 0x31, 0xc0, 0x8e, 0xd8, 0x8e, 0xd0, 0xbc, 0x00, 0x7c, 0xfb, 0xcd, 0x13], 0);
  mbr[510] = 0x55;
  mbr[511] = 0xaa;
  const np = m.stringToNewUTF8("rovnix_sample.mbr");
  const dp = m._malloc(mbr.length);
  m.HEAPU8.set(mbr, dp);
  const custom = JSON.parse(m.UTF8ToString(m._bootle_wasm_analyze_file(np, dp, mbr.length)));
  m._free(np);
  m._free(dp);
  console.log(`Custom upload: verdict=${custom.verdict}, rules=${custom.findings.map((f) => f.rule).join(",")}`);
  assert(custom.verdict === "THREATS", "custom Rovnix MBR should return THREATS");
  assert(custom.findings.some((f) => f.rule === "MBR_BOOTKIT_ROVNIX"), "should match MBR_BOOTKIT_ROVNIX");
  assert(custom.inspect && custom.inspect.format === "MBR boot sector", "inspect should identify MBR boot sector");

  console.log("All Bootle WebAssembly smoke tests passed.");
})().catch((err) => {
  console.error(err);
  process.exit(1);
});
