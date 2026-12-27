import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { spawnSync } from "node:child_process";

import {
  analyzeLayoutSamples,
  LAYOUT_REPORT_SCHEMA,
  LAYOUT_SAMPLES_JSON_SCHEMA,
  parseLayoutOffsets,
  parseLayoutSamplesJson,
  runLeafLayoutSweep,
} from "../src/profile/layout-sensitivity.ts";
import { DEFAULT_LIMITS, guestArguments, isArm64EmuBackend } from "../src/host/guest-exec.ts";

test("layout-sensitivity: detects 15% code-layout variance with low within-offset noise", () => {
  const report = analyzeLayoutSamples(
    [
      { offset: 0, samples_ns: [1000, 1005, 998, 1002, 1000] },
      { offset: 16, samples_ns: [1040, 1044, 1038, 1041, 1042] },
      { offset: 32, samples_ns: [1150, 1152, 1148, 1151, 1149] },
      { offset: 48, samples_ns: [1010, 1012, 1009, 1011, 1010] },
    ],
    { mode: "samples", thresholdPct: 5 },
  );

  assert.equal(report.schema, LAYOUT_REPORT_SCHEMA);
  assert.equal(report.layout_sensitive, true);
  assert.equal(report.diagnosis, "layout-sensitive");
  assert.equal(report.fastest_offset, 0);
  assert.equal(report.slowest_offset, 32);
  assert.equal(report.spread_permille, 150);
  assert.equal(report.speedup_label, "1.15× faster");
  assert.ok(report.between_offset_variance_ns2 > 0);
  assert.ok(report.between_offset_stddev_ns > 50);
  assert.ok(report.signal_to_noise_permille > 5000);
});

test("layout-sensitivity: distinguishes layout-stable and noisy-host distributions", () => {
  const stable = analyzeLayoutSamples(
    [
      { offset: 0, samples_ns: [1000, 1002, 1001, 999, 1000] },
      { offset: 32, samples_ns: [1010, 1012, 1009, 1011, 1010] },
    ],
    { mode: "samples", thresholdPct: 5 },
  );
  assert.equal(stable.layout_sensitive, false);
  assert.equal(stable.diagnosis, "layout-stable");
  assert.equal(stable.spread_permille, 10);

  const noisy = analyzeLayoutSamples(
    [
      { offset: 0, samples_ns: [800, 1000, 1300, 900, 1400] },
      { offset: 32, samples_ns: [850, 1100, 1450, 950, 1500] },
    ],
    { mode: "samples", thresholdPct: 5 },
  );
  assert.equal(noisy.layout_sensitive, false);
  assert.equal(noisy.diagnosis, "noisy-host");

  // Regression: when spread < threshold (1%) but within-offset noise (20% CV) overwhelms threshold (5%),
  // the host is noisy and MUST NOT be reported as layout-stable.
  const noisyLowSpread = analyzeLayoutSamples(
    [
      { offset: 0, samples_ns: [700, 1000, 1300, 800, 1200] },
      { offset: 32, samples_ns: [710, 1010, 1310, 810, 1210] },
    ],
    { mode: "samples", thresholdPct: 5 },
  );
  assert.equal(noisyLowSpread.layout_sensitive, false);
  assert.equal(noisyLowSpread.diagnosis, "noisy-host");
});

test("layout-sensitivity: refuses live sweep when target falls back to AArch64 emulator", () => {
  if (!isArm64EmuBackend("linux-aarch64")) return;
  const res = runLeafLayoutSweep(
    new Uint8Array([0x00, 0x00, 0x80, 0xd2, 0xc0, 0x03, 0x5f, 0xd6]),
    new Uint8Array(0),
    { offsets: [0, 16], repeats: 2, targetArch: "linux-aarch64" },
  );
  assert.equal(res.ok, false);
  if (!res.ok) assert.equal(res.code, "layout-emulator-unsupported");
});

test("layout-sensitivity: guestArguments forwards --code-va for unmodified leaf alignment sweeps", () => {
  const args = guestArguments(
    {
      code: new Uint8Array([0x31, 0xc0, 0xc3]),
      stdin: new Uint8Array(0),
      limits: DEFAULT_LIMITS,
      trace: false,
      maxSteps: 0,
      unverified: false,
      requireNamespaces: true,
      codeVa: 0x10020,
    },
    "/tmp/code.bin",
    "/tmp/stdin.bin",
  );
  const idx = args.indexOf("--code-va");
  assert.ok(idx >= 0, "guestArguments must emit --code-va when req.codeVa is set");
  assert.equal(args[idx + 1], "0x10020");
});

test("layout-sensitivity: CLI zero profile --layout-check --layout-input and negative controls", () => {
  const dir = mkdtempSync(join(tmpdir(), "zero-layout-"));
  try {
    const samplePath = join(dir, "samples.json");
    writeFileSync(
      samplePath,
      JSON.stringify({
        schema: LAYOUT_SAMPLES_JSON_SCHEMA,
        offsets: [
          { offset: 0, samples_ns: [2000, 2004, 1998, 2002, 2000] },
          { offset: 16, samples_ns: [2320, 2325, 2318, 2322, 2320] },
          { offset: 64, samples_ns: [2010, 2012, 2008, 2011, 2010] },
        ],
      }),
    );

    const res = spawnSync(
      process.execPath,
      ["src/cli.ts", "profile", "--layout-check", "--layout-input", samplePath, "--threshold-pct", "5", "--json"],
      { encoding: "utf8" },
    );
    assert.equal(res.status, 0, res.stderr);
    const out = JSON.parse(res.stdout) as {
      ok: boolean;
      layout_sensitive: boolean;
      diagnosis: string;
      spread_permille: number;
      speedup_label: string;
    };
    assert.equal(out.ok, true);
    assert.equal(out.layout_sensitive, true);
    assert.equal(out.diagnosis, "layout-sensitive");
    assert.equal(out.spread_permille, 160);
    assert.equal(out.speedup_label, "1.16× faster");

    // Negative control 1: symlinked layout-input refused
    const linkPath = join(dir, "samples-link.json");
    symlinkSync(samplePath, linkPath);
    const linkRes = spawnSync(
      process.execPath,
      ["src/cli.ts", "profile", "--layout-check", "--layout-input", linkPath, "--json"],
      { encoding: "utf8" },
    );
    assert.notEqual(linkRes.status, 0, "symlinked layout-input must be refused");

    // Negative control 2: unaligned, single, or oversized offset list refused
    assert.equal(parseLayoutOffsets("0,3").ok, false);
    assert.equal(parseLayoutOffsets("0").ok, false);
    assert.equal(parseLayoutOffsets("0,4096").ok, false);
    assert.equal(parseLayoutOffsets("0,".repeat(600) + "16").ok, false);
    assert.equal(parseLayoutOffsets("0,0x10,32").ok, true);

    // Negative control 3: invalid JSON schema / non-positive / overflow sample refused
    assert.equal(parseLayoutSamplesJson(JSON.stringify({ schema: "wrong", offsets: [] })).ok, false);
    assert.equal(
      parseLayoutSamplesJson(
        JSON.stringify({
          schema: LAYOUT_SAMPLES_JSON_SCHEMA,
          offsets: [
            { offset: 0, samples_ns: [0, 10] },
            { offset: 16, samples_ns: [10, 10] },
          ],
        }),
      ).ok,
      false,
    );
    assert.equal(
      parseLayoutSamplesJson(
        JSON.stringify({
          schema: LAYOUT_SAMPLES_JSON_SCHEMA,
          offsets: [
            { offset: 0, samples_ns: [1e200, 10] },
            { offset: 16, samples_ns: [10, 10] },
          ],
        }),
      ).ok,
      false,
    );
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
