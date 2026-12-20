/**
 * Regression for vercel-labs/zerolang#613: on v0.13.0 a wasm tool reported the right
 * fault but named a source line from a stale hex file, a line that held `i32.add` for a
 * fault raised by `i32.div_u`.
 *
 * Each of `fuzz`, `trace`, and `profile` maps a module byte offset to a line of the
 * `--source` file. That line is only evidence about the fault when the source and the
 * module hold the same byte at the offset, so all three refuse a source that disagrees,
 * the way `fuzz --elf` does. Runs under both Node and `ZERO_BIN=dist/zero`.
 */
import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import { runCli } from "./harness.ts";

/** The module from the issue: `(i32, i32) -> i32` dividing its first argument by the second. */
const DIVIDE_HEX =
  "00 61 73 6d 01 00 00 00 01 07 01 60 02 7f 7f 01 7f\n" +
  "03 02 01 00 07 07 01 03 72 75 6e 00 00\n" +
  "0a 09 01 07 00 20 00 20 01 6e 0b\n";

function fresh(): string {
  return mkdtempSync(join(tmpdir(), "zerolang-wasm-source-"));
}

type Refusal = { ok: boolean; code: string; line?: number };
type FuzzReport = {
  code: string;
  faults: { mnemonic: string; source: { line: number | null; offset: number } | null }[];
};
type TraceReport = {
  ok: boolean;
  code: string;
  status: string;
  byteOffset: number | null;
  source: { line: number } | null;
};
type ProfileReport = { ok: boolean; code: string; detail: string };

test("every wasm tool refuses a source that does not describe the module", () => {
  const dir = fresh();
  const divideHex = join(dir, "divide.hex");
  const staleHex = join(dir, "sum.hex");
  const wasmPath = join(dir, "divide.wasm");
  writeFileSync(divideHex, DIVIDE_HEX);
  /* The same module with the final `i32.div_u` (0x6e) written as `i32.add` (0x6a). Its
     byte offset is unchanged, so a tool that trusts the file names line 3, which holds
     an instruction the module does not run. */
  writeFileSync(staleHex, DIVIDE_HEX.replace("6e 0b", "6a 0b"));
  const packed = runCli(["pack", "--file", divideHex, "--out", wasmPath]);
  assert.equal(packed.status, 0, packed.stdout + packed.stderr);

  const fuzz = runCli(["fuzz", "--wasm", wasmPath, "--source", staleHex, "--seed", "7", "--iterations", "1"]);
  assert.equal(fuzz.status, 1);
  assert.equal(fuzz.stderr, "");
  const fuzzRefusal = JSON.parse(fuzz.stdout.trimEnd()) as Refusal;
  assert.equal(fuzzRefusal.ok, false);
  assert.equal(fuzzRefusal.code, "source-image-mismatch");
  assert.equal(fuzzRefusal.line, 3);

  const trace = runCli([
    "trace",
    "--wasm",
    wasmPath,
    "--source",
    staleHex,
    "--invoke",
    "run",
    "--arg",
    "i32:1",
    "--arg",
    "i32:0",
  ]);
  assert.equal(trace.status, 1);
  assert.equal(trace.stderr, "");
  const traceReport = JSON.parse(trace.stdout) as TraceReport;
  assert.equal(traceReport.ok, false);
  assert.equal(traceReport.code, "source-image-mismatch");
  assert.equal(traceReport.status, "source-image-mismatch");
  assert.equal(traceReport.byteOffset, 39);
  assert.equal(traceReport.source?.line, 3);

  const profile = runCli([
    "profile",
    "--wasm",
    wasmPath,
    "--source",
    staleHex,
    "--invoke",
    "run",
    "--arg",
    "i32:1",
    "--arg",
    "i32:0",
  ]);
  assert.equal(profile.status, 1);
  assert.equal(profile.stderr, "");
  const profileReport = JSON.parse(profile.stdout) as ProfileReport;
  assert.equal(profileReport.ok, false);
  assert.equal(profileReport.code, "source-image-mismatch");
  assert.ok(profileReport.detail.includes("line 3"), profileReport.detail);

  /* The module's own source is accepted, and the fault is named on the line that holds
     the div: offset 39, line 3. */
  const matching = runCli(["fuzz", "--wasm", wasmPath, "--source", divideHex, "--seed", "7", "--iterations", "1"]);
  assert.equal(matching.status, 1);
  const matchingReport = JSON.parse(matching.stdout) as FuzzReport;
  assert.equal(matchingReport.code, "fuzz-crashed");
  assert.equal(matchingReport.faults[0]?.mnemonic, "i32.div_u");
  assert.equal(matchingReport.faults[0]?.source?.line, 3);

  /* A source that runs past the end of the module names bytes the module does not hold. */
  const longerHex = join(dir, "longer.hex");
  writeFileSync(longerHex, DIVIDE_HEX + "00\n");
  const longer = runCli(["fuzz", "--wasm", wasmPath, "--source", longerHex, "--iterations", "1"]);
  assert.equal(longer.status, 1);
  assert.equal((JSON.parse(longer.stdout.trimEnd()) as Refusal).code, "source-length-mismatch");
});

test("a wasm source that stops before the end of the module is read as a prefix", () => {
  const dir = fresh();
  const wasmPath = join(dir, "divide.wasm");
  writeFileSync(join(dir, "divide.hex"), DIVIDE_HEX);
  const packed = runCli(["pack", "--file", join(dir, "divide.hex"), "--out", wasmPath]);
  assert.equal(packed.status, 0, packed.stdout + packed.stderr);

  /* The first two lines describe the module's first 33 bytes and agree with them, so the
     source is accepted even though it stops before the function body. */
  const prefixHex = join(dir, "prefix.hex");
  writeFileSync(prefixHex, DIVIDE_HEX.split("\n").slice(0, 2).join("\n") + "\n");
  const prefix = runCli(["fuzz", "--wasm", wasmPath, "--source", prefixHex, "--seed", "7", "--iterations", "1"]);
  assert.equal(prefix.status, 1);
  const report = JSON.parse(prefix.stdout) as FuzzReport;
  assert.equal(report.code, "fuzz-crashed");
  const faultSource = report.faults[0]?.source;
  assert.equal(faultSource?.line, null, "an offset past the source has no line");
  assert.equal(faultSource?.offset, 39);
});
