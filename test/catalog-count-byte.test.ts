import { test } from "node:test";
import assert from "node:assert/strict";
import { cpSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { validateBundleDir } from "../src/catalog/validate.ts";
import { verifyLeaf } from "../src/verify/index.ts";
import { parseHexInput } from "../src/verify/parse-hex.ts";
import { ROOT, runCli } from "./harness.ts";

/** The routine a new program can start from: count the bytes equal to one constant. */
const BUNDLE: string = join(ROOT, "catalog", "core", "count_byte@1.0.0");

type PublicCase = { name: string; buf_hex: string; buf_offset: number; max_len: number; expected_rax: number };

function hexOf(text: string): Uint8Array {
  if (text.length === 0) {
    return new Uint8Array(0);
  }
  const parsed = parseHexInput(text);
  assert.equal(parsed.ok, true);
  return Uint8Array.from(parsed.ok ? parsed.bytes : []);
}

function toHex(bytes: Uint8Array): string {
  const out: string[] = [];
  for (const byte of bytes) {
    out.push(byte.toString(16).padStart(2, "0"));
  }
  return out.join("");
}

test("the count_byte bundle validates against its contract and manifest", () => {
  const report = validateBundleDir(BUNDLE);
  assert.equal(report.ok, true, report.message);
  assert.equal(report.code, "valid");
  assert.equal(report.id, "core/count_byte");
  assert.equal(report.version, "1.0.0");
  assert.equal(report.codeBytes, 30);
  assert.equal(report.checkedFiles, 7);
  assert.equal(report.errors.length, 0);

  const manifest = JSON.parse(readFileSync(join(BUNDLE, "manifest.json"), "utf8")) as { bundle_digest: string };
  assert.equal(report.bundleDigest, manifest.bundle_digest);
});

test("the count_byte bundle verifies as a leaf", () => {
  const parsed = parseHexInput(readFileSync(join(BUNDLE, "x86_64.hex"), "utf8"));
  assert.equal(parsed.ok, true);
  const verified = verifyLeaf(parsed.ok ? parsed.bytes : []);
  assert.equal(verified.ok, true, verified.ok ? "" : verified.message);
  assert.deepEqual(verified.ok ? verified.facts : null, {
    bytes: 30,
    instructions: 12,
    loops: 1,
    stackBytes: 0,
    calleeSavedUsed: [],
    branches: 3,
    calls: 0,
  });
});

test("every public case of the count_byte bundle passes in the guest", () => {
  const suite = JSON.parse(readFileSync(join(BUNDLE, "tests", "public.json"), "utf8")) as { cases: PublicCase[] };
  assert.equal(suite.cases.length, 6);
  for (const item of suite.cases) {
    const bytes = hexOf(item.buf_hex);
    const slice = bytes.slice(item.buf_offset, item.buf_offset + item.max_len);
    const run = runCli(["run-leaf", "--code-hex-file", join(BUNDLE, "x86_64.hex"), "--stdin-hex", toHex(slice)]);
    assert.equal(run.status, 0, item.name + ": " + run.stderr);
    const report = JSON.parse(run.stdout) as { outcome: string; resultDec: string };
    assert.equal(report.outcome, "returned", item.name);
    assert.equal(report.resultDec, String(item.expected_rax), item.name);
  }
});

test("a bundle whose bytes changed fails validation", () => {
  const copy = mkdtempSync(join(tmpdir(), "zerolang-bundle-"));
  cpSync(BUNDLE, copy, { recursive: true });
  const path = join(copy, "x86_64.hex");
  writeFileSync(path, readFileSync(path, "utf8").replace("80 f9 20", "80 f9 21"));
  const report = validateBundleDir(copy);
  assert.equal(report.ok, false);
  assert.equal(report.code, "catalog-digest-mismatch");
  assert.equal(report.errors.length > 0, true);
});
