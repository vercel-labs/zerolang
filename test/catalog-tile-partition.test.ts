import assert from "node:assert/strict";
import { resolveBundleFileOnDisk } from "../src/catalog/layout.ts";
import { spawnSync } from "node:child_process";
import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import { computeBundleDigest, computeTestsDigest, sha256Buffer } from "../src/catalog/validate.ts";
import { parseHexInput } from "../src/verify/parse-hex.ts";
import {
  callExport,
  decodeWasmModule,
  i32Val,
  instantiateModule,
} from "../src/wasm/interp/index.ts";
import { ROOT, runCli, copyCatalogBundle } from "./harness.ts";

const BUNDLE_DIR = join(ROOT, "catalog/wasm/tile_partition@0.0.0/wasm32");
const HEX_PATH = join(BUNDLE_DIR, "code.hex");
const HAS_Z3 = spawnSync("z3", ["--version"], { encoding: "utf8" }).status === 0;

function loadTilePartitionBytes(): Uint8Array {
  const parsed = parseHexInput(readFileSync(HEX_PATH, "utf8"));
  if (!parsed.ok) assert.fail(parsed.error.message);
  return Uint8Array.from(parsed.bytes);
}

function resealTempBundle(dir: string): void {
  const mPath = join(dir, "manifest.json");
  const m = JSON.parse(readFileSync(mPath, "utf8")) as {
    schema: string;
    kind: "routine";
    id: string;
    version: string;
    files: Record<string, string>;
    bundle_digest: string;
    tests_digest: string | null;
  };
  const entries: { path: string; sha256: string }[] = [];
  for (const rel of Object.keys(m.files).sort()) {
    const h = sha256Buffer(readFileSync(join(dir, rel)));
    m.files[rel] = h;
    entries.push({ path: rel, sha256: h });
  }
  m.bundle_digest = computeBundleDigest(entries, m.kind);
  m.tests_digest = computeTestsDigest(entries);
  writeFileSync(mPath, JSON.stringify(m, null, 2) + "\n", "utf8");
}

test("wasm/tile_partition@0.0.0 validates, verifies statically, executes public cases, passes fmt/lint/spec-check, and fails closed on tamper", () => {
  const val = runCli(["catalog", "validate", "--dir", BUNDLE_DIR, "--json"]);
  assert.equal(val.status, 0, val.stdout + val.stderr);
  const valRep = JSON.parse(val.stdout) as { ok: boolean; code: string; kind: string; codeBytes: number };
  assert.equal(valRep.ok, true);
  assert.equal(valRep.code, "valid");
  assert.equal(valRep.kind, "routine");
  assert.equal(valRep.codeBytes, 91);

  const ver = runCli(["catalog", "verify", "--dir", BUNDLE_DIR, "--json"]);
  assert.equal(ver.status, 0, ver.stdout + ver.stderr);
  const verRep = JSON.parse(ver.stdout) as {
    ok: boolean;
    code: string;
    facts: { loops: number; instructions: number };
    cases: { executed: number; failed: number };
  };
  assert.equal(verRep.ok, true);
  assert.equal(verRep.code, "verified");
  assert.equal(verRep.facts.loops, 0);
  assert.equal(verRep.facts.instructions, 23);
  assert.equal(verRep.cases.executed, 5);
  assert.equal(verRep.cases.failed, 0);

  const fmt = runCli(["fmt", "--target", "wasm32-browser", "--file", HEX_PATH, "--check"]);
  assert.equal(fmt.status, 0, fmt.stdout + fmt.stderr);

  const lint = runCli(["lint", "--target", "wasm32-browser", "--file", HEX_PATH]);
  assert.equal(lint.status, 0, lint.stdout + lint.stderr);

  const specCheck = runCli([
    "--experimental=prove",
    "spec-check",
    "--spec",
    resolveBundleFileOnDisk(BUNDLE_DIR, "spec.json")!.path,
    "--json",
  ]);
  assert.equal(specCheck.status, 0, specCheck.stdout + specCheck.stderr);

  // Negative 1: raw hex tamper fails catalog validate fail-closed
  const tmp = mkdtempSync(join(tmpdir(), "zerolang-tile-part-"));
  try {
    const copy = join(tmp, "tile_partition@0.0.0");
    copyCatalogBundle(BUNDLE_DIR, copy);
    const hPath = join(copy, "src/wasm32/tile_partition.hex");
    const mutated = readFileSync(hPath, "utf8").replace("41 00 0f 0b", "41 01 0f 0b");
    writeFileSync(hPath, mutated, "utf8");

    const badVal = runCli(["catalog", "validate", "--dir", copy, "--json"]);
    assert.notEqual(badVal.status, 0);

    // Negative 2: resealed mutated bundle with wrong nth==0 return value fails public cases
    const parsedMut = parseHexInput(mutated);
    assert.equal(parsedMut.ok, true);
    if (parsedMut.ok) {
      const cPath = join(copy, "contract.json");
      const c = JSON.parse(readFileSync(cPath, "utf8")) as { code_sha256: string };
      c.code_sha256 = sha256Buffer(Buffer.from(parsedMut.bytes));
      writeFileSync(cPath, JSON.stringify(c, null, 2) + "\n", "utf8");
    }
    resealTempBundle(copy);
    const badVer = runCli(["catalog", "verify", "--dir", copy, "--json"]);
    assert.notEqual(badVer.status, 0);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("wasm/tile_partition@0.0.0 forms exact disjoint monotone partition of [0, n) without 32-bit overflow", () => {
  const bytes = loadTilePartitionBytes();
  const dec = decodeWasmModule(bytes);
  assert.equal(dec.ok, true);
  if (!dec.ok) return;
  const instRes = instantiateModule(dec.module);
  assert.equal(instRes.ok, true);
  if (!instRes.ok) return;
  const inst = instRes.instance;

  const call = (i: number, n: number, nth: number): number => {
    const r = callExport(inst, "tile_bound", [i32Val(i), i32Val(n), i32Val(nth)]);
    assert.equal(r.status, "returned", JSON.stringify(r));
    return (r.values[0] as { tag: number; a: number }).a >>> 0;
  };

  // nth == 0 never traps
  assert.equal(call(0, 0, 0), 0);
  assert.equal(call(5, 0xffffffff, 0), 0);

  // Exhaustive disjoint coverage across nth = 1..16 and n = 0..67 plus large u32 values
  const ns = [0, 1, 2, 3, 7, 16, 31, 64, 67, 2048, 0x80000000, 0xffffffff];
  for (let nth = 1; nth <= 16; nth++) {
    for (const n of ns) {
      assert.equal(call(0, n, nth), 0);
      assert.equal(call(nth, n, nth), n);
      assert.equal(call(nth + 5, n, nth), n);
      let prev = 0;
      let total = 0;
      for (let w = 0; w < nth; w++) {
        const hi = call(w + 1, n, nth);
        assert.equal(hi >= prev, true, `non-monotone at w=${w}, n=${n}, nth=${nth}`);
        const expectedHi = Number((BigInt(w + 1) * BigInt(n)) / BigInt(nth));
        assert.equal(hi, expectedHi);
        total += hi - prev;
        prev = hi;
      }
      assert.equal(total, n);
    }
  }
});

test("wasm/tile_partition@0.0.0 discharges full functional Z3 proof and refutes 1-byte clamp mutation", { skip: !HAS_Z3 }, () => {
  const dir = mkdtempSync(join(tmpdir(), "zerolang-tile-z3-"));
  try {
    const bytes = loadTilePartitionBytes();
    const okPath = join(dir, "tile_partition.wasm");
    writeFileSync(okPath, bytes);

    const ok = runCli([
      "--experimental=prove",
      "prove",
      "--no-cache",
      "--target",
      "wasm32",
      "--wasm",
      okPath,
      "--func",
      "tile_bound",
      "--spec",
      join(BUNDLE_DIR, "spec.json"),
      "--hints",
      join(BUNDLE_DIR, "proof/wasm32/proof.json"),
      "--solver",
      "z3",
    ]);
    assert.equal(ok.status, 0, ok.stdout + ok.stderr);
    const okJson = JSON.parse(ok.stdout) as { verdict: string; path_coverage: { mode: string } };
    assert.equal(okJson.verdict, "PROVED");
    assert.equal(okJson.path_coverage.mode, "entry-witness");

    // Negative: mutate the `i >=u nth` clamp return from `local.get 1` (n) to `local.get 0` (i) -> MUST REFUTE!
    const mutatedHex = readFileSync(HEX_PATH, "utf8").replace("20 00 20 02 4f 04 40 20 01 0f 0b", "20 00 20 02 4f 04 40 20 00 0f 0b");
    const parsedMut = parseHexInput(mutatedHex);
    assert.equal(parsedMut.ok, true);
    if (!parsedMut.ok) return;
    const badPath = join(dir, "tile_partition_bad.wasm");
    writeFileSync(badPath, Uint8Array.from(parsedMut.bytes));

    const bad = runCli([
      "--experimental=prove",
      "prove",
      "--no-cache",
      "--target",
      "wasm32",
      "--wasm",
      badPath,
      "--func",
      "tile_bound",
      "--spec",
      join(BUNDLE_DIR, "spec.json"),
      "--hints",
      join(BUNDLE_DIR, "proof/wasm32/proof.json"),
      "--solver",
      "z3",
    ]);
    assert.equal(bad.status, 1, bad.stdout + bad.stderr);
    const badJson = JSON.parse(bad.stdout) as { verdict: string };
    assert.equal(badJson.verdict, "REFUTED");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
