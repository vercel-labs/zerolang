import assert from "node:assert/strict";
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

type WasmInstanceLike = {
  exports: Record<string, unknown>;
};
type WasmApi = {
  Module: new (bytes: Uint8Array) => unknown;
  Instance: new (mod: unknown) => WasmInstanceLike;
};
const WASM_API = (globalThis as unknown as { WebAssembly: WasmApi }).WebAssembly;

const Q4_DIR = join(ROOT, "catalog/wasm/dot_q4_0_q8_0@0.0.0/wasm32");
const Q8_DIR = join(ROOT, "catalog/wasm/dot_q8_0_q8_0@0.0.0/wasm32");

function loadBytes(hexPath: string): Uint8Array {
  const parsed = parseHexInput(readFileSync(hexPath, "utf8"));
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

function xorshift32(state: { s: number }): number {
  let x = state.s >>> 0;
  x ^= x << 13;
  x ^= x >>> 17;
  x ^= x << 5;
  state.s = x >>> 0;
  return state.s;
}

test("wasm/dot_q4_0_q8_0 and wasm/dot_q8_0_q8_0 validate, verify, pass fmt/lint, and fail closed on tamper", () => {
  const specs = [
    { dir: Q4_DIR, hex: join(Q4_DIR, "src/wasm32/dot_q4_0_q8_0.hex"), bytes: 500, insns: 204 },
    { dir: Q8_DIR, hex: join(Q8_DIR, "src/wasm32/dot_q8_0_q8_0.hex"), bytes: 463, insns: 186 },
  ];
  for (const s of specs) {
    const val = runCli(["catalog", "validate", "--dir", s.dir, "--json"]);
    assert.equal(val.status, 0, val.stdout + val.stderr);
    const valRep = JSON.parse(val.stdout) as { ok: boolean; code: string; codeBytes: number };
    assert.equal(valRep.ok, true);
    assert.equal(valRep.code, "valid");
    assert.equal(valRep.codeBytes, s.bytes);

    const ver = runCli(["catalog", "verify", "--dir", s.dir, "--json"]);
    assert.equal(ver.status, 0, ver.stdout + ver.stderr);
    const verRep = JSON.parse(ver.stdout) as {
      ok: boolean;
      code: string;
      facts: { loops: number; instructions: number };
      cases: { executed: number; failed: number };
    };
    assert.equal(verRep.ok, true);
    assert.equal(verRep.code, "verified");
    assert.equal(verRep.facts.loops, 1);
    assert.equal(verRep.facts.instructions, s.insns);
    assert.equal(verRep.cases.executed, 4);
    assert.equal(verRep.cases.failed, 0);

    const fmt = runCli(["fmt", "--target", "wasm32-browser", "--file", s.hex, "--check"]);
    assert.equal(fmt.status, 0, fmt.stdout + fmt.stderr);

    const lint = runCli(["lint", "--target", "wasm32-browser", "--file", s.hex]);
    assert.equal(lint.status, 0, lint.stdout + lint.stderr);
  }

  // Negative tamper check on dot_q4_0_q8_0 (raw tamper fails validate; resealed bias tamper fails cases)
  const tmp = mkdtempSync(join(tmpdir(), "zerolang-ml-dots-"));
  try {
    const copy = join(tmp, "dot_q4_0_q8_0@0.0.0");
    copyCatalogBundle(Q4_DIR, copy);
    const hPath = join(copy, "src/wasm32/dot_q4_0_q8_0.hex");
    const mutated = readFileSync(hPath, "utf8").replace("41 03 fd ab 01", "41 02 fd ab 01");
    assert.notEqual(mutated, readFileSync(hPath, "utf8"));
    writeFileSync(hPath, mutated, "utf8");

    assert.notEqual(runCli(["catalog", "validate", "--dir", copy, "--json"]).status, 0);

    const parsedMut = parseHexInput(mutated);
    assert.equal(parsedMut.ok, true);
    if (parsedMut.ok) {
      const cPath = join(copy, "contract.json");
      const c = JSON.parse(readFileSync(cPath, "utf8")) as { code_sha256: string };
      c.code_sha256 = sha256Buffer(Buffer.from(parsedMut.bytes));
      writeFileSync(cPath, JSON.stringify(c, null, 2) + "\n", "utf8");
    }
    resealTempBundle(copy);
    assert.notEqual(runCli(["catalog", "verify", "--dir", copy, "--json"]).status, 0);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("dot_row_q4_0_q8_0 matches exact scalar integer oracle across multi-block rows in V8 and interpreter with guard canaries", () => {
  const bytes = loadBytes(join(Q4_DIR, "src/wasm32/dot_q4_0_q8_0.hex"));
  const v8Inst = new WASM_API.Instance(new WASM_API.Module(bytes));
  const v8Mem = new Uint8Array((v8Inst.exports.memory as { buffer: ArrayBuffer }).buffer);
  const v8Fn = v8Inst.exports.dot_row_q4_0_q8_0 as (w: number, x: number, o: number, nb: number) => number;

  const dec = decodeWasmModule(bytes);
  assert.equal(dec.ok, true);
  if (!dec.ok) return;
  const zInstRes = instantiateModule(dec.module);
  assert.equal(zInstRes.ok, true);
  if (!zInstRes.ok) return;
  const zInst = zInstRes.instance;
  const zMem = zInst.memories[0]!.bytes;

  const rng = { s: 0x13579bdf };
  const nb = 32;
  const wPtr = 128;
  const xPtr = 4096;
  const outPtr = 16384;

  // Plant canaries immediately before and after out slice
  const canaryPre = [0xaa, 0xbb, 0xcc, 0xdd];
  const canaryPost = [0x11, 0x22, 0x33, 0x44];
  for (let k = 0; k < 4; k++) {
    v8Mem[outPtr - 4 + k] = canaryPre[k]!;
    zMem[outPtr - 4 + k] = canaryPre[k]!;
    v8Mem[outPtr + nb * 4 + k] = canaryPost[k]!;
    zMem[outPtr + nb * 4 + k] = canaryPost[k]!;
  }

  const expected: number[] = [];
  for (let b = 0; b < nb; b++) {
    const wb = wPtr + b * 18;
    const xb = xPtr + b * 34;
    v8Mem[wb] = 0x00; v8Mem[wb + 1] = 0x3c;
    zMem[wb] = 0x00; zMem[wb + 1] = 0x3c;
    v8Mem[xb] = 0x00; v8Mem[xb + 1] = 0x3c;
    zMem[xb] = 0x00; zMem[xb + 1] = 0x3c;
    let sum = 0;
    for (let j = 0; j < 16; j++) {
      const qByte = b === 0 ? 0x00 : b === 1 ? 0xff : (xorshift32(rng) & 0xff);
      const xLo = b === 0 ? 0x80 : b === 1 ? 0x7f : (xorshift32(rng) & 0xff);
      const xHi = b === 0 ? 0x80 : b === 1 ? 0x80 : (xorshift32(rng) & 0xff);
      v8Mem[wb + 2 + j] = qByte;
      zMem[wb + 2 + j] = qByte;
      v8Mem[xb + 2 + j] = xLo;
      zMem[xb + 2 + j] = xLo;
      v8Mem[xb + 18 + j] = xHi;
      zMem[xb + 18 + j] = xHi;
      const wLo = (qByte & 0x0f) - 8;
      const wHi = ((qByte >>> 4) & 0x0f) - 8;
      const sLo = (xLo << 24) >> 24;
      const sHi = (xHi << 24) >> 24;
      sum += wLo * sLo + wHi * sHi;
    }
    expected.push(sum | 0);
  }

  assert.equal(v8Fn(wPtr, xPtr, outPtr, nb), 0);
  const zr = callExport(zInst, "dot_row_q4_0_q8_0", [i32Val(wPtr), i32Val(xPtr), i32Val(outPtr), i32Val(nb)]);
  assert.equal(zr.status, "returned", JSON.stringify(zr));
  assert.equal((zr.values[0] as { a: number }).a, 0);

  const v8View = new DataView(v8Mem.buffer);
  const zView = new DataView(zMem.buffer, zMem.byteOffset);
  for (let b = 0; b < nb; b++) {
    assert.equal(v8View.getInt32(outPtr + b * 4, true), expected[b], `V8 block ${b}`);
    assert.equal(zView.getInt32(outPtr + b * 4, true), expected[b], `interp block ${b}`);
  }
  for (let k = 0; k < 4; k++) {
    assert.equal(v8Mem[outPtr - 4 + k], canaryPre[k]);
    assert.equal(zMem[outPtr - 4 + k], canaryPre[k]);
    assert.equal(v8Mem[outPtr + nb * 4 + k], canaryPost[k]);
    assert.equal(zMem[outPtr + nb * 4 + k], canaryPost[k]);
  }
});

test("dot_row_q8_0_q8_0 matches exact scalar integer oracle including both -128 edge cases in V8 and interpreter", () => {
  const bytes = loadBytes(join(Q8_DIR, "src/wasm32/dot_q8_0_q8_0.hex"));
  const v8Inst = new WASM_API.Instance(new WASM_API.Module(bytes));
  const v8Mem = new Uint8Array((v8Inst.exports.memory as { buffer: ArrayBuffer }).buffer);
  const v8Fn = v8Inst.exports.dot_row_q8_0_q8_0 as (w: number, x: number, o: number, nb: number) => number;

  const dec = decodeWasmModule(bytes);
  assert.equal(dec.ok, true);
  if (!dec.ok) return;
  const zInstRes = instantiateModule(dec.module);
  assert.equal(zInstRes.ok, true);
  if (!zInstRes.ok) return;
  const zInst = zInstRes.instance;
  const zMem = zInst.memories[0]!.bytes;

  const rng = { s: 0x2468ace1 };
  const nb = 24;
  const wPtr = 64;
  const xPtr = 4096;
  const outPtr = 16384;

  const expected: number[] = [];
  for (let b = 0; b < nb; b++) {
    const wb = wPtr + b * 34;
    const xb = xPtr + b * 34;
    let sum = 0;
    for (let j = 0; j < 32; j++) {
      // Block 0: w=-128, x=-128; Block 1: w=-1, x=-128; Block 2: w=-128, x=127; rest: PRNG
      const wByte = b === 0 ? 0x80 : b === 1 ? 0xff : b === 2 ? 0x80 : (xorshift32(rng) & 0xff);
      const xByte = b === 0 ? 0x80 : b === 1 ? 0x80 : b === 2 ? 0x7f : (xorshift32(rng) & 0xff);
      v8Mem[wb + 2 + j] = wByte;
      zMem[wb + 2 + j] = wByte;
      v8Mem[xb + 2 + j] = xByte;
      zMem[xb + 2 + j] = xByte;
      sum += ((wByte << 24) >> 24) * ((xByte << 24) >> 24);
    }
    expected.push(sum | 0);
  }

  assert.equal(v8Fn(wPtr, xPtr, outPtr, nb), 0);
  const zr = callExport(zInst, "dot_row_q8_0_q8_0", [i32Val(wPtr), i32Val(xPtr), i32Val(outPtr), i32Val(nb)]);
  assert.equal(zr.status, "returned", JSON.stringify(zr));
  assert.equal((zr.values[0] as { a: number }).a, 0);

  const v8View = new DataView(v8Mem.buffer);
  const zView = new DataView(zMem.buffer, zMem.byteOffset);
  for (let b = 0; b < nb; b++) {
    assert.equal(v8View.getInt32(outPtr + b * 4, true), expected[b], `V8 block ${b}`);
    assert.equal(zView.getInt32(outPtr + b * 4, true), expected[b], `interp block ${b}`);
  }
});
