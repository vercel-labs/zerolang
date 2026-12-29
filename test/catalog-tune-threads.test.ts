import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import { computeBundleDigest, computeTestsDigest, sha256Buffer } from "../src/catalog/validate.ts";
import { checkWasmModuleMatchesContract, validateWasmContract } from "../src/catalog/wasm-contract.ts";
import { MAX_WASM_PUBLIC_CASES, runWasmPublicCases } from "../src/catalog/wasm-cases.ts";
import { parseJson } from "../src/catalog/json.ts";
import { decodeWasmModule as decodePrimaryWasm } from "../src/wasm/decode.ts";
import { parseHexInput } from "../src/verify/parse-hex.ts";
import {
  callExport,
  decodeWasmModule,
  i32Val,
  i64Val,
  instantiateModule,
} from "../src/wasm/interp/index.ts";
import { ROOT, runCli } from "./harness.ts";

const BUNDLE_DIR = join(ROOT, "catalog/wasm/wasm32/tune_threads@0.0.0");
const HEX_PATH = join(BUNDLE_DIR, "src/wasm32/tune_threads.hex");
const HAS_Z3 = spawnSync("z3", ["--version"], { encoding: "utf8" }).status === 0;

function loadTuneThreadsBytes(): Uint8Array {
  const parsed = parseHexInput(readFileSync(HEX_PATH, "utf8"));
  if (!parsed.ok) assert.fail(parsed.error.message);
  return Uint8Array.from(parsed.bytes);
}

function writeU32Le(mem: Uint8Array, off: number, val: number): void {
  const v = val >>> 0;
  mem[off] = v & 0xff;
  mem[off + 1] = (v >>> 8) & 0xff;
  mem[off + 2] = (v >>> 16) & 0xff;
  mem[off + 3] = (v >>> 24) & 0xff;
}

function readU32Le(mem: Uint8Array, off: number): number {
  return (
    ((mem[off] as number) |
      ((mem[off + 1] as number) << 8) |
      ((mem[off + 2] as number) << 16) |
      ((mem[off + 3] as number) << 24)) >>>
    0
  );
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

test("wasm/tune_threads@0.0.0 validates, verifies statically, executes public cases, passes fmt/lint, and fails closed on tamper", () => {
  const val = runCli(["catalog", "validate", "--dir", BUNDLE_DIR, "--json"]);
  assert.equal(val.status, 0, val.stdout + val.stderr);
  const valRep = JSON.parse(val.stdout) as { ok: boolean; code: string; kind: string; codeBytes: number };
  assert.equal(valRep.ok, true);
  assert.equal(valRep.code, "valid");
  assert.equal(valRep.kind, "routine");
  assert.equal(valRep.codeBytes, 258);

  const ver = runCli(["catalog", "verify", "--dir", BUNDLE_DIR, "--json"]);
  assert.equal(ver.status, 0, ver.stdout + ver.stderr);
  const verRep = JSON.parse(ver.stdout) as {
    ok: boolean;
    code: string;
    facts: { loops: number };
    cases: { executed: number; failed: number };
  };
  assert.equal(verRep.ok, true);
  assert.equal(verRep.code, "verified");
  assert.equal(verRep.facts.loops, 0);
  assert.equal(verRep.cases.executed, 4);
  assert.equal(verRep.cases.failed, 0);

  const fmt = runCli(["fmt", "--target", "wasm32-browser", "--file", HEX_PATH, "--check"]);
  assert.equal(fmt.status, 0, fmt.stdout + fmt.stderr);

  const lint = runCli(["lint", "--target", "wasm32-browser", "--file", HEX_PATH]);
  assert.equal(lint.status, 0, lint.stdout + lint.stderr);

  // Tamper check fails closed
  const tmp = mkdtempSync(join(tmpdir(), "zerolang-tt-tamper-"));
  const copy = join(tmp, "tune_threads@0.0.0");
  try {
    cpSync(BUNDLE_DIR, copy, { recursive: true });
    const h = join(copy, "src/wasm32/tune_threads.hex");
    writeFileSync(h, readFileSync(h, "utf8") + "; tampered\n", "utf8");
    const bad = runCli(["catalog", "validate", "--dir", copy, "--json"]);
    assert.equal(bad.status, 1);
    assert.equal((JSON.parse(bad.stdout) as { code: string }).code, "catalog-digest-mismatch");
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("resealed wasm bundles fail closed on pure-bypass writes, ABI mismatch, memory mismatch, and failing or malformed cases", () => {
  const runMutated = (label: string, mutate: (dir: string) => void, expectedCode: string): void => {
    const tmp = mkdtempSync(join(tmpdir(), "zerolang-tt-neg-"));
    const copy = join(tmp, "tune_threads@0.0.0");
    try {
      cpSync(BUNDLE_DIR, copy, { recursive: true });
      mutate(copy);
      resealTempBundle(copy);
      const val = runCli(["catalog", "validate", "--dir", copy, "--json"]);
      assert.equal(val.status, 0, `${label}: resealed bundle should pass manifest validate: ${val.stdout}`);
      const ver = runCli(["catalog", "verify", "--dir", copy, "--json"]);
      assert.equal(ver.status, 1, `${label}: expected verify refusal, got: ${ver.stdout}`);
      const rep = JSON.parse(ver.stdout) as { ok: boolean; code: string; message: string };
      assert.equal(rep.ok, false, label);
      assert.equal(rep.code, expectedCode, `${label}: expected ${expectedCode}, got ${rep.code}: ${rep.message}`);
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  };

  // 1. Security Review regression: resealed pure bundle that writes memory must be refused
  runMutated(
    "pure-bypass-mem-write",
    (dir) => {
      const cPath = join(dir, "contract.json");
      const c = JSON.parse(readFileSync(cPath, "utf8")) as { memory: { side_effect_class: string } };
      c.memory.side_effect_class = "pure";
      writeFileSync(cPath, JSON.stringify(c, null, 2) + "\n", "utf8");
    },
    "side-effect-disallowed",
  );

  // 2. Resealed bundle with wrong declared ABI signature (i32 instead of i64 param)
  runMutated(
    "abi-param-mismatch",
    (dir) => {
      const cPath = join(dir, "contract.json");
      const c = JSON.parse(readFileSync(cPath, "utf8")) as { abi: { params: { type: string }[] } };
      c.abi.params[1]!.type = "i32";
      writeFileSync(cPath, JSON.stringify(c, null, 2) + "\n", "utf8");
    },
    "contract-violation",
  );

  // 3. Resealed bundle with wrong declared ABI result type
  runMutated(
    "abi-result-mismatch",
    (dir) => {
      const cPath = join(dir, "contract.json");
      const c = JSON.parse(readFileSync(cPath, "utf8")) as { abi: { results: { type: string }[] } };
      c.abi.results[0]!.type = "i64";
      writeFileSync(cPath, JSON.stringify(c, null, 2) + "\n", "utf8");
    },
    "contract-violation",
  );

  // 4. Resealed bundle with wrong declared memory.max_pages
  runMutated(
    "memory-max-mismatch",
    (dir) => {
      const cPath = join(dir, "contract.json");
      const c = JSON.parse(readFileSync(cPath, "utf8")) as { memory: { max_pages: number } };
      c.memory.max_pages = 2;
      writeFileSync(cPath, JSON.stringify(c, null, 2) + "\n", "utf8");
    },
    "contract-violation",
  );

  // 5. Resealed bundle with a failing public case
  runMutated(
    "failing-public-case",
    (dir) => {
      const tPath = join(dir, "tests/public.json");
      const t = JSON.parse(readFileSync(tPath, "utf8")) as { cases: { steps: { expected: string }[] }[] };
      t.cases[0]!.steps[0]!.expected = "i32:99";
      writeFileSync(tPath, JSON.stringify(t, null, 2) + "\n", "utf8");
    },
    "case-failed",
  );

  // 6. Resealed bundle with malformed tests/public.json
  runMutated(
    "malformed-public-cases",
    (dir) => {
      writeFileSync(join(dir, "tests/public.json"), '{"schema":"zerolang-wasm-cases-v1","cases":[]}\n', "utf8");
    },
    "suite-invalid",
  );

  // 7. DoS regression: suite exceeding MAX_WASM_PUBLIC_CASES is refused before running any case
  runMutated(
    "excessive-public-case-count",
    (dir) => {
      const cases = [];
      for (let i = 0; i < MAX_WASM_PUBLIC_CASES + 1; i++) {
        cases.push({
          name: `c${String(i)}`,
          mem_writes: [{ offset: 64, hex: "01000000000000000000000000000000ffffffffffffffff01000000" }],
          steps: [{ args: ["i32:64", "i64:100"], expected: "i32:1" }],
        });
      }
      writeFileSync(
        join(dir, "tests/public.json"),
        JSON.stringify({ schema: "zerolang-wasm-cases-v1", cases }, null, 2) + "\n",
        "utf8",
      );
    },
    "suite-invalid",
  );

  // 8. DoS regression: aggregate suite fuel exhaustion stops immediately on the first exhausted case
  const contractJson = parseJson(readFileSync(join(BUNDLE_DIR, "contract.json"), "utf8"));
  assert.equal(contractJson.ok, true);
  if (contractJson.ok) {
    const wcRes = validateWasmContract(contractJson.value);
    assert.equal(wcRes.ok, true);
    if (wcRes.ok) {
      const bytes = Array.from(loadTuneThreadsBytes());
      const tight = runWasmPublicCases(
        BUNDLE_DIR,
        BUNDLE_DIR,
        new Set<string>(["tests/public.json"]),
        wcRes.value,
        bytes,
        { maxSuiteFuel: 1 },
      );
      assert.equal(tight.ok, false);
      assert.equal(tight.code, "case-failed");
      assert.equal(tight.report.executed, 1, "suite must stop immediately on first budget exhaustion, not run all 4 cases");

      // Multi-step aggregate fuel accounting: enough fuel for step 0 (~60 insns) + step 1 (~60 insns),
      // but not all 5 steps of case 0 -> must charge every step and stop on out-of-fuel within case 0.
      const midStep = runWasmPublicCases(
        BUNDLE_DIR,
        BUNDLE_DIR,
        new Set<string>(["tests/public.json"]),
        wcRes.value,
        bytes,
        { maxSuiteFuel: 130 },
      );
      assert.equal(midStep.ok, false);
      assert.equal(midStep.code, "case-failed");
      assert.equal(midStep.report.executed, 1, "multi-step fuel budget must stop on case 0 without reloading stale limits");
      assert.ok(
        midStep.message.includes("out-of-fuel") || midStep.message.includes("fuel budget"),
        `expected fuel exhaustion message, got: ${midStep.message}`,
      );
    }
  }

  // 9. Control-bypass regression: re-exported WASI import (random_get) and pure module calling an import are refused
  const reexportWasiBytes = [
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    0x01, 0x07, 0x01, 0x60, 0x02, 0x7f, 0x7f, 0x01, 0x7f,
    0x02, 0x25, 0x01,
    0x16, ...Array.from(Buffer.from("wasi_snapshot_preview1", "utf8")),
    0x0a, ...Array.from(Buffer.from("random_get", "utf8")),
    0x00, 0x00,
    0x05, 0x04, 0x01, 0x01, 0x01, 0x01,
    0x07, 0x0e, 0x01,
    0x0a, ...Array.from(Buffer.from("random_get", "utf8")),
    0x00, 0x00,
  ];
  const decWasi = decodePrimaryWasm(reexportWasiBytes, { simd: true });
  assert.equal(decWasi.ok, true);
  if (decWasi.ok) {
    const fakeContractRaw = parseJson(
      JSON.stringify({
        schema: "zerolang-wasm-contract-v1",
        id: "wasm/reexport_test",
        version: "0.0.0",
        target: "wasm32-wasi",
        isa_profile: "zerolang-wasm32-wasi-v1",
        verification_mode: "self_verified",
        worker_only: false,
        code_sha256: sha256Buffer(Buffer.from(reexportWasiBytes)),
        code_bytes: reexportWasiBytes.length,
        export: "random_get",
        abi: {
          params: [
            { index: 0, name: "buf", type: "i32" },
            { index: 1, name: "len", type: "i32" },
          ],
          results: [{ index: 0, name: "errno", type: "i32" }],
        },
        memory: { shared: false, min_pages: 1, max_pages: 1, side_effect_class: "pure" },
        termination: { kind: "straight_line", max_iterations: null },
      }),
    );
    assert.equal(fakeContractRaw.ok, true);
    if (fakeContractRaw.ok) {
      const fakeWc = validateWasmContract(fakeContractRaw.value);
      assert.equal(fakeWc.ok, true);
      if (fakeWc.ok) {
        const match = checkWasmModuleMatchesContract(decWasi.module, fakeWc.value, null);
        assert.equal(match.ok, false, "re-exported imported function must be refused");
        if (!match.ok) assert.ok(match.message.includes("imported function"));
      }
    }
  }

  // Defined wrapper calling imported random_get under side_effect_class "pure" must also be refused
  const wrapperWasiBytes = [
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    0x01, 0x07, 0x01, 0x60, 0x02, 0x7f, 0x7f, 0x01, 0x7f,
    0x02, 0x25, 0x01,
    0x16, ...Array.from(Buffer.from("wasi_snapshot_preview1", "utf8")),
    0x0a, ...Array.from(Buffer.from("random_get", "utf8")),
    0x00, 0x00,
    0x03, 0x02, 0x01, 0x00,
    0x05, 0x04, 0x01, 0x01, 0x01, 0x01,
    0x07, 0x0b, 0x01,
    0x07, ...Array.from(Buffer.from("wrapper", "utf8")),
    0x00, 0x01,
    0x0a, 0x0a, 0x01, 0x08, 0x00, 0x20, 0x00, 0x20, 0x01, 0x10, 0x00, 0x0b,
  ];
  const decWrap = decodePrimaryWasm(wrapperWasiBytes, { simd: true });
  assert.equal(decWrap.ok, true);
  if (decWrap.ok) {
    const wrapRaw = parseJson(
      JSON.stringify({
        schema: "zerolang-wasm-contract-v1",
        id: "wasm/wrapper_test",
        version: "0.0.0",
        target: "wasm32-wasi",
        isa_profile: "zerolang-wasm32-wasi-v1",
        verification_mode: "self_verified",
        worker_only: false,
        code_sha256: sha256Buffer(Buffer.from(wrapperWasiBytes)),
        code_bytes: wrapperWasiBytes.length,
        export: "wrapper",
        abi: {
          params: [
            { index: 0, name: "buf", type: "i32" },
            { index: 1, name: "len", type: "i32" },
          ],
          results: [{ index: 0, name: "errno", type: "i32" }],
        },
        memory: { shared: false, min_pages: 1, max_pages: 1, side_effect_class: "pure" },
        termination: { kind: "straight_line", max_iterations: null },
      }),
    );
    assert.equal(wrapRaw.ok, true);
    if (wrapRaw.ok) {
      const wrapWc = validateWasmContract(wrapRaw.value);
      assert.equal(wrapWc.ok, true);
      if (wrapWc.ok) {
        const match = checkWasmModuleMatchesContract(decWrap.module, wrapWc.value, null);
        assert.equal(match.ok, false, "pure bundle importing host/WASI function must be refused");
        if (!match.ok) assert.ok(match.message.includes("imported function"));
      }
    }
  }
});

test("wasm/tune_threads@0.0.0 handles 64-bit unsigned timings and invalid header/pointer guards", () => {
  const dec = decodeWasmModule(loadTuneThreadsBytes());
  assert.equal(dec.ok, true);
  if (!dec.ok) return;

  const instRes = instantiateModule(dec.module);
  assert.equal(instRes.ok, true);
  if (!instRes.ok) return;
  const inst = instRes.instance;
  const mem = inst.memories[0]!.bytes;

  // Misaligned pointer (4) and OOB pointer (65264) return 0 without trapping
  const mis = callExport(inst, "tune_threads_step", [i32Val(4), i64Val(100, 0)]);
  assert.equal(mis.status, "returned");
  if (mis.status === "returned") assert.equal(mis.values[0]?.a, 0);

  const oob = callExport(inst, "tune_threads_step", [i32Val(65264), i64Val(100, 0)]);
  assert.equal(oob.status, "returned");
  if (oob.status === "returned") assert.equal(oob.values[0]?.a, 0);

  // count = 0 and count = 65 return 0 without trapping
  writeU32Le(mem, 0, 0);
  const c0 = callExport(inst, "tune_threads_step", [i32Val(0), i64Val(100, 0)]);
  assert.equal(c0.status, "returned");
  if (c0.status === "returned") assert.equal(c0.values[0]?.a, 0);

  writeU32Le(mem, 0, 65);
  const c65 = callExport(inst, "tune_threads_step", [i32Val(0), i64Val(100, 0)]);
  assert.equal(c65.status, "returned");
  if (c65.status === "returned") assert.equal(c65.values[0]?.a, 0);

  // 64-bit timings: candidate 2 takes 0x00000001_00000010 ns, candidate 4 takes 0x00000000_ffffffff ns -> 4 wins
  writeU32Le(mem, 128, 2);
  writeU32Le(mem, 132, 0);
  writeU32Le(mem, 152, 2);
  writeU32Le(mem, 156, 4);
  const s0 = callExport(inst, "tune_threads_step", [i32Val(128), i64Val(0x10, 1)]);
  assert.equal(s0.status, "returned");
  if (s0.status === "returned") assert.equal(s0.values[0]?.a, 4);
  const s1 = callExport(inst, "tune_threads_step", [i32Val(128), i64Val(0xffffffff, 0)]);
  assert.equal(s1.status, "returned");
  if (s1.status === "returned") assert.equal(s1.values[0]?.a, 4);
  assert.equal(readU32Le(mem, 136), 4);
  assert.equal(readU32Le(mem, 140), 1);
});

test("wasm/tune_threads@0.0.0 discharges full functional Z3 proof", { skip: !HAS_Z3 }, () => {
  const bytes = loadTuneThreadsBytes();
  const tmp = mkdtempSync(join(tmpdir(), "zerolang-tt-z3-"));
  try {
    const wasmPath = join(tmp, "tt.wasm");
    writeFileSync(wasmPath, bytes);
    const res = runCli([
      "--experimental=prove", "prove",
      "--target", "wasm32",
      "--wasm", wasmPath,
      "--func", "tune_threads_step",
      "--spec", join(BUNDLE_DIR, "spec.json"),
      "--hints", join(BUNDLE_DIR, "proof/wasm32/proof.json"),
      "--solver", "z3",
      "--no-cache",
    ]);
    assert.equal(res.status, 0, res.stdout + res.stderr);
    const rep = JSON.parse(res.stdout) as { ok: boolean; verdict: string; vcs: unknown[] };
    assert.equal(rep.ok, true);
    assert.equal(rep.verdict, "PROVED");
    assert.ok(rep.vcs.length >= 10);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});
