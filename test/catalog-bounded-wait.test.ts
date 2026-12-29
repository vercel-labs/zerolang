import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import { computeBundleDigest, computeTestsDigest, sha256Buffer } from "../src/catalog/validate.ts";
import { checkWasmModuleMatchesContract, validateWasmContract } from "../src/catalog/wasm-contract.ts";
import { MAX_WASM_PUBLIC_CASES, runWasmPublicCases } from "../src/catalog/wasm-cases.ts";
import { resolveBundleFileOnDisk } from "../src/catalog/layout.ts";
import { parseJson } from "../src/catalog/json.ts";
import { decodeWasmModule as decodePrimaryWasm } from "../src/wasm/decode.ts";
import { parseHexInput } from "../src/verify/parse-hex.ts";
import {
  WASM32_BROWSER_THREADS_PROFILE,
  runCooperativeThreads,
  verifyWasmModuleLeaf,
} from "../src/wasm/index.ts";
import { decodeWasmModule, i32Val } from "../src/wasm/interp/index.ts";
import { ROOT, runCli, readCatalogContract, copyCatalogBundle } from "./harness.ts";

const BUNDLE_DIR = join(ROOT, "catalog/wasm/bounded_wait32@0.0.0/wasm32");
const HEX_PATH = join(BUNDLE_DIR, "code.hex");
const HAS_Z3 = spawnSync("z3", ["--version"], { encoding: "utf8" }).status === 0;

function loadBoundedWaitBytes(): Uint8Array {
  const parsed = parseHexInput(readFileSync(HEX_PATH, "utf8"));
  if (!parsed.ok) assert.fail(parsed.error.message);
  return Uint8Array.from(parsed.bytes);
}

/**
 * Helper multi-thread module combining `bounded_wait32` (func 0) with a notifier worker (func 1)
 * that optionally performs a spurious notify before writing the new value and notifying again.
 */
function makeNotifierHarness(spuriousFirst: boolean): Uint8Array {
  const uleb = (v: number): number[] => {
    const out: number[] = [];
    let x = v >>> 0;
    do {
      let b = x & 0x7f;
      x >>>= 7;
      if (x !== 0) b |= 0x80;
      out.push(b);
    } while (x !== 0);
    return out;
  };
  const str = (s: string): number[] => {
    const b = Array.from(Buffer.from(s, "utf8"));
    return [...uleb(b.length), ...b];
  };
  const sec = (id: number, body: readonly number[]): number[] => [id, ...uleb(body.length), ...body];

  // Reuse the exact authored body bytes of bounded_wait32 from the catalog bundle (offset 0x41..0xb2 = 114 bytes)
  const catBytes = loadBoundedWaitBytes();
  const bwBody = Array.from(catBytes.slice(0x41));

  // Notifier func: () -> ()
  // Executes a few nops so waiter blocks first, optionally notifies without changing [0],
  // then atomically stores 42 at [0] and notifies [0].
  const notifierInsns: number[] = [
    0x00, // 0 locals
    0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, // 8 nops so waiter enters wait32
  ];
  if (spuriousFirst) {
    notifierInsns.push(
      0x41, 0, 0x41, 1, 0xfe, 0x00, 0x02, 0x00, 0x1a, // spurious notify([0], 1) while [0] == 0
      0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, // let waiter re-check and wait again
    );
  }
  notifierInsns.push(
    0x41, 0, 0x41, 42, 0xfe, 0x17, 0x02, 0x00, // i32.atomic.store [0] = 42
    0x41, 0, 0x41, 1, 0xfe, 0x00, 0x02, 0x00, 0x1a, // memory.atomic.notify([0], 1)
    0x0b,
  );

  const out: number[] = [0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];
  out.push(...sec(1, [
    2,
    0x60, 4, 0x7f, 0x7f, 0x7f, 0x7f, 1, 0x7f, // type 0: bounded_wait32
    0x60, 0, 0, // type 1: notifier
  ]));
  out.push(...sec(2, [1, ...str("env"), ...str("memory"), 0x02, 0x03, 1, 1]));
  out.push(...sec(3, [2, 0, 1]));
  out.push(...sec(7, [2, ...str("bounded_wait32"), 0x00, 0, ...str("notifier"), 0x00, 1]));
  out.push(...sec(10, [2, ...uleb(bwBody.length), ...bwBody, ...uleb(notifierInsns.length), ...notifierInsns]));
  return new Uint8Array(out);
}

test("wasm/bounded_wait32@0.0.0 validates, verifies statically, passes fmt/lint, and fails closed on tamper", () => {
  const val = runCli(["catalog", "validate", "--dir", BUNDLE_DIR, "--json"]);
  assert.equal(val.status, 0, val.stdout + val.stderr);
  const valRep = JSON.parse(val.stdout) as { ok: boolean; code: string; kind: string; codeBytes: number };
  assert.equal(valRep.ok, true);
  assert.equal(valRep.code, "valid");
  assert.equal(valRep.kind, "routine");
  assert.equal(valRep.codeBytes, 179);

  const ver = runCli(["catalog", "verify", "--dir", BUNDLE_DIR, "--json"]);
  assert.equal(ver.status, 0, ver.stdout + ver.stderr);
  const verRep = JSON.parse(ver.stdout) as { ok: boolean; code: string; facts: { loops: number }; cases: { executed: number; failed: number } };
  assert.equal(verRep.ok, true);
  assert.equal(verRep.code, "verified");
  assert.equal(verRep.facts.loops, 1);
  assert.equal(verRep.cases.executed, 6);
  assert.equal(verRep.cases.failed, 0);

  const fmt = runCli(["fmt", "--target", "wasm32-browser-threads", "--file", HEX_PATH, "--check"]);
  assert.equal(fmt.status, 0, fmt.stdout + fmt.stderr);

  const lint = runCli(["lint", "--target", "wasm32-browser-threads", "--file", HEX_PATH]);
  assert.equal(lint.status, 0, lint.stdout + lint.stderr);

  // Tamper check fails closed
  const tmp = mkdtempSync(join(tmpdir(), "zerolang-bw32-tamper-"));
  const copy = join(tmp, "bounded_wait32@0.0.0");
  try {
    copyCatalogBundle(BUNDLE_DIR, copy);
    const h = join(copy, "src/wasm32/bounded_wait32.hex");
    writeFileSync(h, readFileSync(h, "utf8") + "; tampered\n", "utf8");
    const bad = runCli(["catalog", "validate", "--dir", copy, "--json"]);
    assert.equal(bad.status, 1);
    assert.equal((JSON.parse(bad.stdout) as { code: string }).code, "catalog-digest-mismatch");
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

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

test("resealed wasm bundles fail closed on pure/side-effect bypass, ABI mismatch, memory mismatch, and failing or malformed cases", () => {
  const runMutated = (label: string, mutate: (dir: string) => void, expectedCode: string): void => {
    const tmp = mkdtempSync(join(tmpdir(), "zerolang-bw32-neg-"));
    const copy = join(tmp, "bounded_wait32@0.0.0");
    try {
      copyCatalogBundle(BUNDLE_DIR, copy);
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

  // 1. Resealed bundle claiming side_effect_class "pure" while containing memory.atomic.wait32
  runMutated(
    "pure-bypass-atomic-wait",
    (dir) => {
      const cPath = join(dir, "contract.json");
      const c = JSON.parse(readFileSync(cPath, "utf8")) as { memory: { side_effect_class: string } };
      c.memory.side_effect_class = "pure";
      writeFileSync(cPath, JSON.stringify(c, null, 2) + "\n", "utf8");
    },
    "contract-violation",
  );

  // 2. Resealed bundle claiming side_effect_class "mem_write" while containing memory.atomic.wait32
  runMutated(
    "mem-write-forbids-wait",
    (dir) => {
      const cPath = join(dir, "contract.json");
      const c = JSON.parse(readFileSync(cPath, "utf8")) as { memory: { side_effect_class: string } };
      c.memory.side_effect_class = "mem_write";
      writeFileSync(cPath, JSON.stringify(c, null, 2) + "\n", "utf8");
    },
    "contract-violation",
  );

  // 3. Resealed bundle with wrong declared ABI signature (i64 instead of i32 param)
  runMutated(
    "abi-param-mismatch",
    (dir) => {
      const cPath = join(dir, "contract.json");
      const c = JSON.parse(readFileSync(cPath, "utf8")) as { abi: { params: { type: string }[] } };
      c.abi.params[0]!.type = "i64";
      writeFileSync(cPath, JSON.stringify(c, null, 2) + "\n", "utf8");
    },
    "contract-violation",
  );

  // 4. Resealed bundle with wrong declared memory.max_pages (2 instead of 1)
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

  // 5. Resealed bundle with a failing public test case
  runMutated(
    "failing-public-case",
    (dir) => {
      const tPath = join(dir, "tests/public.json");
      const t = JSON.parse(readFileSync(tPath, "utf8")) as { cases: { expected: string }[] };
      t.cases[0]!.expected = "i32:99";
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
          mem_writes: [{ offset: 0, hex: "01000000" }],
          args: ["i32:0", "i32:0", "i32:100", "i32:1"],
          expected: "i32:1",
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
  const contractJson = parseJson(JSON.stringify(readCatalogContract(BUNDLE_DIR)));
  assert.equal(contractJson.ok, true);
  if (contractJson.ok) {
    const wcRes = validateWasmContract(contractJson.value);
    assert.equal(wcRes.ok, true);
    if (wcRes.ok) {
      const bytes = Array.from(loadBoundedWaitBytes());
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
      assert.equal(tight.report.executed, 1, "suite must stop immediately on first budget exhaustion, not run all 6 cases");
    }
  }

  // 9. Control-bypass regression: re-exported WASI import (random_get) claiming pure is rejected
  const reexportWasiBytes = [
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    // Type 0: (i32, i32) -> i32
    0x01, 0x07, 0x01, 0x60, 0x02, 0x7f, 0x7f, 0x01, 0x7f,
    // Import: wasi_snapshot_preview1.random_get -> func 0 (type 0)
    0x02, 0x25, 0x01,
    0x16, ...Array.from(Buffer.from("wasi_snapshot_preview1", "utf8")),
    0x0a, ...Array.from(Buffer.from("random_get", "utf8")),
    0x00, 0x00,
    // Memory 0: min 1, max 1
    0x05, 0x04, 0x01, 0x01, 0x01, 0x01,
    // Export: "random_get" -> func 0 (imported!)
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
});

test("blocking wait on main thread errors clearly instruct declaring the module worker-only", () => {
  const bytes = loadBoundedWaitBytes();

  // 1. Static verifier without --worker-only
  const staticRes = verifyWasmModuleLeaf(Array.from(bytes), { profile: WASM32_BROWSER_THREADS_PROFILE });
  assert.equal(staticRes.ok, false);
  assert.equal(staticRes.code, "browser-main-thread-wait-disallowed");
  assert.ok(staticRes.message.includes("worker-only"), `expected worker-only guidance, got: ${staticRes.message}`);
  assert.ok(staticRes.message.includes("--worker-only"), `expected --worker-only flag, got: ${staticRes.message}`);

  // 2. Cooperative scheduler with mainThreadNoWait traps tid 0 with worker-only guidance
  const dec = decodeWasmModule(bytes);
  assert.equal(dec.ok, true);
  if (!dec.ok) return;
  const schedRes = runCooperativeThreads(dec.module, {
    threadPlan: [{ tid: 0, exportName: "bounded_wait32", args: [i32Val(0), i32Val(0), i32Val(1000), i32Val(2)] }],
    mainThreadNoWait: true,
  });
  assert.equal(schedRes.ok, true);
  if (schedRes.ok) {
    assert.equal(schedRes.workers[0]?.trap, "atomic-wait-on-main-thread");
    assert.ok(
      (schedRes.workers[0]?.trapDetail ?? "").includes("worker-only"),
      `expected worker-only guidance, got: ${String(schedRes.workers[0]?.trapDetail)}`,
    );
  }

  // 3. Experimental prove under interference-havoc with main blocking context
  const tmp = mkdtempSync(join(tmpdir(), "zerolang-bw32-main-"));
  try {
    const wasmPath = join(tmp, "bw32.wasm");
    writeFileSync(wasmPath, bytes);
    const proveMain = runCli([
      "--experimental=prove", "prove",
      "--target", "wasm32-threads",
      "--wasm", wasmPath,
      "--func", "bounded_wait32",
      "--spec", resolveBundleFileOnDisk(BUNDLE_DIR, "spec.json")!.path,
      "--hints", join(BUNDLE_DIR, "proof.json"),
      "--concurrency-model", "interference-havoc",
      "--blocking-context", "main",
      "--no-cache",
    ]);
    assert.equal(proveMain.status, 1);
    const rep = JSON.parse(proveMain.stdout) as { code: string; message: string };
    assert.equal(rep.code, "prove-wait-requires-worker-context");
    assert.ok(rep.message.includes("worker-only"), `expected worker-only guidance, got: ${rep.message}`);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("wasm/bounded_wait32@0.0.0 executes all public cases plus cooperative notify and spurious-wake retry", () => {
  const bytes = loadBoundedWaitBytes();
  const dec = decodeWasmModule(bytes);
  assert.equal(dec.ok, true);
  if (!dec.ok) return;

  const pub = JSON.parse(readFileSync(resolveBundleFileOnDisk(BUNDLE_DIR, "tests/public.json")!.path, "utf8")) as {
    cases: { name: string; mem_writes: { offset: number; hex: string }[]; args: string[]; expected: string }[];
  };
  for (const tc of pub.cases) {
    const initWrites = tc.mem_writes.map((w) => ({
      offset: w.offset,
      bytes: Array.from(Buffer.from(w.hex, "hex")),
    }));
    const args = tc.args.map((a) => i32Val(Number(a.slice(4))));
    const expected = Number(tc.expected.slice(4)) | 0;
    const res = runCooperativeThreads(dec.module, {
      threadPlan: [{ tid: 0, exportName: "bounded_wait32", args }],
      initialWrites: initWrites,
      nsPerStep: 100,
    });
    assert.equal(res.ok, true, `${tc.name}: ${res.ok ? "" : res.message}`);
    if (res.ok) {
      assert.equal(res.status, "completed", tc.name);
      assert.equal(res.workers[0]?.status, "returned", tc.name);
      const got = (res.workers[0]?.values[0]?.a ?? 0) | 0;
      assert.equal(got, expected, `${tc.name}: expected ${expected}, got ${got}`);
    }
  }

  // Cooperative notify wakeup (normal and after a spurious notify without changing value)
  for (const spuriousFirst of [false, true]) {
    const hDec = decodeWasmModule(makeNotifierHarness(spuriousFirst));
    assert.equal(hDec.ok, true);
    if (!hDec.ok) continue;
    const res = runCooperativeThreads(hDec.module, {
      threadPlan: [
        { tid: 0, exportName: "bounded_wait32", args: [i32Val(0), i32Val(0), i32Val(50000), i32Val(4)] },
        { tid: 1, exportName: "notifier", args: [] },
      ],
      nsPerStep: 100,
    });
    assert.equal(res.ok, true);
    if (res.ok) {
      assert.equal(res.status, "completed");
      assert.equal(res.workers[0]?.status, "returned");
      assert.equal((res.workers[0]?.values[0]?.a ?? 0) | 0, 1, `spuriousFirst=${String(spuriousFirst)} must return 1`);
    }
  }
});

test("wasm/bounded_wait32@0.0.0 discharges Z3 proof under interference-havoc --blocking-context worker", { skip: !HAS_Z3 }, () => {
  const bytes = loadBoundedWaitBytes();
  const tmp = mkdtempSync(join(tmpdir(), "zerolang-bw32-z3-"));
  try {
    const wasmPath = join(tmp, "bw32.wasm");
    writeFileSync(wasmPath, bytes);
    const res = runCli([
      "--experimental=prove", "prove",
      "--target", "wasm32-threads",
      "--wasm", wasmPath,
      "--func", "bounded_wait32",
      "--spec", resolveBundleFileOnDisk(BUNDLE_DIR, "spec.json")!.path,
      "--hints", join(BUNDLE_DIR, "proof.json"),
      "--concurrency-model", "interference-havoc",
      "--blocking-context", "worker",
      "--solver", "z3",
      "--no-cache",
    ]);
    assert.equal(res.status, 0, res.stdout + res.stderr);
    const rep = JSON.parse(res.stdout) as { ok: boolean; verdict: string; blocking_context: string };
    assert.equal(rep.ok, true);
    assert.equal(rep.verdict, "PROVED");
    assert.equal(rep.blocking_context, "worker");
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});
