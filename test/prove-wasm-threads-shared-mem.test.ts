import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

import { computeProofReceiptSeal } from "../src/experimental/prove/attestation.ts";
import { computeProofCacheKey } from "../src/experimental/prove/cache.ts";
import { refuseConditionalCalleeInUnconditionalCaller } from "../src/experimental/prove/callee-common.ts";
import { buildProofCoverageOverlay } from "../src/experimental/prove/coverage-bridge.ts";
import { parseAndValidateSpec } from "../src/experimental/prove/schema.ts";
import { emitWasm32ThreadsProofVcs } from "../src/experimental/prove/smt-wasm32.ts";
import { verifyProofReceiptFile } from "../src/experimental/prove/verify-receipt.ts";
import {
  buildRgGuaranteeObligation,
  buildRgRelyAssumption,
  parseWasmRelyGuaranteeJson,
} from "../src/experimental/prove/wasm-threads-rg.ts";
import { parseWasmOwnershipJson } from "../src/wasm/ownership.ts";
import { buildProjectCoverageMap } from "../src/coverage/map.ts";
import { loadProject } from "../src/project/project.ts";

const ROOT = process.cwd();
const CLI = join(ROOT, "src/cli.ts");

function hasZ3(): boolean {
  const res = spawnSync("z3", ["--version"], { encoding: "utf8" });
  return res.status === 0;
}

function runCli(args: string[], envExtra?: Record<string, string>): { status: number; stdout: string; stderr: string } {
  const res = spawnSync(process.execPath, [CLI, ...args], {
    cwd: ROOT,
    encoding: "utf8",
    env: envExtra !== undefined ? { ...process.env, ...envExtra } : process.env,
  });
  return {
    status: res.status ?? -1,
    stdout: res.stdout ?? "",
    stderr: res.stderr ?? "",
  };
}

function uleb(n: number): number[] {
  const out: number[] = [];
  let v = n >>> 0;
  do {
    let b = v & 0x7f;
    v >>>= 7;
    if (v !== 0) b |= 0x80;
    out.push(b);
  } while (v !== 0);
  return out;
}

function sleb(n: number): number[] {
  const out: number[] = [];
  let v = n | 0;
  let more = true;
  while (more) {
    let b = v & 0x7f;
    v >>= 7;
    const signBit = (b & 0x40) !== 0;
    if ((v === 0 && !signBit) || (v === -1 && signBit)) {
      more = false;
    } else {
      b |= 0x80;
    }
    out.push(b);
  }
  return out;
}

function section(id: number, body: number[]): number[] {
  return [id, ...uleb(body.length), ...body];
}

function encodeStr(s: string): number[] {
  const buf = Buffer.from(s, "utf8");
  return [...uleb(buf.length), ...buf];
}

function buildSharedThreadsWasm(opts: {
  params: number[];
  results: number[];
  body: number[];
  exportName?: string;
}): Buffer {
  const typeSec = section(1, [1, 0x60, ...uleb(opts.params.length), ...opts.params, ...uleb(opts.results.length), ...opts.results]);
  const funcSec = section(3, [1, 0]);
  // Shared memory 0: flags 0x03 (has max + shared), min 1 page, max 1 page
  const memSec = section(5, [1, 0x03, 1, 1]);
  const expName = opts.exportName ?? "worker";
  const expSec = section(7, [
    2,
    ...encodeStr(expName), 0x00, 0,
    ...encodeStr("memory"), 0x02, 0,
  ]);
  const bodyFull = [0, ...opts.body, 0x0b];
  const codeSec = section(10, [1, ...uleb(bodyFull.length), ...bodyFull]);
  return Buffer.from([0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, ...typeSec, ...funcSec, ...memSec, ...expSec, ...codeSec]);
}

const I32 = 0x7f;

test("P4.5 parseWasmRelyGuaranteeJson validates schema, alignment, monotonicity, and rejects bad specs", () => {
  const ok = parseWasmRelyGuaranteeJson(
    JSON.stringify({
      schema: "zerolang-wasm-rg-v1",
      invariants: [
        { name: "ctr", base: 64, len: 4, width: 4, min: 0, max: 100, monotonic: "nondecreasing" },
      ],
    }),
  );
  assert.equal(ok.ok, true);

  for (const bad of [
    JSON.stringify({ schema: "wrong-v1", invariants: [] }),
    JSON.stringify({ schema: "zerolang-wasm-rg-v1", invariants: [], extra: 1 }),
    JSON.stringify({ schema: "zerolang-wasm-rg-v1", invariants: [] }),
    JSON.stringify({ schema: "zerolang-wasm-rg-v1", invariants: [{ name: "bad_align", base: 65, len: 4, width: 4, min: 0 }] }),
    JSON.stringify({ schema: "zerolang-wasm-rg-v1", invariants: [{ name: "bad_range", base: 64, len: 4, width: 4, min: 10, max: 5 }] }),
    JSON.stringify({
      schema: "zerolang-wasm-rg-v1",
      invariants: [
        { name: "a", base: 64, len: 8, width: 4, min: 0 },
        { name: "b", base: 68, len: 4, width: 4, min: 0 },
      ],
    }),
  ]) {
    const r = parseWasmRelyGuaranteeJson(bad);
    assert.equal(r.ok, false, `must reject invalid RG spec: ${bad}`);
  }
});

test("P4.5 disjoint-regions proves shared-memory functional postconditions -> CONDITIONAL_PROVED and refuses ownership/atomic-postcondition violations", () => {
  const dir = mkdtempSync(join(tmpdir(), "zerolang-p45-disjoint-"));
  try {
    const ownership = {
      schema: "zerolang-wasm-ownership-v1",
      tid_param: 1,
      max_threads: 4,
      regions: [
        { name: "ro", kind: "shared_ro", base: 0, size: 64 },
        { name: "atomics", kind: "atomic_only", base: 64, size: 64 },
        { name: "priv", kind: "thread_private", base: 256, size: 64, stride: 16 },
      ],
    };
    const ownPath = join(dir, "ownership.json");
    writeFileSync(ownPath, JSON.stringify(ownership, null, 2));

    // Positive worker(p: i32, tid: i32) -> i32:
    //   priv_addr = 256 + tid * 16
    //   *(u32*)(priv_addr) = i32.load8_u(0) + 1
    //   i32.atomic.rmw.add(64, 1); drop
    //   return *(u32*)(priv_addr)
    const workerWasm = buildSharedThreadsWasm({
      params: [I32, I32],
      results: [I32],
      body: [
        // addr = 256 + tid * 16
        0x41, ...sleb(256),
        0x20, 1,
        0x41, ...sleb(16),
        0x6c, // i32.mul
        0x6a, // i32.add
        // val = i32.load8_u(0) + 1
        0x41, 0,
        0x2d, 0x00, 0x00, // i32.load8_u align=1 offset=0
        0x41, 1,
        0x6a, // i32.add
        0x36, 0x02, 0x00, // i32.store align=4 offset=0
        // atomic bump at 64
        0x41, ...sleb(64),
        0x41, 1,
        0xfe, 0x1e, 0x02, 0x00, // i32.atomic.rmw.add align=4 offset=0
        0x1a, // drop
        // reload from thread_private[256 + tid * 16]
        0x41, ...sleb(256),
        0x20, 1,
        0x41, ...sleb(16),
        0x6c,
        0x6a,
        0x28, 0x02, 0x00,
      ],
    });
    const wasmPath = join(dir, "worker.wasm");
    writeFileSync(wasmPath, workerWasm);

    const spec = {
      schema: "zerolang-spec-v1",
      params: [
        { name: "p", kind: "ptr", access: "read", fixed_span: 64 },
        { name: "tid", kind: "int", sort: "u32" },
      ],
      returns: [{ name: "r", sort: "u32" }],
      requires: [
        { op: "eq", a: { op: "param", name: "p" }, b: { op: "lit", sort: "u64", v: "0" } },
        { op: "ult", a: { op: "param", name: "tid" }, b: { op: "lit", sort: "u32", v: "4" } },
      ],
      ensures: [
        {
          op: "eq",
          a: { op: "result", name: "r" },
          b: {
            op: "add",
            a: {
              op: "zext",
              target: "u32",
              x: { op: "load_u8", mem: "pre", ptr: "p", off: { op: "lit", sort: "u64", v: "0" } },
            },
            b: { op: "lit", sort: "u32", v: "1" },
          },
        },
      ],
    };
    const specPath = join(dir, "worker.spec.json");
    writeFileSync(specPath, JSON.stringify(spec, null, 2));

    // Negative: single-thread-atomics refuses shared memory
    const stRes = runCli([
      "--experimental=prove", "prove",
      "--target", "wasm32-threads", "--wasm", wasmPath, "--func", "worker",
      "--spec", specPath, "--no-cache", "--solver", "none",
    ]);
    assert.notEqual(stRes.status, 0);
    assert.equal(JSON.parse(stRes.stdout).code, "prove-shared-memory-unsupported");

    // Negative: interference-havoc refuses memory postconditions
    const ihRes = runCli([
      "--experimental=prove", "prove",
      "--target", "wasm32-threads", "--wasm", wasmPath, "--func", "worker",
      "--spec", specPath, "--no-cache", "--solver", "none",
      "--concurrency-model", "interference-havoc",
    ]);
    assert.notEqual(ihRes.status, 0);
    assert.equal(JSON.parse(ihRes.stdout).code, "prove-shared-mem-clause-unsupported");

    // Negative: disjoint-regions without --ownership fails closed
    const noOwnRes = runCli([
      "--experimental=prove", "prove",
      "--target", "wasm32-threads", "--wasm", wasmPath, "--func", "worker",
      "--spec", specPath, "--no-cache", "--solver", "none",
      "--concurrency-model", "disjoint-regions",
    ]);
    assert.notEqual(noOwnRes.status, 0);

    // Negative: ownership violation (plain write into shared_ro[0]) fails closed BEFORE solving
    const badOwnWasm = buildSharedThreadsWasm({
      params: [I32, I32],
      results: [I32],
      body: [0x41, 0, 0x41, 7, 0x36, 0x02, 0x00, 0x41, 0],
    });
    const badOwnPath = join(dir, "bad-own.wasm");
    writeFileSync(badOwnPath, badOwnWasm);
    const badOwnRes = runCli([
      "--experimental=prove", "prove",
      "--target", "wasm32-threads", "--wasm", badOwnPath, "--func", "worker",
      "--spec", specPath, "--no-cache", "--solver", "none",
      "--concurrency-model", "disjoint-regions", "--ownership", ownPath,
    ]);
    assert.notEqual(badOwnRes.status, 0);
    assert.equal(JSON.parse(badOwnRes.stdout).code, "prove-ownership-violation");

    // Solver-independent check: direct VC emission + sealed verify-receipt isolation (always runs in CI)
    const ownParsed = parseWasmOwnershipJson(JSON.stringify(ownership));
    assert.equal(ownParsed.ok, true);
    const specParsed = parseAndValidateSpec(JSON.stringify(spec), null);
    assert.equal(specParsed.ok, true);
    if (ownParsed.ok && specParsed.ok) {
      const ownSha = "sha256:" + createHash("sha256").update(JSON.stringify(ownership, null, 2), "utf8").digest("hex");
      const emitted = emitWasm32ThreadsProofVcs([...workerWasm], "worker", specParsed.spec, null, false, {
        concurrencyModel: "disjoint-regions",
        ownership: ownParsed.spec,
        ownershipSha256: ownSha,
      });
      assert.equal(emitted.ok, true, `disjoint-regions must emit VCs: ${emitted.ok ? "" : emitted.message}`);
      if (emitted.ok) {
        assert.equal(emitted.concurrencyModel, "disjoint-regions");
        assert.equal(emitted.sharedMemory, true);
        assert.equal(emitted.ownershipPartitionSha256, ownSha);
        assert.ok((emitted.conditionalAssumptions?.length ?? 0) >= 2);
        assert.ok(emitted.vcs.length >= 2);

        const keyStr = "p45-test-evaluator-hmac-key-0123456789abcdef";
        const keyPath = join(dir, "eval-direct.key");
        writeFileSync(keyPath, keyStr + "\n", { mode: 0o600 });
        const specSha = "sha256:" + createHash("sha256").update(readFileSync(specPath)).digest("hex");
        const qSha = "sha256:" + "9".repeat(64);
        const threadsFields = {
          concurrency_model: "disjoint-regions",
          shared_memory: true,
          atomics_count: emitted.atomicsCount ?? 1,
          proof_scope: "post-instantiation-invocation",
          blocking_context: "main",
          entry_abi_granted: false,
          ptr_align: 1,
          host_memory_model_unverified: true,
          ownership_partition_sha256: ownSha,
          assumptions: emitted.conditionalAssumptions!,
        };
        const subject = {
          image_sha256: emitted.codeSha256,
          slice_offset: 0,
          slice_length: workerWasm.length,
          wasm_func_index: 0,
          fragment_exits: [] as number[],
        };
        const pathCov = { mode: "routine-only" as const, feasible_insns: [] as number[], feasible_arms: [], infeasible_arms: [], unknown_arms: [] };
        const sideChannel = { checked: false };
        const seal = computeProofReceiptSeal(
          {
            schema: "zerolang-proof-receipt-v2",
            lowering: "wasm32-threads-v1",
            ir_schema: null,
            ok: true,
            verdict: "CONDITIONAL_PROVED",
            target: "wasm32-threads",
            proof_mode: "full",
            profile: "wasm32-threads",
            code_sha256: emitted.codeSha256,
            rodata_sha256: null,
            contract_sha256: null,
            spec_sha256: specSha,
            hints_sha256: null,
            vc_set_sha256: emitted.vcSetSha256,
            solved_query_set_sha256: qSha,
            solver: "z3",
            solver_version: "4.12.0",
            solver_mode: "single",
            solver_binary_sha256: null,
            solver_trusted: false,
            rlimit: null,
            side_channel: sideChannel,
            subject,
            path_coverage: pathCov,
            threads: threadsFields,
          },
          keyStr,
        );
        const sealedReceipt = {
          schema: "zerolang-proof-receipt-v2",
          lowering: "wasm32-threads-v1",
          ir_schema: null,
          ok: true,
          verdict: "CONDITIONAL_PROVED",
          target: "wasm32-threads",
          proof_mode: "full",
          profile: "wasm32-threads",
          code_sha256: emitted.codeSha256,
          rodata_sha256: null,
          contract_sha256: null,
          spec_sha256: specSha,
          hints_sha256: null,
          vc_set_sha256: emitted.vcSetSha256,
          solved_query_set_sha256: qSha,
          solver: "z3",
          solver_version: "4.12.0",
          solver_mode: "single",
          solver_binary_sha256: null,
          solver_trusted: false,
          rlimit: null,
          cache: { enabled: false, hit: false, key: null },
          vcs: [
            { name: "vc_non_vacuity", kind: "non_vacuity", status: "sat", ms: 1, sha256: qSha, reduction_status: "none" },
            { name: "vc_post_0", kind: "proof", status: "unsat", ms: 1, sha256: qSha, reduction_status: "none" },
          ],
          solved_queries: [
            { vc_name: "vc_post_0", role: "original", solver: "z3", status: "unsat", query_sha256: qSha, ms: 1 },
          ],
          side_channel: sideChannel,
          subject,
          path_coverage: pathCov,
          seal,
          ...threadsFields,
        };
        const directRecPath = join(dir, "direct-cond.json");
        writeFileSync(directRecPath, JSON.stringify(sealedReceipt));

        // 1. Default verify-receipt refuses CONDITIONAL_PROVED
        const vrRef = verifyProofReceiptFile({
          receiptPath: directRecPath,
          hexPath: null,
          wasmPath,
          specPath,
          contractPath: null,
          hintsPath: null,
          keyPath,
          requireTrustedSolver: false,
          disallowCacheHit: true,
        });
        assert.equal(vrRef.ok, false);
        if (!vrRef.ok) assert.equal(vrRef.code, "verify-receipt-conditional-refused");

        // 2. CLI verify-receipt --allow-conditional succeeds
        const vrOk = runCli([
          "--experimental=prove", "verify-receipt",
          "--receipt", directRecPath, "--wasm", wasmPath, "--spec", specPath,
          "--key", keyPath, "--no-cache-hit", "--allow-conditional",
        ]);
        assert.equal(vrOk.status, 0, `verify-receipt --allow-conditional must pass: ${vrOk.stdout}${vrOk.stderr}`);
        assert.equal(JSON.parse(vrOk.stdout).verdict, "CONDITIONAL_PROVED");

        // 3. Tampering assumptions or verdict breaks HMAC seal / conditional check
        const tampA = join(dir, "direct-tamp-assump.json");
        writeFileSync(tampA, JSON.stringify({ ...sealedReceipt, assumptions: ["forged"] }));
        assert.equal(
          verifyProofReceiptFile({
            receiptPath: tampA, hexPath: null, wasmPath, specPath, contractPath: null, hintsPath: null,
            keyPath, requireTrustedSolver: false, disallowCacheHit: true, allowConditional: true,
          }).ok,
          false,
        );
        const tampV = join(dir, "direct-tamp-verdict.json");
        writeFileSync(tampV, JSON.stringify({ ...sealedReceipt, verdict: "PROVED" }));
        assert.equal(
          verifyProofReceiptFile({
            receiptPath: tampV, hexPath: null, wasmPath, specPath, contractPath: null, hintsPath: null,
            keyPath, requireTrustedSolver: false, disallowCacheHit: true, allowConditional: true,
          }).ok,
          false,
        );
      }
    }

    if (!hasZ3()) return;

    // Positive with Z3 + evaluator HMAC key: proves CONDITIONAL_PROVED!
    const keyPath = join(dir, "eval.key");
    writeFileSync(keyPath, "p45-test-evaluator-hmac-key-0123456789abcdef\n", { mode: 0o600 });
    const proveRes = runCli(
      [
        "--experimental=prove", "prove",
        "--target", "wasm32-threads", "--wasm", wasmPath, "--func", "worker",
        "--spec", specPath, "--no-cache", "--solver", "z3",
        "--concurrency-model", "disjoint-regions", "--ownership", ownPath,
      ],
      { ZEROLANG_PROVE_SEAL_KEY_FILE: keyPath },
    );
    assert.equal(proveRes.status, 0, `disjoint-regions must prove: ${proveRes.stdout}${proveRes.stderr}`);
    const receipt = JSON.parse(proveRes.stdout);
    assert.equal(receipt.ok, true);
    assert.equal(receipt.verdict, "CONDITIONAL_PROVED");
    assert.equal(receipt.concurrency_model, "disjoint-regions");
    assert.match(receipt.ownership_partition_sha256, /^sha256:[0-9a-f]{64}$/);
    assert.ok(Array.isArray(receipt.assumptions) && receipt.assumptions.length >= 2);
    assert.ok(receipt.seal && typeof receipt.seal.hmac_sha256 === "string");

    // Negative: claiming postcondition over atomic_only memory AFTER atomic store MUST be REFUTED (not CONDITIONAL_PROVED)
    const atomicStoreWasm = buildSharedThreadsWasm({
      params: [I32, I32],
      results: [I32],
      body: [
        0x41, ...sleb(64),
        0x41, ...sleb(42),
        0xfe, 0x17, 0x02, 0x00, // i32.atomic.store align=4 offset=0
        0x41, ...sleb(42),
      ],
    });
    const atomicStorePath = join(dir, "atomic-store.wasm");
    writeFileSync(atomicStorePath, atomicStoreWasm);
    const badAtomicPostSpec = join(dir, "bad-atomic-post.spec.json");
    writeFileSync(
      badAtomicPostSpec,
      JSON.stringify({
        schema: "zerolang-spec-v1",
        params: [
          { name: "p", kind: "ptr", access: "readwrite", fixed_span: 128 },
          { name: "tid", kind: "int", sort: "u32" },
        ],
        returns: [{ name: "r", sort: "u32" }],
        requires: [
          { op: "eq", a: { op: "param", name: "p" }, b: { op: "lit", sort: "u64", v: "0" } },
          { op: "ult", a: { op: "param", name: "tid" }, b: { op: "lit", sort: "u32", v: "4" } },
        ],
        ensures: [
          {
            op: "eq",
            a: { op: "load_u8", mem: "post", ptr: "p", off: { op: "lit", sort: "u64", v: "64" } },
            b: { op: "lit", sort: "u8", v: "42" },
          },
        ],
      }),
    );
    const atomicRefute = runCli([
      "--experimental=prove", "prove",
      "--target", "wasm32-threads", "--wasm", atomicStorePath, "--func", "worker",
      "--spec", badAtomicPostSpec, "--no-cache", "--solver", "z3",
      "--concurrency-model", "disjoint-regions", "--ownership", ownPath,
    ]);
    assert.notEqual(atomicRefute.status, 0, "stale atomic_only postcondition MUST be refused/refuted");
    const atomicRefuteJson = JSON.parse(atomicRefute.stdout);
    assert.equal(atomicRefuteJson.verdict, "REFUTED");

    // Surface 1 & 2: verify-receipt refuses CONDITIONAL_PROVED by default, accepts with --allow-conditional, catches tamper
    const receiptPath = join(dir, "receipt.json");
    writeFileSync(receiptPath, proveRes.stdout);

    const vrDefault = verifyProofReceiptFile({
      receiptPath,
      hexPath: null,
      wasmPath,
      specPath,
      contractPath: null,
      hintsPath: null,
      keyPath,
      requireTrustedSolver: false,
      disallowCacheHit: true,
    });
    assert.equal(vrDefault.ok, false);
    if (!vrDefault.ok) assert.equal(vrDefault.code, "verify-receipt-conditional-refused");

    const vrAllow = runCli([
      "--experimental=prove", "verify-receipt",
      "--receipt", receiptPath, "--wasm", wasmPath, "--spec", specPath,
      "--key", keyPath, "--no-cache-hit", "--allow-conditional",
    ]);
    assert.equal(vrAllow.status, 0, `verify-receipt --allow-conditional must pass: ${vrAllow.stdout}${vrAllow.stderr}`);
    assert.equal(JSON.parse(vrAllow.stdout).verdict, "CONDITIONAL_PROVED");

    // Tamper verdict from CONDITIONAL_PROVED -> PROVED: MUST FAIL!
    const tamperedPath = join(dir, "receipt-tampered.json");
    writeFileSync(tamperedPath, JSON.stringify({ ...receipt, verdict: "PROVED" }));
    const vrTamper = verifyProofReceiptFile({
      receiptPath: tamperedPath,
      hexPath: null,
      wasmPath,
      specPath,
      contractPath: null,
      hintsPath: null,
      keyPath,
      requireTrustedSolver: false,
      disallowCacheHit: true,
      allowConditional: true,
    });
    assert.equal(vrTamper.ok, false, "tampered verdict PROVED on disjoint-regions receipt MUST fail");

    // Tamper assumptions array: MUST FAIL HMAC seal!
    const tamperedAssumpPath = join(dir, "receipt-tampered-assump.json");
    writeFileSync(tamperedAssumpPath, JSON.stringify({ ...receipt, assumptions: ["forged"] }));
    const vrTamperAssump = verifyProofReceiptFile({
      receiptPath: tamperedAssumpPath,
      hexPath: null,
      wasmPath,
      specPath,
      contractPath: null,
      hintsPath: null,
      keyPath,
      requireTrustedSolver: false,
      disallowCacheHit: true,
      allowConditional: true,
    });
    assert.equal(vrTamperAssump.ok, false, "tampered assumptions MUST fail HMAC seal");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("P4.5 rely-guarantee proves valid atomic invariant preservation -> CONDITIONAL_PROVED and REFUTES any guarantee violation", () => {
  const dir = mkdtempSync(join(tmpdir(), "zerolang-p45-rg-"));
  try {
    const ownership = {
      schema: "zerolang-wasm-ownership-v1",
      tid_param: 0,
      max_threads: 4,
      regions: [
        { name: "atomics", kind: "atomic_only", base: 64, size: 64 },
      ],
    };
    const ownPath = join(dir, "ownership.json");
    writeFileSync(ownPath, JSON.stringify(ownership, null, 2));

    const rg = {
      schema: "zerolang-wasm-rg-v1",
      invariants: [
        { name: "bounded_mono_ctr", base: 64, len: 4, width: 4, min: 0, max: 100, monotonic: "nondecreasing" },
      ],
    };
    const rgPath = join(dir, "rg.json");
    writeFileSync(rgPath, JSON.stringify(rg, null, 2));

    // Negative: invariant outside atomic_only fails closed
    const badRgPath = join(dir, "bad-rg.json");
    writeFileSync(
      badRgPath,
      JSON.stringify({
        schema: "zerolang-wasm-rg-v1",
        invariants: [{ name: "outside", base: 0, len: 4, width: 4, min: 0, max: 10 }],
      }),
    );

    // Good worker: i32.atomic.rmw.cmpxchg(64, 50, 51) -> returns old (0 <= old <= 100 by rely; writes 51 >= 50 && <= 100, or keeps old!)
    const goodWasm = buildSharedThreadsWasm({
      params: [I32],
      results: [I32],
      body: [
        0x41, ...sleb(64),
        0x41, ...sleb(50),
        0x41, ...sleb(51),
        0xfe, 0x48, 0x02, 0x00, // i32.atomic.rmw.cmpxchg align=4 offset=0
      ],
    });
    const goodPath = join(dir, "good-rg.wasm");
    writeFileSync(goodPath, goodWasm);

    const spec = {
      schema: "zerolang-spec-v1",
      params: [{ name: "tid", kind: "int", sort: "u32" }],
      returns: [{ name: "r", sort: "u32" }],
      requires: [{ op: "ult", a: { op: "param", name: "tid" }, b: { op: "lit", sort: "u32", v: "4" } }],
      ensures: [{ op: "ule", a: { op: "result", name: "r" }, b: { op: "lit", sort: "u32", v: "100" } }],
    };
    const specPath = join(dir, "rg.spec.json");
    writeFileSync(specPath, JSON.stringify(spec, null, 2));

    const badRgRes = runCli([
      "--experimental=prove", "prove",
      "--target", "wasm32-threads", "--wasm", goodPath, "--func", "worker",
      "--spec", specPath, "--no-cache", "--solver", "none",
      "--concurrency-model", "rely-guarantee", "--ownership", ownPath, "--rely-guarantee", badRgPath,
    ]);
    assert.notEqual(badRgRes.status, 0, badRgRes.stdout + badRgRes.stderr);
    const badRgOut = badRgRes.stdout.trim() || badRgRes.stderr.trim();
    assert.equal(JSON.parse(badRgOut).code, "prove-rg-invalid", badRgOut);

    // Solver-independent check: rely-guarantee VC emission embeds BOTH rely (<= 100) and guarantee (>= old) obligations
    const ownParsedRg = parseWasmOwnershipJson(JSON.stringify(ownership));
    const rgParsedOk = parseWasmRelyGuaranteeJson(JSON.stringify(rg));
    const specParsedRg = parseAndValidateSpec(JSON.stringify(spec), null);
    assert.equal(ownParsedRg.ok && rgParsedOk.ok && specParsedRg.ok, true);
    if (ownParsedRg.ok && rgParsedOk.ok && specParsedRg.ok) {
      const ownSha = "sha256:" + createHash("sha256").update(JSON.stringify(ownership), "utf8").digest("hex");
      const rgSha = "sha256:" + createHash("sha256").update(JSON.stringify(rg), "utf8").digest("hex");
      const rgEmit = emitWasm32ThreadsProofVcs([...goodWasm], "worker", specParsedRg.spec, null, false, {
        concurrencyModel: "rely-guarantee",
        ownership: ownParsedRg.spec,
        ownershipSha256: ownSha,
        relyGuarantee: rgParsedOk.spec,
        relyGuaranteeSha256: rgSha,
      });
      assert.equal(rgEmit.ok, true, `rely-guarantee must emit VCs: ${rgEmit.ok ? "" : rgEmit.message}`);
      if (rgEmit.ok) {
        assert.equal(rgEmit.concurrencyModel, "rely-guarantee");
        assert.equal(rgEmit.relyGuaranteeSha256, rgSha);
        const allSmt = rgEmit.vcs.map((v) => v.smt2).join("\n");
        assert.ok(allSmt.includes("#x00000064"), "rely-guarantee VCs must encode max=100 bound");
        assert.ok(allSmt.includes("bvuge"), "rely-guarantee VCs must encode nondecreasing guarantee");
      }
    }

    if (!hasZ3()) return;

    // Positive: Z3 proves rely + guarantee + ensures -> CONDITIONAL_PROVED
    const okRes = runCli([
      "--experimental=prove", "prove",
      "--target", "wasm32-threads", "--wasm", goodPath, "--func", "worker",
      "--spec", specPath, "--no-cache", "--solver", "z3",
      "--concurrency-model", "rely-guarantee", "--ownership", ownPath, "--rely-guarantee", rgPath,
    ]);
    assert.equal(okRes.status, 0, `valid rely-guarantee must prove: ${okRes.stdout}${okRes.stderr}`);
    const okJson = JSON.parse(okRes.stdout);
    assert.equal(okJson.verdict, "CONDITIONAL_PROVED");
    assert.match(okJson.rely_guarantee_sha256, /^sha256:[0-9a-f]{64}$/);

    // Negative 1: guarantee violation — exceeds max=100 (cmpxchg 100 -> 101) => REFUTED, NEVER CONDITIONAL_PROVED!
    const badMaxWasm = buildSharedThreadsWasm({
      params: [I32],
      results: [I32],
      body: [
        0x41, ...sleb(64),
        0x41, ...sleb(100),
        0x41, ...sleb(101),
        0xfe, 0x48, 0x02, 0x00,
      ],
    });
    const badMaxPath = join(dir, "bad-max.wasm");
    writeFileSync(badMaxPath, badMaxWasm);
    const badMaxRes = runCli([
      "--experimental=prove", "prove",
      "--target", "wasm32-threads", "--wasm", badMaxPath, "--func", "worker",
      "--spec", specPath, "--no-cache", "--solver", "z3",
      "--concurrency-model", "rely-guarantee", "--ownership", ownPath, "--rely-guarantee", rgPath,
    ]);
    assert.notEqual(badMaxRes.status, 0, "max-bound guarantee violation MUST be refuted");
    assert.equal(JSON.parse(badMaxRes.stdout).verdict, "REFUTED");

    // Negative 2: guarantee violation — violates nondecreasing monotonicity (cmpxchg 50 -> 49) => REFUTED!
    const badMonoWasm = buildSharedThreadsWasm({
      params: [I32],
      results: [I32],
      body: [
        0x41, ...sleb(64),
        0x41, ...sleb(50),
        0x41, ...sleb(49),
        0xfe, 0x48, 0x02, 0x00,
      ],
    });
    const badMonoPath = join(dir, "bad-mono.wasm");
    writeFileSync(badMonoPath, badMonoWasm);
    const badMonoRes = runCli([
      "--experimental=prove", "prove",
      "--target", "wasm32-threads", "--wasm", badMonoPath, "--func", "worker",
      "--spec", specPath, "--no-cache", "--solver", "z3",
      "--concurrency-model", "rely-guarantee", "--ownership", ownPath, "--rely-guarantee", rgPath,
    ]);
    assert.notEqual(badMonoRes.status, 0, "monotonicity guarantee violation MUST be refuted");
    assert.equal(JSON.parse(badMonoRes.stdout).verdict, "REFUTED");

    // Negative 3: plain atomic.store on nondecreasing invariant cannot prove new >= old => REFUTED!
    const plainStoreWasm = buildSharedThreadsWasm({
      params: [I32],
      results: [I32],
      body: [
        0x41, ...sleb(64),
        0x41, ...sleb(50),
        0xfe, 0x17, 0x02, 0x00,
        0x41, 0,
      ],
    });
    const plainStorePath = join(dir, "plain-store.wasm");
    writeFileSync(plainStorePath, plainStoreWasm);
    const plainStoreRes = runCli([
      "--experimental=prove", "prove",
      "--target", "wasm32-threads", "--wasm", plainStorePath, "--func", "worker",
      "--spec", specPath, "--no-cache", "--solver", "z3",
      "--concurrency-model", "rely-guarantee", "--ownership", ownPath, "--rely-guarantee", rgPath,
    ]);
    assert.notEqual(plainStoreRes.status, 0, "plain atomic.store on nondecreasing invariant MUST be refuted");
    assert.equal(JSON.parse(plainStoreRes.stdout).verdict, "REFUTED");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("P4.5 strict conditional-proof isolation: cache key partitioning, callee refusal, and 0 unconditional coverage credit", () => {
  // 1. Cache key partitioning across concurrency models, ownership digest, RG digest, and assumptions
  const baseInput = {
    target: "wasm32-threads" as const,
    profileId: "smt-only",
    proofMode: "full" as const,
    smtOnly: true,
    ctModel: null,
    codeSha256: "sha256:" + "a".repeat(64),
    sliceOffset: 0,
    sliceLength: 64,
    linkedImageSha256: "sha256:" + "a".repeat(64),
    wasmFuncIndex: 0,
    specSha256: "sha256:" + "b".repeat(64),
    hintsSha256: null,
    contractSha256: null,
    fragmentExits: [] as number[],
    callees: [],
    vcSetSha256: "sha256:" + "c".repeat(64),
    lowering: "wasm32-threads-v1",
    irSchema: null,
    solverMode: "single" as const,
    primarySolver: "z3" as const,
    primarySolverVersion: "4.12.0",
    primarySolverBinarySha256: null,
    secondarySolver: null,
    secondarySolverVersion: null,
    secondarySolverBinarySha256: null,
    crosscheckEnabled: false,
    timeoutMs: 10000,
    rlimit: null,
    sharedMemory: true,
    atomicsCount: 1,
    proofScope: "post-instantiation-invocation",
    blockingContext: "main" as const,
    entryAbiGranted: false,
    ptrAlign: 1 as const,
    hostMemoryModelUnverified: true,
  };
  const kSingle = computeProofCacheKey({ ...baseInput, concurrencyModel: "single-thread-atomics" });
  const kHavoc = computeProofCacheKey({ ...baseInput, concurrencyModel: "interference-havoc" });
  const kDisjointA = computeProofCacheKey({
    ...baseInput,
    concurrencyModel: "disjoint-regions",
    ownershipPartitionSha256: "sha256:" + "1".repeat(64),
    assumptions: ["premise-A"],
  });
  const kDisjointB = computeProofCacheKey({
    ...baseInput,
    concurrencyModel: "disjoint-regions",
    ownershipPartitionSha256: "sha256:" + "2".repeat(64),
    assumptions: ["premise-A"],
  });
  const kRg = computeProofCacheKey({
    ...baseInput,
    concurrencyModel: "rely-guarantee",
    ownershipPartitionSha256: "sha256:" + "1".repeat(64),
    relyGuaranteeSha256: "sha256:" + "3".repeat(64),
    assumptions: ["premise-A"],
  });
  assert.equal(new Set([kSingle, kHavoc, kDisjointA, kDisjointB, kRg]).size, 5, "all 5 concurrency cache keys must be distinct");

  // 2. Callee isolation: unconditional caller MUST refuse CONDITIONAL_PROVED callee
  const refused = refuseConditionalCalleeInUnconditionalCaller("CONDITIONAL_PROVED", false);
  assert.equal(refused.ok, false);
  if (!refused.ok) assert.equal(refused.code, "prove-conditional-callee-refused");
  assert.equal(refuseConditionalCalleeInUnconditionalCaller("PROVED", false).ok, true);
  assert.equal(refuseConditionalCalleeInUnconditionalCaller("CONDITIONAL_PROVED", true).ok, true);

  // 3. Coverage bridge isolation: CONDITIONAL_PROVED grants 0 unconditional proved bytes
  const dir = mkdtempSync(join(tmpdir(), "zerolang-p45-cov-"));
  try {
    const projDir = join(dir, "proj");
    const initRes = runCli(["create", projDir, "--range", "fn:0:64", "--leaf", "31 c0 c3"]);
    assert.equal(initRes.status, 0, initRes.stdout + initRes.stderr);
    const loaded = loadProject(projDir);
    assert.equal(loaded.ok, true);
    if (!loaded.ok) return;
    const covRes = buildProjectCoverageMap(loaded.project, {});
    assert.equal(covRes.ok, true);
    if (!covRes.ok) return;

    const specPath = join(dir, "s.spec.json");
    writeFileSync(specPath, JSON.stringify({ schema: "zerolang-spec-v1", params: [], results: [], requires: [], ensures: [] }));
    const receiptPath = join(dir, "cond-receipt.json");
    writeFileSync(
      receiptPath,
      JSON.stringify({
        schema: "zerolang-proof-receipt-v2",
        lowering: "wasm32-threads-v1",
        ir_schema: null,
        ok: true,
        verdict: "CONDITIONAL_PROVED",
        target: "linux-x86_64",
        code: "proved",
        proof_mode: "full",
        profile: "strict-leaf",
        code_bytes: 3,
        insn_count: 2,
        code_va: null,
        rodata_va: null,
        rodata_offset: null,
        rodata_bytes: null,
        rodata_sha256: null,
        elf_segment_align: null,
        contract_sha256: null,
        hints_sha256: null,
        concurrency_model: "disjoint-regions",
        shared_memory: true,
        atomics_count: 1,
        proof_scope: "post-instantiation-invocation",
        blocking_context: "main",
        entry_abi_granted: false,
        ptr_align: 1,
        host_memory_model_unverified: true,
        ownership_partition_sha256: "sha256:" + "1".repeat(64),
        assumptions: ["premise"],
        code_sha256: "sha256:" + "a".repeat(64),
        spec_sha256: "sha256:" + "b".repeat(64),
        vc_set_sha256: "sha256:" + "c".repeat(64),
        solved_query_set_sha256: "sha256:" + "d".repeat(64),
        solver: "z3",
        solver_version: "4.12.0",
        solver_mode: "single",
        solver_binary_sha256: "sha256:" + "e".repeat(64),
        solver_trusted: true,
        secondary_solver: null,
        secondary_solver_version: null,
        crosscheck: { enabled: false, agreed: 0, disagreed: 0, ineligible: 0 },
        counterexample: null,
        rlimit: 100000,
        cache: { enabled: false, hit: false, key: null },
        vcs: [{ name: "vc_1", kind: "proof", status: "unsat", ms: 1, sha256: "sha256:" + "f".repeat(64), reduction_checked: false, reduction_status: "none", solved_query_digests: [] }],
        solved_queries: [],
        side_channel: { checked: false },
        subject: {
          image_sha256: covRes.map.image_sha256,
          slice_offset: 0,
          slice_length: 3,
          wasm_func_index: null,
          fragment_exits: [],
        },
        path_coverage: { mode: "routine-only", feasible_insns: [], feasible_arms: [], infeasible_arms: [], unknown_arms: [] },
        seal: null,
      }),
    );

    const overlaid = buildProofCoverageOverlay(covRes.map, {
      proofPaths: [receiptPath],
      specPath,
      contractPath: null,
      hintsPath: null,
      evaluatorKey: null,
    });
    assert.equal(overlaid.ok, true);
    if (!overlaid.ok) return;
    assert.equal(overlaid.overlay.proved_bytes, 0, "CONDITIONAL_PROVED MUST grant 0 unconditional proved bytes");
    assert.equal(overlaid.overlay.audits[0]?.status, "rejected");
    assert.equal(overlaid.overlay.audits[0]?.reason, "conditional-proof-refused");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("P4.5 Security Review regressions (4 findings): wide-write overlap, disjoint+RG mismatch, untouched atomic_only post havoc, and 2^32 exclusive end", () => {
  const dir = mkdtempSync(join(tmpdir(), "zerolang-p45-sec-"));
  try {
    const ownership = {
      schema: "zerolang-wasm-ownership-v1",
      tid_param: 1,
      max_threads: 4,
      regions: [
        { name: "ro", kind: "shared_ro", base: 0, size: 64 },
        { name: "atomics", kind: "atomic_only", base: 64, size: 64 },
        { name: "priv", kind: "thread_private", base: 256, size: 64, stride: 16 },
      ],
    };
    const ownParsed = parseWasmOwnershipJson(JSON.stringify(ownership));
    assert.equal(ownParsed.ok, true);
    if (!ownParsed.ok) return;
    const ownPath = join(dir, "own.json");
    writeFileSync(ownPath, JSON.stringify(ownership));

    const rg = {
      schema: "zerolang-wasm-rg-v1",
      invariants: [
        { name: "ctr4", base: 64, len: 4, width: 4, min: 0, max: 100, monotonic: "none" },
      ],
    };
    const rgParsed = parseWasmRelyGuaranteeJson(JSON.stringify(rg));
    assert.equal(rgParsed.ok, true);
    if (!rgParsed.ok) return;
    const rgPath = join(dir, "rg.json");
    writeFileSync(rgPath, JSON.stringify(rg));

    // Finding 1 (Medium): 8-byte wide atomic write starting at 60 ([60, 68)) overlaps 4-byte invariant [64, 68)
    const wideOverlapG = buildRgGuaranteeObligation(
      "#x0000003c",
      8,
      null,
      "#x0000000000000000",
      rgParsed.spec,
      false,
    );
    assert.equal(wideOverlapG.ok, true);
    if (wideOverlapG.ok) {
      assert.ok(wideOverlapG.formula !== null, "wide overlapping write must emit non-null guarantee obligation");
      // Must check byte-range overlap against [0x40, 0x44) using widened 64-bit bounds (60 + 8 = 68 > 64)
      assert.ok(wideOverlapG.formula!.includes("(not (and (bvult"), wideOverlapG.formula!);
      assert.ok(wideOverlapG.formula!.includes("#x0000000000000008"), wideOverlapG.formula!);
      assert.ok(wideOverlapG.formula!.includes("#x0000000000000044"), wideOverlapG.formula!);
    }

    // Finding 2 (Medium): disjoint-regions + --rely-guarantee MUST be rejected on both API and CLI
    const noopWasm = buildSharedThreadsWasm({
      params: [I32, I32],
      results: [I32],
      body: [0x41, 0],
    });
    const noopWasmPath = join(dir, "noop.wasm");
    writeFileSync(noopWasmPath, noopWasm);
    const untouchedSpec = {
      schema: "zerolang-spec-v1",
      params: [
        { name: "p", kind: "ptr", access: "readwrite", fixed_span: 128 },
        { name: "tid", kind: "int", sort: "u32" },
      ],
      returns: [{ name: "r", sort: "u32" }],
      requires: [
        { op: "eq", a: { op: "param", name: "p" }, b: { op: "lit", sort: "u64", v: "0" } },
        { op: "ult", a: { op: "param", name: "tid" }, b: { op: "lit", sort: "u32", v: "4" } },
      ],
      ensures: [
        {
          op: "eq",
          a: { op: "load_u8", mem: "post", ptr: "p", off: { op: "lit", sort: "u64", v: "64" } },
          b: { op: "load_u8", mem: "pre", ptr: "p", off: { op: "lit", sort: "u64", v: "64" } },
        },
      ],
    };
    const untouchedSpecPath = join(dir, "untouched.spec.json");
    writeFileSync(untouchedSpecPath, JSON.stringify(untouchedSpec));
    const untouchedParsed = parseAndValidateSpec(JSON.stringify(untouchedSpec), null);
    assert.equal(untouchedParsed.ok, true);
    if (!untouchedParsed.ok) return;

    const apiMismatch = emitWasm32ThreadsProofVcs([...noopWasm], "worker", untouchedParsed.spec, null, false, {
      concurrencyModel: "disjoint-regions",
      ownership: ownParsed.spec,
      relyGuarantee: rgParsed.spec,
    });
    assert.equal(apiMismatch.ok, false);
    if (!apiMismatch.ok) assert.equal(apiMismatch.code, "prove-rg-model-mismatch");

    const cliMismatch = runCli([
      "--experimental=prove", "prove",
      "--target", "wasm32-threads", "--wasm", noopWasmPath, "--func", "worker",
      "--spec", untouchedSpecPath, "--no-cache", "--solver", "none",
      "--concurrency-model", "disjoint-regions", "--ownership", ownPath, "--rely-guarantee", rgPath,
    ]);
    assert.equal(cliMismatch.status, 2, `CLI must reject --rely-guarantee under disjoint-regions: ${cliMismatch.stdout}${cliMismatch.stderr}`);

    // Finding 3 (Medium): untouched atomic_only cell MUST be havoced via `w_other_mem` in post-state
    // assertions so `load_u8(post, p, 64) == load_u8(pre, p, 64)` and `mem_unchanged_all` CANNOT hold!
    const untouchedEmit = emitWasm32ThreadsProofVcs([...noopWasm], "worker", untouchedParsed.spec, null, false, {
      concurrencyModel: "disjoint-regions",
      ownership: ownParsed.spec,
    });
    assert.equal(untouchedEmit.ok, true);
    if (untouchedEmit.ok) {
      const smtAll = untouchedEmit.vcs.map((v) => v.smt2).join("\n");
      assert.ok(smtAll.includes("(declare-const w_other_mem"), "conditional VCs must declare w_other_mem");
      assert.ok(smtAll.includes("(select w_other_mem"), "post-state load must havoc non-owned/atomic_only bytes via w_other_mem");
    }
    const unchangedAllSpec = parseAndValidateSpec(
      JSON.stringify({
        ...untouchedSpec,
        ensures: [{ op: "mem_unchanged_all" }],
      }),
      null,
    );
    assert.equal(unchangedAllSpec.ok, true);
    if (unchangedAllSpec.ok) {
      const unchangedEmit = emitWasm32ThreadsProofVcs([...noopWasm], "worker", unchangedAllSpec.spec, null, false, {
        concurrencyModel: "disjoint-regions",
        ownership: ownParsed.spec,
      });
      assert.equal(unchangedEmit.ok, true);
      if (unchangedEmit.ok) {
        const smtAll = unchangedEmit.vcs.map((v) => v.smt2).join("\n");
        assert.ok(smtAll.includes("(select w_other_mem"), "mem_unchanged_all must check against w_other_mem on other-thread-writable bytes");
      }
    }

    // Finding 4 (Low): invariant ending at 2^32 (0x100000000) MUST NOT wrap to 0 in 32-bit!
    const end4gRg = parseWasmRelyGuaranteeJson(
      JSON.stringify({
        schema: "zerolang-wasm-rg-v1",
        invariants: [
          { name: "end4g", base: 0xfffffffc, len: 4, width: 4, min: 0, max: 100, monotonic: "none" },
        ],
      }),
    );
    assert.equal(end4gRg.ok, true);
    if (end4gRg.ok) {
      const rely4g = buildRgRelyAssumption("a32", 4, "v32", end4gRg.spec, false);
      assert.ok(rely4g !== null);
      assert.ok(rely4g!.includes("#x0000000100000000"), `exclusive end 2^32 must be exact 64-bit #x0000000100000000, got: ${rely4g!}`);
      assert.ok(!rely4g!.includes("(bvult a32 #x00000000)"), "must never wrap 2^32 exclusive end to 32-bit 0");
      const guar4g = buildRgGuaranteeObligation("a32", 4, null, "v32", end4gRg.spec, false);
      assert.equal(guar4g.ok, true);
      if (guar4g.ok) {
        assert.ok(guar4g.formula !== null && guar4g.formula.includes("#x0000000100000000"));
      }
    }

    if (hasZ3()) {
      // Live Z3 confirmation of Finding 3: untouched atomic_only cell equality MUST be REFUTED
      const untouchedZ3 = runCli([
        "--experimental=prove", "prove",
        "--target", "wasm32-threads", "--wasm", noopWasmPath, "--func", "worker",
        "--spec", untouchedSpecPath, "--no-cache", "--solver", "z3",
        "--concurrency-model", "disjoint-regions", "--ownership", ownPath,
      ]);
      assert.notEqual(untouchedZ3.status, 0, "untouched atomic_only pre==post MUST be refuted by Z3");
      assert.equal(JSON.parse(untouchedZ3.stdout).verdict, "REFUTED");
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("security regression: conditional wasm prover validates ownership for numeric internal --func indices and callees", () => {
  // Module with 3 defined functions:
  //   func 0 (exported "safe"): obeys ownership (returns 0)
  //   func 1 (internal, unexported): illegally writes to shared_ro [0, 64)
  //   func 2 (internal, unexported): calls func 1
  const typeSec = section(1, [1, 0x60, 1, I32, 1, I32]);
  const funcSec = section(3, [3, 0, 0, 0]);
  const memSec = section(5, [1, 0x03, 1, 1]);
  const expSec = section(7, [
    2,
    ...encodeStr("safe"), 0x00, 0,
    ...encodeStr("memory"), 0x02, 0,
  ]);
  const body0 = [0, 0x41, 0x00, 0x0b]; // i32.const 0
  const body1 = [0, 0x41, 0x00, 0x41, 42, 0x36, 0x02, 0x00, 0x41, 0x00, 0x0b]; // i32.store [0] = 42; return 0
  const body2 = [0, 0x20, 0x00, 0x10, 0x01, 0x0b]; // call 1(local.get 0)
  const codeSec = section(10, [
    3,
    ...uleb(body0.length), ...body0,
    ...uleb(body1.length), ...body1,
    ...uleb(body2.length), ...body2,
  ]);
  const modBytes = [
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    ...typeSec, ...funcSec, ...memSec, ...expSec, ...codeSec,
  ];

  const ownParsed = parseWasmOwnershipJson(
    JSON.stringify({
      schema: "zerolang-wasm-ownership-v1",
      tid_param: 0,
      max_threads: 4,
      regions: [
        { name: "ro", kind: "shared_ro", base: 0, size: 64 },
        { name: "priv", kind: "thread_private", base: 1024, size: 256, stride: 64 },
      ],
    }),
  );
  assert.equal(ownParsed.ok, true);
  if (!ownParsed.ok) return;

  const specParsed = parseAndValidateSpec(
    JSON.stringify({
      schema: "zerolang-spec-v1",
      params: [{ name: "tid", kind: "int", sort: "u32" }],
      returns: [{ name: "r", sort: "u32" }],
      requires: [],
      ensures: [{ op: "eq", a: { op: "result", name: "r" }, b: { op: "lit", sort: "u32", v: "0" } }],
    }),
    null,
  );
  assert.equal(specParsed.ok, true);
  if (!specParsed.ok) return;

  // Positive control: exported "safe" (func 0) passes ownership.
  const okSafe = emitWasm32ThreadsProofVcs(modBytes, "safe", specParsed.spec, null, false, {
    concurrencyModel: "disjoint-regions",
    ownership: ownParsed.spec,
  });
  assert.equal(okSafe.ok, true, "exported safe function should pass ownership");

  // Negative 1: selecting internal func 1 directly by numeric index MUST fail ownership!
  const badDirect = emitWasm32ThreadsProofVcs(modBytes, "1", specParsed.spec, null, false, {
    concurrencyModel: "disjoint-regions",
    ownership: ownParsed.spec,
  });
  assert.equal(badDirect.ok, false, "numeric --func 1 selecting unexported racy function must fail closed");
  if (!badDirect.ok) {
    assert.equal(badDirect.code, "prove-ownership-violation");
  }

  // Negative 2: selecting internal func 2 which calls func 1 MUST fail ownership transitively!
  const badTransitive = emitWasm32ThreadsProofVcs(modBytes, "2", specParsed.spec, null, false, {
    concurrencyModel: "disjoint-regions",
    ownership: ownParsed.spec,
  });
  assert.equal(badTransitive.ok, false, "numeric --func 2 calling unexported racy func 1 must fail closed");
  if (!badTransitive.ok) {
    assert.equal(badTransitive.code, "prove-ownership-violation");
  }
});

const I64 = 0x7e;

function sleb64(lo: number, hi: number): number[] {
  // Encode non-negative 64-bit integer (hi * 2^32 + lo) as signed LEB128 (up to 10 bytes).
  const out: number[] = [];
  let curLo = lo >>> 0;
  let curHi = hi >>> 0;
  for (;;) {
    const byte = curLo & 0x7f;
    // Logical right shift 64-bit pair by 7 bits
    curLo = ((curLo >>> 7) | ((curHi & 0x7f) << 25)) >>> 0;
    curHi = curHi >>> 7;
    const done = curLo === 0 && curHi === 0 && (byte & 0x40) === 0;
    out.push(done ? byte : byte | 0x80);
    if (done) break;
  }
  return out;
}

function buildSharedThreadsWasmLocals(opts: {
  params: number[];
  results: number[];
  locals: { count: number; type: number }[];
  body: number[];
  exportName?: string;
}): Buffer {
  const typeSec = section(1, [
    1,
    0x60,
    ...uleb(opts.params.length),
    ...opts.params,
    ...uleb(opts.results.length),
    ...opts.results,
  ]);
  const funcSec = section(3, [1, 0]);
  const memSec = section(5, [1, 0x03, 1, 1]);
  const expName = opts.exportName ?? "worker";
  const expSec = section(7, [
    2,
    ...encodeStr(expName),
    0x00,
    0,
    ...encodeStr("memory"),
    0x02,
    0,
  ]);
  const localDecls: number[] = [...uleb(opts.locals.length)];
  for (const l of opts.locals) {
    localDecls.push(...uleb(l.count), l.type);
  }
  const bodyFull = [...localDecls, ...opts.body, 0x0b];
  const codeSec = section(10, [1, ...uleb(bodyFull.length), ...bodyFull]);
  return Buffer.from([0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, ...typeSec, ...funcSec, ...memSec, ...expSec, ...codeSec]);
}

test("wasm-threads-rg parser: widths {1,2,4,8}, U65 bounds > 2^53-1, dynamic base/len, and two-cell relations", () => {
  // Positive: widths 1, 2, 4, 8 + U65 strings > 2^53-1 + dynamic base_param/len_param + two-cell relations
  const okSpec = parseWasmRelyGuaranteeJson(
    JSON.stringify({
      schema: "zerolang-wasm-rg-v1",
      invariants: [
        { name: "b1", base: 64, len: 1, width: 1, min: "0", max: "255", monotonic: "nondecreasing" },
        { name: "b2", base: 66, len: 2, width: 2, min: "0", max: "0xffff", monotonic: "nondecreasing" },
        { name: "u64_hi", base: 72, len: 8, width: 8, min: "9007199254740993", max: "18446744073709551615", monotonic: "nondecreasing" },
        { name: "head", base_param: "local0", offset: 0, len: 4, width: 4, min: 0, max: 1000, monotonic: "nondecreasing" },
        { name: "tail", base_param: "local0", offset: 4, len: 4, width: 4, min: 0, max: 1000, monotonic: "nondecreasing" },
        { name: "dyn_arr", base_param: "arr", len_param: "arr_len", width: 4, min: 0, max: 10 },
      ],
      relations: [
        { name: "ring_cap", kind: "diff_ule", left: "head", right: "tail", bound_param: "cap" },
        { name: "ring_ord", kind: "ule", left: "head", right: "tail" },
      ],
    }),
  );
  assert.equal(okSpec.ok, true, okSpec.ok ? "" : okSpec.message);
  if (okSpec.ok) {
    // Check 1B/2B/8B U65 SMT formatting + mismatched-width overlap obligation
    const rely64 = buildRgRelyAssumption("#x00000048", 8, "v64", okSpec.spec, false);
    assert.ok(rely64 !== null);
    assert.ok(rely64!.includes("#x0020000000000001"), `expected exact 2^53+1 hex, got: ${rely64!}`);
    assert.ok(rely64!.includes("#xffffffffffffffff"), `expected exact 2^64-1 hex, got: ${rely64!}`);

    const rely1 = buildRgRelyAssumption("#x00000040", 1, "v8", okSpec.spec, false);
    assert.ok(rely1 !== null && rely1.includes("#xff"), `expected 8-bit max #xff, got: ${rely1}`);

    const rely2 = buildRgRelyAssumption("#x00000042", 2, "v16", okSpec.spec, false);
    assert.ok(rely2 !== null && rely2.includes("#xffff"), `expected 16-bit max #xffff, got: ${rely2}`);

    // 4-byte write at 64 overlaps 1-byte invariant at [64, 65) and 2-byte invariant at [66, 68) -> must emit (not overlap)
    const staticOnlyRg = parseWasmRelyGuaranteeJson(
      JSON.stringify({
        schema: "zerolang-wasm-rg-v1",
        invariants: [
          { name: "b1", base: 65, len: 1, width: 1, min: 0, max: 200 },
        ],
      }),
    );
    assert.equal(staticOnlyRg.ok, true);
    if (staticOnlyRg.ok) {
      const gWideOnByte = buildRgGuaranteeObligation("#x00000040", 4, null, "#x00000000", staticOnlyRg.spec, false);
      assert.equal(gWideOnByte.ok, true);
      if (gWideOnByte.ok) {
        assert.ok(gWideOnByte.formula !== null && gWideOnByte.formula.includes("(not (and (bvult"));
      }
    }
  }

  // Negative cases: every malformed or unsound RG spec MUST fail closed
  const badCases = [
    // Bad widths
    { schema: "zerolang-wasm-rg-v1", invariants: [{ name: "w3", base: 64, len: 3, width: 3, min: 0 }] },
    { schema: "zerolang-wasm-rg-v1", invariants: [{ name: "w16", base: 64, len: 16, width: 16, min: 0 }] },
    // U65 overflows width
    { schema: "zerolang-wasm-rg-v1", invariants: [{ name: "ov1", base: 64, len: 1, width: 1, max: "256" }] },
    { schema: "zerolang-wasm-rg-v1", invariants: [{ name: "ov2", base: 64, len: 2, width: 2, max: "65536" }] },
    { schema: "zerolang-wasm-rg-v1", invariants: [{ name: "ov4", base: 64, len: 4, width: 4, max: "4294967296" }] },
    { schema: "zerolang-wasm-rg-v1", invariants: [{ name: "ov8", base: 64, len: 8, width: 8, max: "18446744073709551616" }] },
    { schema: "zerolang-wasm-rg-v1", invariants: [{ name: "ov8hex", base: 64, len: 8, width: 8, max: "0x10000000000000000" }] },
    // min > max above 2^53
    { schema: "zerolang-wasm-rg-v1", invariants: [{ name: "ord64", base: 64, len: 8, width: 8, min: "9007199254740995", max: "9007199254740994" }] },
    // Both base and base_param, neither, or offset with static base
    { schema: "zerolang-wasm-rg-v1", invariants: [{ name: "both", base: 64, base_param: "p", len: 4, width: 4, min: 0 }] },
    { schema: "zerolang-wasm-rg-v1", invariants: [{ name: "neither", len: 4, width: 4, min: 0 }] },
    { schema: "zerolang-wasm-rg-v1", invariants: [{ name: "off_stat", base: 64, offset: 4, len: 4, width: 4, min: 0 }] },
    // Both len and len_param, or neither
    { schema: "zerolang-wasm-rg-v1", invariants: [{ name: "blen", base: 64, len: 4, len_param: "n", width: 4, min: 0 }] },
    { schema: "zerolang-wasm-rg-v1", invariants: [{ name: "nlen", base: 64, width: 4, min: 0 }] },
    // Overlapping offsets on same base_param
    {
      schema: "zerolang-wasm-rg-v1",
      invariants: [
        { name: "a", base_param: "p", offset: 0, len: 8, width: 4, min: 0 },
        { name: "b", base_param: "p", offset: 4, len: 4, width: 4, min: 0 },
      ],
    },
    // Two-cell relation errors: self-relation, mismatched width, multi-cell len > width, len_param, statically unsat
    {
      schema: "zerolang-wasm-rg-v1",
      invariants: [{ name: "a", base: 64, len: 4, width: 4, min: 0 }],
      relations: [{ name: "self", kind: "ule", left: "a", right: "a" }],
    },
    {
      schema: "zerolang-wasm-rg-v1",
      invariants: [
        { name: "a", base: 64, len: 4, width: 4, min: 0 },
        { name: "b", base: 72, len: 8, width: 8, min: 0 },
      ],
      relations: [{ name: "mw", kind: "ule", left: "a", right: "b" }],
    },
    {
      schema: "zerolang-wasm-rg-v1",
      invariants: [
        { name: "a", base: 64, len: 8, width: 4, min: 0 },
        { name: "b", base: 72, len: 4, width: 4, min: 0 },
      ],
      relations: [{ name: "multi", kind: "ule", left: "a", right: "b" }],
    },
    {
      schema: "zerolang-wasm-rg-v1",
      invariants: [
        { name: "a", base: 64, len: 4, width: 4, min: 50, max: 100 },
        { name: "b", base: 68, len: 4, width: 4, min: 0, max: 40 },
      ],
      relations: [{ name: "unsat_ule", kind: "ule", left: "a", right: "b" }],
    },
    {
      schema: "zerolang-wasm-rg-v1",
      invariants: [
        { name: "a", base: 64, len: 4, width: 4, min: 20, max: 100 },
        { name: "b", base: 68, len: 4, width: 4, min: 30, max: 100 },
      ],
      relations: [{ name: "unsat_sum", kind: "sum_ule", left: "a", right: "b", bound: 40 }],
    },
    {
      schema: "zerolang-wasm-rg-v1",
      invariants: [
        { name: "a", base: 64, len: 4, width: 4, min: 0, max: 10 },
        { name: "b", base: 68, len: 4, width: 4, min: 50, max: 100 },
      ],
      relations: [{ name: "unsat_diff", kind: "diff_ule", left: "a", right: "b", bound: 16 }],
    },
  ];
  for (const bad of badCases) {
    const r = parseWasmRelyGuaranteeJson(JSON.stringify(bad));
    assert.equal(r.ok, false, `must reject invalid RG spec: ${JSON.stringify(bad)}`);
  }
});

test("wasm-threads-rg live Z3: 1B/2B atomics and U65 64-bit bounds (> 2^53-1) prove and refute accurately", () => {
  if (!hasZ3()) return;
  const dir = mkdtempSync(join(tmpdir(), "zerolang-rg-w1e8-u65-"));
  try {
    const ownPath = join(dir, "own.json");
    writeFileSync(
      ownPath,
      JSON.stringify({
        schema: "zerolang-wasm-ownership-v1",
        tid_param: 0,
        max_threads: 4,
        regions: [{ name: "atomics", kind: "atomic_only", base: 64, size: 64 }],
      }),
    );

    // 1. Positive 1-byte atomic (i32.atomic.rmw8.cmpxchg_u at 64: 50 -> 51, invariant [0, 200] nondecreasing)
    const rg1Path = join(dir, "rg1.json");
    writeFileSync(
      rg1Path,
      JSON.stringify({
        schema: "zerolang-wasm-rg-v1",
        invariants: [{ name: "flag8", base: 64, len: 1, width: 1, min: "0", max: "200", monotonic: "nondecreasing" }],
      }),
    );
    const specU32Path = join(dir, "u32.spec.json");
    writeFileSync(
      specU32Path,
      JSON.stringify({
        schema: "zerolang-spec-v1",
        params: [{ name: "tid", kind: "int", sort: "u32" }],
        returns: [{ name: "r", sort: "u32" }],
        requires: [{ op: "ult", a: { op: "param", name: "tid" }, b: { op: "lit", sort: "u32", v: "4" } }],
        ensures: [{ op: "ule", a: { op: "result", name: "r" }, b: { op: "lit", sort: "u32", v: "200" } }],
      }),
    );
    const good1Wasm = join(dir, "good1.wasm");
    writeFileSync(
      good1Wasm,
      buildSharedThreadsWasm({
        params: [I32],
        results: [I32],
        body: [0x41, ...sleb(64), 0x41, ...sleb(50), 0x41, ...sleb(51), 0xfe, 0x4a, 0x00, 0x00],
      }),
    );
    const ok1 = runCli([
      "--experimental=prove", "prove",
      "--target", "wasm32-threads", "--wasm", good1Wasm, "--func", "worker",
      "--spec", specU32Path, "--no-cache", "--solver", "z3",
      "--concurrency-model", "rely-guarantee", "--ownership", ownPath, "--rely-guarantee", rg1Path,
    ]);
    assert.equal(ok1.status, 0, `1B atomic RG must prove: ${ok1.stdout}${ok1.stderr}`);
    assert.equal(JSON.parse(ok1.stdout).verdict, "CONDITIONAL_PROVED");

    // Negative 1a: 1B atomic exceeding max=200 (200 -> 201) -> REFUTED
    const bad1MaxWasm = join(dir, "bad1-max.wasm");
    writeFileSync(
      bad1MaxWasm,
      buildSharedThreadsWasm({
        params: [I32],
        results: [I32],
        body: [0x41, ...sleb(64), 0x41, ...sleb(200), 0x41, ...sleb(201), 0xfe, 0x4a, 0x00, 0x00],
      }),
    );
    const resBad1Max = runCli([
      "--experimental=prove", "prove",
      "--target", "wasm32-threads", "--wasm", bad1MaxWasm, "--func", "worker",
      "--spec", specU32Path, "--no-cache", "--solver", "z3",
      "--concurrency-model", "rely-guarantee", "--ownership", ownPath, "--rely-guarantee", rg1Path,
    ]);
    assert.notEqual(resBad1Max.status, 0);
    assert.equal(JSON.parse(resBad1Max.stdout).verdict, "REFUTED");

    // Negative 1b: 4B atomic store at 64 overlapping 1B invariant at [64, 65) -> REFUTED (mismatched width!)
    const badWide1Wasm = join(dir, "bad-wide-1.wasm");
    writeFileSync(
      badWide1Wasm,
      buildSharedThreadsWasm({
        params: [I32],
        results: [I32],
        body: [0x41, ...sleb(64), 0x41, 0, 0xfe, 0x17, 0x02, 0x00, 0x41, 0],
      }),
    );
    const resBadWide1 = runCli([
      "--experimental=prove", "prove",
      "--target", "wasm32-threads", "--wasm", badWide1Wasm, "--func", "worker",
      "--spec", specU32Path, "--no-cache", "--solver", "z3",
      "--concurrency-model", "rely-guarantee", "--ownership", ownPath, "--rely-guarantee", rg1Path,
    ]);
    assert.notEqual(resBadWide1.status, 0);
    assert.equal(JSON.parse(resBadWide1.stdout).verdict, "REFUTED");

    // 2. Positive 2-byte atomic (i32.atomic.rmw16.cmpxchg_u at 66: 1000 -> 1001, invariant [0, 60000] nondecreasing)
    const rg2Path = join(dir, "rg2.json");
    writeFileSync(
      rg2Path,
      JSON.stringify({
        schema: "zerolang-wasm-rg-v1",
        invariants: [{ name: "seq16", base: 66, len: 2, width: 2, min: 0, max: 60000, monotonic: "nondecreasing" }],
      }),
    );
    const spec2Path = join(dir, "u16.spec.json");
    writeFileSync(
      spec2Path,
      JSON.stringify({
        schema: "zerolang-spec-v1",
        params: [{ name: "tid", kind: "int", sort: "u32" }],
        returns: [{ name: "r", sort: "u32" }],
        requires: [{ op: "ult", a: { op: "param", name: "tid" }, b: { op: "lit", sort: "u32", v: "4" } }],
        ensures: [{ op: "ule", a: { op: "result", name: "r" }, b: { op: "lit", sort: "u32", v: "60000" } }],
      }),
    );
    const good2Wasm = join(dir, "good2.wasm");
    writeFileSync(
      good2Wasm,
      buildSharedThreadsWasm({
        params: [I32],
        results: [I32],
        body: [0x41, ...sleb(66), 0x41, ...sleb(1000), 0x41, ...sleb(1001), 0xfe, 0x4b, 0x01, 0x00],
      }),
    );
    const ok2 = runCli([
      "--experimental=prove", "prove",
      "--target", "wasm32-threads", "--wasm", good2Wasm, "--func", "worker",
      "--spec", spec2Path, "--no-cache", "--solver", "z3",
      "--concurrency-model", "rely-guarantee", "--ownership", ownPath, "--rely-guarantee", rg2Path,
    ]);
    assert.equal(ok2.status, 0, `2B atomic RG must prove: ${ok2.stdout}${ok2.stderr}`);
    assert.equal(JSON.parse(ok2.stdout).verdict, "CONDITIONAL_PROVED");

    // 3. Positive U65 64-bit atomic > 2^53 - 1 (0x00200000_00000005 -> 0x00200000_00000006)
    const rg64Path = join(dir, "rg64.json");
    writeFileSync(
      rg64Path,
      JSON.stringify({
        schema: "zerolang-wasm-rg-v1",
        invariants: [
          {
            name: "epoch64",
            base: 72,
            len: 8,
            width: 8,
            min: "9007199254740993",
            max: "18446744073709551615",
            monotonic: "nondecreasing",
          },
        ],
      }),
    );
    const spec64Path = join(dir, "u64.spec.json");
    writeFileSync(
      spec64Path,
      JSON.stringify({
        schema: "zerolang-spec-v1",
        params: [{ name: "tid", kind: "int", sort: "u32" }],
        returns: [{ name: "r", sort: "u64" }],
        requires: [{ op: "ult", a: { op: "param", name: "tid" }, b: { op: "lit", sort: "u32", v: "4" } }],
        ensures: [{ op: "uge", a: { op: "result", name: "r" }, b: { op: "lit", sort: "u64", v: "9007199254740993" } }],
      }),
    );
    const good64Wasm = join(dir, "good64.wasm");
    writeFileSync(
      good64Wasm,
      buildSharedThreadsWasm({
        params: [I32],
        results: [I64],
        body: [
          0x41, ...sleb(72),
          0x42, ...sleb64(5, 0x00200000), // 2^53 + 5
          0x42, ...sleb64(6, 0x00200000), // 2^53 + 6
          0xfe, 0x49, 0x03, 0x00, // i64.atomic.rmw.cmpxchg align=8 offset=0
        ],
      }),
    );
    const ok64 = runCli([
      "--experimental=prove", "prove",
      "--target", "wasm32-threads", "--wasm", good64Wasm, "--func", "worker",
      "--spec", spec64Path, "--no-cache", "--solver", "z3",
      "--concurrency-model", "rely-guarantee", "--ownership", ownPath, "--rely-guarantee", rg64Path,
    ]);
    assert.equal(ok64.status, 0, `U65 64-bit atomic RG must prove: ${ok64.stdout}${ok64.stderr}`);
    assert.equal(JSON.parse(ok64.stdout).verdict, "CONDITIONAL_PROVED");

    // Negative 3: 64-bit decrement by 1 above 2^53 (2^53 + 5 -> 2^53 + 4) MUST be REFUTED!
    const bad64Wasm = join(dir, "bad64.wasm");
    writeFileSync(
      bad64Wasm,
      buildSharedThreadsWasm({
        params: [I32],
        results: [I64],
        body: [
          0x41, ...sleb(72),
          0x42, ...sleb64(5, 0x00200000),
          0x42, ...sleb64(4, 0x00200000),
          0xfe, 0x49, 0x03, 0x00,
        ],
      }),
    );
    const resBad64 = runCli([
      "--experimental=prove", "prove",
      "--target", "wasm32-threads", "--wasm", bad64Wasm, "--func", "worker",
      "--spec", spec64Path, "--no-cache", "--solver", "z3",
      "--concurrency-model", "rely-guarantee", "--ownership", ownPath, "--rely-guarantee", rg64Path,
    ]);
    assert.notEqual(resBad64.status, 0);
    assert.equal(JSON.parse(resBad64.stdout).verdict, "REFUTED");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("wasm-threads-rg live Z3: dynamic base_param/len_param and two-cell RG (ring buffer + publication) prove and fail closed", () => {
  if (!hasZ3()) return;
  const dir = mkdtempSync(join(tmpdir(), "zerolang-rg-w1e8-twocell-"));
  try {
    // Dynamic-base ownership: shared_ro at [0, 64), dynamic atomic_only at param 0 (ring), size 16
    const ownPath = join(dir, "own-dyn.json");
    writeFileSync(
      ownPath,
      JSON.stringify({
        schema: "zerolang-wasm-ownership-v1",
        tid_param: 2,
        max_threads: 4,
        regions: [
          { name: "ro", kind: "shared_ro", base: 0, size: 64 },
          { name: "ring_hdr", kind: "atomic_only", base_param: 0, size: 16 },
        ],
      }),
    );

    // Two-cell ring buffer RG spec with dynamic base_param ("local0" / "ring") and dynamic bound_param ("cap")
    const ringRgPath = join(dir, "ring-rg.json");
    writeFileSync(
      ringRgPath,
      JSON.stringify({
        schema: "zerolang-wasm-rg-v1",
        invariants: [
          { name: "head", base_param: "local0", offset: 0, len: 4, width: 4, min: 0, max: 1000, monotonic: "nondecreasing" },
          { name: "tail", base_param: "ring", offset: 4, len: 4, width: 4, min: 0, max: 1000, monotonic: "nondecreasing" },
        ],
        relations: [
          { name: "ring_window", kind: "diff_ule", left: "head", right: "tail", bound_param: "cap" },
        ],
      }),
    );

    const ringSpecObj = {
      schema: "zerolang-spec-v1",
      params: [
        { name: "ring", kind: "ptr", access: "readwrite", fixed_span: 16 },
        { name: "cap", kind: "int", sort: "u32" },
        { name: "tid", kind: "int", sort: "u32" },
      ],
      returns: [{ name: "r", sort: "u32" }],
      requires: [
        { op: "uge", a: { op: "param", name: "ring" }, b: { op: "lit", sort: "u64", v: "64" } },
        { op: "ule", a: { op: "param", name: "ring" }, b: { op: "lit", sort: "u64", v: "65520" } },
        {
          op: "eq",
          a: { op: "bitand", a: { op: "param", name: "ring" }, b: { op: "lit", sort: "u64", v: "3" } },
          b: { op: "lit", sort: "u64", v: "0" },
        },
        { op: "uge", a: { op: "param", name: "cap" }, b: { op: "lit", sort: "u32", v: "1" } },
        { op: "ule", a: { op: "param", name: "cap" }, b: { op: "lit", sort: "u32", v: "64" } },
        { op: "ult", a: { op: "param", name: "tid" }, b: { op: "lit", sort: "u32", v: "4" } },
      ],
      ensures: [{ op: "ule", a: { op: "result", name: "r" }, b: { op: "lit", sort: "u32", v: "1000" } }],
    };
    const ringSpecPath = join(dir, "ring.spec.json");
    writeFileSync(ringSpecPath, JSON.stringify(ringSpecObj));

    // Positive 1: Ring-buffer consumer(ring, cap, tid) -> old head
    //   local 3 = t = i32.atomic.load(ring + 4)
    //   local 4 = h = i32.atomic.load(ring + 0)
    //   if (h <u t) { return i32.atomic.rmw.cmpxchg(ring + 0, h, h + 1) } else { return h }
    const consumerWasm = join(dir, "consumer.wasm");
    writeFileSync(
      consumerWasm,
      buildSharedThreadsWasmLocals({
        params: [I32, I32, I32],
        results: [I32],
        locals: [{ count: 2, type: I32 }], // local 3 = t, local 4 = h
        body: [
          0x20, 0, 0xfe, 0x10, 0x02, 0x04, 0x21, 3, // t = atomic.load(ring + 4)
          0x20, 0, 0xfe, 0x10, 0x02, 0x00, 0x21, 4, // h = atomic.load(ring + 0)
          0x20, 4, 0x20, 3, 0x49, // i32.lt_u(h, t)
          0x04, 0x7f, // if (result i32)
            0x20, 0,
            0x20, 4,
            0x20, 4, 0x41, 1, 0x6a, // h + 1
            0xfe, 0x48, 0x02, 0x00, // cmpxchg(ring + 0, h, h + 1)
          0x05, // else
            0x20, 4,
          0x0b, // end
        ],
      }),
    );
    const okCons = runCli([
      "--experimental=prove", "prove",
      "--target", "wasm32-threads", "--wasm", consumerWasm, "--func", "worker",
      "--spec", ringSpecPath, "--no-cache", "--solver", "z3",
      "--concurrency-model", "rely-guarantee", "--ownership", ownPath, "--rely-guarantee", ringRgPath,
    ]);
    assert.equal(okCons.status, 0, `ring consumer two-cell RG must prove: ${okCons.stdout}${okCons.stderr}`);
    assert.equal(JSON.parse(okCons.stdout).verdict, "CONDITIONAL_PROVED");

    // Positive 2: Ring-buffer producer(ring, cap, tid) -> old tail
    //   local 3 = h = i32.atomic.load(ring + 0)
    //   local 4 = t = i32.atomic.load(ring + 4)
    //   if ((t - h) <u cap && t <u 1000) { return i32.atomic.rmw.cmpxchg(ring + 4, t, t + 1) } else { return t }
    const producerWasm = join(dir, "producer.wasm");
    writeFileSync(
      producerWasm,
      buildSharedThreadsWasmLocals({
        params: [I32, I32, I32],
        results: [I32],
        locals: [{ count: 2, type: I32 }], // local 3 = h, local 4 = t
        body: [
          0x20, 0, 0xfe, 0x10, 0x02, 0x00, 0x21, 3, // h = atomic.load(ring + 0)
          0x20, 0, 0xfe, 0x10, 0x02, 0x04, 0x21, 4, // t = atomic.load(ring + 4)
          0x20, 4, 0x20, 3, 0x6b, 0x20, 1, 0x49, // (t - h) <u cap
          0x20, 4, 0x41, ...sleb(1000), 0x49, // t <u 1000
          0x71, // i32.and
          0x04, 0x7f,
            0x20, 0,
            0x20, 4,
            0x20, 4, 0x41, 1, 0x6a, // t + 1
            0xfe, 0x48, 0x02, 0x04, // cmpxchg(ring + 4, t, t + 1)
          0x05,
            0x20, 4,
          0x0b,
        ],
      }),
    );
    const okProd = runCli([
      "--experimental=prove", "prove",
      "--target", "wasm32-threads", "--wasm", producerWasm, "--func", "worker",
      "--spec", ringSpecPath, "--no-cache", "--solver", "z3",
      "--concurrency-model", "rely-guarantee", "--ownership", ownPath, "--rely-guarantee", ringRgPath,
    ]);
    assert.equal(okProd.status, 0, `ring producer two-cell RG must prove: ${okProd.stdout}${okProd.stderr}`);
    assert.equal(JSON.parse(okProd.stdout).verdict, "CONDITIONAL_PROVED");

    // Negative 1: Dynamic base missing alignment precondition -> REFUTED by vc_rg_dynamic_setup
    const unalignedSpecPath = join(dir, "ring-unaligned.spec.json");
    writeFileSync(
      unalignedSpecPath,
      JSON.stringify({
        ...ringSpecObj,
        requires: ringSpecObj.requires.filter((_, idx) => idx !== 2),
      }),
    );
    const resUnaligned = runCli([
      "--experimental=prove", "prove",
      "--target", "wasm32-threads", "--wasm", consumerWasm, "--func", "worker",
      "--spec", unalignedSpecPath, "--no-cache", "--solver", "z3",
      "--concurrency-model", "rely-guarantee", "--ownership", ownPath, "--rely-guarantee", ringRgPath,
    ]);
    assert.notEqual(resUnaligned.status, 0);
    assert.equal(JSON.parse(resUnaligned.stdout).verdict, "REFUTED");

    // Negative 2: Dynamic base missing disjointness from shared_ro [0, 64) -> REFUTED by vc_rg_dynamic_setup
    const aliasRoSpecPath = join(dir, "ring-alias-ro.spec.json");
    writeFileSync(
      aliasRoSpecPath,
      JSON.stringify({
        ...ringSpecObj,
        requires: ringSpecObj.requires.filter((_, idx) => idx !== 0),
      }),
    );
    const resAliasRo = runCli([
      "--experimental=prove", "prove",
      "--target", "wasm32-threads", "--wasm", consumerWasm, "--func", "worker",
      "--spec", aliasRoSpecPath, "--no-cache", "--solver", "z3",
      "--concurrency-model", "rely-guarantee", "--ownership", ownPath, "--rely-guarantee", ringRgPath,
    ]);
    assert.notEqual(resAliasRo.status, 0);
    assert.equal(JSON.parse(resAliasRo.stdout).verdict, "REFUTED");

    // Negative 3: Consumer forgets `h < t` guard (blindly increments head) -> REFUTED!
    const badConsWasm = join(dir, "bad-consumer.wasm");
    writeFileSync(
      badConsWasm,
      buildSharedThreadsWasmLocals({
        params: [I32, I32, I32],
        results: [I32],
        locals: [{ count: 1, type: I32 }], // local 3 = h
        body: [
          0x20, 0, 0xfe, 0x10, 0x02, 0x00, 0x21, 3, // h = atomic.load(ring + 0)
          0x20, 3, 0x41, ...sleb(1000), 0x49, // h < 1000 (missing h < t!)
          0x04, 0x7f,
            0x20, 0,
            0x20, 3,
            0x20, 3, 0x41, 1, 0x6a,
            0xfe, 0x48, 0x02, 0x00,
          0x05,
            0x20, 3,
          0x0b,
        ],
      }),
    );
    const resBadCons = runCli([
      "--experimental=prove", "prove",
      "--target", "wasm32-threads", "--wasm", badConsWasm, "--func", "worker",
      "--spec", ringSpecPath, "--no-cache", "--solver", "z3",
      "--concurrency-model", "rely-guarantee", "--ownership", ownPath, "--rely-guarantee", ringRgPath,
    ]);
    assert.notEqual(resBadCons.status, 0);
    assert.equal(JSON.parse(resBadCons.stdout).verdict, "REFUTED");

    // Negative 4: Producer off-by-one `(t - h) <=u cap` instead of `<u cap` -> REFUTED!
    const badProdWasm = join(dir, "bad-producer.wasm");
    writeFileSync(
      badProdWasm,
      buildSharedThreadsWasmLocals({
        params: [I32, I32, I32],
        results: [I32],
        locals: [{ count: 2, type: I32 }],
        body: [
          0x20, 0, 0xfe, 0x10, 0x02, 0x00, 0x21, 3,
          0x20, 0, 0xfe, 0x10, 0x02, 0x04, 0x21, 4,
          0x20, 4, 0x20, 3, 0x6b, 0x20, 1, 0x4d, // BUG: i32.le_u instead of i32.lt_u!
          0x20, 4, 0x41, ...sleb(1000), 0x49,
          0x71,
          0x04, 0x7f,
            0x20, 0,
            0x20, 4,
            0x20, 4, 0x41, 1, 0x6a,
            0xfe, 0x48, 0x02, 0x04,
          0x05,
            0x20, 4,
          0x0b,
        ],
      }),
    );
    const resBadProd = runCli([
      "--experimental=prove", "prove",
      "--target", "wasm32-threads", "--wasm", badProdWasm, "--func", "worker",
      "--spec", ringSpecPath, "--no-cache", "--solver", "z3",
      "--concurrency-model", "rely-guarantee", "--ownership", ownPath, "--rely-guarantee", ringRgPath,
    ]);
    assert.notEqual(resBadProd.status, 0);
    assert.equal(JSON.parse(resBadProd.stdout).verdict, "REFUTED");

    // Negative 5: Non-monotonic partner (`tail.monotonic = "none"`) breaks Jones stability -> REFUTED!
    const nonMonoRgPath = join(dir, "ring-nonmono-tail.json");
    writeFileSync(
      nonMonoRgPath,
      JSON.stringify({
        schema: "zerolang-wasm-rg-v1",
        invariants: [
          { name: "head", base_param: "ring", offset: 0, len: 4, width: 4, min: 0, max: 1000, monotonic: "nondecreasing" },
          { name: "tail", base_param: "ring", offset: 4, len: 4, width: 4, min: 0, max: 1000, monotonic: "none" },
        ],
        relations: [{ name: "ring_ord", kind: "ule", left: "head", right: "tail" }],
      }),
    );
    const resNonMono = runCli([
      "--experimental=prove", "prove",
      "--target", "wasm32-threads", "--wasm", consumerWasm, "--func", "worker",
      "--spec", ringSpecPath, "--no-cache", "--solver", "z3",
      "--concurrency-model", "rely-guarantee", "--ownership", ownPath, "--rely-guarantee", nonMonoRgPath,
    ]);
    assert.notEqual(resNonMono.status, 0);
    assert.equal(JSON.parse(resNonMono.stdout).verdict, "REFUTED");

    // Positive 3 + Negative 6: Dynamic len_param (valid bounds vs escaping atomic_only region)
    const dynLenRgPath = join(dir, "dyn-len-rg.json");
    writeFileSync(
      dynLenRgPath,
      JSON.stringify({
        schema: "zerolang-wasm-rg-v1",
        invariants: [
          { name: "slots", base_param: "ring", len_param: "len", width: 4, min: 0, max: 1000, monotonic: "nondecreasing" },
        ],
      }),
    );
    const dynLenWasm = join(dir, "dyn-len.wasm");
    writeFileSync(
      dynLenWasm,
      buildSharedThreadsWasm({
        params: [I32, I32, I32],
        results: [I32],
        body: [0x20, 0, 0xfe, 0x10, 0x02, 0x00],
      }),
    );
    const dynLenGoodSpec = join(dir, "dyn-len-good.spec.json");
    writeFileSync(
      dynLenGoodSpec,
      JSON.stringify({
        schema: "zerolang-spec-v1",
        params: [
          { name: "ring", kind: "ptr", access: "readwrite", fixed_span: 16 },
          { name: "len", kind: "int", sort: "u32" },
          { name: "tid", kind: "int", sort: "u32" },
        ],
        returns: [{ name: "r", sort: "u32" }],
        requires: [
          { op: "uge", a: { op: "param", name: "ring" }, b: { op: "lit", sort: "u64", v: "64" } },
          { op: "ule", a: { op: "param", name: "ring" }, b: { op: "lit", sort: "u64", v: "65520" } },
          {
            op: "eq",
            a: { op: "bitand", a: { op: "param", name: "ring" }, b: { op: "lit", sort: "u64", v: "3" } },
            b: { op: "lit", sort: "u64", v: "0" },
          },
          { op: "uge", a: { op: "param", name: "len" }, b: { op: "lit", sort: "u32", v: "4" } },
          { op: "ule", a: { op: "param", name: "len" }, b: { op: "lit", sort: "u32", v: "16" } },
          {
            op: "eq",
            a: { op: "bitand", a: { op: "param", name: "len" }, b: { op: "lit", sort: "u32", v: "3" } },
            b: { op: "lit", sort: "u32", v: "0" },
          },
          { op: "ult", a: { op: "param", name: "tid" }, b: { op: "lit", sort: "u32", v: "4" } },
        ],
        ensures: [{ op: "ule", a: { op: "result", name: "r" }, b: { op: "lit", sort: "u32", v: "1000" } }],
      }),
    );
    const okDynLen = runCli([
      "--experimental=prove", "prove",
      "--target", "wasm32-threads", "--wasm", dynLenWasm, "--func", "worker",
      "--spec", dynLenGoodSpec, "--no-cache", "--solver", "z3",
      "--concurrency-model", "rely-guarantee", "--ownership", ownPath, "--rely-guarantee", dynLenRgPath,
    ]);
    assert.equal(okDynLen.status, 0, `dynamic len_param must prove: ${okDynLen.stdout}${okDynLen.stderr}`);
    assert.equal(JSON.parse(okDynLen.stdout).verdict, "CONDITIONAL_PROVED");

    // Negative 6: dynamic len_param exceeding region size 16 (len <= 32) -> REFUTED!
    const dynLenBadSpec = join(dir, "dyn-len-bad.spec.json");
    writeFileSync(
      dynLenBadSpec,
      JSON.stringify({
        schema: "zerolang-spec-v1",
        params: [
          { name: "ring", kind: "ptr", access: "readwrite", fixed_span: 16 },
          { name: "len", kind: "int", sort: "u32" },
          { name: "tid", kind: "int", sort: "u32" },
        ],
        returns: [{ name: "r", sort: "u32" }],
        requires: [
          { op: "uge", a: { op: "param", name: "ring" }, b: { op: "lit", sort: "u64", v: "64" } },
          { op: "ule", a: { op: "param", name: "ring" }, b: { op: "lit", sort: "u64", v: "65520" } },
          {
            op: "eq",
            a: { op: "bitand", a: { op: "param", name: "ring" }, b: { op: "lit", sort: "u64", v: "3" } },
            b: { op: "lit", sort: "u64", v: "0" },
          },
          { op: "uge", a: { op: "param", name: "len" }, b: { op: "lit", sort: "u32", v: "4" } },
          { op: "ule", a: { op: "param", name: "len" }, b: { op: "lit", sort: "u32", v: "32" } },
          {
            op: "eq",
            a: { op: "bitand", a: { op: "param", name: "len" }, b: { op: "lit", sort: "u32", v: "3" } },
            b: { op: "lit", sort: "u32", v: "0" },
          },
          { op: "ult", a: { op: "param", name: "tid" }, b: { op: "lit", sort: "u32", v: "4" } },
        ],
        ensures: [{ op: "ule", a: { op: "result", name: "r" }, b: { op: "lit", sort: "u32", v: "1000" } }],
      }),
    );
    const resDynLenBad = runCli([
      "--experimental=prove", "prove",
      "--target", "wasm32-threads", "--wasm", dynLenWasm, "--func", "worker",
      "--spec", dynLenBadSpec, "--no-cache", "--solver", "z3",
      "--concurrency-model", "rely-guarantee", "--ownership", ownPath, "--rely-guarantee", dynLenRgPath,
    ]);
    assert.notEqual(resDynLenBad.status, 0);
    assert.equal(JSON.parse(resDynLenBad.stdout).verdict, "REFUTED");

    // Positive 4 + Negative 7: Publication `imp_uge` (`ready >= 1 => payload >= 1`): SC acquire order matters!
    const pubRgPath = join(dir, "pub-rg.json");
    writeFileSync(
      pubRgPath,
      JSON.stringify({
        schema: "zerolang-wasm-rg-v1",
        invariants: [
          { name: "ready", base_param: "ring", offset: 0, len: 4, width: 4, min: 0, max: 1, monotonic: "nondecreasing" },
          { name: "payload", base_param: "ring", offset: 4, len: 4, width: 4, min: 0, max: 1000, monotonic: "nondecreasing" },
        ],
        relations: [{ name: "pub", kind: "imp_uge", left: "ready", right: "payload", guard: 1, bound: 1 }],
      }),
    );
    const pubSpecPath = join(dir, "pub.spec.json");
    writeFileSync(
      pubSpecPath,
      JSON.stringify({
        ...ringSpecObj,
        ensures: [{ op: "uge", a: { op: "result", name: "r" }, b: { op: "lit", sort: "u32", v: "1" } }],
      }),
    );
    // Good consumer: loads ready FIRST, then if ready != 0 loads payload, else returns 1
    const goodPubWasm = join(dir, "good-pub.wasm");
    writeFileSync(
      goodPubWasm,
      buildSharedThreadsWasm({
        params: [I32, I32, I32],
        results: [I32],
        body: [
          0x20, 0, 0xfe, 0x10, 0x02, 0x00, // ready
          0x04, 0x7f,
            0x20, 0, 0xfe, 0x10, 0x02, 0x04, // payload
          0x05,
            0x41, 1,
          0x0b,
        ],
      }),
    );
    const okPub = runCli([
      "--experimental=prove", "prove",
      "--target", "wasm32-threads", "--wasm", goodPubWasm, "--func", "worker",
      "--spec", pubSpecPath, "--no-cache", "--solver", "z3",
      "--concurrency-model", "rely-guarantee", "--ownership", ownPath, "--rely-guarantee", pubRgPath,
    ]);
    assert.equal(okPub.status, 0, `valid imp_uge acquire order must prove: ${okPub.stdout}${okPub.stderr}`);
    assert.equal(JSON.parse(okPub.stdout).verdict, "CONDITIONAL_PROVED");

    // Negative 7: Broken consumer reads payload BEFORE ready -> REFUTED!
    const badPubWasm = join(dir, "bad-pub.wasm");
    writeFileSync(
      badPubWasm,
      buildSharedThreadsWasmLocals({
        params: [I32, I32, I32],
        results: [I32],
        locals: [{ count: 1, type: I32 }], // local 3 = payload
        body: [
          0x20, 0, 0xfe, 0x10, 0x02, 0x04, 0x21, 3, // BUG: load payload BEFORE ready!
          0x20, 0, 0xfe, 0x10, 0x02, 0x00, // ready
          0x04, 0x7f,
            0x20, 3,
          0x05,
            0x41, 1,
          0x0b,
        ],
      }),
    );
    const resBadPub = runCli([
      "--experimental=prove", "prove",
      "--target", "wasm32-threads", "--wasm", badPubWasm, "--func", "worker",
      "--spec", pubSpecPath, "--no-cache", "--solver", "z3",
      "--concurrency-model", "rely-guarantee", "--ownership", ownPath, "--rely-guarantee", pubRgPath,
    ]);
    assert.notEqual(resBadPub.status, 0);
    assert.equal(JSON.parse(resBadPub.stdout).verdict, "REFUTED");

    // Negative 8: Cyclic contradictory two-cell relations (A < B < C < A) caught as VACUOUS!
    const cycleRgPath = join(dir, "cycle-rg.json");
    writeFileSync(
      cycleRgPath,
      JSON.stringify({
        schema: "zerolang-wasm-rg-v1",
        invariants: [
          { name: "a", base_param: "ring", offset: 0, len: 4, width: 4, min: 0, max: 100 },
          { name: "b", base_param: "ring", offset: 4, len: 4, width: 4, min: 0, max: 100 },
          { name: "c", base_param: "ring", offset: 8, len: 4, width: 4, min: 0, max: 100 },
        ],
        relations: [
          { name: "r1", kind: "ult", left: "a", right: "b" },
          { name: "r2", kind: "ult", left: "b", right: "c" },
          { name: "r3", kind: "ult", left: "c", right: "a" },
        ],
      }),
    );
    const resCycle = runCli([
      "--experimental=prove", "prove",
      "--target", "wasm32-threads", "--wasm", dynLenWasm, "--func", "worker",
      "--spec", ringSpecPath, "--no-cache", "--solver", "z3",
      "--concurrency-model", "rely-guarantee", "--ownership", ownPath, "--rely-guarantee", cycleRgPath,
    ]);
    assert.notEqual(resCycle.status, 0);
    assert.equal(JSON.parse(resCycle.stdout).verdict, "VACUOUS");

    // Negative 9: Dynamic bound_param vacuity trap (`sum_ule` with min 5+5 > cap when cap=0 allowed) -> REFUTED!
    const sumVacRgPath = join(dir, "sum-vac-rg.json");
    writeFileSync(
      sumVacRgPath,
      JSON.stringify({
        schema: "zerolang-wasm-rg-v1",
        invariants: [
          { name: "a", base_param: "ring", offset: 0, len: 4, width: 4, min: 5, max: 10, monotonic: "nonincreasing" },
          { name: "b", base_param: "ring", offset: 4, len: 4, width: 4, min: 5, max: 10, monotonic: "nondecreasing" },
        ],
        relations: [{ name: "budget", kind: "sum_ule", left: "a", right: "b", bound_param: "cap" }],
      }),
    );
    const resSumVac = runCli([
      "--experimental=prove", "prove",
      "--target", "wasm32-threads", "--wasm", dynLenWasm, "--func", "worker",
      "--spec", ringSpecPath, "--no-cache", "--solver", "z3",
      "--concurrency-model", "rely-guarantee", "--ownership", ownPath, "--rely-guarantee", sumVacRgPath,
    ]);
    assert.notEqual(resSumVac.status, 0);
    assert.equal(JSON.parse(resSumVac.stdout).verdict, "REFUTED");

    // Negative 10 + Positive 5 (Security Review regression): relations sharing cells (`imp_uge(a, b, 0, 50)`
    // + `sum_ule(a, b, bound_param: "cap")`) pass per-relation checks for `cap in [1, 64]` and pass
    // `vc_non_vacuity` at `cap = 50`, yet are JOINTLY UNSATISFIABLE when `cap < 50`!
    const sharedUnsatRgPath = join(dir, "shared-unsat-rg.json");
    writeFileSync(
      sharedUnsatRgPath,
      JSON.stringify({
        schema: "zerolang-wasm-rg-v1",
        invariants: [
          { name: "a", base_param: "ring", offset: 0, len: 4, width: 4, min: 0, max: 100 },
          { name: "b", base_param: "ring", offset: 4, len: 4, width: 4, min: 0, max: 100 },
        ],
        relations: [
          { name: "floor_b", kind: "imp_uge", left: "a", right: "b", guard: 0, bound: 50 },
          { name: "sum_cap", kind: "sum_ule", left: "a", right: "b", bound_param: "cap" },
        ],
      }),
    );
    const resSharedUnsat = runCli([
      "--experimental=prove", "prove",
      "--target", "wasm32-threads", "--wasm", dynLenWasm, "--func", "worker",
      "--spec", ringSpecPath, "--no-cache", "--solver", "z3",
      "--concurrency-model", "rely-guarantee", "--ownership", ownPath, "--rely-guarantee", sharedUnsatRgPath,
    ]);
    assert.notEqual(resSharedUnsat.status, 0, "jointly unsatisfiable shared-cell relations for cap < 50 MUST be refuted");
    assert.equal(JSON.parse(resSharedUnsat.stdout).verdict, "REFUTED");

    // Positive 5: tightening requires to `cap >= 50` makes the shared-cell component jointly satisfiable for ALL inputs
    const sharedSatSpecPath = join(dir, "shared-sat.spec.json");
    writeFileSync(
      sharedSatSpecPath,
      JSON.stringify({
        ...ringSpecObj,
        requires: [
          ...ringSpecObj.requires,
          { op: "uge", a: { op: "param", name: "cap" }, b: { op: "lit", sort: "u32", v: "50" } },
        ],
      }),
    );
    const okSharedSat = runCli([
      "--experimental=prove", "prove",
      "--target", "wasm32-threads", "--wasm", dynLenWasm, "--func", "worker",
      "--spec", sharedSatSpecPath, "--no-cache", "--solver", "z3",
      "--concurrency-model", "rely-guarantee", "--ownership", ownPath, "--rely-guarantee", sharedUnsatRgPath,
    ]);
    assert.equal(okSharedSat.status, 0, `jointly satisfiable shared-cell relations (cap >= 50) must prove: ${okSharedSat.stdout}${okSharedSat.stderr}`);
    assert.equal(JSON.parse(okSharedSat.stdout).verdict, "CONDITIONAL_PROVED");

    // Security Review Finding 1 (HIGH) regression: invalid write followed by a downstream atomic.load
    // whose rely contradicts the invalid recorded write observation (101 <= v <= 100) MUST NOT prove
    // vacuously — prefix guarantee VC MUST refute the broken write BEFORE downstream relies apply!
    const vacWriteReadWasm = join(dir, "vac-write-read.wasm");
    writeFileSync(
      vacWriteReadWasm,
      buildSharedThreadsWasm({
        params: [I32, I32, I32],
        results: [I32],
        body: [
          // Step 1 (BROKEN): unconditionally add 1 to head (when old == 1000, writes 1001 > max=1000!)
          0x20, 0, 0x41, 1, 0xfe, 0x1e, 0x02, 0x00, 0x1a, // i32.atomic.rmw.add(ring+0, 1); drop
          // Step 2: downstream load of head adds rely `v <= 1000 && v >= 1001` (contradictory if not prefix-checked!)
          0x20, 0, 0xfe, 0x10, 0x02, 0x00, // return i32.atomic.load(ring+0)
        ],
      }),
    );
    const resVacWriteRead = runCli([
      "--experimental=prove", "prove",
      "--target", "wasm32-threads", "--wasm", vacWriteReadWasm, "--func", "worker",
      "--spec", ringSpecPath, "--no-cache", "--solver", "z3",
      "--concurrency-model", "rely-guarantee", "--ownership", ownPath, "--rely-guarantee", ringRgPath,
    ]);
    assert.notEqual(resVacWriteRead.status, 0, "invalid write followed by contradicting downstream rely MUST NOT prove vacuously");
    assert.equal(JSON.parse(resVacWriteRead.stdout).verdict, "REFUTED");

    // Security Review Finding 2 (MEDIUM) regression: dynamic thread_private base_param emits explicit
    // shared-base-across-workers premise in the conditional proof receipt AND refutes missing disjointness
    const dynPrivOwnPath = join(dir, "own-dyn-priv.json");
    writeFileSync(
      dynPrivOwnPath,
      JSON.stringify({
        schema: "zerolang-wasm-ownership-v1",
        tid_param: 1,
        max_threads: 4,
        regions: [
          { name: "ro", kind: "shared_ro", base: 0, size: 64 },
          { name: "dyn_priv", kind: "thread_private", base_param: 0, base: 0, size: 64, stride: 16 },
        ],
      }),
    );
    const dynPrivWasm = join(dir, "dyn-priv.wasm");
    writeFileSync(
      dynPrivWasm,
      buildSharedThreadsWasm({
        params: [I32, I32],
        results: [I32],
        body: [
          0x20, 0, 0x20, 1, 0x41, 16, 0x6c, 0x6a, // base + tid * 16
          0x41, 42,
          0x36, 0x02, 0x00, // i32.store
          0x20, 0, 0x20, 1, 0x41, 16, 0x6c, 0x6a,
          0x28, 0x02, 0x00, // i32.load
        ],
      }),
    );
    const dynPrivSpecObj = {
      schema: "zerolang-spec-v1",
      params: [
        { name: "priv", kind: "ptr", access: "readwrite", fixed_span: 64 },
        { name: "tid", kind: "int", sort: "u32" },
      ],
      returns: [{ name: "r", sort: "u32" }],
      requires: [
        { op: "uge", a: { op: "param", name: "priv" }, b: { op: "lit", sort: "u64", v: "64" } },
        { op: "ule", a: { op: "param", name: "priv" }, b: { op: "lit", sort: "u64", v: "65472" } },
        { op: "ult", a: { op: "param", name: "tid" }, b: { op: "lit", sort: "u32", v: "4" } },
      ],
      ensures: [{ op: "eq", a: { op: "result", name: "r" }, b: { op: "lit", sort: "u32", v: "42" } }],
    };
    const dynPrivSpecPath = join(dir, "dyn-priv.spec.json");
    writeFileSync(dynPrivSpecPath, JSON.stringify(dynPrivSpecObj));
    const okDynPriv = runCli([
      "--experimental=prove", "prove",
      "--target", "wasm32-threads", "--wasm", dynPrivWasm, "--func", "worker",
      "--spec", dynPrivSpecPath, "--no-cache", "--solver", "z3",
      "--concurrency-model", "disjoint-regions", "--ownership", dynPrivOwnPath,
    ]);
    assert.equal(okDynPriv.status, 0, `dynamic thread_private disjoint-regions must prove: ${okDynPriv.stdout}${okDynPriv.stderr}`);
    const dynPrivReceipt = JSON.parse(okDynPriv.stdout);
    assert.equal(dynPrivReceipt.verdict, "CONDITIONAL_PROVED");
    assert.ok(
      Array.isArray(dynPrivReceipt.assumptions) &&
        dynPrivReceipt.assumptions.some((a: string) => a.includes("identical shared base_param 0") && a.includes("all concurrent workers")),
      "dynamic thread_private proof receipt MUST seal the shared-base-across-all-workers premise",
    );

    // Negative: dynamic thread_private without disjointness from shared_ro [0, 64) MUST be REFUTED
    const dynPrivAliasSpecPath = join(dir, "dyn-priv-alias.spec.json");
    writeFileSync(
      dynPrivAliasSpecPath,
      JSON.stringify({
        ...dynPrivSpecObj,
        requires: dynPrivSpecObj.requires.filter((_, idx) => idx !== 0),
      }),
    );
    const resDynPrivAlias = runCli([
      "--experimental=prove", "prove",
      "--target", "wasm32-threads", "--wasm", dynPrivWasm, "--func", "worker",
      "--spec", dynPrivAliasSpecPath, "--no-cache", "--solver", "z3",
      "--concurrency-model", "disjoint-regions", "--ownership", dynPrivOwnPath,
    ]);
    assert.notEqual(resDynPrivAlias.status, 0);
    assert.equal(JSON.parse(resDynPrivAlias.stdout).verdict, "REFUTED");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
