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
