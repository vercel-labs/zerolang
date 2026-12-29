import assert from "node:assert/strict";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import { resolveSolver } from "../../src/experimental/prove/solver.ts";
import { computeStatementId } from "../../src/experimental/prove/statement.ts";
import { runCli } from "../harness.ts";

function requireZ3OrSkip(t: { skip(msg?: string): void }): boolean {
  const solver = resolveSolver("z3");
  if (!solver.ok) {
    if (process.env["ZERO_REQUIRE_Z3"] === "1") {
      assert.fail(`z3 solver required by ZERO_REQUIRE_Z3=1: ${solver.code}: ${solver.message}`);
    }
    t.skip("z3 solver not available (set ZERO_REQUIRE_Z3=1 to fail instead of skipping)");
    return false;
  }
  return true;
}

test("computeStatementId is deterministic across fragment_exits ordering and sensitive to every statement field", () => {
  const shaA = "sha256:" + "a".repeat(64);
  const shaB = "sha256:" + "b".repeat(64);
  const base = {
    target: "linux-x86_64",
    profile: "zerolang-leaf-v1",
    proof_mode: "full",
    code_sha256: shaA,
    rodata_sha256: null,
    contract_sha256: shaA,
    spec_sha256: shaA,
    hints_sha256: null,
    wasm_func_index: null,
    fragment_exits: [32, 16, 32],
  };

  const id1 = computeStatementId(base);
  const id2 = computeStatementId({ ...base, fragment_exits: [16, 32] });
  assert.match(id1, /^sha256:[0-9a-f]{64}$/);
  assert.equal(id1, id2, "fragment_exits order and duplicates must canonicalize identically");

  // Every bound field mutation MUST change statement_id.
  assert.notEqual(computeStatementId({ ...base, target: "linux-aarch64" }), id1);
  assert.notEqual(computeStatementId({ ...base, profile: "zerolang-func-v2" }), id1);
  assert.notEqual(computeStatementId({ ...base, proof_mode: "side-channel" }), id1);
  assert.notEqual(computeStatementId({ ...base, code_sha256: shaB }), id1);
  assert.notEqual(computeStatementId({ ...base, rodata_sha256: shaB }), id1);
  assert.notEqual(computeStatementId({ ...base, contract_sha256: shaB }), id1);
  assert.notEqual(computeStatementId({ ...base, spec_sha256: shaB }), id1);
  assert.notEqual(computeStatementId({ ...base, hints_sha256: shaB }), id1);
  assert.notEqual(computeStatementId({ ...base, wasm_func_index: 0 }), id1);
  assert.notEqual(computeStatementId({ ...base, fragment_exits: [16, 48] }), id1);
  // Conditional assumptions, CT models, concurrency models, blocking context, and image slice bounds MUST NOT alias statement_id.
  assert.notEqual(computeStatementId({ ...base, side_channel_model: "x86_64-doitm-v1" }), id1);
  assert.notEqual(computeStatementId({ ...base, concurrency_model: "disjoint-regions" }), id1);
  const idWorker = computeStatementId({ ...base, concurrency_model: "interference-havoc", blocking_context: "worker" });
  const idMain = computeStatementId({ ...base, concurrency_model: "interference-havoc", blocking_context: "main" });
  const idNullCtx = computeStatementId({ ...base, concurrency_model: "interference-havoc", blocking_context: null });
  assert.notEqual(idWorker, idMain, "worker and main blocking_context must produce distinct statement_id values");
  assert.notEqual(idWorker, idNullCtx, "worker blocking_context must not alias null blocking_context");
  assert.notEqual(idMain, idNullCtx, "main blocking_context must not alias null blocking_context");
  assert.notEqual(computeStatementId({ ...base, slice_offset: 64 }), id1);
  assert.notEqual(
    computeStatementId({ ...base, assumed_callees: [{ func_index: 1, spec_sha256: shaA, hints_sha256: null }] }),
    id1,
  );
  // Signed negative relative fragment exits are supported and canonicalized deterministically.
  const negId1 = computeStatementId({ ...base, fragment_exits: [48, -16, -16] });
  const negId2 = computeStatementId({ ...base, fragment_exits: [-16, 48] });
  assert.equal(negId1, negId2);
  assert.notEqual(negId1, id1);
  // Invalid non-integer fragment_exits MUST fail closed.
  assert.throws(() => computeStatementId({ ...base, fragment_exits: [Number.NaN] }));
  assert.throws(() => computeStatementId({ ...base, fragment_exits: [1.5] }));
});

test("CLI: verify-receipt emits statement_id and enforces --expected-statement-id fail-closed", () => {
  const work = mkdtempSync(join(tmpdir(), "zerolang-stmt-id-"));
  try {
    const routine = "catalog/crypto/x86_64/ct_is_zero@0.0.0";
    const prove = runCli([
      "--experimental=prove", "prove",
      "--dir", routine,
      "--mode", "side-channel",
      "--solver", "z3",
    ]);
    assert.equal(prove.status, 0, prove.stdout + prove.stderr);
    const recPath = join(work, "sc.receipt.json");
    writeFileSync(recPath, prove.stdout, "utf8");

    // 1. verify-receipt emits deterministic statement_id.
    const v1 = runCli(["--experimental=prove", "verify-receipt", "--receipt", recPath, "--dir", routine]);
    assert.equal(v1.status, 0, v1.stdout + v1.stderr);
    const j1 = JSON.parse(v1.stdout) as { ok: boolean; statement_id?: string };
    assert.equal(j1.ok, true);
    assert.match(String(j1.statement_id), /^sha256:[0-9a-f]{64}$/);

    // 2. Positive: matching --expected-statement-id passes.
    const vMatch = runCli([
      "--experimental=prove", "verify-receipt",
      "--receipt", recPath,
      "--dir", routine,
      "--expected-statement-id", j1.statement_id as string,
    ]);
    assert.equal(vMatch.status, 0, vMatch.stdout + vMatch.stderr);

    // 3. Negative: mismatched --expected-statement-id fails closed with verify-receipt-statement-mismatch.
    const wrongId = "sha256:" + "0".repeat(64);
    const vWrong = runCli([
      "--experimental=prove", "verify-receipt",
      "--receipt", recPath,
      "--dir", routine,
      "--expected-statement-id", wrongId,
    ]);
    assert.equal(vWrong.status, 1);
    const jWrong = JSON.parse(vWrong.stdout) as { ok: boolean; code: string };
    assert.equal(jWrong.ok, false);
    assert.equal(jWrong.code, "verify-receipt-statement-mismatch");

    // 4. Negative: malformed --expected-statement-id fails closed with verify-receipt-invalid-statement-id.
    const vBad = runCli([
      "--experimental=prove", "verify-receipt",
      "--receipt", recPath,
      "--dir", routine,
      "--expected-statement-id", "not-a-digest",
    ]);
    assert.equal(vBad.status, 1);
    const jBad = JSON.parse(vBad.stdout) as { ok: boolean; code: string };
    assert.equal(jBad.ok, false);
    assert.equal(jBad.code, "verify-receipt-invalid-statement-id");

    // 5. Negative: bare `--expected-statement-id` without a value MUST NOT silently disable binding (exits 2).
    const vBare = runCli([
      "--experimental=prove", "verify-receipt",
      "--receipt", recPath,
      "--dir", routine,
      "--expected-statement-id",
    ]);
    assert.equal(vBare.status, 2, "bare --expected-statement-id must exit 2 instead of disabling statement binding");

    // 6. Negative: empty `--expected-statement-id=` MUST exit 2.
    const vEmpty = runCli([
      "--experimental=prove", "verify-receipt",
      "--receipt", recPath,
      "--dir", routine,
      "--expected-statement-id=",
    ]);
    assert.equal(vEmpty.status, 2, "empty --expected-statement-id= must exit 2");

    // 7. Negative: duplicate `--expected-statement-id` MUST exit 2.
    const vDup = runCli([
      "--experimental=prove", "verify-receipt",
      "--receipt", recPath,
      "--dir", routine,
      "--expected-statement-id", wrongId,
      "--expected-statement-id", j1.statement_id as string,
    ]);
    assert.equal(vDup.status, 2, "duplicate --expected-statement-id must exit 2");
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
});

test("CLI: worker-context shared-memory wait receipt cannot match a main-context statement_id", (t) => {
  if (!requireZ3OrSkip(t)) return;
  const work = mkdtempSync(join(tmpdir(), "zerolang-stmt-bc-"));
  try {
    // Minimal wasm32-threads shared-memory module with memory.atomic.wait32 (0xfe 0x01):
    // Proved under --blocking-context worker, refused under --blocking-context main.
    const wasmBytes = Uint8Array.from([
      0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
      // type section: (i32) -> i32
      0x01, 0x06, 0x01, 0x60, 0x01, 0x7f, 0x01, 0x7f,
      // func section: 1 func of type 0
      0x03, 0x02, 0x01, 0x00,
      // memory section: shared memory min=1 max=1 (flags=0x03)
      0x05, 0x04, 0x01, 0x03, 0x01, 0x01,
      // export section: export "f" func 0 and "memory" mem 0
      0x07, 0x0e, 0x02,
      0x01, 0x66, 0x00, 0x00,
      0x06, 0x6d, 0x65, 0x6d, 0x6f, 0x72, 0x79, 0x02, 0x00,
      // code section: local.get 0; i32.const 0; i64.const 1000; memory.atomic.wait32 align=2 off=0; end
      0x0a, 0x0f, 0x01, 0x0d, 0x00,
      0x20, 0x00,
      0x41, 0x00,
      0x42, 0xe8, 0x07,
      0xfe, 0x01, 0x02, 0x00,
      0x0b,
    ]);
    const wasmPath = join(work, "wait.wasm");
    const specPath = join(work, "wait.spec.json");
    const recPath = join(work, "wait-worker.receipt.json");
    writeFileSync(wasmPath, wasmBytes);
    writeFileSync(
      specPath,
      JSON.stringify({
        schema: "zerolang-spec-v1",
        params: [{ name: "p", kind: "int", sort: "u32" }],
        returns: [{ name: "r", sort: "u32" }],
        requires: [
          { op: "ule", a: { op: "param", name: "p" }, b: { op: "lit", sort: "u32", v: "65532" } },
          {
            op: "eq",
            a: { op: "bitand", a: { op: "param", name: "p" }, b: { op: "lit", sort: "u32", v: "3" } },
            b: { op: "lit", sort: "u32", v: "0" },
          },
        ],
        ensures: [{ op: "ule", a: { op: "result", name: "r" }, b: { op: "lit", sort: "u32", v: "2" } }],
      }),
      "utf8",
    );

    // Main-context proof of shared-memory wait must be refused.
    const proveMain = runCli([
      "--experimental=prove", "prove",
      "--target", "wasm32-threads",
      "--wasm", wasmPath,
      "--func", "f",
      "--spec", specPath,
      "--solver", "z3",
      "--concurrency-model", "interference-havoc",
      "--blocking-context", "main",
      "--no-cache",
    ]);
    assert.notEqual(proveMain.status, 0, "main-context shared-memory wait must be refused");

    // Worker-context proof succeeds.
    const proveWorker = runCli([
      "--experimental=prove", "prove",
      "--target", "wasm32-threads",
      "--wasm", wasmPath,
      "--func", "f",
      "--spec", specPath,
      "--solver", "z3",
      "--concurrency-model", "interference-havoc",
      "--blocking-context", "worker",
      "--no-cache",
    ]);
    assert.equal(proveWorker.status, 0, proveWorker.stdout + proveWorker.stderr);
    writeFileSync(recPath, proveWorker.stdout, "utf8");
    const recJson = JSON.parse(proveWorker.stdout) as {
      profile: string;
      proof_mode: string;
      code_sha256: string;
      spec_sha256: string;
      concurrency_model: string;
      blocking_context: string;
      subject: {
        image_sha256: string | null;
        slice_offset: number | null;
        slice_length: number | null;
        wasm_func_index: number | null;
        fragment_exits: number[];
      };
    };
    assert.equal(recJson.blocking_context, "worker");

    const workerStmtId = computeStatementId({
      target: "wasm32-threads",
      profile: recJson.profile,
      proof_mode: recJson.proof_mode,
      code_sha256: recJson.code_sha256,
      rodata_sha256: null,
      contract_sha256: null,
      spec_sha256: recJson.spec_sha256,
      hints_sha256: null,
      wasm_func_index: recJson.subject.wasm_func_index,
      fragment_exits: recJson.subject.fragment_exits,
      image_sha256: recJson.subject.image_sha256,
      slice_offset: recJson.subject.slice_offset,
      slice_length: recJson.subject.slice_length,
      side_channel_model: null,
      concurrency_model: recJson.concurrency_model,
      blocking_context: "worker",
      ownership_partition_sha256: null,
      rely_guarantee_sha256: null,
      assumed_callees: [],
    });
    const mainStmtId = computeStatementId({
      target: "wasm32-threads",
      profile: recJson.profile,
      proof_mode: recJson.proof_mode,
      code_sha256: recJson.code_sha256,
      rodata_sha256: null,
      contract_sha256: null,
      spec_sha256: recJson.spec_sha256,
      hints_sha256: null,
      wasm_func_index: recJson.subject.wasm_func_index,
      fragment_exits: recJson.subject.fragment_exits,
      image_sha256: recJson.subject.image_sha256,
      slice_offset: recJson.subject.slice_offset,
      slice_length: recJson.subject.slice_length,
      side_channel_model: null,
      concurrency_model: recJson.concurrency_model,
      blocking_context: "main",
      ownership_partition_sha256: null,
      rely_guarantee_sha256: null,
      assumed_callees: [],
    });
    assert.notEqual(workerStmtId, mainStmtId);

    // Worker receipt passes with worker statement_id...
    const vWorker = runCli([
      "--experimental=prove", "verify-receipt",
      "--receipt", recPath,
      "--wasm", wasmPath,
      "--spec", specPath,
      "--expected-statement-id", workerStmtId,
    ]);
    assert.equal(vWorker.status, 0, vWorker.stdout + vWorker.stderr);

    // ...and FAILS CLOSED when checked against the main-context statement_id!
    const vMain = runCli([
      "--experimental=prove", "verify-receipt",
      "--receipt", recPath,
      "--wasm", wasmPath,
      "--spec", specPath,
      "--expected-statement-id", mainStmtId,
    ]);
    assert.equal(vMain.status, 1, "worker-context receipt must not match main-context statement_id");
    const jMain = JSON.parse(vMain.stdout) as { ok: boolean; code: string };
    assert.equal(jMain.ok, false);
    assert.equal(jMain.code, "verify-receipt-statement-mismatch");
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
});
