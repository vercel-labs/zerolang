import assert from "node:assert/strict";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import { computeStatementId } from "../../src/experimental/prove/statement.ts";
import { runCli } from "../harness.ts";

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
  // Conditional assumptions, CT models, concurrency models, and image slice bounds MUST NOT alias statement_id.
  assert.notEqual(computeStatementId({ ...base, side_channel_model: "x86_64-doitm-v1" }), id1);
  assert.notEqual(computeStatementId({ ...base, concurrency_model: "disjoint-regions" }), id1);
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
    const routine = "catalog/crypto/ct_is_zero@0.0.0";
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
