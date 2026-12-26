import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import { buildProveDag, executeProveAllDag, type ProveAllTargetSpec } from "../../src/experimental/prove/prove-all.ts";
import { runCli } from "../harness.ts";

const HAS_Z3 = spawnSync("z3", ["--version"], { encoding: "utf8" }).status === 0;
const REQUIRE_Z3 = process.env["ZERO_REQUIRE_Z3"] === "1";

test("CLI: --smt-only never mints an evaluator HMAC seal and verify-receipt rejects it", { skip: !HAS_Z3 && !REQUIRE_Z3 }, () => {
  if (!HAS_Z3) assert.fail("ZERO_REQUIRE_Z3=1 is set but z3 is missing");
  const tmpDir = mkdtempSync(join(tmpdir(), "zerolang-smt-only-noseal-"));
  try {
    const fixtures = "test/experimental/fixtures/prove";
    const baseHex = join(fixtures, "0grep-is_ascii_word_byte.hex");
    const baseSpec = join(fixtures, "0grep-is_ascii_word_byte.spec.json");
    const baseHints = join(fixtures, "0grep-is_ascii_word_byte.x86_64.proof.json");
    // Control: full-verify run mints a real evaluator seal.
    const full = runCli([
      "--experimental=prove", "prove",
      "--hex", baseHex,
      "--spec", baseSpec,
      "--hints", baseHints,
      "--solver", "z3",
      "--no-cache",
    ]);
    assert.equal(full.status, 0, full.stdout + full.stderr);
    const fullRec = JSON.parse(full.stdout) as { ok: boolean; profile: string; seal: string | null };
    assert.equal(fullRec.ok, true);
    assert.notEqual(fullRec.profile, "smt-only");
    assert.match(String(fullRec.seal), /^hmac-sha256:[0-9a-f]{64}$/);

    // Negative: --smt-only skips the static verifier gate and must NEVER mint a seal.
    const smtOnly = runCli([
      "--experimental=prove", "prove",
      "--hex", baseHex,
      "--spec", baseSpec,
      "--hints", baseHints,
      "--smt-only",
      "--solver", "z3",
      "--no-cache",
    ]);
    assert.equal(smtOnly.status, 0, smtOnly.stdout + smtOnly.stderr);
    const smtRec = JSON.parse(smtOnly.stdout) as { ok: boolean; profile: string; seal: string | null };
    assert.equal(smtRec.profile, "smt-only");
    assert.equal(smtRec.seal, null, "--smt-only must never mint an evaluator HMAC seal");

    const recPath = join(tmpDir, "smt-only.receipt.json");
    writeFileSync(recPath, smtOnly.stdout, "utf8");
    const vr = runCli([
      "--experimental=prove", "verify-receipt",
      "--receipt", recPath,
      "--hex", baseHex,
      "--spec", baseSpec,
      "--hints", baseHints,
    ]);
    assert.equal(vr.status, 1, vr.stdout);
    const vrJson = JSON.parse(vr.stdout) as { ok: boolean; code: string };
    assert.equal(vrJson.ok, false);
    assert.equal(vrJson.code, "verify-receipt-smt-only");
  } finally {
    rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("prove-all rejects smt-only receipts fail-closed", async () => {
  const targets: ProveAllTargetSpec[] = [
    {
      id: "add_smt_only",
      dependsOn: [],
      target: "linux-x86_64",
      dir: "catalog/math/add_i64@0.0.0",
      arch: null,
      routine: null,
      hex: null,
      wasm: null,
      func: null,
      spec: null,
      contract: null,
      hints: null,
      profile: null,
      mode: null,
      offset: null,
      length: null,
      smtOnly: true,
    },
  ];
  const dag = buildProveDag(targets);
  assert.equal(dag.ok, true);
  if (!dag.ok) return;

  const smtOnlyOutput = JSON.stringify({
    schema: "zerolang-proof-receipt-v2",
    ok: true,
    verdict: "PROVED",
    code: "ok",
    profile: "smt-only",
    proof_mode: "full",
    vc_set_sha256: "sha256:" + "1".repeat(64),
    solved_query_set_sha256: "sha256:" + "2".repeat(64),
    vcs: [{ name: "vc_post", status: "unsat" }],
    seal: null,
  });

  const rep = await executeProveAllDag(
    targets,
    dag,
    "manifest",
    {
      solver: "z3",
      crosscheckSolver: false,
      timeoutMs: "5000",
      rlimit: null,
      jobs: 1,
      noCache: true,
      cacheDir: null,
      cacheMaxMb: null,
      failFast: false,
      noPersistentZ3: true,
    },
    async () => ({ status: 0, report: {}, text: "", json: smtOnlyOutput, error: "" }),
  );
  assert.equal(rep.ok, false, "prove-all must not grant proved status to smt-only receipts");
  assert.equal(rep.proved, 0);
  assert.equal(rep.failed, 1);
});
