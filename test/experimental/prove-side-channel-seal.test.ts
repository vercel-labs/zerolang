import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import { buildProveDag, executeProveAllDag, type ProveAllTargetSpec } from "../../src/experimental/prove/prove-all.ts";
import { resolveBundleFileOnDisk } from "../../src/catalog/layout.ts";
import { ROOT, runCli } from "../harness.ts";

test("CLI: side-channel-only proof emits a sealed zerolang-proof-receipt-v2 with solver not_applicable verified by verify-receipt", () => {
  const tmpDir = mkdtempSync(join(tmpdir(), "zerolang-sc-seal-"));
  try {
    const routine = "catalog/crypto/ct_is_zero@0.0.0/x86_64";
    const prove = runCli([
      "--experimental=prove", "prove",
      "--dir", routine,
      "--mode", "side-channel",
      "--solver", "z3",
    ]);
    assert.equal(prove.status, 0, prove.stdout + prove.stderr);
    const rec = JSON.parse(prove.stdout) as Record<string, unknown>;
    assert.equal(rec.schema, "zerolang-proof-receipt-v2");
    assert.equal(rec.ok, true);
    assert.equal(rec.verdict, "SIDE_CHANNEL_PROVED");
    assert.equal(rec.solver, "not_applicable");
    assert.equal(rec.solver_mode, "not_applicable");
    assert.match(String(rec.vc_set_sha256), /^sha256:[0-9a-f]{64}$/);
    assert.match(String(rec.seal), /^hmac-sha256:[0-9a-f]{64}$/);
    assert.ok(rec.subject !== null && typeof rec.subject === "object");
    assert.ok(rec.path_coverage !== null && typeof rec.path_coverage === "object");

    const recPath = join(tmpDir, "sc.receipt.json");
    writeFileSync(recPath, prove.stdout, "utf8");

    // verify-receipt must accept the sealed static-taint receipt against the real artifacts.
    const verified = runCli([
      "--experimental=prove", "verify-receipt",
      "--receipt", recPath,
      "--dir", routine,
    ]);
    assert.equal(verified.status, 0, verified.stdout + verified.stderr);
    const vJson = JSON.parse(verified.stdout) as { ok: boolean; seal_verified?: boolean };
    assert.equal(vJson.ok, true);
    assert.equal(vJson.seal_verified, true);

    // Passing the unified v3 manifest.json directly via --contract must verify the same receipt.
    const verifiedViaManifest = runCli([
      "--experimental=prove", "verify-receipt",
      "--receipt", recPath,
      "--hex", join(routine, "code.hex"),
      "--spec", resolveBundleFileOnDisk(join(ROOT, routine), "spec.json")!.path,
      "--contract", "catalog/crypto/ct_is_zero@0.0.0/manifest.json",
      "--hints", join(routine, "proof.json"),
    ]);
    assert.equal(verifiedViaManifest.status, 0, verifiedViaManifest.stdout + verifiedViaManifest.stderr);
    assert.equal((JSON.parse(verifiedViaManifest.stdout) as { ok: boolean }).ok, true);

    // Negative: mutating 1 byte of the hex file fails verify-receipt closed.
    const mutatedHex = join(tmpDir, "mutated.hex");
    const origHex = readFileSync(join(ROOT, routine, "code.hex"), "utf8");
    writeFileSync(mutatedHex, origHex + "\n90 ; extra nop\n", "utf8");
    const badVerify = runCli([
      "--experimental=prove", "verify-receipt",
      "--receipt", recPath,
      "--hex", mutatedHex,
      "--spec", resolveBundleFileOnDisk(join(ROOT, routine), "spec.json")!.path,
      "--contract", routine,
      "--hints", join(routine, "proof.json"),
    ]);
    assert.equal(badVerify.status, 1, badVerify.stdout);
  } finally {
    rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("prove-all rejects unsealed, schemaless, or solver=none SIDE_CHANNEL_PROVED receipts", async () => {
  const targets: ProveAllTargetSpec[] = [
    {
      id: "ct_unsealed",
      dependsOn: [],
      target: "linux-x86_64",
      dir: "catalog/crypto/ct_is_zero@0.0.0/x86_64",
      arch: null,
      routine: null,
      hex: null,
      wasm: null,
      func: null,
      spec: null,
      contract: null,
      hints: null,
      profile: null,
      mode: "side-channel",
      offset: null,
      length: null,
      smtOnly: false,
    },
  ];
  const dag = buildProveDag(targets);
  assert.equal(dag.ok, true);
  if (!dag.ok) return;

  const forgedUnsealed = JSON.stringify({
    ok: true,
    verdict: "SIDE_CHANNEL_PROVED",
    code: "ok",
    proof_mode: "side-channel",
    solver: "none",
    solver_mode: "none",
    side_channel: { checked: true, constant_time: true, secret_erasure: "proved", erased_memory_spans: 0 },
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
    async () => ({ status: 0, report: {}, text: "", json: forgedUnsealed, error: "" }),
  );
  assert.equal(rep.ok, false, "prove-all must reject unsealed solver=none SIDE_CHANNEL_PROVED");
  assert.equal(rep.failed, 1);
  assert.equal(rep.proved, 0);
});
