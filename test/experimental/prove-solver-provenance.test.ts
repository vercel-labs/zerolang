import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { chmodSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import { attestSolverBinary, resolveAttestedSolverExecutable } from "../../src/experimental/prove/attestation.ts";
import { validateProveReportV2 } from "../../src/experimental/prove/schema.ts";
import { runCli } from "../harness.ts";

test("attestSolverBinary labels local config pins as local_self_pinned (never compiled_pin) and PATH as unpinned_path", () => {
  const work = mkdtempSync(join(tmpdir(), "zerolang-solver-prov-"));
  try {
    const fakeSolver = join(work, "fake-z3");
    writeFileSync(fakeSolver, "#!/bin/sh\necho unsat\n", "utf8");
    chmodSync(fakeSolver, 0o755);
    const sha = "sha256:" + createHash("sha256").update(Buffer.from("#!/bin/sh\necho unsat\n", "utf8")).digest("hex");

    const cfgPath = join(work, "solvers.json");
    writeFileSync(
      cfgPath,
      JSON.stringify({ schema: "zerolang-solvers-v1", z3: { path: fakeSolver, sha256: sha } }),
      "utf8",
    );

    // Local config pin MUST report provenance="local_self_pinned" (never "compiled_pin").
    const res = resolveAttestedSolverExecutable("z3", cfgPath) as { trusted: boolean; provenance?: string };
    assert.equal(res.trusted, true);
    assert.equal(res.provenance, "local_self_pinned");

    const att = attestSolverBinary("z3", cfgPath) as { trusted: boolean; provenance?: string };
    assert.equal(att.trusted, true);
    assert.equal(att.provenance, "local_self_pinned");

    // solver="none" MUST report provenance="not_applicable".
    const noneAtt = attestSolverBinary("none", cfgPath) as { trusted: boolean; provenance?: string };
    assert.equal(noneAtt.trusted, false);
    assert.equal(noneAtt.provenance, "not_applicable");

    // Unpinned PATH solver MUST report provenance="unpinned_path".
    const emptyCfg = join(work, "empty.json");
    writeFileSync(emptyCfg, JSON.stringify({ schema: "zerolang-solvers-v1" }), "utf8");
    const pathAtt = attestSolverBinary("z3", emptyCfg) as { trusted: boolean; provenance?: string };
    assert.equal(pathAtt.trusted, false);
    assert.equal(pathAtt.provenance, "unpinned_path");
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
});

test("CLI receipts seal solver_provenance and verify-receipt + schema reject tampered or mismatched provenance", () => {
  const work = mkdtempSync(join(tmpdir(), "zerolang-solver-prov-cli-"));
  try {
    const routine = "catalog/crypto/x86_64/ct_is_zero@0.0.0";
    const prove = runCli([
      "--experimental=prove", "prove",
      "--dir", routine,
      "--mode", "side-channel",
      "--solver", "z3",
    ]);
    assert.equal(prove.status, 0, prove.stdout + prove.stderr);
    const rec = JSON.parse(prove.stdout) as Record<string, unknown>;
    assert.equal(rec.solver_provenance, "not_applicable", "side-channel-only receipt must emit solver_provenance=not_applicable");
    assert.equal(validateProveReportV2(prove.stdout).ok, true);

    // Positive: verify-receipt accepts intact sealed receipt.
    const recPath = join(work, "sc.receipt.json");
    writeFileSync(recPath, prove.stdout, "utf8");
    const okV = runCli(["--experimental=prove", "verify-receipt", "--receipt", recPath, "--dir", routine]);
    assert.equal(okV.status, 0, okV.stdout + okV.stderr);

    // Negative 1: tampering solver_provenance without resealing MUST fail verify-receipt.
    const tampered = { ...rec, solver_provenance: "unpinned_path" };
    const tamPath = join(work, "tampered.receipt.json");
    writeFileSync(tamPath, JSON.stringify(tampered), "utf8");
    const badV = runCli(["--experimental=prove", "verify-receipt", "--receipt", tamPath, "--dir", routine]);
    assert.notEqual(badV.status, 0, "tampered solver_provenance must fail verify-receipt");

    // Negative 2: claiming compiled_pin with solver_trusted=false MUST fail schema validation.
    const mismatch = { ...rec, solver_provenance: "compiled_pin", solver_trusted: false };
    assert.equal(validateProveReportV2(JSON.stringify(mismatch)).ok, false);

    // Negative 3: unknown provenance value MUST fail schema validation.
    const bogus = { ...rec, solver_provenance: "trust_me" };
    assert.equal(validateProveReportV2(JSON.stringify(bogus)).ok, false);
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
});
