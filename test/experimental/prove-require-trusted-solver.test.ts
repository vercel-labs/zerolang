import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { chmodSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import { SOLVER_CONFIG_ENV, hashBinaryFileSha256 } from "../../src/experimental/prove/attestation.ts";
import { runCli } from "../harness.ts";

const HAS_Z3 = spawnSync("z3", ["--version"], { encoding: "utf8" }).status === 0;
const REQUIRE_Z3 = process.env["ZERO_REQUIRE_Z3"] === "1";

test("CLI: prove --require-trusted-solver fails closed before solver execution when no solver is pinned", () => {
  const prevCfg = process.env[SOLVER_CONFIG_ENV];
  try {
    const routine = "catalog/crypto/ct_is_zero@0.0.0/x86_64";
    delete process.env[SOLVER_CONFIG_ENV];
    const unpinned = runCli([
      "--experimental=prove", "prove", "--dir", routine, "--solver", "z3", "--no-cache", "--require-trusted-solver",
    ]);
    assert.equal(unpinned.status, 1, `expected exit 1 on unpinned solver: ${unpinned.stdout}${unpinned.stderr}`);
    const jUnpinned = JSON.parse(unpinned.stdout) as { ok: boolean; code: string };
    assert.equal(jUnpinned.ok, false);
    assert.equal(jUnpinned.code, "prove-untrusted-solver");
  } finally {
    if (prevCfg === undefined) delete process.env[SOLVER_CONFIG_ENV];
    else process.env[SOLVER_CONFIG_ENV] = prevCfg;
  }
});

test("CLI: prove --require-trusted-solver fails closed (prove-untrusted-solver) BEFORE any --callee solver run", () => {
  const prevCfg = process.env[SOLVER_CONFIG_ENV];
  try {
    const routine = "catalog/crypto/ct_is_zero@0.0.0/x86_64";
    delete process.env[SOLVER_CONFIG_ENV];
    // A verified `--callee` would recursively run an SMT solver; the trusted-solver attestation
    // must fire first and refuse with prove-untrusted-solver, never reaching a callee solve.
    const unpinned = runCli([
      "--experimental=prove", "prove", "--dir", routine, "--solver", "z3", "--no-cache", "--require-trusted-solver",
      "--callee", "nonexistent@0.0.0:this-is-not-a-spec",
    ]);
    assert.equal(unpinned.status, 1, `expected refusal before callee solve: ${unpinned.stdout}${unpinned.stderr}`);
    const j = JSON.parse(unpinned.stdout) as { ok: boolean; code: string };
    assert.equal(j.ok, false);
    assert.equal(j.code, "prove-untrusted-solver");
  } finally {
    if (prevCfg === undefined) delete process.env[SOLVER_CONFIG_ENV];
    else process.env[SOLVER_CONFIG_ENV] = prevCfg;
  }
});

test("CLI: prove --require-trusted-solver accepts pinned solver config under live Z3", { skip: !HAS_Z3 && !REQUIRE_Z3 }, () => {
  if (!HAS_Z3) assert.fail("ZERO_REQUIRE_Z3=1 is set but z3 is missing");
  const tmpDir = mkdtempSync(join(tmpdir(), "zerolang-prove-trusted-"));
  const prevCfg = process.env[SOLVER_CONFIG_ENV];
  try {
    const routine = "catalog/crypto/ct_is_zero@0.0.0/x86_64";
    const whichZ3 = spawnSync("which", ["z3"], { encoding: "utf8" });
    assert.equal(whichZ3.status, 0);
    const z3Path = whichZ3.stdout.trim();
    const h = hashBinaryFileSha256(z3Path);
    assert.equal(h.ok, true);
    if (!h.ok) return;
    const cfgPath = join(tmpDir, "solvers.json");
    writeFileSync(cfgPath, JSON.stringify({ z3: { path: z3Path, sha256: h.sha256 } }), "utf8");
    chmodSync(cfgPath, 0o600);

    process.env[SOLVER_CONFIG_ENV] = cfgPath;
    const pinned = runCli([
      "--experimental=prove", "prove", "--dir", routine, "--solver", "z3", "--no-cache", "--require-trusted-solver",
    ]);
    assert.equal(pinned.status, 0, pinned.stdout + pinned.stderr);
    const jPinned = JSON.parse(pinned.stdout) as { ok: boolean; verdict: string; solver_trusted: boolean; seal: string | null };
    assert.equal(jPinned.ok, true);
    assert.equal(jPinned.verdict, "PROVED");
    assert.equal(jPinned.solver_trusted, true);
    assert.match(String(jPinned.seal), /^hmac-sha256:[0-9a-f]{64}$/);
  } finally {
    if (prevCfg === undefined) delete process.env[SOLVER_CONFIG_ENV];
    else process.env[SOLVER_CONFIG_ENV] = prevCfg;
    rmSync(tmpDir, { recursive: true, force: true });
  }
});
