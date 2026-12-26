import assert from "node:assert/strict";
import { chmodSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import {
  SOLVER_CONFIG_ENV,
  attestSolverBinary,
  hashBinaryFileSha256,
  loadTrustedSolverConfig,
  resolveAttestedSolverExecutable,
} from "../../src/experimental/prove/attestation.ts";
import { resolveSolverExecutable } from "../../src/experimental/prove/solver.ts";

test("solver attestation refuses config files and pinned binaries inside workspace-controlled directories", () => {
  const wsDir = mkdtempSync(join(tmpdir(), "zerolang-ws-solver-"));
  const extDir = mkdtempSync(join(tmpdir(), "zerolang-ext-solver-"));
  const prevMcpWs = process.env["ZEROLANG_MCP_WORKSPACE_DIR"];
  const prevZeroMcpWs = process.env["ZERO_MCP_WORKSPACE_DIR"];
  const prevCfg = process.env[SOLVER_CONFIG_ENV];
  try {
    delete process.env["ZEROLANG_MCP_WORKSPACE_DIR"];
    process.env["ZERO_MCP_WORKSPACE_DIR"] = wsDir;

    // Legitimate external binary + external config (positive control).
    const extSolver = join(extDir, "ext-z3");
    writeFileSync(extSolver, "#!/bin/sh\necho Z3\n", "utf8");
    chmodSync(extSolver, 0o755);
    const extHash = hashBinaryFileSha256(extSolver);
    assert.equal(extHash.ok, true);
    if (!extHash.ok) throw new Error("unreachable");

    const extCfg = join(extDir, "solvers.json");
    writeFileSync(extCfg, JSON.stringify({ z3: { path: extSolver, sha256: extHash.sha256 } }), "utf8");
    chmodSync(extCfg, 0o600);
    const okAtt = attestSolverBinary("z3", extCfg);
    assert.equal(okAtt.trusted, true);
    assert.equal(okAtt.error, null);

    // Negative 1: solver config file located inside workspace-controlled directory MUST be refused.
    const wsCfg = join(wsDir, "solvers.json");
    writeFileSync(wsCfg, JSON.stringify({ z3: { path: extSolver, sha256: extHash.sha256 } }), "utf8");
    chmodSync(wsCfg, 0o600);
    const wsCfgRes = loadTrustedSolverConfig(wsCfg);
    assert.equal(wsCfgRes.ok, false, "solver config inside workspace directory must be refused");
    const wsCfgAtt = attestSolverBinary("z3", wsCfg);
    assert.equal(wsCfgAtt.trusted, false);
    assert.ok(wsCfgAtt.error !== null);

    // Negative 2: external config pointing at a solver binary inside workspace directory MUST be refused.
    const wsSolver = join(wsDir, "ws-z3");
    writeFileSync(wsSolver, "#!/bin/sh\necho Z3\n", "utf8");
    chmodSync(wsSolver, 0o755);
    const wsHash = hashBinaryFileSha256(wsSolver);
    assert.equal(wsHash.ok, true);
    if (!wsHash.ok) throw new Error("unreachable");

    const extCfgPointingWs = join(extDir, "solvers-ws-bin.json");
    writeFileSync(extCfgPointingWs, JSON.stringify({ z3: { path: wsSolver, sha256: wsHash.sha256 } }), "utf8");
    chmodSync(extCfgPointingWs, 0o600);
    const wsBinAtt = resolveAttestedSolverExecutable("z3", extCfgPointingWs);
    assert.equal(wsBinAtt.trusted, false, "pinned solver binary inside workspace directory must be refused");
    assert.ok(wsBinAtt.error !== null);

    // Negative 3: when ZEROLANG_SOLVER_CONFIG has a digest mismatch, resolveSolverExecutable
    // MUST fail closed (return null) rather than silently falling back to PATH.
    const badCfg = join(extDir, "solvers-mismatch.json");
    writeFileSync(
      badCfg,
      JSON.stringify({ z3: { path: extSolver, sha256: "sha256:" + "0".repeat(64) } }),
      "utf8",
    );
    chmodSync(badCfg, 0o600);
    process.env[SOLVER_CONFIG_ENV] = badCfg;
    const resolved = resolveSolverExecutable("z3");
    assert.equal(
      resolved,
      null,
      "resolveSolverExecutable must fail closed on pin verification error instead of falling back to PATH",
    );

    // Positive 4: running when cwd == HOME and default ~/.zerolang/solvers.json does NOT exist
    // must return { ok: true, config: null } rather than failing as workspace-controlled.
    delete process.env[SOLVER_CONFIG_ENV];
    const prevCwd = process.cwd();
    const prevHome = process.env["HOME"];
    const fakeHome = mkdtempSync(join(tmpdir(), "zerolang-fake-home-"));
    try {
      process.env["HOME"] = fakeHome;
      process.chdir(fakeHome);
      const homeCfg = loadTrustedSolverConfig();
      assert.equal(homeCfg.ok, true, "nonexistent default ~/.zerolang/solvers.json from HOME must not fail");
      if (homeCfg.ok) assert.equal(homeCfg.config, null);
    } finally {
      process.chdir(prevCwd);
      if (prevHome === undefined) delete process.env["HOME"];
      else process.env["HOME"] = prevHome;
      rmSync(fakeHome, { recursive: true, force: true });
    }
  } finally {
    if (prevMcpWs === undefined) delete process.env["ZEROLANG_MCP_WORKSPACE_DIR"];
    else process.env["ZEROLANG_MCP_WORKSPACE_DIR"] = prevMcpWs;
    if (prevZeroMcpWs === undefined) delete process.env["ZERO_MCP_WORKSPACE_DIR"];
    else process.env["ZERO_MCP_WORKSPACE_DIR"] = prevZeroMcpWs;
    if (prevCfg === undefined) delete process.env[SOLVER_CONFIG_ENV];
    else process.env[SOLVER_CONFIG_ENV] = prevCfg;
    rmSync(wsDir, { recursive: true, force: true });
    rmSync(extDir, { recursive: true, force: true });
  }
});
