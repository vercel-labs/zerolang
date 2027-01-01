import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { describe, it } from "node:test";
import {
  EMPIRICAL_PROOF_ENVELOPE,
  PILOT_SPECS,
  lintSpecNonVacuity,
  runMutantKillSuite,
} from "../../scripts/media-proof-pilot.ts";

const REPO_ROOT = resolve(import.meta.dirname, "../..");

function hasZ3(): boolean {
  const r = spawnSync("z3", ["--version"], { encoding: "utf8" });
  return r.status === 0;
}

describe("Phase 0 PR-00b + v2 pilots: media proof-envelope pilot & spec-strength gate", () => {
  it("passes static non-vacuity lint on all 13 sealed pilot specs", () => {
    assert.equal(PILOT_SPECS.length, 13);
    for (const pilot of PILOT_SPECS) {
      const raw = JSON.parse(readFileSync(join(REPO_ROOT, pilot.specPath), "utf8")) as Record<string, unknown>;
      const issues = lintSpecNonVacuity(pilot.specPath, raw);
      assert.deepEqual(issues, [], `non-vacuity issues in ${pilot.specPath}: ${JSON.stringify(issues)}`);
    }
  });

  it("rejects vacuous, input-independent, and reflexive-tautology negative specs", () => {
    const constantOnly = {
      schema: "zerolang-spec-v1",
      requires: [],
      ensures: [{ op: "lit", sort: "bool", v: true }],
    };
    assert.ok(lintSpecNonVacuity("neg-const.spec.json", constantOnly).length > 0);

    const inputFree = {
      schema: "zerolang-spec-v1",
      requires: [],
      ensures: [{ op: "eq", a: { op: "result", name: "rc" }, b: { op: "lit", sort: "u64", v: 0 } }],
    };
    assert.ok(lintSpecNonVacuity("neg-input-free.spec.json", inputFree).length > 0);

    const postMemTautology = {
      schema: "zerolang-spec-v1",
      requires: [],
      ensures: [
        {
          op: "eq",
          a: { op: "load_u8", mem: "post", ptr: "out", off: { op: "lit", sort: "u64", v: 0 } },
          b: { op: "load_u8", mem: "post", ptr: "out", off: { op: "lit", sort: "u64", v: 0 } },
        },
      ],
    };
    const tautIssues = lintSpecNonVacuity("neg-post-taut.spec.json", postMemTautology);
    assert.ok(
      tautIssues.some((iss) => iss.reason.includes("reflexive tautology")),
      `expected reflexive tautology rejection, got: ${JSON.stringify(tautIssues)}`,
    );
    assert.ok(
      tautIssues.some((iss) => iss.reason.includes("input-independent")),
      `expected input-independent rejection for post-only load, got: ${JSON.stringify(tautIssues)}`,
    );
  });

  it("validates and verifies all 8 sealed pilot bundles across all 3 architectures", () => {
    const bundles = [
      "catalog/video/block_match_sad_8x8@0.0.0",
      "catalog/png/unfilter_row@0.0.0",
      "catalog/vec2d/path_bool_combine@0.0.0",
      "catalog/flac/streaminfo_parse@0.0.0",
      "catalog/img/qoi_op_decode_rgba@0.0.0",
      "catalog/img/qoi_encode_rgba@0.0.0",
      "catalog/img/qoi_decode_rgba@0.0.0",
      "catalog/shade/fresnel_schlick@0.0.0",
    ];
    for (const b of bundles) {
      const val = spawnSync(process.execPath, [join(REPO_ROOT, "src/cli.ts"), "catalog", "validate", "--dir", b, "--json"], {
        cwd: REPO_ROOT,
        encoding: "utf8",
      });
      assert.equal(val.status, 0, `validate failed on ${b}: ${val.stdout} ${val.stderr}`);
      const vj = JSON.parse(val.stdout) as { ok: boolean };
      assert.equal(vj.ok, true, `validate not ok on ${b}`);

      for (const arch of ["x86_64", "arm64", "wasm32"]) {
        const ver = spawnSync(process.execPath, [join(REPO_ROOT, "src/cli.ts"), "catalog", "verify", "--dir", `${b}/${arch}`, "--json"], {
          cwd: REPO_ROOT,
          encoding: "utf8",
        });
        assert.equal(ver.status, 0, `verify failed on ${b}/${arch}: ${ver.stdout} ${ver.stderr}`);
        const verj = JSON.parse(ver.stdout) as { ok: boolean };
        assert.equal(verj.ok, true, `verify not ok on ${b}/${arch}`);
      }
    }
  });

  it("kills >= 80% of deterministic semantic byte mutants under live Z3 5.4.1", (t) => {
    if (!hasZ3()) {
      if (process.env["ZERO_REQUIRE_Z3"] === "1") {
        assert.fail("ZERO_REQUIRE_Z3=1 requires z3 on PATH");
      }
      t.skip("z3 not installed on PATH");
      return;
    }
    assert.equal(EMPIRICAL_PROOF_ENVELOPE.nested_loops_3level.verdict.wasm32, "PROVED");
    const summary = runMutantKillSuite(REPO_ROOT, 20_000);
    assert.ok(
      summary.killRate >= 0.8,
      `mutant kill rate ${(summary.killRate * 100).toFixed(1)}% < 80% gate: ${JSON.stringify(summary.outcomes)}`,
    );
  });
});
