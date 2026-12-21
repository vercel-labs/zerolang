/**
 * Step 6 solver proofs for the IR verifier's abstract transfer, refinement, join, and widen functions.
 *
 * - Always validates all 33 `QF_BV`/`QF_NIA` SMT-LIB2 verification conditions structurally.
 * - Executes every VC against `z3` whenever `z3` is available on PATH or `ZERO_REQUIRE_Z3=1`
 *   is set (failing closed if `ZERO_REQUIRE_Z3=1` and `z3` is missing).
 */
import assert from "node:assert/strict";
import { spawnSync, type SpawnSyncReturns } from "node:child_process";
import { test } from "node:test";

import { buildTransferSoundnessVcs } from "../src/verify/prove-transfers.ts";

function checkBalancedParens(smt2: string): boolean {
  let depth = 0;
  for (let i = 0; i < smt2.length; i++) {
    const ch = smt2[i];
    if (ch === "(") depth += 1;
    else if (ch === ")") {
      depth -= 1;
      if (depth < 0) return false;
    }
  }
  return depth === 0;
}

function findZ3(): string | null {
  const probe = spawnSync("z3", ["--version"], { encoding: "utf8", timeout: 5000 });
  if (!probe.error && probe.status === 0) return "z3";
  return null;
}

test("all 34 abstract transfer / assume / join / widen QF_BV/QF_NIA VCs are well-formed", () => {
  const vcs = buildTransferSoundnessVcs();
  assert.equal(vcs.length, 34);
  const ids = new Set<string>();
  const categories = new Set<string>();
  for (const vc of vcs) {
    assert.ok(!ids.has(vc.id), `duplicate VC id: ${vc.id}`);
    ids.add(vc.id);
    categories.add(vc.category);
    assert.ok(
      vc.smt2.includes("(set-logic QF_BV)") || vc.smt2.includes("(set-logic QF_NIA)"),
      `${vc.id} missing QF_BV/QF_NIA logic`,
    );
    assert.ok(vc.smt2.includes("(check-sat)"), `${vc.id} missing (check-sat)`);
    assert.ok(checkBalancedParens(vc.smt2), `${vc.id} has unbalanced parentheses`);
  }
  assert.ok(categories.has("transfer"));
  assert.ok(categories.has("assume"));
  assert.ok(categories.has("join"));
  assert.ok(categories.has("widen"));
  assert.ok(categories.has("negative-control"));
});

test("live Z3 proves all 24 soundness VCs unsat and 10 negative controls sat", (t) => {
  const requireZ3 = process.env.ZERO_REQUIRE_Z3 === "1";
  const z3Bin = findZ3();
  if (z3Bin === null) {
    if (requireZ3) {
      assert.fail("ZERO_REQUIRE_Z3=1 is set but `z3` was not found on PATH");
    }
    t.skip("z3 not installed locally; live SMT discharge runs in CI under ZERO_REQUIRE_Z3=1");
    return;
  }

  const vcs = buildTransferSoundnessVcs();
  let unsatCount = 0;
  let satCount = 0;
  for (const vc of vcs) {
    const out: SpawnSyncReturns<string> = spawnSync(z3Bin, ["-smt2", "-in"], {
      input: vc.smt2,
      encoding: "utf8",
      timeout: 15000,
    });
    const status: number | null = out.status;
    const stdoutText: string = typeof out.stdout === "string" ? out.stdout : "";
    const stderrText: string = typeof out.stderr === "string" ? out.stderr : "";
    assert.equal(status, 0, `${vc.id}: z3 exited with ${String(status)}: ${stderrText}`);
    const firstLine = stdoutText.trim().split(/\r?\n/)[0]?.trim() ?? "";
    assert.equal(
      firstLine,
      vc.expected,
      `${vc.id} (${vc.description}): expected ${vc.expected}, got ${firstLine}`,
    );
    if (vc.expected === "unsat") unsatCount += 1;
    else if (vc.expected === "sat") satCount += 1;
  }
  assert.equal(unsatCount, 24);
  assert.equal(satCount, 10);
});
