/**
 * Step 4 verifier soundness tests: whole-routine verifier fuzzing + model/CPU replay +
 * saved crashers replay + historic-fix replay gate.
 */
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { test } from "node:test";

import { runReplayGate } from "../scripts/replay-gate.ts";
import {
  buildSchemaContract,
  checkRoutineSoundness,
  DEFAULT_VERIFIERS,
  runFuzzCampaign,
  type FuzzCandidate,
  type VerifierKind,
} from "./verifier-soundness-harness.ts";

const ROOT = resolve(".");

type SavedCrasher = {
  id: string;
  family: FuzzCandidate["family"];
  verifierKind: VerifierKind;
  hex: string;
  params?: Record<string, unknown>[];
  returns?: Record<string, unknown>[];
  termination?: "straight_line" | "bounded_loop";
  stackBytes?: number;
};

test("step4 verifier fuzzing: 0 soundness bypasses across multi-seed whole-routine campaigns (replayed in model and on real CPU)", () => {
  const seeds = [0x5eed1234, 0xc0ffee42];
  let totalChecked = 0;
  let totalAccepted = 0;

  for (const seed of seeds) {
    const report = runFuzzCampaign(DEFAULT_VERIFIERS, seed, true);
    totalChecked += report.total;
    totalAccepted += report.accepted;
    assert.equal(
      report.bypasses.length,
      0,
      `fuzzer found ${String(report.bypasses.length)} soundness bypass(es) for seed 0x${seed.toString(16)}: ${JSON.stringify(report.bypasses.slice(0, 3))}`,
    );
  }

  assert.ok(totalChecked >= 700, `expected >= 700 fuzz candidates, got ${String(totalChecked)}`);
  assert.ok(totalAccepted >= 40, `expected >= 40 accepted candidates replayed in model + CPU, got ${String(totalAccepted)}`);
});

test("step4 saved crashers replay gate: every saved crasher in test/fixtures/verifier-fuzz/crashers.json has 0 bypasses", () => {
  const raw = readFileSync(join(ROOT, "test/fixtures/verifier-fuzz/crashers.json"), "utf8");
  const parsed = JSON.parse(raw) as { crashers: SavedCrasher[] };
  assert.ok(parsed.crashers.length >= 6);

  for (const cr of parsed.crashers) {
    const bytes = cr.hex
      .trim()
      .split(/\s+/)
      .map((s) => parseInt(s, 16));
    const cand: FuzzCandidate = {
      id: cr.id,
      family: cr.family,
      verifierKind: cr.verifierKind,
      bytes,
      contract:
        cr.params !== undefined && cr.returns !== undefined
          ? buildSchemaContract(bytes, cr.params, cr.returns, {
              id: `crasher/${cr.id.replace(/-/g, "_")}`,
              termination: cr.termination,
              stackBytes: cr.stackBytes,
            })
          : undefined,
    };
    const res = checkRoutineSoundness(cand, DEFAULT_VERIFIERS, 0x12345678, true);
    assert.equal(
      res.bypass,
      null,
      `saved crasher '${cr.id}' bypassed verifier: ${JSON.stringify(res.bypass)}`,
    );
  }
});

test("step4 historic-fix replay gate: reverting each of 19 historic fixes (#558/#595/#646) is caught without its own regression test", () => {
  const report = runReplayGate(ROOT, 0x5eed1234);
  assert.equal(report.baselineBypasses, 0, "unmodified verifier must have 0 fuzz bypasses");
  assert.equal(
    report.missedIds.length,
    0,
    `replay gate missed ${String(report.missedIds.length)} historic fix(es): ${report.missedIds.join(", ")}`,
  );
  assert.equal(report.caughtFixes, report.totalFixes);
  assert.equal(report.totalFixes, 22);
});
