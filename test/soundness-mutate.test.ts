import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { test } from "node:test";
import {
  discoverRefusalMutants,
  runSoundnessMutation,
} from "../scripts/soundness-mutate.ts";

const ROOT = resolve(import.meta.dirname, "..");

test("soundness-mutate negative control: vacuous wrong oracle lets soundness mutants survive and fails ratchet", () => {
  const work = mkdtempSync(join(tmpdir(), "zerolang-wrong-oracle-"));
  try {
    const vacuousTest = join(work, "vacuous.test.ts");
    writeFileSync(
      vacuousTest,
      'import { test } from "node:test";\ntest("vacuous oracle", () => {});\n',
      "utf8",
    );
    const report = runSoundnessMutation({
      root: ROOT,
      targetRel: "src/verify/alloc-liveness.ts",
      testPath: vacuousTest,
      filterCodes: ["alloc-use-after-free", "alloc-double-unmap"],
      minKillRate: 1.0,
    });
    assert.equal(report.baselineOk, true);
    assert.ok(report.totalMutants >= 2, `expected >= 2 mutants, got ${String(report.totalMutants)}`);
    assert.equal(report.killed, 0, "vacuous oracle must kill 0 soundness mutants");
    assert.equal(report.survived, report.totalMutants);
    assert.equal(report.ok, false, "ratchet must fail closed when killRate < minKillRate");
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
});

test("soundness-mutate baseline ratchet: alloc-liveness.test.ts kills 100% of core memory-safety refusal mutants", () => {
  const report = runSoundnessMutation({
    root: ROOT,
    targetRel: "src/verify/alloc-liveness.ts",
    testPath: "test/alloc-liveness.test.ts",
    filterCodes: [
      "alloc-use-after-free",
      "alloc-double-unmap",
      "alloc-permission-violation",
    ],
    minKillRate: 1.0,
  });
  assert.equal(report.baselineOk, true, "baseline alloc-liveness.test.ts must pass");
  assert.ok(report.totalMutants >= 4, `expected >= 4 core refusal mutants, got ${String(report.totalMutants)}`);
  assert.equal(
    report.survived,
    0,
    `expected 0 surviving core mutants, survived: ${report.outcomes.filter((o) => !o.killed).map((o) => o.id).join(", ")}`,
  );
  assert.equal(report.killRate, 1.0);
  assert.equal(report.ok, true);
});

test("discoverRefusalMutants parses balanced nested refusal returns without mutating source", () => {
  const sample = `
function check(x: number) {
  if (x < 0) {
    return {
      ok: false,
      code: "sample-negative",
      message: "bad {braces} inside string",
    };
  }
  return { ok: true };
}
`;
  const sites = discoverRefusalMutants(sample);
  assert.equal(sites.length, 1);
  assert.equal(sites[0]!.code, "sample-negative");
  assert.equal(sites[0]!.line, 4);
});

test("soundness-mutate kills covered mutants when target and oracle share a nested ancestor directory without overwriting source", () => {
  const work = mkdtempSync(join(tmpdir(), "zerolang-mutate-nested-"));
  try {
    mkdirSync(join(work, "pkg/src"), { recursive: true });
    mkdirSync(join(work, "pkg/tests/sub"), { recursive: true });

    const targetSrc = [
      "export function guard(x: number): { ok: boolean; code?: string } {",
      "  if (x < 0) {",
      '    return { ok: false, code: "neg-disallowed", message: "negative" } as { ok: boolean; code?: string };',
      "  }",
      "  return { ok: true };",
      "}",
      "",
    ].join("\n");
    const oracleSrc = [
      'import assert from "node:assert/strict";',
      'import { test } from "node:test";',
      'import { guard } from "../../src/target.ts";',
      'test("negative input refused", () => {',
      "  assert.equal(guard(1).ok, true);",
      "  assert.equal(guard(-1).ok, false);",
      "});",
      "",
    ].join("\n");

    const targetPath = join(work, "pkg/src/target.ts");
    const oraclePath = join(work, "pkg/tests/sub/oracle.test.ts");
    writeFileSync(targetPath, targetSrc, "utf8");
    writeFileSync(oraclePath, oracleSrc, "utf8");

    const report = runSoundnessMutation({
      root: work,
      targetRel: "pkg/src/target.ts",
      testPath: "pkg/tests/sub/oracle.test.ts",
      minKillRate: 1.0,
    });
    assert.equal(report.baselineOk, true);
    assert.equal(report.totalMutants, 1);
    assert.equal(report.killed, 1, "oracle in nested sibling dir must import the mutated mirror target, not the original");
    assert.equal(report.survived, 0);
    assert.equal(report.ok, true);
    assert.equal(readFileSync(targetPath, "utf8"), targetSrc, "original target source must remain untouched");
    assert.equal(readFileSync(oraclePath, "utf8"), oracleSrc, "original oracle source must remain untouched");
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
});
