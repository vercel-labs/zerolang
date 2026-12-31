import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { test } from "node:test";

const REPO_ROOT = join(import.meta.dirname, "..");
const CI_YAML = readFileSync(join(REPO_ROOT, ".github/workflows/ci.yml"), "utf8");

/**
 * The heavy tier: the shards that take a quarter of an hour or more per run. Everything else
 * is light and has to fit in a pull request's five-minute budget.
 */
const HEAVY_JOBS: readonly string[] = [
  "build-guest",
  "verify-node",
  "verify",
  "verify-strict",
  "prove",
  "catalog-prove",
  "catalog-prove-strict",
  "catalog-verify",
];

const LIGHT_JOBS: readonly string[] = [
  "static",
  "build-zero",
  "fast-tests",
  "crosscheck",
  "arm64-crosscheck",
  "wasm-crosscheck",
  "wasm-lockstep",
  "arm64-model-vs-cpu",
  "xplat-darwin-arm64",
  "xplat-win32-x64",
  "xplat-win32-arm64",
  "ax-and-bench-gate",
  "catalog-verify-changed",
];

const HEAVY_CONDITION = "needs.changes.outputs.heavy == 'true'";

function jobBlock(yamlText: string, job: string): string | null {
  const re = new RegExp(`^  ${job}:\\n([\\s\\S]*?)(?=^  [a-z0-9-]+:\\n|(?![\\s\\S]))`, "m");
  const m = re.exec(yamlText);
  return m === null ? null : m[1]!;
}

/** The job-level `if:` line: the place a job decides whether it runs at all. */
function jobIf(yamlText: string, job: string): string | null {
  const block = jobBlock(yamlText, job);
  if (block === null) return null;
  const m = /^ {4}if: (.+)$/m.exec(block);
  return m === null ? null : m[1]!;
}

function heavyJobsMissingTheCondition(yamlText: string): string[] {
  const missing: string[] = [];
  for (let i = 0; i < HEAVY_JOBS.length; i++) {
    const job = HEAVY_JOBS[i]!;
    const guard = jobIf(yamlText, job);
    if (guard === null || !guard.includes(HEAVY_CONDITION)) missing.push(job);
  }
  return missing;
}

function ciGateNeeds(yamlText: string): string[] {
  const block = jobBlock(yamlText, "ci-gate");
  assert.ok(block !== null, "ci.yml must define ci-gate");
  const needsMatch = /^ {4}needs:\n((?: {6}- [a-z0-9-]+\n)+)/m.exec(block);
  assert.ok(needsMatch !== null, "ci-gate must list its needs as a block sequence");
  return needsMatch[1]!
    .split("\n")
    .map((line) => line.trim().replace(/^- /, ""))
    .filter((line) => line.length > 0);
}

test("ci.yml gates every heavy shard on the changes tier output", () => {
  assert.ok(
    CI_YAML.includes("      heavy: ${{ steps.tier.outputs.heavy }}\n"),
    "the changes job must publish the heavy tier as an output",
  );
  assert.ok(
    /^ +id: tier$/m.test(CI_YAML),
    "the changes job must have a step that chooses the tier",
  );
  assert.ok(
    /EVENT_NAME: \$\{\{ github\.event_name \}\}[\s\S]{0,400}?refs\/heads\/main\|refs\/heads\/next/.test(CI_YAML),
    "the tier step must run the heavy shards on a merge push to main or next",
  );

  assert.deepEqual(heavyJobsMissingTheCondition(CI_YAML), [], "every heavy job must carry the heavy condition");

  for (let i = 0; i < LIGHT_JOBS.length; i++) {
    const job = LIGHT_JOBS[i]!;
    const guard = jobIf(CI_YAML, job);
    assert.ok(guard !== null, `ci.yml must define the light job ${job} with a job-level if:`);
    assert.ok(
      !guard.includes(HEAVY_CONDITION),
      `light job ${job} must not wait for the heavy tier: a pull request runs it too`,
    );
  }
});

test("the heavy-tier detector fails closed when a heavy job loses its condition", () => {
  const proveBlock = jobBlock(CI_YAML, "prove");
  assert.ok(proveBlock !== null, "ci.yml must define prove");
  assert.equal(heavyJobsMissingTheCondition(CI_YAML).length, 0);

  // Negative control: drop the condition from that one job and require the detector to see it.
  const broken = CI_YAML.replace(proveBlock, proveBlock.replace(` && ${HEAVY_CONDITION}`, ""));
  assert.notEqual(broken, CI_YAML, "negative control must change the workflow");
  assert.deepEqual(heavyJobsMissingTheCondition(broken), ["prove"]);
});

test("ci-gate waits on every tier job exactly once and nothing else", () => {
  // `changes` is the gate's input, not a check: the gate reads its outputs and filters it out
  // of the result list before applying the tier rules.
  const needs = ciGateNeeds(CI_YAML).filter((name) => name !== "changes");
  const declared = [...LIGHT_JOBS, ...HEAVY_JOBS];
  assert.equal(new Set(needs).size, needs.length, "ci-gate.needs must not repeat a job");
  assert.equal(new Set(declared).size, declared.length, "the tier lists must not repeat a job");
  assert.deepEqual(
    [...needs].sort(),
    [...declared].sort(),
    "ci-gate.needs must be exactly the light and heavy jobs the gate's own lists declare",
  );
});

test("the fast tier is one script that the fast-tests job runs, and every file it names exists", () => {
  const pkg = JSON.parse(readFileSync(join(REPO_ROOT, "package.json"), "utf8")) as {
    scripts: Record<string, string>;
  };
  const fast = pkg.scripts["test:fast"];
  assert.ok(typeof fast === "string", "package.json must define test:fast");
  assert.ok(fast.startsWith("node --test "), `test:fast must run node --test: ${fast}`);
  const files = fast.slice("node --test ".length).trim().split(/\s+/);
  assert.ok(files.length >= 10, `the fast tier must cover the unit suites: ${String(files.length)} files`);
  for (let i = 0; i < files.length; i++) {
    assert.ok(existsSync(join(REPO_ROOT, files[i]!)), `test:fast names a missing file: ${files[i]!}`);
  }

  const block = jobBlock(CI_YAML, "fast-tests");
  assert.ok(block !== null, "ci.yml must define the fast-tests job");
  assert.ok(block.includes("pnpm run test:fast"), "fast-tests must run pnpm run test:fast");
  assert.ok(!block.includes("heavy =="), "the fast tier must run on pull requests");
});

test("catalog verification in the light tier is narrowed to the changed paths", () => {
  const block = jobBlock(CI_YAML, "catalog-verify-changed");
  assert.ok(block !== null, "ci.yml must define catalog-verify-changed");
  assert.ok(
    block.includes("scripts/catalog-verify-shard.ts --no-cache --paths-from"),
    "catalog-verify-changed must verify only the bundles the change touches",
  );
  assert.ok(
    block.includes("pnpm run test:catalog:verify:reconcile"),
    "catalog-verify-changed must still reconcile the whole catalog layout",
  );
  assert.ok(
    block.includes("github.event_name != 'push'"),
    "the full four-shard catalog verify covers a merge push",
  );
});
