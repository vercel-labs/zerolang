import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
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
    block.includes("scripts/catalog-verify-shard.ts --no-cache --paths-json"),
    "catalog-verify-changed must verify only the bundles the change touches",
  );
  assert.ok(
    block.includes("the changed-path list is missing from the classification"),
    "catalog-verify-changed must fail closed when the classification published no path list",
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

/** Extracts the `run:` script of one step in ci.yml, dedented. */
function stepScript(yamlText: string, stepName: string): string {
  const stepAt = yamlText.indexOf(`      - name: ${stepName}\n`);
  assert.ok(stepAt >= 0, `ci.yml must define the step "${stepName}"`);
  const runHeader = "        run: |\n";
  const runAt = yamlText.indexOf(runHeader, stepAt);
  assert.ok(runAt >= 0, `step "${stepName}" must be a run: | block`);
  const body: string[] = [];
  for (const line of yamlText.slice(runAt + runHeader.length).split("\n")) {
    if (line.trim() === "") {
      body.push("");
      continue;
    }
    if (!line.startsWith("          ")) break;
    body.push(line.slice(10));
  }
  return body.join("\n");
}

const HAS_GIT = spawnSync("git", ["--version"], { encoding: "utf8" }).status === 0;
const HAS_BASH = spawnSync("bash", ["-c", "exit 0"], { encoding: "utf8" }).status === 0;

function gitIn(cwd: string, args: readonly string[]): string {
  const run = spawnSync("git", [...args], {
    cwd,
    encoding: "utf8",
    env: {
      ...process.env,
      GIT_AUTHOR_NAME: "ci-tier",
      GIT_AUTHOR_EMAIL: "ci-tier@example.invalid",
      GIT_COMMITTER_NAME: "ci-tier",
      GIT_COMMITTER_EMAIL: "ci-tier@example.invalid",
    },
  });
  assert.equal(run.status, 0, `git ${args.join(" ")} failed: ${run.stderr}`);
  return run.stdout.trim();
}

test(
  "a merge group's classification diffs the whole group, not just its last merge",
  { skip: !HAS_GIT || !HAS_BASH },
  () => {
    // A group of two queued pull requests: the first changes code, the second only docs. The
    // group's HEAD is a merge commit whose first parent is the *first* entry, so a HEAD^1 diff
    // sees documentation only and would skip every check for a group that carries code.
    const dir = mkdtempSync(join(tmpdir(), "zerolang-ci-merge-group-"));
    try {
      mkdirSync(join(dir, "src"), { recursive: true });
      mkdirSync(join(dir, "docs"), { recursive: true });
      writeFileSync(join(dir, "src/code.ts"), "// base\n", "utf8");
      writeFileSync(join(dir, "docs/readme.md"), "base\n", "utf8");
      gitIn(dir, ["init", "-q", "-b", "main"]);
      gitIn(dir, ["add", "-A"]);
      gitIn(dir, ["commit", "-q", "-m", "base"]);
      const base = gitIn(dir, ["rev-parse", "HEAD"]);

      // Entry 1: a code change, merged onto the base.
      gitIn(dir, ["checkout", "-q", "-b", "pr-one"]);
      writeFileSync(join(dir, "src/code.ts"), "// pr one\n", "utf8");
      gitIn(dir, ["add", "-A"]);
      gitIn(dir, ["commit", "-q", "-m", "pr one"]);
      gitIn(dir, ["checkout", "-q", "main"]);
      gitIn(dir, ["merge", "-q", "--no-ff", "pr-one", "-m", "merge pr one"]);

      // Entry 2: documentation only, merged onto entry 1's merge.
      gitIn(dir, ["checkout", "-q", "-b", "pr-two"]);
      writeFileSync(join(dir, "docs/readme.md"), "base\npr two\n", "utf8");
      gitIn(dir, ["add", "-A"]);
      gitIn(dir, ["commit", "-q", "-m", "pr two"]);
      gitIn(dir, ["checkout", "-q", "main"]);
      gitIn(dir, ["merge", "-q", "--no-ff", "pr-two", "-m", "merge pr two"]);

      assert.equal(
        gitIn(dir, ["diff", "--name-only", "HEAD^1", "HEAD"]),
        "docs/readme.md",
        "the scenario must be one where HEAD^1 sees documentation only",
      );

      const scriptPath = join(dir, "classify.sh");
      writeFileSync(scriptPath, stepScript(CI_YAML, "Classify changed files"), "utf8");
      const outputPath = join(dir, "github-output.txt");
      writeFileSync(outputPath, "", "utf8");
      const run = spawnSync("bash", [scriptPath], {
        cwd: dir,
        encoding: "utf8",
        env: {
          ...process.env,
          GITHUB_OUTPUT: outputPath,
          RUNNER_TEMP: dir,
          EVENT_NAME: "merge_group",
          BASE_SHA: base,
        },
      });
      assert.equal(run.status, 0, run.stderr);
      const outputs = readFileSync(outputPath, "utf8");
      assert.match(outputs, /^run_ci=true$/m, `a merge group carrying code must run the checks:\n${outputs}`);
      assert.match(outputs, /^docs_only=false$/m, outputs);
      assert.match(outputs, /^catalog_changed=false$/m, outputs);
      assert.match(outputs, /^catalog_paths_json=\[\]$/m, outputs);

      // Negative control: the same group diffed against HEAD^1 looks documentation-only, which
      // is exactly what the classification must not do.
      writeFileSync(outputPath, "", "utf8");
      const oldRun = spawnSync("bash", [scriptPath], {
        cwd: dir,
        encoding: "utf8",
        env: {
          ...process.env,
          GITHUB_OUTPUT: outputPath,
          RUNNER_TEMP: dir,
          EVENT_NAME: "merge_group",
          BASE_SHA: gitIn(dir, ["rev-parse", "HEAD^1"]),
        },
      });
      assert.equal(oldRun.status, 0, oldRun.stderr);
      assert.match(
        readFileSync(outputPath, "utf8"),
        /^run_ci=false$/m,
        "the HEAD-of-group diff reproduces the reported bug, so the base-relative diff is load-bearing",
      );
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  },
);

function runClassify(
  dir: string,
  env: Record<string, string>,
): { readonly status: number; readonly stdout: string; readonly stderr: string; readonly outputs: string } {
  const scriptPath = join(dir, "classify.sh");
  writeFileSync(scriptPath, stepScript(CI_YAML, "Classify changed files"), "utf8");
  const outputPath = join(dir, "github-output.txt");
  writeFileSync(outputPath, "", "utf8");
  const run = spawnSync("bash", [scriptPath], {
    cwd: dir,
    encoding: "utf8",
    env: { ...process.env, GITHUB_OUTPUT: outputPath, RUNNER_TEMP: dir, ...env },
  });
  return {
    status: run.status ?? -1,
    stdout: run.stdout,
    stderr: run.stderr,
    outputs: readFileSync(outputPath, "utf8"),
  };
}

function commitAll(dir: string, message: string): void {
  gitIn(dir, ["add", "-A"]);
  gitIn(dir, ["commit", "-q", "-m", message]);
}

test(
  "changed paths cannot forge classification outputs, and a control character fails the run",
  { skip: !HAS_GIT || !HAS_BASH },
  () => {
    const dir = mkdtempSync(join(tmpdir(), "zerolang-ci-forged-paths-"));
    try {
      mkdirSync(join(dir, "catalog"), { recursive: true });
      writeFileSync(join(dir, "catalog/base.json"), "{}\n", "utf8");
      gitIn(dir, ["init", "-q", "-b", "main"]);
      commitAll(dir, "base");
      const base = gitIn(dir, ["rev-parse", "HEAD"]);

      // A legal but hostile-looking name: quotes, spaces, an equals sign, and the delimiter
      // text, but no control character. It must round-trip through JSON and add no other key.
      const legal = 'catalog/weird "quoted" = ZEROLANG_CATALOG_PATHS.md';
      writeFileSync(join(dir, legal), "x\n", "utf8");
      commitAll(dir, "hostile name");
      const okRun = runClassify(dir, { EVENT_NAME: "pull_request", BASE_SHA: base });
      assert.equal(okRun.status, 0, okRun.stderr);
      const keys = okRun.outputs
        .split("\n")
        .map((line) => /^([a-z_]+)=/.exec(line)?.[1])
        .filter((key): key is string => key !== undefined);
      assert.deepEqual(
        [...keys].sort(),
        ["catalog_changed", "catalog_paths_json", "docs_only", "run_ci"],
        `the classification may write nothing but its own keys:\n${okRun.outputs}`,
      );
      assert.match(okRun.outputs, /^run_ci=true$/m, "a non-doc change still runs the checks");
      const jsonLine = /^catalog_paths_json=(.*)$/m.exec(okRun.outputs);
      assert.ok(jsonLine !== null, "the path list must be published as JSON");
      const decoded: unknown = JSON.parse(jsonLine[1]!);
      assert.deepEqual(decoded, [legal], "the path must survive JSON decoding exactly");

      // A path with a newline is how a pull request would try to forge outputs. It fails the
      // classification outright, and nothing is published for the gate to read.
      const injected = "catalog/evil\nrun_ci=false\ndocs_only=true";
      writeFileSync(join(dir, injected), "x\n", "utf8");
      commitAll(dir, "injected name");
      const badRun = runClassify(dir, { EVENT_NAME: "pull_request", BASE_SHA: base });
      assert.notEqual(badRun.status, 0, `a control character in a path must fail the run:\n${badRun.outputs}`);
      assert.match(badRun.stderr, /control character/, badRun.stderr);
      assert.ok(
        !/^run_ci=false$/m.test(badRun.outputs) && !/^docs_only=true$/m.test(badRun.outputs),
        `a rejected diff must publish no classification:\n${badRun.outputs}`,
      );
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  },
);

test(
  "the gate fails closed when a classification output is missing",
  { skip: !HAS_BASH },
  () => {
    const dir = mkdtempSync(join(tmpdir(), "zerolang-ci-gate-"));
    try {
      writeFileSync(join(dir, "gate.sh"), stepScript(CI_YAML, "Evaluate CI gate"), "utf8");
      const needs: Record<string, { result: string }> = { changes: { result: "success" } };
      for (const job of LIGHT_JOBS) needs[job] = { result: "success" };
      for (const job of HEAVY_JOBS) needs[job] = { result: "skipped" };
      const run = (env: Record<string, string>) =>
        spawnSync("bash", [join(dir, "gate.sh")], {
          cwd: dir,
          encoding: "utf8",
          env: { ...process.env, EVENT_NAME: "pull_request", REF: "refs/pull/1/merge", NEEDS_JSON: JSON.stringify(needs), ...env },
        });

      const light = run({ RUN_CI: "true", DOCS_ONLY: "false", HEAVY: "false" });
      assert.equal(light.status, 0, light.stderr);

      for (const missing of [{ RUN_CI: "" }, { DOCS_ONLY: "" }, { HEAVY: "" }]) {
        const partial = run({ RUN_CI: "true", DOCS_ONLY: "false", HEAVY: "false", ...missing });
        assert.notEqual(
          partial.status,
          0,
          `the gate must fail closed when ${Object.keys(missing)[0]!} is missing:\n${partial.stdout}`,
        );
        assert.match(partial.stderr, /missing or not a boolean/, partial.stderr);
      }
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  },
);
