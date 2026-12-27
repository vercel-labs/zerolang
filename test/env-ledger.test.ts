import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { test } from "node:test";
import { checkEnvLedger } from "../scripts/check-env-ledger.ts";

const ROOT = resolve(import.meta.dirname, "..");

test("check-env-ledger passes cleanly on the repository src/ tree", () => {
  const report = checkEnvLedger(ROOT);
  assert.equal(
    report.ok,
    true,
    `expected 0 env-ledger violations, got:\n${report.violations.map((v) => `${v.where}:${String(v.line)} [${v.rule}] ${v.message}`).join("\n")}`,
  );
  assert.ok(report.filesChecked > 50, `expected > 50 src/ files checked, got ${String(report.filesChecked)}`);
  assert.match(report.envAllowlistSha256, /^sha256:[0-9a-f]{64}$/);

  const cli = spawnSync(process.execPath, [join(ROOT, "scripts", "check-env-ledger.ts"), "--root", ROOT], {
    encoding: "utf8",
  });
  assert.equal(cli.status, 0, cli.stderr);
  assert.match(cli.stdout, /clean/);
});

test("check-env-ledger negative controls fail closed on unlisted and unallowlisted process.env reads", () => {
  const work = mkdtempSync(join(tmpdir(), "zerolang-env-ledger-"));
  try {
    // 1. Unlisted bracket access MUST fail closed.
    const r1Dir = join(work, "unlisted-bracket");
    mkdirSync(join(r1Dir, "src", "verify"), { recursive: true });
    writeFileSync(
      join(r1Dir, "src", "verify", "rogue.ts"),
      'export const x = process.env["ZERO_SECRET_BYPASS"];\n',
      "utf8",
    );
    const r1 = checkEnvLedger(r1Dir);
    assert.equal(r1.ok, false);
    assert.ok(r1.violations.some((v) => v.rule === "unlisted-env-var" && v.message.includes("ZERO_SECRET_BYPASS")));

    // 2. Multi-line unlisted bracket access MUST fail closed.
    const r2Dir = join(work, "unlisted-multiline");
    mkdirSync(join(r2Dir, "src", "verify"), { recursive: true });
    writeFileSync(
      join(r2Dir, "src", "verify", "rogue2.ts"),
      'export const x = process.env[\n  "ZERO_MULTILINE_BYPASS"\n];\n',
      "utf8",
    );
    const r2 = checkEnvLedger(r2Dir);
    assert.equal(r2.ok, false);
    assert.ok(r2.violations.some((v) => v.rule === "unlisted-env-var" && v.line === 1));

    // 3. Unlisted dot access MUST fail closed.
    const r3Dir = join(work, "unlisted-dot");
    mkdirSync(join(r3Dir, "src", "cli"), { recursive: true });
    writeFileSync(
      join(r3Dir, "src", "cli", "rogue-dot.ts"),
      "export const y = process.env.ROGUE_FLAG;\n",
      "utf8",
    );
    const r3 = checkEnvLedger(r3Dir);
    assert.equal(r3.ok, false);
    assert.ok(r3.violations.some((v) => v.rule === "unlisted-env-var" && v.message.includes("ROGUE_FLAG")));

    // 4. Dynamic `process.env[key]` in an unallowlisted file MUST fail closed.
    const r4Dir = join(work, "unallowlisted-dynamic");
    mkdirSync(join(r4Dir, "src", "cli"), { recursive: true });
    writeFileSync(
      join(r4Dir, "src", "cli", "rogue-dyn.ts"),
      "export function getEnv(k: string): string | undefined { return process.env[k]; }\n",
      "utf8",
    );
    const r4 = checkEnvLedger(r4Dir);
    assert.equal(r4.ok, false);
    assert.ok(r4.violations.some((v) => v.rule === "unallowlisted-dynamic-env"));

    // 4b. Computed `process["env"]` and optional-chain `process?.env` accesses MUST fail closed.
    const r4bDir = join(work, "computed-and-optional-chain");
    mkdirSync(join(r4bDir, "src", "cli"), { recursive: true });
    writeFileSync(
      join(r4bDir, "src", "cli", "rogue-chain.ts"),
      [
        'export const a = process["env"].ZERO_UNLISTED_A;',
        'export const b = process?.env.ZERO_UNLISTED_B;',
        'export const c = process?.["env"]?.["ZERO_UNLISTED_C"];',
        'export function d(k: string) { return process["env"][k]; }',
        "",
      ].join("\n"),
      "utf8",
    );
    const r4b = checkEnvLedger(r4bDir);
    assert.equal(r4b.ok, false);
    assert.ok(r4b.violations.some((v) => v.rule === "unlisted-env-var" && v.message.includes("ZERO_UNLISTED_A")));
    assert.ok(r4b.violations.some((v) => v.rule === "unlisted-env-var" && v.message.includes("ZERO_UNLISTED_B")));
    assert.ok(r4b.violations.some((v) => v.rule === "unlisted-env-var" && v.message.includes("ZERO_UNLISTED_C")));
    assert.ok(r4b.violations.some((v) => v.rule === "unallowlisted-dynamic-env"));

    // 5. CLI exits 1 on violation.
    const cliBad = spawnSync(process.execPath, [join(ROOT, "scripts", "check-env-ledger.ts"), "--root", r1Dir], {
      encoding: "utf8",
    });
    assert.equal(cliBad.status, 1);
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
});
