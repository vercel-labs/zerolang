/**
 * Checked-in `exceptions.json` positive and negative fixture suite.
 *
 * Exercises `zero verify --project --full` and `zero audit --project` on every
 * fixture directory under `test/fixtures/exceptions/` on both Node and `dist/zero`.
 */
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import { parseHexInput } from "../src/verify/parse-hex.ts";
import { ROOT, runCli } from "./harness.ts";

type ExpectedFixture = {
  with_source: boolean;
  verify: {
    status: number;
    ok: boolean;
    code: string;
    waived_by: string | null;
    waivers: string[] | null;
  };
  audit: {
    status: number;
    ok: boolean;
    code: string;
    total_exceptions: number;
  };
};

const FIXTURES_DIR = join(ROOT, "test", "fixtures", "exceptions");

test("all checked-in exceptions.json fixtures match pinned verify and audit verdicts", () => {
  const dirs = readdirSync(FIXTURES_DIR)
    .filter((name) => statSync(join(FIXTURES_DIR, name)).isDirectory())
    .sort();
  assert.ok(dirs.length >= 13, `expected at least 13 exception fixtures, found ${String(dirs.length)}`);

  const tmp = mkdtempSync(join(tmpdir(), "zl-ex-fixtures-"));
  try {
    for (const name of dirs) {
      const fixDir = join(FIXTURES_DIR, name);
      const hexText = readFileSync(join(fixDir, "code.hex"), "utf8");
      const parsed = parseHexInput(hexText);
      assert.equal(parsed.ok, true, `${name}: code.hex failed to parse`);
      if (!parsed.ok) continue;

      const expected = JSON.parse(readFileSync(join(fixDir, "expected.json"), "utf8")) as ExpectedFixture;
      const pdir = join(tmp, name);
      mkdirSync(join(pdir, "tests"), { recursive: true });
      writeFileSync(join(pdir, "app"), Buffer.from(parsed.bytes));
      writeFileSync(join(pdir, "intent.md"), `# ${name}\n`);
      writeFileSync(join(pdir, "tests", "public.json"), '{"cases":[]}\n');
      writeFileSync(join(pdir, "project.json"), readFileSync(join(fixDir, "project.json"), "utf8"));
      writeFileSync(join(pdir, "exceptions.json"), readFileSync(join(fixDir, "exceptions.json"), "utf8"));
      const srcPath = join(pdir, "code.hex");
      writeFileSync(srcPath, hexText);

      const verifyArgs = ["verify", "--project", pdir, "--full"];
      const auditArgs = ["audit", "--project", pdir];
      if (expected.with_source) {
        verifyArgs.push("--source", srcPath, "--range", "r0");
        auditArgs.push("--source", srcPath, "--range", "r0");
      }

      const vRes = runCli(verifyArgs);
      assert.equal(vRes.status, expected.verify.status, `${name} verify status mismatch: ${vRes.stdout}${vRes.stderr}`);
      const vJson = JSON.parse(vRes.stdout) as {
        ok: boolean;
        code: string;
        ranges?: { waived_by: string | null; waivers?: string[] }[];
      };
      assert.equal(vJson.ok, expected.verify.ok, `${name} verify ok mismatch`);
      assert.equal(vJson.code, expected.verify.code, `${name} verify code mismatch`);
      assert.equal(vJson.ranges?.[0]?.waived_by ?? null, expected.verify.waived_by, `${name} verify waived_by mismatch`);
      assert.deepEqual(vJson.ranges?.[0]?.waivers ?? null, expected.verify.waivers, `${name} verify waivers mismatch`);

      const aRes = runCli(auditArgs);
      assert.equal(aRes.status, expected.audit.status, `${name} audit status mismatch: ${aRes.stdout}${aRes.stderr}`);
      const aJson = JSON.parse(aRes.stdout) as { ok: boolean; code: string; total_exceptions: number };
      assert.equal(aJson.ok, expected.audit.ok, `${name} audit ok mismatch`);
      assert.equal(aJson.code, expected.audit.code, `${name} audit code mismatch`);
      assert.equal(aJson.total_exceptions, expected.audit.total_exceptions, `${name} audit total_exceptions mismatch`);
    }
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});
