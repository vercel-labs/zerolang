import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import { checkDecoderIndependence } from "../scripts/check-decoder-independence.ts";

const REPO_ROOT = join(import.meta.dirname, "..");

test("check-decoder-independence passes cleanly on repository decoders and third-decoder comparators", () => {
  const report = checkDecoderIndependence(REPO_ROOT);
  assert.equal(report.ok, true, JSON.stringify(report.violations));
  assert.ok(report.filesScanned >= 6);

  const cli = spawnSync(process.execPath, ["scripts/check-decoder-independence.ts"], {
    cwd: REPO_ROOT,
    encoding: "utf8",
  });
  assert.equal(cli.status, 0, cli.stdout + cli.stderr);
});

test("check-decoder-independence negative controls catch decode<->oracle coupling and third-decoder cross-check imports", () => {
  const work = mkdtempSync(join(tmpdir(), "zerolang-dec-indep-"));
  try {
    mkdirSync(join(work, "src/verify"), { recursive: true });
    mkdirSync(join(work, "scripts/third-decoder"), { recursive: true });
    mkdirSync(join(work, "scripts/arm64-third-decoder"), { recursive: true });

    writeFileSync(join(work, "src/verify/decode-x64.ts"), 'import { decodeWithOracle } from "./oracle-x64.ts";\n', "utf8");
    writeFileSync(join(work, "src/verify/oracle-x64.ts"), 'import { decodeLeaf } from "./decode-x64.ts";\n', "utf8");
    writeFileSync(
      join(work, "scripts/third-decoder/compare.ts"),
      'import { classOfMnemonic } from "../../src/verify/cross-check.ts";\n',
      "utf8",
    );
    writeFileSync(
      join(work, "scripts/arm64-third-decoder/compare.ts"),
      'import { classOfArm64Mnemonic } from "../../src/verify/cross-check-arm64.ts";\n',
      "utf8",
    );
    writeFileSync(
      join(work, "src/verify/spec-second-checker.ts"),
      'import { decodeLeaf } from "./decode-x64.ts";\nimport { verifyLeaf } from "./index.ts";\n',
      "utf8",
    );

    const report = checkDecoderIndependence(work);
    assert.equal(report.ok, false);
    assert.equal(report.violations.length, 6);
    assert.ok(report.violations.some((v) => v.rule === "decode-imports-oracle"));
    assert.ok(report.violations.some((v) => v.rule === "oracle-imports-decode"));
    assert.equal(report.violations.filter((v) => v.rule === "third-decoder-imports-crosscheck").length, 2);
    assert.equal(report.violations.filter((v) => v.rule === "second-checker-imports-primary").length, 2);
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
});
