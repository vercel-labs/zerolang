import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import { parseHexInput } from "../src/verify/parse-hex.ts";
import { ROOT, runCli } from "./harness.ts";

function buildFixtureProject(tmp: string, fixtureName: string): { pdir: string; srcPath: string } {
  const fixDir = join(ROOT, "test", "fixtures", "exceptions", fixtureName);
  const hexText = readFileSync(join(fixDir, "code.hex"), "utf8");
  const parsed = parseHexInput(hexText);
  assert.equal(parsed.ok, true);
  if (!parsed.ok) throw new Error("unreachable");
  const pdir = join(tmp, fixtureName);
  mkdirSync(join(pdir, "tests"), { recursive: true });
  writeFileSync(join(pdir, "app"), Buffer.from(parsed.bytes));
  writeFileSync(join(pdir, "intent.md"), `# ${fixtureName}\n`);
  writeFileSync(join(pdir, "tests", "public.json"), '{"cases":[]}\n');
  writeFileSync(join(pdir, "project.json"), readFileSync(join(fixDir, "project.json"), "utf8"));
  writeFileSync(join(pdir, "exceptions.json"), readFileSync(join(fixDir, "exceptions.json"), "utf8"));
  const srcPath = join(pdir, "code.hex");
  writeFileSync(srcPath, hexText);
  return { pdir, srcPath };
}

test("verify --project downgrades top-level code and verdict when exceptions.json waivers were applied", () => {
  const tmp = mkdtempSync(join(tmpdir(), "zerolang-waived-verdict-"));
  try {
    // 1. Waived project fixture: MUST NOT emit bare code="verified".
    const waived = buildFixtureProject(tmp, "valid-mem-bounds");
    const vWaived = runCli(["verify", "--project", waived.pdir, "--full", "--source", waived.srcPath, "--range", "r0"]);
    assert.equal(vWaived.status, 0, vWaived.stdout + vWaived.stderr);
    const jw = JSON.parse(vWaived.stdout) as Record<string, unknown>;
    assert.equal(jw["ok"], true);
    assert.equal(jw["code"], "verified-with-waivers", "waived project must not emit bare code='verified'");
    assert.equal(jw["verdict"], "verified_with_waivers", "waived project must emit verdict='verified_with_waivers'");
    assert.equal(jw["waived_ranges"], 1);

    // 2. Clean unwaived project: emits code="verified", verdict="verified", waived_ranges=0.
    const clean = buildFixtureProject(tmp, "valid-empty");
    const vClean = runCli(["verify", "--project", clean.pdir, "--full", "--source", clean.srcPath, "--range", "r0"]);
    assert.equal(vClean.status, 0, vClean.stdout + vClean.stderr);
    const jc = JSON.parse(vClean.stdout) as Record<string, unknown>;
    assert.equal(jc["ok"], true);
    assert.equal(jc["code"], "verified");
    assert.equal(jc["verdict"], "verified");
    assert.equal(jc["waived_ranges"], 0);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});
