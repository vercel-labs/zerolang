import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { test } from "node:test";
import { checkPolicySinks } from "../scripts/check-policy-sinks.ts";

const ROOT = resolve(import.meta.dirname, "..");

test("check-policy-sinks passes cleanly on the repository src/ tree", () => {
  const report = checkPolicySinks(ROOT);
  assert.equal(
    report.ok,
    true,
    `expected 0 policy-sink violations, got:\n${report.violations.map((v) => `${v.where}: [${v.rule}] ${v.message}`).join("\n")}`,
  );
  assert.ok(report.filesChecked > 50, `expected > 50 src/ files checked, got ${String(report.filesChecked)}`);

  const cli = spawnSync(process.execPath, [join(ROOT, "scripts", "check-policy-sinks.ts"), "--root", ROOT], {
    encoding: "utf8",
  });
  assert.equal(cli.status, 0, cli.stderr);
  assert.match(cli.stdout, /clean/);
});

test("check-policy-sinks negative controls fail closed on fail-open defaults and unallowlisted sinks", () => {
  const work = mkdtempSync(join(tmpdir(), "zerolang-policy-sinks-"));
  try {
    // 1. Fail-open verdict default (`?? "PROVED"`) even inside an allowlisted file MUST fail.
    const root1 = join(work, "fail-open-default");
    mkdirSync(join(root1, "src", "experimental", "prove"), { recursive: true });
    writeFileSync(
      join(root1, "src", "experimental", "prove", "lsp-bridge.ts"),
      'export function parseVerdict(raw: string | null): string { return raw ?? "PROVED"; }\n',
      "utf8",
    );
    const r1 = checkPolicySinks(root1);
    assert.equal(r1.ok, false, "must reject fail-open ?? \"PROVED\" default");
    assert.ok(r1.violations.some((v) => v.rule === "fail-open-verdict-default"));

    // 1b. Multi-line fail-open fallback (`raw ??\n  "PROVED"`) MUST also fail.
    const root1b = join(work, "fail-open-multiline");
    mkdirSync(join(root1b, "src", "experimental", "prove"), { recursive: true });
    writeFileSync(
      join(root1b, "src", "experimental", "prove", "lsp-bridge.ts"),
      'export function parseVerdict(raw: string | null): string {\n  return raw ??\n    "PROVED";\n}\n',
      "utf8",
    );
    const r1b = checkPolicySinks(root1b);
    assert.equal(r1b.ok, false, "must reject multi-line fail-open ?? \"PROVED\" default");
    assert.ok(r1b.violations.some((v) => v.rule === "fail-open-verdict-default" && v.line === 2));

    // 2. Fail-open `|| "verified"` default MUST fail.
    const root2 = join(work, "fail-open-verified");
    mkdirSync(join(root2, "src", "verify"), { recursive: true });
    writeFileSync(
      join(root2, "src", "verify", "project-verify.ts"),
      'export function getCode(c: string): string { return c || "verified"; }\n',
      "utf8",
    );
    const r2 = checkPolicySinks(root2);
    assert.equal(r2.ok, false, "must reject fail-open || \"verified\" default");
    assert.ok(r2.violations.some((v) => v.rule === "fail-open-verdict-default"));

    // 3. Unallowlisted module checking `"PROVED"` MUST fail.
    const root3 = join(work, "rogue-verdict-sink");
    mkdirSync(join(root3, "src", "mcp"), { recursive: true });
    writeFileSync(
      join(root3, "src", "mcp", "rogue.ts"),
      'export function isProved(v: string): boolean { return v === "PROVED"; }\n',
      "utf8",
    );
    const r3 = checkPolicySinks(root3);
    assert.equal(r3.ok, false, "must reject unallowlisted module referencing PROVED verdict");
    assert.ok(r3.violations.some((v) => v.rule === "unallowlisted-verdict-sink"));

    // 4. Unallowlisted module calling `verifyProofReceipt` or `verifyProofReceiptFile` MUST fail.
    const root4 = join(work, "rogue-seal-sink");
    mkdirSync(join(root4, "src", "cli"), { recursive: true });
    writeFileSync(
      join(root4, "src", "cli", "rogue-seal.ts"),
      'export function check(x: unknown): unknown { return verifyProofReceiptFile(x); }\n',
      "utf8",
    );
    const r4 = checkPolicySinks(root4);
    assert.equal(r4.ok, false, "must reject unallowlisted module calling verifyProofReceiptFile");
    assert.ok(r4.violations.some((v) => v.rule === "unallowlisted-seal-sink"));

    // 5. Unallowlisted module touching `receipt_shortcut` MUST fail.
    const root5 = join(work, "rogue-shortcut");
    mkdirSync(join(root5, "src", "host"), { recursive: true });
    writeFileSync(
      join(root5, "src", "host", "rogue.ts"),
      'export const mode = "receipt_shortcut";\n',
      "utf8",
    );
    const r5 = checkPolicySinks(root5);
    assert.equal(r5.ok, false, "must reject unallowlisted module touching receipt_shortcut");
    assert.ok(r5.violations.some((v) => v.rule === "unallowlisted-shortcut-sink"));

    // CLI exits 1 on violation.
    const cliBad = spawnSync(process.execPath, [join(ROOT, "scripts", "check-policy-sinks.ts"), "--root", root1], {
      encoding: "utf8",
    });
    assert.equal(cliBad.status, 1);
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
});
