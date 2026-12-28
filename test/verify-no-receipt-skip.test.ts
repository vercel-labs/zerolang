import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import { digestBuffer, digestText, sealReceipt, RECEIPT_SCHEMA, type Receipt } from "../src/receipt/receipt.ts";
import { inspectImageEnvelope } from "../src/verify/elf.ts";
import { verifyProject } from "../src/verify/project-verify.ts";
import { runEvaluator } from "../src/evaluator.ts";
import { KEY_FILE, packageJson, runCli } from "./harness.ts";

function parseJson(result: { stdout: string; stderr: string }): Record<string, unknown> {
  return JSON.parse(result.stdout) as Record<string, unknown>;
}

/**
 * The version the evaluator reports, read from the evaluator itself: `authenticatedRangeRecords`
 * compares a receipt's `verifier.version` against it before any range is skipped.
 */
function evaluatorVersion(): string {
  const origOut = process.stdout.write.bind(process.stdout);
  let out = "";
  process.stdout.write = ((chunk: string | Uint8Array): boolean => {
    out += typeof chunk === "string" ? chunk : Buffer.from(chunk).toString("utf8");
    return true;
  }) as typeof process.stdout.write;
  let status = -1;
  try {
    status = runEvaluator([process.execPath, "src/cli.ts", "--version", "--json"]);
  } finally {
    process.stdout.write = origOut;
  }
  assert.equal(status, 0);
  return (JSON.parse(out) as { version: string }).version;
}

/**
 * Negative control for default project verification: a locally sealed receipt covering
 * an out-of-bounds memory read must never allow default `zero verify --project` to skip
 * range verification.
 */
test("default zero verify --project rejects an out-of-bounds range even with a locally sealed receipt", () => {
  const dir = mkdtempSync(join(tmpdir(), "zerolang-no-receipt-skip-"));
  try {
    const projDir = join(dir, "proj");
    const created = runCli(["new", projDir, "--template", "elf64-pie"]);
    assert.equal(created.status, 0, created.stdout + created.stderr);

    const appPath = join(projDir, "app");
    const projJsonPath = join(projDir, "project.json");
    const intentText = readFileSync(join(projDir, "intent.md"), "utf8");
    const testsText = readFileSync(join(projDir, "tests", "public.json"), "utf8");
    const projJson = JSON.parse(readFileSync(projJsonPath, "utf8")) as {
      target: string;
      abi: string;
      ranges: { range_id: string; file_offset: number; capacity: number; used_length: number; allowed_edges: number[] }[];
    };
    const range = projJson.ranges[0]!;

    // Overwrite leaf_main with `mov rax, [rdi + 0x100000]; ret` (out-of-bounds read).
    const oobBytes = [0x48, 0x8b, 0x87, 0x00, 0x00, 0x10, 0x00, 0xc3];
    const appBuf = Buffer.from(readFileSync(appPath));
    for (let i = 0; i < oobBytes.length; i++) {
      appBuf[range.file_offset + i] = oobBytes[i]!;
    }
    for (let i = oobBytes.length; i < range.capacity; i++) {
      appBuf[range.file_offset + i] = 0xcc;
    }
    writeFileSync(appPath, appBuf);
    range.used_length = oobBytes.length;
    writeFileSync(projJsonPath, JSON.stringify(projJson, null, 2) + "\n");

    // Re-seal a matching revision receipt using the same local evaluator key.
    const localKey = readFileSync(KEY_FILE, "utf8").trim();
    const envCheck = inspectImageEnvelope(Array.from(appBuf));
    assert.equal(envCheck.kind, "pinned");
    assert.equal(envCheck.ok, true);
    const appDigest = digestBuffer(appBuf);
    const revId = appDigest.replace("sha256:", "");
    const revDir = join(projDir, "revisions", revId);
    mkdirSync(join(revDir, "tests"), { recursive: true });
    writeFileSync(join(revDir, "app"), appBuf);
    writeFileSync(join(revDir, "intent.md"), intentText);
    writeFileSync(join(revDir, "tests", "public.json"), testsText);

    const receipt: Receipt = {
      schema: RECEIPT_SCHEMA,
      app_digest: appDigest,
      intent_digest: digestText(intentText),
      tests_digest: digestText(testsText),
      parent_digest: null,
      verifier: { name: "zero", version: "0.18.1", profile: "zerolang-leaf-v1" },
      target: projJson.target,
      abi: projJson.abi,
      envelope_digest: envCheck.digest,
      results: { public: [], hidden: [] },
      ranges: [
        {
          range_id: range.range_id,
          file_offset: range.file_offset,
          image_relative_va: range.file_offset,
          capacity: range.capacity,
          used_length: range.used_length,
          digest: digestBuffer(appBuf.subarray(range.file_offset, range.file_offset + range.used_length)),
          allowed_edges: range.allowed_edges,
        },
      ],
    };
    writeFileSync(join(revDir, "receipt.json"), JSON.stringify(sealReceipt(receipt, localKey), null, 2) + "\n");
    writeFileSync(
      join(projDir, "current.json"),
      JSON.stringify({ schema: "zerolang-current-v1", digest: appDigest }, null, 2) + "\n",
    );

    // Default `zero verify --project` must verify fresh and refuse the out-of-bounds read.
    const verified = runCli(["verify", "--project", projDir]);
    assert.equal(verified.status, 1, `expected refusal, got stdout=${verified.stdout}`);
    assert.equal(parseJson(verified).code, "illegal-memory-access");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("default zero verify --project verifies ranges fresh and requires --trust-local-receipt for shortcut", () => {
  const dir = mkdtempSync(join(tmpdir(), "zerolang-fresh-verify-"));
  try {
    const projDir = join(dir, "proj");
    assert.equal(runCli(["new", projDir, "--template", "elf64-pie-cet"]).status, 0);

    // Default verify checks every range fresh.
    const defRes = runCli(["verify", "--project", projDir, "--require-guard-gaps", "--cet", "required"]);
    assert.equal(defRes.status, 0, defRes.stdout + defRes.stderr);
    const defJson = parseJson(defRes);
    assert.equal(defJson.ok, true);
    assert.equal(defJson.cached_ranges, 0);
    assert.equal(defJson.verified_ranges, 1);

    // Explicit --trust-local-receipt opts into the local receipt shortcut and labels it.
    const optIn = runCli([
      "verify", "--project", projDir, "--require-guard-gaps", "--cet", "required", "--trust-local-receipt",
    ]);
    assert.equal(optIn.status, 0, optIn.stdout + optIn.stderr);
    const optJson = parseJson(optIn);
    assert.equal(optJson.ok, true);
    assert.equal(optJson.cached_ranges, 1);
    assert.equal(optJson.verified_ranges, 0);
    assert.equal(optJson.receipt_shortcut, "local_self_signed");

    // --full overrides --trust-local-receipt.
    const fullRes = runCli([
      "verify", "--project", projDir, "--require-guard-gaps", "--cet", "required", "--trust-local-receipt", "--full",
    ]);
    assert.equal(fullRes.status, 0, fullRes.stdout + fullRes.stderr);
    assert.equal(parseJson(fullRes).cached_ranges, 0);
    assert.equal(parseJson(fullRes).verified_ranges, 1);

    // Build fingerprint mismatch invalidates the shortcut even with trustLocalReceipt: true.
    const fpMismatch = verifyProject({
      projectDir: projDir,
      verifierVersion: "0.18.1",
      trustLocalReceipt: true,
      buildFingerprint: "fp-different-build",
    });
    assert.equal(fpMismatch.ok, true);
    assert.equal(fpMismatch.cached_ranges, 0);
    assert.equal(fpMismatch.verified_ranges, 1);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

/**
 * The evaluator's own version is what a receipt records (`zero verify` passes it as
 * `verifierVersion`), and `authenticatedRangeRecords` skips a range only when the receipt's
 * `verifier.version` equals it. An evaluator that reported another version would stop reusing
 * the receipts this CLI publishes, so `--trust-local-receipt` would silently verify every range
 * fresh.
 */
test("the evaluator reports the version this CLI records, so --trust-local-receipt keeps its shortcut", () => {
  assert.equal(evaluatorVersion(), packageJson().version);
  const dir = mkdtempSync(join(tmpdir(), "zerolang-version-receipt-"));
  try {
    const projDir = join(dir, "proj");
    assert.equal(runCli(["new", projDir, "--template", "elf64-pie"]).status, 0);
    const optIn = runCli(["verify", "--project", projDir, "--trust-local-receipt"]);
    assert.equal(optIn.status, 0, optIn.stdout + optIn.stderr);
    const optJson = parseJson(optIn);
    assert.equal(optJson.receipt_shortcut, "local_self_signed");
    assert.equal(optJson.cached_ranges, 1);
    assert.equal(optJson.verified_ranges, 0);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
