import assert from "node:assert/strict";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import { buildProofAssumptionLedger } from "../../src/experimental/prove/attestation.ts";
import { validateProveReportV2 } from "../../src/experimental/prove/schema.ts";
import { runCli } from "../harness.ts";

type LedgerEntry = {
  id: string;
  category: string;
  attested: boolean;
  summary: string;
};

test("CLI: side-channel receipt emits sealed assumption_ledger and verify-receipt rejects tampered assumptions", () => {
  const tmpDir = mkdtempSync(join(tmpdir(), "zerolang-assump-ledger-"));
  try {
    const routine = "catalog/crypto/x86_64/ct_is_zero@0.0.0";
    const res = runCli([
      "--experimental=prove", "prove",
      "--dir", routine,
      "--mode", "side-channel",
      "--solver", "z3",
    ]);
    assert.equal(res.status, 0, res.stdout + res.stderr);
    const rec = JSON.parse(res.stdout) as Record<string, unknown>;
    assert.ok(Array.isArray(rec.assumption_ledger), "receipt must emit assumption_ledger array");
    const ledger = rec.assumption_ledger as LedgerEntry[];
    assert.ok(
      ledger.some((e) => e.id === "speculation_unmodeled" && e.category === "model_exclusion" && e.attested === false),
      "receipt must surface speculation_unmodeled (model_exclusion)",
    );
    assert.ok(
      ledger.some((e) => e.id === "cpu_timing_mode_unattested" && e.category === "hardware_timing" && e.attested === false),
      "side-channel receipt must surface cpu_timing_mode_unattested (hardware_timing)",
    );

    const vSchema = validateProveReportV2(res.stdout);
    assert.equal(vSchema.ok, true, vSchema.ok ? "" : vSchema.message);

    // Positive: verify-receipt accepts the sealed receipt intact.
    const recPath = join(tmpDir, "sc.receipt.json");
    writeFileSync(recPath, res.stdout, "utf8");
    const okVerify = runCli([
      "--experimental=prove", "verify-receipt",
      "--receipt", recPath,
      "--dir", routine,
    ]);
    assert.equal(okVerify.status, 0, okVerify.stdout + okVerify.stderr);

    // Negative 1: tampering an assumption (`attested: false` -> `true`) MUST fail verify-receipt seal check.
    const tampered = JSON.parse(res.stdout) as Record<string, unknown>;
    const tamperedLedger = (tampered.assumption_ledger as LedgerEntry[]).map((e) => ({ ...e, attested: true }));
    tampered.assumption_ledger = tamperedLedger;
    const tamperedPath = join(tmpDir, "tampered.receipt.json");
    writeFileSync(tamperedPath, JSON.stringify(tampered), "utf8");
    const badVerify = runCli([
      "--experimental=prove", "verify-receipt",
      "--receipt", tamperedPath,
      "--dir", routine,
    ]);
    assert.notEqual(badVerify.status, 0, "tampered assumption_ledger must fail verify-receipt");

    // Negative 2: invalid assumption category MUST fail schema validation fail-closed.
    const badCat = JSON.parse(res.stdout) as Record<string, unknown>;
    badCat.assumption_ledger = [
      { id: "bogus", category: "unknown_category", attested: false, summary: "invalid" },
    ];
    const vBad = validateProveReportV2(JSON.stringify(badCat));
    assert.equal(vBad.ok, false, "unknown assumption_ledger category must fail schema validation");
  } finally {
    rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("CLI: wasm32 --solver none receipt emits platform assumption_ledger entries", () => {
  const res = runCli([
    "--experimental=prove", "prove",
    "--target", "wasm32",
    "--dir", "catalog/wasm/wasm32/is_leap_year@0.0.0",
    "--func", "0",
    "--solver", "none",
  ]);
  assert.equal(res.status, 1, res.stdout + res.stderr); // --solver none emits EMITTED receipt with exit 1
  const rec = JSON.parse(res.stdout) as Record<string, unknown>;
  assert.ok(Array.isArray(rec.assumption_ledger), "wasm32 receipt must emit assumption_ledger");
  const ledger = rec.assumption_ledger as LedgerEntry[];
  assert.ok(
    ledger.some((e) => e.id === "wasm_host_jit_unverified" && e.category === "platform" && e.attested === false),
    "wasm32 receipt must surface wasm_host_jit_unverified (platform)",
  );
  assert.ok(
    ledger.some((e) => e.id === "speculation_unmodeled" && e.category === "model_exclusion" && e.attested === false),
    "wasm32 receipt must surface speculation_unmodeled (model_exclusion)",
  );
  const vSchema = validateProveReportV2(res.stdout);
  assert.equal(vSchema.ok, true, vSchema.ok ? "" : vSchema.message);
});

test("buildProofAssumptionLedger covers all 4 categories (model_exclusion, platform, hardware_timing, fp_env)", () => {
  const fullWasmThreadsFp = buildProofAssumptionLedger({
    target: "wasm32-threads",
    sideChannelChecked: true,
    fpModel: "ieee",
  });
  const cats = new Set(fullWasmThreadsFp.map((e) => e.category));
  assert.deepEqual(
    [...cats].sort(),
    ["fp_env", "hardware_timing", "model_exclusion", "platform"],
  );
  const ids = new Set(fullWasmThreadsFp.map((e) => e.id));
  assert.equal(ids.has("speculation_unmodeled"), true);
  assert.equal(ids.has("wasm_host_jit_unverified"), true);
  assert.equal(ids.has("wasm_host_memory_model_unverified"), true);
  assert.equal(ids.has("wasm_host_jit_erasure_unverified"), true);
  assert.equal(ids.has("fp_env_default_rne_unattested"), true);
});
