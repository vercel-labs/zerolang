/**
 * Focused Roadmap v3 Section 2 Step 3 tests for `zero --experimental=prove verify-receipt`:
 *  1. Live sealed `zerolang-proof-receipt-v2` produced by `zero --experimental=prove prove` verifies
 *     cleanly against its HMAC evaluator key and bound `code.hex` / `spec.json` / `proof.json`.
 *  2. Fail-closed mutation suite (exit 1 on EVERY single-byte tamper):
 *     - 1-byte mutation in `code.hex` (`verify-receipt-image-mismatch` / `verify-receipt-code-mismatch`)
 *     - 1-byte mutation in another routine / callee byte of a linked `.hex` image (`verify-receipt-image-mismatch`)
 *     - 1-byte mutation in `spec.json` (`verify-receipt-spec-mismatch`)
 *     - 1-byte mutation in `proof.json` (`verify-receipt-hints-mismatch`)
 *     - omitted `--hints` when receipt binds `hints_sha256` (`verify-receipt-missing-hints`)
 *     - tampered receipt field or wrong HMAC key (`verify-receipt-bad-seal`)
 *     - `--smt-only` receipt (`verify-receipt-smt-only`)
 *     - symlinked receipt or artifact file refused fail-closed (`verify-receipt-io`)
 *     - missing evaluator key fails closed (`verify-receipt-key-missing`) and writes 0 bytes to disk.
 *  3. Supports `ZERO_BIN` so `test:prove:strict` verifies compiled `dist/zero` directly.
 */
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { copyFileSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { test } from "node:test";

import { ROOT } from "../harness.ts";
import { computeProofReceiptSeal, type ProofSealPayload } from "../../src/experimental/prove/attestation.ts";
import { validateProveReportV2 } from "../../src/experimental/prove/index.ts";

const FIXTURES = join(ROOT, "test/experimental/fixtures/prove");
const HAS_Z3 = spawnSync("z3", ["--version"], { encoding: "utf8" }).status === 0;
const REQUIRE_Z3 = process.env["ZERO_REQUIRE_Z3"] === "1";

function runZeroCli(args: readonly string[], envExtra?: Record<string, string>, timeoutMs = 30_000) {
  const env = envExtra !== undefined ? { ...process.env, ...envExtra } : process.env;
  const zeroBin = process.env["ZERO_BIN"];
  if (zeroBin !== undefined && zeroBin.length > 0) {
    return spawnSync(resolve(ROOT, zeroBin), args, { cwd: ROOT, encoding: "utf8", env, timeout: timeoutMs });
  }
  return spawnSync(process.execPath, ["src/cli.ts", ...args], { cwd: ROOT, encoding: "utf8", env, timeout: timeoutMs });
}

test(
  "verify-receipt verifies a live sealed proof receipt and fails closed on any 1-byte code, callee, spec, hints, or seal mutation",
  { skip: !HAS_Z3 && !REQUIRE_Z3 },
  () => {
    if (!HAS_Z3) assert.fail("ZERO_REQUIRE_Z3=1 is set but z3 is missing");

    const tmpDir = mkdtempSync(join(tmpdir(), "zl-verify-receipt-"));
    const tmpHome = mkdtempSync(join(tmpdir(), "zl-verify-receipt-home-"));
    const emptyHome = mkdtempSync(join(tmpdir(), "zl-verify-receipt-emptyhome-"));
    try {
      const hexPath = join(tmpDir, "word.hex");
      const specPath = join(tmpDir, "word.spec.json");
      const hintsPath = join(tmpDir, "word.proof.json");
      const receiptPath = join(tmpDir, "word.receipt.json");

      copyFileSync(join(FIXTURES, "0grep-is_ascii_word_byte.hex"), hexPath);
      copyFileSync(join(FIXTURES, "0grep-is_ascii_word_byte.spec.json"), specPath);
      copyFileSync(join(FIXTURES, "0grep-is_ascii_word_byte.x86_64.proof.json"), hintsPath);

      const envWithKey = {
        ZEROLANG_KEY_FILE: join(tmpHome, "evaluator.key"),
      };

      // 1. Produce a genuine sealed zerolang-proof-receipt-v2 via live Z3
      const proveRes = runZeroCli(
        [
          "--experimental=prove",
          "prove",
          "--target=linux-x86_64",
          "--hex=" + hexPath,
          "--spec=" + specPath,
          "--hints=" + hintsPath,
          "--solver=z3",
          "--no-cache",
        ],
        envWithKey,
      );
      assert.equal(proveRes.status, 0, proveRes.stdout + proveRes.stderr);
      writeFileSync(receiptPath, proveRes.stdout, "utf8");

      // 2. Positive check: untouched receipt + artifacts pass verification with seal_verified: true
      const okRes = runZeroCli(
        [
          "--experimental=prove",
          "verify-receipt",
          "--receipt=" + receiptPath,
          "--hex=" + hexPath,
          "--spec=" + specPath,
          "--hints=" + hintsPath,
        ],
        envWithKey,
      );
      assert.equal(okRes.status, 0, okRes.stdout + okRes.stderr);
      const jOk = JSON.parse(okRes.stdout) as { ok: boolean; seal_verified: boolean; verdict: string };
      assert.equal(jOk.ok, true);
      assert.equal(jOk.seal_verified, true);
      assert.equal(jOk.verdict, "PROVED");

      // 3. Negative: 1-byte mutation in code.hex fails closed
      const badHexPath = join(tmpDir, "word-mut.hex");
      const origHex = readFileSync(hexPath, "utf8");
      writeFileSync(badHexPath, origHex + "\n90\n", "utf8");
      const rBadHex = runZeroCli(
        [
          "--experimental=prove",
          "verify-receipt",
          "--receipt=" + receiptPath,
          "--hex=" + badHexPath,
          "--spec=" + specPath,
          "--hints=" + hintsPath,
        ],
        envWithKey,
      );
      assert.equal(rBadHex.status, 1);
      assert.equal((JSON.parse(rBadHex.stdout) as { code: string }).code, "verify-receipt-image-mismatch");

      // 4. Negative: 1-byte mutation in spec.json fails closed
      const badSpecPath = join(tmpDir, "word-mut.spec.json");
      writeFileSync(badSpecPath, readFileSync(specPath, "utf8") + " ", "utf8");
      const rBadSpec = runZeroCli(
        [
          "--experimental=prove",
          "verify-receipt",
          "--receipt=" + receiptPath,
          "--hex=" + hexPath,
          "--spec=" + badSpecPath,
          "--hints=" + hintsPath,
        ],
        envWithKey,
      );
      assert.equal(rBadSpec.status, 1);
      assert.equal((JSON.parse(rBadSpec.stdout) as { code: string }).code, "verify-receipt-spec-mismatch");

      // 5. Negative: 1-byte mutation in proof.json fails closed
      const badHintsPath = join(tmpDir, "word-mut.proof.json");
      writeFileSync(badHintsPath, readFileSync(hintsPath, "utf8") + " ", "utf8");
      const rBadHints = runZeroCli(
        [
          "--experimental=prove",
          "verify-receipt",
          "--receipt=" + receiptPath,
          "--hex=" + hexPath,
          "--spec=" + specPath,
          "--hints=" + badHintsPath,
        ],
        envWithKey,
      );
      assert.equal(rBadHints.status, 1);
      assert.equal((JSON.parse(rBadHints.stdout) as { code: string }).code, "verify-receipt-hints-mismatch");

      // 6. Negative: omitting --hints when receipt binds hints_sha256 fails closed
      const rNoHints = runZeroCli(
        [
          "--experimental=prove",
          "verify-receipt",
          "--receipt=" + receiptPath,
          "--hex=" + hexPath,
          "--spec=" + specPath,
        ],
        envWithKey,
      );
      assert.equal(rNoHints.status, 1);
      assert.equal((JSON.parse(rNoHints.stdout) as { code: string }).code, "verify-receipt-missing-hints");

      // 7. Negative: tampering with receipt field or wrong --key fails HMAC seal verification
      const wrongKeyPath = join(tmpDir, "wrong.key");
      writeFileSync(wrongKeyPath, "0".repeat(64) + "\n", "utf8");
      const rWrongKey = runZeroCli(
        [
          "--experimental=prove",
          "verify-receipt",
          "--receipt=" + receiptPath,
          "--hex=" + hexPath,
          "--spec=" + specPath,
          "--hints=" + hintsPath,
          "--key=" + wrongKeyPath,
        ],
        envWithKey,
      );
      assert.equal(rWrongKey.status, 1);
      assert.equal((JSON.parse(rWrongKey.stdout) as { code: string }).code, "verify-receipt-bad-seal");

      const tamperedReceipt = JSON.parse(proveRes.stdout) as Record<string, unknown>;
      tamperedReceipt["solver_trusted"] = true;
      const tamperedPath = join(tmpDir, "tampered.receipt.json");
      writeFileSync(tamperedPath, JSON.stringify(tamperedReceipt), "utf8");
      const rTampered = runZeroCli(
        [
          "--experimental=prove",
          "verify-receipt",
          "--receipt=" + tamperedPath,
          "--hex=" + hexPath,
          "--spec=" + specPath,
          "--hints=" + hintsPath,
        ],
        envWithKey,
      );
      assert.equal(rTampered.status, 1);
      assert.equal((JSON.parse(rTampered.stdout) as { code: string }).code, "verify-receipt-bad-seal");

      // 8. Negative: --smt-only receipt is always refused fail-closed
      const smtOnlyReceipt = JSON.parse(proveRes.stdout) as Record<string, unknown>;
      smtOnlyReceipt["profile"] = "smt-only";
      const smtOnlyPath = join(tmpDir, "smtonly.receipt.json");
      writeFileSync(smtOnlyPath, JSON.stringify(smtOnlyReceipt), "utf8");
      const rSmtOnly = runZeroCli(
        [
          "--experimental=prove",
          "verify-receipt",
          "--receipt=" + smtOnlyPath,
          "--hex=" + hexPath,
          "--spec=" + specPath,
          "--hints=" + hintsPath,
        ],
        envWithKey,
      );
      assert.equal(rSmtOnly.status, 1);
      assert.equal((JSON.parse(rSmtOnly.stdout) as { code: string }).code, "verify-receipt-smt-only");

      // 9. Negative: symlinked receipt refused fail-closed
      const symReceiptPath = join(tmpDir, "sym.receipt.json");
      symlinkSync(receiptPath, symReceiptPath);
      const rSym = runZeroCli(
        [
          "--experimental=prove",
          "verify-receipt",
          "--receipt=" + symReceiptPath,
          "--hex=" + hexPath,
          "--spec=" + specPath,
          "--hints=" + hintsPath,
        ],
        envWithKey,
      );
      assert.equal(rSym.status, 1);
      assert.equal((JSON.parse(rSym.stdout) as { code: string }).code, "verify-receipt-io");

      // 10. Negative: missing evaluator key fails closed and writes 0 bytes (never creates a key!)
      const envNoKey = {
        ZEROLANG_KEY_FILE: join(emptyHome, "missing.key"),
      };
      const rNoKey = runZeroCli(
        [
          "--experimental=prove",
          "verify-receipt",
          "--receipt=" + receiptPath,
          "--hex=" + hexPath,
          "--spec=" + specPath,
          "--hints=" + hintsPath,
        ],
        envNoKey,
      );
      assert.equal(rNoKey.status, 1);
      assert.equal((JSON.parse(rNoKey.stdout) as { code: string }).code, "verify-receipt-key-missing");
      assert.deepEqual(readdirSync(emptyHome), [], "verify-receipt must never create an evaluator key");

      // 11. Linked multi-routine image: mutating a callee byte outside the proved routine slice fails closed
      const linkedHexPath = join(tmpDir, "linked.hex");
      const linkedMutHexPath = join(tmpDir, "linked-callee-mut.hex");
      const linkedSpecPath = join(tmpDir, "linked.spec.json");
      const linkedReceiptPath = join(tmpDir, "linked.receipt.json");
      // 0x00..0x03: routine (`mov rax, rdi; ret`), 0x10..0x12: callee bytes (`xor eax, eax; ret`)
      writeFileSync(linkedHexPath, "0000: 48 89 f8 c3\n0010: 31 c0 c3\n", "utf8");
      writeFileSync(linkedMutHexPath, "0000: 48 89 f8 c3\n0010: 31 c0 90\n", "utf8");
      writeFileSync(
        linkedSpecPath,
        JSON.stringify({
          schema: "zerolang-spec-v1",
          params: [{ name: "x", kind: "int", sort: "u64" }],
          returns: [{ name: "res", sort: "u64" }],
          requires: [],
          ensures: [{ op: "eq", a: { op: "result", name: "res" }, b: { op: "param", name: "x" } }],
        }),
        "utf8",
      );
      const rLinkedProve = runZeroCli(
        [
          "--experimental=prove",
          "prove",
          "--target=linux-x86_64",
          "--hex=" + linkedHexPath,
          "--offset=0",
          "--length=4",
          "--spec=" + linkedSpecPath,
          "--solver=z3",
          "--no-cache",
        ],
        envWithKey,
      );
      assert.equal(rLinkedProve.status, 0, rLinkedProve.stdout + rLinkedProve.stderr);
      writeFileSync(linkedReceiptPath, rLinkedProve.stdout, "utf8");

      const rLinkedOk = runZeroCli(
        [
          "--experimental=prove",
          "verify-receipt",
          "--receipt=" + linkedReceiptPath,
          "--hex=" + linkedHexPath,
          "--spec=" + linkedSpecPath,
        ],
        envWithKey,
      );
      assert.equal(rLinkedOk.status, 0, rLinkedOk.stdout + rLinkedOk.stderr);

      const rCalleeMut = runZeroCli(
        [
          "--experimental=prove",
          "verify-receipt",
          "--receipt=" + linkedReceiptPath,
          "--hex=" + linkedMutHexPath,
          "--spec=" + linkedSpecPath,
        ],
        envWithKey,
      );
      assert.equal(rCalleeMut.status, 1);
      assert.equal((JSON.parse(rCalleeMut.stdout) as { code: string }).code, "verify-receipt-image-mismatch");

      // 12. Regression (PRRT_kwDOSejWrM7I5GbT): --dir --arch wasm32 discovers src/wasm32/*.hex (text hex, not binary .wasm)
      const wasmBundleDir = join(tmpDir, "wasm-bundle");
      mkdirSync(join(wasmBundleDir, "src", "wasm32"), { recursive: true });
      copyFileSync(
        join(ROOT, "catalog/wasm/is_leap_year@0.0.0/wasm32/code.hex"),
        join(wasmBundleDir, "src", "wasm32", "is_leap_year.hex"),
      );
      copyFileSync(
        join(ROOT, "catalog/wasm/is_leap_year@0.0.0/spec.json"),
        join(wasmBundleDir, "spec.json"),
      );
      const wasmReceiptPath = join(tmpDir, "wasm32.receipt.json");
      const rWasmProve = runZeroCli(
        [
          "--experimental=prove",
          "prove",
          "--dir=" + wasmBundleDir,
          "--arch=wasm32",
          "--target=wasm32",
          "--func=is_leap_year",
          "--solver=z3",
          "--no-cache",
        ],
        envWithKey,
      );
      assert.equal(rWasmProve.status, 0, rWasmProve.stdout + rWasmProve.stderr);
      writeFileSync(wasmReceiptPath, rWasmProve.stdout, "utf8");

      const rWasmVerify = runZeroCli(
        [
          "--experimental=prove",
          "verify-receipt",
          "--receipt=" + wasmReceiptPath,
          "--dir=" + wasmBundleDir,
          "--arch=wasm32",
        ],
        envWithKey,
      );
      assert.equal(rWasmVerify.status, 0, rWasmVerify.stdout + rWasmVerify.stderr);
      assert.equal((JSON.parse(rWasmVerify.stdout) as { ok: boolean; seal_verified: boolean }).seal_verified, true);

      // 13. Usage error on missing --receipt
      assert.equal(runZeroCli(["--experimental=prove", "verify-receipt"]).status, 2);
    } finally {
      rmSync(tmpDir, { recursive: true, force: true });
      rmSync(tmpHome, { recursive: true, force: true });
      rmSync(emptyHome, { recursive: true, force: true });
    }
  },
);

test("prove never issues a proof-like receipt without a solver and verify-receipt rejects solver: none", () => {
  const tmpDir = mkdtempSync(join(tmpdir(), "zero-prove-no-solver-"));
  try {
    const hexPath = join(tmpDir, "id.hex");
    const specPath = join(tmpDir, "id.spec.json");
    const smtDir = join(tmpDir, "smt-out");
    mkdirSync(smtDir, { recursive: true });
    const keyPath = join(tmpDir, "eval.key");
    const keyHex = "a".repeat(64);
    writeFileSync(keyPath, keyHex + "\n", "utf8");
    // `mov rax, rdi; ret`
    writeFileSync(hexPath, "0000: 48 89 f8 c3\n", "utf8");
    writeFileSync(
      specPath,
      JSON.stringify({
        schema: "zerolang-spec-v1",
        params: [{ name: "x", kind: "int", sort: "u64" }],
        returns: [{ name: "res", sort: "u64" }],
        requires: [],
        ensures: [{ op: "eq", a: { op: "result", name: "res" }, b: { op: "param", name: "x" } }],
      }),
      "utf8",
    );
    const envWithKey = { ZEROLANG_KEY_FILE: keyPath };

    // 1. `--solver none` emits VCs (and .smt2 files when requested) but exits nonzero with explicit UNPROVED receipt.
    const rNone = runZeroCli(
      [
        "--experimental=prove",
        "prove",
        "--target=linux-x86_64",
        "--hex=" + hexPath,
        "--spec=" + specPath,
        "--solver=none",
        "--emit-smt2=" + smtDir,
      ],
      envWithKey,
    );
    assert.equal(rNone.status, 1, rNone.stdout + rNone.stderr);
    const noneObj = JSON.parse(rNone.stdout) as Record<string, unknown>;
    assert.equal(noneObj["ok"], false);
    assert.equal(noneObj["verdict"], "UNPROVED");
    assert.equal(noneObj["code"], "prove-no-solver");
    assert.equal(noneObj["solver"], "none");
    assert.equal(noneObj["solver_mode"], "none");
    assert.equal(noneObj["seal"], null);
    assert.equal(typeof noneObj["message"], "string");
    assert.equal(typeof noneObj["hint"], "string");
    assert.match(String(noneObj["hint"]), /z3/i);
    assert.ok(readdirSync(smtDir).some((f) => f.endsWith(".smt2")), "--emit-smt2 must still write .smt2 files");
    assert.equal(validateProveReportV2(rNone.stdout).ok, true);

    // 2. Missing solver on PATH fails with solver-not-found and an actionable install/enable hint.
    const emptyBin = join(tmpDir, "empty-path");
    mkdirSync(emptyBin, { recursive: true });
    const rMissingSolver = runZeroCli(
      [
        "--experimental=prove",
        "prove",
        "--target=linux-x86_64",
        "--hex=" + hexPath,
        "--spec=" + specPath,
        "--solver=auto",
      ],
      { ...envWithKey, PATH: emptyBin },
    );
    assert.equal(rMissingSolver.status, 1, rMissingSolver.stdout + rMissingSolver.stderr);
    const missingObj = JSON.parse(rMissingSolver.stdout) as Record<string, unknown>;
    assert.equal(missingObj["ok"], false);
    assert.equal(missingObj["verdict"], "ERROR");
    assert.equal(missingObj["code"], "solver-not-found");
    assert.match(String(missingObj["message"]), /install z3/i);
    assert.match(String(missingObj["hint"]), /z3/i);

    // 3. verify-receipt rejects the live `--solver none` UNPROVED receipt.
    const noneReceiptPath = join(tmpDir, "none-unproved.receipt.json");
    writeFileSync(noneReceiptPath, rNone.stdout, "utf8");
    const vNone = runZeroCli(
      [
        "--experimental=prove",
        "verify-receipt",
        "--receipt=" + noneReceiptPath,
        "--hex=" + hexPath,
        "--spec=" + specPath,
      ],
      envWithKey,
    );
    assert.equal(vNone.status, 1, vNone.stdout + vNone.stderr);
    assert.equal((JSON.parse(vNone.stdout) as { code: string }).code, "verify-receipt-no-solver");

    // 4. verify-receipt rejects a legacy `ok: true, verdict: "EMITTED", solver: "none"` receipt,
    //    and validateProveReportV2 rejects it too.
    const legacyEmitted: Record<string, unknown> = {
      ...noneObj,
      ok: true,
      verdict: "EMITTED",
      code: "ok",
    };
    delete legacyEmitted["message"];
    delete legacyEmitted["hint"];
    const legacyText = JSON.stringify(legacyEmitted);
    assert.equal(validateProveReportV2(legacyText).ok, false);
    const legacyPath = join(tmpDir, "legacy-emitted.receipt.json");
    writeFileSync(legacyPath, legacyText, "utf8");
    const vLegacy = runZeroCli(
      [
        "--experimental=prove",
        "verify-receipt",
        "--receipt=" + legacyPath,
        "--hex=" + hexPath,
        "--spec=" + specPath,
      ],
      envWithKey,
    );
    assert.equal(vLegacy.status, 1);
    assert.equal((JSON.parse(vLegacy.stdout) as { code: string }).code, "verify-receipt-no-solver");

    // Helper to build a validly HMAC-sealed v2 receipt for synthetic verify-receipt tests.
    const querySha = "sha256:" + "11".repeat(32);
    const vcsTemplate = [
      {
        name: "vc_non_vacuity",
        kind: "non_vacuity",
        status: "sat",
        ms: 1,
        sha256: "sha256:" + "22".repeat(32),
        reduction_checked: false,
        reduction_status: "none",
        solved_query_digests: [querySha],
      },
      {
        name: "vc_entry_0_ret",
        kind: "proof",
        status: "unsat",
        ms: 1,
        sha256: "sha256:" + "33".repeat(32),
        reduction_checked: false,
        reduction_status: "none",
        solved_query_digests: [querySha],
      },
    ];
    const makeSealedReceipt = (overrides: Record<string, unknown>): Record<string, unknown> => {
      const base: Record<string, unknown> = {
        ...noneObj,
        ok: true,
        verdict: "PROVED",
        code: "ok",
        solver: "z3",
        solver_version: "Z3 version 4.13.0",
        solver_mode: "single",
        solved_query_set_sha256: querySha,
        vcs: vcsTemplate,
        solved_queries: [{ vc: "vc_entry_0_ret", role: "original", solver: "z3", sha256: querySha, status: "unsat", ms: 1 }],
        ...overrides,
      };
      delete base["message"];
      delete base["hint"];
      const payload: ProofSealPayload = {
        schema: String(base["schema"]),
        lowering: String(base["lowering"]),
        ir_schema: (base["ir_schema"] as string | null) ?? null,
        ok: Boolean(base["ok"]),
        verdict: String(base["verdict"]),
        target: String(base["target"]),
        proof_mode: String(base["proof_mode"]),
        profile: String(base["profile"]),
        abi: (base["abi"] as string | null | undefined) ?? null,
        resolved_bindings: (base["resolved_bindings"] as ProofSealPayload["resolved_bindings"]) ?? null,
        fp_env: (base["fp_env"] as ProofSealPayload["fp_env"]) ?? null,
        caller_stack_window: (base["caller_stack_window"] as ProofSealPayload["caller_stack_window"]) ?? null,
        code_sha256: String(base["code_sha256"]),
        rodata_sha256: (base["rodata_sha256"] as string | null) ?? null,
        contract_sha256: (base["contract_sha256"] as string | null) ?? null,
        spec_sha256: String(base["spec_sha256"]),
        hints_sha256: (base["hints_sha256"] as string | null) ?? null,
        bindings_sha256: (base["bindings_sha256"] as string | null) ?? null,
        vc_set_sha256: String(base["vc_set_sha256"]),
        solved_query_set_sha256: (base["solved_query_set_sha256"] as string | null) ?? null,
        solver: String(base["solver"]),
        solver_version: (base["solver_version"] as string | null) ?? null,
        solver_mode: String(base["solver_mode"]),
        solver_binary_sha256: (base["solver_binary_sha256"] as string | null) ?? null,
        solver_trusted: Boolean(base["solver_trusted"]),
        rlimit: (base["rlimit"] as number | null) ?? null,
        side_channel: base["side_channel"] as ProofSealPayload["side_channel"],
        subject: base["subject"] as ProofSealPayload["subject"],
        path_coverage: base["path_coverage"] as ProofSealPayload["path_coverage"],
        threads: null,
        assumption_ledger: (base["assumption_ledger"] as ProofSealPayload["assumption_ledger"]) ?? null,
        solver_provenance: (base["solver_provenance"] as ProofSealPayload["solver_provenance"]) ?? null,
      };
      base["seal"] = computeProofReceiptSeal(payload, keyHex);
      return base;
    };

    // 5. Positive control: validly sealed PROVED receipt with solver="z3" and solved_queries verifies cleanly.
    const validSealedPath = join(tmpDir, "valid-sealed.receipt.json");
    writeFileSync(validSealedPath, JSON.stringify(makeSealedReceipt({})), "utf8");
    const vGood = runZeroCli(
      [
        "--experimental=prove",
        "verify-receipt",
        "--receipt=" + validSealedPath,
        "--hex=" + hexPath,
        "--spec=" + specPath,
      ],
      envWithKey,
    );
    assert.equal(vGood.status, 0, vGood.stdout + vGood.stderr);
    assert.equal((JSON.parse(vGood.stdout) as { ok: boolean; seal_verified: boolean }).seal_verified, true);

    // 6. Negative: even a validly HMAC-sealed PROVED receipt with solver="none" is rejected.
    const forgedNone = makeSealedReceipt({ solver: "none", solver_mode: "none", solver_version: null });
    assert.equal(validateProveReportV2(JSON.stringify(forgedNone)).ok, false);
    const forgedNonePath = join(tmpDir, "forged-none.receipt.json");
    writeFileSync(forgedNonePath, JSON.stringify(forgedNone), "utf8");
    const vForgedNone = runZeroCli(
      [
        "--experimental=prove",
        "verify-receipt",
        "--receipt=" + forgedNonePath,
        "--hex=" + hexPath,
        "--spec=" + specPath,
      ],
      envWithKey,
    );
    assert.equal(vForgedNone.status, 1);
    assert.equal((JSON.parse(vForgedNone.stdout) as { code: string }).code, "verify-receipt-no-solver");

    // 7. Negative: even a validly HMAC-sealed SIDE_CHANNEL_PROVED receipt with solver="none" is rejected.
    const forgedScNone = makeSealedReceipt({
      proof_mode: "side-channel",
      verdict: "SIDE_CHANNEL_PROVED",
      solver: "none",
      solver_mode: "none",
      solver_version: null,
    });
    const forgedScNonePath = join(tmpDir, "forged-sc-none.receipt.json");
    writeFileSync(forgedScNonePath, JSON.stringify(forgedScNone), "utf8");
    const vForgedScNone = runZeroCli(
      [
        "--experimental=prove",
        "verify-receipt",
        "--receipt=" + forgedScNonePath,
        "--hex=" + hexPath,
        "--spec=" + specPath,
      ],
      envWithKey,
    );
    assert.equal(vForgedScNone.status, 1);
    assert.equal((JSON.parse(vForgedScNone.stdout) as { code: string }).code, "verify-receipt-no-solver");

    // 8. Negative: a validly HMAC-sealed PROVED receipt with zero solved queries is rejected.
    const zeroQueries = makeSealedReceipt({
      solved_query_set_sha256: null,
      solved_queries: [],
    });
    const zeroQueriesPath = join(tmpDir, "zero-queries.receipt.json");
    writeFileSync(zeroQueriesPath, JSON.stringify(zeroQueries), "utf8");
    const vZeroQueries = runZeroCli(
      [
        "--experimental=prove",
        "verify-receipt",
        "--receipt=" + zeroQueriesPath,
        "--hex=" + hexPath,
        "--spec=" + specPath,
      ],
      envWithKey,
    );
    assert.equal(vZeroQueries.status, 1);
    assert.equal((JSON.parse(vZeroQueries.stdout) as { code: string }).code, "verify-receipt-no-solved-queries");

    // 9. Negative: a validly HMAC-sealed SIDE_CHANNEL_PROVED receipt with zero solved queries is also rejected.
    const scZeroQueries = makeSealedReceipt({
      proof_mode: "side-channel",
      verdict: "SIDE_CHANNEL_PROVED",
      solved_query_set_sha256: null,
      solved_queries: [],
    });
    const scZeroQueriesPath = join(tmpDir, "sc-zero-queries.receipt.json");
    writeFileSync(scZeroQueriesPath, JSON.stringify(scZeroQueries), "utf8");
    const vScZeroQueries = runZeroCli(
      [
        "--experimental=prove",
        "verify-receipt",
        "--receipt=" + scZeroQueriesPath,
        "--hex=" + hexPath,
        "--spec=" + specPath,
      ],
      envWithKey,
    );
    assert.equal(vScZeroQueries.status, 1);
    assert.equal((JSON.parse(vScZeroQueries.stdout) as { code: string }).code, "verify-receipt-no-solved-queries");

    // 10. Negative: `--mode side-channel --solver none` (even with zero Tier-2 obligations) must exit 1 UNPROVED.
    const ctHex = join(FIXTURES, "ct_memeq.hex");
    const ctSpec = join(FIXTURES, "ct_memeq.spec.json");
    const ctHints = join(FIXTURES, "ct_memeq.x86_64.proof.json");
    const ctContract = join(FIXTURES, "ct_memeq.contract.json");
    const rScNone = runZeroCli(
      [
        "--experimental=prove",
        "prove",
        "--hex=" + ctHex,
        "--spec=" + ctSpec,
        "--hints=" + ctHints,
        "--contract=" + ctContract,
        "--mode=side-channel",
        "--solver=none",
      ],
      envWithKey,
    );
    assert.equal(rScNone.status, 1, rScNone.stdout + rScNone.stderr);
    const scNoneObj = JSON.parse(rScNone.stdout) as { ok: boolean; verdict: string; code: string; hint?: string };
    assert.equal(scNoneObj.ok, false);
    assert.equal(scNoneObj.verdict, "UNPROVED");
    assert.equal(scNoneObj.code, "prove-no-solver");
    assert.match(String(scNoneObj.hint), /z3/i);
  } finally {
    rmSync(tmpDir, { recursive: true, force: true });
  }
});
