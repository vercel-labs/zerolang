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
        join(ROOT, "catalog/wasm/is_leap_year@0.0.0/src/wasm32/is_leap_year.hex"),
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
