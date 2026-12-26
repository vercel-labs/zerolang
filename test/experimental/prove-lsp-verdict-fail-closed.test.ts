import assert from "node:assert/strict";
import { test } from "node:test";

import { extractReceiptMeta } from "../../src/experimental/prove/lsp-bridge.ts";

test("LSP receipt parser never defaults missing verdict to PROVED and rejects solver=none or smt-only", () => {
  // Positive control: explicit PROVED receipt with active solver & normal profile.
  const okMeta = extractReceiptMeta(
    JSON.stringify({
      ok: true,
      verdict: "PROVED",
      code: "ok",
      solver: "z3",
      profile: "zerolang-leaf-v1",
      vc_set_sha256: "sha256:" + "a".repeat(64),
    }),
  );
  assert.equal(okMeta.ok, true);
  assert.equal(okMeta.verdict, "PROVED");

  // Negative 1: `{ ok: true }` with missing `verdict` MUST NOT default to `"PROVED"`.
  const missingVerdict = extractReceiptMeta(
    JSON.stringify({
      ok: true,
      code: "ok",
      solver: "z3",
      profile: "zerolang-leaf-v1",
    }),
  );
  assert.equal(missingVerdict.ok, false, "missing verdict must fail closed");
  assert.notEqual(missingVerdict.verdict, "PROVED", "missing verdict must never default to PROVED");

  // Negative 2: `solver: "none"` with `ok: true` and `verdict: "PROVED"` MUST fail closed.
  const noSolver = extractReceiptMeta(
    JSON.stringify({
      ok: true,
      verdict: "PROVED",
      code: "ok",
      solver: "none",
      profile: "zerolang-leaf-v1",
    }),
  );
  assert.equal(noSolver.ok, false, "solver=none must fail closed in LSP receipt parser");
  assert.notEqual(noSolver.verdict, "PROVED");

  // Negative 3: `profile: "smt-only"` MUST fail closed in LSP receipt parser.
  const smtOnly = extractReceiptMeta(
    JSON.stringify({
      ok: true,
      verdict: "PROVED",
      code: "ok",
      solver: "z3",
      profile: "smt-only",
    }),
  );
  assert.equal(smtOnly.ok, false, "smt-only profile must fail closed in LSP receipt parser");
  assert.notEqual(smtOnly.verdict, "PROVED");
});
