/**
 * Soundness regression suite for `ZL-P0-1`: restricting `ret_exprs` strictly to exit
 * machine-state observations, sealing `bindings_sha256` in proof receipts, surfacing
 * bindings in `zero spec-fmt`, and enforcing spec+bindings strength checks.
 */
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import {
  buildProofAssumptionLedger,
  computeProofReceiptSeal,
  type ProofSealPayload,
} from "../../src/experimental/prove/attestation.ts";
import { computeQuerySetDigest, type SolvedQueryRecord } from "../../src/experimental/prove/solver.ts";
import {
  computeBindingsSha256,
  evaluateSpecAndBindingsStrength,
  parseProofHints,
  type ProofHints,
} from "../../src/experimental/prove/hints.ts";
import { parseAndValidateSpec } from "../../src/experimental/prove/schema.ts";
import { emitArm64ProofVcs } from "../../src/experimental/prove/smt-arm64.ts";
import { emitX64ProofVcs } from "../../src/experimental/prove/smt-x64.ts";
import { resolveSolver } from "../../src/experimental/prove/solver.ts";
import { verifyProofReceiptFile } from "../../src/experimental/prove/verify-receipt.ts";
import { ROOT, runCli } from "../harness.ts";

const FIXTURES = join(ROOT, "test", "experimental", "fixtures", "prove");
const HAS_NUL_SPEC_PATH = join(FIXTURES, "0grep-has_nul_avx512.spec.json");
const HAS_NUL_256B_SPEC_PATH = join(FIXTURES, "0grep-has_nul_256b_avx512.spec.json");
const HAS_NUL_256B_HINTS_PATH = join(FIXTURES, "0grep-has_nul_256b_avx512.x86_64.proof.json");

function sha256Text(s: string): string {
  return "sha256:" + createHash("sha256").update(s, "utf8").digest("hex");
}

test("ZL-P0-1: 1-byte ret cannot get PROVED receipt against unmodified 0grep-has_nul_avx512 spec via hints ret_exprs", () => {
  const work = mkdtempSync(join(tmpdir(), "zerolang-zl-p0-1-"));
  const hasZ3 = resolveSolver("z3").ok;
  try {
    const retHexPath = join(work, "ret.hex");
    writeFileSync(retHexPath, "c3\n", "utf8");
    const specText = readFileSync(HAS_NUL_SPEC_PATH, "utf8");
    const specJson = JSON.parse(specText) as { ensures: Array<{ b?: unknown }> };

    // 1. Exact Fable exploit: 1-byte `ret` + unmodified `0grep-has_nul_avx512.spec.json` +
    //    `hints.json` copying `spec.ensures[1].b` (`exists_u64` + `load_u8(pre)`) into `ret_exprs`.
    const evilHintsText = JSON.stringify(
      {
        schema: "zerolang-proof-hints-v1",
        target: "linux-x86_64",
        reg_bindings: { p: "rdi", len: "rsi" },
        ret_exprs: {
          has_nul: specJson.ensures[1]!.b,
        },
      },
      null,
      2,
    );
    const evilHintsPath = join(work, "evil.proof.json");
    writeFileSync(evilHintsPath, evilHintsText, "utf8");

    const parsedSpec = parseAndValidateSpec(specText, null);
    assert.equal(parsedSpec.ok, true);
    if (!parsedSpec.ok) return;

    const evilHintsRes = parseProofHints(evilHintsText, parsedSpec.spec);
    assert.equal(evilHintsRes.ok, false, "parseProofHints must refuse exists_u64 / load_u8(pre) in ret_exprs");
    if (!evilHintsRes.ok) {
      assert.equal(evilHintsRes.code, "hints-ret-expr-disallowed-op");
    }

    // 1b. Smuggling exists_u64 via hint-local `lets` combined with an exit flag MUST also be refused!
    const letSmuggleRes = parseProofHints(
      JSON.stringify({
        schema: "zerolang-proof-hints-v1",
        target: "linux-x86_64",
        lets: { smuggled: specJson.ensures[1]!.b },
        reg_bindings: { p: "rdi", len: "rsi" },
        ret_exprs: {
          has_nul: { op: "or", args: [{ op: "flag", name: "cf" }, { op: "let", name: "smuggled" }] },
        },
      }),
      parsedSpec.spec,
    );
    assert.equal(letSmuggleRes.ok, false, "smuggling exists_u64 via hint lets into ret_exprs must fail closed");
    if (!letSmuggleRes.ok) {
      assert.equal(letSmuggleRes.code, "hints-ret-expr-disallowed-op");
    }

    const evilProve = runCli([
      "prove",
      "--hex", retHexPath,
      "--spec", HAS_NUL_SPEC_PATH,
      "--hints", evilHintsPath,
      "--solver", hasZ3 ? "z3" : "none",
    ]);
    assert.equal(evilProve.status, 1, "1-byte ret with evil ret_exprs must fail closed");
    const evilJson = JSON.parse(evilProve.stdout) as { ok: boolean; code?: string; verdict?: string; seal?: string };
    assert.equal(evilJson.ok, false);
    assert.equal(evilJson.code, "hints-ret-expr-disallowed-op");
    assert.notEqual(evilJson.verdict, "PROVED");
    assert.equal(evilJson.seal, undefined);

    // 2. Without disallowed ret_exprs (binding `has_nul` to `cf`), live Z3 refutes 1-byte `ret`.
    if (hasZ3) {
      const cleanHintsPath = join(work, "clean.proof.json");
      writeFileSync(
        cleanHintsPath,
        JSON.stringify({
          schema: "zerolang-proof-hints-v1",
          target: "linux-x86_64",
          reg_bindings: { p: "rdi", len: "rsi" },
          ret_bindings: { has_nul: "cf" },
          invariants: [],
        }),
        "utf8",
      );
      const refutedProve = runCli([
        "prove",
        "--hex", retHexPath,
        "--spec", HAS_NUL_SPEC_PATH,
        "--hints", cleanHintsPath,
        "--solver", "z3",
      ]);
      assert.equal(refutedProve.status, 1, "1-byte ret against has_nul_avx512 spec must be refuted by Z3");
      const refJson = JSON.parse(refutedProve.stdout) as { ok: boolean; verdict?: string };
      assert.equal(refJson.ok, false);
      assert.notEqual(refJson.verdict, "PROVED");
    }

    // 3. Exhaustive negative matrix for `ret_exprs`: forall, exists, fold_at, load(pre),
    //    pure constant, pure param, pure entry_reg -> ALL refused (`hints-ret-expr-disallowed-op`).
    const foldSpecText = JSON.stringify({
      schema: "zerolang-spec-v1",
      params: [
        { name: "p", kind: "ptr", elem: "u8", access: "read", span_param: "len" },
        { name: "len", kind: "int", sort: "u64" },
      ],
      returns: [
        { name: "ok", sort: "bool" },
        { name: "n", sort: "u64" },
      ],
      folds: [
        {
          name: "sum_b",
          ptr: "p",
          count: "len",
          elem: "u8",
          init: { op: "lit", sort: "u64", v: 0 },
          step: { op: "add", a: { op: "acc" }, b: { op: "zext", target: "u64", x: { op: "elem" } } },
        },
      ],
      requires: [],
      ensures: [{ op: "eq", a: { op: "result", name: "ok" }, b: { op: "lit", sort: "bool", v: true } }],
    });
    const foldSpec = parseAndValidateSpec(foldSpecText, null);
    assert.equal(foldSpec.ok, true, foldSpec.ok ? "" : foldSpec.message);
    if (!foldSpec.ok) return;

    const disallowedCases: Array<{ label: string; ret_exprs: Record<string, unknown> }> = [
      {
        label: "forall_u64",
        ret_exprs: {
          ok: {
            op: "forall_u64",
            var: "i",
            lo: { op: "lit", sort: "u64", v: 0 },
            hi: { op: "param", name: "len" },
            body: { op: "eq", a: { op: "var", name: "i" }, b: { op: "var", name: "i" } },
          },
        },
      },
      {
        label: "load_u8(pre)",
        ret_exprs: {
          n: {
            op: "zext",
            target: "u64",
            x: { op: "load_u8", mem: "pre", ptr: "p", off: { op: "lit", sort: "u64", v: 0 } },
          },
        },
      },
      {
        label: "fold_at",
        ret_exprs: {
          n: { op: "fold_at", name: "sum_b", index: { op: "param", name: "len" } },
        },
      },
      {
        label: "pure constant (no exit observation)",
        ret_exprs: {
          ok: { op: "lit", sort: "bool", v: true },
        },
      },
      {
        label: "pure param arithmetic (no exit observation)",
        ret_exprs: {
          n: { op: "add", a: { op: "param", name: "len" }, b: { op: "lit", sort: "u64", v: 1 } },
        },
      },
      {
        label: "entry_reg only (no exit observation)",
        ret_exprs: {
          n: { op: "entry_reg", name: "rdi", sort: "u64" },
        },
      },
    ];
    for (const c of disallowedCases) {
      const r = parseProofHints(
        JSON.stringify({
          schema: "zerolang-proof-hints-v1",
          target: "linux-x86_64",
          reg_bindings: { p: "rdi", len: "rsi" },
          ret_exprs: c.ret_exprs,
        }),
        foldSpec.spec,
      );
      assert.equal(r.ok, false, `ret_exprs (${c.label}) must be rejected`);
      if (!r.ok) {
        assert.equal(r.code, "hints-ret-expr-disallowed-op", `unexpected code for ${c.label}: ${r.code} (${r.message})`);
      }
    }

    // 4. Programmatic defense-in-depth in x64 & arm64 SMT emitters + spec-strength check over spec + bindings.
    const badProgrammaticHints: ProofHints = {
      schema: "zerolang-proof-hints-v1",
      target: "linux-x86_64",
      regBindings: [{ param: "p", reg: "rdi" }, { param: "len", reg: "rsi" }],
      retBindings: [],
      retExprs: [
        {
          result: "has_nul",
          expr: { op: "lit", sort: "bool", raw: "true", value: { bit64: 0, hi: 0, lo: 1 }, boolValue: true },
        },
      ],
      invariants: [],
    };
    const x64Res = emitX64ProofVcs([0xc3], parsedSpec.spec, badProgrammaticHints);
    assert.equal(x64Res.ok, false);
    if (!x64Res.ok) assert.equal(x64Res.code, "hints-ret-expr-disallowed-op");

    const arm64Res = emitArm64ProofVcs([0xc0, 0x03, 0x5f, 0xd6], parsedSpec.spec, {
      ...badProgrammaticHints,
      target: "linux-aarch64",
      regBindings: [{ param: "p", reg: "x0" }, { param: "len", reg: "x1" }],
    });
    assert.equal(arm64Res.ok, false);
    if (!arm64Res.ok) assert.equal(arm64Res.code, "hints-ret-expr-disallowed-op");

    const strengthRes = evaluateSpecAndBindingsStrength(parsedSpec.spec, badProgrammaticHints);
    assert.equal(strengthRes.ok, false);
    assert.ok(strengthRes.violations.length > 0);

    // 5. `verify-receipt` refuses pre-fix validly HMAC-sealed receipts bound to evil `ret_exprs`!
    const testKey = "a".repeat(64);
    const keyPath = join(work, "eval.key");
    writeFileSync(keyPath, testKey + "\n", "utf8");
    const retBytesSha = "sha256:" + createHash("sha256").update(Buffer.from([0xc3])).digest("hex");
    const specSha = sha256Text(specText);
    const evilHintsSha = sha256Text(evilHintsText);
    const smtHash = "sha256:" + "1".repeat(64);
    const queries: SolvedQueryRecord[] = [
      {
        vc_name: "vc_non_vacuity",
        role: "non_vacuity",
        part_index: null,
        query_sha256: smtHash,
        solver: "z3",
        status: "sat",
        ms: 1,
        reduction_checked: false,
        callee_target: null,
      },
      {
        vc_name: "vc_entry_0_ret",
        role: "original",
        part_index: null,
        query_sha256: smtHash,
        solver: "z3",
        status: "unsat",
        ms: 2,
        reduction_checked: false,
        callee_target: null,
      },
    ];
    const solvedQSha = computeQuerySetDigest(queries);
    const sealPayload: ProofSealPayload = {
      schema: "zerolang-proof-receipt-v2",
      lowering: "x64-ir-v1",
      ir_schema: "zerolang-ir-x64-v1",
      ok: true,
      verdict: "PROVED",
      target: "linux-x86_64",
      proof_mode: "functional",
      profile: "zerolang-func-v2",
      code_sha256: retBytesSha,
      rodata_sha256: null,
      contract_sha256: null,
      spec_sha256: specSha,
      hints_sha256: evilHintsSha,
      vc_set_sha256: smtHash,
      solved_query_set_sha256: solvedQSha,
      solver: "z3",
      solver_version: "Z3 version 4.13.3 - 64 bit",
      solver_mode: "single",
      solver_binary_sha256: null,
      solver_trusted: false,
      rlimit: null,
      side_channel: { checked: false },
      subject: {
        image_sha256: retBytesSha,
        slice_offset: 0,
        slice_length: 1,
        wasm_func_index: null,
        fragment_exits: [],
      },
      path_coverage: {
        mode: "routine-only",
        feasible_insns: [0],
        feasible_arms: [],
        infeasible_arms: [],
        unknown_arms: [],
      },
      assumption_ledger: buildProofAssumptionLedger({
        target: "linux-x86_64",
        sideChannelChecked: false,
        fpModel: null,
      }),
      solver_provenance: "unpinned_path",
    };
    const forgedReceiptPath = join(work, "forged-pre-fix.receipt.json");
    writeFileSync(
      forgedReceiptPath,
      JSON.stringify({
        ...sealPayload,
        cache: { hit: false },
        solved_queries: queries,
        vcs: [
          {
            name: "vc_non_vacuity",
            kind: "non_vacuity",
            status: "sat",
            ms: 1,
            sha256: smtHash,
            reduction_checked: false,
            reduction_status: "none",
            solved_query_digests: [smtHash],
          },
          {
            name: "vc_entry_0_ret",
            kind: "proof",
            status: "unsat",
            ms: 2,
            sha256: smtHash,
            reduction_checked: false,
            reduction_status: "none",
            solved_query_digests: [smtHash],
          },
        ],
        seal: computeProofReceiptSeal(sealPayload, testKey),
      }),
      "utf8",
    );
    const vrForged = verifyProofReceiptFile({
      receiptPath: forgedReceiptPath,
      hexPath: retHexPath,
      wasmPath: null,
      specPath: HAS_NUL_SPEC_PATH,
      contractPath: null,
      hintsPath: evilHintsPath,
      keyPath,
      requireTrustedSolver: false,
      disallowCacheHit: false,
    });
    assert.equal(vrForged.ok, false, "verify-receipt must refuse pre-fix receipts bound to disallowed ret_exprs");
    if (!vrForged.ok) {
      assert.equal(vrForged.code, "verify-receipt-hints-ret-expr-disallowed");
    }

    // 6. Positive: valid exit machine-state `ret_exprs` (0grep-has_nul_256b_avx512) parses cleanly,
    //    renders in `zero spec-fmt --spec ... --hints ...` with `bindings_sha256`, and live `zero prove`
    //    seals `bindings_sha256` inside the receipt and verifies cleanly via `zero verify-receipt`.
    const fmtOk = runCli(["spec-fmt", "--spec", HAS_NUL_256B_SPEC_PATH, "--hints", HAS_NUL_256B_HINTS_PATH]);
    assert.equal(fmtOk.status, 0, fmtOk.stdout + fmtOk.stderr);
    assert.ok(fmtOk.stdout.includes("bindings (linux-x86_64, bindings_sha256=sha256:"));
    assert.ok(fmtOk.stdout.includes("result found :="));
    assert.ok(fmtOk.stdout.includes("result scanned :="));

    const fmtBad = runCli(["spec-fmt", "--spec", HAS_NUL_SPEC_PATH, "--hints", evilHintsPath]);
    assert.equal(fmtBad.status, 1, "spec-fmt --hints must also reject disallowed ret_exprs");

    if (hasZ3) {
      // Live sealed end-to-end receipt test on a tiny leaf (`add eax, 1; ret` -> `result == x + 1`)
      const addHexPath = join(work, "add1.hex");
      // mov eax, edi (89 f8); add eax, 1 (83 c0 01); ret (c3) -> wait: use 64-bit `lea rax, [rdi + 1]; ret` (48 8d 47 01 c3)
      writeFileSync(addHexPath, "48 8d 47 01 c3\n", "utf8");
      const addSpecPath = join(work, "add1.spec.json");
      writeFileSync(
        addSpecPath,
        JSON.stringify({
          schema: "zerolang-spec-v1",
          params: [{ name: "x", kind: "int", sort: "u64" }],
          returns: [{ name: "y", sort: "u64" }],
          requires: [],
          ensures: [
            { op: "mem_unchanged_all" },
            { op: "eq", a: { op: "result", name: "y" }, b: { op: "add", a: { op: "param", name: "x" }, b: { op: "lit", sort: "u64", v: 1 } } },
          ],
        }),
        "utf8",
      );
      const addHintsPath = join(work, "add1.proof.json");
      writeFileSync(
        addHintsPath,
        JSON.stringify({
          schema: "zerolang-proof-hints-v1",
          target: "linux-x86_64",
          reg_bindings: { x: "rdi" },
          ret_exprs: { y: { op: "reg", name: "rax", sort: "u64" } },
          invariants: [],
        }),
        "utf8",
      );
      const addProve = runCli([
        "prove",
        "--hex", addHexPath,
        "--spec", addSpecPath,
        "--hints", addHintsPath,
        "--solver", "z3",
        "--no-cache",
      ]);
      assert.equal(addProve.status, 0, addProve.stdout + addProve.stderr);
      const addRecPath = join(work, "add1.receipt.json");
      writeFileSync(addRecPath, addProve.stdout, "utf8");
      const addRec = JSON.parse(addProve.stdout) as { ok: boolean; verdict: string; bindings_sha256?: string | null; seal?: string | null };
      assert.equal(addRec.ok, true);
      assert.equal(addRec.verdict, "PROVED");
      assert.ok(typeof addRec.bindings_sha256 === "string" && addRec.bindings_sha256.startsWith("sha256:"));
      assert.ok(typeof addRec.seal === "string" && addRec.seal.startsWith("hmac-sha256:"));

      const addSpecParsed = parseAndValidateSpec(readFileSync(addSpecPath, "utf8"), null);
      assert.equal(addSpecParsed.ok, true);
      if (addSpecParsed.ok) {
        const addHintsParsed = parseProofHints(readFileSync(addHintsPath, "utf8"), addSpecParsed.spec);
        assert.equal(addHintsParsed.ok, true);
        if (addHintsParsed.ok) {
          assert.equal(addRec.bindings_sha256, computeBindingsSha256(addHintsParsed.hints));
        }
      }

      const addVr = runCli([
        "verify-receipt",
        "--receipt", addRecPath,
        "--hex", addHexPath,
        "--spec", addSpecPath,
        "--hints", addHintsPath,
        "--policy", "local-replay",
      ]);
      assert.equal(addVr.status, 0, addVr.stdout + addVr.stderr);
      const addVrJson = JSON.parse(addVr.stdout) as { ok: boolean; bindings_sha256?: string | null; policy_decision?: { ok: boolean } };
      assert.equal(addVrJson.ok, true);
      assert.equal(addVrJson.bindings_sha256, addRec.bindings_sha256);
      assert.equal(addVrJson.policy_decision?.ok, true);

      // Tampering bindings_sha256 in the receipt MUST break seal verification!
      const tamperedRecPath = join(work, "add1.tampered.receipt.json");
      writeFileSync(
        tamperedRecPath,
        JSON.stringify({ ...JSON.parse(addProve.stdout), bindings_sha256: "sha256:" + "0".repeat(64) }),
        "utf8",
      );
      const tamperedVr = runCli([
        "verify-receipt",
        "--receipt", tamperedRecPath,
        "--hex", addHexPath,
        "--spec", addSpecPath,
        "--hints", addHintsPath,
      ]);
      assert.equal(tamperedVr.status, 1, "tampering bindings_sha256 must fail seal verification");
    }
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
});
