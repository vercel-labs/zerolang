/**
 * Tests for Step L3: wasm32 Core + Bulk + SIMD128 SMT prover (`smt-wasm32.ts`)
 * wired under `zero --experimental=prove prove --target wasm32`.
 *
 * Proves real functions directly from unmodified binaries/hex:
 *   - examples/ocean-wasm/ocean.wasm: `buffer_table_ptr`
 *   - 0grep-wasm.hex: `buffer_table_ptr`, `compile`, `reset_file`, `resume_chunk`,
 *     and SIMD128 `search_chunk` (64B/step `v128.load`/`i8x16.eq`/`v128.or`/`v128.any_true`
 *     + scalar tail NUL probe!)
 * Plus negative fail-closed checks: 1-byte mutation REFUTED, unmodeled f32 UNMODELED,
 * missing loop invariant, missing ranking measure, and vacuous spec VACUOUS.
 */
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

import {
  emitWasm32ProofVcs,
  parseAndValidateSpec,
  parseProofHints,
  resolveSolver,
} from "../../src/experimental/prove/index.ts";
import { parseHexInput } from "../../src/verify/parse-hex.ts";
import { ROOT } from "../harness.ts";

const FIXTURES = join(ROOT, "test/experimental/fixtures/prove");
const OCEAN_WASM = join(ROOT, "examples/ocean-wasm/ocean.wasm");
const ZGREP_WASM_HEX = join(FIXTURES, "0grep-wasm.hex");

function runZero(args: readonly string[]): { status: number; stdout: string; stderr: string } {
  const res = spawnSync(process.execPath, [join(ROOT, "src/cli.ts"), ...args], {
    encoding: "utf8",
    timeout: 60_000,
  });
  return { status: res.status ?? 1, stdout: res.stdout ?? "", stderr: res.stderr ?? "" };
}

function writeJson(dir: string, name: string, obj: unknown): string {
  const p = join(dir, name);
  writeFileSync(p, JSON.stringify(obj, null, 2) + "\n", "utf8");
  return p;
}

test("L3 wasm32 SMT prover: ocean.wasm + 0grep-wasm.hex deterministic VCs, fail-closed checks, and live z3 proofs", () => {
  const tmpDir = mkdtempSync(join(tmpdir(), "zl-prove-l3-"));
  try {
    // 1. examples/ocean-wasm/ocean.wasm: F13 buffer_table_ptr() -> 0x00485140
    const oceanPtrSpec = writeJson(tmpDir, "ocean-ptr.spec.json", {
      schema: "zerolang-spec-v1",
      params: [],
      returns: [{ name: "ptr", sort: "u32" }],
      requires: [],
      ensures: [
        { op: "mem_unchanged_all" },
        { op: "eq", a: { op: "result", name: "ptr" }, b: { op: "lit", sort: "u32", v: 0x00485140 } },
      ],
    });
    const emitOcean = runZero([
      "--experimental=prove", "prove",
      "--target", "wasm32",
      "--wasm", OCEAN_WASM,
      "--func", "buffer_table_ptr",
      "--spec", oceanPtrSpec,
      "--solver", "none",
      "--emit-smt2", tmpDir,
    ]);
    assert.equal(emitOcean.status, 1, emitOcean.stdout + emitOcean.stderr);
    const jEmitOcean = JSON.parse(emitOcean.stdout) as { ok: boolean; verdict: string; code: string; vc_set_sha256: string };
    assert.equal(jEmitOcean.ok, false);
    assert.equal(jEmitOcean.verdict, "UNPROVED");
    assert.equal(jEmitOcean.code, "prove-no-solver");

    // 2. Fail-closed checks (no solver required):
    // 2a. Unmodeled f32 opcode in ocean.wasm F0 sincos -> prove-unmodeled-insn
    const oceanBytes = Array.from(readFileSync(OCEAN_WASM));
    const dummySpec = parseAndValidateSpec(
      JSON.stringify({ schema: "zerolang-spec-v1", params: [{ name: "x", kind: "int", sort: "u32" }], returns: [], requires: [], ensures: [{ op: "lit", sort: "bool", v: true }] }),
      null,
    );
    assert.equal(dummySpec.ok, true);
    if (dummySpec.ok) {
      const unmod = emitWasm32ProofVcs(oceanBytes, "0", dummySpec.spec, null);
      assert.equal(unmod.ok, false);
      if (!unmod.ok) assert.equal(unmod.code, "prove-unmodeled-insn");
    }

    // 2b. 0grep-wasm.hex search_chunk without loop invariants -> prove-missing-invariant
    const zgrepHexParsed = parseHexInput(readFileSync(ZGREP_WASM_HEX, "utf8"));
    assert.equal(zgrepHexParsed.ok, true);
    if (!zgrepHexParsed.ok) return;
    const scMinSpec = parseAndValidateSpec(
      JSON.stringify({
        schema: "zerolang-spec-v1",
        params: [
          { name: "chunkLen", kind: "int", sort: "u32" },
          { name: "isFinal", kind: "int", sort: "u32" },
        ],
        returns: [{ name: "rc", sort: "u32" }],
        requires: [],
        ensures: [{ op: "lit", sort: "bool", v: true }],
      }),
      null,
    );
    assert.equal(scMinSpec.ok, true);
    if (scMinSpec.ok) {
      const noInv = emitWasm32ProofVcs(zgrepHexParsed.bytes, "search_chunk", scMinSpec.spec, null);
      assert.equal(noInv.ok, false);
      if (!noInv.ok) assert.equal(noInv.code, "prove-missing-invariant");
    }

    // 2c. 0grep-wasm.hex search_chunk loop invariant without ranking -> prove-missing-ranking
    if (scMinSpec.ok) {
      const noRankH = parseProofHints(
        JSON.stringify({
          schema: "zerolang-proof-hints-v1",
          target: "wasm32",
          invariants: [
            { offset: "0x31a", expr: { op: "lit", sort: "bool", v: true } },
            { offset: "0x389", expr: { op: "lit", sort: "bool", v: true } },
          ],
        }),
        scMinSpec.spec,
      );
      assert.equal(noRankH.ok, true);
      if (noRankH.ok) {
        const noRank = emitWasm32ProofVcs(zgrepHexParsed.bytes, "search_chunk", scMinSpec.spec, noRankH.hints);
        assert.equal(noRank.ok, false);
        if (!noRank.ok) assert.equal(noRank.code, "prove-missing-ranking");
      }
    }

    // 3. Live Z3 proofs when z3 is on PATH:
    const solverCheck = resolveSolver("z3");
    if (!solverCheck.ok) return;

    // 3a. ocean.wasm buffer_table_ptr -> PROVED
    const pOcean = runZero([
      "--experimental=prove", "prove",
      "--target", "wasm32",
      "--wasm", OCEAN_WASM,
      "--func", "buffer_table_ptr",
      "--spec", oceanPtrSpec,
      "--solver", "z3",
    ]);
    assert.equal(pOcean.status, 0, pOcean.stdout + pOcean.stderr);
    assert.equal((JSON.parse(pOcean.stdout) as { verdict: string }).verdict, "PROVED");

    // 3b. 0grep-wasm.hex F0 buffer_table_ptr() -> 0x008000 -> PROVED
    const zgPtrSpec = writeJson(tmpDir, "zg-ptr.spec.json", {
      schema: "zerolang-spec-v1",
      params: [],
      returns: [{ name: "ptr", sort: "u32" }],
      requires: [],
      ensures: [
        { op: "mem_unchanged_all" },
        { op: "eq", a: { op: "result", name: "ptr" }, b: { op: "lit", sort: "u32", v: 0x008000 } },
      ],
    });
    const pZgPtr = runZero([
      "--experimental=prove", "prove",
      "--target", "wasm32",
      "--hex", ZGREP_WASM_HEX,
      "--func", "buffer_table_ptr",
      "--spec", zgPtrSpec,
      "--solver", "z3",
    ]);
    assert.equal(pZgPtr.status, 0, pZgPtr.stdout + pZgPtr.stderr);
    assert.equal((JSON.parse(pZgPtr.stdout) as { verdict: string }).verdict, "PROVED");

    // 3c. 0grep-wasm.hex F1 compile(patCount, patTotalBytes, flagsLo, flagsHi) -> PROVED
    const zgCompileSpec = writeJson(tmpDir, "zg-compile.spec.json", {
      schema: "zerolang-spec-v1",
      params: [
        { name: "patCount", kind: "int", sort: "u32" },
        { name: "patTotalBytes", kind: "int", sort: "u32" },
        { name: "flagsLo", kind: "int", sort: "u32" },
        { name: "flagsHi", kind: "int", sort: "u32" },
        { name: "cfg", kind: "ptr", elem: "u8", access: "readwrite", fixed_span: 256 },
      ],
      returns: [{ name: "rc", sort: "u32" }],
      requires: [],
      ensures: [
        {
          op: "ite",
          cond: { op: "ugt", a: { op: "param", name: "patCount" }, b: { op: "lit", sort: "u32", v: 64 } },
          then: {
            op: "and",
            args: [
              { op: "eq", a: { op: "result", name: "rc" }, b: { op: "lit", sort: "u32", v: 0xffffffff } },
              { op: "mem_unchanged_all" },
            ],
          },
          else: {
            op: "ite",
            cond: { op: "ugt", a: { op: "param", name: "patTotalBytes" }, b: { op: "lit", sort: "u32", v: 32768 } },
            then: {
              op: "and",
              args: [
                { op: "eq", a: { op: "result", name: "rc" }, b: { op: "lit", sort: "u32", v: 0xfffffffe } },
                { op: "mem_unchanged_all" },
              ],
            },
            else: {
              op: "and",
              args: [
                { op: "eq", a: { op: "result", name: "rc" }, b: { op: "lit", sort: "u32", v: 0 } },
                { op: "eq", a: { op: "load_u8", mem: "post", ptr: "cfg", off: { op: "lit", sort: "u64", v: 0x2c } }, b: { op: "lit", sort: "u8", v: 1 } },
                { op: "eq", a: { op: "load_u8", mem: "post", ptr: "cfg", off: { op: "lit", sort: "u64", v: 0x08 } }, b: { op: "trunc", target: "u8", x: { op: "param", name: "patCount" } } },
              ],
            },
          },
        },
      ],
    });
    const zgCompileHints = writeJson(tmpDir, "zg-compile.proof.json", {
      schema: "zerolang-proof-hints-v1",
      target: "wasm32",
      reg_bindings: { patCount: "local0", patTotalBytes: "local1", flagsLo: "local2", flagsHi: "local3", cfg: "0x8100" },
      ret_bindings: { rc: "ret0" },
      invariants: [],
    });
    const pCompile = runZero([
      "--experimental=prove", "prove",
      "--target", "wasm32",
      "--hex", ZGREP_WASM_HEX,
      "--func", "compile",
      "--spec", zgCompileSpec,
      "--hints", zgCompileHints,
      "--solver", "z3",
    ]);
    assert.equal(pCompile.status, 0, pCompile.stdout + pCompile.stderr);
    assert.equal((JSON.parse(pCompile.stdout) as { verdict: string }).verdict, "PROVED");

    // 3d. 0grep-wasm.hex F2 reset_file(pathLen) (uses bulk memory.fill x2!) -> PROVED
    const zgResetSpec = writeJson(tmpDir, "zg-reset.spec.json", {
      schema: "zerolang-spec-v1",
      params: [
        { name: "pathLen", kind: "int", sort: "u32" },
        { name: "state", kind: "ptr", elem: "u8", access: "readwrite", fixed_span: 256 },
        { name: "guard", kind: "ptr", elem: "u8", access: "write", fixed_span: 256 },
      ],
      returns: [{ name: "rc", sort: "u32" }],
      requires: [],
      ensures: [
        {
          op: "ite",
          cond: { op: "ugt", a: { op: "param", name: "pathLen" }, b: { op: "lit", sort: "u32", v: 4096 } },
          then: {
            op: "and",
            args: [
              { op: "eq", a: { op: "result", name: "rc" }, b: { op: "lit", sort: "u32", v: 0xfffffffc } },
              { op: "mem_unchanged_all" },
            ],
          },
          else: {
            op: "and",
            args: [
              { op: "eq", a: { op: "result", name: "rc" }, b: { op: "lit", sort: "u32", v: 0 } },
              { op: "eq", a: { op: "load_u64", mem: "post", ptr: "state", off: { op: "lit", sort: "u64", v: 0 } }, b: { op: "lit", sort: "u64", v: 1 } },
              { op: "eq", a: { op: "load_u8", mem: "post", ptr: "state", off: { op: "lit", sort: "u64", v: 0x30 } }, b: { op: "trunc", target: "u8", x: { op: "param", name: "pathLen" } } },
              {
                op: "forall_u64",
                var: "i",
                lo: { op: "lit", sort: "u64", v: 0 },
                hi: { op: "lit", sort: "u64", v: 256 },
                body: { op: "eq", a: { op: "load_u8", mem: "post", ptr: "guard", off: { op: "var", name: "i" } }, b: { op: "lit", sort: "u8", v: 0 } },
              },
            ],
          },
        },
      ],
    });
    const zgResetHints = writeJson(tmpDir, "zg-reset.proof.json", {
      schema: "zerolang-proof-hints-v1",
      target: "wasm32",
      reg_bindings: { pathLen: "local0", state: "0x8200", guard: "0xec0000" },
      ret_bindings: { rc: "ret0" },
      invariants: [],
    });
    const pReset = runZero([
      "--experimental=prove", "prove",
      "--target", "wasm32",
      "--hex", ZGREP_WASM_HEX,
      "--func", "reset_file",
      "--spec", zgResetSpec,
      "--hints", zgResetHints,
      "--solver", "z3",
    ]);
    assert.equal(pReset.status, 0, pReset.stdout + pReset.stderr);
    assert.equal((JSON.parse(pReset.stdout) as { verdict: string }).verdict, "PROVED");

    // 3e. 0grep-wasm.hex F4 resume_chunk() -> PROVED
    const zgResumeSpec = writeJson(tmpDir, "zg-resume.spec.json", {
      schema: "zerolang-spec-v1",
      params: [
        { name: "cfg", kind: "ptr", elem: "u8", access: "read", fixed_span: 256 },
        { name: "state", kind: "ptr", elem: "u8", access: "write", fixed_span: 256 },
      ],
      returns: [{ name: "rc", sort: "u32" }],
      requires: [
        { op: "ne", a: { op: "load_u8", mem: "pre", ptr: "cfg", off: { op: "lit", sort: "u64", v: 0x2c } }, b: { op: "lit", sort: "u8", v: 0 } },
      ],
      ensures: [
        { op: "eq", a: { op: "result", name: "rc" }, b: { op: "lit", sort: "u32", v: 0 } },
        { op: "eq", a: { op: "load_u64", mem: "post", ptr: "state", off: { op: "lit", sort: "u64", v: 0x18 } }, b: { op: "lit", sort: "u64", v: 0 } },
      ],
    });
    const zgResumeHints = writeJson(tmpDir, "zg-resume.proof.json", {
      schema: "zerolang-proof-hints-v1",
      target: "wasm32",
      reg_bindings: { cfg: "0x8100", state: "0x8200" },
      ret_bindings: { rc: "ret0" },
      invariants: [],
    });
    const pResume = runZero([
      "--experimental=prove", "prove",
      "--target", "wasm32",
      "--hex", ZGREP_WASM_HEX,
      "--func", "resume_chunk",
      "--spec", zgResumeSpec,
      "--hints", zgResumeHints,
      "--solver", "z3",
    ]);
    assert.equal(pResume.status, 0, pResume.stdout + pResume.stderr);
    assert.equal((JSON.parse(pResume.stdout) as { verdict: string }).verdict, "PROVED");

    // 3f. 0grep-wasm.hex F3 search_chunk(chunkLen, isFinal): 64B/step WASM SIMD128 NUL probe + 1B scalar tail -> PROVED!
    const zgSearchSpec = writeJson(tmpDir, "zg-search.spec.json", {
      schema: "zerolang-spec-v1",
      params: [
        { name: "chunkLen", kind: "int", sort: "u32" },
        { name: "isFinal", kind: "int", sort: "u32" },
        { name: "cfg", kind: "ptr", elem: "u8", access: "read", fixed_span: 256 },
        { name: "state", kind: "ptr", elem: "u8", access: "readwrite", fixed_span: 256 },
        { name: "input", kind: "ptr", elem: "u8", access: "read", fixed_span: 0xc00000 },
      ],
      returns: [{ name: "rc", sort: "u32" }],
      requires: [
        { op: "ule", a: { op: "param", name: "chunkLen" }, b: { op: "lit", sort: "u32", v: 0xc00000 } },
        { op: "ne", a: { op: "load_u8", mem: "pre", ptr: "cfg", off: { op: "lit", sort: "u64", v: 0x2c } }, b: { op: "lit", sort: "u8", v: 0 } },
        { op: "eq", a: { op: "bitand", a: { op: "load_u8", mem: "pre", ptr: "cfg", off: { op: "lit", sort: "u64", v: 0 } }, b: { op: "lit", sort: "u8", v: 1 } }, b: { op: "lit", sort: "u8", v: 0 } },
      ],
      ensures: [
        {
          op: "ite",
          cond: {
            op: "exists_u64",
            var: "j",
            lo: { op: "lit", sort: "u64", v: 0 },
            hi: { op: "zext", target: "u64", x: { op: "param", name: "chunkLen" } },
            body: { op: "eq", a: { op: "load_u8", mem: "pre", ptr: "input", off: { op: "var", name: "j" } }, b: { op: "lit", sort: "u8", v: 0 } },
          },
          then: {
            op: "and",
            args: [
              { op: "eq", a: { op: "result", name: "rc" }, b: { op: "lit", sort: "u32", v: 3 } },
              { op: "eq", a: { op: "load_u8", mem: "post", ptr: "state", off: { op: "lit", sort: "u64", v: 0x2c } }, b: { op: "lit", sort: "u8", v: 1 } },
            ],
          },
          else: { op: "eq", a: { op: "result", name: "rc" }, b: { op: "lit", sort: "u32", v: 0 } },
        },
      ],
    });
    const inputUnchanged = {
      op: "forall_u64",
      var: "k",
      lo: { op: "lit", sort: "u64", v: 0 },
      hi: { op: "zext", target: "u64", x: { op: "param", name: "chunkLen" } },
      body: {
        op: "eq",
        a: { op: "load_u8", mem: "post", ptr: "input", off: { op: "var", name: "k" } },
        b: { op: "load_u8", mem: "pre", ptr: "input", off: { op: "var", name: "k" } },
      },
    };
    const zgSearchHints = writeJson(tmpDir, "zg-search.proof.json", {
      schema: "zerolang-proof-hints-v1",
      target: "wasm32",
      reg_bindings: { chunkLen: "local0", isFinal: "local1", cfg: "0x8100", state: "0x8200", input: "0x2c0000" },
      ret_bindings: { rc: "ret0" },
      invariants: [
        {
          label: "simd_nul_loop",
          offset: "0x31a",
          expr: {
            op: "and",
            args: [
              inputUnchanged,
              { op: "eq", a: { op: "reg", name: "local0", sort: "u32" }, b: { op: "param", name: "chunkLen" } },
              { op: "eq", a: { op: "reg", name: "local3", sort: "u32" }, b: { op: "lshr", a: { op: "param", name: "chunkLen" }, b: { op: "lit", sort: "u32", v: 6 } } },
              { op: "ule", a: { op: "reg", name: "local2", sort: "u32" }, b: { op: "reg", name: "local3", sort: "u32" } },
              {
                op: "forall_u64",
                var: "j",
                lo: { op: "lit", sort: "u64", v: 0 },
                hi: { op: "zext", target: "u64", x: { op: "shl", a: { op: "reg", name: "local2", sort: "u32" }, b: { op: "lit", sort: "u32", v: 6 } } },
                body: { op: "ne", a: { op: "load_u8", mem: "pre", ptr: "input", off: { op: "var", name: "j" } }, b: { op: "lit", sort: "u8", v: 0 } },
              },
            ],
          },
          ranking: {
            op: "sub",
            a: { op: "zext", target: "u64", x: { op: "reg", name: "local3", sort: "u32" } },
            b: { op: "zext", target: "u64", x: { op: "reg", name: "local2", sort: "u32" } },
          },
        },
        {
          label: "scalar_tail_loop",
          offset: "0x389",
          expr: {
            op: "and",
            args: [
              inputUnchanged,
              { op: "eq", a: { op: "reg", name: "local0", sort: "u32" }, b: { op: "param", name: "chunkLen" } },
              { op: "ule", a: { op: "reg", name: "local5", sort: "u32" }, b: { op: "param", name: "chunkLen" } },
              {
                op: "forall_u64",
                var: "j",
                lo: { op: "lit", sort: "u64", v: 0 },
                hi: { op: "zext", target: "u64", x: { op: "reg", name: "local5", sort: "u32" } },
                body: { op: "ne", a: { op: "load_u8", mem: "pre", ptr: "input", off: { op: "var", name: "j" } }, b: { op: "lit", sort: "u8", v: 0 } },
              },
            ],
          },
          ranking: {
            op: "sub",
            a: { op: "zext", target: "u64", x: { op: "param", name: "chunkLen" } },
            b: { op: "zext", target: "u64", x: { op: "reg", name: "local5", sort: "u32" } },
          },
        },
      ],
    });
    const pSearch = runZero([
      "--experimental=prove", "prove",
      "--target", "wasm32",
      "--hex", ZGREP_WASM_HEX,
      "--func", "search_chunk",
      "--spec", zgSearchSpec,
      "--hints", zgSearchHints,
      "--solver", "z3",
    ]);
    assert.equal(pSearch.status, 0, pSearch.stdout + pSearch.stderr);
    assert.equal((JSON.parse(pSearch.stdout) as { verdict: string }).verdict, "PROVED");

    // 3g. 1-byte mutation of 0grep-wasm.hex `compile` (`c0 00` = 64 -> `bf 00` = 63) -> REFUTED
    const mutHexText = readFileSync(ZGREP_WASM_HEX, "utf8").replace("20 00 41 c0 00 4b", "20 00 41 bf 00 4b");
    const mutHexPath = join(tmpDir, "mut-0grep-wasm.hex");
    writeFileSync(mutHexPath, mutHexText, "utf8");
    const pMut = runZero([
      "--experimental=prove", "prove",
      "--target", "wasm32",
      "--hex", mutHexPath,
      "--func", "compile",
      "--spec", zgCompileSpec,
      "--hints", zgCompileHints,
      "--solver", "z3",
    ]);
    assert.equal(pMut.status, 1);
    assert.equal((JSON.parse(pMut.stdout) as { verdict: string }).verdict, "REFUTED");
  } finally {
    rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("L3 wasm32 security and soundness regressions: duplicate bindings, out-of-range locals, target mismatch, cutpoint cap, duplicate names", () => {
  const zgrepHex = parseHexInput(readFileSync(ZGREP_WASM_HEX, "utf8"));
  assert.equal(zgrepHex.ok, true);
  if (!zgrepHex.ok) return;

  // Duplicate wasm local bindings (explicit collision and default local0 + explicit local0 collision) must fail closed
  const twoParamSpec = parseAndValidateSpec(
    JSON.stringify({
      schema: "zerolang-spec-v1",
      params: [
        { name: "a", kind: "int", sort: "u32" },
        { name: "b", kind: "int", sort: "u32" },
      ],
      returns: [{ name: "out", sort: "u32" }],
      requires: [],
      ensures: [{ op: "eq", a: { op: "result", name: "out" }, b: { op: "param", name: "b" } }],
    }),
    null,
  );
  assert.equal(twoParamSpec.ok, true);
  if (twoParamSpec.ok) {
    const dupHints = parseProofHints(
      JSON.stringify({
        schema: "zerolang-proof-hints-v1",
        target: "wasm32",
        reg_bindings: { a: "local0", b: "local0" },
      }),
      twoParamSpec.spec,
    );
    assert.equal(dupHints.ok, false);
    if (!dupHints.ok) assert.equal(dupHints.code, "hints-duplicate-reg");

    // Default `a -> local0` colliding with hint `b -> local0` on `compile` (takes 1 param, local0)
    const emCollision = emitWasm32ProofVcs(zgrepHex.bytes, "compile", twoParamSpec.spec, {
      schema: "zerolang-proof-hints-v1",
      target: "wasm32",
      regBindings: [{ param: "b", reg: "local0" }],
      retBindings: [],
      invariants: [],
    });
    assert.equal(emCollision.ok, false);
    if (!emCollision.ok) assert.equal(emCollision.code, "prove-duplicate-reg-binding");

    // Excess param past `compile`'s 4-param signature with no explicit binding must fail closed (`prove-abi-overflow`)
    const fiveParamSpec = parseAndValidateSpec(
      JSON.stringify({
        schema: "zerolang-spec-v1",
        params: [
          { name: "a", kind: "int", sort: "u32" },
          { name: "b", kind: "int", sort: "u32" },
          { name: "c", kind: "int", sort: "u32" },
          { name: "d", kind: "int", sort: "u32" },
          { name: "e", kind: "int", sort: "u32" },
        ],
        returns: [{ name: "out", sort: "u32" }],
        requires: [],
        ensures: [{ op: "eq", a: { op: "result", name: "out" }, b: { op: "param", name: "e" } }],
      }),
      null,
    );
    assert.equal(fiveParamSpec.ok, true);
    if (fiveParamSpec.ok) {
      const emOverflow = emitWasm32ProofVcs(zgrepHex.bytes, "compile", fiveParamSpec.spec, null);
      assert.equal(emOverflow.ok, false);
      if (!emOverflow.ok) assert.equal(emOverflow.code, "prove-abi-overflow");
    }

    // Binding a param to an uninitialized non-parameter local (`local4` on 4-param `compile`) must fail closed
    const emOutOfRange = emitWasm32ProofVcs(zgrepHex.bytes, "compile", twoParamSpec.spec, {
      schema: "zerolang-proof-hints-v1",
      target: "wasm32",
      regBindings: [{ param: "a", reg: "local0" }, { param: "b", reg: "local4" }],
      retBindings: [],
      invariants: [],
    });
    assert.equal(emOutOfRange.ok, false);
    if (!emOutOfRange.ok) assert.equal(emOutOfRange.code, "prove-invalid-bindings");

    // Passing linux-x86_64 hints to emitWasm32ProofVcs must fail closed
    const emWrongTarget = emitWasm32ProofVcs(zgrepHex.bytes, "compile", twoParamSpec.spec, {
      schema: "zerolang-proof-hints-v1",
      target: "linux-x86_64",
      regBindings: [],
      retBindings: [],
      invariants: [],
    });
    assert.equal(emWrongTarget.ok, false);
    if (!emWrongTarget.ok) assert.equal(emWrongTarget.code, "hints-unsupported-target");

    // Programmatic duplicate spec parameter name must fail closed in emitWasm32ProofVcs
    const dupSpec = structuredClone(twoParamSpec.spec);
    (dupSpec.params[1] as { name: string }).name = "a";
    const emDupSpec = emitWasm32ProofVcs(zgrepHex.bytes, "compile", dupSpec, null);
    assert.equal(emDupSpec.ok, false);
    if (!emDupSpec.ok) assert.equal(emDupSpec.code, "spec-invalid");
  }

  // Cutpoint count exceeding MAX_CUTPOINTS (64) must fail closed in emitWasm32ProofVcs
  const oneParamSpec = parseAndValidateSpec(
    JSON.stringify({
      schema: "zerolang-spec-v1",
      params: [{ name: "n", kind: "int", sort: "u32" }],
      returns: [{ name: "out", sort: "u32" }],
      requires: [],
      ensures: [{ op: "eq", a: { op: "result", name: "out" }, b: { op: "result", name: "out" } }],
    }),
    null,
  );
  assert.equal(oneParamSpec.ok, true);
  if (oneParamSpec.ok) {
    const manyInvs = [];
    for (let i = 0; i < 65; i++) {
      manyInvs.push({
        label: "c" + String(i),
        offset: i,
        expr: { op: "lit" as const, sort: "bool" as const, raw: "true", value: { lo: 1, hi: 0, bit64: 0 }, boolValue: true },
        ranking: null,
      });
    }
    const emManyCuts = emitWasm32ProofVcs(zgrepHex.bytes, "compile", oneParamSpec.spec, {
      schema: "zerolang-proof-hints-v1",
      target: "wasm32",
      regBindings: [],
      retBindings: [],
      invariants: manyInvs,
    });
    assert.equal(emManyCuts.ok, false);
    if (!emManyCuts.ok) assert.equal(emManyCuts.code, "prove-cutpoint-limit");
  }
});

test("PR #629 Security Review regressions (findings 1-6): udiv/urem nonzero, DAG budget, shift masking, SIMD cutpoint havoc, typeidx blocks, 64-bit bounds", () => {
  const hasZ3 = resolveSolver("z3").ok;
  // Helper: assemble minimal valid single-function wasm32 module with 1-page memory + optional extra types/locals
  function lebU(n: number): number[] {
    const out: number[] = [];
    let v = n >>> 0;
    do {
      let b = v & 0x7f;
      v >>>= 7;
      if (v !== 0) b |= 0x80;
      out.push(b);
    } while (v !== 0);
    return out;
  }
  function section(id: number, payload: number[]): number[] {
    return [id, ...lebU(payload.length), ...payload];
  }
  function makeMod(
    types: { params: number[]; results: number[] }[],
    locals: { count: number; valtype: number }[],
    bodyBytes: number[],
  ): number[] {
    const typePay: number[] = [...lebU(types.length)];
    for (const t of types) {
      typePay.push(0x60, ...lebU(t.params.length), ...t.params, ...lebU(t.results.length), ...t.results);
    }
    const funcPay = [1, 0]; // 1 func of type 0
    const memPay = [1, 0x00, 1]; // 1 memory, min 1 page (65536 bytes)
    const expName = [0x66]; // "f"
    const expPay = [1, expName.length, ...expName, 0x00, 0];
    const fnBody: number[] = [...lebU(locals.length)];
    for (const l of locals) fnBody.push(...lebU(l.count), l.valtype);
    fnBody.push(...bodyBytes, 0x0b);
    const codePay = [1, ...lebU(fnBody.length), ...fnBody];
    return [
      0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
      ...section(1, typePay),
      ...section(3, funcPay),
      ...section(5, memPay),
      ...section(7, expPay),
      ...section(10, codePay),
    ];
  }
  const runZ3 = (smt2: string): string => {
    const r = spawnSync("z3", ["-in"], { input: smt2, encoding: "utf8", timeout: 10_000 });
    return (r.stdout ?? "").trim();
  };

  // Finding 1: udiv/urem in spec must prove divisor != 0 (previously bvudiv(x, 0) == 0xffffffff got falsely PROVED)
  {
    // func (x: i32) -> i32 { i32.const -1 }  (0x41 0x7f)
    const mod = makeMod([{ params: [0x7f], results: [0x7f] }], [], [0x41, 0x7f]);
    const sp = parseAndValidateSpec(
      JSON.stringify({
        schema: "zerolang-spec-v1",
        params: [{ name: "x", kind: "int", sort: "u32" }],
        returns: [{ name: "out", sort: "u32" }],
        requires: [],
        ensures: [
          {
            op: "eq",
            a: { op: "result", name: "out" },
            b: { op: "udiv", a: { op: "param", name: "x" }, b: { op: "lit", sort: "u32", v: 0 } },
          },
        ],
      }),
      null,
    );
    assert.equal(sp.ok, true);
    if (sp.ok) {
      const em = emitWasm32ProofVcs(mod, "f", sp.spec, null);
      assert.equal(em.ok, true);
      if (em.ok && hasZ3) {
        const entryVc = em.vcs.find((v) => v.name === "vc_entry_0_ret");
        assert.ok(entryVc !== undefined);
        assert.equal(runZ3(entryVc.smt2), "sat", "Finding 1: udiv by 0 must be REFUTED (sat), not falsely PROVED");
      }
    }
  }

  // Finding 2: 36-step doubling chain (`local.tee 0; local.get 0; i32.add`) + 36 chained lets stay O(N) DAG and fast (< 500 ms)
  {
    const body: number[] = [0x20, 0x00]; // local.get 0
    for (let i = 0; i < 36; i++) {
      body.push(0x22, 0x00, 0x20, 0x00, 0x6a); // local.tee 0; local.get 0; i32.add
    }
    const mod = makeMod([{ params: [0x7f], results: [0x7f] }], [], body);
    const lets: Record<string, unknown> = { l0: { op: "param", name: "x" } };
    for (let i = 1; i <= 36; i++) {
      lets["l" + String(i)] = { op: "add", a: { op: "let", name: "l" + String(i - 1) }, b: { op: "let", name: "l" + String(i - 1) } };
    }
    const sp = parseAndValidateSpec(
      JSON.stringify({
        schema: "zerolang-spec-v1",
        params: [{ name: "x", kind: "int", sort: "u32" }],
        returns: [{ name: "out", sort: "u32" }],
        lets,
        requires: [],
        ensures: [{ op: "eq", a: { op: "result", name: "out" }, b: { op: "let", name: "l36" } }],
      }),
      null,
    );
    assert.equal(sp.ok, true);
    if (sp.ok) {
      const t0 = performance.now();
      const em = emitWasm32ProofVcs(mod, "f", sp.spec, null);
      const dt = performance.now() - t0;
      assert.equal(em.ok, true);
      assert.ok(dt < 500, `Finding 2: DAG-shared 36-step doubling took ${dt.toFixed(1)} ms (expected < 500 ms)`);
      if (em.ok && hasZ3) {
        const entryVc = em.vcs.find((v) => v.name === "vc_entry_0_ret");
        assert.ok(entryVc !== undefined);
        assert.ok(entryVc.smt2.length < 32_768, `expected compact DAG SMT2, got ${String(entryVc.smt2.length)} chars`);
        assert.equal(runZ3(entryVc.smt2), "unsat", "Finding 2: DAG-shared doubling must PROVE");
      }
    }
    // Also verify `select` and `v128.xor` 36-step exponential chains stay O(N) via universal SSA hash-consing (< 500 ms)!
    const selBody: number[] = [0x20, 0x00];
    for (let i = 0; i < 36; i++) {
      // local.tee 0; local.get 0; local.get 0; select  (3x expansion per step -> 3^36 without SSA sharing!)
      selBody.push(0x22, 0x00, 0x20, 0x00, 0x20, 0x00, 0x1b);
    }
    const modSel = makeMod([{ params: [0x7f], results: [0x7f] }], [], selBody);
    const vBody: number[] = [0x20, 0x00, 0xfd, 0x0f]; // i8x16.splat(x)
    for (let i = 0; i < 36; i++) {
      // local.tee 1; local.get 1; v128.xor (2^36 without lane/v128 SSA sharing!)
      vBody.push(0x22, 0x01, 0x20, 0x01, 0xfd, 0x51);
    }
    vBody.push(0xfd, 0x64); // i8x16.bitmask -> 0
    const modVec = makeMod([{ params: [0x7f], results: [0x7f] }], [{ count: 1, valtype: 0x7b }], vBody);
    const spTriv = parseAndValidateSpec(
      JSON.stringify({
        schema: "zerolang-spec-v1",
        params: [{ name: "x", kind: "int", sort: "u32" }],
        returns: [{ name: "out", sort: "u32" }],
        requires: [],
        ensures: [{ op: "eq", a: { op: "result", name: "out" }, b: { op: "result", name: "out" } }],
      }),
      null,
    );
    assert.equal(spTriv.ok, true);
    if (spTriv.ok) {
      const tSel = performance.now();
      const emSel = emitWasm32ProofVcs(modSel, "f", spTriv.spec, null);
      assert.equal(emSel.ok, true);
      assert.ok(performance.now() - tSel < 500, "36-step select chain must complete in < 500 ms");
      const tVec = performance.now();
      const emVec = emitWasm32ProofVcs(modVec, "f", spTriv.spec, null);
      assert.equal(emVec.ok, true);
      assert.ok(performance.now() - tVec < 500, "36-step v128.xor chain must complete in < 500 ms");
    }
  }

  // Finding 3: shl/lshr/ashr in spec must mask shift count by (width - 1) matching eval.ts.
  // `func (x: i32) -> i32 { i32.const 0 }` falsely PROVED `out == shl(x, 32)` before masking; now REFUTED!
  {
    const modZero = makeMod([{ params: [0x7f], results: [0x7f] }], [], [0x41, 0x00]);
    const modId = makeMod([{ params: [0x7f], results: [0x7f] }], [], [0x20, 0x00]);
    const sp = parseAndValidateSpec(
      JSON.stringify({
        schema: "zerolang-spec-v1",
        params: [{ name: "x", kind: "int", sort: "u32" }],
        returns: [{ name: "out", sort: "u32" }],
        requires: [],
        ensures: [
          {
            op: "eq",
            a: { op: "result", name: "out" },
            b: { op: "shl", a: { op: "param", name: "x" }, b: { op: "lit", sort: "u32", v: 32 } },
          },
        ],
      }),
      null,
    );
    assert.equal(sp.ok, true);
    if (sp.ok && hasZ3) {
      const emZero = emitWasm32ProofVcs(modZero, "f", sp.spec, null);
      assert.equal(emZero.ok, true);
      if (emZero.ok) {
        const vc = emZero.vcs.find((v) => v.name === "vc_entry_0_ret");
        assert.ok(vc !== undefined);
        assert.equal(runZ3(vc.smt2), "sat", "Finding 3: masked shl(x, 32) == x must REFUTE constant 0");
      }
      const emId = emitWasm32ProofVcs(modId, "f", sp.spec, null);
      assert.equal(emId.ok, true);
      if (emId.ok) {
        const vc = emId.vcs.find((v) => v.name === "vc_entry_0_ret");
        assert.ok(vc !== undefined);
        assert.equal(runZ3(vc.smt2), "unsat", "Finding 3: masked shl(x, 32) == x must PROVE identity");
      }
    }
  }

  // Finding 4: SIMD cutpoint must NOT inherit first-entry v128 local when mutated in the loop prefix before cutIdx.
  // locals: param 0 = i32 (n), local 1 = v128.
  //   0: i32.const 1       (41 01)
  //   1: i8x16.splat       (fd 0f)
  //   2: local.set 1       (21 01)   -- entry value = splat(1)
  //   3: loop              (03 40)
  //   4:   i32.const 2     (41 02)
  //   5:   i8x16.splat     (fd 0f)
  //   6:   local.set 1     (21 01)   -- mutated in loop prefix BEFORE cutpoint at insn 7!
  //   7:   local.get 0     (20 00)   <-- CUTPOINT
  //   8:   i32.eqz         (45)
  //   9:   if              (04 40)
  //  10:     local.get 1   (20 01)
  //  11:     i8x16.bitmask (fd 64)
  //  12:     return        (0f)
  //  13:   end             (0b)
  //  14:   local.get 0     (20 00)
  //  15:   i32.const 1     (41 01)
  //  16:   i32.sub         (6b)
  //  17:   local.set 0     (21 00)
  //  18:   br 0            (0c 00)
  //  19: end               (0b)
  //  20: i32.const 0       (41 00)
  {
    const mod = makeMod(
      [{ params: [0x7f], results: [0x7f] }],
      [{ count: 1, valtype: 0x7b }], // 1 v128 local (local 1)
      [
        0x41, 0x01, 0xfd, 0x0f, 0x21, 0x01, // splat(1) -> local 1
        0x03, 0x40,                         // loop
        0x41, 0x02, 0xfd, 0x0f, 0x21, 0x01, // splat(2) -> local 1 (loop prefix!)
        0x20, 0x00, 0x45, 0x04, 0x40,       // if (local0 == 0)
        0x20, 0x01, 0xfd, 0x64, 0x0f,       // return i8x16.bitmask(local1)
        0x0b,                               // end if
        0x20, 0x00, 0x41, 0x01, 0x6b, 0x21, 0x00, // local0 -= 1
        0x0c, 0x00,                         // br 0
        0x0b,                               // end loop
        0x41, 0x00,
      ],
    );
    // False spec claiming `out == 0` when local1 was mutated to splat(0x80) (bitmask 0xffff) in loop prefix!
    // Use 0x80 (signed -128 -> leb s32: 0x80 0x7f) so splat(1) has bitmask 0x0000 and splat(0x80) has bitmask 0xffff!
    const modFlip = makeMod(
      [{ params: [0x7f], results: [0x7f] }],
      [{ count: 1, valtype: 0x7b }],
      [
        0x41, 0x01, 0xfd, 0x0f, 0x21, 0x01,       // splat(0x01) -> local 1 (bitmask 0)
        0x03, 0x40,                               // loop (idx 3)
        0x41, 0x80, 0x01, 0xfd, 0x0f, 0x21, 0x01, // splat(0x80) -> local 1 (bitmask 0xffff!) in prefix BEFORE cutpoint 7!
        0x20, 0x00, 0x45, 0x04, 0x40,             // idx 7: cutpoint
        0x20, 0x01, 0xfd, 0x64, 0x0f,             // return bitmask(local1) = 0xffff
        0x0b,
        0x20, 0x00, 0x41, 0x01, 0x6b, 0x21, 0x00,
        0x0c, 0x00,
        0x0b,
        0x41, 0x00,
      ],
    );
    assert.ok(mod.length > 0);
    const sp = parseAndValidateSpec(
      JSON.stringify({
        schema: "zerolang-spec-v1",
        params: [{ name: "n", kind: "int", sort: "u32" }],
        returns: [{ name: "out", sort: "u32" }],
        requires: [],
        ensures: [{ op: "eq", a: { op: "result", name: "out" }, b: { op: "lit", sort: "u32", v: 0 } }],
      }),
      null,
    );
    assert.equal(sp.ok, true);
    if (sp.ok && hasZ3) {
      const em = emitWasm32ProofVcs(modFlip, "f", sp.spec, {
        schema: "zerolang-proof-hints-v1",
        target: "wasm32",
        regBindings: [],
        retBindings: [],
        invariants: [
          {
            label: "loop",
            offset: 7,
            expr: { op: "lit", sort: "bool", raw: "true", value: { lo: 1, hi: 0, bit64: 0 }, boolValue: true },
            ranking: { op: "zext", target: "u64", x: { op: "reg", name: "local0", sort: "u32" } },
          },
        ],
      });
      assert.equal(em.ok, true);
      if (em.ok) {
        const retVc = em.vcs.find((v) => v.name.startsWith("vc_loop_7_") && v.name.endsWith("_ret"));
        assert.ok(retVc !== undefined);
        // Because local 1 is mutated in the loop prefix [3..6], local 1 MUST be havoced (wl_7_local1),
        // so claiming `out == 0` MUST be REFUTED (`sat`)!
        assert.equal(runZ3(retVc.smt2), "sat", "Finding 4: v128 local mutated in loop prefix must be havoced and REFUTE false spec");
      }
    }
  }

  // Finding 5: type-indexed block signatures (`typeidx`) resolve result arity from mod.types (and refuse parameterized block types).
  {
    // Type 0: () -> (i32); Type 1: () -> (i32). Body: block (type 1) { i32.const 7; br 0 } end
    const modTypeIdx = makeMod(
      [{ params: [], results: [0x7f] }, { params: [], results: [0x7f] }],
      [],
      [0x02, 0x01, 0x41, 0x07, 0x0c, 0x00, 0x0b],
    );
    const sp7 = parseAndValidateSpec(
      JSON.stringify({
        schema: "zerolang-spec-v1",
        params: [],
        returns: [{ name: "out", sort: "u32" }],
        requires: [],
        ensures: [{ op: "eq", a: { op: "result", name: "out" }, b: { op: "lit", sort: "u32", v: 7 } }],
      }),
      null,
    );
    assert.equal(sp7.ok, true);
    if (sp7.ok && hasZ3) {
      const em = emitWasm32ProofVcs(modTypeIdx, "f", sp7.spec, null);
      assert.equal(em.ok, true);
      if (em.ok) {
        const vc = em.vcs.find((v) => v.name === "vc_entry_0_ret");
        assert.ok(vc !== undefined);
        assert.equal(runZ3(vc.smt2), "unsat", "Finding 5: type-indexed block returning 7 must preserve branch result and PROVE out == 7");
      }
    }
    // Parameterized type-indexed block (Type 1: (i32) -> (i32)) must fail closed (`prove-unmodeled-insn`)
    const modParamBlock = makeMod(
      [{ params: [0x7f], results: [0x7f] }, { params: [0x7f], results: [0x7f] }],
      [],
      [0x20, 0x00, 0x02, 0x01, 0x0b],
    );
    const sp1 = parseAndValidateSpec(
      JSON.stringify({
        schema: "zerolang-spec-v1",
        params: [{ name: "x", kind: "int", sort: "u32" }],
        returns: [{ name: "out", sort: "u32" }],
        requires: [],
        ensures: [{ op: "eq", a: { op: "result", name: "out" }, b: { op: "param", name: "x" } }],
      }),
      null,
    );
    assert.equal(sp1.ok, true);
    if (sp1.ok) {
      const emParam = emitWasm32ProofVcs(modParamBlock, "f", sp1.spec, null);
      assert.equal(emParam.ok, false);
      if (!emParam.ok) assert.equal(emParam.code, "prove-unmodeled-insn");
    }
  }

  // Finding 6: 64-bit bounds check catches 33-bit wraparound: `addr=0xffffffff + offset=0xffffffff + width=4 = 2^33 + 2`!
  // Previously wrapped to `2 <= 65536` in 33 bits and FALSELY PROVED trap-free!
  {
    // func (addr: i32) -> i32 { local.get 0; i32.load align=2 offset=0xffffffff }
    // LEB128 u32(0xffffffff) = ff ff ff ff 0f
    const modWrap = makeMod(
      [{ params: [0x7f], results: [0x7f] }],
      [],
      [0x20, 0x00, 0x28, 0x02, 0xff, 0xff, 0xff, 0xff, 0x0f],
    );
    const spWrap = parseAndValidateSpec(
      JSON.stringify({
        schema: "zerolang-spec-v1",
        params: [{ name: "addr", kind: "int", sort: "u32" }],
        returns: [{ name: "out", sort: "u32" }],
        requires: [{ op: "eq", a: { op: "param", name: "addr" }, b: { op: "lit", sort: "u32", v: "0xffffffff" } }],
        ensures: [{ op: "eq", a: { op: "result", name: "out" }, b: { op: "result", name: "out" } }],
      }),
      null,
    );
    assert.equal(spWrap.ok, true);
    if (spWrap.ok && hasZ3) {
      const emWrap = emitWasm32ProofVcs(modWrap, "f", spWrap.spec, null);
      assert.equal(emWrap.ok, true);
      if (emWrap.ok) {
        const vc = emWrap.vcs.find((v) => v.name === "vc_entry_0_ret");
        assert.ok(vc !== undefined);
        assert.equal(runZ3(vc.smt2), "sat", "Finding 6: 0xffffffff + 0xffffffff + 4 MUST fail 64-bit bounds check (sat), not wrap in 33 bits");
      }
    }
  }

  // Review Thread 1 (PRRT_kwDOSejWrM7GooPp): imported linear memory (min=1 page = 65536 B) must be modeled
  // with 65536 bytes instead of 0 bytes, so valid in-bounds loads PROVE instead of being falsely REFUTED.
  {
    const sec = (id: number, body: number[]): number[] => [id, body.length, ...body];
    // Type 0: (i32) -> (i32)
    const typeSec = sec(1, [1, 0x60, 1, 0x7f, 1, 0x7f]);
    // Import 0: env.memory (kind=0x02 memory, flags=0x00, min=1 page)
    const importSec = sec(2, [1, 3, 0x65, 0x6e, 0x76, 3, 0x6d, 0x65, 0x6d, 0x02, 0x00, 1]);
    // Func 0: type 0
    const funcSec = sec(3, [1, 0]);
    // Export "f" -> func 0
    const exportSec = sec(7, [1, 1, 0x66, 0x00, 0]);
    // Code: local.get 0; i32.load8_u align=0 offset=0; end
    const codeBody = [0, 0x20, 0x00, 0x2d, 0x00, 0x00, 0x0b];
    const codeSec = sec(10, [1, codeBody.length, ...codeBody]);
    const modImpMem = [0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, ...typeSec, ...importSec, ...funcSec, ...exportSec, ...codeSec];
    const spImp = parseAndValidateSpec(
      JSON.stringify({
        schema: "zerolang-spec-v1",
        params: [{ name: "p", kind: "int", sort: "u32" }],
        returns: [{ name: "out", sort: "u32" }],
        requires: [{ op: "ult", a: { op: "param", name: "p" }, b: { op: "lit", sort: "u32", v: 100 } }],
        ensures: [{ op: "ult", a: { op: "result", name: "out" }, b: { op: "lit", sort: "u32", v: 256 } }],
      }),
      null,
    );
    assert.equal(spImp.ok, true);
    if (spImp.ok && hasZ3) {
      const emImp = emitWasm32ProofVcs(modImpMem, "f", spImp.spec, null);
      assert.equal(emImp.ok, true, emImp.ok ? "" : emImp.message);
      if (emImp.ok) {
        const vc = emImp.vcs.find((v) => v.name === "vc_entry_0_ret");
        assert.ok(vc !== undefined);
        assert.equal(runZ3(vc.smt2), "unsat", "Imported memory (min=1 page) must PROVE valid in-bounds load");
      }
    }
  }

  // Review Thread 2 (PRRT_kwDOSejWrM7GooPr): decoded but invalid WebAssembly module (type mismatch:
  // function returns i32, body leaves i64 on stack) MUST fail closed with `prove-invalid-module`.
  {
    const modInvalid = makeMod(
      [{ params: [], results: [0x7f] }],
      [],
      [0x42, 0x00], // i64.const 0 (wrong return type for () -> i32!)
    );
    const spInv = parseAndValidateSpec(
      JSON.stringify({
        schema: "zerolang-spec-v1",
        params: [],
        returns: [{ name: "out", sort: "u32" }],
        requires: [],
        ensures: [{ op: "eq", a: { op: "result", name: "out" }, b: { op: "lit", sort: "u32", v: 0 } }],
      }),
      null,
    );
    assert.equal(spInv.ok, true);
    if (spInv.ok) {
      const emInv = emitWasm32ProofVcs(modInvalid, "f", spInv.spec, null);
      assert.equal(emInv.ok, false);
      if (!emInv.ok) assert.equal(emInv.code, "prove-invalid-module");
    }
  }

  // Review Thread 3 (PRRT_kwDOSejWrM7GooPt): `select` between two lane-backed SIMD `v128` values
  // (`i8x16.splat(0x80)` vs `i8x16.splat(0x00)`) must emit valid SMT2 and PROVE `i8x16.bitmask`!
  {
    // func (c: i32) -> i32:
    //   i32.const 128 (41 80 01); i8x16.splat (fd 0f)
    //   i32.const 0 (41 00); i8x16.splat (fd 0f)
    //   local.get 0; select (1c 01 7b = typed select v128)
    //   i8x16.bitmask (fd 64)
    const modV128Sel = makeMod(
      [{ params: [0x7f], results: [0x7f] }],
      [],
      [0x41, 0x80, 0x01, 0xfd, 0x0f, 0x41, 0x00, 0xfd, 0x0f, 0x20, 0x00, 0x1c, 0x01, 0x7b, 0xfd, 0x64],
    );
    const spSel = parseAndValidateSpec(
      JSON.stringify({
        schema: "zerolang-spec-v1",
        params: [{ name: "c", kind: "int", sort: "u32" }],
        returns: [{ name: "out", sort: "u32" }],
        requires: [],
        ensures: [
          {
            op: "eq",
            a: { op: "result", name: "out" },
            b: {
              op: "ite",
              cond: { op: "ne", a: { op: "param", name: "c" }, b: { op: "lit", sort: "u32", v: 0 } },
              then: { op: "lit", sort: "u32", v: 65535 },
              else: { op: "lit", sort: "u32", v: 0 },
            },
          },
        ],
      }),
      null,
    );
    assert.equal(spSel.ok, true);
    if (spSel.ok && hasZ3) {
      const emSel = emitWasm32ProofVcs(modV128Sel, "f", spSel.spec, null);
      assert.equal(emSel.ok, true, emSel.ok ? "" : emSel.message);
      if (emSel.ok) {
        const vc = emSel.vcs.find((v) => v.name === "vc_entry_0_ret");
        assert.ok(vc !== undefined);
        assert.equal(runZ3(vc.smt2), "unsat", "Lane-backed v128 select must emit valid SMT2 and PROVE exact bitmask result");
      }
    }
  }

  // Security Review Finding 3 (at fdff779b): `frame_outside` MUST keep 64-bit unsigned interval —
  // `off = 0x1_0000_0000, len = 4` must NEVER truncate to `[p + 0, p + 4)` and authorize a write at `p + 0`!
  {
    // func (p: i32) -> () { local.get 0; i32.const 99; i32.store8 align=0 offset=0 }
    const modWriteP0 = makeMod(
      [{ params: [0x7f], results: [] }],
      [],
      [0x20, 0x00, 0x41, 0xe3, 0x00, 0x3a, 0x00, 0x00],
    );
    const spFrameTrunc = parseAndValidateSpec(
      JSON.stringify({
        schema: "zerolang-spec-v1",
        params: [{ name: "p", kind: "ptr", elem: "u8", access: "readwrite", fixed_span: 16 }],
        returns: [],
        requires: [{ op: "ult", a: { op: "param", name: "p" }, b: { op: "lit", sort: "u64", v: 1000 } }],
        ensures: [
          {
            op: "frame_outside",
            ptr: "p",
            off: { op: "lit", sort: "u64", v: "0x100000000" },
            len: { op: "lit", sort: "u64", v: 4 },
          },
        ],
      }),
      null,
    );
    assert.equal(spFrameTrunc.ok, true);
    if (spFrameTrunc.ok && hasZ3) {
      const em = emitWasm32ProofVcs(modWriteP0, "f", spFrameTrunc.spec, null);
      assert.equal(em.ok, true, em.ok ? "" : em.message);
      if (em.ok) {
        const vc = em.vcs.find((v) => v.name === "vc_entry_0_ret");
        assert.ok(vc !== undefined);
        assert.equal(runZ3(vc.smt2), "sat", "Finding 3: frame_outside(p, 0x100000000, 4) MUST NOT authorize write at p+0");
      }
    }
  }

  // Security Review Finding 4 (at fdff779b): quantified-address keys MUST be injective!
  // `ptr="a_b", var="c"` and `ptr="a", var="b_c"` previously collided on `"__addr_a_b_c"`,
  // causing `load_u8(a_b, c) == load_u8(a, b_c)` to FALSELY PROVE on arbitrary distinct pointers!
  {
    const modNoop2 = makeMod([{ params: [0x7f, 0x7f], results: [] }], [], []);
    const spCollide = parseAndValidateSpec(
      JSON.stringify({
        schema: "zerolang-spec-v1",
        params: [
          { name: "a_b", kind: "ptr", elem: "u8", access: "read", fixed_span: 16 },
          { name: "a", kind: "ptr", elem: "u8", access: "read", fixed_span: 16 },
        ],
        returns: [],
        requires: [
          { op: "ult", a: { op: "param", name: "a_b" }, b: { op: "lit", sort: "u64", v: 1000 } },
          { op: "ult", a: { op: "param", name: "a" }, b: { op: "lit", sort: "u64", v: 1000 } },
        ],
        ensures: [
          {
            op: "forall_u64",
            var: "c",
            lo: { op: "lit", sort: "u64", v: 0 },
            hi: { op: "lit", sort: "u64", v: 1 },
            body: {
              op: "forall_u64",
              var: "b_c",
              lo: { op: "lit", sort: "u64", v: 0 },
              hi: { op: "lit", sort: "u64", v: 1 },
              body: {
                op: "eq",
                a: { op: "load_u8", mem: "pre", ptr: "a_b", off: { op: "var", name: "c" } },
                b: { op: "load_u8", mem: "pre", ptr: "a", off: { op: "var", name: "b_c" } },
              },
            },
          },
        ],
      }),
      null,
    );
    assert.equal(spCollide.ok, true);
    if (spCollide.ok && hasZ3) {
      const em = emitWasm32ProofVcs(modNoop2, "f", spCollide.spec, null);
      assert.equal(em.ok, true, em.ok ? "" : em.message);
      if (em.ok) {
        const vc = em.vcs.find((v) => v.name === "vc_entry_0_ret");
        assert.ok(vc !== undefined);
        assert.equal(runZ3(vc.smt2), "sat", "Finding 4: a_b+c and a+b_c must NOT collide into one SMT term");
      }
    }
  }

  // Security Review Finding 5 (at fdff779b): spec `load` offsets MUST check declared pointer span
  // and 65-bit linear-memory address definedness BEFORE narrowing u64 -> 32!
  {
    const modNoopPtr = makeMod([{ params: [0x7f, 0x7f], results: [] }], [], []);
    // (a) `load_u8(p, 0x100000000) == load_u8(p, 0)` previously truncated 0x100000000 to 0 and FALSELY PROVED!
    const spLoadHi = parseAndValidateSpec(
      JSON.stringify({
        schema: "zerolang-spec-v1",
        params: [
          { name: "p", kind: "ptr", elem: "u8", access: "read", span_param: "len" },
          { name: "len", kind: "int", sort: "u64" },
        ],
        returns: [],
        requires: [
          { op: "ult", a: { op: "param", name: "p" }, b: { op: "lit", sort: "u64", v: 1000 } },
          { op: "eq", a: { op: "param", name: "len" }, b: { op: "lit", sort: "u64", v: 4 } },
        ],
        ensures: [
          {
            op: "eq",
            a: { op: "load_u8", mem: "pre", ptr: "p", off: { op: "lit", sort: "u64", v: "0x100000000" } },
            b: { op: "load_u8", mem: "pre", ptr: "p", off: { op: "lit", sort: "u64", v: 0 } },
          },
        ],
      }),
      null,
    );
    assert.equal(spLoadHi.ok, true);
    if (spLoadHi.ok && hasZ3) {
      const em = emitWasm32ProofVcs(modNoopPtr, "f", spLoadHi.spec, null);
      assert.equal(em.ok, true, em.ok ? "" : em.message);
      if (em.ok) {
        const vc = em.vcs.find((v) => v.name === "vc_entry_0_ret");
        assert.ok(vc !== undefined);
        assert.equal(runZ3(vc.smt2), "sat", "Finding 5a: load at u64 offset 0x100000000 MUST fail definedness check");
      }
    }
    // (b) `load_u8(p, len) == load_u8(p, len)` reads 1 byte PAST declared span `len` -> MUST fail span check!
    const spLoadSpan = parseAndValidateSpec(
      JSON.stringify({
        schema: "zerolang-spec-v1",
        params: [
          { name: "p", kind: "ptr", elem: "u8", access: "read", span_param: "len" },
          { name: "len", kind: "int", sort: "u64" },
        ],
        returns: [],
        requires: [
          { op: "ult", a: { op: "param", name: "p" }, b: { op: "lit", sort: "u64", v: 1000 } },
          { op: "eq", a: { op: "param", name: "len" }, b: { op: "lit", sort: "u64", v: 4 } },
        ],
        ensures: [
          {
            op: "eq",
            a: { op: "load_u8", mem: "pre", ptr: "p", off: { op: "param", name: "len" } },
            b: { op: "load_u8", mem: "pre", ptr: "p", off: { op: "param", name: "len" } },
          },
        ],
      }),
      null,
    );
    assert.equal(spLoadSpan.ok, true);
    if (spLoadSpan.ok && hasZ3) {
      const em = emitWasm32ProofVcs(modNoopPtr, "f", spLoadSpan.spec, null);
      assert.equal(em.ok, true, em.ok ? "" : em.message);
      if (em.ok) {
        const vc = em.vcs.find((v) => v.name === "vc_entry_0_ret");
        assert.ok(vc !== undefined);
        assert.equal(runZ3(vc.smt2), "sat", "Finding 5b: load past declared pointer span MUST fail span check");
      }
    }
  }

  // Security Review Finding 6 (at fdff779b): leading-zero local aliases (`local01` vs `local1`)
  // MUST be rejected by BOTH `parseProofHints` and `emitWasm32ProofVcs` (`buildWasmBindings`)!
  {
    const modTwo = makeMod([{ params: [0x7f, 0x7f], results: [0x7f] }], [], [0x20, 0x01]);
    const spTwo = parseAndValidateSpec(
      JSON.stringify({
        schema: "zerolang-spec-v1",
        params: [
          { name: "a", kind: "int", sort: "u32" },
          { name: "b", kind: "int", sort: "u32" },
        ],
        returns: [{ name: "out", sort: "u32" }],
        requires: [],
        ensures: [{ op: "eq", a: { op: "result", name: "out" }, b: { op: "param", name: "a" } }],
      }),
      null,
    );
    assert.equal(spTwo.ok, true);
    if (spTwo.ok) {
      const hLeading = parseProofHints(
        JSON.stringify({
          schema: "zerolang-proof-hints-v1",
          target: "wasm32",
          reg_bindings: { a: "local01", b: "local1" },
        }),
        spTwo.spec,
      );
      assert.equal(hLeading.ok, false, "Finding 6: parseProofHints must reject leading-zero alias local01");
      if (!hLeading.ok) assert.equal(hLeading.code, "hints-invalid-reg");

      const emLeading = emitWasm32ProofVcs(modTwo, "f", spTwo.spec, {
        schema: "zerolang-proof-hints-v1",
        target: "wasm32",
        regBindings: [
          { param: "a", reg: "local01" },
          { param: "b", reg: "local1" },
        ],
        retBindings: [],
        invariants: [],
      });
      assert.equal(emLeading.ok, false, "Finding 6: buildWasmBindings must reject leading-zero alias local01");
      if (!emLeading.ok) assert.equal(emLeading.code, "prove-invalid-bindings");
    }
  }

  // Review Thread PRRT_kwDOSejWrM7GqYzx: explicit `ret_bindings` local (e.g. `local0`) MUST be honored
  // when lowering `result` expressions rather than silently reading `ret0`!
  {
    // func (x: i32) -> i32 { i32.const 11; local.set 0; i32.const 99 }
    //   41 0b     i32.const 11
    //   21 00     local.set 0
    //   41 e3 00  i32.const 99 (signed LEB128 for 99 = 0x63 -> 0xe3 0x00)
    const modRetLocal = makeMod([{ params: [0x7f], results: [0x7f] }], [], [0x41, 0x0b, 0x21, 0x00, 0x41, 0xe3, 0x00]);
    const mkRetSpec = (val: number) => parseAndValidateSpec(
      JSON.stringify({
        schema: "zerolang-spec-v1",
        params: [{ name: "x", kind: "int", sort: "u32" }],
        returns: [{ name: "out", sort: "u32" }],
        requires: [],
        ensures: [{ op: "eq", a: { op: "result", name: "out" }, b: { op: "lit", sort: "u32", v: val } }],
      }),
      null,
    );
    const sp99 = mkRetSpec(99);
    const sp11 = mkRetSpec(11);
    assert.equal(sp99.ok, true);
    assert.equal(sp11.ok, true);
    if (sp99.ok && sp11.ok && hasZ3) {
      const retHints = {
        schema: "zerolang-proof-hints-v1" as const,
        target: "wasm32" as const,
        regBindings: [],
        retBindings: [{ result: "out", loc: "local0" }],
        invariants: [],
      };
      // Claiming out == 99 (ret0, NOT local0!) MUST REFUTE (`sat`)!
      const em99 = emitWasm32ProofVcs(modRetLocal, "f", sp99.spec, retHints);
      assert.equal(em99.ok, true, em99.ok ? "" : em99.message);
      if (em99.ok) {
        const vc = em99.vcs.find((v) => v.name === "vc_entry_0_ret");
        assert.ok(vc !== undefined);
        assert.equal(runZ3(vc.smt2), "sat", "Explicit ret_bindings local0 must NOT read ret0 (99)");
      }
      // Claiming out == 11 (local0!) MUST PROVE (`unsat`)!
      const em11 = emitWasm32ProofVcs(modRetLocal, "f", sp11.spec, retHints);
      assert.equal(em11.ok, true, em11.ok ? "" : em11.message);
      if (em11.ok) {
        const vc = em11.vcs.find((v) => v.name === "vc_entry_0_ret");
        assert.ok(vc !== undefined);
        assert.equal(runZ3(vc.smt2), "unsat", "Explicit ret_bindings local0 must PROVE local0 == 11");
      }
    }
  }

  // Security Review Finding 1 (MED at 41ae2c52): arithmetic `spanExpr` (`4 * n`) imported from a contract
  // MUST be enforced on spec `load` and `frame_outside` (matching `evalSpanExpr` in `eval.ts`)!
  {
    const modNoopSpan = makeMod([{ params: [0x7f, 0x7f], results: [] }], [], []);
    const mkSpanSpec = (ensures: unknown[]) => ({
      schema: "zerolang-spec-v1" as const,
      params: [
        {
          name: "p",
          kind: "ptr" as const,
          elem: "u8" as const,
          access: "readwrite" as const,
          spanExpr: { op: "mul" as const, a: { op: "param" as const, name: "n" }, b: { op: "const" as const, value: 4 } },
          spanParam: null,
          fixedSpan: null,
          nullable: false,
        },
        { name: "n", kind: "int" as const, sort: "u64" as const, min: null, max: null },
      ],
      returns: [],
      lets: [],
      folds: [],
      requires: [
        { op: "cmp" as const, cmpOp: "ult" as const, a: { op: "param" as const, name: "p" }, b: { op: "lit" as const, sort: "u64" as const, raw: "1000", value: { lo: 1000, hi: 0, bit64: 0 }, boolValue: false } },
        { op: "cmp" as const, cmpOp: "eq" as const, a: { op: "param" as const, name: "n" }, b: { op: "lit" as const, sort: "u64" as const, raw: "2", value: { lo: 2, hi: 0, bit64: 0 }, boolValue: false } },
      ],
      ensures: ensures as never,
      disjointPairs: [],
      stackBytes: 0,
      redZoneBytes: 0,
      contractId: null,
      contractVersion: null,
    });
    if (hasZ3) {
      // With n == 2, arithmetic span is 4 * 2 = 8 bytes: load_u8(p, 8) is 1 byte PAST span -> MUST REFUTE (sat)!
      const spOob = mkSpanSpec([
        {
          op: "cmp",
          cmpOp: "eq",
          a: { op: "load", width: 1, mem: "pre", ptr: "p", off: { op: "lit", sort: "u64", raw: "8", value: { lo: 8, hi: 0, bit64: 0 }, boolValue: false } },
          b: { op: "load", width: 1, mem: "pre", ptr: "p", off: { op: "lit", sort: "u64", raw: "8", value: { lo: 8, hi: 0, bit64: 0 }, boolValue: false } },
        },
      ]);
      const emOob = emitWasm32ProofVcs(modNoopSpan, "f", spOob, null);
      assert.equal(emOob.ok, true, emOob.ok ? "" : emOob.message);
      if (emOob.ok) {
        const vc = emOob.vcs.find((v) => v.name === "vc_entry_0_ret");
        assert.ok(vc !== undefined);
        assert.equal(runZ3(vc.smt2), "sat", "Finding 1 (41ae2c52): load past arithmetic spanExpr 4*n MUST refute");
      }
      // load_u8(p, 7) is within 4 * 2 = 8 bytes -> MUST PROVE (unsat)!
      const spIn = mkSpanSpec([
        {
          op: "cmp",
          cmpOp: "eq",
          a: { op: "load", width: 1, mem: "pre", ptr: "p", off: { op: "lit", sort: "u64", raw: "7", value: { lo: 7, hi: 0, bit64: 0 }, boolValue: false } },
          b: { op: "load", width: 1, mem: "pre", ptr: "p", off: { op: "lit", sort: "u64", raw: "7", value: { lo: 7, hi: 0, bit64: 0 }, boolValue: false } },
        },
      ]);
      const emIn = emitWasm32ProofVcs(modNoopSpan, "f", spIn, null);
      assert.equal(emIn.ok, true, emIn.ok ? "" : emIn.message);
      if (emIn.ok) {
        const vc = emIn.vcs.find((v) => v.name === "vc_entry_0_ret");
        assert.ok(vc !== undefined);
        assert.equal(runZ3(vc.smt2), "unsat", "Finding 1 (41ae2c52): load inside arithmetic spanExpr 4*n MUST prove");
      }
      // frame_outside(p, 0, 12) exceeds 4 * 2 = 8 bytes -> MUST REFUTE (sat)!
      const spFrameOob = mkSpanSpec([
        {
          op: "frame_outside",
          ptr: "p",
          off: { op: "lit", sort: "u64", raw: "0", value: { lo: 0, hi: 0, bit64: 0 }, boolValue: false },
          len: { op: "lit", sort: "u64", raw: "12", value: { lo: 12, hi: 0, bit64: 0 }, boolValue: false },
        },
      ]);
      const emFOob = emitWasm32ProofVcs(modNoopSpan, "f", spFrameOob, null);
      assert.equal(emFOob.ok, true, emFOob.ok ? "" : emFOob.message);
      if (emFOob.ok) {
        const vc = emFOob.vcs.find((v) => v.name === "vc_entry_0_ret");
        assert.ok(vc !== undefined);
        assert.equal(runZ3(vc.smt2), "sat", "Finding 1 (41ae2c52): frame_outside past arithmetic spanExpr 4*n MUST refute");
      }
    }
  }

  // Security Review Finding 2 (MED at 41ae2c52): oversized (>u32) hex pointer constants AND wider (`i64`)
  // pointer locals MUST fail closed instead of silently truncating to 32 bits!
  {
    const modNoop0 = makeMod([{ params: [], results: [] }], [], []);
    const spConstPtr = parseAndValidateSpec(
      JSON.stringify({
        schema: "zerolang-spec-v1",
        params: [{ name: "p", kind: "ptr", elem: "u8", access: "read", fixed_span: 16 }],
        returns: [],
        requires: [],
        ensures: [{ op: "mem_unchanged_all" }],
      }),
      null,
    );
    assert.equal(spConstPtr.ok, true);
    if (spConstPtr.ok) {
      // (a) Oversized 0x100000000 constant rejected by BOTH parseProofHints and emitWasm32ProofVcs!
      const hOver = parseProofHints(
        JSON.stringify({ schema: "zerolang-proof-hints-v1", target: "wasm32", reg_bindings: { p: "0x100000000" } }),
        spConstPtr.spec,
      );
      assert.equal(hOver.ok, false, "Finding 2 (41ae2c52): parseProofHints must reject >u32 hex pointer constant");
      if (!hOver.ok) assert.equal(hOver.code, "hints-invalid-reg");

      const emOver = emitWasm32ProofVcs(modNoop0, "f", spConstPtr.spec, {
        schema: "zerolang-proof-hints-v1",
        target: "wasm32",
        regBindings: [{ param: "p", reg: "0x100000000" }],
        retBindings: [],
        invariants: [],
      });
      assert.equal(emOver.ok, false, "Finding 2 (41ae2c52): emitWasm32ProofVcs must reject >u32 hex pointer constant");
      if (!emOver.ok) assert.equal(emOver.code, "prove-invalid-bindings");

      // (b) Wider `i64` (0x7e) wasm local bound to `ptr` param MUST fail closed with `prove-invalid-bindings`!
      const modI64Ptr = makeMod([{ params: [0x7e], results: [] }], [], []);
      const emI64 = emitWasm32ProofVcs(modI64Ptr, "f", spConstPtr.spec, null);
      assert.equal(emI64.ok, false, "Finding 2 (41ae2c52): i64 local bound to wasm32 ptr param must fail closed");
      if (!emI64.ok) assert.equal(emI64.code, "prove-invalid-bindings");
    }
  }

  // Security Review MED DoS (at 8dd3fc88): a deep arithmetic `spanExpr` plus hundreds of small `load`
  // comparisons MUST memoize shared span subterms and enforce `termBudget` BEFORE allocating hundreds
  // of MiB, failing closed promptly with `prove-term-budget` and bounded heap growth!
  {
    const modNoopSpan = makeMod([{ params: [0x7f, 0x7f], results: [] }], [], []);
    // Build a depth-24 DAG-like `spanExpr`: `add(s_{k-1}, s_{k-1})` (only 25 JSON nodes; previously 2^24 > 16M chars per load!).
    let deepSpan: Record<string, unknown> = { op: "param", name: "n" };
    for (let d = 0; d < 24; d++) {
      deepSpan = { op: "add", a: deepSpan, b: deepSpan };
    }
    const manyLoads: unknown[] = [];
    for (let i = 0; i < 500; i++) {
      manyLoads.push({
        op: "cmp",
        cmpOp: "eq",
        a: { op: "load", width: 1, mem: "pre", ptr: "p", off: { op: "lit", sort: "u64", raw: String(i), value: { lo: i, hi: 0, bit64: 0 }, boolValue: false } },
        b: { op: "load", width: 1, mem: "post", ptr: "p", off: { op: "lit", sort: "u64", raw: String(i), value: { lo: i, hi: 0, bit64: 0 }, boolValue: false } },
      });
    }
    const dosSpec = {
      schema: "zerolang-spec-v1" as const,
      contractId: null,
      contractVersion: null,
      params: [
        { name: "p", kind: "ptr" as const, elem: "u8" as const, access: "read" as const, fixedSpan: null, spanParam: null, spanExpr: deepSpan as never, nullable: false },
        { name: "n", kind: "int" as const, sort: "u64" as const, min: null, max: null },
      ],
      returns: [],
      lets: [],
      folds: [],
      requires: [],
      ensures: manyLoads as never,
      disjointPairs: [],
      stackBytes: 0,
      redZoneBytes: 0,
    };
    const heapBefore = process.memoryUsage().heapUsed;
    const t0 = Date.now();
    const emDos = emitWasm32ProofVcs(modNoopSpan, "f", dosSpec, null);
    const elapsed = Date.now() - t0;
    const heapDeltaMb = (process.memoryUsage().heapUsed - heapBefore) / (1024 * 1024);
    assert.ok(elapsed < 2_000, `MED DoS repro must finish in < 2000ms (got ${String(elapsed)}ms)`);
    assert.ok(heapDeltaMb < 64, `MED DoS repro must stay under 64 MiB heap delta (got ${heapDeltaMb.toFixed(1)} MiB)`);
    // With memoized `wspan_N` + `wspok_N`, 500 loads stay compact (~80 KB) OR refuse on `prove-term-budget` if over cap!
    if (!emDos.ok) {
      assert.equal(emDos.code, "prove-term-budget");
    }

    // Now force actual `termBudget` exhaustion via 20,000 small `load` comparisons -> MUST fail closed
    // immediately with `code: "prove-term-budget"` before allocating hundreds of MiB!
    const hugeLoads: unknown[] = [];
    for (let i = 0; i < 20_000; i++) {
      hugeLoads.push({
        op: "cmp",
        cmpOp: "eq",
        a: { op: "load", width: 1, mem: "pre", ptr: "p", off: { op: "lit", sort: "u64", raw: "0", value: { lo: 0, hi: 0, bit64: 0 }, boolValue: false } },
        b: { op: "load", width: 1, mem: "post", ptr: "p", off: { op: "lit", sort: "u64", raw: "0", value: { lo: 0, hi: 0, bit64: 0 }, boolValue: false } },
      });
    }
    const exhaustSpec = { ...dosSpec, ensures: hugeLoads as never };
    const heapBefore2 = process.memoryUsage().heapUsed;
    const t1 = Date.now();
    const emExhaust = emitWasm32ProofVcs(modNoopSpan, "f", exhaustSpec, null);
    const elapsed2 = Date.now() - t1;
    const heapDeltaMb2 = (process.memoryUsage().heapUsed - heapBefore2) / (1024 * 1024);
    assert.equal(emExhaust.ok, false, "MED DoS: 20,000 load obligations must refuse via shared termBudget");
    if (!emExhaust.ok) assert.equal(emExhaust.code, "prove-term-budget");
    assert.ok(elapsed2 < 2_000, `MED DoS exhaustion must fail fast in < 2000ms (got ${String(elapsed2)}ms)`);
    assert.ok(heapDeltaMb2 < 64, `MED DoS exhaustion must stay under 64 MiB heap delta (got ${heapDeltaMb2.toFixed(1)} MiB)`);
  }
});
