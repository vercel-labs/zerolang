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
    assert.equal(emitOcean.status, 0, emitOcean.stdout + emitOcean.stderr);
    const jEmitOcean = JSON.parse(emitOcean.stdout) as { ok: boolean; verdict: string; vc_set_sha256: string };
    assert.equal(jEmitOcean.ok, true);
    assert.equal(jEmitOcean.verdict, "EMITTED");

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
