/**
 * PR 1 tests for WebAssembly Threads & Atomics (`vercel-labs/zerolang#670`):
 *   1. Four opt-in threads targets/profiles (`wasm32-core-threads`, `wasm32-browser-threads`,
 *      `wasm64-core-threads`, `wasm64-browser-threads`), derived arch/threads predicates,
 *      shared memory limits policies, and shared `env.memory` import gating.
 *   2. Dual decoders (`decode.ts` + `oracle.ts` + `cross-check.ts`): `0x03`/`0x07` bounded
 *      shared limits, all 67 `0xfe` opcodes, non-minimal 5-byte LEB128 sub-opcodes, >4 GiB
 *      64-bit memarg offsets, and negative fixtures (`0x02`/`0x06`/`0x08`, shared tables,
 *      unallocated `0xfe` gaps, non-zero `atomic.fence` byte, multi-memory `align >= 64`).
 *   3. All 3 validators (`validateWasmModuleBytes`, `validateDecodedWasmModule`, and
 *      interpreter `validateWasmModule` + `instantiateModule`): exact natural alignment,
 *      V8 parity, profile/feature conflict refusal, and constructed AST/IR refusal.
 *   4. Complete fail-closed consumer gate matrix (direct APIs + CLI) across 6 fixtures,
 *      including feature-free modules under threads targets and preserved legacy refusal codes.
 */
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import { buildWasmThreadsCorpusModule } from "../scripts/wasm-third-decoder/corpus.ts";
import { buildWasmCoverageMap } from "../src/coverage/map.ts";
import { emitWasm32ProofVcs, parseAndValidateSpec, verifySideChannelWasm32 } from "../src/experimental/prove/index.ts";
import { PROJECT_SCHEMA } from "../src/project/project.ts";
import { verifyProject } from "../src/verify/project-verify.ts";
import {
  WASM32_BROWSER_PROFILE,
  WASM32_BROWSER_THREADS_PROFILE,
  WASM32_BROWSER_THREADS_TARGET,
  WASM32_CORE_THREADS_TARGET,
  WASM32_LEAF_PROFILE,
  WASM32_THREADS_PROFILE,
  WASM64_BROWSER_PROFILE,
  WASM64_BROWSER_THREADS_PROFILE,
  WASM64_BROWSER_THREADS_TARGET,
  WASM64_CORE_THREADS_TARGET,
  WASM64_LEAF_PROFILE,
  WASM64_THREADS_PROFILE,
  WASM_END_BYTE,
  WASM_MAGIC,
  WASM_TARGETS,
  WASM_VERSION,
  crossCheckWasmInstructions,
  crossCheckWasmModule,
  decodeWasmInstructions,
  decodeWasmModule,
  isWasm32Target,
  isWasm64Target,
  isWasmThreadsProfile,
  isWasmThreadsTarget,
  proposeWasmOffsets,
  validateDecodedWasmModule,
  validateWasmImportForProfile,
  validateWasmMemoryLimits,
  validateWasmModuleBytes,
  validateWasmTargetAndAbi,
  verifyWasmLeaf,
  verifyWasmModuleLeaf,
  type WasmDecodedModule,
} from "../src/wasm/index.ts";
import { lowerDecodedWasmModule } from "../src/wasm/interp/decode.ts";
import {
  decodeWasmModule as decodeInterpWasmModule,
  instantiateModule,
  validateWasmModule as validateInterpWasmModule,
  type WasmModule as InterpWasmModule,
} from "../src/wasm/interp/index.ts";
import { runCli } from "./harness.ts";

const wasmGlobal = (globalThis as unknown as { WebAssembly: { validate(bytes: Uint8Array): boolean } }).WebAssembly;

function fresh(): string {
  return mkdtempSync(join(tmpdir(), "zerolang-wasm-threads-pr1-"));
}

function uleb(n: number): number[] {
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

function sec(id: number, payload: readonly number[]): number[] {
  return [id, ...uleb(payload.length), ...payload];
}

function utf8(s: string): number[] {
  const b = Array.from(Buffer.from(s, "utf8"));
  return [...uleb(b.length), ...b];
}

function mod(...sections: readonly (readonly number[])[]): number[] {
  const out: number[] = [...WASM_MAGIC, ...WASM_VERSION];
  for (const s of sections) out.push(...s);
  return out;
}

function codeBody(insns: readonly number[]): number[] {
  const b = [0x00, ...insns, WASM_END_BYTE];
  return [...uleb(b.length), ...b];
}

test("threads targets, profiles, derived predicates, shared limits, and env.memory import policies", () => {
  const expectedWasm32 = new Set([
    "wasm32-core",
    "wasm32-wasi",
    "wasm32-browser",
    "wasm32-core-threads",
    "wasm32-browser-threads",
  ]);
  const expectedWasm64 = new Set([
    "wasm64-core",
    "wasm64-browser",
    "wasm64-core-threads",
    "wasm64-browser-threads",
  ]);
  const expectedThreads = new Set([
    "wasm32-core-threads",
    "wasm32-browser-threads",
    "wasm64-core-threads",
    "wasm64-browser-threads",
  ]);

  assert.equal(WASM_TARGETS.length, 9);
  for (const t of WASM_TARGETS) {
    assert.equal(isWasm32Target(t), expectedWasm32.has(t), `isWasm32Target(${t})`);
    assert.equal(isWasm64Target(t), expectedWasm64.has(t), `isWasm64Target(${t})`);
    assert.equal(isWasmThreadsTarget(t), expectedThreads.has(t), `isWasmThreadsTarget(${t})`);
  }
  assert.equal(isWasmThreadsTarget("unknown"), false);
  assert.equal(isWasmThreadsProfile(WASM32_LEAF_PROFILE), false);
  assert.equal(isWasmThreadsProfile(WASM64_BROWSER_PROFILE), false);
  assert.equal(isWasmThreadsProfile(WASM32_THREADS_PROFILE), true);
  assert.equal(isWasmThreadsProfile(WASM32_BROWSER_THREADS_PROFILE), true);
  assert.equal(isWasmThreadsProfile(WASM64_THREADS_PROFILE), true);
  assert.equal(isWasmThreadsProfile(WASM64_BROWSER_THREADS_PROFILE), true);

  assert.equal(validateWasmTargetAndAbi("wasm32-core-threads", WASM32_THREADS_PROFILE.id).ok, true);
  assert.equal(validateWasmTargetAndAbi("wasm32-browser-threads", WASM32_BROWSER_THREADS_PROFILE.id).ok, true);
  assert.equal(validateWasmTargetAndAbi("wasm64-core-threads", WASM64_THREADS_PROFILE.id).ok, true);
  assert.equal(validateWasmTargetAndAbi("wasm64-browser-threads", WASM64_BROWSER_THREADS_PROFILE.id).ok, true);
  assert.equal(WASM32_CORE_THREADS_TARGET.defaultAbi, WASM32_THREADS_PROFILE.id);
  assert.equal(WASM32_BROWSER_THREADS_TARGET.defaultAbi, WASM32_BROWSER_THREADS_PROFILE.id);
  assert.equal(WASM64_CORE_THREADS_TARGET.defaultAbi, WASM64_THREADS_PROFILE.id);
  assert.equal(WASM64_BROWSER_THREADS_TARGET.defaultAbi, WASM64_BROWSER_THREADS_PROFILE.id);

  // Shared memory limits policy checks
  assert.equal(validateWasmMemoryLimits({ min: 1, max: 4, shared: true }, WASM32_THREADS_PROFILE).ok, true);
  assert.equal(validateWasmMemoryLimits({ min: 1, max: 4, shared: false }, WASM32_THREADS_PROFILE).ok, true);
  assert.equal(validateWasmMemoryLimits({ min: 1, max: 4, shared: true }, WASM32_BROWSER_THREADS_PROFILE).ok, true);
  const reqShared = validateWasmMemoryLimits({ min: 1, max: 4, shared: false }, WASM32_BROWSER_THREADS_PROFILE);
  assert.equal(reqShared.ok, false);
  assert.equal(reqShared.code, "shared-memory-required");

  const disShared = validateWasmMemoryLimits({ min: 1, max: 4, shared: true }, WASM32_BROWSER_PROFILE);
  assert.equal(disShared.ok, false);
  assert.equal(disShared.code, "shared-memory-disallowed");

  assert.equal(
    validateWasmMemoryLimits({ min: 1, max: 16, memory64: true, shared: true }, WASM64_THREADS_PROFILE).ok,
    true,
  );
  const reqShared64 = validateWasmMemoryLimits(
    { min: 1, max: 16, memory64: true, shared: false },
    WASM64_BROWSER_THREADS_PROFILE,
  );
  assert.equal(reqShared64.ok, false);
  assert.equal(reqShared64.code, "shared-memory-required");

  // Shared env.memory import policy
  const sharedEnvMem = {
    module: "env",
    name: "memory",
    desc: { kind: "memory" as const, memoryType: { limits: { min: 1, max: 4, memory64: false, shared: true } } },
  };
  assert.equal(validateWasmImportForProfile(sharedEnvMem, null, WASM32_THREADS_PROFILE).ok, true);
  assert.equal(validateWasmImportForProfile(sharedEnvMem, null, WASM32_BROWSER_THREADS_PROFILE).ok, true);
  const impNotAllowed = validateWasmImportForProfile(sharedEnvMem, null, WASM32_BROWSER_PROFILE);
  assert.equal(impNotAllowed.ok, false);
  if (!impNotAllowed.ok) assert.equal(impNotAllowed.code, "import-not-allowed");

  const unsharedEnvMem = {
    module: "env",
    name: "memory",
    desc: { kind: "memory" as const, memoryType: { limits: { min: 1, max: 4, memory64: false, shared: false } } },
  };
  const unsharedCheck = validateWasmImportForProfile(unsharedEnvMem, null, WASM32_THREADS_PROFILE);
  assert.equal(unsharedCheck.ok, false);
  if (!unsharedCheck.ok) assert.equal(unsharedCheck.code, "shared-memory-required");

  const otherMem = {
    module: "other",
    name: "memory",
    desc: { kind: "memory" as const, memoryType: { limits: { min: 1, max: 4, memory64: false, shared: true } } },
  };
  const otherCheck = validateWasmImportForProfile(otherMem, null, WASM32_THREADS_PROFILE);
  assert.equal(otherCheck.ok, false);
  if (!otherCheck.ok) assert.equal(otherCheck.code, "import-not-allowed");

  const wasiImp = {
    module: "wasi_snapshot_preview1",
    name: "proc_exit",
    desc: { kind: "func" as const, typeIndex: 0 },
  };
  const wasiCheck = validateWasmImportForProfile(wasiImp, { params: ["i32"], results: [] }, WASM32_BROWSER_THREADS_PROFILE);
  assert.equal(wasiCheck.ok, false);
  if (!wasiCheck.ok) assert.equal(wasiCheck.code, "wasi-import-disallowed");
});

test("dual decoders decode and cross-check all 67 0xfe opcodes, 0x03/0x07 limits, and fail closed on negatives", () => {
  const m32 = buildWasmThreadsCorpusModule(false);
  const m64 = buildWasmThreadsCorpusModule(true);
  assert.equal(wasmGlobal.validate(new Uint8Array(m32)), true);
  assert.equal(wasmGlobal.validate(new Uint8Array(m64)), true);

  const d32 = decodeWasmModule(m32, { threads: true });
  assert.equal(d32.ok, true);
  if (d32.ok) {
    assert.equal(d32.module.memories[0]!.limits.shared, true);
    assert.equal(d32.module.memories[0]!.limits.memory64, false);
    const x32 = crossCheckWasmModule(m32, d32.module, { threads: true });
    assert.equal(x32.ok, true);
  }

  const d64 = decodeWasmModule(m64, { memory64: true, threads: true });
  assert.equal(d64.ok, true);
  if (d64.ok) {
    assert.equal(d64.module.memories[0]!.limits.shared, true);
    assert.equal(d64.module.memories[0]!.limits.memory64, true);
    const x64 = crossCheckWasmModule(m64, d64.module, { memory64: true, threads: true });
    assert.equal(x64.ok, true);
  }

  // Default-deny when threads=false preserves exact legacy refusal codes
  const def32 = decodeWasmModule(m32);
  assert.equal(def32.ok, false);
  if (!def32.ok) assert.equal(def32.code, "wasm-invalid-limits");
  const def64 = decodeWasmModule(m64, { memory64: true });
  assert.equal(def64.ok, false);
  if (!def64.ok) assert.equal(def64.code, "wasm-invalid-limits");
  const defFe = decodeWasmInstructions([0xfe, 0x03, 0x00]);
  assert.equal(defFe.ok, false);
  if (!defFe.ok) assert.equal(defFe.code, "wasm-unknown-opcode");

  // Negative decoder fixtures: unbounded shared 0x02/0x06, 0x08, shared table 0x03
  for (const badMem of [
    mod(sec(5, [1, 0x02, 1])),
    mod(sec(5, [1, 0x06, 1])),
    mod(sec(5, [1, 0x08, 1, 2])),
    mod(sec(4, [1, 0x70, 0x03, 1, 2])),
  ]) {
    assert.equal(wasmGlobal.validate(new Uint8Array(badMem)), false);
    const r = decodeWasmModule(badMem, { memory64: true, threads: true });
    assert.equal(r.ok, false);
    if (!r.ok) assert.equal(r.code, "wasm-invalid-limits");
  }

  // Negative instruction fixtures: unallocated 0xfe gaps, non-zero fence reserved byte, align>=64, truncated LEB
  for (const badSpan of [
    { bytes: [0xfe, 0x04, 0x02, 0x00], code: "wasm-unknown-opcode" },
    { bytes: [0xfe, 0x0f, 0x02, 0x00], code: "wasm-unknown-opcode" },
    { bytes: [0xfe, 0x4f, 0x02, 0x00], code: "wasm-unknown-opcode" },
    { bytes: [0xfe, 0x03, 0x01], code: "wasm-invalid-reserved" },
    { bytes: [0xfe, 0x10, 0x42, 0x00], code: "wasm-invalid-memarg" },
    { bytes: [0xfe, 0x80], code: "leb128-truncated" },
  ]) {
    const r = decodeWasmInstructions(badSpan.bytes, { threads: true });
    assert.equal(r.ok, false);
    if (!r.ok) assert.equal(r.code, badSpan.code);
    const x = crossCheckWasmInstructions(badSpan.bytes, undefined, { threads: true });
    assert.equal(x.ok, false);
    assert.notEqual(x.code, "decoder-disagreement");
  }
});

test("all 3 validators enforce exact natural alignment, V8 parity, conflict refusal, and direct AST/IR gates", () => {
  const m32 = buildWasmThreadsCorpusModule(false);
  const m64 = buildWasmThreadsCorpusModule(true);

  const v32 = validateWasmModuleBytes(m32, { profile: WASM32_THREADS_PROFILE });
  assert.equal(v32.ok, true, v32.message);
  assert.equal(v32.facts?.usesSharedMemory, true);
  assert.equal(v32.facts?.usesAtomics, true);

  const v64 = validateWasmModuleBytes(m64, { profile: WASM64_THREADS_PROFILE });
  assert.equal(v64.ok, true, v64.message);
  assert.equal(v64.facts?.usesSharedMemory, true);
  assert.equal(v64.facts?.usesAtomics, true);

  // Memoryless atomic.fence validates (both V8 and zerolang)
  const fenceNoMem = mod(
    sec(1, [1, 0x60, 0, 0]),
    sec(3, [1, 0]),
    sec(10, [1, ...codeBody([0xfe, 0x03, 0x00])]),
  );
  assert.equal(wasmGlobal.validate(new Uint8Array(fenceNoMem)), true);
  const vFence = validateWasmModuleBytes(fenceNoMem, { profile: WASM32_THREADS_PROFILE });
  assert.equal(vFence.ok, true, vFence.message);
  assert.equal(vFence.facts?.usesSharedMemory, false);
  assert.equal(vFence.facts?.usesAtomics, true);

  // Atomic memory op with 0 memories fails with wasm-unknown-memory
  const loadNoMem = mod(
    sec(1, [1, 0x60, 0, 1, 0x7f]),
    sec(3, [1, 0]),
    sec(10, [1, ...codeBody([0x41, 0x00, 0xfe, 0x10, 0x02, 0x00])]),
  );
  assert.equal(wasmGlobal.validate(new Uint8Array(loadNoMem)), false);
  assert.equal(validateWasmModuleBytes(loadNoMem, { profile: WASM32_THREADS_PROFILE }).code, "wasm-unknown-memory");

  // Exact natural alignment: under-aligned AND over-aligned both fail closed across widths 1, 2, 4, 8
  const alignNegatives: readonly { sub: number; badAlign: number }[] = [
    { sub: 0x12, badAlign: 1 }, // i32.atomic.load8_u (exact 0, over-aligned)
    { sub: 0x13, badAlign: 0 }, // i32.atomic.load16_u (exact 1, under-aligned)
    { sub: 0x13, badAlign: 2 }, // i32.atomic.load16_u (exact 1, over-aligned)
    { sub: 0x10, badAlign: 1 }, // i32.atomic.load (exact 2, under-aligned)
    { sub: 0x10, badAlign: 3 }, // i32.atomic.load (exact 2, over-aligned)
    { sub: 0x11, badAlign: 2 }, // i64.atomic.load (exact 3, under-aligned)
    { sub: 0x11, badAlign: 4 }, // i64.atomic.load (exact 3, over-aligned)
    { sub: 0x00, badAlign: 1 }, // memory.atomic.notify (exact 2)
    { sub: 0x01, badAlign: 3 }, // memory.atomic.wait32 (exact 2)
    { sub: 0x02, badAlign: 2 }, // memory.atomic.wait64 (exact 3)
  ];
  for (const tc of alignNegatives) {
    const badMod = mod(
      sec(1, [1, 0x60, 0, 0]),
      sec(3, [1, 0]),
      sec(5, [1, 0x03, 1, 2]),
      sec(10, [1, ...codeBody([0x00, 0xfe, tc.sub, tc.badAlign, 0x00, 0x00])]),
    );
    assert.equal(wasmGlobal.validate(new Uint8Array(badMod)), false, `V8 must reject sub=${tc.sub} align=${tc.badAlign}`);
    const vr = validateWasmModuleBytes(badMod, { profile: WASM32_THREADS_PROFILE });
    assert.equal(vr.ok, false);
    assert.equal(vr.code, "wasm-atomic-alignment-mismatch");
  }

  // 0xfe inside constant expression fails with wasm-const-expr-invalid
  const badConstExpr = mod(
    sec(6, [1, 0x7f, 0x00, 0xfe, 0x03, 0x00, 0x41, 0x00, 0x0b]),
  );
  assert.equal(wasmGlobal.validate(new Uint8Array(badConstExpr)), false);
  assert.equal(validateWasmModuleBytes(badConstExpr, { profile: WASM32_THREADS_PROFILE }).code, "wasm-const-expr-invalid");

  // Profile/option conflict refused on BOTH validateWasmModuleBytes and validateDecodedWasmModule
  const cleanMod = mod(sec(1, [1, 0x60, 0, 0]), sec(3, [1, 0]), sec(10, [1, ...codeBody([])]));
  const decodedClean = decodeWasmModule(cleanMod);
  assert.equal(decodedClean.ok, true);
  assert.equal(
    validateWasmModuleBytes(cleanMod, { profile: WASM32_LEAF_PROFILE, threads: true }).code,
    "wasm-profile-feature-conflict",
  );
  assert.equal(
    validateWasmModuleBytes(cleanMod, { profile: WASM32_THREADS_PROFILE, threads: false }).code,
    "wasm-profile-feature-conflict",
  );
  if (decodedClean.ok) {
    assert.equal(
      validateDecodedWasmModule(decodedClean.module, { profile: WASM32_LEAF_PROFILE, threads: true }).code,
      "wasm-profile-feature-conflict",
    );
    assert.equal(
      validateDecodedWasmModule(decodedClean.module, { profile: WASM32_THREADS_PROFILE, threads: false }).code,
      "wasm-profile-feature-conflict",
    );
  }

  // Direct constructed AST checks on validateDecodedWasmModule: unbounded shared, shared table, unflagged 0xfe
  const d32 = decodeWasmModule(m32, { threads: true });
  assert.equal(d32.ok, true);
  if (d32.ok) {
    // Rejects threads AST under non-threads profile
    const rejAst = validateDecodedWasmModule(d32.module, { profile: WASM32_LEAF_PROFILE });
    assert.equal(rejAst.ok, false);
    assert.equal(rejAst.code, "wasm-invalid-limits");

    // Rejects constructed unbounded shared memory AST
    const unboundedAst: WasmDecodedModule = {
      ...d32.module,
      memories: [{ limits: { min: 1, max: null, memory64: false, shared: true } }],
    };
    assert.equal(validateDecodedWasmModule(unboundedAst, { threads: true }).code, "wasm-invalid-limits");

    // Rejects constructed shared table AST
    const sharedTableAst: WasmDecodedModule = {
      ...d32.module,
      memories: [],
      tables: [{ elemType: "funcref", limits: { min: 1, max: 2, shared: true } }],
      codes: [],
      functions: [],
      exports: [],
    };
    assert.equal(validateDecodedWasmModule(sharedTableAst, { threads: true }).code, "wasm-invalid-limits");

    // Direct interpreter lowering refuses threads-decoded AST
    const lowered = lowerDecodedWasmModule(d32.module, new Uint8Array(m32));
    assert.equal(lowered.ok, false);
  }

  // Direct constructed interpreter IR checks on validateInterpWasmModule + instantiateModule
  const cleanInterp = decodeInterpWasmModule(new Uint8Array(cleanMod));
  assert.equal(cleanInterp.ok, true);
  if (cleanInterp.ok) {
    const baseIr: InterpWasmModule = cleanInterp.module;
    // Defined shared 0x03 IR
    const defSharedIr: InterpWasmModule = {
      ...baseIr,
      memories: [{ limits: { min: 1, max: 2, memory64: false, shared: true } }],
    };
    assert.equal(validateInterpWasmModule(defSharedIr).ok, false);
    assert.equal(instantiateModule(defSharedIr).ok, false);

    // Defined shared 0x07 IR
    const defShared64Ir: InterpWasmModule = {
      ...baseIr,
      memory0Is64: true,
      memories: [{ limits: { min: 1, max: 2, minHi: 0, maxHi: 0, memory64: true, shared: true } }],
    };
    assert.equal(validateInterpWasmModule(defShared64Ir).ok, false);
    assert.equal(instantiateModule(defShared64Ir).ok, false);

    // Imported shared IR
    const impSharedIr: InterpWasmModule = {
      ...baseIr,
      imports: [
        { module: "env", name: "memory", desc: { kind: "memory", memoryType: { limits: { min: 1, max: 2, shared: true } } } },
      ],
    };
    assert.equal(validateInterpWasmModule(impSharedIr).ok, false);
    assert.equal(instantiateModule(impSharedIr).ok, false);

    // Shared table IR
    const sharedTableIr: InterpWasmModule = {
      ...baseIr,
      tables: [{ elemType: "funcref", limits: { min: 1, max: 2, shared: true } }],
    };
    assert.equal(validateInterpWasmModule(sharedTableIr).ok, false);
    assert.equal(instantiateModule(sharedTableIr).ok, false);

    // Memoryless 0xfe IR
    const fenceIr: InterpWasmModule = {
      ...baseIr,
      codes: [
        {
          ...baseIr.codes[0]!,
          insns: [
            {
              byteOffset: 0,
              length: 3,
              opcode: 0xfe,
              subOpcode: 0x03,
              immA: 0,
              immB: 0,
              immC: 0,
              endPc: -1,
              elsePc: -1,
              paramArity: 0,
              resultArity: 0,
              brTable: null,
              bytes16: null,
            },
            ...baseIr.codes[0]!.insns,
          ],
        },
      ],
    };
    assert.equal(validateInterpWasmModule(fenceIr).ok, false);
    assert.equal(instantiateModule(fenceIr).ok, false);
  }
});

test("PR 1 fail-closed consumer gate matrix refuses threads targets and shared/atomic fixtures across APIs and CLI", () => {
  const dir = fresh();

  // 6 structural fixtures
  const defined03 = mod(sec(1, [1, 0x60, 0, 0]), sec(3, [1, 0]), sec(5, [1, 0x03, 1, 2]), sec(10, [1, ...codeBody([])]));
  const imported03 = mod(
    sec(1, [1, 0x60, 0, 0]),
    sec(2, [1, ...utf8("env"), ...utf8("memory"), 0x02, 0x03, 1, 2]),
    sec(3, [1, 0]),
    sec(10, [1, ...codeBody([])]),
  );
  const unsharedFe = mod(
    sec(1, [1, 0x60, 0, 1, 0x7f]),
    sec(3, [1, 0]),
    sec(5, [1, 0x01, 1, 1]),
    sec(7, [1, ...utf8("f"), 0x00, 0]),
    sec(10, [1, ...codeBody([0x41, 0x00, 0xfe, 0x10, 0x02, 0x00])]),
  );
  const fenceOnly = mod(
    sec(1, [1, 0x60, 0, 0]),
    sec(3, [1, 0]),
    sec(7, [1, ...utf8("f"), 0x00, 0]),
    sec(10, [1, ...codeBody([0xfe, 0x03, 0x00])]),
  );
  const deadHelperFe = mod(
    sec(1, [1, 0x60, 0, 0]),
    sec(3, [2, 0, 0]),
    sec(7, [1, ...utf8("entry"), 0x00, 0]),
    sec(10, [2, ...codeBody([]), ...codeBody([0xfe, 0x03, 0x00])]),
  );
  const featureFree = mod(
    sec(1, [1, 0x60, 0, 0]),
    sec(3, [1, 0]),
    sec(5, [1, 0x01, 1, 1]),
    sec(7, [1, ...utf8("f"), 0x00, 0]),
    sec(10, [1, ...codeBody([])]),
  );

  // 1. Direct API gates
  for (const prof of [
    WASM32_THREADS_PROFILE,
    WASM32_BROWSER_THREADS_PROFILE,
    WASM64_THREADS_PROFILE,
    WASM64_BROWSER_THREADS_PROFILE,
  ]) {
    assert.equal(verifyWasmLeaf([0x00, 0x0b], { profile: prof, signature: { params: [], results: [] } }).code, "target-not-implemented");
    assert.equal(verifyWasmModuleLeaf(featureFree, { profile: prof }).code, "target-not-implemented");
    assert.equal(proposeWasmOffsets([0x01], 0, [0x01], [0x01], prof.target).code, "target-not-implemented");
    const covRes = buildWasmCoverageMap(new Uint8Array(featureFree), prof.target, "feature-free");
    assert.equal(covRes.ok, false);
    if (!covRes.ok) assert.equal(covRes.code, "cov-target-unsupported");
  }
  assert.equal(proposeWasmOffsets([0x01], 0, [0x01], [0x01], "wasm32-threads").code, "target-not-implemented");
  assert.equal(proposeWasmOffsets([0x01], 0, [0x01], [0x01], "wasm64-threads").code, "target-not-implemented");

  // Unprofiled validate-wasm refuses all 5 threads fixtures; legacy profiles refuse them too
  for (const fx of [defined03, imported03, unsharedFe, fenceOnly, deadHelperFe]) {
    assert.equal(validateWasmModuleBytes(fx).ok, false);
    assert.equal(validateWasmModuleBytes(fx, { profile: WASM32_LEAF_PROFILE }).ok, false);
    assert.equal(validateWasmModuleBytes(fx, { profile: WASM32_BROWSER_PROFILE }).ok, false);
    assert.equal(decodeInterpWasmModule(new Uint8Array(fx)).ok, false);
  }

  // Prover & CT direct APIs refuse shared/atomic fixtures
  const specRes = parseAndValidateSpec(
    JSON.stringify({
      schema: "zerolang-spec-v1",
      params: [{ name: "p", kind: "int", sort: "u32" }],
      returns: [{ name: "r", sort: "u32" }],
      requires: [],
      ensures: [{ op: "eq", a: { op: "result", name: "r" }, b: { op: "param", name: "p" } }],
      secrets: {
        params: [{ name: "p", scope: "value" }],
        returns: [{ name: "r", classification: "secret" }],
        outputs: [],
        erase: { memory: [] },
      },
    }),
    null,
  );
  assert.equal(specRes.ok, true, specRes.ok ? "" : specRes.message);
  if (specRes.ok) {
    for (const fx of [defined03, unsharedFe, fenceOnly]) {
      assert.equal(emitWasm32ProofVcs(fx, "f", specRes.spec, null).ok, false);
      assert.equal(verifySideChannelWasm32(fx, "f", specRes.spec, null, "wasm32-ct-v1").ok, false);
    }
  }

  // Project verification refuses threads project target
  const projDir = join(dir, "proj-threads");
  mkdirSync(join(projDir, "tests"), { recursive: true });
  writeFileSync(join(projDir, "intent.md"), "# Intent\n", "utf8");
  writeFileSync(join(projDir, "tests", "public.json"), '{"cases":[]}\n', "utf8");
  writeFileSync(join(projDir, "app"), Buffer.from(featureFree));
  writeFileSync(
    join(projDir, "project.json"),
    JSON.stringify({
      schema: PROJECT_SCHEMA,
      target: "wasm32-core-threads",
      abi: WASM32_THREADS_PROFILE.id,
      ranges: [{ range_id: "fn0", file_offset: 0, capacity: 16, used_length: 0, allowed_edges: [] }],
    }),
    "utf8",
  );
  const pv = verifyProject({ projectDir: projDir, verifierVersion: "test" });
  assert.equal(pv.ok, false);
  assert.equal(pv.code, "target-not-implemented");

  // 2. CLI checks: validate-wasm accepts under threads target; all other tools refuse fail-closed
  const wasmPath = join(dir, "threads32.wasm");
  writeFileSync(wasmPath, Buffer.from(buildWasmThreadsCorpusModule(false)));
  const hexPath = join(dir, "sample.hex");
  writeFileSync(hexPath, "0000: 01 ; nop\n");

  const cliValOk = runCli(["validate-wasm", "--wasm", wasmPath, "--target", "wasm32-core-threads"]);
  assert.equal(cliValOk.status, 0, cliValOk.stdout + cliValOk.stderr);
  const cliValJson = JSON.parse(cliValOk.stdout) as { ok: boolean; facts: { usesSharedMemory: boolean; usesAtomics: boolean } };
  assert.equal(cliValJson.ok, true);
  assert.equal(cliValJson.facts.usesSharedMemory, true);
  assert.equal(cliValJson.facts.usesAtomics, true);

  const cliValUnprof = runCli(["validate-wasm", "--wasm", wasmPath]);
  assert.equal(cliValUnprof.status, 1);
  assert.equal((JSON.parse(cliValUnprof.stdout) as { code: string }).code, "wasm-invalid-limits");

  const cliVerify = runCli(["verify-wasm-leaf", "--wasm", wasmPath, "--target", "wasm32-core-threads"]);
  assert.equal(cliVerify.status, 1);
  assert.equal((JSON.parse(cliVerify.stdout) as { code: string }).code, "target-not-implemented");

  for (const t of ["wasm32-core-threads", "wasm64-browser-threads", "wasm32-threads", "wasm64-threads"]) {
    const rFmt = runCli(["fmt", "--file", hexPath, "--target", t]);
    assert.equal(rFmt.status, 1, `fmt ${t}`);
    assert.equal((JSON.parse(rFmt.stdout) as { code: string }).code, "target-not-implemented");

    const rLint = runCli(["lint", "--file", hexPath, "--target", t]);
    assert.equal(rLint.status, 1, `lint ${t}`);
    assert.equal((JSON.parse(rLint.stdout) as { code: string }).code, "target-not-implemented");

    const rOff = runCli(["lint-offsets", "--file", hexPath, "--target", t]);
    assert.equal(rOff.status, 1, `lint-offsets ${t}`);
    assert.equal((JSON.parse(rOff.stdout) as { code: string }).code, "target-not-implemented");

    const rProp = runCli([
      "offset", "propose", "--file", hexPath, "--at", "0", "--expected", "01", "--new", "01", "--target", t, "--json",
    ]);
    assert.equal(rProp.status, 1, `offset propose ${t}`);
    assert.equal((JSON.parse(rProp.stdout) as { code: string }).code, "target-not-implemented");
  }

  // Interpreter CLI commands refuse threads .wasm fail-closed
  const rTrace = runCli(["trace", "--wasm", wasmPath, "--invoke", "atomics67"]);
  assert.notEqual(rTrace.status, 0);

  // Scoped hex-index commands refuse threads target/profile fail-closed
  const rIdxLint = runCli(["--experimental=hex-index", "lint", "--scope", "lines:1-1", "--file", hexPath, "--target", "wasm32-core-threads"]);
  assert.equal(rIdxLint.status, 1, rIdxLint.stdout + rIdxLint.stderr);
  assert.equal((JSON.parse(rIdxLint.stdout) as { code: string }).code, "target-not-implemented");

  const rIdxVal = runCli(["--experimental=hex-index", "validate-wasm", "--scope", "atomics67", "--wasm", wasmPath, "--target", "wasm32-core-threads"]);
  assert.equal(rIdxVal.status, 1, rIdxVal.stdout + rIdxVal.stderr);
  assert.equal((JSON.parse(rIdxVal.stdout) as { code: string }).code, "target-not-implemented");

  const rIdxVer = runCli(["--experimental=hex-index", "verify-wasm-leaf", "--scope", "atomics67", "--wasm", wasmPath, "--target", "wasm32-core-threads"]);
  assert.equal(rIdxVer.status, 1, rIdxVer.stdout + rIdxVer.stderr);
  assert.equal((JSON.parse(rIdxVer.stdout) as { code: string }).code, "target-not-implemented");
});
