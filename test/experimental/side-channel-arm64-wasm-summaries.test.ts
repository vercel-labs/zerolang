/**
 * Positive and negative side-channel tests covering:
 *   1. AArch64 interprocedural CT summaries (`bl`, tail-call `b`, interior entry offsets,
 *      call-site cleanliness, callee `erase.memory` span erasure, `blr` refusal, and
 *      certified jump-table `br` dispatch).
 *   2. WebAssembly interprocedural CT summaries (`call`, `return_call`, `bodySha256` pinning,
 *      call-graph acyclicity, call-site cleanliness, `call_indirect`/`return_call_indirect`
 *      refusal, 128 KiB body cap, and multi-value return classification).
 *   3. Symbolic byte-interval erasure maps across x86-64, AArch64, and WebAssembly (> 4 KiB
 *      fixed spans, dynamic-span concrete writes & `memory.fill`, callee `erase.memory`
 *      strong clearing, and non-disjoint alias fail-closed behavior).
 *   4. Spec-only standalone native CT proofs without `--contract` (`CONDITIONAL_PROVED`,
 *      mandatory `caller_disjointness_assumed` premise, zero input from `proof.json` hints,
 *      and `verify-receipt` conditional gate).
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { parseJson } from "../../src/catalog/json.ts";
import { validateContract, type RoutineContract } from "../../src/catalog/schema.ts";
import {
  latencyTableArm64Sha256,
  latencyTableSha256,
  latencyTableWasm32Sha256,
  parseAndValidateSpec,
  parseProofHints,
  transferTablesArm64Sha256,
  transferTablesSha256,
  transferTablesWasm32Sha256,
  validateProveReportV2,
  verifySideChannelArm64,
  verifySideChannelWasm32,
  verifySideChannelWasm32Threads,
  verifySideChannelX64,
  wasmFuncBodySha256,
  type CalleeSideChannelSummary,
  type SideChannelCallOptions,
  type WasmCalleeSideChannelSummary,
} from "../../src/experimental/prove/index.ts";
import { MAX_TAINT_MEMORY_BYTES } from "../../src/experimental/prove/side-channel/taint-x64.ts";
import type { CallContext } from "../../src/verify/calls.ts";
import { verifyLeafWithStates } from "../../src/verify/index.ts";
import { FUNC_ARM64_V2_PROFILE, LEAF_ARM64_PROFILE, NEON_ARM64_PROFILE } from "../../src/verify/isa-arm64.ts";
import { FUNC_V2_PROFILE, type LeafProfile } from "../../src/verify/isa-profile.ts";
import { ROOT, cli } from "../harness.ts";

const ALL_ARM64_GPRS = [
  "x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7", "x8", "x9",
  "x10", "x11", "x12", "x13", "x14", "x15", "x16", "x17", "x18",
  "x19", "x20", "x21", "x22", "x23", "x24", "x25", "x26", "x27", "x28", "x29", "x30", "sp",
];
const ALL_X64_GPRS = ["rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"];

function runZero(args: readonly string[]): { status: number; stdout: string; stderr: string } {
  const { file, prefix } = cli();
  const res = spawnSync(file, [...prefix, ...args], {
    cwd: ROOT,
    encoding: "utf8",
    timeout: 60_000,
  });
  return {
    status: res.status ?? -1,
    stdout: res.stdout ?? "",
    stderr: res.stderr ?? "",
  };
}

function wordsToBytes(words: readonly number[]): number[] {
  const out: number[] = [];
  for (let i = 0; i < words.length; i++) {
    const w = (words[i] as number) >>> 0;
    out.push(w & 0xff, (w >>> 8) & 0xff, (w >>> 16) & 0xff, (w >>> 24) & 0xff);
  }
  return out;
}

function sha256OfBytes(bytes: readonly number[]): string {
  return "sha256:" + createHash("sha256").update(Buffer.from(bytes)).digest("hex");
}

function parseContract(text: string): RoutineContract {
  const jp = parseJson(text);
  assert.equal(jp.ok, true, jp.ok ? "" : jp.message);
  if (!jp.ok) throw new Error("json");
  const cv = validateContract(jp.value);
  assert.equal(cv.ok, true, cv.ok ? "" : JSON.stringify(cv.errors));
  if (!cv.ok) throw new Error("contract");
  return cv.value;
}

function makeArm64ContractText(opts: {
  id?: string;
  bytes: readonly number[];
  params: unknown[];
  returns?: unknown[];
  clobbers?: string[];
  stackBytes?: number;
  sideEffect?: "pure" | "mem_write";
  disjointPairs?: [string, string][];
  profileId?: string;
  allowedEntryOffsets?: number[];
}): string {
  const isNeon = opts.profileId === "zerolang-neon-arm64-v1";
  const clobbers = opts.clobbers ?? ["x0", "x1", "x2", "x3", "flags"];
  const clobSet = new Set(clobbers);
  const preserves = ALL_ARM64_GPRS.filter((r) => !clobSet.has(r));
  if (isNeon) {
    for (let i = 0; i < 32; i++) {
      const vn = "v" + String(i);
      if (!clobSet.has(vn)) preserves.push(vn);
    }
  }
  return JSON.stringify({
    schema: isNeon ? "zerolang-contract-v2" : "zerolang-contract-v1",
    id: opts.id ?? "test/arm64_sc",
    version: "0.0.0",
    target: "linux-aarch64",
    isa_profile: opts.profileId ?? "zerolang-func-arm64-v2",
    verification_mode: "self_verified",
    code_sha256: sha256OfBytes(opts.bytes),
    code_bytes: opts.bytes.length,
    rodata: null,
    allowed_entry_offsets: opts.allowedEntryOffsets ?? [0],
    abi: {
      params: opts.params,
      returns: opts.returns ?? [{ reg: "x0", name: "out", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_u64" }],
      clobbers,
      preserves,
      stack_bytes: opts.stackBytes ?? 0,
      stack_align: 16,
    },
    memory: {
      side_effect_class: opts.sideEffect ?? "pure",
      disjoint_pairs: opts.disjointPairs ?? [],
      writes_only_declared_params: true,
    },
    termination: { kind: "straight_line" },
  });
}

function makeX64ContractText(opts: {
  id?: string;
  bytes: readonly number[];
  params: unknown[];
  returns?: unknown[];
  clobbers?: string[];
  stackBytes?: number;
  sideEffect?: "pure" | "mem_write";
  disjointPairs?: [string, string][];
}): string {
  const clobbers = opts.clobbers ?? ["rax", "rcx", "rdx", "rsi", "rdi", "flags"];
  const clobSet = new Set(clobbers);
  const preserves = ALL_X64_GPRS.filter((r) => !clobSet.has(r));
  return JSON.stringify({
    schema: "zerolang-contract-v1",
    id: opts.id ?? "test/x64_sc",
    version: "0.0.0",
    target: "linux-x86_64",
    isa_profile: "zerolang-func-v2",
    verification_mode: "self_verified",
    code_sha256: sha256OfBytes(opts.bytes),
    code_bytes: opts.bytes.length,
    rodata: null,
    allowed_entry_offsets: [0],
    abi: {
      params: opts.params,
      returns: opts.returns ?? [{ reg: "rax", name: "out", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_u64" }],
      clobbers,
      preserves,
      stack_bytes: opts.stackBytes ?? 0,
      stack_align: 8,
    },
    memory: {
      side_effect_class: opts.sideEffect ?? "pure",
      disjoint_pairs: opts.disjointPairs ?? [],
      writes_only_declared_params: true,
    },
    termination: { kind: "straight_line" },
  });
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

function wasmSection(id: number, payload: readonly number[]): number[] {
  return [id, ...uleb(payload.length), ...payload];
}

function buildMultiFuncWasm(opts: {
  types: { params: number[]; results: number[] }[];
  imports?: number[];
  importCount?: number;
  funcTypes: number[];
  globals?: number[][];
  exports: { name: string; funcIdx: number }[];
  bodies: { locals?: number[]; insns: number[] }[];
}): number[] {
  const typePayload: number[] = [opts.types.length];
  for (const t of opts.types) {
    typePayload.push(0x60, t.params.length, ...t.params, t.results.length, ...t.results);
  }
  const typeSec = wasmSection(1, typePayload);
  const importSec = opts.imports && opts.imports.length > 0 ? wasmSection(2, [opts.importCount ?? 1, ...opts.imports]) : [];
  const funcSec = wasmSection(3, [opts.funcTypes.length, ...opts.funcTypes]);
  const memSec = wasmSection(5, [1, 1, 1, 4]);
  const globSec =
    opts.globals && opts.globals.length > 0
      ? wasmSection(6, [opts.globals.length, ...opts.globals.flat()])
      : [];
  const expPayload: number[] = [opts.exports.length];
  for (const ex of opts.exports) {
    const nb = Array.from(Buffer.from(ex.name, "utf8"));
    expPayload.push(nb.length, ...nb, 0x00, ...uleb(ex.funcIdx));
  }
  const expSec = wasmSection(7, expPayload);
  const codePayload: number[] = [opts.bodies.length];
  for (const b of opts.bodies) {
    const full = [...(b.locals ?? [0]), ...b.insns, 0x0b];
    codePayload.push(...uleb(full.length), ...full);
  }
  const codeSec = wasmSection(10, codePayload);
  return [0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, ...typeSec, ...importSec, ...funcSec, ...memSec, ...globSec, ...expSec, ...codeSec];
}

// ============================================================================
// 1. AArch64 Interprocedural CT Summaries (`bl`, tail-call `b`, negative gates)
// ============================================================================

test("AArch64 interprocedural direct bl: verified callee composition, transitive declassification, and all negative ct-callee-* codes", () => {
  // Callee at VA 0x2000: takes secret x0 -> returns declassified x0 (`eor x0, x0, x1; movz x1, #0; ret`)
  const calleeBytes = wordsToBytes([0xca010000, 0xd2800001, 0xd65f03c0]);
  const calleeContractText = makeArm64ContractText({
    id: "crypto/arm64_helper",
    bytes: calleeBytes,
    params: [
      { reg: "x0", name: "x", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_input_bytes" },
      { reg: "x1", name: "m", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_input_bytes" },
    ],
    returns: [{ reg: "x0", name: "out", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_u64" }],
    clobbers: ["x0", "x1", "flags"],
    allowedEntryOffsets: [0, 4],
  });
  const calleeContract = parseContract(calleeContractText);

  const calleeSpecRes = parseAndValidateSpec(
    JSON.stringify({
      schema: "zerolang-spec-v1",
      secrets: {
        params: [{ name: "x", scope: "value" }],
        returns: [{ name: "out", classification: "declassified", reason: "constant-time MAC verify bit" }],
        erase: {},
      },
      requires: [],
      ensures: [{ op: "lit", sort: "bool", v: true }],
    }),
    calleeContractText,
  );
  assert.equal(calleeSpecRes.ok, true);
  if (!calleeSpecRes.ok) return;

  const validSummary: CalleeSideChannelSummary = {
    rangeId: "arm64_helper",
    codeSha256: calleeContract.code_sha256,
    model: "aarch64-dit-v1",
    latencyTableSha256: latencyTableArm64Sha256("aarch64-dit-v1"),
    transferTablesSha256: transferTablesArm64Sha256(),
    secrets: calleeSpecRes.spec.secrets ?? null,
    constantTime: true,
    secretErasure: "proved",
    declassified: [],
  };

  // Caller at VA 0x1000:
  //   0x00: stp x29, x30, [sp, #-16]!  (0xa9bf7bfd)
  //   0x04: bl +0xffc -> VA 0x2000     (0x940003ff)
  //   0x08: ldp x29, x30, [sp], #16    (0xa8c17bfd)
  //   0x0c: ret                        (0xd65f03c0)
  const callerBytes = wordsToBytes([0xa9bf7bfd, 0x940003ff, 0xa8c17bfd, 0xd65f03c0]);
  const callerContractText = makeArm64ContractText({
    id: "crypto/arm64_caller",
    bytes: callerBytes,
    params: [
      { reg: "x0", name: "k", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_input_bytes" },
      { reg: "x1", name: "p", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_input_bytes" },
    ],
    returns: [{ reg: "x0", name: "r", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_u64" }],
    clobbers: ["x0", "x1", "flags"],
    stackBytes: 16,
  });
  const callerContract = parseContract(callerContractText);
  const callCtx: CallContext = {
    callerRangeId: "arm64_caller",
    callerVa: 0x1000,
    targets: [
      {
        rangeId: "arm64_helper",
        entryVa: 0x2000,
        allowedOffsets: [0, 4],
        contract: calleeContract,
        callees: [],
      },
    ],
  };

  const callerVr = verifyLeafWithStates(callerBytes, FUNC_ARM64_V2_PROFILE, callCtx, callerContract);
  assert.equal(callerVr.ok, true, callerVr.ok ? "" : `${callerVr.result.code}: ${callerVr.result.message}`);
  if (!callerVr.ok) return;

  const callerSecSpec = parseAndValidateSpec(
    JSON.stringify({
      schema: "zerolang-spec-v1",
      secrets: {
        params: [{ name: "k", scope: "value" }],
        returns: [{ name: "r", classification: "secret" }],
        erase: {},
      },
      requires: [],
      ensures: [{ op: "lit", sort: "bool", v: true }],
    }),
    callerContractText,
  );
  assert.equal(callerSecSpec.ok, true);
  if (!callerSecSpec.ok) return;

  // Positive: verified callee summary passes and logs transitive declassification!
  const rOk = verifySideChannelArm64(
    callerVr.insns,
    callerVr.states,
    callerSecSpec.spec,
    callerContract,
    null,
    FUNC_ARM64_V2_PROFILE,
    "aarch64-dit-v1",
    { callCtx, calleeSummaries: [validSummary] },
  );
  assert.equal(rOk.ok, true, rOk.ok ? "" : `${rOk.code}: ${rOk.message}`);
  if (rOk.ok) {
    assert.ok(rOk.declassified.some((d) => d.target === "callee:arm64_helper:return:out"));
  }

  // Negative 1: missing callOpts -> ct-call-unsupported
  const rNoCtx = verifySideChannelArm64(
    callerVr.insns, callerVr.states, callerSecSpec.spec, callerContract, null, FUNC_ARM64_V2_PROFILE, "aarch64-dit-v1", null,
  );
  assert.equal(rNoCtx.ok, false);
  if (!rNoCtx.ok) assert.equal(rNoCtx.code, "ct-call-unsupported");

  // Negative 2: missing callee summary -> ct-callee-unverified
  const rNoSum = verifySideChannelArm64(
    callerVr.insns, callerVr.states, callerSecSpec.spec, callerContract, null, FUNC_ARM64_V2_PROFILE, "aarch64-dit-v1",
    { callCtx, calleeSummaries: [] },
  );
  assert.equal(rNoSum.ok, false);
  if (!rNoSum.ok) assert.equal(rNoSum.code, "ct-callee-unverified");

  // Negative 3: pending secretErasure -> ct-callee-unverified
  const rPending = verifySideChannelArm64(
    callerVr.insns, callerVr.states, callerSecSpec.spec, callerContract, null, FUNC_ARM64_V2_PROFILE, "aarch64-dit-v1",
    { callCtx, calleeSummaries: [{ ...validSummary, secretErasure: "pending" }] },
  );
  assert.equal(rPending.ok, false);
  if (!rPending.ok) assert.equal(rPending.code, "ct-callee-unverified");

  // Negative 4: wrong codeSha256 -> ct-callee-unverified
  const rBadSha = verifySideChannelArm64(
    callerVr.insns, callerVr.states, callerSecSpec.spec, callerContract, null, FUNC_ARM64_V2_PROFILE, "aarch64-dit-v1",
    { callCtx, calleeSummaries: [{ ...validSummary, codeSha256: "sha256:" + "0".repeat(64) }] },
  );
  assert.equal(rBadSha.ok, false);
  if (!rBadSha.ok) assert.equal(rBadSha.code, "ct-callee-unverified");

  // Negative 5: model mismatch (dit-v1 summary in dit-v2 caller) -> ct-callee-model-mismatch
  const rBadModel = verifySideChannelArm64(
    callerVr.insns, callerVr.states, callerSecSpec.spec, callerContract, null, FUNC_ARM64_V2_PROFILE, "aarch64-dit-v2",
    { callCtx, calleeSummaries: [validSummary] },
  );
  assert.equal(rBadModel.ok, false);
  if (!rBadModel.ok) assert.equal(rBadModel.code, "ct-callee-model-mismatch");

  // Negative 6: callee declassified return stays Secret in caller -> public return fails ct-secret-return-leak!
  const callerPubSpec = parseAndValidateSpec(
    JSON.stringify({
      schema: "zerolang-spec-v1",
      secrets: {
        params: [{ name: "k", scope: "value" }],
        returns: [{ name: "r", classification: "public" }],
        erase: {},
      },
      requires: [],
      ensures: [{ op: "lit", sort: "bool", v: true }],
    }),
    callerContractText,
  );
  assert.equal(callerPubSpec.ok, true);
  if (callerPubSpec.ok) {
    const rLeak = verifySideChannelArm64(
      callerVr.insns, callerVr.states, callerPubSpec.spec, callerContract, null, FUNC_ARM64_V2_PROFILE, "aarch64-dit-v1",
      { callCtx, calleeSummaries: [validSummary] },
    );
    assert.equal(rLeak.ok, false);
    if (!rLeak.ok) assert.equal(rLeak.code, "ct-secret-return-leak");
  }

  // Negative 7: secret passed in public argument x1 (`m`) -> ct-callee-secret-arg
  const badArgSpec = parseAndValidateSpec(
    JSON.stringify({
      schema: "zerolang-spec-v1",
      secrets: {
        params: [{ name: "p", scope: "value" }],
        returns: [{ name: "r", classification: "secret" }],
        erase: {},
      },
      requires: [],
      ensures: [{ op: "lit", sort: "bool", v: true }],
    }),
    callerContractText,
  );
  assert.equal(badArgSpec.ok, true);
  if (badArgSpec.ok) {
    const rBadArg = verifySideChannelArm64(
      callerVr.insns, callerVr.states, badArgSpec.spec, callerContract, null, FUNC_ARM64_V2_PROFILE, "aarch64-dit-v1",
      { callCtx, calleeSummaries: [validSummary] },
    );
    assert.equal(rBadArg.ok, false);
    if (!rBadArg.ok) assert.equal(rBadArg.code, "ct-callee-secret-arg");
  }

  // Negative 8: dirty non-parameter register x2 before `bl` -> ct-callee-dirty-call-site
  //   0x00: stp x29, x30, [sp, #-16]!
  //   0x04: mov x2, x0 (0xaa0003e2)
  //   0x08: bl +0xff8 -> VA 0x2000 (0x940003fe)
  //   0x0c: movz x2, #0
  //   0x10: ldp x29, x30, [sp], #16
  //   0x14: ret
  const dirtyRegBytes = wordsToBytes([0xa9bf7bfd, 0xaa0003e2, 0x940003fe, 0xd2800002, 0xa8c17bfd, 0xd65f03c0]);
  const dirtyRegC = parseContract(makeArm64ContractText({
    id: "crypto/arm64_dirty",
    bytes: dirtyRegBytes,
    params: [
      { reg: "x0", name: "k", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_input_bytes" },
      { reg: "x1", name: "p", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_input_bytes" },
    ],
    returns: [{ reg: "x0", name: "r", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_u64" }],
    clobbers: ["x0", "x1", "x2", "flags"],
    stackBytes: 16,
  }));
  const dirtyVr = verifyLeafWithStates(dirtyRegBytes, FUNC_ARM64_V2_PROFILE, { ...callCtx, callerRangeId: "arm64_dirty" }, dirtyRegC);
  assert.equal(dirtyVr.ok, true, dirtyVr.ok ? "" : dirtyVr.result.message);
  if (dirtyVr.ok) {
    const rDirty = verifySideChannelArm64(
      dirtyVr.insns, dirtyVr.states, callerSecSpec.spec, dirtyRegC, null, FUNC_ARM64_V2_PROFILE, "aarch64-dit-v1",
      { callCtx: { ...callCtx, callerRangeId: "arm64_dirty" }, calleeSummaries: [validSummary] },
    );
    assert.equal(rDirty.ok, false);
    if (!rDirty.ok) assert.equal(rDirty.code, "ct-callee-dirty-call-site");
  }

  // Negative 9: interior entry call (`bl +0x1000` -> VA 0x2004, entryOffset +4) refuses entry-0 summary!
  const interiorBytes = wordsToBytes([0xa9bf7bfd, 0x94000400, 0xa8c17bfd, 0xd65f03c0]);
  const interiorC = parseContract(makeArm64ContractText({
    id: "crypto/arm64_interior",
    bytes: interiorBytes,
    params: [
      { reg: "x0", name: "k", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_input_bytes" },
      { reg: "x1", name: "p", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_input_bytes" },
    ],
    returns: [{ reg: "x0", name: "r", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_u64" }],
    clobbers: ["x0", "x1", "flags"],
    stackBytes: 16,
  }));
  const intVr = verifyLeafWithStates(interiorBytes, FUNC_ARM64_V2_PROFILE, { ...callCtx, callerRangeId: "arm64_interior" }, interiorC);
  assert.equal(intVr.ok, true, intVr.ok ? "" : intVr.result.message);
  if (intVr.ok) {
    const rIntBad = verifySideChannelArm64(
      intVr.insns, intVr.states, callerSecSpec.spec, interiorC, null, FUNC_ARM64_V2_PROFILE, "aarch64-dit-v1",
      { callCtx: { ...callCtx, callerRangeId: "arm64_interior" }, calleeSummaries: [validSummary] },
    );
    assert.equal(rIntBad.ok, false);
    if (!rIntBad.ok) assert.equal(rIntBad.code, "ct-callee-unverified");

    const rIntOk = verifySideChannelArm64(
      intVr.insns, intVr.states, callerSecSpec.spec, interiorC, null, FUNC_ARM64_V2_PROFILE, "aarch64-dit-v1",
      { callCtx: { ...callCtx, callerRangeId: "arm64_interior" }, calleeSummaries: [{ ...validSummary, entryOffset: 4 }] },
    );
    assert.equal(rIntOk.ok, true, rIntOk.ok ? "" : rIntOk.message);
  }
});

test("AArch64 tail-call b: clean tail call passes, dirty stack fails with ct-secret-stack-not-erased, and callee erase.memory clears >4 KiB & dynamic spans", () => {
  // Tail-call callee at VA 0x2000: wipes fixed 8192B buffer `buf` (`secretErasure: "proved"`) and returns 0.
  const wipeCalleeBytes = wordsToBytes([0xd2800000, 0xd65f03c0]);
  const buf8kParam = [
    { reg: "x0", name: "buf", kind: "ptr", access: "readwrite", regions: ["scratch"], span_bytes: { op: "const", value: 8192 }, align: 1, nullable: false },
  ];
  const wipeContractText = makeArm64ContractText({
    id: "crypto/arm64_wipe8k",
    bytes: wipeCalleeBytes,
    params: buf8kParam,
    returns: [{ reg: "x0", name: "ok", kind: "int", width: 64, signed: false, min: 0, max: 0 }],
    clobbers: ["x0", "flags"],
    sideEffect: "mem_write",
  });
  const wipeContract = parseContract(wipeContractText);
  const wipeSpecRes = parseAndValidateSpec(
    JSON.stringify({
      schema: "zerolang-spec-v1",
      secrets: {
        params: [{ name: "buf", scope: "pointee" }],
        returns: [{ name: "ok", classification: "public" }],
        erase: { memory: [{ ptr: "buf", off_bytes: 0, len_bytes: 8192 }] },
      },
      requires: [],
      ensures: [{ op: "lit", sort: "bool", v: true }],
    }),
    wipeContractText,
  );
  assert.equal(wipeSpecRes.ok, true);
  if (!wipeSpecRes.ok) return;

  const wipeSummary: CalleeSideChannelSummary = {
    rangeId: "arm64_wipe8k",
    codeSha256: wipeContract.code_sha256,
    model: "aarch64-dit-v1",
    latencyTableSha256: latencyTableArm64Sha256("aarch64-dit-v1"),
    transferTablesSha256: transferTablesArm64Sha256(),
    secrets: wipeSpecRes.spec.secrets ?? null,
    constantTime: true,
    secretErasure: "proved",
    declassified: [],
  };

  // Caller at VA 0x1000: tail-calls `arm64_wipe8k` (`b +0x1000` = 0x14000400) on 8192B secret buffer!
  // Because `arm64_wipe8k` proved `erase.memory` for `[0, 8192)`, caller's writable `buf` is cleared even with `erase: { memory: [] }`!
  const tailCallerBytes = wordsToBytes([0x14000400]);
  const tailCallerContractText = makeArm64ContractText({
    id: "crypto/arm64_tail_caller",
    bytes: tailCallerBytes,
    params: buf8kParam,
    returns: [{ reg: "x0", name: "ok", kind: "int", width: 64, signed: false, min: 0, max: 0 }],
    clobbers: ["x0", "flags"],
    sideEffect: "mem_write",
  });
  const tailCallerContract = parseContract(tailCallerContractText);
  const tailCtx: CallContext = {
    callerRangeId: "arm64_tail_caller",
    callerVa: 0x1000,
    targets: [
      { rangeId: "arm64_wipe8k", entryVa: 0x2000, allowedOffsets: [0], contract: wipeContract, callees: [] },
    ],
  };
  const tailVr = verifyLeafWithStates(tailCallerBytes, FUNC_ARM64_V2_PROFILE, tailCtx, tailCallerContract);
  assert.equal(tailVr.ok, true, tailVr.ok ? "" : `${tailVr.result.code}: ${tailVr.result.message}`);
  if (!tailVr.ok) return;

  const tailSpecRes = parseAndValidateSpec(
    JSON.stringify({
      schema: "zerolang-spec-v1",
      secrets: {
        params: [{ name: "buf", scope: "pointee" }],
        returns: [{ name: "ok", classification: "public" }],
        erase: { memory: [] },
      },
      requires: [],
      ensures: [{ op: "lit", sort: "bool", v: true }],
    }),
    tailCallerContractText,
  );
  assert.equal(tailSpecRes.ok, true);
  if (!tailSpecRes.ok) return;

  const rTailOk = verifySideChannelArm64(
    tailVr.insns, tailVr.states, tailSpecRes.spec, tailCallerContract, null, FUNC_ARM64_V2_PROFILE, "aarch64-dit-v1",
    { callCtx: tailCtx, calleeSummaries: [wipeSummary] },
  );
  assert.equal(rTailOk.ok, true, rTailOk.ok ? "" : `${rTailOk.code}: ${rTailOk.message}`);

  // Negative: if callee only erased [0, 8191) (1-byte gap!), caller's buf[8191] remains tainted -> ct-secret-mem-not-erased!
  const partialSummary: CalleeSideChannelSummary = {
    ...wipeSummary,
    secrets: {
      ...(wipeSpecRes.spec.secrets!),
      erase: {
        ...(wipeSpecRes.spec.secrets!.erase),
        memory: [{ ptr: "buf", offBytes: { kind: "const", value: 0 }, lenBytes: { kind: "const", value: 8191 } }],
      },
    },
  };
  const rPartial = verifySideChannelArm64(
    tailVr.insns, tailVr.states, tailSpecRes.spec, tailCallerContract, null, FUNC_ARM64_V2_PROFILE, "aarch64-dit-v1",
    { callCtx: tailCtx, calleeSummaries: [partialSummary] },
  );
  assert.equal(rPartial.ok, false);
  if (!rPartial.ok) {
    assert.equal(rPartial.code, "ct-secret-mem-not-erased");
    assert.equal(rPartial.detail, "buf[8191]");
  }

  // Negative: dirty stack before tail call `b` -> ct-secret-stack-not-erased
  //   0x00: sub sp, sp, #16    (0xd10043ff)
  //   0x04: str x1, [sp]       (0xf90003e1)
  //   0x08: movz x1, #0        (0xd2800001)
  //   0x0c: add sp, sp, #16    (0x910043ff)
  //   0x10: b +0xff0 -> 0x2000 (0x140003fc)
  const dirtyStackTailBytes = wordsToBytes([0xd10043ff, 0xf90003e1, 0xd2800001, 0x910043ff, 0x140003fc]);
  const dirtyStackC = parseContract(makeArm64ContractText({
    id: "crypto/arm64_dirty_tail",
    bytes: dirtyStackTailBytes,
    params: [
      ...buf8kParam,
      { reg: "x1", name: "sec", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_input_bytes" },
    ],
    returns: [{ reg: "x0", name: "ok", kind: "int", width: 64, signed: false, min: 0, max: 0 }],
    clobbers: ["x0", "x1", "flags"],
    stackBytes: 16,
    sideEffect: "mem_write",
  }));
  const dirtyStackSpec = parseAndValidateSpec(
    JSON.stringify({
      schema: "zerolang-spec-v1",
      secrets: {
        params: [{ name: "buf", scope: "pointee" }, { name: "sec", scope: "value" }],
        returns: [{ name: "ok", classification: "public" }],
        erase: { memory: [] },
      },
      requires: [],
      ensures: [{ op: "lit", sort: "bool", v: true }],
    }),
    JSON.stringify(dirtyStackC),
  );
  assert.equal(dirtyStackSpec.ok, true);
  if (!dirtyStackSpec.ok) return;
  const dsCtx = { ...tailCtx, callerRangeId: "arm64_dirty_tail" };
  const dsVr = verifyLeafWithStates(dirtyStackTailBytes, FUNC_ARM64_V2_PROFILE, dsCtx, dirtyStackC);
  assert.equal(dsVr.ok, true, dsVr.ok ? "" : dsVr.result.message);
  if (dsVr.ok) {
    const rDs = verifySideChannelArm64(
      dsVr.insns, dsVr.states, dirtyStackSpec.spec, dirtyStackC, null, FUNC_ARM64_V2_PROFILE, "aarch64-dit-v1",
      { callCtx: dsCtx, calleeSummaries: [wipeSummary] },
    );
    assert.equal(rDs.ok, false);
    if (!rDs.ok) assert.equal(rDs.code, "ct-secret-stack-not-erased");
  }
});

// ============================================================================
// 2. WebAssembly Interprocedural CT Summaries, 128 KiB Cap, & Multi-Value CT
// ============================================================================

test("WebAssembly interprocedural call & return_call CT summaries, bodySha256 pinning, acyclicity, and negative gates", () => {
  // 2-function module:
  //   func 0 ("helper"): (i32 sec, i32 pub) -> i32 (returns sec ^ pub, erases local 0)
  //   func 1 ("caller"): (i32 sec, i32 pub) -> i32 (calls func 0 inside a block, erases local 0, returns result)
  //   func 2 ("tail_caller"): (i32 sec, i32 pub) -> i32 (pushes args, erases local 0, return_call 0)
  //   func 3 ("self_rec"): (i32 sec, i32 pub) -> i32 (calls func 3 recursively!)
  const mod = buildMultiFuncWasm({
    types: [{ params: [0x7f, 0x7f], results: [0x7f] }],
    funcTypes: [0, 0, 0, 0],
    globals: [[0x7f, 0x01, 0x41, 0x00, 0x0b]], // mutable i32 global0 = 0
    exports: [
      { name: "helper", funcIdx: 0 },
      { name: "caller", funcIdx: 1 },
      { name: "tail_caller", funcIdx: 2 },
      { name: "self_rec", funcIdx: 3 },
    ],
    bodies: [
      // func 0: local.get 0; local.get 1; i32.xor; i32.const 0; local.set 0
      { insns: [0x20, 0x00, 0x20, 0x01, 0x73, 0x41, 0x00, 0x21, 0x00] },
      // func 1: block (result i32) local.get 0; local.get 1; call 0; end; i32.const 0; local.set 0
      { insns: [0x02, 0x7f, 0x20, 0x00, 0x20, 0x01, 0x10, 0x00, 0x0b, 0x41, 0x00, 0x21, 0x00] },
      // func 2: local.get 0; local.get 1; i32.const 0; local.set 0; return_call 0
      { insns: [0x20, 0x00, 0x20, 0x01, 0x41, 0x00, 0x21, 0x00, 0x12, 0x00] },
      // func 3: local.get 0; local.get 1; call 3; i32.const 0; local.set 0
      { insns: [0x20, 0x00, 0x20, 0x01, 0x10, 0x03, 0x41, 0x00, 0x21, 0x00] },
    ],
  });

  const tailFeatures = { tailCall: true, relaxedSimd: false, wideArithmetic: false };
  const helperSpecRes = parseAndValidateSpec(
    JSON.stringify({
      schema: "zerolang-spec-v1",
      params: [
        { name: "sec", kind: "int", sort: "u32" },
        { name: "pub", kind: "int", sort: "u32" },
      ],
      returns: [{ name: "out", sort: "u32" }],
      secrets: {
        params: [{ name: "sec", scope: "value" }],
        returns: [{ name: "out", classification: "declassified", reason: "constant-time xor mask" }],
        erase: {},
      },
      requires: [],
      ensures: [{ op: "lit", sort: "bool", v: true }],
    }),
    null,
  );
  assert.equal(helperSpecRes.ok, true);
  if (!helperSpecRes.ok) return;

  // Independently verify helper first!
  const helperCheck = verifySideChannelWasm32(mod, "helper", helperSpecRes.spec, null, "wasm32-ct-v1", tailFeatures);
  assert.equal(helperCheck.ok, true, helperCheck.ok ? "" : helperCheck.message);
  if (!helperCheck.ok) return;

  const helperSha = wasmFuncBodySha256(mod, "helper", { features: tailFeatures });
  assert.ok(helperSha !== null && helperSha.startsWith("sha256:"));

  const validSummary: WasmCalleeSideChannelSummary = {
    funcIndex: 0,
    bodySha256: helperSha!,
    model: "wasm32-ct-v1",
    latencyTableSha256: latencyTableWasm32Sha256("wasm32-ct-v1"),
    transferTablesSha256: transferTablesWasm32Sha256("wasm32-ct-v1"),
    spec: helperSpecRes.spec,
    constantTime: true,
    secretErasure: "proved",
    declassified: [],
  };

  const callerSecSpec = parseAndValidateSpec(
    JSON.stringify({
      schema: "zerolang-spec-v1",
      params: [
        { name: "sec", kind: "int", sort: "u32" },
        { name: "pub", kind: "int", sort: "u32" },
      ],
      returns: [{ name: "r", sort: "u32" }],
      secrets: {
        params: [{ name: "sec", scope: "value" }],
        returns: [{ name: "r", classification: "secret" }],
        erase: {},
      },
      requires: [],
      ensures: [{ op: "lit", sort: "bool", v: true }],
    }),
    null,
  );
  assert.equal(callerSecSpec.ok, true);
  if (!callerSecSpec.ok) return;

  // Positive 1: direct `call` inside structured `block` passes and logs transitive declassification!
  const rCallOk = verifySideChannelWasm32(
    mod, "caller", callerSecSpec.spec, null, "wasm32-ct-v1", tailFeatures, { calleeSummaries: [validSummary] },
  );
  assert.equal(rCallOk.ok, true, rCallOk.ok ? "" : `${rCallOk.code}: ${rCallOk.message}`);
  if (rCallOk.ok) {
    assert.ok(rCallOk.declassified.some((d) => d.target === "callee:func0:return:out"));
  }

  // Positive 2: direct `return_call` with clean local0 passes!
  const rTailOk = verifySideChannelWasm32(
    mod, "tail_caller", callerSecSpec.spec, null, "wasm32-ct-v1", tailFeatures, { calleeSummaries: [validSummary] },
  );
  assert.equal(rTailOk.ok, true, rTailOk.ok ? "" : `${rTailOk.code}: ${rTailOk.message}`);

  // Negative 1: `call` without summaries -> ct-call-unsupported; `return_call` without summaries -> ct-tail-call-unsupported
  const rNoCallSum = verifySideChannelWasm32(mod, "caller", callerSecSpec.spec, null, "wasm32-ct-v1", tailFeatures, null);
  assert.equal(rNoCallSum.ok, false);
  if (!rNoCallSum.ok) assert.equal(rNoCallSum.code, "ct-call-unsupported");
  const rNoTailSum = verifySideChannelWasm32(mod, "tail_caller", callerSecSpec.spec, null, "wasm32-ct-v1", tailFeatures, null);
  assert.equal(rNoTailSum.ok, false);
  if (!rNoTailSum.ok) assert.equal(rNoTailSum.code, "ct-tail-call-unsupported");

  // Negative 2: wrong bodySha256 -> ct-callee-unverified
  const rBadSha = verifySideChannelWasm32(
    mod, "caller", callerSecSpec.spec, null, "wasm32-ct-v1", tailFeatures,
    { calleeSummaries: [{ ...validSummary, bodySha256: "sha256:" + "f".repeat(64) }] },
  );
  assert.equal(rBadSha.ok, false);
  if (!rBadSha.ok) assert.equal(rBadSha.code, "ct-callee-unverified");

  // Negative 3: model mismatch (`wasm32-ct-v1` summary in `wasm32-ct-strict-v1` caller) -> ct-callee-model-mismatch
  const rBadModel = verifySideChannelWasm32(
    mod, "caller", callerSecSpec.spec, null, "wasm32-ct-strict-v1", tailFeatures,
    { calleeSummaries: [validSummary] },
  );
  assert.equal(rBadModel.ok, false);
  if (!rBadModel.ok) assert.equal(rBadModel.code, "ct-callee-model-mismatch");

  // Negative 4: self-recursion cycle -> ct-callee-unverified (call-cycle)
  const selfSha = wasmFuncBodySha256(mod, "self_rec", { features: tailFeatures })!;
  const rCycle = verifySideChannelWasm32(
    mod, "self_rec", callerSecSpec.spec, null, "wasm32-ct-v1", tailFeatures,
    { calleeSummaries: [{ ...validSummary, funcIndex: 3, bodySha256: selfSha }] },
  );
  assert.equal(rCycle.ok, false);
  if (!rCycle.ok) {
    assert.equal(rCycle.code, "ct-callee-unverified");
    assert.equal(rCycle.detail, "call-cycle");
  }

  // Negative 5: transitive mutual cycle via `callees` -> ct-callee-unverified (call-cycle)
  const rMutCycle = verifySideChannelWasm32(
    mod, "caller", callerSecSpec.spec, null, "wasm32-ct-v1", tailFeatures,
    { calleeSummaries: [{ ...validSummary, callees: [1] }] },
  );
  assert.equal(rMutCycle.ok, false);
  if (!rMutCycle.ok) assert.equal(rMutCycle.detail, "call-cycle");

  // Negative 6: callee declassified return stays Secret -> public return fails ct-secret-return-leak
  const callerPubSpec = parseAndValidateSpec(
    JSON.stringify({
      schema: "zerolang-spec-v1",
      params: [
        { name: "sec", kind: "int", sort: "u32" },
        { name: "pub", kind: "int", sort: "u32" },
      ],
      returns: [{ name: "r", sort: "u32" }],
      secrets: {
        params: [{ name: "sec", scope: "value" }],
        returns: [{ name: "r", classification: "public" }],
        erase: {},
      },
      requires: [],
      ensures: [{ op: "lit", sort: "bool", v: true }],
    }),
    null,
  );
  assert.equal(callerPubSpec.ok, true);
  if (callerPubSpec.ok) {
    const rLeak = verifySideChannelWasm32(
      mod, "caller", callerPubSpec.spec, null, "wasm32-ct-v1", tailFeatures, { calleeSummaries: [validSummary] },
    );
    assert.equal(rLeak.ok, false);
    if (!rLeak.ok) assert.equal(rLeak.code, "ct-secret-return-leak");
  }

  // Negative 7: secret passed to public callee param `pub` -> ct-callee-secret-arg
  const swapSpec = parseAndValidateSpec(
    JSON.stringify({
      schema: "zerolang-spec-v1",
      params: [
        { name: "sec", kind: "int", sort: "u32" },
        { name: "pub", kind: "int", sort: "u32" },
      ],
      returns: [{ name: "r", sort: "u32" }],
      secrets: {
        params: [{ name: "pub", scope: "value" }],
        returns: [{ name: "r", classification: "secret" }],
        erase: {},
      },
      requires: [],
      ensures: [{ op: "lit", sort: "bool", v: true }],
    }),
    null,
  );
  assert.equal(swapSpec.ok, true);
  if (swapSpec.ok) {
    const rBadArg = verifySideChannelWasm32(
      mod, "caller", swapSpec.spec, null, "wasm32-ct-v1", tailFeatures, { calleeSummaries: [validSummary] },
    );
    assert.equal(rBadArg.ok, false);
    if (!rBadArg.ok) assert.equal(rBadArg.code, "ct-callee-secret-arg");
  }

  // Negative 8: dirty global before `call` -> ct-callee-dirty-call-site
  const dirtyGlobMod = buildMultiFuncWasm({
    types: [{ params: [0x7f, 0x7f], results: [0x7f] }],
    funcTypes: [0, 0],
    globals: [[0x7f, 0x01, 0x41, 0x00, 0x0b]],
    exports: [{ name: "helper", funcIdx: 0 }, { name: "caller", funcIdx: 1 }],
    bodies: [
      { insns: [0x20, 0x00, 0x20, 0x01, 0x73, 0x41, 0x00, 0x21, 0x00] },
      // local.get 0; global.set 0; local.get 0; local.get 1; call 0; i32.const 0; local.set 0
      { insns: [0x20, 0x00, 0x24, 0x00, 0x20, 0x00, 0x20, 0x01, 0x10, 0x00, 0x41, 0x00, 0x21, 0x00] },
    ],
  });
  const rDirtyGlob = verifySideChannelWasm32(
    dirtyGlobMod, "caller", callerSecSpec.spec, null, "wasm32-ct-v1", undefined,
    { calleeSummaries: [{ ...validSummary, bodySha256: wasmFuncBodySha256(dirtyGlobMod, "helper")! }] },
  );
  assert.equal(rDirtyGlob.ok, false);
  if (!rDirtyGlob.ok) assert.equal(rDirtyGlob.code, "ct-callee-dirty-call-site");

  // Negative 9: dirty local0 at `return_call` -> ct-secret-reg-not-erased
  const dirtyTailMod = buildMultiFuncWasm({
    types: [{ params: [0x7f, 0x7f], results: [0x7f] }],
    funcTypes: [0, 0],
    exports: [{ name: "helper", funcIdx: 0 }, { name: "tail_dirty", funcIdx: 1 }],
    bodies: [
      { insns: [0x20, 0x00, 0x20, 0x01, 0x73, 0x41, 0x00, 0x21, 0x00] },
      { insns: [0x20, 0x00, 0x20, 0x01, 0x12, 0x00] },
    ],
  });
  const rDirtyTail = verifySideChannelWasm32(
    dirtyTailMod, "tail_dirty", callerSecSpec.spec, null, "wasm32-ct-v1", tailFeatures,
    { calleeSummaries: [{ ...validSummary, bodySha256: wasmFuncBodySha256(dirtyTailMod, "helper", { features: tailFeatures })! }] },
  );
  assert.equal(rDirtyTail.ok, false);
  if (!rDirtyTail.ok) assert.equal(rDirtyTail.code, "ct-secret-reg-not-erased");
});

test("WebAssembly 128 KiB CT body cap and multi-value return verification (positive + negative)", () => {
  // 1. 16 KiB unrolled straight-line Wasm CT kernel (> old 8 KiB cap, <= 128 KiB cap) passes quickly!
  const unrolled16k = new Array<number>(16_384).fill(0x01); // 16 KiB nops
  unrolled16k.push(0x20, 0x00, 0x41, 0x00, 0x21, 0x00); // return sec; erase local0
  const mod16k = buildMultiFuncWasm({
    types: [{ params: [0x7f], results: [0x7f] }],
    funcTypes: [0],
    exports: [{ name: "f", funcIdx: 0 }],
    bodies: [{ insns: unrolled16k }],
  });
  const spec1 = parseAndValidateSpec(
    JSON.stringify({
      schema: "zerolang-spec-v1",
      params: [{ name: "sec", kind: "int", sort: "u32" }],
      returns: [{ name: "r", sort: "u32" }],
      secrets: { params: [{ name: "sec", scope: "value" }], returns: [{ name: "r", classification: "secret" }], erase: {} },
      requires: [],
      ensures: [{ op: "lit", sort: "bool", v: true }],
    }),
    null,
  );
  assert.equal(spec1.ok, true);
  if (!spec1.ok) return;
  const t0 = Date.now();
  const r16k = verifySideChannelWasm32(mod16k, "f", spec1.spec, null, "wasm32-ct-v1");
  assert.equal(r16k.ok, true, r16k.ok ? "" : `${r16k.code}: ${r16k.message}`);
  assert.ok(Date.now() - t0 < 2000, "16 KiB unrolled Wasm CT kernel must finish quickly");

  // 2. Multi-value return `(i32, i32)`: ret0 = secret, ret1 = public
  const mvGoodMod = buildMultiFuncWasm({
    types: [{ params: [0x7f, 0x7f], results: [0x7f, 0x7f] }],
    funcTypes: [0],
    exports: [{ name: "mv", funcIdx: 0 }],
    bodies: [
      // Push secret (ret0) and public (ret1); erase local0
      { insns: [0x20, 0x00, 0x20, 0x01, 0x41, 0x00, 0x21, 0x00] },
    ],
  });
  const mvLeakMod = buildMultiFuncWasm({
    types: [{ params: [0x7f, 0x7f], results: [0x7f, 0x7f] }],
    funcTypes: [0],
    exports: [{ name: "mv", funcIdx: 0 }],
    bodies: [
      // Push secret (ret0) and secret (ret1 -> LEAK!); erase local0
      { insns: [0x20, 0x00, 0x20, 0x00, 0x41, 0x00, 0x21, 0x00] },
    ],
  });
  const mvSpec = parseAndValidateSpec(
    JSON.stringify({
      schema: "zerolang-spec-v1",
      params: [
        { name: "sec", kind: "int", sort: "u32" },
        { name: "pub", kind: "int", sort: "u32" },
      ],
      returns: [
        { name: "s_out", sort: "u32" },
        { name: "p_out", sort: "u32" },
      ],
      secrets: {
        params: [{ name: "sec", scope: "value" }],
        returns: [
          { name: "s_out", classification: "secret" },
          { name: "p_out", classification: "public" },
        ],
        erase: {},
      },
      requires: [],
      ensures: [{ op: "lit", sort: "bool", v: true }],
    }),
    null,
  );
  assert.equal(mvSpec.ok, true);
  if (!mvSpec.ok) return;

  const rMvOk = verifySideChannelWasm32(mvGoodMod, "mv", mvSpec.spec, null, "wasm32-ct-v1");
  assert.equal(rMvOk.ok, true, rMvOk.ok ? "" : `${rMvOk.code}: ${rMvOk.message}`);

  const rMvLeak = verifySideChannelWasm32(mvLeakMod, "mv", mvSpec.spec, null, "wasm32-ct-v1");
  assert.equal(rMvLeak.ok, false);
  if (!rMvLeak.ok) {
    assert.equal(rMvLeak.code, "ct-secret-return-leak");
    assert.equal(rMvLeak.detail, "ret1");
  }
});

// ============================================================================
// 3. Symbolic Byte-Interval Erasure (> 4 KiB & Dynamic-Span across x64/ARM64/Wasm)
// ============================================================================

test("symbolic interval erasure: >4 KiB fixed spans and dynamic-span erasure pass on x86-64, AArch64, and Wasm32, and 1-byte gaps fail closed", () => {
  // --- A. AArch64 8192-byte fixed span: write secret at [0..8) and [4096..4104), erase [4096..4104), output [0..8) ---
  //   str x1, [x0]          (0xf9000001)
  //   str x1, [x0, #4096]   (0xf9080001)
  //   str xzr, [x0, #4096]  (0xf908001f)
  //   movz x1, #0           (0xd2800001)
  //   movz x0, #0           (0xd2800000)
  //   ret                   (0xd65f03c0)
  const arm8kOkBytes = wordsToBytes([0xf9000001, 0xf9080001, 0xf908001f, 0xd2800001, 0xd2800000, 0xd65f03c0]);
  // Negative: 32-bit partial wipe `str wzr, [x0, #4096]` (0xb910001f) leaves [4100..4104) tainted!
  const arm8kGapBytes = wordsToBytes([0xf9000001, 0xf9080001, 0xb910001f, 0xd2800001, 0xd2800000, 0xd65f03c0]);

  const arm8kParams = [
    { reg: "x0", name: "buf", kind: "ptr", access: "readwrite", regions: ["scratch"], span_bytes: { op: "const", value: 8192 }, align: 1, nullable: false },
    { reg: "x1", name: "s", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_u64" },
  ];
  const arm8kSpecObj = {
    schema: "zerolang-spec-v1",
    secrets: {
      params: [{ name: "s", scope: "value" }],
      outputs: [{ ptr: "buf", off_bytes: 0, len_bytes: 8, classification: "secret" }],
      erase: { memory: [] },
    },
    requires: [],
    ensures: [{ op: "lit", sort: "bool", v: true }],
  };

  for (const [label, bytes, expectOk] of [
    ["arm64-8k-ok", arm8kOkBytes, true],
    ["arm64-8k-gap", arm8kGapBytes, false],
  ] as const) {
    const cText = makeArm64ContractText({
      bytes,
      params: arm8kParams,
      clobbers: ["x0", "x1", "flags"],
      sideEffect: "mem_write",
      profileId: "zerolang-leaf-arm64-v1",
    });
    const c = parseContract(cText);
    const sp = parseAndValidateSpec(JSON.stringify(arm8kSpecObj), cText);
    assert.equal(sp.ok, true);
    if (!sp.ok) return;
    const vr = verifyLeafWithStates(bytes, LEAF_ARM64_PROFILE, null, c);
    assert.equal(vr.ok, true, vr.ok ? "" : vr.result.message);
    if (!vr.ok) return;
    const res = verifySideChannelArm64(vr.insns, vr.states, sp.spec, c, null, LEAF_ARM64_PROFILE, "aarch64-dit-v1");
    assert.equal(res.ok, expectOk, `${label}: ${res.ok ? "ok" : `${res.code}: ${res.message}`}`);
    if (!expectOk && !res.ok) {
      assert.equal(res.code, "ct-secret-mem-not-erased");
      assert.equal(res.detail, "buf[4100]");
    }
  }

  // --- B. x86-64 8192-byte fixed span: write secret at [0..8) and [4096..4104), erase [4096..4104), output [0..8) ---
  //   48 89 37                mov [rdi], rsi
  //   48 89 b7 00 10 00 00    mov [rdi + 0x1000], rsi
  //   31 c0                   xor eax, eax
  //   48 89 87 00 10 00 00    mov [rdi + 0x1000], rax  (or 89 87 00 10 00 00 for 32-bit partial gap!)
  //   31 f6                   xor esi, esi
  //   c3                      ret
  const x64_8kOk = [0x48, 0x89, 0x37, 0x48, 0x89, 0xb7, 0x00, 0x10, 0x00, 0x00, 0x31, 0xc0, 0x48, 0x89, 0x87, 0x00, 0x10, 0x00, 0x00, 0x31, 0xf6, 0xc3];
  const x64_8kGap = [0x48, 0x89, 0x37, 0x48, 0x89, 0xb7, 0x00, 0x10, 0x00, 0x00, 0x31, 0xc0, 0x89, 0x87, 0x00, 0x10, 0x00, 0x00, 0x31, 0xf6, 0xc3];
  const x64_8kParams = [
    { reg: "rdi", name: "buf", kind: "ptr", access: "readwrite", regions: ["scratch"], span_bytes: { op: "const", value: 8192 }, align: 1, nullable: false },
    { reg: "rsi", name: "s", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_u64" },
  ];
  for (const [label, bytes, expectOk] of [
    ["x64-8k-ok", x64_8kOk, true],
    ["x64-8k-gap", x64_8kGap, false],
  ] as const) {
    const cText = makeX64ContractText({ bytes, params: x64_8kParams, sideEffect: "mem_write" });
    const c = parseContract(cText);
    const sp = parseAndValidateSpec(JSON.stringify(arm8kSpecObj), cText);
    assert.equal(sp.ok, true);
    if (!sp.ok) return;
    const vr = verifyLeafWithStates(bytes, FUNC_V2_PROFILE, null, c);
    assert.equal(vr.ok, true, vr.ok ? "" : vr.result.message);
    if (!vr.ok) return;
    const res = verifySideChannelX64(vr.insns, vr.states, sp.spec, c, null, FUNC_V2_PROFILE, "x86_64-doitm-v1", MAX_TAINT_MEMORY_BYTES);
    assert.equal(res.ok, expectOk, `${label}: ${res.ok ? "ok" : `${res.code}: ${res.message}`}`);
    if (!expectOk && !res.ok) {
      assert.equal(res.code, "ct-secret-mem-not-erased");
      assert.equal(res.detail, "buf[4100]");
    }
  }

  // --- C. Wasm32 8192-byte fixed span via `memory.fill` AND dynamic-span `memory.fill(buf, 0, len)` ---
  const wasm8kSpec = parseAndValidateSpec(
    JSON.stringify({
      schema: "zerolang-spec-v1",
      params: [{ name: "buf", kind: "ptr", elem: "u8", access: "readwrite", fixed_span: 8192 }],
      returns: [{ name: "ok", sort: "u32" }],
      secrets: { params: [{ name: "buf", scope: "pointee" }], erase: { memory: [] } },
      requires: [],
      ensures: [{ op: "lit", sort: "bool", v: true }],
    }),
    null,
  );
  assert.equal(wasm8kSpec.ok, true);
  if (!wasm8kSpec.ok) return;

  // Two 4096-byte `memory.fill` calls covering [0..4096) and [4096..8192):
  const wasm8kOkMod = buildMultiFuncWasm({
    types: [{ params: [0x7f], results: [0x7f] }],
    funcTypes: [0],
    exports: [{ name: "f", funcIdx: 0 }],
    bodies: [{
      insns: [
        // memory.fill(buf, 0, 4096)
        0x20, 0x00, 0x41, 0x00, 0x41, 0x80, 0x20, 0xfc, 0x0b, 0x00,
        // memory.fill(buf + 4096, 0, 4096)
        0x20, 0x00, 0x41, 0x80, 0x20, 0x6a, 0x41, 0x00, 0x41, 0x80, 0x20, 0xfc, 0x0b, 0x00,
        0x41, 0x00,
      ],
    }],
  });
  const rWasm8kOk = verifySideChannelWasm32(wasm8kOkMod, "f", wasm8kSpec.spec, null, "wasm32-ct-v1");
  assert.equal(rWasm8kOk.ok, true, rWasm8kOk.ok ? "" : `${rWasm8kOk.code}: ${rWasm8kOk.message}`);

  // Negative: second fill only covers 4095 bytes -> byte 8191 remains tainted!
  const wasm8kGapMod = buildMultiFuncWasm({
    types: [{ params: [0x7f], results: [0x7f] }],
    funcTypes: [0],
    exports: [{ name: "f", funcIdx: 0 }],
    bodies: [{
      insns: [
        0x20, 0x00, 0x41, 0x00, 0x41, 0x80, 0x20, 0xfc, 0x0b, 0x00,
        0x20, 0x00, 0x41, 0x80, 0x20, 0x6a, 0x41, 0x00, 0x41, 0xff, 0x1f, 0xfc, 0x0b, 0x00,
        0x41, 0x00,
      ],
    }],
  });
  const rWasm8kGap = verifySideChannelWasm32(wasm8kGapMod, "f", wasm8kSpec.spec, null, "wasm32-ct-v1");
  assert.equal(rWasm8kGap.ok, false);
  if (!rWasm8kGap.ok) {
    assert.equal(rWasm8kGap.code, "ct-secret-mem-not-erased");
    assert.equal(rWasm8kGap.detail, "buf[8191]");
  }

  // Dynamic-span Wasm `memory.fill(buf, 0, len)` passes, while `memory.fill(buf, 0, len - 1)` fails closed!
  const wasmDynSpec = parseAndValidateSpec(
    JSON.stringify({
      schema: "zerolang-spec-v1",
      params: [
        { name: "buf", kind: "ptr", elem: "u8", access: "readwrite", span_param: "len" },
        { name: "len", kind: "int", sort: "u32" },
      ],
      returns: [{ name: "ok", sort: "u32" }],
      secrets: { params: [{ name: "buf", scope: "pointee" }], erase: { memory: [] } },
      requires: [],
      ensures: [{ op: "lit", sort: "bool", v: true }],
    }),
    null,
  );
  assert.equal(wasmDynSpec.ok, true);
  if (!wasmDynSpec.ok) return;

  const wasmDynOk = buildMultiFuncWasm({
    types: [{ params: [0x7f, 0x7f], results: [0x7f] }],
    funcTypes: [0],
    exports: [{ name: "f", funcIdx: 0 }],
    bodies: [{ insns: [0x20, 0x00, 0x41, 0x00, 0x20, 0x01, 0xfc, 0x0b, 0x00, 0x41, 0x00] }],
  });
  const wasmDynShort = buildMultiFuncWasm({
    types: [{ params: [0x7f, 0x7f], results: [0x7f] }],
    funcTypes: [0],
    exports: [{ name: "f", funcIdx: 0 }],
    bodies: [{ insns: [0x20, 0x00, 0x41, 0x00, 0x20, 0x01, 0x41, 0x01, 0x6b, 0xfc, 0x0b, 0x00, 0x41, 0x00] }],
  });
  assert.equal(verifySideChannelWasm32(wasmDynOk, "f", wasmDynSpec.spec, null, "wasm32-ct-v1").ok, true);
  const rDynShort = verifySideChannelWasm32(wasmDynShort, "f", wasmDynSpec.spec, null, "wasm32-ct-v1");
  assert.equal(rDynShort.ok, false);
  if (!rDynShort.ok) assert.equal(rDynShort.code, "ct-secret-mem-not-erased");
});

// ============================================================================
// 4. Spec-Only Standalone Native CT: zero hint influence & receipt attestation
// ============================================================================

test("spec-only standalone native CT ignores untrusted proof.json hints and enforces CONDITIONAL_PROVED + verify-receipt gate", () => {
  const dir = mkdtempSync(join(tmpdir(), "zl-standalone-ct-"));
  try {
    // Routine wipes rsi (NOT rdi!) and returns 0: `xor esi, esi; xor eax, eax; ret`
    const hexBadPath = join(dir, "bad.hex");
    writeFileSync(hexBadPath, "31 f6 31 c0 c3\n");
    // Routine properly wipes rdi and returns 0: `xor edi, edi; xor eax, eax; ret`
    const hexGoodPath = join(dir, "good.hex");
    writeFileSync(hexGoodPath, "31 ff 31 c0 c3\n");

    const specPath = join(dir, "s.spec.json");
    writeFileSync(
      specPath,
      JSON.stringify({
        schema: "zerolang-spec-v1",
        params: [
          { name: "k", kind: "int", sort: "u64" },
          { name: "p", kind: "int", sort: "u64" },
        ],
        returns: [{ name: "r", sort: "u64" }],
        secrets: { params: [{ name: "k", scope: "value" }], returns: [{ name: "r", classification: "public" }], erase: {} },
        requires: [],
        ensures: [{ op: "eq", a: { op: "result", name: "r" }, b: { op: "lit", sort: "u64", v: 0 } }],
      }),
    );

    // Malicious untrusted `proof.json` hints trying to remap secret `k` from rdi -> rsi!
    const hintsPath = join(dir, "malicious.hints.json");
    writeFileSync(
      hintsPath,
      JSON.stringify({
        schema: "zerolang-proof-hints-v1",
        target: "linux-x86_64",
        reg_bindings: { k: "rsi", p: "rdi" },
        ret_bindings: { r: "rax" },
        invariants: [],
      }),
    );

    // Negative: standalone native CT MUST ignore hints -> `bad.hex` leaves `rdi` (`k`) unerased -> FAIL CLOSED!
    const rIgnored = runZero([
      "--experimental=prove", "prove",
      "--target", "linux-x86_64",
      "--hex", hexBadPath,
      "--spec", specPath,
      "--hints", hintsPath,
      "--mode", "side-channel",
    ]);
    assert.equal(rIgnored.status, 1, rIgnored.stdout + rIgnored.stderr);
    assert.equal(JSON.parse(rIgnored.stdout).code, "ct-secret-reg-not-erased");

    // Positive: `good.hex` passes with `verdict: "CONDITIONAL_PROVED"` and sealed `caller_disjointness_assumed`.
    const rGood = runZero([
      "--experimental=prove", "prove",
      "--target", "linux-x86_64",
      "--hex", hexGoodPath,
      "--spec", specPath,
      "--mode", "side-channel",
    ]);
    assert.equal(rGood.status, 0, rGood.stdout + rGood.stderr);
    const receiptPath = join(dir, "receipt.json");
    writeFileSync(receiptPath, rGood.stdout);
    const rec = JSON.parse(rGood.stdout) as {
      verdict: string;
      contract_sha256: string | null;
      assumption_ledger: { id: string; attested: boolean }[];
    };
    assert.equal(rec.verdict, "CONDITIONAL_PROVED");
    assert.equal(rec.contract_sha256, null);
    assert.ok(rec.assumption_ledger.some((e) => e.id === "caller_disjointness_assumed" && e.attested === false));

    // Validate schema accepts genuine standalone conditional receipt...
    const vGood = validateProveReportV2(rGood.stdout);
    assert.equal(vGood.ok, true, vGood.ok ? "" : vGood.message);

    // ...and refuses a forged unconditional standalone native CT receipt (`SIDE_CHANNEL_PROVED` with `contract_sha256: null`)!
    const forged = { ...rec, verdict: "SIDE_CHANNEL_PROVED", assumption_ledger: rec.assumption_ledger.filter((e) => e.id !== "caller_disjointness_assumed") };
    const vForged = validateProveReportV2(JSON.stringify(forged));
    assert.equal(vForged.ok, false);

    // `verify-receipt` refuses without `--allow-conditional`, and succeeds WITH `--allow-conditional`!
    const vrStrict = runZero([
      "--experimental=prove", "verify-receipt",
      "--receipt", receiptPath,
      "--hex", hexGoodPath,
      "--spec", specPath,
    ]);
    assert.equal(vrStrict.status, 1);
    assert.equal(JSON.parse(vrStrict.stdout).code, "verify-receipt-conditional-refused");

    const vrCond = runZero([
      "--experimental=prove", "verify-receipt",
      "--receipt", receiptPath,
      "--hex", hexGoodPath,
      "--spec", specPath,
      "--allow-conditional",
    ]);
    assert.equal(vrCond.status, 0, vrCond.stdout + vrCond.stderr);
    assert.equal(JSON.parse(vrCond.stdout).ok, true);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("AArch64 blr refusal, uncertified br refusal, and certified jump-table br (public passes, secret refused)", () => {
  // 1. `blr x1` fails closed with `ct-call-unsupported`
  const blrBytes = wordsToBytes([0xd63f0020, 0xd2800000, 0xd65f03c0]);
  const blrC = parseContract(makeArm64ContractText({
    bytes: blrBytes,
    params: [{ reg: "x1", name: "fn", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_u64" }],
    clobbers: ["x0", "x1", "flags"],
  }));
  const blrSpec = parseAndValidateSpec(
    JSON.stringify({
      schema: "zerolang-spec-v1",
      secrets: { params: [{ name: "fn", scope: "value" }], returns: [{ name: "out", classification: "public" }], erase: {} },
      requires: [],
      ensures: [{ op: "lit", sort: "bool", v: true }],
    }),
    JSON.stringify(blrC),
  );
  assert.equal(blrSpec.ok, true);
  if (blrSpec.ok) {
    const stubInsns = [
      { offset: 0, length: 4, bytesHex: "20003fd6", opName: "blr", opClass: "call_indirect", dstReg: null, srcReg: "x1", srcReg2: null, opWidth: 64, srcWidth: 64, readsRegs: ["x1"], writesRegs: ["x30"], memAccess: [], immediate: null, branchTarget: null, branchKind: null, flagEffect: "none", condition: null, stackDelta: 0, terminates: false, conditional: false, lockPrefix: false, operandModifier: false, writeback: "none" },
      { offset: 4, length: 4, bytesHex: "000080d2", opName: "movz", opClass: "mov", dstReg: "x0", srcReg: null, srcReg2: null, opWidth: 64, srcWidth: 64, readsRegs: [], writesRegs: ["x0"], memAccess: [], immediate: 0, branchTarget: null, branchKind: null, flagEffect: "none", condition: null, stackDelta: 0, terminates: false, conditional: false, lockPrefix: false, operandModifier: false, writeback: "none" },
      { offset: 8, length: 4, bytesHex: "c0035fd6", opName: "ret", opClass: "ret", dstReg: null, srcReg: "x30", srcReg2: null, opWidth: 64, srcWidth: 64, readsRegs: ["x30"], writesRegs: [], memAccess: [], immediate: null, branchTarget: null, branchKind: "ret", flagEffect: "none", condition: null, stackDelta: 0, terminates: true, conditional: false, lockPrefix: false, operandModifier: false, writeback: "none" },
    ] as unknown as Parameters<typeof verifySideChannelArm64>[0];
    const stubFlow = { regs: [], frame: { rspOffset: 0, frameAlloc: 0, slots: new Map() }, written: new Array<boolean>(31).fill(false) } as unknown as Parameters<typeof verifySideChannelArm64>[1][number];
    const rBlr = verifySideChannelArm64(stubInsns, [stubFlow, stubFlow, stubFlow], blrSpec.spec, blrC, null, FUNC_ARM64_V2_PROFILE, "aarch64-dit-v1");
    assert.equal(rBlr.ok, false);
    if (!rBlr.ok) assert.equal(rBlr.code, "ct-call-unsupported");
  }

  // 2. Certified jump-table `br x2` (0x00: br x2 -> {0x04, 0x0c}; 0x04: movz x0, #0; 0x08: ret; 0x0c: movz x0, #0; 0x10: ret)
  const brInsns = [
    { offset: 0, length: 4, bytesHex: "40001fd6", opName: "br", opClass: "jmp_indirect", dstReg: null, srcReg: "x2", srcReg2: null, opWidth: 64, srcWidth: 64, readsRegs: ["x2"], writesRegs: [], memAccess: [], immediate: null, branchTarget: null, branchKind: null, flagEffect: "none", condition: null, stackDelta: 0, terminates: false, conditional: false, lockPrefix: false, operandModifier: false, writeback: "none" },
    { offset: 4, length: 4, bytesHex: "000080d2", opName: "movz", opClass: "mov", dstReg: "x0", srcReg: null, srcReg2: null, opWidth: 64, srcWidth: 64, readsRegs: [], writesRegs: ["x0"], memAccess: [], immediate: 0, branchTarget: null, branchKind: null, flagEffect: "none", condition: null, stackDelta: 0, terminates: false, conditional: false, lockPrefix: false, operandModifier: false, writeback: "none" },
    { offset: 8, length: 4, bytesHex: "c0035fd6", opName: "ret", opClass: "ret", dstReg: null, srcReg: "x30", srcReg2: null, opWidth: 64, srcWidth: 64, readsRegs: ["x30"], writesRegs: [], memAccess: [], immediate: null, branchTarget: null, branchKind: "ret", flagEffect: "none", condition: null, stackDelta: 0, terminates: true, conditional: false, lockPrefix: false, operandModifier: false, writeback: "none" },
    { offset: 12, length: 4, bytesHex: "000080d2", opName: "movz", opClass: "mov", dstReg: "x0", srcReg: null, srcReg2: null, opWidth: 64, srcWidth: 64, readsRegs: [], writesRegs: ["x0"], memAccess: [], immediate: 0, branchTarget: null, branchKind: null, flagEffect: "none", condition: null, stackDelta: 0, terminates: false, conditional: false, lockPrefix: false, operandModifier: false, writeback: "none" },
    { offset: 16, length: 4, bytesHex: "c0035fd6", opName: "ret", opClass: "ret", dstReg: null, srcReg: "x30", srcReg2: null, opWidth: 64, srcWidth: 64, readsRegs: ["x30"], writesRegs: [], memAccess: [], immediate: null, branchTarget: null, branchKind: "ret", flagEffect: "none", condition: null, stackDelta: 0, terminates: true, conditional: false, lockPrefix: false, operandModifier: false, writeback: "none" },
  ] as unknown as Parameters<typeof verifySideChannelArm64>[0];
  const brRegs = new Array(31).fill({ tag: "top" });
  brRegs[30] = { tag: "saved", origReg: 30 };
  const brFlow = {
    regs: brRegs,
    frame: { rspOffset: 0, frameAlloc: 0, slots: new Map() },
    written: new Array<boolean>(31).fill(false),
  } as unknown as Parameters<typeof verifySideChannelArm64>[1][number];
  const brBytes = wordsToBytes([0xd61f0040, 0xd2800000, 0xd65f03c0, 0xd2800000, 0xd65f03c0]);
  const brC = parseContract(makeArm64ContractText({
    bytes: brBytes,
    params: [
      { reg: "x0", name: "sec", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_u64" },
      { reg: "x2", name: "tgt", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_u64" },
    ],
    clobbers: ["x0", "x2", "flags"],
  }));
  const brPubSpec = parseAndValidateSpec(
    JSON.stringify({
      schema: "zerolang-spec-v1",
      secrets: { params: [{ name: "sec", scope: "value" }], returns: [{ name: "out", classification: "public" }], erase: {} },
      requires: [],
      ensures: [{ op: "lit", sort: "bool", v: true }],
    }),
    JSON.stringify(brC),
  );
  const brSecSpec = parseAndValidateSpec(
    JSON.stringify({
      schema: "zerolang-spec-v1",
      secrets: { params: [{ name: "tgt", scope: "value" }], returns: [{ name: "out", classification: "public" }], erase: {} },
      requires: [],
      ensures: [{ op: "lit", sort: "bool", v: true }],
    }),
    JSON.stringify(brC),
  );
  assert.equal(brPubSpec.ok, true);
  assert.equal(brSecSpec.ok, true);
  if (brPubSpec.ok && brSecSpec.ok) {
    const jt = {
      leaIndex: 0, baseDefIndex: 0, loadIndex: 0, loadOffset: 0, addIndex: null,
      jmpIndex: 0, jmpOffset: 0, indexReg: "x2", baseReg: "x2", tableBaseReg: "x2", baseLeaIndex: null,
      offShift: 0 as const, maxIndex: 1, tableVa: 0x3000, tableBaseVa: 0x3000, roRegionIndex: 0, tableBaseOffset: 0,
      entryCount: 2, entrySize: 4, encoding: "rel32s" as const,
      targetOffsets: [4, 12], targetIndices: [1, 3],
    };
    const brFlows = [brFlow, brFlow, brFlow, brFlow, brFlow];
    // Negative: uncertified `br` (no certifiedJumpTables) -> ct-indirect-branch-unsupported
    const rNoJt = verifySideChannelArm64(brInsns, brFlows, brPubSpec.spec, brC, null, FUNC_ARM64_V2_PROFILE, "aarch64-dit-v1", null);
    assert.equal(rNoJt.ok, false);
    if (!rNoJt.ok) assert.equal(rNoJt.code, "ct-indirect-branch-unsupported");

    // Positive: certified `br` with public `x2` (and secret `x0` cleared by `movz x0, #0`) passes!
    const rJtOk = verifySideChannelArm64(brInsns, brFlows, brPubSpec.spec, brC, null, FUNC_ARM64_V2_PROFILE, "aarch64-dit-v1", { certifiedJumpTables: [jt] });
    assert.equal(rJtOk.ok, true, rJtOk.ok ? "" : `${rJtOk.code}: ${rJtOk.message}`);

    // Negative: certified `br` with secret `x2` -> ct-secret-indirect-branch!
    const rJtSec = verifySideChannelArm64(brInsns, brFlows, brSecSpec.spec, brC, null, FUNC_ARM64_V2_PROFILE, "aarch64-dit-v1", { certifiedJumpTables: [jt] });
    assert.equal(rJtSec.ok, false);
    if (!rJtSec.ok) assert.equal(rJtSec.code, "ct-secret-indirect-branch");
  }
});

test("Wasm callee erase.memory strong span clearing, imported call refusal, and live secret memory refusal", () => {
  // Module with:
  //   func 0 ("wipe_buf"): (i32 buf, i32 len) -> i32 (erases buf[0..len) via memory.fill, returns 0)
  //   func 1 ("pub_only"): (i32 x) -> i32 (pure scalar, no pointee secret)
  //   func 2 ("caller_wipe"): (i32 buf, i32 len) -> i32 (calls wipe_buf(buf, len) -> clears dynamic secret buf!)
  //   func 3 ("caller_dirty_mem"): (i32 buf, i32 len) -> i32 (calls pub_only(len) while secret buf is still live!)
  const mod = buildMultiFuncWasm({
    types: [
      { params: [0x7f, 0x7f], results: [0x7f] },
      { params: [0x7f], results: [0x7f] },
    ],
    funcTypes: [0, 1, 0, 0],
    exports: [
      { name: "wipe_buf", funcIdx: 0 },
      { name: "pub_only", funcIdx: 1 },
      { name: "caller_wipe", funcIdx: 2 },
      { name: "caller_dirty_mem", funcIdx: 3 },
    ],
    bodies: [
      { insns: [0x20, 0x00, 0x41, 0x00, 0x20, 0x01, 0xfc, 0x0b, 0x00, 0x41, 0x00] },
      { insns: [0x20, 0x00] },
      { insns: [0x20, 0x00, 0x20, 0x01, 0x10, 0x00] },
      { insns: [0x20, 0x01, 0x10, 0x01, 0x1a, 0x20, 0x00, 0x20, 0x01, 0x10, 0x00] },
    ],
  });

  const wipeSpec = parseAndValidateSpec(
    JSON.stringify({
      schema: "zerolang-spec-v1",
      params: [
        { name: "buf", kind: "ptr", elem: "u8", access: "readwrite", span_param: "len" },
        { name: "len", kind: "int", sort: "u32" },
      ],
      returns: [{ name: "ok", sort: "u32" }],
      secrets: {
        params: [{ name: "buf", scope: "pointee" }],
        returns: [{ name: "ok", classification: "public" }],
        erase: { memory: [{ ptr: "buf", off_bytes: 0, len_bytes: "len" }] },
      },
      requires: [],
      ensures: [{ op: "lit", sort: "bool", v: true }],
    }),
    null,
  );
  const pubSpec = parseAndValidateSpec(
    JSON.stringify({
      schema: "zerolang-spec-v1",
      params: [{ name: "x", kind: "int", sort: "u32" }],
      returns: [{ name: "r", sort: "u32" }],
      requires: [],
      ensures: [{ op: "lit", sort: "bool", v: true }],
    }),
    null,
  );
  const callerSpec = parseAndValidateSpec(
    JSON.stringify({
      schema: "zerolang-spec-v1",
      params: [
        { name: "buf", kind: "ptr", elem: "u8", access: "readwrite", span_param: "len" },
        { name: "len", kind: "int", sort: "u32" },
      ],
      returns: [{ name: "ok", sort: "u32" }],
      secrets: {
        params: [{ name: "buf", scope: "pointee" }],
        returns: [{ name: "ok", classification: "public" }],
        erase: { memory: [] },
      },
      requires: [],
      ensures: [{ op: "lit", sort: "bool", v: true }],
    }),
    null,
  );
  assert.equal(wipeSpec.ok && pubSpec.ok && callerSpec.ok, true);
  if (!wipeSpec.ok || !pubSpec.ok || !callerSpec.ok) return;

  const wipeSummary: WasmCalleeSideChannelSummary = {
    funcIndex: 0,
    bodySha256: wasmFuncBodySha256(mod, "wipe_buf")!,
    model: "wasm32-ct-v1",
    latencyTableSha256: latencyTableWasm32Sha256("wasm32-ct-v1"),
    transferTablesSha256: transferTablesWasm32Sha256("wasm32-ct-v1"),
    spec: wipeSpec.spec,
    constantTime: true,
    secretErasure: "proved",
    declassified: [],
  };
  const pubSummary: WasmCalleeSideChannelSummary = {
    funcIndex: 1,
    bodySha256: wasmFuncBodySha256(mod, "pub_only")!,
    model: "wasm32-ct-v1",
    latencyTableSha256: latencyTableWasm32Sha256("wasm32-ct-v1"),
    transferTablesSha256: transferTablesWasm32Sha256("wasm32-ct-v1"),
    spec: pubSpec.spec,
    constantTime: true,
    secretErasure: "proved",
    declassified: [],
  };

  // Positive: caller delegates dynamic-span erasure to verified `wipe_buf` -> PASSES!
  const rWipeOk = verifySideChannelWasm32(mod, "caller_wipe", callerSpec.spec, null, "wasm32-ct-v1", undefined, { calleeSummaries: [wipeSummary] });
  assert.equal(rWipeOk.ok, true, rWipeOk.ok ? "" : `${rWipeOk.code}: ${rWipeOk.message}`);

  // Negative: calling public-memory callee `pub_only` while secret linear memory is live -> ct-callee-dirty-call-site!
  const rDirtyMem = verifySideChannelWasm32(mod, "caller_dirty_mem", callerSpec.spec, null, "wasm32-ct-v1", undefined, { calleeSummaries: [wipeSummary, pubSummary] });
  assert.equal(rDirtyMem.ok, false);
  if (!rDirtyMem.ok) assert.equal(rDirtyMem.code, "ct-callee-dirty-call-site");

  // Negative: calling an imported function (`funcIdx = 0` imported from `env.ext`) -> ct-callee-unverified!
  const impMod = buildMultiFuncWasm({
    types: [{ params: [0x7f], results: [0x7f] }],
    imports: [3, 0x65, 0x6e, 0x76, 3, 0x65, 0x78, 0x74, 0x00, 0x00],
    importCount: 1,
    funcTypes: [0],
    exports: [{ name: "f", funcIdx: 1 }],
    bodies: [{ insns: [0x20, 0x00, 0x10, 0x00, 0x41, 0x00, 0x21, 0x00] }],
  });
  const impSpec = parseAndValidateSpec(
    JSON.stringify({
      schema: "zerolang-spec-v1",
      params: [{ name: "s", kind: "int", sort: "u32" }],
      returns: [{ name: "r", sort: "u32" }],
      secrets: { params: [{ name: "s", scope: "value" }], returns: [{ name: "r", classification: "secret" }], erase: {} },
      requires: [],
      ensures: [{ op: "lit", sort: "bool", v: true }],
    }),
    null,
  );
  assert.equal(impSpec.ok, true);
  if (impSpec.ok) {
    const rImp = verifySideChannelWasm32(impMod, "f", impSpec.spec, null, "wasm32-ct-v1", undefined, { calleeSummaries: [pubSummary] });
    assert.equal(rImp.ok, false);
    if (!rImp.ok) assert.equal(rImp.code, "ct-callee-unverified");
  }
});

test("x86-64 callee erase.memory strong span erasure (variable-length span_param + non-disjoint alias refusal)", () => {
  // Callee at VA 0x2000: wipes variable-length `buf[0..len)` (`secretErasure: "proved"`), returns 0.
  const calleeBytes = [0x31, 0xc0, 0xc3]; // xor eax, eax; ret
  const dynParams = [
    { reg: "rdi", name: "buf", kind: "ptr", access: "readwrite", regions: ["scratch"], span_bytes: { op: "param", reg: "rsi" }, align: 1, nullable: false },
    { reg: "rsi", name: "len", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_input_bytes" },
  ];
  const calleeCText = makeX64ContractText({ id: "crypto/x64_wipe_dyn", bytes: calleeBytes, params: dynParams, sideEffect: "mem_write" });
  const calleeC = parseContract(calleeCText);
  const calleeSp = parseAndValidateSpec(
    JSON.stringify({
      schema: "zerolang-spec-v1",
      secrets: {
        params: [{ name: "buf", scope: "pointee" }],
        returns: [{ name: "out", classification: "public" }],
        erase: { memory: [{ ptr: "buf", off_bytes: 0, len_bytes: "len" }] },
      },
      requires: [],
      ensures: [{ op: "lit", sort: "bool", v: true }],
    }),
    calleeCText,
  );
  assert.equal(calleeSp.ok, true);
  if (!calleeSp.ok) return;

  const wipeSum: CalleeSideChannelSummary = {
    rangeId: "x64_wipe_dyn",
    codeSha256: calleeC.code_sha256,
    model: "x86_64-doitm-v1",
    latencyTableSha256: latencyTableSha256("x86_64-doitm-v1"),
    transferTablesSha256: transferTablesSha256(),
    secrets: calleeSp.spec.secrets ?? null,
    constantTime: true,
    secretErasure: "proved",
    declassified: [],
  };

  // Caller at VA 0x1000: `e8 fb 0f 00 00 c3` (`call +0x1000` -> VA 0x2000; `ret`)
  const callerBytes = [0xe8, 0xfb, 0x0f, 0x00, 0x00, 0xc3];
  const callerCText = makeX64ContractText({ id: "crypto/x64_caller_dyn", bytes: callerBytes, params: dynParams, sideEffect: "mem_write" });
  const callerC = parseContract(callerCText);
  const callCtx: CallContext = {
    callerRangeId: "x64_caller_dyn",
    callerVa: 0x1000,
    targets: [{ rangeId: "x64_wipe_dyn", entryVa: 0x2000, allowedOffsets: [0], contract: calleeC, callees: [] }],
  };
  const vr = verifyLeafWithStates(callerBytes, FUNC_V2_PROFILE, callCtx, callerC);
  assert.equal(vr.ok, true, vr.ok ? "" : vr.result.message);
  if (!vr.ok) return;

  const callerSp = parseAndValidateSpec(
    JSON.stringify({
      schema: "zerolang-spec-v1",
      secrets: { params: [{ name: "buf", scope: "pointee" }], returns: [{ name: "out", classification: "public" }], erase: { memory: [] } },
      requires: [],
      ensures: [{ op: "lit", sort: "bool", v: true }],
    }),
    callerCText,
  );
  assert.equal(callerSp.ok, true);
  if (!callerSp.ok) return;

  // Positive: verified callee erases full variable-length `buf[0..len)` -> PASSES!
  const rOk = verifySideChannelX64(
    vr.insns, vr.states, callerSp.spec, callerC, null, FUNC_V2_PROFILE, "x86_64-doitm-v1", MAX_TAINT_MEMORY_BYTES,
    { callCtx, calleeSummaries: [wipeSum] },
  );
  assert.equal(rOk.ok, true, rOk.ok ? "" : `${rOk.code}: ${rOk.message}`);

  // Negative: non-disjoint read-only secret `key` aliases `buf` -> strong-clear refused -> ct-secret-mem-not-erased!
  const aliasParams = [
    ...dynParams,
    { reg: "rdx", name: "key", kind: "ptr", access: "read", regions: ["buf"], span_bytes: { op: "const", value: 32 }, align: 1, nullable: false },
  ];
  const aliasCText = makeX64ContractText({ id: "crypto/x64_caller_alias", bytes: callerBytes, params: aliasParams, sideEffect: "mem_write", disjointPairs: [] });
  const aliasC = parseContract(aliasCText);
  const aliasCtx = { ...callCtx, callerRangeId: "x64_caller_alias" };
  const aliasVr = verifyLeafWithStates(callerBytes, FUNC_V2_PROFILE, aliasCtx, aliasC);
  assert.equal(aliasVr.ok, true, aliasVr.ok ? "" : aliasVr.result.message);
  if (aliasVr.ok) {
    const aliasSp = parseAndValidateSpec(
      JSON.stringify({
        schema: "zerolang-spec-v1",
        secrets: { params: [{ name: "key", scope: "pointee" }], returns: [{ name: "out", classification: "public" }], erase: { memory: [] } },
        requires: [],
        ensures: [{ op: "lit", sort: "bool", v: true }],
      }),
      aliasCText,
    );
    assert.equal(aliasSp.ok, true);
    if (aliasSp.ok) {
      const rAlias = verifySideChannelX64(
        aliasVr.insns, aliasVr.states, aliasSp.spec, aliasC, null, FUNC_V2_PROFILE, "x86_64-doitm-v1", MAX_TAINT_MEMORY_BYTES,
        { callCtx: aliasCtx, calleeSummaries: [wipeSum] },
      );
      assert.equal(rAlias.ok, false);
      if (!rAlias.ok) assert.equal(rAlias.code, "ct-secret-mem-not-erased");
    }
  }
});

// ============================================================================
// 5. Security regressions: Wasm load span containment & callee disjointPairs
// ============================================================================

test("security regression: Wasm region-aware load checks span containment before returning Public (incl. threads & dynamic spans)", () => {
  const baseSpecObj = {
    schema: "zerolang-spec-v1",
    params: [
      { name: "pub_buf", kind: "ptr", elem: "u8", access: "read", fixed_span: 16 },
      { name: "sec_buf", kind: "ptr", elem: "u8", access: "read", fixed_span: 16 },
    ],
    returns: [{ name: "r", sort: "u32" }],
    secrets: {
      params: [{ name: "sec_buf", scope: "pointee" }],
      returns: [{ name: "r", classification: "public" }],
      erase: {},
    },
    requires: [],
    ensures: [{ op: "lit", sort: "bool", v: true }],
  };
  const parsedDisjoint = parseAndValidateSpec(JSON.stringify(baseSpecObj), null);
  assert.equal(parsedDisjoint.ok, true, parsedDisjoint.ok ? "" : parsedDisjoint.message);
  if (!parsedDisjoint.ok) return;
  const disjointSpec = { ...parsedDisjoint.spec, disjointPairs: [["pub_buf", "sec_buf"] as [string, string]] };

  // 1. Negative (fixed-span OOB load): `local.get 0 (pub_buf); i32.load offset=16` reads [16..20)
  // past pub_buf's 16-byte span (which may alias sec_buf in flat linear memory!) -> MUST fail closed!
  const oobLoadMod = buildMultiFuncWasm({
    types: [{ params: [0x7f, 0x7f], results: [0x7f] }],
    funcTypes: [0],
    exports: [{ name: "f", funcIdx: 0 }],
    bodies: [{ insns: [0x20, 0x00, 0x28, 0x02, 0x10] }], // i32.load align=2 offset=16
  });
  const rOob = verifySideChannelWasm32(oobLoadMod, "f", disjointSpec, null, "wasm32-ct-v1");
  assert.equal(rOob.ok, false, "out-of-span load through clean pub_buf must NOT return Public");
  if (!rOob.ok) assert.equal(rOob.code, "ct-secret-return-leak");

  // 2. Negative (straddling load): `i32.load offset=14` reads [14..18) straddling end of 16B span -> MUST fail closed!
  const straddleLoadMod = buildMultiFuncWasm({
    types: [{ params: [0x7f, 0x7f], results: [0x7f] }],
    funcTypes: [0],
    exports: [{ name: "f", funcIdx: 0 }],
    bodies: [{ insns: [0x20, 0x00, 0x28, 0x00, 0x0e] }], // i32.load align=0 offset=14
  });
  const rStraddle = verifySideChannelWasm32(straddleLoadMod, "f", disjointSpec, null, "wasm32-ct-v1");
  assert.equal(rStraddle.ok, false, "span-straddling load must NOT return Public");
  if (!rStraddle.ok) assert.equal(rStraddle.code, "ct-secret-return-leak");

  // 3. Negative (unshared wasm32-threads atomic OOB load):
  // `local.get 0; i32.atomic.load offset=16` (0xfe 0x10 0x02 0x10) -> variable-latency atomic reading OOB -> ct-secret-var-latency!
  const oobAtomicMod = buildMultiFuncWasm({
    types: [{ params: [0x7f, 0x7f], results: [0x7f] }],
    funcTypes: [0],
    exports: [{ name: "f", funcIdx: 0 }],
    bodies: [{ insns: [0x20, 0x00, 0xfe, 0x10, 0x02, 0x10] }],
  });
  const rAtomicOob = verifySideChannelWasm32Threads(oobAtomicMod, "f", disjointSpec, null, "wasm32-threads-ct-v1");
  assert.equal(rAtomicOob.ok, false, "OOB atomic load through clean pub_buf must fail closed");
  if (!rAtomicOob.ok) assert.equal(rAtomicOob.code, "ct-secret-var-latency");

  // 4. Negative (dynamic-span `span_param` load): `pub_buf` has runtime length `len` (could be 0!),
  // so `i32.load offset=0` is NOT statically proven in-span -> MUST fail closed!
  const dynSpecRes = parseAndValidateSpec(
    JSON.stringify({
      schema: "zerolang-spec-v1",
      params: [
        { name: "pub_buf", kind: "ptr", elem: "u8", access: "read", span_param: "len" },
        { name: "len", kind: "int", sort: "u32" },
        { name: "sec_buf", kind: "ptr", elem: "u8", access: "read", fixed_span: 16 },
      ],
      returns: [{ name: "r", sort: "u32" }],
      secrets: {
        params: [{ name: "sec_buf", scope: "pointee" }],
        returns: [{ name: "r", classification: "public" }],
        erase: {},
      },
      requires: [],
      ensures: [{ op: "lit", sort: "bool", v: true }],
    }),
    null,
  );
  assert.equal(dynSpecRes.ok, true);
  if (dynSpecRes.ok) {
    const dynDisjointSpec = { ...dynSpecRes.spec, disjointPairs: [["pub_buf", "sec_buf"] as [string, string]] };
    const dynLoadMod = buildMultiFuncWasm({
      types: [{ params: [0x7f, 0x7f, 0x7f], results: [0x7f] }],
      funcTypes: [0],
      exports: [{ name: "f", funcIdx: 0 }],
      bodies: [{ insns: [0x20, 0x00, 0x28, 0x02, 0x00] }],
    });
    const rDyn = verifySideChannelWasm32(dynLoadMod, "f", dynDisjointSpec, null, "wasm32-ct-v1");
    assert.equal(rDyn.ok, false, "unproven dynamic-span load must fail closed when secret memory is live");
    if (!rDyn.ok) assert.equal(rDyn.code, "ct-secret-return-leak");
  }

  // 5. Negative (memory.copy OOB read from clean pub_buf into public out):
  const copySpecRes = parseAndValidateSpec(
    JSON.stringify({
      schema: "zerolang-spec-v1",
      params: [
        { name: "pub_buf", kind: "ptr", elem: "u8", access: "read", fixed_span: 16 },
        { name: "out", kind: "ptr", elem: "u8", access: "readwrite", fixed_span: 32 },
        { name: "sec_buf", kind: "ptr", elem: "u8", access: "read", fixed_span: 16 },
      ],
      returns: [{ name: "r", sort: "u32" }],
      secrets: {
        params: [{ name: "sec_buf", scope: "pointee" }],
        returns: [{ name: "r", classification: "public" }],
        erase: { memory: [] },
      },
      requires: [],
      ensures: [{ op: "lit", sort: "bool", v: true }],
    }),
    null,
  );
  assert.equal(copySpecRes.ok, true);
  if (copySpecRes.ok) {
    const copySpec = {
      ...copySpecRes.spec,
      disjointPairs: [
        ["pub_buf", "sec_buf"] as [string, string],
        ["out", "sec_buf"] as [string, string],
        ["pub_buf", "out"] as [string, string],
      ],
    };
    // memory.copy(dst=out, src=pub_buf, len=32) reads 16 bytes PAST pub_buf!
    const oobCopyMod = buildMultiFuncWasm({
      types: [{ params: [0x7f, 0x7f, 0x7f], results: [0x7f] }],
      funcTypes: [0],
      exports: [{ name: "f", funcIdx: 0 }],
      bodies: [{ insns: [0x20, 0x01, 0x20, 0x00, 0x41, 0x20, 0xfc, 0x0a, 0x00, 0x00, 0x41, 0x00] }],
    });
    const rCopyOob = verifySideChannelWasm32(oobCopyMod, "f", copySpec, null, "wasm32-ct-v1");
    assert.equal(rCopyOob.ok, false, "memory.copy reading past pub_buf span must taint destination");
    if (!rCopyOob.ok) assert.equal(rCopyOob.code, "ct-secret-mem-not-erased");
  }

  // 6. Positive control: strictly in-span load `i32.load offset=12` ([12..16) <= 16) from disjoint clean `pub_buf` passes!
  const inSpanLoadMod = buildMultiFuncWasm({
    types: [{ params: [0x7f, 0x7f], results: [0x7f] }],
    funcTypes: [0],
    exports: [{ name: "f", funcIdx: 0 }],
    bodies: [{ insns: [0x20, 0x00, 0x28, 0x02, 0x0c] }],
  });
  const rOk = verifySideChannelWasm32(inSpanLoadMod, "f", disjointSpec, null, "wasm32-ct-v1");
  assert.equal(rOk.ok, true, rOk.ok ? "" : `${rOk.code}: ${rOk.message}`);
});

test("security regression: Wasm direct-call and tail-call summaries prove callee disjointPairs preconditions at each call site", () => {
  // Callee func 0 ("disjoint_wipe"): (i32 a, i32 b) -> i32, requires disjointPairs: [["a", "b"]],
  // erases `a[0..16)` and returns public 0 while `b[0..16)` holds secrets.
  // Callers:
  //   func 1 ("call_same"):      (i32 buf) -> i32           -- calls disjoint_wipe(buf, buf) (ALIASED!)
  //   func 2 ("call_pair"):      (i32 p1, i32 p2) -> i32    -- calls disjoint_wipe(p1, p2)
  //   func 3 ("tail_pair"):      (i32 p1, i32 p2) -> i32    -- return_call disjoint_wipe(p1, p2)
  //   func 4 ("call_sub_ovl"):   (i32 buf) -> i32           -- calls disjoint_wipe(buf, buf + 8) (OVERLAPPING!)
  //   func 5 ("call_sub_disj"):  (i32 buf) -> i32           -- calls disjoint_wipe(buf, buf + 16) (DISJOINT [0..16) & [16..32)!)
  const mod = buildMultiFuncWasm({
    types: [
      { params: [0x7f, 0x7f], results: [0x7f] },
      { params: [0x7f], results: [0x7f] },
    ],
    funcTypes: [0, 1, 0, 0, 1, 1],
    exports: [
      { name: "disjoint_wipe", funcIdx: 0 },
      { name: "call_same", funcIdx: 1 },
      { name: "call_pair", funcIdx: 2 },
      { name: "tail_pair", funcIdx: 3 },
      { name: "call_sub_ovl", funcIdx: 4 },
      { name: "call_sub_disj", funcIdx: 5 },
    ],
    bodies: [
      // func 0: memory.fill(a, 0, 16); return 0
      { insns: [0x20, 0x00, 0x41, 0x00, 0x41, 0x10, 0xfc, 0x0b, 0x00, 0x41, 0x00] },
      // func 1: call 0 with (buf, buf)
      { insns: [0x20, 0x00, 0x20, 0x00, 0x10, 0x00] },
      // func 2: call 0 with (p1, p2)
      { insns: [0x20, 0x00, 0x20, 0x01, 0x10, 0x00] },
      // func 3: return_call 0 with (p1, p2)
      { insns: [0x20, 0x00, 0x20, 0x01, 0x12, 0x00] },
      // func 4: call 0 with (buf, buf + 8)
      { insns: [0x20, 0x00, 0x20, 0x00, 0x41, 0x08, 0x6a, 0x10, 0x00] },
      // func 5: call 0 with (buf, buf + 16)
      { insns: [0x20, 0x00, 0x20, 0x00, 0x41, 0x10, 0x6a, 0x10, 0x00] },
    ],
  });
  const tailFeatures = { tailCall: true, relaxedSimd: false, wideArithmetic: false };

  const calleeSpecRes = parseAndValidateSpec(
    JSON.stringify({
      schema: "zerolang-spec-v1",
      params: [
        { name: "a", kind: "ptr", elem: "u8", access: "readwrite", fixed_span: 16 },
        { name: "b", kind: "ptr", elem: "u8", access: "read", fixed_span: 16 },
      ],
      returns: [{ name: "ok", sort: "u32" }],
      secrets: {
        params: [
          { name: "a", scope: "pointee" },
          { name: "b", scope: "pointee" },
        ],
        returns: [{ name: "ok", classification: "public" }],
        erase: { memory: [{ ptr: "a", off_bytes: 0, len_bytes: 16 }] },
      },
      requires: [],
      ensures: [{ op: "lit", sort: "bool", v: true }],
    }),
    null,
  );
  assert.equal(calleeSpecRes.ok, true);
  if (!calleeSpecRes.ok) return;
  const calleeSpec = { ...calleeSpecRes.spec, disjointPairs: [["a", "b"] as [string, string]] };

  const calleeSummary: WasmCalleeSideChannelSummary = {
    funcIndex: 0,
    bodySha256: wasmFuncBodySha256(mod, "disjoint_wipe", { features: tailFeatures })!,
    model: "wasm32-ct-v1",
    latencyTableSha256: latencyTableWasm32Sha256("wasm32-ct-v1"),
    transferTablesSha256: transferTablesWasm32Sha256("wasm32-ct-v1"),
    spec: calleeSpec,
    constantTime: true,
    secretErasure: "proved",
    declassified: [],
  };

  // 1. Negative: passing the same buffer `(buf, buf)` to a callee requiring `disjointPairs: [["a", "b"]]` MUST fail closed!
  const singleBufSpec = parseAndValidateSpec(
    JSON.stringify({
      schema: "zerolang-spec-v1",
      params: [{ name: "buf", kind: "ptr", elem: "u8", access: "readwrite", fixed_span: 32 }],
      returns: [{ name: "ok", sort: "u32" }],
      secrets: {
        params: [{ name: "buf", scope: "pointee" }],
        outputs: [{ ptr: "buf", off_bytes: 16, len_bytes: 16, classification: "secret" }],
        returns: [{ name: "ok", classification: "public" }],
        erase: { memory: [] },
      },
      requires: [],
      ensures: [{ op: "lit", sort: "bool", v: true }],
    }),
    null,
  );
  assert.equal(singleBufSpec.ok, true);
  if (!singleBufSpec.ok) return;

  const rSame = verifySideChannelWasm32(mod, "call_same", singleBufSpec.spec, null, "wasm32-ct-v1", tailFeatures, { calleeSummaries: [calleeSummary] });
  assert.equal(rSame.ok, false, "aliased (buf, buf) must fail callee disjointPairs precondition");
  if (!rSame.ok) assert.equal(rSame.code, "ct-callee-unverified");

  // 2. Negative: overlapping sub-spans `(buf, buf + 8)` for 16B callee params MUST fail closed!
  const rSubOvl = verifySideChannelWasm32(mod, "call_sub_ovl", singleBufSpec.spec, null, "wasm32-ct-v1", tailFeatures, { calleeSummaries: [calleeSummary] });
  assert.equal(rSubOvl.ok, false, "overlapping sub-spans [0..16) and [8..24) must fail callee disjointPairs");
  if (!rSubOvl.ok) assert.equal(rSubOvl.code, "ct-callee-unverified");

  // 3. Positive: non-overlapping sub-spans `(buf, buf + 16)` ([0..16) & [16..32) within 32B buf) passes!
  const rSubDisj = verifySideChannelWasm32(mod, "call_sub_disj", singleBufSpec.spec, null, "wasm32-ct-v1", tailFeatures, { calleeSummaries: [calleeSummary] });
  assert.equal(rSubDisj.ok, true, rSubDisj.ok ? "" : `${rSubDisj.code}: ${rSubDisj.message}`);

  // 4. Negative: two caller params `(p1, p2)` WITHOUT caller `disjointPairs` fail on both `call` and `return_call`!
  const pairBaseRes = parseAndValidateSpec(
    JSON.stringify({
      schema: "zerolang-spec-v1",
      params: [
        { name: "p1", kind: "ptr", elem: "u8", access: "readwrite", fixed_span: 16 },
        { name: "p2", kind: "ptr", elem: "u8", access: "read", fixed_span: 16 },
      ],
      returns: [{ name: "ok", sort: "u32" }],
      secrets: {
        params: [
          { name: "p1", scope: "pointee" },
          { name: "p2", scope: "pointee" },
        ],
        returns: [{ name: "ok", classification: "public" }],
        erase: { memory: [] },
      },
      requires: [],
      ensures: [{ op: "lit", sort: "bool", v: true }],
    }),
    null,
  );
  assert.equal(pairBaseRes.ok, true);
  if (!pairBaseRes.ok) return;
  const pairAliasedSpec = { ...pairBaseRes.spec, disjointPairs: [] as [string, string][] };
  const pairDisjointSpec = { ...pairBaseRes.spec, disjointPairs: [["p1", "p2"] as [string, string]] };

  const rCallAliased = verifySideChannelWasm32(mod, "call_pair", pairAliasedSpec, null, "wasm32-ct-v1", tailFeatures, { calleeSummaries: [calleeSummary] });
  assert.equal(rCallAliased.ok, false, "direct call without caller disjointPairs must fail closed");
  if (!rCallAliased.ok) assert.equal(rCallAliased.code, "ct-callee-unverified");

  const rTailAliased = verifySideChannelWasm32(mod, "tail_pair", pairAliasedSpec, null, "wasm32-ct-v1", tailFeatures, { calleeSummaries: [calleeSummary] });
  assert.equal(rTailAliased.ok, false, "tail return_call without caller disjointPairs must fail closed");
  if (!rTailAliased.ok) assert.equal(rTailAliased.code, "ct-callee-unverified");

  // 5. Positive: with caller `disjointPairs: [["p1", "p2"]]`, both `call` and `return_call` pass!
  const rCallDisj = verifySideChannelWasm32(mod, "call_pair", pairDisjointSpec, null, "wasm32-ct-v1", tailFeatures, { calleeSummaries: [calleeSummary] });
  assert.equal(rCallDisj.ok, true, rCallDisj.ok ? "" : `${rCallDisj.code}: ${rCallDisj.message}`);

  const rTailDisj = verifySideChannelWasm32(mod, "tail_pair", pairDisjointSpec, null, "wasm32-ct-v1", tailFeatures, { calleeSummaries: [calleeSummary] });
  assert.equal(rTailDisj.ok, true, rTailDisj.ok ? "" : `${rTailDisj.code}: ${rTailDisj.message}`);
});

test("security regression: constant-address secret store to dynamic-span region taints target & aliasing fixed-span regions fail-closed", () => {
  // Spec: `dyn_out` is a dynamic-span writable pointer bound to constant address `0x1000` via hints,
  // `alias_buf` is a fixed-span 16B read-only pointer (NOT disjoint from `dyn_out`!),
  // and `sec` is a secret value stored to `0x1000` (authorized by constant output `[0..4)` on `dyn_out`).
  const specRes = parseAndValidateSpec(
    JSON.stringify({
      schema: "zerolang-spec-v1",
      params: [
        { name: "dyn_out", kind: "ptr", elem: "u8", access: "readwrite", span_param: "len" },
        { name: "len", kind: "int", sort: "u32" },
        { name: "alias_buf", kind: "ptr", elem: "u8", access: "read", fixed_span: 16 },
        { name: "sec", kind: "int", sort: "u32" },
      ],
      returns: [{ name: "r", sort: "u32" }],
      secrets: {
        params: [{ name: "sec", scope: "value" }],
        outputs: [{ ptr: "dyn_out", off_bytes: 0, len_bytes: 4, classification: "secret" }],
        returns: [{ name: "r", classification: "public" }],
        erase: { memory: [] },
      },
      requires: [],
      ensures: [{ op: "lit", sort: "bool", v: true }],
    }),
    null,
  );
  assert.equal(specRes.ok, true, specRes.ok ? "" : specRes.message);
  if (!specRes.ok) return;

  const hintsRes = parseProofHints(
    JSON.stringify({
      schema: "zerolang-proof-hints-v1",
      target: "wasm32",
      reg_bindings: {
        dyn_out: "0x1000",
        len: "local0",
        alias_buf: "local1",
        sec: "local2",
      },
      ret_bindings: { r: "ret0" },
      invariants: [],
    }),
    specRes.spec,
  );
  assert.equal(hintsRes.ok, true, hintsRes.ok ? "" : hintsRes.message);
  if (!hintsRes.ok) return;

  // Negative 1: Store secret `local2` to `0x1000` (dyn_out), wipe `local2`, then read `alias_buf[0..4)`
  // (in-span!) and return it on public `ret0` -> MUST fail closed with `ct-secret-return-leak`!
  // `i32.const 0x1000` = `41 80 20` (SLEB128 for 4096 = 0x1000: 0x80, 0x20)
  const leakViaAliasMod = buildMultiFuncWasm({
    types: [{ params: [0x7f, 0x7f, 0x7f], results: [0x7f] }],
    funcTypes: [0],
    exports: [{ name: "f", funcIdx: 0 }],
    bodies: [{
      insns: [
        0x41, 0x80, 0x20, 0x20, 0x02, 0x36, 0x02, 0x00, // i32.store(0x1000, sec)
        0x41, 0x00, 0x21, 0x02,                         // local2 = 0 (erase sec)
        0x20, 0x01, 0x28, 0x02, 0x00,                   // return i32.load(alias_buf + 0)
      ],
    }],
  });
  const rLeak = verifySideChannelWasm32(leakViaAliasMod, "f", specRes.spec, hintsRes.hints, "wasm32-ct-v1");
  assert.equal(rLeak.ok, false, "in-span load through aliasing fixed-span param after const-addr store to dynamic-span region must fail closed");
  if (!rLeak.ok) assert.equal(rLeak.code, "ct-secret-return-leak");

  // Negative 2: Store secret `local2` to `0x1000` (dyn_out), wipe `local2`, return public `0`:
  // `dyn_out` is dynamic-span with only `[0..4)` in `outputs` (not full `[0..len)`), so `dyn_out` MUST be tainted
  // and fail closed at return-site erasure (`ct-secret-mem-not-erased`)!
  const uncoveredDynMod = buildMultiFuncWasm({
    types: [{ params: [0x7f, 0x7f, 0x7f], results: [0x7f] }],
    funcTypes: [0],
    exports: [{ name: "f", funcIdx: 0 }],
    bodies: [{
      insns: [
        0x41, 0x80, 0x20, 0x20, 0x02, 0x36, 0x02, 0x00,
        0x41, 0x00, 0x21, 0x02,
        0x41, 0x00,
      ],
    }],
  });
  const rUncov = verifySideChannelWasm32(uncoveredDynMod, "f", specRes.spec, hintsRes.hints, "wasm32-ct-v1");
  assert.equal(rUncov.ok, false, "const-addr secret store to dynamic-span region must taint dyn_out");
  if (!rUncov.ok) assert.equal(rUncov.code, "ct-secret-mem-not-erased");

  // Positive control: when `dyn_out` is declared disjoint from `alias_buf` AND `outputs` covers `[0..len)`,
  // wait: constant `[0..4)` store with `fixed_span: 4` on `out` and disjoint `alias_buf` passes cleanly!
  const disjointFixedSpec = parseAndValidateSpec(
    JSON.stringify({
      schema: "zerolang-spec-v1",
      params: [
        { name: "dyn_out", kind: "ptr", elem: "u8", access: "readwrite", fixed_span: 4 },
        { name: "len", kind: "int", sort: "u32" },
        { name: "alias_buf", kind: "ptr", elem: "u8", access: "read", fixed_span: 16 },
        { name: "sec", kind: "int", sort: "u32" },
      ],
      returns: [{ name: "r", sort: "u32" }],
      secrets: {
        params: [{ name: "sec", scope: "value" }],
        outputs: [{ ptr: "dyn_out", off_bytes: 0, len_bytes: 4, classification: "secret" }],
        returns: [{ name: "r", classification: "public" }],
        erase: { memory: [] },
      },
      requires: [],
      ensures: [{ op: "lit", sort: "bool", v: true }],
    }),
    null,
  );
  assert.equal(disjointFixedSpec.ok, true);
  if (disjointFixedSpec.ok) {
    const cleanSpec = { ...disjointFixedSpec.spec, disjointPairs: [["dyn_out", "alias_buf"] as [string, string]] };
    const rOk = verifySideChannelWasm32(leakViaAliasMod, "f", cleanSpec, hintsRes.hints, "wasm32-ct-v1");
    assert.equal(rOk.ok, true, rOk.ok ? "" : `${rOk.code}: ${rOk.message}`);
  }
});

test("Wasm callee erase.memory requires preconditions proved at call site (else taint is preserved)", () => {
  // func 0 ("cond_wipe"): (i32 buf, i32 flag) -> i32
  //   memory.fill(buf, 0, flag * 16); return 0
  //   Under `requires: [flag == 1]`, Tier-2 proves `buf[0..16)` zeroed.
  // func 1 ("call_zero"): (i32 buf) -> i32: calls cond_wipe(buf, 0) -> MUST keep taint!
  // func 2 ("call_unconstrained"): (i32 buf, i32 mode) -> i32: calls cond_wipe(buf, mode) ->
  //   MUST keep taint when caller lacks `requires: [mode == 1]`, MUST pass when caller has `requires: [mode == 1]`.
  // func 3 ("call_one"): (i32 buf) -> i32: calls cond_wipe(buf, 1) -> MUST clear taint and pass!
  const mod = buildMultiFuncWasm({
    types: [
      { params: [0x7f, 0x7f], results: [0x7f] }, // 0: (i32, i32) -> i32
      { params: [0x7f], results: [0x7f] },       // 1: (i32) -> i32
    ],
    funcTypes: [0, 1, 0, 1],
    exports: [
      { name: "cond_wipe", funcIdx: 0 },
      { name: "call_zero", funcIdx: 1 },
      { name: "call_unconstrained", funcIdx: 2 },
      { name: "call_one", funcIdx: 3 },
    ],
    bodies: [
      // func 0: cond_wipe(buf, flag): memory.fill(buf, 0, flag * 16); i32.const 0
      {
        insns: [
          0x20, 0x00,             // local.get 0 (buf)
          0x41, 0x00,             // i32.const 0
          0x20, 0x01,             // local.get 1 (flag)
          0x41, 0x10,             // i32.const 16
          0x6c,                   // i32.mul
          0xfc, 0x0b, 0x00,       // memory.fill 0
          0x41, 0x00,             // i32.const 0
        ],
      },
      // func 1: call_zero(buf): call cond_wipe(buf, 0)
      { insns: [0x20, 0x00, 0x41, 0x00, 0x10, 0x00] },
      // func 2: call_unconstrained(buf, mode): call cond_wipe(buf, mode)
      { insns: [0x20, 0x00, 0x20, 0x01, 0x10, 0x00] },
      // func 3: call_one(buf): call cond_wipe(buf, 1)
      { insns: [0x20, 0x00, 0x41, 0x01, 0x10, 0x00] },
    ],
  });

  const condWipeSpecRes = parseAndValidateSpec(
    JSON.stringify({
      schema: "zerolang-spec-v1",
      params: [
        { name: "buf", kind: "ptr", elem: "u8", access: "readwrite", fixed_span: 16 },
        { name: "flag", kind: "int", sort: "u32" },
      ],
      returns: [{ name: "ok", sort: "u32" }],
      secrets: {
        params: [{ name: "buf", scope: "pointee" }],
        returns: [{ name: "ok", classification: "public" }],
        erase: { memory: [{ ptr: "buf", off_bytes: 0, len_bytes: 16 }] },
      },
      requires: [
        {
          op: "eq",
          a: { op: "param", name: "flag" },
          b: { op: "lit", sort: "u32", v: 1 },
        },
      ],
      ensures: [{ op: "lit", sort: "bool", v: true }],
    }),
    null,
  );
  assert.equal(condWipeSpecRes.ok, true, condWipeSpecRes.ok ? "" : condWipeSpecRes.message);
  if (!condWipeSpecRes.ok) return;

  const condWipeSummary: WasmCalleeSideChannelSummary = {
    funcIndex: 0,
    bodySha256: wasmFuncBodySha256(mod, "cond_wipe")!,
    model: "wasm32-ct-v1",
    latencyTableSha256: latencyTableWasm32Sha256("wasm32-ct-v1"),
    transferTablesSha256: transferTablesWasm32Sha256("wasm32-ct-v1"),
    spec: condWipeSpecRes.spec,
    constantTime: true,
    secretErasure: "proved",
    declassified: [],
  };

  const singleBufSpec = parseAndValidateSpec(
    JSON.stringify({
      schema: "zerolang-spec-v1",
      params: [{ name: "buf", kind: "ptr", elem: "u8", access: "readwrite", fixed_span: 16 }],
      returns: [{ name: "ok", sort: "u32" }],
      secrets: {
        params: [{ name: "buf", scope: "pointee" }],
        returns: [{ name: "ok", classification: "public" }],
        erase: { memory: [] },
      },
      requires: [],
      ensures: [{ op: "lit", sort: "bool", v: true }],
    }),
    null,
  );
  const callerUnconstrainedSpec = parseAndValidateSpec(
    JSON.stringify({
      schema: "zerolang-spec-v1",
      params: [
        { name: "buf", kind: "ptr", elem: "u8", access: "readwrite", fixed_span: 16 },
        { name: "mode", kind: "int", sort: "u32" },
      ],
      returns: [{ name: "ok", sort: "u32" }],
      secrets: {
        params: [{ name: "buf", scope: "pointee" }],
        returns: [{ name: "ok", classification: "public" }],
        erase: { memory: [] },
      },
      requires: [],
      ensures: [{ op: "lit", sort: "bool", v: true }],
    }),
    null,
  );
  const callerGuardedSpec = parseAndValidateSpec(
    JSON.stringify({
      schema: "zerolang-spec-v1",
      params: [
        { name: "buf", kind: "ptr", elem: "u8", access: "readwrite", fixed_span: 16 },
        { name: "mode", kind: "int", sort: "u32" },
      ],
      returns: [{ name: "ok", sort: "u32" }],
      secrets: {
        params: [{ name: "buf", scope: "pointee" }],
        returns: [{ name: "ok", classification: "public" }],
        erase: { memory: [] },
      },
      requires: [
        {
          op: "eq",
          a: { op: "param", name: "mode" },
          b: { op: "lit", sort: "u32", v: 1 },
        },
      ],
      ensures: [{ op: "lit", sort: "bool", v: true }],
    }),
    null,
  );
  assert.equal(singleBufSpec.ok && callerUnconstrainedSpec.ok && callerGuardedSpec.ok, true);
  if (!singleBufSpec.ok || !callerUnconstrainedSpec.ok || !callerGuardedSpec.ok) return;

  // Bad case 1: passes flag=0 (violates callee requires `flag == 1`) -> taint kept -> ct-secret-mem-not-erased
  const rZero = verifySideChannelWasm32(
    mod, "call_zero", singleBufSpec.spec, null, "wasm32-ct-v1", undefined, { calleeSummaries: [condWipeSummary] },
  );
  assert.equal(rZero.ok, false, "conditional wipe called with flag=0 must keep secret taint");
  if (!rZero.ok) assert.equal(rZero.code, "ct-secret-mem-not-erased");

  // Bad case 2: passes unconstrained param `mode` (callee requires `flag == 1` unproved) -> taint kept -> ct-secret-mem-not-erased
  const rUnconstrained = verifySideChannelWasm32(
    mod, "call_unconstrained", callerUnconstrainedSpec.spec, null, "wasm32-ct-v1", undefined, { calleeSummaries: [condWipeSummary] },
  );
  assert.equal(rUnconstrained.ok, false, "conditional wipe called with unconstrained mode must keep secret taint");
  if (!rUnconstrained.ok) assert.equal(rUnconstrained.code, "ct-secret-mem-not-erased");

  // Good case 1: passes constant flag=1 (proves callee requires `flag == 1`) -> taint erased -> PASSES
  const rOne = verifySideChannelWasm32(
    mod, "call_one", singleBufSpec.spec, null, "wasm32-ct-v1", undefined, { calleeSummaries: [condWipeSummary] },
  );
  assert.equal(rOne.ok, true, rOne.ok ? "" : `${rOne.code}: ${rOne.message}`);

  // Good case 2: passes param `mode` with caller `requires: [mode == 1]` -> taint erased -> PASSES
  const rGuarded = verifySideChannelWasm32(
    mod, "call_unconstrained", callerGuardedSpec.spec, null, "wasm32-ct-v1", undefined, { calleeSummaries: [condWipeSummary] },
  );
  assert.equal(rGuarded.ok, true, rGuarded.ok ? "" : `${rGuarded.code}: ${rGuarded.message}`);
});

test("Wasm interprocedural CT summary pins transitive callee closure, not only immediate body", () => {
  // Module 1: leaf(x) = x ^ 1 (CT); mid(x) = call leaf(x); top(x) = call mid(x)
  const modGood = buildMultiFuncWasm({
    types: [{ params: [0x7f], results: [0x7f] }],
    funcTypes: [0, 0, 0],
    exports: [
      { name: "leaf", funcIdx: 0 },
      { name: "mid", funcIdx: 1 },
      { name: "top", funcIdx: 2 },
    ],
    bodies: [
      { insns: [0x20, 0x00, 0x41, 0x01, 0x73] }, // leaf: local.get 0; i32.const 1; i32.xor
      { insns: [0x20, 0x00, 0x10, 0x00, 0x41, 0x00, 0x21, 0x00] }, // mid: call 0; local.set 0 = 0
      { insns: [0x20, 0x00, 0x10, 0x01, 0x41, 0x00, 0x21, 0x00] }, // top: call 1; local.set 0 = 0
    ],
  });

  // Module 2: IDENTICAL mid and top bodies, ONLY leaf (func 0) replaced by a secret-branching body!
  const modMutatedLeaf = buildMultiFuncWasm({
    types: [{ params: [0x7f], results: [0x7f] }],
    funcTypes: [0, 0, 0],
    exports: [
      { name: "leaf", funcIdx: 0 },
      { name: "mid", funcIdx: 1 },
      { name: "top", funcIdx: 2 },
    ],
    bodies: [
      { insns: [0x20, 0x00, 0x04, 0x7f, 0x41, 0x01, 0x05, 0x41, 0x02, 0x0b] }, // leaf: if (x) 1 else 2 (LEAKS!)
      { insns: [0x20, 0x00, 0x10, 0x00, 0x41, 0x00, 0x21, 0x00] }, // mid: UNCHANGED!
      { insns: [0x20, 0x00, 0x10, 0x01, 0x41, 0x00, 0x21, 0x00] }, // top: UNCHANGED!
    ],
  });

  const fnSpecRes = parseAndValidateSpec(
    JSON.stringify({
      schema: "zerolang-spec-v1",
      params: [{ name: "x", kind: "int", sort: "u32" }],
      returns: [{ name: "r", sort: "u32" }],
      secrets: {
        params: [{ name: "x", scope: "value" }],
        returns: [{ name: "r", classification: "secret" }],
        erase: {},
      },
      requires: [],
      ensures: [{ op: "lit", sort: "bool", v: true }],
    }),
    null,
  );
  assert.equal(fnSpecRes.ok, true);
  if (!fnSpecRes.ok) return;

  // Verify mid in modGood using leaf's summary, then construct mid's summary pinned from modGood.
  const leafSummary: WasmCalleeSideChannelSummary = {
    funcIndex: 0,
    bodySha256: wasmFuncBodySha256(modGood, "leaf")!,
    model: "wasm32-ct-v1",
    latencyTableSha256: latencyTableWasm32Sha256("wasm32-ct-v1"),
    transferTablesSha256: transferTablesWasm32Sha256("wasm32-ct-v1"),
    spec: fnSpecRes.spec,
    constantTime: true,
    secretErasure: "proved",
    declassified: [],
  };
  const midCheck = verifySideChannelWasm32(
    modGood, "mid", fnSpecRes.spec, null, "wasm32-ct-v1", undefined, { calleeSummaries: [leafSummary] },
  );
  assert.equal(midCheck.ok, true, midCheck.ok ? "" : `${midCheck.code}: ${midCheck.message}`);

  const midSummaryFromGood: WasmCalleeSideChannelSummary = {
    funcIndex: 1,
    bodySha256: wasmFuncBodySha256(modGood, "mid")!,
    model: "wasm32-ct-v1",
    latencyTableSha256: latencyTableWasm32Sha256("wasm32-ct-v1"),
    transferTablesSha256: transferTablesWasm32Sha256("wasm32-ct-v1"),
    spec: fnSpecRes.spec,
    constantTime: true,
    secretErasure: "proved",
    declassified: [],
  };

  // Good case: top in modGood with midSummaryFromGood passes.
  const rGood = verifySideChannelWasm32(
    modGood, "top", fnSpecRes.spec, null, "wasm32-ct-v1", undefined, { calleeSummaries: [midSummaryFromGood] },
  );
  assert.equal(rGood.ok, true, rGood.ok ? "" : `${rGood.code}: ${rGood.message}`);

  // Bad case: top in modMutatedLeaf reusing midSummaryFromGood MUST be rejected!
  const rBad = verifySideChannelWasm32(
    modMutatedLeaf, "top", fnSpecRes.spec, null, "wasm32-ct-v1", undefined, { calleeSummaries: [midSummaryFromGood] },
  );
  assert.equal(rBad.ok, false, "mutating transitive callee leaf must invalidate mid's summary");
  if (!rBad.ok) assert.equal(rBad.code, "ct-callee-unverified");
});

test("Wasm callee precondition let-DAG keeps sharing and fails closed within bounded work budget", () => {
  const mod = buildMultiFuncWasm({
    types: [
      { params: [0x7f, 0x7f], results: [0x7f] }, // (buf, flag) -> i32
      { params: [0x7f], results: [0x7f] },       // (buf) -> i32
    ],
    funcTypes: [0, 0, 1],
    exports: [
      { name: "wipe_fn", funcIdx: 0 },
      { name: "call_param", funcIdx: 1 },
      { name: "call_const_zero", funcIdx: 2 },
    ],
    bodies: [
      // func 0: wipe_fn(buf, flag)
      { insns: [0x20, 0x00, 0x41, 0x00, 0x41, 0x10, 0xfc, 0x0b, 0x00, 0x41, 0x00] },
      // func 1: call_param(buf, mode): call wipe_fn(buf, mode)
      { insns: [0x20, 0x00, 0x20, 0x01, 0x10, 0x00] },
      // func 2: call_const_zero(buf): call wipe_fn(buf, 0)
      { insns: [0x20, 0x00, 0x41, 0x00, 0x10, 0x00] },
    ],
  });

  const buildDagLets = (paramName: string, levels: number) => {
    const lets: Record<string, unknown> = { l0: { op: "param", name: paramName } };
    for (let k = 1; k < levels; k++) {
      const prev = "l" + String(k - 1);
      lets["l" + String(k)] = { op: "add", a: { op: "let", name: prev }, b: { op: "let", name: prev } };
    }
    return lets;
  };

  // Bad case: 15-level symbolic let-DAG (depth 30 <= 32, 2^14 = 16,384 unshared tree nodes > work budget)
  // must fail closed promptly (preserving taint) instead of expanding exponentially.
  const dagLevels = 15;
  const lastLet = "l" + String(dagLevels - 1);
  const calleeDagSpecRes = parseAndValidateSpec(
    JSON.stringify({
      schema: "zerolang-spec-v1",
      params: [
        { name: "buf", kind: "ptr", elem: "u8", access: "readwrite", fixed_span: 16 },
        { name: "flag", kind: "int", sort: "u32" },
      ],
      returns: [{ name: "ok", sort: "u32" }],
      lets: buildDagLets("flag", dagLevels),
      secrets: {
        params: [{ name: "buf", scope: "pointee" }],
        returns: [{ name: "ok", classification: "public" }],
        erase: { memory: [{ ptr: "buf", off_bytes: 0, len_bytes: 16 }] },
      },
      requires: [{ op: "eq", a: { op: "let", name: lastLet }, b: { op: "lit", sort: "u32", v: 0 } }],
      ensures: [{ op: "lit", sort: "bool", v: true }],
    }),
    null,
  );
  const callerDagSpecRes = parseAndValidateSpec(
    JSON.stringify({
      schema: "zerolang-spec-v1",
      params: [
        { name: "buf", kind: "ptr", elem: "u8", access: "readwrite", fixed_span: 16 },
        { name: "mode", kind: "int", sort: "u32" },
      ],
      returns: [{ name: "ok", sort: "u32" }],
      lets: buildDagLets("mode", dagLevels),
      secrets: {
        params: [{ name: "buf", scope: "pointee" }],
        returns: [{ name: "ok", classification: "public" }],
        erase: { memory: [] },
      },
      requires: [{ op: "eq", a: { op: "let", name: lastLet }, b: { op: "lit", sort: "u32", v: 0 } }],
      ensures: [{ op: "lit", sort: "bool", v: true }],
    }),
    null,
  );
  assert.equal(calleeDagSpecRes.ok && callerDagSpecRes.ok, true);
  if (!calleeDagSpecRes.ok || !callerDagSpecRes.ok) return;

  const wipeDagSummary: WasmCalleeSideChannelSummary = {
    funcIndex: 0,
    bodySha256: wasmFuncBodySha256(mod, "wipe_fn")!,
    model: "wasm32-ct-v1",
    latencyTableSha256: latencyTableWasm32Sha256("wasm32-ct-v1"),
    transferTablesSha256: transferTablesWasm32Sha256("wasm32-ct-v1"),
    spec: calleeDagSpecRes.spec,
    constantTime: true,
    secretErasure: "proved",
    declassified: [],
  };

  const t0 = Date.now();
  const rDagSym = verifySideChannelWasm32(
    mod, "call_param", callerDagSpecRes.spec, null, "wasm32-ct-v1", undefined, { calleeSummaries: [wipeDagSummary] },
  );
  const elapsedMs = Date.now() - t0;
  assert.equal(rDagSym.ok, false, "symbolic let-DAG exceeding work budget must fail closed and keep taint");
  if (!rDagSym.ok) assert.equal(rDagSym.code, "ct-secret-mem-not-erased");
  assert.ok(elapsedMs < 2000, `let-DAG check must stay bounded, took ${String(elapsedMs)} ms`);

  // Good case 1: constant argument `flag = 0` folds through memoized 19-level let-DAG in O(N) steps -> PASSES!
  const singleBufSpec = parseAndValidateSpec(
    JSON.stringify({
      schema: "zerolang-spec-v1",
      params: [{ name: "buf", kind: "ptr", elem: "u8", access: "readwrite", fixed_span: 16 }],
      returns: [{ name: "ok", sort: "u32" }],
      secrets: {
        params: [{ name: "buf", scope: "pointee" }],
        returns: [{ name: "ok", classification: "public" }],
        erase: { memory: [] },
      },
      requires: [],
      ensures: [{ op: "lit", sort: "bool", v: true }],
    }),
    null,
  );
  assert.equal(singleBufSpec.ok, true);
  if (!singleBufSpec.ok) return;
  const rConstFold = verifySideChannelWasm32(
    mod, "call_const_zero", singleBufSpec.spec, null, "wasm32-ct-v1", undefined, { calleeSummaries: [wipeDagSummary] },
  );
  assert.equal(rConstFold.ok, true, rConstFold.ok ? "" : `${rConstFold.code}: ${rConstFold.message}`);

  // Good case 2: small shared let precondition within budget still proves and erases taint -> PASSES!
  const smallCalleeSpec = parseAndValidateSpec(
    JSON.stringify({
      schema: "zerolang-spec-v1",
      params: [
        { name: "buf", kind: "ptr", elem: "u8", access: "readwrite", fixed_span: 16 },
        { name: "flag", kind: "int", sort: "u32" },
      ],
      returns: [{ name: "ok", sort: "u32" }],
      lets: { f: { op: "param", name: "flag" } },
      secrets: {
        params: [{ name: "buf", scope: "pointee" }],
        returns: [{ name: "ok", classification: "public" }],
        erase: { memory: [{ ptr: "buf", off_bytes: 0, len_bytes: 16 }] },
      },
      requires: [
        {
          op: "and",
          args: [
            { op: "eq", a: { op: "let", name: "f" }, b: { op: "lit", sort: "u32", v: 1 } },
            { op: "uge", a: { op: "let", name: "f" }, b: { op: "lit", sort: "u32", v: 1 } },
          ],
        },
      ],
      ensures: [{ op: "lit", sort: "bool", v: true }],
    }),
    null,
  );
  const smallCallerSpec = parseAndValidateSpec(
    JSON.stringify({
      schema: "zerolang-spec-v1",
      params: [
        { name: "buf", kind: "ptr", elem: "u8", access: "readwrite", fixed_span: 16 },
        { name: "mode", kind: "int", sort: "u32" },
      ],
      returns: [{ name: "ok", sort: "u32" }],
      secrets: {
        params: [{ name: "buf", scope: "pointee" }],
        returns: [{ name: "ok", classification: "public" }],
        erase: { memory: [] },
      },
      requires: [{ op: "eq", a: { op: "param", name: "mode" }, b: { op: "lit", sort: "u32", v: 1 } }],
      ensures: [{ op: "lit", sort: "bool", v: true }],
    }),
    null,
  );
  assert.equal(smallCalleeSpec.ok && smallCallerSpec.ok, true);
  if (!smallCalleeSpec.ok || !smallCallerSpec.ok) return;
  const rSmallOk = verifySideChannelWasm32(
    mod,
    "call_param",
    smallCallerSpec.spec,
    null,
    "wasm32-ct-v1",
    undefined,
    { calleeSummaries: [{ ...wipeDagSummary, spec: smallCalleeSpec.spec }] },
  );
  assert.equal(rSmallOk.ok, true, rSmallOk.ok ? "" : `${rSmallOk.code}: ${rSmallOk.message}`);
});

test("Wasm transitive closure summary digest binds immutable global initializers (direct, transitive callee, chained init, and mutability)", () => {
  // Module helper:
  //   global 0: immutable i32 initialized to `g0Init` (1 = wipe enabled, 0 = wipe disabled)
  //   func 0 `leaf_wipe(buf: i32) -> i32`: if (global.get 0) { memory.fill(buf, 0, 16) }; return 0
  //   func 1 `mid_wipe(buf: i32) -> i32`: call leaf_wipe(buf)
  //   func 2 `caller(buf: i32) -> i32`: call mid_wipe(buf)
  const buildMod = (globals: number[][], leafBody?: number[]) =>
    buildMultiFuncWasm({
      types: [{ params: [0x7f], results: [0x7f] }],
      funcTypes: [0, 0, 0],
      globals,
      exports: [
        { name: "leaf_wipe", funcIdx: 0 },
        { name: "mid_wipe", funcIdx: 1 },
        { name: "caller", funcIdx: 2 },
      ],
      bodies: [
        {
          // if (global.get 0) { memory.fill(local.get 0, 0, 16) }; i32.const 0
          insns: leafBody ?? [
            0x23, 0x00,                   // global.get 0
            0x04, 0x40,                   // if (void)
            0x20, 0x00,                   //   local.get 0
            0x41, 0x00,                   //   i32.const 0
            0x41, 0x10,                   //   i32.const 16
            0xfc, 0x0b, 0x00,             //   memory.fill 0
            0x0b,                         // end
            0x41, 0x00,                   // i32.const 0
          ],
        },
        { insns: [0x20, 0x00, 0x10, 0x00] }, // mid_wipe: call leaf_wipe
        { insns: [0x20, 0x00, 0x10, 0x01] }, // caller: call mid_wipe
      ],
    });

  const wipeSpecRes = parseAndValidateSpec(
    JSON.stringify({
      schema: "zerolang-spec-v1",
      params: [{ name: "buf", kind: "ptr", elem: "u8", access: "readwrite", fixed_span: 16 }],
      returns: [{ name: "ok", sort: "u32" }],
      secrets: {
        params: [{ name: "buf", scope: "pointee" }],
        returns: [{ name: "ok", classification: "public" }],
        erase: { memory: [{ ptr: "buf", off_bytes: 0, len_bytes: 16 }] },
      },
      requires: [],
      ensures: [{ op: "lit", sort: "bool", v: true }],
    }),
    null,
  );
  const callerSpecRes = parseAndValidateSpec(
    JSON.stringify({
      schema: "zerolang-spec-v1",
      params: [{ name: "buf", kind: "ptr", elem: "u8", access: "readwrite", fixed_span: 16 }],
      returns: [{ name: "ok", sort: "u32" }],
      secrets: {
        params: [{ name: "buf", scope: "pointee" }],
        returns: [{ name: "ok", classification: "public" }],
        erase: { memory: [] },
      },
      requires: [],
      ensures: [{ op: "lit", sort: "bool", v: true }],
    }),
    null,
  );
  assert.equal(wipeSpecRes.ok && callerSpecRes.ok, true);
  if (!wipeSpecRes.ok || !callerSpecRes.ok) return;

  // global 0: i32, immutable (0x00), i32.const 1, end
  const modWipeEnabled = buildMod([[0x7f, 0x00, 0x41, 0x01, 0x0b]]);
  // global 0: i32, immutable (0x00), i32.const 0, end (disables conditional wipe; ALL function bodies identical!)
  const modWipeDisabled = buildMod([[0x7f, 0x00, 0x41, 0x00, 0x0b]]);
  // global 0: i32, MUTABLE (0x01), i32.const 1, end
  const modWipeMutable = buildMod([[0x7f, 0x01, 0x41, 0x01, 0x0b]]);

  const enabledLeafSha = wasmFuncBodySha256(modWipeEnabled, "leaf_wipe")!;
  const disabledLeafSha = wasmFuncBodySha256(modWipeDisabled, "leaf_wipe")!;
  const mutableLeafSha = wasmFuncBodySha256(modWipeMutable, "leaf_wipe")!;
  assert.notEqual(enabledLeafSha, disabledLeafSha, "changing immutable global initializer must change direct closure digest");
  assert.notEqual(enabledLeafSha, mutableLeafSha, "changing global mutability must change direct closure digest");

  const enabledMidSha = wasmFuncBodySha256(modWipeEnabled, "mid_wipe")!;
  const disabledMidSha = wasmFuncBodySha256(modWipeDisabled, "mid_wipe")!;
  assert.notEqual(enabledMidSha, disabledMidSha, "changing immutable global read by transitive callee must change closure digest");

  const midSummary: WasmCalleeSideChannelSummary = {
    funcIndex: 1,
    bodySha256: enabledMidSha,
    model: "wasm32-ct-v1",
    latencyTableSha256: latencyTableWasm32Sha256("wasm32-ct-v1"),
    transferTablesSha256: transferTablesWasm32Sha256("wasm32-ct-v1"),
    spec: wipeSpecRes.spec,
    constantTime: true,
    secretErasure: "proved",
    declassified: [],
  };

  // Positive: caller in modWipeEnabled accepts midSummary and clears taint.
  const rOk = verifySideChannelWasm32(
    modWipeEnabled,
    "caller",
    callerSpecRes.spec,
    null,
    "wasm32-ct-v1",
    undefined,
    { calleeSummaries: [midSummary] },
  );
  assert.equal(rOk.ok, true, rOk.ok ? "" : `${rOk.code}: ${rOk.message}`);

  // Negative: caller in modWipeDisabled reusing midSummary MUST fail closed (ct-callee-unverified)!
  const rMutatedGlobal = verifySideChannelWasm32(
    modWipeDisabled,
    "caller",
    callerSpecRes.spec,
    null,
    "wasm32-ct-v1",
    undefined,
    { calleeSummaries: [midSummary] },
  );
  assert.equal(rMutatedGlobal.ok, false, "mutating immutable global initializer must reject reused summary");
  if (!rMutatedGlobal.ok) assert.equal(rMutatedGlobal.code, "ct-callee-unverified");

  // Negative: changing global 0 from immutable to mutable must also reject reused summary!
  const rMutable = verifySideChannelWasm32(
    modWipeMutable,
    "caller",
    callerSpecRes.spec,
    null,
    "wasm32-ct-v1",
    undefined,
    { calleeSummaries: [midSummary] },
  );
  assert.equal(rMutable.ok, false, "changing global mutability must reject reused summary");
  if (!rMutable.ok) assert.equal(rMutable.code, "ct-callee-unverified");

  // Transitive immutable global init dependency: global 1 init reads global 0 (`global.get 0; end`)
  // and `leaf_wipe` reads only `global.get 1`. Mutating global 0 must change the digest!
  const leafReadsG1 = [
    0x23, 0x01,                   // global.get 1
    0x04, 0x40,                   // if (void)
    0x20, 0x00, 0x41, 0x00, 0x41, 0x10, 0xfc, 0x0b, 0x00,
    0x0b,
    0x41, 0x00,
  ];
  const modChain1 = buildMod(
    [
      [0x7f, 0x00, 0x41, 0x01, 0x0b], // global 0 = i32.const 1
      [0x7f, 0x00, 0x23, 0x00, 0x0b], // global 1 = global.get 0
    ],
    leafReadsG1,
  );
  const modChain0 = buildMod(
    [
      [0x7f, 0x00, 0x41, 0x00, 0x0b], // global 0 = i32.const 0
      [0x7f, 0x00, 0x23, 0x00, 0x0b], // global 1 = global.get 0 (unchanged bytes!)
    ],
    leafReadsG1,
  );
  const chain1Sha = wasmFuncBodySha256(modChain1, "mid_wipe")!;
  const chain0Sha = wasmFuncBodySha256(modChain0, "mid_wipe")!;
  assert.notEqual(chain1Sha, chain0Sha, "mutating global 0 transitively referenced by global 1 init must change digest");

  // Negative: legacy v1 summary digest (without globals section, v1 domain tag) must be rejected.
  const rLegacy = verifySideChannelWasm32(
    modWipeEnabled,
    "caller",
    callerSpecRes.spec,
    null,
    "wasm32-ct-v1",
    undefined,
    { calleeSummaries: [{ ...midSummary, bodySha256: "sha256:" + "1".repeat(64) }] },
  );
  assert.equal(rLegacy.ok, false);
  if (!rLegacy.ok) assert.equal(rLegacy.code, "ct-callee-unverified");
});
