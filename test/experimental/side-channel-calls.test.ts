/**
 * Tests for Plan v2 Step S8 + decoder-table exhaustiveness:
 *   1. Exhaustiveness gate: every admitted form in `x64DecodedForms()` has both a
 *      `lookupX64Latency` row and a `lookupX64FlagSpec` entry (zero drift).
 *   2. Interprocedural direct `call`: verified callee composition, transitive
 *      `declassified` receipt logging, `ct-callee-unverified`, `code_sha256` mismatch,
 *      `ct-callee-model-mismatch`, `ct-callee-dirty-call-site` (reg + flag),
 *      `ct-callee-secret-arg` (value + pointee), and secret return leak.
 *   3. Tail-call `jmp`: verified tail call passes; dirty stack or register refused.
 *   4. `jmp_indirect` jump table: public target passes; secret target refused with
 *      `ct-secret-indirect-branch`; unverified indirect jump refused with
 *      `ct-indirect-branch-unsupported`.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";

import type { DecodedInsn } from "../../src/arch/insn.ts";
import { parseJson } from "../../src/catalog/json.ts";
import { validateContract, type RoutineContract } from "../../src/catalog/schema.ts";
import {
  latencyTableSha256,
  lookupX64FlagSpec,
  lookupX64Latency,
  parseAndValidateSpec,
  transferTablesSha256,
  verifySideChannelX64,
  type CalleeSideChannelSummary,
  type SideChannelCallOptions,
} from "../../src/experimental/prove/index.ts";
import { MAX_TAINT_MEMORY_BYTES } from "../../src/experimental/prove/side-channel/taint-x64.ts";
import type { CallContext } from "../../src/verify/calls.ts";
import { decodeLeaf, x64DecodedForms } from "../../src/verify/decode-x64.ts";
import { verifyLeafWithStates } from "../../src/verify/index.ts";
import { lookupX64FormPolicy } from "../../src/verify/isa-policy.ts";
import { FUNC_V2_PROFILE } from "../../src/verify/isa-profile.ts";
import { parseHexInput } from "../../src/verify/parse-hex.ts";

const ALL_X64_GPRS = ["rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"];

function sha256OfBytes(bytes: readonly number[]): string {
  return "sha256:" + createHash("sha256").update(Buffer.from(bytes)).digest("hex");
}

function makeContractText(opts: {
  id: string;
  bytes: readonly number[];
  params: unknown[];
  returns: unknown[];
  clobbers: string[];
  stackBytes?: number;
  allowedEntryOffsets?: number[];
}): string {
  const clobSet = new Set(opts.clobbers);
  const preserves = ALL_X64_GPRS.filter((r) => !clobSet.has(r));
  return JSON.stringify({
    schema: "zerolang-contract-v1",
    id: opts.id,
    version: "0.0.0",
    target: "linux-x86_64",
    isa_profile: "zerolang-func-v2",
    verification_mode: "self_verified",
    code_sha256: sha256OfBytes(opts.bytes),
    code_bytes: opts.bytes.length,
    rodata: null,
    allowed_entry_offsets: opts.allowedEntryOffsets ?? [0],
    abi: {
      params: opts.params,
      returns: opts.returns,
      clobbers: opts.clobbers,
      preserves,
      stack_bytes: opts.stackBytes ?? 0,
      stack_align: 8,
    },
    memory: { side_effect_class: "pure", disjoint_pairs: [], writes_only_declared_params: true },
    termination: { kind: "straight_line" },
  });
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

// ============================================================================
// 1. Exhaustiveness gate against `x64DecodedForms()`
// ============================================================================

test("exhaustiveness: every admitted x86-64 form in x64DecodedForms() has latency and flag entries", () => {
  const forms = x64DecodedForms();
  assert.ok(forms.length >= 250);
  const missingLatency: string[] = [];
  const missingFlags: string[] = [];

  for (const f of forms) {
    if (f.opClass === "call" || f.opClass === "jmp_indirect") continue;
    const sample: DecodedInsn = {
      offset: 0,
      length: 1,
      bytesHex: f.countForm === "reg" ? "d3 c0" : "90",
      opClass: f.opClass,
      opName: f.opName,
      dstReg: "rax",
      srcReg: "rcx",
      srcReg2: null,
      dstSubReg: null,
      srcSubReg: null,
      opWidth: 64,
      srcWidth: 64,
      readsRegs: f.countForm === "reg" ? ["rax", "rcx"] : ["rax"],
      writesRegs: ["rax"],
      memAccess:
        f.countForm === "mem"
          ? [{ kind: "readwrite", base: "rdi", index: null, scale: 1, disp: 0, width: 4, ripRelative: false }]
          : [],
      immediate: f.countForm === "imm" ? 1 : null,
      immediateU32: f.countForm === "imm" ? 1 : null,
      immediateLo: null,
      immediateHi: null,
      branchTarget: null,
      branchKind: null,
      flagEffect: "none",
      condition: f.opName === "jcc" || f.opName === "setcc" || f.opName === "cmovcc" ? "e" : null,
      stackDelta: 0,
      terminates: f.opName === "ret",
      conditional: f.opName === "jcc",
      lockPrefix: false,
      operandModifier: false,
      writeback: "none",
      shiftCountKind: f.countForm === "reg" ? "reg" : f.countForm === "imm" ? "imm" : undefined,
    };
    const pol = lookupX64FormPolicy(sample);
    if (pol === null || pol.verifyProfileMin === null || !pol.ctEligible) continue;

    // Frozen v1 models must cover every CT-eligible form admitted by pre-extension base profiles;
    // post-freeze profiles (`zerolang-func-v3`, `zerolang-sse4-v1`), opt-in `+feature`
    // extensions (`+adx`, `+aes`, `+pclmul`, `+sha`, ...), and post-freeze v2-only additions
    // (`sarx`, `shrx`, `mulx`, `rorx`, `pdep`, `pext`, `lfence`) are covered by `x86_64-doitm-v2`.
    const isOptInFeatureForm =
      pol.requiredProfileFeatures !== undefined && pol.requiredProfileFeatures.length > 0;
    const isPostFreezeV2Only =
      pol.verifyProfileMin === "zerolang-func-v3" ||
      pol.verifyProfileMin === "zerolang-sse4-v1" ||
      isOptInFeatureForm ||
      f.opName === "sarx" ||
      f.opName === "shrx" ||
      f.opName === "mulx" ||
      f.opName === "rorx" ||
      f.opName === "pdep" ||
      f.opName === "pext" ||
      f.opName === "lfence";
    if (!isPostFreezeV2Only) {
      if (lookupX64Latency(sample, "x86_64-doitm-v1") === null) {
        missingLatency.push(`${f.opClass}:${f.opName}:${f.countForm}`);
      }
      if (lookupX64Latency(sample, "x86_64-no-mul-v1") === null) {
        missingLatency.push(`no-mul:${f.opClass}:${f.opName}:${f.countForm}`);
      }
    }
    // `x86_64-doitm-v2` must cover every admitted x86-64 form including post-freeze profiles and opt-in `+feature` forms.
    if (lookupX64Latency(sample, "x86_64-doitm-v2") === null) {
      missingLatency.push(`doitm-v2:${f.opClass}:${f.opName}:${f.countForm}`);
    }
    if (lookupX64FlagSpec(sample) === null) {
      missingFlags.push(`${f.opClass}:${f.opName}:${f.countForm}`);
    }
  }

  assert.deepEqual(missingLatency, [], `missing latency rows: ${missingLatency.join(", ")}`);
  assert.deepEqual(missingFlags, [], `missing flag specs: ${missingFlags.join(", ")}`);
});

// ============================================================================
// 2. Interprocedural direct `call` checks
// ============================================================================

test("interprocedural direct call: verified callee composition, transitive declassification, and all negative ct-callee-* codes", () => {
  // Callee at VA 0x2000: takes secret rdi -> returns secret/declassified rax, erases rdi & flags
  // mov eax, edi (89 f8); sub edi, edi (29 ff); ret (c3)
  const calleeBytes = [0x89, 0xf8, 0x29, 0xff, 0xc3];
  const calleeContractText = makeContractText({
    id: "crypto/callee_helper",
    bytes: calleeBytes,
    params: [{ reg: "rdi", name: "x", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_input_bytes" }],
    returns: [{ reg: "rax", name: "out", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_input_bytes" }],
    clobbers: ["rax", "rcx", "rdi", "flags"],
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

  const validCalleeSummary: CalleeSideChannelSummary = {
    rangeId: "callee_helper",
    codeSha256: calleeContract.code_sha256,
    model: "x86_64-doitm-v1",
    latencyTableSha256: latencyTableSha256("x86_64-doitm-v1"),
    transferTablesSha256: transferTablesSha256(),
    secrets: calleeSpecRes.spec.secrets ?? null,
    constantTime: true,
    secretErasure: "proved",
    declassified: [{ target: "return:out", reason: "constant-time MAC verify bit" }],
  };

  // Caller at VA 0x1000: call +0x0ffb (next VA = 0x1005 -> target 0x2000: rel32 = 0x0ffb -> e8 fb 0f 00 00); ret (c3)
  const callerBytes = [0xe8, 0xfb, 0x0f, 0x00, 0x00, 0xc3];
  const callerContractText = makeContractText({
    id: "crypto/caller",
    bytes: callerBytes,
    params: [{ reg: "rdi", name: "sec", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_input_bytes" }],
    returns: [{ reg: "rax", name: "res", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_input_bytes" }],
    clobbers: ["rax", "rcx", "rdi", "flags"],
  });
  const callerContract = parseContract(callerContractText);
  const callCtx: CallContext = {
    callerRangeId: "caller",
    callerVa: 0x1000,
    targets: [
      { rangeId: "callee_helper", entryVa: 0x2000, allowedOffsets: [0], contract: calleeContract, callees: [] },
    ],
  };

  const callerVr = verifyLeafWithStates(callerBytes, FUNC_V2_PROFILE, callCtx, callerContract);
  assert.equal(callerVr.ok, true, callerVr.ok ? "" : `${callerVr.result.code}: ${callerVr.result.message}`);
  if (!callerVr.ok) return;

  const callerSecretRetSpec = parseAndValidateSpec(
    JSON.stringify({
      schema: "zerolang-spec-v1",
      secrets: { params: [{ name: "sec", scope: "value" }], returns: [{ name: "res", classification: "secret" }], erase: {} },
      requires: [],
      ensures: [{ op: "lit", sort: "bool", v: true }],
    }),
    callerContractText,
  );
  assert.equal(callerSecretRetSpec.ok, true);
  if (!callerSecretRetSpec.ok) return;

  // 1. Positive: valid call with verified summary passes and records transitive declassified entry
  const rOk = verifySideChannelX64(
    callerVr.insns, callerVr.states, callerSecretRetSpec.spec, callerContract, null, FUNC_V2_PROFILE, "x86_64-doitm-v1", MAX_TAINT_MEMORY_BYTES,
    { callCtx, calleeSummaries: [validCalleeSummary] },
  );
  assert.equal(rOk.ok, true, rOk.ok ? "" : rOk.message);
  if (rOk.ok) {
    assert.ok(rOk.declassified.some((d) => d.target.includes("callee:callee_helper:")));
  }

  // 2. Negative: missing callee summary -> ct-callee-unverified
  const rNoSum = verifySideChannelX64(
    callerVr.insns, callerVr.states, callerSecretRetSpec.spec, callerContract, null, FUNC_V2_PROFILE, "x86_64-doitm-v1", MAX_TAINT_MEMORY_BYTES,
    { callCtx, calleeSummaries: [] },
  );
  assert.equal(rNoSum.ok, false);
  if (!rNoSum.ok) assert.equal(rNoSum.code, "ct-callee-unverified");

  // 3. Negative: mismatched code_sha256 -> ct-callee-unverified
  const rBadSha = verifySideChannelX64(
    callerVr.insns, callerVr.states, callerSecretRetSpec.spec, callerContract, null, FUNC_V2_PROFILE, "x86_64-doitm-v1", MAX_TAINT_MEMORY_BYTES,
    { callCtx, calleeSummaries: [{ ...validCalleeSummary, codeSha256: "sha256:" + "0".repeat(64) }] },
  );
  assert.equal(rBadSha.ok, false);
  if (!rBadSha.ok) assert.equal(rBadSha.code, "ct-callee-unverified");

  // 4. Negative: timing model mismatch -> ct-callee-model-mismatch
  const rBadModel = verifySideChannelX64(
    callerVr.insns, callerVr.states, callerSecretRetSpec.spec, callerContract, null, FUNC_V2_PROFILE, "x86_64-doitm-v1", MAX_TAINT_MEMORY_BYTES,
    { callCtx, calleeSummaries: [{ ...validCalleeSummary, model: "x86_64-no-mul-v1" }] },
  );
  assert.equal(rBadModel.ok, false);
  if (!rBadModel.ok) assert.equal(rBadModel.code, "ct-callee-model-mismatch");

  // 5. Negative: secret arg passed to callee whose `x` is PUBLIC -> ct-callee-secret-arg
  const publicCalleeSummary: CalleeSideChannelSummary = { ...validCalleeSummary, secrets: null, declassified: [] };
  const rSecArg = verifySideChannelX64(
    callerVr.insns, callerVr.states, callerSecretRetSpec.spec, callerContract, null, FUNC_V2_PROFILE, "x86_64-doitm-v1", MAX_TAINT_MEMORY_BYTES,
    { callCtx, calleeSummaries: [publicCalleeSummary] },
  );
  assert.equal(rSecArg.ok, false);
  if (!rSecArg.ok) assert.equal(rSecArg.code, "ct-callee-secret-arg");

  // 6. Negative: caller declares `res` PUBLIC while callee returned declassified/secret -> ct-secret-return-leak
  const callerPubRetSpec = parseAndValidateSpec(
    JSON.stringify({
      schema: "zerolang-spec-v1",
      secrets: { params: [{ name: "sec", scope: "value" }], returns: [{ name: "res", classification: "public" }], erase: {} },
      requires: [],
      ensures: [{ op: "lit", sort: "bool", v: true }],
    }),
    callerContractText,
  );
  assert.equal(callerPubRetSpec.ok, true);
  if (callerPubRetSpec.ok) {
    const rLeak = verifySideChannelX64(
      callerVr.insns, callerVr.states, callerPubRetSpec.spec, callerContract, null, FUNC_V2_PROFILE, "x86_64-doitm-v1", MAX_TAINT_MEMORY_BYTES,
      { callCtx, calleeSummaries: [validCalleeSummary] },
    );
    assert.equal(rLeak.ok, false);
    if (!rLeak.ok) assert.equal(rLeak.code, "ct-secret-return-leak");
  }

  // 7. Negative: dirty non-parameter register (`rcx`) at call site -> ct-callee-dirty-call-site
  // mov ecx, edi (89 f9); call +0x0ff9 (next VA = 0x1007 -> 0x2000: rel32 = 0x0ff9); sub ecx, ecx (29 c9); ret (c3)
  const dirtyCallerBytes = [0x89, 0xf9, 0xe8, 0xf9, 0x0f, 0x00, 0x00, 0x29, 0xc9, 0xc3];
  const dirtyCallerCText = makeContractText({
    id: "crypto/dirty_caller",
    bytes: dirtyCallerBytes,
    params: [{ reg: "rdi", name: "sec", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_input_bytes" }],
    returns: [{ reg: "rax", name: "res", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_input_bytes" }],
    clobbers: ["rax", "rcx", "rdi", "flags"],
  });
  const dirtyCallerC = parseContract(dirtyCallerCText);
  const dirtyVr = verifyLeafWithStates(dirtyCallerBytes, FUNC_V2_PROFILE, callCtx, dirtyCallerC);
  assert.equal(dirtyVr.ok, true, dirtyVr.ok ? "" : dirtyVr.result.message);
  if (dirtyVr.ok) {
    const dirtySpec = parseAndValidateSpec(
      JSON.stringify({
        schema: "zerolang-spec-v1",
        secrets: { params: [{ name: "sec", scope: "value" }], returns: [{ name: "res", classification: "secret" }], erase: {} },
        requires: [],
        ensures: [{ op: "lit", sort: "bool", v: true }],
      }),
      dirtyCallerCText,
    );
    assert.equal(dirtySpec.ok, true);
    if (dirtySpec.ok) {
      const rDirty = verifySideChannelX64(
        dirtyVr.insns, dirtyVr.states, dirtySpec.spec, dirtyCallerC, null, FUNC_V2_PROFILE, "x86_64-doitm-v1", MAX_TAINT_MEMORY_BYTES,
        { callCtx, calleeSummaries: [validCalleeSummary] },
      );
      assert.equal(rDirty.ok, false);
      if (!rDirty.ok) assert.equal(rDirty.code, "ct-callee-dirty-call-site");
    }
  }
});

test("a call or tail call into an interior entry needs a summary proved for that entry", () => {
  /* crypto/entry_callee at VA 0x2000: mov eax, edi (89 f8); sub edi, edi (29 ff); ret (c3).
   * The contract allows entry 0 and entry +2, and entry +2 starts after the callee's own
   * initialization. */
  const calleeBytes = [0x89, 0xf8, 0x29, 0xff, 0xc3];
  const calleeText = makeContractText({
    id: "crypto/entry_callee",
    bytes: calleeBytes,
    params: [{ reg: "rdi", name: "x", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_input_bytes" }],
    returns: [{ reg: "rax", name: "out", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_input_bytes" }],
    clobbers: ["rax", "rdi", "flags"],
    allowedEntryOffsets: [0, 2],
  });
  const calleeContract = parseContract(calleeText);
  const calleeSpec = parseAndValidateSpec(
    JSON.stringify({
      schema: "zerolang-spec-v1",
      secrets: { params: [{ name: "x", scope: "value" }], returns: [{ name: "out", classification: "secret" }], erase: {} },
      requires: [],
      ensures: [{ op: "lit", sort: "bool", v: true }],
    }),
    calleeText,
  );
  assert.equal(calleeSpec.ok, true);
  if (!calleeSpec.ok) return;

  const entry0Summary: CalleeSideChannelSummary = {
    rangeId: "crypto/entry_callee",
    codeSha256: calleeContract.code_sha256,
    model: "x86_64-doitm-v1",
    latencyTableSha256: latencyTableSha256("x86_64-doitm-v1"),
    transferTablesSha256: transferTablesSha256(),
    secrets: calleeSpec.spec.secrets ?? null,
    constantTime: true,
    secretErasure: "proved",
    declassified: [],
  };
  /* A second summary for the same range, proved from entry +2. */
  const interiorSummary: CalleeSideChannelSummary = { ...entry0Summary, entryOffset: 2 };

  const callCtx: CallContext = {
    callerRangeId: "crypto/entry_caller",
    callerVa: 0x1000,
    targets: [
      { rangeId: "crypto/entry_callee", entryVa: 0x2000, allowedOffsets: [0, 2], contract: calleeContract, callees: [] },
    ],
  };
  const callerSpecText = (id: string, bytes: readonly number[]): string =>
    makeContractText({
      id,
      bytes,
      params: [{ reg: "rdi", name: "sec", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_input_bytes" }],
      returns: [{ reg: "rax", name: "res", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_input_bytes" }],
      clobbers: ["rax", "rdi", "flags"],
    });
  const secretRetSpec = (contractText: string): ReturnType<typeof parseAndValidateSpec> =>
    parseAndValidateSpec(
      JSON.stringify({
        schema: "zerolang-spec-v1",
        secrets: { params: [{ name: "sec", scope: "value" }], returns: [{ name: "res", classification: "secret" }], erase: {} },
        requires: [],
        ensures: [{ op: "lit", sort: "bool", v: true }],
      }),
      contractText,
    );

  /* call +0x0ffd from VA 0x1000: next VA 0x1005 plus 0x0ffd is entry +2 at 0x2002. */
  const callBytes = [0xe8, 0xfd, 0x0f, 0x00, 0x00, 0xc3];
  const callText = callerSpecText("crypto/interior_call", callBytes);
  const callContract = parseContract(callText);
  const callVr = verifyLeafWithStates(callBytes, FUNC_V2_PROFILE, callCtx, callContract);
  assert.equal(callVr.ok, true, callVr.ok ? "" : callVr.result.message);
  if (callVr.ok) {
    const sp = secretRetSpec(callText);
    assert.equal(sp.ok, true);
    if (sp.ok) {
      /* The entry-0 summary proves the range from its own entry, not from +2. */
      const rEntry0 = verifySideChannelX64(
        callVr.insns, callVr.states, sp.spec, callContract, null, FUNC_V2_PROFILE, "x86_64-doitm-v1", MAX_TAINT_MEMORY_BYTES,
        { callCtx, calleeSummaries: [entry0Summary] },
      );
      assert.equal(rEntry0.ok, false);
      if (!rEntry0.ok) {
        assert.equal(rEntry0.code, "ct-callee-unverified");
        assert.match(rEntry0.message, /entry \+2/);
      }
      /* A summary proved from +2 is the proof for a call that enters at +2. */
      const rInterior = verifySideChannelX64(
        callVr.insns, callVr.states, sp.spec, callContract, null, FUNC_V2_PROFILE, "x86_64-doitm-v1", MAX_TAINT_MEMORY_BYTES,
        { callCtx, calleeSummaries: [entry0Summary, interiorSummary] },
      );
      assert.equal(rInterior.ok, true, rInterior.ok ? "" : rInterior.message);
    }
  }

  /* jmp +0x0ffd from VA 0x1000 reaches the same interior entry as a tail call. */
  const tailBytes = [0xe9, 0xfd, 0x0f, 0x00, 0x00];
  const tailText = callerSpecText("crypto/interior_tail", tailBytes);
  const tailContract = parseContract(tailText);
  const tailVr = verifyLeafWithStates(tailBytes, FUNC_V2_PROFILE, callCtx, tailContract);
  assert.equal(tailVr.ok, true, tailVr.ok ? "" : tailVr.result.message);
  if (tailVr.ok) {
    const sp = secretRetSpec(tailText);
    assert.equal(sp.ok, true);
    if (sp.ok) {
      const rEntry0 = verifySideChannelX64(
        tailVr.insns, tailVr.states, sp.spec, tailContract, null, FUNC_V2_PROFILE, "x86_64-doitm-v1", MAX_TAINT_MEMORY_BYTES,
        { callCtx, calleeSummaries: [entry0Summary] },
      );
      assert.equal(rEntry0.ok, false);
      if (!rEntry0.ok) {
        assert.equal(rEntry0.code, "ct-callee-unverified");
        assert.match(rEntry0.message, /entry \+2/);
      }
      const rInterior = verifySideChannelX64(
        tailVr.insns, tailVr.states, sp.spec, tailContract, null, FUNC_V2_PROFILE, "x86_64-doitm-v1", MAX_TAINT_MEMORY_BYTES,
        { callCtx, calleeSummaries: [entry0Summary, interiorSummary] },
      );
      assert.equal(rInterior.ok, true, rInterior.ok ? "" : rInterior.message);
    }
  }
});

// ============================================================================
// 3. Tail-call `jmp` and `jmp_indirect` jump-table checks
// ============================================================================

test("tail-call jmp: clean tail call passes and dirty stack at tail call fails with ct-secret-stack-not-erased", () => {
  const calleeBytes = [0x89, 0xf8, 0x29, 0xff, 0xc3];
  const calleeContractText = makeContractText({
    id: "crypto/tail_callee",
    bytes: calleeBytes,
    params: [{ reg: "rdi", name: "x", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_input_bytes" }],
    returns: [{ reg: "rax", name: "out", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_input_bytes" }],
    clobbers: ["rax", "rdi", "flags"],
  });
  const calleeContract = parseContract(calleeContractText);
  const calleeSpec = parseAndValidateSpec(
    JSON.stringify({
      schema: "zerolang-spec-v1",
      secrets: { params: [{ name: "x", scope: "value" }], returns: [{ name: "out", classification: "secret" }], erase: {} },
      requires: [],
      ensures: [{ op: "lit", sort: "bool", v: true }],
    }),
    calleeContractText,
  );
  assert.equal(calleeSpec.ok, true);
  if (!calleeSpec.ok) return;

  const summary: CalleeSideChannelSummary = {
    rangeId: "tail_callee",
    codeSha256: calleeContract.code_sha256,
    model: "x86_64-doitm-v1",
    latencyTableSha256: latencyTableSha256("x86_64-doitm-v1"),
    transferTablesSha256: transferTablesSha256(),
    secrets: calleeSpec.spec.secrets ?? null,
    constantTime: true,
    secretErasure: "proved",
    declassified: [],
  };
  const callCtx: CallContext = {
    callerRangeId: "tail_caller",
    callerVa: 0x1000,
    targets: [{ rangeId: "tail_callee", entryVa: 0x2000, allowedOffsets: [0], contract: calleeContract, callees: [] }],
  };

  // Positive: clean tail jmp +0x0ffb (e9 fb 0f 00 00)
  const cleanTailBytes = [0xe9, 0xfb, 0x0f, 0x00, 0x00];
  const cleanCText = makeContractText({
    id: "crypto/tail_caller",
    bytes: cleanTailBytes,
    params: [{ reg: "rdi", name: "sec", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_input_bytes" }],
    returns: [{ reg: "rax", name: "out", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_input_bytes" }],
    clobbers: ["rax", "rdi", "flags"],
  });
  const cleanC = parseContract(cleanCText);
  const cleanVr = verifyLeafWithStates(cleanTailBytes, FUNC_V2_PROFILE, callCtx, cleanC);
  assert.equal(cleanVr.ok, true, cleanVr.ok ? "" : cleanVr.result.message);
  if (cleanVr.ok) {
    const sp = parseAndValidateSpec(
      JSON.stringify({
        schema: "zerolang-spec-v1",
        secrets: { params: [{ name: "sec", scope: "value" }], returns: [{ name: "out", classification: "secret" }], erase: {} },
        requires: [],
        ensures: [{ op: "lit", sort: "bool", v: true }],
      }),
      cleanCText,
    );
    assert.equal(sp.ok, true);
    if (sp.ok) {
      const rOk = verifySideChannelX64(
        cleanVr.insns, cleanVr.states, sp.spec, cleanC, null, FUNC_V2_PROFILE, "x86_64-doitm-v1", MAX_TAINT_MEMORY_BYTES,
        { callCtx, calleeSummaries: [summary] },
      );
      assert.equal(rOk.ok, true, rOk.ok ? "" : rOk.message);
    }
  }

  // Negative: spills secret rdi into stack frame (`sub rsp, 16; mov [rsp], rdi; add rsp, 16; jmp tail_callee`) without wiping!
  // 0x00: 48 83 ec 10 (4); 0x04: 48 89 3c 24 (4); 0x08: 48 83 c4 10 (4); 0x0c: e9 ef 0f 00 00 (next=0x1011 -> 0x2000: rel=0x0fef)
  const dirtyStkBytes = [0x48, 0x83, 0xec, 0x10, 0x48, 0x89, 0x3c, 0x24, 0x48, 0x83, 0xc4, 0x10, 0xe9, 0xef, 0x0f, 0x00, 0x00];
  const dirtyCText = makeContractText({
    id: "crypto/dirty_tail_caller",
    bytes: dirtyStkBytes,
    params: [{ reg: "rdi", name: "sec", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_input_bytes" }],
    returns: [{ reg: "rax", name: "out", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_input_bytes" }],
    clobbers: ["rax", "rdi", "flags"],
    stackBytes: 16,
  });
  const dirtyC = parseContract(dirtyCText);
  const dirtyVr = verifyLeafWithStates(dirtyStkBytes, FUNC_V2_PROFILE, callCtx, dirtyC);
  assert.equal(dirtyVr.ok, true, dirtyVr.ok ? "" : dirtyVr.result.message);
  if (dirtyVr.ok) {
    const sp = parseAndValidateSpec(
      JSON.stringify({
        schema: "zerolang-spec-v1",
        secrets: { params: [{ name: "sec", scope: "value" }], returns: [{ name: "out", classification: "secret" }], erase: {} },
        requires: [],
        ensures: [{ op: "lit", sort: "bool", v: true }],
      }),
      dirtyCText,
    );
    assert.equal(sp.ok, true);
    if (sp.ok) {
      const rBad = verifySideChannelX64(
        dirtyVr.insns, dirtyVr.states, sp.spec, dirtyC, null, FUNC_V2_PROFILE, "x86_64-doitm-v1", MAX_TAINT_MEMORY_BYTES,
        { callCtx, calleeSummaries: [summary] },
      );
      assert.equal(rBad.ok, false);
      if (!rBad.ok) assert.equal(rBad.code, "ct-secret-stack-not-erased");
    }
  }
});

test("jmp_indirect: public jump-table target passes, secret target fails with ct-secret-indirect-branch, missing jumpTargets fails", () => {
  // 0x00: jmp rdi (ff e7)  [2B] -> target 0x02
  // 0x02: sub rdi, rdi (48 29 ff) [3B]
  // 0x05: sub rsi, rsi (48 29 f6) [3B]
  // 0x08: xor eax, eax (31 c0) [2B]
  // 0x0a: ret (c3) [1B]
  const bytes = parseHexInput("ff e7 48 29 ff 48 29 f6 31 c0 c3");
  assert.equal(bytes.ok, true);
  if (!bytes.ok) return;

  const cText = makeContractText({
    id: "test/jmp_ind",
    bytes: bytes.bytes,
    params: [
      { reg: "rdi", name: "tgt", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_input_bytes" },
      { reg: "rsi", name: "other", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_input_bytes" },
    ],
    returns: [{ reg: "rax", name: "r", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_input_bytes" }],
    clobbers: ["rax", "rdi", "rsi", "flags"],
  });
  const contract = parseContract(cText);
  // Decode + synthesize clean FlowStates (verifyLeaf requires a full jump-table proof in ELF context)
  const dec = decodeLeaf(bytes.bytes);
  assert.equal(dec.ok, true);
  if (!dec.ok) return;
  const dummyVr = verifyLeafWithStates([0x90, 0x90, 0x48, 0x29, 0xff, 0x48, 0x29, 0xf6, 0x31, 0xc0, 0xc3], FUNC_V2_PROFILE, null, contract);
  assert.equal(dummyVr.ok, true);
  if (!dummyVr.ok) return;
  // Align FlowStates length to dec.insns.length (5 insns)
  const flowStates = dummyVr.states.slice(1);
  assert.equal(flowStates.length, dec.insns.length);

  const pubTgtSpec = parseAndValidateSpec(
    JSON.stringify({
      schema: "zerolang-spec-v1",
      secrets: { params: [{ name: "other", scope: "value" }], returns: [{ name: "r", classification: "public" }], erase: {} },
      requires: [],
      ensures: [{ op: "lit", sort: "bool", v: true }],
    }),
    cText,
  );
  const secTgtSpec = parseAndValidateSpec(
    JSON.stringify({
      schema: "zerolang-spec-v1",
      secrets: { params: [{ name: "tgt", scope: "value" }], returns: [{ name: "r", classification: "public" }], erase: {} },
      requires: [],
      ensures: [{ op: "lit", sort: "bool", v: true }],
    }),
    cText,
  );
  assert.equal(pubTgtSpec.ok, true);
  assert.equal(secTgtSpec.ok, true);
  if (!pubTgtSpec.ok || !secTgtSpec.ok) return;

  const jt = new Map<number, readonly number[]>([[0, [2]]]);
  const optsWithJt: SideChannelCallOptions = { jumpTargets: jt };

  // 1. Public indirect jump target with verified jumpTargets -> passes!
  const rPub = verifySideChannelX64(dec.insns, flowStates, pubTgtSpec.spec, contract, null, FUNC_V2_PROFILE, "x86_64-doitm-v1", MAX_TAINT_MEMORY_BYTES, optsWithJt);
  assert.equal(rPub.ok, true, rPub.ok ? "" : rPub.message);

  // 2. Secret indirect jump target with verified jumpTargets -> ct-secret-indirect-branch!
  const rSec = verifySideChannelX64(dec.insns, flowStates, secTgtSpec.spec, contract, null, FUNC_V2_PROFILE, "x86_64-doitm-v1", MAX_TAINT_MEMORY_BYTES, optsWithJt);
  assert.equal(rSec.ok, false);
  if (!rSec.ok) assert.equal(rSec.code, "ct-secret-indirect-branch");

  // 3. Missing jumpTargets -> ct-indirect-branch-unsupported!
  const rNoJt = verifySideChannelX64(dec.insns, flowStates, pubTgtSpec.spec, contract, null, FUNC_V2_PROFILE, "x86_64-doitm-v1", MAX_TAINT_MEMORY_BYTES, null);
  assert.equal(rNoJt.ok, false);
  if (!rNoJt.ok) assert.equal(rNoJt.code, "ct-indirect-branch-unsupported");
});

// ============================================================================
// 4. Tail-call exit obligation & struct_ptr argument regressions
// ============================================================================

test("tail-call exit enforces caller return secrecy and writable-memory erasure policy", () => {
  // Part A: tail-call wrapper returning secret callee result as public must fail closed
  const calleeBytes = [0x89, 0xf8, 0x29, 0xff, 0xc3]; // mov eax, edi; sub edi, edi; ret
  const calleeContractText = makeContractText({
    id: "crypto/tail_sec_ret",
    bytes: calleeBytes,
    params: [{ reg: "rdi", name: "x", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_input_bytes" }],
    returns: [{ reg: "rax", name: "out", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_input_bytes" }],
    clobbers: ["rax", "rdi", "flags"],
  });
  const calleeContract = parseContract(calleeContractText);
  const calleeSpec = parseAndValidateSpec(
    JSON.stringify({
      schema: "zerolang-spec-v1",
      secrets: { params: [{ name: "x", scope: "value" }], returns: [{ name: "out", classification: "secret" }], erase: {} },
      requires: [],
      ensures: [{ op: "lit", sort: "bool", v: true }],
    }),
    calleeContractText,
  );
  assert.equal(calleeSpec.ok, true);
  if (!calleeSpec.ok) return;

  const calleeSummary: CalleeSideChannelSummary = {
    rangeId: "crypto/tail_sec_ret",
    codeSha256: calleeContract.code_sha256,
    model: "x86_64-doitm-v1",
    latencyTableSha256: latencyTableSha256("x86_64-doitm-v1"),
    transferTablesSha256: transferTablesSha256(),
    constantTime: true,
    secretErasure: "proved",
    secrets: calleeSpec.spec.secrets ?? null,
    declassified: [],
  };

  // Wrapper exits ONLY via tail call: jmp +0x0ffb (0x1005 -> 0x2000)
  const wrapBytes = [0xe9, 0xfb, 0x0f, 0x00, 0x00];
  const wrapContractText = makeContractText({
    id: "crypto/tail_wrap_ret",
    bytes: wrapBytes,
    params: [{ reg: "rdi", name: "sec", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_input_bytes" }],
    returns: [{ reg: "rax", name: "res", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_input_bytes" }],
    clobbers: ["rax", "rdi", "flags"],
  });
  const wrapContract = parseContract(wrapContractText);
  const callCtxA: CallContext = {
    callerRangeId: "crypto/tail_wrap_ret",
    callerVa: 0x1000,
    targets: [{ rangeId: "crypto/tail_sec_ret", entryVa: 0x2000, allowedOffsets: [0], contract: calleeContract, callees: [] }],
  };
  const wrapVr = verifyLeafWithStates(wrapBytes, FUNC_V2_PROFILE, callCtxA, wrapContract);
  assert.equal(wrapVr.ok, true, wrapVr.ok ? "" : wrapVr.result.message);
  if (!wrapVr.ok) return;

  // Negative: wrapper claims public return while tail-called callee returns secret -> ct-secret-return-leak
  const wrapPubSpec = parseAndValidateSpec(
    JSON.stringify({
      schema: "zerolang-spec-v1",
      secrets: { params: [{ name: "sec", scope: "value" }], returns: [{ name: "res", classification: "public" }], erase: {} },
      requires: [],
      ensures: [{ op: "lit", sort: "bool", v: true }],
    }),
    wrapContractText,
  );
  assert.equal(wrapPubSpec.ok, true);
  if (wrapPubSpec.ok) {
    const rLeak = verifySideChannelX64(
      wrapVr.insns, wrapVr.states, wrapPubSpec.spec, wrapContract, null, FUNC_V2_PROFILE, "x86_64-doitm-v1", MAX_TAINT_MEMORY_BYTES,
      { callCtx: callCtxA, calleeSummaries: [calleeSummary] },
    );
    assert.equal(rLeak.ok, false);
    if (!rLeak.ok) assert.equal(rLeak.code, "ct-secret-return-leak");
  }

  // Positive: wrapper declares secret return -> passes
  const wrapSecSpec = parseAndValidateSpec(
    JSON.stringify({
      schema: "zerolang-spec-v1",
      secrets: { params: [{ name: "sec", scope: "value" }], returns: [{ name: "res", classification: "secret" }], erase: {} },
      requires: [],
      ensures: [{ op: "lit", sort: "bool", v: true }],
    }),
    wrapContractText,
  );
  assert.equal(wrapSecSpec.ok, true);
  if (wrapSecSpec.ok) {
    const rOk = verifySideChannelX64(
      wrapVr.insns, wrapVr.states, wrapSecSpec.spec, wrapContract, null, FUNC_V2_PROFILE, "x86_64-doitm-v1", MAX_TAINT_MEMORY_BYTES,
      { callCtx: callCtxA, calleeSummaries: [calleeSummary] },
    );
    assert.equal(rOk.ok, true, rOk.ok ? "" : rOk.message);
  }

  // Part B: tail-call wrapper with writable secret buffer not covered by caller's outputs/erase.memory -> ct-secret-mem-not-erased
  const memCalleeBytes = [0x31, 0xc0, 0xc3]; // xor eax, eax; ret (takes writable buf[0..16), leaves secret pointee intact)
  const bufParam = [
    { reg: "rdi", name: "buf", kind: "ptr", access: "readwrite", regions: ["scratch"], span_bytes: { op: "const", value: 16 }, align: 1, nullable: false },
  ];
  const memCalleeCText = makeContractText({
    id: "crypto/tail_mem_callee",
    bytes: memCalleeBytes,
    params: bufParam,
    returns: [{ reg: "rax", name: "ok", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_input_bytes" }],
    clobbers: ["rax", "flags"],
  });
  const memCalleeC = parseContract(memCalleeCText);
  const memCalleeSpec = parseAndValidateSpec(
    JSON.stringify({
      schema: "zerolang-spec-v1",
      secrets: {
        params: [{ name: "buf", scope: "pointee" }],
        returns: [{ name: "ok", classification: "public" }],
        outputs: [{ ptr: "buf", off_bytes: 0, len_bytes: 16, classification: "secret" }],
        erase: {},
      },
      requires: [],
      ensures: [{ op: "lit", sort: "bool", v: true }],
    }),
    memCalleeCText,
  );
  assert.equal(memCalleeSpec.ok, true);
  if (!memCalleeSpec.ok) return;

  const memCalleeSummary: CalleeSideChannelSummary = {
    rangeId: "crypto/tail_mem_callee",
    codeSha256: memCalleeC.code_sha256,
    model: "x86_64-doitm-v1",
    latencyTableSha256: latencyTableSha256("x86_64-doitm-v1"),
    transferTablesSha256: transferTablesSha256(),
    constantTime: true,
    secretErasure: "proved",
    secrets: memCalleeSpec.spec.secrets ?? null,
    declassified: [],
  };

  const memWrapCText = makeContractText({
    id: "crypto/tail_mem_wrap",
    bytes: wrapBytes,
    params: bufParam,
    returns: [{ reg: "rax", name: "ok", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_input_bytes" }],
    clobbers: ["rax", "flags"],
  });
  const memWrapC = parseContract(memWrapCText);
  const callCtxB: CallContext = {
    callerRangeId: "crypto/tail_mem_wrap",
    callerVa: 0x1000,
    targets: [{ rangeId: "crypto/tail_mem_callee", entryVa: 0x2000, allowedOffsets: [0], contract: memCalleeC, callees: [] }],
  };
  const memWrapVr = verifyLeafWithStates(wrapBytes, FUNC_V2_PROFILE, callCtxB, memWrapC);
  assert.equal(memWrapVr.ok, true, memWrapVr.ok ? "" : memWrapVr.result.message);
  if (!memWrapVr.ok) return;

  // Negative: caller omits buf from secrets.outputs and secrets.erase.memory -> ct-secret-mem-not-erased
  const memWrapBadSpec = parseAndValidateSpec(
    JSON.stringify({
      schema: "zerolang-spec-v1",
      secrets: { params: [{ name: "buf", scope: "pointee" }], returns: [{ name: "ok", classification: "public" }], erase: {} },
      requires: [],
      ensures: [{ op: "lit", sort: "bool", v: true }],
    }),
    memWrapCText,
  );
  assert.equal(memWrapBadSpec.ok, true);
  if (memWrapBadSpec.ok) {
    const rMemBad = verifySideChannelX64(
      memWrapVr.insns, memWrapVr.states, memWrapBadSpec.spec, memWrapC, null, FUNC_V2_PROFILE, "x86_64-doitm-v1", MAX_TAINT_MEMORY_BYTES,
      { callCtx: callCtxB, calleeSummaries: [memCalleeSummary] },
    );
    assert.equal(rMemBad.ok, false);
    if (!rMemBad.ok) assert.equal(rMemBad.code, "ct-secret-mem-not-erased");
  }

  // Positive: caller declares buf in secrets.outputs -> passes
  const memWrapGoodSpec = parseAndValidateSpec(
    JSON.stringify({
      schema: "zerolang-spec-v1",
      secrets: {
        params: [{ name: "buf", scope: "pointee" }],
        returns: [{ name: "ok", classification: "public" }],
        outputs: [{ ptr: "buf", off_bytes: 0, len_bytes: 16, classification: "secret" }],
        erase: {},
      },
      requires: [],
      ensures: [{ op: "lit", sort: "bool", v: true }],
    }),
    memWrapCText,
  );
  assert.equal(memWrapGoodSpec.ok, true);
  if (memWrapGoodSpec.ok) {
    const rMemOk = verifySideChannelX64(
      memWrapVr.insns, memWrapVr.states, memWrapGoodSpec.spec, memWrapC, null, FUNC_V2_PROFILE, "x86_64-doitm-v1", MAX_TAINT_MEMORY_BYTES,
      { callCtx: callCtxB, calleeSummaries: [memCalleeSummary] },
    );
    assert.equal(rMemOk.ok, true, rMemOk.ok ? "" : rMemOk.message);
  }
});

test("struct_ptr arguments enforce callee pointee secrecy classification", () => {
  const structParam = [
    {
      reg: "rdi",
      name: "ctx",
      kind: "struct_ptr",
      struct_type: "crypto_ctx",
      access: "read",
      regions: ["scratch"],
      span_bytes: { op: "const", value: 16 },
      align: 8,
      nullable: false,
    },
  ];
  // Callee: mov eax, [rdi] (8b 07); ret (c3)
  const calleeBytes = [0x8b, 0x07, 0xc3];
  const calleeCText = makeContractText({
    id: "crypto/read_ctx",
    bytes: calleeBytes,
    params: structParam,
    returns: [{ reg: "rax", name: "word", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_input_bytes" }],
    clobbers: ["rax", "flags"],
  });
  const calleeC = parseContract(calleeCText);

  // Caller: call +0x0ffb (0x1005 -> 0x2000); ret (c3)
  const callerBytes = [0xe8, 0xfb, 0x0f, 0x00, 0x00, 0xc3];
  const callerCText = makeContractText({
    id: "crypto/call_read_ctx",
    bytes: callerBytes,
    params: structParam,
    returns: [{ reg: "rax", name: "word", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_input_bytes" }],
    clobbers: ["rax", "flags"],
  });
  const callerC = parseContract(callerCText);
  const callCtx: CallContext = {
    callerRangeId: "crypto/call_read_ctx",
    callerVa: 0x1000,
    targets: [{ rangeId: "crypto/read_ctx", entryVa: 0x2000, allowedOffsets: [0], contract: calleeC, callees: [] }],
  };
  const callerVr = verifyLeafWithStates(callerBytes, FUNC_V2_PROFILE, callCtx, callerC);
  assert.equal(callerVr.ok, true, callerVr.ok ? "" : callerVr.result.message);
  if (!callerVr.ok) return;

  const callerSpec = parseAndValidateSpec(
    JSON.stringify({
      schema: "zerolang-spec-v1",
      secrets: { params: [{ name: "ctx", scope: "pointee" }], returns: [{ name: "word", classification: "public" }], erase: {} },
      requires: [],
      ensures: [{ op: "lit", sort: "bool", v: true }],
    }),
    callerCText,
  );
  assert.equal(callerSpec.ok, true);
  if (!callerSpec.ok) return;

  // Negative: callee summary treats struct_ptr `ctx` pointees as public (secrets: null) -> ct-callee-secret-arg
  const publicStructSummary: CalleeSideChannelSummary = {
    rangeId: "crypto/read_ctx",
    codeSha256: calleeC.code_sha256,
    model: "x86_64-doitm-v1",
    latencyTableSha256: latencyTableSha256("x86_64-doitm-v1"),
    transferTablesSha256: transferTablesSha256(),
    constantTime: true,
    secretErasure: "proved",
    secrets: null,
    declassified: [],
  };
  const rBad = verifySideChannelX64(
    callerVr.insns, callerVr.states, callerSpec.spec, callerC, null, FUNC_V2_PROFILE, "x86_64-doitm-v1", MAX_TAINT_MEMORY_BYTES,
    { callCtx, calleeSummaries: [publicStructSummary] },
  );
  assert.equal(rBad.ok, false);
  if (!rBad.ok) assert.equal(rBad.code, "ct-callee-secret-arg");

  // Positive: callee summary accepts secret pointee on struct_ptr `ctx` and returns secret `word`,
  // and caller declares `word` secret -> passes
  const calleeSecSpec = parseAndValidateSpec(
    JSON.stringify({
      schema: "zerolang-spec-v1",
      secrets: { params: [{ name: "ctx", scope: "pointee" }], returns: [{ name: "word", classification: "secret" }], erase: {} },
      requires: [],
      ensures: [{ op: "lit", sort: "bool", v: true }],
    }),
    calleeCText,
  );
  const callerSecSpec = parseAndValidateSpec(
    JSON.stringify({
      schema: "zerolang-spec-v1",
      secrets: { params: [{ name: "ctx", scope: "pointee" }], returns: [{ name: "word", classification: "secret" }], erase: {} },
      requires: [],
      ensures: [{ op: "lit", sort: "bool", v: true }],
    }),
    callerCText,
  );
  assert.equal(calleeSecSpec.ok, true);
  assert.equal(callerSecSpec.ok, true);
  if (!calleeSecSpec.ok || !callerSecSpec.ok) return;

  const secretStructSummary: CalleeSideChannelSummary = {
    ...publicStructSummary,
    secrets: calleeSecSpec.spec.secrets ?? null,
  };
  const rOk = verifySideChannelX64(
    callerVr.insns, callerVr.states, callerSecSpec.spec, callerC, null, FUNC_V2_PROFILE, "x86_64-doitm-v1", MAX_TAINT_MEMORY_BYTES,
    { callCtx, calleeSummaries: [secretStructSummary] },
  );
  assert.equal(rOk.ok, true, rOk.ok ? "" : rOk.message);
});

test("call site refuses secret taint in callee-preserved non-parameter register", () => {
  // Callee preserves rbx (and does not take rbx as a parameter): mov eax, edi; sub edi, edi; ret
  const calleeBytes = [0x89, 0xf8, 0x29, 0xff, 0xc3];
  const calleeCText = makeContractText({
    id: "crypto/pres_callee",
    bytes: calleeBytes,
    params: [{ reg: "rdi", name: "x", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_input_bytes" }],
    returns: [{ reg: "rax", name: "out", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_input_bytes" }],
    clobbers: ["rax", "rdi", "flags"],
  });
  const calleeC = parseContract(calleeCText);
  const calleeSummary: CalleeSideChannelSummary = {
    rangeId: "crypto/pres_callee",
    codeSha256: calleeC.code_sha256,
    model: "x86_64-doitm-v1",
    latencyTableSha256: latencyTableSha256("x86_64-doitm-v1"),
    transferTablesSha256: transferTablesSha256(),
    constantTime: true,
    secretErasure: "proved",
    secrets: null,
    declassified: [],
  };

  // Caller saves rbx, copies secret rsi into rbx, calls callee (which preserves rbx!), then wipes/restores rbx:
  // push rbx (53); mov ebx, esi (89 f3); sub esi, esi (29 f6); call +0x0ff6 (e8 f6 0f 00 00, next VA = 0x100a -> 0x2000);
  // sub ebx, ebx (29 db); pop rbx (5b); ret (c3)
  const callerBytes = [0x53, 0x89, 0xf3, 0x29, 0xf6, 0xe8, 0xf6, 0x0f, 0x00, 0x00, 0x29, 0xdb, 0x5b, 0xc3];
  const callerCText = makeContractText({
    id: "crypto/pres_caller",
    bytes: callerBytes,
    params: [
      { reg: "rdi", name: "pub_x", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_input_bytes" },
      { reg: "rsi", name: "sec_y", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_input_bytes" },
    ],
    returns: [{ reg: "rax", name: "res", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_input_bytes" }],
    clobbers: ["rax", "rdi", "rsi", "flags"],
    stackBytes: 8,
  });
  const callerC = parseContract(callerCText);
  const callCtx: CallContext = {
    callerRangeId: "crypto/pres_caller",
    callerVa: 0x1000,
    targets: [{ rangeId: "crypto/pres_callee", entryVa: 0x2000, allowedOffsets: [0], contract: calleeC, callees: [] }],
  };
  const callerVr = verifyLeafWithStates(callerBytes, FUNC_V2_PROFILE, callCtx, callerC);
  assert.equal(callerVr.ok, true, callerVr.ok ? "" : callerVr.result.message);
  if (!callerVr.ok) return;

  const callerSpec = parseAndValidateSpec(
    JSON.stringify({
      schema: "zerolang-spec-v1",
      secrets: { params: [{ name: "sec_y", scope: "value" }], returns: [{ name: "res", classification: "public" }], erase: {} },
      requires: [],
      ensures: [{ op: "lit", sort: "bool", v: true }],
    }),
    callerCText,
  );
  assert.equal(callerSpec.ok, true);
  if (!callerSpec.ok) return;

  // Negative: secret in callee-preserved rbx at call site must fail closed -> ct-callee-dirty-call-site
  const rBad = verifySideChannelX64(
    callerVr.insns, callerVr.states, callerSpec.spec, callerC, null, FUNC_V2_PROFILE, "x86_64-doitm-v1", MAX_TAINT_MEMORY_BYTES,
    { callCtx, calleeSummaries: [calleeSummary] },
  );
  assert.equal(rBad.ok, false);
  if (!rBad.ok) assert.equal(rBad.code, "ct-callee-dirty-call-site");
});

test("memory-form vpsllvd refuses secret count data at public address and accepts public memory counts", () => {
  // vpsllvd zmm0, zmm1, [rdi] (62 f2 75 48 47 07); vpxord zmm0, zmm0, zmm0 (62 f1 7d 48 ef c0);
  // vpxord zmm1, zmm1, zmm1 (62 f1 75 48 ef c9); xor eax, eax (31 c0); ret (c3)
  const bytes = [
    0x62, 0xf2, 0x75, 0x48, 0x47, 0x07,
    0x62, 0xf1, 0x7d, 0x48, 0xef, 0xc0,
    0x62, 0xf1, 0x75, 0x48, 0xef, 0xc9,
    0x31, 0xc0,
    0xc3,
  ];
  const cText = makeContractText({
    id: "crypto/vpsllvd_mem",
    bytes,
    params: [
      { reg: "rdi", name: "cnt", kind: "ptr", access: "read", regions: ["scratch"], span_bytes: { op: "const", value: 64 }, align: 1, nullable: false },
      { reg: "rsi", name: "other", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_input_bytes" },
    ],
    returns: [{ reg: "rax", name: "ok", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_input_bytes" }],
    clobbers: ["rax", "flags"],
  });
  const contract = parseContract(cText);
  const dec = decodeLeaf(bytes);
  assert.equal(dec.ok, true, dec.ok ? "" : dec.message);
  if (!dec.ok) return;
  // Synthesize FlowStates with rdi bound to ptr region for `cnt` (same length as dec.insns = 5)
  const probeVr = verifyLeafWithStates([0x90, 0x90, 0x90, 0x31, 0xc0, 0xc3], FUNC_V2_PROFILE, null, contract);
  assert.equal(probeVr.ok, true, probeVr.ok ? "" : probeVr.result.message);
  if (!probeVr.ok) return;
  const flowStates = probeVr.states.slice(0, dec.insns.length);

  // Negative under x86_64-no-mul-v1: `cnt` pointee is secret (rdi pointer itself is public) -> ct-secret-var-latency;
  // under x86_64-doitm-v1, EVEX vpsllvd matches AVX2 vpsllvd (fixed_all on Intel DOITM list) and passes once zmm0 is erased.
  const secCntSpec = parseAndValidateSpec(
    JSON.stringify({
      schema: "zerolang-spec-v1",
      secrets: { params: [{ name: "cnt", scope: "pointee" }], returns: [{ name: "ok", classification: "public" }], erase: {} },
      requires: [],
      ensures: [{ op: "lit", sort: "bool", v: true }],
    }),
    cText,
  );
  assert.equal(secCntSpec.ok, true);
  if (secCntSpec.ok) {
    const rNoMul = verifySideChannelX64(dec.insns, flowStates, secCntSpec.spec, contract, null, FUNC_V2_PROFILE, "x86_64-no-mul-v1");
    assert.equal(rNoMul.ok, false);
    if (!rNoMul.ok) assert.equal(rNoMul.code, "ct-secret-var-latency");

    const rDoitm = verifySideChannelX64(dec.insns, flowStates, secCntSpec.spec, contract, null, FUNC_V2_PROFILE, "x86_64-doitm-v1");
    assert.equal(rDoitm.ok, true, rDoitm.ok ? "" : rDoitm.message);
  }

  // Positive: `cnt` pointee is public (only `other` in rsi is secret, erased before ret via sub esi, esi) -> passes
  const pubBytes = [
    0x62, 0xf2, 0x75, 0x48, 0x47, 0x07,
    0x62, 0xf1, 0x7d, 0x48, 0xef, 0xc0,
    0x29, 0xf6,
    0x31, 0xc0,
    0xc3,
  ];
  const pubCText = makeContractText({
    id: "crypto/vpsllvd_mem_pub",
    bytes: pubBytes,
    params: [
      { reg: "rdi", name: "cnt", kind: "ptr", access: "read", regions: ["scratch"], span_bytes: { op: "const", value: 64 }, align: 1, nullable: false },
      { reg: "rsi", name: "other", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_input_bytes" },
    ],
    returns: [{ reg: "rax", name: "ok", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_input_bytes" }],
    clobbers: ["rax", "rsi", "flags"],
  });
  const pubC = parseContract(pubCText);
  const pubDec = decodeLeaf(pubBytes);
  assert.equal(pubDec.ok, true);
  if (!pubDec.ok) return;
  const pubProbe = verifyLeafWithStates([0x90, 0x90, 0x29, 0xf6, 0x31, 0xc0, 0xc3], FUNC_V2_PROFILE, null, pubC);
  assert.equal(pubProbe.ok, true);
  if (!pubProbe.ok) return;
  const pubSpec = parseAndValidateSpec(
    JSON.stringify({
      schema: "zerolang-spec-v1",
      secrets: { params: [{ name: "other", scope: "value" }], returns: [{ name: "ok", classification: "public" }], erase: {} },
      requires: [],
      ensures: [{ op: "lit", sort: "bool", v: true }],
    }),
    pubCText,
  );
  assert.equal(pubSpec.ok, true);
  if (pubSpec.ok) {
    const rOk = verifySideChannelX64(pubDec.insns, pubProbe.states.slice(0, pubDec.insns.length), pubSpec.spec, pubC, null, FUNC_V2_PROFILE, "x86_64-doitm-v1");
    assert.equal(rOk.ok, true, rOk.ok ? "" : rOk.message);
  }
});

test("variable EVEX shifts and rotates pass x86_64-no-mul-v1 with public count and refuse secret count", () => {
  // Representative newly admitted variable EVEX shifts/rotates (both memory-count and register-count forms):
  //   vpsrlvd zmm0, zmm1, [rdi]   (62 f2 75 48 45 07)
  //   vpsravd zmm0, zmm1, [rdi]   (62 f2 75 48 46 07)
  //   vpsrlvw zmm0, zmm1, [rdi]   (62 f2 f5 48 10 07)
  //   vprorvd zmm0, zmm1, [rdi]   (62 f2 75 48 14 07)
  //   vprolvq zmm0, zmm1, [rdi]   (62 f2 f5 48 15 07)
  const memCases: readonly { name: string; opBytes: readonly number[] }[] = [
    { name: "vpsrlvd_mem", opBytes: [0x62, 0xf2, 0x75, 0x48, 0x45, 0x07] },
    { name: "vpsravd_mem", opBytes: [0x62, 0xf2, 0x75, 0x48, 0x46, 0x07] },
    { name: "vpsrlvw_mem", opBytes: [0x62, 0xf2, 0xf5, 0x48, 0x10, 0x07] },
    { name: "vprorvd_mem", opBytes: [0x62, 0xf2, 0x75, 0x48, 0x14, 0x07] },
    { name: "vprolvq_mem", opBytes: [0x62, 0xf2, 0xf5, 0x48, 0x15, 0x07] },
  ];

  for (const tc of memCases) {
    // <op> zmm0, zmm1, [rdi]; vpxord zmm0, zmm0, zmm0; sub esi, esi; xor eax, eax; ret
    const bytes = [...tc.opBytes, 0x62, 0xf1, 0x7d, 0x48, 0xef, 0xc0, 0x29, 0xf6, 0x31, 0xc0, 0xc3];
    const cText = makeContractText({
      id: `crypto/${tc.name}`,
      bytes,
      params: [
        { reg: "rdi", name: "cnt", kind: "ptr", access: "read", regions: ["scratch"], span_bytes: { op: "const", value: 64 }, align: 1, nullable: false },
        { reg: "rsi", name: "other", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_input_bytes" },
      ],
      returns: [{ reg: "rax", name: "ok", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_input_bytes" }],
      clobbers: ["rax", "rsi", "flags"],
    });
    const contract = parseContract(cText);
    const dec = decodeLeaf(bytes);
    assert.equal(dec.ok, true, tc.name);
    if (!dec.ok) continue;
    const probe = verifyLeafWithStates([0x90, 0x90, 0x29, 0xf6, 0x31, 0xc0, 0xc3], FUNC_V2_PROFILE, null, contract);
    assert.equal(probe.ok, true, tc.name);
    if (!probe.ok) continue;
    const states = probe.states.slice(0, dec.insns.length);

    // Public count (`cnt` public, only `other` secret): MUST pass under x86_64-no-mul-v1
    const pubSpec = parseAndValidateSpec(
      JSON.stringify({
        schema: "zerolang-spec-v1",
        secrets: { params: [{ name: "other", scope: "value" }], returns: [{ name: "ok", classification: "public" }], erase: {} },
        requires: [],
        ensures: [{ op: "lit", sort: "bool", v: true }],
      }),
      cText,
    );
    assert.equal(pubSpec.ok, true, tc.name);
    if (pubSpec.ok) {
      const rPub = verifySideChannelX64(dec.insns, states, pubSpec.spec, contract, null, FUNC_V2_PROFILE, "x86_64-no-mul-v1");
      assert.equal(rPub.ok, true, `${tc.name} with public count must pass x86_64-no-mul-v1: ${rPub.ok ? "" : rPub.message}`);
    }

    // Secret count (`cnt` pointee secret): MUST fail with ct-secret-var-latency under x86_64-no-mul-v1
    const secSpec = parseAndValidateSpec(
      JSON.stringify({
        schema: "zerolang-spec-v1",
        secrets: { params: [{ name: "cnt", scope: "pointee" }], returns: [{ name: "ok", classification: "public" }], erase: {} },
        requires: [],
        ensures: [{ op: "lit", sort: "bool", v: true }],
      }),
      cText,
    );
    assert.equal(secSpec.ok, true, tc.name);
    if (secSpec.ok) {
      const rSec = verifySideChannelX64(dec.insns, states, secSpec.spec, contract, null, FUNC_V2_PROFILE, "x86_64-no-mul-v1");
      assert.equal(rSec.ok, false, `${tc.name} with secret count must fail x86_64-no-mul-v1`);
      if (!rSec.ok) assert.equal(rSec.code, "ct-secret-var-latency", tc.name);
    }
  }

  // Register-count EVEX variable shift (`vprorvd zmm0, zmm1, zmm2`):
  //   vpbroadcastd zmm1, edi (secret data)
  //   vpbroadcastd zmm2, esi (public count)
  //   vprorvd zmm0, zmm1, zmm2
  //   erase zmm0, zmm1, edi; xor eax, eax; ret
  const regBytes = [
    0x62, 0xf2, 0x7d, 0x48, 0x7c, 0xcf, // vpbroadcastd zmm1, edi
    0x62, 0xf2, 0x7d, 0x48, 0x7c, 0xd6, // vpbroadcastd zmm2, esi
    0x62, 0xf2, 0x75, 0x48, 0x14, 0xc2, // vprorvd zmm0, zmm1, zmm2
    0x62, 0xf1, 0x7d, 0x48, 0xef, 0xc0, // vpxord zmm0, zmm0, zmm0
    0x62, 0xf1, 0x75, 0x48, 0xef, 0xc9, // vpxord zmm1, zmm1, zmm1
    0x29, 0xff,                         // sub edi, edi
    0x31, 0xc0,                         // xor eax, eax
    0xc3,                               // ret
  ];
  const regCText = makeContractText({
    id: "crypto/vprorvd_reg",
    bytes: regBytes,
    params: [
      { reg: "rdi", name: "data", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_input_bytes" },
      { reg: "rsi", name: "cnt", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_input_bytes" },
    ],
    returns: [{ reg: "rax", name: "ok", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_input_bytes" }],
    clobbers: ["rax", "rdi", "flags"],
  });
  const regContract = parseContract(regCText);
  const regDec = decodeLeaf(regBytes);
  assert.equal(regDec.ok, true);
  if (!regDec.ok) return;
  const regProbe = verifyLeafWithStates([0x90, 0x90, 0x90, 0x90, 0x90, 0x29, 0xff, 0x31, 0xc0, 0xc3], FUNC_V2_PROFILE, null, regContract);
  assert.equal(regProbe.ok, true);
  if (!regProbe.ok) return;
  const regStates = regProbe.states.slice(0, regDec.insns.length);

  // Secret data + public count -> MUST pass under x86_64-no-mul-v1
  const regPubCntSpec = parseAndValidateSpec(
    JSON.stringify({
      schema: "zerolang-spec-v1",
      secrets: { params: [{ name: "data", scope: "value" }], returns: [{ name: "ok", classification: "public" }], erase: {} },
      requires: [],
      ensures: [{ op: "lit", sort: "bool", v: true }],
    }),
    regCText,
  );
  assert.equal(regPubCntSpec.ok, true);
  if (regPubCntSpec.ok) {
    const rOk = verifySideChannelX64(regDec.insns, regStates, regPubCntSpec.spec, regContract, null, FUNC_V2_PROFILE, "x86_64-no-mul-v1");
    assert.equal(rOk.ok, true, rOk.ok ? "" : rOk.message);
  }

  // Secret count (`cnt` secret) -> MUST fail with ct-secret-var-latency under x86_64-no-mul-v1
  const regSecCntSpec = parseAndValidateSpec(
    JSON.stringify({
      schema: "zerolang-spec-v1",
      secrets: { params: [{ name: "cnt", scope: "value" }], returns: [{ name: "ok", classification: "public" }], erase: {} },
      requires: [],
      ensures: [{ op: "lit", sort: "bool", v: true }],
    }),
    regCText,
  );
  assert.equal(regSecCntSpec.ok, true);
  if (regSecCntSpec.ok) {
    const rBad = verifySideChannelX64(regDec.insns, regStates, regSecCntSpec.spec, regContract, null, FUNC_V2_PROFILE, "x86_64-no-mul-v1");
    assert.equal(rBad.ok, false);
    if (!rBad.ok) assert.equal(rBad.code, "ct-secret-var-latency");
  }
});

test("call site refuses secret stack/red-zone spill and secret preserved flags before call", () => {
  // Pure callee that preserves flags: mov eax, edi (89 f8); ret (c3)
  const calleeBytes = [0x89, 0xf8, 0xc3];
  const calleeCText = JSON.stringify({
    schema: "zerolang-contract-v1",
    id: "crypto/pure_callee",
    version: "0.0.0",
    target: "linux-x86_64",
    isa_profile: "zerolang-func-v2",
    verification_mode: "self_verified",
    code_sha256: sha256OfBytes(calleeBytes),
    code_bytes: calleeBytes.length,
    rodata: null,
    allowed_entry_offsets: [0],
    abi: {
      params: [{ reg: "rdi", name: "x", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_input_bytes" }],
      returns: [{ reg: "rax", name: "out", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_input_bytes" }],
      clobbers: ["rax"],
      preserves: ["rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15", "flags"],
      stack_bytes: 0,
      stack_align: 8,
    },
    memory: { side_effect_class: "pure", disjoint_pairs: [], writes_only_declared_params: true },
    termination: { kind: "straight_line" },
  });
  const calleeC = parseContract(calleeCText);
  const calleeSummary: CalleeSideChannelSummary = {
    rangeId: "crypto/pure_callee",
    codeSha256: calleeC.code_sha256,
    model: "x86_64-doitm-v1",
    latencyTableSha256: latencyTableSha256("x86_64-doitm-v1"),
    transferTablesSha256: transferTablesSha256(),
    constantTime: true,
    secretErasure: "proved",
    secrets: null,
    declassified: [],
  };

  // Part A: secret spilled into red zone [rsp - 8] before call, wiped only after call -> ct-callee-dirty-call-site
  // mov [rsp - 8], esi (89 74 24 f8); sub esi, esi (29 f6);
  // call +0x0ff5 (e8 f5 0f 00 00, next VA = 0x100b -> 0x2000);
  // mov dword [rsp - 8], 0 (c7 44 24 f8 00 00 00 00); ret (c3)
  const spillBytes = [
    0x89, 0x74, 0x24, 0xf8,
    0x29, 0xf6,
    0xe8, 0xf5, 0x0f, 0x00, 0x00,
    0xc7, 0x44, 0x24, 0xf8, 0x00, 0x00, 0x00, 0x00,
    0xc3,
  ];
  const spillCText = makeContractText({
    id: "crypto/spill_caller",
    bytes: spillBytes,
    params: [
      { reg: "rdi", name: "pub_x", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_input_bytes" },
      { reg: "rsi", name: "sec_y", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_input_bytes" },
    ],
    returns: [{ reg: "rax", name: "res", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_input_bytes" }],
    clobbers: ["rax", "rsi", "flags"],
  });
  const spillC = parseContract(spillCText);
  const spillCtx: CallContext = {
    callerRangeId: "crypto/spill_caller",
    callerVa: 0x1000,
    targets: [{ rangeId: "crypto/pure_callee", entryVa: 0x2000, allowedOffsets: [0], contract: calleeC, callees: [] }],
  };
  const spillVr = verifyLeafWithStates(spillBytes, FUNC_V2_PROFILE, spillCtx, spillC);
  assert.equal(spillVr.ok, true, spillVr.ok ? "" : spillVr.result.message);
  if (spillVr.ok) {
    const spillSpec = parseAndValidateSpec(
      JSON.stringify({
        schema: "zerolang-spec-v1",
        secrets: { params: [{ name: "sec_y", scope: "value" }], returns: [{ name: "res", classification: "public" }], erase: {} },
        requires: [],
        ensures: [{ op: "lit", sort: "bool", v: true }],
      }),
      spillCText,
    );
    assert.equal(spillSpec.ok, true);
    if (spillSpec.ok) {
      const rSpill = verifySideChannelX64(
        spillVr.insns, spillVr.states, spillSpec.spec, spillC, null, FUNC_V2_PROFILE, "x86_64-doitm-v1", MAX_TAINT_MEMORY_BYTES,
        { callCtx: spillCtx, calleeSummaries: [calleeSummary] },
      );
      assert.equal(rSpill.ok, false);
      if (!rSpill.ok) assert.equal(rSpill.code, "ct-callee-dirty-call-site");
    }
  }

  // Part B: secret status flag set before calling callee that preserves flags -> ct-callee-dirty-call-site
  // xor esi, esi leaves AF undefined? Even clearer: add esi, 1 (83 c6 01) taints ALL 6 flags from secret esi,
  // then mov esi, 0 (be 00 00 00 00) wipes esi WITHOUT clearing flags, then call pure_callee, then sub esi, esi (29 f6), ret (c3).
  // Offsets: add(3) + mov(5) + call(5) -> next VA = 0x100d -> 0x2000: rel32 = 0x0ff3
  const flagBytes = [
    0x83, 0xc6, 0x01,
    0xbe, 0x00, 0x00, 0x00, 0x00,
    0xe8, 0xf3, 0x0f, 0x00, 0x00,
    0x29, 0xf6,
    0xc3,
  ];
  const flagCText = makeContractText({
    id: "crypto/flag_caller",
    bytes: flagBytes,
    params: [
      { reg: "rdi", name: "pub_x", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_input_bytes" },
      { reg: "rsi", name: "sec_y", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_input_bytes" },
    ],
    returns: [{ reg: "rax", name: "res", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_input_bytes" }],
    clobbers: ["rax", "rsi", "flags"],
  });
  const flagC = parseContract(flagCText);
  const flagCtx: CallContext = {
    callerRangeId: "crypto/flag_caller",
    callerVa: 0x1000,
    targets: [{ rangeId: "crypto/pure_callee", entryVa: 0x2000, allowedOffsets: [0], contract: calleeC, callees: [] }],
  };
  const flagVr = verifyLeafWithStates(flagBytes, FUNC_V2_PROFILE, flagCtx, flagC);
  assert.equal(flagVr.ok, true, flagVr.ok ? "" : flagVr.result.message);
  if (flagVr.ok) {
    const flagSpec = parseAndValidateSpec(
      JSON.stringify({
        schema: "zerolang-spec-v1",
        secrets: { params: [{ name: "sec_y", scope: "value" }], returns: [{ name: "res", classification: "public" }], erase: {} },
        requires: [],
        ensures: [{ op: "lit", sort: "bool", v: true }],
      }),
      flagCText,
    );
    assert.equal(flagSpec.ok, true);
    if (flagSpec.ok) {
      const rFlag = verifySideChannelX64(
        flagVr.insns, flagVr.states, flagSpec.spec, flagC, null, FUNC_V2_PROFILE, "x86_64-doitm-v1", MAX_TAINT_MEMORY_BYTES,
        { callCtx: flagCtx, calleeSummaries: [calleeSummary] },
      );
      assert.equal(rFlag.ok, false);
      if (!rFlag.ok) assert.equal(rFlag.code, "ct-callee-dirty-call-site");
    }
  }
});
