/**
 * Tests for AArch64 (`linux-aarch64`) side-channel proofs under `--experimental=prove`:
 *   - End-to-end `ct_memeq-arm64` proof (`PROVED`, `SIDE_CHANNEL_PROVED`, `FUNCTIONAL_PROVED`)
 *   - Constant-time refusals (`cbnz`, `b.ne`, secret load addr, `udiv`, `clz`, secret `lsl` count, `fadd`)
 *   - AArch64 self-clearing `operandModifier` guard (`eor x1, x1, x1, lsl #1` is NOT a clear)
 *   - Partial-preserving writes (`movk`), `ccmp` condition flag reads
 *   - AAPCS64 `v8..v15` upper-half `bits[64..127]` erasure enforcement vs preserved low 64 bits (`d8`)
 *   - Stack frame depth mapping via shared `frameAccessRange`
 *   - Tier-2 SMT memory erasure VC (`pending`, `PROVED`, `REFUTED`)
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { parseJson } from "../../src/catalog/json.ts";
import { validateContract, type RoutineContract } from "../../src/catalog/schema.ts";
import {
  evaluateCasesJson,
  latencyTableArm64Sha256,
  parseAndValidateSpec,
  resolveSolver,
  transferTablesArm64Sha256,
  verifySideChannelArm64,
} from "../../src/experimental/prove/index.ts";
import {
  ARM64_DIT_V2_LIST_REVISION,
  assumedCpuFeatureForArm64Model,
  ditListRevisionForArm64Model,
  lookupArm64Latency,
  type Arm64CtModelId,
} from "../../src/experimental/prove/side-channel/tables-arm64.ts";
import { decodeArm64Leaf } from "../../src/verify/decode-arm64.ts";
import { verifyLeafWithStates } from "../../src/verify/index.ts";
import { FUNC_ARM64_V2_PROFILE, LEAF_ARM64_PROFILE, NEON_ARM64_PROFILE } from "../../src/verify/isa-arm64.ts";
import type { LeafProfile } from "../../src/verify/isa-profile.ts";
import { ROOT, cli } from "../harness.ts";

const FIXTURES = join(ROOT, "test", "experimental", "fixtures", "prove");
const HAS_SOLVER = resolveSolver("auto").ok;

const ALL_ARM64_GPRS = [
  "x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7", "x8", "x9",
  "x10", "x11", "x12", "x13", "x14", "x15", "x16", "x17", "x18",
  "x19", "x20", "x21", "x22", "x23", "x24", "x25", "x26", "x27", "x28", "x29", "x30", "sp",
];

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

const ALL_ARM64_VECS: string[] = [];
for (let i = 0; i < 32; i++) ALL_ARM64_VECS.push("v" + String(i));

function makeArm64ContractText(opts: {
  bytes: readonly number[];
  params: unknown[];
  returns?: unknown[];
  clobbers?: string[];
  preserves?: string[];
  stackBytes?: number;
  sideEffect?: "pure" | "mem_write";
  disjointPairs?: [string, string][];
  profileId?: string;
}): string {
  const isNeon = opts.profileId === "zerolang-neon-arm64-v1";
  const clobbers = opts.clobbers ?? ["x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7", "flags"];
  const clobSet = new Set(clobbers);
  const pres = [...(opts.preserves ?? [])];
  for (const r of ALL_ARM64_GPRS) {
    if (!clobSet.has(r) && !pres.includes(r)) pres.push(r);
  }
  if (isNeon) {
    for (const v of ALL_ARM64_VECS) {
      if (!clobSet.has(v) && !pres.includes(v)) pres.push(v);
    }
  }
  return JSON.stringify({
    schema: isNeon ? "zerolang-contract-v2" : "zerolang-contract-v1",
    id: "test/arm64_sc",
    version: "0.0.0",
    target: "linux-aarch64",
    isa_profile: opts.profileId ?? "zerolang-leaf-arm64-v1",
    verification_mode: "self_verified",
    code_sha256: sha256OfBytes(opts.bytes),
    code_bytes: opts.bytes.length,
    rodata: null,
    allowed_entry_offsets: [0],
    abi: {
      params: opts.params,
      returns: opts.returns ?? [{ reg: "x0", name: "r", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_input_bytes" }],
      clobbers,
      preserves: pres,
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

function parseContractText(text: string): RoutineContract {
  const jp = parseJson(text);
  assert.equal(jp.ok, true, jp.ok ? "" : jp.message);
  if (!jp.ok) throw new Error("json invalid");
  const cv = validateContract(jp.value);
  assert.equal(cv.ok, true, cv.ok ? "" : JSON.stringify(cv.errors));
  if (!cv.ok) throw new Error("contract invalid");
  return cv.value;
}

function checkArm64Direct(
  words: readonly number[],
  specObj: unknown,
  contractOpts: Omit<Parameters<typeof makeArm64ContractText>[0], "bytes">,
  profile: LeafProfile = LEAF_ARM64_PROFILE,
) {
  const bytes = wordsToBytes(words);
  const contractText = makeArm64ContractText({ ...contractOpts, bytes });
  const contract = parseContractText(contractText);
  const parsed = parseAndValidateSpec(JSON.stringify(specObj), contractText);
  assert.equal(parsed.ok, true, parsed.ok ? "" : parsed.message);
  if (!parsed.ok) throw new Error("spec invalid");
  const vr = verifyLeafWithStates(bytes, profile, null, contract);
  assert.equal(vr.ok, true, vr.ok ? "" : `${vr.result.code}: ${vr.result.message}`);
  if (!vr.ok) throw new Error("verifyLeaf failed");
  return verifySideChannelArm64(vr.insns, vr.states, parsed.spec, contract, null, profile, "aarch64-dit-v1");
}

// ============================================================================
// 1. End-to-end ct_memeq-arm64 CLI proofs
// ============================================================================

test("ct_memeq-arm64 evaluates concrete cases and passes --mode side-channel", () => {
  const contractText = readFileSync(join(FIXTURES, "ct_memeq-arm64.contract.json"), "utf8");
  const specText = readFileSync(join(FIXTURES, "ct_memeq.spec.json"), "utf8");
  const casesText = readFileSync(join(FIXTURES, "ct_memeq.cases.json"), "utf8");
  parseContractText(contractText);
  const sv = parseAndValidateSpec(specText, contractText);
  assert.equal(sv.ok, true, sv.ok ? "" : sv.message);
  if (sv.ok) {
    const rep = evaluateCasesJson(sv.spec, casesText);
    assert.equal(rep.ok, true, JSON.stringify(rep));
    assert.equal(rep.passed, 5);
  }

  const r = runZero([
    "--experimental=prove", "prove",
    "--target", "linux-aarch64",
    "--hex", join(FIXTURES, "ct_memeq-arm64.hex"),
    "--contract", join(FIXTURES, "ct_memeq-arm64.contract.json"),
    "--spec", join(FIXTURES, "ct_memeq.spec.json"),
    "--hints", join(FIXTURES, "ct_memeq-arm64.proof.json"),
    "--mode", "side-channel",
  ]);
  assert.equal(r.status, 0, r.stdout + r.stderr);
  const obj = JSON.parse(r.stdout);
  assert.equal(obj.ok, true);
  assert.equal(obj.verdict, "SIDE_CHANNEL_PROVED");
  assert.equal(obj.side_channel.model, "aarch64-dit-v1");
  assert.equal(obj.side_channel.assumed_cpu_feature, "aarch64_dit");
  assert.equal(obj.side_channel.cpu_timing_mode_attested, false);
  assert.equal(obj.side_channel.constant_time, true);
  assert.equal(obj.side_channel.secret_erasure, "proved");
  assert.match(latencyTableArm64Sha256("aarch64-dit-v1"), /^sha256:[0-9a-f]{64}$/);
  assert.match(transferTablesArm64Sha256(), /^sha256:[0-9a-f]{64}$/);
});

test("CLI: ct_memeq-arm64 discharges full functional + side-channel proof in one zero prove run", { skip: !HAS_SOLVER }, () => {
  const r = runZero([
    "--experimental=prove", "prove",
    "--target", "linux-aarch64",
    "--hex", join(FIXTURES, "ct_memeq-arm64.hex"),
    "--contract", join(FIXTURES, "ct_memeq-arm64.contract.json"),
    "--spec", join(FIXTURES, "ct_memeq.spec.json"),
    "--hints", join(FIXTURES, "ct_memeq-arm64.proof.json"),
    "--solver", "auto",
  ]);
  assert.equal(r.status, 0, r.stdout + r.stderr);
  const obj = JSON.parse(r.stdout);
  assert.equal(obj.ok, true);
  assert.equal(obj.verdict, "PROVED");
  assert.equal(obj.side_channel.checked, true);
  assert.equal(obj.side_channel.constant_time, true);
  assert.equal(obj.side_channel.secret_erasure, "proved");

  const rf = runZero([
    "--experimental=prove", "prove",
    "--target", "linux-aarch64",
    "--hex", join(FIXTURES, "ct_memeq-arm64.hex"),
    "--contract", join(FIXTURES, "ct_memeq-arm64.contract.json"),
    "--spec", join(FIXTURES, "ct_memeq.spec.json"),
    "--hints", join(FIXTURES, "ct_memeq-arm64.proof.json"),
    "--mode", "functional",
    "--solver", "auto",
  ]);
  assert.equal(rf.status, 0, rf.stdout + rf.stderr);
  const fobj = JSON.parse(rf.stdout);
  assert.equal(fobj.verdict, "FUNCTIONAL_PROVED");
  assert.equal(fobj.side_channel.checked, false);
  assert.equal(fobj.side_channel.skipped_by_mode, true);
});

test("CLI: --target linux-aarch64 rejects x86-64 --ct-model and missing --contract", () => {
  const rModel = runZero([
    "--experimental=prove", "prove",
    "--target", "linux-aarch64",
    "--hex", join(FIXTURES, "ct_memeq-arm64.hex"),
    "--contract", join(FIXTURES, "ct_memeq-arm64.contract.json"),
    "--spec", join(FIXTURES, "ct_memeq.spec.json"),
    "--ct-model", "x86_64-doitm-v1",
  ]);
  assert.equal(rModel.status, 2);

  const dir = mkdtempSync(join(tmpdir(), "zl-arm64-nocontract-"));
  try {
    const standaloneSpec = join(dir, "standalone.spec.json");
    writeFileSync(standaloneSpec, JSON.stringify({
      schema: "zerolang-spec-v1",
      params: [
        { name: "a", kind: "ptr", elem: "u8", access: "read", span_param: "len" },
        { name: "b", kind: "ptr", elem: "u8", access: "read", span_param: "len" },
        { name: "len", kind: "int", sort: "u64" },
      ],
      returns: [{ name: "equal", sort: "u64" }],
      secrets: { params: [{ name: "a", scope: "pointee" }], erase: {} },
      requires: [],
      ensures: [{ op: "lit", sort: "bool", v: true }],
    }));
    const rNoContractLeak = runZero([
      "--experimental=prove", "prove",
      "--target", "linux-aarch64",
      "--hex", join(FIXTURES, "ct_memeq-arm64.hex"),
      "--spec", standaloneSpec,
      "--mode", "side-channel",
    ]);
    assert.equal(rNoContractLeak.status, 1);
    assert.equal(JSON.parse(rNoContractLeak.stdout).code, "ct-secret-return-leak");

    // With explicit declassification of `equal`, standalone AArch64 CT passes as CONDITIONAL_PROVED
    // with mandatory `caller_disjointness_assumed` premise.
    const standaloneDeclassSpec = join(dir, "standalone-declass.spec.json");
    writeFileSync(standaloneDeclassSpec, JSON.stringify({
      schema: "zerolang-spec-v1",
      params: [
        { name: "a", kind: "ptr", elem: "u8", access: "read", span_param: "len" },
        { name: "b", kind: "ptr", elem: "u8", access: "read", span_param: "len" },
        { name: "len", kind: "int", sort: "u64" },
      ],
      returns: [{ name: "equal", sort: "u64" }],
      secrets: {
        params: [{ name: "a", scope: "pointee" }],
        returns: [{ name: "equal", classification: "declassified", reason: "constant-time memeq boolean" }],
        erase: {},
      },
      requires: [],
      ensures: [{ op: "lit", sort: "bool", v: true }],
    }));
    const rStandaloneOk = runZero([
      "--experimental=prove", "prove",
      "--target", "linux-aarch64",
      "--hex", join(FIXTURES, "ct_memeq-arm64.hex"),
      "--spec", standaloneDeclassSpec,
      "--mode", "side-channel",
    ]);
    assert.equal(rStandaloneOk.status, 0, rStandaloneOk.stdout + rStandaloneOk.stderr);
    const armStandaloneObj = JSON.parse(rStandaloneOk.stdout) as {
      ok: boolean;
      verdict: string;
      contract_sha256: string | null;
      assumption_ledger: { id: string; attested: boolean }[];
    };
    assert.equal(armStandaloneObj.ok, true);
    assert.equal(armStandaloneObj.verdict, "CONDITIONAL_PROVED");
    assert.equal(armStandaloneObj.contract_sha256, null);
    assert.ok(armStandaloneObj.assumption_ledger.some((e) => e.id === "caller_disjointness_assumed" && e.attested === false));
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

// ============================================================================
// 2. Constant-time refusals (branches, addresses, udiv/clz/fadd, shift count)
// ============================================================================

test("AArch64 constant-time: cbnz, b.ne, secret addr, udiv, clz, secret lsl count, and fadd refused", () => {
  const ptrIntParams = [
    { reg: "x0", name: "p", kind: "ptr", access: "read", regions: ["buf"], span_bytes: { op: "const", value: 256 }, align: 1, nullable: false },
    { reg: "x1", name: "s", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_input_bytes" },
  ];
  const spec = {
    schema: "zerolang-spec-v1",
    secrets: {
      params: [{ name: "s", scope: "value" }],
      returns: [{ name: "r", classification: "secret" }],
      erase: {},
    },
    requires: [],
    ensures: [{ op: "lit", sort: "bool", v: true }],
  };

  // 1. Secret cbnz: movz x0, #0; cbnz x1, +8; movz x1, #0; ret
  const rCbnz = checkArm64Direct([0xd2800000, 0xb5000041, 0xd2800001, 0xd65f03c0], spec, { params: ptrIntParams });
  assert.equal(rCbnz.ok, false);
  if (!rCbnz.ok) assert.equal(rCbnz.code, "ct-secret-branch");

  // 2. Secret cmp x1, #0; movz x0, #0; b.ne +8; movz x1, #0; cmp xzr, xzr; ret
  const rBne = checkArm64Direct([0xf100003f, 0xd2800000, 0x54000041, 0xd2800001, 0xeb1f03ff, 0xd65f03c0], spec, { params: ptrIntParams });
  assert.equal(rBne.ok, false);
  if (!rBne.ok) assert.equal(rBne.code, "ct-secret-branch");

  // 3. Secret memory index: and x1, x1, #0xff; ldrb w0, [x0, x1]; movz x1, #0; ret
  const rAddr = checkArm64Direct([0x92401c21, 0x38616800, 0xd2800001, 0xd65f03c0], spec, { params: ptrIntParams });
  assert.equal(rAddr.ok, false);
  if (!rAddr.ok) assert.equal(rAddr.code, "ct-secret-mem-addr");

  // 4. Secret udiv: movz x2, #3; udiv x0, x1, x2; movz x1, #0; ret
  const rUdiv = checkArm64Direct([0xd2800062, 0x9ac20820, 0xd2800001, 0xd65f03c0], spec, { params: ptrIntParams });
  assert.equal(rUdiv.ok, false);
  if (!rUdiv.ok) assert.equal(rUdiv.code, "ct-secret-var-latency");

  // 5. Secret clz: clz x0, x1; movz x1, #0; ret
  const rClz = checkArm64Direct([0xdac01020, 0xd2800001, 0xd65f03c0], spec, { params: ptrIntParams });
  assert.equal(rClz.ok, false);
  if (!rClz.ok) assert.equal(rClz.code, "ct-secret-var-latency");

  // 6. Secret variable shift count: movz x2, #1; lsl x0, x2, x1; movz x1, #0; movz x0, #0; ret
  const rLsl = checkArm64Direct([0xd2800022, 0x9ac12040, 0xd2800001, 0xd2800000, 0xd65f03c0], spec, { params: ptrIntParams });
  assert.equal(rLsl.ok, false);
  if (!rLsl.ok) assert.equal(rLsl.code, "ct-secret-var-latency");

  // 7. Secret fadd (under NEON profile): fmov d0, x1; fadd d0, d0, d0; fmov d0, xzr; movz x1, #0; ret
  const sOnlyParam = [{ reg: "x1", name: "s", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_input_bytes" }];
  const neonSpec = {
    schema: "zerolang-spec-v1",
    secrets: { params: [{ name: "s", scope: "value" }], returns: [{ name: "r", classification: "secret" }], erase: {} },
    requires: [],
    ensures: [{ op: "lit", sort: "bool", v: true }],
  };
  const rFadd = checkArm64Direct(
    [0x9e670020, 0x1e602800, 0x9e6703e0, 0xd2800001, 0xd2800000, 0xd65f03c0],
    neonSpec,
    { params: sOnlyParam, clobbers: ["x0", "x1", "v0", "flags"], profileId: "zerolang-neon-arm64-v1" },
    NEON_ARM64_PROFILE,
  );
  assert.equal(rFadd.ok, false);
  if (!rFadd.ok) assert.equal(rFadd.code, "ct-secret-var-latency");
});

// ============================================================================
// 3. AArch64 soundness: operandModifier self-clear, movk partial preserve,
//    ccmp flag read, AAPCS64 v8 upper-half erasure, stack depth mapping
// ============================================================================

test("AArch64 erasure: operandModifier eor, movk partial preserve, ccmp flags, AAPCS64 v8 upper-half, and stack depth", () => {
  const sOnlyParam = [{ reg: "x1", name: "s", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_input_bytes" }];
  const pubSpec = {
    schema: "zerolang-spec-v1",
    secrets: { params: [{ name: "s", scope: "value" }], erase: {} },
    requires: [],
    ensures: [{ op: "lit", sort: "bool", v: true }],
  };

  // 1. `eor x1, x1, x1, lsl #1` (0xca010421) has operandModifier=true -> NOT self-clearing!
  const rMod = checkArm64Direct([0xca010421, 0xd2800000, 0xd65f03c0], pubSpec, { params: sOnlyParam });
  assert.equal(rMod.ok, false);
  if (!rMod.ok) {
    assert.equal(rMod.code, "ct-secret-reg-not-erased");
    assert.equal(rMod.detail, "x1:bits[0..63]");
  }

  // 2. Unshifted `eor x1, x1, x1` (0xca010021) IS self-clearing -> passes!
  const rClear = checkArm64Direct([0xca010021, 0xd2800000, 0xd65f03c0], pubSpec, { params: sOnlyParam });
  assert.equal(rClear.ok, true, rClear.ok ? "" : rClear.message);

  // 3. `movk x1, #0` (0xf2800001) only overwrites low 16 bits -> retains secret taint!
  const rMovk = checkArm64Direct([0xf2800001, 0xd2800000, 0xd65f03c0], pubSpec, { params: sOnlyParam });
  assert.equal(rMovk.ok, false);
  if (!rMovk.ok) {
    assert.equal(rMovk.code, "ct-secret-reg-not-erased");
    assert.equal(rMovk.detail, "x1:bits[0..63]");
  }

  // 4. `ccmp xzr, xzr, #0, eq` reads secret Z flag -> keeps NZCV secret!
  const rCcmp = checkArm64Direct([0xf100003f, 0xd2800001, 0xfa5f03e0, 0xd2800000, 0xd65f03c0], pubSpec, { params: sOnlyParam });
  assert.equal(rCcmp.ok, false);
  if (!rCcmp.ok) assert.equal(rCcmp.code, "ct-secret-flag-not-erased");

  // 5. NEON 2-lane tracking and AAPCS64 v8 upper-half erasure:
  // (a) Caller-saved v0: dup v0.2d, x1 taints both lanes; fmov d0, xzr zeroes both lanes!
  const v0ClobOpts = {
    params: sOnlyParam,
    clobbers: ["x0", "x1", "v0", "flags"],
    profileId: "zerolang-neon-arm64-v1",
  };
  const rV0Dirty = checkArm64Direct([0x4e080c20, 0xd2800001, 0xd2800000, 0xd65f03c0], pubSpec, v0ClobOpts, NEON_ARM64_PROFILE);
  assert.equal(rV0Dirty.ok, false);
  if (!rV0Dirty.ok) {
    assert.equal(rV0Dirty.code, "ct-secret-reg-not-erased");
    assert.equal(rV0Dirty.detail, "v0:bits[0..63]");
  }
  const rV0Clr = checkArm64Direct([0x4e080c20, 0x9e6703e0, 0xd2800001, 0xd2800000, 0xd65f03c0], pubSpec, v0ClobOpts, NEON_ARM64_PROFILE);
  assert.equal(rV0Clr.ok, true, rV0Clr.ok ? "" : rV0Clr.message);

  // (b) Preserved v8 under AAPCS64: even when v8 is in abi.preserves (low 64 bits caller-owned),
  // upper 64 bits (`v8:bits[64..127]`) are caller-saved and MUST be refused if secret!
  const v0Bytes = wordsToBytes([0x4e080c20, 0xd2800001, 0xd2800000, 0xd65f03c0]);
  const v0Contract = parseContractText(makeArm64ContractText({ ...v0ClobOpts, bytes: v0Bytes }));
  const v0Vr = verifyLeafWithStates(v0Bytes, NEON_ARM64_PROFILE, null, v0Contract);
  assert.equal(v0Vr.ok, true);
  const v8Bytes = wordsToBytes([0x4e080c28, 0xd2800001, 0xd2800000, 0xd65f03c0]);
  const v8Dec = decodeArm64Leaf(v8Bytes);
  assert.equal(v8Dec.ok, true);
  if (v0Vr.ok && v8Dec.ok) {
    const v8PresText = makeArm64ContractText({
      params: sOnlyParam,
      clobbers: ["x0", "x1", "flags"],
      preserves: ["v8"],
      profileId: "zerolang-neon-arm64-v1",
      bytes: v8Bytes,
    });
    const v8PresContract = parseContractText(v8PresText);
    const parsedV8Spec = parseAndValidateSpec(JSON.stringify(pubSpec), v8PresText);
    assert.equal(parsedV8Spec.ok, true);
    if (parsedV8Spec.ok) {
      const rV8Hi = verifySideChannelArm64(v8Dec.insns, v0Vr.states, parsedV8Spec.spec, v8PresContract, null, NEON_ARM64_PROFILE, "aarch64-dit-v1");
      assert.equal(rV8Hi.ok, false);
      if (!rV8Hi.ok) {
        assert.equal(rV8Hi.code, "ct-secret-reg-not-erased");
        assert.equal(rV8Hi.detail, "v8:bits[64..127]");
      }
    }
  }

  // 6. Stack frame erasure via shared frameAccessRange (stack_bytes imported from contract.abi.stack_bytes)
  const rStkBad = checkArm64Direct([0xd10043ff, 0xf90003e1, 0xd2800001, 0x910043ff, 0xd2800000, 0xd65f03c0], pubSpec, { params: sOnlyParam, stackBytes: 16 });
  assert.equal(rStkBad.ok, false);
  if (!rStkBad.ok) assert.equal(rStkBad.code, "ct-secret-stack-not-erased");

  const rStkOk = checkArm64Direct([0xd10043ff, 0xf90003e1, 0xf90003ff, 0xd2800001, 0x910043ff, 0xd2800000, 0xd65f03c0], pubSpec, { params: sOnlyParam, stackBytes: 16 });
  assert.equal(rStkOk.ok, true, rStkOk.ok ? "" : rStkOk.message);
});

// ============================================================================
// 4. Tier-2 SMT memory erasure VC on AArch64
// ============================================================================

test("AArch64 Tier-2 SMT memory erasure VC: --solver none pending, full 8B wipe PROVED, 4B wipe REFUTED", { skip: !HAS_SOLVER }, () => {
  const dir = mkdtempSync(join(tmpdir(), "zl-arm64-tier2-"));
  try {
    const goodWords = [0xf900001f, 0xd2800000, 0xd65f03c0]; // str xzr, [x0]; movz x0, #0; ret
    const badWords = [0xb900001f, 0xd2800000, 0xd65f03c0];  // str wzr, [x0]; movz x0, #0; ret
    const goodBytes = wordsToBytes(goodWords);
    const badBytes = wordsToBytes(badWords);

    const bufParam = [
      { reg: "x0", name: "buf", kind: "ptr", access: "readwrite", regions: ["scratch"], span_bytes: { op: "const", value: 8 }, align: 1, nullable: false },
    ];
    const okRet = [{ reg: "x0", name: "ok", kind: "int", width: 64, signed: false, min: 0, max: 0 }];
    const goodContract = makeArm64ContractText({ bytes: goodBytes, params: bufParam, returns: okRet, sideEffect: "mem_write" });
    const badContract = makeArm64ContractText({ bytes: badBytes, params: bufParam, returns: okRet, sideEffect: "mem_write" });

    const spec = {
      schema: "zerolang-spec-v1",
      secrets: {
        params: [{ name: "buf", scope: "pointee" }],
        erase: { memory: [{ ptr: "buf", off_bytes: 0, len_bytes: 8 }] },
      },
      requires: [],
      ensures: [{ op: "eq", a: { op: "result", name: "ok" }, b: { op: "lit", sort: "u64", v: 0 } }],
    };

    const toHex = (bs: number[]) => bs.map((b) => b.toString(16).padStart(2, "0")).join(" ");
    const goodHex = join(dir, "good.hex");
    const badHex = join(dir, "bad.hex");
    const goodC = join(dir, "good.contract.json");
    const badC = join(dir, "bad.contract.json");
    const sPath = join(dir, "s.json");
    writeFileSync(goodHex, toHex(goodBytes) + "\n");
    writeFileSync(badHex, toHex(badBytes) + "\n");
    writeFileSync(goodC, goodContract);
    writeFileSync(badC, badContract);
    writeFileSync(sPath, JSON.stringify(spec, null, 2));

    const rEmit = runZero(["--experimental=prove", "prove", "--target", "linux-aarch64", "--hex", goodHex, "--contract", goodC, "--spec", sPath, "--solver", "none"]);
    assert.equal(rEmit.status, 1, rEmit.stdout + rEmit.stderr);
    const emitObj = JSON.parse(rEmit.stdout);
    assert.equal(emitObj.ok, false);
    assert.equal(emitObj.verdict, "UNPROVED");
    assert.equal(emitObj.code, "prove-no-solver");
    assert.equal(emitObj.side_channel.secret_erasure, "pending");

    const rGood = runZero(["--experimental=prove", "prove", "--target", "linux-aarch64", "--hex", goodHex, "--contract", goodC, "--spec", sPath, "--solver", "auto"]);
    assert.equal(rGood.status, 0, rGood.stdout + rGood.stderr);
    const goodObj = JSON.parse(rGood.stdout);
    assert.equal(goodObj.verdict, "PROVED");
    assert.equal(goodObj.side_channel.secret_erasure, "proved");

    const rBad = runZero(["--experimental=prove", "prove", "--target", "linux-aarch64", "--hex", badHex, "--contract", badC, "--spec", sPath, "--solver", "auto"]);
    assert.equal(rBad.status, 1, rBad.stdout + rBad.stderr);
    const badObj = JSON.parse(rBad.stdout);
    assert.equal(badObj.verdict, "REFUTED");
    assert.equal(badObj.side_channel.secret_erasure, "failed");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("AArch64 NEON lane insert from zero register does not clear untouched vector lanes", () => {
  const sParam = [{ reg: "x1", name: "s", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_input_bytes" }];
  const spec = {
    schema: "zerolang-spec-v1",
    secrets: { params: [{ name: "s", scope: "value" }], returns: [{ name: "r", classification: "public" }], erase: {} },
    requires: [],
    ensures: [{ op: "lit", sort: "bool", v: true }],
  };
  const cOpts = { params: sParam, clobbers: ["x0", "x1", "flags"], isaProfile: "zerolang-neon-arm64-v1" };

  // Negative 1: dup v0.2d, x1; mov v0.s[0], wzr (INS general); movz x1, #0; movz x0, #0; ret -> ct-secret-reg-not-erased
  const rInsZero = checkArm64Direct(
    [0x4e080c20, 0x4e041fe0, 0xd2800001, 0xd2800000, 0xd65f03c0],
    spec,
    cOpts,
    NEON_ARM64_PROFILE,
  );
  assert.equal(rInsZero.ok, false);
  if (!rInsZero.ok) assert.equal(rInsZero.code, "ct-secret-reg-not-erased");

  // Negative 2: dup v0.2d, x1; fmov v0.d[1], xzr (upper-lane insert); movz x1, #0; movz x0, #0; ret -> ct-secret-reg-not-erased
  const rFmovHi = checkArm64Direct(
    [0x4e080c20, 0x9eaf03e0, 0xd2800001, 0xd2800000, 0xd65f03c0],
    spec,
    cOpts,
    NEON_ARM64_PROFILE,
  );
  assert.equal(rFmovHi.ok, false);
  if (!rFmovHi.ok) assert.equal(rFmovHi.code, "ct-secret-reg-not-erased");

  // Positive 1: full-width movi v0.2d, #0 clears all 128 bits -> passes
  const rMovi = checkArm64Direct(
    [0x4e080c20, 0x6f00e400, 0xd2800001, 0xd2800000, 0xd65f03c0],
    spec,
    cOpts,
    NEON_ARM64_PROFILE,
  );
  assert.equal(rMovi.ok, true, rMovi.ok ? "" : rMovi.message);

  // Positive 2: full-width scalar fmov d0, xzr (architecturally zeroes bits[64..127]) -> passes
  const rFmovFull = checkArm64Direct(
    [0x4e080c20, 0x9e6703e0, 0xd2800001, 0xd2800000, 0xd65f03c0],
    spec,
    cOpts,
    NEON_ARM64_PROFILE,
  );
  assert.equal(rFmovFull.ok, true, rFmovFull.ok ? "" : rFmovFull.message);
});

test("AArch64 ldp without writeback propagates taint when a destination overlaps the base register", () => {
  const ptrParam = [
    { reg: "x0", name: "p", kind: "ptr", access: "read", regions: ["scratch"], span_bytes: { op: "const", value: 16 }, align: 8, nullable: false },
  ];
  const spec = {
    schema: "zerolang-spec-v1",
    secrets: { params: [{ name: "p", scope: "pointee" }], returns: [{ name: "r", classification: "public" }], erase: {} },
    requires: [],
    ensures: [{ op: "lit", sort: "bool", v: true }],
  };
  const cOpts = { params: ptrParam, clobbers: ["x0", "x1", "flags"] };

  // Negative 1: ldp x0, x1, [x0] (0xa9400400); cbnz x0, +8 (0xb5000040); movz x1, #0; movz x0, #0; ret -> ct-secret-branch
  const rBranch = checkArm64Direct(
    [0xa9400400, 0xb5000040, 0xd2800001, 0xd2800000, 0xd65f03c0],
    spec,
    cOpts,
  );
  assert.equal(rBranch.ok, false);
  if (!rBranch.ok) assert.equal(rBranch.code, "ct-secret-branch");

  // Negative 2: ldp x1, x0, [x0] (0xa9400001); and x0, x0, #0xff (0x92401c00); movz x1, #0; ret -> ct-secret-return-leak on x0 (rt2)
  const rLeak = checkArm64Direct(
    [0xa9400001, 0x92401c00, 0xd2800001, 0xd65f03c0],
    spec,
    cOpts,
  );
  assert.equal(rLeak.ok, false);
  if (!rLeak.ok) assert.equal(rLeak.code, "ct-secret-return-leak");

  // Positive: ldp x0, x1, [x0]; movz x1, #0; movz x0, #0; ret -> passes
  const rOk = checkArm64Direct(
    [0xa9400400, 0xd2800001, 0xd2800000, 0xd65f03c0],
    spec,
    cOpts,
  );
  assert.equal(rOk.ok, true, rOk.ok ? "" : rOk.message);
});

test("AArch64 saturating NEON ops taint sticky FPSR.QC on secret operands and allow public operands", () => {
  const params = [
    { reg: "x1", name: "s", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_input_bytes" },
    { reg: "x2", name: "pub", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_input_bytes" },
  ];
  const spec = {
    schema: "zerolang-spec-v1",
    secrets: { params: [{ name: "s", scope: "value" }], returns: [{ name: "r", classification: "public" }], erase: {} },
    requires: [],
    ensures: [{ op: "lit", sort: "bool", v: true }],
  };
  const cOpts = { params, clobbers: ["x0", "x1", "x2", "flags"], isaProfile: "zerolang-neon-arm64-v1" };

  // Negative 1: secret in v0 via dup v0.2d, x1; sqadd v0.16b, v0.16b, v1.16b (0x4e210c00);
  // even after wiping v0 (movi v0.2d, #0) and x1, sticky FPSR.QC remains tainted -> ct-secret-flag-not-erased
  const rSqadd = checkArm64Direct(
    [0x6f00e401, 0x4e080c20, 0x4e210c00, 0x6f00e400, 0xd2800001, 0xd2800000, 0xd65f03c0],
    spec,
    cOpts,
    NEON_ARM64_PROFILE,
  );
  assert.equal(rSqadd.ok, false);
  if (!rSqadd.ok) {
    assert.equal(rSqadd.code, "ct-secret-flag-not-erased");
    assert.equal(rSqadd.detail, "fpsr.qc");
  }

  // Negative 2: uqadd v0.16b, v0.16b, v1.16b (0x6e210c00) on secret -> ct-secret-flag-not-erased (fpsr.qc)
  const rUqadd = checkArm64Direct(
    [0x6f00e401, 0x4e080c20, 0x6e210c00, 0x6f00e400, 0xd2800001, 0xd2800000, 0xd65f03c0],
    spec,
    cOpts,
    NEON_ARM64_PROFILE,
  );
  assert.equal(rUqadd.ok, false);
  if (!rUqadd.ok) {
    assert.equal(rUqadd.code, "ct-secret-flag-not-erased");
    assert.equal(rUqadd.detail, "fpsr.qc");
  }

  // Positive: sqadd on public operands (dup v0.2d, x2 = 0x4e080c40), secret x1 erased -> passes
  const rPub = checkArm64Direct(
    [0x6f00e401, 0x4e080c40, 0x4e210c00, 0x6f00e400, 0xd2800001, 0xd2800000, 0xd65f03c0],
    spec,
    cOpts,
    NEON_ARM64_PROFILE,
  );
  assert.equal(rPub.ok, true, rPub.ok ? "" : rPub.message);
});

test("AArch64 return-register exemption covers only declared return width and rejects secret upper bits", () => {
  const sParam = [
    { reg: "x1", name: "s", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_input_bytes" },
  ];
  const spec = {
    schema: "zerolang-spec-v1",
    secrets: { params: [{ name: "s", scope: "value" }], returns: [{ name: "r", classification: "secret" }], erase: {} },
    requires: [],
    ensures: [{ op: "lit", sort: "bool", v: true }],
  };
  const retI32 = [{ reg: "x0", name: "r", kind: "int", width: 32, signed: true, min: -2147483648, max: 2147483647 }];

  // Negative 1: 64-bit mov x0, x1 leaves secret bits in x0[32..63] above declared 32-bit return -> ct-secret-reg-not-erased
  const rWide = checkArm64Direct(
    [0xaa0103e0, 0xd2800001, 0xd65f03c0],
    spec,
    { params: sParam, returns: retI32, clobbers: ["x0", "x1", "flags"] },
  );
  assert.equal(rWide.ok, false);
  if (!rWide.ok) {
    assert.equal(rWide.code, "ct-secret-reg-not-erased");
    assert.equal(rWide.detail, "x0:bits[32..63]");
  }

  // Positive 1: 32-bit mov w0, w1 architecturally zeroes x0[32..63] -> passes
  const rNarrow32 = checkArm64Direct(
    [0x2a0103e0, 0xd2800001, 0xd65f03c0],
    spec,
    { params: sParam, returns: retI32, clobbers: ["x0", "x1", "flags"] },
  );
  assert.equal(rNarrow32.ok, true, rNarrow32.ok ? "" : rNarrow32.message);

  // Negative 2: 32-bit mov w0, w1 leaves secret bits in x0[8..31] above declared 8-bit return -> ct-secret-reg-not-erased
  const u8Param = [{ reg: "x1", name: "s", kind: "int", width: 8, signed: false, min: 0, max: 255 }];
  const retU8 = [{ reg: "x0", name: "r", kind: "int", width: 8, signed: false, min: 0, max: 255 }];
  const rWide8 = checkArm64Direct(
    [0x2a0103e0, 0xd2800001, 0xd65f03c0],
    spec,
    { params: u8Param, returns: retU8, clobbers: ["x0", "x1", "flags"] },
  );
  assert.equal(rWide8.ok, false);
  if (!rWide8.ok) {
    assert.equal(rWide8.code, "ct-secret-reg-not-erased");
    assert.equal(rWide8.detail, "x0:bits[8..31]");
  }

  // Positive 2: and w0, w1, #0xff zeroes bits[8..63] for 8-bit return -> passes
  const rNarrow8 = checkArm64Direct(
    [0x12001c20, 0xd2800001, 0xd65f03c0],
    spec,
    { params: u8Param, returns: retU8, clobbers: ["x0", "x1", "flags"] },
  );
  assert.equal(rNarrow8.ok, true, rNarrow8.ok ? "" : rNarrow8.message);
});

test("aarch64-dit-v2 covers DDI 0601 FEAT_DIT extensions while dit-v1 stays frozen and unknown models fail closed", () => {
  // Frozen v1 table digest must stay byte-identical to origin/main merge-base.
  assert.equal(
    latencyTableArm64Sha256("aarch64-dit-v1"),
    "sha256:44119530b85ed535020a595a17dfca2003bbfcdd457b9287c56a90daf043bb30",
    "aarch64-dit-v1 latency table digest must remain frozen",
  );
  // Frozen v1 excludes v2 carry/crypto/CRC/widening/DotProd extensions and reports null revision.
  assert.equal(ditListRevisionForArm64Model("aarch64-dit-v1"), null);
  assert.equal(ditListRevisionForArm64Model("aarch64-dit-v2"), ARM64_DIT_V2_LIST_REVISION);
  assert.notEqual(latencyTableArm64Sha256("aarch64-dit-v1"), latencyTableArm64Sha256("aarch64-dit-v2"));

  for (const op of [
    "adc", "adcs", "sbc", "sbcs", "aese", "aesd", "aesmc", "aesimc", "pmul", "pmull", "pmull2",
    "sha256h", "sha512h", "crc32b", "crc32cx",
    "smull2", "umull2", "smlal", "smlal2", "umlal", "umlal2", "smlsl", "smlsl2", "umlsl", "umlsl2",
    "sdot", "udot",
  ]) {
    assert.equal(lookupArm64Latency(op, "aarch64-dit-v1"), null, `${op} must remain absent from frozen aarch64-dit-v1`);
    assert.equal(lookupArm64Latency(op, "aarch64-dit-v2"), "fixed_all", `${op} must be fixed_all under aarch64-dit-v2`);
  }
  for (const bitscanOp of ["clz", "cls"]) {
    assert.equal(lookupArm64Latency(bitscanOp, "aarch64-dit-v1"), "variable", `${bitscanOp} must remain variable under frozen aarch64-dit-v1`);
    assert.equal(lookupArm64Latency(bitscanOp, "aarch64-dit-v2"), "fixed_all", `${bitscanOp} must be fixed_all under aarch64-dit-v2`);
  }
  for (const varOp of ["udiv", "sdiv", "fadd", "fmul", "fdiv", "fsqrt"]) {
    assert.equal(lookupArm64Latency(varOp, "aarch64-dit-v2"), "variable", `${varOp} must remain variable under aarch64-dit-v2`);
  }

  // Unknown model fails closed (no silent fallback).
  const bogus = "x86_64-doitm-v1" as unknown as Arm64CtModelId;
  assert.throws(() => lookupArm64Latency("add", bogus));
  assert.throws(() => assumedCpuFeatureForArm64Model(bogus));
  assert.throws(() => ditListRevisionForArm64Model(bogus));
  assert.throws(() => latencyTableArm64Sha256(bogus));

  // CLI accepts --target linux-aarch64 --ct-model aarch64-dit-v2 on ct_memeq-arm64 and rejects it on x86-64.
  const okCli = runZero([
    "--experimental=prove",
    "prove",
    "--target", "linux-aarch64",
    "--hex", join(FIXTURES, "ct_memeq-arm64.hex"),
    "--contract", join(FIXTURES, "ct_memeq-arm64.contract.json"),
    "--spec", join(FIXTURES, "ct_memeq.spec.json"),
    "--hints", join(FIXTURES, "ct_memeq-arm64.proof.json"),
    "--mode", "side-channel",
    "--ct-model", "aarch64-dit-v2",
  ]);
  assert.equal(okCli.status, 0, okCli.stdout + okCli.stderr);
  const body = JSON.parse(okCli.stdout) as { ok: boolean; side_channel?: { model?: string; latency_table_sha256?: string } };
  assert.equal(body.ok, true);
  assert.equal(body.side_channel?.model, "aarch64-dit-v2");
  assert.equal(body.side_channel?.latency_table_sha256, latencyTableArm64Sha256("aarch64-dit-v2"));

  const wrongTarget = runZero([
    "--experimental=prove",
    "prove",
    "--target", "linux-x86_64",
    "--hex", join(FIXTURES, "ct_memeq.hex"),
    "--contract", join(FIXTURES, "ct_memeq.contract.json"),
    "--spec", join(FIXTURES, "ct_memeq.spec.json"),
    "--mode", "side-channel",
    "--ct-model", "aarch64-dit-v2",
  ]);
  assert.equal(wrongTarget.status, 2);
});

test("AArch64 carry arithmetic (adc/adcs/sbc/sbcs/ngc/ngcs) is fixed_all under aarch64-dit-v2 and propagates PSTATE.C secret taint", () => {
  for (const op of ["adc", "adcs", "sbc", "sbcs", "ngc", "ngcs"]) {
    assert.equal(lookupArm64Latency(op, "aarch64-dit-v2"), "fixed_all", `${op} must be fixed_all under dit-v2`);
    assert.equal(lookupArm64Latency(op, "aarch64-dit-v1"), null, `${op} must remain absent from frozen dit-v1`);
  }

  const params = [
    { reg: "x0", name: "sec", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_input_bytes" },
    { reg: "x1", name: "pub", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_input_bytes" },
  ];
  const publicRetSpec = {
    schema: "zerolang-spec-v1",
    secrets: {
      params: [{ name: "sec", scope: "value" }],
      returns: [{ name: "r", classification: "public" }],
      erase: {},
    },
    requires: [],
    ensures: [{ op: "lit", sort: "bool", v: true }],
  };
  const secretRetSpec = {
    schema: "zerolang-spec-v1",
    secrets: {
      params: [{ name: "sec", scope: "value" }],
      returns: [{ name: "r", classification: "secret" }],
      erase: {},
    },
    requires: [],
    ensures: [{ op: "lit", sort: "bool", v: true }],
  };
  const cOpts = {
    params,
    clobbers: ["x0", "x1", "x2", "x3", "flags"],
    isaProfile: "zerolang-func-arm64-v2",
  };

  // Helper calling verifySideChannelArm64 under a chosen CT model.
  const runCarryCt = (words: readonly number[], spec: Record<string, unknown>, model: Arm64CtModelId) => {
    const bytes: number[] = [];
    for (const w of words) bytes.push(w & 0xff, (w >>> 8) & 0xff, (w >>> 16) & 0xff, (w >>> 24) & 0xff);
    const verified = verifyLeafWithStates(bytes, FUNC_ARM64_V2_PROFILE);
    assert.equal(verified.ok, true, verified.result.code + ": " + verified.result.message);
    if (!verified.ok) throw new Error("unreachable");
    const cText = makeArm64ContractText({ bytes, ...cOpts });
    const parsedC = parseJson(cText);
    assert.equal(parsedC.ok, true);
    if (!parsedC.ok) throw new Error("unreachable");
    const cVal = validateContract(parsedC.value);
    assert.equal(cVal.ok, true, cVal.ok ? "" : JSON.stringify(cVal.errors));
    if (!cVal.ok) throw new Error("unreachable");
    const sp = parseAndValidateSpec(JSON.stringify(spec), cText);
    assert.equal(sp.ok, true, sp.ok ? "" : sp.message);
    if (!sp.ok) throw new Error("unreachable");
    return verifySideChannelArm64(verified.insns, verified.states, sp.spec, cVal.value, null, FUNC_ARM64_V2_PROFILE, model);
  };

  // 1. Negative (carry-in secret leak): `adds x2, x0, x1; adc x0, xzr, xzr; mov x2, #0; cmp x1, x1; ret`
  //    Even though `adc`'s explicit register operands are both `xzr`, PSTATE.C carries secret taint from `adds`!
  const carryLeak = runCarryCt(
    [0xab010002, 0x9a1f03e0, 0xd2800002, 0xeb01003f, 0xd65f03c0],
    publicRetSpec,
    "aarch64-dit-v2",
  );
  assert.equal(carryLeak.ok, false, "adc must propagate secret taint from PSTATE.C into dstReg");
  if (!carryLeak.ok) assert.equal(carryLeak.code, "ct-secret-return-leak");

  // 2. Negative (`sbc x0, x0, x0` is NOT a self-clear because it reads PSTATE.C!):
  const sbcSelfLeak = runCarryCt(
    [0xab010002, 0xda000000, 0xd2800002, 0xeb01003f, 0xd65f03c0],
    publicRetSpec,
    "aarch64-dit-v2",
  );
  assert.equal(sbcSelfLeak.ok, false, "sbc x0, x0, x0 must NOT clear secret taint");
  if (!sbcSelfLeak.ok) assert.equal(sbcSelfLeak.code, "ct-secret-return-leak");

  // 3. Negative (chained flag taint via `adcs` -> `b.hs`):
  //    `adds x2, x0, x1; adcs x3, xzr, xzr; b.hs +8; mov x0, #0; ret; mov x0, #1; ret`
  const adcsBranch = runCarryCt(
    [0xab010002, 0xba1f03e3, 0x54000062, 0xd2800000, 0xd65f03c0, 0xd2800020, 0xd65f03c0],
    publicRetSpec,
    "aarch64-dit-v2",
  );
  assert.equal(adcsBranch.ok, false, "adcs must propagate secret taint into output PSTATE flags");
  if (!adcsBranch.ok) assert.equal(adcsBranch.code, "ct-secret-branch");

  // 4. Negative (`ngc x0, x1` reads secret PSTATE.C even though explicit source `x1` is public!):
  const ngcLeak = runCarryCt(
    [0xab010002, 0xda0103e0, 0xd2800002, 0xeb01003f, 0xd65f03c0],
    publicRetSpec,
    "aarch64-dit-v2",
  );
  assert.equal(ngcLeak.ok, false, "ngc must propagate secret taint from PSTATE.C");
  if (!ngcLeak.ok) assert.equal(ngcLeak.code, "ct-secret-return-leak");

  // 5. Positive: secret-return `adds x2, x0, x1; adc x0, x2, x1; mov x2, #0; cmp x1, x1; ret` passes under `aarch64-dit-v2`,
  //    and stays refused under frozen `aarch64-dit-v1`!
  const goodCarry = [0xab010002, 0x9a010040, 0xd2800002, 0xeb01003f, 0xd65f03c0];
  const okV2 = runCarryCt(goodCarry, secretRetSpec, "aarch64-dit-v2");
  assert.equal(okV2.ok, true, okV2.ok ? "" : `${okV2.code}: ${okV2.message}`);
  const badV1 = runCarryCt(goodCarry, secretRetSpec, "aarch64-dit-v1");
  assert.equal(badV1.ok, false, "frozen aarch64-dit-v1 must reject adc");
  if (!badV1.ok) assert.equal(badV1.code, "ct-unclassified-insn");
});

test("AArch64 clz and cls are fixed_all under aarch64-dit-v2 (32-bit and 64-bit), remain variable under frozen aarch64-dit-v1, and preserve secret taint", () => {
  for (const op of ["clz", "cls"]) {
    assert.equal(lookupArm64Latency(op, "aarch64-dit-v2"), "fixed_all", `${op} must be fixed_all under aarch64-dit-v2`);
    assert.equal(lookupArm64Latency(op, "aarch64-dit-v1"), "variable", `${op} must remain variable under frozen aarch64-dit-v1`);
  }

  const params = [
    { reg: "x1", name: "s", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_input_bytes" },
  ];
  const publicRetSpec = {
    schema: "zerolang-spec-v1",
    secrets: {
      params: [{ name: "s", scope: "value" }],
      returns: [{ name: "r", classification: "public" }],
      erase: {},
    },
    requires: [],
    ensures: [{ op: "lit", sort: "bool", v: true }],
  };
  const secretRetSpec = {
    schema: "zerolang-spec-v1",
    secrets: {
      params: [{ name: "s", scope: "value" }],
      returns: [{ name: "r", classification: "secret" }],
      erase: {},
    },
    requires: [],
    ensures: [{ op: "lit", sort: "bool", v: true }],
  };
  const runBitscanCt = (words: readonly number[], spec: Record<string, unknown>, model: Arm64CtModelId) => {
    const bytes = wordsToBytes(words);
    const cText = makeArm64ContractText({
      bytes,
      params,
      returns: [{ reg: "x0", name: "r", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_u64" }],
      clobbers: ["x0", "x1", "x2", "flags"],
    });
    const contract = parseContractText(cText);
    const sp = parseAndValidateSpec(JSON.stringify(spec), cText);
    assert.equal(sp.ok, true, sp.ok ? "" : sp.message);
    if (!sp.ok) throw new Error("unreachable");
    const vr = verifyLeafWithStates(bytes, LEAF_ARM64_PROFILE, null, contract);
    assert.equal(vr.ok, true, vr.ok ? "" : `${vr.result.code}: ${vr.result.message}`);
    if (!vr.ok) throw new Error("unreachable");
    return verifySideChannelArm64(vr.insns, vr.states, sp.spec, contract, null, LEAF_ARM64_PROFILE, model);
  };

  // Positive under aarch64-dit-v2, negative (ct-secret-var-latency) under frozen aarch64-dit-v1:
  //   64-bit `clz x0, x1; movz x1, #0; ret`
  //   32-bit `clz w0, w1; movz x1, #0; ret`
  //   64-bit `cls x0, x1; movz x1, #0; ret`
  //   32-bit `cls w0, w1; movz x1, #0; ret`
  const bitscanCases: readonly { label: string; words: readonly number[] }[] = [
    { label: "clz64", words: [0xdac01020, 0xd2800001, 0xd65f03c0] },
    { label: "clz32", words: [0x5ac01020, 0xd2800001, 0xd65f03c0] },
    { label: "cls64", words: [0xdac01420, 0xd2800001, 0xd65f03c0] },
    { label: "cls32", words: [0x5ac01420, 0xd2800001, 0xd65f03c0] },
  ];
  for (const c of bitscanCases) {
    const okV2 = runBitscanCt(c.words, secretRetSpec, "aarch64-dit-v2");
    assert.equal(okV2.ok, true, `${c.label} must pass under aarch64-dit-v2: ${okV2.ok ? "" : `${okV2.code}: ${okV2.message}`}`);
    const badV1 = runBitscanCt(c.words, secretRetSpec, "aarch64-dit-v1");
    assert.equal(badV1.ok, false, `${c.label} must stay refused under frozen aarch64-dit-v1`);
    if (!badV1.ok) assert.equal(badV1.code, "ct-secret-var-latency", `${c.label} v1 refusal code`);
  }

  // Negative 1: clz/cls output still carries secret taint -> public return is refused (`ct-secret-return-leak`).
  for (const c of bitscanCases) {
    const leak = runBitscanCt(c.words, publicRetSpec, "aarch64-dit-v2");
    assert.equal(leak.ok, false, `${c.label} must propagate secret taint into dstReg`);
    if (!leak.ok) assert.equal(leak.code, "ct-secret-return-leak", `${c.label} leak code`);
  }

  // Negative 2: unerased scratch register written by clz/cls fails secret erasure (`ct-secret-reg-not-erased`).
  for (const [label, opWord] of [
    ["clz x2, x1", 0xdac01022],
    ["cls x2, x1", 0xdac01422],
  ] as const) {
    const unerased = runBitscanCt([opWord, 0xd2800001, 0xd2800000, 0xd65f03c0], publicRetSpec, "aarch64-dit-v2");
    assert.equal(unerased.ok, false, `${label} must leave x2 secret-tainted`);
    if (!unerased.ok) {
      assert.equal(unerased.code, "ct-secret-reg-not-erased");
      assert.equal(unerased.detail, "x2:bits[0..63]");
    }
  }

  // Negative 3: same-register `clz x1, x1` / `cls x1, x1` is NOT self-clearing (`ct-secret-reg-not-erased`).
  for (const [label, opWord] of [
    ["clz x1, x1", 0xdac01021],
    ["cls x1, x1", 0xdac01421],
  ] as const) {
    const selfOp = runBitscanCt([opWord, 0xd2800000, 0xd65f03c0], publicRetSpec, "aarch64-dit-v2");
    assert.equal(selfOp.ok, false, `${label} must NOT clear secret taint`);
    if (!selfOp.ok) {
      assert.equal(selfOp.code, "ct-secret-reg-not-erased");
      assert.equal(selfOp.detail, "x1:bits[0..63]");
    }
  }

  // Negative 4: branching on clz/cls result of a secret is still refused (`ct-secret-branch`).
  for (const [label, opWord] of [
    ["clz->cbnz", 0xdac01020],
    ["cls->cbnz", 0xdac01420],
  ] as const) {
    const branch = runBitscanCt(
      [opWord, 0xb5000060, 0xd2800001, 0xd65f03c0, 0xd2800001, 0xd65f03c0],
      secretRetSpec,
      "aarch64-dit-v2",
    );
    assert.equal(branch.ok, false, `${label} must refuse branch on secret clz/cls output`);
    if (!branch.ok) assert.equal(branch.code, "ct-secret-branch");
  }

  // Negative 5: non-DIT variable-latency `udiv` remains refused under aarch64-dit-v2 (`ct-secret-var-latency`).
  const udivV2 = runBitscanCt([0xd2800062, 0x9ac20820, 0xd2800001, 0xd65f03c0], secretRetSpec, "aarch64-dit-v2");
  assert.equal(udivV2.ok, false, "udiv must stay refused under aarch64-dit-v2");
  if (!udivV2.ok) assert.equal(udivV2.code, "ct-secret-var-latency");

  // CLI end-to-end: routine using both `clz` and `cls` on secret `x1` passes `--ct-model aarch64-dit-v2`
  // and is refused under frozen `--ct-model aarch64-dit-v1`.
  const dir = mkdtempSync(join(tmpdir(), "zero-arm64-dit-v2-clz-cls-"));
  try {
    const cliWords = [0xdac01022, 0xdac01420, 0x8b020000, 0xd2800001, 0xd2800002, 0xd65f03c0];
    const cliBytes = wordsToBytes(cliWords);
    const hexPath = join(dir, "bitscan.hex");
    const contractPath = join(dir, "bitscan.contract.json");
    const specPath = join(dir, "bitscan.spec.json");
    writeFileSync(
      hexPath,
      [
        "0000: 22 10 c0 da ; clz x2, x1",
        "0004: 20 14 c0 da ; cls x0, x1",
        "0008: 00 00 02 8b ; add x0, x0, x2",
        "000c: 01 00 80 d2 ; movz x1, #0",
        "0010: 02 00 80 d2 ; movz x2, #0",
        "0014: c0 03 5f d6 ; ret",
        "",
      ].join("\n"),
      "utf8",
    );
    writeFileSync(
      contractPath,
      makeArm64ContractText({
        bytes: cliBytes,
        params,
        returns: [{ reg: "x0", name: "r", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_u64" }],
        clobbers: ["x0", "x1", "x2", "flags"],
      }),
      "utf8",
    );
    writeFileSync(specPath, JSON.stringify(secretRetSpec), "utf8");

    const v2Res = runZero([
      "--experimental=prove",
      "prove",
      "--target", "linux-aarch64",
      "--hex", hexPath,
      "--contract", contractPath,
      "--spec", specPath,
      "--mode", "side-channel",
      "--ct-model", "aarch64-dit-v2",
    ]);
    assert.equal(v2Res.status, 0, v2Res.stdout + v2Res.stderr);
    const v2Body = JSON.parse(v2Res.stdout) as {
      ok: boolean;
      verdict?: string;
      side_channel?: { model?: string; latency_table_sha256?: string };
    };
    assert.equal(v2Body.ok, true);
    assert.equal(v2Body.verdict, "SIDE_CHANNEL_PROVED");
    assert.equal(v2Body.side_channel?.model, "aarch64-dit-v2");
    assert.equal(v2Body.side_channel?.latency_table_sha256, latencyTableArm64Sha256("aarch64-dit-v2"));

    const v1Res = runZero([
      "--experimental=prove",
      "prove",
      "--target", "linux-aarch64",
      "--hex", hexPath,
      "--contract", contractPath,
      "--spec", specPath,
      "--mode", "side-channel",
      "--ct-model", "aarch64-dit-v1",
    ]);
    assert.notEqual(v1Res.status, 0, "frozen aarch64-dit-v1 CLI must refuse secret clz/cls");
    const v1Body = JSON.parse(v1Res.stdout) as {
      ok: boolean;
      code?: string;
      side_channel?: { code?: string };
    };
    assert.equal(v1Body.ok, false);
    assert.equal(v1Body.side_channel?.code ?? v1Body.code, "ct-secret-var-latency");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("AArch64 secret-erasure taints all 128 bits of native vec4f parameters and refuses unerased upper half", () => {
  // 1. Negative: secret vec4f parameter in v0, returning only low 64 bits (kind: "f64", secret)
  //    with bare `ret` leaves v0:bits[64..127] unerased -> MUST fail with ct-secret-reg-not-erased!
  const v0VecParam = [{ reg: "v0", name: "sv", kind: "vec4f" }];
  const d0SecretRet = [{ reg: "v0", name: "r", kind: "f64" }];
  const v0SecretRetSpec = {
    schema: "zerolang-spec-v1",
    secrets: {
      params: [{ name: "sv", scope: "value" }],
      returns: [{ name: "r", classification: "secret" }],
      erase: {},
    },
    requires: [],
    ensures: [{ op: "lit", sort: "bool", v: true }],
  };
  const v0Opts = {
    params: v0VecParam,
    returns: d0SecretRet,
    clobbers: ["x0", "v0", "flags"],
    profileId: "zerolang-neon-arm64-v1",
  };
  const rUnerasedUpper = checkArm64Direct([0xd65f03c0], v0SecretRetSpec, v0Opts, NEON_ARM64_PROFILE);
  assert.equal(rUnerasedUpper.ok, false, "vec4f upper 64 bits left unerased on 64-bit f64 return must fail");
  if (!rUnerasedUpper.ok) {
    assert.equal(rUnerasedUpper.code, "ct-secret-reg-not-erased");
    assert.equal(rUnerasedUpper.detail, "v0:bits[64..127]");
  }

  // Positive 1: `fmov d0, d0` (0x1e604000) preserves low 64-bit secret return and architecturally
  //             zeroes v0:bits[64..127] -> passes!
  const rErasedUpper = checkArm64Direct([0x1e604000, 0xd65f03c0], v0SecretRetSpec, v0Opts, NEON_ARM64_PROFILE);
  assert.equal(rErasedUpper.ok, true, rErasedUpper.ok ? "" : rErasedUpper.message);

  // 2. Negative: secret vec4f parameter in callee-saved v8 (preserves: ["v8"] covers low 64 bits
  //    d8 under AAPCS64, while v8:bits[64..127] is caller-saved and MUST be erased) -> bare
  //    `movz x0, #0; ret` MUST fail on v8:bits[64..127]!
  const v8VecParam = [{ reg: "v8", name: "sv", kind: "vec4f" }];
  const pubRetSpec = {
    schema: "zerolang-spec-v1",
    secrets: {
      params: [{ name: "sv", scope: "value" }],
      returns: [{ name: "r", classification: "public" }],
      erase: {},
    },
    requires: [],
    ensures: [{ op: "lit", sort: "bool", v: true }],
  };
  const v8PresOpts = {
    params: v8VecParam,
    clobbers: ["x0", "flags"],
    preserves: ["v8"],
    profileId: "zerolang-neon-arm64-v1",
  };
  const rV8Unerased = checkArm64Direct([0xd2800000, 0xd65f03c0], pubRetSpec, v8PresOpts, NEON_ARM64_PROFILE);
  assert.equal(rV8Unerased.ok, false, "callee-saved v8 upper 64 bits of secret vec4f left unerased must fail");
  if (!rV8Unerased.ok) {
    assert.equal(rV8Unerased.code, "ct-secret-reg-not-erased");
    assert.equal(rV8Unerased.detail, "v8:bits[64..127]");
  }

  // Positive 2: full 128-bit secret vec4f return in v0 (`ret`) -> passes!
  const v0FullRetOpts = {
    params: v0VecParam,
    returns: [{ reg: "v0", name: "r", kind: "vec4f" }],
    clobbers: ["x0", "v0", "flags"],
    profileId: "zerolang-neon-arm64-v1",
  };
  const rFullRet = checkArm64Direct([0xd65f03c0], v0SecretRetSpec, v0FullRetOpts, NEON_ARM64_PROFILE);
  assert.equal(rFullRet.ok, true, rFullRet.ok ? "" : rFullRet.message);

  // Positive 3: full 128-bit wipe `movi v0.2d, #0; movz x0, #0; ret` -> passes!
  const v0PubOpts = {
    params: v0VecParam,
    clobbers: ["x0", "v0", "flags"],
    profileId: "zerolang-neon-arm64-v1",
  };
  const rFullWipe = checkArm64Direct([0x6f00e400, 0xd2800000, 0xd65f03c0], pubRetSpec, v0PubOpts, NEON_ARM64_PROFILE);
  assert.equal(rFullWipe.ok, true, rFullWipe.ok ? "" : rFullWipe.message);
});
