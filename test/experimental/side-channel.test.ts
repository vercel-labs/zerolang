/**
 * Tests for x86-64 side-channel proofs under `--experimental=prove`:
 *   - Closed `secrets` schema validation, `spec-fmt`, and `spec-eval` erasure checks
 *   - End-to-end `crypto/ct_memeq` proof (functional + constant time + secret erasure)
 *   - Constant-time violations (branches, memory addresses, explicit/implicit variable latency)
 *   - Secret-erasure violations (subregister lanes, flags, vectors, stack/red zone, aliasing, Tier-2 VCs)
 *   - Mode-specific verdicts, receipt hashes, and `--ct-model` differences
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
  FUNC_V2_PROFILE,
  FUNC_V3_PROFILE,
  LEAF_PROFILE,
  SIMD_PROFILE,
  profileById,
  verifyLeafWithStates,
  type LeafProfile,
} from "../../src/verify/index.ts";
import {
  X64_DOITM_V2_LIST_REVISION,
  assumedCpuFeatureForModel,
  doitmListRevisionForModel,
  lookupX64Latency,
} from "../../src/experimental/prove/side-channel/tables-x64.ts";
import {
  evaluateCasesJson,
  formatSpecInfix,
  latencyTableSha256,
  parseAndValidateSpec,
  resolveSolver,
  transferTablesSha256,
  verifySideChannelX64,
  type CtModelId,
} from "../../src/experimental/prove/index.ts";
import { ROOT, cli } from "../harness.ts";

const FIXTURES = join(ROOT, "test", "experimental", "fixtures", "prove");
const HAS_SOLVER = resolveSolver("auto").ok;
const REQUIRE_Z3 = process.env["ZERO_REQUIRE_Z3"] === "1";

function readFixture(name: string): string {
  return readFileSync(join(FIXTURES, name), "utf8");
}

function runZero(args: readonly string[], env: Record<string, string> = {}): { status: number; stdout: string; stderr: string } {
  const { file, prefix } = cli();
  const res = spawnSync(file, [...prefix, ...args], {
    cwd: ROOT,
    encoding: "utf8",
    timeout: 60_000,
    env: { ...process.env, ...env },
  });
  return {
    status: res.status ?? -1,
    stdout: res.stdout ?? "",
    stderr: res.stderr ?? "",
  };
}

function hexBytes(hex: string): number[] {
  const parts = hex.trim().split(/\s+/).filter((s) => s.length > 0);
  return parts.map((p) => parseInt(p, 16));
}

function sha256OfBytes(bytes: readonly number[]): string {
  return "sha256:" + createHash("sha256").update(Buffer.from(bytes)).digest("hex");
}

const ALL_X64_GPRS = ["rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"];

function makeContract(opts: {
  bytes: readonly number[];
  profile?: string;
  params: unknown[];
  returns: unknown[];
  clobbers: string[];
  preserves: string[];
  stackBytes?: number;
  sideEffect?: "pure" | "mem_write";
  disjointPairs?: [string, string][];
  termination?: unknown;
  rodata?: { bytes: number; align: 1 | 2 | 4 | 8 | 16 | 32 | 64 };
}): string {
  const clobSet = new Set(opts.clobbers);
  const pres = [...opts.preserves];
  for (const r of ALL_X64_GPRS) {
    if (!clobSet.has(r) && !pres.includes(r)) pres.push(r);
  }
  return JSON.stringify({
    schema: "zerolang-contract-v1",
    id: "test/sc_case",
    version: "0.0.0",
    target: "linux-x86_64",
    isa_profile: opts.profile ?? "zerolang-func-v2",
    verification_mode: "self_verified",
    code_sha256: sha256OfBytes(opts.bytes),
    code_bytes: opts.bytes.length,
    rodata:
      opts.rodata === undefined
        ? null
        : {
            sha256: sha256OfBytes(new Array<number>(opts.rodata.bytes).fill(0)),
            bytes: opts.rodata.bytes,
            align: opts.rodata.align,
          },
    allowed_entry_offsets: [0],
    abi: {
      params: opts.params,
      returns: opts.returns,
      clobbers: opts.clobbers,
      preserves: pres,
      stack_bytes: opts.stackBytes ?? 0,
      stack_align: 8,
    },
    memory: {
      side_effect_class: opts.sideEffect ?? "pure",
      disjoint_pairs: opts.disjointPairs ?? [],
      writes_only_declared_params: true,
    },
    termination: opts.termination ?? { kind: "straight_line" },
  });
}

function checkDirect(
  bytes: readonly number[],
  contractText: string,
  specObj: unknown,
  profile: LeafProfile = FUNC_V2_PROFILE,
  model: CtModelId = "x86_64-doitm-v1",
) {
  const cParsed = parseJson(contractText);
  assert.equal(cParsed.ok, true);
  if (!cParsed.ok) throw new Error("contract json parse failed");
  const cVal = validateContract(cParsed.value);
  assert.equal(cVal.ok, true, cVal.ok ? "" : JSON.stringify(cVal.errors));
  if (!cVal.ok) throw new Error("contract invalid");

  const sVal = parseAndValidateSpec(JSON.stringify(specObj), contractText);
  assert.equal(sVal.ok, true, sVal.ok ? "" : sVal.message);
  if (!sVal.ok) throw new Error("spec invalid");

  const verified = verifyLeafWithStates(bytes, profile, null, cVal.value as RoutineContract);
  assert.equal(verified.ok, true, verified.ok ? "" : `${verified.result.code}: ${verified.result.message}`);
  if (!verified.ok) throw new Error("verifyLeaf failed");

  return verifySideChannelX64(
    verified.insns,
    verified.states,
    sVal.spec,
    cVal.value as RoutineContract,
    null,
    profile,
    model,
  );
}

// ============================================================================
// 1. Schema, formatter, and concrete evaluator tests
// ============================================================================

test("ct_memeq spec parses with contract, formats deterministically, and passes 5/5 concrete cases", () => {
  const specText = readFixture("ct_memeq.spec.json");
  const contractText = readFixture("ct_memeq.contract.json");
  const casesText = readFixture("ct_memeq.cases.json");

  const parsed = parseAndValidateSpec(specText, contractText);
  assert.equal(parsed.ok, true, parsed.ok ? "" : parsed.message);
  if (!parsed.ok) return;

  assert.notEqual(parsed.spec.secrets, null);
  assert.equal(parsed.spec.secrets?.params.length, 2);

  const rendered = formatSpecInfix(parsed.spec);
  assert.match(rendered, /secret param a: pointee/);
  assert.match(rendered, /secret param b: pointee/);
  assert.match(rendered, /secret return equal: secret/);
  assert.match(rendered, /fold diff_or\(a, b, len, u8\):/);

  const evalRep = evaluateCasesJson(parsed.spec, casesText);
  assert.equal(evalRep.ok, true, JSON.stringify(evalRep));
  assert.equal(evalRep.passed, 5);
  assert.equal(evalRep.failed, 0);
});

test("secrets schema rejects invalid scopes, span drivers, missing reasons, overlaps, and weakened erasure", () => {
  const baseParams = [
    { name: "p", kind: "ptr", elem: "u8", access: "readwrite", span_param: "len" },
    { name: "ro", kind: "ptr", elem: "u8", access: "read", fixed_span: 16 },
    { name: "wo", kind: "ptr", elem: "u8", access: "write", fixed_span: 16 },
    { name: "len", kind: "int", sort: "u64" },
    { name: "k", kind: "int", sort: "u64" },
  ];
  const baseReturns = [{ name: "out", sort: "u64" }];
  const baseEnsures = [{ op: "lit", sort: "bool", v: true }];

  function expectCode(secrets: unknown, expectedCode: string): void {
    const res = parseAndValidateSpec(
      JSON.stringify({
        schema: "zerolang-spec-v1",
        params: baseParams,
        returns: baseReturns,
        secrets,
        requires: [],
        ensures: baseEnsures,
      }),
      null,
    );
    assert.equal(res.ok, false, `expected failure ${expectedCode}`);
    if (!res.ok) assert.equal(res.code, expectedCode, res.message);
  }

  // Empty secrets.params
  expectCode({ params: [], erase: {} }, "spec-secret-empty");
  // Duplicate secret param
  expectCode({ params: [{ name: "k", scope: "value" }, { name: "k", scope: "value" }], erase: {} }, "spec-secret-duplicate");
  // Unknown param
  expectCode({ params: [{ name: "nope", scope: "value" }], erase: {} }, "spec-secret-unknown-ident");
  // Pointee on int
  expectCode({ params: [{ name: "k", scope: "pointee" }], erase: {} }, "spec-secret-invalid-scope");
  // Value-secret int driving pointer span
  expectCode({ params: [{ name: "len", scope: "value" }], erase: {} }, "spec-secret-span-driver");
  // Pointee on write-only ptr
  expectCode({ params: [{ name: "wo", scope: "pointee" }], erase: {} }, "spec-secret-invalid-scope");
  // Declassified without reason
  expectCode({ params: [{ name: "k", scope: "value" }], returns: [{ name: "out", classification: "declassified" }], erase: {} }, "spec-secret-declassify-missing-reason");
  // Secret with forbidden reason
  expectCode({ params: [{ name: "k", scope: "value" }], returns: [{ name: "out", classification: "secret", reason: "nope" }], erase: {} }, "spec-invalid");
  // Missing erase object
  expectCode({ params: [{ name: "k", scope: "value" }] }, "spec-invalid");
  // Weakened erase.flags
  expectCode({ params: [{ name: "k", scope: "value" }], erase: { flags: false } }, "spec-secret-erasure-weakened");
  // Read-only ptr in erase.memory
  expectCode({ params: [{ name: "k", scope: "value" }], erase: { memory: [{ ptr: "ro", off_bytes: 0, len_bytes: 8 }] } }, "spec-secret-readonly-erase");
  // Pointer param used as off_bytes
  expectCode({ params: [{ name: "k", scope: "value" }], erase: { memory: [{ ptr: "wo", off_bytes: "ro", len_bytes: 8 }] } }, "spec-secret-invalid-span");
  // Span past fixed_span
  expectCode({ params: [{ name: "k", scope: "value" }], erase: { memory: [{ ptr: "wo", off_bytes: 12, len_bytes: 8 }] } }, "spec-secret-span-out-of-bounds");
  // Overlapping erase.memory spans
  expectCode(
    {
      params: [{ name: "k", scope: "value" }],
      erase: { memory: [{ ptr: "wo", off_bytes: 0, len_bytes: 8 }, { ptr: "wo", off_bytes: 4, len_bytes: 8 }] },
    },
    "spec-secret-span-overlap",
  );
  // Conflict between outputs and erase.memory
  expectCode(
    {
      params: [{ name: "k", scope: "value" }],
      outputs: [{ ptr: "wo", off_bytes: 0, len_bytes: 8, classification: "secret" }],
      erase: { memory: [{ ptr: "wo", off_bytes: 4, len_bytes: 4 }] },
    },
    "spec-secret-conflict",
  );
});

test("spec-eval checks secrets.erase.memory zeroing on concrete fixture postBytes", () => {
  const specRes = parseAndValidateSpec(
    JSON.stringify({
      schema: "zerolang-spec-v1",
      params: [{ name: "buf", kind: "ptr", elem: "u8", access: "readwrite", fixed_span: 4 }],
      returns: [{ name: "ok", sort: "u64" }],
      secrets: {
        params: [{ name: "buf", scope: "pointee" }],
        erase: { memory: [{ ptr: "buf", off_bytes: 0, len_bytes: 4 }] },
      },
      requires: [],
      ensures: [{ op: "eq", a: { op: "result", name: "ok" }, b: { op: "lit", sort: "u64", v: 0 } }],
    }),
    null,
  );
  assert.equal(specRes.ok, true);
  if (!specRes.ok) return;

  const okCases = JSON.stringify({
    cases: [{ name: "zeroed", inputs: { buf_hex: "deadbeef" }, expected: { ok: 0, buf_post_hex: "00000000" } }],
  });
  const okRep = evaluateCasesJson(specRes.spec, okCases);
  assert.equal(okRep.ok, true);

  const badCases = JSON.stringify({
    cases: [{ name: "dirty", inputs: { buf_hex: "deadbeef" }, expected: { ok: 0, buf_post_hex: "00000100" } }],
  });
  const badRep = evaluateCasesJson(specRes.spec, badCases);
  assert.equal(badRep.ok, false);
  assert.equal(badRep.cases[0]?.code, "erase-memory-not-zero");
});

// ============================================================================
// 2. End-to-end CLI tests for ct_memeq
// ============================================================================

test("CLI: ct_memeq passes --mode side-channel with SIDE_CHANNEL_PROVED and receipt hashes", () => {
  const r = runZero([
    "--experimental=prove", "prove",
    "--hex", join(FIXTURES, "ct_memeq.hex"),
    "--contract", join(FIXTURES, "ct_memeq.contract.json"),
    "--spec", join(FIXTURES, "ct_memeq.spec.json"),
    "--hints", join(FIXTURES, "ct_memeq.x86_64.proof.json"),
    "--profile", "zerolang-func-v2",
    "--mode", "side-channel",
  ]);
  assert.equal(r.status, 0, r.stdout + r.stderr);
  const obj = JSON.parse(r.stdout);
  assert.equal(obj.ok, true);
  assert.equal(obj.verdict, "SIDE_CHANNEL_PROVED");
  assert.equal(obj.proof_mode, "side-channel");
  assert.match(obj.contract_sha256, /^sha256:[0-9a-f]{64}$/);
  assert.equal(obj.side_channel.checked, true);
  assert.equal(obj.side_channel.constant_time, true);
  assert.equal(obj.side_channel.secret_erasure, "proved");
  assert.equal(obj.side_channel.cpu_timing_mode_attested, false);
  assert.equal(obj.side_channel.assumed_cpu_feature, "IA32_UARCH_MISC_CTL.DOITM");
  assert.equal(obj.side_channel.erased_regs_checked, 56);
  assert.notEqual(latencyTableSha256("x86_64-doitm-v1"), latencyTableSha256("x86_64-no-mul-v1"));
  assert.match(transferTablesSha256(), /^sha256:[0-9a-f]{64}$/);
});

test("CLI: ct_memeq discharges full functional + constant-time + erasure proof in one zero prove run", { skip: !HAS_SOLVER && !REQUIRE_Z3 }, () => {
  const r = runZero([
    "--experimental=prove", "prove",
    "--hex", join(FIXTURES, "ct_memeq.hex"),
    "--contract", join(FIXTURES, "ct_memeq.contract.json"),
    "--spec", join(FIXTURES, "ct_memeq.spec.json"),
    "--hints", join(FIXTURES, "ct_memeq.x86_64.proof.json"),
    "--profile", "zerolang-func-v2",
    "--solver", "auto",
  ]);
  assert.equal(r.status, 0, r.stdout + r.stderr);
  const obj = JSON.parse(r.stdout);
  assert.equal(obj.ok, true);
  assert.equal(obj.verdict, "PROVED");
  assert.equal(obj.proof_mode, "full");
  assert.equal(obj.vcs.length, 5);
  assert.equal(obj.vcs[0].status, "sat");
  for (let i = 1; i < obj.vcs.length; i++) assert.equal(obj.vcs[i].status, "unsat");
  assert.equal(obj.side_channel.checked, true);
  assert.equal(obj.side_channel.constant_time, true);
  assert.equal(obj.side_channel.secret_erasure, "proved");

  // --mode functional reports FUNCTIONAL_PROVED and never claims constant_time: true
  const rf = runZero([
    "--experimental=prove", "prove",
    "--hex", join(FIXTURES, "ct_memeq.hex"),
    "--contract", join(FIXTURES, "ct_memeq.contract.json"),
    "--spec", join(FIXTURES, "ct_memeq.spec.json"),
    "--hints", join(FIXTURES, "ct_memeq.x86_64.proof.json"),
    "--profile", "zerolang-func-v2",
    "--mode", "functional",
    "--solver", "auto",
  ]);
  assert.equal(rf.status, 0, rf.stdout + rf.stderr);
  const fobj = JSON.parse(rf.stdout);
  assert.equal(fobj.verdict, "FUNCTIONAL_PROVED");
  assert.equal(fobj.side_channel.checked, false);
  assert.equal(fobj.side_channel.skipped_by_mode, true);
  assert.equal(fobj.side_channel.constant_time, undefined);
});

test("CLI: --mode side-channel refuses spec without secrets, and x86-64 secrets require --contract", () => {
  const rNoSec = runZero([
    "--experimental=prove", "prove",
    "--hex", join(FIXTURES, "0grep-count_lf_scalar.hex"),
    "--spec", join(FIXTURES, "0grep-count_lf_scalar.spec.json"),
    "--mode", "side-channel",
  ]);
  assert.equal(rNoSec.status, 1);
  assert.equal(JSON.parse(rNoSec.stdout).code, "prove-no-secrets-declared");

  const dir = mkdtempSync(join(tmpdir(), "zl-sc-nocontract-"));
  try {
    const sPath = join(dir, "s.spec.json");
    const hPath = join(dir, "c.hex");
    writeFileSync(hPath, "31 c0 c3\n");
    writeFileSync(
      sPath,
      JSON.stringify({
        schema: "zerolang-spec-v1",
        params: [{ name: "k", kind: "int", sort: "u64" }],
        returns: [{ name: "r", sort: "u64" }],
        secrets: { params: [{ name: "k", scope: "value" }], erase: {} },
        requires: [],
        ensures: [{ op: "eq", a: { op: "result", name: "r" }, b: { op: "lit", sort: "u64", v: 0 } }],
      }),
    );
    const rNoContract = runZero(["--experimental=prove", "prove", "--hex", hPath, "--spec", sPath, "--mode", "side-channel"]);
    assert.equal(rNoContract.status, 1);
    assert.equal(JSON.parse(rNoContract.stdout).code, "ct-secret-reg-not-erased");

    // Clean standalone native CT (wipes rdi before ret) passes as CONDITIONAL_PROVED with caller_disjointness_assumed.
    writeFileSync(hPath, "31 ff 31 c0 c3\n");
    const rStandaloneOk = runZero(["--experimental=prove", "prove", "--hex", hPath, "--spec", sPath, "--mode", "side-channel"]);
    assert.equal(rStandaloneOk.status, 0, rStandaloneOk.stdout + rStandaloneOk.stderr);
    const sObj = JSON.parse(rStandaloneOk.stdout) as {
      ok: boolean;
      verdict: string;
      contract_sha256: string | null;
      assumption_ledger: { id: string; attested: boolean }[];
    };
    assert.equal(sObj.ok, true);
    assert.equal(sObj.verdict, "CONDITIONAL_PROVED");
    assert.equal(sObj.contract_sha256, null);
    assert.ok(sObj.assumption_ledger.some((e) => e.id === "caller_disjointness_assumed" && e.attested === false));

    // Standalone spec overflowing 6 positional System V registers still requires --contract.
    const overflowPath = join(dir, "overflow.spec.json");
    writeFileSync(
      overflowPath,
      JSON.stringify({
        schema: "zerolang-spec-v1",
        params: [
          { name: "p0", kind: "int", sort: "u64" },
          { name: "p1", kind: "int", sort: "u64" },
          { name: "p2", kind: "int", sort: "u64" },
          { name: "p3", kind: "int", sort: "u64" },
          { name: "p4", kind: "int", sort: "u64" },
          { name: "p5", kind: "int", sort: "u64" },
          { name: "p6", kind: "int", sort: "u64" },
        ],
        returns: [{ name: "r", sort: "u64" }],
        secrets: { params: [{ name: "p0", scope: "value" }], erase: {} },
        requires: [],
        ensures: [{ op: "lit", sort: "bool", v: true }],
      }),
    );
    const rOverflow = runZero(["--experimental=prove", "prove", "--hex", hPath, "--spec", overflowPath, "--mode", "side-channel"]);
    assert.equal(rOverflow.status, 1);
    assert.equal(JSON.parse(rOverflow.stdout).code, "prove-contract-required");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

// ============================================================================
// 3. Constant-time negative & positive machine-code tests
// ============================================================================

test("constant-time: secret branch (early-exit jne and direct memory test) refused with ct-secret-branch", () => {
  // Direct memory test: `xor eax, eax; test byte [rdi], 1; jnz +5; mov eax, 1; ret`
  const bytes = hexBytes("31 c0 f6 07 01 75 05 b8 01 00 00 00 c3");
  const contract = makeContract({
    bytes,
    params: [{ reg: "rdi", name: "p", kind: "ptr", access: "read", regions: ["buf"], span_bytes: { op: "const", value: 1 }, align: 1, nullable: false }],
    returns: [{ reg: "rax", name: "r", kind: "int", width: 64, signed: false, min: 0, max: 1 }],
    clobbers: ["rax", "flags"],
    preserves: ["rbx", "rbp", "rsp", "r12", "r13", "r14", "r15", "rdi"],
  });
  const spec = {
    schema: "zerolang-spec-v1",
    secrets: { params: [{ name: "p", scope: "pointee" }], erase: {} },
    requires: [],
    ensures: [{ op: "lit", sort: "bool", v: true }],
  };
  const res = checkDirect(bytes, contract, spec);
  assert.equal(res.ok, false);
  if (!res.ok) {
    assert.equal(res.code, "ct-secret-branch");
    assert.equal(res.offset, 5);
  }
});

test("constant-time: secret memory address index refused with ct-secret-mem-addr", () => {
  // movzx r8d, byte [rdi]; movzx eax, byte [rdi + r8]; xor r8d, r8d; ret
  const bytes = hexBytes("44 0f b6 07 42 0f b6 04 07 45 31 c0 c3");
  const contract = makeContract({
    bytes,
    params: [{ reg: "rdi", name: "p", kind: "ptr", access: "read", regions: ["buf"], span_bytes: { op: "const", value: 256 }, align: 1, nullable: false }],
    returns: [{ reg: "rax", name: "r", kind: "int", width: 64, signed: false, min: 0, max: 255 }],
    clobbers: ["rax", "r8", "flags"],
    preserves: ["rbx", "rbp", "rsp", "r12", "r13", "r14", "r15", "rdi"],
  });
  const spec = {
    schema: "zerolang-spec-v1",
    secrets: { params: [{ name: "p", scope: "pointee" }], returns: [{ name: "r", classification: "secret" }], erase: {} },
    requires: [],
    ensures: [{ op: "lit", sort: "bool", v: true }],
  };
  const res = checkDirect(bytes, contract, spec);
  assert.equal(res.ok, false);
  if (!res.ok) {
    assert.equal(res.code, "ct-secret-mem-addr");
    assert.equal(res.offset, 4);
  }
});

test("constant-time: div on secret divisor or secret implicit dividend refused; div on public operands passes", () => {
  // Secret implicit dividend eax, public divisor ecx (3):
  // movzx eax, byte [rdi]; xor edx, edx; mov ecx, 3; div ecx; xor eax, eax; xor edx, edx; sub ecx, ecx; ret
  const badBytes = hexBytes("0f b6 07 31 d2 b9 03 00 00 00 f7 f1 31 c0 31 d2 29 c9 c3");
  const badContract = makeContract({
    bytes: badBytes,
    params: [{ reg: "rdi", name: "p", kind: "ptr", access: "read", regions: ["buf"], span_bytes: { op: "const", value: 1 }, align: 1, nullable: false }],
    returns: [{ reg: "rax", name: "q", kind: "int", width: 64, signed: false, min: 0, max: 0 }],
    clobbers: ["rax", "rcx", "rdx", "flags"],
    preserves: ["rbx", "rbp", "rsp", "r12", "r13", "r14", "r15", "rdi"],
  });
  const badSpec = {
    schema: "zerolang-spec-v1",
    secrets: { params: [{ name: "p", scope: "pointee" }], erase: {} },
    requires: [],
    ensures: [{ op: "lit", sort: "bool", v: true }],
  };
  const badRes = checkDirect(badBytes, badContract, badSpec);
  assert.equal(badRes.ok, false);
  if (!badRes.ok) assert.equal(badRes.code, "ct-secret-var-latency");

  // Public div (eax=10, edx=0, ecx=3) in a routine that also holds an unrelated secret in r8d (erased before ret)
  const okBytes = hexBytes("44 0f b6 07 b8 0a 00 00 00 31 d2 b9 03 00 00 00 f7 f1 31 c0 45 31 c0 31 d2 29 c9 c3");
  const okContract = makeContract({
    bytes: okBytes,
    params: [{ reg: "rdi", name: "p", kind: "ptr", access: "read", regions: ["buf"], span_bytes: { op: "const", value: 1 }, align: 1, nullable: false }],
    returns: [{ reg: "rax", name: "q", kind: "int", width: 64, signed: false, min: 0, max: 0 }],
    clobbers: ["rax", "rcx", "rdx", "r8", "flags"],
    preserves: ["rbx", "rbp", "rsp", "r12", "r13", "r14", "r15", "rdi"],
  });
  const okSpec = {
    schema: "zerolang-spec-v1",
    secrets: { params: [{ name: "p", scope: "pointee" }], erase: {} },
    requires: [],
    ensures: [{ op: "lit", sort: "bool", v: true }],
  };
  const okRes = checkDirect(okBytes, okContract, okSpec);
  assert.equal(okRes.ok, true, okRes.ok ? "" : okRes.message);
});

test("constant-time: secret cl shift, secret FP addss, and x86_64-no-mul-v1 secret imul refused", () => {
  // shl eax, cl with secret cl: movzx ecx, byte [rdi]; mov eax, 1; shl eax, cl; xor ecx, ecx; sub edx, edx; ret
  const shlBytes = hexBytes("0f b6 0f b8 01 00 00 00 d3 e0 31 c9 29 d2 c3");
  const shlContract = makeContract({
    bytes: shlBytes,
    params: [{ reg: "rdi", name: "p", kind: "ptr", access: "read", regions: ["buf"], span_bytes: { op: "const", value: 1 }, align: 1, nullable: false }],
    returns: [{ reg: "rax", name: "r", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_tracked" }],
    clobbers: ["rax", "rcx", "rdx", "flags"],
    preserves: ["rbx", "rbp", "rsp", "r12", "r13", "r14", "r15", "rdi"],
  });
  const shlSpec = {
    schema: "zerolang-spec-v1",
    secrets: { params: [{ name: "p", scope: "pointee" }], returns: [{ name: "r", classification: "secret" }], erase: {} },
    requires: [],
    ensures: [{ op: "lit", sort: "bool", v: true }],
  };
  const shlRes = checkDirect(shlBytes, shlContract, shlSpec);
  assert.equal(shlRes.ok, false);
  if (!shlRes.ok) assert.equal(shlRes.code, "ct-secret-var-latency");

  // SSE FP addss on secret xmm0: movd xmm0, dword [rdi]; addss xmm0, xmm0; pxor xmm0, xmm0; xor eax, eax; ret
  const fpBytes = hexBytes("66 0f 6e 07 f3 0f 58 c0 66 0f ef c0 31 c0 c3");
  const fpContract = makeContract({
    bytes: fpBytes,
    profile: "zerolang-simd-v1",
    params: [{ reg: "rdi", name: "p", kind: "ptr", access: "read", regions: ["buf"], span_bytes: { op: "const", value: 4 }, align: 1, nullable: false }],
    returns: [{ reg: "rax", name: "r", kind: "int", width: 64, signed: false, min: 0, max: 0 }],
    clobbers: ["rax", "flags"],
    preserves: ["rbx", "rbp", "rsp", "r12", "r13", "r14", "r15", "rdi"],
  });
  const fpSpec = {
    schema: "zerolang-spec-v1",
    secrets: { params: [{ name: "p", scope: "pointee" }], erase: {} },
    requires: [],
    ensures: [{ op: "lit", sort: "bool", v: true }],
  };
  const fpRes = checkDirect(fpBytes, fpContract, fpSpec, SIMD_PROFILE);
  assert.equal(fpRes.ok, false);
  if (!fpRes.ok) assert.equal(fpRes.code, "ct-secret-var-latency");

  // imul on secret: passes x86_64-doitm-v1, refused under x86_64-no-mul-v1
  // movzx eax, byte [rdi]; imul eax, eax, 3; sub ecx, ecx; ret
  const mulBytes = hexBytes("0f b6 07 6b c0 03 29 c9 c3");
  const mulContract = makeContract({
    bytes: mulBytes,
    params: [{ reg: "rdi", name: "p", kind: "ptr", access: "read", regions: ["buf"], span_bytes: { op: "const", value: 1 }, align: 1, nullable: false }],
    returns: [{ reg: "rax", name: "r", kind: "int", width: 64, signed: false, min: 0, max: 1024 }],
    clobbers: ["rax", "rcx", "flags"],
    preserves: ["rbx", "rbp", "rsp", "r12", "r13", "r14", "r15", "rdi"],
  });
  const mulSpec = {
    schema: "zerolang-spec-v1",
    secrets: { params: [{ name: "p", scope: "pointee" }], returns: [{ name: "r", classification: "secret" }], erase: {} },
    requires: [],
    ensures: [{ op: "lit", sort: "bool", v: true }],
  };
  assert.equal(checkDirect(mulBytes, mulContract, mulSpec, FUNC_V2_PROFILE, "x86_64-doitm-v1").ok, true);
  const noMulRes = checkDirect(mulBytes, mulContract, mulSpec, FUNC_V2_PROFILE, "x86_64-no-mul-v1");
  assert.equal(noMulRes.ok, false);
  if (!noMulRes.ok) assert.equal(noMulRes.code, "ct-secret-var-latency");
});

// ============================================================================
// 4. Secret-erasure negative & positive tests
// ============================================================================

test("erasure: missing reg wipe, missing flag wipe (af), xor al,ah, narrow al upper lanes, inc cf, shl 32, mul cl, movss merge", () => {
  // 1. Delete `xor r8d, r8d` from ct_memeq -> ct-secret-reg-not-erased (r8)
  const noR8 = hexBytes(
    "45 31 d2 31 c9 48 39 d1 73 18 44 0f b6 04 0f 44 0f b6 0c 0e 45 31 c8 45 09 c2 48 ff c1 48 39 d1 72 e8 44 89 d0 83 e8 01 c1 e8 1f 90 90 90 45 31 c9 45 31 d2 29 c9 c3",
  );
  const ctContract = JSON.parse(readFixture("ct_memeq.contract.json"));
  ctContract.code_sha256 = sha256OfBytes(noR8);
  const ctSpec = JSON.parse(readFixture("ct_memeq.spec.json"));
  const rNoR8 = checkDirect(noR8, JSON.stringify(ctContract), ctSpec);
  assert.equal(rNoR8.ok, false);
  if (!rNoR8.ok) {
    assert.equal(rNoR8.code, "ct-secret-reg-not-erased");
    assert.match(rNoR8.detail, /^r8:/);
  }

  // 2. Replace `sub ecx, ecx` at 0x34 with `nop; nop` -> af left tainted by xor -> ct-secret-flag-not-erased
  const noFlagWipe = hexBytes(
    "45 31 d2 31 c9 48 39 d1 73 18 44 0f b6 04 0f 44 0f b6 0c 0e 45 31 c8 45 09 c2 48 ff c1 48 39 d1 72 e8 44 89 d0 83 e8 01 c1 e8 1f 45 31 c0 45 31 c9 45 31 d2 90 90 c3",
  );
  ctContract.code_sha256 = sha256OfBytes(noFlagWipe);
  const rNoFlag = checkDirect(noFlagWipe, JSON.stringify(ctContract), ctSpec);
  assert.equal(rNoFlag.ok, false);
  if (!rNoFlag.ok) {
    assert.equal(rNoFlag.code, "ct-secret-flag-not-erased");
    assert.match(rNoFlag.detail, /af/);
  }

  // 3. `xor al, ah` is NOT self-clearing (movzx eax, byte [rdi]; xor al, ah; sub ecx, ecx; ret)
  const xorAlAh = hexBytes("0f b6 07 30 e0 29 c9 c3");
  const c1 = makeContract({
    bytes: xorAlAh,
    params: [{ reg: "rdi", name: "p", kind: "ptr", access: "read", regions: ["buf"], span_bytes: { op: "const", value: 1 }, align: 1, nullable: false }],
    returns: [{ reg: "rax", name: "r", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_u64" }],
    clobbers: ["rax", "rcx", "flags"],
    preserves: ["rbx", "rbp", "rsp", "r12", "r13", "r14", "r15", "rdi"],
  });
  const sPub = { schema: "zerolang-spec-v1", secrets: { params: [{ name: "p", scope: "pointee" }], erase: {} }, requires: [], ensures: [{ op: "lit", sort: "bool", v: true }] };
  const rAlAh = checkDirect(xorAlAh, c1, sPub);
  assert.equal(rAlAh.ok, false);
  if (!rAlAh.ok) assert.equal(rAlAh.code, "ct-secret-return-leak");

  // 4. `xor r8b, r8b` leaves upper lanes of r8 tainted: mov r8, [rdi]; xor r8b, r8b; xor eax, eax; sub ecx, ecx; ret
  const narrowClear = hexBytes("4c 8b 07 45 30 c0 31 c0 29 c9 c3");
  const cNarrow = makeContract({
    bytes: narrowClear,
    params: [{ reg: "rdi", name: "p", kind: "ptr", access: "read", regions: ["buf"], span_bytes: { op: "const", value: 8 }, align: 1, nullable: false }],
    returns: [{ reg: "rax", name: "r", kind: "int", width: 64, signed: false, min: 0, max: 0 }],
    clobbers: ["rax", "rcx", "r8", "flags"],
    preserves: ["rbx", "rbp", "rsp", "r12", "r13", "r14", "r15", "rdi"],
  });
  const rNarrow = checkDirect(narrowClear, cNarrow, sPub);
  assert.equal(rNarrow.ok, false);
  if (!rNarrow.ok) {
    assert.equal(rNarrow.code, "ct-secret-reg-not-erased");
    assert.match(rNarrow.detail, /^r8:bits\[8\.\.15,16\.\.31,32\.\.63\]$/);
  }

  // 5. `inc rcx` preserves secret CF from cmp -> ct-secret-flag-not-erased (cf)
  // movzx r8d, byte [rdi]; cmp r8d, 1; xor r8d, r8d; mov ecx, 0; inc ecx; xor eax, eax; ret (wait: xor clears cf! so inc right after cmp!)
  // movzx r8d, byte [rdi]; cmp r8d, 1; mov r8d, 0; mov ecx, 0; inc ecx; mov eax, 0; ret
  const incCf = hexBytes("44 0f b6 07 41 83 f8 01 41 b8 00 00 00 00 b9 00 00 00 00 ff c1 b8 00 00 00 00 c3");
  const cIncCf = makeContract({
    bytes: incCf,
    params: [{ reg: "rdi", name: "p", kind: "ptr", access: "read", regions: ["buf"], span_bytes: { op: "const", value: 1 }, align: 1, nullable: false }],
    returns: [{ reg: "rax", name: "r", kind: "int", width: 64, signed: false, min: 0, max: 0 }],
    clobbers: ["rax", "rcx", "r8", "flags"],
    preserves: ["rbx", "rbp", "rsp", "r12", "r13", "r14", "r15", "rdi"],
  });
  const rIncCf = checkDirect(incCf, cIncCf, sPub);
  assert.equal(rIncCf.ok, false);
  if (!rIncCf.ok) {
    assert.equal(rIncCf.code, "ct-secret-flag-not-erased");
    assert.equal(rIncCf.detail, "flags:cf");
  }

  // 6. `shl ecx, 32` (masked count == 0) preserves all secret flags
  const shl32 = hexBytes("44 0f b6 07 41 83 f8 01 41 b8 00 00 00 00 b9 01 00 00 00 c1 e1 20 b8 00 00 00 00 c3");
  const cShl32 = makeContract({
    bytes: shl32,
    params: [{ reg: "rdi", name: "p", kind: "ptr", access: "read", regions: ["buf"], span_bytes: { op: "const", value: 1 }, align: 1, nullable: false }],
    returns: [{ reg: "rax", name: "r", kind: "int", width: 64, signed: false, min: 0, max: 0 }],
    clobbers: ["rax", "rcx", "r8", "flags"],
    preserves: ["rbx", "rbp", "rsp", "r12", "r13", "r14", "r15", "rdi"],
  });
  const rShl32 = checkDirect(shl32, cShl32, sPub);
  assert.equal(rShl32.ok, false);
  if (!rShl32.ok) assert.equal(rShl32.code, "ct-secret-flag-not-erased");

  // 7. `mul cl` with secret al taints ah (`rax:bits[8..15]`) even if al is later cleared with `mov al, 0`
  const mulCl = hexBytes("31 c0 8a 07 b1 03 f6 e1 b0 00 31 d2 29 c9 c3");
  const cMulCl = makeContract({
    bytes: mulCl,
    params: [{ reg: "rdi", name: "p", kind: "ptr", access: "read", regions: ["buf"], span_bytes: { op: "const", value: 1 }, align: 1, nullable: false }],
    returns: [{ reg: "rdx", name: "r", kind: "int", width: 64, signed: false, min: 0, max: 0 }],
    clobbers: ["rax", "rcx", "rdx", "flags"],
    preserves: ["rbx", "rbp", "rsp", "r12", "r13", "r14", "r15", "rdi"],
  });
  const rMulCl = checkDirect(mulCl, cMulCl, sPub);
  assert.equal(rMulCl.ok, false);
  if (!rMulCl.ok) {
    assert.equal(rMulCl.code, "ct-secret-reg-not-erased");
    assert.match(rMulCl.detail, /^rax:bits\[8\.\.15\]$/);
  }

  // 8. `movss xmm0, xmm1` (partial lane-0 merge) with public xmm1 keeps secret xmm0 tainted
  const movssMerge = hexBytes("66 0f 6e 07 66 0f ef c9 f3 0f 10 c1 31 c0 29 c9 c3");
  const cMovss = makeContract({
    bytes: movssMerge,
    profile: "zerolang-simd-v1",
    params: [{ reg: "rdi", name: "p", kind: "ptr", access: "read", regions: ["buf"], span_bytes: { op: "const", value: 4 }, align: 1, nullable: false }],
    returns: [{ reg: "rax", name: "r", kind: "int", width: 64, signed: false, min: 0, max: 0 }],
    clobbers: ["rax", "rcx", "flags"],
    preserves: ["rbx", "rbp", "rsp", "r12", "r13", "r14", "r15", "rdi"],
  });
  const rMovss = checkDirect(movssMerge, cMovss, sPub, SIMD_PROFILE);
  assert.equal(rMovss.ok, false);
  if (!rMovss.ok) {
    assert.equal(rMovss.code, "ct-secret-reg-not-erased");
    assert.match(rMovss.detail, /^zmm0:/);
  }
});

test("erasure: stack frame and red-zone depth mapping via shared frameAccessRange", () => {
  const sPub = {
    schema: "zerolang-spec-v1",
    secrets: { params: [{ name: "p", scope: "pointee" }], erase: {} },
    requires: [],
    ensures: [{ op: "lit", sort: "bool", v: true }],
  };

  // Frame 16B: sub rsp, 16; mov rax, [rdi]; mov [rsp+0], rax; xor eax, eax; mov dword [rsp+0], eax (only 4 of 8 bytes wiped!); add rsp, 16; sub ecx, ecx; ret
  // Depths of qword [rsp+0] at rspOffset=16: hi=16, lo=9 -> [9..16].
  // Dword [rsp+0] wipes hi=16, lo=13 -> [13..16], leaving [9..12] tainted!
  const partialStack = hexBytes("48 83 ec 10 48 8b 07 48 89 04 24 31 c0 89 04 24 48 83 c4 10 29 c9 c3");
  const cPartial = makeContract({
    bytes: partialStack,
    stackBytes: 16,
    params: [{ reg: "rdi", name: "p", kind: "ptr", access: "read", regions: ["buf"], span_bytes: { op: "const", value: 8 }, align: 1, nullable: false }],
    returns: [{ reg: "rax", name: "r", kind: "int", width: 64, signed: false, min: 0, max: 0 }],
    clobbers: ["rax", "rcx", "flags"],
    preserves: ["rbx", "rbp", "rsp", "r12", "r13", "r14", "r15", "rdi"],
  });
  const rPartial = checkDirect(partialStack, cPartial, sPub);
  assert.equal(rPartial.ok, false);
  if (!rPartial.ok) {
    assert.equal(rPartial.code, "ct-secret-stack-not-erased");
    assert.equal(rPartial.detail, "stack_depth:[9..12]");
  }

  // Full 8-byte wipe of [rsp+0] passes
  const fullStack = hexBytes("48 83 ec 10 48 8b 07 48 89 04 24 31 c0 48 89 04 24 48 83 c4 10 29 c9 c3");
  const cFull = makeContract({
    bytes: fullStack,
    stackBytes: 16,
    params: [{ reg: "rdi", name: "p", kind: "ptr", access: "read", regions: ["buf"], span_bytes: { op: "const", value: 8 }, align: 1, nullable: false }],
    returns: [{ reg: "rax", name: "r", kind: "int", width: 64, signed: false, min: 0, max: 0 }],
    clobbers: ["rax", "rcx", "flags"],
    preserves: ["rbx", "rbp", "rsp", "r12", "r13", "r14", "r15", "rdi"],
  });
  const rFull = checkDirect(fullStack, cFull, sPub);
  assert.equal(rFull.ok, true, rFull.ok ? "" : rFull.message);

  // Red zone [rsp - 8] (depths [1..8]): unwiped fails with [1..8], wiped passes
  const rzDirty = hexBytes("48 8b 07 48 89 44 24 f8 31 c0 29 c9 c3");
  const cRzDirty = makeContract({
    bytes: rzDirty,
    profile: "zerolang-leaf-v1",
    params: [{ reg: "rdi", name: "p", kind: "ptr", access: "read", regions: ["buf"], span_bytes: { op: "const", value: 8 }, align: 1, nullable: false }],
    returns: [{ reg: "rax", name: "r", kind: "int", width: 64, signed: false, min: 0, max: 0 }],
    clobbers: ["rax", "rcx", "flags"],
    preserves: ["rbx", "rbp", "rsp", "r12", "r13", "r14", "r15", "rdi"],
  });
  const rRzDirty = checkDirect(rzDirty, cRzDirty, sPub, LEAF_PROFILE);
  assert.equal(rRzDirty.ok, false);
  if (!rRzDirty.ok) {
    assert.equal(rRzDirty.code, "ct-secret-stack-not-erased");
    assert.equal(rRzDirty.detail, "stack_depth:[1..8]");
  }

  const rzClean = hexBytes("48 8b 07 48 89 44 24 f8 31 c0 48 89 44 24 f8 29 c9 c3");
  const cRzClean = makeContract({
    bytes: rzClean,
    profile: "zerolang-leaf-v1",
    params: [{ reg: "rdi", name: "p", kind: "ptr", access: "read", regions: ["buf"], span_bytes: { op: "const", value: 8 }, align: 1, nullable: false }],
    returns: [{ reg: "rax", name: "r", kind: "int", width: 64, signed: false, min: 0, max: 0 }],
    clobbers: ["rax", "rcx", "flags"],
    preserves: ["rbx", "rbp", "rsp", "r12", "r13", "r14", "r15", "rdi"],
  });
  assert.equal(checkDirect(rzClean, cRzClean, sPub, LEAF_PROFILE).ok, true);
});

test("erasure: caller-owned abi.preserves exemption and contract disjoint_pairs aliasing", () => {
  // Value-secret param in preserved rdx, untouched by routine -> exempt
  const presBytes = hexBytes("31 c0 29 c9 c3");
  const presContract = makeContract({
    bytes: presBytes,
    params: [{ reg: "rdx", name: "k", kind: "int", width: 64, signed: false, min: 0, max: 255 }],
    returns: [{ reg: "rax", name: "r", kind: "int", width: 64, signed: false, min: 0, max: 0 }],
    clobbers: ["rax", "rcx", "flags"],
    preserves: ["rbx", "rbp", "rsp", "r12", "r13", "r14", "r15", "rdx"],
  });
  const presSpec = {
    schema: "zerolang-spec-v1",
    secrets: { params: [{ name: "k", scope: "value" }], erase: {} },
    requires: [],
    ensures: [{ op: "lit", sort: "bool", v: true }],
  };
  assert.equal(checkDirect(presBytes, presContract, presSpec).ok, true);

  // Aliasing: load from `pub` (rsi) and branch; `a` (rdi) is secret pointee.
  // Without disjoint_pairs -> refused (`ct-secret-branch`). With disjoint_pairs: [["rdi","rsi"]] -> passes!
  const aliasBytes = hexBytes("0f b6 06 85 c0 75 02 31 c0 29 c9 c3");
  const makeAliasContract = (pairs: [string, string][]) =>
    makeContract({
      bytes: aliasBytes,
      params: [
        { reg: "rdi", name: "a", kind: "ptr", access: "read", regions: ["buf"], span_bytes: { op: "const", value: 1 }, align: 1, nullable: false },
        { reg: "rsi", name: "pub", kind: "ptr", access: "read", regions: ["buf"], span_bytes: { op: "const", value: 1 }, align: 1, nullable: false },
      ],
      returns: [{ reg: "rax", name: "r", kind: "int", width: 64, signed: false, min: 0, max: 255 }],
      clobbers: ["rax", "rcx", "flags"],
      preserves: ["rbx", "rbp", "rsp", "r12", "r13", "r14", "r15", "rdi", "rsi"],
      disjointPairs: pairs,
    });
  const aliasSpec = {
    schema: "zerolang-spec-v1",
    secrets: { params: [{ name: "a", scope: "pointee" }], erase: {} },
    requires: [],
    ensures: [{ op: "lit", sort: "bool", v: true }],
  };
  const rAliased = checkDirect(aliasBytes, makeAliasContract([]), aliasSpec);
  assert.equal(rAliased.ok, false);
  if (!rAliased.ok) assert.equal(rAliased.code, "ct-secret-branch");
  assert.equal(checkDirect(aliasBytes, makeAliasContract([["rdi", "rsi"]]), aliasSpec).ok, true);
});

test("constant-time & erasure: AVX-512 opmask taint propagates on compare-to-mask, masked vpshufb, and kortest", () => {
  const avx512Profile = profileById("zerolang-avx512-v1");
  assert.ok(avx512Profile !== null);
  const makeAvx512Contract = (bytes: readonly number[]) =>
    makeContract({
      bytes,
      profile: "zerolang-avx512-v1",
      params: [{ reg: "rdi", name: "sec", kind: "int", width: 64, signed: false, min: 0, max: 65535 }],
      returns: [{ reg: "rax", name: "r", kind: "int", width: 64, signed: false, min: 0, max: 0 }],
      clobbers: ["rax", "rcx", "flags"],
      preserves: ["rbx", "rbp", "rsp", "r12", "r13", "r14", "r15", "rdi"],
    });
  const secretSpec = {
    schema: "zerolang-spec-v1",
    secrets: { params: [{ name: "sec", scope: "value" }], erase: {} },
    requires: [],
    ensures: [{ op: "lit", sort: "bool", v: true }],
  };
  const checkAvx512 = (bytes: readonly number[], specObj: unknown = secretSpec) => {
    const contractText = makeAvx512Contract(bytes);
    const cParsed = parseJson(contractText);
    assert.equal(cParsed.ok, true);
    if (!cParsed.ok) throw new Error("contract json parse failed");
    const cVal = validateContract(cParsed.value);
    assert.equal(cVal.ok, true, cVal.ok ? "" : JSON.stringify(cVal.errors));
    if (!cVal.ok) throw new Error("contract invalid");
    const sVal = parseAndValidateSpec(JSON.stringify(specObj), contractText);
    assert.equal(sVal.ok, true, sVal.ok ? "" : sVal.message);
    if (!sVal.ok) throw new Error("spec invalid");
    const verified = verifyLeafWithStates(bytes, avx512Profile);
    assert.equal(verified.ok, true, verified.ok ? "" : `${verified.result.code}: ${verified.result.message}`);
    if (!verified.ok) throw new Error("verifyLeaf failed");
    return verifySideChannelX64(
      verified.insns,
      verified.states,
      sVal.spec,
      cVal.value as RoutineContract,
      null,
      avx512Profile,
      "x86_64-doitm-v1",
    );
  };

  // 1. vpcmpeqb k2{k1}, zmm0, zmm0 with secret k1 (from secret edi) and public zmm0:
  //    kmovw k1, edi; vpxord zmm0, zmm0, zmm0; vpcmpeqb k2{k1}, zmm0, zmm0;
  //    kxorw k1, k1, k1; xor eax, eax; sub ecx, ecx; ret
  //    k2 retains secret taint from selector opmask k1 -> must fail erasure check.
  const cmpNoImmLeak = hexBytes(
    "c5 f8 92 cf 62 f1 7d 48 ef c0 62 f1 7d 49 74 d0 c5 f4 47 c9 31 c0 29 c9 c3",
  );
  const rCmpNoImm = checkAvx512(cmpNoImmLeak);
  assert.equal(rCmpNoImm.ok, false, "vpcmpeqb k2{k1} must propagate taint from secret opmask k1 into k2");
  if (!rCmpNoImm.ok) {
    assert.equal(rCmpNoImm.code, "ct-secret-reg-not-erased");
    assert.equal(rCmpNoImm.detail, "k2");
  }

  // 2. vpcmpb k2{k1}, zmm0, zmm0, 0 (imm8 compare-to-mask) followed by branch on k2:
  //    kmovw k1, edi; vpxord zmm0, zmm0, zmm0; vpcmpb k2{k1}, zmm0, zmm0, 0;
  //    kxorw k1, k1, k1; kmovw eax, k2; test eax, eax; jz +0;
  //    kxorw k2, k2, k2; xor eax, eax; sub ecx, ecx; ret
  const cmpImmBranch = hexBytes(
    "c5 f8 92 cf 62 f1 7d 48 ef c0 62 f3 7d 49 3f d0 00 c5 f4 47 c9 c5 f8 93 c2 85 c0 74 00 c5 ec 47 d2 31 c0 29 c9 c3",
  );
  const rCmpImmBranch = checkAvx512(cmpImmBranch);
  assert.equal(rCmpImmBranch.ok, false, "branching on mask derived from secret opmask via vpcmpb must fail closed");
  if (!rCmpImmBranch.ok) assert.equal(rCmpImmBranch.code, "ct-secret-branch");

  // 3. Positive control: erasing k2 via kxorw k2, k2, k2 after vpcmpeqb k2{k1} passes.
  const cmpWiped = hexBytes(
    "c5 f8 92 cf 62 f1 7d 48 ef c0 62 f1 7d 49 74 d0 c5 f4 47 c9 c5 ec 47 d2 31 c0 29 c9 c3",
  );
  const rCmpWiped = checkAvx512(cmpWiped);
  assert.equal(rCmpWiped.ok, true, rCmpWiped.ok ? "" : rCmpWiped.message);

  // 4. Positive control: public opmask k1 + public zmm0 leaves k2 public (passes without wiping k2).
  const cmpPublicMask = hexBytes(
    "31 c0 c5 f8 92 c8 62 f1 7d 48 ef c0 62 f1 7d 49 74 d0 29 c9 c3",
  );
  const rCmpPublic = checkAvx512(cmpPublicMask);
  assert.equal(rCmpPublic.ok, true, rCmpPublic.ok ? "" : rCmpPublic.message);

  // 5. Masked vpshufb zmm1{k1}, zmm0, zmm0 with secret opmask k1 and public zmm0/zmm1 must taint zmm1.
  const shufLeak = hexBytes(
    "c5 f8 92 cf 62 f1 7d 48 ef c0 62 f1 75 48 ef c9 62 f2 7d 49 00 c8 c5 f4 47 c9 31 c0 29 c9 c3",
  );
  const rShuf = checkAvx512(shufLeak);
  assert.equal(rShuf.ok, false, "masked vpshufb zmm1{k1} must propagate taint from secret opmask k1 into zmm1");
  if (!rShuf.ok) {
    assert.equal(rShuf.code, "ct-secret-reg-not-erased");
    assert.match(rShuf.detail, /^zmm1:/);
  }

  // 6. kortestw k1, k2 with secret k1 (dstReg) and public k2 (srcReg) must taint flags and refuse jz.
  const kortestLeak = hexBytes(
    "c5 f8 92 cf c5 ec 47 d2 c5 f8 98 ca 74 00 c5 f4 47 c9 31 c0 29 c9 c3",
  );
  const rKortest = checkAvx512(kortestLeak);
  assert.equal(rKortest.ok, false, "kortestw k1, k2 must read dst mask k1 taint into flags");
  if (!rKortest.ok) assert.equal(rKortest.code, "ct-secret-branch");
});

test("Tier-2 SMT memory erasure VC: --solver none reports pending, full wipe proves, partial wipe refutes", { skip: !HAS_SOLVER && !REQUIRE_Z3 }, () => {
  const dir = mkdtempSync(join(tmpdir(), "zl-sc-tier2-"));
  try {
    // Full 8-byte wipe: xor eax, eax; mov qword [rdi], rax; sub ecx, ecx; ret
    const goodBytes = hexBytes("31 c0 48 89 07 29 c9 c3");
    // Half 4-byte wipe: xor eax, eax; mov dword [rdi], eax; sub ecx, ecx; ret
    const badBytes = hexBytes("31 c0 89 07 29 c9 c3");

    const spec = {
      schema: "zerolang-spec-v1",
      secrets: {
        params: [{ name: "buf", scope: "pointee" }],
        erase: { memory: [{ ptr: "buf", off_bytes: 0, len_bytes: 8 }] },
      },
      requires: [],
      ensures: [{ op: "eq", a: { op: "result", name: "ok" }, b: { op: "lit", sort: "u64", v: 0 } }],
    };
    const makeWipeContract = (bytes: number[]) =>
      makeContract({
        bytes,
        sideEffect: "mem_write",
        params: [{ reg: "rdi", name: "buf", kind: "ptr", access: "readwrite", regions: ["scratch"], span_bytes: { op: "const", value: 8 }, align: 1, nullable: false }],
        returns: [{ reg: "rax", name: "ok", kind: "int", width: 64, signed: false, min: 0, max: 0 }],
        clobbers: ["rax", "rcx", "flags"],
        preserves: ["rbx", "rbp", "rsp", "r12", "r13", "r14", "r15", "rdi"],
      });

    const goodHex = join(dir, "good.hex");
    const goodCon = join(dir, "good.contract.json");
    const badHex = join(dir, "bad.hex");
    const badCon = join(dir, "bad.contract.json");
    const specPath = join(dir, "wipe.spec.json");
    writeFileSync(goodHex, "31 c0 48 89 07 29 c9 c3\n");
    writeFileSync(goodCon, makeWipeContract(goodBytes));
    writeFileSync(badHex, "31 c0 89 07 29 c9 c3\n");
    writeFileSync(badCon, makeWipeContract(badBytes));
    writeFileSync(specPath, JSON.stringify(spec, null, 2));

    // --solver none -> UNPROVED (exit 1) + secret_erasure: "pending"
    const rEmit = runZero(["--experimental=prove", "prove", "--hex", goodHex, "--contract", goodCon, "--spec", specPath, "--solver", "none"]);
    assert.equal(rEmit.status, 1, rEmit.stdout + rEmit.stderr);
    const emitObj = JSON.parse(rEmit.stdout);
    assert.equal(emitObj.ok, false);
    assert.equal(emitObj.verdict, "UNPROVED");
    assert.equal(emitObj.code, "prove-no-solver");
    assert.equal(emitObj.side_channel.secret_erasure, "pending");

    // Full wipe -> PROVED + secret_erasure: "proved"
    const rGood = runZero(["--experimental=prove", "prove", "--hex", goodHex, "--contract", goodCon, "--spec", specPath, "--solver", "auto"]);
    assert.equal(rGood.status, 0, rGood.stdout + rGood.stderr);
    const goodObj = JSON.parse(rGood.stdout);
    assert.equal(goodObj.verdict, "PROVED");
    assert.equal(goodObj.side_channel.secret_erasure, "proved");

    // Half wipe -> REFUTED + secret_erasure: "failed"
    const rBad = runZero(["--experimental=prove", "prove", "--hex", badHex, "--contract", badCon, "--spec", specPath, "--solver", "auto"]);
    assert.equal(rBad.status, 1, rBad.stdout + rBad.stderr);
    const badObj = JSON.parse(rBad.stdout);
    assert.equal(badObj.verdict, "REFUTED");
    assert.equal(badObj.side_channel.secret_erasure, "failed");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("constant-time: memory-form xchg passes on public operands and refuses secret memory or register", () => {
  // xchg dword [rsi], eax (87 06); mov eax, 0 (b8 00 00 00 00); ret (c3)
  // With disjoint public buffer `pub` (rsi) and unrelated secret `a` (rdi): both operands are public -> passes.
  const xchgPub = hexBytes("31 c0 87 06 31 c0 29 c9 c3");
  const makeXchgContract = (bytes: number[], disjointPairs: [string, string][]) =>
    makeContract({
      bytes,
      sideEffect: "mem_write",
      params: [
        { reg: "rdi", name: "a", kind: "ptr", access: "read", regions: ["buf"], span_bytes: { op: "const", value: 4 }, align: 1, nullable: false },
        { reg: "rsi", name: "pub", kind: "ptr", access: "readwrite", regions: ["scratch"], span_bytes: { op: "const", value: 4 }, align: 1, nullable: false },
      ],
      returns: [{ reg: "rax", name: "ok", kind: "int", width: 64, signed: false, min: 0, max: 0 }],
      clobbers: ["rax", "rcx", "flags"],
      preserves: ["rbx", "rbp", "rsp", "r12", "r13", "r14", "r15", "rdi", "rsi"],
      disjointPairs,
    });
  const xchgSpec = {
    schema: "zerolang-spec-v1",
    secrets: { params: [{ name: "a", scope: "pointee" }], erase: {} },
    requires: [],
    ensures: [{ op: "lit", sort: "bool", v: true }],
  };

  // Positive: both [rsi] and eax are public (rdi and rsi disjoint) -> passes
  const rOk = checkDirect(xchgPub, makeXchgContract(xchgPub, [["rdi", "rsi"]]), xchgSpec);
  assert.equal(rOk.ok, true, rOk.ok ? "" : rOk.message);

  // Negative 1: secret in memory [rsi] (no disjoint_pairs so [rsi] may alias secret `a`) -> ct-secret-var-latency
  const rSecMem = checkDirect(xchgPub, makeXchgContract(xchgPub, []), xchgSpec);
  assert.equal(rSecMem.ok, false);
  if (!rSecMem.ok) assert.equal(rSecMem.code, "ct-secret-var-latency");

  // Negative 2: secret in register eax (mov eax, dword [rdi]; xchg dword [rsi], eax; xor eax, eax; sub ecx, ecx; ret)
  const xchgSecReg = hexBytes("8b 07 87 06 31 c0 29 c9 c3");
  const rSecReg = checkDirect(xchgSecReg, makeXchgContract(xchgSecReg, [["rdi", "rsi"]]), xchgSpec);
  assert.equal(rSecReg.ok, false);
  if (!rSecReg.ok) assert.equal(rSecReg.code, "ct-secret-var-latency");
});

test("security regression: huge declared fixed span (near 4 GiB) checks coarse return coverage without huge allocation", () => {
  const HUGE_SPAN = 0xffff_ffff; // 4,294,967,295 bytes (~4 GiB)
  // Minimal routine: xor eax, eax; ret (buf is readwrite secret pointee, coarse region stays tainted)
  const bytes = hexBytes("31 c0 29 c9 c3");
  const contract = makeContract({
    bytes,
    sideEffect: "mem_write",
    params: [
      {
        reg: "rdi",
        name: "buf",
        kind: "ptr",
        access: "readwrite",
        regions: ["scratch"],
        span_bytes: { op: "const", value: HUGE_SPAN },
        align: 1,
        nullable: false,
      },
    ],
    returns: [{ reg: "rax", name: "ok", kind: "int", width: 64, signed: false, min: 0, max: 0 }],
    clobbers: ["rax", "rcx", "flags"],
    preserves: ["rbx", "rbp", "rsp", "r12", "r13", "r14", "r15", "rdi"],
  });

  // 1. Failing case: 1-byte gap at 0x7fff_ffff -> must fail quickly with ct-secret-mem-not-erased
  const t0 = Date.now();
  const gapSpec = {
    schema: "zerolang-spec-v1",
    secrets: {
      params: [{ name: "buf", scope: "pointee" }],
      outputs: [{ ptr: "buf", off_bytes: 0, len_bytes: 0x7fff_ffff, classification: "secret" }],
      erase: { memory: [{ ptr: "buf", off_bytes: 0x8000_0000, len_bytes: 0x7fff_ffff }] },
    },
    requires: [],
    ensures: [{ op: "lit", sort: "bool", v: true }],
  };
  const rGap = checkDirect(bytes, contract, gapSpec);
  assert.equal(rGap.ok, false);
  if (!rGap.ok) assert.equal(rGap.code, "ct-secret-mem-not-erased");

  // 2. Passing case: two contiguous spans (outputs + erase.memory) cover [0, 0xffff_ffff) completely
  const fullSpec = {
    schema: "zerolang-spec-v1",
    secrets: {
      params: [{ name: "buf", scope: "pointee" }],
      outputs: [{ ptr: "buf", off_bytes: 0x8000_0000, len_bytes: 0x7fff_ffff, classification: "secret" }],
      erase: { memory: [{ ptr: "buf", off_bytes: 0, len_bytes: 0x8000_0000 }] },
    },
    requires: [],
    ensures: [{ op: "lit", sort: "bool", v: true }],
  };
  const rFull = checkDirect(bytes, contract, fullSpec);
  assert.equal(rFull.ok, true, rFull.ok ? "" : rFull.message);
  assert.equal(Date.now() - t0 < 5000, true, "huge-span coverage check must run in constant time and memory");
});

test("erasure: read-only secret pointee overlapping a writable param propagates entry taint across allowed aliases", () => {
  // Minimal routine: xor eax, eax; ret. Touches neither `sec` (rdi, read-only) nor `out` (rsi, writable).
  const bytes = hexBytes("31 c0 c3");
  const makeOverlapContract = (disjointPairs: [string, string][]) =>
    makeContract({
      bytes,
      sideEffect: "mem_write",
      disjointPairs,
      params: [
        {
          reg: "rdi",
          name: "sec",
          kind: "ptr",
          access: "read",
          regions: ["scratch"],
          span_bytes: { op: "const", value: 16 },
          align: 1,
          nullable: false,
        },
        {
          reg: "rsi",
          name: "out",
          kind: "ptr",
          access: "readwrite",
          regions: ["scratch"],
          span_bytes: { op: "const", value: 16 },
          align: 1,
          nullable: false,
        },
      ],
      returns: [{ reg: "rax", name: "ok", kind: "int", width: 64, signed: false, min: 0, max: 0 }],
      clobbers: ["rax", "flags"],
      preserves: ["rbx", "rbp", "rsp", "r12", "r13", "r14", "r15", "rdi", "rsi"],
    });

  const spec = {
    schema: "zerolang-spec-v1",
    secrets: {
      params: [{ name: "sec", scope: "pointee" }],
      outputs: [],
      erase: { memory: [] },
    },
    requires: [],
    ensures: [{ op: "lit", sort: "bool", v: true }],
  };

  // Without disjoint_pairs, `out` may overlap read-only secret `sec`, so returning without erasing `out` must fail.
  const rOverlap = checkDirect(bytes, makeOverlapContract([]), spec);
  assert.equal(rOverlap.ok, false, "writable alias of read-only secret must not pass erasure unchecked");
  if (!rOverlap.ok) assert.equal(rOverlap.code, "ct-secret-mem-not-erased");

  // Declaring `sec` and `out` disjoint keeps `out` clean and allows the proof.
  const rDisjoint = checkDirect(bytes, makeOverlapContract([["rdi", "rsi"]]), spec);
  assert.equal(rDisjoint.ok, true, rDisjoint.ok ? "" : rDisjoint.message);
});

test("security regression: lazy COW taint buffers stay bounded on large module-profile inputs and enforce aggregate byte budget", () => {
  // 1. Small valid module-profile routine with 6x 4096-byte fixed-span pointer params and 4096 NOPs:
  //    previously allocated 4096 * (4224 + 6*4096) ~= 118 MiB up front (and ~1.8 GiB at 65 KiB);
  //    with lazy COW buffers, finishes rapidly within a tight RSS delta.
  const nNops = 4096;
  const nopBytes = new Array<number>(nNops + 3);
  for (let i = 0; i < nNops; i++) nopBytes[i] = 0x90;
  nopBytes[nNops] = 0x31; nopBytes[nNops + 1] = 0xc0; nopBytes[nNops + 2] = 0xc3; // xor eax, eax; ret
  const ptrRegs = ["rdi", "rsi", "rdx", "rcx", "r8", "r9"] as const;
  const params = ptrRegs.map((reg, i) => ({
    reg,
    name: "p" + String(i),
    kind: "ptr",
    access: "readwrite",
    regions: ["scratch"],
    span_bytes: { op: "const", value: 4096 },
    align: 1,
    nullable: false,
  }));
  const contractJson = makeContract({
    bytes: nopBytes,
    profile: "zerolang-module-v1",
    sideEffect: "mem_write",
    disjointPairs: [
      ["rdi", "rsi"],
      ["rdi", "rdx"],
      ["rdi", "rcx"],
      ["rdi", "r8"],
      ["rdi", "r9"],
    ],
    params,
    returns: [{ reg: "rax", name: "ok", kind: "int", width: 64, signed: false, min: 0, max: 0 }],
    clobbers: ["rax", "flags"],
    preserves: ["rbx", "rbp", "rsp", "r12", "r13", "r14", "r15", "rdi", "rsi", "rdx", "rcx", "r8", "r9"],
  });
  const specObj = {
    schema: "zerolang-spec-v1",
    secrets: {
      params: [{ name: "p0", scope: "pointee" }],
      outputs: [{ ptr: "p0", off_bytes: 0, len_bytes: 4096, classification: "secret" }],
      erase: { memory: [] },
    },
    requires: [],
    ensures: [{ op: "lit", sort: "bool", v: true }],
  };
  const parsedContract = parseJson(contractJson);
  assert.equal(parsedContract.ok, true);
  if (!parsedContract.ok) return;
  const valContract = validateContract(parsedContract.value);
  assert.equal(valContract.ok, true);
  if (!valContract.ok) return;
  const contract = valContract.value;
  const moduleProfile = profileById("zerolang-module-v1")!;

  const t0 = Date.now();
  const verified = verifyLeafWithStates(nopBytes, moduleProfile, null, contract);
  assert.equal(verified.ok, true, verified.ok ? "" : verified.result.message);
  if (!verified.ok) return;
  const parsedSpec = parseAndValidateSpec(JSON.stringify(specObj), contractJson);
  assert.equal(parsedSpec.ok, true);
  if (!parsedSpec.ok) return;

  // Sample RSS after the existing verifier has run: the ceiling below bounds the taint analysis,
  // not the ordinary verifier's allocations, which are not this test's subject.
  global.gc?.();
  const rssBefore = process.memoryUsage().rss;
  const okRes = verifySideChannelX64(
    verified.insns,
    verified.states,
    parsedSpec.spec,
    contract,
    null,
    moduleProfile,
    "x86_64-doitm-v1",
  );
  assert.equal(okRes.ok, true, okRes.ok ? "" : okRes.message);
  const rssDelta = process.memoryUsage().rss - rssBefore;
  assert.ok(Date.now() - t0 < 5000, "4096-nop module check must complete rapidly");
  assert.ok(rssDelta < 64 * 1024 * 1024, `RSS grew by ${String(rssDelta)} bytes (expected < 64 MiB)`);

  // 2. Pre-allocation aggregate byte budget fails closed with `ct-analysis-budget` before exceeding cap!
  const capped = verifySideChannelX64(
    verified.insns,
    verified.states,
    parsedSpec.spec,
    contract,
    null,
    moduleProfile,
    "x86_64-doitm-v1",
    4096, // tight 4 KiB budget -> must refuse fail-closed before allocating past 4 KiB
  );
  assert.equal(capped.ok, false);
  if (!capped.ok) {
    assert.equal(capped.code, "ct-analysis-budget");
    assert.equal(capped.violatedInvariant, "taint-memory");
  }
});

test("security regression: a secret opmask on a RIP-relative rodata load is refused, public and unmasked ones prove", () => {
  // The masked load reads pinned constant data, which the address check exempts, but the mask
  // itself carries the secret: the opmask check must run before that exemption.
  const dispTarget = 0x40; // rodata base for a 0x24-byte routine with 64-byte alignment
  const insnEnd = 0x14; // end of the EVEX vpcmpeqb below
  const disp = dispTarget - insnEnd;
  const bytes = [
    0x48, 0x83, 0xfe, 0x40, // cmp rsi, 64
    0x72, 0x1b, // jb 0x21 (.done)
    0xc5, 0xf8, 0x92, 0xca, // kmovw k1, edx
    0x62, 0xf1, 0x7d, 0x49, 0x74, 0x15, // vpcmpeqb k2{k1}, zmm0 | zmm0, [rip+disp32]
    disp & 0xff, (disp >>> 8) & 0xff, (disp >>> 16) & 0xff, (disp >>> 24) & 0xff,
    0xc5, 0xf8, 0x93, 0xc2, // kmovw eax, k2
    0xc5, 0xf4, 0x47, 0xc9, // kxorw k1, k1, k1
    0xc5, 0xec, 0x47, 0xd2, // kxorw k2, k2, k2
    0xc3, // ret
    0x31, 0xc0, // xor eax, eax
    0xc3, // ret
  ];
  assert.equal(insnEnd, 0x14);
  assert.equal(bytes.length, 0x24);
  const contractJson = makeContract({
    bytes,
    profile: "zerolang-avx512-v1",
    sideEffect: "pure",
    rodata: { bytes: 64, align: 64 },
    params: [
      { reg: "rdi", name: "buf", kind: "ptr", access: "read", regions: ["scratch"], span_bytes: { op: "param", reg: "rsi" }, align: 1, nullable: false },
      { reg: "rsi", name: "len", kind: "int", width: 64, signed: false, min: 0, max: 4096 },
      { reg: "rdx", name: "mask", kind: "int", width: 64, signed: false, min: 0, max: 65535 },
    ],
    returns: [],
    clobbers: ["rax", "flags", "k1", "k2"],
    preserves: ["rbx", "rbp", "rsp", "r12", "r13", "r14", "r15", "rdi", "rsi", "rdx"],
  });
  const avx512Profile = profileById("zerolang-avx512-v1")!;
  const cParsed = parseJson(contractJson);
  assert.equal(cParsed.ok, true);
  if (!cParsed.ok) return;
  const cVal = validateContract(cParsed.value);
  assert.equal(cVal.ok, true, cVal.ok ? "" : JSON.stringify(cVal.errors));
  if (!cVal.ok) return;
  const verified = verifyLeafWithStates(bytes, avx512Profile, null, cVal.value);
  assert.equal(verified.ok, true, verified.ok ? "" : `${verified.result.code}: ${verified.result.message}`);
  if (!verified.ok) return;

  const secretMaskSpec = parseAndValidateSpec(
    JSON.stringify({
      schema: "zerolang-spec-v1",
      secrets: {
        params: [{ name: "mask", scope: "value" }],
        returns: [],
        erase: { memory: [] },
      },
      requires: [],
      ensures: [{ op: "lit", sort: "bool", v: true }],
    }),
    contractJson,
  );
  assert.equal(secretMaskSpec.ok, true, secretMaskSpec.ok ? "" : secretMaskSpec.message);
  if (!secretMaskSpec.ok) return;
  const refused = verifySideChannelX64(verified.insns, verified.states, secretMaskSpec.spec, cVal.value, null, avx512Profile);
  assert.equal(refused.ok, false, "a secret opmask on a RIP-relative rodata load must be refused");
  if (!refused.ok) {
    assert.equal(refused.code, "ct-secret-mem-addr");
    assert.equal(refused.detail, "opmask:k1");
  }

  const publicMaskSpec = parseAndValidateSpec(
    JSON.stringify({
      schema: "zerolang-spec-v1",
      secrets: {
        params: [{ name: "buf", scope: "pointee" }],
        returns: [],
        erase: { memory: [] },
      },
      requires: [],
      ensures: [{ op: "lit", sort: "bool", v: true }],
    }),
    contractJson,
  );
  assert.equal(publicMaskSpec.ok, true, publicMaskSpec.ok ? "" : publicMaskSpec.message);
  if (!publicMaskSpec.ok) return;
  const proved = verifySideChannelX64(verified.insns, verified.states, publicMaskSpec.spec, cVal.value, null, avx512Profile);
  assert.equal(proved.ok, true, proved.ok ? "" : `${proved.code}: ${proved.message}`);
});

test("security regression: AVX-512 masked memory access with secret opmask k1 is refused while public opmask proves", () => {
  // Routine:
  //   0x00: 48 83 fe 40          cmp rsi, 64
  //   0x04: 72 19                jb 0x1f (.done)
  //   0x06: c5 f8 92 ca          kmovw k1, edx
  //   0x0a: 62 f1 7d 48 ef c0    vpxord zmm0, zmm0, zmm0
  //   0x10: 62 f1 7d 49 74 17    vpcmpeqb k2{k1}, zmm0, [rdi]  <-- masked 64-byte memory compare using opmask k1!
  //   0x16: c5 f8 93 c2          kmovw eax, k2
  //   0x1a: c5 f4 47 c9          kxorw k1, k1, k1
  //   0x1e: c5 ec 47 d2          kxorw k2, k2, k2
  //   0x22: c3                   ret
  //   0x23 (.done): 31 c0 c3     xor eax, eax; ret
  const bytes = [
    0x48, 0x83, 0xfe, 0x40,                   // cmp rsi, 64
    0x72, 0x1d,                               // jb +0x1d (0x06 + 0x1d = 0x23)
    0xc5, 0xf8, 0x92, 0xca,                   // kmovw k1, edx
    0x62, 0xf1, 0x7d, 0x48, 0xef, 0xc0,       // vpxord zmm0, zmm0, zmm0
    0x62, 0xf1, 0x7d, 0x49, 0x74, 0x17,       // vpcmpeqb k2{k1}, zmm0, [rdi]
    0xc5, 0xf8, 0x93, 0xc2,                   // kmovw eax, k2
    0xc5, 0xf4, 0x47, 0xc9,                   // kxorw k1, k1, k1
    0xc5, 0xec, 0x47, 0xd2,                   // kxorw k2, k2, k2
    0xc3,                                     // ret
    0x31, 0xc0,                               // xor eax, eax
    0xc3,                                     // ret
  ];
  const contractJson = makeContract({
    bytes,
    profile: "zerolang-avx512-v1",
    sideEffect: "pure",
    params: [
      {
        reg: "rdi",
        name: "buf",
        kind: "ptr",
        access: "read",
        regions: ["scratch"],
        span_bytes: { op: "param", reg: "rsi" },
        align: 1,
        nullable: false,
      },
      { reg: "rsi", name: "len", kind: "int", width: 64, signed: false, min: 0, max: 4096 },
      { reg: "rdx", name: "mask", kind: "int", width: 64, signed: false, min: 0, max: 65535 },
    ],
    returns: [{ reg: "rax", name: "eqmask", kind: "int", width: 64, signed: false, min: 0, max: 65535 }],
    clobbers: ["rax", "flags"],
    preserves: ["rbx", "rbp", "rsp", "r12", "r13", "r14", "r15", "rdi", "rsi", "rdx"],
  });
  const avx512Profile = profileById("zerolang-avx512-v1")!;
  const cParsed = parseJson(contractJson);
  assert.equal(cParsed.ok, true);
  if (!cParsed.ok) return;
  const cVal = validateContract(cParsed.value);
  assert.equal(cVal.ok, true, cVal.ok ? "" : JSON.stringify(cVal.errors));
  if (!cVal.ok) return;
  const verified = verifyLeafWithStates(bytes, avx512Profile);
  assert.equal(verified.ok, true, verified.ok ? "" : `${verified.result.code}: ${verified.result.message}`);
  if (!verified.ok) return;

  // 1. Secret mask (`mask` is secret value -> k1 is secret -> vpcmpeqb k2{k1}, zmm0, [rdi] MUST fail!)
  const secretMaskSpec = parseAndValidateSpec(
    JSON.stringify({
      schema: "zerolang-spec-v1",
      secrets: {
        params: [{ name: "mask", scope: "value" }],
        returns: [{ name: "eqmask", classification: "declassified", reason: "test" }],
        erase: { memory: [] },
      },
      requires: [],
      ensures: [{ op: "lit", sort: "bool", v: true }],
    }),
    contractJson,
  );
  assert.equal(secretMaskSpec.ok, true, secretMaskSpec.ok ? "" : secretMaskSpec.message);
  if (!secretMaskSpec.ok) return;
  const rSecret = verifySideChannelX64(
    verified.insns,
    verified.states,
    secretMaskSpec.spec,
    cVal.value,
    null,
    avx512Profile,
  );
  assert.equal(rSecret.ok, false, "secret opmask k1 on masked memory compare must be refused");
  if (!rSecret.ok) {
    assert.equal(rSecret.code, "ct-secret-mem-addr");
    assert.equal(rSecret.detail, "opmask:k1");
  }

  // 2. Public mask (`buf` pointee is secret, `mask` is public -> k1 is public -> MUST prove constant-time!)
  const publicMaskSpec = parseAndValidateSpec(
    JSON.stringify({
      schema: "zerolang-spec-v1",
      secrets: {
        params: [{ name: "buf", scope: "pointee" }],
        returns: [{ name: "eqmask", classification: "declassified", reason: "public mask compare" }],
        erase: { memory: [] },
      },
      requires: [],
      ensures: [{ op: "lit", sort: "bool", v: true }],
    }),
    contractJson,
  );
  assert.equal(publicMaskSpec.ok, true, publicMaskSpec.ok ? "" : publicMaskSpec.message);
  if (!publicMaskSpec.ok) return;
  const rPublic = verifySideChannelX64(
    verified.insns,
    verified.states,
    publicMaskSpec.spec,
    cVal.value,
    null,
    avx512Profile,
  );
  assert.equal(rPublic.ok, true, rPublic.ok ? "" : `public opmask should prove: ${rPublic.code}: ${rPublic.message}`);
});

test("x86_64-doitm-v2 proves bswap constant-time while doitm-v1 stays frozen and unknown models fail closed", () => {
  // Secret 64-bit value in rdi -> `mov rax, rdi; bswap rax; xor edi, edi; ret`
  const bytes = [0x48, 0x89, 0xf8, 0x48, 0x0f, 0xc8, 0x31, 0xff, 0xc3];
  const contractJson = makeContract({
    bytes,
    profile: "zerolang-func-v3",
    sideEffect: "pure",
    params: [{ reg: "rdi", name: "x", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_u64" }],
    returns: [{ reg: "rax", name: "out", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_u64" }],
    clobbers: ["rax", "rdi", "flags"],
    preserves: ["rbx", "rbp", "r12", "r13", "r14", "r15"],
  });
  const cParsed = parseJson(contractJson);
  assert.equal(cParsed.ok, true);
  if (!cParsed.ok) return;
  const cVal = validateContract(cParsed.value);
  assert.equal(cVal.ok, true, cVal.ok ? "" : JSON.stringify(cVal.errors));
  if (!cVal.ok) return;

  const verified = verifyLeafWithStates(bytes, FUNC_V3_PROFILE, null, cVal.value);
  assert.equal(verified.ok, true, verified.result.message);
  if (!verified.ok) return;

  const specRes = parseAndValidateSpec(
    JSON.stringify({
      schema: "zerolang-spec-v1",
      secrets: {
        params: [{ name: "x", scope: "value" }],
        returns: [{ name: "out", classification: "declassified", reason: "byte-swapped ciphertext output" }],
        erase: { memory: [] },
      },
      requires: [],
      ensures: [{ op: "lit", sort: "bool", v: true }],
    }),
    contractJson,
  );
  assert.equal(specRes.ok, true, specRes.ok ? "" : specRes.message);
  if (!specRes.ok) return;

  // Frozen v1 models refuse `bswap` (absent from doitm-v1 / no-mul-v1).
  const v1Res = verifySideChannelX64(verified.insns, verified.states, specRes.spec, cVal.value, null, FUNC_V3_PROFILE, "x86_64-doitm-v1");
  assert.equal(v1Res.ok, false);
  if (!v1Res.ok) assert.equal(v1Res.code, "ct-unclassified-insn");

  // `x86_64-doitm-v2` (Intel ID 768547, rev 2026-02-23) proves secret `bswap` constant-time
  // when the return is explicitly declassified, AND preserves secret taint through `bswap` so
  // a public return fails closed with `ct-secret-return-leak` (both 64-bit and 32-bit forms).
  const v2Res = verifySideChannelX64(verified.insns, verified.states, specRes.spec, cVal.value, null, FUNC_V3_PROFILE, "x86_64-doitm-v2");
  assert.equal(v2Res.ok, true, v2Res.ok ? "" : `${v2Res.code}: ${v2Res.message}`);
  if (v2Res.ok) {
    assert.equal(v2Res.model, "x86_64-doitm-v2");
    assert.equal(v2Res.doitmListRevision, X64_DOITM_V2_LIST_REVISION);
    assert.notEqual(v2Res.latencyTableSha256, latencyTableSha256("x86_64-doitm-v1"));
  }

  const publicRetSpecRes = parseAndValidateSpec(
    JSON.stringify({
      schema: "zerolang-spec-v1",
      secrets: {
        params: [{ name: "x", scope: "value" }],
        returns: [{ name: "out", classification: "public" }],
        erase: { memory: [] },
      },
      requires: [],
      ensures: [{ op: "lit", sort: "bool", v: true }],
    }),
    contractJson,
  );
  assert.equal(publicRetSpecRes.ok, true, publicRetSpecRes.ok ? "" : publicRetSpecRes.message);
  if (!publicRetSpecRes.ok) return;
  const leak64 = verifySideChannelX64(verified.insns, verified.states, publicRetSpecRes.spec, cVal.value, null, FUNC_V3_PROFILE, "x86_64-doitm-v2");
  assert.equal(leak64.ok, false, "64-bit bswap must preserve secret taint and refuse public return");
  if (!leak64.ok) assert.equal(leak64.code, "ct-secret-return-leak");

  // 32-bit `mov eax, edi; bswap eax; xor edi, edi; ret` must also preserve secret taint.
  const bytes32 = [0x89, 0xf8, 0x0f, 0xc8, 0x31, 0xff, 0xc3];
  const contract32Json = makeContract({
    bytes: bytes32,
    profile: "zerolang-func-v3",
    sideEffect: "pure",
    params: [{ reg: "rdi", name: "x", kind: "int", width: 32, signed: false, min: 0, max: "profile.max_tracked" }],
    returns: [{ reg: "rax", name: "out", kind: "int", width: 32, signed: false, min: 0, max: "profile.max_tracked" }],
    clobbers: ["rax", "rdi", "flags"],
    preserves: ["rbx", "rbp", "r12", "r13", "r14", "r15"],
  });
  const c32Parsed = parseJson(contract32Json);
  assert.equal(c32Parsed.ok, true);
  if (!c32Parsed.ok) return;
  const c32Val = validateContract(c32Parsed.value);
  assert.equal(c32Val.ok, true);
  if (!c32Val.ok) return;
  const v32 = verifyLeafWithStates(bytes32, FUNC_V3_PROFILE, null, c32Val.value);
  assert.equal(v32.ok, true, v32.result.message);
  if (!v32.ok) return;
  const pubSpec32 = parseAndValidateSpec(
    JSON.stringify({
      schema: "zerolang-spec-v1",
      secrets: {
        params: [{ name: "x", scope: "value" }],
        returns: [{ name: "out", classification: "public" }],
        erase: { memory: [] },
      },
      requires: [],
      ensures: [{ op: "lit", sort: "bool", v: true }],
    }),
    contract32Json,
  );
  assert.equal(pubSpec32.ok, true);
  if (!pubSpec32.ok) return;
  const leak32 = verifySideChannelX64(v32.insns, v32.states, pubSpec32.spec, c32Val.value, null, FUNC_V3_PROFILE, "x86_64-doitm-v2");
  assert.equal(leak32.ok, false, "32-bit bswap must preserve secret taint and refuse public return");
  if (!leak32.ok) assert.equal(leak32.code, "ct-secret-return-leak");

  // Spot-check Intel ID 768547 classifications: DOIT ops are fixed_all/fixed_public_ctrl; non-DOIT ops stay variable.
  const mk = (opClass: string, opName: string, isMem: boolean = false) =>
    ({
      ...verified.insns![1]!,
      opClass,
      opName,
      memAccess: isMem ? [{ kind: "read" as const, base: "rdi", index: null, scale: 1, disp: 0, width: 8, ripRelative: false }] : [],
    });
  assert.equal(lookupX64Latency(mk("adc", "adc"), "x86_64-doitm-v2"), "fixed_all");
  assert.equal(lookupX64Latency(mk("adc", "adc"), "x86_64-doitm-v1"), null);
  assert.equal(lookupX64Latency(mk("sbb", "sbb"), "x86_64-doitm-v2"), "fixed_all");
  assert.equal(lookupX64Latency(mk("sbb", "sbb"), "x86_64-doitm-v1"), null);
  assert.equal(lookupX64Latency(mk("adx", "adcx"), "x86_64-doitm-v2"), "fixed_all");
  assert.equal(lookupX64Latency(mk("bmi", "mulx"), "x86_64-doitm-v2"), "fixed_all");
  assert.equal(lookupX64Latency(mk("bmi", "rorx"), "x86_64-doitm-v2"), "fixed_all");
  assert.equal(lookupX64Latency(mk("bmi", "shrx"), "x86_64-doitm-v2"), "fixed_public_ctrl");
  assert.equal(lookupX64Latency(mk("bmi", "sarx"), "x86_64-doitm-v2"), "variable");
  assert.equal(lookupX64Latency(mk("bmi", "pdep"), "x86_64-doitm-v2"), "variable");
  assert.equal(lookupX64Latency(mk("bmi", "pext"), "x86_64-doitm-v2"), "variable");
  assert.equal(lookupX64Latency(mk("bittest", "bt", false), "x86_64-doitm-v2"), "fixed_all");
  assert.equal(lookupX64Latency(mk("bittest", "bt", true), "x86_64-doitm-v2"), "variable");
  assert.equal(lookupX64Latency(mk("crypto", "aesenc"), "x86_64-doitm-v2"), "fixed_all");
  assert.equal(lookupX64Latency(mk("crypto", "pclmulqdq"), "x86_64-doitm-v2"), "fixed_all");
  assert.equal(lookupX64Latency(mk("crypto", "sha256rnds2"), "x86_64-doitm-v2"), "fixed_all");
  // Intel DOIT (Document ID 768547, rev 2026-02-23) does NOT list bitscan/popcnt; they stay variable in both v1 and v2.
  for (const [cls, op] of [
    ["bitscan", "bsf"],
    ["bitscan", "bsr"],
    ["bitscan", "lzcnt"],
    ["bitscan", "tzcnt"],
    ["popcnt", "popcnt"],
  ] as const) {
    assert.equal(lookupX64Latency(mk(cls, op), "x86_64-doitm-v1"), "variable", `${op} must stay variable under x86_64-doitm-v1`);
    assert.equal(lookupX64Latency(mk(cls, op), "x86_64-doitm-v2"), "variable", `${op} must stay variable under x86_64-doitm-v2`);
  }

  // Exhaustive dispatch fails closed on wrong-arch or unknown models (no silent fallback to no-mul).
  const badModel = "aarch64-dit-v1" as CtModelId;
  assert.throws(() => lookupX64Latency(verified.insns![1]!, badModel));
  assert.throws(() => assumedCpuFeatureForModel(badModel));
  assert.throws(() => doitmListRevisionForModel(badModel));
  assert.throws(() => latencyTableSha256(badModel));
});

test("x86-64 adc/sbb and register-only bt/bts/btr/btc under x86_64-doitm-v2: CF taint, sbb self-non-clear, and bt upper-32 preservation", () => {
  const hex = (s: string): number[] => s.trim().split(/\s+/).map((x) => parseInt(x, 16));
  const runFuncV3Ct = (
    codeHex: string,
    retClass: "public" | "secret",
    model: CtModelId,
  ) => {
    const bytes = hex(codeHex);
    const ver = verifyLeafWithStates(bytes, FUNC_V3_PROFILE);
    assert.equal(ver.ok, true, ver.result.code + ": " + ver.result.message);
    if (!ver.ok) throw new Error("unreachable");
    const cJson = makeContract({
      bytes,
      profile: "zerolang-func-v3",
      sideEffect: "pure",
      params: [
        { reg: "rdi", name: "sec", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_input_bytes" },
        { reg: "rsi", name: "pub", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_input_bytes" },
      ],
      returns: [{ reg: "rax", name: "r", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_tracked" }],
      clobbers: ["rax", "rcx", "rdx", "rdi", "rsi", "flags"],
      preserves: ["rbx", "rbp", "rsp", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"],
    });
    const parsedC = parseJson(cJson);
    assert.equal(parsedC.ok, true);
    if (!parsedC.ok) throw new Error("unreachable");
    const cVal = validateContract(parsedC.value);
    assert.equal(cVal.ok, true, cVal.ok ? "" : JSON.stringify(cVal.errors));
    if (!cVal.ok) throw new Error("unreachable");
    const sp = parseAndValidateSpec(
      JSON.stringify({
        schema: "zerolang-spec-v1",
        secrets: {
          params: [{ name: "sec", scope: "value" }],
          returns: [{ name: "r", classification: retClass }],
          erase: {},
        },
        requires: [],
        ensures: [{ op: "lit", sort: "bool", v: true }],
      }),
      cJson,
    );
    assert.equal(sp.ok, true, sp.ok ? "" : sp.message);
    if (!sp.ok) throw new Error("unreachable");
    return verifySideChannelX64(ver.insns, ver.states, sp.spec, cVal.value, null, FUNC_V3_PROFILE, model);
  };

  // 1. Positive: `mov rax, rsi; add rdi, rsi; adc rax, rsi; xor edi, edi; sub edx, edx; ret`
  //    Passes under `x86_64-doitm-v2` (secret return), stays refused under frozen `doitm-v1` and `no-mul-v1`!
  const adcGoodHex = "48 89 f0 48 01 f7 48 11 f0 31 ff 29 d2 c3";
  const okV2 = runFuncV3Ct(adcGoodHex, "secret", "x86_64-doitm-v2");
  assert.equal(okV2.ok, true, okV2.ok ? "" : `${okV2.code}: ${okV2.message}`);
  const badV1 = runFuncV3Ct(adcGoodHex, "secret", "x86_64-doitm-v1");
  assert.equal(badV1.ok, false);
  if (!badV1.ok) assert.equal(badV1.code, "ct-unclassified-insn");
  const badNoMul = runFuncV3Ct(adcGoodHex, "secret", "x86_64-no-mul-v1");
  assert.equal(badNoMul.ok, false);
  if (!badNoMul.ok) assert.equal(badNoMul.code, "ct-unclassified-insn");

  // 2. Negative (CF carry-in secret leak): `xor eax, eax; add rdi, rsi; adc rax, 0; xor edi, edi; sub edx, edx; ret`
  const cfLeak = runFuncV3Ct("31 c0 48 01 f7 48 83 d0 00 31 ff 29 d2 c3", "public", "x86_64-doitm-v2");
  assert.equal(cfLeak.ok, false, "adc must propagate secret CF taint into public return rax");
  if (!cfLeak.ok) assert.equal(cfLeak.code, "ct-secret-return-leak");

  // 3. Negative (`sbb rax, rax` is NOT self-clear because it reads CF!):
  const sbbSelfLeak = runFuncV3Ct("48 01 f7 48 19 c0 31 ff 29 d2 c3", "public", "x86_64-doitm-v2");
  assert.equal(sbbSelfLeak.ok, false, "sbb rax, rax must NOT clear secret CF taint");
  if (!sbbSelfLeak.ok) assert.equal(sbbSelfLeak.code, "ct-secret-return-leak");

  // 4. Negative (`bt` secret bit into `jc` branch): `bt rdi, rsi; jc +5; xor eax, eax; ret; mov eax, 1; ret`
  const btBranch = runFuncV3Ct("48 0f a3 f7 72 03 31 c0 c3 b8 01 00 00 00 c3", "public", "x86_64-doitm-v2");
  assert.equal(btBranch.ok, false, "bt on secret operand followed by jc must fail with ct-secret-branch");
  if (!btBranch.ok) assert.equal(btBranch.code, "ct-secret-branch");

  // 5. Negative (`bt eax, 0` MUST NOT zero upper-32 secret taint in `rax` because `bt` does not write dstReg!):
  //    `mov rax, rdi; xor edi, edi; bt eax, 0; sub edx, edx; ret` (public return rax -> MUST FAIL!)
  const btUpperLeak = runFuncV3Ct("48 89 f8 31 ff 0f ba e0 00 29 d2 c3", "public", "x86_64-doitm-v2");
  assert.equal(btUpperLeak.ok, false, "bt eax, 0 must NOT clear secret taint in rax");
  if (!btUpperLeak.ok) assert.equal(btUpperLeak.code, "ct-secret-return-leak");

  // 6. Positive: register-only `bts`/`btr`/`btc` with secret operands and secret return passes under `x86_64-doitm-v2`!
  const btModifyOk = runFuncV3Ct("48 89 f8 48 0f ab f0 48 0f b3 f0 48 0f ba f8 03 31 ff 29 d2 c3", "secret", "x86_64-doitm-v2");
  assert.equal(btModifyOk.ok, true, btModifyOk.ok ? "" : `${btModifyOk.code}: ${btModifyOk.message}`);
});
