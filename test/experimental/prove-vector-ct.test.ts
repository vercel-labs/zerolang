/**
 * Vector constant-time and erasure proofs (`x86_64-doitm-v1` and `x86_64-no-mul-v1`)
 * across SSE2 (`zerolang-simd-v1`), AVX2 (`zerolang-avx2-v1`), and AVX-512 (`zerolang-avx512-v1`):
 * - End-to-end functional + CT + erasure proofs (`--mode full` and `--mode side-channel`) for
 *   SSE2 `ct_memeq16`, AVX2 `ct_memeq32`, and AVX-512 `ct_memeq64` (using high bank `zmm16`/`zmm17` + `k1`)
 * - Receipt binding for `IA32_UARCH_MISC_CTL.DOITM`, `doitm_list_revision`, `cpu_timing_mode_attested: false`,
 *   `latency_table_sha256`, and `transfer_tables_sha256`
 * - `vzeroupper` half-taint semantics (clears upper 128..511 of `zmm0..zmm15`, preserves low 128 and `zmm16..zmm31`)
 * - Cross-half permutes (`vpermq`, `vpermd`, `vperm2i128`, `vinserti128`, `vextracti128`)
 * - Secret `vpsllvd` count refused under `x86_64-no-mul-v1` and permitted under `x86_64-doitm-v1` (both VEX and EVEX)
 * - Vector stack spills (`movdqu`, `vmovdqu`, `vmovdqu64`) requiring explicit stack zeroing before `ret`
 */
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

import {
  X64_DOITM_LIST_REVISION,
  latencyTableSha256,
  transferTablesSha256,
} from "../../src/experimental/prove/side-channel/index.ts";
import { parseSmtScript } from "../../src/experimental/prove/reduction-check.ts";

const ZERO_BIN = process.env.ZERO_BIN;
const HAS_Z3 = spawnSync("z3", ["--version"], { encoding: "utf8" }).status === 0;

function hexToBytes(hex: string): number[] {
  return hex
    .trim()
    .split(/\s+/)
    .filter((s) => s.length > 0)
    .map((s) => parseInt(s, 16));
}

function sha256Hex(bytes: readonly number[]): string {
  return "sha256:" + createHash("sha256").update(Buffer.from(bytes)).digest("hex");
}

function runZero(args: readonly string[]): { status: number; stdout: string; stderr: string } {
  const res = ZERO_BIN
    ? spawnSync(ZERO_BIN, args, { encoding: "utf8", maxBuffer: 16 * 1024 * 1024 })
    : spawnSync(process.execPath, ["src/cli.ts", ...args], { encoding: "utf8", maxBuffer: 16 * 1024 * 1024 });
  return { status: res.status ?? -1, stdout: res.stdout ?? "", stderr: res.stderr ?? "" };
}

function vecClobbers(includeExtAndKmask: boolean): string[] {
  const out = ["rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11", "flags"];
  for (let i = 0; i < 16; i++) out.push(`xmm${String(i)}`);
  if (includeExtAndKmask) {
    for (let i = 16; i < 32; i++) out.push(`xmm${String(i)}`);
    for (let i = 0; i < 8; i++) out.push(`k${String(i)}`);
  }
  return out;
}

function buildContract(
  id: string,
  profile: "zerolang-simd-v1" | "zerolang-avx2-v1" | "zerolang-avx512-v1",
  bytes: readonly number[],
  params: readonly Record<string, unknown>[],
  returns: readonly Record<string, unknown>[],
  stackBytes: number = 0,
): Record<string, unknown> {
  return {
    schema: "zerolang-contract-v2",
    id,
    version: "0.0.0",
    target: "linux-x86_64",
    isa_profile: profile,
    verification_mode: "self_verified",
    code_sha256: sha256Hex(bytes),
    code_bytes: bytes.length,
    rodata: null,
    allowed_entry_offsets: [0],
    abi: {
      params,
      returns,
      clobbers: vecClobbers(profile === "zerolang-avx512-v1"),
      preserves: ["rbx", "rbp", "rsp", "r12", "r13", "r14", "r15"],
      stack_bytes: stackBytes,
      stack_align: 8,
    },
    memory: {
      side_effect_class: stackBytes > 0 ? "mem_write" : "pure",
      disjoint_pairs: [],
      writes_only_declared_params: true,
    },
    termination: { kind: "straight_line" },
  };
}

function memeqEnsures(nBytes: number): Record<string, unknown>[] {
  return [
    { "op": "mem_unchanged_all" },
    {
      op: "ite",
      cond: {
        op: "forall_u64",
        var: "j",
        lo: { op: "lit", sort: "u64", v: 0 },
        hi: { op: "lit", sort: "u64", v: nBytes },
        body: {
          op: "eq",
          a: { op: "load_u8", mem: "pre", ptr: "a", off: { op: "var", name: "j" } },
          b: { op: "load_u8", mem: "pre", ptr: "b", off: { op: "var", name: "j" } },
        },
      },
      then: { op: "eq", a: { op: "result", name: "out" }, b: { op: "lit", sort: "u64", v: 1 } },
      else: { op: "eq", a: { op: "result", name: "out" }, b: { op: "lit", sort: "u64", v: 0 } },
    },
  ];
}

function proveCase(opts: {
  dir: string;
  name: string;
  hex: string;
  profile: "zerolang-simd-v1" | "zerolang-avx2-v1" | "zerolang-avx512-v1";
  params: readonly Record<string, unknown>[];
  returns: readonly Record<string, unknown>[];
  ensures: readonly Record<string, unknown>[];
  secrets: Record<string, unknown>;
  mode: "side-channel" | "full";
  ctModel?: "x86_64-doitm-v1" | "x86_64-no-mul-v1";
  stackBytes?: number;
}): { status: number; json: Record<string, unknown>; stdout: string; stderr: string } {
  const bytes = hexToBytes(opts.hex);
  const hexPath = join(opts.dir, `${opts.name}.hex`);
  const contractPath = join(opts.dir, `${opts.name}.contract.json`);
  const specPath = join(opts.dir, `${opts.name}.spec.json`);
  const emitDir = join(opts.dir, `${opts.name}-emit`);
  mkdirSync(emitDir, { recursive: true });
  writeFileSync(hexPath, opts.hex + "\n", "utf8");
  writeFileSync(
    contractPath,
    JSON.stringify(buildContract(`test/${opts.name}`, opts.profile, bytes, opts.params, opts.returns, opts.stackBytes ?? 0), null, 2),
    "utf8",
  );
  writeFileSync(
    specPath,
    JSON.stringify(
      {
        schema: "zerolang-spec-v1",
        requires: [],
        ensures: opts.ensures,
        secrets: opts.secrets,
      },
      null,
      2,
    ),
    "utf8",
  );
  const args = [
    "--experimental=prove",
    "prove",
    "--target",
    "linux-x86_64",
    "--hex",
    hexPath,
    "--contract",
    contractPath,
    "--spec",
    specPath,
    "--mode",
    opts.mode,
    "--ct-model",
    opts.ctModel ?? "x86_64-doitm-v1",
    "--solver",
    HAS_Z3 ? "z3" : "none",
    "--timeout-ms",
    "20000",
    "--emit-smt2",
    emitDir,
    "--json",
  ];
  const res = runZero(args);
  const json = JSON.parse(res.stdout) as Record<string, unknown>;
  if (opts.mode === "full" && (json.verdict === "PROVED" || json.verdict === "EMITTED")) {
    const smtFiles = readdirSync(emitDir).filter((f) => f.endsWith(".smt2"));
    assert.ok(smtFiles.length >= 2, `${opts.name}: expected at least 2 emitted .smt2 files`);
    for (const f of smtFiles) {
      const parsed = parseSmtScript(readFileSync(join(emitDir, f), "utf8"));
      assert.equal(parsed.ok, true, `${opts.name}/${f}: invalid emitted SMT-LIB2`);
    }
  }
  return { status: res.status, json, stdout: res.stdout, stderr: res.stderr };
}

const MEMEQ_PARAMS = (n: number) => [
  { name: "a", reg: "rdi", kind: "ptr", regions: ["buf"], access: "read", align: 1, nullable: false, span_bytes: { op: "const", value: n } },
  { name: "b", reg: "rsi", kind: "ptr", regions: ["buf"], access: "read", align: 1, nullable: false, span_bytes: { op: "const", value: n } },
];
const MEMEQ_RETURNS = [{ name: "out", reg: "rax", kind: "int", width: 64, signed: false, min: 0, max: 255 }];
const MEMEQ_SECRETS = {
  params: [
    { name: "a", scope: "pointee" },
    { name: "b", scope: "pointee" },
  ],
  returns: [{ name: "out", classification: "declassified", reason: "1-bit constant-time equality result" }],
  erase: {},
};

function assertDoitmReceipt(sc: Record<string, unknown>): void {
  assert.equal(sc.checked, true);
  assert.equal(sc.ok, true);
  assert.equal(sc.model, "x86_64-doitm-v1");
  assert.equal(sc.assumed_cpu_feature, "IA32_UARCH_MISC_CTL.DOITM");
  assert.equal(sc.doitm_list_revision, X64_DOITM_LIST_REVISION);
  assert.equal(sc.cpu_timing_mode_attested, false);
  assert.equal(sc.constant_time, true);
  assert.equal(sc.secret_erasure, "proved");
  assert.equal(sc.latency_table_sha256, latencyTableSha256("x86_64-doitm-v1"));
  assert.equal(sc.transfer_tables_sha256, transferTablesSha256());
}

test("SSE2 ct_memeq16 proves functional + CT + erasure end-to-end with DOITM receipt binding and negative controls", () => {
  const dir = mkdtempSync(join(tmpdir(), "zl-ct-sse2-"));
  try {
    // movdqu xmm0,[rdi]; movdqu xmm1,[rsi]; pcmpeqb xmm0,xmm1; pmovmskb eax,xmm0;
    // cmp eax,0xffff; sete al; movzx eax,al; pxor xmm0,xmm0; pxor xmm1,xmm1; sub ecx,ecx; ret
    const goodHex =
      "f3 0f 6f 07 f3 0f 6f 0e 66 0f 74 c1 66 0f d7 c0 3d ff ff 00 00 0f 94 c0 0f b6 c0 66 0f ef c0 66 0f ef c9 29 c9 c3";

    const scRes = proveCase({
      dir,
      name: "sse2_ct_sc",
      hex: goodHex,
      profile: "zerolang-simd-v1",
      params: MEMEQ_PARAMS(16),
      returns: MEMEQ_RETURNS,
      ensures: memeqEnsures(16),
      secrets: MEMEQ_SECRETS,
      mode: "side-channel",
    });
    assert.equal(scRes.status, 0, scRes.stdout);
    assert.equal(scRes.json.verdict, "SIDE_CHANNEL_PROVED");
    assertDoitmReceipt(scRes.json.side_channel as Record<string, unknown>);

    const fullRes = proveCase({
      dir,
      name: "sse2_ct_full",
      hex: goodHex,
      profile: "zerolang-simd-v1",
      params: MEMEQ_PARAMS(16),
      returns: MEMEQ_RETURNS,
      ensures: memeqEnsures(16),
      secrets: MEMEQ_SECRETS,
      mode: "full",
    });
    assert.equal(fullRes.json.verdict, HAS_Z3 ? "PROVED" : "EMITTED", fullRes.stdout);
    assertDoitmReceipt(fullRes.json.side_channel as Record<string, unknown>);

    // Negative 1: missing xmm1 erasure must fail closed.
    const noWipeHex =
      "f3 0f 6f 07 f3 0f 6f 0e 66 0f 74 c1 66 0f d7 c0 3d ff ff 00 00 0f 94 c0 0f b6 c0 66 0f ef c0 29 c9 c3";
    const noWipeRes = proveCase({
      dir,
      name: "sse2_ct_nowipe",
      hex: noWipeHex,
      profile: "zerolang-simd-v1",
      params: MEMEQ_PARAMS(16),
      returns: MEMEQ_RETURNS,
      ensures: memeqEnsures(16),
      secrets: MEMEQ_SECRETS,
      mode: "side-channel",
    });
    assert.notEqual(noWipeRes.status, 0);
    assert.equal(noWipeRes.json.code, "ct-secret-reg-not-erased");

    // Negative 2: secret branch on equality mask must fail closed.
    // movdqu xmm0,[rdi]; movdqu xmm1,[rsi]; pcmpeqb xmm0,xmm1; pmovmskb eax,xmm0; cmp eax,0xffff; je +2; xor eax,eax; ret; mov eax,1; ret
    const branchHex =
      "f3 0f 6f 07 f3 0f 6f 0e 66 0f 74 c1 66 0f d7 c0 3d ff ff 00 00 74 03 31 c0 c3 b8 01 00 00 00 c3";
    const branchRes = proveCase({
      dir,
      name: "sse2_ct_branch",
      hex: branchHex,
      profile: "zerolang-simd-v1",
      params: MEMEQ_PARAMS(16),
      returns: MEMEQ_RETURNS,
      ensures: memeqEnsures(16),
      secrets: MEMEQ_SECRETS,
      mode: "side-channel",
    });
    assert.notEqual(branchRes.status, 0);
    assert.equal(branchRes.json.code, "ct-secret-branch");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("AVX2 ct_memeq32 proves end-to-end and refuses legacy pxor xmm0 partial wipe without vzeroupper", () => {
  const dir = mkdtempSync(join(tmpdir(), "zl-ct-avx2-"));
  try {
    // vmovdqu ymm0,[rdi]; vmovdqu ymm1,[rsi]; vpcmpeqb ymm0,ymm0,ymm1; vpmovmskb eax,ymm0;
    // cmp eax,-1; sete al; movzx eax,al; vpxor ymm0,ymm0,ymm0; vpxor ymm1,ymm1,ymm1; vzeroupper; sub ecx,ecx; ret
    const goodHex =
      "c5 fe 6f 07 c5 fe 6f 0e c5 fd 74 c1 c5 fd d7 c0 83 f8 ff 0f 94 c0 0f b6 c0 c5 fd ef c0 c5 f5 ef c9 c5 f8 77 29 c9 c3";

    const scRes = proveCase({
      dir,
      name: "avx2_ct_sc",
      hex: goodHex,
      profile: "zerolang-avx2-v1",
      params: MEMEQ_PARAMS(32),
      returns: MEMEQ_RETURNS,
      ensures: memeqEnsures(32),
      secrets: MEMEQ_SECRETS,
      mode: "side-channel",
    });
    assert.equal(scRes.status, 0, scRes.stdout);
    assert.equal(scRes.json.verdict, "SIDE_CHANNEL_PROVED");
    assertDoitmReceipt(scRes.json.side_channel as Record<string, unknown>);

    const fullRes = proveCase({
      dir,
      name: "avx2_ct_full",
      hex: goodHex,
      profile: "zerolang-avx2-v1",
      params: MEMEQ_PARAMS(32),
      returns: MEMEQ_RETURNS,
      ensures: memeqEnsures(32),
      secrets: MEMEQ_SECRETS,
      mode: "full",
    });
    assert.equal(fullRes.json.verdict, HAS_Z3 ? "PROVED" : "EMITTED", fullRes.stdout);
    assertDoitmReceipt(fullRes.json.side_channel as Record<string, unknown>);

    // Negative: legacy SSE `pxor xmm0, xmm0` clears only bits 0..127, leaving upper 128..255 of ymm0 secret.
    const partialWipeHex =
      "c5 fe 6f 07 c5 fe 6f 0e c5 fd 74 c1 c5 fd d7 c0 83 f8 ff 0f 94 c0 0f b6 c0 66 0f ef c0 c5 f5 ef c9 29 c9 c3";
    const partialRes = proveCase({
      dir,
      name: "avx2_ct_partial",
      hex: partialWipeHex,
      profile: "zerolang-avx2-v1",
      params: MEMEQ_PARAMS(32),
      returns: MEMEQ_RETURNS,
      ensures: memeqEnsures(32),
      secrets: MEMEQ_SECRETS,
      mode: "side-channel",
    });
    assert.notEqual(partialRes.status, 0);
    assert.equal(partialRes.json.code, "ct-secret-reg-not-erased");

    // Positive half-clear check: legacy `pxor xmm0, xmm0` + `vzeroupper` clears BOTH halves of ymm0.
    const halfPlusVzeroHex =
      "c5 fe 6f 07 c5 fe 6f 0e c5 fd 74 c1 c5 fd d7 c0 83 f8 ff 0f 94 c0 0f b6 c0 66 0f ef c0 c5 f5 ef c9 c5 f8 77 29 c9 c3";
    const halfPlusRes = proveCase({
      dir,
      name: "avx2_ct_half_vzero",
      hex: halfPlusVzeroHex,
      profile: "zerolang-avx2-v1",
      params: MEMEQ_PARAMS(32),
      returns: MEMEQ_RETURNS,
      ensures: memeqEnsures(32),
      secrets: MEMEQ_SECRETS,
      mode: "side-channel",
    });
    assert.equal(halfPlusRes.status, 0, halfPlusRes.stdout);
    assert.equal(halfPlusRes.json.verdict, "SIDE_CHANNEL_PROVED");

    // Negative: `vzeroupper` alone leaves low 128 bits of xmm0 secret.
    const vzeroOnlyHex =
      "c5 fe 6f 07 c5 fe 6f 0e c5 fd 74 c1 c5 fd d7 c0 83 f8 ff 0f 94 c0 0f b6 c0 c5 f5 ef c9 c5 f8 77 29 c9 c3";
    const vzeroOnlyRes = proveCase({
      dir,
      name: "avx2_ct_vzero_only",
      hex: vzeroOnlyHex,
      profile: "zerolang-avx2-v1",
      params: MEMEQ_PARAMS(32),
      returns: MEMEQ_RETURNS,
      ensures: memeqEnsures(32),
      secrets: MEMEQ_SECRETS,
      mode: "side-channel",
    });
    assert.notEqual(vzeroOnlyRes.status, 0);
    assert.equal(vzeroOnlyRes.json.code, "ct-secret-reg-not-erased");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("AVX-512 ct_memeq64 proves end-to-end and enforces explicit zmm16..zmm31 and k1 erasure despite vzeroupper", () => {
  const dir = mkdtempSync(join(tmpdir(), "zl-ct-avx512-"));
  try {
    // vmovdqu64 zmm16,[rdi]; vmovdqu64 zmm17,[rsi]; vpcmpeqb k1,zmm16,zmm17; kortestq k1,k1;
    // setc al; movzx eax,al; vpxord zmm16,zmm16,zmm16; vpxord zmm17,zmm17,zmm17; kxorq k1,k1,k1;
    // vzeroupper; sub ecx,ecx; ret
    const goodHex =
      "62 e1 fe 48 6f 07 62 e1 fe 48 6f 0e 62 b1 7d 40 74 c9 c4 e1 f8 98 c9 0f 92 c0 0f b6 c0 62 a1 7d 40 ef c0 62 a1 75 40 ef c9 c4 e1 f4 47 c9 c5 f8 77 29 c9 c3";

    const scRes = proveCase({
      dir,
      name: "avx512_ct_sc",
      hex: goodHex,
      profile: "zerolang-avx512-v1",
      params: MEMEQ_PARAMS(64),
      returns: MEMEQ_RETURNS,
      ensures: memeqEnsures(64),
      secrets: MEMEQ_SECRETS,
      mode: "side-channel",
    });
    assert.equal(scRes.status, 0, scRes.stdout);
    assert.equal(scRes.json.verdict, "SIDE_CHANNEL_PROVED");
    assertDoitmReceipt(scRes.json.side_channel as Record<string, unknown>);

    const fullRes = proveCase({
      dir,
      name: "avx512_ct_full",
      hex: goodHex,
      profile: "zerolang-avx512-v1",
      params: MEMEQ_PARAMS(64),
      returns: MEMEQ_RETURNS,
      ensures: memeqEnsures(64),
      secrets: MEMEQ_SECRETS,
      mode: "full",
    });
    assert.equal(fullRes.json.verdict, HAS_Z3 ? "PROVED" : "EMITTED", fullRes.stdout);
    assertDoitmReceipt(fullRes.json.side_channel as Record<string, unknown>);

    // Negative 1: omitting zmm16 wipe while keeping vzeroupper MUST fail because vzeroupper preserves zmm16..zmm31.
    const noZmm16WipeHex =
      "62 e1 fe 48 6f 07 62 e1 fe 48 6f 0e 62 b1 7d 40 74 c9 c4 e1 f8 98 c9 0f 92 c0 0f b6 c0 62 a1 75 40 ef c9 c4 e1 f4 47 c9 c5 f8 77 29 c9 c3";
    const noZmm16Res = proveCase({
      dir,
      name: "avx512_ct_nozmm16",
      hex: noZmm16WipeHex,
      profile: "zerolang-avx512-v1",
      params: MEMEQ_PARAMS(64),
      returns: MEMEQ_RETURNS,
      ensures: memeqEnsures(64),
      secrets: MEMEQ_SECRETS,
      mode: "side-channel",
    });
    assert.notEqual(noZmm16Res.status, 0);
    assert.equal(noZmm16Res.json.code, "ct-secret-reg-not-erased");

    // Negative 2: omitting kxorq k1,k1,k1 MUST fail because opmask k1 retains secret taint.
    const noK1WipeHex =
      "62 e1 fe 48 6f 07 62 e1 fe 48 6f 0e 62 b1 7d 40 74 c9 c4 e1 f8 98 c9 0f 92 c0 0f b6 c0 62 a1 7d 40 ef c0 62 a1 75 40 ef c9 c5 f8 77 29 c9 c3";
    const noK1Res = proveCase({
      dir,
      name: "avx512_ct_nok1",
      hex: noK1WipeHex,
      profile: "zerolang-avx512-v1",
      params: MEMEQ_PARAMS(64),
      returns: MEMEQ_RETURNS,
      ensures: memeqEnsures(64),
      secrets: MEMEQ_SECRETS,
      mode: "side-channel",
    });
    assert.notEqual(noK1Res.status, 0);
    assert.equal(noK1Res.json.code, "ct-secret-reg-not-erased");

    // Negative 3: branching on kortestq CF (`jnc`) MUST fail with ct-secret-branch.
    const branchHex =
      "62 e1 fe 48 6f 07 62 e1 fe 48 6f 0e 62 b1 7d 40 74 c9 c4 e1 f8 98 c9 73 06 b8 01 00 00 00 c3 31 c0 c3";
    const branchRes = proveCase({
      dir,
      name: "avx512_ct_branch",
      hex: branchHex,
      profile: "zerolang-avx512-v1",
      params: MEMEQ_PARAMS(64),
      returns: MEMEQ_RETURNS,
      ensures: memeqEnsures(64),
      secrets: MEMEQ_SECRETS,
      mode: "side-channel",
    });
    assert.notEqual(branchRes.status, 0);
    assert.equal(branchRes.json.code, "ct-secret-branch");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("cross-half permutes, secret vpsllvd count under x86_64-no-mul-v1 vs DOITM, and 16B/32B/64B vector stack spills", () => {
  const dir = mkdtempSync(join(tmpdir(), "zl-ct-vec-ops-"));
  const onePtrParam = (n: number) => [
    { name: "s", reg: "rdi", kind: "ptr", regions: ["buf"], access: "read", align: 1, nullable: false, span_bytes: { op: "const", value: n } },
  ];
  const zeroReturn = [{ name: "out", reg: "rax", kind: "int", width: 64, signed: false, min: 0, max: 0 }];
  const zeroEnsure = [{ op: "eq", a: { op: "result", name: "out" }, b: { op: "lit", sort: "u64", v: 0 } }];
  const oneSecret = {
    params: [{ name: "s", scope: "pointee" }],
    returns: [],
    erase: {},
  };

  try {
    // 1. Cross-half permutes propagate taint into dst (must fail if dst not wiped, pass when wiped).
    const permCases: readonly { name: string; body: string; dstWipe: string }[] = [
      { name: "vpermq", body: "c5 fe 6f 07 c4 e3 fd 00 c8 4e c5 fd ef c0", dstWipe: "c5 f5 ef c9" },
      { name: "vpermd", body: "c5 fe 6f 0f c5 fe 6f 17 c4 e2 75 36 c2 c5 f5 ef c9 c5 ed ef d2", dstWipe: "c5 fd ef c0" },
      { name: "vperm2i128", body: "c5 fe 6f 0f c5 fe 6f 17 c4 e3 75 46 c2 01 c5 f5 ef c9 c5 ed ef d2", dstWipe: "c5 fd ef c0" },
      { name: "vinserti128", body: "c5 f5 ef c9 c5 fa 6f 17 c4 e3 75 38 c2 01 c5 ed ef d2", dstWipe: "c5 fd ef c0" },
      { name: "vextracti128", body: "c5 fe 6f 07 c4 e3 7d 39 c1 01 c5 fd ef c0", dstWipe: "c5 f5 ef c9" },
    ];
    for (const pc of permCases) {
      const leakRes = proveCase({
        dir,
        name: `perm_leak_${pc.name}`,
        hex: `${pc.body} c5 f8 77 31 c0 c3`,
        profile: "zerolang-avx2-v1",
        params: onePtrParam(32),
        returns: zeroReturn,
        ensures: zeroEnsure,
        secrets: oneSecret,
        mode: "side-channel",
      });
      assert.notEqual(leakRes.status, 0, `${pc.name}: leaked dst must fail erasure`);
      assert.equal(leakRes.json.code, "ct-secret-reg-not-erased");

      const cleanRes = proveCase({
        dir,
        name: `perm_clean_${pc.name}`,
        hex: `${pc.body} ${pc.dstWipe} c5 f8 77 31 c0 c3`,
        profile: "zerolang-avx2-v1",
        params: onePtrParam(32),
        returns: zeroReturn,
        ensures: zeroEnsure,
        secrets: oneSecret,
        mode: "side-channel",
      });
      assert.equal(cleanRes.status, 0, `${pc.name}: wiped dst must pass: ${cleanRes.stdout}`);
      assert.equal(cleanRes.json.verdict, "SIDE_CHANNEL_PROVED");
    }

    // 2. Secret vpsllvd shift count (both VEX AVX2 and EVEX AVX-512):
    //    refused under x86_64-no-mul-v1, allowed under x86_64-doitm-v1.
    const vpsllvdCases: readonly {
      name: string;
      profile: "zerolang-avx2-v1" | "zerolang-avx512-v1";
      bytes: number;
      hex: string;
    }[] = [
      {
        name: "avx2_vpsllvd",
        profile: "zerolang-avx2-v1",
        bytes: 32,
        // vpxor ymm1,ymm1,ymm1; vmovdqu ymm2,[rdi]; vpsllvd ymm0,ymm1,ymm2; vpxor ymm0; vpxor ymm2; vzeroupper; xor eax,eax; ret
        hex: "c5 f5 ef c9 c5 fe 6f 17 c4 e2 75 47 c2 c5 fd ef c0 c5 ed ef d2 c5 f8 77 31 c0 c3",
      },
      {
        name: "evex_vpsllvd",
        profile: "zerolang-avx512-v1",
        bytes: 64,
        // vpxord zmm1,zmm1,zmm1; vmovdqu64 zmm2,[rdi]; vpsllvd zmm0,zmm1,zmm2; vpxord zmm0; vpxord zmm2; vzeroupper; xor eax,eax; ret
        hex: "62 f1 75 48 ef c9 62 f1 fe 48 6f 17 62 f2 75 48 47 c2 62 f1 7d 48 ef c0 62 f1 6d 48 ef d2 c5 f8 77 31 c0 c3",
      },
    ];
    for (const vc of vpsllvdCases) {
      const noMulRes = proveCase({
        dir,
        name: `${vc.name}_nomul`,
        hex: vc.hex,
        profile: vc.profile,
        params: onePtrParam(vc.bytes),
        returns: zeroReturn,
        ensures: zeroEnsure,
        secrets: oneSecret,
        mode: "side-channel",
        ctModel: "x86_64-no-mul-v1",
      });
      assert.notEqual(noMulRes.status, 0, `${vc.name}: secret count must be refused under x86_64-no-mul-v1`);
      assert.equal(noMulRes.json.code, "ct-secret-var-latency");

      const doitmRes = proveCase({
        dir,
        name: `${vc.name}_doitm`,
        hex: vc.hex,
        profile: vc.profile,
        params: onePtrParam(vc.bytes),
        returns: zeroReturn,
        ensures: zeroEnsure,
        secrets: oneSecret,
        mode: "side-channel",
        ctModel: "x86_64-doitm-v1",
      });
      assert.equal(doitmRes.status, 0, `${vc.name}: secret count must prove under x86_64-doitm-v1: ${doitmRes.stdout}`);
      assert.equal(doitmRes.json.verdict, "SIDE_CHANNEL_PROVED");
      assertDoitmReceipt(doitmRes.json.side_channel as Record<string, unknown>);
    }

    // 3. Vector stack spills at 16B (SSE2), 32B (AVX2), and 64B (AVX-512):
    //    leaving secret vector bytes on the stack fails erasure; zeroing the spill slot proves.
    const spillCases: readonly {
      name: string;
      profile: "zerolang-simd-v1" | "zerolang-avx2-v1" | "zerolang-avx512-v1";
      bytes: number;
      leakHex: string;
      cleanHex: string;
    }[] = [
      {
        name: "sse2_spill16",
        profile: "zerolang-simd-v1",
        bytes: 16,
        // sub rsp,16; movdqu xmm0,[rdi]; movdqu [rsp],xmm0; pxor xmm0,xmm0; add rsp,16; xor eax,eax; ret
        leakHex: "48 83 ec 10 f3 0f 6f 07 f3 0f 7f 04 24 66 0f ef c0 48 83 c4 10 31 c0 c3",
        // sub rsp,16; movdqu xmm0,[rdi]; movdqu [rsp],xmm0; pxor xmm0,xmm0; movdqu [rsp],xmm0; add rsp,16; xor eax,eax; ret
        cleanHex: "48 83 ec 10 f3 0f 6f 07 f3 0f 7f 04 24 66 0f ef c0 f3 0f 7f 04 24 48 83 c4 10 31 c0 c3",
      },
      {
        name: "avx2_spill32",
        profile: "zerolang-avx2-v1",
        bytes: 32,
        // sub rsp,32; vmovdqu ymm0,[rdi]; vmovdqu [rsp],ymm0; vpxor ymm0,ymm0,ymm0; vzeroupper; add rsp,32; xor eax,eax; ret
        leakHex: "48 83 ec 20 c5 fe 6f 07 c5 fe 7f 04 24 c5 fd ef c0 c5 f8 77 48 83 c4 20 31 c0 c3",
        // sub rsp,32; vmovdqu ymm0,[rdi]; vmovdqu [rsp],ymm0; vpxor ymm0,ymm0,ymm0; vmovdqu [rsp],ymm0; vzeroupper; add rsp,32; xor eax,eax; ret
        cleanHex: "48 83 ec 20 c5 fe 6f 07 c5 fe 7f 04 24 c5 fd ef c0 c5 fe 7f 04 24 c5 f8 77 48 83 c4 20 31 c0 c3",
      },
      {
        name: "avx512_spill64",
        profile: "zerolang-avx512-v1",
        bytes: 64,
        // sub rsp,64; vmovdqu64 zmm0,[rdi]; vmovdqu64 [rsp],zmm0; vpxord zmm0,zmm0,zmm0; vzeroupper; add rsp,64; xor eax,eax; ret
        leakHex: "48 83 ec 40 62 f1 fe 48 6f 07 62 f1 fe 48 7f 04 24 62 f1 7d 48 ef c0 c5 f8 77 48 83 c4 40 31 c0 c3",
        // sub rsp,64; vmovdqu64 zmm0,[rdi]; vmovdqu64 [rsp],zmm0; vpxord zmm0,zmm0,zmm0; vmovdqu64 [rsp],zmm0; vzeroupper; add rsp,64; xor eax,eax; ret
        cleanHex: "48 83 ec 40 62 f1 fe 48 6f 07 62 f1 fe 48 7f 04 24 62 f1 7d 48 ef c0 62 f1 fe 48 7f 04 24 c5 f8 77 48 83 c4 40 31 c0 c3",
      },
    ];
    for (const sc of spillCases) {
      const leakRes = proveCase({
        dir,
        name: `${sc.name}_leak`,
        hex: sc.leakHex,
        profile: sc.profile,
        params: onePtrParam(sc.bytes),
        returns: zeroReturn,
        ensures: zeroEnsure,
        secrets: oneSecret,
        mode: "side-channel",
        stackBytes: sc.bytes,
      });
      assert.notEqual(leakRes.status, 0, `${sc.name}: uncleared stack spill must fail erasure`);
      assert.equal(leakRes.json.code, "ct-secret-stack-not-erased");

      const cleanRes = proveCase({
        dir,
        name: `${sc.name}_clean`,
        hex: sc.cleanHex,
        profile: sc.profile,
        params: onePtrParam(sc.bytes),
        returns: zeroReturn,
        ensures: zeroEnsure,
        secrets: oneSecret,
        mode: "side-channel",
        stackBytes: sc.bytes,
      });
      assert.equal(cleanRes.status, 0, `${sc.name}: zeroed stack spill must pass: ${cleanRes.stdout}`);
      assert.equal(cleanRes.json.verdict, "SIDE_CHANNEL_PROVED");
    }

    // 4. Verify parseSmtScript sanity on emitted VC queries is wired cleanly.
    const trivial = parseSmtScript("(set-logic QF_BV)\n(assert (= #x00 #x00))\n(check-sat)\n");
    assert.equal(trivial.ok, true);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
