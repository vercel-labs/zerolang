/**
 * Bounded SIMD memory checks and cross-range tail calls (C4).
 *
 * Every positive check has matching negative tests that must fail closed: out-of-bounds
 * SIMD loads/stores (fixed-span, partial overlap, strided loops, rodata, stack frames),
 * read-only writes, and invalid tail calls (unpinned targets, interior entry, cycles,
 * unbalanced frames, unrestored/clobbered callee-saved registers, bad preconditions,
 * aliasing, capability violations, and caller-contract mismatches).
 */
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, readdirSync, rmSync, symlinkSync, truncateSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import { MAX_JSON_CHARS, parseJson } from "../src/catalog/json.ts";
import { validateContract, type RoutineContract } from "../src/catalog/schema.ts";
import { verifyCatalogBundle } from "../src/catalog/verify.ts";
import { readRegularTextFileBounded } from "../src/evaluator.ts";
import { verifyLeaf, type VerifyResult } from "../src/verify/index.ts";
import { LEAF_PROFILE, REG64, REG_XMM, SIMD_PROFILE } from "../src/verify/isa-profile.ts";
import { ROOT, readHexFile, runCli } from "./harness.ts";

const VALID_SHA = "sha256:" + "d".repeat(64);
const RODATA_16 = { sha256: "sha256:" + "1".repeat(64), bytes: 16, align: 16 };

type VerifyReport = {
  ok: boolean;
  code: string;
  message: string;
  facts: {
    bytes: number;
    instructions: number;
    loops: number;
    stackBytes: number;
    calleeSavedUsed: string[];
    branches: number;
    calls: number;
  } | null;
  oracle: { used: boolean; name: string | null; checked: number };
  offset: number | null;
  violatedInvariant: string | null;
  sourceTargets: { lines: number; labels: number; checked: number } | null;
};

function bytesOf(hex: string): number[] {
  return hex.trim().split(/\s+/).map((p) => Number.parseInt(p, 16));
}

function allGprExcept(excluded: readonly string[]): string[] {
  return REG64.filter((r) => excluded.indexOf(r) < 0);
}

function allXmmExcept(excluded: readonly string[]): string[] {
  return REG_XMM.filter((r) => excluded.indexOf(r) < 0);
}

function simdContractRaw(opts: {
  id?: string;
  params?: unknown[];
  returns?: unknown[];
  clobbers?: string[];
  preserves?: string[];
  stackBytes?: number;
  sideEffect?: string;
  disjointPairs?: [string, string][];
  termination?: { kind: string; max_iterations: unknown };
  rodata?: { sha256: string; bytes: number; align: number } | null;
  codeBytes?: number;
} = {}): Record<string, unknown> {
  const clobbers = opts.clobbers ?? ["xmm0", "xmm1", "flags"];
  const preserves =
    opts.preserves ??
    [
      ...allGprExcept(clobbers),
      ...(clobbers.indexOf("flags") >= 0 ? [] : ["flags"]),
      ...allXmmExcept(clobbers),
    ];
  return {
    schema: "zerolang-contract-v2",
    id: opts.id ?? "test/simd_routine",
    version: "0.0.0",
    target: "linux-x86_64",
    isa_profile: "zerolang-simd-v1",
    verification_mode: "self_verified",
    code_sha256: VALID_SHA,
    code_bytes: opts.codeBytes ?? 64,
    rodata: opts.rodata ?? null,
    allowed_entry_offsets: [0],
    abi: {
      params: opts.params ?? [],
      returns: opts.returns ?? [],
      clobbers,
      preserves,
      stack_bytes: opts.stackBytes ?? 0,
      stack_align: 8,
    },
    memory: {
      side_effect_class: opts.sideEffect ?? "mem_write",
      disjoint_pairs: opts.disjointPairs ?? [],
      writes_only_declared_params: true,
    },
    termination: opts.termination ?? { kind: "straight_line", max_iterations: null },
  };
}

function parseContract(raw: Record<string, unknown>): RoutineContract {
  const parsed = parseJson(JSON.stringify(raw));
  if (parsed.ok === false) throw new Error(parsed.message);
  const validated = validateContract(parsed.value);
  if (validated.ok === false) {
    const first = validated.errors[0];
    throw new Error(first === undefined ? "invalid contract" : `${first.path}: ${first.message}`);
  }
  return validated.value;
}

function ptrParam(
  reg: string,
  access: string,
  regions: string[],
  span: unknown,
  align: number = 16,
  nullable: boolean = false,
): Record<string, unknown> {
  return {
    reg,
    name: reg,
    kind: "ptr",
    access,
    regions,
    span_bytes: span,
    align,
    nullable,
  };
}

function intParam(reg: string, max: unknown, width: number = 64): Record<string, unknown> {
  return { reg, name: reg, kind: "int", width, signed: false, min: 0, max };
}

function spanConst(value: number): Record<string, unknown> {
  return { op: "const", value };
}

function spanParam(reg: string): Record<string, unknown> {
  return { op: "param", reg };
}

function leafContractRaw(opts: {
  id?: string;
  params?: unknown[];
  returns?: unknown[];
  clobbers?: string[];
  preserves?: string[];
  stackBytes?: number;
  stackAlign?: number;
  sideEffect?: string;
  disjointPairs?: [string, string][];
  codeBytes?: number;
  allowedEntryOffsets?: number[];
  termination?: { kind: string; max_iterations: unknown };
} = {}): Record<string, unknown> {
  const clobbers = opts.clobbers ?? ["rax", "rcx", "r8", "r9", "flags"];
  const preserves =
    opts.preserves ??
    [...allGprExcept(clobbers), ...(clobbers.indexOf("flags") >= 0 ? [] : ["flags"])];
  return {
    schema: "zerolang-contract-v1",
    id: opts.id ?? "core/fnv1a_64",
    version: "0.0.0",
    target: "linux-x86_64",
    isa_profile: "zerolang-leaf-v1",
    verification_mode: "self_verified",
    code_sha256: VALID_SHA,
    code_bytes: opts.codeBytes ?? 36,
    rodata: null,
    allowed_entry_offsets: opts.allowedEntryOffsets ?? [0],
    abi: {
      params: opts.params ?? [
        ptrParam("rdi", "read", ["buf"], spanParam("rsi"), 1),
        intParam("rsi", "profile.max_input_bytes"),
        intParam("rdx", "profile.max_tracked"),
      ],
      returns: opts.returns ?? [
        { reg: "rax", name: "hash", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_tracked" },
      ],
      clobbers,
      preserves,
      stack_bytes: opts.stackBytes ?? 0,
      stack_align: opts.stackAlign ?? 8,
    },
    memory: {
      side_effect_class: opts.sideEffect ?? "pure",
      disjoint_pairs: opts.disjointPairs ?? [],
      writes_only_declared_params: true,
    },
    termination: opts.termination ?? { kind: "bounded_loop", max_iterations: spanParam("rsi") },
  };
}

function verifyCli(
  hex: string,
  opts: {
    profile?: string;
    calls?: Record<string, unknown>;
    contract?: Record<string, unknown>;
    asFile?: boolean;
  } = {},
): { status: number; report: VerifyReport } {
  const dir = mkdtempSync(join(tmpdir(), "zerolang-c4-"));
  try {
    const args: string[] = ["verify-leaf"];
    if (opts.asFile) {
      const hexFile = join(dir, "leaf.hex");
      writeFileSync(hexFile, hex, "utf8");
      args.push("--file", hexFile);
    } else {
      args.push("--hex", hex);
    }
    if (opts.profile !== undefined) {
      args.push("--profile", opts.profile);
    }
    if (opts.calls !== undefined) {
      const callsFile = join(dir, "calls.json");
      writeFileSync(callsFile, JSON.stringify(opts.calls, null, 2), "utf8");
      args.push("--calls", callsFile);
    }
    if (opts.contract !== undefined) {
      const contractFile = join(dir, "contract.json");
      writeFileSync(contractFile, JSON.stringify(opts.contract, null, 2), "utf8");
      args.push("--contract", contractFile);
    }
    const res = runCli(args);
    return { status: res.status, report: JSON.parse(res.stdout) as VerifyReport };
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

function runSimd(hex: string, contract: RoutineContract): VerifyResult {
  return verifyLeaf(bytesOf(hex), SIMD_PROFILE, null, contract);
}

// ---------------------------------------------------------------------------
// Part 1: Bounded SIMD memory checks
// ---------------------------------------------------------------------------

test("bounded SIMD loads and stores within fixed-span and multi-region contracts verify", () => {
  const contractRaw = simdContractRaw({
    params: [
      ptrParam("rdi", "write", ["scratch"], spanConst(16)),
      ptrParam("rsi", "read", ["buf", "scratch"], spanConst(48)),
      ptrParam("rdx", "read", ["buf", "scratch"], spanConst(32)),
    ],
    returns: [{ reg: "xmm0", name: "sum", kind: "vec4f" }],
    clobbers: ["xmm0", "xmm1", "flags"],
  });
  // movaps xmm0,[rsi+0x20]; movaps xmm1,[rdx+0x10]; addps xmm0,xmm1; movaps [rdi],xmm0; ret
  const hex = "0f 28 46 20 0f 28 4a 10 0f 58 c1 0f 29 07 c3";
  const direct = runSimd(hex, parseContract(contractRaw));
  assert.equal(direct.ok, true, direct.message);

  // Verify through CLI as well (runs under both Node and scriptc --strict).
  const cli = verifyCli(hex, { profile: "zerolang-simd-v1", contract: contractRaw });
  assert.equal(cli.status, 0, cli.report.message);
  assert.equal(cli.report.ok, true);
  assert.equal(cli.report.oracle.used, true);
});

test("16-byte strided SIMD copy loop verifies when trip count is rounded down and fails without rounding", () => {
  const copyContractRaw = simdContractRaw({
    params: [
      ptrParam("rdi", "write", ["scratch", "arena", "framebuf"], spanParam("rdx"), 1),
      ptrParam("rsi", "read", ["buf", "rodata", "scratch"], spanParam("rdx"), 1),
      intParam("rdx", "profile.max_copy_bytes"),
    ],
    clobbers: ["rcx", "r9", "xmm0", "flags"],
    termination: { kind: "bounded_loop", max_iterations: spanParam("rdx") },
  });
  const contract = parseContract(copyContractRaw);

  // Rounded to multiple of 16:
  // xor ecx,ecx; mov r9,rdx; and r9,-16; jz done;
  // L: movdqu xmm0,[rsi+rcx]; movdqu [rdi+rcx],xmm0; add rcx,16; cmp rcx,r9; jb L; done: ret
  const guardedHex = "31 c9 49 89 d1 49 83 e1 f0 74 13 f3 0f 6f 04 0e f3 0f 7f 04 0f 48 83 c1 10 4c 39 c9 72 ed c3";
  const ok = verifyCli(guardedHex, { profile: "zerolang-simd-v1", contract: copyContractRaw });
  assert.equal(ok.status, 0, ok.report.message);
  assert.equal(ok.report.facts?.loops, 1);

  // Negative: rounded only to -8 (allows reading 16 bytes when only 8 remain!).
  const only8Hex = "31 c9 49 89 d1 49 83 e1 f8 74 13 f3 0f 6f 04 0e f3 0f 7f 04 0f 48 83 c1 10 4c 39 c9 72 ed c3";
  const bad8 = runSimd(only8Hex, contract);
  assert.equal(bad8.ok, false, "rounding only to -8 must refuse a 16-byte SIMD copy");
  assert.equal(bad8.code, "illegal-memory-access");

  // Negative: unrounded guard `cmp rcx, rdx; jb L` allows 16-byte access past end.
  const unroundedHex = "31 c9 f3 0f 6f 04 0e f3 0f 7f 04 0f 48 83 c1 10 48 39 d1 72 ed c3";
  const badUnrounded = runSimd(unroundedHex, contract);
  assert.equal(badUnrounded.ok, false);
  assert.equal(badUnrounded.code, "illegal-memory-access");
});

test("constant-bounded and pointer-walking SIMD loops verify within bounds and refuse overshoot", () => {
  const fixedContract = parseContract(
    simdContractRaw({
      params: [
        ptrParam("rdi", "write", ["scratch"], spanConst(64)),
        ptrParam("rsi", "read", ["buf", "scratch"], spanConst(64)),
      ],
      clobbers: ["rcx", "xmm0", "flags"],
      termination: { kind: "bounded_loop", max_iterations: spanConst(4) },
    }),
  );
  // xor ecx,ecx; L: movaps xmm0,[rsi+rcx]; movaps [rdi+rcx],xmm0; add rcx,16; cmp rcx,64; jb L; ret
  const okLoop = runSimd("31 c9 0f 28 04 0e 0f 29 04 0f 48 83 c1 10 48 83 f9 40 72 ee c3", fixedContract);
  assert.equal(okLoop.ok, true, okLoop.message);

  // Negative: loop bound 0x50 reaches [64, 80) past 64-byte region.
  const oobLoop = runSimd("31 c9 0f 28 04 0e 0f 29 04 0f 48 83 c1 10 48 83 f9 50 72 ee c3", fixedContract);
  assert.equal(oobLoop.ok, false);
  assert.equal(oobLoop.code, "illegal-memory-access");

  // Walking-pointer 16-byte SIMD copy loop:
  const walkContract = parseContract(
    simdContractRaw({
      params: [
        ptrParam("rdi", "write", ["scratch"], spanParam("rdx"), 1),
        ptrParam("rsi", "read", ["buf", "scratch"], spanParam("rdx"), 1),
        intParam("rdx", "profile.max_copy_bytes"),
      ],
      clobbers: ["rdi", "rsi", "rdx", "xmm0", "flags"],
      termination: { kind: "bounded_loop", max_iterations: spanParam("rdx") },
    }),
  );
  // cmp rdx,16; jb done; L: movdqu xmm0,[rsi]; movdqu [rdi],xmm0; add rsi,16; add rdi,16; sub rdx,16; cmp rdx,16; jae L; done: ret
  const okWalk = runSimd(
    "48 83 fa 10 72 1a f3 0f 6f 06 f3 0f 7f 07 48 83 c6 10 48 83 c7 10 48 83 ea 10 48 83 fa 10 73 e6 c3",
    walkContract,
  );
  assert.equal(okWalk.ok, true, okWalk.message);

  // Negative: walking loop guards only 8 bytes (`cmp rdx, 8; sub rdx, 8`) before 16-byte movdqu!
  const badWalk = runSimd(
    "48 83 fa 08 72 1a f3 0f 6f 06 f3 0f 7f 07 48 83 c6 08 48 83 c7 08 48 83 ea 08 48 83 fa 08 73 e6 c3",
    walkContract,
  );
  assert.equal(badWalk.ok, false);
  assert.equal(badWalk.code, "illegal-memory-access");
});

test("negative SIMD memory tests refuse out-of-bounds loads/stores, read-only writes, rodata OOB, and stack OOB", () => {
  const rwContract = parseContract(
    simdContractRaw({
      params: [
        ptrParam("rdi", "write", ["scratch"], spanConst(16)),
        ptrParam("rsi", "read", ["buf"], spanConst(16)),
      ],
      clobbers: ["xmm0", "flags"],
      rodata: RODATA_16,
      stackBytes: 32,
    }),
  );

  // Positive baseline: in-bounds rodata RIP-relative load + in-frame stack spill + in-bounds store.
  // 27-byte code -> 16-byte aligned rodata starts at 32 (0x20); movups ends at 11 -> disp = 21 (0x15).
  // sub rsp,16; movups xmm0,[rip+0x15]; movups [rsp],xmm0; movups xmm0,[rsp]; movups [rdi],xmm0; add rsp,16; ret
  const okAll = runSimd("48 83 ec 10 0f 10 05 15 00 00 00 0f 11 04 24 0f 10 04 24 0f 11 07 48 83 c4 10 c3", rwContract);
  assert.equal(okAll.ok, true, okAll.message);

  const oobCases: { name: string; hex: string }[] = [
    { name: "16-byte movaps load starting at end of 16-byte region", hex: "0f 28 46 10 c3" },
    { name: "16-byte movups load partially past 16-byte region ([4,20))", hex: "0f 10 46 04 c3" },
    { name: "16-byte movups store partially past 16-byte region ([8,24))", hex: "0f 11 47 08 c3" },
    { name: "4-byte movss store partially past 16-byte region ([13,17))", hex: "f3 0f 11 47 0d c3" },
    { name: "8-byte movq store partially past 16-byte region ([12,20))", hex: "66 0f d6 47 0c c3" },
    { name: "16-byte movdqu store into read-only buf region", hex: "f3 0f 7f 06 c3" },
    { name: "SIMD load through undeclared register r8", hex: "41 0f 28 00 c3" },
    { name: "RIP-relative movups load partially past 16-byte rodata ([4,20))", hex: "0f 10 05 04 00 00 00 c3" },
    { name: "RIP-relative movups store into read-only rodata", hex: "0f 11 05 00 00 00 00 c3" },
    { name: "16-byte movups store overflowing 16-byte frame into return address", hex: "48 83 ec 10 0f 11 44 24 08 48 83 c4 10 c3" },
    { name: "16-byte movups read overlapping pushed rbx", hex: "53 48 83 ec 10 0f 10 44 24 08 48 83 c4 10 5b c3" },
  ];

  for (const c of oobCases) {
    const res = runSimd(c.hex, rwContract);
    assert.equal(res.ok, false, `${c.name}: expected refusal`);
    assert.equal(res.code, "illegal-memory-access", `${c.name}: got ${res.code} (${res.message})`);
  }

  // 16-byte movups store clobbering pushed rbx slot fails stack discipline at ret.
  const clobberSaved = runSimd("53 48 83 ec 10 0f 11 44 24 08 48 83 c4 10 5b c3", rwContract);
  assert.equal(clobberSaved.ok, false);
  assert.equal(clobberSaved.code, "stack-imbalance");

  // Undeclared XMM write against preserved xmm8.
  const badXmm = runSimd("45 0f 57 c0 c3", rwContract);
  assert.equal(badXmm.ok, false);
  assert.equal(badXmm.code, "preserved-register");

  // Vector return refused under zerolang-leaf-v1.
  const leafVecRet = verifyLeaf(
    bytesOf("31 c0 c3"),
    LEAF_PROFILE,
    null,
    parseContract(
      simdContractRaw({
        returns: [{ reg: "xmm0", name: "v", kind: "vec4f" }],
        clobbers: ["rax", "xmm0", "flags"],
      }),
    ),
  );
  assert.equal(leafVecRet.ok, false);
  assert.equal(leafVecRet.code, "return-value");
});

test("SIMD catalog routines pass verifyLeaf under SIMD_PROFILE and all self_verified catalog routines pass", () => {
  // Representative SIMD catalog routines covering mat4 loops, multi-region structs,
  // indexed Sobol lookup, stack-framed Perlin noise, and GGX sampling.
  const simdIds = [
    "math/mat4_mul",
    "math/mat4_lookat",
    "math/mat4_perspective",
    "math/vec3_dot",
    "math/vec3_norm",
    "geom/ray_aabb",
    "geom/ray_tri",
    "geom/sdf_round_box",
    "rng/sobol_2d",
    "rng/pcg32",
    "shade/brdf_ggx_eval",
    "shade/brdf_ggx_sample",
    "shade/noise_grad_3d",
    "img/tonemap_aces",
    "img/tonemap_agx",
  ];
  for (const id of simdIds) {
    const dir = join(ROOT, "catalog", id + "@0.0.0");
    const raw = parseJson(readFileSync(join(dir, "contract.json"), "utf8"));
    if (raw.ok === false) assert.fail(`${id}: ${raw.message}`);
    const validated = validateContract(raw.value);
    if (validated.ok === false) assert.fail(`${id}: contract rejected`);
    const bytes = Array.from(readHexFile(join(dir, "x86_64", "code.hex")));
    const res = verifyLeaf(bytes, SIMD_PROFILE, null, validated.value);
    assert.equal(res.ok, true, `${id}: ${res.code} ${res.message}`);
  }

  // Gate check: every self_verified catalog routine either passes verification or fails
  // closed at the boundary the catalog verifier cannot prove. The list of boundary
  // refusals is the same one test/cfg-scale.test.ts keeps, and both name the code each
  // routine refuses with, so a routine that starts passing or refuses differently here
  // is caught in one place.
  const boundaryRefusals: ReadonlyMap<string, string> = new Map([
    ["geom/bvh_build_sah", "illegal-memory-access"],
    ["geom/bvh_traverse", "illegal-memory-access"],
    ["geom/grid_traverse", "illegal-memory-access"],
    ["arena/alloc", "return-value"],
    ["core/fmt_i64_dec", "illegal-memory-access"],
    ["core/fmt_u64_dec", "illegal-memory-access"],
    ["core/fmt_u64_hex", "illegal-memory-access"],
    ["core/sort_u64", "illegal-memory-access"],
    ["img/aa_resolve", "illegal-memory-access"],
    ["img/denoise_atrous", "illegal-memory-access"],
    ["img/fmt_ppm_header", "illegal-memory-access"],
    ["img/write_png_stored", "illegal-memory-access"],
    ["rast/clip_tri_frustum", "illegal-memory-access"],
    ["rast/tri_raster_z", "illegal-memory-access"],
  ]);
  const catalogRoot = join(ROOT, "catalog");
  let selfVerifiedCount = 0;
  for (const group of readdirSync(catalogRoot).sort()) {
    const groupDir = join(catalogRoot, group);
    let entries: string[] = [];
    try {
      entries = readdirSync(groupDir).sort();
    } catch {
      continue;
    }
    for (const entry of entries) {
      const dir = join(groupDir, entry);
      let raw: { verification_mode?: string; id?: string };
      try {
        raw = JSON.parse(readFileSync(join(dir, "contract.json"), "utf8")) as {
          verification_mode?: string;
          id?: string;
        };
      } catch {
        continue;
      }
      if (raw.verification_mode !== "self_verified") continue;
      selfVerifiedCount += 1;
      const report = verifyCatalogBundle(dir);
      const expected = boundaryRefusals.get(raw.id ?? entry);
      if (expected !== undefined) {
        assert.equal(report.ok, false, `${raw.id ?? entry}: expected fail-closed refusal ${expected}`);
        assert.equal(report.code, expected, `${raw.id ?? entry}: ${report.code} ${report.message}`);
      } else {
        assert.equal(report.ok, true, `${raw.id ?? entry}: ${report.code} ${report.message}`);
      }
    }
  }
  assert.ok(selfVerifiedCount >= 20, `expected at least 20 self_verified bundles, found ${String(selfVerifiedCount)}`);
});

// ---------------------------------------------------------------------------
// Part 2: Cross-range tail calls
// ---------------------------------------------------------------------------

test("cross-range tail calls (jmp rel32) verify against callee contract across CLI, stack save/restore, and branches", () => {
  const fnvTable = {
    caller_range_id: "range_main",
    caller_va: 0x1000,
    targets: [{ range_id: "cat_fnv1a", entry_va: 0x1100, contract: leafContractRaw() }],
  };

  // 1. Direct tail call: mov edx, 0x12345678; jmp 0x1100
  const direct = verifyCli("ba 78 56 34 12 e9 f6 00 00 00", { calls: fnvTable });
  assert.equal(direct.status, 0, direct.report.message);
  assert.equal(direct.report.ok, true);
  assert.equal(direct.report.facts?.calls, 1);
  assert.equal(direct.report.facts?.branches, 0);
  assert.equal(direct.report.facts?.stackBytes, 0);
  assert.equal(direct.report.oracle.used, true);

  // 2. Push/pop callee-saved register restored before tail call:
  // push rbx; pop rbx; mov edx, 0x12345678; jmp 0x1100
  const saved = verifyCli("53 5b ba 78 56 34 12 e9 f4 00 00 00", { calls: fnvTable });
  assert.equal(saved.status, 0, saved.report.message);
  assert.equal(saved.report.facts?.calls, 1);
  assert.equal(saved.report.facts?.stackBytes, 8);

  // 3. Explicit local frame released before tail call (zerolang-func-v2):
  // sub rsp, 16; add rsp, 16; mov edx, 0x12345678; jmp 0x1100
  const framed = verifyCli("48 83 ec 10 48 83 c4 10 ba 78 56 34 12 e9 ee 00 00 00", {
    profile: "zerolang-func-v2",
    calls: fnvTable,
  });
  assert.equal(framed.status, 0, framed.report.message);
  assert.equal(framed.report.facts?.calls, 1);
  assert.equal(framed.report.facts?.stackBytes, 16);

  // 4. Conditional branch choosing between early ret and cross-range tail call:
  // test rsi, rsi; jz empty; mov edx, 10; jmp 0x1100; empty: xor eax, eax; ret
  const branched = verifyCli("48 85 f6 74 0a ba 0a 00 00 00 e9 f1 00 00 00 31 c0 c3", { calls: fnvTable });
  assert.equal(branched.status, 0, branched.report.message);
  assert.equal(branched.report.facts?.calls, 1);
  assert.equal(branched.report.facts?.branches, 1);

  // 5. Annotated hex source naming the pinned callee VA on `jmp`:
  const annotated = [
    "0000: ba 78 56 34 12 ; mov edx, 0x12345678",
    "0005: e9 f6 00 00 00 ; jmp 0x1100 (core/fnv1a_64@0.0.0)",
  ].join("\n");
  const fromFile = verifyCli(annotated, { calls: fnvTable, asFile: true });
  assert.equal(fromFile.status, 0, fromFile.report.message);
  assert.deepEqual(fromFile.report.sourceTargets, { lines: 2, labels: 0, checked: 1 });

  // Negative source annotation: wrong target VA on tail call jmp.
  const badAnnotated = annotated.replace("jmp 0x1100", "jmp 0x1101");
  const badFromFile = verifyCli(badAnnotated, { calls: fnvTable, asFile: true });
  assert.equal(badFromFile.status, 1);
  assert.equal(badFromFile.report.code, "branch-target-mismatch");
});

test("cross-range SIMD tail call verifies with caller contract and 16-byte aligned multi-region pointers", () => {
  const calleeRaw = simdContractRaw({
    id: "math/vec3_add_store",
    params: [
      ptrParam("rdi", "write", ["scratch"], spanConst(16), 16),
      ptrParam("rsi", "read", ["buf", "scratch"], spanConst(16), 16),
    ],
    returns: [{ reg: "xmm0", name: "out", kind: "vec4f" }],
    clobbers: ["xmm0", "xmm1", "flags"],
    sideEffect: "mem_write",
    disjointPairs: [["rdi", "rsi"]],
  });
  const callerRaw = simdContractRaw({
    id: "math/wrapper",
    params: [
      ptrParam("rdi", "write", ["scratch"], spanConst(32), 16),
      ptrParam("rsi", "read", ["buf"], spanConst(32), 16),
    ],
    returns: [{ reg: "xmm0", name: "out", kind: "vec4f" }],
    clobbers: ["xmm0", "xmm1", "xmm2", "flags"],
    sideEffect: "mem_write",
  });
  const callsTable = {
    caller_range_id: "range_wrapper",
    caller_va: 0x1000,
    targets: [{ range_id: "cat_vec3_add_store", entry_va: 0x1100, contract: calleeRaw }],
  };
  // movaps xmm2, [rsi+16]; jmp 0x1100
  const ok = verifyCli("0f 28 56 10 e9 f7 00 00 00", {
    profile: "zerolang-simd-v1",
    calls: callsTable,
    contract: callerRaw,
  });
  assert.equal(ok.status, 0, ok.report.message);
  assert.equal(ok.report.facts?.calls, 1);

  // Negative: caller contract declares `rdi` with align 8, callee requires align 16.
  const align8Caller = simdContractRaw({
    id: "math/wrapper_align8",
    params: [
      ptrParam("rdi", "write", ["scratch"], spanConst(32), 8),
      ptrParam("rsi", "read", ["buf"], spanConst(32), 16),
    ],
    returns: [{ reg: "xmm0", name: "out", kind: "vec4f" }],
    clobbers: ["xmm0", "xmm1", "xmm2", "flags"],
    sideEffect: "mem_write",
  });
  const badAlign = verifyCli("0f 28 56 10 e9 f7 00 00 00", {
    profile: "zerolang-simd-v1",
    calls: callsTable,
    contract: align8Caller,
  });
  assert.equal(badAlign.status, 1);
  assert.equal(badAlign.report.code, "contract-precondition-failed");
});

test("negative tail-call tests refuse every invalid target, cycle, stack, capability, precondition, and contract violation", () => {
  const fnvContract = leafContractRaw();
  const baseTable = {
    caller_range_id: "range_main",
    caller_va: 0x1000,
    targets: [{ range_id: "cat_fnv1a", entry_va: 0x1100, contract: fnvContract }],
  };

  // 1. Standalone leaf (no --calls) with out-of-range jmp.
  const noCalls = verifyCli("ba 78 56 34 12 e9 f6 00 00 00");
  assert.equal(noCalls.status, 1);
  assert.equal(noCalls.report.code, "edge-out-of-range");

  // 2. Unpinned target VA (0x1200 not in table).
  const unpinned = verifyCli("ba 78 56 34 12 e9 f6 01 00 00", { calls: baseTable });
  assert.equal(unpinned.status, 1);
  assert.equal(unpinned.report.code, "edge-out-of-range");

  // 3. Disallowed interior offset (+4 inside 0x1100..0x1124).
  const interior = verifyCli("ba 78 56 34 12 e9 fa 00 00 00", { calls: baseTable });
  assert.equal(interior.status, 1);
  assert.equal(interior.report.code, "entry-into-interior");

  // 4. Direct self-recursive tail call.
  const selfCycle = verifyCli("ba 78 56 34 12 e9 f6 00 00 00", {
    calls: {
      caller_range_id: "range_self",
      caller_va: 0x1000,
      targets: [{ range_id: "range_self", entry_va: 0x1100, contract: fnvContract }],
    },
  });
  assert.equal(selfCycle.status, 1);
  assert.equal(selfCycle.report.code, "call-cycle");

  // 5. Mutual recursion via tail call (range_a tail-calls range_b which calls range_a).
  const mutualCycle = verifyCli("ba 78 56 34 12 e9 f6 00 00 00", {
    calls: {
      caller_range_id: "range_a",
      caller_va: 0x1000,
      targets: [{ range_id: "range_b", entry_va: 0x1100, callees: ["range_a"], contract: fnvContract }],
    },
  });
  assert.equal(mutualCycle.status, 1);
  assert.equal(mutualCycle.report.code, "call-cycle");

  // 6. Unbalanced push before tail call (push rbx; mov edx, 1; jmp 0x1100).
  const unpopped = verifyCli("53 ba 01 00 00 00 e9 f5 00 00 00", { calls: baseTable });
  assert.equal(unpopped.status, 1);
  assert.equal(unpopped.report.code, "stack-imbalance");

  // 7. Unreleased local stack frame before tail call (sub rsp, 16; mov edx, 1; jmp 0x1100).
  const unfreedFrame = verifyCli("48 83 ec 10 ba 01 00 00 00 e9 f2 00 00 00", {
    profile: "zerolang-func-v2",
    calls: baseTable,
  });
  assert.equal(unfreedFrame.status, 1);
  assert.equal(unfreedFrame.report.code, "stack-imbalance");

  // 8. Unrestored callee-saved register before tail call (xor ebx, ebx; mov edx, 1; jmp 0x1100).
  const dirtyRbx = verifyCli("31 db ba 01 00 00 00 e9 f4 00 00 00", { calls: baseTable });
  assert.equal(dirtyRbx.status, 1);
  assert.equal(dirtyRbx.report.code, "stack-imbalance");

  // 9. Callee stack_bytes exceeds profile.maxStackBytes (72 > 64 in zerolang-leaf-v1).
  const stackOver = verifyCli("ba 78 56 34 12 e9 f6 00 00 00", {
    calls: {
      caller_range_id: "range_main",
      caller_va: 0x1000,
      targets: [{ range_id: "cat_big_stack", entry_va: 0x1100, contract: leafContractRaw({ stackBytes: 72 }) }],
    },
  });
  assert.equal(stackOver.status, 1);
  assert.equal(stackOver.report.code, "stack-imbalance");

  // 10. Side-effect capability denied (mem_write target from zerolang-leaf-v1).
  const memWriteDenied = verifyCli("ba 78 56 34 12 e9 f6 00 00 00", {
    calls: {
      caller_range_id: "range_main",
      caller_va: 0x1000,
      targets: [{ range_id: "cat_writer", entry_va: 0x1100, contract: leafContractRaw({ sideEffect: "mem_write" }) }],
    },
  });
  assert.equal(memWriteDenied.status, 1);
  assert.equal(memWriteDenied.report.code, "capability-denied");

  // 11. SIMD target denied from zerolang-leaf-v1.
  const simdDenied = verifyCli("e9 fb 00 00 00", {
    calls: {
      caller_range_id: "range_main",
      caller_va: 0x1000,
      targets: [
        {
          range_id: "cat_simd",
          entry_va: 0x1100,
          contract: simdContractRaw({ sideEffect: "pure", params: [], returns: [] }),
        },
      ],
    },
  });
  assert.equal(simdDenied.status, 1);
  assert.equal(simdDenied.report.code, "capability-denied");

  // 12. Integer precondition failed (rdx not initialized -> topVal).
  const badPrecond = verifyCli("e9 fb 00 00 00", { calls: baseTable });
  assert.equal(badPrecond.status, 1);
  assert.equal(badPrecond.report.code, "contract-precondition-failed");

  // 13. Disjointness precondition failed (passing same pointer rdi in both rdi and rdx).
  const disjointCallee = leafContractRaw({
    id: "test/disjoint_cmp",
    params: [
      ptrParam("rdi", "read", ["buf"], spanParam("rsi"), 1),
      ptrParam("rdx", "read", ["buf"], spanParam("rsi"), 1),
      intParam("rsi", "profile.max_input_bytes"),
    ],
    disjointPairs: [["rdi", "rdx"]],
  });
  // mov rdx, rdi; jmp 0x1100
  const badAlias = verifyCli("48 89 fa e9 f8 00 00 00", {
    calls: {
      caller_range_id: "range_main",
      caller_va: 0x1000,
      targets: [{ range_id: "cat_disjoint", entry_va: 0x1100, contract: disjointCallee }],
    },
  });
  assert.equal(badAlias.status, 1);
  assert.equal(badAlias.report.code, "aliasing-unproven");

  // 14. Conditional jcc targeting another range stays edge-out-of-range (not a tail call).
  // test rsi, rsi; jnz 0x1100; xor eax, eax; ret
  const badJcc = verifyCli("48 85 f6 0f 85 f7 00 00 00 31 c0 c3", { calls: baseTable });
  assert.equal(badJcc.status, 1);
  assert.equal(badJcc.report.code, "edge-out-of-range");

  // 15. Unreachable code after tail call jmp is refused.
  const deadAfterTail = verifyCli("ba 78 56 34 12 e9 f6 00 00 00 90 c3", { calls: baseTable });
  assert.equal(deadAfterTail.status, 1);
  assert.equal(deadAfterTail.report.code, "unreachable-instruction");

  // 16a. Caller contract return-value violation: callee returns unbounded 64-bit hash, caller promises 0..1.
  const narrowCaller = leafContractRaw({
    id: "test/narrow_caller",
    clobbers: ["rax", "rcx", "rdx", "r8", "r9", "flags"],
    returns: [{ reg: "rax", name: "flag", kind: "int", width: 64, signed: false, min: 0, max: 1 }],
  });
  const badRetUnknown = verifyCli("ba 78 56 34 12 e9 f6 00 00 00", {
    calls: baseTable,
    contract: narrowCaller,
  });
  assert.equal(badRetUnknown.status, 1);
  assert.equal(badRetUnknown.report.code, "return-value");

  // 16b. Caller contract return-range violation: callee returns 0..255, caller promises 0..1.
  const byteCallee = leafContractRaw({
    id: "test/byte_callee",
    returns: [{ reg: "rax", name: "byte", kind: "int", width: 32, signed: false, min: 0, max: 255 }],
  });
  const badRetRange = verifyCli("ba 78 56 34 12 e9 f6 00 00 00", {
    calls: {
      caller_range_id: "range_main",
      caller_va: 0x1000,
      targets: [{ range_id: "cat_byte", entry_va: 0x1100, contract: byteCallee }],
    },
    contract: narrowCaller,
  });
  assert.equal(badRetRange.status, 1);
  assert.equal(badRetRange.report.code, "return-range-violation");

  // 17. Caller contract preserved-register violation: caller preserves r8, callee clobbers r8.
  const preserveR8Caller = leafContractRaw({
    id: "test/preserve_r8",
    clobbers: ["rax", "rcx", "rdx", "r9", "flags"],
  });
  const badPreserved = verifyCli("ba 78 56 34 12 e9 f6 00 00 00", {
    calls: baseTable,
    contract: preserveR8Caller,
  });
  assert.equal(badPreserved.status, 1);
  assert.equal(badPreserved.report.code, "preserved-register");

  // 18. Caller contract side-effect violation: pure caller tail-calls mem_write callee under func-v2.
  const pureCaller = leafContractRaw({
    id: "test/pure_caller",
    sideEffect: "pure",
    clobbers: ["rax", "rcx", "rdx", "r8", "r9", "flags"],
    params: [
      ptrParam("rdi", "read", ["buf"], spanParam("rsi"), 1),
      intParam("rsi", "profile.max_input_bytes"),
      intParam("rdx", "profile.max_tracked"),
    ],
  });
  const badSideEffect = verifyCli("ba 78 56 34 12 e9 f6 00 00 00", {
    profile: "zerolang-func-v2",
    calls: {
      caller_range_id: "range_main",
      caller_va: 0x1000,
      targets: [{ range_id: "cat_writer", entry_va: 0x1100, contract: leafContractRaw({ sideEffect: "mem_write" }) }],
    },
    contract: pureCaller,
  });
  assert.equal(badSideEffect.status, 1);
  assert.equal(badSideEffect.report.code, "capability-denied");

  // 19. SIMD caller contract declares f32 return in xmm0, callee clobbers xmm0 without returning f32.
  const simdCallerRet = simdContractRaw({
    id: "test/simd_ret_caller",
    returns: [{ reg: "xmm0", name: "out", kind: "f32" }],
    clobbers: ["xmm0", "flags"],
    sideEffect: "pure",
  });
  const simdVoidCallee = simdContractRaw({
    id: "test/simd_void_callee",
    returns: [],
    clobbers: ["xmm0", "flags"],
    sideEffect: "pure",
  });
  const badSimdRet = verifyCli("e9 fb 00 00 00", {
    profile: "zerolang-simd-v1",
    calls: {
      caller_range_id: "range_main",
      caller_va: 0x1000,
      targets: [{ range_id: "cat_void", entry_va: 0x1100, contract: simdVoidCallee }],
    },
    contract: simdCallerRet,
  });
  assert.equal(badSimdRet.status, 1);
  assert.equal(badSimdRet.report.code, "return-value");
});

test("project workflow accepts cross-range tail call to a placed catalog bundle and refuses bad tail call", () => {
  const dir = mkdtempSync(join(tmpdir(), "zerolang-tail-proj-"));
  try {
    const created = runCli([
      "create", dir,
      "--range", "entry:4096:128",
      "--range", "memchr:4224:128",
      "--leaf", "31 c0 c3",
    ]);
    assert.equal(created.status, 0, created.stdout + created.stderr);

    const placed = runCli([
      "catalog", "place",
      "--project", dir,
      "--bundle", join(ROOT, "catalog/core/memchr@0.0.0"),
      "--range", "memchr",
    ]);
    assert.equal(placed.status, 0, placed.stdout + placed.stderr);

    // entry (4096): mov edx, 10 (5 B); jmp rel32 to 4224 (5 B, end=4106, rel=118=0x76).
    const wrote = runCli([
      "write",
      "--project", dir,
      "--range", "entry",
      "--leaf-hex", "ba 0a 00 00 00 e9 76 00 00 00",
    ]);
    assert.equal(wrote.status, 0, wrote.stdout + wrote.stderr);

    const tested = runCli(["test", "--project", dir]);
    assert.equal(tested.status, 0, tested.stdout + tested.stderr);

    // Negative: unbalanced push before tail call into placed memchr is refused by write.
    const badWrite = runCli([
      "write",
      "--project", dir,
      "--range", "entry",
      "--leaf-hex", "53 ba 0a 00 00 00 e9 75 00 00 00",
    ]);
    assert.equal(badWrite.status, 1, badWrite.stdout + badWrite.stderr);
    const badReport = JSON.parse(badWrite.stdout) as { ok: boolean; code: string };
    assert.equal(badReport.ok, false);
    assert.equal(badReport.code, "stack-imbalance");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("readRegularTextFileBounded enforces regular files, no symlinks, fstat limit, and read cap", () => {
  const dir = mkdtempSync(join(tmpdir(), "zerolang-bounded-reader-"));
  try {
    const validPath = join(dir, "contract.json");
    const validContract = simdContractRaw({
      params: [ptrParam("rdi", "write", ["scratch"], spanConst(16))],
      returns: [],
      clobbers: ["xmm0", "flags"],
      termination: { kind: "straight_line", max_iterations: null },
    });
    const validText = JSON.stringify(validContract, null, 2);
    writeFileSync(validPath, validText, "utf8");

    // Exact-size and one-byte-over checks.
    const exactBytes = Buffer.byteLength(validText, "utf8");
    const exactRead = readRegularTextFileBounded(validPath, exactBytes);
    assert.equal(exactRead.ok, true);
    if (exactRead.ok) {
      assert.equal(exactRead.text, validText);
    }
    const overRead = readRegularTextFileBounded(validPath, exactBytes - 1);
    assert.equal(overRead.ok, false);
    if (overRead.ok === false) {
      assert.equal(overRead.kind, "too-large");
      assert.equal(overRead.size, exactBytes);
    }

    // 64 MiB sparse file is rejected by fstat without allocating.
    const huge = join(dir, "huge.json");
    writeFileSync(huge, "");
    truncateSync(huge, 64 * 1024 * 1024);
    const hugeRead = readRegularTextFileBounded(huge, MAX_JSON_CHARS);
    assert.equal(hugeRead.ok, false);
    if (hugeRead.ok === false) {
      assert.equal(hugeRead.kind, "too-large");
    }

    // Post-fstat read cap: on Linux procfs, /proc/cpuinfo is S_IFREG with st_size 0 but reads >16 bytes.
    if (process.platform === "linux" && existsSync("/proc/cpuinfo")) {
      const growingRead = readRegularTextFileBounded("/proc/cpuinfo", 16);
      assert.equal(growingRead.ok, false);
      if (growingRead.ok === false) {
        assert.equal(growingRead.kind, "too-large");
        assert.equal(growingRead.size, 17);
      }
    }

    // Directory is refused as non-regular.
    const dirRead = readRegularTextFileBounded(dir, MAX_JSON_CHARS);
    assert.equal(dirRead.ok, false);
    if (dirRead.ok === false && dirRead.kind === "unreadable") {
      assert.match(dirRead.detail, /not a regular file/);
    } else {
      assert.fail("expected unreadable refusal for directory");
    }

    if (process.platform !== "win32") {
      // Character device directly and through a symlink.
      const devRead = readRegularTextFileBounded("/dev/zero", MAX_JSON_CHARS);
      assert.equal(devRead.ok, false);
      if (devRead.ok === false && devRead.kind === "unreadable") {
        assert.match(devRead.detail, /not a regular file/);
      } else {
        assert.fail("expected unreadable refusal for /dev/zero");
      }

      const symValid = join(dir, "contract-link.json");
      symlinkSync(validPath, symValid);
      const symRead = readRegularTextFileBounded(symValid, MAX_JSON_CHARS);
      assert.equal(symRead.ok, false);
      if (symRead.ok === false && symRead.kind === "unreadable") {
        assert.match(symRead.detail, /symbolic link refused/);
      } else {
        assert.fail("expected symlink refusal");
      }

      const devLink = join(dir, "zero-link.json");
      symlinkSync("/dev/zero", devLink);
      const devLinkRead = readRegularTextFileBounded(devLink, MAX_JSON_CHARS);
      assert.equal(devLinkRead.ok, false);
      if (devLinkRead.ok === false && devLinkRead.kind === "unreadable") {
        assert.match(devLinkRead.detail, /symbolic link refused/);
      } else {
        assert.fail("expected symlink refusal for /dev/zero link");
      }

      const fifo = join(dir, "contract.fifo");
      const mk = spawnSync("mkfifo", [fifo]);
      if (mk.status === 0) {
        const fifoRead = readRegularTextFileBounded(fifo, MAX_JSON_CHARS);
        assert.equal(fifoRead.ok, false);
        if (fifoRead.ok === false && fifoRead.kind === "unreadable") {
          assert.match(fifoRead.detail, /not a regular file/);
        } else {
          assert.fail("expected non-regular refusal for FIFO");
        }

        const fifoLink = join(dir, "fifo-link.json");
        symlinkSync(fifo, fifoLink);
        const fifoLinkRead = readRegularTextFileBounded(fifoLink, MAX_JSON_CHARS);
        assert.equal(fifoLinkRead.ok, false);
        if (fifoLinkRead.ok === false && fifoLinkRead.kind === "unreadable") {
          assert.match(fifoLinkRead.detail, /symbolic link refused/);
        } else {
          assert.fail("expected symlink refusal for FIFO link");
        }
      }
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

function assertContractUsageRefusal(path: string, pattern: RegExp): void {
  const res = runCli([
    "verify-leaf",
    "--profile", "zerolang-simd-v1",
    "--hex", "0f 29 07 c3",
    "--contract", path,
  ]);
  assert.equal(res.status, 2, `expected exit 2 for ${path}, got ${String(res.status)}: ${res.stdout}${res.stderr}`);
  assert.equal(res.stdout, "");
  const err = JSON.parse(res.stderr.trimEnd()) as { ok: boolean; error: string; message: string };
  assert.equal(err.ok, false);
  assert.equal(err.error, "usage");
  assert.match(err.message, pattern);
}

test("verify-leaf --contract refuses an oversize file", () => {
  const dir = mkdtempSync(join(tmpdir(), "zerolang-contract-oversize-"));
  try {
    const huge = join(dir, "huge.json");
    writeFileSync(huge, "");
    truncateSync(huge, MAX_JSON_CHARS + 1);
    assertContractUsageRefusal(huge, /past the 1048576-byte limit/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("verify-leaf --contract refuses a FIFO without blocking", () => {
  if (process.platform === "win32") return;
  const dir = mkdtempSync(join(tmpdir(), "zerolang-contract-fifo-"));
  try {
    const fifo = join(dir, "contract.fifo");
    const mk = spawnSync("mkfifo", [fifo]);
    if (mk.status === 0) {
      assertContractUsageRefusal(fifo, /not a regular file/);
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("verify-leaf --contract refuses a symlink", () => {
  if (process.platform === "win32") return;
  const dir = mkdtempSync(join(tmpdir(), "zerolang-contract-symlink-"));
  try {
    const target = join(dir, "real-contract.json");
    writeFileSync(target, "{}", "utf8");
    const link = join(dir, "contract-link.json");
    symlinkSync(target, link);
    assertContractUsageRefusal(link, /symbolic link refused/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
