/**
 * Contract-driven verification: the obligations a `zerolang-contract-v1` routine
 * contract adds on top of the leaf rules.
 *
 * Every acceptance here has a refusal beside it that must stay a refusal, because the
 * contract engine decides what a catalog routine may do to its caller's memory.
 */
import assert from "node:assert/strict";
import { existsSync, readFileSync, readdirSync } from "node:fs";
import { join } from "node:path";
import { test } from "node:test";

import { DEFAULT_ARCH, archById } from "../src/arch/descriptor.ts";
import { parseJson, type JsonObject } from "../src/catalog/json.ts";
import { discoverCatalogBundleDirs } from "../src/catalog/layout.ts";
import { manifestCodeHexRelPath, validateContract, type RoutineContract } from "../src/catalog/schema.ts";
import { sha256Buffer } from "../src/catalog/validate.ts";
import { verifyContractBytes } from "../src/catalog/verify.ts";
import { parseCallContext, type CallContext } from "../src/verify/calls.ts";
import { emptyFrame, isPtr, noWritten, ptrVal, regIndex, topVal, widenState, type FlowState, type RegVal } from "../src/verify/domain.ts";
import { LEAF_ARM64_PROFILE, arm64ProfileById } from "../src/verify/isa-arm64.ts";
import { LEAF_PROFILE, profileById } from "../src/verify/isa-profile.ts";
import { verifyLeaf, type VerifyResult } from "../src/verify/index.ts";
import { parseHexInput } from "../src/verify/parse-hex.ts";
import { ROOT, readHexFile, readCatalogContract, readCatalogManifestEntry } from "./harness.ts";

const ALL_GPRS: readonly string[] = [
  "rax", "rcx", "rdx", "rbx", "rbp", "rsi", "rdi", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15", "rsp",
];

const ALL_ARM64_GPRS: readonly string[] = [
  "x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7",
  "x8", "x9", "x10", "x11", "x12", "x13", "x14", "x15",
  "x16", "x17", "x18", "x19", "x20", "x21", "x22", "x23",
  "x24", "x25", "x26", "x27", "x28", "x29", "x30", "sp",
];

function bytesOf(hex: string): number[] {
  return hex.trim().split(/\s+/).map((piece) => Number.parseInt(piece, 16));
}

type ContractOptions = {
  clobbers?: string[];
  preserves?: string[];
  stackBytes?: number;
  stackAlign?: number;
  target?: string;
  isaProfile?: string;
  sideEffect?: string;
  termination?: { kind: string; max_iterations: unknown };
  rodata?: { sha256: string; bytes: number; align: number } | null;
};

function preservesFor(clobbers: readonly string[]): string[] {
  const out: string[] = [];
  for (const reg of ALL_GPRS) {
    if (clobbers.indexOf(reg) < 0) {
      out.push(reg);
    }
  }
  return out;
}

/** A contract that passes the schema, with only the fields a test cares about set. */
function contractOf(
  params: unknown[],
  returns: unknown[],
  options: ContractOptions = {},
): RoutineContract {
  const clobbers = options.clobbers ?? ["rax", "rcx", "flags"];
  const abi = {
    params: params,
    returns: returns,
    clobbers: clobbers,
    preserves: options.preserves ?? preservesFor(clobbers.concat(["flags"])),
    stack_bytes: options.stackBytes ?? 0,
    stack_align: options.stackAlign ?? 8,
  };
  const raw = {
    schema: "zerolang-contract-v1",
    id: "test/routine",
    version: "0.0.0",
    target: options.target ?? "linux-x86_64",
    isa_profile: options.isaProfile ?? "zerolang-leaf-v1",
    verification_mode: "self_verified",
    code_sha256: "sha256:" + "0".repeat(64),
    code_bytes: 64,
    rodata: options.rodata ?? null,
    allowed_entry_offsets: [0],
    abi: abi,
    memory: {
      side_effect_class: options.sideEffect ?? "mem_write",
      disjoint_pairs: [],
      writes_only_declared_params: true,
    },
    termination: options.termination ?? { kind: "straight_line", max_iterations: null },
  };
  const parsed = parseJson(JSON.stringify(raw));
  if (parsed.ok === false) {
    throw new Error("contract fixture is not JSON: " + parsed.message);
  }
  const validated = validateContract(parsed.value);
  if (validated.ok === false) {
    const first = validated.errors[0];
    throw new Error("contract fixture rejected: " + (first === undefined ? "?" : first.path + ": " + first.message));
  }
  return validated.value;
}

function ptrParam(
  reg: string,
  access: string,
  regions: string[],
  span: unknown,
  nullable: boolean = false,
): unknown {
  return {
    reg: reg,
    name: reg,
    kind: "ptr",
    access: access,
    regions: regions,
    span_bytes: span,
    align: 1,
    nullable: nullable,
  };
}

function intParam(reg: string, max: unknown, width: number = 64): unknown {
  return { reg: reg, name: reg, kind: "int", width: width, signed: false, min: 0, max: max };
}

function spanConst(value: number): unknown {
  return { op: "const", value: value };
}

function spanParam(reg: string): unknown {
  return { op: "param", reg: reg };
}

function run(hex: string, contract: RoutineContract): VerifyResult {
  return verifyLeaf(bytesOf(hex), LEAF_PROFILE, null, contract);
}

// A store through a write parameter is allowed exactly inside the span it declared.
test("a store inside a declared writable region verifies", () => {
  const contract = contractOf(
    [ptrParam("rdi", "write", ["scratch"], spanConst(8))],
    [],
    { clobbers: ["rax", "flags"] },
  );
  const result = run("88 07 c3", contract);
  assert.equal(result.ok, true, result.message);
});

test("a store one byte past the declared span is refused", () => {
  const contract = contractOf(
    [ptrParam("rdi", "write", ["scratch"], spanConst(8))],
    [],
    { clobbers: ["rax", "flags"] },
  );
  const result = run("88 47 08 c3", contract);
  assert.equal(result.ok, false);
  assert.equal(result.code, "illegal-memory-access");
  assert.match(result.message, /region bounded at 8/);
});

test("a store one byte past the span is refused for a read span as well", () => {
  const contract = contractOf(
    [ptrParam("rdi", "read", ["buf"], spanConst(8))],
    [],
    { clobbers: ["rax", "flags"] },
  );
  const result = run("8a 47 08 c3", contract);
  assert.equal(result.ok, false);
  assert.equal(result.code, "illegal-memory-access");
});

// The input region is read-only whatever the contract says about other regions.
test("a store through a read-only region is refused", () => {
  const contract = contractOf(
    [ptrParam("rdi", "read", ["buf"], spanConst(8))],
    [],
    { clobbers: ["rax", "flags"] },
  );
  const result = run("88 07 c3", contract);
  assert.equal(result.ok, false);
  assert.equal(result.code, "illegal-memory-access");
  assert.match(result.message, /region buf is read-only/);
});

test("a contract that declares write access to a read-only region only is refused", () => {
  const contract = contractOf(
    [ptrParam("rdi", "write", ["buf", "rodata"], spanConst(8))],
    [],
    { clobbers: ["rax", "flags"] },
  );
  const result = run("88 07 c3", contract);
  assert.equal(result.ok, false);
  assert.equal(result.code, "region-permission");
});

// Memory may only be touched through a pointer the contract declares.
test("a store through a register the contract does not declare is refused", () => {
  const contract = contractOf(
    [ptrParam("rdi", "write", ["scratch"], spanConst(8))],
    [],
    { clobbers: ["rax", "flags"] },
  );
  const result = run("88 06 c3", contract);
  assert.equal(result.ok, false);
  assert.equal(result.code, "illegal-memory-access");
  assert.match(result.message, /not a proven pointer/);
});

// Two spans over one region are interchangeable only once the routine proves the two
// length variables equal, which is what span_eq's guard does.
const TWO_SPAN_PARAMS: unknown[] = [
  ptrParam("rdi", "read", ["buf"], spanParam("rsi")),
  ptrParam("rdx", "read", ["buf"], spanParam("rcx")),
  intParam("rsi", "profile.max_input_bytes"),
  intParam("rcx", "profile.max_input_bytes"),
];

test("a second length variable proven equal to the first bounds the access", () => {
  const contract = contractOf(TWO_SPAN_PARAMS, [
    { reg: "rax", name: "value", kind: "int", width: 64, signed: false, min: 0, max: 255 },
  ]);
  // xor eax,eax; cmp rsi,rcx; jne ret; test rsi,rsi; jz ret; mov al,[rdx]; ret
  const result = run("31 c0 48 39 ce 75 07 48 85 f6 74 02 8a 02 c3", contract);
  assert.equal(result.ok, true, result.message);
});

test("a second length variable that is not proven equal refuses the access", () => {
  const contract = contractOf(TWO_SPAN_PARAMS, [
    { reg: "rax", name: "value", kind: "int", width: 64, signed: false, min: 0, max: 255 },
  ]);
  // mov al,[rdx]; ret
  const result = run("8a 02 c3", contract);
  assert.equal(result.ok, false);
  assert.equal(result.code, "illegal-memory-access");
  assert.match(result.message, /not proven equal to the length variable/);
});

// A second region is measured by its own span driver. Relating it to the length variable
// takes the driver's entry value, which a guard on the length variable bounds only while
// the driver still holds what the caller passed.
const DISTINCT_SPAN_REGIONS: unknown[] = [
  ptrParam("rdi", "read", ["buf"], spanParam("rsi")),
  ptrParam("rdx", "write", ["scratch"], spanParam("rcx")),
  intParam("rsi", "profile.max_input_bytes"),
  intParam("rcx", "profile.max_input_bytes"),
];

test("a copy of the length variable into an independent span driver does not bound its region", () => {
  const contract = contractOf(DISTINCT_SPAN_REGIONS, []);
  // mov rcx,rsi; cmp rsi,0x40; jb ret; mov al,[rdx+0x28]; ret
  const result = run("48 89 f1 48 83 fe 40 72 03 8a 42 28 c3", contract);
  assert.equal(result.ok, false);
  assert.equal(result.code, "illegal-memory-access");
  assert.match(result.message, /scratch is measured by rcx/);
});

test("an independently measured region verifies once its entry span is proven equal", () => {
  const contract = contractOf(DISTINCT_SPAN_REGIONS, []);
  // cmp rsi,rcx; jne ret; cmp rsi,0x40; jb ret; mov al,[rdx+0x28]; ret
  const result = run("48 39 ce 75 09 48 83 fe 40 72 03 8a 42 28 c3", contract);
  assert.equal(result.ok, true, result.message);
});

// Return values.
test("a return inside its declared range verifies", () => {
  const contract = contractOf([], [
    { reg: "rax", name: "status", kind: "int", width: 64, signed: false, min: 0, max: 1 },
  ]);
  const result = run("31 c0 c3", contract);
  assert.equal(result.ok, true, result.message);
});

test("a return outside its declared range is refused", () => {
  const contract = contractOf([], [
    { reg: "rax", name: "status", kind: "int", width: 64, signed: false, min: 0, max: 1 },
  ]);
  // mov eax,2; ret
  const result = run("b8 02 00 00 00 c3", contract);
  assert.equal(result.ok, false);
  assert.equal(result.code, "return-range-violation");
});

test("a return the analysis cannot name is refused for a narrow range", () => {
  const contract = contractOf([ptrParam("rdi", "read", ["buf"], spanParam("rsi")), intParam("rsi", "profile.max_input_bytes")], [
    { reg: "rax", name: "status", kind: "int", width: 64, signed: false, min: 0, max: 1 },
  ]);
  // cmp rsi,8; jb ret; mov rax,[rdi]; ret
  const result = run("48 83 fe 08 72 03 48 8b 07 c3", contract);
  assert.equal(result.ok, false);
  assert.equal(result.code, "return-value");
  assert.match(result.message, /no value the analysis can name/);
});

test("a signed return above its declared max is refused", () => {
  const contract = contractOf([], [
    { reg: "rax", name: "status", kind: "int", width: 64, signed: true, min: -1, max: 63 },
  ]);
  // mov eax, 100; ret
  const result = run("b8 64 00 00 00 c3", contract);
  assert.equal(result.ok, false);
  assert.equal(result.code, "return-range-violation");
});

test("a signed return inside its declared max verifies", () => {
  const contract = contractOf([intParam("rdi", "profile.max_input_bytes")], [
    { reg: "rax", name: "status", kind: "int", width: 64, signed: true, min: -1, max: 63 },
  ]);
  // test rdi, rdi; jne +8; mov rax, -1; ret; mov eax, 42; ret
  const result = run("48 85 ff 75 08 48 c7 c0 ff ff ff ff c3 b8 2a 00 00 00 c3", contract);
  assert.equal(result.ok, true, result.message);
});

test("narrow signed 8- and 16-bit negative bit patterns verify within declared min and refuse below min", () => {
  const i8Contract = contractOf([], [
    { reg: "rax", name: "status", kind: "int", width: 8, signed: true, min: -1, max: 100 },
  ]);
  // mov eax, 0xff (-1 in i8); ret -> verifies
  const okI8 = run("b8 ff 00 00 00 c3", i8Contract);
  assert.equal(okI8.ok, true, okI8.message);
  // mov eax, 0xfe (-2 in i8, below min -1); ret -> refused
  const badI8 = run("b8 fe 00 00 00 c3", i8Contract);
  assert.equal(badI8.ok, false);
  assert.equal(badI8.code, "return-range-violation");

  const i16Contract = contractOf([], [
    { reg: "rax", name: "status", kind: "int", width: 16, signed: true, min: -2, max: 1000 },
  ]);
  // mov eax, 0xffff (-1 in i16); ret -> verifies
  const okI16 = run("b8 ff ff 00 00 c3", i16Contract);
  assert.equal(okI16.ok, true, okI16.message);
  // mov eax, 0x0500 (1280 > max 1000); ret -> refused
  const badI16 = run("b8 00 05 00 00 c3", i16Contract);
  assert.equal(badI16.ok, false);
  assert.equal(badI16.code, "return-range-violation");
});

test("negative narrow signed returns satisfy max_param while unguarded positive returns fail closed", () => {
  const i8MaxParam = contractOf([intParam("rdi", "profile.max_input_bytes")], [
    { reg: "rax", name: "status", kind: "int", width: 8, signed: true, min: -1, max: 127, max_param: "rdi" },
  ]);
  // mov eax, 0xff (-1 in i8 <= rdi >= 0); ret -> verifies
  const okNeg = run("b8 ff 00 00 00 c3", i8MaxParam);
  assert.equal(okNeg.ok, true, okNeg.message);
  // mov eax, 0x05 (+5 not proven <= rdi which may be 0); ret -> refused
  const badPos = run("b8 05 00 00 00 c3", i8MaxParam);
  assert.equal(badPos.ok, false);
  assert.equal(badPos.code, "return-range-violation");

  const i16MaxParam = contractOf([intParam("rdi", "profile.max_input_bytes")], [
    { reg: "rax", name: "status", kind: "int", width: 16, signed: true, min: -1, max: 1000, max_param: "rdi" },
  ]);
  // mov eax, 0xffff (-1 in i16 <= rdi >= 0); ret -> verifies
  const okNeg16 = run("b8 ff ff 00 00 c3", i16MaxParam);
  assert.equal(okNeg16.ok, true, okNeg16.message);
});

// Register discipline.
test("writing a preserved register is refused", () => {
  const contract = contractOf([], [], {
    clobbers: ["rax", "flags"],
    preserves: preservesFor(["rax", "flags"]),
  });
  const ok = run("31 c0 c3", contract);
  assert.equal(ok.ok, true, ok.message);
  const bad = run("31 db c3", contract);
  assert.equal(bad.ok, false);
  assert.equal(bad.code, "stack-imbalance");
});

test("a contract still has to restore what it saves", () => {
  const contract = contractOf([], [], { clobbers: ["rax", "flags"] });
  const ok = run("53 5b 31 c0 c3", contract);
  assert.equal(ok.ok, true, ok.message);
  // push rbx; push rbp; pop rbp; ret
  const bad = run("53 55 5d c3", contract);
  assert.equal(bad.ok, false);
  assert.equal(bad.code, "stack-imbalance");
});

// The pinned constant segment.
const RODATA = { sha256: "sha256:" + "1".repeat(64), bytes: 4, align: 1 };

test("a RIP-relative load inside the pinned constant segment verifies", () => {
  const contract = contractOf([], [], { clobbers: ["rax", "flags"], rodata: RODATA, sideEffect: "pure" });
  // 7-byte code: mov al,[rip+1]; ret -> next_rip=6, target=7 == rodataBase (7), [7, 8) in [7, 11)
  const result = run("8a 05 01 00 00 00 c3", contract);
  assert.equal(result.ok, true, result.message);
  // Last byte of rodata: target=10, [10, 11) in [7, 11)
  const lastByte = run("8a 05 04 00 00 00 c3", contract);
  assert.equal(lastByte.ok, true, lastByte.message);
});

test("a RIP-relative load targeting code before rodata or past rodata is refused", () => {
  const contract = contractOf([], [], { clobbers: ["rax", "flags"], rodata: RODATA, sideEffect: "pure" });
  // mov al,[rip+0]; ret -> next_rip=6, target=6 reads the ret byte before rodataBase (7)
  const hitsCode = run("8a 05 00 00 00 00 c3", contract);
  assert.equal(hitsCode.ok, false, "RIP-relative read into code bytes must be refused");
  assert.equal(hitsCode.code, "illegal-memory-access");
  assert.match(hitsCode.message, /before the pinned constant segment/);

  // mov al,[rip+5]; ret -> next_rip=6, target=11 == rodataEnd (11), [11, 12) leaves rodata
  const pastEnd = run("8a 05 05 00 00 00 c3", contract);
  assert.equal(pastEnd.ok, false);
  assert.equal(pastEnd.code, "illegal-memory-access");

  // Aligned rodata (align=16): 7-byte code -> rodataBase=16, rodataEnd=20.
  const alignedRodata = { sha256: "sha256:" + "1".repeat(64), bytes: 4, align: 16 };
  const alignedContract = contractOf([], [], { clobbers: ["rax", "flags"], rodata: alignedRodata, sideEffect: "pure" });
  // target = 6 + 1 = 7 lands in alignment gap before 16 -> refused
  const inGap = run("8a 05 01 00 00 00 c3", alignedContract);
  assert.equal(inGap.ok, false);
  assert.equal(inGap.code, "illegal-memory-access");
  // target = 6 + 10 = 16 -> inside [16, 20) -> accepted
  const alignedOk = run("8a 05 0a 00 00 00 c3", alignedContract);
  assert.equal(alignedOk.ok, true, alignedOk.message);
});

test("a RIP-relative store into the constant segment is refused", () => {
  const contract = contractOf([], [], { clobbers: ["rax", "flags"], rodata: RODATA });
  const result = run("88 05 00 00 00 00 c3", contract);
  assert.equal(result.ok, false);
  assert.equal(result.code, "illegal-memory-access");
});

test("a RIP-relative load with no constant segment declared is refused", () => {
  const contract = contractOf([], [], { clobbers: ["rax", "flags"], sideEffect: "pure" });
  const result = run("8a 05 00 00 00 00 c3", contract);
  assert.equal(result.ok, false);
  assert.equal(result.code, "illegal-memory-access");
  assert.match(result.message, /declares none/);
});

// Strided copy loops: the rounded-down trip count and the aligned stride are what prove
// the wide loads stay inside the span.
const COPY_PARAMS: unknown[] = [
  ptrParam("rdi", "write", ["scratch", "arena", "framebuf", "stack"], spanParam("rdx")),
  ptrParam("rsi", "read", ["buf", "rodata", "scratch"], spanParam("rdx")),
  intParam("rdx", "profile.max_copy_bytes"),
];

test("a strided copy loop that rounds its trip count verifies", () => {
  const contract = contractOf(COPY_PARAMS, [], {
    clobbers: ["rax", "rcx", "r8", "r9", "flags"],
    termination: { kind: "bounded_loop", max_iterations: spanParam("rdx") },
  });
  // xor ecx,ecx; mov r9,rdx; and r9,-8; jz done; L: mov r8,[rsi+rcx];
  // mov [rdi+rcx],r8; add rcx,8; cmp rcx,r9; jb L; done: ret
  const result = run("31 c9 49 89 d1 49 83 e1 f8 74 11 4c 8b 04 0e 4c 89 04 0f 48 83 c1 08 4c 39 c9 72 ef c3", contract);
  assert.equal(result.ok, true, result.message);
});

test("a strided copy loop with no rounded trip count is refused", () => {
  const contract = contractOf(COPY_PARAMS, [], {
    clobbers: ["rax", "rcx", "r8", "r9", "flags"],
    termination: { kind: "bounded_loop", max_iterations: spanParam("rdx") },
  });
  // xor ecx,ecx; L: mov r8,[rsi+rcx]; mov [rdi+rcx],r8; add rcx,8;
  // cmp rcx,rdx; jb L; done: ret
  const result = run("31 c9 4c 8b 04 0e 4c 89 04 0f 48 83 c1 08 48 39 d1 72 ef c3", contract);
  assert.equal(result.ok, false, "a stride loop guarded only by the copy length must be refused");
  assert.equal(result.code, "illegal-memory-access");
});

// A span the analysis cannot bound leaves nothing to check the access against.
test("a span with no bound in the tracked domain is refused", () => {
  const contract = contractOf(
    [ptrParam("rdi", "write", ["scratch"], { op: "sub", a: spanParam("rdx"), b: spanConst(1) }), intParam("rdx", "profile.max_input_bytes")],
    [],
    { clobbers: ["rax", "flags"] },
  );
  const result = run("88 07 c3", contract);
  assert.equal(result.ok, false);
  assert.equal(result.code, "contract-unsupported");
});

/**
 * The catalog routines the contract engine proves today, and the reason it refuses each
 * of the rest. `zero catalog verify` is the acceptance gate for the catalog; this table is
 * the boundary between the two engines, so a change to either shows up here.
 *
 * A bundle longer than the profile's leaf maximum is refused for its size before anything
 * is decoded or checked against the allowlist, so those rows read `capacity-overflow` even
 * though the bundle's own profile proves the routine.
 */
const CATALOG_REFUSALS: { id: string; version?: string; code: string }[] = [
  { id: "arena/alloc", code: "return-value" },
  // Strict SIntVal return range-checking catches the non-relational interval join over-approximation
  // (-1..16 vs declared -1..12) on the binary-search bit-scan in size_class_index.
  { id: "arena/size_class_index", code: "return-range-violation" },
  { id: "arena-arm64/size_class_index", code: "return-range-violation" },
  { id: "core/fmt_i64_dec", code: "capacity-overflow" },
  { id: "core/fmt_u64_dec", code: "non-monotone-back-edge" },
  { id: "core/fmt_u64_hex", code: "non-monotone-back-edge" },
  { id: "core/memchr_sse2", code: "opcode-not-allowed" },
  { id: "core/memcmp_sse2", code: "opcode-not-allowed" },
  { id: "core/sort_u64", code: "contract-unsupported" },
  { id: "core-arm64/sort_u64", code: "contract-unsupported" },
  { id: "core/strnlen_sse2", code: "opcode-not-allowed" },
  /* The geom bundles declare the SIMD profile, so the v1 leaf profile refuses them.
   * `zero catalog verify` proves them against their own contract. */
  { id: "geom-arm64/mesh_aabb", code: "non-monotone-back-edge" },
  { id: "geom-arm64/mesh_smooth_normals", code: "non-monotone-back-edge" },
  { id: "geom-arm64/mesh_tangents_accum", code: "non-monotone-back-edge" },
  { id: "geom-arm64/mesh_tangents_ortho", code: "non-monotone-back-edge" },
  { id: "geom/bvh_build_sah", code: "capacity-overflow" },
  { id: "geom/bvh_traverse", code: "capacity-overflow" },
  { id: "geom/grid_traverse", code: "capacity-overflow" },
  { id: "geom/mesh_aabb", code: "capacity-overflow" },
  { id: "geom/mesh_smooth_normals", code: "capacity-overflow" },
  { id: "geom/ray_aabb", code: "capacity-overflow" },
  { id: "geom/ray_heightfield", code: "capacity-overflow" },
  { id: "geom/ray_tri", code: "capacity-overflow" },
  { id: "geom/sdf_round_box", code: "opcode-not-allowed" },
  /* The SIMD img bundles declare zerolang-simd-v1, so the v1 leaf profile refuses them.
   * `zero catalog verify` proves them against their own contract. */
  { id: "img/aa_resolve", code: "capacity-overflow" },
  { id: "img/denoise_atrous", code: "capacity-overflow" },
  { id: "img/fmt_ppm_header", code: "capacity-overflow" },
  { id: "img/linear_to_srgb", code: "capacity-overflow" },
  { id: "img/tonemap_aces", code: "opcode-not-allowed" },
  { id: "img/tonemap_agx", code: "capacity-overflow" },
  { id: "img/write_png_stored", code: "capacity-overflow" },
  { id: "img/write_png_stream", code: "capacity-overflow" },
  // The math routines declare zerolang-simd-v1. The v1 leaf profile refuses the ones over
  // its leaf maximum for their size, and the rest by instruction class. The SIMD profile
  // proves them in catalog-3d-math.test.ts.
  { id: "math/exp_f32", code: "capacity-overflow" },
  { id: "math/log_f32", code: "capacity-overflow" },
  { id: "math/mat4_lookat", code: "capacity-overflow" },
  { id: "math/mat4_mul", code: "opcode-not-allowed" },
  { id: "math/mat4_mul_vec4", code: "opcode-not-allowed" },
  { id: "math/mat4_perspective", code: "opcode-not-allowed" },
  { id: "math/onb_frisvad", code: "capacity-overflow" },
  { id: "math/pow_f32", code: "capacity-overflow" },
  { id: "math/sincos_f32", code: "capacity-overflow" },
  { id: "math/smoothstep_f32", code: "opcode-not-allowed" },
  { id: "math/vec3_cross", code: "opcode-not-allowed" },
  { id: "math/vec3_dot", code: "opcode-not-allowed" },
  { id: "math/vec3_norm", code: "opcode-not-allowed" },
  { id: "math/vec3_reflect", code: "opcode-not-allowed" },
  /* The rast bundles declare the SIMD profile, so the v1 leaf profile refuses them.
   * `zero catalog verify` proves them against their own contract. */
  { id: "rast/clip_tri_frustum", code: "capacity-overflow" },
  { id: "rast/tri_raster_z", code: "capacity-overflow" },
  { id: "rast/zbuf_clear", code: "opcode-not-allowed" },
  /* The rng bundles declare the SIMD profile. The v1 leaf profile refuses the vector
   * opcodes of the ones within its size limit and, for the larger ones, the size itself.
   * `zero catalog verify` proves them against their own contract. */
  { id: "rng/pcg32", code: "opcode-not-allowed" },
  { id: "rng/sample_disk", code: "capacity-overflow" },
  { id: "rng/sample_hemi_cos", code: "capacity-overflow" },
  { id: "rng/sobol_2d", code: "opcode-not-allowed" },
  /* The shade bundles declare the SIMD profile, so the v1 leaf profile refuses them.
   * `zero catalog verify` proves them against their own contract. */
  { id: "shade/brdf_ggx_eval", code: "capacity-overflow" },
  { id: "shade/brdf_ggx_sample", code: "capacity-overflow" },
  { id: "shade/brdf_lambert", code: "opcode-not-allowed" },
  { id: "shade/bump_perturb", code: "opcode-not-allowed" },
  { id: "shade/fbm_ridged_2d", code: "capacity-overflow" },
  { id: "shade/fresnel_schlick", code: "opcode-not-allowed" },
  { id: "shade/mis_power", code: "opcode-not-allowed" },
  { id: "shade/noise_grad_2d", code: "capacity-overflow" },
  { id: "shade/noise_grad_3d", code: "capacity-overflow" },
  { id: "shade/sky_atmosphere", code: "capacity-overflow" },
  { id: "shade/sky_nishita", code: "capacity-overflow" },
  { id: "sys/close", code: "opcode-not-allowed" },
  { id: "sys/exit", code: "opcode-not-allowed" },
  { id: "sys/fstat", code: "opcode-not-allowed" },
  { id: "sys/futex_wait", code: "opcode-not-allowed" },
  { id: "sys/futex_wake", code: "opcode-not-allowed" },
  { id: "sys/getcwd", code: "opcode-not-allowed" },
  { id: "sys/getdents64", code: "opcode-not-allowed" },
  { id: "sys/mmap", code: "opcode-not-allowed" },
  { id: "sys/mmap_guarded", code: "opcode-not-allowed" },
  { id: "sys/mprotect_guarded", code: "opcode-not-allowed" },
  { id: "sys/munmap", code: "opcode-not-allowed" },
  { id: "sys/newfstatat", code: "opcode-not-allowed" },
  { id: "sys/open", code: "opcode-not-allowed" },
  { id: "sys/openat", code: "opcode-not-allowed" },
  { id: "sys/read", code: "opcode-not-allowed" },
  { id: "sys/seccomp_install", code: "opcode-not-allowed" },
  { id: "sys/spawn_worker", code: "capacity-overflow" },
  { id: "sys/write", code: "opcode-not-allowed" },
  { id: "sys/write_all", code: "opcode-not-allowed" },
  { id: "sys-arm64/close", code: "opcode-not-allowed" },
  { id: "sys-arm64/exit", code: "opcode-not-allowed" },
  { id: "sys-arm64/fstat", code: "opcode-not-allowed" },
  { id: "sys-arm64/futex_wait", code: "opcode-not-allowed" },
  { id: "sys-arm64/futex_wake", code: "opcode-not-allowed" },
  { id: "sys-arm64/getcwd", code: "opcode-not-allowed" },
  { id: "sys-arm64/getdents64", code: "opcode-not-allowed" },
  { id: "sys-arm64/mmap", code: "opcode-not-allowed" },
  { id: "sys-arm64/mmap_guarded", code: "opcode-not-allowed" },
  { id: "sys-arm64/mprotect_guarded", code: "opcode-not-allowed" },
  { id: "sys-arm64/munmap", code: "opcode-not-allowed" },
  { id: "sys-arm64/newfstatat", code: "opcode-not-allowed" },
  { id: "sys-arm64/openat", code: "opcode-not-allowed" },
  { id: "sys-arm64/read", code: "opcode-not-allowed" },
  { id: "sys-arm64/seccomp_install", code: "opcode-not-allowed" },
  { id: "sys-arm64/spawn_worker", code: "opcode-not-allowed" },
  { id: "sys-arm64/write", code: "opcode-not-allowed" },
  { id: "sys-arm64/write_all", code: "opcode-not-allowed" },
  // `zerolang-func-v2` routines larger than the leaf profile's 128-byte limit, refused before
  // decoding; their own profile verifies them (`zero catalog verify --dir`).
  { id: "utf8/validate", code: "capacity-overflow" },
  { id: "utf8/decode_one", code: "capacity-overflow" },
  { id: "utf8/encode_one", code: "capacity-overflow" },
  { id: "codec/csv_next_field_len", code: "capacity-overflow" },
  { id: "crypto/chacha20_qr", code: "opcode-not-allowed" },
  { id: "json/number_end", code: "capacity-overflow" },
  { id: "json/string_end", code: "capacity-overflow" },
  { id: "http/chunk_size_parse", code: "capacity-overflow" },
  { id: "http/eoh_scan", code: "capacity-overflow" },
  { id: "http/req_line_method", code: "capacity-overflow" },
  { id: "net/ipv4_parse", code: "capacity-overflow" },
  { id: "time/rfc3339_date_valid", code: "capacity-overflow" },
  { id: "color/rgb16_matrix3x3_q14", code: "capacity-overflow" },
  { id: "img/box_downsample2x_rgb8", code: "capacity-overflow" },
  { id: "img/rgba8_alpha_over", code: "capacity-overflow" },
  { id: "img/qoi_header_parse", code: "capacity-overflow" },
  { id: "img/qoi_op_decode_rgba", code: "capacity-overflow" },
  { id: "audio/biquad_filter_stereo", code: "capacity-overflow" },
  { id: "img/jpeg_sof0_parse", code: "capacity-overflow" },
  { id: "img/ycbcr_to_rgb8", code: "capacity-overflow" },
  { id: "img/rgb8_to_ycbcr", code: "capacity-overflow" },
  { id: "img/webp_vp8x_parse", code: "capacity-overflow" },
  { id: "img/rgbe_to_rgb16_exp", code: "capacity-overflow" },
  { id: "audio/f32_to_s16_stereo", code: "opcode-not-allowed" },
  { id: "audio/mix_add_gain_f32", code: "opcode-not-allowed" },
  { id: "audio/fft_butterfly_f32", code: "capacity-overflow" },
  { id: "audio/fm_op_step", code: "capacity-overflow" },
  { id: "audio/soft_clip_cubic_f32", code: "opcode-not-allowed" },
  // Wave 3a audio routines declare zerolang-simd-v1 (x86_64) or dual dynamic spans (ring-buffer/granular arm64).
  { id: "audio/ambisonics_foa_encode_f32", code: "opcode-not-allowed" },
  { id: "audio-arm64/binaural_hrtf_itd_ild_f32", code: "illegal-memory-access" },
  { id: "audio/binaural_hrtf_itd_ild_f32", code: "capacity-overflow" },
  { id: "audio/biquad_coeffs_eq_f32", code: "capacity-overflow" },
  { id: "audio/biquad_filter_mono_f32", code: "capacity-overflow" },
  { id: "audio-arm64/chorus_flanger_f32", code: "illegal-memory-access" },
  { id: "audio/chorus_flanger_f32", code: "capacity-overflow" },
  { id: "audio/clip_detect_count_f32", code: "opcode-not-allowed" },
  { id: "audio/comp_limiter_f32", code: "capacity-overflow" },
  { id: "audio/deesser_split_f32", code: "capacity-overflow" },
  { id: "audio-arm64/delay_line_fb_f32", code: "illegal-memory-access" },
  { id: "audio/delay_line_fb_f32", code: "capacity-overflow" },
  { id: "audio/distance_atten_rolloff_f32", code: "capacity-overflow" },
  { id: "audio-arm64/doppler_delay_shift_f32", code: "illegal-memory-access" },
  { id: "audio/doppler_delay_shift_f32", code: "capacity-overflow" },
  { id: "audio/env_adsr_f32", code: "capacity-overflow" },
  { id: "audio/fft_mag_phase_f32", code: "opcode-not-allowed" },
  { id: "audio-arm64/granular_grain_add_f32", code: "illegal-memory-access" },
  { id: "audio/granular_grain_add_f32", code: "capacity-overflow" },
  { id: "audio/loudness_gain_norm_f32", code: "capacity-overflow" },
  { id: "audio/lufs_kweight_energy_f32", code: "capacity-overflow" },
  { id: "audio/multiband_comp_2band_f32", code: "capacity-overflow" },
  { id: "audio/noise_gate_f32", code: "capacity-overflow" },
  { id: "audio/noise_white_pink_f32", code: "capacity-overflow" },
  { id: "audio/osc_polyblep_f32", code: "capacity-overflow" },
  { id: "audio/pan_stereo_law_f32", code: "capacity-overflow" },
  { id: "audio/phaser_4stage_f32", code: "capacity-overflow" },
  { id: "audio/pvoc_phase_advance_f32", code: "capacity-overflow" },
  { id: "audio/pvoc_resynth_bin_f32", code: "capacity-overflow" },
  { id: "audio-arm64/reverb_allpass_f32", code: "illegal-memory-access" },
  { id: "audio/reverb_allpass_f32", code: "opcode-not-allowed" },
  { id: "audio-arm64/reverb_comb_lp_f32", code: "illegal-memory-access" },
  { id: "audio/reverb_comb_lp_f32", code: "capacity-overflow" },
  { id: "audio/reverb_fdn4_mix_f32", code: "capacity-overflow" },
  { id: "audio/sidechain_duck_f32", code: "capacity-overflow" },
  { id: "audio/spectral_noise_gate_f32", code: "capacity-overflow" },
  { id: "audio/stereo_ms_width_f32", code: "opcode-not-allowed" },
  { id: "audio/synth_additive_voice_f32", code: "capacity-overflow" },
  { id: "audio/true_peak_4x_f32", code: "capacity-overflow" },
  { id: "audio/waveshape_overdrive_f32", code: "capacity-overflow" },
  { id: "audio/window_hann_f32", code: "opcode-not-allowed" },
  // Wave 3a Batch 2 audio routines declare zerolang-simd-v1 (x86_64).
  { id: "audio/bitcrusher_decimate_f32", code: "capacity-overflow" },
  { id: "audio/crossfade_equal_power_f32", code: "opcode-not-allowed" },
  { id: "audio/dc_block_f32", code: "opcode-not-allowed" },
  { id: "audio/deinterleave_stereo_f32", code: "opcode-not-allowed" },
  { id: "audio/env_follower_rms_f32", code: "opcode-not-allowed" },
  { id: "audio/expander_downward_f32", code: "capacity-overflow" },
  { id: "audio/gain_ramp_smooth_f32", code: "opcode-not-allowed" },
  { id: "audio/interleave_stereo_f32", code: "opcode-not-allowed" },
  { id: "audio/lfo_waveform_f32", code: "capacity-overflow" },
  { id: "audio/linkwitz_riley_split_f32", code: "opcode-not-allowed" },
  { id: "audio/lookahead_gain_smooth_f32", code: "capacity-overflow" },
  { id: "audio/moog_ladder_4pole_f32", code: "capacity-overflow" },
  { id: "audio/ring_mod_tremolo_f32", code: "capacity-overflow" },
  { id: "audio/spectral_centroid_flux_f32", code: "opcode-not-allowed" },
  { id: "audio/stereo_correlation_f32", code: "opcode-not-allowed" },
  { id: "audio/stereo_widener_haas_f32", code: "capacity-overflow" },
  { id: "audio/svf_cytomic_f32", code: "capacity-overflow" },
  { id: "audio/transient_shaper_f32", code: "capacity-overflow" },
  { id: "audio/window_blackman_f32", code: "capacity-overflow" },
  { id: "audio/zero_crossing_rate_f32", code: "opcode-not-allowed" },
  { id: "phys/aabb2d_overlap_mtv", code: "capacity-overflow" },
  { id: "phys/verlet_step_2d", code: "opcode-not-allowed" },
  { id: "regex/group_end_off", code: "capacity-overflow" },
  { id: "png/unfilter_row", code: "capacity-overflow" },
  { id: "png/ihdr_parse_dims", code: "capacity-overflow" },
  { id: "compress/lz4_block_decompress", code: "capacity-overflow" },
  { id: "color/icc_header_parse", code: "capacity-overflow" },
  { id: "video/block_match_sad_8x8", code: "capacity-overflow" },
  { id: "video/chroma_key_spill_rgba8", code: "capacity-overflow" },
  { id: "video/depth_composite_rgba8", code: "capacity-overflow" },
  { id: "video/ebml_elem_hdr_parse", code: "capacity-overflow" },
  { id: "video/edl_cmx3600_event_parse", code: "capacity-overflow" },
  { id: "video/fast9_corner_test", code: "capacity-overflow" },
  { id: "video/harris_corner_score", code: "capacity-overflow" },
  { id: "video/homography_project_q16", code: "capacity-overflow" },
  { id: "video/isobmff_box_hdr_parse", code: "capacity-overflow" },
  { id: "video/isobmff_stsz_sample_offset", code: "capacity-overflow" },
  { id: "video/isobmff_stts_sample_time", code: "capacity-overflow" },
  { id: "video/layer_blend_rgba8", code: "capacity-overflow" },
  { id: "video/lucas_kanade_flow_q8", code: "capacity-overflow" },
  { id: "video/luma_key_rgba8", code: "capacity-overflow" },
  { id: "video/matte_edge_refine_u8", code: "capacity-overflow" },
  { id: "video/otio_rational_time_parse", code: "capacity-overflow" },
  { id: "video/perspective_warp_u8", code: "capacity-overflow" },
  { id: "video/porter_duff_premul_rgba8", code: "capacity-overflow" },
  { id: "video/rgb8_to_yuv444", code: "capacity-overflow" },
  { id: "video/smpte_frames_to_tc", code: "capacity-overflow" },
  { id: "video/smpte_tc_to_frames", code: "capacity-overflow" },
  { id: "video/stab_smooth_transforms_q16", code: "capacity-overflow" },
  { id: "video/y4m_header_parse", code: "capacity-overflow" },
  { id: "video/yuv420_quad_to_rgb8", code: "capacity-overflow" },
  { id: "video/yuv422_to_rgb8", code: "capacity-overflow" },
  { id: "video/yuv444_to_rgb8", code: "capacity-overflow" },
  { id: "mat/pbr_layer_blend", code: "capacity-overflow" },
  { id: "mat/proc_perlin_fbm_2d", code: "capacity-overflow" },
  { id: "mat/proc_simplex_worley_2d", code: "capacity-overflow" },
  { id: "mesh3d/glb_header_chunk_parse", code: "capacity-overflow" },
  { id: "mesh3d/gltf_accessor_stride", code: "capacity-overflow" },
  { id: "mesh3d/mikktspace_tri_tangent", code: "capacity-overflow" },
  { id: "mesh3d/obj_face_triplet_parse", code: "capacity-overflow" },
  { id: "mesh3d/obj_line_classify", code: "capacity-overflow" },
  { id: "mesh3d/ply_header_parse", code: "capacity-overflow" },
  { id: "mesh3d/stl_classify_and_count", code: "capacity-overflow" },
  { id: "tex/bake_uv_tri_raster", code: "capacity-overflow" },
  { id: "tex/bc12345_block_decode", code: "capacity-overflow" },
  { id: "tex/bc67_mode_decode", code: "capacity-overflow" },
  { id: "tex/dds_header_parse", code: "capacity-overflow" },
  { id: "tex/height_to_normal_rgba8", code: "capacity-overflow" },
  { id: "tex/ktx2_header_parse", code: "capacity-overflow" },
  { id: "tex/mipmap_box2x_rgba8", code: "capacity-overflow" },
  { id: "tex/sample_bilinear_rgba8", code: "capacity-overflow" },
  { id: "tex/sample_trilinear_aniso_rgba8", code: "capacity-overflow" },
  { id: "vdb/nanovdb_grid_read", code: "capacity-overflow" },
  // Multi-region ARM64 func-v2 routines proved by `zero catalog verify --dir`.
  { id: "tex-arm64/height_to_normal_rgba8", code: "illegal-memory-access" },
  { id: "tex-arm64/mipmap_box2x_rgba8", code: "illegal-memory-access" },
  { id: "audio/channel_mix_f32", code: "capacity-overflow" },
  { id: "audio/dither_tpdf_s16", code: "capacity-overflow" },
  { id: "audio/resample_polyphase_f32", code: "capacity-overflow" },
  { id: "caption/ass_dialogue_parse", code: "capacity-overflow" },
  { id: "caption/ass_time_parse", code: "capacity-overflow" },
  { id: "caption/cue_timing_parse", code: "capacity-overflow" },
  { id: "caption/srt_time_parse", code: "capacity-overflow" },
  { id: "caption/vtt_time_parse", code: "capacity-overflow" },
  { id: "flac/frame_hdr_parse", code: "capacity-overflow" },
  { id: "flac/rice_residual_decode", code: "capacity-overflow" },
  { id: "flac/streaminfo_parse", code: "capacity-overflow" },
  { id: "midi/event_parse", code: "capacity-overflow" },
  { id: "midi/smf_hdr_parse", code: "capacity-overflow" },
  { id: "mp3/alias_reduce_f32", code: "capacity-overflow" },
  { id: "mp3/frame_hdr_parse", code: "capacity-overflow" },
  { id: "mp3/ms_stereo_f32", code: "opcode-not-allowed" },
  { id: "mp3/side_info_parse", code: "capacity-overflow" },
  { id: "music/beat_peak_pick", code: "capacity-overflow" },
  { id: "music/onset_flux_f32", code: "opcode-not-allowed" },
  { id: "music/pianoroll_note_ops", code: "capacity-overflow" },
  { id: "music/quantize_ticks", code: "capacity-overflow" },
  { id: "music/tempo_tick_to_us", code: "capacity-overflow" },
  { id: "ogg/page_parse", code: "capacity-overflow" },
  { id: "ogg/vorbis_floor1_curve", code: "capacity-overflow" },
  { id: "ogg/vorbis_id_hdr_parse", code: "capacity-overflow" },
  { id: "ogg/vorbis_imdct_overlap", code: "opcode-not-allowed" },
  { id: "riff/aiff_comm_parse", code: "capacity-overflow" },
  { id: "riff/chunk_find", code: "capacity-overflow" },
  { id: "riff/chunk_write", code: "capacity-overflow" },
  { id: "riff/wav_fmt_parse", code: "capacity-overflow" },
  { id: "riff/wav_hdr_write", code: "capacity-overflow" },
  { id: "vec2d/blend_hsl_rgba8", code: "capacity-overflow" },
  { id: "vec2d/blend_separable_rgba8", code: "capacity-overflow" },
  { id: "vec2d/clip_mask_apply_rgba8", code: "capacity-overflow" },
  { id: "vec2d/cubic_bezier_split", code: "capacity-overflow" },
  { id: "vec2d/cubic_flatness_l1", code: "capacity-overflow" },
  { id: "vec2d/grad_conic_t", code: "capacity-overflow" },
  { id: "vec2d/grad_linear_span", code: "capacity-overflow" },
  { id: "vec2d/grad_radial_t", code: "capacity-overflow" },
  { id: "vec2d/point_in_poly_winding", code: "capacity-overflow" },
  { id: "vec2d/porter_duff_rgba8", code: "capacity-overflow" },
  { id: "vec2d/quad_bezier_flatten", code: "capacity-overflow" },
  { id: "vec2d/raster_edge_accum", code: "capacity-overflow" },
  { id: "vec2d/seg_intersect_2d", code: "capacity-overflow" },
  { id: "vec2d/stroke_cap_quad", code: "capacity-overflow" },
  { id: "vec2d/stroke_join_eval", code: "capacity-overflow" },
  { id: "vec2d/svg_path_next_cmd", code: "capacity-overflow" },
  { id: "vec2d/svg_path_parse_num", code: "capacity-overflow" },
  { id: "font/uax14_break_class", code: "capacity-overflow" },
  { id: "font/fvar_axis_normalize", code: "opcode-not-allowed" },
  { id: "font/gvar_tuple_scalar", code: "capacity-overflow" },
  { id: "font/loca_glyph_span", code: "capacity-overflow" },
  { id: "font/hmtx_lookup", code: "capacity-overflow" },
  { id: "font/glyf_header_parse", code: "capacity-overflow" },
  { id: "font/cff_t2_num_decode", code: "capacity-overflow" },
  { id: "font/woff2_header_parse", code: "capacity-overflow" },
  { id: "font/sfnt_table_find", code: "capacity-overflow" },
  { id: "font/cmap_fmt12_lookup", code: "capacity-overflow" },
  { id: "font/kern_fmt0_lookup", code: "capacity-overflow" },
  { id: "font/cmap_fmt4_lookup", code: "capacity-overflow" },
  { id: "font/cff_index_entry", code: "capacity-overflow" },
  { id: "font/glyph_edge_coverage_row", code: "capacity-overflow" },
  { id: "font/line_wrap_greedy", code: "capacity-overflow" },
  { id: "font/latin_ligature_sub", code: "capacity-overflow" },
  { id: "font/latin_shape_positions", code: "capacity-overflow" },
  { id: "font/glyf_simple_decode", code: "capacity-overflow" },
  { id: "font/path_polyline_sample", code: "capacity-overflow" },
  /* Wave 6a modeling, geometry, and environment SIMD/NEON bundles; `zero catalog verify`
   * proves each against its own declared profile and contract. */
  { id: "env/lsystem_turtle_branch", code: "capacity-overflow" },
  { id: "env-arm64/lsystem_turtle_branch", code: "illegal-memory-access" },
  { id: "env/poisson_disk_scatter", code: "capacity-overflow" },
  { id: "env/rock_displace_mesh", code: "capacity-overflow" },
  { id: "env/terrain_fbm_heightfield", code: "capacity-overflow" },
  { id: "env/terrain_hydraulic_droplet", code: "capacity-overflow" },
  { id: "env/terrain_thermal_erosion", code: "capacity-overflow" },
  { id: "geom/bezier_cubic_eval", code: "capacity-overflow" },
  { id: "geom/halfedge_build_twins", code: "capacity-overflow" },
  { id: "geom-arm64/halfedge_build_twins", code: "illegal-memory-access" },
  { id: "geom/halfedge_edge_flip", code: "capacity-overflow" },
  { id: "geom-arm64/halfedge_edge_flip", code: "illegal-memory-access" },
  { id: "geom/instance_trs_mat4_batch", code: "capacity-overflow" },
  { id: "geom/marching_cubes_cell", code: "capacity-overflow" },
  { id: "geom/mc_edge_interp", code: "capacity-overflow" },
  { id: "geom/mesh_bevel_vertex", code: "capacity-overflow" },
  { id: "geom/mesh_extrude_face", code: "capacity-overflow" },
  { id: "geom-arm64/mesh_extrude_face", code: "illegal-memory-access" },
  { id: "geom/mesh_gen_box", code: "capacity-overflow" },
  { id: "geom/mesh_gen_grid", code: "capacity-overflow" },
  { id: "geom-arm64/mesh_gen_grid", code: "illegal-memory-access" },
  { id: "geom/mesh_inset_face", code: "capacity-overflow" },
  { id: "geom-arm64/mesh_inset_face", code: "illegal-memory-access" },
  { id: "geom/mesh_lathe_profile", code: "capacity-overflow" },
  { id: "geom-arm64/mesh_lathe_profile", code: "illegal-memory-access" },
  { id: "geom/mesh_loft_rings", code: "capacity-overflow" },
  { id: "geom/nurbs_curve_eval", code: "capacity-overflow" },
  { id: "geom/nurbs_surface_eval", code: "capacity-overflow" },
  { id: "geom/orient2d_exact", code: "opcode-not-allowed" },
  { id: "geom/orient3d_exact", code: "capacity-overflow" },
  { id: "geom/qem_edge_cost", code: "capacity-overflow" },
  { id: "geom/qem_quadric_accum", code: "capacity-overflow" },
  { id: "geom/remesh_edge_classify", code: "capacity-overflow" },
  { id: "geom/remesh_tangential_smooth", code: "capacity-overflow" },
  { id: "geom/sdf_capsule", code: "capacity-overflow" },
  { id: "geom/sdf_smooth_ops", code: "capacity-overflow" },
  { id: "geom/sdf_torus", code: "opcode-not-allowed" },
  { id: "geom/subdiv_catmull_clark_step", code: "capacity-overflow" },
  { id: "geom/subdiv_loop_step", code: "capacity-overflow" },
  { id: "geom/tri_tri_intersect", code: "capacity-overflow" },
  { id: "geom/uv_lscm_tri_jacobian", code: "capacity-overflow" },
  { id: "geom/uv_pack_skyline", code: "capacity-overflow" },
  { id: "geom/vcache_forsyth_score", code: "capacity-overflow" },
  { id: "caption/srt_time_format", code: "capacity-overflow" },
  { id: "caption/vtt_time_format", code: "capacity-overflow" },
  { id: "flac/subframe_fixed_restore", code: "capacity-overflow" },
  { id: "midi/event_write", code: "capacity-overflow" },
  { id: "midi/smf_hdr_write", code: "capacity-overflow" },
  { id: "midi/vlq_encode", code: "capacity-overflow" },
  { id: "mp3/id3v2_hdr_parse", code: "capacity-overflow" },
  { id: "mp3/xing_hdr_parse", code: "capacity-overflow" },
  { id: "music/note_chord_classify", code: "capacity-overflow" },
  { id: "music/scale_snap_notes", code: "capacity-overflow" },
  { id: "music/us_to_tempo_tick", code: "capacity-overflow" },
  { id: "ogg/opus_head_parse", code: "capacity-overflow" },
  { id: "ogg/vorbis_comment_parse", code: "capacity-overflow" },
  { id: "riff/aiff_hdr_write", code: "capacity-overflow" },
  { id: "riff/pcm_f32_to_s24", code: "capacity-overflow" },
  { id: "riff/pcm_s24_to_f32", code: "opcode-not-allowed" },
  // Wave 5a media catalog (`zerolang-func-v2` / `zerolang-simd-v1` / `zerolang-neon-arm64-v1`);
  // all verified under their own profiles by `zero catalog verify --dir`.
  { id: "color/cs_matrix_f32", code: "capacity-overflow" },
  { id: "color/cube_lut_parse", code: "capacity-overflow" },
  { id: "color-arm64/cube_lut_parse", code: "non-monotone-back-edge" },
  { id: "color/curve_eval_u8", code: "capacity-overflow" },
  { id: "color/gamut_map_f32", code: "capacity-overflow" },
  { id: "color/hlg_eotf_f32", code: "capacity-overflow" },
  { id: "color/hlg_oetf_f32", code: "capacity-overflow" },
  { id: "color/hsl_qualifier_rgb8", code: "capacity-overflow" },
  { id: "color/lut3d_tetrahedral_u8", code: "capacity-overflow" },
  { id: "color/pq_eotf_f32", code: "capacity-overflow" },
  { id: "color/pq_oetf_f32", code: "capacity-overflow" },
  { id: "color/rgb_parade_rgb8", code: "capacity-overflow" },
  { id: "color/vectorscope_cbcr_rgb8", code: "capacity-overflow" },
  { id: "color/waveform_luma_rgb8", code: "capacity-overflow" },
  { id: "color/wheels_lgg_f32", code: "capacity-overflow" },
  { id: "color-arm64/wheels_lgg_f32", code: "illegal-memory-access" },
  { id: "color/white_balance_rgb8", code: "capacity-overflow" },
  { id: "img/blur_box_1d_u8", code: "capacity-overflow" },
  { id: "img/blur_directional_u8", code: "capacity-overflow" },
  { id: "img/blur_gaussian_1d_u8", code: "capacity-overflow" },
  { id: "img/blur_motion_u8", code: "capacity-overflow" },
  { id: "img/blur_radial_u8", code: "capacity-overflow" },
  { id: "img/chromatic_aberration_rgb8", code: "capacity-overflow" },
  { id: "img-arm64/chromatic_aberration_rgb8", code: "illegal-memory-access" },
  { id: "img/displace_map_rgb8", code: "capacity-overflow" },
  { id: "img-arm64/displace_map_rgb8", code: "illegal-memory-access" },
  { id: "img/film_grain_rgb8", code: "capacity-overflow" },
  { id: "img/glitch_scanline_rgb8", code: "capacity-overflow" },
  { id: "img-arm64/glitch_scanline_rgb8", code: "illegal-memory-access" },
  { id: "img/glow_bloom_rgb8", code: "capacity-overflow" },
  { id: "img/halation_rgb8", code: "capacity-overflow" },
  { id: "img/lens_distort_bc_f32", code: "capacity-overflow" },
  { id: "img/lens_undistort_bc_f32", code: "capacity-overflow" },
  { id: "img/pixelate_mosaic_rgb8", code: "capacity-overflow" },
  { id: "img-arm64/pixelate_mosaic_rgb8", code: "illegal-memory-access" },
  { id: "img/upscale_bicubic_1d_u8", code: "capacity-overflow" },
  { id: "img-arm64/upscale_bicubic_1d_u8", code: "illegal-memory-access" },
  { id: "img/upscale_lanczos3_1d_u8", code: "capacity-overflow" },
  { id: "img-arm64/upscale_lanczos3_1d_u8", code: "illegal-memory-access" },
  { id: "img/vignette_rgb8", code: "capacity-overflow" },
  // Wave 4a 3D rendering and lighting `zerolang-simd-v1` x86-64 routines.
  { id: "math/quat_mul", code: "capacity-overflow" },
  { id: "math/quat_rotate_vec3", code: "capacity-overflow" },
  { id: "math/quat_to_mat4", code: "capacity-overflow" },
  { id: "math/mat4_trs", code: "capacity-overflow" },
  { id: "math/mat4_ortho", code: "capacity-overflow" },
  { id: "shade/camera_exposure", code: "opcode-not-allowed" },
  { id: "shade/dof_coc", code: "opcode-not-allowed" },
  { id: "geom/frustum_cull_aabb", code: "capacity-overflow" },
  { id: "rast/tri_edge_setup", code: "capacity-overflow" },
  { id: "shade/brdf_disney_diffuse", code: "capacity-overflow" },
  { id: "shade/light_dir_eval", code: "opcode-not-allowed" },
  { id: "shade/light_point_eval", code: "capacity-overflow" },
  { id: "shade/light_spot_eval", code: "capacity-overflow" },
  { id: "shade/light_rect_eval", code: "capacity-overflow" },
  { id: "shade/env_equirect_sample", code: "capacity-overflow" },
  { id: "shade/shadow_pcf2x2", code: "capacity-overflow" },
  { id: "shade/ao_hemisphere_eval", code: "capacity-overflow" },
  { id: "shade/pathtrace_step", code: "capacity-overflow" },
  { id: "img/tonemap_reinhard", code: "opcode-not-allowed" },
  { id: "img/tonemap_filmic", code: "capacity-overflow" },
  { id: "img/denoise_bilateral", code: "capacity-overflow" },
  { id: "rast-arm64/zbuf_clear", code: "non-monotone-back-edge" },
  { id: "phys/rigid_body_step_3d", code: "capacity-overflow" },
  { id: "phys/spring_damper_3d", code: "capacity-overflow" },
  { id: "phys/grid_hash3d_cell", code: "capacity-overflow" },
  { id: "phys/sap_aabb3d_pairs", code: "capacity-overflow" },
  { id: "phys/epa_min_face_3d", code: "capacity-overflow" },
  { id: "phys/gjk_simplex3d_step", code: "capacity-overflow" },
  { id: "phys/contact_impulse_step_3d", code: "capacity-overflow" },
  { id: "phys/xpbd_distance_solve", code: "capacity-overflow" },
  { id: "phys/xpbd_tetra_volume_solve", code: "capacity-overflow" },
  { id: "phys/sph_density_pressure_3d", code: "capacity-overflow" },
  { id: "phys/grid2d_advect_f32", code: "capacity-overflow" },
  { id: "phys/grid2d_project_jacobi_f32", code: "capacity-overflow" },
  { id: "phys/ocean_tessendorf_hkt", code: "capacity-overflow" },
  { id: "phys/particle_step_trail_3d", code: "capacity-overflow" },
  { id: "phys/vortex_force_3d", code: "capacity-overflow" },
  { id: "phys/voronoi_fracture_cell_3d", code: "capacity-overflow" },
  { id: "phys/curl_noise_3d", code: "capacity-overflow" },
  { id: "anim/keyframe_spline_f32", code: "capacity-overflow" },
  { id: "anim/ease_eval_f32", code: "capacity-overflow" },
  { id: "anim/quat_slerp_squad", code: "capacity-overflow" },
  { id: "anim/pose_blend_layers", code: "capacity-overflow" },
  { id: "anim/ik_two_bone_3d", code: "capacity-overflow" },
  { id: "anim/ik_chain_fabrik_ccd", code: "capacity-overflow" },
  { id: "anim/skin_lbs_3d", code: "capacity-overflow" },
  { id: "anim/skin_dqs_3d", code: "capacity-overflow" },
  { id: "anim/morph_target_blend_3d", code: "opcode-not-allowed" },
  { id: "anim/bvh_header_parse", code: "capacity-overflow" },
  { id: "anim/retarget_pose_map", code: "capacity-overflow" },
  { id: "anim/spring_damper_crit_f32", code: "capacity-overflow" },
  { id: "anim-arm64/retarget_pose_map", code: "illegal-memory-access" },
  { id: "anim-arm64/skin_dqs_3d", code: "illegal-memory-access" },
  { id: "anim-arm64/skin_lbs_3d", code: "illegal-memory-access" },
  { id: "phys-arm64/sap_aabb3d_pairs", code: "illegal-memory-access" },
  { id: "phys-arm64/sph_density_pressure_3d", code: "illegal-memory-access" },
  // Stdlib URL (`zerolang-func-v2` > 128B x86-64); verified and proved under their own profiles.
  { id: "url/parse_rfc3986", code: "capacity-overflow" },
  { id: "url/percent_encode", code: "capacity-overflow" },
  { id: "url/query_encode", code: "capacity-overflow" },
  { id: "url/scheme_is_special", code: "capacity-overflow" },
  // Stdlib Area 20 (`regex/`) routines (`zerolang-func-v2` / multi-buffer / scaled-span);
  // all verified under their own profiles by `zero catalog verify --dir` and `qualifyCatalog`.
  { id: "regex/cclass_compile", code: "capacity-overflow" },
  { id: "regex-arm64/cclass_compile", code: "non-monotone-back-edge" },
  { id: "regex/escape_meta", code: "illegal-memory-access" },
  { id: "regex-arm64/escape_meta", code: "illegal-memory-access" },
  { id: "regex/find_literal", code: "non-monotone-back-edge" },
  { id: "regex-arm64/find_literal", code: "illegal-memory-access" },
  { id: "regex/fuzzy_subseq_score", code: "capacity-overflow" },
  { id: "regex-arm64/fuzzy_subseq_score", code: "illegal-memory-access" },
  { id: "regex/myers_search_dist", code: "capacity-overflow" },
  { id: "regex/nfa_epsilon_close", code: "capacity-overflow" },
  { id: "regex-arm64/nfa_epsilon_close", code: "illegal-memory-access" },
  { id: "regex/nfa_step", code: "capacity-overflow" },
  { id: "regex-arm64/nfa_step", code: "illegal-memory-access" },
  { id: "regex/quantifier_bounds", code: "capacity-overflow" },
  // Stdlib HTML (`zerolang-func-v2` > 128B x86-64); verified and proved under their own profiles.
  { id: "html/tag_kind", code: "capacity-overflow" },
  { id: "html/is_void_tag", code: "capacity-overflow" },
  { id: "html/escape_text", code: "capacity-overflow" },
  { id: "html/char_ref_decode", code: "capacity-overflow" },
  // Stdlib `jwt/` multi-buffer routines (`zerolang-func-v2` / `disjoint_pairs`);
  // all verified under their own v2 contracts and Z3 proofs in `test/catalog-stdlib-jwt.test.ts`.
  { id: "jwt/b64url_decode", code: "capacity-overflow" },
  { id: "jwt/b64url_encode", code: "capacity-overflow" },
  // Area 31 logging, telemetry & diagnostics (`zerolang-func-v2` / multi-buffer);
  // all verified under their own contracts by `zero catalog verify --dir`.
  { id: "log/level_parse", code: "capacity-overflow" },
  { id: "log/kv_pair_write", code: "capacity-overflow" },
  { id: "log-arm64/kv_pair_write", code: "illegal-memory-access" },
  { id: "log/secret_mask_span", code: "illegal-memory-access" },
  { id: "log-arm64/secret_mask_span", code: "illegal-memory-access" },
  // Stdlib Area 23 (`time/`) routines (`zerolang-func-v2` > 128B x86-64);
  // all verified under their own profiles (and IR shadow mode) with 0 gaps.
  { id: "time/civil_from_days", code: "capacity-overflow" },
  { id: "time/posix_tz_parse_offset", code: "capacity-overflow" },
  { id: "time/tzif_hdr_parse", code: "capacity-overflow" },
  { id: "time/tzif_lookup_utc_offset", code: "capacity-overflow" },
  { id: "time/tzif_v2_offset", code: "capacity-overflow" },
  // Stdlib PEM (`zerolang-func-v2` > 128B x86-64); verified and proved under its own profile.
  { id: "pem/body_decode", code: "capacity-overflow" },
  // Stdlib MIME (`zerolang-func-v2` > 128B x86-64); verified and proved under their own profiles.
  { id: "mime/media_type_parse", code: "capacity-overflow" },
  { id: "mime/qprint_decode", code: "capacity-overflow" },
  { id: "mime/qprint_encode", code: "capacity-overflow" },
  { id: "mime/rfc2047_q_decode", code: "capacity-overflow" },
  { id: "mime/rfc2047_q_encode", code: "capacity-overflow" },
  // Stdlib Area 10 (`http`) `zerolang-func-v2` x86-64 routines (>128B leaf v1 cap).
  { id: "http/method_id", code: "capacity-overflow" },
  { id: "http/req_line_end", code: "capacity-overflow" },
  { id: "http/status_line_code", code: "capacity-overflow" },
  { id: "http/header_line_end", code: "capacity-overflow" },
  { id: "http/header_count", code: "capacity-overflow" },
  { id: "http/chunk_frame_end", code: "capacity-overflow" },
  { id: "http/find_header", code: "capacity-overflow" },
  // Stdlib Area 1 (`utf8`) `zerolang-func-v2` x86-64 routines (>128B leaf v1 cap).
  { id: "utf8/decode_buf", code: "capacity-overflow" },
  { id: "utf8/encode_buf", code: "capacity-overflow" },
  { id: "utf8/valid_prefix_len", code: "capacity-overflow" },
  { id: "utf8/utf16_len", code: "capacity-overflow" },
  { id: "utf8/nth_char_off", code: "capacity-overflow" },
  { id: "utf8/lossy_copy", code: "capacity-overflow" },
  { id: "utf8-arm64/lossy_copy", code: "illegal-memory-access" },
  // Stdlib Area 18 (`xml`) `zerolang-func-v2` x86-64 routines (>128B leaf v1 cap).
  { id: "xml/escape_byte", code: "capacity-overflow" },
  { id: "xml/ns_split_qname", code: "capacity-overflow" },
  { id: "xml/classify_node", code: "capacity-overflow" },
  { id: "xml/pi_end_off", code: "capacity-overflow" },
  { id: "xml/attr_val_end", code: "capacity-overflow" },
  { id: "xml/decode_entity", code: "capacity-overflow" },
  { id: "xml/tag_end_off", code: "capacity-overflow" },
  { id: "xml/attr_count", code: "capacity-overflow" },
  { id: "xml/unescape_text", code: "capacity-overflow" },
  // Stdlib Area 16 (`json`) `zerolang-func-v2` x86-64 routines (>128B leaf v1 cap).
  { id: "json/compact", code: "capacity-overflow" },
  { id: "json/write_i64", code: "capacity-overflow" },
  { id: "json/parse_i64", code: "capacity-overflow" },
  { id: "json/validate", code: "capacity-overflow" },
  { id: "json/skip_value", code: "capacity-overflow" },
  { id: "json/array_count", code: "capacity-overflow" },
  { id: "json/object_count", code: "capacity-overflow" },
  { id: "json/array_elem_off", code: "capacity-overflow" },
  { id: "json/find_key", code: "capacity-overflow" },
  // Phase 0 PR-03 (`zerolang-simd-v1` x86-64 ports); verified under their own profiles by `zero catalog verify --dir`.
  { id: "geom/mesh_tangents_accum", code: "capacity-overflow" },
  { id: "geom/mesh_tangents_ortho", code: "capacity-overflow" },
  { id: "img/row_dirty_mask64", code: "opcode-not-allowed" },
  // Phase 0 PR-02a (`zerolang-neon-arm64-v1` multi-dim span / countdown); verified under their own profiles by `zero catalog verify --dir`.
  { id: "img-arm64/aa_resolve", code: "contract-unsupported" },
  { id: "img-arm64/linear_to_srgb", code: "non-monotone-back-edge" },
  // Stdlib Area 18 (`yaml`) `zerolang-func-v2` x86-64 routines (>128B leaf v1 cap).
  { id: "yaml/block_scalar_hdr", code: "capacity-overflow" },
  { id: "yaml/classify_line", code: "capacity-overflow" },
  // Wave 1B PR-12b (Jelly soft-body jiggle + SDF blade/CSG: `zerolang-simd-v1` > 128B x86-64);
  // all 4 arm64 ports prove even under v1 `verifyLeaf`, and all 8 native bundles are clean in shadow-IR.
  { id: "phys/softbody_jiggle_step_f32", code: "capacity-overflow" },
  { id: "phys/softbody_deform_eval_f32", code: "capacity-overflow" },
  { id: "geom/sdf_blade_wedge_f32", code: "capacity-overflow" },
  { id: "geom/sdf_csg_eval_f32", code: "capacity-overflow" },
  // Wave 3 PR-17a (Fireworks volumetrics & Bridson/MacCormack curl advection:
  // `zerolang-simd-v1` > 128B x86-64 and 2D `w * h * 4` product-span arm64)
  { id: "shade/worley_cumulus_2d_f32", code: "capacity-overflow" },
  { id: "shade/vol_shadow_march_2d_f32", code: "capacity-overflow" },
  { id: "shade-arm64/vol_shadow_march_2d_f32", code: "illegal-memory-access" },
  { id: "phys/grid2d_curl_advect_f32", code: "capacity-overflow" },
  { id: "phys-arm64/grid2d_curl_advect_f32", code: "illegal-memory-access" },
  // Wave 2 PR-15a (SDF vector hex / 7-segment glyph font: `zerolang-simd-v1` > 128B x86-64);
  // both arm64 ports prove under v1 `verifyLeaf`, and all 4 native bundles are clean in shadow-IR.
  { id: "font/sdf_seg7_glyph_f32", code: "capacity-overflow" },
  { id: "font/sdf_hex_row_f32", code: "capacity-overflow" },
  // Arabic shaping & OpenType GSUB (`zerolang-func-v2` > 128B x86-64 and nested-loop/multi-offset arm64);
  // arabic_joining_type/arm64 and arabic_contextual_forms/arm64 prove under v1 `verifyLeaf`,
  // and all 15 bundles verify under their own profiles via `zero catalog verify --dir`.
  { id: "font/arabic_joining_type", code: "capacity-overflow" },
  { id: "font/arabic_contextual_forms", code: "capacity-overflow" },
  { id: "font/arabic_lam_alef_ligature", code: "capacity-overflow" },
  { id: "font-arm64/arabic_lam_alef_ligature", code: "non-monotone-back-edge" },
  { id: "font/gsub_single_apply", code: "capacity-overflow" },
  { id: "font-arm64/gsub_single_apply", code: "illegal-memory-access" },
  { id: "font/gsub_ligature_apply", code: "capacity-overflow" },
  { id: "font-arm64/gsub_ligature_apply", code: "illegal-memory-access" },
  // LLM inference math (`zerolang-simd-v1` x86-64 SSE/FP routines; v1 `LEAF_PROFILE` bans SSE/FP
  // opcodes and caps leaf size at 128B). All 6 arm64 ports verify directly here, and all 12 native
  // bundles verify under `zerolang-simd-v1` via `zero catalog verify --dir` + Z3 proofs.
  { id: "llm/dot_q4_0_q8_0", code: "capacity-overflow" },
  { id: "llm/dot_q8_0_q8_0", code: "capacity-overflow" },
  { id: "llm/exp_f32_vec", code: "capacity-overflow" },
  { id: "llm/gemm_tile_4x4_f32", code: "opcode-not-allowed" },
  { id: "simd/add_u16x8", code: "opcode-not-allowed" },
  { id: "simd/add_u32x4", code: "opcode-not-allowed" },
  { id: "simd/and16", code: "opcode-not-allowed" },
  { id: "simd/andnot16", code: "opcode-not-allowed" },
  { id: "simd/or16", code: "opcode-not-allowed" },
  { id: "simd/sub_u16x8", code: "opcode-not-allowed" },
  { id: "simd/sub_u32x4", code: "opcode-not-allowed" },
  { id: "simd/xor16", code: "opcode-not-allowed" },
  { id: "sync/barrier_arrive", code: "opcode-not-allowed" },
  { id: "sync/condvar_signal", code: "opcode-not-allowed" },
  { id: "sync/mutex_try_lock", code: "opcode-not-allowed" },
  { id: "sync/mutex_unlock", code: "opcode-not-allowed" },
  { id: "sync/once_begin", code: "opcode-not-allowed" },
  { id: "sync/rwlock_try_rdlock", code: "opcode-not-allowed" },
  { id: "sync/rwlock_try_wrlock", code: "opcode-not-allowed" },
  { id: "sync/rwlock_unlock", code: "opcode-not-allowed" },
  { id: "sync/sem_release", code: "opcode-not-allowed" },
  { id: "sync/sem_try_acquire", code: "opcode-not-allowed" },
  { id: "sync/seqlock_step", code: "opcode-not-allowed" },
  { id: "sync/waitgroup_add", code: "opcode-not-allowed" },
  { id: "llm/gemv_q4_0_q8_0", code: "capacity-overflow" },
  { id: "llm/gemv_q8_0_q8_0", code: "capacity-overflow" },
  { id: "llm/rmsnorm_f32", code: "capacity-overflow" },
  { id: "llm/softmax_row_f32", code: "capacity-overflow" },
  { id: "llm/rope_f32", code: "capacity-overflow" },
  { id: "llm/silu_f32", code: "capacity-overflow" },
  { id: "llm/swiglu_f32", code: "capacity-overflow" },
  { id: "llm/bpe_pretok_next", code: "capacity-overflow" },
  { id: "llm/bpe_merge_step", code: "capacity-overflow" },
  // Wave 1A PR-12a (linear float32 HDR pipeline: `zerolang-simd-v1` > 128B x86-64 and 2D `(w*h)*16` spans on AArch64);
  // all verified under their own profiles by `zero catalog verify --dir`.
  { id: "tex/sample_bilinear_f32", code: "capacity-overflow" },
  { id: "tex-arm64/sample_bilinear_f32", code: "illegal-memory-access" },
  { id: "img/hdr_downsample_box_f32", code: "capacity-overflow" },
  { id: "img-arm64/hdr_downsample_box_f32", code: "illegal-memory-access" },
  { id: "img/bloom_hdr_f32", code: "capacity-overflow" },
  { id: "img-arm64/bloom_hdr_f32", code: "illegal-memory-access" },
  { id: "img/tonemap_hdr_camera_f32", code: "capacity-overflow" },
  { id: "img-arm64/tonemap_hdr_camera_f32", code: "illegal-memory-access" },
  { id: "gfx2d/splat_streak_hdr_f32", code: "capacity-overflow" },
  { id: "gfx2d-arm64/splat_streak_hdr_f32", code: "illegal-memory-access" },
  // Phase 0 PR-01 (AArch64 BVH kernels: nested loops exceed v1 single-counter check)
  { id: "geom-arm64/bvh_build_sah", code: "non-monotone-back-edge" },
  { id: "geom-arm64/bvh_traverse", code: "non-monotone-back-edge" },
  { id: "geom-arm64/grid_traverse", code: "non-monotone-back-edge" },
  // Wave 4 PR-19a (Jelly + Fireworks procedural audio synthesis voices: `zerolang-simd-v1` > 128B x86-64);
  // all 5 arm64 ports prove even under v1 `verifyLeaf`, and all 10 native bundles are clean in shadow-IR.
  { id: "audio/synth_slice_whoosh_f32", code: "capacity-overflow" },
  { id: "audio/synth_jelly_wobble_f32", code: "capacity-overflow" },
  { id: "audio/synth_impact_thud_f32", code: "capacity-overflow" },
  { id: "audio/synth_shell_burst_f32", code: "capacity-overflow" },
  { id: "audio/synth_crackle_burst_f32", code: "capacity-overflow" },
  // Wave 3 PR-17b (Jelly dielectric optics & procedural materials: `zerolang-simd-v1` > 128B x86-64);
  // all 4 arm64 ports prove under v1 `verifyLeaf`, and all 8 native bundles are clean in shadow-IR.
  { id: "shade/snell_refract_beer_f32", code: "capacity-overflow" },
  { id: "shade/caustic_clearcoat_f32", code: "capacity-overflow" },
  { id: "tex/proc_marble_f32", code: "capacity-overflow" },
  { id: "tex/proc_brushed_metal_f32", code: "capacity-overflow" },
  // Wave 4 PR-18a (Fireworks water SSR, 2D light grid, & pyro shell emitter:
  // `zerolang-simd-v1` > 128B x86-64 and 2D `(w*h)*16` product-span arm64; pyro_shell_emit_f32/arm64 proves under v1)
  { id: "shade/water_ssr_reflect_2d_f32", code: "capacity-overflow" },
  { id: "shade-arm64/water_ssr_reflect_2d_f32", code: "illegal-memory-access" },
  { id: "shade/light_grid_2d_f32", code: "capacity-overflow" },
  { id: "shade-arm64/light_grid_2d_f32", code: "illegal-memory-access" },
  { id: "phys/pyro_shell_emit_f32", code: "capacity-overflow" },
  // Phase 1 PR-07 (Compressed PNG codec pipeline: >128B v1 leaf cap on x86-64, multi-region/nested-loop arm64)
  { id: "png/adam7_deinterlace_row", code: "capacity-overflow" },
  { id: "png-arm64/adam7_deinterlace_row", code: "illegal-memory-access" },
  { id: "png/filter_row_adaptive", code: "capacity-overflow" },
  { id: "png-arm64/filter_row_adaptive", code: "illegal-memory-access" },
  { id: "png/plte_expand_rgba8", code: "capacity-overflow" },
  { id: "png-arm64/plte_expand_rgba8", code: "illegal-memory-access" },
  { id: "png/chunk_stream_iter", code: "capacity-overflow" },
  { id: "png-arm64/chunk_stream_iter", code: "non-monotone-back-edge" },
  // Phase 1 PR-08b (JPEG ISLOW FDCT + Huffman Encoder + Progressive Scan Decode: >128B v1 leaf cap on x86-64; 3/3 arm64 prove under v1!)
  { id: "jpeg/fdct_8x8_islow_i16", code: "capacity-overflow" },
  { id: "jpeg/huffman_mcu_encode", code: "capacity-overflow" },
  { id: "jpeg/prog_scan_decode", code: "capacity-overflow" },
  // Phase 1 PR-08a (Production JPEG core decode pipeline: >128B v1 leaf cap on x86-64; 4/5 arm64 prove under v1!)
  { id: "jpeg/huffman_table_build", code: "capacity-overflow" },
  { id: "jpeg/mcu_chroma_resample", code: "capacity-overflow" },
  { id: "jpeg/idct_8x8_islow_i16", code: "capacity-overflow" },
  { id: "jpeg/huffman_mcu_decode", code: "capacity-overflow" },
  { id: "jpeg/marker_scan_parse", code: "capacity-overflow" },
  { id: "jpeg-arm64/marker_scan_parse", code: "non-monotone-back-edge" },
  // Phase 0 PR-02c (AArch64 ports: 4-deep A-Trous loop, `(w*h)*4` raster span, & >256B `zerolang-leaf-arm64-v1` PNG encoders)
  { id: "img-arm64/denoise_atrous", code: "non-monotone-back-edge" },
  { id: "img-arm64/write_png_stored", code: "capacity-overflow" },
  { id: "img-arm64/write_png_stream", code: "capacity-overflow" },
  { id: "rast-arm64/tri_raster_z", code: "illegal-memory-access" },
  // Phase 1 PR-09 (GIF89a LZW + compositor & QOI codec)
  { id: "img/qoi_decode_rgba", code: "capacity-overflow" },
  { id: "img-arm64/qoi_decode_rgba", code: "non-monotone-back-edge" },
  { id: "img/qoi_encode_rgba", code: "capacity-overflow" },
  { id: "img-arm64/qoi_encode_rgba", code: "non-monotone-back-edge" },
  { id: "img/gif_lzw_decode", code: "capacity-overflow" },
  { id: "img-arm64/gif_lzw_decode", code: "non-monotone-back-edge" },
  { id: "img/gif_lzw_encode", code: "capacity-overflow" },
  { id: "img-arm64/gif_lzw_encode", code: "non-monotone-back-edge" },
  { id: "img/gif_frame_composite_rgba", code: "capacity-overflow" },
  { id: "img-arm64/gif_frame_composite_rgba", code: "illegal-memory-access" },
  // Phase 1 PR-06 (RFC 1950+1951 DEFLATE inflate: >128B v1 leaf cap on x86-64, AArch64 LZ77 index sub+zero-extend)
  { id: "compress/huff_canon_build", code: "capacity-overflow" },
  { id: "compress/zlib_stream_frame", code: "capacity-overflow" },
  { id: "compress-arm64/zlib_stream_frame", code: "illegal-memory-access" },
  { id: "compress/deflate_inflate_stream", code: "capacity-overflow" },
  { id: "compress-arm64/deflate_inflate_stream", code: "illegal-memory-access" },
  // Phase 1 PR-10a (RFC 6386 VP8/WebP keyframe core: 4/5 arm64 bundles prove under v1!)
  { id: "img/vp8_idct4x4_wht", code: "capacity-overflow" },
  { id: "img/vp8_bool_decode", code: "capacity-overflow" },
  { id: "img-arm64/vp8_bool_decode", code: "illegal-memory-access" },
  { id: "img/webp_riff_vp8_parse", code: "capacity-overflow" },
  { id: "img/vp8_intra_pred_16x16_4x4", code: "capacity-overflow" },
  { id: "img/vp8_loop_filter_mb", code: "capacity-overflow" },
  // Phase 0 PR-04 (@0.0.1 tiled/strided cap-lifted AArch64 variants whose @0.0.0 predecessors proved under v1)
  { id: "audio-arm64/resample_polyphase_f32", version: "0.0.1", code: "illegal-memory-access" },
  { id: "img-arm64/blur_box_1d_u8", version: "0.0.1", code: "illegal-memory-access" },
  { id: "phys-arm64/grid2d_advect_f32", version: "0.0.1", code: "non-monotone-back-edge" },
  { id: "phys-arm64/grid2d_project_jacobi_f32", version: "0.0.1", code: "non-monotone-back-edge" },
  { id: "video-arm64/perspective_warp_u8", version: "0.0.1", code: "illegal-memory-access" },
  // Phase 1 PR-10b (VP8 coeff tree + DEFLATE LZ77/Huff compressor + Lossless WebP VP8L encode/decode; img-arm64/vp8_coeff_tree_decode proves under v1!)
  { id: "img/vp8_coeff_tree_decode", code: "capacity-overflow" },
  { id: "compress/deflate_compress_lz77_huff", code: "capacity-overflow" },
  { id: "compress-arm64/deflate_compress_lz77_huff", code: "non-monotone-back-edge" },
  { id: "img/webp_vp8l_encode", code: "capacity-overflow" },
  { id: "img-arm64/webp_vp8l_encode", code: "non-monotone-back-edge" },
  { id: "img/webp_vp8l_decode", code: "capacity-overflow" },
  { id: "img-arm64/webp_vp8l_decode", code: "non-monotone-back-edge" },
  // Unicode Bidirectional Algorithm (UAX #9): class_lookup, bracket_lookup, paragraph_level (both archs)
  // and arm64 explicit_levels prove directly under v1; remaining multi-pass func-v2 routines verify via `zero catalog verify --dir`.
  { id: "bidi/explicit_levels", code: "capacity-overflow" },
  { id: "bidi/resolve_weak_neutral", code: "capacity-overflow" },
  { id: "bidi-arm64/resolve_weak_neutral", code: "unreachable-instruction" },
  { id: "bidi/implicit_levels", code: "capacity-overflow" },
  { id: "bidi-arm64/implicit_levels", code: "return-range-violation" },
  { id: "bidi/l2_reorder", code: "capacity-overflow" },
  { id: "bidi-arm64/l2_reorder", code: "non-monotone-back-edge" },
  // Tiled G-buffer deferred PBR pipeline (`rast/gbuf_clear` proves under both v1 and IR)
  { id: "rast/tri_tile_bin", code: "capacity-overflow" },
  { id: "rast-arm64/tri_tile_bin", code: "illegal-memory-access" },
  { id: "rast/tile_gbuf_raster", code: "capacity-overflow" },
  { id: "rast-arm64/tile_gbuf_raster", code: "illegal-memory-access" },
  { id: "shade/deferred_pbr_tile", code: "capacity-overflow" },
  { id: "shade-arm64/deferred_pbr_tile", code: "illegal-memory-access" },
  // VP8 inter-frame decode (RFC 6386 P-frame core: >128B v1 leaf cap on x86-64; 4/5 arm64 bundles prove under v2)
  { id: "img/vp8_ref_frame_update", code: "capacity-overflow" },
  { id: "img/vp8_mv_clamp_chroma", code: "capacity-overflow" },
  { id: "img/vp8_mv_decode", code: "capacity-overflow" },
  { id: "img/vp8_ref_border_extend", code: "capacity-overflow" },
  { id: "img/vp8_subpel_pred", code: "capacity-overflow" },
  { id: "img-arm64/vp8_subpel_pred", code: "illegal-memory-access" },
  // Phase 2 PR-13a (2D curves, dash split, gradient stop LUT: 3/4 arm64 bundles prove under v1!)
  { id: "vec2d/grad_stop_lut_build", code: "capacity-overflow" },
  { id: "vec2d/cubic_bezier_flatten_adaptive", code: "capacity-overflow" },
  { id: "vec2d/path_dash_split", code: "capacity-overflow" },
  { id: "vec2d-arm64/path_dash_split", code: "illegal-memory-access" },
  { id: "vec2d/svg_arc_to_cubics", code: "capacity-overflow" },
  // AV1 intra-frame + AVIF still-image core (7 of 8 arm64 bundles prove directly; all 24 bundles verify under their own profiles).
  { id: "img/avif_isobmff_parse", code: "capacity-overflow" },
  { id: "video/av1_obu_hdr_parse", code: "capacity-overflow" },
  { id: "video/av1_seq_hdr_parse", code: "capacity-overflow" },
  { id: "video/av1_frame_hdr_parse", code: "capacity-overflow" },
  { id: "video/av1_symbol_decode", code: "capacity-overflow" },
  { id: "video-arm64/av1_symbol_decode", code: "illegal-memory-access" },
  { id: "video/av1_intra_pred", code: "capacity-overflow" },
  { id: "video/av1_itx_4x4", code: "capacity-overflow" },
  { id: "video/av1_cdef_filter_8x8", code: "capacity-overflow" },
  // Lossy WebP / VP8 keyframe encode (img-arm64/vp8_fdct4x4_wht and img-arm64/vp8_quantize_4x4 prove under v1!)
  { id: "img/webp_riff_vp8_write", code: "capacity-overflow" },
  { id: "img-arm64/webp_riff_vp8_write", code: "non-monotone-back-edge" },
  { id: "img/vp8_quantize_4x4", code: "capacity-overflow" },
  { id: "img/vp8_fdct4x4_wht", code: "capacity-overflow" },
  { id: "img/vp8_bool_encode", code: "capacity-overflow" },
  { id: "img-arm64/vp8_bool_encode", code: "non-monotone-back-edge" },
  { id: "img/vp8_coeff_tree_encode", code: "capacity-overflow" },
  { id: "img-arm64/vp8_coeff_tree_encode", code: "non-monotone-back-edge" },
  // Phase 5 PR-22 (VP8 Encoder Core: all 4 arm64 bundles prove directly under v1!)
  { id: "video/vp8_ftx_4x4_wht_quant", code: "capacity-overflow" },
  { id: "video/vp8_hadamard_satd", code: "capacity-overflow" },
  { id: "video/vp8_me_diamond_subpel", code: "capacity-overflow" },
  { id: "video/vp8_mb_mode_decide", code: "capacity-overflow" },
  // Phase 2 PR-16 (Full ICC Color Engine: all 4 arm64 bundles prove directly under v1!)
  { id: "color/icc_tag_table_parse", code: "capacity-overflow" },
  { id: "color/bradford_cat_matrix", code: "capacity-overflow" },
  { id: "color/icc_trc_curv_para_eval", code: "capacity-overflow" },
  { id: "color/xyz_lab_oklab_convert", code: "capacity-overflow" },
  // Phase 4b PR-21 (AV1 Main Profile Decode Foundation: all 5 arm64 bundles prove directly under v1!)
  { id: "video/av1_obu_parse", code: "capacity-overflow" },
  { id: "video/av1_cdf_symbol_decode", code: "capacity-overflow" },
  { id: "video/av1_tx_4x4_16x16_add", code: "capacity-overflow" },
  { id: "video/av1_intra_pred_block", code: "capacity-overflow" },
  { id: "video/av1_cdef_filter_block", code: "capacity-overflow" },
  // Phase 3 PR-18a (GPU Texture Codecs: ETC2/EAC + BC7 0-7 + BC6H 14 modes; all 4 arm64 bundles prove directly under v1!)
  { id: "tex/etc2_eac_block_decode", code: "capacity-overflow" },
  { id: "tex/bc7_mode_0_3_decode", code: "capacity-overflow" },
  { id: "tex/bc7_mode_4_7_decode", code: "capacity-overflow" },
  { id: "tex/bc6h_full_block_decode", code: "capacity-overflow" },
  // Phase 3 PR-19a (Certified 3D Geometry Predicates & Mesh Loaders: all 4 arm64 bundles prove directly under v1!)
  { id: "geom/orient3d_certified", code: "capacity-overflow" },
  { id: "geom/earcut_triangulate", code: "capacity-overflow" },
  { id: "mesh3d/stl_bin_decode", code: "capacity-overflow" },
  { id: "mesh3d/gltf_accessor_unpack", code: "capacity-overflow" },
  // Phase 3 PR-17 (3D Software Rasterizer Core & SH9 Irradiance: all 4 arm64 bundles prove directly under v1!)
  { id: "rast/msaa4x_resolve_rgba8", code: "capacity-overflow" },
  { id: "shade/sh9_irradiance_eval", code: "capacity-overflow" },
  { id: "rast/tri_raster_depth_only", code: "capacity-overflow" },
  { id: "rast/clip_tri_frustum_6plane", code: "capacity-overflow" },
  // Phase 4a PR-20 (Complete VP8 Inter-Frame & WebM Pipeline: all 5 arm64 bundles prove directly under v1!)
  { id: "video/vp8_frame_hdr_parse", code: "capacity-overflow" },
  { id: "video/webm_cluster_demux_step", code: "capacity-overflow" },
  { id: "video/vp8_mc_sixtap_luma_chroma", code: "capacity-overflow" },
  { id: "video/vp8_mb_mode_mv_decode", code: "capacity-overflow" },
  { id: "video/yuv420_planar_to_rgba8", code: "capacity-overflow" },
  // Phase 5 PR-23 (VP8 Entropy Encoder, Frame Header Writer, RC QP & WebM Muxer: all 4 arm64 bundles prove directly under v1!)
  { id: "video/vp8_bool_encode_seq", code: "capacity-overflow" },
  { id: "video/vp8_frame_hdr_write", code: "capacity-overflow" },
  { id: "video/vp8_rc_qp_step", code: "capacity-overflow" },
  { id: "video/webm_mux_write", code: "capacity-overflow" },
  { id: "font/glyf_compound_decode", code: "capacity-overflow" },
  { id: "font/cff_charstring_eval", code: "capacity-overflow" },
  { id: "font-arm64/cff_charstring_eval", code: "illegal-memory-access" },
  { id: "font/subpixel_lcd_filter_rgb8", code: "capacity-overflow" },
  { id: "font/glyph_msdf_gen", code: "capacity-overflow" },
  { id: "font/avar_axis_map", code: "capacity-overflow" },
  { id: "font/fvar_table_parse", code: "capacity-overflow" },
  { id: "font/gvar_packed_deltas_decode", code: "capacity-overflow" },
  { id: "font/glyf_contour_flatten", code: "capacity-overflow" },
  // Phase 1 PR-12 (Spectral DSP & 2D filtering: >128B v1 leaf cap on x86-64; 3/6 arm64 prove under v1!)
  { id: "audio/fft_radix2_inplace_f32", code: "capacity-overflow" },
  { id: "audio/rfft_f32", code: "capacity-overflow" },
  { id: "audio-arm64/rfft_f32", code: "illegal-memory-access" },
  { id: "audio/sinc_kaiser_taps_f32", code: "capacity-overflow" },
  { id: "img/fft2d_f32", code: "capacity-overflow" },
  { id: "img/blur_gaussian_rgba8", code: "capacity-overflow" },
  { id: "img-arm64/blur_gaussian_rgba8", code: "illegal-memory-access" },
  { id: "img/resize_lanczos3_2d_rgba8", code: "capacity-overflow" },
  { id: "img-arm64/resize_lanczos3_2d_rgba8", code: "illegal-memory-access" },
  // Phase 2 PR-13b (2D tessellation, boolean clip, analytic AA, radial/conic grad: 3/4 arm64 bundles prove under v1!)
  { id: "vec2d/scanline_aa_coverage_span", code: "capacity-overflow" },
  { id: "vec2d-arm64/scanline_aa_coverage_span", code: "illegal-memory-access" },
  { id: "vec2d/grad_radial_conic_span", code: "capacity-overflow" },
  { id: "vec2d/polygon_tessellate_earclip", code: "capacity-overflow" },
  { id: "vec2d/polygon_boolean_clip", code: "capacity-overflow" },
];

function catalogBundles(): { id: string; dir: string }[] {
  const out: { id: string; dir: string }[] = [];
  for (const item of discoverCatalogBundleDirs(join(ROOT, "catalog"))) {
    const dir = item.absDir;
    let rawId = item.area + "/" + item.bundleName.replace(/@.*$/, "");
    try {
      const c = readCatalogContract(dir) as { id?: string };
      if (typeof c.id === "string" && c.id.length > 0) rawId = c.id;
    } catch {
      continue;
    }
    out.push({ id: rawId, dir });
  }
  return out;
}

test("the contract engine proves every catalog routine the boundary table accepts", () => {
  const bundles = catalogBundles();
  assert.ok(bundles.length >= 33, "catalog bundles found: " + String(bundles.length));
  for (const bundle of bundles) {
    const raw = readCatalogContract(bundle.dir) as { schema?: string };
    if (raw.schema === "zerolang-wasm-contract-v1") continue;
    const parsed = parseJson(JSON.stringify(raw));
    if (parsed.ok === false) {
      throw new Error(bundle.id + ": " + parsed.message);
    }
    const validated = validateContract(parsed.value);
    if (validated.ok === false) {
      throw new Error(bundle.id + " contract rejected");
    }
    const arch = archById(validated.value.target) ?? DEFAULT_ARCH;
    // A v2 bundle keeps its bytes at `src/<arch>/<name>.hex`; the legacy layout at `<arch>/code.hex`.
    const manifest = readCatalogManifestEntry(bundle.dir) as {
      files?: Record<string, string>;
    };
    const sealedPaths = Object.keys(manifest.files ?? {});
    const codeRelPath = existsSync(join(bundle.dir, "code.hex"))
      ? "code.hex"
      : manifestCodeHexRelPath(sealedPaths, arch);
    if (codeRelPath === null) {
      throw new Error(bundle.id + " manifest seals no code .hex for " + arch.id);
    }
    const bin = readHexFile(join(bundle.dir, codeRelPath));
    const bytes: number[] = [];
    for (let i = 0; i < bin.length; i++) {
      bytes.push(bin[i] as number);
    }
    const profile =
      arch.id === "linux-aarch64"
        ? (arm64ProfileById(validated.value.isa_profile) ?? LEAF_ARM64_PROFILE)
        : LEAF_PROFILE;
    const result = verifyLeaf(bytes, profile, null, validated.value);
    if (bytes.length > profile.maxLeafBytes) {
      // Stated once per oversized bundle: the size limit is refused before decoding, so no
      // instruction is reported and the row below has to read `capacity-overflow`.
      assert.equal(result.code, "capacity-overflow", bundle.id + ": " + result.message);
      assert.equal(result.instructions.length, 0, bundle.id + " must be refused before decoding");
    }
    let refusal: { id: string; version?: string; code: string } | null = null;
    for (const entry of CATALOG_REFUSALS) {
      const e = entry as { id: string; version?: string; code: string };
      if (e.id === bundle.id && (e.version === undefined || e.version === validated.value.version)) {
        refusal = e;
      }
    }
    if (refusal === null) {
      assert.equal(result.ok, true, bundle.id + ": " + result.code + " " + result.message);
    } else {
      assert.equal(result.ok, false, bundle.id + " must still be refused by the contract engine");
      assert.equal(result.code, refusal.code, bundle.id + ": " + result.message);
    }
  }
});

test("contract register checks catch registers and flags clobbered by resolved callees", () => {
  const retSpec = [{ reg: "rax", name: "r", kind: "int", width: 64, signed: false, min: 0, max: 1 }];
  const calleeContract = contractOf([], retSpec, { clobbers: ["rax", "r10", "flags"], sideEffect: "pure" });
  const callerContract = contractOf([], retSpec, { clobbers: ["rax", "flags"], sideEffect: "pure" });
  const rawCtx = parseJson(JSON.stringify({
    caller_range_id: "caller",
    caller_va: 0x1000,
    targets: [{ range_id: "callee", entry_va: 0x1100, contract: calleeContract }],
  }));
  assert.equal(rawCtx.ok, true);
  const callCtx = parseCallContext((rawCtx as { ok: true; value: JsonObject }).value, null);
  assert.equal(callCtx.ok, true);
  const bytes = parseHexInput("e8 fb 00 00 00 c3");
  assert.equal(bytes.ok, true);
  if (bytes.ok && callCtx.ok) {
    const res = verifyLeaf(bytes.bytes, LEAF_PROFILE, callCtx.context, callerContract);
    assert.equal(res.ok, false, "callee clobber of caller-preserved r10 must be refused");
    assert.equal(res.code, "preserved-register");

    // Positive pair: when caller declares r10 in clobbers, the call verifies.
    const callerOk = contractOf([], retSpec, { clobbers: ["rax", "r10", "flags"], sideEffect: "pure" });
    const okRes = verifyLeaf(bytes.bytes, LEAF_PROFILE, callCtx.context, callerOk);
    assert.equal(okRes.ok, true, okRes.code + ": " + okRes.message);
  }
});

test("nullable pointer params require a null check and reject pointer arithmetic before check", () => {
  const nullableContract = contractOf(
    [
      {
        reg: "rdi",
        name: "p",
        kind: "ptr",
        access: "read",
        regions: ["buf"],
        span_bytes: { op: "const", value: 16 },
        align: 1,
        nullable: true,
      },
    ],
    [{ reg: "rax", name: "r", kind: "int", width: 64, signed: false, min: 0, max: 255 }],
    { clobbers: ["rax", "rdi", "flags"], sideEffect: "pure" },
  );

  // Unchecked dereference: xor eax, eax; mov al, [rdi]; ret -> MUST fail!
  const unchecked = run("31 c0 8a 07 c3", nullableContract);
  assert.equal(unchecked.ok, false, "unchecked dereference of nullable param must be refused");
  assert.equal(unchecked.code, "illegal-memory-access");

  // Pointer arithmetic on nullable param before null check:
  // xor eax, eax; add rdi, 1; test rdi, rdi; jz +2; mov al, [rdi]; ret
  const addThenCheck = run("31 c0 48 83 c7 01 48 85 ff 74 02 8a 07 c3", nullableContract);
  assert.equal(addThenCheck.ok, false, "add rdi, 1 on nullable ptr must drop provenance");
  assert.equal(addThenCheck.code, "illegal-memory-access");

  // lea rdi, [rdi+1] on nullable param before null check:
  const leaThenCheck = run("31 c0 48 8d 7f 01 48 85 ff 74 02 8a 07 c3", nullableContract);
  assert.equal(leaThenCheck.ok, false, "lea [rdi+1] on nullable ptr must drop provenance");
  assert.equal(leaThenCheck.code, "illegal-memory-access");

  // Positive pair: null check first, then dereference -> passes!
  const checked = run("31 c0 48 85 ff 74 02 8a 07 c3", nullableContract);
  assert.equal(checked.ok, true, checked.code + ": " + checked.message);
});

test("widenState preserves pointer nullability when incoming back edge may be null", () => {
  const mkState = (nullable: boolean): FlowState => {
    const regs: RegVal[] = [];
    for (let i = 0; i < 16; i++) regs.push(topVal());
    regs[regIndex("rdi")] = ptrVal(0, 0, null, "buf", nullable);
    return { regs, lenLo: 16, lenHi: 16, lengthRegion: "buf", regions: [], frame: emptyFrame(), flags: null, written: noWritten(16) };
  };
  const widened = widenState(mkState(false), mkState(true));
  assert.notEqual(widened, null);
  const val = (widened as FlowState).regs[regIndex("rdi")] as RegVal;
  assert.equal(isPtr(val), true);
  if (isPtr(val)) {
    assert.equal(val.nullable, true, "widening non-null header with nullable back edge must stay nullable");
  }
});

/**
 * A pointer return names a region, and a region can hold two parameters with different
 * permissions under one label. The summary must be resolved through the arguments the
 * call actually passes: a pointer a helper returns must not become the writable
 * parameter just because that parameter shares the label.
 */
test("a pointer return keeps the permission of the argument it may have come from", () => {
  // The caller declares rdi writable and rsi read-only in one region, "scratch".
  const caller = contractOf(
    [
      ptrParam("rdi", "write", ["scratch"], spanConst(8)),
      ptrParam("rsi", "read", ["scratch"], spanConst(8)),
    ],
    [],
    { clobbers: ["rax", "flags"], sideEffect: "pure" },
  );
  // The callee takes both, in the same region, and returns a pointer into it.
  const helper = contractOf(
    [
      ptrParam("rdi", "write", ["scratch"], spanConst(8)),
      ptrParam("rsi", "read", ["scratch"], spanConst(8)),
    ],
    [{ reg: "rax", name: "hit", kind: "ptr", region: "scratch", span_bytes: spanConst(1), nullable: false }],
    { clobbers: ["rax", "flags"], sideEffect: "pure" },
  );
  const table = {
    caller_range_id: "range_main",
    caller_va: 0x1000,
    targets: [{ range_id: "cat_helper", entry_va: 0x1100, contract: helper }],
  };
  const tableJson = parseJson(JSON.stringify(table));
  if (tableJson.ok === false) {
    assert.fail("call table is not JSON: " + tableJson.message);
  }

  const parsed = parseCallContext(tableJson.value, null);
  if (parsed.ok === false) {
    assert.fail("call table rejected: " + parsed.message);
  }

  // call helper (5B, next 0x1005 -> 0x1100); mov byte [rax], 0 (3B); ret
  const storeThroughReturn = bytesOf("e8 fb 00 00 00 c6 00 00 c3");
  const bad = verifyLeaf(storeThroughReturn, LEAF_PROFILE, parsed.context, caller);
  assert.equal(bad.ok, false, "a store through a possibly read-only return must be refused");
  assert.equal(bad.code, "illegal-memory-access", bad.message);

  // call helper; movzx eax, byte [rax] (3B); ret — a read stays admissible.
  const readThroughReturn = bytesOf("e8 fb 00 00 00 0f b6 00 c3");
  const ok = verifyLeaf(readThroughReturn, LEAF_PROFILE, parsed.context, caller);
  assert.equal(ok.ok, true, ok.code + ": " + ok.message);
});

test("a later guard on one candidate base cannot widen reads past another candidate base", () => {
  // rdi points into read-only dynamic "buf" (0..4096, length rsi) and rdx points into
  // fixed 8-byte "scratch". The helper admits both into "buf" and returns a pointer in "buf".
  const caller = contractOf(
    [
      ptrParam("rdi", "read", ["buf"], spanParam("rsi")),
      intParam("rsi", 4096),
      ptrParam("rdx", "write", ["scratch"], spanConst(8)),
    ],
    [],
    { clobbers: ["rax", "flags"], sideEffect: "pure" },
  );
  const helper = contractOf(
    [
      ptrParam("rdi", "read", ["buf"], spanParam("rsi")),
      intParam("rsi", 4096),
      ptrParam("rdx", "read", ["buf", "scratch"], spanConst(8)),
    ],
    [{ reg: "rax", name: "hit", kind: "ptr", region: "buf", span_bytes: spanConst(1), nullable: false }],
    { clobbers: ["rax", "flags"], sideEffect: "pure" },
  );
  const tableJson = parseJson(
    JSON.stringify({
      caller_range_id: "range_main",
      caller_va: 0x1000,
      targets: [{ range_id: "cat_helper", entry_va: 0x1100, contract: helper }],
    }),
  );
  if (tableJson.ok === false) assert.fail(tableJson.message);
  const parsed = parseCallContext(tableJson.value, null);
  if (parsed.ok === false) assert.fail(parsed.message);

  // call helper; cmp rsi, 64; jb +4; movzx eax, byte [rax + 8]; ret
  // Guarding rsi >= 64 grows buf's proven length, not scratch's 8-byte allocation.
  const readPastSmall = bytesOf("e8 fb 00 00 00 48 83 fe 40 72 04 0f b6 40 08 c3");
  const bad = verifyLeaf(readPastSmall, LEAF_PROFILE, parsed.context, caller);
  assert.equal(bad.ok, false, "reading past the smaller candidate allocation must be refused");
  assert.equal(bad.code, "illegal-memory-access", bad.message);

  // call helper; cmp rsi, 8; jb +3; movzx eax, byte [rax]; ret — 1 byte inside both stays allowed.
  const readWithinBoth = bytesOf("e8 fb 00 00 00 48 83 fe 08 72 03 0f b6 00 c3");
  const good = verifyLeaf(readWithinBoth, LEAF_PROFILE, parsed.context, caller);
  assert.equal(good.ok, true, good.code + ": " + good.message);
});

test("an ambiguous multi-base pointer return cannot satisfy a ptr_alias postcondition", () => {
  const caller = contractOf(
    [
      ptrParam("rdi", "write", ["scratch"], spanConst(8)),
      ptrParam("rsi", "write", ["scratch"], spanConst(16)),
    ],
    [{ reg: "rax", name: "out", kind: "ptr_alias", same_as_param: "rdi" }],
    { clobbers: ["rax", "flags"], sideEffect: "pure" },
  );
  const helper = contractOf(
    [
      ptrParam("rdi", "write", ["scratch"], spanConst(8)),
      ptrParam("rsi", "write", ["scratch"], spanConst(8)),
    ],
    [{ reg: "rax", name: "hit", kind: "ptr", region: "scratch", span_bytes: spanConst(8), nullable: false }],
    { clobbers: ["rax", "flags"], sideEffect: "pure" },
  );
  const tableJson = parseJson(
    JSON.stringify({
      caller_range_id: "range_main",
      caller_va: 0x1000,
      targets: [{ range_id: "cat_helper", entry_va: 0x1100, contract: helper }],
    }),
  );
  if (tableJson.ok === false) assert.fail(tableJson.message);
  const parsed = parseCallContext(tableJson.value, null);
  if (parsed.ok === false) assert.fail(parsed.message);

  // call helper; ret — helper may return rsi rather than rdi, so ptr_alias(rdi) must be refused.
  const bad = verifyLeaf(bytesOf("e8 fb 00 00 00 c3"), LEAF_PROFILE, parsed.context, caller);
  assert.equal(bad.ok, false, "ambiguous pointer return must not satisfy ptr_alias");
  assert.equal(bad.code, "return-value", bad.message);
});

test("unknown 64-bit return value fails bounded integer return contracts", () => {
  // mov rax, [rdi]; ret -> rax holds an unknown 64-bit value (top / other)
  const load64 = bytesOf("48 8b 07 c3");
  const digest = sha256Buffer(Buffer.from(load64));

  const boundedTracked = contractOf(
    [ptrParam("rdi", "read", ["buf"], spanConst(8))],
    [{ reg: "rax", name: "out", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_tracked" }],
    { clobbers: ["rax", "flags"], sideEffect: "pure" },
  );
  boundedTracked.code_bytes = load64.length;
  boundedTracked.code_sha256 = digest;

  const leafRes = verifyLeaf(load64, LEAF_PROFILE, null, boundedTracked);
  assert.equal(leafRes.ok, false, "verifyLeaf must reject unknown 64-bit value for profile.max_tracked return");
  assert.equal(leafRes.code, "return-value", leafRes.message);

  const catRes = verifyContractBytes(boundedTracked, load64);
  assert.equal(catRes.ok, false, "verifyContractBytes must reject unknown 64-bit value for profile.max_tracked return");
  assert.equal(catRes.code, "return-value", catRes.message);

  // Full unsigned 64-bit return with no max_param still accepts an unknown 64-bit result.
  const fullU64 = contractOf(
    [ptrParam("rdi", "read", ["buf"], spanConst(8))],
    [{ reg: "rax", name: "out", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_u64" }],
    { clobbers: ["rax", "flags"], sideEffect: "pure" },
  );
  fullU64.code_bytes = load64.length;
  fullU64.code_sha256 = digest;
  assert.equal(verifyLeaf(load64, LEAF_PROFILE, null, fullU64).ok, true);
  assert.equal(verifyContractBytes(fullU64, load64).ok, true);

  // Narrowing via 32-bit load (mov eax, [rdi]; ret) proves 0..0xffffffff and satisfies profile.max_tracked.
  const load32 = bytesOf("8b 07 c3");
  boundedTracked.code_bytes = load32.length;
  boundedTracked.code_sha256 = sha256Buffer(Buffer.from(load32));
  assert.equal(verifyLeaf(load32, LEAF_PROFILE, null, boundedTracked).ok, true);
  assert.equal(verifyContractBytes(boundedTracked, load32).ok, true);
});

test("contract entry keeps full-width 64-bit integer params unbounded instead of narrowing to 32-bit", () => {
  const fullParamContract = contractOf(
    [{ reg: "rdi", name: "x", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_u64" }],
    [{ reg: "rax", name: "out", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_tracked" }],
    { clobbers: ["rax", "flags"], sideEffect: "pure" },
  );

  // Returning rdi directly (mov rax, rdi; ret) must fail bounded 32-bit return check.
  const passThrough = verifyLeaf(bytesOf("48 89 f8 c3"), LEAF_PROFILE, null, fullParamContract);
  assert.equal(passThrough.ok, false, "full-width u64 param must not satisfy profile.max_tracked return");
  assert.equal(passThrough.code, "return-value", passThrough.message);

  // Explicit 32-bit truncation (mov eax, edi; ret) narrows the result and verifies.
  const truncated = verifyLeaf(bytesOf("89 f8 c3"), LEAF_PROFILE, null, fullParamContract);
  assert.equal(truncated.ok, true, truncated.code + ": " + truncated.message);

  // Literal 64-bit max above MAX_TRACKED is also kept unbounded.
  const literalWide = contractOf(
    [{ reg: "rdi", name: "x", kind: "int", width: 64, signed: false, min: 0, max: 5000000000 }],
    [{ reg: "rax", name: "out", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_tracked" }],
    { clobbers: ["rax", "flags"], sideEffect: "pure" },
  );
  const literalBad = verifyLeaf(bytesOf("48 89 f8 c3"), LEAF_PROFILE, null, literalWide);
  assert.equal(literalBad.ok, false, "literal > MAX_TRACKED param must not be narrowed to 32-bit");
  assert.equal(literalBad.code, "return-value", literalBad.message);
});

test("shared region labels do not transfer one pointer parameter's proven span to another", () => {
  const contract = contractOf(
    [
      ptrParam("rdi", "read", ["buf"], spanConst(16)),
      ptrParam("rsi", "read", ["buf"], spanParam("rdx")),
      intParam("rdx", "profile.max_input_bytes"),
    ],
    [],
    { clobbers: ["rax", "flags"], sideEffect: "pure" },
  );

  // Reading [rsi+15] without checking rdx >= 16 must fail even though rdi has a 16-byte span in "buf".
  const unguarded = verifyLeaf(bytesOf("8a 46 0f c3"), LEAF_PROFILE, null, contract);
  assert.equal(unguarded.ok, false, "rsi must not inherit rdi's 16-byte span");
  assert.equal(unguarded.code, "illegal-memory-access", unguarded.message);

  // Reading [rdi+15] is still valid because rdi itself has a 16-byte span.
  const ownSpan = verifyLeaf(bytesOf("8a 47 0f c3"), LEAF_PROFILE, null, contract);
  assert.equal(ownSpan.ok, true, ownSpan.code + ": " + ownSpan.message);

  // Guarding rdx >= 16 before reading [rsi+15] verifies.
  // cmp rdx, 16; jb ret; mov al, [rsi+15]; ret
  const guarded = verifyLeaf(bytesOf("48 83 fa 10 72 03 8a 46 0f c3"), LEAF_PROFILE, null, contract);
  assert.equal(guarded.ok, true, guarded.code + ": " + guarded.message);

  // A pinned rodata segment must not transfer its length to a pointer parameter in "rodata".
  const rodataContract = contractOf(
    [
      ptrParam("rdi", "read", ["rodata"], spanParam("rsi")),
      intParam("rsi", "profile.max_input_bytes"),
    ],
    [],
    { clobbers: ["rax", "flags"], sideEffect: "pure", rodata: { sha256: "sha256:" + "1".repeat(64), bytes: 32, align: 1 } },
  );
  const rodataLeak = verifyLeaf(bytesOf("8a 47 0f c3"), LEAF_PROFILE, null, rodataContract);
  assert.equal(rodataLeak.ok, false, "rodata pointer param must not inherit contract.rodata.bytes");
  assert.equal(rodataLeak.code, "illegal-memory-access", rodataLeak.message);
});

test("pointer-return checks refuse readable spans that are not proven", () => {
  const dynBytes = bytesOf("48 89 f8 c3"); // mov rax, rdi; ret
  const unprovenConst = contractOf(
    [
      ptrParam("rdi", "read", ["buf"], spanParam("rsi")),
      intParam("rsi", "profile.max_input_bytes"),
    ],
    [{ reg: "rax", name: "out", kind: "ptr", region: "buf", span_bytes: spanConst(16), nullable: false }],
    { clobbers: ["rax", "flags"], sideEffect: "pure" },
  );
  unprovenConst.code_bytes = dynBytes.length;
  unprovenConst.code_sha256 = sha256Buffer(Buffer.from(dynBytes));

  assert.equal(verifyLeaf(dynBytes, LEAF_PROFILE, null, unprovenConst).code, "return-range-violation");
  assert.equal(verifyContractBytes(unprovenConst, dynBytes).code, "return-range-violation");

  // Guarding rsi >= 16 proves the 16-byte span (cmp rsi, 16; jb null; mov rax, rdi; ret; null: xor eax, eax; ret).
  const guardedBytes = bytesOf("48 83 fe 10 72 04 48 89 f8 c3 31 c0 c3");
  const guardedNullable = contractOf(
    [
      ptrParam("rdi", "read", ["buf"], spanParam("rsi")),
      intParam("rsi", "profile.max_input_bytes"),
    ],
    [{ reg: "rax", name: "out", kind: "ptr", region: "buf", span_bytes: spanConst(16), nullable: true }],
    { clobbers: ["rax", "flags"], sideEffect: "pure" },
  );
  guardedNullable.code_bytes = guardedBytes.length;
  guardedNullable.code_sha256 = sha256Buffer(Buffer.from(guardedBytes));
  assert.equal(verifyLeaf(guardedBytes, LEAF_PROFILE, null, guardedNullable).ok, true);
  assert.equal(verifyContractBytes(guardedNullable, guardedBytes).ok, true);

  // Returning rdi + 8 from a 16-byte fixed buffer cannot certify a 16-byte readable span.
  const shiftedBytes = bytesOf("48 8d 47 08 c3"); // lea rax, [rdi+8]; ret
  const fixedShort = contractOf(
    [ptrParam("rdi", "read", ["buf"], spanConst(16))],
    [{ reg: "rax", name: "out", kind: "ptr", region: "buf", span_bytes: spanConst(16), nullable: false }],
    { clobbers: ["rax", "flags"], sideEffect: "pure" },
  );
  fixedShort.code_bytes = shiftedBytes.length;
  fixedShort.code_sha256 = sha256Buffer(Buffer.from(shiftedBytes));
  assert.equal(verifyLeaf(shiftedBytes, LEAF_PROFILE, null, fixedShort).code, "return-range-violation");
  assert.equal(verifyContractBytes(fixedShort, shiftedBytes).code, "return-range-violation");

  // Returning an 8-byte fixed buffer cannot certify a dynamic param-driven span.
  const unprovenParam = contractOf(
    [
      ptrParam("rdi", "read", ["buf"], spanConst(8)),
      intParam("rsi", "profile.max_input_bytes"),
    ],
    [{ reg: "rax", name: "out", kind: "ptr", region: "buf", span_bytes: spanParam("rsi"), nullable: false }],
    { clobbers: ["rax", "flags"], sideEffect: "pure" },
  );
  unprovenParam.code_bytes = dynBytes.length;
  unprovenParam.code_sha256 = sha256Buffer(Buffer.from(dynBytes));
  assert.equal(verifyLeaf(dynBytes, LEAF_PROFILE, null, unprovenParam).code, "return-range-violation");
  assert.equal(verifyContractBytes(unprovenParam, dynBytes).code, "return-range-violation");
});

test("a pointer return carries the upper bound its span driver has already passed", () => {
  const contract = contractOf(
    [
      ptrParam("rdi", "read", ["buf"], spanParam("rsi")),
      intParam("rsi", "profile.max_input_bytes"),
    ],
    [{ reg: "rax", name: "out", kind: "ptr", region: "buf", span_bytes: spanParam("rsi"), nullable: false }],
    { clobbers: ["rax", "rsi", "flags"], sideEffect: "pure" },
  );
  // mov rax,rdi; cmp rsi,0x40; jbe ret; ret
  // The taken path proves the span its return declares is at most 64 bytes long, which is
  // also the path's bound on the region, so the two line up instead of the entry maximum
  // being measured against the narrowed region.
  const guarded = bytesOf("48 89 f8 48 83 fe 40 76 01 c3 c3");
  const guardedResult = verifyLeaf(guarded, LEAF_PROFILE, null, contract);
  assert.equal(guardedResult.ok, true, guardedResult.code + ": " + guardedResult.message);

  // Without the guard the return would promise 4096 bytes inside a region that may hold none.
  const unguarded = verifyLeaf(bytesOf("48 89 f8 48 83 fe 40 72 00 c3"), LEAF_PROFILE, null, contract);
  assert.equal(unguarded.ok, true, "a span that fits the whole region stays provable: " + unguarded.message);

  // mov rax,rdi; cmp rsi,0x40; ja ret; xor rsi,rsi; ret
  // A driver the routine has written on that path no longer stands for the value the
  // caller passed, so its declared range, not the narrowed one, measures the return span.
  const clobbered = verifyLeaf(bytesOf("48 89 f8 48 83 fe 40 77 04 48 31 f6 c3 c3"), LEAF_PROFILE, null, contract);
  assert.equal(clobbered.ok, false);
  assert.equal(clobbered.code, "return-range-violation");
});

test("alias-return checks compare against parameter entry values rather than mutated exit values", () => {
  const aliasContract = contractOf(
    [
      ptrParam("rdi", "read", ["buf"], spanConst(16)),
      ptrParam("rsi", "read", ["buf"], spanConst(16)),
    ],
    [{ reg: "rax", name: "out", kind: "ptr_alias", same_as_param: "rdi" }],
    { clobbers: ["rax", "rdi", "flags"], sideEffect: "pure" },
  );

  // add rdi, 8; mov rax, rdi; ret -> both rdi and rax hold rdi+8, must NOT satisfy ptr_alias(entry rdi).
  const shifted = verifyLeaf(bytesOf("48 83 c7 08 48 89 f8 c3"), LEAF_PROFILE, null, aliasContract);
  assert.equal(shifted.ok, false, "mutated rdi+8 must not satisfy ptr_alias");
  assert.equal(shifted.code, "return-value", shifted.message);

  // mov rdi, rsi; mov rax, rsi; ret -> rdi overwritten with rsi, must NOT satisfy ptr_alias(entry rdi).
  const overwritten = verifyLeaf(bytesOf("48 89 f7 48 89 f0 c3"), LEAF_PROFILE, null, aliasContract);
  assert.equal(overwritten.ok, false, "overwriting rdi with rsi must not satisfy ptr_alias");
  assert.equal(overwritten.code, "return-value", overwritten.message);

  // mov rax, rdi; add rdi, 8; ret -> rax still holds entry rdi at offset 0, so ptr_alias passes.
  const preservedInRax = verifyLeaf(bytesOf("48 89 f8 48 83 c7 08 c3"), LEAF_PROFILE, null, aliasContract);
  assert.equal(preservedInRax.ok, true, preservedInRax.code + ": " + preservedInRax.message);
});

test("integer-return verification enforces max_param postconditions", () => {
  const mkMaxParamContract = (bytes: number[]): RoutineContract => {
    const c = contractOf(
      [
        ptrParam("rdi", "read", ["buf"], spanParam("rsi")),
        intParam("rsi", "profile.max_input_bytes"),
      ],
      [{ reg: "rax", name: "idx", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_input_bytes", max_param: "rsi" }],
      { clobbers: ["rax", "flags"], sideEffect: "pure" },
    );
    c.code_bytes = bytes.length;
    c.code_sha256 = sha256Buffer(Buffer.from(bytes));
    return c;
  };

  // mov eax, 100; ret -> violates max_param: rsi when rsi < 100.
  const unguarded = bytesOf("b8 64 00 00 00 c3");
  const badC = mkMaxParamContract(unguarded);
  assert.equal(verifyLeaf(unguarded, LEAF_PROFILE, null, badC).code, "return-range-violation");
  assert.equal(verifyContractBytes(badC, unguarded).code, "return-range-violation");

  // mov rax, rsi; ret -> rax == rsi <= rsi, satisfies max_param.
  const eqParam = bytesOf("48 89 f0 c3");
  const eqC = mkMaxParamContract(eqParam);
  assert.equal(verifyLeaf(eqParam, LEAF_PROFILE, null, eqC).ok, true);
  assert.equal(verifyContractBytes(eqC, eqParam).ok, true);

  // xor eax, eax; ret -> 0 <= rsi (min 0), satisfies max_param.
  const zeroBytes = bytesOf("31 c0 c3");
  const zeroC = mkMaxParamContract(zeroBytes);
  assert.equal(verifyLeaf(zeroBytes, LEAF_PROFILE, null, zeroC).ok, true);
  assert.equal(verifyContractBytes(zeroC, zeroBytes).ok, true);
});

test("multi-source pointer returns use the weakest guaranteed alignment instead of the smallest allocation", () => {
  const ptrWithAlign = (reg: string, bytes: number, align: number): unknown => ({
    reg,
    name: "p_" + reg,
    kind: "ptr",
    access: "read",
    regions: ["buf"],
    span_bytes: spanConst(bytes),
    align,
    nullable: false,
  });

  // Caller passes an 8B 16-byte-aligned buffer and a 64B 16-byte-aligned buffer.
  // Helper returns an 8B span into "buf": on the 64B allocation it can return rsi+1 (align 1).
  const caller = contractOf(
    [ptrWithAlign("rdi", 8, 16), ptrWithAlign("rsi", 64, 16)],
    [],
    { clobbers: ["rax", "rdi", "flags"], sideEffect: "pure" },
  );
  const helper = contractOf(
    [ptrWithAlign("rdi", 8, 1), ptrWithAlign("rsi", 8, 1)],
    [{ reg: "rax", name: "out", kind: "ptr", region: "buf", span_bytes: spanConst(8), nullable: false }],
    { clobbers: ["rax", "flags"], sideEffect: "pure" },
  );
  const alignedUse16 = contractOf(
    [ptrWithAlign("rdi", 8, 16)],
    [],
    { clobbers: ["flags"], sideEffect: "pure" },
  );
  const alignedUse1 = contractOf(
    [ptrWithAlign("rdi", 8, 1)],
    [],
    { clobbers: ["flags"], sideEffect: "pure" },
  );

  const mkCtx = (consumer: RoutineContract) => {
    const raw = parseJson(
      JSON.stringify({
        caller_range_id: "range_main",
        caller_va: 0x1000,
        targets: [
          { range_id: "cat_helper", entry_va: 0x1100, contract: helper },
          { range_id: "cat_use", entry_va: 0x1200, contract: consumer },
        ],
      }),
    );
    if (raw.ok === false) assert.fail(raw.message);
    const parsed = parseCallContext(raw.value, null);
    if (parsed.ok === false) assert.fail(parsed.message);
    return parsed.context;
  };

  // call helper; mov rdi, rax; call consumer; ret
  const code = bytesOf("e8 fb 00 00 00 48 89 c7 e8 f3 01 00 00 c3");
  const bad = verifyLeaf(code, LEAF_PROFILE, mkCtx(alignedUse16), caller);
  assert.equal(bad.ok, false, "multi-source pointer into 64B allocation must not claim 16-byte alignment");
  assert.equal(bad.code, "contract-precondition-failed", bad.message);

  // Passing the same returned pointer to an align=1 consumer still verifies.
  const ok1 = verifyLeaf(code, LEAF_PROFILE, mkCtx(alignedUse1), caller);
  assert.equal(ok1.ok, true, ok1.code + ": " + ok1.message);

  // When both allocations match span_bytes (8B) with align 16 and align 8, weakest alignment is 8.
  const exactCaller = contractOf(
    [ptrWithAlign("rdi", 8, 16), ptrWithAlign("rsi", 8, 8)],
    [],
    { clobbers: ["rax", "rdi", "flags"], sideEffect: "pure" },
  );
  const alignedUse8 = contractOf(
    [ptrWithAlign("rdi", 8, 8)],
    [],
    { clobbers: ["flags"], sideEffect: "pure" },
  );
  assert.equal(verifyLeaf(code, LEAF_PROFILE, mkCtx(alignedUse8), exactCaller).ok, true);
  assert.equal(verifyLeaf(code, LEAF_PROFILE, mkCtx(alignedUse16), exactCaller).code, "contract-precondition-failed");
});

/* ---- AArch64: the same two engines, judged by AArch64 rules ---- */

function arm64PreservesExcept(clobbers: readonly string[]): string[] {
  return ALL_ARM64_GPRS.concat(["flags"]).filter((reg) => clobbers.indexOf(reg) < 0);
}

/** An AArch64 contract whose `x0` is an 8-byte writable buffer. */
function arm64Contract(code: readonly number[], clobbers: string[], nullable: boolean): RoutineContract {
  const contract = contractOf(
    [
      ptrParam("x0", "write", ["scratch"], spanConst(8), nullable),
      intParam("x1", "profile.max_tracked"),
      intParam("x3", "profile.max_tracked"),
    ],
    [],
    {
      clobbers: clobbers,
      preserves: arm64PreservesExcept(clobbers),
      stackAlign: 16,
      target: "linux-aarch64",
      isaProfile: "zerolang-leaf-arm64-v1",
    },
  );
  contract.code_bytes = code.length;
  contract.code_sha256 = sha256Buffer(Buffer.from(code));
  return contract;
}

test("AArch64 self-subtraction zeroes a register only when both sources name it", () => {
  // sub x3, x3, x1; strb w4, [x0, x3]; ret - the store is indexed by x3 - x1, which is no
  // bound at all. The catalog engine must not read the subtraction as the x86-64
  // `sub eax, eax` zeroing idiom, and the leaf engine must agree with it.
  const unresolved = bytesOf("63 00 01 cb 04 68 23 38 c0 03 5f d6");
  const unresolvedContract = arm64Contract(unresolved, ["x3"], false);
  const catalog = verifyContractBytes(unresolvedContract, unresolved);
  assert.equal(catalog.ok, false, "an index the routine never proves must be refused");
  assert.equal(catalog.code, "illegal-memory-access", catalog.message);
  const leaf = verifyLeaf(unresolved, LEAF_ARM64_PROFILE, null, unresolvedContract);
  assert.equal(leaf.ok, false, "the leaf engine must refuse the same access");
  assert.equal(leaf.code, "illegal-memory-access", leaf.message);

  // sub x3, x1, x1; strb w4, [x0, x3]; ret - both sources are the same register, so the
  // index is proven zero and the access stays inside the 8-byte span.
  const zeroed = bytesOf("23 00 01 cb 04 68 23 38 c0 03 5f d6");
  const zeroedContract = arm64Contract(zeroed, ["x3"], false);
  const catalogOk = verifyContractBytes(zeroedContract, zeroed);
  assert.equal(catalogOk.ok, true, catalogOk.code + ": " + catalogOk.message);
  const leafOk = verifyLeaf(zeroed, LEAF_ARM64_PROFILE, null, zeroedContract);
  assert.equal(leafOk.ok, true, leafOk.code + ": " + leafOk.message);
});

test("AArch64 cbz refines only a 64-bit register, never a w spelling", () => {
  // cbz x0, done; strb w4, [x0]; done: ret - the 64-bit test proves the parameter is not
  // the null pointer on the path that stores.
  const wide = bytesOf("40 00 00 b4 04 00 00 39 c0 03 5f d6");
  const wideContract = arm64Contract(wide, ["flags"], true);
  const wideLeaf = verifyLeaf(wide, LEAF_ARM64_PROFILE, null, wideContract);
  assert.equal(wideLeaf.ok, true, wideLeaf.code + ": " + wideLeaf.message);
  const wideCatalog = verifyContractBytes(wideContract, wide);
  assert.equal(wideCatalog.ok, true, wideCatalog.code + ": " + wideCatalog.message);

  // cbz w0, done; strb w4, [x0]; done: ret - a test of the low 32 bits says nothing about
  // the 64-bit value, so the store may be a store through the null pointer.
  const narrow = bytesOf("40 00 00 34 04 00 00 39 c0 03 5f d6");
  const narrowContract = arm64Contract(narrow, ["flags"], true);
  const narrowLeaf = verifyLeaf(narrow, LEAF_ARM64_PROFILE, null, narrowContract);
  assert.equal(narrowLeaf.ok, false, "a w-register test must not prove the pointer non-null");
  assert.equal(narrowLeaf.code, "illegal-memory-access", narrowLeaf.message);
  const narrowCatalog = verifyContractBytes(narrowContract, narrow);
  assert.equal(narrowCatalog.ok, false, "the catalog engine must refuse the same store");
  assert.equal(narrowCatalog.code, "illegal-memory-access", narrowCatalog.message);
});

/** An AArch64 contract whose `x0` is a writable `span`-byte buffer and `x3` is a small index. */
function arm64IndexContract(code: readonly number[], span: number, max: number): RoutineContract {
  const contract = contractOf(
    [
      ptrParam("x0", "write", ["scratch"], spanConst(span)),
      intParam("x3", max),
    ],
    [],
    {
      clobbers: ["x3"],
      preserves: arm64PreservesExcept(["x3"]),
      stackAlign: 16,
      target: "linux-aarch64",
      isaProfile: "zerolang-leaf-arm64-v1",
    },
  );
  contract.code_bytes = code.length;
  contract.code_sha256 = sha256Buffer(Buffer.from(code));
  return contract;
}

test("AArch64 eon of a register with itself sets every bit instead of clearing it", () => {
  // eon x3, x3, x3; strb w4, [x0, x3]; ret - EON is the exclusive-or with the complement of
  // the second source, so both sources naming one register leaves x3 all ones and the store
  // lands far outside the 8-byte span. Reading EON as the XOR zeroing idiom certifies it.
  const eon = bytesOf("63 00 23 ca 04 68 23 38 c0 03 5f d6");
  const eonContract = arm64Contract(eon, ["x3"], false);
  const eonCatalog = verifyContractBytes(eonContract, eon);
  assert.equal(eonCatalog.ok, false, "EON of a register with itself is not zero");
  assert.equal(eonCatalog.code, "illegal-memory-access", eonCatalog.message);

  // orn x3, x3, x3 is the same mistake one instruction over: x OR NOT(x) is all ones.
  const orn = bytesOf("63 00 23 aa 04 68 23 38 c0 03 5f d6");
  const ornCatalog = verifyContractBytes(arm64Contract(orn, ["x3"], false), orn);
  assert.equal(ornCatalog.ok, false, "ORN of a register with itself is not zero");
  assert.equal(ornCatalog.code, "illegal-memory-access", ornCatalog.message);

  // The 32-bit spelling sets every bit of a 32-bit register, which is no better an index.
  const eon32 = bytesOf("63 00 23 4a 04 68 23 38 c0 03 5f d6");
  const eon32Catalog = verifyContractBytes(arm64Contract(eon32, ["x3"], false), eon32);
  assert.equal(eon32Catalog.ok, false, "EON of a w register with itself is not zero");
  assert.equal(eon32Catalog.code, "illegal-memory-access", eon32Catalog.message);

  // eor x3, x3, x3 really does clear the register, so the same store stays inside the span.
  const eor = bytesOf("63 00 03 ca 04 68 23 38 c0 03 5f d6");
  const eorContract = arm64Contract(eor, ["x3"], false);
  const eorCatalog = verifyContractBytes(eorContract, eor);
  assert.equal(eorCatalog.ok, true, eorCatalog.code + ": " + eorCatalog.message);
  const eorLeaf = verifyLeaf(eor, LEAF_ARM64_PROFILE, null, eorContract);
  assert.equal(eorLeaf.ok, true, eorLeaf.code + ": " + eorLeaf.message);
});

test("AArch64 operand modifiers are applied to the bound of the second source", () => {
  // add x3, x3, x3, lsl #1; strb w4, [x0, x3]; ret - the addend is x3 shifted left one,
  // so the index reaches 6 for an x3 up to 2, and a 5-byte span cannot hold it. Ignoring
  // the shift certifies 4 and accepts a store the hardware puts one past the span.
  const shifted = bytesOf("63 04 03 8b 04 68 23 38 c0 03 5f d6");
  const tight = verifyContractBytes(arm64IndexContract(shifted, 5, 2), shifted);
  assert.equal(tight.ok, false, "the shifted addend must widen the index bound");
  assert.equal(tight.code, "illegal-memory-access", tight.message);

  // The same routine with a span that does hold index 6 stays accepted.
  const roomy = verifyContractBytes(arm64IndexContract(shifted, 7, 2), shifted);
  assert.equal(roomy.ok, true, roomy.code + ": " + roomy.message);

  // sub x3, x3, x3, lsl #1 is x3 - 2*x3, not the zero the same-source shortcut proves, so
  // the store has no proven index at all.
  const negated = bytesOf("63 04 03 cb 04 68 23 38 c0 03 5f d6");
  const negatedCatalog = verifyContractBytes(arm64Contract(negated, ["x3"], false), negated);
  assert.equal(negatedCatalog.ok, false, "a shifted subtrahend breaks the same-source zero");
  assert.equal(negatedCatalog.code, "illegal-memory-access", negatedCatalog.message);

  // The unshifted forms keep their old verdicts: x3 + x3 fits a 5-byte span, and the
  // 4-byte span next to it does not.
  const doubled = bytesOf("63 00 03 8b 04 68 23 38 c0 03 5f d6");
  const doubledOk = verifyContractBytes(arm64IndexContract(doubled, 5, 2), doubled);
  assert.equal(doubledOk.ok, true, doubledOk.code + ": " + doubledOk.message);
  const doubledTight = verifyContractBytes(arm64IndexContract(doubled, 4, 2), doubled);
  assert.equal(doubledTight.ok, false, "index 4 needs five bytes of span");
  assert.equal(doubledTight.code, "illegal-memory-access", doubledTight.message);
});

test("same_as_param and max_param resolve strictly by register and reject register-shadowing parameter names", () => {
  // Callee returns rsi (`mov rax, rsi; ret`), which is a 4-byte read-only pointer named "rdi"
  // while register rdi holds a 1024-byte writable pointer named "dst".
  const returnRsi = bytesOf("48 89 f0 c3");
  const rawShadowed = {
    schema: "zerolang-contract-v1",
    id: "test/shadow_alias",
    version: "0.0.0",
    target: "linux-x86_64",
    isa_profile: "zerolang-catalog-v1",
    code_sha256: sha256Buffer(Buffer.from(returnRsi)),
    code_bytes: returnRsi.length,
    rodata: null,
    allowed_entry_offsets: [0],
    abi: {
      params: [
        {
          reg: "rdi",
          name: "dst",
          kind: "ptr",
          access: "write",
          regions: ["scratch"],
          span_bytes: spanConst(1024),
          align: 1,
          nullable: false,
        },
        {
          reg: "rsi",
          name: "rdi",
          kind: "ptr",
          access: "read",
          regions: ["buf"],
          span_bytes: spanConst(4),
          align: 1,
          nullable: false,
        },
      ],
      returns: [{ reg: "rax", name: "out", kind: "ptr_alias", same_as_param: "rdi" }],
      clobbers: ["rax", "flags"],
      preserves: ["rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"],
      stack_bytes: 0,
      stack_align: 8,
    },
    memory: { side_effect_class: "pure", disjoint_pairs: [], writes_only_declared_params: true },
    termination: { kind: "bounded", max_iterations: 0 },
  };

  // 1. Schema validation MUST reject parameter name "rdi" shadowing a register.
  const parsed = parseJson(JSON.stringify(rawShadowed));
  assert.equal(parsed.ok, true);
  if (parsed.ok) {
    const validated = validateContract(parsed.value);
    assert.equal(validated.ok, false, "schema must reject parameter name shadowing a register");
  }

  // 2. Even if an in-memory RoutineContract bypasses schema validation, BOTH catalog verify
  //    and leaf contract-check MUST refuse it fail-closed.
  const forgedContract = rawShadowed as unknown as RoutineContract;
  const catRes = verifyContractBytes(forgedContract, returnRsi);
  assert.equal(catRes.ok, false, "catalog verifier must refuse shadowed parameter name");
  assert.equal(catRes.code, "contract-violation");

  const leafRes = verifyLeaf(returnRsi, LEAF_PROFILE, null, forgedContract);
  assert.equal(leafRes.ok, false, "leaf verifier must refuse shadowed parameter name");
  assert.equal(leafRes.code, "contract-violation");

  // 3. Call-site verifier MUST also refuse calling a contract with a shadowed parameter name.
  //    Caller: `call +0x01; mov byte ptr [rax + 100], 1; ret` -> tries to write 100 bytes past rsi.
  const callerBytes = bytesOf("e8 0b 00 00 00 c6 40 64 01 c3");
  const callerContract = contractOf(
    [
      {
        reg: "rdi",
        name: "dst",
        kind: "ptr",
        access: "write",
        regions: ["scratch"],
        span_bytes: spanConst(1024),
        align: 1,
        nullable: false,
      },
      {
        reg: "rsi",
        name: "src",
        kind: "ptr",
        access: "read",
        regions: ["buf"],
        span_bytes: spanConst(4),
        align: 1,
        nullable: false,
      },
    ],
    [],
    { clobbers: ["rax", "flags"], sideEffect: "mem_write", isaProfile: "zerolang-func-v2" },
  );
  const callCtx: CallContext = {
    callerVa: 0x10000,
    callerRangeId: "caller",
    targets: [
      {
        rangeId: "callee_shadow",
        entryVa: 0x10010,
        allowedOffsets: [0],
        contract: forgedContract,
        callees: [],
      },
    ],
  };
  const callerRes = verifyLeaf(callerBytes, profileById("zerolang-func-v2")!, callCtx, callerContract);
  assert.equal(callerRes.ok, false, "call-site verifier must refuse shadowed callee contract");
  assert.equal(callerRes.code, "contract-violation");

  // 4. Positive control: non-shadowed contract returning rdi (`mov rax, rdi; ret`) with same_as_param: "rdi" passes,
  //    and returning rsi (`mov rax, rsi; ret`) with same_as_param: "rdi" fails with return-value.
  const returnRdi = bytesOf("48 89 f8 c3");
  const cleanContract = contractOf(
    [
      {
        reg: "rdi",
        name: "dst",
        kind: "ptr",
        access: "write",
        regions: ["scratch"],
        span_bytes: spanConst(1024),
        align: 1,
        nullable: false,
      },
      {
        reg: "rsi",
        name: "src",
        kind: "ptr",
        access: "read",
        regions: ["buf"],
        span_bytes: spanConst(4),
        align: 1,
        nullable: false,
      },
    ],
    [{ reg: "rax", name: "out", kind: "ptr_alias", same_as_param: "rdi" }],
    { clobbers: ["rax", "flags"], sideEffect: "pure" },
  );
  cleanContract.code_bytes = returnRdi.length;
  cleanContract.code_sha256 = sha256Buffer(Buffer.from(returnRdi));
  assert.equal(verifyContractBytes(cleanContract, returnRdi).ok, true);
  assert.equal(verifyLeaf(returnRdi, LEAF_PROFILE, null, cleanContract).ok, true);

  cleanContract.code_bytes = returnRsi.length;
  cleanContract.code_sha256 = sha256Buffer(Buffer.from(returnRsi));
  assert.equal(verifyContractBytes(cleanContract, returnRsi).ok, false);
  assert.equal(verifyLeaf(returnRsi, LEAF_PROFILE, null, cleanContract).ok, false);
});
