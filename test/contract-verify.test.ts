/**
 * Contract-driven verification: the obligations a `zerolang-contract-v1` routine
 * contract adds on top of the leaf rules.
 *
 * Every acceptance here has a refusal beside it that must stay a refusal, because the
 * contract engine decides what a catalog routine may do to its caller's memory.
 */
import assert from "node:assert/strict";
import { readFileSync, readdirSync } from "node:fs";
import { join } from "node:path";
import { test } from "node:test";

import { parseJson, type JsonObject } from "../src/catalog/json.ts";
import { validateContract, type RoutineContract } from "../src/catalog/schema.ts";
import { parseCallContext } from "../src/verify/calls.ts";
import { emptyFrame, isPtr, ptrVal, regIndex, topVal, widenState, type FlowState, type RegVal } from "../src/verify/domain.ts";
import { LEAF_PROFILE } from "../src/verify/isa-profile.ts";
import { verifyLeaf, type VerifyResult } from "../src/verify/index.ts";
import { parseHexInput } from "../src/verify/parse-hex.ts";
import { ROOT } from "./harness.ts";

const ALL_GPRS: readonly string[] = [
  "rax", "rcx", "rdx", "rbx", "rbp", "rsi", "rdi", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15", "rsp",
];

function bytesOf(hex: string): number[] {
  return hex.trim().split(/\s+/).map((piece) => Number.parseInt(piece, 16));
}

type ContractOptions = {
  clobbers?: string[];
  preserves?: string[];
  stackBytes?: number;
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
    stack_align: 8,
  };
  const raw = {
    schema: "zerolang-contract-v1",
    id: "test/routine",
    version: "0.0.0",
    target: "linux-x86_64",
    isa_profile: "zerolang-leaf-v1",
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
  // mov al,[rip+0]; ret
  const result = run("8a 05 00 00 00 00 c3", contract);
  assert.equal(result.ok, true, result.message);
});

test("a RIP-relative load past the constant segment is refused", () => {
  const contract = contractOf([], [], { clobbers: ["rax", "flags"], rodata: RODATA, sideEffect: "pure" });
  const result = run("8a 05 08 00 00 00 c3", contract);
  assert.equal(result.ok, false);
  assert.equal(result.code, "illegal-memory-access");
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
 */
const CATALOG_REFUSALS: { id: string; code: string }[] = [
  { id: "arena/alloc", code: "return-value" },
  { id: "core/fmt_i64_dec", code: "capacity-overflow" },
  { id: "core/fmt_u64_dec", code: "non-monotone-back-edge" },
  { id: "core/fmt_u64_hex", code: "non-monotone-back-edge" },
  { id: "core/sort_u64", code: "contract-unsupported" },
  /* The geom bundles declare the SIMD profile, so the v1 leaf profile refuses them.
   * `zero catalog verify` proves them against their own contract. */
  { id: "geom/bvh_build_sah", code: "opcode-not-allowed" },
  { id: "geom/bvh_traverse", code: "opcode-not-allowed" },
  { id: "geom/grid_traverse", code: "opcode-not-allowed" },
  { id: "geom/ray_aabb", code: "opcode-not-allowed" },
  { id: "geom/ray_tri", code: "opcode-not-allowed" },
  { id: "geom/sdf_round_box", code: "opcode-not-allowed" },
  /* The SIMD img bundles declare zerolang-simd-v1, so the v1 leaf profile refuses them.
   * `zero catalog verify` proves them against their own contract. */
  { id: "img/aa_resolve", code: "opcode-not-allowed" },
  { id: "img/denoise_atrous", code: "opcode-not-allowed" },
  { id: "img/fmt_ppm_header", code: "capacity-overflow" },
  { id: "img/linear_to_srgb", code: "opcode-not-allowed" },
  { id: "img/tonemap_aces", code: "opcode-not-allowed" },
  { id: "img/tonemap_agx", code: "opcode-not-allowed" },
  { id: "img/write_png_stored", code: "capacity-overflow" },
  // The math routines declare zerolang-simd-v1, and the leaf engine refuses SSE
  // instructions by class. The SIMD profile proves them in catalog-3d-math.test.ts.
  { id: "math/mat4_lookat", code: "opcode-not-allowed" },
  { id: "math/mat4_mul", code: "opcode-not-allowed" },
  { id: "math/mat4_mul_vec4", code: "opcode-not-allowed" },
  { id: "math/mat4_perspective", code: "opcode-not-allowed" },
  { id: "math/onb_frisvad", code: "opcode-not-allowed" },
  { id: "math/pow_f32", code: "opcode-not-allowed" },
  { id: "math/sincos_f32", code: "opcode-not-allowed" },
  { id: "math/vec3_cross", code: "opcode-not-allowed" },
  { id: "math/vec3_dot", code: "opcode-not-allowed" },
  { id: "math/vec3_norm", code: "opcode-not-allowed" },
  { id: "math/vec3_reflect", code: "opcode-not-allowed" },
  /* The rast bundles declare the SIMD profile, so the v1 leaf profile refuses them.
   * `zero catalog verify` proves them against their own contract. */
  { id: "rast/clip_tri_frustum", code: "opcode-not-allowed" },
  { id: "rast/tri_raster_z", code: "opcode-not-allowed" },
  { id: "rast/zbuf_clear", code: "opcode-not-allowed" },
  /* The rng bundles declare the SIMD profile, so the v1 leaf profile refuses their
   * vector opcodes. `zero catalog verify` proves them against their own contract. */
  { id: "rng/pcg32", code: "opcode-not-allowed" },
  { id: "rng/sample_disk", code: "opcode-not-allowed" },
  { id: "rng/sample_hemi_cos", code: "opcode-not-allowed" },
  { id: "rng/sobol_2d", code: "opcode-not-allowed" },
  /* The shade bundles declare the SIMD profile, so the v1 leaf profile refuses them.
   * `zero catalog verify` proves them against their own contract. */
  { id: "shade/brdf_ggx_eval", code: "opcode-not-allowed" },
  { id: "shade/brdf_ggx_sample", code: "opcode-not-allowed" },
  { id: "shade/brdf_lambert", code: "opcode-not-allowed" },
  { id: "shade/bump_perturb", code: "opcode-not-allowed" },
  { id: "shade/fresnel_schlick", code: "opcode-not-allowed" },
  { id: "shade/mis_power", code: "opcode-not-allowed" },
  { id: "shade/noise_grad_3d", code: "opcode-not-allowed" },
  { id: "shade/sky_nishita", code: "opcode-not-allowed" },
  { id: "sys/close", code: "opcode-not-allowed" },
  { id: "sys/exit", code: "opcode-not-allowed" },
  { id: "sys/fstat", code: "opcode-not-allowed" },
  { id: "sys/futex_wait", code: "opcode-not-allowed" },
  { id: "sys/futex_wake", code: "opcode-not-allowed" },
  { id: "sys/getcwd", code: "opcode-not-allowed" },
  { id: "sys/getdents64", code: "opcode-not-allowed" },
  { id: "sys/mmap", code: "opcode-not-allowed" },
  { id: "sys/munmap", code: "opcode-not-allowed" },
  { id: "sys/newfstatat", code: "opcode-not-allowed" },
  { id: "sys/open", code: "opcode-not-allowed" },
  { id: "sys/openat", code: "opcode-not-allowed" },
  { id: "sys/read", code: "opcode-not-allowed" },
  { id: "sys/spawn_worker", code: "opcode-not-allowed" },
  { id: "sys/write", code: "opcode-not-allowed" },
  { id: "sys/write_all", code: "opcode-not-allowed" },
];

function catalogBundles(): { id: string; dir: string }[] {
  const out: { id: string; dir: string }[] = [];
  for (const root of readdirSync(join(ROOT, "catalog"))) {
    let entries: string[] = [];
    try {
      entries = readdirSync(join(ROOT, "catalog", root));
    } catch {
      continue;
    }
    for (const entry of entries) {
      const dir = join(ROOT, "catalog", root, entry);
      try {
        readFileSync(join(dir, "contract.json"));
      } catch {
        continue;
      }
      out.push({ id: root + "/" + entry.replace(/@.*$/, ""), dir: dir });
    }
  }
  return out;
}

test("the contract engine proves every catalog routine the boundary table accepts", () => {
  const bundles = catalogBundles();
  assert.ok(bundles.length >= 33, "catalog bundles found: " + String(bundles.length));
  for (const bundle of bundles) {
    const raw = JSON.parse(readFileSync(join(bundle.dir, "contract.json"), "utf8"));
    const parsed = parseJson(JSON.stringify(raw));
    if (parsed.ok === false) {
      throw new Error(bundle.id + ": " + parsed.message);
    }
    const validated = validateContract(parsed.value);
    if (validated.ok === false) {
      throw new Error(bundle.id + " contract rejected");
    }
    const bin = readFileSync(join(bundle.dir, "x86_64", "code.bin"));
    const bytes: number[] = [];
    for (let i = 0; i < bin.length; i++) {
      bytes.push(bin[i] as number);
    }
    const result = verifyLeaf(bytes, LEAF_PROFILE, null, validated.value);
    let refusal: { id: string; code: string } | null = null;
    for (const entry of CATALOG_REFUSALS) {
      if (entry.id === bundle.id) {
        refusal = entry;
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
    return { regs, lenLo: 16, lenHi: 16, lengthRegion: "buf", regions: [], frame: emptyFrame(), flags: null };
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
