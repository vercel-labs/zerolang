/**
 * AArch64 catalog verification.
 *
 * The catalog verifier has to extract four facts before it can prove a vector stride loop
 * over a runtime span on `linux-aarch64`: the compared operands of a `cmp` (which writes no
 * destination register), the AArch64 condition names, the alignment and span relation of an
 * `and` with a bitmask immediate, and the exact constant a `movz` seeds a counter with. These
 * tests pin the positive cases those facts unlock and the negative cases they must not unlock:
 * an off-by-one guard and a mask that clears fewer bits than the access width still fail closed.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { computeBundleDigest, sha256Buffer, validateBundleDir, computeTestsDigest } from "../src/catalog/validate.ts";
import { verifyCatalogBundle } from "../src/catalog/verify.ts";
import { parseHexInput } from "../src/verify/parse-hex.ts";
import { ROOT } from "./harness.ts";

const NEON_PROFILE = "zerolang-neon-arm64-v1";
const ALL_GPRS: readonly string[] = [
  "x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7",
  "x8", "x9", "x10", "x11", "x12", "x13", "x14", "x15",
  "x16", "x17", "x18", "x19", "x20", "x21", "x22", "x23",
  "x24", "x25", "x26", "x27", "x28", "x29", "x30", "sp",
];

type Json = Record<string, unknown>;

function allVecs(): string[] {
  const out: string[] = [];
  for (let i = 0; i < 32; i++) out.push("v" + String(i));
  return out;
}

function preservesExcept(clobbers: readonly string[]): string[] {
  const out: string[] = [];
  for (const reg of ALL_GPRS) {
    if (clobbers.indexOf(reg) < 0) out.push(reg);
  }
  for (const reg of allVecs()) {
    if (clobbers.indexOf(reg) < 0) out.push(reg);
  }
  return out;
}

/** The `row_dirty_mask64` ABI: two read-only spans of `x2` bytes and a `0..4096` length. */
function rowDirtyParams(): Json[] {
  const regions = ["buf", "rodata", "scratch", "arena", "framebuf", "stack"];
  return [
    { reg: "x0", name: "a", kind: "ptr", access: "read", regions, span_bytes: { op: "param", reg: "x2" }, align: 1, nullable: false },
    { reg: "x1", name: "b", kind: "ptr", access: "read", regions, span_bytes: { op: "param", reg: "x2" }, align: 1, nullable: false },
    { reg: "x2", name: "nbytes", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_input_bytes" },
  ];
}

function makeContract(
  id: string,
  codeBytes: readonly number[],
  params: readonly Json[],
  returns: readonly Json[],
  clobbers: readonly string[],
  termination: Json,
): Json {
  return {
    schema: "zerolang-contract-v2",
    id,
    version: "0.0.0",
    target: "linux-aarch64",
    isa_profile: NEON_PROFILE,
    verification_mode: "self_verified",
    code_sha256: sha256Buffer(Buffer.from(codeBytes)),
    code_bytes: codeBytes.length,
    rodata: null,
    allowed_entry_offsets: [0],
    abi: {
      params,
      returns,
      clobbers,
      preserves: preservesExcept(clobbers),
      stack_bytes: 0,
      stack_align: 16,
    },
    memory: {
      side_effect_class: "pure",
      disjoint_pairs: [],
      writes_only_declared_params: true,
    },
    termination,
  };
}

/** Writes a sealed `linux-aarch64` bundle for `codeHex` and returns its directory. */
function writeBundle(codeHex: string, contract: Json): string {
  const dir = mkdtempSync(join(tmpdir(), "zerolang-arm64-catalog-"));
  mkdirSync(join(dir, "tests"), { recursive: true });
  mkdirSync(join(dir, "aarch64"), { recursive: true });
  const files: { path: string; data: Buffer }[] = [
    { path: "intent.md", data: Buffer.from("# test routine\n", "utf8") },
    { path: "tests/public.json", data: Buffer.from('{"cases":[]}\n', "utf8") },
    { path: "contract.json", data: Buffer.from(JSON.stringify(contract, null, 2) + "\n", "utf8") },
    { path: "aarch64/convention.md", data: Buffer.from("# test convention\n", "utf8") },
    { path: "aarch64/proof-card.md", data: Buffer.from("# test proof card\n", "utf8") },
    { path: "aarch64/code.hex", data: Buffer.from(codeHex.endsWith("\n") ? codeHex : codeHex + "\n", "utf8") },
  ];
  const manifestFiles: Json = {};
  const entries: { path: string; sha256: string }[] = [];
  for (const f of files) {
    writeFileSync(join(dir, f.path), f.data);
    const digest = sha256Buffer(f.data);
    manifestFiles[f.path] = digest;
    entries.push({ path: f.path, sha256: digest });
  }
  const manifest = {
    schema: "zerolang-manifest-v1",
    id: contract["id"],
    version: contract["version"],
    files: manifestFiles,
    bundle_digest: computeBundleDigest(entries),
    tests_digest: computeTestsDigest(entries),
  };
  writeFileSync(join(dir, "manifest.json"), JSON.stringify(manifest, null, 2) + "\n", "utf8");
  return dir;
}

function decodedBytes(codeHex: string): number[] {
  const parsed = parseHexInput(codeHex);
  assert.equal(parsed.ok, true);
  return parsed.ok ? parsed.bytes : [];
}

/** Seals one hand-authored leaf into a bundle and returns its directory. */
function buildArm64Bundle(
  codeHex: string,
  params: readonly Json[],
  returns: readonly Json[],
  clobbers: readonly string[],
  termination: Json,
): string {
  const contract = makeContract("probe/arm64", decodedBytes(codeHex), params, returns, clobbers, termination);
  return writeBundle(codeHex, contract);
}

/** Verifies one hand-authored leaf inside a sealed bundle, then removes the bundle. */
function verifyLeafHex(
  codeHex: string,
  params: readonly Json[],
  returns: readonly Json[],
  clobbers: readonly string[],
  termination: Json,
): { ok: boolean; code: string; offset: number | null; message: string } {
  const dir = buildArm64Bundle(codeHex, params, returns, clobbers, termination);
  try {
    const report = verifyCatalogBundle(dir, false);
    return { ok: report.ok, code: report.code, offset: report.offset, message: report.message };
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

/* The verified `row_dirty_mask64` loop: `limit = nbytes & ~15`, one 16-byte block per step. */
const STRIDE16_HEAD = [
  "0000: 44 ec 7c 92 ; and  x4, x2, #0xfffffffffffffff0",
  "0004: 03 00 80 d2 ; movz x3, #0",
];
const STRIDE16_BODY = [
  "0010: 00 68 e3 3c ; ldr  q0, [x0, x3]",
  "0014: 21 68 e3 3c ; ldr  q1, [x1, x3]",
  "0018: 00 1c 21 6e ; eor  v0.16b, v0.16b, v1.16b",
  "001c: 00 a8 30 6e ; umaxv b0, v0.16b",
  "0020: 05 3c 01 0e ; umov w5, v0.b[0]",
];
const STRIDE16_TAIL = [
  "0024: 42 00 05 8b ; add  x2, x2, x5",
  "0028: e0 03 02 aa ; mov  x0, x2",
  "002c: c0 03 5f d6 ; ret",
];
const NEON_CLOBBERS: readonly string[] = ["x0", "x2", "x3", "x4", "x5", "v0", "v1", "flags"];
const STRAIGHT_LINE: Json = { kind: "straight_line", max_iterations: null };

test("catalog verify accepts the checked-in row_dirty_mask64 NEON stride loop", () => {
  const dir = join(ROOT, "catalog", "img", "arm64", "row_dirty_mask64@0.0.0");
  const report = verifyCatalogBundle(dir, false);
  assert.equal(report.ok, true, report.code + ": " + report.message);
  assert.equal(report.code, "verified");
  assert.equal(report.facts?.loops, 1);
  assert.equal(report.facts?.isaProfile, NEON_PROFILE);
});

test("catalog verify proves a 16-byte NEON load under an aligned `and` limit", () => {
  const codeHex = [
    ...STRIDE16_HEAD,
    "0008: 7f 00 04 eb ; subs xzr, x3, x4",
    "000c: a2 00 00 54 ; b.cs #20",
    ...STRIDE16_BODY,
    ...STRIDE16_TAIL,
  ].join("\n");
  const report = verifyLeafHex(
    codeHex,
    rowDirtyParams(),
    [{ reg: "x0", name: "m", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_u64" }],
    NEON_CLOBBERS,
    STRAIGHT_LINE,
  );
  assert.equal(report.ok, true, report.code + ": " + report.message);
});

test("catalog verify credits a 32-bit mask immediate as a 16-byte alignment", () => {
  const codeHex = [
    "0000: 44 6c 1c 12 ; and  w4, w2, #0xfffffff0",
    "0004: 03 00 80 d2 ; movz x3, #0",
    "0008: 7f 00 04 eb ; subs xzr, x3, x4",
    "000c: a2 00 00 54 ; b.cs #20",
    ...STRIDE16_BODY,
    ...STRIDE16_TAIL,
  ].join("\n");
  const report = verifyLeafHex(
    codeHex,
    rowDirtyParams(),
    [{ reg: "x0", name: "m", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_u64" }],
    NEON_CLOBBERS,
    STRAIGHT_LINE,
  );
  assert.equal(report.ok, true, report.code + ": " + report.message);
});

test("catalog verify proves an AArch64 byte loop over a runtime span", () => {
  const codeHex = [
    "0000: 02 00 80 d2 ; movz x2, #0",
    "0004: 03 00 80 d2 ; movz x3, #0",
    "0008: 7f 00 01 eb ; subs xzr, x3, x1",
    "000c: a2 00 00 54 ; b.cs #20",
    "0010: 04 68 63 38 ; ldrb w4, [x0, x3]",
    "0014: 42 00 04 8b ; add  x2, x2, x4",
    "0018: 63 04 00 91 ; add  x3, x3, #1",
    "001c: fb ff ff 17 ; b #-20",
    "0020: e0 03 02 aa ; mov  x0, x2",
    "0024: c0 03 5f d6 ; ret",
  ].join("\n");
  const regions = ["buf", "rodata", "scratch", "arena", "framebuf", "stack"];
  const report = verifyLeafHex(
    codeHex,
    [
      { reg: "x0", name: "buf", kind: "ptr", access: "read", regions, span_bytes: { op: "param", reg: "x1" }, align: 1, nullable: false },
      { reg: "x1", name: "len", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_input_bytes" },
    ],
    [{ reg: "x0", name: "sum", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_u64" }],
    ["x0", "x2", "x3", "x4", "flags"],
    { kind: "bounded_loop", max_iterations: { op: "const", value: 4096 } },
  );
  assert.equal(report.ok, true, report.code + ": " + report.message);
});

test("catalog verify proves the AArch64 find_byte loop the x86_64 catalog proves", () => {
  const codeHex = [
    "0000: 03 00 80 d2 ; movz x3, #0",
    "0004: 7f 00 01 eb ; subs xzr, x3, x1",
    "0008: c2 00 00 54 ; b.cs #24",
    "000c: 04 68 63 38 ; ldrb w4, [x0, x3]",
    "0010: 9f 00 02 6b ; subs wzr, w4, w2",
    "0014: 60 00 00 54 ; b.eq #12",
    "0018: 63 04 00 91 ; add  x3, x3, #1",
    "001c: fa ff ff 17 ; b #-24",
    "0020: e0 03 03 aa ; mov  x0, x3",
    "0024: c0 03 5f d6 ; ret",
  ].join("\n");
  const regions = ["buf", "rodata", "scratch", "arena", "framebuf", "stack"];
  const report = verifyLeafHex(
    codeHex,
    [
      { reg: "x0", name: "buf", kind: "ptr", access: "read", regions, span_bytes: { op: "param", reg: "x1" }, align: 1, nullable: false },
      { reg: "x1", name: "len", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_input_bytes" },
      { reg: "x2", name: "needle", kind: "int", width: 64, signed: false, min: 0, max: 255 },
    ],
    [{ reg: "x0", name: "index", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_input_bytes" }],
    ["x0", "x3", "x4", "flags"],
    { kind: "bounded_loop", max_iterations: { op: "param", reg: "x1" } },
  );
  assert.equal(report.ok, true, report.code + ": " + report.message);
});

test("catalog verify still refuses a stride guard that admits the block at the limit", () => {
  // `b.hi` exits only above the limit, so the block that starts at `limit` is still loaded and
  // reads 16 bytes past the span. The compare is exact, but the guard is not.
  const codeHex = [
    ...STRIDE16_HEAD,
    "0008: 7f 00 04 eb ; subs xzr, x3, x4",
    "000c: 88 00 00 54 ; b.hi #16",
    ...STRIDE16_BODY,
    ...STRIDE16_TAIL,
  ].join("\n");
  const report = verifyLeafHex(
    codeHex,
    rowDirtyParams(),
    [{ reg: "x0", name: "m", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_u64" }],
    NEON_CLOBBERS,
    STRAIGHT_LINE,
  );
  assert.equal(report.ok, false);
  assert.equal(report.code, "illegal-memory-access");
  assert.equal(report.offset, 16);
});

test("catalog verify still refuses a bottom-tested block loop that repeats at the limit", () => {
  // `b.ls` continues while `i <= limit`, so the body runs once more at `i == limit`.
  const codeHex = [
    "0000: 44 ec 7c 92 ; and  x4, x2, #0xfffffffffffffff0",
    "0004: 03 00 80 d2 ; movz x3, #0",
    "0008: 00 68 e3 3c ; ldr  q0, [x0, x3]",
    "000c: 21 68 e3 3c ; ldr  q1, [x1, x3]",
    "0010: 00 1c 21 6e ; eor  v0.16b, v0.16b, v1.16b",
    "0014: 00 a8 30 6e ; umaxv b0, v0.16b",
    "0018: 05 3c 01 0e ; umov w5, v0.b[0]",
    "001c: 42 00 05 8b ; add  x2, x2, x5",
    "0020: 63 40 00 91 ; add  x3, x3, #16",
    "0024: 7f 00 04 eb ; subs xzr, x3, x4",
    "0028: 09 ff ff 54 ; b.ls #-32",
    "002c: e0 03 02 aa ; mov  x0, x2",
    "0030: c0 03 5f d6 ; ret",
  ].join("\n");
  const report = verifyLeafHex(
    codeHex,
    rowDirtyParams(),
    [{ reg: "x0", name: "m", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_u64" }],
    NEON_CLOBBERS,
    { kind: "bounded_loop", max_iterations: { op: "const", value: 256 } },
  );
  assert.equal(report.ok, false);
  assert.equal(report.code, "illegal-memory-access");
  assert.equal(report.offset, 8);
});

test("catalog verify does not credit a mask that clears fewer bits than the access width", () => {
  // `and x4, x2, #~7` only proves an 8-byte alignment, so a 16-byte load at `i < limit` can
  // still end 8 bytes past the span and the access must stay refused.
  const codeHex = [
    "0000: 44 f0 43 92 ; and  x4, x2, #0xfffffffffffffff8",
    "0004: 03 00 80 d2 ; movz x3, #0",
    "0008: 7f 00 04 eb ; subs xzr, x3, x4",
    "000c: a2 00 00 54 ; b.cs #20",
    ...STRIDE16_BODY,
    ...STRIDE16_TAIL,
  ].join("\n");
  const report = verifyLeafHex(
    codeHex,
    rowDirtyParams(),
    [{ reg: "x0", name: "m", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_u64" }],
    NEON_CLOBBERS,
    STRAIGHT_LINE,
  );
  assert.equal(report.ok, false);
  assert.equal(report.code, "illegal-memory-access");
  assert.equal(report.offset, 16);
});

/* ---- Register steps: an AArch64 `add Rd, Rn, Rm` step is only a step when Rm is proven positive. ---- */

const REGIONS = ["buf", "rodata", "scratch", "arena", "framebuf", "stack"];
const WIDE_RETURN: readonly Json[] = [
  { reg: "x0", name: "m", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_u64" },
];

function ptrParam(reg: string, name: string, span: Json): Json {
  return { reg, name, kind: "ptr", access: "read", regions: REGIONS, span_bytes: span, align: 1, nullable: false };
}

function intParam(reg: string, name: string, max: number | string, min: number = 0): Json {
  return { reg, name, kind: "int", width: 64, signed: false, min, max };
}

/* A byte loop whose counter steps by `x5`, so the step is a register, not an immediate. */
const REGISTER_STEP_LOOP = [
  "0000: 03 00 80 d2 ; movz x3, #0",
  "0004: 7f 00 01 eb ; subs xzr, x3, x1",
  "0008: a2 00 00 54 ; b.cs #20",
  "000c: 04 68 63 38 ; ldrb w4, [x0, x3]",
  "0010: 42 00 04 8b ; add  x2, x2, x4",
  "0014: 63 00 05 8b ; add  x3, x3, x5",
  "0018: fb ff ff 17 ; b #-20",
  "001c: e0 03 02 aa ; mov  x0, x2",
  "0020: c0 03 5f d6 ; ret",
].join("\n");
const REGISTER_STEP_CLOBBERS: readonly string[] = ["x0", "x2", "x3", "x4", "x5", "flags"];
const STEP_LOOP_TERMINATION: Json = { kind: "bounded_loop", max_iterations: { op: "const", value: 4096 } };

test("catalog verify refuses an AArch64 loop whose register step may be zero", () => {
  // `add x3, x3, x5` with `x5` in `0..16`: the step is not proven positive, so the counter may
  // never advance and the loop certificate must fail closed instead of assuming progress.
  const report = verifyLeafHex(
    REGISTER_STEP_LOOP,
    [ptrParam("x0", "buf", { op: "param", reg: "x1" }), intParam("x1", "len", "profile.max_input_bytes"), intParam("x5", "step", 16, 0)],
    WIDE_RETURN,
    REGISTER_STEP_CLOBBERS,
    STEP_LOOP_TERMINATION,
  );
  assert.equal(report.ok, false);
  assert.equal(report.code, "non-monotone-back-edge");
});

test("catalog verify accepts an AArch64 register step once it is proven positive", () => {
  const report = verifyLeafHex(
    REGISTER_STEP_LOOP,
    [ptrParam("x0", "buf", { op: "param", reg: "x1" }), intParam("x1", "len", "profile.max_input_bytes"), intParam("x5", "step", 16, 1)],
    WIDE_RETURN,
    REGISTER_STEP_CLOBBERS,
    STEP_LOOP_TERMINATION,
  );
  assert.equal(report.ok, true, report.code + ": " + report.message);
});

/* ---- SXTW indices: a signed 32-bit index must be proven non-negative before it bounds an access. ---- */

const SXTW_LOAD = [
  "0000: 00 c8 e3 3c ; ldr  q0, [x0, w3, sxtw]",
  "0004: e0 03 02 aa ; mov  x0, x2",
  "0008: c0 03 5f d6 ; ret",
].join("\n");

test("catalog verify refuses an SXTW index that may carry bit 31", () => {
  const report = verifyLeafHex(
    SXTW_LOAD,
    [ptrParam("x0", "a", { op: "const", value: 4096 }), intParam("x2", "t", "profile.max_input_bytes"), intParam("x3", "i", 2147483648)],
    WIDE_RETURN,
    ["x0", "v0", "flags"],
    STRAIGHT_LINE,
  );
  assert.equal(report.ok, false);
  assert.equal(report.code, "illegal-memory-access");
  assert.match(report.message, /sign-extend/);
});

test("catalog verify accepts an SXTW index proven inside 0..0x7fffffff", () => {
  const report = verifyLeafHex(
    SXTW_LOAD,
    [ptrParam("x0", "a", { op: "const", value: 4096 }), intParam("x2", "t", "profile.max_input_bytes"), intParam("x3", "i", 15)],
    WIDE_RETURN,
    ["x0", "v0", "flags"],
    STRAIGHT_LINE,
  );
  assert.equal(report.ok, true, report.code + ": " + report.message);
});

/* ---- Callee-saved SIMD: AAPCS64 keeps `v8`-`v15` (low halves `d8`-`d15`) across a call. ---- */

const V8_LOAD = [
  "0000: 08 00 c0 3d ; ldr  q8, [x0]",
  "0004: e0 03 02 aa ; mov  x0, x2",
  "0008: c0 03 5f d6 ; ret",
].join("\n");
const V8_LOAD_PARAMS: readonly Json[] = [
  ptrParam("x0", "a", { op: "const", value: 4096 }),
  intParam("x2", "t", "profile.max_input_bytes"),
];

test("catalog validate refuses a contract that clobbers a callee-saved SIMD register", () => {
  const dir = buildArm64Bundle(V8_LOAD, V8_LOAD_PARAMS, WIDE_RETURN, ["x0", "v0", "v8", "flags"], STRAIGHT_LINE);
  try {
    const report = validateBundleDir(dir);
    assert.equal(report.ok, false);
    assert.equal(report.code, "contract-violation");
    assert.ok(
      report.errors.some((issue) => issue.message.indexOf("callee-saved SIMD register v8") >= 0),
      JSON.stringify(report.errors),
    );
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("catalog verify refuses a routine that writes a callee-saved SIMD register", () => {
  // The contract preserves `v8`, so the schema accepts it; the write itself has to be refused,
  // because the catalog model tracks no vector state and cannot prove a save and restore.
  const report = verifyLeafHex(V8_LOAD, V8_LOAD_PARAMS, WIDE_RETURN, ["x0", "flags"], STRAIGHT_LINE);
  assert.equal(report.ok, false);
  assert.equal(report.code, "clobber-violation");
  assert.match(report.message, /AAPCS64 requires a callee to preserve/);
});
