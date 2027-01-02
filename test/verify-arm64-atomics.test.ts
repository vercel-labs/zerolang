import { test } from "node:test";
import assert from "node:assert/strict";

import type { RoutineContract } from "../src/catalog/schema.ts";
import { verifyLeaf } from "../src/verify/index.ts";
import { verifyLeafIr } from "../src/verify/shadow-ir.ts";
import { arm64ProfileById } from "../src/verify/isa-arm64.ts";
import { decodeArm64Leaf, type DecodedInsn } from "../src/verify/decode-arm64.ts";
import { lookupArm64FormPolicy, requiredCpuFeaturesForInsns } from "../src/verify/isa-policy.ts";
import { AARCH64_ARCH } from "../src/arch/descriptor.ts";
import { analyzeClobbers } from "../src/verify/clobbers.ts";
import { verifyWriteSafety } from "../src/xplat/write-safety.ts";

function wordsToBytes(words: readonly number[]): number[] {
  const out: number[] = [];
  for (let i = 0; i < words.length; i++) {
    const w = words[i]! >>> 0;
    out.push(w & 0xff, (w >>> 8) & 0xff, (w >>> 16) & 0xff, (w >>> 24) & 0xff);
  }
  return out;
}

function makeArm64Contract(opts: {
  readonly access: "read" | "write" | "readwrite";
  readonly align: 1 | 2 | 4 | 8 | 16 | 32 | 64;
  readonly spanBytes: number;
  readonly isaProfile?: string;
}): RoutineContract {
  return {
    schema: "zerolang-contract-v1",
    id: "test/arm64_atomic_buf",
    version: "0.0.0",
    target: "linux-aarch64",
    isa_profile: opts.isaProfile ?? "zerolang-func-arm64-v2+atomic",
    verification_mode: "self_verified",
    code_sha256: "sha256:" + "0".repeat(64),
    code_bytes: 16,
    rodata: null,
    allowed_entry_offsets: [0],
    abi: {
      params: [
        {
          reg: "x0",
          name: "buf",
          kind: "ptr",
          access: opts.access,
          regions: opts.access === "read" ? ["buf"] : ["arena"],
          span_bytes: { op: "const", value: opts.spanBytes },
          align: opts.align,
          nullable: false,
        },
      ],
      returns: [],
      clobbers: ["x0", "x1", "x2", "x3", "flags"],
      preserves: ["x19", "x20", "x21", "x22", "x23", "x24", "x25", "x26", "x27", "x28", "x29"],
      stack_bytes: 64,
      stack_align: 16,
    },
    memory: {
      side_effect_class: "mem_write",
      disjoint_pairs: [],
      writes_only_declared_params: true,
    },
    termination: {
      kind: "straight_line",
      max_iterations: null,
    },
  };
}

// Encodings (A64 little-endian words):
//   ldar  w1, [x0]        = 0x88dffc01
//   ldar  x1, [x0]        = 0xc8dffc01
//   stlr  w1, [x0]        = 0x889ffc01
//   stlr  x1, [x0]        = 0xc89ffc01
//   ldaxr x1, [x0]        = 0xc85ffc01
//   stlxr w2, x1, [x0]    = 0xc802fc01
//   dmb   ish             = 0xd5033bbf
//   yield                 = 0xd503203f
//   dsb   sy              = 0xd5033f9f
//   isb                   = 0xd5033fdf
//   ldaddal x1, x2, [x0]  = 0xf8e10002
//   swpal   x1, x2, [x0]  = 0xf8e18002
//   casal   x1, x2, [x0]  = 0xc8e1fc02
//   movz  x1, #1          = 0xd2800021
//   movz  x2, #2          = 0xd2800042
//   ret                   = 0xd65f03c0

test("AArch64 +atomic and +atomic+lse admit bounded naturally aligned atomics, dmb, and yield with IR parity", () => {
  const atomicV2 = arm64ProfileById("zerolang-func-arm64-v2+atomic")!;
  const lseV2 = arm64ProfileById("zerolang-func-arm64-v2+atomic+lse")!;
  const rw8 = makeArm64Contract({ access: "readwrite", align: 8, spanBytes: 16 });
  const rw4 = makeArm64Contract({ access: "readwrite", align: 4, spanBytes: 8 });

  const baseAtomicCases: readonly { label: string; words: readonly number[]; contract: RoutineContract }[] = [
    { label: "ldar w1, [x0]", words: [0x88dffc01, 0xd65f03c0], contract: rw4 },
    { label: "ldar x1, [x0]", words: [0xc8dffc01, 0xd65f03c0], contract: rw8 },
    { label: "stlr w1, [x0]", words: [0xd2800021, 0x889ffc01, 0xd65f03c0], contract: rw4 },
    { label: "stlr x1, [x0]", words: [0xd2800021, 0xc89ffc01, 0xd65f03c0], contract: rw8 },
    { label: "ldaxr + stlxr + dmb ish + yield", words: [0xc85ffc01, 0xc802fc01, 0xd5033bbf, 0xd503203f, 0xd65f03c0], contract: rw8 },
  ];
  for (const c of baseAtomicCases) {
    const bytes = wordsToBytes(c.words);
    const r = verifyLeaf(bytes, atomicV2, null, c.contract);
    assert.equal(r.ok, true, `${c.label}: ${r.ok ? "" : r.message}`);
    const rIr = verifyLeafIr(bytes, atomicV2, null, c.contract);
    assert.equal(rIr.ok, true, `${c.label} (IR): ${rIr.ok ? "" : rIr.message}`);
  }

  const lseCases: readonly { label: string; words: readonly number[] }[] = [
    { label: "ldaddal x1, x2, [x0]", words: [0xd2800021, 0xf8e10002, 0xd65f03c0] },
    { label: "swpal x1, x2, [x0]", words: [0xd2800021, 0xf8e18002, 0xd65f03c0] },
    { label: "casal x1, x2, [x0]", words: [0xd2800021, 0xd2800042, 0xc8e1fc02, 0xd65f03c0] },
  ];
  for (const c of lseCases) {
    const bytes = wordsToBytes(c.words);
    const r = verifyLeaf(bytes, lseV2, null, rw8);
    assert.equal(r.ok, true, `${c.label}: ${r.ok ? "" : r.message}`);
    const rIr = verifyLeafIr(bytes, lseV2, null, rw8);
    assert.equal(rIr.ok, true, `${c.label} (IR): ${rIr.ok ? "" : rIr.message}`);
    const dec = decodeArm64Leaf(bytes);
    assert.equal(dec.ok, true);
    if (dec.ok) {
      assert.deepEqual(requiredCpuFeaturesForInsns(dec.insns, "linux-aarch64"), ["hwcap_atomics"]);
    }
  }
});

test("AArch64 +atomic/+lse fails closed on missing features, unaligned addresses, read-only/OOB regions, banned barriers, concurrent-havoc aliasing, and xplat single-threaded core boundary", () => {
  const plainV2 = arm64ProfileById("zerolang-func-arm64-v2")!;
  const leafAtomic = arm64ProfileById("zerolang-leaf-arm64-v1+atomic")!;
  const atomicV2 = arm64ProfileById("zerolang-func-arm64-v2+atomic")!;
  const lseV2 = arm64ProfileById("zerolang-func-arm64-v2+atomic+lse")!;

  const rw8 = makeArm64Contract({ access: "readwrite", align: 8, spanBytes: 16 });
  const rw4 = makeArm64Contract({ access: "readwrite", align: 4, spanBytes: 16 });
  const rw1 = makeArm64Contract({ access: "readwrite", align: 1, spanBytes: 16 });
  const ro8 = makeArm64Contract({ access: "read", align: 8, spanBytes: 16 });
  const rwShort = makeArm64Contract({ access: "readwrite", align: 8, spanBytes: 4 });

  const ldaxr64 = wordsToBytes([0xc85ffc01, 0xd65f03c0]);
  const stlr64 = wordsToBytes([0xd2800021, 0xc89ffc01, 0xd65f03c0]);
  const ldaddal64 = wordsToBytes([0xd2800021, 0xf8e10002, 0xd65f03c0]);
  const ldar32 = wordsToBytes([0x88dffc01, 0xd65f03c0]);

  // 1. Missing feature / pure leaf refusal:
  assert.equal(verifyLeaf(ldaxr64, plainV2, null, rw8).ok, false, "ldaxr must fail without +atomic");
  assert.equal(verifyLeaf(ldaxr64, leafAtomic, null, rw8).ok, false, "ldaxr must fail on leaf-arm64-v1+atomic");
  assert.equal(verifyLeaf(ldaddal64, atomicV2, null, rw8).ok, false, "LSE ldaddal must fail without +lse");

  // 2. Banned system/RAS barriers (`dfb`, `svc`) stay permanently refused even with +atomic+lse,
  //    while `dsb`, `isb`, `ssbb`, `pssbb`, and `clrex` are refused without `+atomic` and on pure v1 leaves:
  assert.equal(verifyLeaf(wordsToBytes([0xd5033c9f, 0xd65f03c0]), lseV2).ok, false, "dfb must stay permanently refused");
  assert.equal(verifyLeaf(wordsToBytes([0xd4000001, 0xd65f03c0]), lseV2).ok, false, "svc must stay permanently refused");
  for (const [label, w] of [
    ["dsb sy", 0xd5033f9f],
    ["dsb ish", 0xd5033b9f],
    ["isb", 0xd5033fdf],
    ["ssbb", 0xd503309f],
    ["pssbb", 0xd503349f],
    ["clrex", 0xd5033f5f],
  ] as const) {
    assert.equal(verifyLeaf(wordsToBytes([w, 0xd65f03c0]), plainV2).ok, false, `${label} must fail without +atomic`);
    assert.equal(verifyLeaf(wordsToBytes([w, 0xd65f03c0]), leafAtomic).ok, false, `${label} must fail on leaf-arm64-v1+atomic`);
  }

  // 3. Unaligned atomics fail closed (`unaligned-memory-access`) in both main and IR verifiers:
  const unalign8 = verifyLeaf(ldaxr64, atomicV2, null, rw4);
  assert.equal(unalign8.ok, false, "8-byte ldaxr on 4-byte aligned ptr must fail closed");
  if (!unalign8.ok) assert.equal(unalign8.code, "unaligned-memory-access");
  const unalign8Ir = verifyLeafIr(ldaxr64, atomicV2, null, rw4);
  assert.equal(unalign8Ir.ok, false, "IR verifier must also refuse unaligned 8-byte ldaxr");
  if (!unalign8Ir.ok) assert.equal(unalign8Ir.code, "unaligned-memory-access");

  const unalign4 = verifyLeaf(ldar32, atomicV2, null, rw1);
  assert.equal(unalign4.ok, false, "4-byte ldar on 1-byte aligned ptr must fail closed");
  if (!unalign4.ok) assert.equal(unalign4.code, "unaligned-memory-access");

  // 4. Read-only buffer refuses atomic store/RMW:
  assert.equal(verifyLeaf(stlr64, atomicV2, null, ro8).ok, false, "stlr on read-only buf must fail closed");
  assert.equal(verifyLeaf(ldaddal64, lseV2, null, ro8).ok, false, "ldaddal on read-only buf must fail closed");

  // 5. Out-of-bounds 8-byte atomic into 4-byte arena fails closed:
  assert.equal(verifyLeaf(ldaxr64, atomicV2, null, rwShort).ok, false, "8-byte ldaxr into 4-byte arena must fail bounds");

  // 6. Concurrent-havoc soundness: after `mov x2, #4; ldar x2, [x0]`, `x2` is unknown `top`, so
  //    loading `ldrb w3, [x0, x2]` (0x38626803) without a fresh bounds check MUST fail closed!
  const havoc = wordsToBytes([0xd2800082, 0xc8dffc02, 0x38626803, 0xd65f03c0]);
  assert.equal(verifyLeaf(havoc, atomicV2, null, rw8).ok, false, "ldar result must be widened before indexing");

  // 7. xplat portable cores admit naturally aligned in-bounds baseline sequential atomics (`ldaxr`)
  //    while still refusing unaligned atomics (`core-unaligned-atomic`) and un-gated LSE (`core-cpu-feature-disallowed`):
  const xplatAligned = verifyWriteSafety({
    isa: "aarch64",
    bytes: ldaxr64,
    allowedHostSlots: ["host_exit"],
  });
  assert.equal(xplatAligned.ok, true, xplatAligned.ok ? "" : xplatAligned.message);
  const xplatLseRefuse = verifyWriteSafety({
    isa: "aarch64",
    bytes: ldaddal64,
    allowedHostSlots: ["host_exit"],
  });
  assert.equal(xplatLseRefuse.ok, false, "xplat portable core must refuse ARMv8.1 LSE ldaddal at armv8.0-a");

  // 8. Stack-spill invalidation soundness (main & IR verifiers):
  //    Spill constant 4 to [sp], overwrite [sp] with unknown x1 via atomic store/RMW (`stlr`, `stlxr`, `ldaddal`),
  //    reload x2 from [sp], and index [x0, x2] without a fresh bounds check -> MUST fail closed in BOTH verifiers!
  //    sub sp, sp, #16 (0xd10043ff); movz x2, #4 (0xd2800082); str x2, [sp] (0xf90003e2);
  //    <atomic write to [sp]>;
  //    ldr x2, [sp] (0xf94003e2); ldrb w3, [x0, x2] (0x38626803); add sp, sp, #16 (0x910043ff); ret (0xd65f03c0)
  //    Encodings:
  //      stlr    x1, [sp]      = 0xc89fffe1
  //      stlxr   w3, x1, [sp]  = 0xc803ffe1
  //      ldaddal x1, x3, [sp]  = 0xf8e103e3
  for (const [label, atomicWord, prof] of [
    ["stlr x1, [sp]", 0xc89fffe1, atomicV2],
    ["stlxr w3, x1, [sp]", 0xc803ffe1, atomicV2],
    ["ldaddal x1, x3, [sp]", 0xf8e103e3, lseV2],
  ] as const) {
    const spillClobber = wordsToBytes([
      0xd10043ff, // sub sp, sp, #16
      0xd2800082, // movz x2, #4
      0xf90003e2, // str x2, [sp]
      atomicWord, // atomic store/RMW to [sp] using unknown x1
      0xf94003e2, // ldr x2, [sp] (must be top, NOT stale 4!)
      0x38626803, // ldrb w3, [x0, x2] (unbounded index -> must fail!)
      0x910043ff, // add sp, sp, #16
      0xd65f03c0, // ret
    ]);
    assert.equal(verifyLeaf(spillClobber, prof, null, rw8).ok, false, `${label}: main verifier must invalidate spilled [sp]`);
    assert.equal(verifyLeafIr(spillClobber, prof, null, rw8).ok, false, `${label}: IR verifier must invalidate spilled [sp]`);
  }
});

test("AArch64 128-bit/64-bit pair atomics (casp*, ldxp/ldaxp/stxp/stlxp), LSE min/max, barriers, and clrex enforce pair alignment, features, spill invalidation, and IR parity", () => {
  const plainV2 = arm64ProfileById("zerolang-func-arm64-v2")!;
  const atomicV2 = arm64ProfileById("zerolang-func-arm64-v2+atomic")!;
  const lseV2 = arm64ProfileById("zerolang-func-arm64-v2+atomic+lse")!;
  const neonAtomic = arm64ProfileById("zerolang-neon-arm64-v1+atomic")!;
  const modLse = arm64ProfileById("zerolang-module-arm64-v1+atomic+lse")!;

  const rw16 = makeArm64Contract({ access: "readwrite", align: 16, spanBytes: 16 });
  const rw16Short = makeArm64Contract({ access: "readwrite", align: 16, spanBytes: 12 });
  const rw8 = makeArm64Contract({ access: "readwrite", align: 8, spanBytes: 16 });
  const rw4 = makeArm64Contract({ access: "readwrite", align: 4, spanBytes: 16 });
  const ro16 = makeArm64Contract({ access: "read", align: 16, spanBytes: 16 });

  // Positive 1: 64-bit pair exclusives (16 B aligned) + clrex + dsb/isb/ssbb/pssbb under +atomic
  const pairExcl64 = wordsToBytes([
    0xc87f0801, // ldxp  x1, x2, [x0]
    0xd5033f5f, // clrex
    0xd503375f, // clrex #7
    0xc87f8801, // ldaxp x1, x2, [x0]
    0xc8230801, // stxp  w3, x1, x2, [x0]
    0xc8238801, // stlxp w3, x1, x2, [x0]
    0xd5033f9f, // dsb   sy
    0xd5033b9f, // dsb   ish
    0xd5033fdf, // isb
    0xd503309f, // ssbb
    0xd503349f, // pssbb
    0xd65f03c0, // ret
  ]);
  for (const prof of [atomicV2, neonAtomic, modLse]) {
    const r = verifyLeaf(pairExcl64, prof, null, rw16);
    assert.equal(r.ok, true, `${prof.id}: ${r.ok ? "" : `${r.code}: ${r.message}`}`);
    const rIr = verifyLeafIr(pairExcl64, prof, null, rw16);
    assert.equal(rIr.ok, true, `${prof.id} (IR): ${rIr.ok ? "" : `${rIr.code}: ${rIr.message}`}`);
  }

  // Positive 2: 32-bit pair exclusives and 32-bit caspal require 8-byte alignment
  const pairExcl32 = wordsToBytes([0x887f0801, 0x88238801, 0xd65f03c0]); // ldxp w1,w2,[x0]; stlxp w3,w1,w2,[x0]; ret
  assert.equal(verifyLeaf(pairExcl32, atomicV2, null, rw8).ok, true);
  assert.equal(verifyLeafIr(pairExcl32, atomicV2, null, rw8).ok, true);

  const caspal32 = wordsToBytes([0x0862fc04, 0xd65f03c0]); // caspal w2,w3,w4,w5,[x0]; ret
  assert.equal(verifyLeaf(caspal32, lseV2, null, rw8).ok, true);
  assert.equal(verifyLeafIr(caspal32, lseV2, null, rw8).ok, true);

  // Positive 3: 64-bit caspal (16 B aligned) + all 8 LSE min/max stems under +atomic+lse (hwcap_atomics)
  const caspal64 = wordsToBytes([0x4862fc04, 0xd65f03c0]); // caspal x2,x3,x4,x5,[x0]; ret
  assert.equal(verifyLeaf(caspal64, lseV2, null, rw16).ok, true);
  assert.equal(verifyLeafIr(caspal64, lseV2, null, rw16).ok, true);
  const decCasp = decodeArm64Leaf(caspal64);
  assert.equal(decCasp.ok, true);
  if (decCasp.ok) {
    assert.deepEqual(requiredCpuFeaturesForInsns(decCasp.insns, "linux-aarch64"), ["hwcap_atomics"]);
  }

  const lseMinMaxCases: readonly [string, number][] = [
    ["ldsmaxal x1, x2, [x0]", 0xf8e14002],
    ["ldsminal x1, x2, [x0]", 0xf8e15002],
    ["ldumaxal x1, x2, [x0]", 0xf8e16002],
    ["lduminal x1, x2, [x0]", 0xf8e17002],
    ["stsmaxl  x1, [x0]", 0xf861401f],
    ["stsminl  x1, [x0]", 0xf861501f],
    ["stumaxl  x1, [x0]", 0xf861601f],
    ["stuminl  x1, [x0]", 0xf861701f],
  ];
  for (const [label, word] of lseMinMaxCases) {
    const bytes = wordsToBytes([0xd2800021, word, 0xd65f03c0]);
    const r = verifyLeaf(bytes, lseV2, null, rw8);
    assert.equal(r.ok, true, `${label}: ${r.ok ? "" : `${r.code}: ${r.message}`}`);
    const rIr = verifyLeafIr(bytes, lseV2, null, rw8);
    assert.equal(rIr.ok, true, `${label} (IR): ${rIr.ok ? "" : `${rIr.code}: ${rIr.message}`}`);
    const dec = decodeArm64Leaf(bytes);
    assert.equal(dec.ok, true);
    if (dec.ok) {
      assert.deepEqual(requiredCpuFeaturesForInsns(dec.insns, "linux-aarch64"), ["hwcap_atomics"]);
    }
    // Negative: refused without +lse, refused unaligned, refused read-only
    assert.equal(verifyLeaf(bytes, atomicV2, null, rw8).ok, false, `${label} must fail without +lse`);
    const unalign = verifyLeaf(bytes, lseV2, null, rw4);
    assert.equal(unalign.ok, false, `${label} must fail on 4B-aligned buf`);
    if (!unalign.ok) assert.equal(unalign.code, "unaligned-memory-access");
    assert.equal(verifyLeaf(bytes, lseV2, null, ro16).ok, false, `${label} must fail on read-only buf`);
  }

  // Negative 1: 16-byte pair alignment enforced on 64-bit caspal/ldaxp/stlxp (8B align fails closed!)
  for (const [label, bytes, prof] of [
    ["caspal 64-bit on 8B align", caspal64, lseV2],
    ["ldaxp 64-bit on 8B align", wordsToBytes([0xc87f8801, 0xd65f03c0]), atomicV2],
    ["stlxp 64-bit on 8B align", wordsToBytes([0xc8238801, 0xd65f03c0]), atomicV2],
  ] as const) {
    const r = verifyLeaf(bytes, prof, null, rw8);
    assert.equal(r.ok, false, `${label} must fail closed`);
    if (!r.ok) assert.equal(r.code, "unaligned-memory-access");
    const rIr = verifyLeafIr(bytes, prof, null, rw8);
    assert.equal(rIr.ok, false, `${label} (IR) must fail closed`);
    if (!rIr.ok) assert.equal(rIr.code, "unaligned-memory-access");
  }

  // Negative 2: 8-byte pair alignment enforced on 32-bit caspal/ldxp/stlxp (4B align fails closed!)
  for (const [label, bytes, prof] of [
    ["caspal 32-bit on 4B align", caspal32, lseV2],
    ["ldxp+stlxp 32-bit on 4B align", pairExcl32, atomicV2],
  ] as const) {
    const r = verifyLeaf(bytes, prof, null, rw4);
    assert.equal(r.ok, false, `${label} must fail closed`);
    if (!r.ok) assert.equal(r.code, "unaligned-memory-access");
    const rIr = verifyLeafIr(bytes, prof, null, rw4);
    assert.equal(rIr.ok, false, `${label} (IR) must fail closed`);
    if (!rIr.ok) assert.equal(rIr.code, "unaligned-memory-access");
  }

  // Negative 3: OOB 16-byte pair into 12-byte arena, missing features, read-only buffer, and xplat refusal
  assert.equal(verifyLeaf(caspal64, lseV2, null, rw16Short).ok, false, "16B caspal into 12B buf must fail bounds");
  assert.equal(verifyLeaf(pairExcl64, atomicV2, null, rw16Short).ok, false, "16B ldaxp into 12B buf must fail bounds");
  assert.equal(verifyLeaf(caspal64, atomicV2, null, rw16).ok, false, "caspal must fail without +lse");
  assert.equal(verifyLeaf(pairExcl64, plainV2, null, rw16).ok, false, "ldaxp/clrex/dsb must fail without +atomic");
  assert.equal(verifyLeaf(caspal64, lseV2, null, ro16).ok, false, "caspal on read-only buf must fail closed");
  assert.equal(
    verifyWriteSafety({ isa: "aarch64", bytes: wordsToBytes([0xd5033f5f, 0xd65f03c0]), allowedHostSlots: ["host_exit"] }).ok,
    true,
    "xplat portable core admits baseline clrex",
  );
  assert.equal(
    verifyWriteSafety({ isa: "aarch64", bytes: wordsToBytes([0xd503309f, 0xd65f03c0]), allowedHostSlots: ["host_exit"] }).ok,
    true,
    "xplat portable core admits baseline ssbb",
  );
  assert.equal(
    verifyWriteSafety({ isa: "aarch64", bytes: caspal64, allowedHostSlots: ["host_exit"] }).ok,
    false,
    "xplat portable core must refuse ARMv8.1 LSE caspal at armv8.0-a",
  );
  assert.equal(
    verifyWriteSafety({ isa: "aarch64", bytes: wordsToBytes([0xd5033c9f, 0xd65f03c0]), allowedHostSlots: ["host_exit"] }).ok,
    false,
    "xplat portable core must refuse banned dfb barrier",
  );

  // Negative 4: Pair atomic stack-spill invalidation on BOTH [sp] and [sp+8] (main + IR)
  for (const [label, atomicWord, prof] of [
    ["caspal [sp] invalidates [sp+8]", 0x4862ffe4, lseV2],
    ["stlxp [sp] invalidates [sp+8]", 0xc8238be1, atomicV2],
  ] as const) {
    const spillClobber = wordsToBytes([
      0xd10043ff, // sub sp, sp, #16
      0xd2800082, // movz x2, #4
      0xf90007e2, // str x2, [sp, #8]
      atomicWord, // 16-byte atomic write to [sp, #0..15]
      0xf94007e2, // ldr x2, [sp, #8] (must be widened, NOT stale 4!)
      0x38626803, // ldrb w3, [x0, x2] (unbounded index -> must fail!)
      0x910043ff, // add sp, sp, #16
      0xd65f03c0, // ret
    ]);
    assert.equal(verifyLeaf(spillClobber, prof, null, rw16).ok, false, `${label}: main verifier must invalidate [sp+8]`);
    assert.equal(verifyLeafIr(spillClobber, prof, null, rw16).ok, false, `${label}: IR verifier must invalidate [sp+8]`);
  }
});

test("AArch64 ldnp/stnp (non-temporal pairs, excluded from +atomic ordering claims) and no-fault prfm/prfum verify with IR parity and fail closed on violations", () => {
  const leafV1 = arm64ProfileById("zerolang-leaf-arm64-v1")!;
  const funcV2 = arm64ProfileById("zerolang-func-arm64-v2")!;
  const neonV1 = arm64ProfileById("zerolang-neon-arm64-v1")!;

  const rw16 = makeArm64Contract({ access: "readwrite", align: 1, spanBytes: 16, isaProfile: funcV2.id });
  const rw32 = makeArm64Contract({ access: "readwrite", align: 1, spanBytes: 32, isaProfile: neonV1.id });
  const rw8 = makeArm64Contract({ access: "readwrite", align: 1, spanBytes: 8, isaProfile: funcV2.id });
  const ro16 = makeArm64Contract({ access: "read", align: 1, spanBytes: 16, isaProfile: funcV2.id });

  // Positive 1: scalar ldnp/stnp (64-bit and 32-bit) under func-arm64-v2 and neon-arm64-v1
  const gprLdnpStnp = wordsToBytes([
    0xa8400801, // ldnp x1, x2, [x0]
    0xa8000801, // stnp x1, x2, [x0]
    0x28410801, // ldnp w1, w2, [x0, #8]
    0x28010801, // stnp w1, w2, [x0, #8]
    0xd65f03c0, // ret
  ]);
  for (const prof of [funcV2, neonV1]) {
    const r = verifyLeaf(gprLdnpStnp, prof, null, rw16);
    assert.equal(r.ok, true, `${prof.id} scalar ldnp/stnp: ${r.ok ? "" : `${r.code}: ${r.message}`}`);
    const rIr = verifyLeafIr(gprLdnpStnp, prof, null, rw16);
    assert.equal(rIr.ok, true, `${prof.id} scalar ldnp/stnp (IR): ${rIr.ok ? "" : `${rIr.code}: ${rIr.message}`}`);
  }

  // Positive 2: NEON ldnp/stnp (q0, q1 = 32 bytes) under neon-arm64-v1
  const neonLdnpStnp = wordsToBytes([
    0xac400400, // ldnp q0, q1, [x0]
    0xac000400, // stnp q0, q1, [x0]
    0xd65f03c0, // ret
  ]);
  assert.equal(verifyLeaf(neonLdnpStnp, neonV1, null, rw32).ok, true);
  assert.equal(verifyLeafIr(neonLdnpStnp, neonV1, null, rw32).ok, true);

  // Ordering & CT policy invariant: ldnp/stnp are NOT atomic, require NO +atomic feature, and have ctEligible=false
  const decGprNp = decodeArm64Leaf(gprLdnpStnp);
  assert.equal(decGprNp.ok, true);
  if (decGprNp.ok) {
    for (let i = 0; i < 4; i++) {
      const decInsn: DecodedInsn = decGprNp.insns[i]!;
      assert.equal(decInsn.opClass, "mov", `${decInsn.opName} must not be opClass atomic`);
      const entry = lookupArm64FormPolicy(decInsn);
      assert.ok(entry !== null);
      assert.equal(entry.requiredProfileFeatures, undefined, `${decInsn.opName} must not be gated under +atomic`);
      assert.equal(entry.ctEligible, false, `${decInsn.opName} must stay excluded from constant-time`);
    }
    const clob = analyzeClobbers(decGprNp.insns, AARCH64_ARCH, "aapcs64");
    assert.notEqual(clob.memory_effects, "atomic", "ldnp/stnp must never report atomic memory_effects");
  }

  // Positive 3: no-fault prfm / prfum (uimm ahead of 16B buffer, unscaled behind buffer, regoff with unbounded x1, literal with no rodata)
  const prfmAll = wordsToBytes([
    0xf9808000, // prfm  pldl1keep, [x0, #256] (ahead of 16B buf — no-fault!)
    0xf89c0000, // prfum pldl1keep, [x0, #-64] (behind buf — no-fault!)
    0xf8a16800, // prfm  pldl1keep, [x0, x1]   (unbounded x1 — no-fault!)
    0xd8000040, // prfm  pldl1keep, #8         (literal without rodata — no-fault!)
    0xd65f03c0, // ret
  ]);
  for (const prof of [funcV2, neonV1]) {
    const r = verifyLeaf(prfmAll, prof, null, rw16);
    assert.equal(r.ok, true, `${prof.id} prfm/prfum: ${r.ok ? "" : `${r.code}: ${r.message}`}`);
    const rIr = verifyLeafIr(prfmAll, prof, null, rw16);
    assert.equal(rIr.ok, true, `${prof.id} prfm/prfum (IR): ${rIr.ok ? "" : `${rIr.code}: ${rIr.message}`}`);
  }
  const decPrfm = decodeArm64Leaf(prfmAll);
  assert.equal(decPrfm.ok, true);
  if (decPrfm.ok) {
    for (let i = 0; i < 4; i++) {
      const entry = lookupArm64FormPolicy(decPrfm.insns[i]!);
      assert.ok(entry !== null);
      assert.equal(entry.ctEligible, false, "prefetch hints must stay excluded from constant-time");
    }
  }

  // Negative 1: frozen leaf-arm64-v1 refuses ldnp, stnp, prfm, prfum; scalar func-arm64-v2 refuses NEON ldnp
  assert.equal(verifyLeaf(gprLdnpStnp, leafV1, null, rw16).ok, false, "frozen leaf-arm64-v1 must refuse ldnp/stnp");
  assert.equal(verifyLeaf(prfmAll, leafV1, null, rw16).ok, false, "frozen leaf-arm64-v1 must refuse prfm/prfum");
  assert.equal(verifyLeaf(neonLdnpStnp, funcV2, null, rw32).ok, false, "scalar func-arm64-v2 must refuse NEON ldnp/stnp");

  // Negative 2: ldnp/stnp bounds, read-only, and stack-spill soundness (stnp overwrites BOTH [sp] and [sp+8]!)
  assert.equal(verifyLeaf(gprLdnpStnp, funcV2, null, rw8).ok, false, "16B ldnp into 8B buf must fail bounds");
  assert.equal(verifyLeaf(wordsToBytes([0xa8000801, 0xd65f03c0]), funcV2, null, ro16).ok, false, "stnp on read-only buf must fail");
  const stnpSpillClobber = wordsToBytes([
    0xd10043ff, // sub sp, sp, #16
    0xd2800083, // movz x3, #4
    0xf90007e3, // str x3, [sp, #8]
    0xa8000be1, // stnp x1, x2, [sp] (overwrites [sp+8] with unknown x2!)
    0xf94007e3, // ldr x3, [sp, #8]  (must NOT be stale 4!)
    0x38636804, // ldrb w4, [x0, x3] (unbounded index -> must fail!)
    0x910043ff, // add sp, sp, #16
    0xd65f03c0, // ret
  ]);
  assert.equal(verifyLeaf(stnpSpillClobber, funcV2, null, rw16).ok, false, "stnp [sp] must overwrite [sp+8] spill slot");
  assert.equal(verifyLeafIr(stnpSpillClobber, funcV2, null, rw16).ok, false, "IR: stnp [sp] must overwrite [sp+8] spill slot");

  // Negative 3: prfm referencing forbidden platform register x18 fails closed
  const prfmX18 = wordsToBytes([0xf9800240, 0xd65f03c0]); // prfm pldl1keep, [x18]; ret
  const rX18 = verifyLeaf(prfmX18, funcV2, null, rw16);
  assert.equal(rX18.ok, false, "prfm [x18] must fail closed on forbidden register x18");
  if (!rX18.ok) assert.equal(rX18.code, "opcode-not-allowed");
});
