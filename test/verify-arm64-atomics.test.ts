import { test } from "node:test";
import assert from "node:assert/strict";

import type { RoutineContract } from "../src/catalog/schema.ts";
import { verifyLeaf } from "../src/verify/index.ts";
import { verifyLeafIr } from "../src/verify/shadow-ir.ts";
import { arm64ProfileById } from "../src/verify/isa-arm64.ts";
import { decodeArm64Leaf } from "../src/verify/decode-arm64.ts";
import { requiredCpuFeaturesForInsns } from "../src/verify/isa-policy.ts";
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

  // 2. Banned system barriers (`dsb`, `isb`) stay permanently refused even with +atomic+lse:
  assert.equal(verifyLeaf(wordsToBytes([0xd5033f9f, 0xd65f03c0]), lseV2).ok, false, "dsb sy must stay refused");
  assert.equal(verifyLeaf(wordsToBytes([0xd5033fdf, 0xd65f03c0]), lseV2).ok, false, "isb must stay refused");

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

  // 7. macOS/Windows xplat portable core boundary stays cleanly single-threaded & refuses raw atomics:
  const xplatRefuse = verifyWriteSafety({
    isa: "aarch64",
    bytes: ldaxr64,
    allowedHostSlots: ["host_exit"],
  });
  assert.equal(xplatRefuse.ok, false, "xplat portable v1 core must continue refusing raw AArch64 atomics");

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
