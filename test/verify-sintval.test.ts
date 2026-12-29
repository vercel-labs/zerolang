import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { join } from "node:path";

import { parseJson } from "../src/catalog/json.ts";
import { validateContract } from "../src/catalog/schema.ts";
import { verifyCatalogBundle, verifyContractBytes } from "../src/catalog/verify.ts";
import { verifyLeaf } from "../src/verify/index.ts";
import {
  addSignedVals,
  intVal,
  joinVal,
  negSignedVal,
  ptrVal,
  sext32To64Val,
  shiftSIntVal,
  sintVal,
  valLeq,
  type SIntVal,
} from "../src/verify/domain.ts";
import { LEAF_PROFILE } from "../src/verify/isa-profile.ts";
import { readCatalogContract } from "./harness.ts";

const ROOT = join(import.meta.dirname, "..");

test("SIntVal domain lattice enforces machine width, mixed sint ± int, ptr + sint(64), and ptr + sint(32) fail-closed", () => {
  const s32 = sintVal(32, -2, -2);
  assert.equal(s32.tag, "sint");
  if (s32.tag === "sint") {
    assert.equal(s32.width, 32);
    assert.equal(s32.lo, -2);
    assert.equal(s32.hi, -2);
  }

  // Non-negative sint normalizes to unsigned IntVal
  const nonNeg = sintVal(32, 0, 5);
  assert.equal(nonNeg.tag, "int");

  // Join sint(32, -2..-2) with int(0..2) stays sint(32, -2..2); joining widths widens to top
  const joined = joinVal(s32, intVal(0, 2, null, null));
  assert.equal(joined.tag, "sint");
  if (joined.tag === "sint") {
    assert.equal(joined.width, 32);
    assert.equal(joined.lo, -2);
    assert.equal(joined.hi, 2);
  }
  const s64 = sintVal(64, -4, -1);
  assert.equal(joinVal(s32, s64).tag, "top");

  // valLeq lattice order
  assert.equal(valLeq(intVal(0, 2, null, null), joined), true);
  assert.equal(valLeq(s32, joined), true);
  assert.equal(valLeq(joined, intVal(0, 2, null, null)), false);

  // Mixed sint(w) ± int: valid inside signed range, top on overflow
  const mixedOk = addSignedVals(s32, intVal(1, 3, null, null), false, 32);
  assert.equal(mixedOk.tag, "sint");
  if (mixedOk.tag === "sint") {
    assert.equal(mixedOk.lo, -1);
    assert.equal(mixedOk.hi, 1);
  }
  const mixedOv = addSignedVals(s32, intVal(0, 0x80000000, null, null), false, 32);
  assert.equal(mixedOv.tag, "top");

  // Pointer arithmetic: ptr + sint(64) allowed iff offLo + lo >= 0; ptr + sint(32) ALWAYS top
  const p8 = ptrVal(8, 8, null, "buf", false);
  const pOk = addSignedVals(p8, s64, false, 64);
  assert.equal(pOk.tag, "ptr");
  if (pOk.tag === "ptr") {
    assert.equal(pOk.offLo, 4);
    assert.equal(pOk.offHi, 7);
  }
  // Underflowing ptr + sint(64) -> top
  const p2 = ptrVal(2, 2, null, "buf", false);
  assert.equal(addSignedVals(p2, s64, false, 64).tag, "top");
  // Mandatory negative: ptr + sint(32) ALWAYS fails closed to top even when offLo + lo >= 0!
  assert.equal(addSignedVals(p8, s32, false, 64).tag, "top");

  // movsxd / sxtw promotes sint(32) -> sint(64), neg([-2,-1]) -> int(1..2), shiftSIntVal steps
  const promoted = sext32To64Val(s32);
  assert.equal(promoted.tag, "sint");
  if (promoted.tag === "sint") {
    assert.equal(promoted.width, 64);
    assert.equal(promoted.lo, -2);
    assert.equal(promoted.hi, -2);
  }
  const negPos = negSignedVal(sintVal(32, -2, -1), 32);
  assert.equal(negPos.tag, "int");
  if (negPos.tag === "int") {
    assert.equal(negPos.lo, 1);
    assert.equal(negPos.hi, 2);
  }
  const stepped = shiftSIntVal(s32 as SIntVal, 1);
  assert.equal(stepped.tag, "sint");
  if (stepped.tag === "sint") {
    assert.equal(stepped.lo, -1);
    assert.equal(stepped.hi, -1);
  }
});

test("x86-64 verifier proves bounded signed 32-bit and 64-bit loops and refuses unguarded signed loops", () => {
  // Positive 1: signed 32-bit loop `mov ecx, -2; cmp ecx, 2; jg done; inc ecx; jmp loop; done: xor eax,eax; ret`
  const loop32 = [
    0xb9, 0xfe, 0xff, 0xff, 0xff, // 00: mov ecx, -2
    0x83, 0xf9, 0x02,             // 05: cmp ecx, 2
    0x7f, 0x04,                   // 08: jg +4 (-> 0e)
    0xff, 0xc1,                   // 0a: inc ecx
    0xeb, 0xf7,                   // 0c: jmp -9 (-> 05)
    0x31, 0xc0,                   // 0e: xor eax, eax
    0xc3,                         // 10: ret
  ];
  const r32 = verifyLeaf(loop32, LEAF_PROFILE);
  assert.equal(r32.ok, true, r32.ok ? "" : `${r32.code}: ${r32.message}`);

  // Positive 2: signed 64-bit loop `mov rcx, -4; cmp rcx, 4; jg done; add rcx, 1; jmp loop; done: xor eax,eax; ret`
  const loop64 = [
    0x48, 0xc7, 0xc1, 0xfc, 0xff, 0xff, 0xff, // 00: mov rcx, -4
    0x48, 0x83, 0xf9, 0x04,                   // 07: cmp rcx, 4
    0x7f, 0x06,                               // 0b: jg +6 (-> 13)
    0x48, 0x83, 0xc1, 0x01,                   // 0d: add rcx, 1
    0xeb, 0xf4,                               // 11: jmp -12 (-> 07)
    0x31, 0xc0,                               // 13: xor eax, eax
    0xc3,                                     // 15: ret
  ];
  const r64 = verifyLeaf(loop64, LEAF_PROFILE);
  assert.equal(r64.ok, true, r64.ok ? "" : `${r64.code}: ${r64.message}`);

  // Negative 1: unguarded signed loop (missing upper guard) must fail closed
  const unguarded = [
    0xb9, 0xfe, 0xff, 0xff, 0xff, // 00: mov ecx, -2
    0xff, 0xc1,                   // 05: inc ecx
    0x85, 0xc9,                   // 07: test ecx, ecx
    0x75, 0xfa,                   // 09: jne -6 (-> 05)
    0x31, 0xc0,                   // 0b: xor eax, eax
    0xc3,                         // 0d: ret
  ];
  const rUnguarded = verifyLeaf(unguarded, LEAF_PROFILE);
  assert.equal(rUnguarded.ok, false);
  assert.equal(rUnguarded.code, "non-monotone-back-edge");
});

test("x86-64 verifier enforces 64-bit use of sint(32), ptr + sint(32) refusal, movsxd promotion, and 8/16-bit partial-write widening", () => {
  // Positive: cmp rsi, 8; jb done; mov rdx, rdi; add rdx, 8; mov eax, -2; movsxd rax, eax; lea rdx, [rdx+rax]; movzx eax, byte [rdx]; ret
  const ptrWithSext = [
    0x48, 0x83, 0xfe, 0x08,       // 00: cmp rsi, 8
    0x72, 0x16,                   // 04: jb +22 (-> 1c)
    0x48, 0x89, 0xfa,             // 06: mov rdx, rdi
    0x48, 0x83, 0xc2, 0x08,       // 09: add rdx, 8
    0xb8, 0xfe, 0xff, 0xff, 0xff, // 0d: mov eax, -2
    0x48, 0x63, 0xc0,             // 12: movsxd rax, eax
    0x48, 0x8d, 0x14, 0x02,       // 15: lea rdx, [rdx + rax]
    0x0f, 0xb6, 0x02,             // 19: movzx eax, byte [rdx]
    0xc3,                         // 1c: ret
  ];
  const rOk = verifyLeaf(ptrWithSext, LEAF_PROFILE);
  assert.equal(rOk.ok, true, rOk.ok ? "" : `${rOk.code}: ${rOk.message}`);

  // Mandatory negative: SAME code WITHOUT `movsxd rax, eax` (`ptr + sint(32)` has rax = 0x00000000fffffffe!) -> MUST fail closed!
  const ptrWithoutSext = [
    0x48, 0x83, 0xfe, 0x08,       // 00: cmp rsi, 8
    0x72, 0x13,                   // 04: jb +19 (-> 19)
    0x48, 0x89, 0xfa,             // 06: mov rdx, rdi
    0x48, 0x83, 0xc2, 0x08,       // 09: add rdx, 8
    0xb8, 0xfe, 0xff, 0xff, 0xff, // 0d: mov eax, -2
    0x48, 0x8d, 0x14, 0x02,       // 12: lea rdx, [rdx + rax]
    0x0f, 0xb6, 0x02,             // 16: movzx eax, byte [rdx]
    0xc3,                         // 19: ret
  ];
  const rNoSext = verifyLeaf(ptrWithoutSext, LEAF_PROFILE);
  assert.equal(rNoSext.ok, false);
  assert.equal(rNoSext.code, "illegal-memory-access");

  // Mandatory negative: 8-bit partial write (`mov cl, 1`) into register holding sint(32) widens to top -> loop fails closed!
  const partialWriteLoop = [
    0xb9, 0xfe, 0xff, 0xff, 0xff, // 00: mov ecx, -2
    0xb1, 0x01,                   // 05: mov cl, 1 (preserves upper 24 bits -> 0xffffff01!)
    0x83, 0xf9, 0x02,             // 07: cmp ecx, 2
    0x7f, 0x04,                   // 0a: jg +4 (-> 10)
    0xff, 0xc1,                   // 0c: inc ecx
    0xeb, 0xf7,                   // 0e: jmp -9 (-> 07)
    0x31, 0xc0,                   // 10: xor eax, eax
    0xc3,                         // 12: ret
  ];
  const rPartial = verifyLeaf(partialWriteLoop, LEAF_PROFILE);
  assert.equal(rPartial.ok, false);
  assert.equal(rPartial.code, "non-monotone-back-edge");
});

test("img/denoise_atrous@0.0.1 verifies cleanly with zero exceptions", () => {
  const rep = verifyCatalogBundle(join(ROOT, "catalog", "img", "denoise_atrous@0.0.1", "x86_64"));
  assert.equal(rep.ok, true, `${rep.code}: ${rep.message}`);
  assert.equal(rep.code, "verified");
  assert.equal(rep.facts?.loops, 4);
});

test("catalog verifier preserves signed32 across signed comparison refinement so 64-bit reads cannot treat zero-extended u32 as negative", () => {
  const raw = parseJson(JSON.stringify(readCatalogContract(join(ROOT, "catalog", "core", "crc32@0.0.0", "x86_64"))));
  assert.equal(raw.ok, true);
  if (!raw.ok) return;
  const validated = validateContract(raw.value);
  assert.equal(validated.ok, true);
  if (!validated.ok) return;
  // `cmp rsi, 16; jb done` (so buf has >= 16 bytes)
  // `mov eax, -2` (`rax = 0x00000000fffffffe`, signed32 = true)
  // `cmp eax, 2; jg done` -> rebuilds `[-2, 2]` via `updateL`!
  // `lea rdx, [rdi + 8]; movzx eax, byte [rdx + rax]` -> MUST refuse because `rax` is zero-extended u32 (`+4294967294`), NOT `-2`!
  const code = [
    0x48, 0x83, 0xfe, 0x10,       // 00: cmp rsi, 16
    0x72, 0x12,                   // 04: jb +18 (-> 18)
    0xb8, 0xfe, 0xff, 0xff, 0xff, // 06: mov eax, -2
    0x83, 0xf8, 0x02,             // 0b: cmp eax, 2
    0x7f, 0x08,                   // 0e: jg +8 (-> 18)
    0x48, 0x8d, 0x57, 0x08,       // 10: lea rdx, [rdi + 8]
    0x0f, 0xb6, 0x04, 0x02,       // 14: movzx eax, byte [rdx + rax]
    0xc3,                         // 18: ret
  ];
  const contract = {
    ...validated.value,
    abi: {
      ...validated.value.abi,
      clobbers: [...validated.value.abi.clobbers, "rax", "rdx", "flags"],
    },
    code_bytes: code.length,
    code_sha256: "sha256:" + createHash("sha256").update(Buffer.from(code)).digest("hex"),
  };
  const rep = verifyContractBytes(contract, code);
  assert.equal(rep.ok, false, "signed32 must survive signed comparison refinement and fail closed on 64-bit read");
  assert.equal(rep.code, "illegal-memory-access");
});

test("catalog verifier never prunes live 64-bit cmp/test branches on negative or signed32 intervals, and 32-bit addSignedVals rejects ptr+sint64", () => {
  // 1. 32-bit width must never produce a PtrVal from ptr + sint(64)
  const p = ptrVal(16, 16, null, "buf", false);
  const s64 = sintVal(64, -8, -8);
  assert.equal(addSignedVals(p, s64, false, 32).tag, "top");
  assert.equal(addSignedVals(p, s64, false, 64).tag, "ptr");

  const raw = parseJson(JSON.stringify(readCatalogContract(join(ROOT, "catalog", "core", "crc32@0.0.0", "x86_64"))));
  assert.equal(raw.ok, true);
  if (!raw.ok) return;
  const validated = validateContract(raw.value);
  assert.equal(validated.ok, true);
  if (!validated.ok) return;

  const mkContract = (code: number[]) => ({
    ...validated.value,
    abi: {
      ...validated.value.abi,
      clobbers: [...validated.value.abi.clobbers, "rax", "rdx", "flags"],
    },
    code_bytes: code.length,
    code_sha256: "sha256:" + createHash("sha256").update(Buffer.from(code)).digest("hex"),
  });

  // 2. `mov eax, -2` zero-extends into rax = 0x00000000fffffffe (> 0 as 64-bit signed!).
  //    `cmp rax, 0; jl done` MUST NOT prune the live fallthrough (where `movzx eax, byte [rdi + 0x10000]` is OOB!).
  const cmp64OnSigned32 = [
    0xb8, 0xfe, 0xff, 0xff, 0xff, // 00: mov eax, -2
    0x48, 0x83, 0xf8, 0x00,       // 05: cmp rax, 0
    0x7c, 0x07,                   // 09: jl +7 (-> 12)
    0x0f, 0xb6, 0x87, 0x00, 0x00, 0x01, 0x00, // 0b: movzx eax, byte [rdi + 0x10000] (OOB!)
    0xc3,                         // 12: ret
  ];
  const rCmp = verifyContractBytes(mkContract(cmp64OnSigned32), cmp64OnSigned32);
  assert.equal(rCmp.ok, false, "64-bit cmp on signed32 register must not treat zero-extended u32 as negative and prune live OOB path");
  assert.equal(rCmp.code, "illegal-memory-access");

  // 3. `mov rax, -2; test rax, rax; je done; <OOB>` — negative 64-bit interval on `ne` fallthrough MUST NOT be pruned!
  const test64NeNegative = [
    0x48, 0xc7, 0xc0, 0xfe, 0xff, 0xff, 0xff, // 00: mov rax, -2
    0x48, 0x85, 0xc0,                         // 07: test rax, rax
    0x74, 0x07,                               // 0a: je +7 (-> 13)
    0x0f, 0xb6, 0x87, 0x00, 0x00, 0x01, 0x00, // 0c: movzx eax, byte [rdi + 0x10000] (OOB!)
    0xc3,                                     // 13: ret
  ];
  const rTest = verifyContractBytes(mkContract(test64NeNegative), test64NeNegative);
  assert.equal(rTest.ok, false, "64-bit test ne on negative interval must not clamp lo=1 and prune live OOB path");
  assert.equal(rTest.code, "illegal-memory-access");

  // 4. Tracked negative 64-bit interval `[-2, -2]` via `xor eax, eax; sub rax, 2; test rax, rax; je done; <OOB>`.
  //    On `ne`, `rax` is guaranteed nonzero (-2), so the fallthrough MUST stay live and catch the OOB read.
  const test64NeTrackedNegative = [
    0x31, 0xc0,                               // 00: xor eax, eax
    0x48, 0x83, 0xe8, 0x02,                   // 02: sub rax, 2  -> [-2, -2]
    0x48, 0x85, 0xc0,                         // 06: test rax, rax
    0x74, 0x07,                               // 09: je +7 (-> 12)
    0x0f, 0xb6, 0x87, 0x00, 0x00, 0x01, 0x00, // 0b: movzx eax, byte [rdi + 0x10000] (OOB!)
    0xc3,                                     // 12: ret
  ];
  const rTrackedNeg = verifyContractBytes(mkContract(test64NeTrackedNegative), test64NeTrackedNegative);
  assert.equal(rTrackedNeg.ok, false, "64-bit nonzero refinement must not prune live negative [-2, -2] path");
  assert.equal(rTrackedNeg.code, "illegal-memory-access");

  // 5. Tracked signed 64-bit interval `[-2, 2]` spanning zero: `test rax, rax; je done` must NOT
  //    refine `ne` to `[1, 2]` (nonzero does not imply positive), or `[rdi + rax]` would miss the rax=-2 underflow!
  const test64NeSpanningZero = [
    0x48, 0x83, 0xfe, 0x10,                   // 00: cmp rsi, 16
    0x72, 0x1a,                               // 04: jb +26 (-> 20)
    0x31, 0xc0,                               // 06: xor eax, eax
    0x48, 0x83, 0xe8, 0x02,                   // 08: sub rax, 2  -> [-2, -2]
    0x48, 0x83, 0xfe, 0x20,                   // 0c: cmp rsi, 32
    0x72, 0x05,                               // 10: jb +5 (-> 17)
    0xb8, 0x02, 0x00, 0x00, 0x00,             // 12: mov eax, 2  -> [2, 2]
    0x48, 0x85, 0xc0,                         // 17: test rax, rax (rax in [-2, 2])
    0x74, 0x04,                               // 1a: je +4 (-> 20)
    0x0f, 0xb6, 0x04, 0x07,                   // 1c: movzx eax, byte [rdi + rax] (OOB underflow when rax=-2!)
    0xc3,                                     // 20: ret
  ];
  const rSpanning = verifyContractBytes(mkContract(test64NeSpanningZero), test64NeSpanningZero);
  assert.equal(rSpanning.ok, false, "64-bit nonzero refinement on [-2, 2] must not imply positive [1, 2]");
  assert.equal(rSpanning.code, "illegal-memory-access");
});
