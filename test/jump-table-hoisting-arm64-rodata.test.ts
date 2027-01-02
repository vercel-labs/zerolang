/**
 * Positive and negative tests for:
 * - Hoisted jump-table `lea`/`adr`/`adrp+add` across loops and branches (x86-64 + AArch64)
 * - AArch64 compact jump tables with `add Xd, Xn, Xm, lsl #2` (same-base and separate code `adr`)
 * - `jb`/`jbe` (x86-64), `b.lo`/`b.ls` (AArch64), `shr`/`lsr`, and AArch64 `ubfx` bounds
 * - Raised `MAX_JUMP_TABLE_ENTRIES` ceiling (8192)
 * - Standalone AArch64 (and x86-64) `contract.rodata` reads and non-adjacent `adrp` + `add #lo12`
 */
import assert from "node:assert/strict";
import { test } from "node:test";

import type { RoutineContract } from "../src/catalog/schema.ts";
import { digestBytes } from "../src/receipt/receipt.ts";
import { certifyJumpTablesSelfContained } from "../src/verify/bounds.ts";
import { crossCheckArm64 } from "../src/verify/cross-check-arm64.ts";
import { crossCheck } from "../src/verify/cross-check.ts";
import { decodeArm64Leaf } from "../src/verify/decode-arm64.ts";
import { decodeLeaf } from "../src/verify/decode-x64.ts";
import { verifyLeaf } from "../src/verify/index.ts";
import { LEAF_ARM64_PROFILE } from "../src/verify/isa-arm64.ts";
import { FUNC_V2_PROFILE } from "../src/verify/isa-profile.ts";
import { MAX_JUMP_TABLE_ENTRIES, type JumpTableContext } from "../src/verify/jump-tables.ts";
import { verifyLeafIr } from "../src/verify/shadow-ir.ts";

function le32(v: number): number[] {
  return [v & 0xff, (v >>> 8) & 0xff, (v >>> 16) & 0xff, (v >>> 24) & 0xff];
}

function le16(v: number): number[] {
  return [v & 0xff, (v >>> 8) & 0xff];
}

function arm64Words(words: readonly number[]): number[] {
  const out: number[] = [];
  for (let i = 0; i < words.length; i++) {
    out.push(...le32((words[i] as number) >>> 0));
  }
  return out;
}

function encodeAdr(rd: number, byteDelta: number): number {
  const imm = byteDelta & 0x1fffff;
  const immlo = imm & 0x3;
  const immhi = (imm >>> 2) & 0x7ffff;
  return ((immlo << 29) | (0x10 << 24) | (immhi << 5) | (rd & 31)) >>> 0;
}

function encodeAdrp(rd: number, pageDelta: number): number {
  const imm = pageDelta & 0x1fffff;
  const immlo = imm & 0x3;
  const immhi = (imm >>> 2) & 0x7ffff;
  return ((1 << 31) | (immlo << 29) | (0x10 << 24) | (immhi << 5) | (rd & 31)) >>> 0;
}

function encodeAddImm64(rd: number, rn: number, imm12: number): number {
  return (0x91000000 | ((imm12 & 0xfff) << 10) | ((rn & 31) << 5) | (rd & 31)) >>> 0;
}

function encodeAddShifted64(rd: number, rn: number, rm: number, shiftKind: 0 | 1 | 2, imm6: number): number {
  return (0x8b000000 | (shiftKind << 22) | ((rm & 31) << 16) | ((imm6 & 0x3f) << 10) | ((rn & 31) << 5) | (rd & 31)) >>> 0;
}

function encodeBCond(cond: number, byteDelta: number): number {
  const imm19 = (byteDelta >> 2) & 0x7ffff;
  return (0x54000000 | (imm19 << 5) | (cond & 0xf)) >>> 0;
}

function encodeB(byteDelta: number): number {
  const imm26 = (byteDelta >> 2) & 0x3ffffff;
  return (0x14000000 | imm26) >>> 0;
}

function encodeCbz64(rt: number, byteDelta: number): number {
  const imm19 = (byteDelta >> 2) & 0x7ffff;
  return (0xb4000000 | (imm19 << 5) | (rt & 31)) >>> 0;
}

function encodeCmpImm64(rn: number, imm12: number): number {
  return (0xf100001f | ((imm12 & 0xfff) << 10) | ((rn & 31) << 5)) >>> 0;
}

function encodeLdrswReg64(rt: number, rn: number, rm: number): number {
  // ldrsw Xt, [Xn, Xm, lsl #2]
  return (0xb8a07800 | ((rm & 31) << 16) | ((rn & 31) << 5) | (rt & 31)) >>> 0;
}

function encodeLdrbReg64(rt: number, rn: number, rm: number): number {
  // ldrb Wt, [Xn, Xm]
  return (0x38606800 | ((rm & 31) << 16) | ((rn & 31) << 5) | (rt & 31)) >>> 0;
}

function encodeLdrhReg64(rt: number, rn: number, rm: number): number {
  // ldrh Wt, [Xn, Xm, lsl #1]
  return (0x78607800 | ((rm & 31) << 16) | ((rn & 31) << 5) | (rt & 31)) >>> 0;
}

function encodeUbfx64(rd: number, rn: number, lsb: number, width: number): number {
  // UBFM 64-bit: sf=1, opc=10, N=1, immr=lsb, imms=lsb+width-1
  const immr = lsb & 0x3f;
  const imms = (lsb + width - 1) & 0x3f;
  return (0xd3400000 | (immr << 16) | (imms << 10) | ((rn & 31) << 5) | (rd & 31)) >>> 0;
}

function encodeSbfx64(rd: number, rn: number, lsb: number, width: number): number {
  // SBFM 64-bit: sf=1, opc=00, N=1, immr=lsb, imms=lsb+width-1
  const immr = lsb & 0x3f;
  const imms = (lsb + width - 1) & 0x3f;
  return (0x93400000 | (immr << 16) | (imms << 10) | ((rn & 31) << 5) | (rd & 31)) >>> 0;
}

function encodeLsrImm(rd: number, rn: number, shift: number, is64: boolean): number {
  if (is64) {
    return (0xd340fc00 | ((shift & 0x3f) << 16) | ((rn & 31) << 5) | (rd & 31)) >>> 0;
  }
  return (0x53007c00 | ((shift & 0x1f) << 16) | ((rn & 31) << 5) | (rd & 31)) >>> 0;
}

function encodeLdrU32Imm(rt: number, rn: number, byteOff: number): number {
  assert.equal(byteOff % 4, 0);
  const imm12 = (byteOff / 4) & 0xfff;
  return (0xb9400000 | (imm12 << 10) | ((rn & 31) << 5) | (rt & 31)) >>> 0;
}

function encodeStrU32Imm(rt: number, rn: number, byteOff: number): number {
  assert.equal(byteOff % 4, 0);
  const imm12 = (byteOff / 4) & 0xfff;
  return (0xb9000000 | (imm12 << 10) | ((rn & 31) << 5) | (rt & 31)) >>> 0;
}

const ARM64_RET = 0xd65f03c0;
const ARM64_COND_HS = 0x2;
const ARM64_COND_LO = 0x3;
const ARM64_COND_LS = 0x9;
const ARM64_COND_LT = 0xb;

function assertX64DualDecode(code: readonly number[]): void {
  const dec = decodeLeaf(code);
  assert.equal(dec.ok, true, dec.ok ? "" : `${dec.code}: ${dec.message}`);
  if (dec.ok) {
    const cc = crossCheck(code, dec.insns);
    assert.equal(cc.ok, true, cc.ok ? "" : cc.message);
  }
}

function assertArm64DualDecode(code: readonly number[]): void {
  const dec = decodeArm64Leaf(code);
  assert.equal(dec.ok, true, dec.ok ? "" : `${dec.code}: ${dec.message}`);
  if (dec.ok) {
    const cc = crossCheckArm64(code, dec.insns);
    assert.equal(cc.ok, true, cc.ok ? "" : cc.message);
  }
}

function makeStandaloneContract(
  target: "linux-aarch64" | "linux-x86_64",
  code: readonly number[],
  rodata: { bytes: number; align: 1 | 2 | 4 | 8 | 16 | 32 | 64 } | null,
): RoutineContract {
  const isArm = target === "linux-aarch64";
  return {
    schema: "zerolang-contract-v2",
    id: "test/standalone_rodata",
    version: "1.0.0",
    target,
    isa_profile: isArm ? "zerolang-leaf-arm64-v1" : "zerolang-func-v2",
    verification_mode: "self_verified",
    code_sha256: digestBytes(code),
    code_bytes: code.length,
    rodata: rodata === null ? null : { sha256: "sha256:" + "0".repeat(64), bytes: rodata.bytes, align: rodata.align },
    allowed_entry_offsets: [0],
    abi: {
      params: [],
      returns: [
        {
          reg: isArm ? "x0" : "rax",
          name: "val",
          kind: "int",
          width: 32,
          signed: false,
          min: 0,
          max: 0xffffffff,
        },
      ],
      clobbers: isArm ? ["x0", "x1", "x2", "x3"] : ["rax", "rcx"],
      preserves: isArm
        ? [
            "x4", "x5", "x6", "x7", "x8", "x9", "x10", "x11", "x12", "x13",
            "x14", "x15", "x16", "x17", "x18", "x19", "x20", "x21", "x22", "x23",
            "x24", "x25", "x26", "x27", "x28", "x29", "x30", "sp", "flags",
          ]
        : ["rbx", "rbp", "r12", "r13", "r14", "r15", "rsp"],
      stack_bytes: 0,
      stack_align: 16,
    },
    memory: { side_effect_class: "pure", disjoint_pairs: [], writes_only_declared_params: true },
    termination: { kind: "straight_line", max_iterations: null },
  };
}

test("hoisted jump-table lea/adrp+add out of loops verifies on x86-64 and AArch64 while clobbers and bypasses fail closed", () => {
  const codeVa = 0x401000;
  const tableVa = 0x402000;

  // 1. Positive x86-64: `lea rcx, [rip + table]` hoisted BEFORE a bounded loop header.
  //    00: 48 8d 0d <disp32>    lea rcx, [rip + table]    ; hoisted before loop!
  //    07: b8 00 00 00 00       mov eax, 0                ; accumulator
  //    0c: 48 85 f6             test rsi, rsi             ; loop header (back-edge lands here!)
  //    0f: 74 2b                jz 0x3c (done)
  //    11: 48 ff ce             dec rsi                   ; bounded monotone counter
  //    14: 48 89 f2             mov rdx, rsi
  //    17: 83 e2 03             and edx, 3                ; index in 0..3
  //    1a: 48 63 04 91          movsxd rax, dword ptr [rcx + rdx*4]
  //    1e: 48 01 c8             add rax, rcx
  //    21: ff e0                jmp rax
  //    23: b8 01 00 00 00 eb e2 mov eax, 1; jmp 0x0c      ; case 0 -> back to loop
  //    2a: b8 02 00 00 00 eb db mov eax, 2; jmp 0x0c      ; case 1 -> back to loop
  //    31: b8 03 00 00 00 eb d4 mov eax, 3; jmp 0x0c      ; case 2 -> back to loop
  //    38: eb d2                jmp 0x0c                  ; case 3 -> back to loop
  //    3a: 90 90                nop; nop
  //    3c: c3                   ret                       ; done
  {
    const disp = tableVa - (codeVa + 0x07);
    const code = [
      0x48, 0x8d, 0x0d, ...le32(disp), // 00
      0xb8, 0x00, 0x00, 0x00, 0x00,    // 07
      0x48, 0x85, 0xf6,                // 0c: loop header
      0x74, 0x29,                      // 0f: jz 0x3a
      0x48, 0xff, 0xce,                // 11: dec rsi
      0x48, 0x89, 0xf2,                // 14: mov rdx, rsi
      0x83, 0xe2, 0x03,                // 17: and edx, 3
      0x48, 0x63, 0x04, 0x91,          // 1a: movsxd rax, [rcx + rdx*4]
      0x48, 0x01, 0xc8,                // 1e: add rax, rcx
      0xff, 0xe0,                      // 21: jmp rax
      0xb8, 0x01, 0x00, 0x00, 0x00, 0xeb, 0xe2, // 23: case 0
      0xb8, 0x02, 0x00, 0x00, 0x00, 0xeb, 0xdb, // 2a: case 1
      0xb8, 0x03, 0x00, 0x00, 0x00, 0xeb, 0xd4, // 31: case 2
      0xeb, 0xd2,                      // 38: case 3
      0xc3,                            // 3a: done
    ];
    assertX64DualDecode(code);
    const cases = [0x23, 0x2a, 0x31, 0x38];
    const roBytes: number[] = [];
    for (const off of cases) roBytes.push(...le32(codeVa + off - tableVa));
    const ctx: JumpTableContext = { codeVa, roRegions: [{ va: tableVa, bytes: roBytes }], isPie: true };

    const res = verifyLeaf(code, FUNC_V2_PROFILE, null, null, null, "bytes", null, ctx);
    assert.equal(res.ok, true, `hoisted x64 lea switch must verify: ${res.code}: ${res.message}`);
    const ir = verifyLeafIr(code, FUNC_V2_PROFILE, null, null, ctx);
    assert.equal(ir.ok, true, `shadow IR must agree on hoisted x64 lea switch: ${ir.code}: ${ir.message}`);
    const dec = decodeLeaf(code);
    assert.equal(dec.ok, true);
    if (dec.ok) {
      const elfCert = certifyJumpTablesSelfContained(dec.insns, code.length, FUNC_V2_PROFILE, ctx);
      assert.equal(elfCert.ok, true, elfCert.ok ? "" : `${elfCert.code}: ${elfCert.message}`);
    }
  }

  // 2. Negative x86-64: hoisted `lea rcx, [rip + table]` mutated on loop back-edge (`add rcx, 4`) FAILS CLOSED.
  {
    const disp = tableVa - (codeVa + 0x07);
    const badCode = [
      0x48, 0x8d, 0x0d, ...le32(disp), // 00: lea rcx, [rip + table]
      0xb8, 0x00, 0x00, 0x00, 0x00,    // 07
      0x48, 0x85, 0xf6,                // 0c: loop header
      0x74, 0x1a,                      // 0f: jz 0x2b
      0x48, 0xff, 0xce,                // 11: dec rsi
      0x48, 0x89, 0xf2,                // 14: mov rdx, rsi
      0x83, 0xe2, 0x01,                // 17: and edx, 1
      0x48, 0x63, 0x04, 0x91,          // 1a: movsxd rax, [rcx + rdx*4]
      0x48, 0x01, 0xc8,                // 1e: add rax, rcx
      0xff, 0xe0,                      // 21: jmp rax
      0x48, 0x83, 0xc1, 0x04, 0xeb, 0xe3, // 23: case 0 -> add rcx, 4; jmp 0x0c (CORRUPTS BASE!)
      0xeb, 0xe1,                      // 29: case 1 -> jmp 0x0c
      0xc3,                            // 2b: ret
    ];
    const roBytes = [...le32(codeVa + 0x23 - tableVa), ...le32(codeVa + 0x29 - tableVa)];
    const ctx: JumpTableContext = { codeVa, roRegions: [{ va: tableVa, bytes: roBytes }], isPie: true };
    const res = verifyLeaf(badCode, FUNC_V2_PROFILE, null, null, null, "bytes", null, ctx);
    assert.equal(res.ok, false, "mutating hoisted x64 base reg on back-edge must fail closed");
    assert.equal(res.code, "unproven-indirect-jump");
    const ir = verifyLeafIr(badCode, FUNC_V2_PROFILE, null, null, ctx);
    assert.equal(ir.ok, false);
    assert.equal(ir.code, "unproven-indirect-jump");
  }

  // 3. Positive AArch64: non-adjacent `adrp` + `add #lo12` hoisted BEFORE a bounded loop header.
  {
    const roVa = 0x400400; // page 0x400000 (delta -1 from 0x401000), offset 0x400
    const code = arm64Words([
      encodeAdrp(9, -1),               // 00: adrp x9, 0x400000
      0xd2800000,                      // 04: movz x0, #0          (intervening insn!)
      encodeAddImm64(9, 9, 0x400),     // 08: add x9, x9, #0x400   (non-adjacent page offset!)
      encodeCbz64(1, 0x2c),            // 0c: loop header: cbz x1, 0x38 (done)
      0xd1000421,                      // 10: sub x1, x1, #1
      0x92400422,                      // 14: and x2, x1, #3       (index in 0..3)
      encodeLdrswReg64(3, 9, 2),       // 18: ldrsw x3, [x9, x2, lsl #2]
      encodeAddShifted64(3, 9, 3, 0, 0), // 1c: add x3, x9, x3
      0xd61f0060,                      // 20: br x3
      0xd2800020, encodeB(-0x1c),      // 24: case 0 -> b 0x0c
      0xd2800040, encodeB(-0x24),      // 2c: case 1 -> b 0x0c
      encodeB(-0x28),                  // 34: case 2/3 -> b 0x0c
      ARM64_RET,                       // 38: ret
    ]);
    assertArm64DualDecode(code);
    const roBytes = [
      ...le32(codeVa + 0x24 - roVa),
      ...le32(codeVa + 0x2c - roVa),
      ...le32(codeVa + 0x34 - roVa),
      ...le32(codeVa + 0x34 - roVa),
    ];
    const ctx: JumpTableContext = { codeVa, roRegions: [{ va: roVa, bytes: roBytes }], isPie: true };
    const res = verifyLeaf(code, LEAF_ARM64_PROFILE, null, null, null, "bytes", null, ctx);
    assert.equal(res.ok, true, `hoisted non-adjacent arm64 adrp+add must verify: ${res.code}: ${res.message}`);
    const ir = verifyLeafIr(code, LEAF_ARM64_PROFILE, null, null, ctx);
    assert.equal(ir.ok, true, `shadow IR must agree on hoisted arm64 adrp+add: ${ir.code}: ${ir.message}`);
    const dec = decodeArm64Leaf(code);
    assert.equal(dec.ok, true);
    if (dec.ok) {
      const elfCert = certifyJumpTablesSelfContained(dec.insns, code.length, LEAF_ARM64_PROFILE, ctx);
      assert.equal(elfCert.ok, true, elfCert.ok ? "" : `${elfCert.code}: ${elfCert.message}`);
    }
  }

  // 4. Negative AArch64: hoisted `adrp+add` base reg `x9` mutated on loop back-edge FAILS CLOSED.
  {
    const roVa = 0x400400;
    const badCode = arm64Words([
      encodeAdrp(9, -1),               // 00: adrp x9, 0x400000
      0xd2800000,                      // 04: movz x0, #0
      encodeAddImm64(9, 9, 0x400),     // 08: add x9, x9, #0x400
      encodeCbz64(1, 0x24),            // 0c: cbz x1, 0x30
      0xd1000421,                      // 10: sub x1, x1, #1
      0x92400022,                      // 14: and x2, x1, #1
      encodeLdrswReg64(3, 9, 2),       // 18: ldrsw x3, [x9, x2, lsl #2]
      encodeAddShifted64(3, 9, 3, 0, 0), // 1c: add x3, x9, x3
      0xd61f0060,                      // 20: br x3
      encodeAddImm64(9, 9, 4), encodeB(-0x1c), // 24: case 0 -> CORRUPTS x9; b 0x0c
      encodeB(-0x20),                  // 2c: case 1 -> b 0x0c
      ARM64_RET,                       // 30: ret
    ]);
    const roBytes = [...le32(codeVa + 0x24 - roVa), ...le32(codeVa + 0x2c - roVa)];
    const ctx: JumpTableContext = { codeVa, roRegions: [{ va: roVa, bytes: roBytes }], isPie: true };
    const res = verifyLeaf(badCode, LEAF_ARM64_PROFILE, null, null, null, "bytes", null, ctx);
    assert.equal(res.ok, false, "mutating hoisted arm64 base reg on back-edge must fail closed");
    assert.equal(res.code, "unproven-indirect-jump");
  }

  // 5. Negative x86-64: branch entering the middle of `[loadIndex + 1 .. jmpIndex]` STILL fails closed.
  {
    const disp = tableVa - (codeVa + 0x0d);
    const midTail = [
      0x48, 0x83, 0xfe, 0x02,          // 00: cmp rsi, 2
      0x73, 0x12,                      // 04: jae 0x18
      0x48, 0x8d, 0x0d, ...le32(disp), // 06: lea rcx, [rip + table] (end 0x0d)
      0x74, 0x04,                      // 0d: jz 0x13 (lands on `add rax, rcx`, bypassing load!)
      0x48, 0x63, 0x04, 0xb1,          // 0f: movsxd rax, [rcx + rsi*4]
      0x48, 0x01, 0xc8,                // 13: add rax, rcx
      0xff, 0xe0,                      // 16: jmp rax
      0x31, 0xc0, 0xc3,                // 18: default/case0
      0xb8, 0x01, 0x00, 0x00, 0x00, 0xc3, // 1b: case 1
    ];
    const roBytes = [...le32(codeVa + 0x18 - tableVa), ...le32(codeVa + 0x1b - tableVa)];
    const ctx: JumpTableContext = { codeVa, roRegions: [{ va: tableVa, bytes: roBytes }], isPie: true };
    const res = verifyLeaf(midTail, FUNC_V2_PROFILE, null, null, null, "bytes", null, ctx);
    assert.equal(res.ok, false, "branch entering dispatch tail between load and jmp must fail closed");
    assert.equal(res.code, "unproven-indirect-jump");
  }
});

test("AArch64 compact jump tables with `add Xd, Xn, Xm, lsl #2` (same-base and separate code `adr`) verify and reject invalid shifts/swaps/derefs", () => {
  const codeVa = 0x401000;
  const roVa = 0x400400;

  // 1. Positive: same-base `ldrsw` + `add x4, x3, x4, lsl #2` (signed 32-bit word offsets from tableVa)
  {
    const code = arm64Words([
      encodeCmpImm64(1, 4),                // 00: cmp x1, #4
      encodeBCond(ARM64_COND_HS, 0x18),    // 04: b.hs 0x1c (default)
      encodeAdrp(3, -1),                   // 08: adrp x3, 0x400000
      encodeAddImm64(3, 3, 0x400),         // 0c: add x3, x3, #0x400
      encodeLdrswReg64(4, 3, 1),           // 10: ldrsw x4, [x3, x1, lsl #2]
      encodeAddShifted64(4, 3, 4, 0, 2),   // 14: add x4, x3, x4, lsl #2
      0xd61f0080,                          // 18: br x4
      0xd2801fe0, ARM64_RET,               // 1c: default
      0xd2800140, ARM64_RET,               // 24: case 0
      0xd2800280, ARM64_RET,               // 2c: case 1
      0xd28003c0, ARM64_RET,               // 34: case 2
      0xd2800500, ARM64_RET,               // 3c: case 3
    ]);
    assertArm64DualDecode(code);
    const roBytes = [0x24, 0x2c, 0x34, 0x3c].flatMap((off) => le32((codeVa + off - roVa) >> 2));
    const ctx: JumpTableContext = { codeVa, roRegions: [{ va: roVa, bytes: roBytes }], isPie: true };
    const res = verifyLeaf(code, LEAF_ARM64_PROFILE, null, null, null, "bytes", null, ctx);
    assert.equal(res.ok, true, `same-base lsl #2 must verify: ${res.code}: ${res.message}`);
    assert.deepEqual(res.facts?.jumpTableTargets, [0x24, 0x2c, 0x34, 0x3c]);
    const ir = verifyLeafIr(code, LEAF_ARM64_PROFILE, null, null, ctx);
    assert.equal(ir.ok, true, `shadow IR must agree on lsl #2: ${ir.code}: ${ir.message}`);
    const dec = decodeArm64Leaf(code);
    assert.equal(dec.ok, true);
    if (dec.ok) {
      const elfCert = certifyJumpTablesSelfContained(dec.insns, code.length, LEAF_ARM64_PROFILE, ctx);
      assert.equal(elfCert.ok, true, elfCert.ok ? "" : `${elfCert.code}: ${elfCert.message}`);
    }
  }

  // 2. Positive: Clang-style compact `ldrb` table in `.rodata` + separate `adr x5, .Lbase` + `add x4, x5, x4, lsl #2`
  {
    const code = arm64Words([
      encodeCmpImm64(1, 4),                // 00: cmp x1, #4
      encodeBCond(ARM64_COND_HS, 0x1c),    // 04: b.hs 0x20 (default)
      encodeAdrp(3, -1),                   // 08: adrp x3, 0x400000
      encodeAddImm64(3, 3, 0x400),         // 0c: add x3, x3, #0x400
      encodeLdrbReg64(4, 3, 1),            // 10: ldrb w4, [x3, x1]
      encodeAdr(5, 0x14),                  // 14: adr x5, 0x28 (.Lbase = case 0!)
      encodeAddShifted64(4, 5, 4, 0, 2),   // 18: add x4, x5, x4, lsl #2
      0xd61f0080,                          // 1c: br x4
      0xd2801fe0, ARM64_RET,               // 20: default
      0xd2800140, ARM64_RET,               // 28: case 0 (word offset 0 from .Lbase)
      0xd2800280, ARM64_RET,               // 30: case 1 (word offset 2 from .Lbase)
      0xd28003c0, ARM64_RET,               // 38: case 2 (word offset 4 from .Lbase)
      0xd2800500, ARM64_RET,               // 40: case 3 (word offset 6 from .Lbase)
    ]);
    assertArm64DualDecode(code);
    const roBytes = [0, 2, 4, 6];
    const ctx: JumpTableContext = { codeVa, roRegions: [{ va: roVa, bytes: roBytes }], isPie: true };
    const res = verifyLeaf(code, LEAF_ARM64_PROFILE, null, null, null, "bytes", null, ctx);
    assert.equal(res.ok, true, `Clang ldrb + adr + lsl #2 must verify: ${res.code}: ${res.message}`);
    assert.deepEqual(res.facts?.jumpTableTargets, [0x28, 0x30, 0x38, 0x40]);
    const ir = verifyLeafIr(code, LEAF_ARM64_PROFILE, null, null, ctx);
    assert.equal(ir.ok, true, `shadow IR must agree on Clang ldrb + adr + lsl #2: ${ir.code}: ${ir.message}`);
  }

  // 3. Positive: Clang-style compact `ldrh` table in `.rodata` + separate `adr x5, .Lbase` + `add x4, x5, x4, lsl #2`
  {
    const code = arm64Words([
      encodeCmpImm64(1, 3),                // 00: cmp x1, #3
      encodeBCond(ARM64_COND_HS, 0x1c),    // 04: b.hs 0x20
      encodeAdrp(3, -1),                   // 08
      encodeAddImm64(3, 3, 0x400),         // 0c
      encodeLdrhReg64(4, 3, 1),            // 10: ldrh w4, [x3, x1, lsl #1]
      encodeAdr(5, 0x14),                  // 14: adr x5, 0x28
      encodeAddShifted64(4, 5, 4, 0, 2),   // 18: add x4, x5, x4, lsl #2
      0xd61f0080,                          // 1c: br x4
      0xd2801fe0, ARM64_RET,               // 20: default
      0xd2800140, ARM64_RET,               // 28: case 0
      0xd2800280, ARM64_RET,               // 30: case 1
      0xd28003c0, ARM64_RET,               // 38: case 2
    ]);
    const roBytes = [...le16(0), ...le16(2), ...le16(4)];
    const ctx: JumpTableContext = { codeVa, roRegions: [{ va: roVa, bytes: roBytes }], isPie: true };
    const res = verifyLeaf(code, LEAF_ARM64_PROFILE, null, null, null, "bytes", null, ctx);
    assert.equal(res.ok, true, `ldrh + adr + lsl #2 must verify: ${res.code}: ${res.message}`);
  }

  // 4. Negative: invalid shift (`lsl #3`, `lsl #1`, `lsr #2`) FAILS CLOSED.
  for (const [shiftKind, shiftAmt] of [
    [0, 1],
    [0, 3],
    [1, 2],
  ] as const) {
    const badCode = arm64Words([
      encodeCmpImm64(1, 2),
      encodeBCond(ARM64_COND_HS, 0x1c),
      encodeAdrp(3, -1),
      encodeAddImm64(3, 3, 0x400),
      encodeLdrswReg64(4, 3, 1),
      encodeAddShifted64(4, 3, 4, shiftKind, shiftAmt),
      0xd61f0080,
      0xd503201f,
      0xd2801fe0, ARM64_RET,
      0xd2800140, ARM64_RET,
    ]);
    const roBytes = [...le32(0), ...le32(0)];
    const ctx: JumpTableContext = { codeVa, roRegions: [{ va: roVa, bytes: roBytes }], isPie: true };
    const res = verifyLeaf(badCode, LEAF_ARM64_PROFILE, null, null, null, "bytes", null, ctx);
    assert.equal(res.ok, false, `shift (${shiftKind}, #${shiftAmt}) must fail closed`);
    assert.equal(res.code, "unproven-indirect-jump");
  }

  // 5. Negative: swapped operands (`add x4, x4, x3, lsl #2`, shifting base instead of offset!) FAILS CLOSED.
  {
    const badSwap = arm64Words([
      encodeCmpImm64(1, 2),
      encodeBCond(ARM64_COND_HS, 0x1c),
      encodeAdrp(3, -1),
      encodeAddImm64(3, 3, 0x400),
      encodeLdrswReg64(4, 3, 1),
      encodeAddShifted64(4, 4, 3, 0, 2),   // WRONG: Rn=x4 (off), Rm=x3 (base) << 2!
      0xd61f0080,
      0xd503201f,
      0xd2801fe0, ARM64_RET,
      0xd2800140, ARM64_RET,
    ]);
    const roBytes = [...le32((codeVa + 0x28 - roVa) >> 2), ...le32((codeVa + 0x28 - roVa) >> 2)];
    const ctx: JumpTableContext = { codeVa, roRegions: [{ va: roVa, bytes: roBytes }], isPie: true };
    const res = verifyLeaf(badSwap, LEAF_ARM64_PROFILE, null, null, null, "bytes", null, ctx);
    assert.equal(res.ok, false, "swapped add xT, xOff, xBase, lsl #2 must fail closed");
    assert.equal(res.code, "unproven-indirect-jump");
  }

  // 6. Negative: dereferencing separate code-label `adr x5, .Lbase` via `ldr w0, [x5]` FAILS CLOSED.
  {
    const badDeref = arm64Words([
      encodeCmpImm64(1, 2),                // 00
      encodeBCond(ARM64_COND_HS, 0x1c),    // 04: b.hs 0x20
      encodeAdrp(3, -1),                   // 08
      encodeAddImm64(3, 3, 0x400),         // 0c
      encodeLdrbReg64(4, 3, 1),            // 10
      encodeAdr(5, 0x14),                  // 14: adr x5, 0x28
      encodeAddShifted64(4, 5, 4, 0, 2),   // 18
      0xd61f0080,                          // 1c: br x4
      0xd2801fe0, ARM64_RET,               // 20: default
      encodeLdrU32Imm(0, 5, 0), ARM64_RET, // 28: case 0 -> ILLEGAL LOAD FROM CODE POINTER x5!
      0xd2800280, ARM64_RET,               // 30: case 1
    ]);
    const roBytes = [0, 2];
    const ctx: JumpTableContext = { codeVa, roRegions: [{ va: roVa, bytes: roBytes }], isPie: true };
    const res = verifyLeaf(badDeref, LEAF_ARM64_PROFILE, null, null, null, "bytes", null, ctx);
    assert.equal(res.ok, false, "dereferencing separate code-label adr pointer must fail closed");
    assert.equal(res.code, "illegal-memory-access");
  }

  // 7. Negative: out-of-range scaled entry (`entry * 4` leaves routine) FAILS CLOSED with `edge-out-of-range`.
  {
    const code = arm64Words([
      encodeCmpImm64(1, 2),
      encodeBCond(ARM64_COND_HS, 0x20),
      encodeAdrp(3, -1),
      encodeAddImm64(3, 3, 0x400),
      encodeLdrbReg64(4, 3, 1),
      encodeAdr(5, 0x18),
      encodeAddShifted64(4, 5, 4, 0, 2),
      0xd61f0080,
      0xd503201f,
      0xd2801fe0, ARM64_RET,
      0xd2800140, ARM64_RET,
    ]);
    const roBytes = [0, 250]; // 250 * 4 = 1000 bytes past .Lbase -> OOB!
    const ctx: JumpTableContext = { codeVa, roRegions: [{ va: roVa, bytes: roBytes }], isPie: true };
    const res = verifyLeaf(code, LEAF_ARM64_PROFILE, null, null, null, "bytes", null, ctx);
    assert.equal(res.ok, false, "OOB lsl #2 entry must fail closed");
    assert.equal(res.code, "edge-out-of-range");
  }
});

test("jb/jbe, b.lo/b.ls, shr/lsr, and ubfx bounds verify on x86-64 and AArch64 while signed/partial/unguarded variants fail closed", () => {
  const codeVa = 0x401000;
  const tableVa = 0x402000;
  const roVaArm = 0x400400;

  // 1. Positive x86-64: `cmp rsi, 4; jb .dispatch; <default>; .dispatch: <table load>`
  {
    // 00: 48 83 fe 04          cmp rsi, 4
    // 04: 72 06                jb 0x0c (.dispatch)
    // 06: b8 ff 00 00 00 c3    mov eax, 0xff; ret
    // 0c: 48 8d 0d <disp32>    lea rcx, [rip + table]
    // 13: 48 63 04 b1          movsxd rax, [rcx + rsi*4]
    // 17: 48 01 c8             add rax, rcx
    // 1a: ff e0                jmp rax
    // 1c..33: 4 cases
    const disp = tableVa - (codeVa + 0x13);
    const code = [
      0x48, 0x83, 0xfe, 0x04,
      0x72, 0x06,
      0xb8, 0xff, 0x00, 0x00, 0x00, 0xc3,
      0x48, 0x8d, 0x0d, ...le32(disp),
      0x48, 0x63, 0x04, 0xb1,
      0x48, 0x01, 0xc8,
      0xff, 0xe0,
      0xb8, 0x01, 0x00, 0x00, 0x00, 0xc3, // 1c
      0xb8, 0x02, 0x00, 0x00, 0x00, 0xc3, // 22
      0xb8, 0x03, 0x00, 0x00, 0x00, 0xc3, // 28
      0xb8, 0x04, 0x00, 0x00, 0x00, 0xc3, // 2e
    ];
    assertX64DualDecode(code);
    const roBytes = [0x1c, 0x22, 0x28, 0x2e].flatMap((off) => le32(codeVa + off - tableVa));
    const ctx: JumpTableContext = { codeVa, roRegions: [{ va: tableVa, bytes: roBytes }], isPie: true };
    const res = verifyLeaf(code, FUNC_V2_PROFILE, null, null, null, "bytes", null, ctx);
    assert.equal(res.ok, true, `x64 jb guard must verify: ${res.code}: ${res.message}`);
    const ir = verifyLeafIr(code, FUNC_V2_PROFILE, null, null, ctx);
    assert.equal(ir.ok, true, `shadow IR must agree on x64 jb guard: ${ir.code}: ${ir.message}`);
    const dec = decodeLeaf(code);
    if (dec.ok) {
      const elfCert = certifyJumpTablesSelfContained(dec.insns, code.length, FUNC_V2_PROFILE, ctx);
      assert.equal(elfCert.ok, true, elfCert.ok ? "" : `${elfCert.code}: ${elfCert.message}`);
    }
  }

  // 2. Negative x86-64: `jb .dispatch` with unguarded fallthrough (no `ret` in default!) FAILS CLOSED.
  {
    const disp = tableVa - (codeVa + 0x12);
    const badCode = [
      0x48, 0x83, 0xfe, 0x04,
      0x72, 0x05,                      // jb 0x0b
      0xb8, 0xff, 0x00, 0x00, 0x00,    // NO RET -> falls through to 0x0b with rsi >= 4!
      0x48, 0x8d, 0x0d, ...le32(disp), // 0b
      0x48, 0x63, 0x04, 0xb1,          // 12
      0x48, 0x01, 0xc8,
      0xff, 0xe0,
      0xb8, 0x01, 0x00, 0x00, 0x00, 0xc3, // 1b
      0xb8, 0x02, 0x00, 0x00, 0x00, 0xc3, // 21
      0xb8, 0x03, 0x00, 0x00, 0x00, 0xc3, // 27
      0xb8, 0x04, 0x00, 0x00, 0x00, 0xc3, // 2d
    ];
    const roBytes = [0x1b, 0x21, 0x27, 0x2d].flatMap((off) => le32(codeVa + off - tableVa));
    const ctx: JumpTableContext = { codeVa, roRegions: [{ va: tableVa, bytes: roBytes }], isPie: true };
    const res = verifyLeaf(badCode, FUNC_V2_PROFILE, null, null, null, "bytes", null, ctx);
    assert.equal(res.ok, false, "jb with unguarded fallthrough must fail closed");
    assert.equal(res.code, "jump-table-unbounded");
  }

  // 3. Negative x86-64: signed `jl` (0x7c) instead of unsigned `jb` (0x72) FAILS CLOSED.
  {
    const disp = tableVa - (codeVa + 0x13);
    const badSigned = [
      0x48, 0x83, 0xfe, 0x04,
      0x7c, 0x06,                      // jl 0x0c (SIGNED!)
      0xb8, 0xff, 0x00, 0x00, 0x00, 0xc3,
      0x48, 0x8d, 0x0d, ...le32(disp),
      0x48, 0x63, 0x04, 0xb1,
      0x48, 0x01, 0xc8,
      0xff, 0xe0,
      0xb8, 0x01, 0x00, 0x00, 0x00, 0xc3,
      0xb8, 0x02, 0x00, 0x00, 0x00, 0xc3,
      0xb8, 0x03, 0x00, 0x00, 0x00, 0xc3,
      0xb8, 0x04, 0x00, 0x00, 0x00, 0xc3,
    ];
    const roBytes = [0x1c, 0x22, 0x28, 0x2e].flatMap((off) => le32(codeVa + off - tableVa));
    const ctx: JumpTableContext = { codeVa, roRegions: [{ va: tableVa, bytes: roBytes }], isPie: true };
    const res = verifyLeaf(badSigned, FUNC_V2_PROFILE, null, null, null, "bytes", null, ctx);
    assert.equal(res.ok, false, "signed jl must fail closed");
    assert.equal(res.code, "jump-table-unbounded");
  }

  // 4. Positive AArch64: `cmp x1, #4; b.lo .dispatch` and `cmp x1, #3; b.ls .dispatch`
  for (const [cond, imm] of [
    [ARM64_COND_LO, 4],
    [ARM64_COND_LS, 3],
  ] as const) {
    const code = arm64Words([
      encodeCmpImm64(1, imm),          // 00: cmp x1, #imm
      encodeBCond(cond, 0x0c),         // 04: b.lo/b.ls 0x10 (.dispatch)
      0xd2801fe0, ARM64_RET,           // 08: default
      encodeAdrp(3, -1),               // 10: .dispatch
      encodeAddImm64(3, 3, 0x400),     // 14
      encodeLdrswReg64(4, 3, 1),       // 18
      encodeAddShifted64(4, 3, 4, 0, 0), // 1c
      0xd61f0080,                      // 20: br x4
      0xd2800020, ARM64_RET,           // 24: case 0
      0xd2800040, ARM64_RET,           // 2c: case 1
      0xd2800060, ARM64_RET,           // 34: case 2
      0xd2800080, ARM64_RET,           // 3c: case 3
    ]);
    assertArm64DualDecode(code);
    const roBytes = [0x24, 0x2c, 0x34, 0x3c].flatMap((off) => le32(codeVa + off - roVaArm));
    const ctx: JumpTableContext = { codeVa, roRegions: [{ va: roVaArm, bytes: roBytes }], isPie: true };
    const res = verifyLeaf(code, LEAF_ARM64_PROFILE, null, null, null, "bytes", null, ctx);
    assert.equal(res.ok, true, `arm64 cond=${cond} must verify: ${res.code}: ${res.message}`);
    const ir = verifyLeafIr(code, LEAF_ARM64_PROFILE, null, null, ctx);
    assert.equal(ir.ok, true, `shadow IR must agree on arm64 cond=${cond}: ${ir.code}: ${ir.message}`);
  }

  // 5. Negative AArch64: signed `b.lt` FAILS CLOSED.
  {
    const badSigned = arm64Words([
      encodeCmpImm64(1, 4),
      encodeBCond(ARM64_COND_LT, 0x0c), // SIGNED b.lt!
      0xd2801fe0, ARM64_RET,
      encodeAdrp(3, -1),
      encodeAddImm64(3, 3, 0x400),
      encodeLdrswReg64(4, 3, 1),
      encodeAddShifted64(4, 3, 4, 0, 0),
      0xd61f0080,
      0xd2800020, ARM64_RET,
      0xd2800040, ARM64_RET,
      0xd2800060, ARM64_RET,
      0xd2800080, ARM64_RET,
    ]);
    const roBytes = [0x24, 0x2c, 0x34, 0x3c].flatMap((off) => le32(codeVa + off - roVaArm));
    const ctx: JumpTableContext = { codeVa, roRegions: [{ va: roVaArm, bytes: roBytes }], isPie: true };
    const res = verifyLeaf(badSigned, LEAF_ARM64_PROFILE, null, null, null, "bytes", null, ctx);
    assert.equal(res.ok, false, "signed b.lt must fail closed");
    assert.equal(res.code, "jump-table-unbounded");
  }

  // 6. Positive x86-64: `shr eax, 30` (32-bit -> 0..3) and `shr rax, 62` (64-bit -> 0..3)
  for (const shiftBytes of [
    [0xc1, 0xe8, 0x1e],       // shr eax, 30 (3 bytes)
    [0x48, 0xc1, 0xe8, 0x3e], // shr rax, 62 (4 bytes)
  ] as const) {
    const leaEndOff = shiftBytes.length + 7;
    const disp = tableVa - (codeVa + leaEndOff);
    const caseBase = leaEndOff + 4 + 3 + 2;
    const code = [
      ...shiftBytes,
      0x48, 0x8d, 0x0d, ...le32(disp), // lea rcx, [rip + table]
      0x48, 0x63, 0x04, 0x81,          // movsxd rax, [rcx + rax*4]
      0x48, 0x01, 0xc8,                // add rax, rcx
      0xff, 0xe0,                      // jmp rax
      0xb8, 0x01, 0x00, 0x00, 0x00, 0xc3,
      0xb8, 0x02, 0x00, 0x00, 0x00, 0xc3,
      0xb8, 0x03, 0x00, 0x00, 0x00, 0xc3,
      0xb8, 0x04, 0x00, 0x00, 0x00, 0xc3,
    ];
    assertX64DualDecode(code);
    const roBytes = [0, 6, 12, 18].flatMap((d) => le32(codeVa + caseBase + d - tableVa));
    const ctx: JumpTableContext = { codeVa, roRegions: [{ va: tableVa, bytes: roBytes }], isPie: true };
    const res = verifyLeaf(code, FUNC_V2_PROFILE, null, null, null, "bytes", null, ctx);
    assert.equal(res.ok, true, `x64 shr bound must verify: ${res.code}: ${res.message}`);
    const ir = verifyLeafIr(code, FUNC_V2_PROFILE, null, null, ctx);
    assert.equal(ir.ok, true, `shadow IR must agree on x64 shr bound: ${ir.code}: ${ir.message}`);
  }

  // 7. Negative x86-64: arithmetic `sar eax, 30` and partial-width `shr ax, 14` FAIL CLOSED.
  for (const badShift of [
    [0xc1, 0xf8, 0x1e],       // sar eax, 30 (signed!)
    [0x66, 0xc1, 0xe8, 0x0e], // shr ax, 14 (16-bit partial width!)
  ] as const) {
    const leaEndOff = badShift.length + 7;
    const disp = tableVa - (codeVa + leaEndOff);
    const caseBase = leaEndOff + 9;
    const code = [
      ...badShift,
      0x48, 0x8d, 0x0d, ...le32(disp),
      0x48, 0x63, 0x04, 0x81,
      0x48, 0x01, 0xc8,
      0xff, 0xe0,
      0xb8, 0x01, 0x00, 0x00, 0x00, 0xc3,
      0xb8, 0x02, 0x00, 0x00, 0x00, 0xc3,
      0xb8, 0x03, 0x00, 0x00, 0x00, 0xc3,
      0xb8, 0x04, 0x00, 0x00, 0x00, 0xc3,
    ];
    const roBytes = [0, 6, 12, 18].flatMap((d) => le32(codeVa + caseBase + d - tableVa));
    const ctx: JumpTableContext = { codeVa, roRegions: [{ va: tableVa, bytes: roBytes }], isPie: true };
    const res = verifyLeaf(code, FUNC_V2_PROFILE, null, null, null, "bytes", null, ctx);
    assert.equal(res.ok, false, "sar / partial-width shr must fail closed");
    assert.equal(res.code, "jump-table-unbounded");
  }

  // 8. Positive AArch64: `lsr w1, w1, #30`, `lsr x1, x1, #62`, and `ubfx x1, x1, #4, #2`
  for (const boundWord of [
    encodeLsrImm(1, 1, 30, false),
    encodeLsrImm(1, 1, 62, true),
    encodeUbfx64(1, 1, 4, 2),
  ] as const) {
    const code = arm64Words([
      boundWord,                       // 00: index bound -> 0..3
      encodeAdrp(3, -1),               // 04
      encodeAddImm64(3, 3, 0x400),     // 08
      encodeLdrswReg64(4, 3, 1),       // 0c
      encodeAddShifted64(4, 3, 4, 0, 0), // 10
      0xd61f0080,                      // 14: br x4
      0xd2800020, ARM64_RET,           // 18: case 0
      0xd2800040, ARM64_RET,           // 20: case 1
      0xd2800060, ARM64_RET,           // 28: case 2
      0xd2800080, ARM64_RET,           // 30: case 3
    ]);
    assertArm64DualDecode(code);
    const roBytes = [0x18, 0x20, 0x28, 0x30].flatMap((off) => le32(codeVa + off - roVaArm));
    const ctx: JumpTableContext = { codeVa, roRegions: [{ va: roVaArm, bytes: roBytes }], isPie: true };
    const res = verifyLeaf(code, LEAF_ARM64_PROFILE, null, null, null, "bytes", null, ctx);
    assert.equal(res.ok, true, `arm64 lsr/ubfx bound must verify: ${res.code}: ${res.message}`);
    const ir = verifyLeafIr(code, LEAF_ARM64_PROFILE, null, null, ctx);
    assert.equal(ir.ok, true, `shadow IR must agree on arm64 lsr/ubfx bound: ${ir.code}: ${ir.message}`);
  }

  // 9. Negative AArch64: signed `sbfx` and oversized `ubfx` (14 bits = 16384 > 8192) FAIL CLOSED.
  for (const badWord of [
    encodeSbfx64(1, 1, 4, 2),
    encodeUbfx64(1, 1, 0, 14),
  ] as const) {
    const code = arm64Words([
      badWord,
      encodeAdrp(3, -1),
      encodeAddImm64(3, 3, 0x400),
      encodeLdrswReg64(4, 3, 1),
      encodeAddShifted64(4, 3, 4, 0, 0),
      0xd61f0080,
      0xd2800020, ARM64_RET,
    ]);
    const roBytes = [...le32(codeVa + 0x18 - roVaArm)];
    const ctx: JumpTableContext = { codeVa, roRegions: [{ va: roVaArm, bytes: roBytes }], isPie: true };
    const res = verifyLeaf(code, LEAF_ARM64_PROFILE, null, null, null, "bytes", null, ctx);
    assert.equal(res.ok, false, "sbfx / oversized ubfx must fail closed");
    assert.equal(res.code, "jump-table-unbounded");
  }
});

test("MAX_JUMP_TABLE_ENTRIES is 8192: 2048-entry table verifies on x86-64 and AArch64 while 8193-entry table fails closed", () => {
  assert.equal(MAX_JUMP_TABLE_ENTRIES, 8192);
  const codeVa = 0x401000;
  const tableVa = 0x402000;
  const roVaArm = 0x400400;

  // Positive x86-64: 2048-entry table (`and esi, 2047`, > old 1024 cap)
  {
    const disp = tableVa - (codeVa + 0x0d);
    const code = [
      0x81, 0xe6, ...le32(2047),       // 00: and esi, 2047 (6 bytes)
      0x48, 0x8d, 0x0d, ...le32(disp), // 06: lea rcx, [rip + table] (7 bytes -> end 0x0d)
      0x48, 0x63, 0x04, 0xb1,          // 0d: movsxd rax, [rcx + rsi*4]
      0x48, 0x01, 0xc8,                // 11: add rax, rcx
      0xff, 0xe0,                      // 14: jmp rax
      0xb8, 0x01, 0x00, 0x00, 0x00, 0xc3, // 16: case A
      0xb8, 0x02, 0x00, 0x00, 0x00, 0xc3, // 1c: case B
    ];
    const roBytes = new Uint8Array(2048 * 4);
    const relA = (codeVa + 0x16 - tableVa) | 0;
    const relB = (codeVa + 0x1c - tableVa) | 0;
    for (let k = 0; k < 2048; k++) {
      const v = (k & 1) === 0 ? relA : relB;
      roBytes[k * 4] = v & 0xff;
      roBytes[k * 4 + 1] = (v >>> 8) & 0xff;
      roBytes[k * 4 + 2] = (v >>> 16) & 0xff;
      roBytes[k * 4 + 3] = (v >>> 24) & 0xff;
    }
    const ctx: JumpTableContext = { codeVa, roRegions: [{ va: tableVa, bytes: roBytes }], isPie: true };
    const res = verifyLeaf(code, FUNC_V2_PROFILE, null, null, null, "bytes", null, ctx);
    assert.equal(res.ok, true, `2048-entry x64 jump table must verify: ${res.code}: ${res.message}`);
  }

  // Negative x86-64: 8193-entry table (`cmp rsi, 8193; jae`) FAILS CLOSED.
  {
    const disp = tableVa - (codeVa + 0x10);
    const code = [
      0x48, 0x81, 0xfe, ...le32(8193), // 00: cmp rsi, 8193 (7 bytes)
      0x73, 0x10,                      // 07: jae 0x19
      0x48, 0x8d, 0x0d, ...le32(disp), // 09: lea rcx, [rip + table] (end 0x10)
      0x48, 0x63, 0x04, 0xb1,          // 10
      0x48, 0x01, 0xc8,                // 14
      0xff, 0xe0,                      // 17
      0x31, 0xc0, 0xc3,                // 19: default/case
    ];
    const roBytes = new Uint8Array(8193 * 4);
    const ctx: JumpTableContext = { codeVa, roRegions: [{ va: tableVa, bytes: roBytes }], isPie: true };
    const res = verifyLeaf(code, FUNC_V2_PROFILE, null, null, null, "bytes", null, ctx);
    assert.equal(res.ok, false, "8193-entry x64 table must fail closed");
    assert.equal(res.code, "jump-table-unbounded");
  }

  // Positive AArch64: 2048-entry table (`ubfx x1, x1, #0, #11` -> 0..2047)
  {
    const code = arm64Words([
      encodeUbfx64(1, 1, 0, 11),       // 00: ubfx x1, x1, #0, #11 (0..2047)
      encodeAdrp(3, -1),               // 04
      encodeAddImm64(3, 3, 0x400),     // 08
      encodeLdrswReg64(4, 3, 1),       // 0c
      encodeAddShifted64(4, 3, 4, 0, 0), // 10
      0xd61f0080,                      // 14: br x4
      0xd2800020, ARM64_RET,           // 18: case A
      0xd2800040, ARM64_RET,           // 20: case B
    ]);
    const roBytes = new Uint8Array(2048 * 4);
    const relA = (codeVa + 0x18 - roVaArm) | 0;
    const relB = (codeVa + 0x20 - roVaArm) | 0;
    for (let k = 0; k < 2048; k++) {
      const v = (k & 1) === 0 ? relA : relB;
      roBytes[k * 4] = v & 0xff;
      roBytes[k * 4 + 1] = (v >>> 8) & 0xff;
      roBytes[k * 4 + 2] = (v >>> 16) & 0xff;
      roBytes[k * 4 + 3] = (v >>> 24) & 0xff;
    }
    const ctx: JumpTableContext = { codeVa, roRegions: [{ va: roVaArm, bytes: roBytes }], isPie: true };
    const res = verifyLeaf(code, LEAF_ARM64_PROFILE, null, null, null, "bytes", null, ctx);
    assert.equal(res.ok, true, `2048-entry arm64 jump table must verify: ${res.code}: ${res.message}`);
  }
});

test("standalone ARM64 (and x86-64) contract.rodata synthesis and non-adjacent adrp+add verify and fail closed on OOB/writes/br/bypass", () => {
  // 1. Positive ARM64: standalone `adr` reading `contract.rodata` (NO JumpTableContext!)
  {
    // 3 instructions = 12 bytes -> align 16 -> rodata starts at offset 16 (0x10), 32 bytes [0x10, 0x30)
    const code = arm64Words([
      encodeAdr(0, 0x10),         // 00: adr x0, #0x10 (-> rodata base 0x10)
      encodeLdrU32Imm(0, 0, 0),   // 04: ldr w0, [x0]
      ARM64_RET,                  // 08: ret
    ]);
    assertArm64DualDecode(code);
    const contract = makeStandaloneContract("linux-aarch64", code, { bytes: 32, align: 16 });
    const res = verifyLeaf(code, LEAF_ARM64_PROFILE, null, contract);
    assert.equal(res.ok, true, `standalone arm64 adr contract.rodata must verify: ${res.code}: ${res.message}`);
    const ir = verifyLeafIr(code, LEAF_ARM64_PROFILE, null, contract);
    assert.equal(ir.ok, true, `shadow IR must agree on standalone arm64 adr: ${ir.code}: ${ir.message}`);
  }

  // 2. Positive ARM64: standalone non-adjacent `adrp` + intervening insn + `add x2, x0, #lo12` (different dst!)
  {
    // 5 instructions = 20 bytes -> align 16 -> rodata starts at offset 32 (0x20), 32 bytes [0x20, 0x40)
    const code = arm64Words([
      encodeAdrp(0, 0),           // 00: adrp x0, #0 (page base 0x0, offset -0x20 from rodata)
      0xd2800001,                 // 04: movz x1, #0 (intervening!)
      encodeAddImm64(2, 0, 0x20), // 08: add x2, x0, #0x20 (different dst reg -> offset 0!)
      encodeLdrU32Imm(0, 2, 4),   // 0c: ldr w0, [x2, #4] (in-bounds [4, 8) <= 32)
      ARM64_RET,                  // 10: ret
    ]);
    assertArm64DualDecode(code);
    const contract = makeStandaloneContract("linux-aarch64", code, { bytes: 32, align: 16 });
    const res = verifyLeaf(code, LEAF_ARM64_PROFILE, null, contract);
    assert.equal(res.ok, true, `standalone arm64 non-adjacent adrp+add must verify: ${res.code}: ${res.message}`);
    const ir = verifyLeafIr(code, LEAF_ARM64_PROFILE, null, contract);
    assert.equal(ir.ok, true, `shadow IR must agree on standalone arm64 non-adjacent adrp+add: ${ir.code}: ${ir.message}`);
  }

  // 3. Positive x86-64 parity: standalone `lea rcx, [rip + disp]; mov eax, [rcx + 4]; ret` with `contract.rodata`
  {
    // 00: 48 8d 0d <disp32>  (7 bytes)
    // 07: 8b 41 04           (3 bytes)
    // 0a: c3                 (1 byte) -> total 11 bytes -> align 16 -> rodata at 0x10
    const disp = 0x10 - 0x07;
    const code = [
      0x48, 0x8d, 0x0d, ...le32(disp),
      0x8b, 0x41, 0x04,
      0xc3,
    ];
    assertX64DualDecode(code);
    const contract = makeStandaloneContract("linux-x86_64", code, { bytes: 32, align: 16 });
    const res = verifyLeaf(code, FUNC_V2_PROFILE, null, contract);
    assert.equal(res.ok, true, `standalone x64 lea contract.rodata must verify: ${res.code}: ${res.message}`);
    const ir = verifyLeafIr(code, FUNC_V2_PROFILE, null, contract);
    assert.equal(ir.ok, true, `shadow IR must agree on standalone x64 lea: ${ir.code}: ${ir.message}`);
  }

  // 4. Negative ARM64: standalone `adrp` dereference with `offLo < 0` (before `rodata` start) FAILS CLOSED.
  {
    const code = arm64Words([
      encodeAdrp(0, 0),           // 00: offset -0x10 from rodata start 0x10
      encodeLdrU32Imm(0, 0, 0),   // 04: offset -0x10 < 0!
      ARM64_RET,
    ]);
    const contract = makeStandaloneContract("linux-aarch64", code, { bytes: 32, align: 16 });
    const res = verifyLeaf(code, LEAF_ARM64_PROFILE, null, contract);
    assert.equal(res.ok, false, "adrp dereference below rodata start must fail closed");
    assert.equal(res.code, "illegal-memory-access");
    const ir = verifyLeafIr(code, LEAF_ARM64_PROFILE, null, contract);
    assert.equal(ir.ok, false);
    assert.equal(ir.code, "illegal-memory-access");
  }

  // 5. Negative ARM64: standalone `contract.rodata` OOB read past `bytes` FAILS CLOSED.
  {
    const code = arm64Words([
      encodeAdr(0, 0x10),
      encodeLdrU32Imm(0, 0, 32),  // reads [32, 36) past 32-byte rodata!
      ARM64_RET,
    ]);
    const contract = makeStandaloneContract("linux-aarch64", code, { bytes: 32, align: 16 });
    const res = verifyLeaf(code, LEAF_ARM64_PROFILE, null, contract);
    assert.equal(res.ok, false, "OOB standalone contract.rodata read must fail closed");
    assert.equal(res.code, "illegal-memory-access");
  }

  // 6. Negative ARM64: standalone `contract.rodata` store FAILS CLOSED.
  {
    const code = arm64Words([
      encodeAdr(0, 0x10),
      encodeStrU32Imm(1, 0, 0),   // write to read-only!
      ARM64_RET,
    ]);
    const contract = makeStandaloneContract("linux-aarch64", code, { bytes: 32, align: 16 });
    const res = verifyLeaf(code, LEAF_ARM64_PROFILE, null, contract);
    assert.equal(res.ok, false, "write to standalone contract.rodata must fail closed");
    assert.equal(res.code, "illegal-memory-access");
  }

  // 7. Negative ARM64: standalone `contract.rodata` `adr` pointing into code before rodata FAILS CLOSED.
  {
    const code = arm64Words([
      encodeAdr(0, 4),            // points into code at offset 4 < 0x10!
      encodeLdrU32Imm(0, 0, 0),
      ARM64_RET,
    ]);
    const contract = makeStandaloneContract("linux-aarch64", code, { bytes: 32, align: 16 });
    const res = verifyLeaf(code, LEAF_ARM64_PROFILE, null, contract);
    assert.equal(res.ok, false, "adr pointing into code must fail closed");
    assert.equal(res.code, "opcode-not-allowed");
  }

  // 8. Negative ARM64: `contract.rodata` MUST NOT authorize indirect `br` (no immutable table bytes!).
  {
    const code = arm64Words([
      encodeAdr(0, 0x10),
      0xd61f0000,                 // br x0
      ARM64_RET,
    ]);
    const contract = makeStandaloneContract("linux-aarch64", code, { bytes: 32, align: 16 });
    const res = verifyLeaf(code, LEAF_ARM64_PROFILE, null, contract);
    assert.equal(res.ok, false, "contract.rodata must never authorize br without real JumpTableContext");
    assert.equal(res.code, "opcode-not-allowed");
    const ir = verifyLeafIr(code, LEAF_ARM64_PROFILE, null, contract);
    assert.equal(ir.ok, false);
    assert.equal(ir.code, "opcode-not-allowed");
  }

  // 9. Negative ARM64: `contract.rodata === null` refuses `adr` immediately.
  {
    const code = arm64Words([
      encodeAdr(0, 0x10),
      ARM64_RET,
    ]);
    const contract = makeStandaloneContract("linux-aarch64", code, null);
    const res = verifyLeaf(code, LEAF_ARM64_PROFILE, null, contract);
    assert.equal(res.ok, false, "adr without contract.rodata or JumpTableContext must fail closed");
    assert.equal(res.code, "opcode-not-allowed");
  }

  // 10. Negative ARM64: branch jumping onto non-adjacent `add #lo12` bypassing `adrp` FAILS CLOSED.
  {
    // 6 insns = 24 bytes -> align 16 -> rodata at 0x20
    const code = arm64Words([
      encodeCbz64(1, 0x0c),       // 00: cbz x1, 0x0c (jumps onto `add`, skipping `adrp`!)
      encodeAdrp(0, 0),           // 04: adrp x0, #0
      0xd2800002,                 // 08: movz x2, #0
      encodeAddImm64(0, 0, 0x20), // 0c: add x0, x0, #0x20
      encodeLdrU32Imm(0, 0, 0),   // 10: ldr w0, [x0]
      ARM64_RET,                  // 14: ret
    ]);
    const contract = makeStandaloneContract("linux-aarch64", code, { bytes: 32, align: 16 });
    const res = verifyLeaf(code, LEAF_ARM64_PROFILE, null, contract);
    assert.equal(res.ok, false, "bypassing adrp to non-adjacent add must fail closed");
    assert.equal(res.code, "illegal-memory-access");
  }
});
