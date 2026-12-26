import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { AARCH64_ARCH, DEFAULT_ARCH } from "../src/arch/descriptor.ts";
import type { RoutineContract } from "../src/catalog/schema.ts";
import { PROJECT_SCHEMA } from "../src/project/project.ts";
import { certifyJumpTablesSelfContained } from "../src/verify/bounds.ts";
import {
  ENVELOPE_BYTES,
  ENVELOPE_SHA256,
  verifyElf,
  type AuthoredRange,
} from "../src/verify/elf.ts";
import { syscallPolicy, type SyscallSpan } from "../src/verify/syscalls.ts";
import { verifyLeaf, verifyLeafWithStates } from "../src/verify/index.ts";
import { verifyProject } from "../src/verify/project-verify.ts";
import { verifyLeafIr } from "../src/verify/shadow-ir.ts";
import { LEAF_ARM64_PROFILE, NEON_ARM64_PROFILE } from "../src/verify/isa-arm64.ts";
import { FUNC_V2_PROFILE, LEAF_PROFILE } from "../src/verify/isa-profile.ts";
import type { CallContext } from "../src/verify/calls.ts";
import { extractElfRoRegions, type JumpTableContext } from "../src/verify/jump-tables.ts";
import { crossCheckArm64 } from "../src/verify/cross-check-arm64.ts";
import { crossCheck } from "../src/verify/cross-check.ts";
import { decodeArm64Leaf } from "../src/verify/decode-arm64.ts";
import { decodeLeaf } from "../src/verify/decode-x64.ts";
import { openEvaluatorKey } from "../src/receipt/key.ts";
import {
  RECEIPT_SCHEMA,
  digestBytes,
  digestText,
  sealReceipt,
  type Receipt,
} from "../src/receipt/receipt.ts";
import { commitRevision } from "../src/store/store.ts";
import { runCli } from "./harness.ts";

function le32(v: number): number[] {
  return [v & 0xff, (v >>> 8) & 0xff, (v >>> 16) & 0xff, (v >>> 24) & 0xff];
}

function le64(v: number): number[] {
  const lo = v >>> 0;
  const hi = Math.floor(v / 4294967296) >>> 0;
  return [...le32(lo), ...le32(hi)];
}

function toHex(bytes: readonly number[]): string {
  return bytes.map((b) => b.toString(16).padStart(2, "0")).join(" ");
}

/**
 * Builds a PIC 4-case switch routine using a 32-bit signed relative jump table in rodata:
 *   00: 48 83 fe 04          cmp rsi, 4
 *   04: 73 10                jae 0x16 (default)
 *   06: 48 8d 0d <disp32>    lea rcx, [rip + disp32]  ; -> tableVa
 *   0d: 48 63 04 b1          movsxd rax, dword ptr [rcx + rsi*4]
 *   11: 48 01 c8             add rax, rcx
 *   14: ff e0                jmp rax
 *   16: b8 ff 00 00 00 c3    mov eax, 0xff; ret       ; default
 *   1c: b8 0a 00 00 00 c3    mov eax, 10; ret         ; case 0
 *   22: b8 14 00 00 00 c3    mov eax, 20; ret         ; case 1
 *   28: b8 1e 00 00 00 c3    mov eax, 30; ret         ; case 2
 *   2e: b8 28 00 00 00 c3    mov eax, 40; ret         ; case 3
 */
function buildRel32Switch(codeVa: number, tableVa: number, cmpLimit: number = 4): {
  code: number[];
  roBytes: number[];
  ctx: JumpTableContext;
} {
  const leaEndVa = codeVa + 0x0d;
  const disp = tableVa - leaEndVa;
  const code = [
    0x48, 0x83, 0xfe, cmpLimit & 0xff,
    0x73, 0x10,
    0x48, 0x8d, 0x0d, ...le32(disp),
    0x48, 0x63, 0x04, 0xb1,
    0x48, 0x01, 0xc8,
    0xff, 0xe0,
    0xb8, 0xff, 0x00, 0x00, 0x00, 0xc3, // 0x16: default
    0xb8, 0x0a, 0x00, 0x00, 0x00, 0xc3, // 0x1c: case 0
    0xb8, 0x14, 0x00, 0x00, 0x00, 0xc3, // 0x22: case 1
    0xb8, 0x1e, 0x00, 0x00, 0x00, 0xc3, // 0x28: case 2
    0xb8, 0x28, 0x00, 0x00, 0x00, 0xc3, // 0x2e: case 3
  ];
  const caseOffsets = [0x1c, 0x22, 0x28, 0x2e];
  const roBytes: number[] = [];
  for (const off of caseOffsets) {
    roBytes.push(...le32((codeVa + off) - tableVa));
  }
  const ctx: JumpTableContext = {
    codeVa,
    roRegions: [{ va: tableVa, bytes: roBytes }],
  };
  return { code, roBytes, ctx };
}

test("positive: PIC rel32s constant jump table verifies via API, second decoder, and CLI", () => {
  const codeVa = 0x401000;
  const tableVa = 0x402000;
  const { code, roBytes, ctx } = buildRel32Switch(codeVa, tableVa);

  // Confirm decoder + second decoder cross-check agree on `jmp rax`
  const dec = decodeLeaf(code);
  assert.equal(dec.ok, true);
  if (dec.ok) {
    const cc = crossCheck(code, dec.insns);
    assert.equal(cc.ok, true, cc.ok ? "" : cc.message);
  }

  const res = verifyLeaf(code, FUNC_V2_PROFILE, null, null, null, "bytes", null, ctx);
  assert.equal(res.ok, true, `${res.code}: ${res.message}`);
  assert.equal(res.facts?.jumpTables, 1);
  assert.deepEqual(res.facts?.jumpTableTargets, [0x1c, 0x22, 0x28, 0x2e]);

  // Also verify via CLI (covers Node and scriptc --strict parity)
  const cli = runCli([
    "verify-leaf",
    "--profile",
    "zerolang-func-v2",
    "--hex",
    toHex(code),
    "--code-va",
    String(codeVa),
    "--rodata-va",
    String(tableVa),
    "--rodata-hex",
    toHex(roBytes),
  ]);
  assert.equal(cli.status, 0, cli.stdout + cli.stderr);
  const parsed = JSON.parse(cli.stdout) as { ok: boolean; facts: { jumpTables?: number; jumpTableTargets?: number[] } };
  assert.equal(parsed.ok, true);
  assert.equal(parsed.facts.jumpTables, 1);
  assert.deepEqual(parsed.facts.jumpTableTargets, [0x1c, 0x22, 0x28, 0x2e]);
});

test("positive: memory-indirect abs64 jump table (`jmp qword ptr [rcx + rsi*8]`) verifies", () => {
  const codeVa = 0x401000;
  const tableVa = 0x402000;
  // 00: 48 83 fe 03          cmp rsi, 3
  // 04: 73 0a                jae 0x10 (default)
  // 06: 48 8d 0d <disp32>    lea rcx, [rip + disp]
  // 0d: ff 24 f1             jmp qword ptr [rcx + rsi*8]
  // 10: 31 c0 c3             xor eax, eax; ret (default)
  // 13: b8 01 00 00 00 c3    case 0
  // 19: b8 02 00 00 00 c3    case 1
  // 1f: b8 03 00 00 00 c3    case 2
  const disp = tableVa - (codeVa + 0x0d);
  const code = [
    0x48, 0x83, 0xfe, 0x03,
    0x73, 0x0a,
    0x48, 0x8d, 0x0d, ...le32(disp),
    0xff, 0x24, 0xf1,
    0x31, 0xc0, 0xc3,
    0xb8, 0x01, 0x00, 0x00, 0x00, 0xc3,
    0xb8, 0x02, 0x00, 0x00, 0x00, 0xc3,
    0xb8, 0x03, 0x00, 0x00, 0x00, 0xc3,
  ];
  const roBytes = [
    ...le64(codeVa + 0x13),
    ...le64(codeVa + 0x19),
    ...le64(codeVa + 0x1f),
  ];
  const ctx: JumpTableContext = { codeVa, roRegions: [{ va: tableVa, bytes: roBytes }] };
  const res = verifyLeaf(code, FUNC_V2_PROFILE, null, null, null, "bytes", null, ctx);
  assert.equal(res.ok, true, `${res.code}: ${res.message}`);
  assert.equal(res.facts?.jumpTables, 1);
  assert.deepEqual(res.facts?.jumpTableTargets, [0x13, 0x19, 0x1f]);
});

test("positive: bitmask-bounded rel8u constant jump table verifies", () => {
  const codeVa = 0x401000;
  // Place table right after code at 0x401040 so unsigned 8-bit forward offsets work from baseVa!
  // Wait: for rel8u, target = baseVa + u8 -> baseVa MUST be <= target! Place tableVa BEFORE codeVa!
  const tableVa = 0x400f00;
  // 00: 89 f0                mov eax, esi
  // 02: 83 e0 03             and eax, 3
  // 05: 48 8d 0d <disp32>    lea rcx, [rip + disp]  ; rcx = tableVa
  // 0c: 0f b6 14 01          movzx edx, byte ptr [rcx + rax*1]
  // 10: 48 01 d1             add rcx, rdx
  // 13: ff e1                jmp rcx
  // 15: b8 01 00 00 00 c3    case 0 (codeVa+0x15 - tableVa = 0x115 -> > 255! So use tableVa = 0x400fe0!)
  const closeTableVa = 0x400fe0;
  const disp = closeTableVa - (codeVa + 0x0c);
  const code = [
    0x89, 0xf0,
    0x83, 0xe0, 0x03,
    0x48, 0x8d, 0x0d, ...le32(disp),
    0x0f, 0xb6, 0x14, 0x01,
    0x48, 0x01, 0xd1,
    0xff, 0xe1,
    0xb8, 0x01, 0x00, 0x00, 0x00, 0xc3, // 0x15
    0xb8, 0x02, 0x00, 0x00, 0x00, 0xc3, // 0x1b
    0xb8, 0x03, 0x00, 0x00, 0x00, 0xc3, // 0x21
    0xb8, 0x04, 0x00, 0x00, 0x00, 0xc3, // 0x27
  ];
  const roBytes = [
    (codeVa + 0x15) - closeTableVa,
    (codeVa + 0x1b) - closeTableVa,
    (codeVa + 0x21) - closeTableVa,
    (codeVa + 0x27) - closeTableVa,
  ];
  assert.ok(roBytes.every((b) => b >= 0 && b <= 255));
  const ctx: JumpTableContext = { codeVa, roRegions: [{ va: closeTableVa, bytes: roBytes }] };
  const res = verifyLeaf(code, LEAF_PROFILE, null, null, null, "bytes", null, ctx);
  assert.equal(res.ok, true, `${res.code}: ${res.message}`);
  assert.equal(res.facts?.jumpTables, 1);
  assert.deepEqual(res.facts?.jumpTableTargets, [0x15, 0x1b, 0x21, 0x27]);
  void tableVa;
});

test("negative: missing bounds check, oversized limit, non-RO table, mid-instruction, OOB, and bypass all fail closed", () => {
  const codeVa = 0x401000;
  const tableVa = 0x402000;

  // 1. Bare indirect jump without jump-table context fails closed with opcode-not-allowed
  const bare = verifyLeaf([0xff, 0xe0, 0xc3], LEAF_PROFILE);
  assert.equal(bare.ok, false);
  assert.equal(bare.code, "opcode-not-allowed");

  // 2. Missing index bounds guard fails closed with jump-table-unbounded
  {
    const disp = tableVa - (codeVa + 0x07);
    const noGuard = [
      0x48, 0x8d, 0x0d, ...le32(disp), // 00: lea rcx, [rip+disp]
      0x48, 0x63, 0x04, 0xb1,          // 07: movsxd rax, [rcx+rsi*4]
      0x48, 0x01, 0xc8,                // 0b: add rax, rcx
      0xff, 0xe0,                      // 0e: jmp rax
      0x31, 0xc0, 0xc3,                // 10: xor eax, eax; ret
    ];
    const roBytes = [...le32((codeVa + 0x10) - tableVa)];
    const res = verifyLeaf(noGuard, FUNC_V2_PROFILE, null, null, null, "bytes", null, {
      codeVa,
      roRegions: [{ va: tableVa, bytes: roBytes }],
    });
    assert.equal(res.ok, false);
    assert.equal(res.code, "jump-table-unbounded");
  }

  // 3. Off-by-one cmp limit (5 entries vs 4-entry RO table) fails closed with jump-table-not-ro
  {
    const { code, ctx } = buildRel32Switch(codeVa, tableVa, 5);
    const res = verifyLeaf(code, FUNC_V2_PROFILE, null, null, null, "bytes", null, ctx);
    assert.equal(res.ok, false);
    assert.equal(res.code, "jump-table-not-ro");
  }

  // 4. Writable segment (PF_R | PF_W) is excluded by extractElfRoRegions -> fails closed with jump-table-not-ro
  {
    const { code, roBytes } = buildRel32Switch(codeVa, tableVa, 4);
    const rwOnly = extractElfRoRegions(roBytes, [
      {
        index: 0,
        type: 1, // PT_LOAD
        flags: 6, // PF_R | PF_W (writable!)
        perms: "RW",
        file_offset: 0,
        vaddr: tableVa,
        file_size: roBytes.length,
        memory_size: roBytes.length,
        align: 0x1000,
      },
    ]);
    assert.equal(rwOnly.length, 0);
    const res = verifyLeaf(code, FUNC_V2_PROFILE, null, null, null, "bytes", null, {
      codeVa,
      roRegions: rwOnly,
    });
    assert.equal(res.ok, false);
    assert.equal(res.code, "jump-table-not-ro");
  }

  // 5. Mid-instruction target (0x1d lands inside `mov eax, 10` at 0x1c..0x21) fails closed with entry-into-interior
  {
    const { code, roBytes } = buildRel32Switch(codeVa, tableVa, 4);
    const badRo = roBytes.slice();
    const badEntry = le32((codeVa + 0x1d) - tableVa);
    for (let i = 0; i < 4; i++) badRo[i] = badEntry[i]!;
    const res = verifyLeaf(code, FUNC_V2_PROFILE, null, null, null, "bytes", null, {
      codeVa,
      roRegions: [{ va: tableVa, bytes: badRo }],
    });
    assert.equal(res.ok, false);
    assert.equal(res.code, "entry-into-interior");
  }

  // 6. Out-of-range target (past end of routine) fails closed with edge-out-of-range
  {
    const { code, roBytes } = buildRel32Switch(codeVa, tableVa, 4);
    const badRo = roBytes.slice();
    const badEntry = le32((codeVa + 0x200) - tableVa);
    for (let i = 0; i < 4; i++) badRo[i] = badEntry[i]!;
    const res = verifyLeaf(code, FUNC_V2_PROFILE, null, null, null, "bytes", null, {
      codeVa,
      roRegions: [{ va: tableVa, bytes: badRo }],
    });
    assert.equal(res.ok, false);
    assert.equal(res.code, "edge-out-of-range");
  }

  // 7. Guard bypass: a conditional branch jumps over `cmp rsi, 4; jae` directly to `lea rcx, [rip+table]`!
  //    Phase B post-flow check MUST catch unbounded `rsi` and fail closed with jump-table-unbounded!
  {
    // 00: 48 85 ff             test rdi, rdi
    // 03: 75 06                jne 0x0b (bypasses cmp rsi, 4; jae!)
    // 05: 48 83 fe 04          cmp rsi, 4
    // 09: 73 10                jae 0x1b (default)
    // 0b: 48 8d 0d <disp32>    lea rcx, [rip + disp]
    // 12: 48 63 04 b1          movsxd rax, dword ptr [rcx + rsi*4]
    // 16: 48 01 c8             add rax, rcx
    // 19: ff e0                jmp rax
    // 1b: b8 ff 00 00 00 c3    default
    // 21..33: cases 0..3
    const disp = tableVa - (codeVa + 0x12);
    const bypassCode = [
      0x48, 0x85, 0xff,
      0x75, 0x06,
      0x48, 0x83, 0xfe, 0x04,
      0x73, 0x10,
      0x48, 0x8d, 0x0d, ...le32(disp),
      0x48, 0x63, 0x04, 0xb1,
      0x48, 0x01, 0xc8,
      0xff, 0xe0,
      0xb8, 0xff, 0x00, 0x00, 0x00, 0xc3, // 0x1b
      0xb8, 0x0a, 0x00, 0x00, 0x00, 0xc3, // 0x21
      0xb8, 0x14, 0x00, 0x00, 0x00, 0xc3, // 0x27
      0xb8, 0x1e, 0x00, 0x00, 0x00, 0xc3, // 0x2d
      0xb8, 0x28, 0x00, 0x00, 0x00, 0xc3, // 0x33
    ];
    const roBytes = [
      ...le32((codeVa + 0x21) - tableVa),
      ...le32((codeVa + 0x27) - tableVa),
      ...le32((codeVa + 0x2d) - tableVa),
      ...le32((codeVa + 0x33) - tableVa),
    ];
    const res = verifyLeaf(bypassCode, FUNC_V2_PROFILE, null, null, null, "bytes", null, {
      codeVa,
      roRegions: [{ va: tableVa, bytes: roBytes }],
    });
    assert.equal(res.ok, false, "bypassed bounds check MUST fail closed");
    assert.equal(res.code, "jump-table-unbounded");
  }

  // 8. Unbounded indirect-jump loop (case 0 jumps back to 0x00 without monotone progress) fails closed!
  {
    const disp = tableVa - (codeVa + 0x0d);
    const loopCode = [
      0x48, 0x83, 0xfe, 0x02,       // 00: cmp rsi, 2
      0x73, 0x10,                   // 04: jae 0x16
      0x48, 0x8d, 0x0d, ...le32(disp), // 06: lea rcx, [rip+disp]
      0x48, 0x63, 0x04, 0xb1,       // 0d: movsxd rax, [rcx+rsi*4]
      0x48, 0x01, 0xc8,             // 11: add rax, rcx
      0xff, 0xe0,                   // 14: jmp rax
      0x31, 0xc0, 0xc3,             // 16: default: xor eax,eax; ret
      0xeb, 0xe5,                   // 19: case 0: jmp 0x00 (unbounded cycle!)
      0xb8, 0x01, 0x00, 0x00, 0x00, 0xc3, // 1b: case 1: mov eax, 1; ret
    ];
    const roBytes = [
      ...le32((codeVa + 0x19) - tableVa),
      ...le32((codeVa + 0x1b) - tableVa),
    ];
    const res = verifyLeaf(loopCode, FUNC_V2_PROFILE, null, null, null, "bytes", null, {
      codeVa,
      roRegions: [{ va: tableVa, bytes: roBytes }],
    });
    assert.equal(res.ok, false, "unbounded indirect-jump cycle MUST fail closed");
    assert.equal(res.code, "non-monotone-back-edge");
  }
});

test("negative: partial-width LEA/MOVZX, abs64 in static PIE, and deep bound-scan chains fail closed", () => {
  const codeVa = 0x401000;
  const tableVa = 0x402000;

  // (a1) 32-bit LEA (`8d 0d ...` -> `lea ecx, [rip+disp]` instead of 64-bit `48 8d 0d ...`) must fail closed!
  {
    const disp = tableVa - (codeVa + 0x0c);
    const badLeaCode = [
      0x48, 0x83, 0xfe, 0x02,       // 00: cmp rsi, 2
      0x73, 0x0f,                   // 04: jae 0x15
      0x8d, 0x0d, ...le32(disp),    // 06: lea ecx, [rip+disp] (32-bit!)
      0x48, 0x63, 0x04, 0xb1,       // 0c: movsxd rax, [rcx+rsi*4]
      0x48, 0x01, 0xc8,             // 10: add rax, rcx
      0xff, 0xe0,                   // 13: jmp rax
      0x31, 0xc0, 0xc3,             // 15: default: xor eax,eax; ret
      0xb8, 0x01, 0x00, 0x00, 0x00, 0xc3, // 18: case 0
      0xb8, 0x02, 0x00, 0x00, 0x00, 0xc3, // 1e: case 1
    ];
    const roBytes = [
      ...le32((codeVa + 0x18) - tableVa),
      ...le32((codeVa + 0x1e) - tableVa),
    ];
    const res = verifyLeaf(badLeaCode, FUNC_V2_PROFILE, null, null, null, "bytes", null, {
      codeVa,
      roRegions: [{ va: tableVa, bytes: roBytes }],
    });
    assert.equal(res.ok, false, "32-bit lea base definition must fail closed");
    assert.equal(res.code, "unproven-indirect-jump");
  }

  // (a2) 16-bit MOVZX (`66 0f b6 04 31` -> `movzx ax, byte [rcx+rsi]`) keeps attacker upper 48 bits of rax -> must fail closed!
  {
    const disp = tableVa - (codeVa + 0x0d);
    const badMovzxCode = [
      0x48, 0x83, 0xfe, 0x02,       // 00: cmp rsi, 2
      0x73, 0x11,                   // 04: jae 0x17
      0x48, 0x8d, 0x0d, ...le32(disp), // 06: lea rcx, [rip+disp]
      0x66, 0x0f, 0xb6, 0x04, 0x31, // 0d: movzx ax, byte [rcx+rsi] (16-bit partial write!)
      0x48, 0x01, 0xc8,             // 12: add rax, rcx
      0xff, 0xe0,                   // 15: jmp rax
      0x31, 0xc0, 0xc3,             // 17: default
      0xb8, 0x01, 0x00, 0x00, 0x00, 0xc3, // 1a: case 0
      0xb8, 0x02, 0x00, 0x00, 0x00, 0xc3, // 20: case 1
    ];
    const res = verifyLeaf(badMovzxCode, FUNC_V2_PROFILE, null, null, null, "bytes", null, {
      codeVa,
      roRegions: [{ va: codeVa, bytes: [0x1a, 0x20] }],
    });
    assert.equal(res.ok, false, "16-bit movzx partial write must fail closed");
    assert.equal(res.code, "unproven-indirect-jump");
  }

  // (b) Absolute 64-bit jump table in static PIE (`isPie: true`) MUST fail closed, while relative rel32s in PIE verifies!
  {
    const disp = tableVa - (codeVa + 0x0d);
    const absCode = [
      0x48, 0x83, 0xfe, 0x02,       // 00: cmp rsi, 2
      0x73, 0x0d,                   // 04: jae 0x13
      0x48, 0x8d, 0x0d, ...le32(disp), // 06: lea rcx, [rip+disp]
      0x48, 0x8b, 0x04, 0xf1,       // 0d: mov rax, [rcx+rsi*8]
      0xff, 0xe0,                   // 11: jmp rax
      0x31, 0xc0, 0xc3,             // 13: default
      0xb8, 0x01, 0x00, 0x00, 0x00, 0xc3, // 16: case 0
      0xb8, 0x02, 0x00, 0x00, 0x00, 0xc3, // 1c: case 1
    ];
    const roBytes = [...le64(codeVa + 0x16), ...le64(codeVa + 0x1c)];
    const nonPie = verifyLeaf(absCode, FUNC_V2_PROFILE, null, null, null, "bytes", null, {
      codeVa,
      roRegions: [{ va: tableVa, bytes: roBytes }],
      isPie: false,
    });
    assert.equal(nonPie.ok, true, nonPie.message);

    const pieAbs = verifyLeaf(absCode, FUNC_V2_PROFILE, null, null, null, "bytes", null, {
      codeVa,
      roRegions: [{ va: tableVa, bytes: roBytes }],
      isPie: true,
    });
    assert.equal(pieAbs.ok, false, "abs64 jump table in static PIE must fail closed");
    assert.equal(pieAbs.code, "unproven-indirect-jump");

    // Relative rel32s jump table IS position-independent and still verifies under PIE!
    const rel = buildRel32Switch(codeVa, tableVa, 4);
    const pieRel = verifyLeaf(rel.code, FUNC_V2_PROFILE, null, null, null, "bytes", null, {
      ...rel.ctx,
      isPie: true,
    });
    assert.equal(pieRel.ok, true, pieRel.message);
  }

  // (c) Deep chain of 128 `movzx esi, sil` instructions before table load must terminate iteratively
  // without stack overflow and fail closed when scan budget is exceeded!
  {
    const chain: number[] = [
      0x48, 0x83, 0xfe, 0x02, // cmp rsi, 2
      0x73, 0x00,             // patched jae default
    ];
    for (let k = 0; k < 128; k++) {
      chain.push(0x40, 0x0f, 0xb6, 0xf6); // movzx esi, sil (4 bytes each -> 512 bytes)
    }
    const leaOff = chain.length;
    const disp = tableVa - (codeVa + leaOff + 7);
    chain.push(
      0x48, 0x8d, 0x0d, ...le32(disp), // lea rcx, [rip+disp]
      0x48, 0x63, 0x04, 0xb1,          // movsxd rax, [rcx+rsi*4]
      0x48, 0x01, 0xc8,                // add rax, rcx
      0xff, 0xe0,                      // jmp rax
    );
    const defOff = chain.length;
    // Use 32-bit `jae rel32` instead of rel8 since chain is 512+ bytes:
    const fullCode: number[] = [
      0x48, 0x83, 0xfe, 0x02,                   // 00: cmp rsi, 2
      0x0f, 0x83, ...le32(defOff - 6),          // 04: jae default (10 bytes total vs 6 -> shift disp by +4!)
      ...chain.slice(6),
      0x31, 0xc0, 0xc3,                         // default
      0xb8, 0x01, 0x00, 0x00, 0x00, 0xc3,       // case 0
      0xb8, 0x02, 0x00, 0x00, 0x00, 0xc3,       // case 1
    ];
    // Re-patch lea disp for the +4 byte shift from jae rel32!
    const actualLeaOff = leaOff + 4;
    const fixedDisp = le32(tableVa - (codeVa + actualLeaOff + 7));
    for (let i = 0; i < 4; i++) fullCode[actualLeaOff + 3 + i] = fixedDisp[i]!;
    const case0Off = defOff + 4 + 3;
    const case1Off = case0Off + 6;
    const roBytes = [
      ...le32((codeVa + case0Off) - tableVa),
      ...le32((codeVa + case1Off) - tableVa),
    ];
    const res = verifyLeaf(fullCode, FUNC_V2_PROFILE, null, null, null, "bytes", null, {
      codeVa,
      roRegions: [{ va: tableVa, bytes: roBytes }],
    });
    assert.equal(res.ok, false, "deep bound-scan chain exceeding scan cap must fail closed");
    assert.equal(res.code, "jump-table-unbounded");
  }
});

function arm64Words(words: readonly number[]): number[] {
  const out: number[] = [];
  for (let i = 0; i < words.length; i++) {
    out.push(...le32((words[i] as number) >>> 0));
  }
  return out;
}

function arm64AdrWord(rd: number, disp: number): number {
  const immlo = disp & 3;
  const immhi = (disp >> 2) & 0x7ffff;
  return (0x10000000 | (immlo << 29) | (immhi << 5) | (rd & 31)) >>> 0;
}

function buildArm64Rel32Switch(codeVa: number, tableVa: number, cmpLimit: number = 4): {
  code: number[];
  roBytes: number[];
  ctx: JumpTableContext;
} {
  const adrDisp = tableVa - (codeVa + 0x08);
  const cmpWord = (0xf100003f | ((cmpLimit & 0xfff) << 10)) >>> 0; // cmp x1, #cmpLimit
  const code = arm64Words([
    cmpWord,
    0x540000a2,                  // 04: b.hs +20 (0x18: default)
    arm64AdrWord(3, adrDisp),    // 08: adr x3, tableVa
    0xb8a17864,                  // 0c: ldrsw x4, [x3, x1, lsl #2]
    0x8b040064,                  // 10: add x4, x3, x4
    0xd61f0080,                  // 14: br x4
    0xd2801fe0, 0xd65f03c0,      // 18: movz x0, #0xff; ret (default)
    0xd2800140, 0xd65f03c0,      // 20: movz x0, #10; ret (case 0)
    0xd2800280, 0xd65f03c0,      // 28: movz x0, #20; ret (case 1)
    0xd28003c0, 0xd65f03c0,      // 30: movz x0, #30; ret (case 2)
    0xd2800500, 0xd65f03c0,      // 38: movz x0, #40; ret (case 3)
  ]);
  const caseOffsets = [0x20, 0x28, 0x30, 0x38];
  const roBytes: number[] = [];
  for (const off of caseOffsets) {
    roBytes.push(...le32((codeVa + off) - tableVa));
  }
  const ctx: JumpTableContext = {
    codeVa,
    roRegions: [{ va: tableVa, bytes: roBytes }],
    isPie: true,
  };
  return { code, roBytes, ctx };
}

test("arm64 positive: PIC rel32s constant jump table verifies via API, IR shadow, dual decoder, and CLI", () => {
  const codeVa = 0x401000;
  const tableVa = 0x402000;
  const { code, roBytes, ctx } = buildArm64Rel32Switch(codeVa, tableVa);

  const dec = decodeArm64Leaf(code);
  assert.equal(dec.ok, true);
  if (dec.ok) {
    const cc = crossCheckArm64(code, dec.insns);
    assert.equal(cc.ok, true, cc.ok ? "" : cc.message);
  }

  const res = verifyLeaf(code, LEAF_ARM64_PROFILE, null, null, null, "bytes", null, ctx);
  assert.equal(res.ok, true, `${res.code}: ${res.message}`);
  assert.equal(res.facts?.jumpTables, 1);
  assert.deepEqual(res.facts?.jumpTableTargets, [0x20, 0x28, 0x30, 0x38]);

  // Shadow IR verifier agrees 100%.
  const irRes = verifyLeafIr(code, LEAF_ARM64_PROFILE, null, null, ctx);
  assert.equal(irRes.ok, true, `${irRes.code}: ${irRes.message}`);

  // CLI end-to-end (runs under both Node and scriptc --strict).
  const cli = runCli([
    "verify-leaf",
    "--target", "linux-aarch64",
    "--hex", toHex(code),
    "--code-va", String(codeVa),
    "--rodata-va", String(tableVa),
    "--rodata-hex", toHex(roBytes),
  ]);
  assert.equal(cli.status, 0, cli.stdout + cli.stderr);
  const parsed = JSON.parse(cli.stdout) as { ok: boolean; facts: { jumpTables?: number; jumpTableTargets?: number[] } };
  assert.equal(parsed.ok, true);
  assert.equal(parsed.facts.jumpTables, 1);
  assert.deepEqual(parsed.facts.jumpTableTargets, [0x20, 0x28, 0x30, 0x38]);
});

test("arm64 positive: and-masked abs64 jump table verifies in ET_EXEC and is refused in PIE", () => {
  const codeVa = 0x401000;
  const tableVa = 0x402000;
  const adrDisp = tableVa - (codeVa + 0x04);
  const code = arm64Words([
    0x92400421,                  // 00: and x1, x1, #3
    arm64AdrWord(3, adrDisp),    // 04: adr x3, tableVa
    0xf8617864,                  // 08: ldr x4, [x3, x1, lsl #3]
    0xd61f0080,                  // 0c: br x4
    0xd2800020, 0xd65f03c0,      // 10: case 0 -> 1
    0xd2800040, 0xd65f03c0,      // 18: case 1 -> 2
    0xd2800060, 0xd65f03c0,      // 20: case 2 -> 3
    0xd2800080, 0xd65f03c0,      // 28: case 3 -> 4
  ]);
  const roBytes = [
    ...le64(codeVa + 0x10),
    ...le64(codeVa + 0x18),
    ...le64(codeVa + 0x20),
    ...le64(codeVa + 0x28),
  ];
  const execRes = verifyLeaf(code, LEAF_ARM64_PROFILE, null, null, null, "bytes", null, {
    codeVa,
    roRegions: [{ va: tableVa, bytes: roBytes }],
    isPie: false,
  });
  assert.equal(execRes.ok, true, `${execRes.code}: ${execRes.message}`);
  assert.equal(execRes.facts?.jumpTables, 1);

  const pieRes = verifyLeaf(code, LEAF_ARM64_PROFILE, null, null, null, "bytes", null, {
    codeVa,
    roRegions: [{ va: tableVa, bytes: roBytes }],
    isPie: true,
  });
  assert.equal(pieRes.ok, false);
  assert.equal(pieRes.code, "unproven-indirect-jump");
});

test("arm64 negative: uncertified br/adr, missing ctx, unbounded index, bad rodata, and out-of-range targets fail closed", () => {
  const codeVa = 0x401000;
  const tableVa = 0x402000;
  const { code, roBytes, ctx } = buildArm64Rel32Switch(codeVa, tableVa);

  // 1. Without JumpTableContext, both `adr` and `br` fail closed with opcode-not-allowed.
  const noCtx = verifyLeaf(code, LEAF_ARM64_PROFILE);
  assert.equal(noCtx.ok, false);
  assert.equal(noCtx.code, "opcode-not-allowed");

  // 2. Uncertified standalone `adr` even WITH a JumpTableContext fails closed.
  const strayAdr = arm64Words([arm64AdrWord(0, 0x100), 0xd65f03c0]);
  const strayRes = verifyLeaf(strayAdr, LEAF_ARM64_PROFILE, null, null, null, "bytes", null, ctx);
  assert.equal(strayRes.ok, false);
  assert.equal(strayRes.code, "opcode-not-allowed");

  // 3. Unbounded index (`cmp` removed) fails closed with jump-table-unbounded.
  const unbounded = arm64Words([
    arm64AdrWord(3, tableVa - codeVa),
    0xb8a17864,
    0x8b040064,
    0xd61f0080,
    0xd2800140, 0xd65f03c0,
  ]);
  const unbRes = verifyLeaf(unbounded, LEAF_ARM64_PROFILE, null, null, null, "bytes", null, ctx);
  assert.equal(unbRes.ok, false);
  assert.equal(unbRes.code, "jump-table-unbounded");

  // 4. Table outside read-only regions fails closed with jump-table-not-ro.
  const noRo = verifyLeaf(code, LEAF_ARM64_PROFILE, null, null, null, "bytes", null, {
    codeVa,
    roRegions: [],
  });
  assert.equal(noRo.ok, false);
  assert.equal(noRo.code, "jump-table-not-ro");

  // 5. Target landing outside routine fails closed with edge-out-of-range.
  const badTarget = roBytes.slice();
  const oob = le32(0x1000);
  for (let i = 0; i < 4; i++) badTarget[i] = oob[i]!;
  const oobRes = verifyLeaf(code, LEAF_ARM64_PROFILE, null, null, null, "bytes", null, {
    codeVa,
    roRegions: [{ va: tableVa, bytes: badTarget }],
  });
  assert.equal(oobRes.ok, false);
  assert.equal(oobRes.code, "edge-out-of-range");

  // 6. Unaligned interior target (+2 bytes into a 4-byte instruction) fails closed with entry-into-interior.
  const interior = roBytes.slice();
  const mis = le32((codeVa + 0x22) - tableVa);
  for (let i = 0; i < 4; i++) interior[i] = mis[i]!;
  const intRes = verifyLeaf(code, LEAF_ARM64_PROFILE, null, null, null, "bytes", null, {
    codeVa,
    roRegions: [{ va: tableVa, bytes: interior }],
  });
  assert.equal(intRes.ok, false);
  assert.equal(intRes.code, "entry-into-interior");

  // 7. Forbidden platform register `x18` in `br x18` fails closed immediately.
  const brX18 = arm64Words([0xd61f0240]);
  const x18Res = verifyLeaf(brX18, LEAF_ARM64_PROFILE, null, null, null, "bytes", null, ctx);
  assert.equal(x18Res.ok, false);
  assert.equal(x18Res.code, "opcode-not-allowed");

  // 8. Shifted, extended, or xzr AArch64 ADD dispatch forms must NEVER fall through to x86-64
  // 2-operand ADD matching and must fail closed with `unproven-indirect-jump`.
  const badAddCases: readonly { label: string; word: number }[] = [
    { label: "add x4, x3, x4, lsl #1", word: 0x8b040464 },
    { label: "add x4, x3, x4, lsr #1", word: 0x8b440464 },
    { label: "add x4, x3, x9, lsl #1 (third operand ignored by 2-op fallback)", word: 0x8b090464 },
    { label: "add x4, x3, w4, uxtw #2 (extended register)", word: 0x8b244864 },
    { label: "add x4, x3, xzr", word: 0x8b1f0064 },
  ];
  for (const bc of badAddCases) {
    const mutated = code.slice();
    const wBytes = le32(bc.word);
    for (let k = 0; k < 4; k++) mutated[0x10 + k] = wBytes[k]!;
    const res = verifyLeaf(mutated, LEAF_ARM64_PROFILE, null, null, null, "bytes", null, ctx);
    assert.equal(res.ok, false, `${bc.label} must fail closed`);
    assert.equal(res.code, "unproven-indirect-jump", `${bc.label}: got ${res.code}: ${res.message}`);
  }
});

function buildStandaloneJumpTableElf(opts: {
  arch: "x86_64" | "aarch64";
  code: readonly number[];
  roBytes: readonly number[];
  roTableOff?: number;
  withHardeningNote?: boolean;
}): { image: number[]; ranges: AuthoredRange[]; codeVa: number; tableVa: number; tableFileOff: number } {
  const roVa = 0x400000;
  const rxVa = 0x401000;
  const rwVa = 0x402000;
  const roTableOff = opts.roTableOff ?? 0x400;
  const tableVa = roVa + roTableOff;
  const phnum = opts.withHardeningNote ? 5 : 4;
  const buf = new Uint8Array(0x3000);
  const w16 = (at: number, v: number): void => {
    buf[at] = v & 0xff;
    buf[at + 1] = (v >>> 8) & 0xff;
  };
  const w32 = (at: number, v: number): void => {
    buf[at] = v & 0xff;
    buf[at + 1] = (v >>> 8) & 0xff;
    buf[at + 2] = (v >>> 16) & 0xff;
    buf[at + 3] = (v >>> 24) & 0xff;
  };
  const w64 = (at: number, v: number): void => {
    w32(at, v >>> 0);
    w32(at + 4, Math.floor(v / 4294967296) >>> 0);
  };
  const phdr = (idx: number, type: number, flags: number, off: number, va: number, filesz: number, memsz: number, align: number): void => {
    const at = 64 + idx * 56;
    w32(at, type);
    w32(at + 4, flags);
    w64(at + 8, off);
    w64(at + 16, va);
    w64(at + 24, va);
    w64(at + 32, filesz);
    w64(at + 40, memsz);
    w64(at + 48, align);
  };

  buf.set([0x7f, 0x45, 0x4c, 0x46, 2, 1, 1, 0], 0);
  w16(16, 2); // ET_EXEC
  w16(18, opts.arch === "aarch64" ? 183 : 62);
  w32(20, 1);
  w64(24, rxVa);
  w64(32, 64);
  w16(52, 64);
  w16(54, 56);
  w16(56, phnum);

  phdr(0, 1, 4, 0x0000, roVa, 0x1000, 0x1000, 0x1000);
  phdr(1, 1, 5, 0x1000, rxVa, 0x1000, 0x1000, 0x1000);
  phdr(2, 1, 6, 0x2000, rwVa, 0x1000, 0x2000, 0x1000);
  phdr(3, 0x6474e551, 6, 0, 0, 0, 0, 16); // PT_GNU_STACK NX
  if (opts.withHardeningNote) {
    const noteOff = 0x200;
    phdr(4, 0x6474e553, 4, noteOff, roVa + noteOff, 32, 32, 8);
    w32(noteOff, 4);
    w32(noteOff + 4, 16);
    w32(noteOff + 8, 5);
    buf.set([0x47, 0x4e, 0x55, 0x00], noteOff + 12);
    w32(noteOff + 16, opts.arch === "aarch64" ? 0xc0000000 : 0xc0000002);
    w32(noteOff + 20, 4);
    w32(noteOff + 24, 0x3);
    w32(noteOff + 28, 0);
  }

  buf.set(opts.roBytes, roTableOff);
  if (opts.arch === "aarch64") {
    for (let off = 0x1000; off < 0x2000; off += 4) {
      buf[off] = 0x00;
      buf[off + 1] = 0x00;
      buf[off + 2] = 0x20;
      buf[off + 3] = 0xd4;
    }
  } else {
    buf.fill(0xcc, 0x1000, 0x2000);
  }
  buf.set(opts.code, 0x1000);
  const ranges: AuthoredRange[] = [
    {
      range_id: "switch_entry",
      file_offset: 0x1000,
      capacity: 0x1000,
      used_length: opts.code.length,
      allowed_edges: [0],
    },
  ];
  return { image: Array.from(buf), ranges, codeVa: rxVa, tableVa, tableFileOff: roTableOff };
}

test("verifyElf post-flow jump-table certification: AArch64 and x86-64 positive, unbounded negative, and hardened refusal", () => {
  const codeVa = 0x401000;
  const tableVa = 0x400400;

  // 1. AArch64 positive: valid adr + br constant jump table passes verifyElf under LEAF_ARM64_PROFILE.
  const armGood = buildArm64Rel32Switch(codeVa, tableVa);
  const armElf = buildStandaloneJumpTableElf({
    arch: "aarch64",
    code: armGood.code,
    roBytes: armGood.roBytes,
  });
  const armOk = verifyElf(armElf.image, {
    layout: "standalone",
    arch: AARCH64_ARCH,
    ranges: armElf.ranges,
    profile: LEAF_ARM64_PROFILE,
  });
  assert.equal(armOk.ok, true, `valid AArch64 ELF jump table must pass verifyElf: ${armOk.code}: ${armOk.message}`);

  // 2. AArch64 negative: unguarded `br` fails closed in verifyElf with jump-table-unbounded.
  const armBadCode = arm64Words([
    arm64AdrWord(3, tableVa - codeVa),
    0xb8a17864,
    0x8b040064,
    0xd61f0080,
    0xd2800140, 0xd65f03c0,
  ]);
  const armBadElf = buildStandaloneJumpTableElf({
    arch: "aarch64",
    code: armBadCode,
    roBytes: armGood.roBytes,
  });
  const armBad = verifyElf(armBadElf.image, {
    layout: "standalone",
    arch: AARCH64_ARCH,
    ranges: armBadElf.ranges,
    profile: LEAF_ARM64_PROFILE,
  });
  assert.equal(armBad.ok, false);
  assert.equal(armBad.code, "jump-table-unbounded");

  // 3. AArch64 negative: standalone uncertified `adr` fails closed in verifyElf.
  const armAdrOnly = buildStandaloneJumpTableElf({
    arch: "aarch64",
    code: arm64Words([arm64AdrWord(0, 0x10), 0xd65f03c0]),
    roBytes: armGood.roBytes,
  });
  const armAdrRes = verifyElf(armAdrOnly.image, {
    layout: "standalone",
    arch: AARCH64_ARCH,
    ranges: armAdrOnly.ranges,
    profile: LEAF_ARM64_PROFILE,
  });
  assert.equal(armAdrRes.ok, false);
  assert.equal(armAdrRes.code, "opcode-not-allowed");

  // 4. AArch64 negative: hardened BTI/PAC required refuses jump-table targets lacking `bti j` landing pads.
  const armHardenedCode = [
    ...arm64Words([0xd503233f]), // paciasp entry pad
    ...buildArm64Rel32Switch(codeVa + 4, tableVa).code,
  ];
  const armHardenedElf = buildStandaloneJumpTableElf({
    arch: "aarch64",
    code: armHardenedCode,
    roBytes: buildArm64Rel32Switch(codeVa + 4, tableVa).roBytes,
    withHardeningNote: true,
  });
  const armHardenedRes = verifyElf(armHardenedElf.image, {
    layout: "standalone",
    arch: AARCH64_ARCH,
    ranges: armHardenedElf.ranges,
    profile: LEAF_ARM64_PROFILE,
    btiPac: "required",
  });
  assert.equal(armHardenedRes.ok, false);
  assert.equal(armHardenedRes.code, "elf-bti-pac");

  // 5. x86-64 positive: valid rel32s jump table passes verifyElf under FUNC_V2_PROFILE.
  const x64Good = buildRel32Switch(codeVa, tableVa);
  const x64Elf = buildStandaloneJumpTableElf({
    arch: "x86_64",
    code: x64Good.code,
    roBytes: x64Good.roBytes,
  });
  const x64Ok = verifyElf(x64Elf.image, {
    layout: "standalone",
    ranges: x64Elf.ranges,
    profile: FUNC_V2_PROFILE,
  });
  assert.equal(x64Ok.ok, true, `valid x86-64 ELF jump table must pass verifyElf: ${x64Ok.code}: ${x64Ok.message}`);

  // 6. x86-64 negative: unguarded `jmp rax` fails closed in verifyElf (post-flow check runs in verifyElf).
  const x64BadDisp = tableVa - (codeVa + 7);
  const x64BadCode = [
    0x48, 0x8d, 0x0d, ...le32(x64BadDisp), // lea rcx, [rip + disp]
    0x48, 0x63, 0x04, 0xb1,                // movsxd rax, dword ptr [rcx + rsi*4]
    0x48, 0x01, 0xc8,                      // add rax, rcx
    0xff, 0xe0,                            // jmp rax (no bounds check!)
    0xb8, 0x0a, 0x00, 0x00, 0x00, 0xc3,
  ];
  const x64BadElf = buildStandaloneJumpTableElf({
    arch: "x86_64",
    code: x64BadCode,
    roBytes: x64Good.roBytes,
  });
  const x64Bad = verifyElf(x64BadElf.image, {
    layout: "standalone",
    ranges: x64BadElf.ranges,
    profile: FUNC_V2_PROFILE,
  });
  assert.equal(x64Bad.ok, false);
  assert.equal(x64Bad.code, "jump-table-unbounded");

  // 7. x86-64 negative: CET required refuses jump-table targets lacking `endbr64` landing pads.
  const x64CetBase = buildRel32Switch(codeVa + 4, tableVa);
  const x64CetElf = buildStandaloneJumpTableElf({
    arch: "x86_64",
    code: [0xf3, 0x0f, 0x1e, 0xfa, ...x64CetBase.code], // endbr64 entry
    roBytes: x64CetBase.roBytes,
    withHardeningNote: true,
  });
  const x64CetRes = verifyElf(x64CetElf.image, {
    layout: "standalone",
    ranges: x64CetElf.ranges,
    profile: FUNC_V2_PROFILE,
    cet: "required",
  });
  assert.equal(x64CetRes.ok, false);
  assert.equal(x64CetRes.code, "elf-cet");
});

test("verifyProject bypasses range cache for jump-table ranges so .rodata mutations cannot pass via stale receipt", () => {
  const dir = mkdtempSync(join(tmpdir(), "zl-jt-cache-"));
  try {
    const switchOff = 0x1100;
    const plainOff = 0x1200;
    const codeVa = 0x400000 + switchOff;
    const tableVa = 0x400400;
    const x64Good = buildRel32Switch(codeVa, tableVa);
    const plainCode = [0xb8, 0x01, 0x00, 0x00, 0x00, 0xc3]; // mov eax, 1; ret
    // Build an ET_EXEC ELF64 carrying the pinned startup envelope at 0x1000 so checkReceipt authenticates it.
    const elf = buildStandaloneJumpTableElf({
      arch: "x86_64",
      code: ENVELOPE_BYTES,
      roBytes: x64Good.roBytes,
    });
    for (let i = 0; i < x64Good.code.length; i++) elf.image[switchOff + i] = x64Good.code[i]!;
    for (let i = 0; i < plainCode.length; i++) elf.image[plainOff + i] = plainCode[i]!;
    const ranges: AuthoredRange[] = [
      {
        range_id: "switch_entry",
        file_offset: switchOff,
        capacity: 0x80,
        used_length: x64Good.code.length,
        allowed_edges: [],
      },
      {
        range_id: "plain_helper",
        file_offset: plainOff,
        capacity: 0x80,
        used_length: plainCode.length,
        allowed_edges: [],
      },
    ];

    const appPath = join(dir, "app");
    const intentText = "# jump table cache test\n";
    const testsText = JSON.stringify({ schema: "zerolang.tests/v1", public: [], hidden: [] }, null, 2) + "\n";
    writeFileSync(appPath, Uint8Array.from(elf.image));
    writeFileSync(join(dir, "intent.md"), intentText);
    mkdirSync(join(dir, "tests"), { recursive: true });
    writeFileSync(join(dir, "tests", "public.json"), testsText);
    const projectFile = {
      schema: PROJECT_SCHEMA,
      target: "linux-x86_64",
      abi: "zerolang-leaf-v1",
      image: "app",
      intent: "intent.md",
      tests: "tests/public.json",
      ranges: ranges.map((r) => ({
        range_id: r.range_id,
        file_offset: r.file_offset,
        image_relative_va: r.file_offset,
        capacity: r.capacity,
        used_length: r.used_length,
        allowed_edges: r.allowed_edges,
      })),
    };
    writeFileSync(join(dir, "project.json"), JSON.stringify(projectFile, null, 2) + "\n");

    const evKey = openEvaluatorKey();
    if (evKey.ok === false) assert.fail(evKey.message);
    const receipt: Receipt = {
      schema: RECEIPT_SCHEMA,
      app_digest: digestBytes(elf.image),
      intent_digest: digestText(intentText),
      tests_digest: digestText(testsText),
      parent_digest: null,
      verifier: { name: "zerolang-verifier", version: "0.18.1", profile: "zerolang-leaf-v1" },
      target: "linux-x86_64",
      abi: "zerolang-leaf-v1",
      envelope_digest: ENVELOPE_SHA256,
      results: { public: [], hidden: [] },
      ranges: [
        {
          range_id: "switch_entry",
          file_offset: switchOff,
          image_relative_va: switchOff,
          capacity: 0x80,
          used_length: x64Good.code.length,
          digest: digestBytes(x64Good.code),
          allowed_edges: [],
        },
        {
          range_id: "plain_helper",
          file_offset: plainOff,
          image_relative_va: plainOff,
          capacity: 0x80,
          used_length: plainCode.length,
          digest: digestBytes(plainCode),
          allowed_edges: [],
        },
      ],
    };
    const sealed = sealReceipt(receipt, evKey.key);
    const committed = commitRevision(dir, {
      app: elf.image,
      sealed,
      expectedBase: null,
      intent: intentText,
      tests: testsText,
    });
    assert.equal(committed.ok, true, committed.ok ? "" : committed.message);

    // Clean run with opt-in `trustLocalReceipt: true`: `plain_helper` hits shortcut while `switch_entry` bypasses it.
    const cleanRes = verifyProject({
      projectDir: dir,
      verifierVersion: "0.18.1",
      layout: "envelope",
      full: false,
      trustLocalReceipt: true,
    });
    assert.equal(cleanRes.ok, true, `${cleanRes.code}: ${cleanRes.message}`);
    const switchClean = cleanRes.ranges.find((r) => r.range_id === "switch_entry");
    const plainClean = cleanRes.ranges.find((r) => r.range_id === "plain_helper");
    assert.equal(switchClean?.cached, false, "jump-table range must bypass code-only range cache");
    assert.equal(plainClean?.cached, true, "non-table range should still hit opt-in local receipt shortcut");

    // Tamper with a .rodata jump-table target (mid-instruction +1) while leaving code bytes identical.
    const tamperedImage = elf.image.slice();
    const badRel = le32((codeVa + 0x1d) - tableVa);
    for (let i = 0; i < 4; i++) tamperedImage[elf.tableFileOff + i] = badRel[i]!;
    writeFileSync(appPath, Uint8Array.from(tamperedImage));

    const incRes = verifyProject({
      projectDir: dir,
      verifierVersion: "0.18.1",
      layout: "envelope",
      full: false,
      trustLocalReceipt: true,
    });
    const fullRes = verifyProject({
      projectDir: dir,
      verifierVersion: "0.18.1",
      layout: "envelope",
      full: true,
    });
    assert.equal(incRes.ok, false, "incremental verifyProject must fail closed on tampered .rodata jump table");
    assert.equal(fullRes.ok, false, "full verifyProject must fail closed on tampered .rodata jump table");
    assert.equal(incRes.code, fullRes.code);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("verifyElf rejects narrow/signed jump-table guards when a direct caller passes an out-of-range 64-bit index", () => {
  const tableVa = 0x400400;
  const callerOff = 0x1100;
  const calleeOff = 0x1200;
  const calleeVa = 0x400000 + calleeOff;

  // Build a narrow 32-bit `cmp esi, 4` (`83 fe 04`, NOT 64-bit `48 83 fe 04`) followed by
  // a 64-bit index load `movsxd rax, dword ptr [rcx + rsi*4]`. Under leaf-entry assumptions
  // (`rsi in [0, maxInputBytes]`), `esi` looked safe; a direct caller passing `rsi = 0x1_0000_0000`
  // bypasses `cmp esi, 4` (low 32 bits == 0 < 4) and indexes out of bounds.
  const buildNarrow32Switch = (codeVa: number): { code: number[]; roBytes: number[] } => {
    const leaEndVa = codeVa + 0x0c; // 3B cmp + 2B jae + 7B lea = 12B (0x0c)
    const disp = tableVa - leaEndVa;
    const code = [
      0x83, 0xfe, 0x04,                       // 00: cmp esi, 4  (32-bit!)
      0x73, 0x10,                             // 03: jae 0x15 (default)
      0x48, 0x8d, 0x0d, ...le32(disp),        // 05: lea rcx, [rip + disp]
      0x48, 0x63, 0x04, 0xb1,                 // 0c: movsxd rax, dword ptr [rcx + rsi*4] (64-bit rsi!)
      0x48, 0x01, 0xc8,                       // 10: add rax, rcx
      0xff, 0xe0,                             // 13: jmp rax
      0xb8, 0xff, 0x00, 0x00, 0x00, 0xc3,     // 15: default
      0xb8, 0x0a, 0x00, 0x00, 0x00, 0xc3,     // 1b: case 0
      0xb8, 0x14, 0x00, 0x00, 0x00, 0xc3,     // 21: case 1
      0xb8, 0x1e, 0x00, 0x00, 0x00, 0xc3,     // 27: case 2
      0xb8, 0x28, 0x00, 0x00, 0x00, 0xc3,     // 2d: case 3
    ];
    const caseOffsets = [0x1b, 0x21, 0x27, 0x2d];
    const roBytes: number[] = [];
    for (const off of caseOffsets) {
      roBytes.push(...le32((codeVa + off) - tableVa));
    }
    return { code, roBytes };
  };

  // Direct caller at 0x1100: `movabs rsi, 0x0000000100000000; call calleeOff; jmp self`
  // (ends without `ret` so `caller` itself is clean under syscall return-control checks
  // and the A/B test isolates `bad_switch` vs `safe_switch`.)
  const callRel = calleeOff - (callerOff + 10 + 5);
  const directCaller = [
    0x48, 0xbe, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, // movabs rsi, 0x1_0000_0000
    0xe8, ...le32(callRel),                                      // call calleeOff
    0xeb, 0xfe,                                                  // jmp self
  ];

  // 1. Pinned-envelope ELF64 negative: direct caller passes rsi = 0x1_0000_0000 into narrow-guard callee.
  // Must NOT receive jump-table syscall exemption and must fail closed with `elf-syscall`.
  const narrow = buildNarrow32Switch(calleeVa);
  const envBad = buildStandaloneJumpTableElf({
    arch: "x86_64",
    code: ENVELOPE_BYTES,
    roBytes: narrow.roBytes,
  });
  for (let i = 0; i < directCaller.length; i++) envBad.image[callerOff + i] = directCaller[i]!;
  for (let i = 0; i < narrow.code.length; i++) envBad.image[calleeOff + i] = narrow.code[i]!;
  const envBadRanges: AuthoredRange[] = [
    { range_id: "caller", file_offset: callerOff, capacity: 0x80, used_length: directCaller.length, allowed_edges: [] },
    { range_id: "bad_switch", file_offset: calleeOff, capacity: 0x80, used_length: narrow.code.length, allowed_edges: [] },
  ];
  const envBadRes = verifyElf(envBad.image, {
    layout: "envelope",
    ranges: envBadRanges,
    profile: FUNC_V2_PROFILE,
  });
  assert.equal(envBadRes.ok, false, "narrow 32-bit guard with 64-bit index must fail closed in envelope ELF");
  assert.equal(envBadRes.code, "elf-syscall");
  assert.match(envBadRes.message, /bad_switch/);

  // 2. Standalone x86-64 negative: narrow 32-bit guard fails closed with `jump-table-unbounded`.
  const standaloneNarrow = buildNarrow32Switch(0x401000);
  const x64NarrowElf = buildStandaloneJumpTableElf({
    arch: "x86_64",
    code: standaloneNarrow.code,
    roBytes: standaloneNarrow.roBytes,
  });
  const x64NarrowRes = verifyElf(x64NarrowElf.image, {
    layout: "standalone",
    ranges: x64NarrowElf.ranges,
    profile: FUNC_V2_PROFILE,
  });
  assert.equal(x64NarrowRes.ok, false);
  assert.equal(x64NarrowRes.code, "jump-table-unbounded");

  // 3. Standalone x86-64 negative: signed `cmp rsi, 4; jge default` (`7d 10`) fails closed on unconstrained entry.
  const x64SignedBase = buildRel32Switch(0x401000, tableVa);
  const x64SignedCode = x64SignedBase.code.slice();
  x64SignedCode[4] = 0x7d; // jge instead of jae (0x73)
  const x64SignedElf = buildStandaloneJumpTableElf({
    arch: "x86_64",
    code: x64SignedCode,
    roBytes: x64SignedBase.roBytes,
  });
  const x64SignedRes = verifyElf(x64SignedElf.image, {
    layout: "standalone",
    ranges: x64SignedElf.ranges,
    profile: FUNC_V2_PROFILE,
  });
  assert.equal(x64SignedRes.ok, false);
  assert.equal(x64SignedRes.code, "jump-table-unbounded");

  // 4. Standalone AArch64 negative: narrow 32-bit `cmp w1, #4` (`7100103f`) with 64-bit `x1` index fails closed.
  const armBase = buildArm64Rel32Switch(0x401000, tableVa);
  const armNarrowCode = armBase.code.slice();
  const cmpW1 = le32(0x7100103f); // cmp w1, #4 (32-bit!)
  for (let i = 0; i < 4; i++) armNarrowCode[i] = cmpW1[i]!;
  const armNarrowElf = buildStandaloneJumpTableElf({
    arch: "aarch64",
    code: armNarrowCode,
    roBytes: armBase.roBytes,
  });
  const armNarrowRes = verifyElf(armNarrowElf.image, {
    layout: "standalone",
    arch: AARCH64_ARCH,
    ranges: armNarrowElf.ranges,
    profile: LEAF_ARM64_PROFILE,
  });
  assert.equal(armNarrowRes.ok, false);
  assert.equal(armNarrowRes.code, "jump-table-unbounded");

  // 5. Positive counterpart: direct caller passing rsi = 0x1_0000_0000 into a callee with
  //    in-routine 32-bit zero-extension (`mov eax, esi`) followed by 32-bit `cmp eax, 4; jae default`
  //    and 64-bit `[rcx + rax*4]` is sound for every 64-bit caller argument and verifies.
  const leaEndZeroExt = calleeVa + 0x0e; // 2B mov + 3B cmp + 2B jae + 7B lea = 14B (0x0e)
  const dispZeroExt = tableVa - leaEndZeroExt;
  const zeroExtCode = [
    0x89, 0xf0,                               // 00: mov eax, esi (zero-extends low 32 bits into rax)
    0x83, 0xf8, 0x04,                         // 02: cmp eax, 4   (32-bit guard on zero-extended rax)
    0x73, 0x10,                               // 05: jae 0x17 (default)
    0x48, 0x8d, 0x0d, ...le32(dispZeroExt),   // 07: lea rcx, [rip + disp]
    0x48, 0x63, 0x04, 0x81,                   // 0e: movsxd rax, dword ptr [rcx + rax*4]
    0x48, 0x01, 0xc8,                         // 12: add rax, rcx
    0xff, 0xe0,                               // 15: jmp rax
    0xb8, 0xff, 0x00, 0x00, 0x00, 0xc3,       // 17: default
    0xb8, 0x0a, 0x00, 0x00, 0x00, 0xc3,       // 1d: case 0
    0xb8, 0x14, 0x00, 0x00, 0x00, 0xc3,       // 23: case 1
    0xb8, 0x1e, 0x00, 0x00, 0x00, 0xc3,       // 29: case 2
    0xb8, 0x28, 0x00, 0x00, 0x00, 0xc3,       // 2f: case 3
  ];
  const zeroExtRo: number[] = [];
  for (const off of [0x1d, 0x23, 0x29, 0x2f]) {
    zeroExtRo.push(...le32((calleeVa + off) - tableVa));
  }
  const envGood = buildStandaloneJumpTableElf({
    arch: "x86_64",
    code: ENVELOPE_BYTES,
    roBytes: zeroExtRo,
  });
  for (let i = 0; i < directCaller.length; i++) envGood.image[callerOff + i] = directCaller[i]!;
  for (let i = 0; i < zeroExtCode.length; i++) envGood.image[calleeOff + i] = zeroExtCode[i]!;
  const envGoodRanges: AuthoredRange[] = [
    { range_id: "caller", file_offset: callerOff, capacity: 0x80, used_length: directCaller.length, allowed_edges: [] },
    { range_id: "safe_switch", file_offset: calleeOff, capacity: 0x80, used_length: zeroExtCode.length, allowed_edges: [] },
  ];
  const envGoodRes = verifyElf(envGood.image, {
    layout: "envelope",
    ranges: envGoodRanges,
    profile: FUNC_V2_PROFILE,
  });
  assert.equal(envGoodRes.ok, true, `self-contained zero-extended switch must verify: ${envGoodRes.code}: ${envGoodRes.message}`);
});

test("verifyElf invalidates frame spill slots across stack-aliasing stores in non-returning jump-table spans", () => {
  const tableVa = 0x400400;
  const spanOff = 0x1100;
  const spanVa = 0x400000 + spanOff;

  // Non-returning x86-64 span that spills bounded 0 into [rsp], overwrites [rsp] through a
  // stack alias (`lea rdx, [rsp]; mov [rdx], rax` with rax = 0x1_0000_0000), reloads rsi
  // from [rsp], applies a narrow 32-bit `cmp esi, 4; jae`, and dispatches via 64-bit rsi.
  const buildAliasSpillSwitch = (codeVa: number, indexedAlias: boolean): { code: number[]; roBytes: number[] } => {
    const aliasSetup: number[] = indexedAlias
      ? [
          0x31, 0xd2,                                             // xor edx, edx
          0x48, 0xb8, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, // movabs rax, 0x1_0000_0000
          0x48, 0x89, 0x04, 0x14,                                 // mov qword ptr [rsp + rdx], rax
        ]
      : [
          0x48, 0x8d, 0x14, 0x24,                                 // lea rdx, [rsp]
          0x48, 0xb8, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, // movabs rax, 0x1_0000_0000
          0x48, 0x89, 0x02,                                       // mov qword ptr [rdx], rax
        ];
    const prefix: number[] = [
      0x48, 0x83, 0xec, 0x10,                                     // sub rsp, 16
      0x48, 0xc7, 0x04, 0x24, 0x00, 0x00, 0x00, 0x00,             // mov qword ptr [rsp], 0
      ...aliasSetup,
      0x48, 0x8b, 0x34, 0x24,                                     // mov rsi, qword ptr [rsp]
      0x83, 0xfe, 0x04,                                           // cmp esi, 4 (32-bit!)
      0x73, 0x10,                                                 // jae +16 (default)
    ];
    const leaEndVa = codeVa + prefix.length + 7;
    const disp = tableVa - leaEndVa;
    const dispatch: number[] = [
      0x48, 0x8d, 0x0d, ...le32(disp),                            // lea rcx, [rip + disp]
      0x48, 0x63, 0x04, 0xb1,                                     // movsxd rax, dword ptr [rcx + rsi*4]
      0x48, 0x01, 0xc8,                                           // add rax, rcx
      0xff, 0xe0,                                                 // jmp rax
    ];
    const defaultOff = prefix.length + dispatch.length;
    const cases: number[] = [
      0xeb, 0xfe, // default: jmp self (non-returning)
      0xeb, 0xfe, // case 0
      0xeb, 0xfe, // case 1
      0xeb, 0xfe, // case 2
      0xeb, 0xfe, // case 3
    ];
    const code = [...prefix, ...dispatch, ...cases];
    const roBytes: number[] = [];
    for (let c = 0; c < 4; c++) {
      const targetOff = defaultOff + 2 + c * 2;
      roBytes.push(...le32((codeVa + targetOff) - tableVa));
    }
    return { code, roBytes };
  };

  // 1. Pinned-envelope ELF64 negative (`lea rdx, [rsp]; mov [rdx], rax`): must fail closed with `elf-syscall`.
  const aliasEnv = buildAliasSpillSwitch(spanVa, false);
  const envElf = buildStandaloneJumpTableElf({
    arch: "x86_64",
    code: ENVELOPE_BYTES,
    roBytes: aliasEnv.roBytes,
  });
  for (let i = 0; i < aliasEnv.code.length; i++) envElf.image[spanOff + i] = aliasEnv.code[i]!;
  const envRes = verifyElf(envElf.image, {
    layout: "envelope",
    ranges: [
      { range_id: "alias_switch", file_offset: spanOff, capacity: 0x80, used_length: aliasEnv.code.length, allowed_edges: [] },
    ],
    profile: FUNC_V2_PROFILE,
  });
  assert.equal(envRes.ok, false, "stack-alias spill overwrite must fail closed in envelope ELF");
  assert.equal(envRes.code, "elf-syscall");
  assert.match(envRes.message, /alias_switch/);

  // 2. Standalone x86-64 negative (`lea rdx, [rsp]` AND indexed `[rsp + rdx]`): must fail closed with `jump-table-unbounded`.
  for (const indexed of [false, true]) {
    const standalone = buildAliasSpillSwitch(0x401000, indexed);
    const sElf = buildStandaloneJumpTableElf({
      arch: "x86_64",
      code: standalone.code,
      roBytes: standalone.roBytes,
    });
    const sRes = verifyElf(sElf.image, {
      layout: "standalone",
      ranges: sElf.ranges,
      profile: FUNC_V2_PROFILE,
    });
    assert.equal(sRes.ok, false, `stack-alias spill overwrite (indexed=${String(indexed)}) must fail closed`);
    assert.equal(sRes.code, "jump-table-unbounded");
  }

  // 3. Standalone AArch64 negative: `sub sp, sp, #16; str xzr, [sp]; add x2, sp, #0; movz x5, #1, lsl #32; str x5, [x2]; ldr x1, [sp]; cmp w1, #4; b.hs default; ...`
  const armCodeVa = 0x401000;
  const adrOff = 0x20;
  const armAliasCode = arm64Words([
    0xd10043ff,                              // 00: sub sp, sp, #16
    0xf90003ff,                              // 04: str xzr, [sp]
    0x910003e2,                              // 08: mov x2, sp (add x2, sp, #0)
    0xd2c00025,                              // 0c: movz x5, #1, lsl #32
    0xf9000045,                              // 10: str x5, [x2] (overwrites [sp] via alias!)
    0xf94003e1,                              // 14: ldr x1, [sp]
    0x7100103f,                              // 18: cmp w1, #4 (32-bit!)
    0x540000a2,                              // 1c: b.hs +20 (0x30: default)
    arm64AdrWord(3, tableVa - (armCodeVa + adrOff)), // 20: adr x3, tableVa
    0xb8a17864,                              // 24: ldrsw x4, [x3, x1, lsl #2]
    0x8b040064,                              // 28: add x4, x3, x4
    0xd61f0080,                              // 2c: br x4
    0x14000000,                              // 30: default: b . (non-returning)
    0x14000000,                              // 34: case 0
    0x14000000,                              // 38: case 1
    0x14000000,                              // 3c: case 2
    0x14000000,                              // 40: case 3
  ]);
  const armAliasRo: number[] = [];
  for (const off of [0x34, 0x38, 0x3c, 0x40]) {
    armAliasRo.push(...le32((armCodeVa + off) - tableVa));
  }
  const armAliasElf = buildStandaloneJumpTableElf({
    arch: "aarch64",
    code: armAliasCode,
    roBytes: armAliasRo,
  });
  const armAliasRes = verifyElf(armAliasElf.image, {
    layout: "standalone",
    arch: AARCH64_ARCH,
    ranges: armAliasElf.ranges,
    profile: LEAF_ARM64_PROFILE,
  });
  assert.equal(armAliasRes.ok, false, "AArch64 stack-alias spill overwrite must fail closed");
  assert.equal(armAliasRes.code, "jump-table-unbounded");
});

function arm64AdrpWord(rd: number, pageDeltaPages: number): number {
  const immlo = pageDeltaPages & 3;
  const immhi = (pageDeltaPages >> 2) & 0x7ffff;
  return (0x90000000 | (immlo << 29) | (immhi << 5) | (rd & 31)) >>> 0;
}

function arm64AddImmWord(rd: number, rn: number, imm12: number, shift12: boolean = false): number {
  return (0x91000000 | (shift12 ? 1 << 22 : 0) | ((imm12 & 0xfff) << 10) | ((rn & 31) << 5) | (rd & 31)) >>> 0;
}

test("arm64 adrp+add jump tables: safe >4 GiB page math, single-entry dominance, ELF verification, and negatives", () => {
  // Helper: build an AArch64 `adrp x3, #pageDelta; add x3, x3, #pageOff` jump table switch.
  const buildAdrpSwitch = (codeVa: number, tableVa: number): { code: number[]; roBytes: number[]; ctx: JumpTableContext } => {
    const adrpVa = codeVa + 0x08;
    const pcPage = Math.floor(adrpVa / 4096);
    const tblPage = Math.floor(tableVa / 4096);
    const pageDelta = tblPage - pcPage;
    const pageOff = tableVa - tblPage * 4096;
    const code = arm64Words([
      0xf100103f,                           // 00: cmp x1, #4
      0x540000c2,                           // 04: b.hs +24 (0x1c: default)
      arm64AdrpWord(3, pageDelta),          // 08: adrp x3, #pageDelta
      arm64AddImmWord(3, 3, pageOff),       // 0c: add x3, x3, #pageOff
      0xb8a17864,                           // 10: ldrsw x4, [x3, x1, lsl #2]
      0x8b040064,                           // 14: add x4, x3, x4
      0xd61f0080,                           // 18: br x4
      0xd2801fe0, 0xd65f03c0,               // 1c: default -> 0xff
      0xd2800140, 0xd65f03c0,               // 24: case 0 -> 10
      0xd2800280, 0xd65f03c0,               // 2c: case 1 -> 20
      0xd28003c0, 0xd65f03c0,               // 34: case 2 -> 30
      0xd2800500, 0xd65f03c0,               // 3c: case 3 -> 40
    ]);
    const roBytes: number[] = [];
    for (const off of [0x24, 0x2c, 0x34, 0x3c]) {
      roBytes.push(...le32((codeVa + off) - tableVa));
    }
    return { code, roBytes, ctx: { codeVa, roRegions: [{ va: tableVa, bytes: roBytes }], isPie: true } };
  };

  // 1. Positive: >4 GiB virtual address (`0x5555_5555_5000` -> `0x5555_5555_6400`), proving
  //    `Math.floor(va / 4096) * 4096` avoids 32-bit JS bitwise truncation!
  const hiCodeVa = 0x555555555000;
  const hiTableVa = 0x555555556400;
  const hi = buildAdrpSwitch(hiCodeVa, hiTableVa);
  const hiDec = decodeArm64Leaf(hi.code);
  assert.equal(hiDec.ok, true);
  if (hiDec.ok) {
    assert.equal(crossCheckArm64(hi.code, hiDec.insns).ok, true);
  }
  const hiLeaf = verifyLeaf(hi.code, LEAF_ARM64_PROFILE, null, null, null, "bytes", null, hi.ctx);
  assert.equal(hiLeaf.ok, true, `>4GiB adrp+add switch must verify: ${hiLeaf.code}: ${hiLeaf.message}`);
  assert.equal(hiLeaf.facts?.jumpTables, 1);
  assert.deepEqual(hiLeaf.facts?.jumpTableTargets, [0x24, 0x2c, 0x34, 0x3c]);
  const hiIr = verifyLeafIr(hi.code, LEAF_ARM64_PROFILE, null, null, hi.ctx);
  assert.equal(hiIr.ok, true, `shadow IR must agree on >4GiB adrp+add: ${hiIr.code}: ${hiIr.message}`);

  // 2. Positive: unhardened standalone ELF64 with `adrp + add` jump table passes `verifyElf`.
  const elfSw = buildAdrpSwitch(0x401000, 0x400400);
  const elfImg = buildStandaloneJumpTableElf({ arch: "aarch64", code: elfSw.code, roBytes: elfSw.roBytes });
  const elfOk = verifyElf(elfImg.image, {
    layout: "standalone",
    arch: AARCH64_ARCH,
    ranges: elfImg.ranges,
    profile: LEAF_ARM64_PROFILE,
  });
  assert.equal(elfOk.ok, true, `unhardened AArch64 adrp+add ELF must verify: ${elfOk.code}: ${elfOk.message}`);

  // 3. Positive: page-aligned `adrp` jump table (offset 0 into page, no `add`) verifies.
  const pageCodeVa = 0x401000;
  const pageTableVa = 0x402000;
  const pageOnlyCode = arm64Words([
    0xf100103f,                    // 00: cmp x1, #4
    0x540000a2,                    // 04: b.hs +20 (0x18: default)
    arm64AdrpWord(3, 1),           // 08: adrp x3, #4096 (-> 0x402000)
    0xb8a17864,                    // 0c: ldrsw x4, [x3, x1, lsl #2]
    0x8b040064,                    // 10: add x4, x3, x4
    0xd61f0080,                    // 14: br x4
    0xd2801fe0, 0xd65f03c0,        // 18: default
    0xd2800140, 0xd65f03c0,        // 20: case 0
    0xd2800280, 0xd65f03c0,        // 28: case 1
    0xd28003c0, 0xd65f03c0,        // 30: case 2
    0xd2800500, 0xd65f03c0,        // 38: case 3
  ]);
  const pageOnlyRo: number[] = [];
  for (const off of [0x20, 0x28, 0x30, 0x38]) pageOnlyRo.push(...le32((pageCodeVa + off) - pageTableVa));
  const pageRes = verifyLeaf(pageOnlyCode, LEAF_ARM64_PROFILE, null, null, null, "bytes", null, {
    codeVa: pageCodeVa,
    roRegions: [{ va: pageTableVa, bytes: pageOnlyRo }],
    isPie: true,
  });
  assert.equal(pageRes.ok, true, `page-aligned adrp switch must verify: ${pageRes.code}: ${pageRes.message}`);

  // 4. Negative: mid-pair branch jumping directly onto `add` (bypassing `adrp`) fails closed.
  const midPairCode = arm64Words([
    0xf100103f,                    // 00: cmp x1, #4
    0x540000e2,                    // 04: b.hs +28 (0x20: default)
    0x54000040,                    // 08: b.eq +8  (0x10: lands directly on `add`, bypassing `adrp`!)
    arm64AdrpWord(3, -1),          // 0c: adrp x3, #-4096
    arm64AddImmWord(3, 3, 0x400),  // 10: add x3, x3, #0x400  <-- mid-pair target!
    0xb8a17864,                    // 14: ldrsw x4, [x3, x1, lsl #2]
    0x8b040064,                    // 18: add x4, x3, x4
    0xd61f0080,                    // 1c: br x4
    0xd2801fe0, 0xd65f03c0,        // 20: default
    0xd2800140, 0xd65f03c0,        // 28: case 0
    0xd2800280, 0xd65f03c0,        // 30: case 1
    0xd28003c0, 0xd65f03c0,        // 38: case 2
    0xd2800500, 0xd65f03c0,        // 40: case 3
  ]);
  const midPairRo: number[] = [];
  for (const off of [0x28, 0x30, 0x38, 0x40]) midPairRo.push(...le32((0x401000 + off) - 0x400400));
  const midPairRes = verifyLeaf(midPairCode, LEAF_ARM64_PROFILE, null, null, null, "bytes", null, {
    codeVa: 0x401000,
    roRegions: [{ va: 0x400400, bytes: midPairRo }],
    isPie: true,
  });
  assert.equal(midPairRes.ok, false, "mid-pair branch onto `add` must fail closed");
  assert.equal(midPairRes.code, "unproven-indirect-jump");

  // 5. Negative: hardened BTI/PAC required refuses `adrp + add` jump table whose targets lack `bti j`.
  const hardSw = buildAdrpSwitch(0x401004, 0x400400);
  const hardElf = buildStandaloneJumpTableElf({
    arch: "aarch64",
    code: [...arm64Words([0xd503233f]), ...hardSw.code],
    roBytes: hardSw.roBytes,
    withHardeningNote: true,
  });
  const hardRes = verifyElf(hardElf.image, {
    layout: "standalone",
    arch: AARCH64_ARCH,
    ranges: hardElf.ranges,
    profile: LEAF_ARM64_PROFILE,
    btiPac: "required",
  });
  assert.equal(hardRes.ok, false);
  assert.equal(hardRes.code, "elf-bti-pac");
});

test("arm64 standalone .rodata adr and adrp+add: read-only loads verify in leaf, shadow IR, and ELF; writes, OOB, and mid-pair fail closed", () => {
  const codeVa = 0x401000;
  const roVa = 0x400400;
  const roData = [...le32(0x11223344), ...le32(0x55667788), ...le32(0x99aabbcc), ...le32(0xddeeff00)];
  const ctx: JumpTableContext = {
    codeVa,
    roRegions: [{ va: roVa, bytes: roData }],
    isPie: true,
  };

  // 1. Positive: standalone `adrp x3, #-4096; add x3, x3, #0x400; ldr w0, [x3]; ret`
  const adrpRead = arm64Words([
    arm64AdrpWord(3, -1),          // 00: adrp x3, #-4096 (-> 0x400000)
    arm64AddImmWord(3, 3, 0x400),  // 04: add x3, x3, #0x400 (-> 0x400400)
    0xb9400060,                    // 08: ldr w0, [x3]
    0xd65f03c0,                    // 0c: ret
  ]);
  const r1 = verifyLeaf(adrpRead, LEAF_ARM64_PROFILE, null, null, null, "bytes", null, ctx);
  assert.equal(r1.ok, true, `standalone adrp+add rodata read must verify: ${r1.code}: ${r1.message}`);
  const r1Ir = verifyLeafIr(adrpRead, LEAF_ARM64_PROFILE, null, null, ctx);
  assert.equal(r1Ir.ok, true, `shadow IR must agree on standalone adrp+add read: ${r1Ir.code}: ${r1Ir.message}`);
  const elf1 = buildStandaloneJumpTableElf({ arch: "aarch64", code: adrpRead, roBytes: roData });
  const elf1Res = verifyElf(elf1.image, { layout: "standalone", arch: AARCH64_ARCH, ranges: elf1.ranges, profile: LEAF_ARM64_PROFILE });
  assert.equal(elf1Res.ok, true, `verifyElf must accept standalone adrp+add rodata read: ${elf1Res.code}: ${elf1Res.message}`);

  // 2. Positive: bounded indexed read `cmp x1, #4; b.hs done; adrp x3, #-4096; add x3, x3, #0x400; ldr w0, [x3, x1, lsl #2]; ret; done: mov x0, #0; ret`
  const indexedRead = arm64Words([
    0xf100103f,                    // 00: cmp x1, #4
    0x540000a2,                    // 04: b.hs +20 (0x18)
    arm64AdrpWord(3, -1),          // 08: adrp x3, #-4096
    arm64AddImmWord(3, 3, 0x400),  // 0c: add x3, x3, #0x400
    0xb8617860,                    // 10: ldr w0, [x3, x1, lsl #2]
    0xd65f03c0,                    // 14: ret
    0xd2800000,                    // 18: mov x0, #0
    0xd65f03c0,                    // 1c: ret
  ]);
  const r2 = verifyLeaf(indexedRead, LEAF_ARM64_PROFILE, null, null, null, "bytes", null, ctx);
  assert.equal(r2.ok, true, `indexed adrp+add rodata read must verify: ${r2.code}: ${r2.message}`);
  const r2Ir = verifyLeafIr(indexedRead, LEAF_ARM64_PROFILE, null, null, ctx);
  assert.equal(r2Ir.ok, true, `shadow IR must agree on indexed adrp+add read: ${r2Ir.code}: ${r2Ir.message}`);

  // 3. Positive: standalone `adr x3, #disp; ldr w0, [x3]; ret` targeting `.rodata`
  const adrRead = arm64Words([
    arm64AdrWord(3, roVa - codeVa),
    0xb9400060,
    0xd65f03c0,
  ]);
  const r3 = verifyLeaf(adrRead, LEAF_ARM64_PROFILE, null, null, null, "bytes", null, ctx);
  assert.equal(r3.ok, true, `standalone adr rodata read must verify: ${r3.code}: ${r3.message}`);
  const r3Ir = verifyLeafIr(adrRead, LEAF_ARM64_PROFILE, null, null, ctx);
  assert.equal(r3Ir.ok, true, `shadow IR must agree on standalone adr read: ${r3Ir.code}: ${r3Ir.message}`);

  // 4. Negative: write through `.rodata` pointer (`str w0, [x3]`) fails closed!
  const roWrite = arm64Words([
    arm64AdrpWord(3, -1),
    arm64AddImmWord(3, 3, 0x400),
    0xb9000060, // str w0, [x3]
    0xd65f03c0,
  ]);
  const wRes = verifyLeaf(roWrite, LEAF_ARM64_PROFILE, null, null, null, "bytes", null, ctx);
  assert.equal(wRes.ok, false, "write through rodata pointer must fail closed");
  assert.equal(wRes.code, "illegal-memory-access");

  // 5. Negative: OOB read past end of `.rodata` (`ldr w0, [x3, #16]`) fails closed!
  const roOob = arm64Words([
    arm64AdrpWord(3, -1),
    arm64AddImmWord(3, 3, 0x400),
    0xb9401060, // ldr w0, [x3, #16] (roData is 16 bytes -> OOB!)
    0xd65f03c0,
  ]);
  const oobRes = verifyLeaf(roOob, LEAF_ARM64_PROFILE, null, null, null, "bytes", null, ctx);
  assert.equal(oobRes.ok, false, "OOB read past rodata end must fail closed");
  assert.equal(oobRes.code, "illegal-memory-access");

  // 6. Negative: mid-pair branch onto `add` in standalone `adrp + add` fails closed in both verifyLeaf and verifyElf!
  const midPairStandalone = arm64Words([
    0xb4000040,                    // 00: cbz x0, +8 (0x08: jumps onto `add`, skipping `adrp`!)
    arm64AdrpWord(3, -1),          // 04: adrp x3, #-4096
    arm64AddImmWord(3, 3, 0x400),  // 08: add x3, x3, #0x400
    0xb9400060,                    // 0c: ldr w0, [x3]
    0xd65f03c0,                    // 10: ret
  ]);
  const mpLeaf = verifyLeaf(midPairStandalone, LEAF_ARM64_PROFILE, null, null, null, "bytes", null, ctx);
  assert.equal(mpLeaf.ok, false);
  assert.equal(mpLeaf.code, "illegal-memory-access");
  const mpElf = buildStandaloneJumpTableElf({ arch: "aarch64", code: midPairStandalone, roBytes: roData });
  const mpElfRes = verifyElf(mpElf.image, { layout: "standalone", arch: AARCH64_ARCH, ranges: mpElf.ranges, profile: LEAF_ARM64_PROFILE });
  assert.equal(mpElfRes.ok, false);
  assert.equal(mpElfRes.code, "illegal-memory-access");

  // 7. Negative: `adrp + add` targeting RW segment (`0x402000`, outside RO `[0x400000, 0x401000)`) fails closed!
  const rwTarget = arm64Words([
    arm64AdrpWord(3, 1),           // 00: adrp x3, #+4096 (-> 0x402000, RW!)
    arm64AddImmWord(3, 3, 0x10),   // 04: add x3, x3, #0x10
    0xd65f03c0,                    // 08: ret
  ]);
  const rwLeaf = verifyLeaf(rwTarget, LEAF_ARM64_PROFILE, null, null, null, "bytes", null, ctx);
  assert.equal(rwLeaf.ok, false);
  assert.equal(rwLeaf.code, "opcode-not-allowed");
  const rwElf = buildStandaloneJumpTableElf({ arch: "aarch64", code: rwTarget, roBytes: roData });
  const rwElfRes = verifyElf(rwElf.image, { layout: "standalone", arch: AARCH64_ARCH, ranges: rwElf.ranges, profile: LEAF_ARM64_PROFILE });
  assert.equal(rwElfRes.ok, false);
  assert.equal(rwElfRes.code, "opcode-not-allowed");

  // 8. Negative: forbidden platform register `x18` in `adrp x18, #-4096` fails closed immediately!
  const adrpX18 = arm64Words([arm64AdrpWord(18, -1), 0xd65f03c0]);
  const x18Res = verifyLeaf(adrpX18, LEAF_ARM64_PROFILE, null, null, null, "bytes", null, ctx);
  assert.equal(x18Res.ok, false);
  assert.equal(x18Res.code, "opcode-not-allowed");

  // 9. Positive (review regression): standalone `adrp + add` load inside a `btiPac: "required"`
  //    hardened ELF (valid `paciasp ... retaa`, no indirect `br` dispatch) verifies cleanly.
  const hardRoLoad = arm64Words([
    0xd503233f,                    // 00: paciasp
    arm64AdrpWord(3, -1),          // 04: adrp x3, #-4096 (-> 0x400000)
    arm64AddImmWord(3, 3, 0x400),  // 08: add x3, x3, #0x400 (-> 0x400400)
    0xb9400060,                    // 0c: ldr w0, [x3]
    0xd65f0bff,                    // 10: retaa
  ]);
  const hardRoElf = buildStandaloneJumpTableElf({
    arch: "aarch64",
    code: hardRoLoad,
    roBytes: roData,
    withHardeningNote: true,
  });
  const hardRoRes = verifyElf(hardRoElf.image, {
    layout: "standalone",
    arch: AARCH64_ARCH,
    ranges: hardRoElf.ranges,
    profile: LEAF_ARM64_PROFILE,
    btiPac: "required",
  });
  assert.equal(
    hardRoRes.ok,
    true,
    `hardened btiPac:required standalone adrp+add load must verify: ${hardRoRes.code}: ${hardRoRes.message}`,
  );

  // 10. Positive + negative (review regression): `adrp + add` pointer satisfies a return contract
  //     declaring logical region `"rodata"` via `regionLogicalId("rodata#seg0") === "rodata"`,
  //     and still enforces exact remaining span bounds.
  const retRoPtr = arm64Words([
    arm64AdrpWord(0, -1),          // 00: adrp x0, #-4096
    arm64AddImmWord(0, 0, 0x400),  // 04: add x0, x0, #0x400
    0xd65f03c0,                    // 08: ret
  ]);
  const makeRoReturnContract = (spanLen: number): RoutineContract => ({
    schema: "zerolang-contract-v2",
    id: "test/rodata_ptr",
    version: "1.0.0",
    target: "linux-aarch64",
    isa_profile: "zerolang-leaf-arm64-v1",
    verification_mode: "self_verified",
    code_sha256: digestBytes(retRoPtr),
    code_bytes: retRoPtr.length,
    rodata: null,
    allowed_entry_offsets: [0],
    abi: {
      params: [],
      returns: [
        {
          reg: "x0",
          name: "tbl",
          kind: "ptr",
          region: "rodata",
          span_bytes: { op: "const", value: spanLen },
          nullable: false,
        },
      ],
      clobbers: ["x0"],
      preserves: [
        "x1", "x2", "x3", "x4", "x5", "x6", "x7", "x8", "x9", "x10",
        "x11", "x12", "x13", "x14", "x15", "x16", "x17", "x18", "x19",
        "x20", "x21", "x22", "x23", "x24", "x25", "x26", "x27", "x28",
        "x29", "x30", "sp", "flags",
      ],
      stack_bytes: 0,
      stack_align: 16,
    },
    memory: { side_effect_class: "pure", disjoint_pairs: [], writes_only_declared_params: true },
    termination: { kind: "straight_line", max_iterations: null },
  });
  const okRet = verifyLeaf(retRoPtr, LEAF_ARM64_PROFILE, null, makeRoReturnContract(16), null, "bytes", null, ctx);
  assert.equal(okRet.ok, true, `return contract declaring region 'rodata' must verify: ${okRet.code}: ${okRet.message}`);
  const okRetIr = verifyLeafIr(retRoPtr, LEAF_ARM64_PROFILE, null, makeRoReturnContract(16), ctx);
  assert.equal(okRetIr.ok, true, `shadow IR must agree on region 'rodata' return: ${okRetIr.code}: ${okRetIr.message}`);

  const overRet = verifyLeaf(retRoPtr, LEAF_ARM64_PROFILE, null, makeRoReturnContract(32), null, "bytes", null, ctx);
  assert.equal(overRet.ok, false, "over-claimed rodata return span must fail closed");
  assert.equal(overRet.code, "return-range-violation");

  // 11. Security regression: a helper returning static `.rodata` under `region: "rodata"` whose
  //     read parameter accepts `["rodata", "scratch"]` MUST NOT inherit writable provenance from
  //     a caller passing writable `"scratch"` — a subsequent store to the returned pointer must
  //     fail closed (both via direct `str` and via passing to a writable callee param), while a
  //     bounded read verifies cleanly.
  const helperWithScratchParam: RoutineContract = {
    schema: "zerolang-contract-v2",
    id: "test/rodata_or_scratch_helper",
    version: "1.0.0",
    target: "linux-aarch64",
    isa_profile: "zerolang-leaf-arm64-v1",
    verification_mode: "self_verified",
    code_sha256: digestBytes(retRoPtr),
    code_bytes: retRoPtr.length,
    rodata: null,
    allowed_entry_offsets: [0],
    abi: {
      params: [
        {
          reg: "x0",
          name: "hint",
          kind: "ptr",
          regions: ["rodata", "scratch"],
          access: "read",
          span_bytes: { op: "const", value: 16 },
          align: 1,
          nullable: false,
        },
      ],
      returns: [
        {
          reg: "x0",
          name: "tbl",
          kind: "ptr",
          region: "rodata",
          span_bytes: { op: "const", value: 16 },
          nullable: false,
        },
      ],
      clobbers: ["x0"],
      preserves: [
        "x1", "x2", "x3", "x4", "x5", "x6", "x7", "x8", "x9", "x10",
        "x11", "x12", "x13", "x14", "x15", "x16", "x17", "x18", "x19",
        "x20", "x21", "x22", "x23", "x24", "x25", "x26", "x27", "x28",
        "x29", "x30", "sp", "flags",
      ],
      stack_bytes: 0,
      stack_align: 16,
    },
    memory: { side_effect_class: "pure", disjoint_pairs: [], writes_only_declared_params: true },
    termination: { kind: "straight_line", max_iterations: null },
  };
  // First confirm the helper itself verifies under its contract.
  const helperSelf = verifyLeaf(retRoPtr, LEAF_ARM64_PROFILE, null, helperWithScratchParam, null, "bytes", null, ctx);
  assert.equal(helperSelf.ok, true, `helper must self-verify: ${helperSelf.code}: ${helperSelf.message}`);

  const makeCallerContract = (codeBytes: number[]): RoutineContract => ({
    schema: "zerolang-contract-v2",
    id: "test/rodata_caller",
    version: "1.0.0",
    target: "linux-aarch64",
    isa_profile: "zerolang-neon-arm64-v1",
    verification_mode: "self_verified",
    code_sha256: digestBytes(codeBytes),
    code_bytes: codeBytes.length,
    rodata: null,
    allowed_entry_offsets: [0],
    abi: {
      params: [
        {
          reg: "x0",
          name: "scratch_buf",
          kind: "ptr",
          regions: ["scratch"],
          access: "readwrite",
          span_bytes: { op: "const", value: 64 },
          align: 4,
          nullable: false,
        },
      ],
      returns: [
        { reg: "x0", name: "val", kind: "int", width: 32, signed: false, min: 0, max: 0xffffffff },
      ],
      clobbers: ["x0", "x1"],
      preserves: [
        "x2", "x3", "x4", "x5", "x6", "x7", "x8", "x9", "x10",
        "x11", "x12", "x13", "x14", "x15", "x16", "x17", "x18", "x19",
        "x20", "x21", "x22", "x23", "x24", "x25", "x26", "x27", "x28",
        "x29", "x30", "sp", "flags",
      ],
      stack_bytes: 16,
      stack_align: 16,
    },
    memory: { side_effect_class: "mem_write", disjoint_pairs: [], writes_only_declared_params: true },
    termination: { kind: "straight_line", max_iterations: null },
  });

  const makeCallCtx = (callee: RoutineContract): CallContext => ({
    callerRangeId: "test/rodata_caller",
    callerVa: 0x401000,
    targets: [
      {
        rangeId: callee.id,
        entryVa: 0x401104,
        allowedOffsets: [0],
        contract: callee,
        callees: [],
      },
    ],
  });

  // Negative caller: passes writable `scratch` (`x0`) to helper, then stores `str wzr, [x0]`!
  //   00: stp x29, x30, [sp, #-16]!   (a9bf7bfd)
  //   04: bl +0x100                   (94000040 -> target 0x401104)
  //   08: str wzr, [x0]               (b900001f -> MUST FAIL: static rodata is read-only!)
  //   0c: mov w0, #0                  (52800000)
  //   10: ldp x29, x30, [sp], #16     (a8c17bfd)
  //   14: ret                         (d65f03c0)
  const callerStoreCode = arm64Words([0xa9bf7bfd, 0x94000040, 0xb900001f, 0x52800000, 0xa8c17bfd, 0xd65f03c0]);
  const callTargets = makeCallCtx(helperWithScratchParam);
  const storeRes = verifyLeaf(callerStoreCode, NEON_ARM64_PROFILE, callTargets, makeCallerContract(callerStoreCode));
  assert.equal(storeRes.ok, false, "store through static rodata returned by helper(scratch) must be rejected");
  assert.equal(storeRes.code, "illegal-memory-access");
  assert.match(storeRes.message, /read-only/);
  const storeIrRes = verifyLeafIr(callerStoreCode, NEON_ARM64_PROFILE, callTargets, makeCallerContract(callerStoreCode));
  assert.equal(storeIrRes.ok, false, "shadow IR must also reject store through static rodata return");
  assert.equal(storeIrRes.code, "illegal-memory-access");

  // Positive caller: passes writable `scratch` (`x0`) to helper, then reads `ldr w0, [x0]` -> PASSES!
  const callerReadCode = arm64Words([0xa9bf7bfd, 0x94000040, 0xb9400000, 0xa8c17bfd, 0xd65f03c0]);
  const readRes = verifyLeaf(callerReadCode, NEON_ARM64_PROFILE, callTargets, makeCallerContract(callerReadCode));
  assert.equal(readRes.ok, true, `bounded read through rodata return must pass: ${readRes.code}: ${readRes.message}`);
  const readIrRes = verifyLeafIr(callerReadCode, NEON_ARM64_PROFILE, callTargets, makeCallerContract(callerReadCode));
  assert.equal(readIrRes.ok, true, `shadow IR must agree on bounded read: ${readIrRes.code}: ${readIrRes.message}`);

  // Negative caller (OOB read past 16-byte rodata span, even though scratch was 64 bytes!):
  const callerOobCode = arm64Words([0xa9bf7bfd, 0x94000040, 0xb9401000, 0xa8c17bfd, 0xd65f03c0]); // ldr w0, [x0, #16]
  const oobCallRes = verifyLeaf(callerOobCode, NEON_ARM64_PROFILE, callTargets, makeCallerContract(callerOobCode));
  assert.equal(oobCallRes.ok, false, "OOB read past helper's 16-byte rodata span must fail closed");
  assert.equal(oobCallRes.code, "illegal-memory-access");

  // Also test 0-arg static rodata helper (`params: []`): read passes, store fails closed!
  const zeroArgTargets = makeCallCtx(makeRoReturnContract(16));
  const zeroReadRes = verifyLeaf(callerReadCode, NEON_ARM64_PROFILE, zeroArgTargets, makeCallerContract(callerReadCode));
  assert.equal(zeroReadRes.ok, true, `0-arg rodata helper read must pass: ${zeroReadRes.code}: ${zeroReadRes.message}`);
  const zeroStoreRes = verifyLeaf(callerStoreCode, NEON_ARM64_PROFILE, zeroArgTargets, makeCallerContract(callerStoreCode));
  assert.equal(zeroStoreRes.ok, false, "store through 0-arg static rodata helper must fail closed");
  assert.equal(zeroStoreRes.code, "illegal-memory-access");

  // 12. Security regression (disjointness / unknown interior offset):
  //     When `helper(scratch)` may return an interior pointer anywhere inside the 64-byte
  //     `scratch` buffer (with 16-byte span -> offset in `[0, 48]`), passing `(returned_x0, scratch + 16)`
  //     to a callee requiring `disjoint_pairs: [["x0", "x1"]]` MUST fail closed (`aliasing-unproven`)
  //     because the synthetic `rodata#ret` candidate must not clamp `offHi` down to `0`.
  const disjointConsumer: RoutineContract = {
    schema: "zerolang-contract-v2",
    id: "test/disjoint_reader",
    version: "1.0.0",
    target: "linux-aarch64",
    isa_profile: "zerolang-leaf-arm64-v1",
    verification_mode: "self_verified",
    code_sha256: digestBytes(retRoPtr),
    code_bytes: retRoPtr.length,
    rodata: null,
    allowed_entry_offsets: [0],
    abi: {
      params: [
        {
          reg: "x0",
          name: "a",
          kind: "ptr",
          regions: ["rodata", "scratch"],
          access: "read",
          span_bytes: { op: "const", value: 16 },
          align: 1,
          nullable: false,
        },
        {
          reg: "x1",
          name: "b",
          kind: "ptr",
          regions: ["scratch"],
          access: "read",
          span_bytes: { op: "const", value: 16 },
          align: 1,
          nullable: false,
        },
      ],
      returns: [
        { reg: "x0", name: "val", kind: "int", width: 32, signed: false, min: 0, max: 0xffffffff },
      ],
      clobbers: ["x0"],
      preserves: [
        "x1", "x2", "x3", "x4", "x5", "x6", "x7", "x8", "x9", "x10",
        "x11", "x12", "x13", "x14", "x15", "x16", "x17", "x18", "x19",
        "x20", "x21", "x22", "x23", "x24", "x25", "x26", "x27", "x28",
        "x29", "x30", "sp", "flags",
      ],
      stack_bytes: 0,
      stack_align: 16,
    },
    memory: { side_effect_class: "pure", disjoint_pairs: [["x0", "x1"]], writes_only_declared_params: true },
    termination: { kind: "straight_line", max_iterations: null },
  };
  // Caller:
  //   00: stp x29, x30, [sp, #-32]!   (a9be7bfd)
  //   04: str x19, [sp, #16]          (f9000bf3)
  //   08: mov x19, x0                 (aa0003f3)  // save scratch base
  //   0c: bl +0xf8 (-> 0x401104)      (9400003e)  // x0 = helper(scratch)
  //   10: add x1, x19, #16            (91004261)  // x1 = scratch + 16
  //   14: bl +0x1f0 (-> 0x401204)     (9400007c)  // disjoint_reader(x0, scratch + 16) -> MUST FAIL!
  //   18: ldr x19, [sp, #16]          (f9400bf3)
  //   1c: ldp x29, x30, [sp], #32     (a8c27bfd)
  //   20: ret                         (d65f03c0)
  const overlapCallerCode = arm64Words([
    0xa9be7bfd, 0xf9000bf3, 0xaa0003f3, 0x9400003e, 0x91004261, 0x9400007c, 0xf9400bf3, 0xa8c27bfd, 0xd65f03c0,
  ]);
  const overlapContract = makeCallerContract(overlapCallerCode);
  overlapContract.abi.stack_bytes = 32;
  const overlapCtx: CallContext = {
    callerRangeId: "test/rodata_caller",
    callerVa: 0x401000,
    targets: [
      { rangeId: helperWithScratchParam.id, entryVa: 0x401104, allowedOffsets: [0], contract: helperWithScratchParam, callees: [] },
      { rangeId: disjointConsumer.id, entryVa: 0x401204, allowedOffsets: [0], contract: disjointConsumer, callees: [] },
    ],
  };
  const overlapRes = verifyLeaf(overlapCallerCode, NEON_ARM64_PROFILE, overlapCtx, overlapContract);
  assert.equal(overlapRes.ok, false, "overlapping interior scratch return passed to disjoint_pairs must fail closed");
  assert.equal(overlapRes.code, "aliasing-unproven");
  const overlapIrRes = verifyLeafIr(overlapCallerCode, NEON_ARM64_PROFILE, overlapCtx, overlapContract);
  assert.equal(overlapIrRes.ok, false, "shadow IR must also reject overlapping interior scratch return");
  assert.equal(overlapIrRes.code, "aliasing-unproven");

  // 13. Review regression (multi-return `rodata` spans):
  //     A callee returning TWO `rodata` pointers (`x0`: 16 bytes, `x1`: 32 bytes) must give each
  //     return register its own region ID so `x0`'s shorter span never shrinks `x1`'s 32-byte span.
  const multiRoHelper: RoutineContract = {
    schema: "zerolang-contract-v2",
    id: "test/multi_rodata_helper",
    version: "1.0.0",
    target: "linux-aarch64",
    isa_profile: "zerolang-leaf-arm64-v1",
    verification_mode: "self_verified",
    code_sha256: digestBytes(retRoPtr),
    code_bytes: retRoPtr.length,
    rodata: null,
    allowed_entry_offsets: [0],
    abi: {
      params: [],
      returns: [
        { reg: "x0", name: "short_tbl", kind: "ptr", region: "rodata", span_bytes: { op: "const", value: 16 }, nullable: false },
        { reg: "x1", name: "long_tbl", kind: "ptr", region: "rodata", span_bytes: { op: "const", value: 32 }, nullable: false },
      ],
      clobbers: ["x0", "x1"],
      preserves: [
        "x2", "x3", "x4", "x5", "x6", "x7", "x8", "x9", "x10",
        "x11", "x12", "x13", "x14", "x15", "x16", "x17", "x18", "x19",
        "x20", "x21", "x22", "x23", "x24", "x25", "x26", "x27", "x28",
        "x29", "x30", "sp", "flags",
      ],
      stack_bytes: 0,
      stack_align: 16,
    },
    memory: { side_effect_class: "pure", disjoint_pairs: [], writes_only_declared_params: true },
    termination: { kind: "straight_line", max_iterations: null },
  };
  const multiRoCtx = makeCallCtx(multiRoHelper);
  // Positive: reads `ldr w0, [x0, #12]` (within 16 B) and `ldr w1, [x1, #28]` (within 32 B) -> PASSES!
  const multiReadOk = arm64Words([
    0xa9bf7bfd, // stp x29, x30, [sp, #-16]!
    0x94000040, // bl +0x100 (-> 0x401104)
    0xb9400c00, // ldr w0, [x0, #12]
    0xb9401c21, // ldr w1, [x1, #28]
    0x0b010000, // add w0, w0, w1
    0xa8c17bfd, // ldp x29, x30, [sp], #16
    0xd65f03c0, // ret
  ]);
  const multiOkRes = verifyLeaf(multiReadOk, NEON_ARM64_PROFILE, multiRoCtx, makeCallerContract(multiReadOk));
  assert.equal(multiOkRes.ok, true, `distinct multi-return rodata spans must preserve longer 32B span: ${multiOkRes.code}: ${multiOkRes.message}`);

  // Negative: OOB read past `x0`'s 16-byte span (`ldr w0, [x0, #16]`) still fails closed.
  const multiShortOob = arm64Words([0xa9bf7bfd, 0x94000040, 0xb9401000, 0xa8c17bfd, 0xd65f03c0]);
  const multiShortRes = verifyLeaf(multiShortOob, NEON_ARM64_PROFILE, multiRoCtx, makeCallerContract(multiShortOob));
  assert.equal(multiShortRes.ok, false, "OOB read past shorter 16B rodata return must still fail closed");
  assert.equal(multiShortRes.code, "illegal-memory-access");

  // Negative: store through longer `x1` return (`str wzr, [x1]`) still fails closed as read-only.
  const multiLongStore = arm64Words([0xa9bf7bfd, 0x94000040, 0xb900003f, 0x52800000, 0xa8c17bfd, 0xd65f03c0]);
  const multiStoreRes = verifyLeaf(multiLongStore, NEON_ARM64_PROFILE, multiRoCtx, makeCallerContract(multiLongStore));
  assert.equal(multiStoreRes.ok, false, "store through second rodata return must fail closed");
  assert.equal(multiStoreRes.code, "illegal-memory-access");
  assert.match(multiStoreRes.message, /read-only/);

  // 14. Security regression (mixed-size two-source pointer return):
  //     When a callee accepts a small 16-byte input buffer (`x0`: `rodata`) AND a larger 64-byte
  //     writable `scratch` allocation (`x1`: `["rodata", "scratch"]`) and returns a 16-byte
  //     `rodata` pointer, `minLenHi - span.lo` is `0`, but an interior pointer returned from the
  //     64-byte `scratch` allocation can lie anywhere in `[0, 48]`. Passing `(returned_x0, scratch + 16)`
  //     to `disjoint_reader` (`disjoint_pairs: [["x0", "x1"]]`) MUST fail closed (`aliasing-unproven`),
  //     while genuinely disjoint single-base slices `(scratch + 0, scratch + 16)` still pass.
  const mixedTwoSourceHelper: RoutineContract = {
    schema: "zerolang-contract-v2",
    id: "test/mixed_two_source_helper",
    version: "1.0.0",
    target: "linux-aarch64",
    isa_profile: "zerolang-leaf-arm64-v1",
    verification_mode: "self_verified",
    code_sha256: digestBytes(retRoPtr),
    code_bytes: retRoPtr.length,
    rodata: null,
    allowed_entry_offsets: [0],
    abi: {
      params: [
        {
          reg: "x0",
          name: "small_in",
          kind: "ptr",
          regions: ["rodata"],
          access: "read",
          span_bytes: { op: "const", value: 16 },
          align: 1,
          nullable: false,
        },
        {
          reg: "x1",
          name: "big_hint",
          kind: "ptr",
          regions: ["rodata", "scratch"],
          access: "read",
          span_bytes: { op: "const", value: 16 },
          align: 1,
          nullable: false,
        },
      ],
      returns: [
        { reg: "x0", name: "out", kind: "ptr", region: "rodata", span_bytes: { op: "const", value: 16 }, nullable: false },
      ],
      clobbers: ["x0"],
      preserves: [
        "x1", "x2", "x3", "x4", "x5", "x6", "x7", "x8", "x9", "x10",
        "x11", "x12", "x13", "x14", "x15", "x16", "x17", "x18", "x19",
        "x20", "x21", "x22", "x23", "x24", "x25", "x26", "x27", "x28",
        "x29", "x30", "sp", "flags",
      ],
      stack_bytes: 0,
      stack_align: 16,
    },
    memory: { side_effect_class: "pure", disjoint_pairs: [], writes_only_declared_params: true },
    termination: { kind: "straight_line", max_iterations: null },
  };
  const makeTwoBufCallerContract = (codeBytes: number[]): RoutineContract => ({
    schema: "zerolang-contract-v2",
    id: "test/mixed_two_source_caller",
    version: "1.0.0",
    target: "linux-aarch64",
    isa_profile: "zerolang-neon-arm64-v1",
    verification_mode: "self_verified",
    code_sha256: digestBytes(codeBytes),
    code_bytes: codeBytes.length,
    rodata: null,
    allowed_entry_offsets: [0],
    abi: {
      params: [
        {
          reg: "x0",
          name: "small_ro",
          kind: "ptr",
          regions: ["rodata"],
          access: "read",
          span_bytes: { op: "const", value: 16 },
          align: 4,
          nullable: false,
        },
        {
          reg: "x1",
          name: "big_scratch",
          kind: "ptr",
          regions: ["scratch"],
          access: "readwrite",
          span_bytes: { op: "const", value: 64 },
          align: 4,
          nullable: false,
        },
      ],
      returns: [
        { reg: "x0", name: "val", kind: "int", width: 32, signed: false, min: 0, max: 0xffffffff },
      ],
      clobbers: ["x0", "x1"],
      preserves: [
        "x2", "x3", "x4", "x5", "x6", "x7", "x8", "x9", "x10",
        "x11", "x12", "x13", "x14", "x15", "x16", "x17", "x18", "x19",
        "x20", "x21", "x22", "x23", "x24", "x25", "x26", "x27", "x28",
        "x29", "x30", "sp", "flags",
      ],
      stack_bytes: 32,
      stack_align: 16,
    },
    memory: { side_effect_class: "mem_write", disjoint_pairs: [], writes_only_declared_params: true },
    termination: { kind: "straight_line", max_iterations: null },
  });
  // Caller:
  //   00: stp x29, x30, [sp, #-32]!   (a9be7bfd)
  //   04: str x19, [sp, #16]          (f9000bf3)
  //   08: mov x19, x1                 (aa0103f3)  // save 64B scratch base
  //   0c: bl +0xf8 (-> 0x401104)      (9400003e)  // x0 = mixedTwoSourceHelper(small_ro(16B), big_scratch(64B))
  //   10: add x1, x19, #16            (91004261)  // x1 = big_scratch + 16
  //   14: bl +0x1f0 (-> 0x401204)     (9400007c)  // disjoint_reader(x0, big_scratch + 16) -> MUST FAIL!
  //   18: ldr x19, [sp, #16]          (f9400bf3)
  //   1c: ldp x29, x30, [sp], #32     (a8c27bfd)
  //   20: ret                         (d65f03c0)
  const mixedOverlapCode = arm64Words([
    0xa9be7bfd, 0xf9000bf3, 0xaa0103f3, 0x9400003e, 0x91004261, 0x9400007c, 0xf9400bf3, 0xa8c27bfd, 0xd65f03c0,
  ]);
  const mixedCtx: CallContext = {
    callerRangeId: "test/mixed_two_source_caller",
    callerVa: 0x401000,
    targets: [
      { rangeId: mixedTwoSourceHelper.id, entryVa: 0x401104, allowedOffsets: [0], contract: mixedTwoSourceHelper, callees: [] },
      { rangeId: disjointConsumer.id, entryVa: 0x401204, allowedOffsets: [0], contract: disjointConsumer, callees: [] },
    ],
  };
  const mixedRes = verifyLeaf(mixedOverlapCode, NEON_ARM64_PROFILE, mixedCtx, makeTwoBufCallerContract(mixedOverlapCode));
  assert.equal(mixedRes.ok, false, "mixed-size two-source return passed with scratch+16 to disjoint_pairs must fail closed");
  assert.equal(mixedRes.code, "aliasing-unproven");
  const mixedIrRes = verifyLeafIr(mixedOverlapCode, NEON_ARM64_PROFILE, mixedCtx, makeTwoBufCallerContract(mixedOverlapCode));
  assert.equal(mixedIrRes.ok, false, "shadow IR must also reject mixed-size two-source overlap");
  assert.equal(mixedIrRes.code, "aliasing-unproven");

  // Positive control: genuinely disjoint single-base slices `(big_scratch + 0, big_scratch + 16)` still pass!
  //   00: stp x29, x30, [sp, #-32]!   (a9be7bfd)
  //   04: mov x0, x1                  (aa0103e0)  // x0 = big_scratch + 0
  //   08: add x1, x1, #16             (91004021)  // x1 = big_scratch + 16
  //   0c: bl +0x1f8 (-> 0x401204)     (9400007e)  // disjoint_reader(big_scratch + 0, big_scratch + 16) -> PASSES!
  //   10: ldp x29, x30, [sp], #32     (a8c27bfd)
  //   14: ret                         (d65f03c0)
  const disjointSingleCode = arm64Words([0xa9be7bfd, 0xaa0103e0, 0x91004021, 0x9400007e, 0xa8c27bfd, 0xd65f03c0]);
  const disjointSingleRes = verifyLeaf(disjointSingleCode, NEON_ARM64_PROFILE, mixedCtx, makeTwoBufCallerContract(disjointSingleCode));
  assert.equal(
    disjointSingleRes.ok,
    true,
    `disjoint single-base slices must still pass: ${disjointSingleRes.code}: ${disjointSingleRes.message}`,
  );

  // 15. Security regression: repeated rodata-returning calls must dedupe/prune/cap synthetic
  //     rodata regions instead of creating O(N) per-call regions (O(N^2) across flow states).
  const makeStaticRoHelper = (lenBytes: number, id: string): RoutineContract => ({
    schema: "zerolang-contract-v2",
    id,
    version: "1.0.0",
    target: "linux-aarch64",
    isa_profile: "zerolang-neon-arm64-v1",
    verification_mode: "self_verified",
    code_sha256: "sha256:" + "1".repeat(64),
    code_bytes: 4,
    rodata: null,
    allowed_entry_offsets: [0],
    abi: {
      params: [],
      returns: [
        { reg: "x0", name: "tbl", kind: "ptr", region: "rodata", span_bytes: { op: "const", value: lenBytes }, nullable: false },
      ],
      clobbers: ["x0"],
      preserves: [
        "x1", "x2", "x3", "x4", "x5", "x6", "x7", "x8", "x9", "x10",
        "x11", "x12", "x13", "x14", "x15", "x16", "x17", "x18", "x19",
        "x20", "x21", "x22", "x23", "x24", "x25", "x26", "x27", "x28",
        "x29", "x30", "sp", "flags",
      ],
      stack_bytes: 0,
      stack_align: 16,
    },
    memory: { side_effect_class: "pure", disjoint_pairs: [], writes_only_declared_params: true },
    termination: { kind: "straight_line", max_iterations: null },
  });

  // 15a. 64 sequential calls to a 16-byte static rodata helper must NOT accumulate 64 regions!
  const helper16 = makeStaticRoHelper(16, "test/ro_helper_16");
  const repeatWords: number[] = [0xa9bf7bfd]; // stp x29, x30, [sp, #-16]!
  const callerVa15 = 0x401000;
  const targetVa15 = 0x402000;
  for (let i = 0; i < 64; i++) {
    const curVa = callerVa15 + repeatWords.length * 4;
    const relWords = ((targetVa15 - curVa) >> 2) & 0x03ffffff;
    repeatWords.push((0x94000000 | relWords) >>> 0); // bl targetVa15
  }
  repeatWords.push(0xb9400000, 0xa8c17bfd, 0xd65f03c0); // ldr w0, [x0]; ldp x29, x30, [sp], #16; ret
  const repeatCode = arm64Words(repeatWords);
  const repeatCtx: CallContext = {
    callerRangeId: "test/ro_repeat_caller",
    callerVa: callerVa15,
    targets: [
      { rangeId: helper16.id, entryVa: targetVa15, allowedOffsets: [0], contract: helper16, callees: [] },
    ],
  };
  const repeatRes = verifyLeafWithStates(repeatCode, NEON_ARM64_PROFILE, repeatCtx);
  assert.equal(repeatRes.ok, true, `repeated rodata calls must verify: ${repeatRes.result.code}: ${repeatRes.result.message}`);
  let maxRegionsRepeat = 0;
  if (repeatRes.ok) {
    for (const st of repeatRes.states) {
      if (st !== null && st.regions.length > maxRegionsRepeat) {
        maxRegionsRepeat = st.regions.length;
      }
    }
  }
  assert.ok(
    maxRegionsRepeat <= 2,
    `64 repeated rodata calls must dedupe/prune synthetic regions (got max ${String(maxRegionsRepeat)} regions per state)`,
  );

  // 15b. 24 distinct-length rodata returns all spilled to stack simultaneously must be capped
  //      at <= 16 synthetic rodata regions, and dereferencing a capped-out return must fail closed.
  const distinctTargets: Array<{ rangeId: string; entryVa: number; allowedOffsets: number[]; contract: RoutineContract; callees: string[] }> = [];
  const capWords: number[] = [0xa9be7bfd, 0xd10303ff]; // stp x29,x30,[sp,#-32]!; sub sp,sp,#0xc0 (total 224B = 192B local + 32B)
  for (let i = 0; i < 24; i++) {
    const h = makeStaticRoHelper(16 + i * 4, "test/ro_helper_dist_" + String(i));
    const tVa = 0x403000 + i * 16;
    distinctTargets.push({ rangeId: h.id, entryVa: tVa, allowedOffsets: [0], contract: h, callees: [] });
    const curVa = callerVa15 + capWords.length * 4;
    const relWords = ((tVa - curVa) >> 2) & 0x03ffffff;
    capWords.push((0x94000000 | relWords) >>> 0); // bl tVa
    // str x0, [sp, #(i*8)] -> imm12 = i
    capWords.push((0xf90003e0 | (i << 10)) >>> 0);
  }
  // Variant 1: returns without dereferencing the capped pointer -> bounded regions
  const capSafeWords = [...capWords, 0x910303ff, 0xa8c27bfd, 0xd65f03c0]; // add sp,sp,#0xc0; ldp; ret
  const capSafeCode = arm64Words(capSafeWords);
  const capCtx: CallContext = {
    callerRangeId: "test/ro_cap_caller",
    callerVa: callerVa15,
    targets: distinctTargets,
  };
  const capSafeRes = verifyLeafWithStates(capSafeCode, NEON_ARM64_PROFILE, capCtx);
  assert.equal(capSafeRes.ok, true, `capped rodata caller without excess deref should verify: ${capSafeRes.result.code}: ${capSafeRes.result.message}`);
  let maxRegionsCap = 0;
  if (capSafeRes.ok) {
    for (const st of capSafeRes.states) {
      if (st !== null && st.regions.length > maxRegionsCap) {
        maxRegionsCap = st.regions.length;
      }
    }
  }
  assert.ok(
    maxRegionsCap <= 16,
    `24 distinct live rodata returns must be capped to <= 16 synthetic regions (got ${String(maxRegionsCap)})`,
  );

  // Variant 2: dereferencing the 24th (capped-out) rodata return must fail closed!
  const capDerefWords = [...capWords, 0xb9400000, 0x910303ff, 0xa8c27bfd, 0xd65f03c0]; // ldr w0, [x0]; ...
  const capDerefCode = arm64Words(capDerefWords);
  const capDerefRes = verifyLeaf(capDerefCode, NEON_ARM64_PROFILE, capCtx);
  assert.equal(capDerefRes.ok, false, "dereferencing a synthetic rodata return beyond the region cap must fail closed");

  // 15c. Soundness: two separate calls to the same 16-byte static rodata helper (`x0`, `x1 = call2 + 8`)
  //      deduping onto the same synthetic region ID MUST NOT falsely pass `disjoint_pairs`!
  const twoRoDisjointWords: number[] = [
    0xa9be7bfd, // 00: stp x29, x30, [sp, #-32]!
    0xf9000bf3, // 04: str x19, [sp, #16]
    ((0x94000000 | (((0x402000 - 0x401008) >> 2) & 0x03ffffff)) >>> 0), // 08: bl helper16 -> x0
    0xaa0003f3, // 0c: mov x19, x0
    ((0x94000000 | (((0x402000 - 0x401010) >> 2) & 0x03ffffff)) >>> 0), // 10: bl helper16 -> x0
    0x91002001, // 14: add x1, x0, #8
    0xaa1303e0, // 18: mov x0, x19
    ((0x94000000 | (((0x402100 - 0x40101c) >> 2) & 0x03ffffff)) >>> 0), // 1c: bl disjointConsumer8(x0, x1)
    0xf9400bf3, // 20: ldr x19, [sp, #16]
    0xa8c27bfd, // 24: ldp x29, x30, [sp], #32
    0xd65f03c0, // 28: ret
  ];
  const disjointConsumer8: RoutineContract = {
    ...disjointConsumer,
    id: "test/disjoint_reader_8",
    abi: {
      ...disjointConsumer.abi,
      params: [
        { reg: "x0", name: "a", kind: "ptr", regions: ["rodata"], access: "read", span_bytes: { op: "const", value: 8 }, align: 1, nullable: false },
        { reg: "x1", name: "b", kind: "ptr", regions: ["rodata"], access: "read", span_bytes: { op: "const", value: 8 }, align: 1, nullable: false },
      ],
    },
  };
  const twoRoCode = arm64Words(twoRoDisjointWords);
  const twoRoCtx: CallContext = {
    callerRangeId: "test/two_ro_disjoint_caller",
    callerVa: callerVa15,
    targets: [
      { rangeId: helper16.id, entryVa: 0x402000, allowedOffsets: [0], contract: helper16, callees: [] },
      { rangeId: disjointConsumer8.id, entryVa: 0x402100, allowedOffsets: [0], contract: disjointConsumer8, callees: [] },
    ],
  };
  const twoRoRes = verifyLeaf(twoRoCode, NEON_ARM64_PROFILE, twoRoCtx);
  assert.equal(twoRoRes.ok, false, "deduped anonymous rodata returns must never pass offset-based disjoint_pairs");
  assert.equal(twoRoRes.code, "aliasing-unproven");
});

test("hardened CET and BTI/PAC ELF jump tables: exact endbr64 / {PAD_CALL, PAD_JUMP} bitmask enforcement", () => {
  const codeVa = 0x401000;
  const tableVa = 0x400400;
  const ENDBR64 = [0xf3, 0x0f, 0x1e, 0xfa];

  // --- x86-64 CET (`cet: "required"`) ---
  const buildCetSwitch = (opts: {
    padCase?: readonly boolean[];
    strayDefaultPad?: boolean;
    unbounded?: boolean;
  } = {}): { code: number[]; roBytes: number[] } => {
    const pads = opts.padCase ?? [true, true, true, true];
    const prefix: number[] = [...ENDBR64];
    if (!opts.unbounded) {
      prefix.push(0x48, 0x83, 0xfe, 0x04); // cmp rsi, 4
      prefix.push(0x73, 0x00);             // jae default (patched below)
    }
    const leaOff = prefix.length;
    const leaDisp = tableVa - (codeVa + leaOff + 7);
    prefix.push(0x48, 0x8d, 0x0d, ...le32(leaDisp)); // lea rcx, [rip + disp]
    prefix.push(0x48, 0x63, 0x04, 0xb1);             // movsxd rax, dword ptr [rcx + rsi*4]
    prefix.push(0x48, 0x01, 0xc8);                   // add rax, rcx
    prefix.push(0xff, 0xe0);                         // jmp rax
    const defaultOff = prefix.length;
    if (!opts.unbounded) {
      prefix[9] = defaultOff - 10;
    }
    if (opts.strayDefaultPad) prefix.push(...ENDBR64);
    prefix.push(0xb8, 0xff, 0x00, 0x00, 0x00, 0xc3); // mov eax, 0xff; ret
    const caseOffsets: number[] = [];
    for (let c = 0; c < 4; c++) {
      caseOffsets.push(prefix.length);
      if (pads[c]) prefix.push(...ENDBR64);
      prefix.push(0xb8, (c + 1) * 10, 0x00, 0x00, 0x00, 0xc3);
    }
    const roBytes: number[] = [];
    for (const off of caseOffsets) roBytes.push(...le32((codeVa + off) - tableVa));
    return { code: prefix, roBytes };
  };

  // 1. x86-64 CET positive: every certified jump-table target begins with `endbr64`.
  const cetGood = buildCetSwitch();
  const cetGoodElf = buildStandaloneJumpTableElf({ arch: "x86_64", code: cetGood.code, roBytes: cetGood.roBytes, withHardeningNote: true });
  const cetGoodRes = verifyElf(cetGoodElf.image, { layout: "standalone", ranges: cetGoodElf.ranges, profile: FUNC_V2_PROFILE, cet: "required" });
  assert.equal(cetGoodRes.ok, true, `CET jump table with endbr64 targets must verify: ${cetGoodRes.code}: ${cetGoodRes.message}`);

  // 2. x86-64 CET negative: missing `endbr64` on case 2 fails closed with `elf-cet`.
  const cetMissing = buildCetSwitch({ padCase: [true, true, false, true] });
  const cetMissingElf = buildStandaloneJumpTableElf({ arch: "x86_64", code: cetMissing.code, roBytes: cetMissing.roBytes, withHardeningNote: true });
  const cetMissingRes = verifyElf(cetMissingElf.image, { layout: "standalone", ranges: cetMissingElf.ranges, profile: FUNC_V2_PROFILE, cet: "required" });
  assert.equal(cetMissingRes.ok, false);
  assert.equal(cetMissingRes.code, "elf-cet");

  // 3. x86-64 CET negative: stray `endbr64` on non-target default branch fails closed with `elf-cet`.
  const cetStray = buildCetSwitch({ strayDefaultPad: true });
  const cetStrayElf = buildStandaloneJumpTableElf({ arch: "x86_64", code: cetStray.code, roBytes: cetStray.roBytes, withHardeningNote: true });
  const cetStrayRes = verifyElf(cetStrayElf.image, { layout: "standalone", ranges: cetStrayElf.ranges, profile: FUNC_V2_PROFILE, cet: "required" });
  assert.equal(cetStrayRes.ok, false);
  assert.equal(cetStrayRes.code, "elf-cet");

  // 4. x86-64 CET negative: unbounded jump table whose targets carry `endbr64` is NOT added to declaredLanding -> `elf-cet`.
  const cetUnbounded = buildCetSwitch({ unbounded: true });
  const cetUnbElf = buildStandaloneJumpTableElf({ arch: "x86_64", code: cetUnbounded.code, roBytes: cetUnbounded.roBytes, withHardeningNote: true });
  const cetUnbRes = verifyElf(cetUnbElf.image, { layout: "standalone", ranges: cetUnbElf.ranges, profile: FUNC_V2_PROFILE, cet: "required" });
  assert.equal(cetUnbRes.ok, false);
  assert.equal(cetUnbRes.code, "elf-cet");

  // --- AArch64 BTI/PAC (`btiPac: "required"`) with `{PAD_CALL, PAD_JUMP}` bitmask ---
  const W_BTI_NONE = 0xd503241f;
  const W_BTI_C = 0xd503245f;
  const W_BTI_J = 0xd503249f;
  const W_BTI_JC = 0xd50324df;
  const W_PACIASP = 0xd503233f;
  const W_RETAA = 0xd65f0bff;

  const buildBtiSwitch = (opts: {
    useAdrp?: boolean;
    entryPad?: number;
    casePads?: readonly (number | null)[];
    strayDefaultPad?: number | null;
  } = {}): { code: number[]; roBytes: number[]; caseOffsets: number[] } => {
    const entryPad = opts.entryPad ?? W_PACIASP;
    const casePads = opts.casePads ?? [W_BTI_J, W_BTI_J, W_BTI_J, W_BTI_J];
    const ws: number[] = [
      entryPad,            // 00: paciasp (or bti c / test override)
      0xf100103f,          // 04: cmp x1, #4
      0x54000002,          // 08: b.hs default (patched below)
    ];
    if (opts.useAdrp) {
      ws.push(arm64AdrpWord(3, -1));         // 0c: adrp x3, #-4096 (-> 0x400000)
      ws.push(arm64AddImmWord(3, 3, 0x400)); // 10: add x3, x3, #0x400 (-> 0x400400)
    } else {
      const adrVa = codeVa + ws.length * 4;
      ws.push(arm64AdrWord(3, tableVa - adrVa)); // 0c: adr x3, #disp
    }
    ws.push(0xb8a17864);   // ldrsw x4, [x3, x1, lsl #2]
    ws.push(0x8b040064);   // add x4, x3, x4
    ws.push(0xd61f0080);   // br x4
    const defaultWordIdx = ws.length;
    ws[2] = (0x54000002 | (((defaultWordIdx - 2) & 0x7ffff) << 5)) >>> 0;
    if (opts.strayDefaultPad !== undefined && opts.strayDefaultPad !== null) {
      ws.push(opts.strayDefaultPad);
    }
    ws.push(0xd2801fe0, entryPad === W_PACIASP ? W_RETAA : 0xd65f03c0);
    const caseOffsets: number[] = [];
    for (let c = 0; c < 4; c++) {
      caseOffsets.push(ws.length * 4);
      const pad = casePads[c];
      if (pad !== undefined && pad !== null) ws.push(pad);
      ws.push((0xd2800000 | ((((c + 1) * 10) & 0xffff) << 5)) >>> 0);
      ws.push(entryPad === W_PACIASP ? W_RETAA : 0xd65f03c0);
    }
    const roBytes: number[] = [];
    for (const off of caseOffsets) roBytes.push(...le32((codeVa + off) - tableVa));
    return { code: arm64Words(ws), roBytes, caseOffsets };
  };

  // 5. AArch64 BTI/PAC positive (`adr` + `bti j`): verifies end-to-end!
  const btiAdrGood = buildBtiSwitch({ useAdrp: false });
  const btiAdrElf = buildStandaloneJumpTableElf({ arch: "aarch64", code: btiAdrGood.code, roBytes: btiAdrGood.roBytes, withHardeningNote: true });
  const btiAdrRes = verifyElf(btiAdrElf.image, { layout: "standalone", arch: AARCH64_ARCH, ranges: btiAdrElf.ranges, profile: LEAF_ARM64_PROFILE, btiPac: "required" });
  assert.equal(btiAdrRes.ok, true, `BTI/PAC adr + bti j jump table must verify: ${btiAdrRes.code}: ${btiAdrRes.message}`);

  // 6. AArch64 BTI/PAC positive (`adrp + add` + `bti j`): verifies end-to-end!
  const btiAdrpGood = buildBtiSwitch({ useAdrp: true });
  const btiAdrpElf = buildStandaloneJumpTableElf({ arch: "aarch64", code: btiAdrpGood.code, roBytes: btiAdrpGood.roBytes, withHardeningNote: true });
  const btiAdrpRes = verifyElf(btiAdrpElf.image, { layout: "standalone", arch: AARCH64_ARCH, ranges: btiAdrpElf.ranges, profile: LEAF_ARM64_PROFILE, btiPac: "required" });
  assert.equal(btiAdrpRes.ok, true, `BTI/PAC adrp+add + bti j jump table must verify: ${btiAdrpRes.code}: ${btiAdrpRes.message}`);

  // 7. AArch64 BTI/PAC positive (`bti jc` ONLY when BOTH call-authorized via `allowed_edges` AND jump-authorized):
  const btiJcDual = buildBtiSwitch({ casePads: [W_BTI_JC, W_BTI_J, W_BTI_J, W_BTI_J] });
  const btiJcDualElf = buildStandaloneJumpTableElf({ arch: "aarch64", code: btiJcDual.code, roBytes: btiJcDual.roBytes, withHardeningNote: true });
  btiJcDualElf.ranges[0]!.allowed_edges = [btiJcDual.caseOffsets[0]!];
  const btiJcDualRes = verifyElf(btiJcDualElf.image, { layout: "standalone", arch: AARCH64_ARCH, ranges: btiJcDualElf.ranges, profile: LEAF_ARM64_PROFILE, btiPac: "required" });
  assert.equal(btiJcDualRes.ok, true, `bti jc at dual call+jump target must verify: ${btiJcDualRes.code}: ${btiJcDualRes.message}`);

  // 8. AArch64 BTI/PAC negatives: every pad-kind mismatch & stray/missing pad fails closed with `elf-bti-pac`!
  const btiNegatives: readonly { label: string; opts: Parameters<typeof buildBtiSwitch>[0] }[] = [
    { label: "missing pad on case 1", opts: { casePads: [W_BTI_J, null, W_BTI_J, W_BTI_J] } },
    { label: "bti c (PAD_CALL) at jump-only target", opts: { casePads: [W_BTI_C, W_BTI_J, W_BTI_J, W_BTI_J] } },
    { label: "paciasp (PAD_CALL) at jump-only target", opts: { casePads: [W_PACIASP, W_BTI_J, W_BTI_J, W_BTI_J] } },
    { label: "bti jc (PAD_CALL|PAD_JUMP) at jump-only target", opts: { casePads: [W_BTI_JC, W_BTI_J, W_BTI_J, W_BTI_J] } },
    { label: "bare bti (no target) at jump target", opts: { casePads: [W_BTI_NONE, W_BTI_J, W_BTI_J, W_BTI_J] } },
    { label: "bti jc (PAD_CALL|PAD_JUMP) at call-only entry", opts: { entryPad: W_BTI_JC } },
    { label: "stray bti j on non-target default branch", opts: { strayDefaultPad: W_BTI_J } },
  ];
  for (const neg of btiNegatives) {
    const sw = buildBtiSwitch(neg.opts);
    const elf = buildStandaloneJumpTableElf({ arch: "aarch64", code: sw.code, roBytes: sw.roBytes, withHardeningNote: true });
    const res = verifyElf(elf.image, { layout: "standalone", arch: AARCH64_ARCH, ranges: elf.ranges, profile: LEAF_ARM64_PROFILE, btiPac: "required" });
    assert.equal(res.ok, false, `BTI negative (${neg.label}) must fail closed`);
    assert.equal(res.code, "elf-bti-pac", `BTI negative (${neg.label}) must fail with elf-bti-pac, got ${res.code}`);
  }
});

test("security regression: cross-span or allowed_edges interior entry into a certified jump-table dispatch is refused", () => {
  // Trusted envelope span with a raw syscall (`mov eax, 60; syscall` = b8 3c 00 00 00 0f 05)
  const envBytes = [0xb8, 0x3c, 0x00, 0x00, 0x00, 0x0f, 0x05];
  // Authored certified jump-table span at 0x401000 (terminating via `jmp envelope` at 0x400800, no `ret`):
  //   +0x00: cmp rdi, 1 (48 83 ff 01); +0x04: ja +4 (77 04); +0x06: jmp rax (ff e0);
  //   +0x08: xor eax, eax (31 c0); +0x0a: jmp 0x400800 (e9 f1 f7 ff ff; next=0x40100f -> 0x400800 = -0x80f)
  const jtSpanBytes = [0x48, 0x83, 0xff, 0x01, 0x77, 0x04, 0xff, 0xe0, 0x31, 0xc0, 0xe9, 0xf1, 0xf7, 0xff, 0xff];
  const jtDispatchFileOff = 0x1000 + 6;
  const certified = new Set<number>([jtDispatchFileOff]);

  // 1. Cross-span attacker at 0x402000 preloads rax and jumps directly into jt_span + 6 (`jmp rax`),
  //    skipping jt_span's entry bounds check!
  //    jmp rel32 from 0x402000 (next=0x402005) to 0x401006 => rel32 = -0xfff = 0xfffff001
  const attackerBytes = [0xe9, 0x01, 0xf0, 0xff, 0xff];
  const spansBypass: SyscallSpan[] = [
    { span_id: "envelope", kind: "envelope", file_offset: 0x0800, vaddr: 0x400800, bytes: envBytes, audited: true, side_effect_class: "syscall:exit_group" },
    { span_id: "jt_span", kind: "authored", file_offset: 0x1000, vaddr: 0x401000, bytes: jtSpanBytes, audited: false, side_effect_class: null },
    { span_id: "attacker", kind: "authored", file_offset: 0x2000, vaddr: 0x402000, bytes: attackerBytes, audited: false, side_effect_class: null },
  ];
  const resBypass = syscallPolicy(spansBypass, DEFAULT_ARCH, undefined, 0x400800, certified);
  assert.equal(resBypass.ok, false, "cross-span interior jump into certified dispatch must fail closed");
  if (!resBypass.ok) assert.match(resBypass.message, /interior offset/);

  // 2. Non-zero allowed_edges targeting the interior dispatch offset (+6) also fails closed!
  const spansEdge: SyscallSpan[] = [
    { span_id: "envelope", kind: "envelope", file_offset: 0x0800, vaddr: 0x400800, bytes: envBytes, audited: true, side_effect_class: "syscall:exit_group" },
    { span_id: "jt_span", kind: "authored", file_offset: 0x1000, vaddr: 0x401000, bytes: jtSpanBytes, audited: false, side_effect_class: null, allowed_edges: [6] },
  ];
  const resEdge = syscallPolicy(spansEdge, DEFAULT_ARCH, undefined, 0x400800, certified);
  assert.equal(resEdge.ok, false, "allowed_edges into certified dispatch must fail closed");
  if (!resEdge.ok) assert.match(resEdge.message, /interior offset/);

  // 3. Control: legitimate jump to jt_span entry (+0) still passes!
  //    jmp rel32 from 0x402000 (next=0x402005) to 0x401000 => rel32 = -0x1005 = 0xffffeffb
  const legitCallerBytes = [0xe9, 0xfb, 0xef, 0xff, 0xff];
  const spansLegit: SyscallSpan[] = [
    { span_id: "envelope", kind: "envelope", file_offset: 0x0800, vaddr: 0x400800, bytes: envBytes, audited: true, side_effect_class: "syscall:exit_group" },
    { span_id: "jt_span", kind: "authored", file_offset: 0x1000, vaddr: 0x401000, bytes: jtSpanBytes, audited: false, side_effect_class: null },
    { span_id: "caller", kind: "authored", file_offset: 0x2000, vaddr: 0x402000, bytes: legitCallerBytes, audited: false, side_effect_class: null },
  ];
  const resLegit = syscallPolicy(spansLegit, DEFAULT_ARCH, undefined, 0x400800, certified);
  assert.equal(resLegit.ok, true, resLegit.ok ? "" : `legitimate entry (+0) must verify: ${resLegit.message}`);
});

test("cross-span interior entries cannot bypass jump-table certification, AArch64 adrp+add pairs, or syscall policy", () => {
  // Build an x86-64 ELF with two authored spans:
  //   - `switch_span` at 0x401000: guarded PIC jump table (`cmp rsi, 4; jae default; lea rcx, ...; movsxd; add; jmp rax; ...`)
  //   - `trampoline_span` at 0x401100: direct `jmp rel32` into `switch_span`
  const codeVa = 0x401000;
  const tableVa = 0x400400;
  const sw = buildRel32Switch(codeVa, tableVa);
  // In buildRel32Switch:
  //   0x00: 48 83 fe 04 (cmp rsi, 4)
  //   0x04: 73 xx       (jae default)
  //   0x06: 48 8d 0d .. (lea rcx, [rip+disp]) -> bypasses bounds check!
  //   0x0d: 48 63 04 b1 (movsxd rax, [rcx+rsi*4])
  //   0x11: 48 01 c8    (add rax, rcx)
  //   0x14: ff e0       (jmp rax) -> bypasses entire dispatch!
  const buildTwoSpanX64Elf = (targetOffsetInSwitch: number): { image: number[]; ranges: AuthoredRange[] } => {
    const base = buildStandaloneJumpTableElf({ arch: "x86_64", code: sw.code, roBytes: sw.roBytes });
    const img = base.image.slice();
    const trampFileOff = 0x1100;
    const trampVa = 0x401100;
    const targetVa = codeVa + targetOffsetInSwitch;
    const rel32 = targetVa - (trampVa + 5);
    const trampBytes = [0xe9, ...le32(rel32)]; // jmp targetVa
    for (let i = 0; i < trampBytes.length; i++) img[trampFileOff + i] = trampBytes[i]!;
    const ranges: AuthoredRange[] = [
      { range_id: "switch_span", file_offset: 0x1000, capacity: 0x100, used_length: sw.code.length, allowed_edges: [0] },
      { range_id: "trampoline_span", file_offset: trampFileOff, capacity: 0x100, used_length: trampBytes.length, allowed_edges: [0] },
    ];
    return { image: img, ranges };
  };

  // 1. Cross-span jump to offset +6 (`lea rcx, [rip+table]`), bypassing `cmp rsi, 4; jae default`, MUST FAIL!
  const bypassGuard = buildTwoSpanX64Elf(0x06);
  const bypassGuardRes = verifyElf(bypassGuard.image, { layout: "standalone", ranges: bypassGuard.ranges, profile: FUNC_V2_PROFILE });
  assert.equal(bypassGuardRes.ok, false, "cross-span interior jump bypassing jump-table bounds guard must fail closed");

  // 2. Cross-span jump directly onto `jmp rax` (+0x14), bypassing entire jump-table setup, MUST FAIL!
  const bypassAll = buildTwoSpanX64Elf(0x14);
  const bypassAllRes = verifyElf(bypassAll.image, { layout: "standalone", ranges: bypassAll.ranges, profile: FUNC_V2_PROFILE });
  assert.equal(bypassAllRes.ok, false, "cross-span interior jump landing directly on jmp rax must fail closed");

  // 3. Positive control: cross-span jump to offset +0 (entry before bounds guard) MUST PASS!
  const entryOk = buildTwoSpanX64Elf(0x00);
  const entryOkRes = verifyElf(entryOk.image, { layout: "standalone", ranges: entryOk.ranges, profile: FUNC_V2_PROFILE });
  assert.equal(entryOkRes.ok, true, `cross-span jump to span entry +0 must still pass: ${entryOkRes.code}: ${entryOkRes.message}`);

  // 4. AArch64 cross-span branch landing mid-`adrp+add` pair (+4) MUST FAIL!
  //    span1 at 0x401000: adrp x3, -0x1000 (-> 0x400000); add x3, x3, #0x400; ldr w0, [x3]; ret
  //    span2 at 0x401100: b -0xfc (-> 0x401004, landing on `add x3, x3, #0x400`!)
  const armSpan1 = arm64Words([0xf0ffffe3 >>> 0, 0x91100063, 0xb9400060, 0xd65f03c0]);
  const armBase = buildStandaloneJumpTableElf({ arch: "aarch64", code: armSpan1, roBytes: [1, 2, 3, 4, 5, 6, 7, 8] });
  const armImg = armBase.image.slice();
  const armSpan2 = arm64Words([(0x14000000 | (((0x401004 - 0x401100) >> 2) & 0x03ffffff)) >>> 0]);
  for (let i = 0; i < armSpan2.length; i++) armImg[0x1100 + i] = armSpan2[i]!;
  const armRanges: AuthoredRange[] = [
    { range_id: "ro_span", file_offset: 0x1000, capacity: 0x100, used_length: armSpan1.length, allowed_edges: [0] },
    { range_id: "mid_pair_jumper", file_offset: 0x1100, capacity: 0x100, used_length: armSpan2.length, allowed_edges: [0] },
  ];
  const armMidPairRes = verifyElf(armImg, {
    layout: "standalone",
    arch: AARCH64_ARCH,
    ranges: armRanges,
    profile: LEAF_ARM64_PROFILE,
  });
  assert.equal(armMidPairRes.ok, false, "AArch64 cross-span branch landing mid-adrp+add pair must fail closed");

  // 5. Loop-narrowing regression: adding a reachable loop (`default: jmp .`) in the jump-table span
  //    MUST NOT let `narrowFlow` drop external interior entry seeds (`+0x06`, bypassing `cmp rsi, 4; jae`)!
  const loopCodeVa = 0x401200;
  const loopLeaDisp = tableVa - (loopCodeVa + 0x0d);
  const loopSwitchCode = [
    0x48, 0x83, 0xfe, 0x04,       // 00: cmp rsi, 4
    0x73, 0x10,                   // 04: jae 0x16 (default)
    0x48, 0x8d, 0x0d, ...le32(loopLeaDisp), // 06: lea rcx, [rip + disp]
    0x48, 0x63, 0x04, 0xb1,       // 0d: movsxd rax, dword ptr [rcx + rsi*4]
    0x48, 0x01, 0xc8,             // 11: add rax, rcx
    0xff, 0xe0,                   // 14: jmp rax
    0xeb, 0xfe,                   // 16: default: jmp . (reachable loop triggers narrowFlow!)
    0xb8, 0x01, 0x00, 0x00, 0x00, 0xc3, // 18: case 0
    0xb8, 0x02, 0x00, 0x00, 0x00, 0xc3, // 1e: case 1
    0xb8, 0x03, 0x00, 0x00, 0x00, 0xc3, // 24: case 2
    0xb8, 0x04, 0x00, 0x00, 0x00, 0xc3, // 2a: case 3
  ];
  const loopRoBytes = [0x18, 0x1e, 0x24, 0x2a].flatMap((o) => le32((loopCodeVa + o) - tableVa));
  const loopDec = decodeLeaf(loopSwitchCode);
  assert.equal(loopDec.ok, true);
  if (loopDec.ok) {
    const loopCert = certifyJumpTablesSelfContained(
      loopDec.insns,
      loopSwitchCode.length,
      FUNC_V2_PROFILE,
      { codeVa: loopCodeVa, roRegions: [{ va: tableVa, bytes: loopRoBytes }] },
      [0x06],
    );
    assert.equal(loopCert.ok, false, "external interior entry skipping bounds guard must survive loop narrowing");
    if (!loopCert.ok) assert.equal(loopCert.code, "jump-table-unbounded");
  }
});

test("verifyElf refuses cross-span interior branches landing on, before, or reaching certified jump-table indirect jumps", () => {
  const tableVa = 0x400400;
  const callerOff = 0x1100;
  const calleeOff = 0x1200;
  const calleeVa = 0x400000 + calleeOff;

  const leaDisp = tableVa - (calleeVa + 0x0d);
  const switchCode = [
    0x48, 0x83, 0xfe, 0x04,
    0x73, 0x10,
    0x48, 0x8d, 0x0d, ...le32(leaDisp),
    0x48, 0x63, 0x04, 0xb1,
    0x48, 0x01, 0xc8,
    0xff, 0xe0,
    0xeb, 0xfe, // 0x16: default
    0xeb, 0xfe, // 0x18: case 0
    0xeb, 0xfe, // 0x1a: case 1
    0xeb, 0xfe, // 0x1c: case 2
    0xeb, 0xfe, // 0x1e: case 3
  ];
  const roBytes: number[] = [];
  for (const off of [0x18, 0x1a, 0x1c, 0x1e]) {
    roBytes.push(...le32((calleeVa + off) - tableVa));
  }

  const runEnvelopeAttack = (targetRel: number, layout: "envelope" | "standalone" = "envelope") => {
    const jmpRel = (calleeOff + targetRel) - (callerOff + 10 + 5);
    const callerCode = [
      0x48, 0xb8, ...le32(0x401000), 0x00, 0x00, 0x00, 0x00,
      0xe9, ...le32(jmpRel),
    ];
    const elf = buildStandaloneJumpTableElf({
      arch: "x86_64",
      code: layout === "envelope" ? ENVELOPE_BYTES : [0xeb, 0xfe],
      roBytes,
    });
    for (let i = 0; i < callerCode.length; i++) elf.image[callerOff + i] = callerCode[i]!;
    for (let i = 0; i < switchCode.length; i++) elf.image[calleeOff + i] = switchCode[i]!;
    const ranges: AuthoredRange[] =
      layout === "envelope"
        ? [
            { range_id: "caller", file_offset: callerOff, capacity: 0x80, used_length: callerCode.length, allowed_edges: [] },
            { range_id: "safe_switch", file_offset: calleeOff, capacity: 0x80, used_length: switchCode.length, allowed_edges: [] },
          ]
        : [
            { range_id: "entry_stub", file_offset: 0x1000, capacity: 0x80, used_length: 2, allowed_edges: [] },
            { range_id: "caller", file_offset: callerOff, capacity: 0x80, used_length: callerCode.length, allowed_edges: [] },
            { range_id: "safe_switch", file_offset: calleeOff, capacity: 0x80, used_length: switchCode.length, allowed_edges: [] },
          ];
    return verifyElf(elf.image, {
      layout,
      ranges,
      profile: FUNC_V2_PROFILE,
    });
  };

  // Positive control 1: cross-span branch to span start (+0x00) MUST pass.
  const okStart = runEnvelopeAttack(0x00, "envelope");
  assert.equal(okStart.ok, true, `branch to span start must pass: ${okStart.code}: ${okStart.message}`);

  // Positive control 2: cross-span branch to +0x16 (strictly after jmp rax with no path back to jmp rax) MUST pass.
  const okAfter = runEnvelopeAttack(0x16, "envelope");
  assert.equal(okAfter.ok, true, `branch after jmp rax with no path back must pass: ${okAfter.code}: ${okAfter.message}`);

  // Negative 1: cross-span branch landing directly ON certified `jmp rax` (+0x14) in envelope ELF MUST fail closed.
  const hitJmp = runEnvelopeAttack(0x14, "envelope");
  assert.equal(hitJmp.ok, false, "cross-span branch directly to certified jmp rax must fail closed");
  assert.equal(hitJmp.code, "elf-syscall");

  // Negative 2: cross-span branch landing BEFORE certified `jmp rax` (+0x06, bypassing cmp/jae) MUST fail closed.
  const hitBefore = runEnvelopeAttack(0x06, "envelope");
  assert.equal(hitBefore.ok, false, "cross-span branch bypassing jump-table bounds check must fail closed");
  assert.equal(hitBefore.code, "elf-syscall");

  // Negative 3: `allowed_edges` pointing to interior offset +0x14 (certified jmp rax) MUST fail closed.
  const elfEdge = buildStandaloneJumpTableElf({
    arch: "x86_64",
    code: ENVELOPE_BYTES,
    roBytes,
  });
  for (let i = 0; i < switchCode.length; i++) elfEdge.image[calleeOff + i] = switchCode[i]!;
  const hitEdge = verifyElf(elfEdge.image, {
    layout: "envelope",
    ranges: [
      { range_id: "safe_switch", file_offset: calleeOff, capacity: 0x80, used_length: switchCode.length, allowed_edges: [0x14] },
    ],
    profile: FUNC_V2_PROFILE,
  });
  assert.equal(hitEdge.ok, false, "allowed_edges interior entry onto certified jmp rax must fail closed");
  assert.equal(hitEdge.code, "elf-syscall");

  // Negative 4: standalone ELF (no trusted envelope span) MUST also refuse cross-span interior branch onto/before certified jmp rax.
  const hitStandalone = runEnvelopeAttack(0x14, "standalone");
  assert.equal(hitStandalone.ok, false, "standalone cross-span branch onto certified jmp rax must fail closed");

  // Negative 5: AArch64 cross-span branch landing directly ON certified `br x4` MUST fail closed.
  const armSwitch = buildArm64Rel32Switch(calleeVa, tableVa);
  const armNoRetCode = armSwitch.code.slice();
  for (let off = 0; off < armNoRetCode.length; off += 4) {
    if (
      armNoRetCode[off] === 0xc0 &&
      armNoRetCode[off + 1] === 0x03 &&
      armNoRetCode[off + 2] === 0x5f &&
      armNoRetCode[off + 3] === 0xd6
    ) {
      armNoRetCode[off] = 0x00;
      armNoRetCode[off + 1] = 0x00;
      armNoRetCode[off + 2] = 0x00;
      armNoRetCode[off + 3] = 0x14;
    }
  }
  const armBrRel = 0x14;
  const armBranchDelta = (calleeOff + armBrRel) - (callerOff + 4);
  const armCaller = arm64Words([
    0xd2800004,
    (0x14000000 | ((armBranchDelta >> 2) & 0x03ffffff)) >>> 0,
  ]);
  const armElf = buildStandaloneJumpTableElf({
    arch: "aarch64",
    code: arm64Words([0x14000000]),
    roBytes: armSwitch.roBytes,
  });
  for (let i = 0; i < armCaller.length; i++) armElf.image[callerOff + i] = armCaller[i]!;
  for (let i = 0; i < armNoRetCode.length; i++) armElf.image[calleeOff + i] = armNoRetCode[i]!;
  const armRes = verifyElf(armElf.image, {
    layout: "standalone",
    arch: AARCH64_ARCH,
    ranges: [
      { range_id: "entry_stub", file_offset: 0x1000, capacity: 0x80, used_length: 4, allowed_edges: [] },
      { range_id: "caller", file_offset: callerOff, capacity: 0x80, used_length: armCaller.length, allowed_edges: [] },
      { range_id: "safe_switch", file_offset: calleeOff, capacity: 0x80, used_length: armNoRetCode.length, allowed_edges: [] },
    ],
    profile: LEAF_ARM64_PROFILE,
  });
  assert.equal(armRes.ok, false, "AArch64 cross-span branch onto certified br x4 must fail closed");
});

test("syscallPolicy and certifyJumpTablesSelfContained interior-entry guards scale linearly across thousands of entries", () => {
  const entryCount = 4000;
  const envFileOff = 0x1000;
  const envVa = 0x401000;
  const jtFileOff = 0x2000;
  const jtVa = 0x402000;
  const callerFileOff = 0x10000;
  const callerVa = 0x410000;

  const jtBytes: number[] = [0xff, 0xe0];
  const allowedEdges: number[] = [];
  for (let i = 0; i < entryCount; i++) {
    allowedEdges.push(jtBytes.length);
    jtBytes.push(0x90);
  }
  jtBytes.push(0xeb, 0xfe);

  const callerBytes: number[] = [];
  for (let i = 0; i < entryCount; i++) {
    const insnVa = callerVa + callerBytes.length;
    const targetVa = jtVa + allowedEdges[i]!;
    const rel = targetVa - (insnVa + 5);
    callerBytes.push(0xe9, ...le32(rel));
  }

  const envelopeSpan: SyscallSpan = {
    span_id: "envelope",
    kind: "envelope",
    file_offset: envFileOff,
    vaddr: envVa,
    bytes: ENVELOPE_BYTES,
    audited: true,
    side_effect_class: "syscall:exit",
  };
  const jtSpan: SyscallSpan = {
    span_id: "large_switch",
    kind: "authored",
    file_offset: jtFileOff,
    vaddr: jtVa,
    bytes: jtBytes,
    audited: false,
    side_effect_class: "pure",
    allowed_edges: allowedEdges,
  };
  const callerSpan: SyscallSpan = {
    span_id: "many_callers",
    kind: "authored",
    file_offset: callerFileOff,
    vaddr: callerVa,
    bytes: callerBytes,
    audited: false,
    side_effect_class: "pure",
  };
  const certifiedOffsets = new Set<number>([jtFileOff]);

  const t0 = performance.now();
  const okRes = syscallPolicy(
    [envelopeSpan, jtSpan, callerSpan],
    DEFAULT_ARCH,
    undefined,
    envVa,
    certifiedOffsets,
  );
  const elapsedMs = performance.now() - t0;
  assert.equal(okRes.ok, true, `valid trailing interior entries must pass: ${okRes.ok ? "" : okRes.message}`);
  assert.ok(
    elapsedMs < 1500,
    `jump-table interior-entry guard must stay linear for ${String(entryCount)} entries + branches (took ${elapsedMs.toFixed(1)} ms)`,
  );

  const backBytes = jtBytes.slice(0, jtBytes.length - 2);
  const backRel = 0 - (backBytes.length + 5);
  backBytes.push(0xe9, ...le32(backRel));
  const lastEdge = allowedEdges[allowedEdges.length - 1]!;
  const backSpan: SyscallSpan = {
    span_id: "large_switch_back",
    kind: "authored",
    file_offset: jtFileOff,
    vaddr: jtVa,
    bytes: backBytes,
    audited: false,
    side_effect_class: "pure",
    allowed_edges: [lastEdge],
  };
  const t1 = performance.now();
  const badRes = syscallPolicy(
    [envelopeSpan, backSpan],
    DEFAULT_ARCH,
    undefined,
    envVa,
    certifiedOffsets,
  );
  const badElapsedMs = performance.now() - t1;
  assert.equal(badRes.ok, false, "backward jump from trailing interior entry to certified jmp rax must fail closed");
  assert.equal(badRes.code, "elf-syscall");
  assert.ok(
    badElapsedMs < 1500,
    `negative backward-reachability check must stay linear (took ${badElapsedMs.toFixed(1)} ms)`,
  );

  // Also check `certifyJumpTablesSelfContained` reverse-CFG dominance scales linearly across 4000 trailing entries.
  const scaleCodeVa = 0x401000;
  const scaleTableVa = 0x400400;
  const baseSw = buildRel32Switch(scaleCodeVa, scaleTableVa);
  // Replace default's `mov eax, 0xff; ret` at 0x16..0x1b with `jmp rel32` into a 4000-NOP trailing sled ending in `ret`.
  const sledStart = baseSw.code.length;
  const scaleCode = baseSw.code.slice();
  const toSled = sledStart - (0x17 + 5);
  scaleCode[0x16] = 0x90;
  scaleCode[0x17] = 0xe9;
  const toSledBytes = le32(toSled);
  scaleCode[0x18] = toSledBytes[0]!;
  scaleCode[0x19] = toSledBytes[1]!;
  scaleCode[0x1a] = toSledBytes[2]!;
  scaleCode[0x1b] = toSledBytes[3]!;
  const sledEntries: number[] = [];
  for (let i = 0; i < 4000; i++) {
    sledEntries.push(scaleCode.length);
    scaleCode.push(0x90);
  }
  scaleCode.push(0xc3);
  const scaleDec = decodeLeaf(scaleCode);
  assert.equal(scaleDec.ok, true);
  if (scaleDec.ok) {
    const t2 = performance.now();
    const scaleCert = certifyJumpTablesSelfContained(
      scaleDec.insns,
      scaleCode.length,
      FUNC_V2_PROFILE,
      { codeVa: scaleCodeVa, roRegions: [{ va: scaleTableVa, bytes: baseSw.roBytes }] },
      sledEntries,
    );
    const scaleMs = performance.now() - t2;
    assert.equal(scaleCert.ok, true, scaleCert.ok ? "" : `linear scale cert failed: ${scaleCert.code}: ${scaleCert.message}`);
    assert.ok(scaleMs < 3000, `certifyJumpTablesSelfContained must stay linear for 4000 entries (took ${scaleMs.toFixed(1)} ms)`);
  }
});
