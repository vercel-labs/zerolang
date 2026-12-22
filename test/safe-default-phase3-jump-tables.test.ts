import { test } from "node:test";
import assert from "node:assert/strict";

import { verifyLeaf } from "../src/verify/index.ts";
import { verifyLeafIr } from "../src/verify/shadow-ir.ts";
import { LEAF_ARM64_PROFILE } from "../src/verify/isa-arm64.ts";
import { FUNC_V2_PROFILE, LEAF_PROFILE } from "../src/verify/isa-profile.ts";
import { extractElfRoRegions, type JumpTableContext } from "../src/verify/jump-tables.ts";
import { crossCheckArm64 } from "../src/verify/cross-check-arm64.ts";
import { crossCheck } from "../src/verify/cross-check.ts";
import { decodeArm64Leaf } from "../src/verify/decode-arm64.ts";
import { decodeLeaf } from "../src/verify/decode-x64.ts";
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
