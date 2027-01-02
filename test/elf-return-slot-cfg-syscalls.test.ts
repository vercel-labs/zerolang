import assert from "node:assert/strict";
import test from "node:test";
import { AARCH64_ARCH, X86_64_ARCH } from "../src/arch/descriptor.ts";
import { FUNC_ARM64_V2_PROFILE } from "../src/verify/isa-arm64.ts";
import { FUNC_V2_PROFILE } from "../src/verify/isa-profile.ts";
import { verifyElf } from "../src/verify/elf.ts";
import { syscallPolicy, type SyscallSpan } from "../src/verify/syscalls.ts";

function u16le(v: number): number[] {
  return [v & 0xff, (v >>> 8) & 0xff];
}

function u32le(v: number): number[] {
  return [v & 0xff, (v >>> 8) & 0xff, (v >>> 16) & 0xff, (v >>> 24) & 0xff];
}

function u64le(v: number): number[] {
  const lo = v >>> 0;
  const hi = Math.floor(v / 0x100000000) >>> 0;
  return [...u32le(lo), ...u32le(hi)];
}

function parseHex(hex: string): number[] {
  const clean = hex.replace(/\s+/g, "");
  assert.equal(clean.length % 2, 0, "hex string must have even length");
  const out: number[] = [];
  for (let i = 0; i < clean.length; i += 2) {
    out.push(Number.parseInt(clean.slice(i, i + 2), 16));
  }
  return out;
}

function arm64Words(words: readonly number[]): number[] {
  const out: number[] = [];
  for (let i = 0; i < words.length; i++) {
    const w = words[i]! >>> 0;
    out.push(w & 0xff, (w >>> 8) & 0xff, (w >>> 16) & 0xff, (w >>> 24) & 0xff);
  }
  return out;
}

function arm64AdrWord(rd: number, delta: number): number {
  const imm21 = delta & 0x1fffff;
  const immlo = imm21 & 3;
  const immhi = (imm21 >>> 2) & 0x7ffff;
  return ((0 << 31) | (immlo << 29) | (0x10 << 24) | (immhi << 5) | (rd & 31)) >>> 0;
}

function arm64AdrpWord(rd: number, pageDelta: number): number {
  assert.equal(pageDelta % 4096, 0, "adrp delta must be 4 KiB aligned");
  const pages = pageDelta / 4096;
  const imm21 = pages & 0x1fffff;
  const immlo = imm21 & 3;
  const immhi = (imm21 >>> 2) & 0x7ffff;
  return ((1 << 31) | (immlo << 29) | (0x10 << 24) | (immhi << 5) | (rd & 31)) >>> 0;
}

function arm64BlWord(byteDelta: number): number {
  assert.equal(byteDelta % 4, 0, "bl target must be 4-byte aligned");
  const imm26 = (byteDelta >> 2) & 0x3ffffff;
  return (0x94000000 | imm26) >>> 0;
}

function arm64BWord(byteDelta: number): number {
  assert.equal(byteDelta % 4, 0, "b target must be 4-byte aligned");
  const imm26 = (byteDelta >> 2) & 0x3ffffff;
  return (0x14000000 | imm26) >>> 0;
}

function x64CallRel32(fromVa: number, toVa: number): number[] {
  const rel = (toVa - (fromVa + 5)) | 0;
  return [0xe8, ...u32le(rel)];
}

/**
 * Builds a minimal static ET_EXEC ELF64 with:
 *   - PT_LOAD 0: PF_R headers @ 0x400000 (file 0x0000)
 *   - PT_LOAD 1: PF_R|X code  @ 0x401000 (file 0x1000, trap-padded to 0x1000)
 *   - PT_LOAD 2: PF_R rodata  @ 0x402000 (file 0x2000, 0x100 bytes)
 *   - PT_LOAD 3: PF_R|W data  @ 0x403000 (file 0x3000, 0x100 bytes)
 *   - PT_GNU_STACK (NX)
 */
function buildStandaloneElf(opts: {
  arch: "x86_64" | "aarch64";
  spans: readonly { id: string; relOffset: number; bytes: readonly number[]; allowedEdges?: readonly number[] }[];
  entryRelOffset?: number;
  roBytes?: readonly number[];
  rwBytes?: readonly number[];
}): {
  image: number[];
  codeVa: number;
  roVa: number;
  rwVa: number;
  ranges: { range_id: string; file_offset: number; capacity: number; used_length: number; allowed_edges: number[] }[];
} {
  const isArm = opts.arch === "aarch64";
  const machine = isArm ? 183 : 62;
  const codeOff = 0x1000;
  const codeVa = 0x401000;
  const codeSize = 0x400;
  const roOff = 0x2000;
  const roVa = 0x402000;
  const roSize = Math.max(0x100, opts.roBytes?.length ?? 0);
  const rwOff = 0x3000;
  const rwVa = 0x403000;
  const rwSize = Math.max(0x100, opts.rwBytes?.length ?? 0);
  const phnum = 5;
  const hdrBytes = 64 + 56 * phnum;
  const totalFile = rwOff + rwSize;
  const buf = Buffer.alloc(totalFile, 0);

  // Fill executable segment with architectural trap pattern.
  if (isArm) {
    for (let i = 0; i < codeSize; i += 4) {
      buf[codeOff + i] = 0x00;
      buf[codeOff + i + 1] = 0x00;
      buf[codeOff + i + 2] = 0x20;
      buf[codeOff + i + 3] = 0xd4;
    }
  } else {
    buf.fill(0xcc, codeOff, codeOff + codeSize);
  }

  const hdr = [
    0x7f, 0x45, 0x4c, 0x46, 0x02, 0x01, 0x01, 0x00, 0, 0, 0, 0, 0, 0, 0, 0,
    ...u16le(2), ...u16le(machine), ...u32le(1),
    ...u64le(codeVa + (opts.entryRelOffset ?? 0)), ...u64le(64), ...u64le(0), ...u32le(0),
    ...u16le(64), ...u16le(56), ...u16le(phnum), ...u16le(0), ...u16le(0), ...u16le(0),
    // PT_LOAD 0: PF_R headers
    ...u32le(1), ...u32le(4), ...u64le(0), ...u64le(0x400000), ...u64le(0x400000),
    ...u64le(hdrBytes), ...u64le(hdrBytes), ...u64le(0x1000),
    // PT_LOAD 1: PF_R|X code
    ...u32le(1), ...u32le(5), ...u64le(codeOff), ...u64le(codeVa), ...u64le(codeVa),
    ...u64le(codeSize), ...u64le(codeSize), ...u64le(0x1000),
    // PT_LOAD 2: PF_R rodata
    ...u32le(1), ...u32le(4), ...u64le(roOff), ...u64le(roVa), ...u64le(roVa),
    ...u64le(roSize), ...u64le(roSize), ...u64le(0x1000),
    // PT_LOAD 3: PF_R|W data
    ...u32le(1), ...u32le(6), ...u64le(rwOff), ...u64le(rwVa), ...u64le(rwVa),
    ...u64le(rwSize), ...u64le(rwSize), ...u64le(0x1000),
    // PT_GNU_STACK (NX)
    ...u32le(0x6474e551), ...u32le(6), ...u64le(0), ...u64le(0), ...u64le(0), ...u64le(0), ...u64le(0), ...u64le(16),
  ];
  Buffer.from(hdr).copy(buf, 0);

  if (opts.roBytes !== undefined) {
    Buffer.from(opts.roBytes).copy(buf, roOff);
  }
  if (opts.rwBytes !== undefined) {
    Buffer.from(opts.rwBytes).copy(buf, rwOff);
  }

  const ranges: { range_id: string; file_offset: number; capacity: number; used_length: number; allowed_edges: number[] }[] = [];
  for (const sp of opts.spans) {
    Buffer.from(sp.bytes).copy(buf, codeOff + sp.relOffset);
    ranges.push({
      range_id: sp.id,
      file_offset: codeOff + sp.relOffset,
      capacity: sp.bytes.length,
      used_length: sp.bytes.length,
      allowed_edges: sp.allowedEdges ? [...sp.allowedEdges] : [],
    });
  }

  return { image: Array.from(buf), codeVa, roVa, rwVa, ranges };
}

test("x86-64 verified return-slot safety: accepts frames, spills, callee-saved pushes, and nested calls; refuses return-slot overlaps, unproved RW .data writes, and unproven writes", () => {
  // Caller at +0x00 calls helper at +0x100, then exits via exit_group (231).
  const mainBytes = [
    ...x64CallRel32(0x401000, 0x401100),
    ...parseHex("b8 e7 00 00 00 31 ff 0f 05 eb fe"),
  ];

  // Positive 1: push/pop callee-saved + sub/add rsp local frame + local stack spill/reload + ret.
  //   53                   push rbx
  //   41 54                push r12
  //   48 83 ec 10          sub rsp, 16
  //   48 89 04 24          mov qword [rsp], rax
  //   48 89 5c 24 08       mov qword [rsp + 8], rbx
  //   48 8b 04 24          mov rax, qword [rsp]
  //   48 83 c4 10          add rsp, 16
  //   41 5c                pop r12
  //   5b                   pop rbx
  //   c3                   ret
  const frameHelper = parseHex("53 41 54 48 83 ec 10 48 89 04 24 48 89 5c 24 08 48 8b 04 24 48 83 c4 10 41 5c 5b c3");
  const okFrameElf = buildStandaloneElf({
    arch: "x86_64",
    spans: [
      { id: "main", relOffset: 0x00, bytes: mainBytes },
      { id: "helper", relOffset: 0x100, bytes: frameHelper },
    ],
  });
  const okFrame = verifyElf(okFrameElf.image, {
    layout: "standalone",
    ranges: okFrameElf.ranges,
    allowedSyscalls: ["exit_group"],
    profile: FUNC_V2_PROFILE,
  });
  assert.equal(okFrame.ok, true, `frame-allocating helper must verify: ${okFrame.code}: ${okFrame.message}`);

  // Negative (stack-pivot safety): returning helper writing to RW PT_LOAD `.data` fails closed
  // unless proved stack-disjoint via `verifiedReturnSafeSpans` (a caller could pivot rsp into `.data`).
  const ripRwHelper = [0x48, 0x89, 0x05, ...u32le(0x403000 - 0x401107), 0xc3];
  const ripRwElf = buildStandaloneElf({
    arch: "x86_64",
    spans: [
      { id: "main", relOffset: 0x00, bytes: mainBytes },
      { id: "helper", relOffset: 0x100, bytes: ripRwHelper },
    ],
  });
  const badRipRw = verifyElf(ripRwElf.image, {
    layout: "standalone",
    ranges: ripRwElf.ranges,
    allowedSyscalls: ["exit_group"],
  });
  assert.equal(badRipRw.ok, false, "unproved RIP-relative RW .data write must fail closed");
  assert.equal(badRipRw.code, "elf-syscall");
  assert.match(badRipRw.message, /uncontrolled return/);

  // Positive 3: nested call from returning frame helper to another returning frame helper.
  //   helper (+0x100): push rbx; call +0x200; pop rbx; ret
  //   leaf (+0x200):   sub rsp, 16; mov [rsp], rax; add rsp, 16; ret
  const outerHelper = [0x53, ...x64CallRel32(0x401101, 0x401200), 0x5b, 0xc3];
  const innerLeaf = parseHex("48 83 ec 10 48 89 04 24 48 83 c4 10 c3");
  const okNestedElf = buildStandaloneElf({
    arch: "x86_64",
    spans: [
      { id: "main", relOffset: 0x00, bytes: mainBytes },
      { id: "helper", relOffset: 0x100, bytes: outerHelper },
      { id: "leaf", relOffset: 0x200, bytes: innerLeaf },
    ],
  });
  const okNested = verifyElf(okNestedElf.image, {
    layout: "standalone",
    ranges: okNestedElf.ranges,
    allowedSyscalls: ["exit_group"],
    profile: FUNC_V2_PROFILE,
  });
  assert.equal(okNested.ok, true, `nested returning frame helpers must verify: ${okNested.code}: ${okNested.message}`);

  // Positive 4: threading `verifiedReturnSafeSpans` allows returning span writing `[rdi]`.
  const bufWriteHelper = parseHex("48 89 07 c3"); // mov qword [rdi], rax; ret
  const bufWriteElf = buildStandaloneElf({
    arch: "x86_64",
    spans: [
      { id: "main", relOffset: 0x00, bytes: mainBytes },
      { id: "helper", relOffset: 0x100, bytes: bufWriteHelper },
    ],
  });
  const refusedWithoutProof = verifyElf(bufWriteElf.image, {
    layout: "standalone",
    ranges: bufWriteElf.ranges,
    allowedSyscalls: ["exit_group"],
  });
  assert.equal(refusedWithoutProof.ok, false, "unproven [rdi] write in returning span must fail closed");
  assert.equal(refusedWithoutProof.code, "elf-syscall");
  assert.match(refusedWithoutProof.message, /uncontrolled return/);

  const acceptedWithProof = verifyElf(bufWriteElf.image, {
    layout: "standalone",
    ranges: bufWriteElf.ranges,
    allowedSyscalls: ["exit_group"],
    verifiedReturnSafeSpans: new Set(["helper"]),
  });
  assert.equal(acceptedWithProof.ok, true, `verifiedReturnSafeSpans proof must pass: ${acceptedWithProof.message}`);

  // Negative controls: every unsound returning helper must fail closed with `elf-syscall`.
  const negatives: { name: string; bytes: number[]; withProof?: boolean }[] = [
    {
      name: "exact return-slot overwrite [rsp + 16] after sub rsp, 16",
      bytes: parseHex("48 83 ec 10 48 89 44 24 10 48 83 c4 10 c3"),
    },
    {
      name: "straddling partial return-slot overwrite [rsp + 12] after sub rsp, 16",
      bytes: parseHex("48 83 ec 10 48 89 44 24 0c 48 83 c4 10 c3"),
    },
    {
      name: "unbalanced push rbx; ret",
      bytes: parseHex("53 c3"),
    },
    {
      name: "unbalanced sub rsp, 16; ret",
      bytes: parseHex("48 83 ec 10 c3"),
    },
    {
      name: "RIP-relative write targeting read-only .rodata instead of RW .data",
      bytes: [0x48, 0x89, 0x05, ...u32le(0x402000 - 0x401107), 0xc3],
    },
    {
      name: "spill rsp to RW .data then reload into rcx and overwrite [rcx]",
      bytes: [
        0x48, 0x89, 0x25, ...u32le(0x403000 - 0x401107), // mov [rip+rw], rsp
        0x48, 0x8b, 0x0d, ...u32le(0x403000 - 0x40110e), // mov rcx, [rip+rw]
        0x48, 0x89, 0x31,                                 // mov [rcx], rsi
        0xc3,
      ],
    },
    {
      name: "syscall inside returning span fails even with verifiedReturnSafeSpans",
      bytes: parseHex("b8 e7 00 00 00 0f 05 c3"),
      withProof: true,
    },
  ];
  for (const neg of negatives) {
    const elf = buildStandaloneElf({
      arch: "x86_64",
      spans: [
        { id: "main", relOffset: 0x00, bytes: mainBytes },
        { id: "helper", relOffset: 0x100, bytes: neg.bytes },
      ],
    });
    const res = verifyElf(elf.image, {
      layout: "standalone",
      ranges: elf.ranges,
      allowedSyscalls: ["exit_group"],
      verifiedReturnSafeSpans: neg.withProof ? new Set(["helper"]) : undefined,
    });
    assert.equal(res.ok, false, `${neg.name} must fail closed`);
    assert.equal(res.code, "elf-syscall", neg.name);
    assert.match(res.message, /uncontrolled return/, neg.name);
  }
});

test("AArch64 verified return-slot safety: accepts stp/ldp x30 + bl calls, local slots, and PAC pairing; refuses clobbered x30, unbalanced sp, unproved RW .data writes, and PAC mismatch", () => {
  // main (+0x00): bl +0x100; movz x8, #94 (exit_group); movz x0, #0; svc #0; b .
  const mainBytes = arm64Words([
    arm64BlWord(0x100),
    0xd2800bc8, // movz x8, #94
    0xd2800000, // movz x0, #0
    0xd4000001, // svc #0
    0x14000000, // b .
  ]);
  // pure leaf (+0x200): movz x0, #42; ret
  const pureLeaf = arm64Words([
    0xd2800540, // movz x0, #42
    0xd65f03c0, // ret
  ]);

  // Positive 1: stp x29, x30, [sp, #-32]!; str x0, [sp, #16]; bl leaf (+0x100 - 8); ldr x0, [sp, #16]; ldp x29, x30, [sp], #32; ret
  const armFrameCallHelper = arm64Words([
    0xa9be7bfd, // +0:  stp x29, x30, [sp, #-32]!
    0xf9000be0, // +4:  str x0, [sp, #16]
    arm64BlWord(0x100 - 8), // +8:  bl 0x401200
    0xf9400be0, // +12: ldr x0, [sp, #16]
    0xa8c27bfd, // +16: ldp x29, x30, [sp], #32
    0xd65f03c0, // +20: ret
  ]);
  const okArmCallElf = buildStandaloneElf({
    arch: "aarch64",
    spans: [
      { id: "main", relOffset: 0x00, bytes: mainBytes },
      { id: "helper", relOffset: 0x100, bytes: armFrameCallHelper },
      { id: "leaf", relOffset: 0x200, bytes: pureLeaf },
    ],
  });
  const okArmCall = verifyElf(okArmCallElf.image, {
    arch: AARCH64_ARCH,
    layout: "standalone",
    ranges: okArmCallElf.ranges,
    allowedSyscalls: ["exit_group"],
    profile: FUNC_ARM64_V2_PROFILE,
  });
  assert.equal(okArmCall.ok, true, `AArch64 stp/ldp x30 + bl helper must verify: ${okArmCall.code}: ${okArmCall.message}`);

  // Positive 2: PAC-signed frame (`paciasp; stp x29, x30, [sp, #-16]!; bl leaf; ldp x29, x30, [sp], #16; autiasp; ret`)
  const armPacHelper = arm64Words([
    0xd503233f, // +0:  paciasp
    0xa9bf7bfd, // +4:  stp x29, x30, [sp, #-16]!
    arm64BlWord(0x100 - 8), // +8:  bl 0x401200
    0xa8c17bfd, // +12: ldp x29, x30, [sp], #16
    0xd50323bf, // +16: autiasp
    0xd65f03c0, // +20: ret
  ]);
  const okArmPacElf = buildStandaloneElf({
    arch: "aarch64",
    spans: [
      { id: "main", relOffset: 0x00, bytes: mainBytes },
      { id: "helper", relOffset: 0x100, bytes: armPacHelper },
      { id: "leaf", relOffset: 0x200, bytes: pureLeaf },
    ],
  });
  const okArmPac = verifyElf(okArmPacElf.image, {
    arch: AARCH64_ARCH,
    layout: "standalone",
    ranges: okArmPacElf.ranges,
    allowedSyscalls: ["exit_group"],
  });
  assert.equal(okArmPac.ok, true, `AArch64 PAC + stp/ldp x30 + bl must verify: ${okArmPac.code}: ${okArmPac.message}`);

  // Negative (stack-pivot safety): AArch64 returning helper writing to RW PT_LOAD `.data` @ 0x403000
  // fails closed without a whole-image stack-region disjointness proof.
  const armRwHelper = arm64Words([
    arm64AdrpWord(9, 0x403000 - 0x401000), // adrp x9, 0x403000
    0x91000129,                             // add x9, x9, #0
    0xf9000120,                             // str x0, [x9]
    0xd65f03c0,                             // ret
  ]);
  const armRwElf = buildStandaloneElf({
    arch: "aarch64",
    spans: [
      { id: "main", relOffset: 0x00, bytes: mainBytes },
      { id: "helper", relOffset: 0x100, bytes: armRwHelper },
    ],
  });
  const badArmRw = verifyElf(armRwElf.image, {
    arch: AARCH64_ARCH,
    layout: "standalone",
    ranges: armRwElf.ranges,
    allowedSyscalls: ["exit_group"],
  });
  assert.equal(badArmRw.ok, false, "AArch64 unproved RW .data write must fail closed");
  assert.equal(badArmRw.code, "elf-syscall");
  assert.match(badArmRw.message, /uncontrolled return/);

  // Negative controls on AArch64.
  const negatives: { name: string; words: number[] }[] = [
    {
      name: "bl without saving/restoring x30",
      words: [arm64BlWord(0x100), 0xd65f03c0],
    },
    {
      name: "overwriting saved x30 slot [sp, #8] before ldp + ret",
      words: [
        0xa9bf7bfd, // stp x29, x30, [sp, #-16]!
        0xf90007e0, // str x0, [sp, #8]  <-- clobbers saved x30!
        0xa8c17bfd, // ldp x29, x30, [sp], #16
        0xd65f03c0, // ret
      ],
    },
    {
      name: "saving attacker x0 into [sp, #8] then loading into x30",
      words: [
        0xa9bf03fd, // stp x29, x0, [sp, #-16]!
        0xa8c17bfd, // ldp x29, x30, [sp], #16
        0xd65f03c0, // ret
      ],
    },
    {
      name: "unbalanced stp without ldp before ret",
      words: [
        0xa9bf7bfd, // stp x29, x30, [sp, #-16]!
        0xd65f03c0, // ret
      ],
    },
    {
      name: "PAC mismatch: paciasp without autiasp before plain ret",
      words: [
        0xd503233f, // paciasp
        0xa9bf7bfd, // stp x29, x30, [sp, #-16]!
        0xa8c17bfd, // ldp x29, x30, [sp], #16
        0xd65f03c0, // ret (unsigned!)
      ],
    },
    {
      name: "unproven non-stack store str x0, [x1]; ret",
      words: [
        0xf9000020, // str x0, [x1]
        0xd65f03c0, // ret
      ],
    },
    {
      name: "xpaclri strips PAC without authenticating x30",
      words: [
        0xd50320ff, // xpaclri
        0xd65f03c0, // ret
      ],
    },
  ];
  for (const neg of negatives) {
    const elf = buildStandaloneElf({
      arch: "aarch64",
      spans: [
        { id: "main", relOffset: 0x00, bytes: mainBytes },
        { id: "helper", relOffset: 0x100, bytes: arm64Words(neg.words) },
        { id: "leaf", relOffset: 0x200, bytes: pureLeaf },
      ],
    });
    const res = verifyElf(elf.image, {
      arch: AARCH64_ARCH,
      layout: "standalone",
      ranges: elf.ranges,
      allowedSyscalls: ["exit_group"],
    });
    assert.equal(res.ok, false, `AArch64 ${neg.name} must fail closed`);
    assert.equal(res.code, "elf-syscall", neg.name);
    assert.match(res.message, /uncontrolled return/, neg.name);
  }
});

test("3-level Kildall CFG syscall constant propagation: proves diamonds & reloaded loops on x86-64 and AArch64; refuses conflicting joins, un-reloaded back-edges, and unreachable syscalls", () => {
  // x86-64 Positive 1: diamond with mov eax, 1 BEFORE branch, converging at syscall.
  //   +0:  b8 01 00 00 00    mov eax, 1
  //   +5:  48 85 ff          test rdi, rdi
  //   +8:  74 07             jz +7 (-> +17)
  //   +10: ba 08 00 00 00    mov edx, 8
  //   +15: eb 05             jmp +5 (-> +22)
  //   +17: ba 04 00 00 00    mov edx, 4
  //   +22: 0f 05             syscall (write = 1)
  //   +24: eb fe             jmp -2
  const x64Diamond: SyscallSpan = {
    span_id: "main",
    kind: "authored",
    file_offset: 0x1000,
    vaddr: 0x401000,
    bytes: parseHex("b801000000 4885ff 7407 ba08000000 eb05 ba04000000 0f05 ebfe"),
    audited: false,
    side_effect_class: null,
  };
  const okX64Diamond = syscallPolicy([x64Diamond], X86_64_ARCH, ["write"], 0x401000);
  assert.equal(okX64Diamond.ok, true, okX64Diamond.ok ? "" : okX64Diamond.message);
  assert.equal(okX64Diamond.sites[0]?.syscall_name, "write");

  // x86-64 Positive 2: cmp/test on eax does not destroy known constant.
  const x64CmpConst: SyscallSpan = {
    ...x64Diamond,
    bytes: parseHex("b801000000 85c0 7402 9090 0f05 ebfe"),
  };
  const okX64Cmp = syscallPolicy([x64CmpConst], X86_64_ARCH, ["write"], 0x401000);
  assert.equal(okX64Cmp.ok, true, okX64Cmp.ok ? "" : okX64Cmp.message);

  // x86-64 Negative 1: conflicting diamond join(1, 0) = TOP even when both read & write are allowed.
  //   +0:  48 85 ff          test rdi, rdi
  //   +3:  74 07             jz +7 (-> +12)
  //   +5:  b8 01 00 00 00    mov eax, 1
  //   +10: eb 05             jmp +5 (-> +17)
  //   +12: b8 00 00 00 00    mov eax, 0
  //   +17: 0f 05             syscall (join(1,0) = TOP -> refused!)
  //   +19: eb fe             jmp -2
  const x64Conflict: SyscallSpan = {
    ...x64Diamond,
    bytes: parseHex("4885ff 7407 b801000000 eb05 b800000000 0f05 ebfe"),
  };
  const badX64Conflict = syscallPolicy([x64Conflict], X86_64_ARCH, ["read", "write"], 0x401000);
  assert.equal(badX64Conflict.ok, false, "conflicting diamond must fail closed");
  if (!badX64Conflict.ok) {
    assert.match(badX64Conflict.message, /unproved syscall number/);
  }

  // x86-64 Negative 2: loop sets mov eax, 1 ONLY before header; syscall clobbers rax on back-edge!
  //   +0:  b8 01 00 00 00    mov eax, 1
  //   +5:  0f 05             syscall (loop header: join(1, TOP) = TOP!)
  //   +7:  48 ff cf          dec rdi
  //   +10: 75 f9             jnz -7 (-> +5)
  //   +12: eb fe             jmp -2
  const x64LoopUnreloaded: SyscallSpan = {
    ...x64Diamond,
    bytes: parseHex("b801000000 0f05 48ffcf 75f9 ebfe"),
  };
  const badX64Loop = syscallPolicy([x64LoopUnreloaded], X86_64_ARCH, ["write"], 0x401000);
  assert.equal(badX64Loop.ok, false, "loop without reloading rax after syscall must fail closed");
  if (!badX64Loop.ok) {
    assert.match(badX64Loop.message, /unproved syscall number/);
  }

  // x86-64 Negative 3: unreachable syscall after jmp -2 stays unproved.
  const x64Unreachable: SyscallSpan = {
    ...x64Diamond,
    bytes: parseHex("ebfe 0f05 ebfe"),
  };
  const badX64Unreach = syscallPolicy([x64Unreachable], X86_64_ARCH, ["write"], 0x401000);
  assert.equal(badX64Unreach.ok, false, "unreachable syscall must fail closed");
  if (!badX64Unreach.ok) {
    assert.match(badX64Unreach.message, /unproved syscall number/);
  }

  // AArch64 Positive: diamond with movz x8, #64 before cbz converging at svc #0.
  //   +0:  movz x8, #64          (0xd2800808)
  //   +4:  cbz  x0, +12 (-> +16) (0xb4000060)
  //   +8:  movz x2, #8           (0xd2800102)
  //   +12: b    +8 (-> +20)      (0x14000002)
  //   +16: movz x2, #4           (0xd2800082)
  //   +20: svc  #0               (0xd4000001)
  //   +24: b    .                (0x14000000)
  const armDiamond: SyscallSpan = {
    span_id: "main",
    kind: "authored",
    file_offset: 0x1000,
    vaddr: 0x401000,
    bytes: arm64Words([0xd2800808, 0xb4000060, 0xd2800102, 0x14000002, 0xd2800082, 0xd4000001, 0x14000000]),
    audited: false,
    side_effect_class: null,
  };
  const okArmDiamond = syscallPolicy([armDiamond], AARCH64_ARCH, ["write"], 0x401000);
  assert.equal(okArmDiamond.ok, true, okArmDiamond.ok ? "" : okArmDiamond.message);
  assert.equal(okArmDiamond.sites[0]?.syscall_name, "write");

  // AArch64 Negative 1: conflicting diamond join(64, 63) = TOP.
  const armConflict: SyscallSpan = {
    ...armDiamond,
    bytes: arm64Words([
      0xb4000060, // +0:  cbz x0, +12 (-> +12)
      0xd2800808, // +4:  movz x8, #64 (write)
      0x14000002, // +8:  b +8 (-> +16)
      0xd28007e8, // +12: movz x8, #63 (read)
      0xd4000001, // +16: svc #0
      0x14000000, // +20: b .
    ]),
  };
  const badArmConflict = syscallPolicy([armConflict], AARCH64_ARCH, ["read", "write"], 0x401000);
  assert.equal(badArmConflict.ok, false, "AArch64 conflicting diamond must fail closed");
  if (!badArmConflict.ok) {
    assert.match(badArmConflict.message, /unproved syscall number/);
  }

  // AArch64 Negative 2: loop without reloading x8 inside loop body.
  const armLoopBad: SyscallSpan = {
    ...armDiamond,
    bytes: arm64Words([
      0xd2800808, // +0:  movz x8, #64
      0xd4000001, // +4:  svc #0 (header: join(64, TOP) = TOP)
      0xf1000400, // +8:  subs x0, x0, #1
      0x54ffffc1, // +12: b.ne -8 (-> +4)
      0x14000000, // +16: b .
    ]),
  };
  const badArmLoop = syscallPolicy([armLoopBad], AARCH64_ARCH, ["write"], 0x401000);
  assert.equal(badArmLoop.ok, false, "AArch64 loop without reloading x8 must fail closed");
  if (!badArmLoop.ok) {
    assert.match(badArmLoop.message, /unproved syscall number/);
  }
});

test("jump-table ordering under allowed_syscalls: accepts standalone ELFs combining certified jump tables with allowed_syscalls on x86-64 and AArch64; refuses bypassed targets and uncertified jumps", () => {
  // x86-64 PIC rel32s jump table (2 entries) with syscalls inside switch arms.
  //   +0x00: 48 83 ff 02           cmp rdi, 2        (4B)
  //   +0x04: 73 16                 jae +0x16 (-> +0x1c default) (2B)
  //   +0x06: 48 8d 05 <disp32>     lea rax, [rip + (0x402000 - 0x40100d)] (7B, next RIP = 0x40100d)
  //   +0x0d: 48 63 14 b8           movsxd rdx, dword [rax + rdi*4] (4B)
  //   +0x11: 48 01 d0              add rax, rdx      (3B)
  //   +0x14: ff e0                 jmp rax           (2B)
  //   case0 (+0x16): b8 01 00 00 00  0f 05  eb 07    (9B: mov eax,1; syscall; jmp +0x26)
  //   wait: default (+0x1f): ...
  // Let's lay out exact offsets cleanly:
  //   +0x00 (4): 48 83 ff 02        cmp rdi, 2
  //   +0x04 (2): 73 20              jae +0x20 -> +0x26 (default)
  //   +0x06 (7): 48 8d 05 f3 0f 00 00   lea rax, [rip + (0x402000 - 0x40100d)]
  //   +0x0d (4): 48 63 14 b8        movsxd rdx, dword [rax + rdi*4]
  //   +0x11 (3): 48 01 d0           add rax, rdx
  //   +0x14 (2): ff e0              jmp rax
  //   +0x16 (9): b8 01 00 00 00  0f 05  eb 0e   (case 0: write, jmp +0x26 -> +0x2d? 0x1f+0x0e=0x2d)
  //   +0x1f (7): b8 e7 00 00 00  0f 05          (case 1: exit_group, falls to +0x26)
  //   +0x26 (7): b8 e7 00 00 00  0f 05          (default: exit_group, falls to +0x2d)
  //   +0x2d (2): eb fe                          (done: jmp -2)
  const x64JtCode = [
    0x48, 0x83, 0xff, 0x02,
    0x73, 0x20,
    0x48, 0x8d, 0x05, ...u32le(0x402000 - 0x40100d),
    0x48, 0x63, 0x14, 0xb8,
    0x48, 0x01, 0xd0,
    0xff, 0xe0,
    // +0x16 (case 0): mov eax, 1; syscall; jmp +0x0e (-> +0x2d)
    0xb8, 0x01, 0x00, 0x00, 0x00, 0x0f, 0x05, 0xeb, 0x0e,
    // +0x1f (case 1): mov eax, 231; syscall (falls to +0x26)
    0xb8, 0xe7, 0x00, 0x00, 0x00, 0x0f, 0x05,
    // +0x26 (default): mov eax, 231; syscall
    0xb8, 0xe7, 0x00, 0x00, 0x00, 0x0f, 0x05,
    // +0x2d: jmp -2
    0xeb, 0xfe,
  ];
  assert.equal(x64JtCode.length, 0x2f);
  const x64RoTable = [
    ...u32le((0x401016 - 0x402000) | 0), // entry 0 -> +0x16
    ...u32le((0x40101f - 0x402000) | 0), // entry 1 -> +0x1f
  ];
  const x64JtElf = buildStandaloneElf({
    arch: "x86_64",
    spans: [{ id: "main", relOffset: 0, bytes: x64JtCode }],
    roBytes: x64RoTable,
  });
  const okX64Jt = verifyElf(x64JtElf.image, {
    layout: "standalone",
    ranges: x64JtElf.ranges,
    profile: FUNC_V2_PROFILE,
    allowedSyscalls: ["write", "exit_group"],
  });
  assert.equal(okX64Jt.ok, true, `x86-64 certified jump table + allowed_syscalls must verify: ${okX64Jt.code}: ${okX64Jt.message}`);
  assert.equal(okX64Jt.syscalls.length, 3);

  // x86-64 Negative: valid certified jump table where entry 0 targets `mov eax, 1` (+0x16) and
  // entry 1 targets `syscall` (+0x1b) directly (skipping `mov eax, 1`, entering with rax = TOP!).
  const x64BypassCode = [
    0x48, 0x83, 0xff, 0x02,
    0x73, 0x19, // jae +0x19 -> +0x1f (default)
    0x48, 0x8d, 0x05, ...u32le(0x402000 - 0x40100d),
    0x48, 0x63, 0x14, 0xb8,
    0x48, 0x01, 0xd0,
    0xff, 0xe0,
    // +0x16 (entry 0): mov eax, 1
    0xb8, 0x01, 0x00, 0x00, 0x00,
    // +0x1b (entry 1): syscall (entered with rax = TOP from jmp rax!)
    0x0f, 0x05,
    // +0x1d: jmp +0x07 -> +0x26
    0xeb, 0x07,
    // +0x1f (default): mov eax, 231; syscall
    0xb8, 0xe7, 0x00, 0x00, 0x00, 0x0f, 0x05,
    // +0x26: jmp -2
    0xeb, 0xfe,
  ];
  const x64BypassTable = [
    ...u32le((0x401016 - 0x402000) | 0), // entry 0 -> +0x16 (mov eax, 1)
    ...u32le((0x40101b - 0x402000) | 0), // entry 1 -> +0x1b (syscall directly with rax = TOP!)
  ];
  const x64BypassElf = buildStandaloneElf({
    arch: "x86_64",
    spans: [{ id: "main", relOffset: 0, bytes: x64BypassCode }],
    roBytes: x64BypassTable,
  });
  const badX64Bypass = verifyElf(x64BypassElf.image, {
    layout: "standalone",
    ranges: x64BypassElf.ranges,
    profile: FUNC_V2_PROFILE,
    allowedSyscalls: ["write", "exit_group"],
  });
  assert.equal(badX64Bypass.ok, false, "jump-table target landing directly on syscall must fail closed");
  assert.equal(badX64Bypass.code, "elf-syscall");
  assert.match(badX64Bypass.message, /unproved syscall number/);

  // AArch64 Positive: PIC rel32s jump table + allowed_syscalls (`write`, `exit_group`).
  //   +0x00: cmp  x1, #2            (0xf100083f)
  //   +0x04: b.hs +0x2c (-> +0x30)  (0x54000162)
  //   +0x08: adr  x3, (0x402000 - 0x401008)
  //   +0x0c: ldrsw x4, [x3, x1, lsl #2] (0xb8a17864)
  //   +0x10: add  x4, x3, x4        (0x8b040064)
  //   +0x14: br   x4                (0xd61f0080)
  //   +0x18 (case 0): movz x8, #64; svc #0; b +0x18 (-> +0x38)
  //   +0x24 (case 1): movz x8, #94; svc #0; b +0x0c (-> +0x38)
  //   +0x30 (default): movz x8, #94; svc #0
  //   +0x38 (done):   b .
  const armJtCode = arm64Words([
    0xf100083f,
    0x54000162,
    arm64AdrWord(3, 0x402000 - 0x401008),
    0xb8a17864,
    0x8b040064,
    0xd61f0080,
    // +0x18 (case 0)
    0xd2800808, 0xd4000001, arm64BWord(0x38 - 0x20),
    // +0x24 (case 1)
    0xd2800bc8, 0xd4000001, arm64BWord(0x38 - 0x2c),
    // +0x30 (default)
    0xd2800bc8, 0xd4000001,
    // +0x38 (done)
    0x14000000,
  ]);
  const armRoTable = [
    ...u32le((0x401018 - 0x402000) | 0),
    ...u32le((0x401024 - 0x402000) | 0),
  ];
  const armJtElf = buildStandaloneElf({
    arch: "aarch64",
    spans: [{ id: "main", relOffset: 0, bytes: armJtCode }],
    roBytes: armRoTable,
  });
  const okArmJt = verifyElf(armJtElf.image, {
    arch: AARCH64_ARCH,
    layout: "standalone",
    ranges: armJtElf.ranges,
    profile: FUNC_ARM64_V2_PROFILE,
    allowedSyscalls: ["write", "exit_group"],
  });
  assert.equal(okArmJt.ok, true, `AArch64 certified jump table + allowed_syscalls must verify: ${okArmJt.code}: ${okArmJt.message}`);
  assert.equal(okArmJt.syscalls.length, 3);

  // AArch64 Negative: uncertified `br x4` + allowed_syscalls still fails closed.
  const armUncertCode = arm64Words([
    arm64AdrWord(3, 0x402000 - 0x401000),
    0xb8a17864,
    0x8b040064,
    0xd61f0080,
    0xd2800bc8, 0xd4000001, 0x14000000,
  ]);
  const armUncertElf = buildStandaloneElf({
    arch: "aarch64",
    spans: [{ id: "main", relOffset: 0, bytes: armUncertCode }],
    roBytes: armRoTable,
  });
  const badArmUncert = verifyElf(armUncertElf.image, {
    arch: AARCH64_ARCH,
    layout: "standalone",
    ranges: armUncertElf.ranges,
    profile: FUNC_ARM64_V2_PROFILE,
    allowedSyscalls: ["exit_group"],
  });
  assert.equal(badArmUncert.ok, false, "AArch64 uncertified br + allowed_syscalls must fail closed");
  assert.equal(badArmUncert.code, "elf-syscall");
  assert.match(badArmUncert.message, /indirect control flow/);
});

test("rt_sigaction handler verification: accepts AArch64 sp/x29/rodata/const-reg SIGPIPE ignore and x86-64 rsp/rodata/const-reg; refuses code addresses, non-const regs, partial stores, and base-reg moves", () => {
  // ---- AArch64 Positives ----
  // 1. AArch64 SIGPIPE ignore on `[sp]` via constant reg `movz x9, #1; str x9, [sp, #0]; mov x1, sp`.
  const armSpIgn = arm64Words([
    0xd10083ff, // sub sp, sp, #32
    0xd2800029, // movz x9, #1 (SIG_IGN)
    0xf90003e9, // str x9, [sp, #0]
    0xf90007ff, // str xzr, [sp, #8]
    0xd28001a0, // movz x0, #13 (SIGPIPE)
    0x910003e1, // mov x1, sp
    0xaa1f03e2, // mov x2, xzr
    0xd2800103, // movz x3, #8
    0xd28010c8, // movz x8, #134 (rt_sigaction)
    0xd4000001, // svc #0
    0x910083ff, // add sp, sp, #32
    0xd2800bc8, // movz x8, #94 (exit_group)
    0xd4000001, // svc #0
    0x14000000, // b .
  ]);
  const okArmSpElf = buildStandaloneElf({
    arch: "aarch64",
    spans: [{ id: "main", relOffset: 0, bytes: armSpIgn }],
  });
  const okArmSp = verifyElf(okArmSpElf.image, {
    arch: AARCH64_ARCH,
    layout: "standalone",
    ranges: okArmSpElf.ranges,
    allowedSyscalls: ["rt_sigaction", "exit_group"],
  });
  assert.equal(okArmSp.ok, true, `AArch64 [sp] SIGPIPE ignore must verify: ${okArmSp.code}: ${okArmSp.message}`);

  // 2. AArch64 pre-indexed `stp x9, xzr, [sp, #-32]!; mov x1, sp` + SIG_IGN.
  const armStpPre = arm64Words([
    0xd2800029, // movz x9, #1
    0xa9be7fe9, // stp x9, xzr, [sp, #-32]!
    0xd28001a0, // movz x0, #13
    0x910003e1, // mov x1, sp
    0xaa1f03e2, // mov x2, xzr
    0xd2800103, // movz x3, #8
    0xd28010c8, // movz x8, #134
    0xd4000001, // svc #0
    0x14000000, // b .
  ]);
  const okArmStpElf = buildStandaloneElf({
    arch: "aarch64",
    spans: [{ id: "main", relOffset: 0, bytes: armStpPre }],
  });
  const okArmStp = verifyElf(okArmStpElf.image, {
    arch: AARCH64_ARCH,
    layout: "standalone",
    ranges: okArmStpElf.ranges,
    allowedSyscalls: ["rt_sigaction"],
  });
  assert.equal(okArmStp.ok, true, `AArch64 pre-indexed stp SIGPIPE ignore must verify: ${okArmStp.code}: ${okArmStp.message}`);

  // 3. AArch64 `[x29, #16]` + `add x1, x29, #16` with `str xzr, [x29, #16]` (SIG_DFL = 0).
  const armX29Dfl = arm64Words([
    0xf9000bbf, // str xzr, [x29, #16]
    0xd28001a0, // movz x0, #13
    0x910043a1, // add x1, x29, #16
    0xaa1f03e2, // mov x2, xzr
    0xd2800103, // movz x3, #8
    0xd28010c8, // movz x8, #134
    0xd4000001, // svc #0
    0x14000000, // b .
  ]);
  const okArmX29Elf = buildStandaloneElf({
    arch: "aarch64",
    spans: [{ id: "main", relOffset: 0, bytes: armX29Dfl }],
  });
  const okArmX29 = verifyElf(okArmX29Elf.image, {
    arch: AARCH64_ARCH,
    layout: "standalone",
    ranges: okArmX29Elf.ranges,
    allowedSyscalls: ["rt_sigaction"],
  });
  assert.equal(okArmX29.ok, true, `AArch64 x29 SIG_DFL must verify: ${okArmX29.code}: ${okArmX29.message}`);

  // 4. AArch64 `.rodata` struct via `adrp x1, 0x402000; add x1, x1, #0` (sa_handler = 1 in PF_R rodata).
  const roSigIgn = [...u64le(1), ...u64le(0), ...u64le(0), ...u64le(0)];
  const roSigCodeAddr = [...u64le(0x401000), ...u64le(0), ...u64le(0), ...u64le(0)];
  const armRoAct = arm64Words([
    0xd28001a0,                             // movz x0, #13
    arm64AdrpWord(1, 0x402000 - 0x401000),  // adrp x1, 0x402000
    0x91000021,                             // add x1, x1, #0
    0xaa1f03e2,                             // mov x2, xzr
    0xd2800103,                             // movz x3, #8
    0xd28010c8,                             // movz x8, #134
    0xd4000001,                             // svc #0
    0x14000000,                             // b .
  ]);
  const okArmRoElf = buildStandaloneElf({
    arch: "aarch64",
    spans: [{ id: "main", relOffset: 0, bytes: armRoAct }],
    roBytes: roSigIgn,
  });
  const okArmRo = verifyElf(okArmRoElf.image, {
    arch: AARCH64_ARCH,
    layout: "standalone",
    ranges: okArmRoElf.ranges,
    allowedSyscalls: ["rt_sigaction"],
  });
  assert.equal(okArmRo.ok, true, `AArch64 .rodata SIG_IGN must verify: ${okArmRo.code}: ${okArmRo.message}`);

  // 5. AArch64 null `act` (`mov x1, xzr`).
  const armNullAct = arm64Words([
    0xd28001a0, 0xaa1f03e1, 0xaa1f03e2, 0xd2800103, 0xd28010c8, 0xd4000001, 0x14000000,
  ]);
  const okArmNullElf = buildStandaloneElf({
    arch: "aarch64",
    spans: [{ id: "main", relOffset: 0, bytes: armNullAct }],
  });
  const okArmNull = verifyElf(okArmNullElf.image, {
    arch: AARCH64_ARCH,
    layout: "standalone",
    ranges: okArmNullElf.ranges,
    allowedSyscalls: ["rt_sigaction"],
  });
  assert.equal(okArmNull.ok, true, `AArch64 null act must verify: ${okArmNull.code}: ${okArmNull.message}`);

  // ---- AArch64 Negatives ----
  const armBadCases: { name: string; words: number[]; roBytes?: number[]; rwBytes?: number[] }[] = [
    {
      name: "sa_handler = 2 (code address) via const reg",
      words: [0xd10083ff, 0xd2800049, 0xf90003e9, 0x910003e1, 0xd28010c8, 0xd4000001, 0x14000000],
    },
    {
      name: "non-constant register x0 stored into sa_handler",
      words: [0xd10083ff, 0xf90003e0, 0x910003e1, 0xd28010c8, 0xd4000001, 0x14000000],
    },
    {
      name: "4-byte partial store str w9, [sp] into 8-byte sa_handler",
      words: [0xd10083ff, 0xd2800029, 0xb90003e9, 0x910003e1, 0xd28010c8, 0xd4000001, 0x14000000],
    },
    {
      name: "sp modified after mov x1, sp before svc #0",
      words: [0xd10083ff, 0xd2800029, 0xf90003e9, 0x910003e1, 0xd10043ff, 0xd28010c8, 0xd4000001, 0x14000000],
    },
    {
      name: ".rodata struct holding code address 0x401000",
      words: [0xd28001a0, arm64AdrpWord(1, 0x402000 - 0x401000), 0x91000021, 0xd28010c8, 0xd4000001, 0x14000000],
      roBytes: roSigCodeAddr,
    },
    {
      name: "pointer into writable .data segment (not read-only .rodata)",
      words: [0xd28001a0, arm64AdrpWord(1, 0x403000 - 0x401000), 0x91000021, 0xd28010c8, 0xd4000001, 0x14000000],
      rwBytes: roSigIgn,
    },
  ];
  for (const neg of armBadCases) {
    const elf = buildStandaloneElf({
      arch: "aarch64",
      spans: [{ id: "main", relOffset: 0, bytes: arm64Words(neg.words) }],
      roBytes: neg.roBytes,
      rwBytes: neg.rwBytes,
    });
    const res = verifyElf(elf.image, {
      arch: AARCH64_ARCH,
      layout: "standalone",
      ranges: elf.ranges,
      allowedSyscalls: ["rt_sigaction"],
    });
    assert.equal(res.ok, false, `AArch64 rt_sigaction ${neg.name} must fail closed`);
    assert.equal(res.code, "elf-syscall", neg.name);
  }

  // ---- x86-64 Positives ----
  // 1. x86-64 `[rsp]` with immediate SIG_IGN (`sub rsp, 32; mov qword [rsp], 1; mov rsi, rsp; mov eax, 13; syscall; jmp -2`).
  const x64RspImm = parseHex("4883ec20 48c7042401000000 4889e6 b80d000000 0f05 ebfe");
  const okX64RspImmElf = buildStandaloneElf({
    arch: "x86_64",
    spans: [{ id: "main", relOffset: 0, bytes: x64RspImm }],
  });
  const okX64RspImm = verifyElf(okX64RspImmElf.image, {
    layout: "standalone",
    ranges: okX64RspImmElf.ranges,
    allowedSyscalls: ["rt_sigaction"],
  });
  assert.equal(okX64RspImm.ok, true, `x86-64 [rsp] immediate SIG_IGN must verify: ${okX64RspImm.code}: ${okX64RspImm.message}`);

  // 2. x86-64 `[rsp]` with constant-tracked register (`sub rsp, 32; mov ecx, 1; mov [rsp], rcx; lea rsi, [rsp]; mov eax, 13; syscall`).
  const x64RspReg = parseHex("4883ec20 b901000000 48890c24 488d3424 b80d000000 0f05 ebfe");
  const okX64RspRegElf = buildStandaloneElf({
    arch: "x86_64",
    spans: [{ id: "main", relOffset: 0, bytes: x64RspReg }],
  });
  const okX64RspReg = verifyElf(okX64RspRegElf.image, {
    layout: "standalone",
    ranges: okX64RspRegElf.ranges,
    allowedSyscalls: ["rt_sigaction"],
  });
  assert.equal(okX64RspReg.ok, true, `x86-64 [rsp] const-reg SIG_IGN must verify: ${okX64RspReg.code}: ${okX64RspReg.message}`);

  // 3. x86-64 `.rodata` struct via `lea rsi, [rip + (0x402000 - 0x401007)]`.
  const x64RoAct = [0x48, 0x8d, 0x35, ...u32le(0x402000 - 0x401007), ...parseHex("b80d000000 0f05 ebfe")];
  const okX64RoElf = buildStandaloneElf({
    arch: "x86_64",
    spans: [{ id: "main", relOffset: 0, bytes: x64RoAct }],
    roBytes: roSigIgn,
  });
  const okX64Ro = verifyElf(okX64RoElf.image, {
    layout: "standalone",
    ranges: okX64RoElf.ranges,
    allowedSyscalls: ["rt_sigaction"],
  });
  assert.equal(okX64Ro.ok, true, `x86-64 .rodata SIG_IGN must verify: ${okX64Ro.code}: ${okX64Ro.message}`);

  // ---- x86-64 Negatives ----
  const x64BadCases: { name: string; bytes: number[]; roBytes?: number[]; rwBytes?: number[] }[] = [
    {
      name: ".rodata struct holding code address 0x401000",
      bytes: x64RoAct,
      roBytes: roSigCodeAddr,
    },
    {
      name: "lea rsi pointing to writable .data instead of .rodata",
      bytes: [0x48, 0x8d, 0x35, ...u32le(0x403000 - 0x401007), ...parseHex("b80d000000 0f05 ebfe")],
      rwBytes: roSigIgn,
    },
    {
      name: "non-constant register rdi stored into [rsp]",
      bytes: parseHex("4883ec20 48893c24 4889e6 b80d000000 0f05 ebfe"),
    },
    {
      name: "rsp modified after mov rsi, rsp before syscall",
      bytes: parseHex("4883ec20 48c7042401000000 4889e6 4883ec10 b80d000000 0f05 ebfe"),
    },
  ];
  for (const neg of x64BadCases) {
    const elf = buildStandaloneElf({
      arch: "x86_64",
      spans: [{ id: "main", relOffset: 0, bytes: neg.bytes }],
      roBytes: neg.roBytes,
      rwBytes: neg.rwBytes,
    });
    const res = verifyElf(elf.image, {
      layout: "standalone",
      ranges: elf.ranges,
      allowedSyscalls: ["rt_sigaction"],
    });
    assert.equal(res.ok, false, `x86-64 rt_sigaction ${neg.name} must fail closed`);
    assert.equal(res.code, "elf-syscall", neg.name);
  }
});

test("security regression (Finding 1): AArch64 x29 pre-indexed writeback in rt_sigaction must not mismodel handler offset", () => {
  // `stp xzr, xzr, [x29, #-32]!` updates x29 to (old_x29 - 32) and stores zeroes at [new_x29 + 0..15],
  // NOT at [new_x29 - 32]! Because `stackDelta` is 0 for non-SP writeback, subtracting `stackDelta`
  // previously miscomputed the stored slot as -32 and falsely accepted `sub x1, x29, #32`.
  const x29PreWritebackAct = arm64Words([
    0xa9be7fbf, // stp xzr, xzr, [x29, #-32]!  (writes [new_x29 + 0..15], NOT [new_x29 - 32])
    0xd28001a0, // movz x0, #13 (SIGPIPE)
    0xd10083a1, // sub x1, x29, #32            (points to unproved [new_x29 - 32])
    0xaa1f03e2, // mov x2, xzr
    0xd2800103, // movz x3, #8
    0xd28010c8, // movz x8, #134 (rt_sigaction)
    0xd4000001, // svc #0
    0x14000000, // b .
  ]);
  const elf = buildStandaloneElf({
    arch: "aarch64",
    spans: [{ id: "main", relOffset: 0, bytes: x29PreWritebackAct }],
  });
  const res = verifyElf(elf.image, {
    arch: AARCH64_ARCH,
    layout: "standalone",
    ranges: elf.ranges,
    allowedSyscalls: ["rt_sigaction"],
  });
  assert.equal(res.ok, false, "AArch64 x29 pre-indexed writeback must not prove a mismatched slot");
  assert.equal(res.code, "elf-syscall");
});

test("security regression (Finding 2): writable PT_LOAD writes in returning spans must fail closed against caller SP pivot into .data", () => {
  // x86-64: caller pivots rsp into writable `.data` @ 0x403020, calls helper (pushing ret addr at
  // 0x403018), and helper overwrites 0x403018 via RIP-relative store before `ret`.
  const x64PivotMain = [
    0x48, 0x8d, 0x25, ...u32le(0x403020 - 0x401007), // lea rsp, [rip + rw+0x20]
    ...x64CallRel32(0x401007, 0x401100),             // call helper (ret slot -> 0x403018)
    ...parseHex("b8 e7 00 00 00 31 ff 0f 05 eb fe"),
  ];
  const x64ClobberHelper = [
    0x48, 0x89, 0x1d, ...u32le(0x403018 - 0x401107), // mov [rip + rw+0x18], rbx (overwrites [rsp]!)
    0xc3,                                             // ret
  ];
  const x64PivotElf = buildStandaloneElf({
    arch: "x86_64",
    spans: [
      { id: "main", relOffset: 0x00, bytes: x64PivotMain },
      { id: "helper", relOffset: 0x100, bytes: x64ClobberHelper },
    ],
  });
  const x64Res = verifyElf(x64PivotElf.image, {
    layout: "standalone",
    ranges: x64PivotElf.ranges,
    allowedSyscalls: ["exit_group"],
  });
  assert.equal(x64Res.ok, false, "x86-64 writable PT_LOAD store in returning span must fail closed");
  assert.equal(x64Res.code, "elf-syscall");
  assert.match(x64Res.message, /uncontrolled return/);

  // AArch64: caller pivots sp into writable `.data` @ 0x403020, calls helper, helper saves x30 at
  // 0x403018 via stp then clobbers 0x403018 via adrp+add+str before ldp+ret.
  const armPivotMain = arm64Words([
    arm64AdrpWord(9, 0x403000 - 0x401000), // adrp x9, 0x403000
    0x91008129,                             // add x9, x9, #32 (0x403020)
    0x9100013f,                             // mov sp, x9
    arm64BlWord(0x100 - 12),                // bl helper
    0xd2800bc8,                             // movz x8, #94
    0xd2800000,                             // movz x0, #0
    0xd4000001,                             // svc #0
    0x14000000,                             // b .
  ]);
  const armClobberHelper = arm64Words([
    0xa9bf7bfd,                             // stp x29, x30, [sp, #-16]! (x30 -> 0x403018)
    arm64AdrpWord(9, 0x403000 - 0x401000),  // adrp x9, 0x403000
    0x91006129,                             // add x9, x9, #0x18 (0x403018)
    0xf9000120,                             // str x0, [x9] (overwrites saved x30!)
    0xa8c17bfd,                             // ldp x29, x30, [sp], #16
    0xd65f03c0,                             // ret
  ]);
  const armPivotElf = buildStandaloneElf({
    arch: "aarch64",
    spans: [
      { id: "main", relOffset: 0x00, bytes: armPivotMain },
      { id: "helper", relOffset: 0x100, bytes: armClobberHelper },
    ],
  });
  const armRes = verifyElf(armPivotElf.image, {
    arch: AARCH64_ARCH,
    layout: "standalone",
    ranges: armPivotElf.ranges,
    allowedSyscalls: ["exit_group"],
  });
  assert.equal(armRes.ok, false, "AArch64 writable PT_LOAD store in returning span must fail closed");
  assert.equal(armRes.code, "elf-syscall");
  assert.match(armRes.message, /uncontrolled return/);
});

test("security regression (Finding 3): x86-64 pop rsp (stack pivot) must fail return-slot proof even with no ISA profile", () => {
  const mainBytes = [
    ...x64CallRel32(0x401000, 0x401100),
    ...parseHex("b8 e7 00 00 00 31 ff 0f 05 eb fe"),
  ];
  // `push rax; pop rsp; ret` pivots rsp to attacker-controlled rax while naive push/pop accounting
  // reported rspOffset == 0!
  const popRspHelper = parseHex("50 5c c3");
  const elf = buildStandaloneElf({
    arch: "x86_64",
    spans: [
      { id: "main", relOffset: 0x00, bytes: mainBytes },
      { id: "helper", relOffset: 0x100, bytes: popRspHelper },
    ],
  });
  const res = verifyElf(elf.image, {
    layout: "standalone",
    ranges: elf.ranges,
    allowedSyscalls: ["exit_group"],
    // Intentionally omit `profile` to ensure return-slot safety does not depend on ISA profile.
  });
  assert.equal(res.ok, false, "push rax; pop rsp; ret must fail closed without ISA profile");
  assert.equal(res.code, "elf-syscall");
  assert.match(res.message, /uncontrolled return/);
});

test("security regression (Finding 4): x86-64 narrow 32-bit lea esi in rt_sigaction must fail closed", () => {
  const roSigIgn = [...u64le(1), ...u64le(0), ...u64le(0), ...u64le(0)];
  // 8d 35 <disp32> = `lea esi, [rip + disp]` (32-bit destination truncates 64-bit RIP in hardware).
  const narrowRoAct = [0x8d, 0x35, ...u32le(0x402000 - 0x401006), ...parseHex("b80d000000 0f05 ebfe")];
  const roElf = buildStandaloneElf({
    arch: "x86_64",
    spans: [{ id: "main", relOffset: 0, bytes: narrowRoAct }],
    roBytes: roSigIgn,
  });
  const roRes = verifyElf(roElf.image, {
    layout: "standalone",
    ranges: roElf.ranges,
    allowedSyscalls: ["rt_sigaction"],
  });
  assert.equal(roRes.ok, false, "32-bit lea esi, [rip + disp] must fail closed in rt_sigaction");
  assert.equal(roRes.code, "elf-syscall");

  // 8d 34 24 = `lea esi, [rsp]` (32-bit destination truncates 64-bit rsp in hardware).
  const narrowRspAct = parseHex("4883ec20 48c7042401000000 8d3424 b80d000000 0f05 ebfe");
  const rspElf = buildStandaloneElf({
    arch: "x86_64",
    spans: [{ id: "main", relOffset: 0, bytes: narrowRspAct }],
  });
  const rspRes = verifyElf(rspElf.image, {
    layout: "standalone",
    ranges: rspElf.ranges,
    allowedSyscalls: ["rt_sigaction"],
  });
  assert.equal(rspRes.ok, false, "32-bit lea esi, [rsp] must fail closed in rt_sigaction");
  assert.equal(rspRes.code, "elf-syscall");
});

test("return-slot proof rejects unbalanced cross-span cycles returning to root", () => {
  const x64JmpRel32 = (fromVa: number, toVa: number): number[] => [
    0xe9,
    ...u32le((toVa - (fromVa + 5)) >>> 0),
  ];

  // main @ 0x401000: mov eax, 1; call helper (0x401100); jmp .
  const mainBytes = [
    0xb8, 0x01, 0x00, 0x00, 0x00,
    ...x64CallRel32(0x401005, 0x401100),
    0xeb, 0xfe,
  ];
  // Bad helper @ 0x401100: test eax, eax; jz +6 (ret); push rbx; jmp bounce (0x401200); ret
  const badHelper = [
    0x85, 0xc0,                         // +0: test eax, eax
    0x74, 0x06,                         // +2: jz +6 -> +10 (ret)
    0x53,                               // +4: push rbx (unbalanced!)
    ...x64JmpRel32(0x401105, 0x401200), // +5: jmp bounce
    0xc3,                               // +10: ret
  ];
  // bounce @ 0x401200: xor eax, eax; jmp helper (0x401100)
  const bounce = [
    0x31, 0xc0,                         // +0: xor eax, eax
    ...x64JmpRel32(0x401202, 0x401100), // +2: jmp helper
  ];
  const badElf = buildStandaloneElf({
    arch: "x86_64",
    spans: [
      { id: "main", relOffset: 0x00, bytes: mainBytes },
      { id: "helper", relOffset: 0x100, bytes: badHelper },
      { id: "bounce", relOffset: 0x200, bytes: bounce },
    ],
  });
  const badRes = verifyElf(badElf.image, {
    layout: "standalone",
    ranges: badElf.ranges,
  });
  assert.equal(badRes.ok, false, "unbalanced push + cross-span cycle returning to root must be rejected");
  assert.equal(badRes.code, "elf-syscall");
  assert.match(badRes.message, /uncontrolled return/);

  // Good helper @ 0x401100: balances push/pop before jumping to bounce -> passes.
  const goodHelper = [
    0x85, 0xc0,                         // +0: test eax, eax
    0x74, 0x07,                         // +2: jz +7 -> +11 (ret)
    0x53,                               // +4: push rbx
    0x5b,                               // +5: pop rbx (balanced!)
    ...x64JmpRel32(0x401106, 0x401200), // +6: jmp bounce
    0xc3,                               // +11: ret
  ];
  const goodElf = buildStandaloneElf({
    arch: "x86_64",
    spans: [
      { id: "main", relOffset: 0x00, bytes: mainBytes },
      { id: "helper", relOffset: 0x100, bytes: goodHelper },
      { id: "bounce", relOffset: 0x200, bytes: bounce },
    ],
  });
  const goodRes = verifyElf(goodElf.image, {
    layout: "standalone",
    ranges: goodElf.ranges,
  });
  assert.equal(goodRes.ok, true, goodRes.ok ? "" : goodRes.message);
});

test(".rodata sigaction and jump-table exemptions are denied when policy permits remapping read-only pages writable", () => {
  // 1. .rodata rt_sigaction struct with SIG_IGN (1).
  const roSigIgn = [...u64le(1), ...u64le(0), ...u64le(0), ...u64le(0)];
  // 48 8d 35 <disp32> = `lea rsi, [rip + disp]` (7B, next RIP = 0x401007)
  const roSigCode = [0x48, 0x8d, 0x35, ...u32le(0x402000 - 0x401007), ...parseHex("b80d000000 0f05 ebfe")];
  const roSigElf = buildStandaloneElf({
    arch: "x86_64",
    spans: [{ id: "main", relOffset: 0, bytes: roSigCode }],
    roBytes: roSigIgn,
  });

  // Good case: no writable-remap syscalls -> .rodata sigaction accepted.
  const okRoSig = verifyElf(roSigElf.image, {
    layout: "standalone",
    ranges: roSigElf.ranges,
    allowedSyscalls: ["rt_sigaction", "exit_group"],
  });
  assert.equal(okRoSig.ok, true, okRoSig.ok ? "" : okRoSig.message);

  // Bad cases: mprotect / mmap / mremap allowed -> .rodata sigaction rejected.
  for (const remapSyscall of ["mprotect", "mmap", "mremap"]) {
    const badRoSig = verifyElf(roSigElf.image, {
      layout: "standalone",
      ranges: roSigElf.ranges,
      allowedSyscalls: ["rt_sigaction", remapSyscall, "exit_group"],
    });
    assert.equal(badRoSig.ok, false, `.rodata rt_sigaction must be refused when ${remapSyscall} is allowed`);
    assert.equal(badRoSig.code, "elf-syscall");
  }

  // Good control: stack-relative rt_sigaction written in same basic block still passes with mprotect allowed.
  const stackSigCode = parseHex("4883ec20 48c7042401000000 488d3424 b80d000000 0f05 ebfe");
  const stackSigElf = buildStandaloneElf({
    arch: "x86_64",
    spans: [{ id: "main", relOffset: 0, bytes: stackSigCode }],
  });
  const okStackSig = verifyElf(stackSigElf.image, {
    layout: "standalone",
    ranges: stackSigElf.ranges,
    allowedSyscalls: ["rt_sigaction", "mprotect", "exit_group"],
  });
  assert.equal(okStackSig.ok, true, okStackSig.ok ? "" : okStackSig.message);

  // 2. Certified .rodata jump table with allowedSyscalls.
  const x64JtCode = [
    0x48, 0x83, 0xff, 0x02,
    0x73, 0x20,
    0x48, 0x8d, 0x05, ...u32le(0x402000 - 0x40100d),
    0x48, 0x63, 0x14, 0xb8,
    0x48, 0x01, 0xd0,
    0xff, 0xe0,
    0xb8, 0x01, 0x00, 0x00, 0x00, 0x0f, 0x05, 0xeb, 0x0e,
    0xb8, 0xe7, 0x00, 0x00, 0x00, 0x0f, 0x05,
    0xb8, 0xe7, 0x00, 0x00, 0x00, 0x0f, 0x05,
    0xeb, 0xfe,
  ];
  const x64RoTable = [
    ...u32le((0x401016 - 0x402000) | 0),
    ...u32le((0x40101f - 0x402000) | 0),
  ];
  const x64JtElf = buildStandaloneElf({
    arch: "x86_64",
    spans: [{ id: "main", relOffset: 0, bytes: x64JtCode }],
    roBytes: x64RoTable,
  });

  // Good case: no writable-remap syscalls -> jump-table exemption granted.
  const okJt = verifyElf(x64JtElf.image, {
    layout: "standalone",
    ranges: x64JtElf.ranges,
    profile: FUNC_V2_PROFILE,
    allowedSyscalls: ["write", "exit_group"],
  });
  assert.equal(okJt.ok, true, okJt.ok ? "" : okJt.message);

  // Bad cases: mprotect / mmap / mremap allowed -> jump-table exemption denied.
  for (const remapSyscall of ["mprotect", "mmap", "mremap"]) {
    const badJt = verifyElf(x64JtElf.image, {
      layout: "standalone",
      ranges: x64JtElf.ranges,
      profile: FUNC_V2_PROFILE,
      allowedSyscalls: ["write", remapSyscall, "exit_group"],
    });
    assert.equal(badJt.ok, false, `certified jump-table exemption must be refused when ${remapSyscall} is allowed`);
    assert.equal(badJt.code, "elf-syscall");
  }
});

test("frame-aware ELF return proof seeds cross-span interior branch targets (trampoline into epilogue rejected)", () => {
  const x64JmpRel32 = (fromVa: number, toVa: number): number[] => [
    0xe9,
    ...u32le((toVa - (fromVa + 5)) >>> 0),
  ];

  // main @ 0x401000: call trampoline (0x401200); jmp .
  const mainBytes = [
    ...x64CallRel32(0x401000, 0x401200),
    0xeb, 0xfe,
  ];
  // helper @ 0x401100: +0 push rbp (55); +1 pop rbp (5d); +2 ret (c3)
  const helperWithFrame = [0x55, 0x5d, 0xc3];
  // Bad trampoline @ 0x401200: jmp 0x401101 (jumps straight into epilogue `pop rbp; ret`!)
  const badTrampoline = x64JmpRel32(0x401200, 0x401101);
  const badElf = buildStandaloneElf({
    arch: "x86_64",
    spans: [
      { id: "main", relOffset: 0x00, bytes: mainBytes },
      { id: "helper", relOffset: 0x100, bytes: helperWithFrame },
      { id: "trampoline", relOffset: 0x200, bytes: badTrampoline },
    ],
  });
  const badRes = verifyElf(badElf.image, {
    layout: "standalone",
    ranges: badElf.ranges,
  });
  assert.equal(badRes.ok, false, "cross-span jump into frame epilogue must fail return-slot proof");
  assert.equal(badRes.code, "elf-syscall");
  assert.match(badRes.message, /uncontrolled return/);

  // Good case 1: trampoline jumps to entry +0 of helper (push rbp; pop rbp; ret) -> passes.
  const goodTrampEntry = x64JmpRel32(0x401200, 0x401100);
  const goodElf1 = buildStandaloneElf({
    arch: "x86_64",
    spans: [
      { id: "main", relOffset: 0x00, bytes: mainBytes },
      { id: "helper", relOffset: 0x100, bytes: helperWithFrame },
      { id: "trampoline", relOffset: 0x200, bytes: goodTrampEntry },
    ],
  });
  const goodRes1 = verifyElf(goodElf1.image, {
    layout: "standalone",
    ranges: goodElf1.ranges,
  });
  assert.equal(goodRes1.ok, true, goodRes1.ok ? "" : goodRes1.message);

  // Good case 2: trampoline jumps to interior +1 of a frame-free span (`nop; nop; ret`) -> balanced from +1 -> passes.
  const helperNoFrame = [0x90, 0x90, 0xc3];
  const goodElf2 = buildStandaloneElf({
    arch: "x86_64",
    spans: [
      { id: "main", relOffset: 0x00, bytes: mainBytes },
      { id: "helper", relOffset: 0x100, bytes: helperNoFrame },
      { id: "trampoline", relOffset: 0x200, bytes: badTrampoline },
    ],
  });
  const goodRes2 = verifyElf(goodElf2.image, {
    layout: "standalone",
    ranges: goodElf2.ranges,
  });
  assert.equal(goodRes2.ok, true, goodRes2.ok ? "" : goodRes2.message);
});

test("return-slot proof rejects FS/GS segment-prefixed stack stores even without an ISA profile", () => {
  const mainBytes = [
    ...x64CallRel32(0x401000, 0x401100),
    ...parseHex("b8 e7 00 00 00 31 ff 0f 05 eb fe"),
  ];

  // Bad case 1: `sub rsp, 16; mov qword ptr fs:[rsp], rax; add rsp, 16; ret`
  const fsHelper = parseHex("48 83 ec 10 64 48 89 04 24 48 83 c4 10 c3");
  const fsElf = buildStandaloneElf({
    arch: "x86_64",
    spans: [
      { id: "main", relOffset: 0x00, bytes: mainBytes },
      { id: "helper", relOffset: 0x100, bytes: fsHelper },
    ],
  });
  const fsRes = verifyElf(fsElf.image, {
    layout: "standalone",
    ranges: fsElf.ranges,
    allowedSyscalls: ["arch_prctl", "exit_group"],
  });
  assert.equal(fsRes.ok, false, "fs:[rsp] store must not be treated as a flat stack write in return-slot proof");
  assert.equal(fsRes.code, "elf-syscall");
  assert.match(fsRes.message, /uncontrolled return/);

  // Bad case 2: `sub rsp, 16; mov qword ptr gs:[rsp], rax; add rsp, 16; ret`
  const gsHelper = parseHex("48 83 ec 10 65 48 89 04 24 48 83 c4 10 c3");
  const gsElf = buildStandaloneElf({
    arch: "x86_64",
    spans: [
      { id: "main", relOffset: 0x00, bytes: mainBytes },
      { id: "helper", relOffset: 0x100, bytes: gsHelper },
    ],
  });
  const gsRes = verifyElf(gsElf.image, {
    layout: "standalone",
    ranges: gsElf.ranges,
    allowedSyscalls: ["arch_prctl", "exit_group"],
  });
  assert.equal(gsRes.ok, false, "gs:[rsp] store must not be treated as a flat stack write in return-slot proof");
  assert.equal(gsRes.code, "elf-syscall");
  assert.match(gsRes.message, /uncontrolled return/);

  // Good case: plain flat stack store `sub rsp, 16; mov qword ptr [rsp], rax; add rsp, 16; ret` passes.
  const flatHelper = parseHex("48 83 ec 10 48 89 04 24 48 83 c4 10 c3");
  const flatElf = buildStandaloneElf({
    arch: "x86_64",
    spans: [
      { id: "main", relOffset: 0x00, bytes: mainBytes },
      { id: "helper", relOffset: 0x100, bytes: flatHelper },
    ],
  });
  const flatRes = verifyElf(flatElf.image, {
    layout: "standalone",
    ranges: flatElf.ranges,
    allowedSyscalls: ["arch_prctl", "exit_group"],
  });
  assert.equal(flatRes.ok, true, flatRes.ok ? "" : flatRes.message);
});
