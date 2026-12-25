/**
 * Positive and negative security tests for opt-in scoped native `mmap` / `munmap`
 * mapping-liveness verification (`src/verify/alloc-liveness.ts`).
 */
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import test from "node:test";

import { archById } from "../src/arch/descriptor.ts";
import {
  verifyAllocLiveness,
  type AllocLivenessSpan,
} from "../src/verify/alloc-liveness.ts";
import { parseHexWithMap } from "../src/verify/source-map.ts";
import type { SyscallSite } from "../src/verify/syscalls.ts";

const X64 = archById("linux-x86_64")!;

function hex(s: string): number[] {
  const clean = s.replace(/\s+/g, "");
  const out: number[] = [];
  for (let i = 0; i < clean.length; i += 2) {
    out.push(parseInt(clean.slice(i, i + 2), 16));
  }
  return out;
}

function rel32(fromVa: number, insnLen: number, targetVa: number): number[] {
  const d = (targetVa - (fromVa + insnLen)) | 0;
  return [d & 0xff, (d >> 8) & 0xff, (d >> 16) & 0xff, (d >> 24) & 0xff];
}

function loadCatalogHex(relPath: string): number[] {
  const p = join(relPath);
  const parsed = parseHexWithMap(readFileSync(p, "utf8"), p);
  assert.equal(parsed.ok, true, `failed to parse ${relPath}`);
  return parsed.ok ? parsed.map.bytes : [];
}

const MMAP_VA = 0x402000;
const MUNMAP_VA = 0x402100;
const PURE_HELPER_VA = 0x402200;
const UNMAP_HELPER_VA = 0x402300;
const MAIN_VA = 0x401000;

function baseCatalogSpans(): AllocLivenessSpan[] {
  return [
    {
      span_id: "catalog/sys/mmap@0.0.0",
      kind: "catalog",
      vaddr: MMAP_VA,
      file_offset: 0x2000,
      bytes: loadCatalogHex("catalog/sys/mmap@0.0.0/x86_64/code.hex"),
      role: "mmap",
    },
    {
      span_id: "catalog/sys/munmap@0.0.0",
      kind: "catalog",
      vaddr: MUNMAP_VA,
      file_offset: 0x2100,
      bytes: loadCatalogHex("catalog/sys/munmap@0.0.0/x86_64/code.hex"),
      role: "munmap",
    },
    // Pure helper: `xor eax, eax; ret`
    {
      span_id: "pure_helper",
      kind: "authored",
      vaddr: PURE_HELPER_VA,
      file_offset: 0x2200,
      bytes: hex("31c0 c3"),
      role: "none",
    },
  ];
}

/**
 * Emits x86-64 setup for `call mmap(0, len, prot, flags, -1, 0)` starting at `curVa`.
 */
function emitMmapSetup(
  curVa: number,
  opts: { addr?: number; len?: number; prot?: number; flags?: number; fd?: number; off?: number } = {},
): number[] {
  const addr = opts.addr ?? 0;
  const len = opts.len ?? 4096;
  const prot = opts.prot ?? 3;
  const flags = opts.flags ?? 0x22;
  const fd = opts.fd ?? -1;
  const off = opts.off ?? 0;
  const le32 = (v: number): number[] => [v & 0xff, (v >> 8) & 0xff, (v >> 16) & 0xff, (v >> 24) & 0xff];

  const out: number[] = [];
  // mov edi, addr (bf imm32)
  out.push(0xbf, ...le32(addr));
  // mov esi, len (be imm32)
  out.push(0xbe, ...le32(len));
  // mov edx, prot (ba imm32)
  out.push(0xba, ...le32(prot));
  // mov ecx, flags (b9 imm32)
  out.push(0xb9, ...le32(flags));
  // mov r8d, fd (41 b8 imm32)
  out.push(0x41, 0xb8, ...le32(fd));
  // mov r9d, off (41 b9 imm32)
  out.push(0x41, 0xb9, ...le32(off));
  // call MMAP_VA (e8 rel32)
  out.push(0xe8, ...rel32(curVa + out.length, 5, MMAP_VA));
  return out;
}

function emitMunmapCall(curVa: number, regCode: "rbx" | "rax", len: number): number[] {
  const le32 = (v: number): number[] => [v & 0xff, (v >> 8) & 0xff, (v >> 16) & 0xff, (v >> 24) & 0xff];
  const out: number[] = [];
  // mov rdi, rbx (48 89 df) or mov rdi, rax (48 89 c7)
  if (regCode === "rbx") out.push(0x48, 0x89, 0xdf);
  else out.push(0x48, 0x89, 0xc7);
  // mov esi, len (be imm32)
  out.push(0xbe, ...le32(len));
  // call MUNMAP_VA
  out.push(0xe8, ...rel32(curVa + out.length, 5, MUNMAP_VA));
  return out;
}

test("positive: verified RW mmap -> flag-provenance check -> bounded read/write -> derived no_munmap call -> exact munmap", () => {
  const code: number[] = [];
  code.push(...emitMmapSetup(MAIN_VA, { len: 4096, prot: 3 }));
  // test rax, rax (48 85 c0); js err (78 +XX)
  code.push(...hex("4885c0"));
  const jsIdx = code.length;
  code.push(0x78, 0x00); // patched below
  // mov rbx, rax (48 89 c3)
  code.push(...hex("4889c3"));
  // mov dword [rbx], 0 (c7 03 00000000) -> write [0, 4)
  code.push(...hex("c703 00000000"));
  // mov eax, [rbx + 4088] (8b 83 f8 0f 00 00) -> read [4088, 4092)
  code.push(...hex("8b83 f80f0000"));
  // call pure_helper (derived transitive no_munmap!)
  code.push(0xe8, ...rel32(MAIN_VA + code.length, 5, PURE_HELPER_VA));
  // mov eax, [rbx] (8b 03) -> read still live after pure_helper!
  code.push(...hex("8b03"));
  // munmap(rbx, 4096)
  code.push(...emitMunmapCall(MAIN_VA + code.length, "rbx", 4096));
  // err: ret (c3)
  const errOff = code.length;
  code[jsIdx + 1] = errOff - (jsIdx + 2);
  code.push(0xc3);

  const spans: AllocLivenessSpan[] = [
    ...baseCatalogSpans(),
    { span_id: "main", kind: "authored", vaddr: MAIN_VA, file_offset: 0x1000, bytes: code },
  ];
  const res = verifyAllocLiveness(spans, X64);
  assert.equal(res.ok, true, res.ok ? "" : `${res.code}: ${res.message}`);
  if (res.ok) {
    assert.equal(res.trackedSites, 1);
    assert.equal(res.checkedAccesses, 3);
    assert.ok(res.provedNoMunmapCallees.includes("pure_helper"));
  }
});

test("negative: exact permission bits refuse PROT_NONE read, PROT_READ write, and PROT_EXEC", () => {
  // 1. PROT_NONE (0): reading fails with alloc-permission-violation
  {
    const code: number[] = [];
    code.push(...emitMmapSetup(MAIN_VA, { len: 4096, prot: 0 }));
    code.push(...hex("4885c0 78 02 8b00 c3")); // test rax, rax; js +2; mov eax, [rax]; ret
    const res = verifyAllocLiveness(
      [...baseCatalogSpans(), { span_id: "main", kind: "authored", vaddr: MAIN_VA, file_offset: 0x1000, bytes: code }],
      X64,
    );
    assert.equal(res.ok, false);
    if (!res.ok) assert.equal(res.code, "alloc-permission-violation");
  }

  // 2. PROT_READ (1): read succeeds, write fails with alloc-permission-violation (never infer RW from prot <= 3!)
  {
    const code: number[] = [];
    code.push(...emitMmapSetup(MAIN_VA, { len: 4096, prot: 1 }));
    code.push(...hex("4885c0 78 06 c700 00000000 c3")); // test rax, rax; js +6; mov dword [rax], 0; ret
    const res = verifyAllocLiveness(
      [...baseCatalogSpans(), { span_id: "main", kind: "authored", vaddr: MAIN_VA, file_offset: 0x1000, bytes: code }],
      X64,
    );
    assert.equal(res.ok, false);
    if (!res.ok) assert.equal(res.code, "alloc-permission-violation");
  }

  // 3. PROT_READ | PROT_EXEC (5): refused with alloc-prot-unproved
  {
    const code: number[] = [];
    code.push(...emitMmapSetup(MAIN_VA, { len: 4096, prot: 5 }));
    code.push(0xc3);
    const res = verifyAllocLiveness(
      [...baseCatalogSpans(), { span_id: "main", kind: "authored", vaddr: MAIN_VA, file_offset: 0x1000, bytes: code }],
      X64,
    );
    assert.equal(res.ok, false);
    if (!res.ok) assert.equal(res.code, "alloc-prot-unproved");
  }
});

test("negative: unchecked mmap return and stale-flag js fail closed with alloc-unchecked-return", () => {
  // 1. Direct dereference without checking return
  {
    const code: number[] = [];
    code.push(...emitMmapSetup(MAIN_VA, { len: 4096, prot: 3 }));
    code.push(...hex("8b00 c3")); // mov eax, [rax]; ret
    const res = verifyAllocLiveness(
      [...baseCatalogSpans(), { span_id: "main", kind: "authored", vaddr: MAIN_VA, file_offset: 0x1000, bytes: code }],
      X64,
    );
    assert.equal(res.ok, false);
    if (!res.ok) assert.equal(res.code, "alloc-unchecked-return");
  }

  // 2. Unrelated flag producer (`test r12, r12`) before `js` does NOT refine `rax`!
  {
    const code: number[] = [];
    code.push(...emitMmapSetup(MAIN_VA, { len: 4096, prot: 3 }));
    code.push(...hex("4d85e4 78 02 8b00 c3")); // test r12, r12; js +2; mov eax, [rax]; ret
    const res = verifyAllocLiveness(
      [...baseCatalogSpans(), { span_id: "main", kind: "authored", vaddr: MAIN_VA, file_offset: 0x1000, bytes: code }],
      X64,
    );
    assert.equal(res.ok, false);
    if (!res.ok) assert.equal(res.code, "alloc-unchecked-return");
  }
});

test("negative: OOB access, use-after-free, double-unmap, and munmap length/offset mismatch fail closed", () => {
  // 1. Out of bounds read: [rax + 4094] width 4 -> 4098 > 4096
  {
    const code: number[] = [];
    code.push(...emitMmapSetup(MAIN_VA, { len: 4096, prot: 3 }));
    code.push(...hex("4885c0 78 06 8b80 fe0f0000 c3"));
    const res = verifyAllocLiveness(
      [...baseCatalogSpans(), { span_id: "main", kind: "authored", vaddr: MAIN_VA, file_offset: 0x1000, bytes: code }],
      X64,
    );
    assert.equal(res.ok, false);
    if (!res.ok) assert.equal(res.code, "alloc-out-of-bounds");
  }

  // 2. Use-after-free after munmap
  {
    const code: number[] = [];
    code.push(...emitMmapSetup(MAIN_VA, { len: 4096, prot: 3 }));
    code.push(...hex("4885c0"));
    const jsIdx = code.length;
    code.push(0x78, 0x00);
    code.push(...hex("4889c3"));
    code.push(...emitMunmapCall(MAIN_VA + code.length, "rbx", 4096));
    code.push(...hex("8b03")); // mov eax, [rbx] AFTER munmap!
    code[jsIdx + 1] = code.length - (jsIdx + 2);
    code.push(0xc3);
    const res = verifyAllocLiveness(
      [...baseCatalogSpans(), { span_id: "main", kind: "authored", vaddr: MAIN_VA, file_offset: 0x1000, bytes: code }],
      X64,
    );
    assert.equal(res.ok, false);
    if (!res.ok) assert.equal(res.code, "alloc-use-after-free");
  }

  // 3. Double unmap
  {
    const code: number[] = [];
    code.push(...emitMmapSetup(MAIN_VA, { len: 4096, prot: 3 }));
    code.push(...hex("4885c0"));
    const jsIdx = code.length;
    code.push(0x78, 0x00);
    code.push(...hex("4889c3"));
    code.push(...emitMunmapCall(MAIN_VA + code.length, "rbx", 4096));
    code.push(...emitMunmapCall(MAIN_VA + code.length, "rbx", 4096));
    code[jsIdx + 1] = code.length - (jsIdx + 2);
    code.push(0xc3);
    const res = verifyAllocLiveness(
      [...baseCatalogSpans(), { span_id: "main", kind: "authored", vaddr: MAIN_VA, file_offset: 0x1000, bytes: code }],
      X64,
    );
    assert.equal(res.ok, false);
    if (!res.ok) assert.equal(res.code, "alloc-double-unmap");
  }

  // 4. munmap length mismatch (mapped 4096, unmap 8192)
  {
    const code: number[] = [];
    code.push(...emitMmapSetup(MAIN_VA, { len: 4096, prot: 3 }));
    code.push(...hex("4885c0"));
    const jsIdx = code.length;
    code.push(0x78, 0x00);
    code.push(...hex("4889c3"));
    code.push(...emitMunmapCall(MAIN_VA + code.length, "rbx", 8192));
    code[jsIdx + 1] = code.length - (jsIdx + 2);
    code.push(0xc3);
    const res = verifyAllocLiveness(
      [...baseCatalogSpans(), { span_id: "main", kind: "authored", vaddr: MAIN_VA, file_offset: 0x1000, bytes: code }],
      X64,
    );
    assert.equal(res.ok, false);
    if (!res.ok) assert.equal(res.code, "alloc-unmap-length-mismatch");
  }
});

test("negative: transitive munmap callee invalidates live allocations; CFG join intersection, spill invalidation, escape & unsafe syscalls fail closed", () => {
  // 1. Valid helper that allocates & unmaps its own mapping is NOT derived no_munmap -> calling it invalidates caller's live allocations!
  {
    const unmapHelperCode: number[] = [];
    unmapHelperCode.push(...emitMmapSetup(UNMAP_HELPER_VA, { len: 4096, prot: 3 }));
    unmapHelperCode.push(...hex("4885c0"));
    const hJsIdx = unmapHelperCode.length;
    unmapHelperCode.push(0x78, 0x00);
    unmapHelperCode.push(...emitMunmapCall(UNMAP_HELPER_VA + unmapHelperCode.length, "rax", 4096));
    unmapHelperCode[hJsIdx + 1] = unmapHelperCode.length - (hJsIdx + 2);
    unmapHelperCode.push(0xc3);

    const code: number[] = [];
    code.push(...emitMmapSetup(MAIN_VA, { len: 4096, prot: 3 }));
    code.push(...hex("4885c0"));
    const jsIdx = code.length;
    code.push(0x78, 0x00);
    code.push(...hex("4889c3"));
    code.push(0xe8, ...rel32(MAIN_VA + code.length, 5, UNMAP_HELPER_VA));
    code.push(...hex("8b03")); // dereference rbx after non-no_munmap call -> alloc-use-after-free!
    code[jsIdx + 1] = code.length - (jsIdx + 2);
    code.push(0xc3);
    const spans: AllocLivenessSpan[] = [
      ...baseCatalogSpans(),
      { span_id: "unmap_helper", kind: "authored", vaddr: UNMAP_HELPER_VA, file_offset: 0x2300, bytes: unmapHelperCode },
      { span_id: "main", kind: "authored", vaddr: MAIN_VA, file_offset: 0x1000, bytes: code },
    ];
    const res = verifyAllocLiveness(spans, X64);
    assert.equal(res.ok, false);
    if (!res.ok) assert.equal(res.code, "alloc-use-after-free");
  }

  // 1b. Ambiguous-base CFG join: branch A holds alloc1 in rbx, branch B holds alloc2 in rbx -> alloc-ambiguous-base!
  {
    const code: number[] = [];
    code.push(...emitMmapSetup(MAIN_VA, { len: 4096, prot: 3 }));
    code.push(...hex("4885c0"));
    const js1 = code.length;
    code.push(0x78, 0x00);
    code.push(...hex("4889c3")); // rbx = alloc1
    code.push(...emitMmapSetup(MAIN_VA + code.length, { len: 4096, prot: 3 }));
    code.push(...hex("4885c0"));
    const js2 = code.length;
    code.push(0x78, 0x00);
    // test r12, r12; jz join (keeps rbx = alloc1); else mov rbx, rax (alloc2)
    code.push(...hex("4d85e4 74 03 4889c3"));
    // join: mov eax, [rbx] -> ambiguous base!
    code.push(...hex("8b03"));
    const endOff = code.length;
    code[js1 + 1] = endOff - (js1 + 2);
    code[js2 + 1] = endOff - (js2 + 2);
    code.push(0xc3);
    const res = verifyAllocLiveness(
      [...baseCatalogSpans(), { span_id: "main", kind: "authored", vaddr: MAIN_VA, file_offset: 0x1000, bytes: code }],
      X64,
    );
    assert.equal(res.ok, false);
    if (!res.ok) assert.equal(res.code, "alloc-ambiguous-base");
  }

  // 1c. Stack-spill invalidation on possibly-aliasing store: spill [rbp-8], store [r12], reload [rbp-8] -> alloc-unmap-invalid!
  {
    const code: number[] = [];
    code.push(...emitMmapSetup(MAIN_VA, { len: 4096, prot: 3 }));
    code.push(...hex("4885c0"));
    const jsIdx = code.length;
    code.push(0x78, 0x00);
    // mov [rbp - 8], rax (48 89 45 f8)
    code.push(...hex("488945f8"));
    // mov [r12], r13 (4d 89 2c 24) -> unknown-base store invalidates spills!
    code.push(...hex("4d892c24"));
    // mov rbx, [rbp - 8] (48 8b 5d f8) -> Top, no longer a proved AllocPtr!
    code.push(...hex("488b5df8"));
    code.push(...emitMunmapCall(MAIN_VA + code.length, "rbx", 4096));
    code[jsIdx + 1] = code.length - (jsIdx + 2);
    code.push(0xc3);
    const res = verifyAllocLiveness(
      [...baseCatalogSpans(), { span_id: "main", kind: "authored", vaddr: MAIN_VA, file_offset: 0x1000, bytes: code }],
      X64,
    );
    assert.equal(res.ok, false);
    if (!res.ok) assert.equal(res.code, "alloc-unmap-invalid");
  }

  // 2. CFG join intersection: one branch unmaps rbx, the other skips -> join kills rbx!
  {
    const code: number[] = [];
    code.push(...emitMmapSetup(MAIN_VA, { len: 4096, prot: 3 }));
    code.push(...hex("4885c0"));
    const jsIdx = code.length;
    code.push(0x78, 0x00);
    code.push(...hex("4889c3"));
    // test r12, r12; jz join (skips munmap)
    code.push(...hex("4d85e4"));
    const jzIdx = code.length;
    code.push(0x74, 0x00);
    code.push(...emitMunmapCall(MAIN_VA + code.length, "rbx", 4096));
    // join:
    code[jzIdx + 1] = code.length - (jzIdx + 2);
    code.push(...hex("8b03")); // mov eax, [rbx] after join where one branch unmapped -> alloc-use-after-free!
    code[jsIdx + 1] = code.length - (jsIdx + 2);
    code.push(0xc3);
    const res = verifyAllocLiveness(
      [...baseCatalogSpans(), { span_id: "main", kind: "authored", vaddr: MAIN_VA, file_offset: 0x1000, bytes: code }],
      X64,
    );
    assert.equal(res.ok, false);
    if (!res.ok) assert.equal(res.code, "alloc-use-after-free");
  }

  // 3. Pointer escape: storing tracked pointer into non-stack memory [r12] fails closed!
  {
    const code: number[] = [];
    code.push(...emitMmapSetup(MAIN_VA, { len: 4096, prot: 3 }));
    code.push(...hex("4885c0 78 04 49890424 c3")); // mov [r12], rax -> alloc-pointer-escape
    const res = verifyAllocLiveness(
      [...baseCatalogSpans(), { span_id: "main", kind: "authored", vaddr: MAIN_VA, file_offset: 0x1000, bytes: code }],
      X64,
    );
    assert.equal(res.ok, false);
    if (!res.ok) assert.equal(res.code, "alloc-pointer-escape");
  }

  // 4. Global refusal: rt_sigaction or clone syscall site present alongside allocations
  {
    const code: number[] = [...emitMmapSetup(MAIN_VA, { len: 4096, prot: 3 }), 0xc3];
    const badSites: SyscallSite[] = [
      {
        span_id: "authored_sig",
        span_kind: "authored",
        file_offset: 0x1500,
        bytes_hex: "0f 05",
        encoding: "syscall",
        allowed: true,
        side_effect_class: "syscall:rt_sigaction",
        syscall_number: 13,
        syscall_name: "rt_sigaction",
      },
    ];
    const res = verifyAllocLiveness(
      [...baseCatalogSpans(), { span_id: "main", kind: "authored", vaddr: MAIN_VA, file_offset: 0x1000, bytes: code }],
      X64,
      badSites,
    );
    assert.equal(res.ok, false);
    if (!res.ok) assert.equal(res.code, "alloc-unsafe-syscall");
  }

  // 5. Global refusal: indirect jump (`jmp r12` = 41 ff e4) in authored span
  {
    const code: number[] = [...emitMmapSetup(MAIN_VA, { len: 4096, prot: 3 }), ...hex("41ffe4")];
    const res = verifyAllocLiveness(
      [...baseCatalogSpans(), { span_id: "main", kind: "authored", vaddr: MAIN_VA, file_offset: 0x1000, bytes: code }],
      X64,
    );
    assert.equal(res.ok, false);
    if (!res.ok) assert.equal(res.code, "alloc-indirect-control-flow");
  }
});

test("security regressions (findings 1-6): partial spill overlap, callee-saved clobber, RMW taint, tail-jump munmap, renamed catalog spans, and flag-preserving overwrite", () => {
  // Finding 1: Partially overlapping 4-byte store to [rbp - 4] invalidates 8-byte spill at [rbp - 8]
  {
    const code: number[] = [];
    code.push(...emitMmapSetup(MAIN_VA, { len: 4096, prot: 3 }));
    code.push(...hex("4885c0"));
    const jsIdx = code.length;
    code.push(0x78, 0x00);
    // mov [rbp - 8], rax (48 89 45 f8)
    code.push(...hex("488945f8"));
    // mov dword [rbp - 4], 0 (c7 45 fc 00 00 00 00) -> overlaps upper 4 bytes of [rbp - 8, rbp)!
    code.push(...hex("c745fc 00000000"));
    // mov rbx, [rbp - 8] (48 8b 5d f8) -> must NOT reload valid AllocPtr!
    code.push(...hex("488b5df8"));
    code.push(...emitMunmapCall(MAIN_VA + code.length, "rbx", 4096));
    code[jsIdx + 1] = code.length - (jsIdx + 2);
    code.push(0xc3);
    const res = verifyAllocLiveness(
      [...baseCatalogSpans(), { span_id: "main", kind: "authored", vaddr: MAIN_VA, file_offset: 0x1000, bytes: code }],
      X64,
    );
    assert.equal(res.ok, false);
    if (!res.ok) assert.equal(res.code, "alloc-unmap-invalid");
  }

  // Finding 2: Helper that mutates callee-saved rbx (`add rbx, 8192; ret`) taints rbx across the call!
  {
    const clobberVa = 0x402400;
    // add rbx, 0x2000 (48 81 c3 00 20 00 00); ret (c3)
    const clobberCode = hex("4881c3 00200000 c3");
    const code: number[] = [];
    code.push(...emitMmapSetup(MAIN_VA, { len: 4096, prot: 3 }));
    code.push(...hex("4885c0"));
    const jsIdx = code.length;
    code.push(0x78, 0x00);
    code.push(...hex("4889c3")); // rbx = alloc
    code.push(0xe8, ...rel32(MAIN_VA + code.length, 5, clobberVa));
    code.push(...hex("8b03")); // mov eax, [rbx] -> rbx was clobbered by helper!
    code[jsIdx + 1] = code.length - (jsIdx + 2);
    code.push(0xc3);
    const res = verifyAllocLiveness(
      [
        ...baseCatalogSpans(),
        { span_id: "clobber_rbx", kind: "authored", vaddr: clobberVa, file_offset: 0x2400, bytes: clobberCode },
        { span_id: "main", kind: "authored", vaddr: MAIN_VA, file_offset: 0x1000, bytes: code },
      ],
      X64,
    );
    assert.equal(res.ok, false);
    if (!res.ok) assert.equal(res.code, "alloc-ambiguous-base");
  }

  // Finding 3: Unsupported arithmetic (`sub rbx, 8` = 48 83 eb 08) keeps rbx tainted instead of untagging to Top!
  {
    const code: number[] = [];
    code.push(...emitMmapSetup(MAIN_VA, { len: 4096, prot: 3 }));
    code.push(...hex("4885c0"));
    const jsIdx = code.length;
    code.push(0x78, 0x00);
    code.push(...hex("4889c3"));       // mov rbx, rax
    code.push(...hex("4883eb 08"));    // sub rbx, 8 (OOB pointer arithmetic!)
    code.push(...hex("8b03"));         // mov eax, [rbx] -> MUST fail closed, never untag!
    code[jsIdx + 1] = code.length - (jsIdx + 2);
    code.push(0xc3);
    const res = verifyAllocLiveness(
      [...baseCatalogSpans(), { span_id: "main", kind: "authored", vaddr: MAIN_VA, file_offset: 0x1000, bytes: code }],
      X64,
    );
    assert.equal(res.ok, false);
    if (!res.ok) assert.equal(res.code, "alloc-ambiguous-base");
  }

  // Finding 4: Helper that tail-jumps to munmap (`jmp MUNMAP_VA`) is NOT derived no_munmap and fails closed!
  {
    const tailVa = 0x402500;
    const tailCode = [0xe9, ...rel32(tailVa, 5, MUNMAP_VA)];
    const code: number[] = [];
    code.push(...emitMmapSetup(MAIN_VA, { len: 4096, prot: 3 }));
    code.push(...hex("4885c0"));
    const jsIdx = code.length;
    code.push(0x78, 0x00);
    code.push(...hex("4889c3"));
    code.push(0xe8, ...rel32(MAIN_VA + code.length, 5, tailVa));
    code.push(...hex("8b03"));
    code[jsIdx + 1] = code.length - (jsIdx + 2);
    code.push(0xc3);
    const res = verifyAllocLiveness(
      [
        ...baseCatalogSpans(),
        { span_id: "tail_unmap", kind: "authored", vaddr: tailVa, file_offset: 0x2500, bytes: tailCode },
        { span_id: "main", kind: "authored", vaddr: MAIN_VA, file_offset: 0x1000, bytes: code },
      ],
      X64,
    );
    assert.equal(res.ok, false);
    if (!res.ok) {
      assert.ok(
        res.code === "alloc-indirect-control-flow" || res.code === "alloc-use-after-free",
        `expected refusal on tail-jump munmap, got ${res.code}`,
      );
    }
  }

  // Finding 5a: Renaming catalog/sys/mmap to an arbitrary span_id ("buf_alloc") without `role`
  //             is STILL identified by exact syscall number (nr 9) and catches unchecked deref!
  {
    const renamedSpans: AllocLivenessSpan[] = [
      {
        span_id: "buf_alloc",
        kind: "catalog",
        vaddr: MMAP_VA,
        file_offset: 0x2000,
        bytes: loadCatalogHex("catalog/sys/mmap@0.0.0/x86_64/code.hex"),
      },
      {
        span_id: "main",
        kind: "authored",
        vaddr: MAIN_VA,
        file_offset: 0x1000,
        bytes: [...emitMmapSetup(MAIN_VA, { len: 4096, prot: 3 }), ...hex("8b00 c3")],
      },
    ];
    const res = verifyAllocLiveness(renamedSpans, X64);
    assert.equal(res.ok, false);
    if (!res.ok) assert.equal(res.code, "alloc-unchecked-return");
  }

  // Finding 5b: Opt-in verifyAllocLiveness with zero resolvable allocation sites fails closed!
  {
    const emptyRes = verifyAllocLiveness(
      [{ span_id: "main", kind: "authored", vaddr: MAIN_VA, file_offset: 0x1000, bytes: hex("31c0 c3") }],
      X64,
    );
    assert.equal(emptyRes.ok, false);
    if (!emptyRes.ok) assert.equal(emptyRes.code, "alloc-no-sites-resolved");
  }

  // Finding 6: Flag-preserving overwrite (`mov r12, rax`) kills `flagProd` on `r12` so stale
  //            non-negative flags from `test r12, r12` CANNOT refine the unchecked mmap return!
  {
    const code: number[] = [];
    code.push(...emitMmapSetup(MAIN_VA, { len: 4096, prot: 3 }));
    // xor r12d, r12d (45 31 e4); test r12, r12 (4d 85 e4); mov r12, rax (49 89 c4); js +3 (78 03); mov eax, [r12] (41 8b 04 24); ret (c3)
    code.push(...hex("4531e4 4d85e4 4989c4 78 04 418b0424 c3"));
    const res = verifyAllocLiveness(
      [...baseCatalogSpans(), { span_id: "main", kind: "authored", vaddr: MAIN_VA, file_offset: 0x1000, bytes: code }],
      X64,
    );
    assert.equal(res.ok, false);
    if (!res.ok) assert.equal(res.code, "alloc-unchecked-return");
  }

  // Extra: 32-bit `test eax, eax; js err` does NOT prove 64-bit non-error -> fails closed!
  {
    const code: number[] = [];
    code.push(...emitMmapSetup(MAIN_VA, { len: 4096, prot: 3 }));
    code.push(...hex("85c0 78 02 8b00 c3")); // 32-bit test eax, eax; js +2; mov eax, [rax]; ret
    const res = verifyAllocLiveness(
      [...baseCatalogSpans(), { span_id: "main", kind: "authored", vaddr: MAIN_VA, file_offset: 0x1000, bytes: code }],
      X64,
    );
    assert.equal(res.ok, false);
    if (!res.ok) assert.equal(res.code, "alloc-unchecked-return");
  }

  // Extra: Using tracked AllocPtr as scaled index operand (`mov eax, [r12 + rbx]`) fails closed!
  {
    const code: number[] = [];
    code.push(...emitMmapSetup(MAIN_VA, { len: 4096, prot: 3 }));
    code.push(...hex("4885c0 78 07 4889c3 418b041c c3")); // mov rbx, rax; mov eax, [r12 + rbx]; ret
    const res = verifyAllocLiveness(
      [...baseCatalogSpans(), { span_id: "main", kind: "authored", vaddr: MAIN_VA, file_offset: 0x1000, bytes: code }],
      X64,
    );
    assert.equal(res.ok, false);
    if (!res.ok) assert.equal(res.code, "alloc-ambiguous-base");
  }
});
