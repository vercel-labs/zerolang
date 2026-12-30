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
      span_id: "catalog/sys/mmap@0.0.0/x86_64",
      kind: "catalog",
      vaddr: MMAP_VA,
      file_offset: 0x2000,
      bytes: loadCatalogHex("catalog/sys/mmap@0.0.0/x86_64/code.hex"),
      role: "mmap",
    },
    {
      span_id: "catalog/sys/munmap@0.0.0/x86_64",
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

  // Finding 2: Helper that overwrites callee-saved rbx (`mov ebx, 0x2000; ret`) taints rbx across the call!
  {
    const clobberVa = 0x402400;
    // mov ebx, 0x2000 (bb 00 20 00 00); mov eax, 0 (b8 00 00 00 00); ret (c3)
    const clobberCode = hex("bb 00200000 b8 00000000 c3");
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

test("security regressions (round 2, findings 1-7): push/pop, 8/16-bit mov, bt/bts reg index, string ops, 16/32-bit lea, callee register/stack read escape, and partial spill taint on deref", () => {
  // 1. push/pop escape: `push rbx; pop rcx; mov eax, [rcx + 0x2000]` must NOT drop allocation tag!
  {
    const code: number[] = [];
    code.push(...emitMmapSetup(MAIN_VA, { len: 4096, prot: 3 }));
    code.push(...hex("4885c0"));
    const jsIdx = code.length;
    code.push(0x78, 0x00);
    code.push(...hex("4889c3 53 59 8b81 00200000")); // mov rbx, rax; push rbx; pop rcx; mov eax, [rcx + 0x2000]
    code[jsIdx + 1] = code.length - (jsIdx + 2);
    code.push(0xc3);
    const res = verifyAllocLiveness(
      [...baseCatalogSpans(), { span_id: "main", kind: "authored", vaddr: MAIN_VA, file_offset: 0x1000, bytes: code }],
      X64,
    );
    assert.equal(res.ok, false);
    if (!res.ok) assert.equal(res.code, "alloc-pointer-escape");
  }

  // 2a. 8-bit partial-register write (`mov bl, 0` = b3 00) keeps rbx tainted so `[rbx]` fails closed!
  {
    const code: number[] = [];
    code.push(...emitMmapSetup(MAIN_VA, { len: 4096, prot: 3 }));
    code.push(...hex("4885c0"));
    const jsIdx = code.length;
    code.push(0x78, 0x00);
    code.push(...hex("4889c3 b3 00 8b03")); // mov rbx, rax; mov bl, 0; mov eax, [rbx]
    code[jsIdx + 1] = code.length - (jsIdx + 2);
    code.push(0xc3);
    const res = verifyAllocLiveness(
      [...baseCatalogSpans(), { span_id: "main", kind: "authored", vaddr: MAIN_VA, file_offset: 0x1000, bytes: code }],
      X64,
    );
    assert.equal(res.ok, false);
    if (!res.ok) assert.equal(res.code, "alloc-ambiguous-base");
  }

  // 2b. 16-bit partial-register write (`mov bx, 0` = 66 bb 00 00) keeps rbx tainted so `[rbx]` fails closed!
  {
    const code: number[] = [];
    code.push(...emitMmapSetup(MAIN_VA, { len: 4096, prot: 3 }));
    code.push(...hex("4885c0"));
    const jsIdx = code.length;
    code.push(0x78, 0x00);
    code.push(...hex("4889c3 66bb 0000 8b03")); // mov rbx, rax; mov bx, 0; mov eax, [rbx]
    code[jsIdx + 1] = code.length - (jsIdx + 2);
    code.push(0xc3);
    const res = verifyAllocLiveness(
      [...baseCatalogSpans(), { span_id: "main", kind: "authored", vaddr: MAIN_VA, file_offset: 0x1000, bytes: code }],
      X64,
    );
    assert.equal(res.ok, false);
    if (!res.ok) assert.equal(res.code, "alloc-ambiguous-base");
  }

  // 3. Register-indexed bit-test (`bt [rbx], rcx` = 48 0f a3 0b; `bts [rbx], rcx` = 48 0f ab 0b) fails closed!
  for (const insnHex of ["480fa30b", "480fab0b"]) {
    const code: number[] = [];
    code.push(...emitMmapSetup(MAIN_VA, { len: 4096, prot: 3 }));
    code.push(...hex("4885c0"));
    const jsIdx = code.length;
    code.push(0x78, 0x00);
    code.push(...hex("4889c3 " + insnHex));
    code[jsIdx + 1] = code.length - (jsIdx + 2);
    code.push(0xc3);
    const res = verifyAllocLiveness(
      [...baseCatalogSpans(), { span_id: "main", kind: "authored", vaddr: MAIN_VA, file_offset: 0x1000, bytes: code }],
      X64,
    );
    assert.equal(res.ok, false);
    if (!res.ok) assert.equal(res.code, "alloc-out-of-bounds");
  }

  // 4. Implicit-memory string ops (`rep stosq` = f3 48 ab; `rep movsb` = f3 a4) on tracked allocation fail closed!
  for (const [setupHex, strHex] of [
    ["4889c7 b9 00100000", "f348ab"], // mov rdi, rax; mov ecx, 4096; rep stosq
    ["4889c6 b9 00200000", "f3a4"],   // mov rsi, rax; mov ecx, 8192; rep movsb
  ] as const) {
    const code: number[] = [];
    code.push(...emitMmapSetup(MAIN_VA, { len: 4096, prot: 3 }));
    code.push(...hex("4885c0"));
    const jsIdx = code.length;
    code.push(0x78, 0x00);
    code.push(...hex(setupHex + " " + strHex));
    code[jsIdx + 1] = code.length - (jsIdx + 2);
    code.push(0xc3);
    const res = verifyAllocLiveness(
      [...baseCatalogSpans(), { span_id: "main", kind: "authored", vaddr: MAIN_VA, file_offset: 0x1000, bytes: code }],
      X64,
    );
    assert.equal(res.ok, false);
    if (!res.ok) assert.equal(res.code, "alloc-out-of-bounds");
  }

  // 5. 32-bit `lea eax, [rbx]` (8d 03) and 16-bit `lea ax, [rbx]` (66 8d 03) do NOT carry 64-bit proof -> tainted!
  for (const leaHex of ["8d03", "668d03"]) {
    const code: number[] = [];
    code.push(...emitMmapSetup(MAIN_VA, { len: 4096, prot: 3 }));
    code.push(...hex("4885c0"));
    const jsIdx = code.length;
    code.push(0x78, 0x00);
    code.push(...hex("4889c3 " + leaHex + " 8b08")); // mov rbx, rax; lea eax/ax, [rbx]; mov ecx, [rax]
    code[jsIdx + 1] = code.length - (jsIdx + 2);
    code.push(0xc3);
    const res = verifyAllocLiveness(
      [...baseCatalogSpans(), { span_id: "main", kind: "authored", vaddr: MAIN_VA, file_offset: 0x1000, bytes: code }],
      X64,
    );
    assert.equal(res.ok, false);
    if (!res.ok) assert.equal(res.code, "alloc-ambiguous-base");
  }

  // 6a. Helper reading callee-saved `rbx` (`mov eax, [rbx + 0x2000]; ret`) fails closed as escape!
  {
    const readRbxVa = 0x402600;
    const readRbxCode = hex("8b83 00200000 c3");
    const code: number[] = [];
    code.push(...emitMmapSetup(MAIN_VA, { len: 4096, prot: 3 }));
    code.push(...hex("4885c0"));
    const jsIdx = code.length;
    code.push(0x78, 0x00);
    code.push(...hex("4889c3"));
    code.push(0xe8, ...rel32(MAIN_VA + code.length, 5, readRbxVa));
    code[jsIdx + 1] = code.length - (jsIdx + 2);
    code.push(0xc3);
    const res = verifyAllocLiveness(
      [
        ...baseCatalogSpans(),
        { span_id: "read_rbx", kind: "authored", vaddr: readRbxVa, file_offset: 0x2600, bytes: readRbxCode },
        { span_id: "main", kind: "authored", vaddr: MAIN_VA, file_offset: 0x1000, bytes: code },
      ],
      X64,
    );
    assert.equal(res.ok, false);
    if (!res.ok) assert.equal(res.code, "alloc-pointer-escape");
  }

  // 6b. Helper reading caller's stack while a tracked allocation is spilled (`mov rax, [rbp - 8]; ret`) fails closed!
  {
    const readStackVa = 0x402700;
    const readStackCode = hex("488b45f8 c3");
    const code: number[] = [];
    code.push(...emitMmapSetup(MAIN_VA, { len: 4096, prot: 3 }));
    code.push(...hex("4885c0"));
    const jsIdx = code.length;
    code.push(0x78, 0x00);
    code.push(...hex("488945f8")); // mov [rbp - 8], rax
    code.push(0xe8, ...rel32(MAIN_VA + code.length, 5, readStackVa));
    code[jsIdx + 1] = code.length - (jsIdx + 2);
    code.push(0xc3);
    const res = verifyAllocLiveness(
      [
        ...baseCatalogSpans(),
        { span_id: "read_stack", kind: "authored", vaddr: readStackVa, file_offset: 0x2700, bytes: readStackCode },
        { span_id: "main", kind: "authored", vaddr: MAIN_VA, file_offset: 0x1000, bytes: code },
      ],
      X64,
    );
    assert.equal(res.ok, false);
    if (!res.ok) assert.equal(res.code, "alloc-pointer-escape");
  }

  // 7. Partial overlapping store to `[rbp - 4]` TAINTS `[rbp - 8]` (does NOT untag to Top!), so reloading
  //    `mov rbx, [rbp - 8]` and dereferencing `[rbx]` OR misaligned reload `mov rbx, [rbp - 12]` fails closed!
  {
    const code: number[] = [];
    code.push(...emitMmapSetup(MAIN_VA, { len: 4096, prot: 3 }));
    code.push(...hex("4885c0"));
    const jsIdx = code.length;
    code.push(0x78, 0x00);
    code.push(...hex("488945f8 c745fc 00000000 488b5df8 8b03")); // spill [rbp-8]; partial write [rbp-4]; reload rbx; deref [rbx]
    code[jsIdx + 1] = code.length - (jsIdx + 2);
    code.push(0xc3);
    const res = verifyAllocLiveness(
      [...baseCatalogSpans(), { span_id: "main", kind: "authored", vaddr: MAIN_VA, file_offset: 0x1000, bytes: code }],
      X64,
    );
    assert.equal(res.ok, false);
    if (!res.ok) assert.equal(res.code, "alloc-ambiguous-base");
  }
  {
    const code: number[] = [];
    code.push(...emitMmapSetup(MAIN_VA, { len: 4096, prot: 3 }));
    code.push(...hex("4885c0"));
    const jsIdx = code.length;
    code.push(0x78, 0x00);
    code.push(...hex("488945f8 488b5df4 8b03")); // spill [rbp-8]; misaligned reload [rbp-12]; deref [rbx]
    code[jsIdx + 1] = code.length - (jsIdx + 2);
    code.push(0xc3);
    const res = verifyAllocLiveness(
      [...baseCatalogSpans(), { span_id: "main", kind: "authored", vaddr: MAIN_VA, file_offset: 0x1000, bytes: code }],
      X64,
    );
    assert.equal(res.ok, false);
    if (!res.ok) assert.equal(res.code, "alloc-ambiguous-base");
  }
});

test("security regressions (round 3, findings 1-4 + self-audit): nested call preserving RAX, 67h LEA, memory-source PUSH, RBP aliasing/non-frame reload, XCHG spill, and caller-saved UAF/OOB", () => {
  // 1. Nested call preserving RAX: wrapper calls `nop_callee` (`ret`), then derefs `[rax + 0x2000]` -> escape!
  {
    const nopVa = 0x402800;
    const wrapVa = 0x402900;
    const nopCode = hex("c3");
    const wrapCode = [0xe8, ...rel32(wrapVa, 5, nopVa), ...hex("8b80 00200000 c3")];
    const code: number[] = [];
    code.push(...emitMmapSetup(MAIN_VA, { len: 4096, prot: 3 }));
    code.push(...hex("4885c0"));
    const jsIdx = code.length;
    code.push(0x78, 0x00);
    code.push(0xe8, ...rel32(MAIN_VA + code.length, 5, wrapVa));
    code[jsIdx + 1] = code.length - (jsIdx + 2);
    code.push(0xc3);
    const res = verifyAllocLiveness(
      [
        ...baseCatalogSpans(),
        { span_id: "nop_callee", kind: "authored", vaddr: nopVa, file_offset: 0x2800, bytes: nopCode },
        { span_id: "wrap_callee", kind: "authored", vaddr: wrapVa, file_offset: 0x2900, bytes: wrapCode },
        { span_id: "main", kind: "authored", vaddr: MAIN_VA, file_offset: 0x1000, bytes: code },
      ],
      X64,
    );
    assert.equal(res.ok, false);
    if (!res.ok) assert.equal(res.code, "alloc-pointer-escape");
  }

  // 2a. `67 48 8d 03` (`lea rax, [ebx]` — 32-bit address-size override) taints rax -> `[rax]` fails closed!
  {
    const code: number[] = [];
    code.push(...emitMmapSetup(MAIN_VA, { len: 4096, prot: 3 }));
    code.push(...hex("4885c0"));
    const jsIdx = code.length;
    code.push(0x78, 0x00);
    code.push(...hex("4889c3 67488d03 8b08")); // mov rbx, rax; lea rax, [ebx]; mov ecx, [rax]
    code[jsIdx + 1] = code.length - (jsIdx + 2);
    code.push(0xc3);
    const res = verifyAllocLiveness(
      [...baseCatalogSpans(), { span_id: "main", kind: "authored", vaddr: MAIN_VA, file_offset: 0x1000, bytes: code }],
      X64,
    );
    assert.equal(res.ok, false);
    if (!res.ok) assert.equal(res.code, "alloc-ambiguous-base");
  }

  // 2b. `67 48 8b 03` (`mov rax, [ebx]` — 32-bit address-size override load) fails closed!
  {
    const code: number[] = [];
    code.push(...emitMmapSetup(MAIN_VA, { len: 4096, prot: 3 }));
    code.push(...hex("4885c0"));
    const jsIdx = code.length;
    code.push(0x78, 0x00);
    code.push(...hex("4889c3 67488b03")); // mov rbx, rax; mov rax, [ebx]
    code[jsIdx + 1] = code.length - (jsIdx + 2);
    code.push(0xc3);
    const res = verifyAllocLiveness(
      [...baseCatalogSpans(), { span_id: "main", kind: "authored", vaddr: MAIN_VA, file_offset: 0x1000, bytes: code }],
      X64,
    );
    assert.equal(res.ok, false);
    if (!res.ok) {
      assert.ok(res.code === "alloc-ambiguous-base" || res.code === "alloc-decode-failed", `unexpected code: ${res.code}`);
    }
  }

  // 3. Memory-source `push qword [rbp - 8]` (`ff 75 f8`) of a spilled allocation pointer fails closed!
  {
    const code: number[] = [];
    code.push(...emitMmapSetup(MAIN_VA, { len: 4096, prot: 3 }));
    code.push(...hex("4885c0"));
    const jsIdx = code.length;
    code.push(0x78, 0x00);
    code.push(...hex("488945f8 ff75f8 59 8b81 00200000")); // mov [rbp-8], rax; push [rbp-8]; pop rcx; mov eax, [rcx+0x2000]
    code[jsIdx + 1] = code.length - (jsIdx + 2);
    code.push(0xc3);
    const res = verifyAllocLiveness(
      [...baseCatalogSpans(), { span_id: "main", kind: "authored", vaddr: MAIN_VA, file_offset: 0x1000, bytes: code }],
      X64,
    );
    assert.equal(res.ok, false);
    if (!res.ok) assert.equal(res.code, "alloc-pointer-escape");
  }

  // 4a. Aliasing `rbp` to a mapping (`mov rbp, rax`) and storing an allocation at `[rbp]` fails closed!
  {
    const code: number[] = [];
    code.push(...emitMmapSetup(MAIN_VA, { len: 4096, prot: 3 }));
    code.push(...hex("4885c0"));
    const jsIdx = code.length;
    code.push(0x78, 0x00);
    code.push(...hex("4889c5 4889c3 48895d00")); // mov rbp, rax; mov rbx, rax; mov [rbp + 0], rbx
    code[jsIdx + 1] = code.length - (jsIdx + 2);
    code.push(0xc3);
    const res = verifyAllocLiveness(
      [...baseCatalogSpans(), { span_id: "main", kind: "authored", vaddr: MAIN_VA, file_offset: 0x1000, bytes: code }],
      X64,
    );
    assert.equal(res.ok, false);
    if (!res.ok) assert.equal(res.code, "alloc-pointer-escape");
  }

  // 4b. Non-frame alias reload (`lea r12, [rbp - 8]; mov rcx, [r12]`) while a pointer is spilled taints rcx!
  {
    const code: number[] = [];
    code.push(...emitMmapSetup(MAIN_VA, { len: 4096, prot: 3 }));
    code.push(...hex("4885c0"));
    const jsIdx = code.length;
    code.push(0x78, 0x00);
    code.push(...hex("488945f8 4c8d65f8 498b0c24 8b81 00200000")); // mov [rbp-8], rax; lea r12, [rbp-8]; mov rcx, [r12]; mov eax, [rcx+0x2000]
    code[jsIdx + 1] = code.length - (jsIdx + 2);
    code.push(0xc3);
    const res = verifyAllocLiveness(
      [...baseCatalogSpans(), { span_id: "main", kind: "authored", vaddr: MAIN_VA, file_offset: 0x1000, bytes: code }],
      X64,
    );
    assert.equal(res.ok, false);
    if (!res.ok) assert.equal(res.code, "alloc-ambiguous-base");
  }

  // Self-audit A: `xchg [rbp - 8], rbx` (`readwrite` spill reload with `dstReg === null`) taints rbx!
  {
    const code: number[] = [];
    code.push(...emitMmapSetup(MAIN_VA, { len: 4096, prot: 3 }));
    code.push(...hex("4885c0"));
    const jsIdx = code.length;
    code.push(0x78, 0x00);
    code.push(...hex("488945f8 31db 48875df8 8b83 00200000")); // mov [rbp-8], rax; xor ebx, ebx; xchg [rbp-8], rbx; mov eax, [rbx+0x2000]
    code[jsIdx + 1] = code.length - (jsIdx + 2);
    code.push(0xc3);
    const res = verifyAllocLiveness(
      [...baseCatalogSpans(), { span_id: "main", kind: "authored", vaddr: MAIN_VA, file_offset: 0x1000, bytes: code }],
      X64,
    );
    assert.equal(res.ok, false);
    if (!res.ok) assert.equal(res.code, "alloc-ambiguous-base");
  }

  // Self-audit B: caller-saved `r10` preserved across `pure_helper` keeps its tag (OOB refused),
  //               and caller-saved `rdi` after `munmap(rdi, 4096)` keeps its dead tag (UAF refused)!
  {
    const code: number[] = [];
    code.push(...emitMmapSetup(MAIN_VA, { len: 4096, prot: 3 }));
    code.push(...hex("4885c0"));
    const jsIdx = code.length;
    code.push(0x78, 0x00);
    code.push(...hex("4989c2 31c0")); // mov r10, rax; xor eax, eax
    code.push(0xe8, ...rel32(MAIN_VA + code.length, 5, PURE_HELPER_VA));
    code.push(...hex("418b82 00200000")); // mov eax, [r10 + 0x2000] -> MUST fail closed!
    code[jsIdx + 1] = code.length - (jsIdx + 2);
    code.push(0xc3);
    const res = verifyAllocLiveness(
      [...baseCatalogSpans(), { span_id: "main", kind: "authored", vaddr: MAIN_VA, file_offset: 0x1000, bytes: code }],
      X64,
    );
    assert.equal(res.ok, false);
    if (!res.ok) assert.equal(res.code, "alloc-out-of-bounds");
  }
  {
    const code: number[] = [];
    code.push(...emitMmapSetup(MAIN_VA, { len: 4096, prot: 3 }));
    code.push(...hex("4885c0"));
    const jsIdx = code.length;
    code.push(0x78, 0x00);
    code.push(...emitMunmapCall(MAIN_VA + code.length, "rax", 4096));
    code.push(...hex("8b07")); // mov eax, [rdi] -> rdi still holds unmapped pointer!
    code[jsIdx + 1] = code.length - (jsIdx + 2);
    code.push(0xc3);
    const res = verifyAllocLiveness(
      [...baseCatalogSpans(), { span_id: "main", kind: "authored", vaddr: MAIN_VA, file_offset: 0x1000, bytes: code }],
      X64,
    );
    assert.equal(res.ok, false);
    if (!res.ok) assert.equal(res.code, "alloc-use-after-free");
  }
});

test("security regressions (round 4): aliased RBP/RSP memory-source PUSH and ARM64 writeback spill reload", () => {
  // 1a. Spill to [rbp - 8], then memory-source `push qword [rsp]` (`ff 34 24`) via aliased RSP!
  {
    const code: number[] = [];
    code.push(...emitMmapSetup(MAIN_VA, { len: 4096, prot: 3 }));
    code.push(...hex("4885c0"));
    const jsIdx = code.length;
    code.push(0x78, 0x00);
    code.push(...hex("488945f8 ff3424 59 8b81 00200000")); // mov [rbp-8], rax; push [rsp]; pop rcx; mov eax, [rcx+0x2000]
    code[jsIdx + 1] = code.length - (jsIdx + 2);
    code.push(0xc3);
    const res = verifyAllocLiveness(
      [...baseCatalogSpans(), { span_id: "main", kind: "authored", vaddr: MAIN_VA, file_offset: 0x1000, bytes: code }],
      X64,
    );
    assert.equal(res.ok, false, "aliased push [rsp] while alloc is spilled at [rbp - 8] must fail closed");
    if (!res.ok) assert.equal(res.code, "alloc-pointer-escape");
  }

  // 1b. Spill to [rsp], alias `mov rbp, rsp`, then `push qword [rbp]` (`ff 75 00`)!
  {
    const code: number[] = [];
    code.push(...emitMmapSetup(MAIN_VA, { len: 4096, prot: 3 }));
    code.push(...hex("4885c0"));
    const jsIdx = code.length;
    code.push(0x78, 0x00);
    code.push(...hex("48890424 4889e5 ff7500 59 8b81 00200000")); // mov [rsp], rax; mov rbp, rsp; push [rbp]; pop rcx; mov eax, [rcx+0x2000]
    code[jsIdx + 1] = code.length - (jsIdx + 2);
    code.push(0xc3);
    const res = verifyAllocLiveness(
      [...baseCatalogSpans(), { span_id: "main", kind: "authored", vaddr: MAIN_VA, file_offset: 0x1000, bytes: code }],
      X64,
    );
    assert.equal(res.ok, false, "aliased push [rbp] after mov rbp, rsp while alloc is spilled at [rsp] must fail closed");
    if (!res.ok) assert.equal(res.code, "alloc-pointer-escape");
  }

  // 1c. Aliased non-push frame load: spill to [rbp - 8], reload via `mov rcx, [rsp]` must taint rcx!
  {
    const code: number[] = [];
    code.push(...emitMmapSetup(MAIN_VA, { len: 4096, prot: 3 }));
    code.push(...hex("4885c0"));
    const jsIdx = code.length;
    code.push(0x78, 0x00);
    code.push(...hex("488945f8 488b0c24 8b81 00200000")); // mov [rbp-8], rax; mov rcx, [rsp]; mov eax, [rcx+0x2000]
    code[jsIdx + 1] = code.length - (jsIdx + 2);
    code.push(0xc3);
    const res = verifyAllocLiveness(
      [...baseCatalogSpans(), { span_id: "main", kind: "authored", vaddr: MAIN_VA, file_offset: 0x1000, bytes: code }],
      X64,
    );
    assert.equal(res.ok, false, "aliased mov rcx, [rsp] while alloc is spilled at [rbp - 8] must taint rcx");
    if (!res.ok) assert.equal(res.code, "alloc-ambiguous-base");
  }

  // 2. ARM64 spill reload with writeback (`ldr x19, [x29], #16`) must attach the allocation proof
  //    ONLY to the loaded destination (`x19`) and invalidate the writeback base (`x29`) + frame spills.
  const ARM64 = archById("linux-aarch64")!;
  const u32le = (w: number): number[] => [w & 0xff, (w >>> 8) & 0xff, (w >>> 16) & 0xff, (w >>> 24) & 0xff];
  const arm64Bl = (fromVa: number, targetVa: number): number[] => {
    const imm26 = ((targetVa - fromVa) >> 2) & 0x03ffffff;
    return u32le((0x94000000 | imm26) >>> 0);
  };
  const arm64CatalogSpans = (): AllocLivenessSpan[] => [
    {
      span_id: "catalog/sys/mmap@0.0.0/arm64",
      kind: "catalog",
      vaddr: MMAP_VA,
      file_offset: 0x2000,
      bytes: loadCatalogHex("catalog/sys/mmap@0.0.0/arm64/code.hex"),
      role: "mmap",
    },
    {
      span_id: "catalog/sys/munmap@0.0.0/arm64",
      kind: "catalog",
      vaddr: MUNMAP_VA,
      file_offset: 0x2100,
      bytes: loadCatalogHex("catalog/sys/munmap@0.0.0/arm64/code.hex"),
      role: "munmap",
    },
  ];
  const emitArm64MmapSetup = (curVa: number): number[] => {
    const out: number[] = [];
    out.push(...u32le(0xd2800000)); // movz x0, #0
    out.push(...u32le(0xd2820001)); // movz x1, #4096
    out.push(...u32le(0xd2800062)); // movz x2, #3 (RW)
    out.push(...u32le(0xd2800443)); // movz x3, #0x22
    out.push(...u32le(0x92800004)); // movn x4, #0 (-1)
    out.push(...u32le(0xd2800005)); // movz x5, #0
    out.push(...arm64Bl(curVa + out.length, MMAP_VA));
    return out;
  };
  const patchTbnz = (code: number[], tbnzOff: number, targetOff: number): void => {
    const imm14 = ((targetOff - tbnzOff) >> 2) & 0x3fff;
    const w = (0xb7f80000 | (imm14 << 5) | 0) >>> 0;
    const enc = u32le(w);
    for (let k = 0; k < 4; k++) code[tbnzOff + k] = enc[k]!;
  };

  // 2a. Negative: `str x0, [x29, #0]; ldr x19, [x29], #16; mov x0, x29; bl munmap` -> x29 is NOT an alloc_ptr!
  {
    const code: number[] = [];
    code.push(...emitArm64MmapSetup(MAIN_VA));
    const tbnzOff = code.length;
    code.push(...u32le(0xb7f80000)); // tbnz x0, #63, err (patched)
    code.push(...u32le(0xf90003a0)); // str x0, [x29, #0]
    code.push(...u32le(0xf84107b3)); // ldr x19, [x29], #16 (post-index writeback on x29)
    code.push(...u32le(0xaa1d03e0)); // mov x0, x29
    code.push(...u32le(0xd2820001)); // movz x1, #4096
    code.push(...arm64Bl(MAIN_VA + code.length, MUNMAP_VA));
    patchTbnz(code, tbnzOff, code.length);
    code.push(...u32le(0xd2800000)); // movz x0, #0
    code.push(...u32le(0xd65f03c0)); // ret
    const res = verifyAllocLiveness(
      [...arm64CatalogSpans(), { span_id: "main", kind: "authored", vaddr: MAIN_VA, file_offset: 0x1000, bytes: code }],
      ARM64,
    );
    assert.equal(res.ok, false, "ARM64 writeback spill reload must NOT attach alloc proof to writeback base x29");
    if (!res.ok) assert.equal(res.code, "alloc-unmap-invalid");
  }

  // 2b. Negative: writeback on x29 invalidates other x29-relative spills (`[x29, #8]`).
  {
    const code: number[] = [];
    code.push(...emitArm64MmapSetup(MAIN_VA));
    const tbnzOff = code.length;
    code.push(...u32le(0xb7f80000)); // tbnz x0, #63, err
    code.push(...u32le(0xf90003a0)); // str x0, [x29, #0]
    code.push(...u32le(0xf90007a0)); // str x0, [x29, #8]
    code.push(...u32le(0xf84107b3)); // ldr x19, [x29], #16 (mutates x29!)
    code.push(...u32le(0xf94007b4)); // ldr x20, [x29, #8] (now shifted by +16!)
    code.push(...u32le(0xaa1403e0)); // mov x0, x20
    code.push(...u32le(0xd2820001)); // movz x1, #4096
    code.push(...arm64Bl(MAIN_VA + code.length, MUNMAP_VA));
    patchTbnz(code, tbnzOff, code.length);
    code.push(...u32le(0xd2800000)); // movz x0, #0
    code.push(...u32le(0xd65f03c0)); // ret
    const res = verifyAllocLiveness(
      [...arm64CatalogSpans(), { span_id: "main", kind: "authored", vaddr: MAIN_VA, file_offset: 0x1000, bytes: code }],
      ARM64,
    );
    assert.equal(res.ok, false, "ARM64 writeback on x29 must invalidate stale x29-relative spills");
    if (!res.ok) assert.equal(res.code, "alloc-unmap-invalid");
  }

  // 2c. Negative: non-spill writeback load on an alloc_ptr base (`ldr x1, [x19], #240; ldr x2, [x19]`) invalidates x19.
  {
    const code: number[] = [];
    code.push(...emitArm64MmapSetup(MAIN_VA));
    const tbnzOff = code.length;
    code.push(...u32le(0xb7f80000)); // tbnz x0, #63, err
    code.push(...u32le(0xaa0003f3)); // mov x19, x0
    code.push(...u32le(0xf84f0661)); // ldr x1, [x19], #240 (post-index writeback mutates x19!)
    code.push(...u32le(0xf9400262)); // ldr x2, [x19, #0] -> x19 offset is no longer proved!
    patchTbnz(code, tbnzOff, code.length);
    code.push(...u32le(0xd2800000)); // movz x0, #0
    code.push(...u32le(0xd65f03c0)); // ret
    const res = verifyAllocLiveness(
      [...arm64CatalogSpans(), { span_id: "main", kind: "authored", vaddr: MAIN_VA, file_offset: 0x1000, bytes: code }],
      ARM64,
    );
    assert.equal(res.ok, false, "ARM64 post-index load on alloc_ptr base must invalidate/taint base register");
    if (!res.ok) assert.equal(res.code, "alloc-ambiguous-base");
  }

  // 2d. Positive: `str x0, [x29, #0]; ldr x19, [x29], #16; mov x0, x19; bl munmap` still proves loaded dst `x19`!
  {
    const code: number[] = [];
    code.push(...emitArm64MmapSetup(MAIN_VA));
    const tbnzOff = code.length;
    code.push(...u32le(0xb7f80000)); // tbnz x0, #63, err
    code.push(...u32le(0xf90003a0)); // str x0, [x29, #0]
    code.push(...u32le(0xf84107b3)); // ldr x19, [x29], #16
    code.push(...u32le(0xaa1303e0)); // mov x0, x19
    code.push(...u32le(0xd2820001)); // movz x1, #4096
    code.push(...arm64Bl(MAIN_VA + code.length, MUNMAP_VA));
    patchTbnz(code, tbnzOff, code.length);
    code.push(...u32le(0xd2800000)); // movz x0, #0
    code.push(...u32le(0xd65f03c0)); // ret
    const res = verifyAllocLiveness(
      [...arm64CatalogSpans(), { span_id: "main", kind: "authored", vaddr: MAIN_VA, file_offset: 0x1000, bytes: code }],
      ARM64,
    );
    assert.equal(res.ok, true, `expected valid munmap of loaded destination x19, got: ${JSON.stringify(res)}`);
  }

  // 2e. Negative: ARM64 writeback shifts frame pointer (`ldr x1, [x29], #16` shifts x29 by +16),
  //     then `ldur x2, [x29, #-16]` reloads the spilled pointer from the SHIFTED frame address!
  //     MUST preserve taint across the shifted frame coordinate and refuse OOB access through `x2`!
  {
    const code: number[] = [];
    code.push(...emitArm64MmapSetup(MAIN_VA));
    const tbnzOff = code.length;
    code.push(...u32le(0xb7f80000)); // tbnz x0, #63, err
    code.push(...u32le(0xf90003a0)); // str x0, [x29, #0]    — spill alloc_ptr at [x29+0]
    code.push(...u32le(0xf84107a1)); // ldr x1, [x29], #16   — post-index writeback shifts x29 += 16
    code.push(...u32le(0xf85f03a2)); // ldur x2, [x29, #-16] — reload same spilled pointer from shifted x29-16!
    code.push(...u32le(0xf9480043)); // ldr x3, [x2, #4096]  — OOB read past 4096-byte mapping!
    patchTbnz(code, tbnzOff, code.length);
    code.push(...u32le(0xd2800000)); // movz x0, #0
    code.push(...u32le(0xd65f03c0)); // ret
    const res = verifyAllocLiveness(
      [...arm64CatalogSpans(), { span_id: "main", kind: "authored", vaddr: MAIN_VA, file_offset: 0x1000, bytes: code }],
      ARM64,
    );
    assert.equal(res.ok, false, "ARM64 reload through shifted frame pointer must preserve taint and refuse OOB");
    if (!res.ok) assert.equal(res.code, "alloc-ambiguous-base");
  }
});

test("security regressions (round 5, findings 1-6): x86 ret escape, lodsq spill reload, span fallthrough, interior call, post-munmap alias resurrection, and ARM64 in-place sub", () => {
  // 1a. Finding 1 (x86-64): returning a fresh allocation pointer (`call mmap; test rax,rax; js err; ret`) escapes!
  {
    const code: number[] = [];
    code.push(...emitMmapSetup(MAIN_VA, { len: 4096, prot: 3 }));
    code.push(...hex("4885c0")); // test rax, rax
    code.push(...hex("7801"));   // js +1 -> ret (error path)
    code.push(...hex("c3"));     // ret (returns live alloc_ptr in rax -> MUST refuse!)
    code.push(...hex("c3"));     // err: ret
    const res = verifyAllocLiveness(
      [...baseCatalogSpans(), { span_id: "main", kind: "authored", vaddr: MAIN_VA, file_offset: 0x1000, bytes: code }],
      X64,
    );
    assert.equal(res.ok, false, "x86-64 RET returning live allocation pointer must be refused");
    if (!res.ok) assert.equal(res.code, "alloc-pointer-escape");
  }

  // 1b. Finding 1 (x86-64): returning an unchecked mmap result (`call mmap; ret`) escapes!
  {
    const code: number[] = [...emitMmapSetup(MAIN_VA, { len: 4096, prot: 3 }), ...hex("c3")];
    const res = verifyAllocLiveness(
      [...baseCatalogSpans(), { span_id: "main", kind: "authored", vaddr: MAIN_VA, file_offset: 0x1000, bytes: code }],
      X64,
    );
    assert.equal(res.ok, false, "x86-64 RET returning unchecked mmap result must be refused");
    if (!res.ok) assert.equal(res.code, "alloc-pointer-escape");
  }

  // 2. Finding 2: implicit string load (`lodsq`) while a tracked allocation is spilled on the stack
  //    must be refused instead of clearing `rax` provenance!
  {
    const code: number[] = [];
    code.push(...emitMmapSetup(MAIN_VA, { len: 4096, prot: 3 }));
    code.push(...hex("4885c0"));     // test rax, rax
    const jsIdx = code.length;
    code.push(...hex("7800"));       // js err
    code.push(...hex("4889442408")); // mov [rsp+8], rax (spill tracked allocation)
    code.push(...hex("488d742408")); // lea rsi, [rsp+8]
    code.push(...hex("48ad"));       // lodsq (implicit load from [rsi] into rax!)
    code.push(...hex("8b8800200000")); // mov ecx, [rax+0x2000] (OOB if provenance cleared!)
    const errOff = code.length;
    code[jsIdx + 1] = errOff - (jsIdx + 2);
    code.push(...hex("31c0"));       // xor eax, eax
    code.push(...hex("c3"));         // ret
    const res = verifyAllocLiveness(
      [...baseCatalogSpans(), { span_id: "main", kind: "authored", vaddr: MAIN_VA, file_offset: 0x1000, bytes: code }],
      X64,
    );
    assert.equal(res.ok, false, "lodsq with live stack spills must be refused");
    if (!res.ok) assert.equal(res.code, "alloc-ambiguous-base");
  }

  // 3. Finding 3: authored span that falls through past its end without an explicit terminator MUST fail closed!
  {
    const code: number[] = [];
    code.push(...emitMmapSetup(MAIN_VA, { len: 4096, prot: 3 }));
    code.push(...hex("4885c0"));     // test rax, rax
    code.push(...hex("7801"));       // js +1 -> nop (falls off end!)
    code.push(...hex("90"));         // nop (no ret/jmp terminator!)
    const res = verifyAllocLiveness(
      [...baseCatalogSpans(), { span_id: "main", kind: "authored", vaddr: MAIN_VA, file_offset: 0x1000, bytes: code }],
      X64,
    );
    assert.equal(res.ok, false, "authored span falling through without terminator must fail closed");
    if (!res.ok) assert.equal(res.code, "alloc-indirect-control-flow");
  }

  // 4. Finding 4: direct call into an authored span's interior offset MUST fail closed!
  {
    const helperVa = 0x401200;
    // Helper: nop; ret (entry at 0x401200, interior at 0x401201)
    const helperCode = hex("90c3");
    const code: number[] = [];
    code.push(...emitMmapSetup(MAIN_VA, { len: 4096, prot: 3 }));
    code.push(...hex("4885c0"));
    const jsIdx = code.length;
    code.push(...hex("7800"));
    code.push(...hex("4889c3"));     // mov rbx, rax
    code.push(0xe8, ...rel32(MAIN_VA + code.length, 5, helperVa + 1)); // call INTERIOR 0x401201!
    code.push(...hex("4889df"));
    code.push(...hex("48c7c600100000"));
    code.push(0xe8, ...rel32(MAIN_VA + code.length, 5, MUNMAP_VA));
    const errOff = code.length;
    code[jsIdx + 1] = errOff - (jsIdx + 2);
    code.push(...hex("31c0c3"));
    const res = verifyAllocLiveness(
      [
        ...baseCatalogSpans(),
        { span_id: "helper", kind: "authored", vaddr: helperVa, file_offset: 0x1200, bytes: helperCode },
        { span_id: "main", kind: "authored", vaddr: MAIN_VA, file_offset: 0x1000, bytes: code },
      ],
      X64,
    );
    assert.equal(res.ok, false, "direct call into interior of authored span must be refused");
    if (!res.ok) assert.equal(res.code, "alloc-indirect-control-flow");
  }

  // 5. Finding 5: unchecked copy of mmap result (`r12 = rax`) survives `munmap(rbx, 4096)` —
  //    checking `test r12, r12; js err` afterward MUST NOT resurrect the unmapped allocation!
  {
    const code: number[] = [];
    code.push(...emitMmapSetup(MAIN_VA, { len: 4096, prot: 3 }));
    code.push(...hex("4989c4"));     // mov r12, rax (unchecked copy!)
    code.push(...hex("4885c0"));     // test rax, rax
    const js1 = code.length;
    code.push(...hex("7800"));       // js err
    code.push(...hex("4889c7"));     // mov rdi, rax
    code.push(...hex("48c7c600100000")); // mov rsi, 4096
    code.push(0xe8, ...rel32(MAIN_VA + code.length, 5, MUNMAP_VA)); // munmap frees site!
    code.push(...hex("4d85e4"));     // test r12, r12 (try to resurrect dead site via unchecked copy!)
    const js2 = code.length;
    code.push(...hex("7800"));       // js err
    code.push(...hex("418b0424"));   // mov eax, [r12] (USE-AFTER-FREE if resurrected!)
    const errOff = code.length;
    code[js1 + 1] = errOff - (js1 + 2);
    code[js2 + 1] = errOff - (js2 + 2);
    code.push(...hex("31c0c3"));
    const res = verifyAllocLiveness(
      [...baseCatalogSpans(), { span_id: "main", kind: "authored", vaddr: MAIN_VA, file_offset: 0x1000, bytes: code }],
      X64,
    );
    assert.equal(res.ok, false, "checking unchecked copy after munmap must NOT resurrect freed allocation");
    if (!res.ok) assert.ok(res.code === "alloc-use-after-free" || res.code === "alloc-ambiguous-base");
  }

  // 6. Finding 6: AArch64 in-place `sub x0, x0, x1` and `sub x0, x0, #16` MUST NOT be mistaken
  //    for x86 self-subtraction zeroing `x0` and dropping its allocation tag!
  {
    const ARM64 = archById("linux-aarch64")!;
    const u32le = (w: number): number[] => [w & 0xff, (w >>> 8) & 0xff, (w >>> 16) & 0xff, (w >>> 24) & 0xff];
    const arm64Bl = (fromVa: number, toVa: number): number[] => {
      const disp = (toVa - fromVa) >> 2;
      return u32le((0x94000000 | (disp & 0x03ffffff)) >>> 0);
    };
    const patchTbnz = (buf: number[], insnOff: number, targetOff: number): void => {
      const disp = (targetOff - insnOff) >> 2;
      const w = (0xb7f80000 | ((disp & 0x3fff) << 5)) >>> 0;
      const b = u32le(w);
      buf[insnOff] = b[0]!;
      buf[insnOff + 1] = b[1]!;
      buf[insnOff + 2] = b[2]!;
      buf[insnOff + 3] = b[3]!;
    };
    const arm64CatalogSpans = (): AllocLivenessSpan[] => [
      {
        span_id: "catalog/sys/mmap@0.0.0/x86_64",
        kind: "catalog",
        vaddr: MMAP_VA,
        file_offset: 0x2000,
        bytes: [...u32le(0xd2801bc8), ...u32le(0xd4000001), ...u32le(0xd65f03c0)],
      },
      {
        span_id: "catalog/sys/munmap@0.0.0/x86_64",
        kind: "catalog",
        vaddr: MUNMAP_VA,
        file_offset: 0x2100,
        bytes: [...u32le(0xd2801ae8), ...u32le(0xd4000001), ...u32le(0xd65f03c0)],
      },
    ];
    const emitArm64MmapSetup = (startVa: number): number[] => {
      const out: number[] = [];
      out.push(...u32le(0xd2800000)); // movz x0, #0
      out.push(...u32le(0xd2820001)); // movz x1, #4096
      out.push(...u32le(0xd2800062)); // movz x2, #3
      out.push(...u32le(0xd2800443)); // movz x3, #0x22
      out.push(...u32le(0x92800004)); // movn x4, #0 (-1)
      out.push(...u32le(0xd2800005)); // movz x5, #0
      out.push(...arm64Bl(startVa + out.length, MMAP_VA));
      return out;
    };

    // 6a. `sub x0, x0, x1` (in-place reg-reg subtraction where src1 != src2) must preserve taint!
    {
      const code: number[] = [];
      code.push(...emitArm64MmapSetup(MAIN_VA));
      const tbnzOff = code.length;
      code.push(...u32le(0xb7f80000)); // tbnz x0, #63, err
      code.push(...u32le(0xd2800201)); // movz x1, #16
      code.push(...u32le(0xcb010000)); // sub x0, x0, x1  <-- MUST NOT zero x0!
      code.push(...u32le(0xf9400002)); // ldr x2, [x0, #0] <-- OOB read before base!
      patchTbnz(code, tbnzOff, code.length);
      code.push(...u32le(0xd2800000));
      code.push(...u32le(0xd65f03c0));
      const res = verifyAllocLiveness(
        [...arm64CatalogSpans(), { span_id: "main", kind: "authored", vaddr: MAIN_VA, file_offset: 0x1000, bytes: code }],
        ARM64,
      );
      assert.equal(res.ok, false, "ARM64 `sub x0, x0, x1` must NOT be treated as self-zeroing");
      if (!res.ok) assert.equal(res.code, "alloc-ambiguous-base");
    }

    // 6b. `sub x0, x0, #16` (in-place immediate subtraction) must preserve pointer / refuse OOB!
    {
      const code: number[] = [];
      code.push(...emitArm64MmapSetup(MAIN_VA));
      const tbnzOff = code.length;
      code.push(...u32le(0xb7f80000)); // tbnz x0, #63, err
      code.push(...u32le(0xd1004000)); // sub x0, x0, #16 <-- MUST NOT zero x0!
      code.push(...u32le(0xf9400002)); // ldr x2, [x0, #0] <-- OOB read at offset -16!
      patchTbnz(code, tbnzOff, code.length);
      code.push(...u32le(0xd2800000));
      code.push(...u32le(0xd65f03c0));
      const res = verifyAllocLiveness(
        [...arm64CatalogSpans(), { span_id: "main", kind: "authored", vaddr: MAIN_VA, file_offset: 0x1000, bytes: code }],
        ARM64,
      );
      assert.equal(res.ok, false, "ARM64 `sub x0, x0, #16` must NOT be treated as self-zeroing");
      if (!res.ok) assert.ok(res.code === "alloc-out-of-bounds" || res.code === "alloc-ambiguous-base");
    }

    // 6c. Shifted/extended AArch64 `eor`/`sub` (`eor x0, x0, x0, lsl #1`, `sub x0, x0, x0, lsl #1`,
    //     `sub x0, x0, w0, uxtw`) MUST NOT be treated as self-zeroing!
    for (const variant of [
      { label: "eor x0, x0, x0, lsl #1", word: 0xca000400 },
      { label: "sub x0, x0, x0, lsl #1", word: 0xcb000400 },
      { label: "sub x0, x0, w0, uxtw", word: 0xcb204000 },
    ]) {
      const code: number[] = [];
      code.push(...emitArm64MmapSetup(MAIN_VA));
      const tbnzOff = code.length;
      code.push(...u32le(0xb7f80000)); // tbnz x0, #63, err
      code.push(...u32le(variant.word));
      code.push(...u32le(0xf9400002)); // ldr x2, [x0, #0] -> must fail closed as ambiguous base!
      patchTbnz(code, tbnzOff, code.length);
      code.push(...u32le(0xd2800000));
      code.push(...u32le(0xd65f03c0));
      const res = verifyAllocLiveness(
        [...arm64CatalogSpans(), { span_id: "main", kind: "authored", vaddr: MAIN_VA, file_offset: 0x1000, bytes: code }],
        ARM64,
      );
      assert.equal(res.ok, false, `ARM64 ${variant.label} must NOT zero tracked allocation provenance`);
      if (!res.ok) assert.equal(res.code, "alloc-ambiguous-base", variant.label);
    }

    // 6d. AArch64 RET returning a live allocation pointer in a non-return register (`x19`) while `x0` is 0!
    {
      const code: number[] = [];
      code.push(...emitArm64MmapSetup(MAIN_VA));
      const tbnzOff = code.length;
      code.push(...u32le(0xb7f80000)); // tbnz x0, #63, err
      code.push(...u32le(0xaa0003f3)); // mov x19, x0 (live alloc_ptr in non-return reg x19!)
      code.push(...u32le(0xd2800000)); // movz x0, #0 (clear return reg x0)
      code.push(...u32le(0xd65f03c0)); // ret -> MUST refuse escaping live alloc_ptr in x19!
      patchTbnz(code, tbnzOff, code.length);
      code.push(...u32le(0xd2800000));
      code.push(...u32le(0xd65f03c0));
      const res = verifyAllocLiveness(
        [...arm64CatalogSpans(), { span_id: "main", kind: "authored", vaddr: MAIN_VA, file_offset: 0x1000, bytes: code }],
        ARM64,
      );
      assert.equal(res.ok, false, "AArch64 RET with live allocation pointer in x19 must be refused");
      if (!res.ok) assert.equal(res.code, "alloc-pointer-escape");
    }
  }

  // 1c. x86-64 RET returning a live allocation pointer in a non-return register (`rbx`) while `rax` is 0!
  {
    const code: number[] = [];
    code.push(...emitMmapSetup(MAIN_VA, { len: 4096, prot: 3 }));
    code.push(...hex("4885c0")); // test rax, rax
    code.push(...hex("7806"));   // js err (+6: 3+2+1)
    code.push(...hex("4889c3")); // mov rbx, rax (live alloc_ptr in non-return reg rbx!)
    code.push(...hex("31c0"));   // xor eax, eax (clear return reg rax)
    code.push(...hex("c3"));     // ret -> MUST refuse escaping live alloc_ptr in rbx!
    code.push(...hex("c3"));     // err: ret
    const res = verifyAllocLiveness(
      [...baseCatalogSpans(), { span_id: "main", kind: "authored", vaddr: MAIN_VA, file_offset: 0x1000, bytes: code }],
      X64,
    );
    assert.equal(res.ok, false, "x86-64 RET with live allocation pointer in rbx must be refused");
    if (!res.ok) assert.equal(res.code, "alloc-pointer-escape");
  }

  // 1d. Merged mmap success + failure path returning maybe-live allocation pointer in non-return
  //     register (`rbx`) while `rax` is cleared to 0: MUST fail closed!
  {
    const code: number[] = [];
    code.push(...emitMmapSetup(MAIN_VA, { len: 4096, prot: 3 }));
    code.push(...hex("4885c0")); // test rax, rax
    code.push(...hex("7803"));   // js join (skips `mov rbx, rax` on error edge -> merges with success!)
    code.push(...hex("4889c3")); // mov rbx, rax (success edge: live alloc_ptr in rbx)
    // join: state.live is empty (intersection), rbx is ambiguous alloc_ptr, state.mayLive has siteId!
    code.push(...hex("31c0"));   // xor eax, eax (clear return reg rax)
    code.push(...hex("c3"));     // ret -> MUST refuse escaping maybe-live pointer in rbx!
    const res = verifyAllocLiveness(
      [...baseCatalogSpans(), { span_id: "main", kind: "authored", vaddr: MAIN_VA, file_offset: 0x1000, bytes: code }],
      X64,
    );
    assert.equal(res.ok, false, "merged success+failure RET with maybe-live pointer in rbx must be refused");
    if (!res.ok) assert.equal(res.code, "alloc-pointer-escape");
  }

  // 1e. Merged mmap success + failure path returning maybe-live allocation pointer in a stack spill
  //     (`[rsp+8]`) while all registers are cleared: MUST fail closed!
  {
    const code: number[] = [];
    code.push(...emitMmapSetup(MAIN_VA, { len: 4096, prot: 3 }));
    code.push(...hex("4885c0"));     // test rax, rax
    code.push(...hex("7805"));       // js join (skips spill on error edge -> merges with success!)
    code.push(...hex("4889442408")); // mov [rsp+8], rax (success edge: live alloc_ptr spilled at [rsp+8])
    // join: state.live is empty, [rsp+8] holds ambiguous maybe-live alloc_ptr!
    code.push(...hex("31c0"));       // xor eax, eax (clear rax so only the stack spill holds the pointer)
    code.push(...hex("c3"));         // ret -> MUST refuse escaping maybe-live spilled pointer!
    const res = verifyAllocLiveness(
      [...baseCatalogSpans(), { span_id: "main", kind: "authored", vaddr: MAIN_VA, file_offset: 0x1000, bytes: code }],
      X64,
    );
    assert.equal(res.ok, false, "merged success+failure RET with maybe-live pointer in stack spill must be refused");
    if (!res.ok) assert.equal(res.code, "alloc-pointer-escape");
  }

  // 1f. Loop multi-allocation leak via non-return register: same `mmap` site runs twice in a loop,
  //     older mapping is saved in `r12`, newest mapping is unmapped via `munmap(rax, 4096)`,
  //     and helper clears `rax` and returns with the still-mapped older pointer in `r12`!
  //     MUST keep the summary site in `mayLive` and refuse with `alloc-pointer-escape`.
  {
    const code: number[] = [];
    code.push(...hex("31db"));       // xor ebx, ebx (loop counter = 0)
    const loopOff = code.length;
    code.push(...emitMmapSetup(MAIN_VA + code.length, { len: 4096, prot: 3 }));
    code.push(...hex("4885c0"));     // test rax, rax
    const jsErr = code.length;
    code.push(...hex("7800"));       // js err
    code.push(...hex("4885db"));     // test rbx, rbx
    const jneUnmap = code.length;
    code.push(...hex("7500"));       // jne unmap_newest
    // Iteration 0: save first mapping in r12, set rbx = 1, jump back to loop!
    code.push(...hex("4989c4"));     // mov r12, rax (older allocation)
    code.push(...hex("bb01000000")); // mov ebx, 1
    const jmpBackOff = code.length;
    const backRel = loopOff - (jmpBackOff + 2);
    code.push(0xeb, backRel & 0xff); // jmp short loopOff
    // Iteration 1: unmap ONLY the newest mapping (`rax`), leaving older mapping in `r12` mapped!
    const unmapOff = code.length;
    code[jneUnmap + 1] = unmapOff - (jneUnmap + 2);
    code.push(...hex("4889c7"));         // mov rdi, rax
    code.push(...hex("48c7c600100000")); // mov rsi, 4096
    code.push(0xe8, ...rel32(MAIN_VA + code.length, 5, MUNMAP_VA));
    const errOff = code.length;
    code[jsErr + 1] = errOff - (jsErr + 2);
    code.push(...hex("31c0"));       // xor eax, eax
    code.push(...hex("c3"));         // ret (leaks older mapping in r12!)
    const res = verifyAllocLiveness(
      [...baseCatalogSpans(), { span_id: "main", kind: "authored", vaddr: MAIN_VA, file_offset: 0x1000, bytes: code }],
      X64,
    );
    assert.equal(res.ok, false, "loop mapping twice, unmapping newest, and leaking older pointer in r12 must fail closed");
    if (!res.ok) assert.equal(res.code, "alloc-pointer-escape");
  }

  // 1g. Loop multi-allocation leak via stack spill: same `mmap` site runs twice in a loop,
  //     older mapping is spilled to `[rsp+8]`, newest mapping is unmapped via `munmap(rax, 4096)`,
  //     and helper returns with the still-mapped older pointer in `[rsp+8]`!
  {
    const code: number[] = [];
    code.push(...hex("31db"));       // xor ebx, ebx
    const loopOff = code.length;
    code.push(...emitMmapSetup(MAIN_VA + code.length, { len: 4096, prot: 3 }));
    code.push(...hex("4885c0"));     // test rax, rax
    const jsErr = code.length;
    code.push(...hex("7800"));       // js err
    code.push(...hex("4885db"));     // test rbx, rbx
    const jneUnmap = code.length;
    code.push(...hex("7500"));       // jne unmap_newest
    // Iteration 0: spill older mapping to [rsp+8], set rbx = 1, jump back to loop!
    code.push(...hex("4889442408")); // mov [rsp+8], rax
    code.push(...hex("bb01000000")); // mov ebx, 1
    const jmpBackOff = code.length;
    const backRel = loopOff - (jmpBackOff + 2);
    code.push(0xeb, backRel & 0xff); // jmp short loopOff
    const unmapOff = code.length;
    code[jneUnmap + 1] = unmapOff - (jneUnmap + 2);
    code.push(...hex("4889c7"));         // mov rdi, rax
    code.push(...hex("48c7c600100000")); // mov rsi, 4096
    code.push(0xe8, ...rel32(MAIN_VA + code.length, 5, MUNMAP_VA));
    const errOff = code.length;
    code[jsErr + 1] = errOff - (jsErr + 2);
    code.push(...hex("31c0"));       // xor eax, eax
    code.push(...hex("c3"));         // ret (leaks older mapping in [rsp+8]!)
    const res = verifyAllocLiveness(
      [...baseCatalogSpans(), { span_id: "main", kind: "authored", vaddr: MAIN_VA, file_offset: 0x1000, bytes: code }],
      X64,
    );
    assert.equal(res.ok, false, "loop mapping twice, unmapping newest, and leaking older pointer in spill must fail closed");
    if (!res.ok) assert.equal(res.code, "alloc-pointer-escape");
  }

  // 7a. Review fix: full-width read-modify-write (`add qword [rsp+8], 8192`) on a tracked stack spill
  //     MUST taint the slot instead of deleting its provenance!
  {
    const code: number[] = [];
    code.push(...emitMmapSetup(MAIN_VA, { len: 4096, prot: 3 }));
    code.push(...hex("4885c0"));         // test rax, rax
    const jsErr = code.length;
    code.push(...hex("7800"));           // js err
    code.push(...hex("4889442408"));     // mov [rsp+8], rax (spill tracked allocation)
    code.push(...hex("488144240800200000")); // add qword [rsp+8], 0x2000 (full-width RMW on spill!)
    code.push(...hex("488b5c2408"));     // mov rbx, [rsp+8] (reloaded pointer must remain tainted!)
    code.push(...hex("8b03"));           // mov eax, [rbx] (OOB deref -> MUST refuse!)
    const errOff = code.length;
    code[jsErr + 1] = errOff - (jsErr + 2);
    code.push(...hex("31c0c3"));
    const res = verifyAllocLiveness(
      [...baseCatalogSpans(), { span_id: "main", kind: "authored", vaddr: MAIN_VA, file_offset: 0x1000, bytes: code }],
      X64,
    );
    assert.equal(res.ok, false, "full-width RMW on tracked stack spill must preserve taint");
    if (!res.ok) assert.equal(res.code, "alloc-ambiguous-base");
  }

  // 7b. Review fix: bounded `movsx eax, byte [rbx]` from a live mapping MUST be accepted
  //     (not misclassified as an x86 `movs*` string instruction!).
  {
    const code: number[] = [];
    code.push(...emitMmapSetup(MAIN_VA, { len: 4096, prot: 3 }));
    code.push(...hex("4885c0"));     // test rax, rax
    const jsErr = code.length;
    code.push(...hex("7800"));       // js err
    code.push(...hex("4889c3"));     // mov rbx, rax
    code.push(...hex("0fbe03"));     // movsx eax, byte [rbx] (bounded 1-byte sign-extending load!)
    code.push(...hex("4889df"));     // mov rdi, rbx
    code.push(...hex("48c7c600100000")); // mov rsi, 4096
    code.push(0xe8, ...rel32(MAIN_VA + code.length, 5, MUNMAP_VA));
    const errOff = code.length;
    code[jsErr + 1] = errOff - (jsErr + 2);
    code.push(...hex("31c0c3"));
    const res = verifyAllocLiveness(
      [...baseCatalogSpans(), { span_id: "main", kind: "authored", vaddr: MAIN_VA, file_offset: 0x1000, bytes: code }],
      X64,
    );
    assert.equal(res.ok, true, `bounded movsx from live mapping must succeed, got: ${JSON.stringify(res)}`);
  }

  // 7c. Review fix: unmodeled memory load (`add rcx, [r12]`) when `[r12]` may alias a tracked stack
  //     spill MUST taint `rcx` instead of erasing provenance to Top!
  {
    const code: number[] = [];
    code.push(...emitMmapSetup(MAIN_VA, { len: 4096, prot: 3 }));
    code.push(...hex("4885c0"));     // test rax, rax
    const jsErr = code.length;
    code.push(...hex("7800"));       // js err
    code.push(...hex("4889442408")); // mov [rsp+8], rax (spill tracked allocation)
    code.push(...hex("31c9"));       // xor ecx, ecx
    code.push(...hex("49030c24"));   // add rcx, [r12] (unmodeled memory load aliasing spill!)
    code.push(...hex("8b8100200000")); // mov eax, [rcx+0x2000] (OOB if rcx untainted!)
    const errOff = code.length;
    code[jsErr + 1] = errOff - (jsErr + 2);
    code.push(...hex("31c0c3"));
    const res = verifyAllocLiveness(
      [...baseCatalogSpans(), { span_id: "main", kind: "authored", vaddr: MAIN_VA, file_offset: 0x1000, bytes: code }],
      X64,
    );
    assert.equal(res.ok, false, "unmodeled memory load aliasing tracked stack spill must taint destination");
    if (!res.ok) assert.equal(res.code, "alloc-ambiguous-base");
  }

  // 7d. Review fix: scalar SSE2 `cmpsd xmm0, xmm1, 0` (`f2 0f c2 c1 00`, opClass="sse_cmp") while
  //     an allocation is spilled MUST pass, while string `cmpsd` (`a7`, opClass="string") MUST fail!
  {
    const okCode: number[] = [];
    okCode.push(...emitMmapSetup(MAIN_VA, { len: 4096, prot: 3 }));
    okCode.push(...hex("4885c0"));         // test rax, rax
    const jsErr = okCode.length;
    okCode.push(...hex("7800"));           // js err
    okCode.push(...hex("4889442408"));     // mov [rsp+8], rax (spill tracked allocation)
    okCode.push(...hex("f20fc2c100"));     // cmpsd xmm0, xmm1, 0 (SSE2 register-only compare!)
    okCode.push(...hex("488b7c2408"));     // mov rdi, [rsp+8]
    okCode.push(...hex("48c7c600100000")); // mov rsi, 4096
    okCode.push(0xe8, ...rel32(MAIN_VA + okCode.length, 5, MUNMAP_VA));
    const errOff = okCode.length;
    okCode[jsErr + 1] = errOff - (jsErr + 2);
    okCode.push(...hex("31c0c3"));
    const resOk = verifyAllocLiveness(
      [...baseCatalogSpans(), { span_id: "main", kind: "authored", vaddr: MAIN_VA, file_offset: 0x1000, bytes: okCode }],
      X64,
    );
    assert.equal(resOk.ok, true, `SSE2 register-only cmpsd with spilled pointer must pass, got: ${JSON.stringify(resOk)}`);

    const badCode: number[] = [];
    badCode.push(...emitMmapSetup(MAIN_VA, { len: 4096, prot: 3 }));
    badCode.push(...hex("4885c0"));
    const jsErr2 = badCode.length;
    badCode.push(...hex("7800"));
    badCode.push(...hex("4889442408"));    // spill tracked allocation
    badCode.push(...hex("a7"));            // string cmpsd (opClass="string") -> MUST refuse!
    badCode.push(...hex("488b7c2408"));
    badCode.push(...hex("48c7c600100000"));
    badCode.push(0xe8, ...rel32(MAIN_VA + badCode.length, 5, MUNMAP_VA));
    const errOff2 = badCode.length;
    badCode[jsErr2 + 1] = errOff2 - (jsErr2 + 2);
    badCode.push(...hex("31c0c3"));
    const resBad = verifyAllocLiveness(
      [...baseCatalogSpans(), { span_id: "main", kind: "authored", vaddr: MAIN_VA, file_offset: 0x1000, bytes: badCode }],
      X64,
    );
    assert.equal(resBad.ok, false, "string cmpsd (0xa7) with live stack spill must still be refused");
    if (!resBad.ok) assert.equal(resBad.code, "alloc-ambiguous-base");
  }
});

test("security regression (Finding 9): POP to memory destination cannot launder spilled allocation pointers through mapped memory", () => {
  // Allocate buf1 (r12), allocate buf2 (rbx), spill buf1 to [rsp], execute `pop qword [rbx]`
  // (laundering buf1 into mapped memory buf2), munmap(buf1), reload `mov rcx, [rbx]`, deref `[rcx]` (UAF)!
  const code: number[] = [];
  // buf1 = mmap(4096, RW) -> r12
  code.push(...emitMmapSetup(MAIN_VA + code.length, { len: 4096, prot: 3 }));
  code.push(...hex("4885c0"));         // test rax, rax
  const jsErr1 = code.length;
  code.push(...hex("7800"));           // js err
  code.push(...hex("4989c4"));         // mov r12, rax
  // buf2 = mmap(4096, RW) -> rbx
  code.push(...emitMmapSetup(MAIN_VA + code.length, { len: 4096, prot: 3 }));
  code.push(...hex("4885c0"));         // test rax, rax
  const jsErr2 = code.length;
  code.push(...hex("7800"));           // js err2 (unmaps buf1 cleanly)
  code.push(...hex("4889c3"));         // mov rbx, rax
  // Spill buf1 to [rsp] and launder into mapped buf2 via `pop qword [rbx]` (8f 03)
  code.push(...hex("4c892424"));       // mov [rsp], r12
  const popAbsOff = 0x1000 + code.length;
  code.push(...hex("8f03"));           // pop qword [rbx] (launders buf1 into [rbx]!)
  // Free buf1
  code.push(...hex("4c89e7"));         // mov rdi, r12
  code.push(...hex("48c7c600100000")); // mov rsi, 4096
  code.push(0xe8, ...rel32(MAIN_VA + code.length, 5, MUNMAP_VA));
  // Reload laundered freed buf1 from [rbx] and dereference -> UAF!
  code.push(...hex("488b0b"));         // mov rcx, [rbx]
  code.push(...hex("8b01"));           // mov eax, [rcx]
  // Free buf2
  code.push(...emitMunmapCall(MAIN_VA + code.length, "rbx", 4096));
  const jmpDone = code.length;
  code.push(...hex("eb00"));           // jmp done
  const err2Off = code.length;
  code[jsErr2 + 1] = err2Off - (jsErr2 + 2);
  code.push(...hex("4c89e7"));         // mov rdi, r12
  code.push(...hex("48c7c600100000")); // mov rsi, 4096
  code.push(0xe8, ...rel32(MAIN_VA + code.length, 5, MUNMAP_VA));
  const errOff = code.length;
  code[jsErr1 + 1] = errOff - (jsErr1 + 2);
  code[jmpDone + 1] = errOff - (jmpDone + 2);
  code.push(...hex("31c0c3"));         // xor eax, eax; ret

  const res = verifyAllocLiveness(
    [...baseCatalogSpans(), { span_id: "main", kind: "authored", vaddr: MAIN_VA, file_offset: 0x1000, bytes: code }],
    X64,
  );
  assert.equal(res.ok, false, "pop qword [rbx] laundering spilled allocation pointer into mapped memory must fail closed");
  if (!res.ok) {
    assert.equal(res.code, "alloc-pointer-escape", `expected alloc-pointer-escape, got ${res.code}: ${res.message}`);
    assert.equal(res.offset, popAbsOff, `expected failure at pop qword [rbx] (0x${popAbsOff.toString(16)}), got 0x${String(res.offset?.toString(16))} (${res.message})`);
  }
});

test("security regression (Finding 8): refuse returning freed/stack pointers and propagate dangling liveness to callers", () => {
  const HELPER_VA = 0x401500;

  // 1. Helper frees an allocation while leaving the freed pointer in `rdx` and returning 0 in `rax`;
  //    caller calls helper and dereferences `[rdx]` -> MUST fail closed via propagated dangling liveness!
  {
    const helperCode: number[] = [];
    helperCode.push(...emitMmapSetup(HELPER_VA, { len: 4096, prot: 3 }));
    helperCode.push(...hex("4885c0"));         // test rax, rax
    const jsErr = helperCode.length;
    helperCode.push(...hex("7800"));           // js err
    helperCode.push(...hex("4889c2"));         // mov rdx, rax (dangling pointer left in rdx!)
    helperCode.push(...emitMunmapCall(HELPER_VA + helperCode.length, "rax", 4096));
    const errOff = helperCode.length;
    helperCode[jsErr + 1] = errOff - (jsErr + 2);
    helperCode.push(...hex("31c0c3"));         // xor eax, eax; ret

    // Caller placed BEFORE helper in spans list to also verify order-independent propagation!
    const callerCode: number[] = [];
    callerCode.push(0xe8, ...rel32(MAIN_VA + callerCode.length, 5, HELPER_VA)); // call helper
    callerCode.push(...hex("8b02"));           // mov eax, [rdx] (UAF on freed pointer from helper!)
    callerCode.push(...hex("31c0c3"));         // xor eax, eax; ret

    const res = verifyAllocLiveness(
      [
        ...baseCatalogSpans(),
        { span_id: "caller", kind: "authored", vaddr: MAIN_VA, file_offset: 0x1000, bytes: callerCode },
        { span_id: "helper", kind: "authored", vaddr: HELPER_VA, file_offset: 0x1500, bytes: helperCode },
      ],
      X64,
    );
    assert.equal(res.ok, false, "caller dereferencing freed pointer returned in rdx from helper must fail closed");
    if (!res.ok) {
      assert.ok(
        res.code === "alloc-use-after-free" || res.code === "alloc-pointer-escape",
        `unexpected error code: ${res.code} (${res.message})`,
      );
    }

    // Positive control: caller calls the exact same helper but does NOT dereference rdx/rdi -> passes!
    const safeCaller: number[] = [];
    safeCaller.push(0xe8, ...rel32(MAIN_VA + safeCaller.length, 5, HELPER_VA));
    safeCaller.push(...hex("31c0c3"));
    const resSafe = verifyAllocLiveness(
      [
        ...baseCatalogSpans(),
        { span_id: "caller", kind: "authored", vaddr: MAIN_VA, file_offset: 0x1000, bytes: safeCaller },
        { span_id: "helper", kind: "authored", vaddr: HELPER_VA, file_offset: 0x1500, bytes: helperCode },
      ],
      X64,
    );
    assert.equal(resSafe.ok, true, `caller ignoring dead scratch regs after helper must still pass, got: ${JSON.stringify(resSafe)}`);
  }

  // 2. Helper leaves a freed pointer in a stack spill `[rsp+8]` and returns 0 in `rax`;
  //    caller reloads from stack `[rsp]` and dereferences -> MUST fail closed!
  {
    const helperCode: number[] = [];
    helperCode.push(...emitMmapSetup(HELPER_VA, { len: 4096, prot: 3 }));
    helperCode.push(...hex("4885c0"));         // test rax, rax
    const jsErr = helperCode.length;
    helperCode.push(...hex("7800"));           // js err
    helperCode.push(...hex("4889442408"));     // mov [rsp+8], rax (freed pointer left on stack!)
    helperCode.push(...emitMunmapCall(HELPER_VA + helperCode.length, "rax", 4096));
    const errOff = helperCode.length;
    helperCode[jsErr + 1] = errOff - (jsErr + 2);
    helperCode.push(...hex("31c0c3"));         // xor eax, eax; ret

    const callerCode: number[] = [];
    callerCode.push(0xe8, ...rel32(MAIN_VA + callerCode.length, 5, HELPER_VA));
    callerCode.push(...hex("488b1424"));       // mov rdx, [rsp] (reloads freed pointer left by helper!)
    callerCode.push(...hex("8b02"));           // mov eax, [rdx] (UAF!)
    callerCode.push(...hex("31c0c3"));

    const res = verifyAllocLiveness(
      [
        ...baseCatalogSpans(),
        { span_id: "caller", kind: "authored", vaddr: MAIN_VA, file_offset: 0x1000, bytes: callerCode },
        { span_id: "helper", kind: "authored", vaddr: HELPER_VA, file_offset: 0x1500, bytes: helperCode },
      ],
      X64,
    );
    assert.equal(res.ok, false, "caller reloading freed pointer left on stack by helper must fail closed");
    if (!res.ok) {
      assert.ok(
        res.code === "alloc-use-after-free" || res.code === "alloc-ambiguous-base" || res.code === "alloc-pointer-escape",
        `unexpected error code: ${res.code} (${res.message})`,
      );
    }
  }

  // 3. Returning a stack pointer in `rax` (x86-64: `lea rax, [rsp-16]; ret`) MUST fail closed!
  {
    const retStackX64: number[] = [];
    retStackX64.push(...emitMmapSetup(MAIN_VA, { len: 4096, prot: 3 }));
    retStackX64.push(...hex("4885c0"));
    const jsErr = retStackX64.length;
    retStackX64.push(...hex("7800"));
    retStackX64.push(...emitMunmapCall(MAIN_VA + retStackX64.length, "rax", 4096));
    const errOff = retStackX64.length;
    retStackX64[jsErr + 1] = errOff - (jsErr + 2);
    retStackX64.push(...hex("488d4424f0 c3")); // lea rax, [rsp-16]; ret
    const res = verifyAllocLiveness(
      [...baseCatalogSpans(), { span_id: "ret_stack", kind: "authored", vaddr: MAIN_VA, file_offset: 0x1000, bytes: retStackX64 }],
      X64,
    );
    assert.equal(res.ok, false, "returning x86-64 stack pointer in rax must fail closed");
    if (!res.ok) assert.equal(res.code, "alloc-pointer-escape");
  }

  // 4. Returning a stack pointer in `x0` (AArch64: `add x0, sp, #0; ret`) MUST fail closed!
  {
    const ARM64 = archById("linux-aarch64")!;
    const u32le = (w: number): number[] => [w & 0xff, (w >>> 8) & 0xff, (w >>> 16) & 0xff, (w >>> 24) & 0xff];
    const arm64Bl = (fromVa: number, targetVa: number): number[] => {
      const imm26 = ((targetVa - fromVa) >> 2) & 0x03ffffff;
      return u32le((0x94000000 | imm26) >>> 0);
    };
    const retStackArm64: number[] = [];
    retStackArm64.push(...u32le(0xd2800000)); // movz x0, #0
    retStackArm64.push(...u32le(0xd2820001)); // movz x1, #4096
    retStackArm64.push(...u32le(0xd2800062)); // movz x2, #3
    retStackArm64.push(...u32le(0xd2800443)); // movz x3, #0x22
    retStackArm64.push(...u32le(0x92800004)); // movn x4, #0 (-1)
    retStackArm64.push(...u32le(0xd2800005)); // movz x5, #0
    retStackArm64.push(...arm64Bl(MAIN_VA + retStackArm64.length, MMAP_VA));
    const tbnzOff = retStackArm64.length;
    retStackArm64.push(...u32le(0xb7f80000)); // tbnz x0, #63, err
    retStackArm64.push(...u32le(0xd2820001)); // movz x1, #4096
    retStackArm64.push(...arm64Bl(MAIN_VA + retStackArm64.length, MUNMAP_VA));
    const errOff = retStackArm64.length;
    const imm14 = ((errOff - tbnzOff) >> 2) & 0x3fff;
    const patched = u32le((0xb7f80000 | (imm14 << 5)) >>> 0);
    for (let k = 0; k < 4; k++) retStackArm64[tbnzOff + k] = patched[k]!;
    retStackArm64.push(...hex("e0030091 c0035fd6")); // mov x0, sp; ret
    const armSpans: AllocLivenessSpan[] = [
      {
        span_id: "catalog/sys/mmap@0.0.0/arm64",
        kind: "catalog",
        vaddr: MMAP_VA,
        file_offset: 0x2000,
        bytes: loadCatalogHex("catalog/sys/mmap@0.0.0/arm64/code.hex"),
        role: "mmap",
      },
      {
        span_id: "catalog/sys/munmap@0.0.0/arm64",
        kind: "catalog",
        vaddr: MUNMAP_VA,
        file_offset: 0x2100,
        bytes: loadCatalogHex("catalog/sys/munmap@0.0.0/arm64/code.hex"),
        role: "munmap",
      },
      { span_id: "ret_stack_arm", kind: "authored", vaddr: MAIN_VA, file_offset: 0x1000, bytes: retStackArm64 },
    ];
    const res = verifyAllocLiveness(armSpans, ARM64);
    assert.equal(res.ok, false, "returning AArch64 stack pointer in x0 must fail closed");
    if (!res.ok) assert.equal(res.code, "alloc-pointer-escape");
  }

  // 5. Helper leaves a stack pointer in `rdx` (`lea rdx, [rsp-16]; xor eax, eax; ret`);
  //    caller calls helper and dereferences `[rdx]` -> MUST fail closed!
  {
    const helperCode: number[] = [];
    helperCode.push(...emitMmapSetup(HELPER_VA, { len: 4096, prot: 3 }));
    helperCode.push(...hex("4885c0"));
    const jsErr = helperCode.length;
    helperCode.push(...hex("7800"));
    helperCode.push(...emitMunmapCall(HELPER_VA + helperCode.length, "rax", 4096));
    const errOff = helperCode.length;
    helperCode[jsErr + 1] = errOff - (jsErr + 2);
    helperCode.push(...hex("488d5424f0 31c0 c3")); // lea rdx, [rsp-16]; xor eax, eax; ret

    const callerCode: number[] = [];
    callerCode.push(0xe8, ...rel32(MAIN_VA + callerCode.length, 5, HELPER_VA));
    callerCode.push(...hex("8b02"));              // mov eax, [rdx] (dangling stack pointer deref!)
    callerCode.push(...hex("31c0c3"));

    const res = verifyAllocLiveness(
      [
        ...baseCatalogSpans(),
        { span_id: "caller", kind: "authored", vaddr: MAIN_VA, file_offset: 0x1000, bytes: callerCode },
        { span_id: "helper", kind: "authored", vaddr: HELPER_VA, file_offset: 0x1500, bytes: helperCode },
      ],
      X64,
    );
    assert.equal(res.ok, false, "caller dereferencing stack pointer returned in rdx from helper must fail closed");
    if (!res.ok) {
      assert.ok(
        res.code === "alloc-use-after-free" || res.code === "alloc-pointer-escape",
        `unexpected error code: ${res.code} (${res.message})`,
      );
    }
  }
});

test("mutation-ratchet controls kill mmap precondition, raw syscall, and unchecked-return survivors", () => {
  const mkOkBody = (setupOpts: { addr?: number; len?: number; prot?: number; flags?: number; fd?: number; off?: number }): number[] => {
    const code: number[] = [];
    code.push(...emitMmapSetup(MAIN_VA, setupOpts));
    code.push(...hex("4885c0"));
    const jsIdx = code.length;
    code.push(0x78, 0x00);
    code.push(...emitMunmapCall(MAIN_VA + code.length, "rax", setupOpts.len ?? 4096));
    code[jsIdx + 1] = code.length - (jsIdx + 2);
    code.push(0xc3);
    return code;
  };

  // 1. Nonzero addr (L1689) -> alloc-addr-nonzero
  {
    const r = verifyAllocLiveness(
      [...baseCatalogSpans(), { span_id: "main", kind: "authored", vaddr: MAIN_VA, file_offset: 0x1000, bytes: mkOkBody({ addr: 4096 }) }],
      X64,
    );
    assert.equal(r.ok, false);
    if (!r.ok) assert.equal(r.code, "alloc-addr-nonzero");
  }

  // 2. Unaligned length (L1706) -> alloc-length-unproved
  {
    const r = verifyAllocLiveness(
      [...baseCatalogSpans(), { span_id: "main", kind: "authored", vaddr: MAIN_VA, file_offset: 0x1000, bytes: mkOkBody({ len: 100 }) }],
      X64,
    );
    assert.equal(r.ok, false);
    if (!r.ok) assert.equal(r.code, "alloc-length-unproved");
  }

  // 3. Unsupported flags (L1732) -> alloc-flags-unsupported
  {
    const r = verifyAllocLiveness(
      [...baseCatalogSpans(), { span_id: "main", kind: "authored", vaddr: MAIN_VA, file_offset: 0x1000, bytes: mkOkBody({ flags: 0x21 }) }],
      X64,
    );
    assert.equal(r.ok, false);
    if (!r.ok) assert.equal(r.code, "alloc-flags-unsupported");
  }

  // 4. Invalid fd / offset (L1750) -> alloc-fd-offset-invalid
  {
    const rFd = verifyAllocLiveness(
      [...baseCatalogSpans(), { span_id: "main", kind: "authored", vaddr: MAIN_VA, file_offset: 0x1000, bytes: mkOkBody({ fd: 3 }) }],
      X64,
    );
    assert.equal(rFd.ok, false);
    if (!rFd.ok) assert.equal(rFd.code, "alloc-fd-offset-invalid");

    const rOff = verifyAllocLiveness(
      [...baseCatalogSpans(), { span_id: "main", kind: "authored", vaddr: MAIN_VA, file_offset: 0x1000, bytes: mkOkBody({ off: 4096 }) }],
      X64,
    );
    assert.equal(rOff.ok, false);
    if (!rOff.ok) assert.equal(rOff.code, "alloc-fd-offset-invalid");
  }

  // 5. Raw authored mmap syscallSite (L1501) -> alloc-unsafe-syscall
  {
    const rawSite: SyscallSite = {
      span_id: "main",
      span_kind: "authored",
      file_offset: 0x1000,
      bytes_hex: "0f05",
      encoding: "syscall",
      side_effect_class: null,
      syscall_number: 9,
      syscall_name: "mmap",
      allowed: true,
    };
    const r = verifyAllocLiveness(
      [...baseCatalogSpans(), { span_id: "main", kind: "authored", vaddr: MAIN_VA, file_offset: 0x1000, bytes: mkOkBody({}) }],
      X64,
      [rawSite],
    );
    assert.equal(r.ok, false);
    if (!r.ok) assert.equal(r.code, "alloc-unsafe-syscall");
  }

  // 6. Raw syscall instruction inside authored span (L1529) -> alloc-unsafe-syscall
  {
    const code = mkOkBody({});
    code.splice(code.length - 1, 0, 0x0f, 0x05); // insert `syscall` before `ret`
    const r = verifyAllocLiveness(
      [...baseCatalogSpans(), { span_id: "main", kind: "authored", vaddr: MAIN_VA, file_offset: 0x1000, bytes: code }],
      X64,
    );
    assert.equal(r.ok, false);
    if (!r.ok) assert.equal(r.code, "alloc-unsafe-syscall");
  }

  // 7. Unchecked mmap return passed directly to munmap without error branch (L1784) -> alloc-unchecked-return
  {
    const code: number[] = [];
    code.push(...emitMmapSetup(MAIN_VA, { len: 4096, prot: 3 }));
    code.push(...emitMunmapCall(MAIN_VA + code.length, "rax", 4096));
    code.push(0xc3);
    const r = verifyAllocLiveness(
      [...baseCatalogSpans(), { span_id: "main", kind: "authored", vaddr: MAIN_VA, file_offset: 0x1000, bytes: code }],
      X64,
    );
    assert.equal(r.ok, false);
    if (!r.ok) assert.equal(r.code, "alloc-unchecked-return");
  }
});
