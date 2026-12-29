/**
 * Targeted mutation-survivor regression tests for `src/verify/alloc-liveness.ts`
 * covering the 3 safety-check survivors identified during mutation auditing:
 *   1. `classifyCatalogSpan` (line ~235): disallowed memory/signal/thread syscall nr in a catalog span
 *   2. `computeNoMunmapSpans` (line ~821): cross-span `jmp` tail-call from a catalog callee to `munmap`
 *   3. `updateStackPtrTracking` (line ~1295): spilling `rsp` to a stack slot, reloading it, and aliasing stack slots
 */
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { test } from "node:test";

import { archById } from "../src/arch/descriptor.ts";
import {
  verifyAllocLiveness,
  type AllocLivenessSpan,
} from "../src/verify/alloc-liveness.ts";
import { parseHexWithMap } from "../src/verify/source-map.ts";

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
const HELPER_VA = 0x402300;
const MAIN_VA = 0x401000;

/**
 * Emits SysV x86-64 call to `catalog/sys/x86_64/mmap@0.0.0(0, 4096, 3, 0x22, -1, 0)` (4th arg in `ecx`),
 * checks return `< -4096`, and saves live allocation pointer in `rbx`.
 */
function emitMmapAndKeepInRbx(mainStart: number): number[] {
  const b: number[] = [];
  b.push(...hex("31ff")); // xor edi, edi (addr = 0)
  b.push(...hex("be 00100000")); // mov esi, 4096 (length)
  b.push(...hex("ba 03000000")); // mov edx, 3 (PROT_READ|PROT_WRITE)
  b.push(...hex("b9 22000000")); // mov ecx, 0x22 (MAP_PRIVATE|MAP_ANONYMOUS — SysV arg 4!)
  b.push(...hex("49c7c0 ffffffff")); // mov r8, -1 (fd)
  b.push(...hex("4531c9")); // xor r9d, r9d (offset = 0)
  const callVa = mainStart + b.length;
  b.push(0xe8, ...rel32(callVa, 5, MMAP_VA));
  b.push(...hex("483d 00f0ffff")); // cmp rax, -4096
  b.push(...hex("73 05")); // jae +5 -> fail_ret
  b.push(...hex("4889c3")); // mov rbx, rax (live alloc ptr!)
  b.push(...hex("eb 06")); // jmp +6 (past fail_ret)
  b.push(...hex("b8 01000000 c3")); // fail_ret: mov eax, 1; ret
  return b;
}

test("positive baseline: emitMmapAndKeepInRbx passes verifyAllocLiveness cleanly before testing survivors", () => {
  const b = emitMmapAndKeepInRbx(MAIN_VA);
  b.push(...hex("488b03")); // mov rax, [rbx] (valid live read)
  b.push(...hex("4889df")); // mov rdi, rbx
  b.push(...hex("be 00100000")); // mov esi, 4096
  const unmapVa = MAIN_VA + b.length;
  b.push(0xe8, ...rel32(unmapVa, 5, MUNMAP_VA));
  b.push(...hex("31c0 c3"));
  const res = verifyAllocLiveness(
    [
      {
        span_id: "catalog/sys/x86_64/mmap@0.0.0",
        kind: "catalog",
        vaddr: MMAP_VA,
        file_offset: 0x2000,
        bytes: loadCatalogHex("catalog/sys/x86_64/mmap@0.0.0/x86_64/code.hex"),
        role: "mmap",
      },
      {
        span_id: "catalog/sys/x86_64/munmap@0.0.0",
        kind: "catalog",
        vaddr: MUNMAP_VA,
        file_offset: 0x2100,
        bytes: loadCatalogHex("catalog/sys/x86_64/munmap@0.0.0/x86_64/code.hex"),
        role: "munmap",
      },
      {
        span_id: "main",
        kind: "authored",
        vaddr: MAIN_VA,
        file_offset: 0x1000,
        bytes: b,
        role: "none",
      },
    ],
    X64,
    [],
  );
  assert.equal(res.ok, true, res.ok ? "" : `${res.code}: ${res.message}`);
});

test("survivor 1 (line ~235): catalog span issuing disallowed mremap (nr 25) is refused fail-closed", () => {
  const badCatalog: AllocLivenessSpan = {
    span_id: "catalog/bad/mremap@0.0.0",
    kind: "catalog",
    vaddr: HELPER_VA,
    file_offset: 0x2300,
    bytes: hex("b8 19000000 0f05 c3"),
    role: "none",
  };
  const mainBytes = [...emitMmapAndKeepInRbx(MAIN_VA), ...hex("31c0 c3")];
  const res = verifyAllocLiveness(
    [
      {
        span_id: "catalog/sys/x86_64/mmap@0.0.0",
        kind: "catalog",
        vaddr: MMAP_VA,
        file_offset: 0x2000,
        bytes: loadCatalogHex("catalog/sys/x86_64/mmap@0.0.0/x86_64/code.hex"),
        role: "mmap",
      },
      {
        span_id: "catalog/sys/x86_64/munmap@0.0.0",
        kind: "catalog",
        vaddr: MUNMAP_VA,
        file_offset: 0x2100,
        bytes: loadCatalogHex("catalog/sys/x86_64/munmap@0.0.0/x86_64/code.hex"),
        role: "munmap",
      },
      badCatalog,
      {
        span_id: "main",
        kind: "authored",
        vaddr: MAIN_VA,
        file_offset: 0x1000,
        bytes: mainBytes,
        role: "none",
      },
    ],
    X64,
    [],
  );
  assert.equal(res.ok, false, "catalog span issuing disallowed syscall nr 25 (mremap) MUST fail closed");
  if (!res.ok) {
    assert.equal(res.code, "alloc-unsafe-syscall");
    assert.ok(res.message.includes("disallowed"), `unexpected refusal: ${res.code} ${res.message}`);
  }
});

test("survivor 2 (line ~821): catalog callee that tail-jumps (`jmp`) into munmap invalidates live allocations with alloc-use-after-free", () => {
  const tailJmpHelper: AllocLivenessSpan = {
    span_id: "catalog/helper/tail_unmap@0.0.0",
    kind: "catalog",
    vaddr: HELPER_VA,
    file_offset: 0x2300,
    bytes: [0xe9, ...rel32(HELPER_VA, 5, MUNMAP_VA)],
    role: "none",
  };
  const b = emitMmapAndKeepInRbx(MAIN_VA);
  b.push(...hex("31ff")); // xor edi, edi (do not escape rbx into rdi; test pure no_munmap invalidation!)
  b.push(...hex("be 00100000")); // mov esi, 4096
  const callHelperVa = MAIN_VA + b.length;
  b.push(0xe8, ...rel32(callHelperVa, 5, HELPER_VA));
  b.push(...hex("488b03")); // mov rax, [rbx]  <-- UAF because tail_unmap_helper is NOT no_munmap!
  b.push(...hex("c3"));

  const res = verifyAllocLiveness(
    [
      {
        span_id: "catalog/sys/x86_64/mmap@0.0.0",
        kind: "catalog",
        vaddr: MMAP_VA,
        file_offset: 0x2000,
        bytes: loadCatalogHex("catalog/sys/x86_64/mmap@0.0.0/x86_64/code.hex"),
        role: "mmap",
      },
      {
        span_id: "catalog/sys/x86_64/munmap@0.0.0",
        kind: "catalog",
        vaddr: MUNMAP_VA,
        file_offset: 0x2100,
        bytes: loadCatalogHex("catalog/sys/x86_64/munmap@0.0.0/x86_64/code.hex"),
        role: "munmap",
      },
      tailJmpHelper,
      {
        span_id: "main",
        kind: "authored",
        vaddr: MAIN_VA,
        file_offset: 0x1000,
        bytes: b,
        role: "none",
      },
    ],
    X64,
    [],
  );
  assert.equal(res.ok, false, "callee tail-jumping into munmap MUST NOT be treated as no_munmap");
  if (!res.ok) {
    assert.equal(res.code, "alloc-use-after-free", `expected alloc-use-after-free, got ${res.code}: ${res.message}`);
  }
});

test("survivor 3 (line ~1295): spilling rsp to a stack slot, reloading it into rcx, and writing through rcx invalidates aliased stack slots", () => {
  const b = emitMmapAndKeepInRbx(MAIN_VA);
  b.push(...hex("4883ec 20")); // sub rsp, 32
  b.push(...hex("48895c24 08")); // mov [rsp+8], rbx (spill alloc ptr)
  b.push(...hex("48896424 10")); // mov [rsp+16], rsp (spill stack ptr!)
  b.push(...hex("488b4c24 10")); // mov rcx, [rsp+16] (reload stack ptr!)
  b.push(...hex("48c741 08 00000000")); // mov qword [rcx+8], 0 (clobbers [rsp+8] via aliased stack ptr!)
  b.push(...hex("488b7c24 08")); // mov rdi, [rsp+8] (reloaded after alias clobber -> NOT proved alloc ptr!)
  b.push(...hex("be 00100000")); // mov esi, 4096
  const unmapVa = MAIN_VA + b.length;
  b.push(0xe8, ...rel32(unmapVa, 5, MUNMAP_VA));
  b.push(...hex("4883c4 20 c3"));

  const res = verifyAllocLiveness(
    [
      {
        span_id: "catalog/sys/x86_64/mmap@0.0.0",
        kind: "catalog",
        vaddr: MMAP_VA,
        file_offset: 0x2000,
        bytes: loadCatalogHex("catalog/sys/x86_64/mmap@0.0.0/x86_64/code.hex"),
        role: "mmap",
      },
      {
        span_id: "catalog/sys/x86_64/munmap@0.0.0",
        kind: "catalog",
        vaddr: MUNMAP_VA,
        file_offset: 0x2100,
        bytes: loadCatalogHex("catalog/sys/x86_64/munmap@0.0.0/x86_64/code.hex"),
        role: "munmap",
      },
      {
        span_id: "main",
        kind: "authored",
        vaddr: MAIN_VA,
        file_offset: 0x1000,
        bytes: b,
        role: "none",
      },
    ],
    X64,
    [],
  );
  assert.equal(res.ok, false, "writing through a spilled+reloaded rsp alias MUST invalidate spilled alloc pointer slots");
  if (!res.ok) {
    assert.notEqual(res.code, "alloc-flags-unsupported", `must not fail early on mmap flags: ${res.code}: ${res.message}`);
  }
});
