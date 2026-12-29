import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join, resolve } from "node:path";

import { parseJson } from "../src/catalog/json.ts";
import { validateContract, type RoutineContract } from "../src/catalog/schema.ts";
import { verifyLeaf } from "../src/verify/index.ts";
import { verifyLeafIr } from "../src/verify/shadow-ir.ts";
import { profileById } from "../src/verify/isa-profile.ts";
import { arm64ProfileById } from "../src/verify/isa-arm64.ts";
import type { CallContext, CallTarget } from "../src/verify/calls.ts";
import { DEFAULT_LIMITS, runGuest } from "../src/host/guest-exec.ts";
import { readCatalogContract } from "./harness.ts";

const ROOT = resolve(import.meta.dirname, "..");

function loadCatalogContract(relDir: string): RoutineContract {
  const raw = parseJson(JSON.stringify(readCatalogContract(join(ROOT, relDir))));
  if (!raw.ok) throw new Error(`${relDir}: invalid contract JSON: ${raw.message}`);
  const v = validateContract(raw.value);
  if (!v.ok) throw new Error(`${relDir}: invalid contract schema: ${v.errors[0]?.message ?? "unknown"}`);
  return v.value;
}

function x64Call(fromOff: number, targetOff: number): number[] {
  const rel = (targetOff - (fromOff + 5)) | 0;
  return [0xe8, rel & 0xff, (rel >>> 8) & 0xff, (rel >>> 16) & 0xff, (rel >>> 24) & 0xff];
}

function armBl(fromOff: number, targetOff: number): number[] {
  const imm26 = ((targetOff - fromOff) >> 2) & 0x03ffffff;
  const word = (0x94000000 | imm26) >>> 0;
  return [word & 0xff, (word >>> 8) & 0xff, (word >>> 16) & 0xff, (word >>> 24) & 0xff];
}

function wordsToBytes(words: readonly number[]): number[] {
  const out: number[] = [];
  for (let i = 0; i < words.length; i++) {
    const w = words[i]! >>> 0;
    out.push(w & 0xff, (w >>> 8) & 0xff, (w >>> 16) & 0xff, (w >>> 24) & 0xff);
  }
  return out;
}

function makeLogpipeCallerContract(target: "linux-x86_64" | "linux-aarch64", isaProfile: string): RoutineContract {
  const isX64 = target === "linux-x86_64";
  return {
    schema: "zerolang-contract-v1",
    id: "test/logpipe_worker",
    version: "0.0.0",
    target,
    isa_profile: isaProfile,
    verification_mode: "self_verified",
    code_sha256: "sha256:" + "0".repeat(64),
    code_bytes: 128,
    rodata: null,
    allowed_entry_offsets: [0],
    abi: {
      params: [
        {
          reg: isX64 ? "rdi" : "x0",
          name: "ring",
          kind: "ptr",
          access: "readwrite",
          regions: ["arena"],
          span_bytes: { op: "const", value: 64 },
          align: 64,
          nullable: false,
        },
        {
          reg: isX64 ? "rsi" : "x1",
          name: "path",
          kind: "ptr",
          access: "read",
          regions: ["buf"],
          span_bytes: { op: "const", value: 4096 },
          align: 8,
          nullable: false,
        },
      ],
      returns: [],
      clobbers: isX64
        ? ["rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11", "flags"]
        : ["x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7", "x8", "x9", "x10", "x11", "x12", "x13", "x14", "x15", "x16", "x17", "flags"],
      preserves: isX64
        ? ["rbx", "rbp", "r12", "r13", "r14", "r15"]
        : ["x19", "x20", "x21", "x22", "x23", "x24", "x25", "x26", "x27", "x28", "x29"],
      stack_bytes: 256,
      stack_align: 16,
    },
    memory: {
      side_effect_class: "syscall:clone",
      disjoint_pairs: [],
      writes_only_declared_params: true,
    },
    termination: {
      kind: "straight_line",
      max_iterations: null,
    },
  };
}

function makeVerifiedWorkerTarget(target: "linux-x86_64" | "linux-aarch64", entryVa: number): CallTarget {
  const isX64 = target === "linux-x86_64";
  return {
    rangeId: "verified_worker",
    entryVa,
    allowedOffsets: [0],
    contract: {
      schema: "zerolang-contract-v1",
      id: "test/verified_worker",
      version: "0.0.0",
      target,
      isa_profile: isX64 ? "zerolang-catalog-v1" : "zerolang-leaf-arm64-v1",
      verification_mode: "self_verified",
      code_sha256: "sha256:" + "1".repeat(64),
      code_bytes: 16,
      rodata: null,
      allowed_entry_offsets: [0],
      abi: {
        params: [{ reg: isX64 ? "rdi" : "x0", name: "arg", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_u64" }],
        returns: [],
        clobbers: isX64 ? ["rax", "flags"] : ["x0", "flags"],
        preserves: isX64 ? ["rbx", "rbp", "rsp", "r12", "r13", "r14", "r15"] : ["x19", "x20", "x21", "x22", "x23", "x24", "x25", "x26", "x27", "x28", "x29", "x30", "sp"],
        stack_bytes: 0,
        stack_align: isX64 ? 8 : 16,
      },
      memory: { side_effect_class: "pure", disjoint_pairs: [], writes_only_declared_params: true },
      termination: { kind: "straight_line", max_iterations: null },
    },
    callees: [],
  };
}

test("x86-64 logpipe-style routine combines +atomic (lock xadd/cmpxchg/pause), +io (openat/close), +mmap (mmap/munmap), and +threads (spawn_worker/futex_wake) with least-privilege negative checks", () => {
  const BASE_VA = 0x10000;
  const targets: CallTarget[] = [
    { rangeId: "openat", entryVa: BASE_VA + 0x200, allowedOffsets: [0], contract: loadCatalogContract("catalog/sys/openat@0.0.0/x86_64"), callees: [] },
    { rangeId: "close", entryVa: BASE_VA + 0x400, allowedOffsets: [0], contract: loadCatalogContract("catalog/sys/close@0.0.0/x86_64"), callees: [] },
    { rangeId: "mmap", entryVa: BASE_VA + 0x600, allowedOffsets: [0], contract: loadCatalogContract("catalog/sys/mmap@0.0.0/x86_64"), callees: [] },
    { rangeId: "munmap", entryVa: BASE_VA + 0x800, allowedOffsets: [0], contract: loadCatalogContract("catalog/sys/munmap@0.0.0/x86_64"), callees: [] },
    { rangeId: "spawn_worker", entryVa: BASE_VA + 0xa00, allowedOffsets: [0], contract: loadCatalogContract("catalog/sys/spawn_worker@0.0.0/x86_64"), callees: [] },
    { rangeId: "futex_wake", entryVa: BASE_VA + 0xc00, allowedOffsets: [0], contract: loadCatalogContract("catalog/sys/futex_wake@0.0.0/x86_64"), callees: [] },
    makeVerifiedWorkerTarget("linux-x86_64", 0x1000),
  ];
  const callCtx: CallContext = { callerRangeId: "logpipe", callerVa: BASE_VA, targets };

  // Save callee-saved rbx (ring) and r12 (path), keep rsp 16-byte aligned (push rbx; push r12; sub rsp, 8):
  const code: number[] = [
    0x53,                   // push rbx
    0x41, 0x54,             // push r12
    0x48, 0x83, 0xec, 0x08, // sub rsp, 8
    0x48, 0x89, 0xfb,       // mov rbx, rdi (ring: arena align 64, span 64)
    0x49, 0x89, 0xf4,       // mov r12, rsi (path: buf align 8, span 16)

    // 1. +atomic: lock xadd dword [rbx], eax; lock cmpxchg dword [rbx], ecx; pause
    0xb8, 0x01, 0x00, 0x00, 0x00, // mov eax, 1
    0xf0, 0x0f, 0xc1, 0x03,       // lock xadd dword ptr [rbx], eax
    0x31, 0xc0,                   // xor eax, eax
    0xb9, 0x02, 0x00, 0x00, 0x00, // mov ecx, 2
    0xf0, 0x0f, 0xb1, 0x0b,       // lock cmpxchg dword ptr [rbx], ecx
    0xf3, 0x90,                   // pause

    // 2. +io: openat(AT_FDCWD=-100, path, 0, 0) + close(3)
    0x48, 0xc7, 0xc7, 0x9c, 0xff, 0xff, 0xff, // mov rdi, -100
    0x4c, 0x89, 0xe6,                         // mov rsi, r12
    0x31, 0xd2,                               // xor edx, edx
    0x31, 0xc9,                               // xor ecx, ecx
  ];
  code.push(...x64Call(code.length, 0x200)); // openat
  code.push(0xbf, 0x03, 0x00, 0x00, 0x00); // mov edi, 3
  code.push(...x64Call(code.length, 0x400)); // close

  // 3. +mmap: mmap(0, 4096, PROT_READ|PROT_WRITE=3, MAP_PRIVATE|MAP_ANON=0x22, fd=-1, 0) + munmap(ring, 64)
  code.push(
    0x31, 0xff,                               // xor edi, edi
    0xbe, 0x00, 0x10, 0x00, 0x00,             // mov esi, 4096
    0xba, 0x03, 0x00, 0x00, 0x00,             // mov edx, 3
    0xb9, 0x22, 0x00, 0x00, 0x00,             // mov ecx, 0x22
    0x49, 0xc7, 0xc0, 0xff, 0xff, 0xff, 0xff, // mov r8, -1
    0x45, 0x31, 0xc9,                         // xor r9d, r9d
  );
  code.push(...x64Call(code.length, 0x600)); // mmap
  code.push(
    0x48, 0x89, 0xdf,             // mov rdi, rbx (ring: arena align 64, span 64)
    0xbe, 0x40, 0x00, 0x00, 0x00, // mov esi, 64
  );
  code.push(...x64Call(code.length, 0x800)); // munmap

  // 4. +threads: spawn_worker(0x1000, 0, 65536) + futex_wake(ring, 1)
  code.push(
    0xbf, 0x00, 0x10, 0x00, 0x00, // mov edi, 4096
    0x31, 0xf6,                   // xor esi, esi
    0xba, 0x00, 0x00, 0x01, 0x00, // mov edx, 65536
  );
  code.push(...x64Call(code.length, 0xa00)); // spawn_worker
  code.push(
    0x48, 0x89, 0xdf,             // mov rdi, rbx (ring: arena align 64 >= 4, span 64 >= 4)
    0xbe, 0x01, 0x00, 0x00, 0x00, // mov esi, 1
  );
  code.push(...x64Call(code.length, 0xc00)); // futex_wake

  // Epilogue:
  code.push(
    0x48, 0x83, 0xc4, 0x08, // add rsp, 8
    0x41, 0x5c,             // pop r12
    0x5b,                   // pop rbx
    0xc3,                   // ret
  );

  const fullProfileId = "zerolang-func-v3+atomic+io+mmap+threads";
  const fullProf = profileById(fullProfileId)!;
  const contract = makeLogpipeCallerContract("linux-x86_64", fullProfileId);

  const ok = verifyLeaf(code, fullProf, callCtx, contract);
  assert.equal(ok.ok, true, ok.ok ? "" : ok.message);
  const okIr = verifyLeafIr(code, fullProf, callCtx, contract);
  assert.equal(okIr.ok, true, okIr.ok ? "" : okIr.message);

  // Least-privilege negative matrix: dropping ANY ONE feature MUST fail closed!
  const missingOne: readonly { readonly prof: string; readonly expectedCode: string }[] = [
    { prof: "zerolang-func-v3+io+mmap+threads", expectedCode: "opcode-not-allowed" },     // missing +atomic
    { prof: "zerolang-func-v3+atomic+mmap+threads", expectedCode: "capability-denied" },  // missing +io
    { prof: "zerolang-func-v3+atomic+io+threads", expectedCode: "capability-denied" },    // missing +mmap
    { prof: "zerolang-func-v3+atomic+io+mmap", expectedCode: "capability-denied" },       // missing +threads
  ];
  for (const neg of missingOne) {
    const r = verifyLeaf(code, profileById(neg.prof)!, callCtx, makeLogpipeCallerContract("linux-x86_64", neg.prof));
    assert.equal(r.ok, false, `must fail under ${neg.prof}`);
    if (!r.ok) assert.equal(r.code, neg.expectedCode, `${neg.prof}: expected ${neg.expectedCode}, got ${r.code}`);
  }
});

test("AArch64 logpipe-style routine combines +atomic+lse, +io, +mmap, and +threads with IR parity and least-privilege refusal", () => {
  const BASE_VA = 0x10000;
  const targets: CallTarget[] = [
    { rangeId: "openat", entryVa: BASE_VA + 0x200, allowedOffsets: [0], contract: loadCatalogContract("catalog/sys/openat@0.0.0/arm64"), callees: [] },
    { rangeId: "mmap", entryVa: BASE_VA + 0x400, allowedOffsets: [0], contract: loadCatalogContract("catalog/sys/mmap@0.0.0/arm64"), callees: [] },
    { rangeId: "spawn_worker", entryVa: BASE_VA + 0x600, allowedOffsets: [0], contract: loadCatalogContract("catalog/sys/spawn_worker@0.0.0/arm64"), callees: [] },
    { rangeId: "futex_wake", entryVa: BASE_VA + 0x800, allowedOffsets: [0], contract: loadCatalogContract("catalog/sys/futex_wake@0.0.0/arm64"), callees: [] },
    makeVerifiedWorkerTarget("linux-aarch64", 0x1000),
  ];
  const callCtx: CallContext = { callerRangeId: "logpipe-arm64", callerVa: BASE_VA, targets };

  // 1. +atomic+lse on ring (x0: arena align 64, span 64) before spilling callee-saved regs:
  //    ldaddal x2, x3, [x0]; dmb ish; yield
  //    Then prologue: sub sp, sp, #32; stp x19, x20, [sp]; str x30, [sp, #16]; mov x19, x0; mov x20, x1
  const code: number[] = wordsToBytes([
    0xd2800022, // movz x2, #1
    0xf8e20003, // ldaddal x2, x3, [x0]
    0xd5033bbf, // dmb ish
    0xd503203f, // yield
    0xd10083ff, // sub sp, sp, #32
    0xa90053f3, // stp x19, x20, [sp]
    0xf9000bfe, // str x30, [sp, #16]
    0xaa0003f3, // mov x19, x0 (ring: arena align 64, span 64)
    0xaa0103f4, // mov x20, x1 (path: buf align 8, span 16)
    // 2. +io: openat(AT_FDCWD=-100, path, 0, 0): movn x0, #99 (0x92800c60)
    0x92800c60, // movn x0, #99 (-100)
    0xaa1403e1, // mov x1, x20
    0xd2800002, // movz x2, #0
    0xd2800003, // movz x3, #0
  ]);
  code.push(...armBl(code.length, 0x200)); // openat

  // 3. +mmap: mmap(0, 4096, 3, 0x22, -1, 0)
  code.push(...wordsToBytes([
    0xd2800000, // movz x0, #0
    0xd2820001, // movz x1, #0x1000
    0xd2800062, // movz x2, #3
    0xd2800443, // movz x3, #0x22
    0x92800004, // movn x4, #0 (-1)
    0xd2800005, // movz x5, #0
  ]));
  code.push(...armBl(code.length, 0x400)); // mmap

  // 4. +threads: spawn_worker(0x1000, 0, 65536) + futex_wake(ring, 1)
  code.push(...wordsToBytes([
    0xd2820000, // movz x0, #0x1000
    0xd2800001, // movz x1, #0
    0xd2a00022, // movz x2, #1, lsl #16 (65536)
  ]));
  code.push(...armBl(code.length, 0x600)); // spawn_worker
  code.push(...wordsToBytes([
    0xaa1303e0, // mov x0, x19
    0xd2800021, // movz x1, #1
  ]));
  code.push(...armBl(code.length, 0x800)); // futex_wake

  // Epilogue: ldr x30, [sp, #16]; ldp x19, x20, [sp]; add sp, sp, #32; ret
  code.push(...wordsToBytes([
    0xf9400bfe, // ldr x30, [sp, #16]
    0xa94053f3, // ldp x19, x20, [sp]
    0x910083ff, // add sp, sp, #32
    0xd65f03c0, // ret
  ]));

  const fullArmId = "zerolang-func-arm64-v2+atomic+io+lse+mmap+threads";
  const fullArmProf = arm64ProfileById(fullArmId)!;
  const armContract = makeLogpipeCallerContract("linux-aarch64", fullArmId);

  const ok = verifyLeaf(code, fullArmProf, callCtx, armContract);
  assert.equal(ok.ok, true, ok.ok ? "" : ok.message);
  const okIr = verifyLeafIr(code, fullArmProf, callCtx, armContract);
  assert.equal(okIr.ok, true, okIr.ok ? "" : okIr.message);

  // Least-privilege negative matrix: dropping +lse, +io, +mmap, or +threads MUST fail closed!
  for (const [profId, expectedCode] of [
    ["zerolang-func-arm64-v2+atomic+io+mmap+threads", "opcode-not-allowed"], // missing +lse
    ["zerolang-func-arm64-v2+atomic+lse+mmap+threads", "capability-denied"], // missing +io
    ["zerolang-func-arm64-v2+atomic+io+lse+threads", "capability-denied"],   // missing +mmap
    ["zerolang-func-arm64-v2+atomic+io+lse+mmap", "capability-denied"],      // missing +threads
  ] as const) {
    const r = verifyLeaf(code, arm64ProfileById(profId)!, callCtx, makeLogpipeCallerContract("linux-aarch64", profId));
    assert.equal(r.ok, false, `AArch64 must fail under ${profId}`);
    if (!r.ok) assert.equal(r.code, expectedCode, `${profId}: expected ${expectedCode}, got ${r.code}`);
  }
});

test("live Linux x86-64 hardware execution via runGuest proves verified +atomic lock xadd + lock cmpxchg + pause returns exact 42", () => {
  if (process.platform !== "linux" || process.arch !== "x64") return;
  // sub rsp, 24 (rsp 16-byte aligned); mov qword [rsp], 10; mov eax, 5;
  // lock xadd qword [rsp], rax (-> [rsp]=15, rax=10);
  // mov eax, 15; mov ecx, 42; lock cmpxchg qword [rsp], rcx (-> [rsp]=42);
  // pause; mov rax, [rsp]; add rsp, 24; ret
  const atomicExec: number[] = [
    0x48, 0x83, 0xec, 0x18,                         // sub rsp, 24
    0x48, 0xc7, 0x04, 0x24, 0x0a, 0x00, 0x00, 0x00, // mov qword ptr [rsp], 10
    0xb8, 0x05, 0x00, 0x00, 0x00,                   // mov eax, 5
    0xf0, 0x48, 0x0f, 0xc1, 0x04, 0x24,             // lock xadd qword ptr [rsp], rax
    0xb8, 0x0f, 0x00, 0x00, 0x00,                   // mov eax, 15
    0xb9, 0x2a, 0x00, 0x00, 0x00,                   // mov ecx, 42
    0xf0, 0x48, 0x0f, 0xb1, 0x0c, 0x24,             // lock cmpxchg qword ptr [rsp], rcx
    0xf3, 0x90,                                     // pause
    0x48, 0x8b, 0x04, 0x24,                         // mov rax, qword ptr [rsp]
    0x48, 0x83, 0xc4, 0x18,                         // add rsp, 24
    0xc3,                                           // ret
  ];
  const prof = profileById("zerolang-func-v3+atomic")!;
  const v = verifyLeaf(atomicExec, prof);
  assert.equal(v.ok, true, v.ok ? "" : v.message);
  const vIr = verifyLeafIr(atomicExec, prof);
  assert.equal(vIr.ok, true, vIr.ok ? "" : vIr.message);

  const run = runGuest({
    code: Uint8Array.from(atomicExec),
    stdin: new Uint8Array([]),
    targetArch: "linux-x86_64",
    profileId: "zerolang-func-v3+atomic",
    limits: DEFAULT_LIMITS,
    trace: false,
    maxSteps: 0,
    requireNamespaces: false,
    unverified: false,
    breakOffsets: [],
    watchpoints: [],
  });
  if (run.error !== "guest-exec-missing") {
    assert.equal(run.error, "", `runGuest failed: ${run.error}`);
    assert.equal(run.run.ok, true);
    assert.equal(run.run.resultDec, "42", "lock xadd (10+5=15) then lock cmpxchg (15->42) must return 42 on live x86-64 CPU");
  }
});
