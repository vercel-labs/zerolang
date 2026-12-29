/**
 * Step 1 verifier soundness tests: fail closed across arena, 32-bit math,
 * division/affine-cap, loop-counter, pointer-join, and wasm32 prover rules.
 *
 * Every test constructs a concrete routine that violates memory safety,
 * return postconditions, termination, or proof soundness and asserts that
 * the verifier/prover refuses it fail-closed.
 */
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { test } from "node:test";

import { parseJson } from "../src/catalog/json.ts";
import { validateContract, type RoutineContract } from "../src/catalog/schema.ts";
import { verifyContractBytes } from "../src/catalog/verify.ts";
import { parseProofHints } from "../src/experimental/prove/hints.ts";
import { parseAndValidateSpec } from "../src/experimental/prove/schema.ts";
import { emitWasm32ProofVcs } from "../src/experimental/prove/smt-wasm32.ts";
import { readCatalogContract } from "./harness.ts";

const ROOT = resolve(".");

function withDigest(contract: RoutineContract, code: readonly number[]): RoutineContract {
  return {
    ...contract,
    code_bytes: code.length,
    code_sha256: "sha256:" + createHash("sha256").update(Buffer.from(code)).digest("hex"),
  };
}

function makeContract(
  code: readonly number[],
  params: readonly Record<string, unknown>[],
  returns: readonly Record<string, unknown>[],
  opts: {
    termination?: "straight_line" | "bounded_loop" | "nested_bounded_loop";
    stackBytes?: number;
    clobbers?: readonly string[];
    preserves?: readonly string[];
    sideEffect?: "pure" | "mem_write";
  } = {},
): RoutineContract {
  const termKind = opts.termination ?? "straight_line";
  const termination =
    termKind === "straight_line"
      ? { kind: "straight_line" }
      : { kind: termKind, max_iterations: { op: "const", value: 64 } };
  const raw = {
    schema: "zerolang-contract-v1",
    id: "test/soundness_step1",
    version: "0.0.0",
    target: "linux-x86_64",
    isa_profile: "zerolang-leaf-v1",
    verification_mode: "self_verified",
    code_sha256: "sha256:" + createHash("sha256").update(Buffer.from(code)).digest("hex"),
    code_bytes: code.length,
    rodata: null,
    allowed_entry_offsets: [0],
    abi: {
      params,
      returns,
      clobbers: opts.clobbers ?? ["rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11", "flags"],
      preserves: opts.preserves ?? ["rbx", "rbp", "rsp", "r12", "r13", "r14", "r15"],
      stack_bytes: opts.stackBytes ?? 0,
      stack_align: 8,
    },
    memory: {
      side_effect_class: opts.sideEffect ?? "mem_write",
      disjoint_pairs: [],
      writes_only_declared_params: true,
    },
    termination,
  };
  const parsed = parseJson(JSON.stringify(raw));
  assert.equal(parsed.ok, true);
  const val = validateContract(parsed.value);
  assert.equal(val.ok, true, val.ok ? "" : JSON.stringify(val.errors));
  return val.value;
}

function loadArenaAllocContract(): RoutineContract {
  const raw = JSON.stringify(readCatalogContract(join(ROOT, "catalog/arena/alloc@0.0.0/x86_64")));
  const parsed = parseJson(raw);
  assert.equal(parsed.ok, true);
  const val = validateContract(parsed.value);
  assert.equal(val.ok, true);
  return val.value;
}

const zeroReturn = [{ reg: "rax", name: "out", kind: "int", width: 64, signed: false, min: 0, max: 0 }];

function bufParam(bytes: number, reg: string = "rdi"): Record<string, unknown> {
  return {
    reg,
    name: "buf",
    kind: "ptr",
    access: "write",
    regions: ["scratch"],
    span_bytes: { op: "const", value: bytes },
    align: 1,
    nullable: false,
  };
}

function intParam(reg: string, name: string, min: number, max: number | string): Record<string, unknown> {
  return { reg, name, kind: "int", width: 64, signed: false, min, max };
}

function uleb(n: number): number[] {
  const out: number[] = [];
  let v = n >>> 0;
  do {
    let b = v & 0x7f;
    v >>>= 7;
    if (v !== 0) b |= 0x80;
    out.push(b);
  } while (v !== 0);
  return out;
}

function sleb64(n: bigint): number[] {
  const out: number[] = [];
  let v = n;
  while (true) {
    const b = Number(v & 0x7fn);
    v >>= 7n;
    const done = (v === 0n && (b & 0x40) === 0) || (v === -1n && (b & 0x40) !== 0);
    out.push(done ? b : b | 0x80);
    if (done) break;
  }
  return out;
}

function section(id: number, payload: readonly number[]): number[] {
  return [id, ...uleb(payload.length), ...payload];
}

function buildSingleFuncWasm(
  paramTypes: readonly number[],
  resultTypes: readonly number[],
  localDecls: readonly { count: number; type: number }[],
  bodyInsns: readonly number[],
  exportName: string = "f",
): number[] {
  const typePayload = [1, 0x60, ...uleb(paramTypes.length), ...paramTypes, ...uleb(resultTypes.length), ...resultTypes];
  const funcPayload = [1, 0];
  const memPayload = [1, 0x00, 1]; // 1 page linear memory
  const nameBytes = Array.from(Buffer.from(exportName, "utf8"));
  const exportPayload = [1, ...uleb(nameBytes.length), ...nameBytes, 0x00, 0];
  const localsBytes: number[] = [...uleb(localDecls.length)];
  for (const ld of localDecls) {
    localsBytes.push(...uleb(ld.count), ld.type);
  }
  const funcBody = [...localsBytes, ...bodyInsns, 0x0b];
  const codePayload = [1, ...uleb(funcBody.length), ...funcBody];
  return [
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    ...section(1, typePayload),
    ...section(3, funcPayload),
    ...section(5, memPayload),
    ...section(7, exportPayload),
    ...section(10, codePayload),
  ];
}

test("step1 1a (arena): pop rbx clobbering pow2 alignment register fails closed", () => {
  const baseArena = loadArenaAllocContract();
  const popArenaCode = [
    0x53,                         // 00: push rbx             (save callee-saved rbx)
    0x48, 0x85, 0xd2,             // 01: test rdx, rdx
    0x74, 0x3b,                   // 04: je fail (+0x3b -> 0x41)
    0x48, 0x89, 0xd3,             // 06: mov rbx, rdx         (rbx = align >= 1)
    0x53,                         // 09: push rbx             (save align on stack)
    0xbb, 0x03, 0x00, 0x00, 0x00, // 0a: mov ebx, 3
    0x48, 0x8d, 0x4b, 0xff,       // 0f: lea rcx, [rbx-1]     (rcx = 2, cand:rbx)
    0x5b,                         // 13: pop rbx              (restores rbx, must kill cand:rbx!)
    0x48, 0x85, 0xd9,             // 14: test rcx, rbx        (2 & 1 == 0!)
    0x75, 0x28,                   // 17: jne fail (+0x28 -> 0x41)
    0x48, 0x8b, 0x47, 0x08,       // 19: mov rax, [rdi+8]
    0x48, 0x85, 0xc0,             // 1d: test rax, rax
    0x74, 0x1f,                   // 20: je fail (+0x1f -> 0x41)
    0x48, 0x01, 0xc8,             // 22: add rax, rcx
    0x72, 0x1a,                   // 25: jb fail (+0x1a -> 0x41)
    0x48, 0xf7, 0xd1,             // 27: not rcx
    0x48, 0x21, 0xc8,             // 2a: and rax, rcx
    0x49, 0x89, 0xc0,             // 2d: mov r8, rax
    0x49, 0x01, 0xf0,             // 30: add r8, rsi
    0x72, 0x0c,                   // 33: jb fail (+0x0c -> 0x41)
    0x4c, 0x3b, 0x47, 0x10,       // 35: cmp r8, [rdi+16]
    0x77, 0x06,                   // 39: ja fail (+0x06 -> 0x41)
    0x4c, 0x89, 0x47, 0x08,       // 3b: mov [rdi+8], r8
    0x5b,                         // 3f: pop rbx
    0xc3,                         // 40: ret
    0x31, 0xc0,                   // 41: fail: xor eax, eax
    0x5b,                         // 43: pop rbx
    0xc3,                         // 44: ret
  ];
  const popArenaContract: RoutineContract = withDigest(
    {
      ...baseArena,
      abi: {
        ...baseArena.abi,
        stack_bytes: 16,
      },
    },
    popArenaCode,
  );
  const res = verifyContractBytes(popArenaContract, popArenaCode);
  assert.equal(res.ok, false, `pop rbx must invalidate cand:rbx before testPow2 (got ${res.code})`);
});

test("step1 1b (arena): lea on arena cursor drops arenaAlignMask and arenaCursorId", () => {
  const baseArena = loadArenaAllocContract();
  const leaArenaCode = [
    0x48, 0x85, 0xd2,             // 00: test rdx, rdx
    0x74, 0x38,                   // 03: je fail (+0x38 -> 0x3d)
    0x48, 0x8d, 0x4a, 0xff,       // 05: lea rcx, [rdx-1]
    0x48, 0x85, 0xd1,             // 09: test rcx, rdx
    0x75, 0x2f,                   // 0c: jne fail (+0x2f -> 0x3d)
    0x48, 0x8b, 0x47, 0x08,       // 0e: mov rax, [rdi+8]
    0x48, 0x85, 0xc0,             // 12: test rax, rax
    0x74, 0x26,                   // 15: je fail (+0x26 -> 0x3d)
    0x48, 0x01, 0xc8,             // 17: add rax, rcx
    0x72, 0x21,                   // 1a: jb fail (+0x21 -> 0x3d)
    0x48, 0x8d, 0x40, 0xf0,       // 1c: lea rax, [rax-16]
    0x48, 0xf7, 0xd1,             // 20: not rcx
    0x48, 0x21, 0xc8,             // 23: and rax, rcx
    0x48, 0x8d, 0x40, 0x10,       // 26: lea rax, [rax+16]
    0x49, 0x89, 0xc0,             // 2a: mov r8, rax
    0x49, 0x01, 0xf0,             // 2d: add r8, rsi
    0x72, 0x0b,                   // 30: jb fail (+0x0b -> 0x3d)
    0x4c, 0x3b, 0x47, 0x10,       // 32: cmp r8, [rdi+16]
    0x77, 0x05,                   // 36: ja fail (+0x05 -> 0x3d)
    0x4c, 0x89, 0x47, 0x08,       // 38: mov [rdi+8], r8
    0xc3,                         // 3c: ret
    0x31, 0xc0, 0xc3,             // 3d: fail: xor eax, eax; ret
  ];
  const res = verifyContractBytes(withDigest(baseArena, leaArenaCode), leaArenaCode);
  assert.equal(res.ok, false, "lea on arena cursor must drop arenaAlignMask and arenaCursorId");
});

test("step1 1c (pop): pop invalidates affineCaps mentioning popped register", () => {
  const popCapCode = [
    0x53,                         // 00: push rbx             (save callee-saved rbx)
    0xb9, 0x04, 0x00, 0x00, 0x00, // 01: mov ecx, 4
    0xbb, 0x64, 0x00, 0x00, 0x00, // 06: mov ebx, 100
    0x53,                         // 0b: push rbx             (save 100)
    0x31, 0xdb,                   // 0c: xor ebx, ebx         (seeds linear cap 4*rbx + rcx <= 4)
    0x5b,                         // 0e: pop rbx              (restores rbx=100; must drop linear cap!)
    0xc6, 0x04, 0x1f, 0x00,       // 0f: mov byte [rdi+rbx], 0 (OOB write at rdi+100!)
    0x5b,                         // 13: pop rbx
    0x31, 0xc0, 0xc3,             // 14: xor eax, eax; ret
  ];
  const res = verifyContractBytes(makeContract(popCapCode, [bufParam(2)], zeroReturn, { stackBytes: 16 }), popCapCode);
  assert.equal(res.ok, false, "pop must invalidate affineCaps mentioning the popped register");
  assert.equal(res.code, "illegal-memory-access");
});

test("step1 2a (32-bit math): shr esi, 1 on negative interval fails closed", () => {
  const code = [
    0x48, 0x83, 0xee, 0x01,       // 00: sub rsi, 1           (int(-1, 2); hardware 0xffffffffffffffff when rsi=0)
    0xd1, 0xee,                   // 04: shr esi, 1           (hardware 0x7fffffff!)
    0xc6, 0x04, 0x37, 0x00,       // 06: mov byte [rdi+rsi], 0 (2 GiB OOB write!)
    0x31, 0xc0, 0xc3,             // 0a: xor eax, eax; ret
  ];
  const res = verifyContractBytes(makeContract(code, [bufParam(2), intParam("rsi", "n", 0, 3)], zeroReturn), code);
  assert.equal(res.ok, false, "shr esi, 1 on negative interval must fail closed");
  assert.equal(res.code, "illegal-memory-access");
});

test("step1 2b (64-bit math): shr rsi, 1 on negative interval fails closed", () => {
  const code = [
    0x48, 0x83, 0xee, 0x01,       // 00: sub rsi, 1
    0x48, 0xd1, 0xee,             // 04: shr rsi, 1
    0xc6, 0x04, 0x37, 0x00,       // 07: mov byte [rdi+rsi], 0
    0x31, 0xc0, 0xc3,             // 0b: xor eax, eax; ret
  ];
  const res = verifyContractBytes(makeContract(code, [bufParam(2), intParam("rsi", "n", 0, 3)], zeroReturn), code);
  assert.equal(res.ok, false, "shr rsi, 1 on negative interval must fail closed");
  assert.equal(res.code, "illegal-memory-access");
});

test("step1 2c (64-bit math): and rsi, -4 on negative interval fails closed", () => {
  const code = [
    0x48, 0x83, 0xee, 0x01,       // 00: sub rsi, 1
    0x48, 0x83, 0xe6, 0xfc,       // 04: and rsi, -4
    0xc6, 0x04, 0x37, 0x00,       // 08: mov byte [rdi+rsi], 0
    0x31, 0xc0, 0xc3,             // 0c: xor eax, eax; ret
  ];
  const res = verifyContractBytes(makeContract(code, [bufParam(3), intParam("rsi", "n", 0, 3)], zeroReturn), code);
  assert.equal(res.ok, false, "and rsi, -4 on negative interval must fail closed");
  assert.equal(res.code, "illegal-memory-access");
});

test("step1 2d (sub-register math): movzx rsi, sil on negative interval fails closed", () => {
  const code = [
    0x48, 0x83, 0xee, 0x01,       // 00: sub rsi, 1
    0x48, 0x0f, 0xb6, 0xf6,       // 04: movzx rsi, sil       (hardware 255!)
    0x48, 0x85, 0xf6,             // 08: test rsi, rsi
    0x78, 0x04,                   // 0b: js done (+4 -> 0x11)
    0xc6, 0x04, 0x37, 0x00,       // 0d: mov byte [rdi+rsi], 0 (OOB write at rdi+255!)
    0x31, 0xc0, 0xc3,             // 11: done: xor eax, eax; ret
  ];
  const res = verifyContractBytes(makeContract(code, [bufParam(3), intParam("rsi", "n", 0, 3)], zeroReturn), code);
  assert.equal(res.ok, false, "movzx rsi, sil on negative interval must fail closed");
  assert.equal(res.code, "illegal-memory-access");
});

test("step1 2e (32-bit math): sub eax, 0x80000001; jns signed wrap fails closed", () => {
  const code = [
    0x31, 0xc0,                         // 00: xor eax, eax
    0x2d, 0x01, 0x00, 0x00, 0x80,       // 02: sub eax, 0x80000001 (hardware eax = 0x7fffffff, SF=0!)
    0x79, 0x02,                         // 07: jns ok (+2 -> 0x0b)
    0x31, 0xc0,                         // 09: xor eax, eax
    0xc6, 0x04, 0x07, 0x00,             // 0b: ok: mov byte [rdi+rax], 0 (2 GiB OOB write!)
    0x31, 0xc0, 0xc3,                   // 0f: xor eax, eax; ret
  ];
  const res = verifyContractBytes(makeContract(code, [bufParam(1)], zeroReturn), code);
  assert.equal(res.ok, false, "sub eax, 0x80000001; jns must fail closed on signed wrap");
  assert.equal(res.code, "illegal-memory-access");
});

test("step1 2f (sub-register math): 8-bit signed cmp sil, 0 on int(-256, 1) fails closed", () => {
  const code = [
    0x48, 0x81, 0xee, 0x00, 0x01, 0x00, 0x00, // 00: sub rsi, 256       (int(-256, 1))
    0x40, 0x80, 0xfe, 0x00,                   // 07: cmp sil, 0         (sil == 0 when rsi == -256!)
    0x7c, 0x04,                               // 0b: jl done (+4 -> 0x11)
    0xc6, 0x04, 0x37, 0x00,                   // 0d: mov byte [rdi+rsi], 0 (OOB write at rdi-256!)
    0x31, 0xc0, 0xc3,                         // 11: done: xor eax, eax; ret
  ];
  const res = verifyContractBytes(makeContract(code, [bufParam(2), intParam("rsi", "n", 0, 257)], zeroReturn), code);
  assert.equal(res.ok, false, "8-bit signed cmp sil, 0 on int(-256, 1) must fail closed");
  assert.equal(res.code, "illegal-memory-access");
});

test("step1 2g (sub-register math): 8-bit test sil, sil; je on int(-256, 0) fails closed", () => {
  const code = [
    0x48, 0x81, 0xee, 0x00, 0x01, 0x00, 0x00, // 00: sub rsi, 256       (int(-256, 0))
    0x40, 0x84, 0xf6,                         // 07: test sil, sil      (ZF=1 when rsi == -256!)
    0x75, 0x04,                               // 0a: jne done (+4 -> 0x10)
    0xc6, 0x04, 0x37, 0x00,                   // 0c: mov byte [rdi+rsi], 0 (OOB write at rdi-256!)
    0x31, 0xc0, 0xc3,                         // 10: done: xor eax, eax; ret
  ];
  const res = verifyContractBytes(makeContract(code, [bufParam(1), intParam("rsi", "n", 0, 256)], zeroReturn), code);
  assert.equal(res.ok, false, "8-bit test sil, sil; je on int(-256, 0) must fail closed");
  assert.equal(res.code, "illegal-memory-access");
});

test("step1 3a (division): mov r10d, 1; mov r10, r10 invalidates stale r8.div10Of", () => {
  const tracked = intParam("rsi", "n", 0, "profile.max_tracked");
  const code = [
    0x49, 0x89, 0xf2,                   // 00: mov r10, rsi
    0x4d, 0x89, 0xd0,                   // 03: mov r8, r10
    0x49, 0xc1, 0xe8, 0x04,             // 06: shr r8, 4             (r8.div10Of = r10.ratioId)
    0x41, 0xba, 0x01, 0x00, 0x00, 0x00, // 0a: mov r10d, 1           (overwrites r10 -> must clear r8.div10Of!)
    0x4d, 0x89, 0xd2,                   // 10: mov r10, r10          (reattaches r10.ratioId!)
    0x4d, 0x89, 0xc2,                   // 13: loop: mov r10, r8     (spins forever if r8 != 0!)
    0x4d, 0x85, 0xd2,                   // 16: test r10, r10
    0x75, 0xf8,                         // 19: jne loop (-8 -> 0x13)
    0x31, 0xc0, 0xc3,                   // 1b: xor eax, eax; ret
  ];
  const res = verifyContractBytes(
    makeContract(code, [tracked], zeroReturn, { termination: "bounded_loop", sideEffect: "pure" }),
    code,
  );
  assert.equal(res.ok, false, "mov r10d, 1; mov r10, r10 must invalidate stale r8.div10Of");
  assert.equal(res.code, "non-monotone-back-edge");
});

test("step1 3b (division): clobbering ecx to 0 invalidates geomShiftReg", () => {
  const tracked = intParam("rsi", "n", 0, "profile.max_tracked");
  const code = [
    0x49, 0x89, 0xf2,             // 00: mov r10, rsi
    0x4d, 0x89, 0xd0,             // 03: loop: mov r8, r10
    0x49, 0xd1, 0xe8,             // 06: shr r8, 1
    0x4d, 0x89, 0xd1,             // 09: mov r9, r10
    0x49, 0xc1, 0xe9, 0x02,       // 0c: shr r9, 2
    0x4d, 0x01, 0xc8,             // 10: add r8, r9            (3/4 * x, READY4)
    0xb9, 0x04, 0x00, 0x00, 0x00, // 13: mov ecx, 4            (binds geomShiftReg = "rcx")
    0x31, 0xc9,                   // 18: xor ecx, ecx          (cl = 0! must clear geomShiftReg!)
    0x4d, 0x89, 0xc1,             // 1a: mov r9, r8
    0x49, 0xd3, 0xe9,             // 1d: shr r9, cl            (r9 = 3/4 * x!)
    0x4d, 0x01, 0xc8,             // 20: add r8, r9            (r8 = 3/2 * x!)
    0x01, 0xc9,                   // 23: add ecx, ecx          (ecx = 0!)
    0x4d, 0x89, 0xc1,             // 25: mov r9, r8
    0x49, 0xd3, 0xe9,             // 28: shr r9, cl
    0x4d, 0x01, 0xc8,             // 2b: add r8, r9            (r8 = 3 * x!)
    0x01, 0xc9,                   // 2e: add ecx, ecx
    0x4d, 0x89, 0xc1,             // 30: mov r9, r8
    0x49, 0xd3, 0xe9,             // 33: shr r9, cl
    0x4d, 0x01, 0xc8,             // 36: add r8, r9            (r8 = 6 * x!)
    0x01, 0xc9,                   // 39: add ecx, ecx
    0x4d, 0x89, 0xc1,             // 3b: mov r9, r8
    0x49, 0xd3, 0xe9,             // 3e: shr r9, cl
    0x4d, 0x01, 0xc8,             // 41: add r8, r9            (r8 = 12 * x!)
    0x49, 0xc1, 0xe8, 0x03,       // 44: shr r8, 3             (r8 = 1.5 * x > x!)
    0x4d, 0x89, 0xc2,             // 48: mov r10, r8           (INCREASES r10 forever!)
    0x4d, 0x85, 0xd2,             // 4b: test r10, r10
    0x75, 0xb3,                   // 4e: jne loop (-0x4d -> 0x03)
    0x31, 0xc0, 0xc3,             // 50: xor eax, eax; ret
  ];
  const res = verifyContractBytes(
    makeContract(code, [tracked], zeroReturn, { termination: "bounded_loop", sideEffect: "pure" }),
    code,
  );
  assert.equal(res.ok, false, "clobbering ecx before shr r9, cl must invalidate geomShiftReg");
  assert.equal(res.code, "non-monotone-back-edge");
});

test("step1 3c (division): add ecx, ecx kills stale SHR:rcx copies", () => {
  const tracked = intParam("rsi", "n", 0, "profile.max_tracked");
  const code = [
    0x49, 0x89, 0xf2,             // 00: mov r10, rsi
    0x4d, 0x89, 0xd0,             // 03: loop: mov r8, r10
    0x49, 0xd1, 0xe8,             // 06: shr r8, 1
    0x4d, 0x89, 0xd1,             // 09: mov r9, r10
    0x49, 0xc1, 0xe9, 0x02,       // 0c: shr r9, 2
    0x4d, 0x01, 0xc8,             // 10: add r8, r9            (3/4 * x, READY4)
    0xb9, 0x04, 0x00, 0x00, 0x00, // 13: mov ecx, 4
    0x4d, 0x89, 0xc1,             // 18: mov r9, r8
    0x49, 0xd3, 0xe9,             // 1b: shr r9, cl            (r9 = (3/64)*x, SHR:rcx)
    0x4d, 0x89, 0xcb,             // 1e: mov r11, r9           (saves stale SHR:rcx!)
    0x4d, 0x01, 0xc8,             // 21: add r8, r9            (r8 = (51/64)*x, PENDING:rcx)
    0x01, 0xc9,                   // 24: add ecx, ecx          (ecx = 8; must kill r11's SHR:rcx!)
    0x4d, 0x01, 0xd8,             // 26: add r8, r11           (r8 = (27/32)*x > 4/5*x!)
    0x49, 0xc1, 0xe8, 0x03,       // 29: shr r8, 3             (r8 = (27/256)*x > x/10!)
    0x4d, 0x89, 0xc2,             // 2d: mov r10, r8
    0x4d, 0x85, 0xd2,             // 30: test r10, r10
    0x75, 0xce,                   // 33: jne loop (-0x32 -> 0x03)
    0x31, 0xc0, 0xc3,             // 35: xor eax, eax; ret
  ];
  const res = verifyContractBytes(
    makeContract(code, [tracked], zeroReturn, { termination: "bounded_loop", sideEffect: "pure" }),
    code,
  );
  assert.equal(res.ok, false, "add ecx, ecx must kill stale SHR:rcx copies from earlier shift width");
  assert.equal(res.code, "non-monotone-back-edge");
});

test("step1 3d (division): digits affineCap does not decrement on 0 -> 0 div10 step", () => {
  const code = [
    0x49, 0x89, 0xf2,             // 00: mov r10, rsi          (rsi in [0, 9] -> maxDigits10 = 1)
    0x31, 0xc0,                   // 03: xor eax, eax          (seeds digits cap: eax + d(r10) <= 1)
    0x31, 0xc9,                   // 05: xor ecx, ecx          (loop counter 0..4)
    0x4d, 0x89, 0xd0,             // 07: loop: mov r8, r10
    0x49, 0xc1, 0xe8, 0x04,       // 0a: shr r8, 4             (r8 = 0, div10Of = r10.ratioId)
    0xc6, 0x04, 0x07, 0x30,       // 0e: mov byte [rdi+rax], '0' (writes 5 bytes into 2-byte buf!)
    0xff, 0xc0,                   // 12: inc eax
    0x4d, 0x89, 0xc2,             // 14: mov r10, r8           (0 -> 0 MUST NOT decrement maxSum!)
    0xff, 0xc1,                   // 17: inc ecx
    0x83, 0xf9, 0x05,             // 19: cmp ecx, 5
    0x72, 0xe9,                   // 1c: jb loop (-0x17 -> 0x07)
    0x31, 0xc0, 0xc3,             // 1e: xor eax, eax; ret
  ];
  const res = verifyContractBytes(
    makeContract(code, [bufParam(2), intParam("rsi", "n", 0, 9)], zeroReturn, { termination: "bounded_loop" }),
    code,
  );
  assert.equal(res.ok, false, "mov r10, r8 with r10 == 0 must not decrement digits affineCap maxSum");
  assert.equal(res.code, "illegal-memory-access");
});

test("step1 3e (affine caps): wrapping dec eax drops linear affineCap", () => {
  const code = [
    0xb9, 0x04, 0x00, 0x00, 0x00, // 00: mov ecx, 4
    0x31, 0xc0,                   // 05: xor eax, eax          (seeds linear cap 4*rax + rcx <= 4)
    0xff, 0xc8,                   // 07: dec eax               (wraps to 0xffffffff!)
    0xc6, 0x04, 0x07, 0x00,       // 09: mov byte [rdi+rax], 0 (4 GiB OOB write!)
    0x31, 0xc0, 0xc3,             // 0d: xor eax, eax; ret
  ];
  const res = verifyContractBytes(makeContract(code, [bufParam(1)], zeroReturn), code);
  assert.equal(res.ok, false, "wrapping dec eax must drop linear affineCap instead of narrowing to 0");
  assert.equal(res.code, "illegal-memory-access");
});

test("step1 4a (loop counters): stack-slot counter loop with push/pop rsp shift fails closed", () => {
  const code = [
    0xc7, 0x44, 0x24, 0xf0, 0x05, 0x00, 0x00, 0x00, // 00: mov dword [rsp-16], 5
    0x8b, 0x44, 0x24, 0xf0,                         // 08: loop: mov eax, [rsp-16]
    0x85, 0xc0,                                     // 0c: test eax, eax
    0x74, 0x12,                                     // 0e: je exit (+0x12 -> 0x22)
    0xff, 0xc8,                                     // 10: dec eax
    0x89, 0x44, 0x24, 0xf0,                         // 12: mov [rsp-16], eax
    0x53,                                           // 16: push rbx             (shifts rsp by -8!)
    0xc7, 0x44, 0x24, 0xf8, 0x05, 0x00, 0x00, 0x00, // 17: mov dword [rsp-8], 5 (resets old [rsp-16]!)
    0x5b,                                           // 1f: pop rbx
    0xeb, 0xe6,                                     // 20: jmp loop (-0x1a -> 0x08)
    0x31, 0xc0, 0xc3,                               // 22: exit: xor eax, eax; ret
  ];
  const res = verifyContractBytes(
    makeContract(code, [], zeroReturn, { termination: "bounded_loop", stackBytes: 8, sideEffect: "pure" }),
    code,
  );
  assert.equal(res.ok, false, "stack-slot counter loop with push/pop rsp shift must fail closed");
  assert.equal(res.code, "non-monotone-back-edge");
});

test("step1 4b (loop counters): 32-bit wrapping child-index loop fails closed", () => {
  const tracked = intParam("rsi", "n", 0, "profile.max_tracked");
  const code = [
    0x41, 0x89, 0xf2,             // 00: mov r10d, esi
    0x41, 0x89, 0xf1,             // 03: mov r9d, esi          (r9 = rsi <= 0xffffffff)
    0x43, 0x8d, 0x4c, 0x12, 0x01, // 06: loop: lea ecx, [r10+r10+1] (32-bit wrap at 0xffffffff!)
    0x44, 0x39, 0xc9,             // 0b: cmp ecx, r9d
    0x77, 0x09,                   // 0e: ja exit (+0x09 -> 0x19)
    0x85, 0xc9,                   // 10: test ecx, ecx
    0x74, 0x05,                   // 12: je exit (+0x05 -> 0x19)
    0x41, 0x89, 0xca,             // 14: mov r10d, ecx
    0xeb, 0xed,                   // 17: jmp loop (-0x13 -> 0x06)
    0x31, 0xc0, 0xc3,             // 19: exit: xor eax, eax; ret
  ];
  const res = verifyContractBytes(
    makeContract(code, [tracked], zeroReturn, { termination: "bounded_loop", sideEffect: "pure" }),
    code,
  );
  assert.equal(res.ok, false, "32-bit wrapping child-index loop must fail closed");
  assert.equal(res.code, "non-monotone-back-edge");
});

test("step1 4c (loop counters): Rule 6a decreasing pair with sub-by-2 from 1 fails closed", () => {
  const code = [
    0xb8, 0x01, 0x00, 0x00, 0x00, // 00: mov eax, 1
    0xb9, 0x01, 0x00, 0x00, 0x00, // 05: mov ecx, 1
    0x85, 0xc0,                   // 0a: loop: test eax, eax
    0x74, 0x13,                   // 0c: je exit (+0x13 -> 0x21)
    0x85, 0xc9,                   // 0e: test ecx, ecx
    0x74, 0x0f,                   // 10: je exit (+0x0f -> 0x21)
    0x83, 0xfa, 0x00,             // 12: cmp edx, 0
    0x74, 0x05,                   // 15: je dec_c (+5 -> 0x1c)
    0x83, 0xe8, 0x02,             // 17: sub eax, 2            (1 - 2 = 0xffffffff! infinite!)
    0xeb, 0xee,                   // 1a: jmp loop (-0x12 -> 0x0a)
    0x83, 0xe9, 0x02,             // 1c: dec_c: sub ecx, 2     (1 - 2 = 0xffffffff! infinite!)
    0xeb, 0xe9,                   // 1f: jmp loop (-0x17 -> 0x0a)
    0x31, 0xc0, 0xc3,             // 21: exit: xor eax, eax; ret
  ];
  const res = verifyContractBytes(
    makeContract(code, [intParam("rdx", "flag", 0, 1)], zeroReturn, { termination: "bounded_loop", sideEffect: "pure" }),
    code,
  );
  assert.equal(res.ok, false, "Rule 6a decreasing pair with sub-by-2 from 1 must fail closed");
  assert.equal(res.code, "non-monotone-back-edge");
});

test("step1 4d (loop counters): Rule 6b converging gap with non-exiting ja and underflowing dec fails closed", () => {
  const code = [
    0x31, 0xc0,                   // 00: xor eax, eax          (rInc = 0)
    0x31, 0xc9,                   // 02: xor ecx, ecx          (rDec = 0)
    0x39, 0xc8,                   // 04: loop: cmp eax, ecx
    0x77, 0x02,                   // 06: ja body (+2 -> 0x0a, DOES NOT EXIT!)
    0x75, 0x0c,                   // 08: jne exit (+0x0c -> 0x16, dummy exit so hasExit=true)
    0x85, 0xd2,                   // 0a: body: test edx, edx
    0x74, 0x04,                   // 0c: je do_dec (+4 -> 0x12)
    0xff, 0xc0,                   // 0e: inc eax
    0xeb, 0xf2,                   // 10: jmp loop (-0x0e -> 0x04)
    0xff, 0xc9,                   // 12: do_dec: dec ecx       (0 -> 0xffffffff!)
    0xeb, 0xee,                   // 14: jmp loop (-0x12 -> 0x04)
    0x31, 0xc0, 0xc3,             // 16: exit: xor eax, eax; ret
  ];
  const res = verifyContractBytes(
    makeContract(code, [intParam("rdx", "flag", 0, 1)], zeroReturn, { termination: "bounded_loop", sideEffect: "pure" }),
    code,
  );
  assert.equal(res.ok, false, "Rule 6b converging gap with non-exiting ja and underflowing dec must fail closed");
  assert.equal(res.code, "non-monotone-back-edge");
});

test("step1 4e (Security Review #4 — event-counter postpass): inc ch must not count as rcx+1", () => {
  const code = [
    0x31, 0xc9,                   // 00: xor ecx, ecx          (cntReg = rcx = 0)
    0x31, 0xd2,                   // 02: xor edx, edx          (indReg = rdx = 0)
    0xfe, 0xc5,                   // 04: loop: inc ch          (adds 256 to rcx, NOT +1!)
    0xff, 0xc2,                   // 06: inc edx
    0x83, 0xfa, 0x02,             // 08: cmp edx, 2
    0x72, 0xf7,                   // 0b: jb loop (-9 -> 0x04)  (2 trips -> rcx == 512!)
    0x89, 0xc8,                   // 0d: mov eax, ecx          (eax = 512; postpass narrows eax to 0..2!)
    0xc6, 0x04, 0x07, 0x00,       // 0f: mov byte [rdi+rax], 0 (OOB write at rdi+512 on 4-byte buf!)
    0x31, 0xc0, 0xc3,             // 13: xor eax, eax; ret
  ];
  const res = verifyContractBytes(
    makeContract(code, [bufParam(4)], zeroReturn, { termination: "bounded_loop" }),
    code,
  );
  assert.equal(res.ok, false, "event-counter postpass must refuse sub-register inc ch");
  assert.equal(res.code, "illegal-memory-access");
});

test("step1 5a (pointer joins/returns): returning pointer from disjoint region fails closed", () => {
  const code = [
    0x48, 0x89, 0xf8, // 00: mov rax, rdi
    0xc3,             // 03: ret
  ];
  const contract = makeContract(
    code,
    [
      {
        reg: "rdi",
        name: "p",
        kind: "ptr",
        access: "readwrite",
        regions: ["buf"],
        span_bytes: { op: "const", value: 16 },
        align: 1,
        nullable: false,
      },
    ],
    [
      {
        reg: "rax",
        name: "out",
        kind: "ptr",
        region: "scratch",
        span_bytes: { op: "const", value: 16 },
        nullable: false,
      },
    ],
    { sideEffect: "pure" },
  );
  const res = verifyContractBytes(contract, code);
  assert.equal(res.ok, false, "returning buf pointer as scratch ptr must fail closed");
  assert.equal(res.code, "return-range-violation");
});

test("step1 5b (Security Review #3 — pointer walks): xor innerReg when awaitingInnerReset is false drops symWalks2D", () => {
  // Nested 2D loop: outer `rax` in 0..rdx-1, inner `rcx` in 0..rsi-1, advancing `rdi` by 1 per element.
  // After the inner loop finishes (`rcx == rsi`, `rdi` is at `(rax + 1) * rsi`, `awaitingInnerReset === false`),
  // an early-exit branch runs `xor ecx, ecx; mov byte [rdi], 0; ret` WITHOUT incrementing `rax`.
  // On the last row (`rax == rdx - 1`), `rdi` points to `rdx * rsi` (1 byte PAST span `rsi * rdx`),
  // yet `xor ecx, ecx` falsely keeps `symWalks2D` claiming `rdi` is at `(rdx - 1) * rsi + 0`!
  const code = [
    0x31, 0xc0,                   // 00: xor eax, eax          (outer = 0)
    0x48, 0x39, 0xd0,             // 02: outer_hdr: cmp rax, rdx
    0x73, 0x26,                   // 05: jae done (+0x26 -> 0x2d)
    0x31, 0xc9,                   // 07: xor ecx, ecx          (inner = 0)
    0x48, 0x39, 0xf1,             // 09: inner_hdr: cmp rcx, rsi
    0x73, 0x0c,                   // 0c: jae after_inner (+0x0c -> 0x1a)
    0xc6, 0x07, 0x00,             // 0e: mov byte [rdi], 0
    0x48, 0x83, 0xc7, 0x01,       // 11: add rdi, 1
    0x48, 0xff, 0xc1,             // 15: inc rcx
    0xeb, 0xef,                   // 18: jmp inner_hdr (-0x11 -> 0x09)
    0x45, 0x85, 0xc0,             // 1a: after_inner: test r8d, r8d
    0x74, 0x05,                   // 1d: je oob_exit (+5 -> 0x24)
    0x48, 0xff, 0xc0,             // 1f: inc rax               (normal outer step)
    0xeb, 0xde,                   // 22: jmp outer_hdr (-0x22 -> 0x02)
    0x31, 0xc9,                   // 24: oob_exit: xor ecx, ecx (awaitingInnerReset === false!)
    0xc6, 0x07, 0x00,             // 26: mov byte [rdi], 0     (OOB write at rdx*rsi on final row!)
    0x31, 0xc0, 0xc3,             // 29: xor eax, eax; ret
    0x31, 0xc0, 0xc3,             // 2c: done: xor eax, eax; ret -> adjust jae at 05: 07+0x25=0x2c!
  ];
  code[6] = 0x25; // 07 + 0x25 = 0x2c
  const contract = makeContract(
    code,
    [
      {
        reg: "rdi",
        name: "buf",
        kind: "ptr",
        access: "write",
        regions: ["scratch"],
        span_bytes: { op: "mul", a: { op: "param", reg: "rsi" }, b: { op: "param", reg: "rdx" } },
        align: 1,
        nullable: false,
      },
      intParam("rsi", "w", 1, 16),
      intParam("rdx", "h", 1, 16),
      intParam("r8", "flag", 0, 1),
    ],
    zeroReturn,
    { termination: "nested_bounded_loop" },
  );
  const res = verifyContractBytes(contract, code);
  assert.equal(res.ok, false, "xor innerReg when awaitingInnerReset is false must drop symWalks2D");
  assert.equal(res.code, "illegal-memory-access");
});

test("step1 5c (flags/stack slots): clobbering r8d across flags.rhsSlotVal scrubs stale R_r8_32 symbol", () => {
  const code = [
    0x48, 0x83, 0xec, 0x08,                         // 00: sub rsp, 8
    0x41, 0x89, 0xc8,                               // 04: mov r8d, ecx
    0x41, 0x83, 0xe0, 0x01,                         // 07: and r8d, 1            (r8d in [0, 1], symExact = null)
    0x89, 0xd0,                                     // 0b: mov eax, edx          (eax.symExact = rdx)
    0x44, 0x29, 0xc0,                               // 0d: sub eax, r8d          (eax.symExact = rdx - R_r8_32)
    0x89, 0x04, 0x24,                               // 10: mov [rsp], eax
    0x41, 0xb9, 0x01, 0x00, 0x00, 0x00,             // 13: mov r9d, 1
    0x41, 0x89, 0xf3,                               // 19: mov r11d, esi
    0x41, 0x81, 0xe3, 0xff, 0xff, 0x0f, 0x00,       // 1c: and r11d, 0xfffff     (r11d in [0, 1048575], symExact = null)
    0x44, 0x3b, 0x0c, 0x24,                         // 23: cmp r9d, [rsp]        (captures rhsSlotVal = rdx - R_r8_32)
    0x45, 0x89, 0xd8,                               // 27: mov r8d, r11d         (clobbers r8d to 1048575, preserves flags!)
    0x77, 0x08,                                     // 2a: ja done (+8 -> 0x34)  (fallthrough: r9.symMax = rdx - R_r8_32!)
    0x45, 0x01, 0xc1,                               // 2c: add r9d, r8d          (cancels stale -R_r8_32 -> r9 <= rdx!)
    0x42, 0xc6, 0x04, 0x0f, 0x00,                   // 2f: mov byte [rdi+r9], 0  (1 MB OOB write!)
    0x48, 0x83, 0xc4, 0x08,                         // 34: done: add rsp, 8
    0x31, 0xc0, 0xc3,                               // 38: xor eax, eax; ret
  ];
  const contract = makeContract(
    code,
    [
      {
        reg: "rdi",
        name: "buf",
        kind: "ptr",
        access: "write",
        regions: ["scratch"],
        span_bytes: { op: "add", a: { op: "param", reg: "rdx" }, b: { op: "const", value: 1 } },
        align: 1,
        nullable: false,
      },
      intParam("rdx", "n", 2, 16),
      intParam("rsi", "big", 0, 1000000),
      intParam("rcx", "bit", 0, 1),
    ],
    zeroReturn,
    { stackBytes: 8 },
  );
  const res = verifyContractBytes(contract, code);
  assert.equal(res.ok, false, "clobbering r8d across flags.rhsSlotVal must scrub stale R_r8_32 symbol");
  assert.equal(res.code, "illegal-memory-access");
});

test("step1 5d (Security Review #5 — pointer spills): spilled and pushed pointers drop stale walking bounds when counter changes", () => {
  const dynParams = [
    {
      reg: "rdi",
      name: "buf",
      kind: "ptr",
      access: "write",
      regions: ["scratch"],
      span_bytes: { op: "param", reg: "rsi" },
      align: 1,
      nullable: false,
    },
    intParam("rsi", "len", 0, 1000),
  ];

  // Stack-frame spill: `mov [rsp], rdi; mov esi, 100; mov rdi, [rsp]; mov byte [rdi], 0` on 0-byte span!
  const spillCode = [
    0x48, 0x83, 0xec, 0x08,       // 00: sub rsp, 8
    0x48, 0x89, 0x3c, 0x24,       // 04: mov [rsp], rdi        (spills rdi with walk {rsi, 1, 0})
    0xbe, 0x64, 0x00, 0x00, 0x00, // 08: mov esi, 100          (overwrites rsi -> must drop spilled walk!)
    0x48, 0x8b, 0x3c, 0x24,       // 0d: mov rdi, [rsp]        (reloads rdi)
    0xc6, 0x07, 0x00,             // 11: mov byte [rdi], 0     (OOB write when entry len == 0!)
    0x48, 0x83, 0xc4, 0x08,       // 14: add rsp, 8
    0x31, 0xc0, 0xc3,             // 18: xor eax, eax; ret
  ];
  const resSpill = verifyContractBytes(makeContract(spillCode, dynParams, zeroReturn, { stackBytes: 8 }), spillCode);
  assert.equal(resSpill.ok, false, "spilled pointer must drop walking bounds when counter register changes");
  assert.equal(resSpill.code, "illegal-memory-access");

  // Push/pop spill via callee-saved `rbx`:
  // `push rbx; mov rbx, rdi; push rbx; mov esi, 100; pop rbx; mov byte [rbx], 0; pop rbx` on 0-byte span!
  const pushCode = [
    0x53,                         // 00: push rbx              (save callee-saved rbx)
    0x48, 0x89, 0xfb,             // 01: mov rbx, rdi          (rbx has walk {rsi, 1, 0})
    0x53,                         // 04: push rbx              (saves rbx with walk {rsi, 1, 0})
    0xbe, 0x64, 0x00, 0x00, 0x00, // 05: mov esi, 100          (overwrites rsi -> must drop pushed walk!)
    0x5b,                         // 0a: pop rbx
    0xc6, 0x03, 0x00,             // 0b: mov byte [rbx], 0     (OOB write when entry len == 0!)
    0x5b,                         // 0e: pop rbx
    0x31, 0xc0, 0xc3,             // 0f: xor eax, eax; ret
  ];
  const resPush = verifyContractBytes(makeContract(pushCode, dynParams, zeroReturn, { stackBytes: 16 }), pushCode);
  assert.equal(resPush.ok, false, "pushed pointer must drop walking bounds when counter register changes");
  assert.equal(resPush.code, "illegal-memory-access");
});

test("step1 6a (Security Review #1 — wasm32 prover): auto-binding i64 ret0 to u32 spec result fails closed", () => {
  // Wasm function `() -> i64` returning `0x10000002a` (low 32 bits == 42, full i64 != 42).
  // Spec declares `returns: [{ name: "r", sort: "u32" }]` with `ensures: [r == 42]`.
  const wasmBytes = buildSingleFuncWasm(
    [],
    [0x7e], // result i64
    [],
    [0x42, ...sleb64(0x10000002an)], // i64.const 0x10000002a
  );
  const specRes = parseAndValidateSpec(
    JSON.stringify({
      schema: "zerolang-spec-v1",
      params: [],
      returns: [{ name: "r", sort: "u32" }],
      requires: [],
      ensures: [{ op: "eq", a: { op: "result", name: "r" }, b: { op: "lit", sort: "u32", v: 42 } }],
    }),
    null,
  );
  assert.equal(specRes.ok, true);
  const emit = emitWasm32ProofVcs(wasmBytes, "f", specRes.spec, null);
  assert.equal(emit.ok, false, "binding i64 wasm result to u32 spec result must fail closed");
  assert.equal(emit.code, "prove-invalid-bindings");
});

test("step1 6b (Security Review #2 — wasm32 prover): SIMD v128 preservation at cutpoint checks all incoming cutpoint edges", () => {
  // Wasm function `(param i32) -> i32`, locals: local0 = flag (i32), local1 = i (i32), local2 = vec (v128).
  // Entry:
  //   if (local0 == 0) {
  //     local2 = i8x16.splat(0x41)   // entry -> C2 directly with 0x41
  //   } else {
  //     local2 = i8x16.splat(0x42)   // entry -> C1 (loop1) with 0x42, then C1 -> C2 with 0x42!
  //     loop (C1) { ... }
  //   }
  //   loop (C2) { return i8x16.bitmask(i8x16.eq(local2, i8x16.splat(0x41))) }
  // On `flag != 0`, `C2` receives `local2 = splat(0x42)` via `C1 -> C2`, NOT `splat(0x41)`!
  // Emitted VC at `C2` MUST NOT assume `local2` is constant `splat(0x41)` — it must havoc `local2`!
  const body: number[] = [
    // 0: local.get 0
    0x20, 0x00,
    // 1: if (void)
    0x04, 0x40,
    // 2: i32.const 0x42
    0x41, 0xc2, 0x00,
    // 3: i8x16.splat
    0xfd, 0x0f,
    // 4: local.set 2
    0x21, 0x02,
    // 5: loop (void)  [C1: insn index 5]
    0x03, 0x40,
    // 6: local.get 1
    0x20, 0x01,
    // 7: br_if 0 (if local1 != 0 repeat; local1 starts 0 so exits)
    0x0d, 0x00,
    // 8: end (loop C1)
    0x0b,
    // 9: else
    0x05,
    // 10: i32.const 0x41
    0x41, 0xc1, 0x00,
    // 11: i8x16.splat
    0xfd, 0x0f,
    // 12: local.set 2
    0x21, 0x02,
    // 13: end (if)
    0x0b,
    // 14: loop (void)  [C2: insn index 14]
    0x03, 0x40,
    // 15: local.get 1
    0x20, 0x01,
    // 16: br_if 0
    0x0d, 0x00,
    // 17: end (loop C2)
    0x0b,
    // 18: local.get 2
    0x20, 0x02,
    // 19: i32.const 0x41
    0x41, 0xc1, 0x00,
    // 20: i8x16.splat
    0xfd, 0x0f,
    // 21: i8x16.eq
    0xfd, 0x23,
    // 22: i8x16.bitmask
    0xfd, 0x64,
  ];
  const wasmBytes = buildSingleFuncWasm(
    [0x7f], // param i32
    [0x7f], // result i32
    [
      { count: 1, type: 0x7f }, // local1: i32
      { count: 1, type: 0x7b }, // local2: v128
    ],
    body,
  );
  const specRes = parseAndValidateSpec(
    JSON.stringify({
      schema: "zerolang-spec-v1",
      params: [{ name: "flag", kind: "int", sort: "u32" }],
      returns: [{ name: "mask", sort: "u32" }],
      requires: [],
      ensures: [{ op: "eq", a: { op: "result", name: "mask" }, b: { op: "lit", sort: "u32", v: 0xffff } }],
    }),
    null,
  );
  assert.equal(specRes.ok, true);
  const hintsRes = parseProofHints(
    JSON.stringify({
      schema: "zerolang-proof-hints-v1",
      target: "wasm32",
      invariants: [
        {
          offset: 6,
          expr: { op: "eq", a: { op: "reg", name: "local1", sort: "u32" }, b: { op: "lit", sort: "u32", v: 0 } },
          ranking: { op: "zext", target: "u64", x: { op: "reg", name: "local1", sort: "u32" } },
        },
        {
          offset: 15,
          expr: { op: "eq", a: { op: "reg", name: "local1", sort: "u32" }, b: { op: "lit", sort: "u32", v: 0 } },
          ranking: { op: "zext", target: "u64", x: { op: "reg", name: "local1", sort: "u32" } },
        },
      ],
    }),
    specRes.spec,
  );
  assert.equal(hintsRes.ok, true, hintsRes.ok ? "" : hintsRes.message);
  const emit = emitWasm32ProofVcs(wasmBytes, "f", specRes.spec, hintsRes.hints);
  assert.equal(emit.ok, true, emit.ok ? "" : `${emit.code}: ${emit.message}`);
  // The VC exiting loop C2 (insn 15 -> ret) MUST declare fresh symbolic `wl_15_local2`
  // instead of assuming `local2` is constant `splat(0x41)` from the `flag == 0` entry edge!
  const c2RetVc = emit.vcs.find((v) => v.name.startsWith("vc_loop_15_") && v.name.endsWith("_ret"));
  assert.ok(c2RetVc !== undefined, "expected vc_loop_15_*_ret");
  assert.ok(
    c2RetVc.smt2.includes("(declare-const wl_15_local2 (_ BitVec 128))"),
    `C2 exit VC must havoc v128 local2 when C1 -> C2 disagrees with entry -> C2:\n${c2RetVc.smt2}`,
  );
});
