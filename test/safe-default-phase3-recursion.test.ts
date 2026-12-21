import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { validateContract, type RoutineContract } from "../src/catalog/schema.ts";
import { parseJson } from "../src/catalog/json.ts";
import { verifyLeaf } from "../src/verify/index.ts";
import { FUNC_V2_PROFILE } from "../src/verify/isa-profile.ts";
import type { CallContext } from "../src/verify/calls.ts";
import { runCli } from "./harness.ts";

function le32(v: number): number[] {
  return [v & 0xff, (v >>> 8) & 0xff, (v >>> 16) & 0xff, (v >>> 24) & 0xff];
}

function toHex(bytes: readonly number[]): string {
  return bytes.map((b) => b.toString(16).padStart(2, "0")).join(" ");
}

function makeRecContractRaw(
  id: string,
  codeBytes: number,
  maxN: number,
  maxDepth: number | null,
  stackBytes: number = 16,
): Record<string, unknown> {
  return {
    schema: "zerolang-contract-v1",
    id,
    version: "0.0.0",
    target: "linux-x86_64",
    isa_profile: "zerolang-func-v2",
    verification_mode: "self_verified",
    code_sha256: "sha256:" + "0".repeat(64),
    code_bytes: codeBytes,
    rodata: null,
    allowed_entry_offsets: [0],
    abi: {
      params: [
        { reg: "rdi", name: "n", kind: "int", width: 64, signed: false, min: 0, max: maxN },
      ],
      returns: [
        { reg: "rax", name: "out", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_u64" },
      ],
      clobbers: ["rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11", "flags"],
      preserves: ["rbx", "rbp", "rsp", "r12", "r13", "r14", "r15"],
      stack_bytes: stackBytes,
      stack_align: 8,
      ...(maxDepth !== null ? { recursion: { measure_reg: "rdi", max_depth: maxDepth } } : {}),
    },
    memory: { side_effect_class: "pure", disjoint_pairs: [], writes_only_declared_params: true },
    termination: { kind: maxDepth !== null ? "bounded_recursion" : "straight_line" },
  };
}

function makeRecContract(
  id: string,
  codeBytes: number,
  maxN: number,
  maxDepth: number | null,
  stackBytes: number = 16,
): RoutineContract {
  const raw = makeRecContractRaw(id, codeBytes, maxN, maxDepth, stackBytes);
  const parsed = parseJson(JSON.stringify(raw));
  assert.equal(parsed.ok, true);
  const val = validateContract(parsed.value);
  assert.equal(val.ok, true, val.ok ? "" : JSON.stringify(val.errors));
  return val.value;
}

/**
 * Direct recursive `sum_to_n(rdi)`:
 *   00: 48 85 ff          test rdi, rdi
 *   03: 74 11             jz 0x16 (base)
 *   05: 53                push rbx
 *   06: 48 89 fb          mov rbx, rdi
 *   09: 48 ff cf          dec rdi
 *   0c: e8 ef ff ff ff    call 0x00 (rel32 = -17)
 *   11: 48 01 d8          add rax, rbx
 *   14: 5b                pop rbx
 *   15: c3                ret
 *   16: 31 c0             xor eax, eax
 *   18: c3                ret
 */
const SUM_TO_N: number[] = [
  0x48, 0x85, 0xff,
  0x74, 0x11,
  0x53,
  0x48, 0x89, 0xfb,
  0x48, 0xff, 0xcf,
  0xe8, ...le32(-17),
  0x48, 0x01, 0xd8,
  0x5b,
  0xc3,
  0x31, 0xc0,
  0xc3,
];

test("positive: direct bounded recursion sum_to_n(rdi) verifies via API and CLI", () => {
  const contract = makeRecContract("test/sum_to_n", SUM_TO_N.length, 16, 16, 264);
  const callCtx: CallContext = {
    callerRangeId: "sum_to_n",
    callerVa: 0x1000,
    targets: [
      {
        rangeId: "sum_to_n",
        entryVa: 0x1000,
        allowedOffsets: [0],
        contract,
        callees: ["sum_to_n"],
      },
    ],
  };

  const res = verifyLeaf(SUM_TO_N, FUNC_V2_PROFILE, callCtx, contract);
  assert.equal(res.ok, true, `${res.code}: ${res.message}`);
  assert.equal(res.facts?.maxRecursionDepth, 16);
  // 16 nested calls x (8B push rbx + 8B return address) + 8B base-path max frame = 264 B <= 512 B
  assert.equal(res.facts?.stackBytes, 16 * 16 + 8);

  // Also test via CLI (`verify-leaf --profile zerolang-func-v2 --contract ... --calls ...`)
  const dir = mkdtempSync(join(tmpdir(), "zero-p3-rec-"));
  try {
    const contractPath = join(dir, "contract.json");
    const callsPath = join(dir, "calls.json");
    const rawContract = makeRecContractRaw("test/sum_to_n", SUM_TO_N.length, 16, 16, 264);
    writeFileSync(contractPath, JSON.stringify(rawContract, null, 2));
    writeFileSync(
      callsPath,
      JSON.stringify({
        caller_range_id: "sum_to_n",
        caller_va: 0x1000,
        targets: [{ range_id: "sum_to_n", entry_va: 0x1000, contract: rawContract, callees: ["sum_to_n"] }],
      }),
    );
    const cli = runCli([
      "verify-leaf",
      "--profile",
      "zerolang-func-v2",
      "--hex",
      toHex(SUM_TO_N),
      "--contract",
      contractPath,
      "--calls",
      callsPath,
    ]);
    assert.equal(cli.status, 0, cli.stdout + cli.stderr);
    const out = JSON.parse(cli.stdout) as { ok: boolean; facts: { maxRecursionDepth?: number; stackBytes: number } };
    assert.equal(out.ok, true);
    assert.equal(out.facts.maxRecursionDepth, 16);
    assert.equal(out.facts.stackBytes, 264);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("positive: double recursion fib(rdi) with callee-saved spill and shr halving recursion both verify", () => {
  // fib(rdi):
  //   00: 48 83 ff 02          cmp rdi, 2
  //   04: 72 20                jb 0x26 (base: mov rax, rdi; ret)
  //   06: 53                   push rbx
  //   07: 41 54                push r12
  //   09: 48 89 fb             mov rbx, rdi
  //   0c: 48 8d 7b ff          lea rdi, [rbx - 1]
  //   10: e8 eb ff ff ff       call 0x00 (rel32 = -21)
  //   15: 49 89 c4             mov r12, rax
  //   18: 48 8d 7b fe          lea rdi, [rbx - 2]
  //   1c: e8 df ff ff ff       call 0x00 (rel32 = -33)
  //   21: 4c 01 e0             add rax, r12
  //   24: 41 5c                pop r12
  //   26: 5b                   pop rbx
  //   27: c3                   ret
  //   28: 48 89 f8             mov rax, rdi   ; wait: jb target is 0x28 -> rel8 = 0x28 - 0x06 = 0x22!
  //   2b: c3                   ret
  const fib: number[] = [
    0x48, 0x83, 0xff, 0x02,
    0x72, 0x22,
    0x53,
    0x41, 0x54,
    0x48, 0x89, 0xfb,
    0x48, 0x8d, 0x7b, 0xff,
    0xe8, ...le32(-21),
    0x49, 0x89, 0xc4,
    0x48, 0x8d, 0x7b, 0xfe,
    0xe8, ...le32(-33),
    0x4c, 0x01, 0xe0,
    0x41, 0x5c,
    0x5b,
    0xc3,
    0x48, 0x89, 0xf8,
    0xc3,
  ];
  const fibContract = makeRecContract("test/fib", fib.length, 10, 10, 256);
  const fibCtx: CallContext = {
    callerRangeId: "fib",
    callerVa: 0x1000,
    targets: [{ rangeId: "fib", entryVa: 0x1000, allowedOffsets: [0], contract: fibContract, callees: ["fib"] }],
  };
  const fibRes = verifyLeaf(fib, FUNC_V2_PROFILE, fibCtx, fibContract);
  assert.equal(fibRes.ok, true, `${fibRes.code}: ${fibRes.message}`);
  assert.equal(fibRes.facts?.maxRecursionDepth, 10);

  // Halving recursion: `test rdi, rdi; jz base; shr rdi, 1; call self; inc rax; ret; base: xor eax, eax; ret`
  const halve: number[] = [
    0x48, 0x85, 0xff,       // 00: test rdi, rdi
    0x74, 0x0c,             // 03: jz 0x11
    0x48, 0xd1, 0xef,       // 05: shr rdi, 1
    0xe8, ...le32(-13),     // 08: call 0x00 (rel32 = -13)
    0x48, 0xff, 0xc0,       // 0d: inc rax
    0xc3,                   // 10: ret
    0x31, 0xc0,             // 11: xor eax, eax
    0xc3,                   // 13: ret
  ];
  const halveContract = makeRecContract("test/halve", halve.length, 16, 16, 128);
  const halveCtx: CallContext = {
    callerRangeId: "halve",
    callerVa: 0x1000,
    targets: [{ rangeId: "halve", entryVa: 0x1000, allowedOffsets: [0], contract: halveContract, callees: ["halve"] }],
  };
  const halveRes = verifyLeaf(halve, FUNC_V2_PROFILE, halveCtx, halveContract);
  assert.equal(halveRes.ok, true, `${halveRes.code}: ${halveRes.message}`);
  assert.equal(halveRes.facts?.maxRecursionDepth, 16);
});

test("positive: mutual bounded recursion even(rdi) <-> odd(rdi) verifies", () => {
  // even(rdi) at 0x1000 calls odd(rdi-1) at 0x1100:
  //   00: 48 85 ff          test rdi, rdi
  //   03: 74 09             jz 0x0e (return 1)
  //   05: 48 ff cf          dec rdi
  //   08: e8 f3 00 00 00    call 0x1100 (rel32 = 0x1100 - 0x100d = 0xf3)
  //   0d: c3                ret
  //   0e: b8 01 00 00 00    mov eax, 1
  //   13: c3                ret
  const evenCode: number[] = [
    0x48, 0x85, 0xff,
    0x74, 0x09,
    0x48, 0xff, 0xcf,
    0xe8, ...le32(0x1100 - 0x100d),
    0xc3,
    0xb8, 0x01, 0x00, 0x00, 0x00,
    0xc3,
  ];
  const evenContract = makeRecContract("test/even", evenCode.length, 12, 12, 104);
  const oddContract = makeRecContract("test/odd", 20, 12, 12, 104);
  const ctx: CallContext = {
    callerRangeId: "even",
    callerVa: 0x1000,
    targets: [
      { rangeId: "odd", entryVa: 0x1100, allowedOffsets: [0], contract: oddContract, callees: ["even"] },
    ],
  };
  const res = verifyLeaf(evenCode, FUNC_V2_PROFILE, ctx, evenContract);
  assert.equal(res.ok, true, `${res.code}: ${res.message}`);
  assert.equal(res.facts?.maxRecursionDepth, 12);
});

test("negative: undeclared recursion, non-decreasing call, missing guard, depth overflow, and stack overflow all fail closed", () => {
  // 1. Missing abi.recursion -> call-cycle
  {
    const noRec = makeRecContract("test/sum_to_n", SUM_TO_N.length, 16, null, 16);
    const ctx: CallContext = {
      callerRangeId: "sum_to_n",
      callerVa: 0x1000,
      targets: [{ rangeId: "sum_to_n", entryVa: 0x1000, allowedOffsets: [0], contract: noRec, callees: ["sum_to_n"] }],
    };
    const res = verifyLeaf(SUM_TO_N, FUNC_V2_PROFILE, ctx, noRec);
    assert.equal(res.ok, false);
    assert.equal(res.code, "call-cycle");
  }

  // 2. Non-decreasing recursive call (omits `dec rdi`, calls self(rdi) directly!) -> recursion-unbounded
  {
    const nonDec: number[] = [
      0x48, 0x85, 0xff,       // 00: test rdi, rdi
      0x74, 0x06,             // 03: jz 0x0b
      0xe8, ...le32(-10),     // 05: call 0x00 (rel32 = -10)
      0xc3,                   // 0a: ret
      0x31, 0xc0,             // 0b: xor eax, eax
      0xc3,                   // 0d: ret
    ];
    const c = makeRecContract("test/nondec", nonDec.length, 8, 8, 8);
    const ctx: CallContext = {
      callerRangeId: "nondec",
      callerVa: 0x1000,
      targets: [{ rangeId: "nondec", entryVa: 0x1000, allowedOffsets: [0], contract: c, callees: ["nondec"] }],
    };
    const res = verifyLeaf(nonDec, FUNC_V2_PROFILE, ctx, c);
    assert.equal(res.ok, false);
    assert.equal(res.code, "recursion-unbounded");
  }

  // 3. Missing base-case guard (`dec rdi; call self` when rdi can be 0 -> unsigned wrap!) -> fails closed
  {
    const unguarded: number[] = [
      0x48, 0xff, 0xcf,       // 00: dec rdi (wraps when rdi == 0!)
      0xe8, ...le32(-8),      // 03: call 0x00
      0xc3,                   // 08: ret
    ];
    const c = makeRecContract("test/unguarded", unguarded.length, 8, 8, 8);
    const ctx: CallContext = {
      callerRangeId: "unguarded",
      callerVa: 0x1000,
      targets: [{ rangeId: "unguarded", entryVa: 0x1000, allowedOffsets: [0], contract: c, callees: ["unguarded"] }],
    };
    const res = verifyLeaf(unguarded, FUNC_V2_PROFILE, ctx, c);
    assert.equal(res.ok, false);
    assert.equal(res.code, "contract-precondition-failed");
  }

  // 3b. Strictly increasing recursive call (`cmp rdi, 7; jae base; inc rdi; call self`) -> recursion-unbounded
  {
    const increasing: number[] = [
      0x48, 0x83, 0xff, 0x07, // 00: cmp rdi, 7
      0x73, 0x09,             // 04: jae 0x0f
      0x48, 0xff, 0xc7,       // 06: inc rdi
      0xe8, ...le32(-14),     // 09: call 0x00
      0xc3,                   // 0e: ret
      0x31, 0xc0,             // 0f: xor eax, eax
      0xc3,                   // 11: ret
    ];
    const c = makeRecContract("test/increasing", increasing.length, 8, 8, 8);
    const ctx: CallContext = {
      callerRangeId: "increasing",
      callerVa: 0x1000,
      targets: [{ rangeId: "increasing", entryVa: 0x1000, allowedOffsets: [0], contract: c, callees: ["increasing"] }],
    };
    const res = verifyLeaf(increasing, FUNC_V2_PROFILE, ctx, c);
    assert.equal(res.ok, false);
    assert.equal(res.code, "recursion-unbounded");
  }

  // 4. Depth overflow: param.max = 32 exceeds max_depth = 16 -> recursion-depth-exceeded
  {
    const deep = makeRecContract("test/sum_to_n", SUM_TO_N.length, 32, 16, 16);
    const ctx: CallContext = {
      callerRangeId: "sum_to_n",
      callerVa: 0x1000,
      targets: [{ rangeId: "sum_to_n", entryVa: 0x1000, allowedOffsets: [0], contract: deep, callees: ["sum_to_n"] }],
    };
    const res = verifyLeaf(SUM_TO_N, FUNC_V2_PROFILE, ctx, deep);
    assert.equal(res.ok, false);
    assert.equal(res.code, "recursion-depth-exceeded");
  }

  // 5. Stack budget exceeded: max_depth = 40 x 16 B + 8 B = 648 B > 512 B FUNC_V2_PROFILE.maxStackBytes -> stack-imbalance
  {
    const bigStack = makeRecContract("test/sum_to_n", SUM_TO_N.length, 40, 40, 16);
    const ctx: CallContext = {
      callerRangeId: "sum_to_n",
      callerVa: 0x1000,
      targets: [{ rangeId: "sum_to_n", entryVa: 0x1000, allowedOffsets: [0], contract: bigStack, callees: ["sum_to_n"] }],
    };
    const res = verifyLeaf(SUM_TO_N, FUNC_V2_PROFILE, ctx, bigStack);
    assert.equal(res.ok, false);
    assert.equal(res.code, "stack-imbalance");
  }

  // 6. Mutual cycle where callee omits abi.recursion -> call-cycle
  {
    const evenCode: number[] = [
      0x48, 0x85, 0xff,
      0x74, 0x09,
      0x48, 0xff, 0xcf,
      0xe8, ...le32(0x1100 - 0x100d),
      0xc3,
      0xb8, 0x01, 0x00, 0x00, 0x00,
      0xc3,
    ];
    const evenContract = makeRecContract("test/even", evenCode.length, 12, 12, 8);
    const oddNoRec = makeRecContract("test/odd", 20, 12, null, 8);
    const ctx: CallContext = {
      callerRangeId: "even",
      callerVa: 0x1000,
      targets: [
        { rangeId: "odd", entryVa: 0x1100, allowedOffsets: [0], contract: oddNoRec, callees: ["even"] },
      ],
    };
    const res = verifyLeaf(evenCode, FUNC_V2_PROFILE, ctx, evenContract);
    assert.equal(res.ok, false);
    assert.equal(res.code, "call-cycle");
  }
});

test("negative: non-recursive callee stack budget, overwritten stack spills, and zero-masked shifts fail closed", () => {
  // (a) Non-recursive helper callee uses 4040 bytes of stack; combined with max_depth=8 * 8 = 64 + 8 + 4040 = 4112 > 4096 -> stack-imbalance!
  {
    // 00: 48 85 ff          test rdi, rdi
    // 03: 74 09             jz base (0x0e)
    // 05: 48 ff cf          dec rdi
    // 08: e8 <self>         call 0x1000 (end=0x0d -> rel = -13)
    // 0d: c3                ret
    // 0e: e8 <helper>       call 0x1200 (end=0x13 -> rel = 0x1ed)
    // 13: c3                ret
    const recWithHelper: number[] = [
      0x48, 0x85, 0xff,
      0x74, 0x09,
      0x48, 0xff, 0xcf,
      0xe8, ...le32(-13),
      0xc3,
      0xe8, ...le32(0x1200 - 0x1013),
      0xc3,
    ];
    const recContract = makeRecContract("test/rec_helper", recWithHelper.length, 8, 8, 8);
    const helperContract = makeRecContract("test/heavy_helper", 16, 8, null, 4040);
    const ctx: CallContext = {
      callerRangeId: "rec_helper",
      callerVa: 0x1000,
      targets: [
        { rangeId: "rec_helper", entryVa: 0x1000, allowedOffsets: [0], contract: recContract, callees: ["rec_helper", "heavy_helper"] },
        { rangeId: "heavy_helper", entryVa: 0x1200, allowedOffsets: [0], contract: helperContract, callees: [] },
      ],
    };
    const res = verifyLeaf(recWithHelper, FUNC_V2_PROFILE, ctx, recContract);
    assert.equal(res.ok, false, "non-recursive callee stack exceeding remaining budget must fail closed");
    assert.equal(res.code, "stack-imbalance");
  }

  // (b) Immediate overwrite of spilled measure slot (`mov qword [rsp], 5`) invalidates the spilled delta -> recursion-unbounded!
  {
    // 00: 48 83 ec 10             sub rsp, 16
    // 04: 48 85 ff                test rdi, rdi
    // 07: 74 1a                   jz base (0x23)
    // 09: 48 ff cf                dec rdi            ; rdi = M_0 - 1
    // 0c: 48 89 3c 24             mov [rsp], rdi     ; spill M_0 - 1
    // 10: 48 c7 04 24 05 00 00 00 mov qword [rsp], 5 ; overwrite spilled slot with constant 5!
    // 18: 48 8b 3c 24             mov rdi, [rsp]     ; reload overwritten slot (NOT M_0 - 1!)
    // 1c: e8 <self>               call 0x1000 (end=0x21 -> rel = -33)
    // 21: eb 02                   jmp done (0x25)
    // 23: 31 c0                   xor eax, eax
    // 25: 48 83 c4 10             add rsp, 16
    // 29: c3                      ret
    const spillOverwrite: number[] = [
      0x48, 0x83, 0xec, 0x10,
      0x48, 0x85, 0xff,
      0x74, 0x1a,
      0x48, 0xff, 0xcf,
      0x48, 0x89, 0x3c, 0x24,
      0x48, 0xc7, 0x04, 0x24, 0x05, 0x00, 0x00, 0x00,
      0x48, 0x8b, 0x3c, 0x24,
      0xe8, ...le32(-33),
      0xeb, 0x02,
      0x31, 0xc0,
      0x48, 0x83, 0xc4, 0x10,
      0xc3,
    ];
    const c = makeRecContract("test/spill_overwrite", spillOverwrite.length, 8, 8, 16);
    const ctx: CallContext = {
      callerRangeId: "spill_overwrite",
      callerVa: 0x1000,
      targets: [
        { rangeId: "spill_overwrite", entryVa: 0x1000, allowedOffsets: [0], contract: c, callees: ["spill_overwrite"] },
      ],
    };
    const res = verifyLeaf(spillOverwrite, FUNC_V2_PROFILE, ctx, c);
    assert.equal(res.ok, false, "overwriting spilled measure slot with immediate must invalidate delta");
    assert.equal(res.code, "recursion-unbounded");
  }

  // (c) Shift whose immediate masks to 0 on x86-64 (`shr rdi, 64` = `48 c1 ef 40` -> shift by 0, infinite recursion!) must fail closed!
  {
    // 00: 48 85 ff          test rdi, rdi
    // 03: 74 0a             jz base (0x0f)
    // 05: 48 c1 ef 40       shr rdi, 64  (64 & 63 === 0 -> no-op!)
    // 09: e8 <self>         call 0x1000 (end=0x0e -> rel = -14)
    // 0e: c3                ret
    // 0f: 31 c0             xor eax, eax
    // 11: c3                ret
    const shiftMaskZero: number[] = [
      0x48, 0x85, 0xff,
      0x74, 0x0a,
      0x48, 0xc1, 0xef, 0x40,
      0xe8, ...le32(-14),
      0xc3,
      0x31, 0xc0,
      0xc3,
    ];
    const c = makeRecContract("test/shr_zero", shiftMaskZero.length, 8, 8, 8);
    const ctx: CallContext = {
      callerRangeId: "shr_zero",
      callerVa: 0x1000,
      targets: [
        { rangeId: "shr_zero", entryVa: 0x1000, allowedOffsets: [0], contract: c, callees: ["shr_zero"] },
      ],
    };
    const res = verifyLeaf(shiftMaskZero, FUNC_V2_PROFILE, ctx, c);
    assert.equal(res.ok, false, "shr by 64 (masks to 0 on x86-64) must never count as measure decrease");
    assert.equal(res.code, "recursion-unbounded");
  }

  // (d) Deallocated stack slot below rsp after `add rsp, 8` and `call helper` MUST NOT retain stale delta:
  //     exact 60-byte repro (`add rsp, 8; call helper; sub rsp, 8; mov rdi, [rsp]; movzx edi, dil; call self`) -> recursion-unbounded!
  {
    const staleSlotCode: number[] = [
      0x48, 0x83, 0xec, 0x08,       // 00: sub rsp, 8
      0x48, 0x85, 0xff,             // 04: test rdi, rdi
      0x74, 0x2c,                   // 07: jz base (0x35)
      0x48, 0xff, 0xcf,             // 09: dec rdi
      0x48, 0x89, 0x3c, 0x24,       // 0c: mov [rsp], rdi
      0x48, 0x83, 0xc4, 0x08,       // 10: add rsp, 8  (deallocates [rsp]!)
      0xe8, 0xe7, 0x01, 0x00, 0x00, // 14: call 0x1200 (helper overwrites old slot with return addr!)
      0x48, 0x83, 0xec, 0x08,       // 19: sub rsp, 8  (re-allocates uninitialized slot!)
      0x48, 0x8b, 0x3c, 0x24,       // 1d: mov rdi, [rsp]
      0x40, 0x0f, 0xb6, 0xff,       // 21: movzx edi, dil
      0x48, 0x83, 0xc4, 0x08,       // 25: add rsp, 8
      0x48, 0x83, 0xff, 0x07,       // 29: cmp rdi, 7
      0x77, 0x0a,                   // 2d: ja base (0x39 -> wait: 0x2f+0x0a=0x39: xor eax,eax; ret)
      0xe8, 0xcc, 0xff, 0xff, 0xff, // 2f: call 0x1000
      0xc3,                         // 34: ret
      0x48, 0x83, 0xc4, 0x08,       // 35: add rsp, 8
      0x31, 0xc0,                   // 39: xor eax, eax
      0xc3,                         // 3b: ret
    ];
    const recC = makeRecContract("test/stale_slot", staleSlotCode.length, 8, 8, 16);
    const helperC = makeRecContract("test/helper_noop", 16, 8, null, 8);
    const ctx: CallContext = {
      callerRangeId: "stale_slot",
      callerVa: 0x1000,
      targets: [
        { rangeId: "stale_slot", entryVa: 0x1000, allowedOffsets: [0], contract: recC, callees: ["stale_slot", "helper_noop"] },
        { rangeId: "helper_noop", entryVa: 0x1200, allowedOffsets: [0], contract: helperC, callees: [] },
      ],
    };
    const res = verifyLeaf(staleSlotCode, FUNC_V2_PROFILE, ctx, recC);
    assert.equal(res.ok, false, "stale stack delta surviving add rsp + call + movzx must fail closed");
    assert.equal(res.code, "recursion-unbounded");
  }

  // (e) Direct self-call to a non-zero `allowed_entry_offsets` (e.g. straight at its own `call` instruction,
  //     skipping `test rdi, rdi` and `dec rdi` on every subsequent activation!) MUST fail closed!
  {
    // 00: 48 85 ff          test rdi, rdi
    // 03: 74 0a             jz base (0x0f)
    // 05: 48 ff cf          dec rdi
    // 08: e8 fb ff ff ff    call 0x1008  (targets itself at +8, skipping dec rdi -> infinite recursion!)
    // 0d: c3                ret
    // 0e: 90                (adjust jz -> 0x0e: 03: 74 09)
    const midSelfCall: number[] = [
      0x48, 0x85, 0xff,
      0x74, 0x09,
      0x48, 0xff, 0xcf,
      0xe8, ...le32(-5), // 0x100d - 5 = 0x1008 (offset +8, the call itself!)
      0xc3,
      0x31, 0xc0,
      0xc3,
    ];
    const c = makeRecContract("test/mid_self_call", midSelfCall.length, 8, 8, 8);
    c.allowed_entry_offsets = [0, 8];
    const ctx: CallContext = {
      callerRangeId: "mid_self_call",
      callerVa: 0x1000,
      targets: [
        {
          rangeId: "mid_self_call",
          entryVa: 0x1000,
          allowedOffsets: [0, 8],
          contract: c,
          callees: ["mid_self_call"],
        },
      ],
    };
    const res = verifyLeaf(midSelfCall, FUNC_V2_PROFILE, ctx, c);
    assert.equal(res.ok, false, "self-call to non-zero allowed entry offset must fail closed");
    assert.equal(res.code, "recursion-unbounded");
  }

  // (f) Mutual recursive call targeting partner at non-zero entry offset (+8) MUST also fail closed!
  {
    const mutualMid: number[] = [
      0x48, 0x85, 0xff,
      0x74, 0x09,
      0x48, 0xff, 0xcf,
      0xe8, ...le32(0x1108 - 0x100d), // calls partner at entryVa + 8!
      0xc3,
      0x31, 0xc0,
      0xc3,
    ];
    const evenC = makeRecContract("test/even_mid", mutualMid.length, 8, 8, 8);
    const oddC = makeRecContract("test/odd_mid", 24, 8, 8, 8);
    oddC.allowed_entry_offsets = [0, 8];
    const ctx: CallContext = {
      callerRangeId: "even_mid",
      callerVa: 0x1000,
      targets: [
        {
          rangeId: "odd_mid",
          entryVa: 0x1100,
          allowedOffsets: [0, 8],
          contract: oddC,
          callees: ["even_mid"],
        },
      ],
    };
    const res = verifyLeaf(mutualMid, FUNC_V2_PROFILE, ctx, evenC);
    assert.equal(res.ok, false, "mutual recursive call to non-zero entry offset must fail closed");
    assert.equal(res.code, "recursion-unbounded");
  }
});

test("positive: balanced push/pop measure spill and partial frame release reload both verify", () => {
  // 1. Balanced `push rdi; ...; pop rdi` spill across a helper call (`push` leaves `srcReg === null`!):
  //   00: 48 85 ff          test rdi, rdi
  //   03: 74 11             jz base (0x16)
  //   05: 48 ff cf          dec rdi            ; delta = -1
  //   08: 57                push rdi           ; spill at -8
  //   09: e8 f2 01 00 00    call 0x1200        ; helper clobbers rdi (end=0x0e -> 0x1200-0x100e=0x1f2)
  //   0e: 5f                pop rdi            ; restore delta = -1
  //   0f: e8 ec ff ff ff    call 0x1000        ; end=0x14 -> rel=-20 = 0xffffffec
  //   14: c3                ret
  //   15: 90                (no nop — adjust jz target to 0x15!)
  const pushPopSpill: number[] = [
    0x48, 0x85, 0xff,
    0x74, 0x10,
    0x48, 0xff, 0xcf,
    0x57,
    0xe8, ...le32(0x1200 - 0x100e),
    0x5f,
    0xe8, ...le32(-20),
    0xc3,
    0x31, 0xc0,
    0xc3,
  ];
  const pushC = makeRecContract("test/push_pop_spill", pushPopSpill.length, 8, 8, 152);
  const helperC = makeRecContract("test/helper_clobber_rdi", 16, 8, null, 8);
  const ctx1: CallContext = {
    callerRangeId: "push_pop_spill",
    callerVa: 0x1000,
    targets: [
      { rangeId: "push_pop_spill", entryVa: 0x1000, allowedOffsets: [0], contract: pushC, callees: ["push_pop_spill", "helper_clobber_rdi"] },
      { rangeId: "helper_clobber_rdi", entryVa: 0x1200, allowedOffsets: [0], contract: helperC, callees: [] },
    ],
  };
  const r1 = verifyLeaf(pushPopSpill, FUNC_V2_PROFILE, ctx1, pushC);
  assert.equal(r1.ok, true, `${r1.code}: ${r1.message}`);
  assert.equal(r1.facts?.maxRecursionDepth, 8);

  // 2. Partial frame release (`sub rsp, 16; mov [rsp+8], rdi; add rsp, 8; mov rdi, [rsp]`):
  //    at `mov [rsp+8], rdi`, `rspDepth=16`, slot offset = `8 - 16 = -8`;
  //    after `add rsp, 8`, `rspDepth=8`, `mov rdi, [rsp]` reads `0 - 8 = -8` (still live above rsp)!
  //   00: 48 83 ec 10          sub rsp, 16
  //   04: 48 85 ff             test rdi, rdi
  //   07: 74 1a                jz base (0x23)
  //   09: 48 ff cf             dec rdi
  //   0c: 48 89 7c 24 08       mov [rsp+8], rdi
  //   11: 48 83 c4 08          add rsp, 8
  //   15: 48 8b 3c 24          mov rdi, [rsp]
  //   19: e8 e2 ff ff ff       call 0x1000 (end=0x1e -> rel=-30 = 0xffffffe2)
  //   1e: 48 83 c4 08          add rsp, 8
  //   22: c3                   ret
  //   23: 31 c0                xor eax, eax
  //   25: 48 83 c4 10          add rsp, 16
  //   29: c3                   ret
  const partialRelease: number[] = [
    0x48, 0x83, 0xec, 0x10,
    0x48, 0x85, 0xff,
    0x74, 0x1a,
    0x48, 0xff, 0xcf,
    0x48, 0x89, 0x7c, 0x24, 0x08,
    0x48, 0x83, 0xc4, 0x08,
    0x48, 0x8b, 0x3c, 0x24,
    0xe8, ...le32(-30),
    0x48, 0x83, 0xc4, 0x08,
    0xc3,
    0x31, 0xc0,
    0x48, 0x83, 0xc4, 0x10,
    0xc3,
  ];
  const partC = makeRecContract("test/partial_release", partialRelease.length, 8, 8, 208);
  const ctx2: CallContext = {
    callerRangeId: "partial_release",
    callerVa: 0x1000,
    targets: [
      { rangeId: "partial_release", entryVa: 0x1000, allowedOffsets: [0], contract: partC, callees: ["partial_release"] },
    ],
  };
  const r2 = verifyLeaf(partialRelease, FUNC_V2_PROFILE, ctx2, partC);
  assert.equal(r2.ok, true, `${r2.code}: ${r2.message}`);
  assert.equal(r2.facts?.maxRecursionDepth, 8);
});
