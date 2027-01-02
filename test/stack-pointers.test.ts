/**
 * Indexed stack addressing, non-escaping stack-buffer pointers (`lea [rsp+k]`,
 * `add dst, sp, #imm`, `rbp`/`x29` frames), `no_capture` callee contracts,
 * mandatory non-escape enforcement, and alias/spill invalidation across both
 * `transfer.ts` and `transfer-ir.ts` on `linux-x86_64` and `linux-aarch64`.
 */
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { test } from "node:test";

import { parseJson } from "../src/catalog/json.ts";
import { validateContract, type RoutineContract } from "../src/catalog/schema.ts";
import { verifyContractBytes } from "../src/catalog/verify.ts";
import { parseCallContext, type CallContext } from "../src/verify/calls.ts";
import { verifyLeaf, type VerifyResult } from "../src/verify/index.ts";
import { FUNC_ARM64_V2_PROFILE, NEON_ARM64_PROFILE } from "../src/verify/isa-arm64.ts";
import { FUNC_V3_PROFILE, LEAF_PROFILE, SIMD_PROFILE, type LeafProfile } from "../src/verify/isa-profile.ts";
import { parseHexInput } from "../src/verify/parse-hex.ts";
import { verifyLeafShadow } from "../src/verify/shadow-ir.ts";

function bytesOf(hex: string): number[] {
  const parsed = parseHexInput(hex);
  assert.equal(parsed.ok, true, "test fixture hex must parse");
  return parsed.ok ? parsed.bytes : [];
}

function a64(words: readonly number[]): string {
  const parts: string[] = [];
  for (let i = 0; i < words.length; i++) {
    const w = words[i]! >>> 0;
    for (let b = 0; b < 4; b++) {
      parts.push(((w >>> (b * 8)) & 0xff).toString(16).padStart(2, "0"));
    }
  }
  return parts.join(" ");
}

function makeContract(raw: Record<string, unknown>): RoutineContract {
  const parsed = parseJson(JSON.stringify(raw));
  if (!parsed.ok) {
    assert.fail(parsed.message);
  }
  const validated = validateContract(parsed.value);
  if (!validated.ok) {
    assert.fail(validated.errors.map((e) => `${e.path}: ${e.message}`).join("; "));
  }
  return validated.value;
}

function makeCallCtx(callerVa: number, targets: readonly { range_id: string; entry_va: number; contract: RoutineContract }[]): CallContext {
  const parsed = parseJson(
    JSON.stringify({
      caller_range_id: "range_caller",
      caller_va: callerVa,
      targets,
    }),
  );
  if (!parsed.ok) {
    assert.fail(parsed.message);
  }
  const ctx = parseCallContext(parsed.value, null);
  if (!ctx.ok) {
    assert.fail(ctx.message);
  }
  return ctx.context;
}

/** Verifies `hex` with both `transfer.ts` and `transfer-ir.ts` via `verifyLeafShadow`, asserting exact parity. */
function verifyBothEngines(
  label: string,
  hex: string,
  profile: LeafProfile,
  callCtx: CallContext | null = null,
  contract: RoutineContract | null = null,
): VerifyResult {
  const bytes = bytesOf(hex);
  const sh = verifyLeafShadow(label, bytes, profile, callCtx, contract);
  assert.equal(
    sh.diff,
    null,
    sh.diff === null
      ? ""
      : `${label}: old=(${String(sh.diff.oldOk)}:${sh.diff.oldCode} "${sh.diff.oldMessage}") vs ir=(${String(sh.diff.irOk)}:${sh.diff.irCode} "${sh.diff.irMessage}")`,
  );
  return sh.oldResult;
}

function baseContractFields(
  id: string,
  target: "linux-x86_64" | "linux-aarch64",
  isaProfile: string,
  codeBytes: number,
  extra: Record<string, unknown>,
): Record<string, unknown> {
  return {
    schema: "zerolang-contract-v1",
    id,
    version: "0.0.0",
    target,
    isa_profile: isaProfile,
    verification_mode: "self_verified",
    code_sha256: "sha256:" + "0".repeat(64),
    code_bytes: codeBytes,
    rodata: null,
    allowed_entry_offsets: [0],
    ...extra,
  };
}

test("indexed stack addressing: x86-64 and AArch64 bounded local stack arrays verify and OOB/saved-reg/unbounded fail closed", () => {
  // x86-64 positive: local uint32_t hist[16] zeroed in a loop via [rsp + rcx*4], then read back:
  //   00: 48 83 ec 40             sub rsp, 64
  //   04: 31 c9                   xor ecx, ecx
  //   06: c7 04 8c 00 00 00 00    mov dword ptr [rsp + rcx*4], 0
  //   0d: 48 ff c1                inc rcx
  //   10: 48 83 f9 10             cmp rcx, 16
  //   14: 72 f0                   jb 0x06
  //   16: 8b 04 24                mov eax, [rsp]
  //   19: 48 83 c4 40             add rsp, 64
  //   1d: c3                      ret
  const HIST_X64 =
    "48 83 ec 40 31 c9 c7 04 8c 00 00 00 00 48 ff c1 48 83 f9 10 72 f0 8b 04 24 48 83 c4 40 c3";
  const okX64 = verifyBothEngines("hist-x64", HIST_X64, SIMD_PROFILE);
  assert.equal(okX64.ok, true, okX64.ok ? "" : okX64.message);

  // x86-64 positive: indexed store into [rsp + rcx*4 + 8] preserves a disjoint spill at [rsp + 0]:
  //   sub rsp, 72; mov [rsp], rdi; xor ecx, ecx;
  //   loop: mov dword ptr [rsp + rcx*4 + 8], 0; inc rcx; cmp rcx, 16; jb loop;
  //   mov rax, [rsp]; test rsi, rsi; jz +2; mov cl, [rax]; add rsp, 72; ret
  const DISJOINT_SPILL_X64 =
    "48 83 ec 48 48 89 3c 24 31 c9 c7 44 8c 08 00 00 00 00 48 ff c1 48 83 f9 10 72 ef 48 8b 04 24 48 85 f6 74 02 8a 08 48 83 c4 48 c3";
  const okDisjoint = verifyBothEngines("hist-disjoint-spill-x64", DISJOINT_SPILL_X64, SIMD_PROFILE);
  assert.equal(okDisjoint.ok, true, okDisjoint.ok ? "" : okDisjoint.message);

  // x86-64 negative: rcx in [0, 16] with 64-byte frame reaches return address at [rsp + 64]
  const OOB_RET_X64 =
    "48 83 ec 40 31 c9 c7 04 8c 00 00 00 00 48 ff c1 48 83 f9 11 72 f0 48 83 c4 40 c3";
  const negRet = verifyBothEngines("hist-oob-ret-x64", OOB_RET_X64, SIMD_PROFILE);
  assert.equal(negRet.ok, false);
  assert.equal(negRet.code, "illegal-memory-access");
  assert.match(negRet.message, /return address/);

  // x86-64 negative: push rbx saves rbx at [1, 8]; sub rsp, 64; rcx in [0, 16] hits [rsp + 64] (saved rbx!)
  const OOB_SAVED_X64 =
    "53 48 83 ec 40 31 c9 c7 04 8c 00 00 00 00 48 ff c1 48 83 f9 11 72 f0 48 83 c4 40 5b c3";
  const negSaved = verifyBothEngines("hist-oob-saved-x64", OOB_SAVED_X64, SIMD_PROFILE);
  assert.equal(negSaved.ok, false);
  assert.equal(negSaved.code, "illegal-memory-access");
  assert.match(negSaved.message, /overlaps rbx/);

  // x86-64 negative: unbounded index rdx
  const UNBOUNDED_X64 = "48 83 ec 40 8b 04 94 48 83 c4 40 c3";
  const negUnbounded = verifyBothEngines("hist-unbounded-x64", UNBOUNDED_X64, SIMD_PROFILE);
  assert.equal(negUnbounded.ok, false);
  assert.equal(negUnbounded.code, "illegal-memory-access");
  assert.match(negUnbounded.message, /no bounded value/);

  // AArch64 positive: sub sp, sp, #64; mov x2, #0; loop: str wzr, [sp, x2, lsl #2]; add x2, x2, #1; cmp x2, #16; b.lo loop; ldr w0, [sp]; add sp, sp, #64; ret
  const HIST_ARM64 = a64([
    0xd10103ff, // sub sp, sp, #64
    0xd2800002, // mov x2, #0
    0xb8227bff, // str wzr, [sp, x2, lsl #2]
    0x91000442, // add x2, x2, #1
    0xf100405f, // cmp x2, #16
    0x54ffffa3, // b.lo -12 (to str)
    0xb94003e0, // ldr w0, [sp]
    0x910103ff, // add sp, sp, #64
    0xd65f03c0, // ret
  ]);
  const okArm64 = verifyBothEngines("hist-arm64", HIST_ARM64, FUNC_ARM64_V2_PROFILE);
  assert.equal(okArm64.ok, true, okArm64.ok ? "" : okArm64.message);

  // AArch64 negative: cmp x2, #17 reaches past 64-byte frame
  const OOB_ARM64 = a64([
    0xd10103ff, // sub sp, sp, #64
    0xd2800002, // mov x2, #0
    0xb8227bff, // str wzr, [sp, x2, lsl #2]
    0x91000442, // add x2, x2, #1
    0xf100445f, // cmp x2, #17
    0x54ffffa3, // b.lo -12
    0x910103ff, // add sp, sp, #64
    0xd65f03c0, // ret
  ]);
  const negArm64 = verifyBothEngines("hist-oob-arm64", OOB_ARM64, FUNC_ARM64_V2_PROFILE);
  assert.equal(negArm64.ok, false);
  assert.equal(negArm64.code, "illegal-memory-access");
});

test("lea [rsp+k] and add dst, sp, #imm form bounded local stack pointers on x86-64 and AArch64", () => {
  // x86-64 positive: sub rsp, 64; lea rdx, [rsp+16]; xor ecx, ecx;
  //   loop: mov dword ptr [rdx + rcx*4], 7; inc rcx; cmp rcx, 12; jb loop;
  //   mov eax, [rdx]; xor edx, edx; add rsp, 64; ret
  const LEA_LOOP_X64 =
    "48 83 ec 40 48 8d 54 24 10 31 c9 c7 04 8a 07 00 00 00 48 ff c1 48 83 f9 0c 72 f0 8b 02 31 d2 48 83 c4 40 c3";
  const okLea = verifyBothEngines("lea-loop-x64", LEA_LOOP_X64, SIMD_PROFILE);
  assert.equal(okLea.ok, true, okLea.ok ? "" : okLea.message);

  // x86-64 negative: lea rdx, [rsp+64] points at return address; dereference [rdx] refused
  const LEA_RET_DEREF = "48 83 ec 40 48 8d 54 24 40 8b 02 48 83 c4 40 c3";
  const negRet = verifyBothEngines("lea-ret-deref-x64", LEA_RET_DEREF, SIMD_PROFILE);
  assert.equal(negRet.ok, false);
  assert.equal(negRet.code, "illegal-memory-access");

  // x86-64 negative: lea rdx, [rsp-16] points into red zone; indirect dereference refused
  const LEA_RZ_DEREF = "48 83 ec 40 48 8d 54 24 f0 8b 02 48 83 c4 40 c3";
  const negRz = verifyBothEngines("lea-rz-deref-x64", LEA_RZ_DEREF, SIMD_PROFILE);
  assert.equal(negRz.ok, false);
  assert.equal(negRz.code, "illegal-memory-access");

  // AArch64 positive: sub sp, sp, #64; add x2, sp, #16; mov w3, #7; str w3, [x2]; ldr w0, [x2]; add sp, sp, #64; ret
  const ADD_SP_ARM64 = a64([
    0xd10103ff, // sub sp, sp, #64
    0x910043e2, // add x2, sp, #16
    0x528000e3, // mov w3, #7
    0xb9000043, // str w3, [x2]
    0xb9400040, // ldr w0, [x2]
    0x910103ff, // add sp, sp, #64
    0xd65f03c0, // ret
  ]);
  const okAddArm64 = verifyBothEngines("add-sp-arm64", ADD_SP_ARM64, FUNC_ARM64_V2_PROFILE);
  assert.equal(okAddArm64.ok, true, okAddArm64.ok ? "" : okAddArm64.message);

  // AArch64 negative: add x2, sp, #64; ldr w0, [x2] reaches past 64-byte frame
  const ADD_SP_OOB_ARM64 = a64([
    0xd10103ff, // sub sp, sp, #64
    0x910103e2, // add x2, sp, #64
    0xb9400040, // ldr w0, [x2]
    0x910103ff, // add sp, sp, #64
    0xd65f03c0, // ret
  ]);
  const negAddArm64 = verifyBothEngines("add-sp-oob-arm64", ADD_SP_OOB_ARM64, FUNC_ARM64_V2_PROFILE);
  assert.equal(negAddArm64.ok, false);
  assert.equal(negAddArm64.code, "illegal-memory-access");
});

test("rbp (x86-64) and x29 (AArch64) frame pointers verify local accesses, spills, and verified epilogue restore", () => {
  // x86-64 positive:
  //   55                   push rbp
  //   48 89 e5             mov rbp, rsp
  //   48 83 ec 40          sub rsp, 64
  //   48 89 7d f8          mov [rbp-8], rdi        ; spill input ptr through rbp
  //   31 c9                xor ecx, ecx
  //   c7 44 8d c0 00000000 mov dword ptr [rbp + rcx*4 - 64], 0 ; rcx in [0, 13] -> [-72, -16) (disjoint from [rbp-8]!)
  //   48 ff c1             inc rcx
  //   48 83 f9 0e          cmp rcx, 14
  //   72 ef                jb loop
  //   48 8b 45 f8          mov rax, [rbp-8]        ; reload preserved input ptr spill!
  //   48 85 f6             test rsi, rsi
  //   74 02                jz +2
  //   8a 08                mov cl, [rax]
  //   48 89 ec             mov rsp, rbp
  //   5d                   pop rbp
  //   c3                   ret
  const RBP_FRAME_X64 =
    "55 48 89 e5 48 83 ec 40 48 89 7d f8 31 c9 c7 44 8d c0 00 00 00 00 48 ff c1 48 83 f9 0e 72 ef 48 8b 45 f8 48 85 f6 74 02 8a 08 48 89 ec 5d c3";
  const okRbp = verifyBothEngines("rbp-frame-x64", RBP_FRAME_X64, SIMD_PROFILE);
  assert.equal(okRbp.ok, true, okRbp.ok ? "" : okRbp.message);

  // x86-64 negative: [rbp+0] overlaps saved rbp
  const RBP_SAVED_X64 = "55 48 89 e5 48 83 ec 10 48 8b 45 00 48 89 ec 5d c3";
  const negRbpSaved = verifyBothEngines("rbp-saved-x64", RBP_SAVED_X64, SIMD_PROFILE);
  assert.equal(negRbpSaved.ok, false);
  assert.equal(negRbpSaved.code, "illegal-memory-access");
  assert.match(negRbpSaved.message, /overlaps rbp/);

  // x86-64 negative: [rbp+8] reaches return address
  const RBP_RET_X64 = "55 48 89 e5 48 83 ec 10 48 8b 45 08 48 89 ec 5d c3";
  const negRbpRet = verifyBothEngines("rbp-ret-x64", RBP_RET_X64, SIMD_PROFILE);
  assert.equal(negRbpRet.ok, false);
  assert.equal(negRbpRet.code, "illegal-memory-access");
  assert.match(negRbpRet.message, /return address/);

  // x86-64 negative: mov rsp, rbp when rbp was clobbered (not a local stack pointer)
  const RBP_CLOBBER_RESTORE = "55 48 89 e5 48 83 ec 10 31 ed 48 89 ec 5d c3";
  const negRbpClob = verifyBothEngines("rbp-clobber-restore-x64", RBP_CLOBBER_RESTORE, SIMD_PROFILE);
  assert.equal(negRbpClob.ok, false);
  assert.equal(negRbpClob.code, "stack-imbalance");

  // AArch64 positive:
  //   stp x29, x30, [sp, #-16]!
  //   mov x29, sp
  //   sub sp, sp, #64
  //   stur x0, [x29, #-8]       ; spill input ptr through x29
  //   ldur x2, [x29, #-8]       ; reload preserved input ptr!
  //   cbz x1, +8
  //   ldrb w3, [x2]
  //   mov sp, x29
  //   ldp x29, x30, [sp], #16
  //   ret
  const X29_FRAME_ARM64 = a64([
    0xa9bf7bfd, // stp x29, x30, [sp, #-16]!
    0x910003fd, // mov x29, sp
    0xd10103ff, // sub sp, sp, #64
    0xf81f83a0, // stur x0, [x29, #-8]
    0xf85f83a2, // ldur x2, [x29, #-8]
    0xb4000041, // cbz x1, +8
    0x39400043, // ldrb w3, [x2]
    0x910003bf, // mov sp, x29
    0xa8c17bfd, // ldp x29, x30, [sp], #16
    0xd65f03c0, // ret
  ]);
  const okX29 = verifyBothEngines("x29-frame-arm64", X29_FRAME_ARM64, FUNC_ARM64_V2_PROFILE);
  assert.equal(okX29.ok, true, okX29.ok ? "" : okX29.message);

  // AArch64 negative: mov sp, x29 after clobbering x29
  const X29_CLOBBER_ARM64 = a64([
    0xa9bf7bfd, // stp x29, x30, [sp, #-16]!
    0x910003fd, // mov x29, sp
    0xd10103ff, // sub sp, sp, #64
    0xd280001d, // mov x29, #0
    0x910003bf, // mov sp, x29
    0xa8c17bfd, // ldp x29, x30, [sp], #16
    0xd65f03c0, // ret
  ]);
  const negX29 = verifyBothEngines("x29-clobber-arm64", X29_CLOBBER_ARM64, FUNC_ARM64_V2_PROFILE);
  assert.equal(negX29.ok, false);
  assert.equal(negX29.code, "stack-imbalance");
});

test("no_capture contract schema and call-site enforcement (x86-64 and AArch64)", () => {
  // Schema negative: ptr_alias return cannot alias a no_capture parameter
  const badSchemaParsed = parseJson(
    JSON.stringify(
      baseContractFields("test/bad_alias", "linux-x86_64", "zerolang-leaf-v1", 4, {
        abi: {
          params: [
            {
              reg: "rdi",
              name: "dst",
              kind: "ptr",
              access: "write",
              regions: ["scratch", "stack"],
              span_bytes: { op: "const", value: 32 },
              align: 8,
              nullable: false,
              no_capture: true,
            },
          ],
          returns: [{ reg: "rax", name: "out", kind: "ptr_alias", same_as_param: "rdi" }],
          clobbers: ["rax"],
          preserves: ["rbx", "rbp", "rsp", "r12", "r13", "r14", "r15"],
          stack_bytes: 0,
          stack_align: 8,
        },
        memory: { side_effect_class: "mem_write", disjoint_pairs: [], writes_only_declared_params: true },
        termination: { kind: "straight_line", max_iterations: null },
      }),
    ),
  );
  assert.equal(badSchemaParsed.ok, true);
  if (badSchemaParsed.ok) {
    const val = validateContract(badSchemaParsed.value);
    assert.equal(val.ok, false);
  }

  // Helper callee contract factory (x86-64): writes 32 bytes at rdi with align 16
  const makeX64Callee = (noCapture: boolean, align: 1 | 8 | 16 = 16, spanBytes: number = 32): RoutineContract =>
    makeContract(
      baseContractFields("test/init_buf", "linux-x86_64", "zerolang-simd-v1", 16, {
        abi: {
          params: [
            {
              reg: "rdi",
              name: "dst",
              kind: "ptr",
              access: "write",
              regions: ["scratch", "stack"],
              span_bytes: { op: "const", value: spanBytes },
              align,
              nullable: false,
              ...(noCapture ? { no_capture: true } : {}),
            },
          ],
          returns: [{ reg: "rax", name: "rc", kind: "int", width: 64, signed: false, min: 0, max: 1 }],
          clobbers: ["rax", "flags"],
          preserves: ["rbx", "rbp", "rsp", "r12", "r13", "r14", "r15", "rsi", "rdi", "rcx", "rdx", "r8", "r9", "r10", "r11"],
          stack_bytes: 0,
          stack_align: 16,
        },
        memory: { side_effect_class: "mem_write", disjoint_pairs: [], writes_only_declared_params: true },
        termination: { kind: "straight_line", max_iterations: null },
      }),
    );

  // x86-64 caller at VA 0x1000:
  //   00: 48 83 ec 48       sub rsp, 72        ; rspOffset=72, (8-72)%16==0 -> rsp is 16B aligned, call at (72+8)%16==0
  //   04: 48 8d 7c 24 10    lea rdi, [rsp+16]  ; off=-56, (8-56)%16==0 (16B aligned), 32B covers depths [25, 56]
  //   09: e8 f2 00 00 00    call 0x1100        ; next=0x100e, rel32=0xf2
  //   0e: 48 83 c4 48       add rsp, 72
  //   12: c3                ret
  const CALL_STACK_X64 = "48 83 ec 48 48 8d 7c 24 10 e8 f2 00 00 00 48 83 c4 48 c3";

  // Positive: callee declares no_capture: true
  const ctxNoCap = makeCallCtx(0x1000, [{ range_id: "cat_init", entry_va: 0x1100, contract: makeX64Callee(true) }]);
  const okCall = verifyBothEngines("call-stack-nocap-x64", CALL_STACK_X64, SIMD_PROFILE, ctxNoCap);
  assert.equal(okCall.ok, true, okCall.ok ? "" : okCall.message);

  // Negative: callee omits no_capture: true -> REFUSED
  const ctxCap = makeCallCtx(0x1000, [{ range_id: "cat_init", entry_va: 0x1100, contract: makeX64Callee(false) }]);
  const negNoCap = verifyBothEngines("call-stack-missing-nocap-x64", CALL_STACK_X64, SIMD_PROFILE, ctxCap);
  assert.equal(negNoCap.ok, false);
  assert.equal(negNoCap.code, "contract-precondition-failed");
  assert.match(negNoCap.message, /no_capture/);

  // Negative: span exceeds live frame (span=64 from [rsp+16] reaches 80 > 72)
  const ctxOob = makeCallCtx(0x1000, [{ range_id: "cat_init", entry_va: 0x1100, contract: makeX64Callee(true, 16, 64) }]);
  const negOob = verifyBothEngines("call-stack-span-oob-x64", CALL_STACK_X64, SIMD_PROFILE, ctxOob);
  assert.equal(negOob.ok, false);
  assert.equal(negOob.code, "contract-precondition-failed");

  // Negative: misaligned local stack pointer ([rsp+8] is only 8B aligned, callee needs 16B)
  const CALL_MISALIGN_X64 = "48 83 ec 48 48 8d 7c 24 08 e8 f2 00 00 00 48 83 c4 48 c3";
  const negAlign = verifyBothEngines("call-stack-align-x64", CALL_MISALIGN_X64, SIMD_PROFILE, ctxNoCap);
  assert.equal(negAlign.ok, false);
  assert.equal(negAlign.code, "contract-precondition-failed");
  assert.match(negAlign.message, /alignment/);

  // Negative: local stack buffer overlaps pushed savedReg (push rbx; sub rsp, 64; lea rdi, [rsp+48]; call span=32 -> hits [1, 8])
  //   00: 53                push rbx           ; savedReg at [1, 8]
  //   01: 48 83 ec 40       sub rsp, 64        ; rspOffset=72
  //   05: 48 8d 7c 24 30    lea rdi, [rsp+48]  ; off=-24, span 32 -> depths [-7, 24] -> OOB; try [rsp+40] span 32 -> depths [1, 32] overlaps [1, 8]!
  //   0a: e8 f1 00 00 00    call 0x1100        ; next=0x100f, rel32=0xf1
  //   0f: 48 83 c4 40       add rsp, 64
  //   13: 5b                pop rbx
  //   14: c3                ret
  const CALL_SAVED_X64 = "53 48 83 ec 40 48 8d 7c 24 28 e8 f1 00 00 00 48 83 c4 40 5b c3";
  const ctxAlign8 = makeCallCtx(0x1000, [{ range_id: "cat_init", entry_va: 0x1100, contract: makeX64Callee(true, 8, 32) }]);
  const negSavedCall = verifyBothEngines("call-stack-saved-overlap-x64", CALL_SAVED_X64, SIMD_PROFILE, ctxAlign8);
  assert.equal(negSavedCall.ok, false);
  assert.equal(negSavedCall.code, "contract-precondition-failed");
  assert.match(negSavedCall.message, /saved/);

  // Positive + negative disjoint_pairs on two slices of the same local stack frame:
  const disjointCallee = makeContract(
    baseContractFields("test/copy32", "linux-x86_64", "zerolang-simd-v1", 16, {
      abi: {
        params: [
          {
            reg: "rdi",
            name: "dst",
            kind: "ptr",
            access: "write",
            regions: ["scratch", "stack"],
            span_bytes: { op: "const", value: 32 },
            align: 8,
            nullable: false,
            no_capture: true,
          },
          {
            reg: "rsi",
            name: "src",
            kind: "ptr",
            access: "read",
            regions: ["buf", "scratch", "stack"],
            span_bytes: { op: "const", value: 32 },
            align: 8,
            nullable: false,
            no_capture: true,
          },
        ],
        returns: [],
        clobbers: ["flags"],
        preserves: ["rbx", "rbp", "rsp", "r12", "r13", "r14", "r15", "rdi", "rsi", "rax", "rcx", "rdx", "r8", "r9", "r10", "r11"],
        stack_bytes: 0,
        stack_align: 16,
      },
      memory: { side_effect_class: "mem_write", disjoint_pairs: [["rdi", "rsi"]], writes_only_declared_params: true },
      termination: { kind: "straight_line", max_iterations: null },
    }),
  );
  const ctxDisjoint = makeCallCtx(0x1000, [{ range_id: "cat_copy32", entry_va: 0x1100, contract: disjointCallee }]);
  //   00: 48 83 ec 48       sub rsp, 72
  //   04: 48 8d 3c 24       lea rdi, [rsp]     ; [-72, -40)
  //   08: 48 8d 74 24 20    lea rsi, [rsp+32]  ; [-40, -8) -> disjoint!
  //   0d: e8 ee 00 00 00    call 0x1100        ; next=0x1012, rel32=0xee
  //   12: 48 83 c4 48       add rsp, 72
  //   16: c3                ret
  const CALL_DISJOINT_OK = "48 83 ec 48 48 8d 3c 24 48 8d 74 24 20 e8 ee 00 00 00 48 83 c4 48 c3";
  const okDisjointCall = verifyBothEngines("call-stack-disjoint-ok", CALL_DISJOINT_OK, SIMD_PROFILE, ctxDisjoint);
  assert.equal(okDisjointCall.ok, true, okDisjointCall.ok ? "" : okDisjointCall.message);

  // Overlapping slices: rdi=[rsp], rsi=[rsp+16] -> REFUSED (aliasing-unproven)
  const CALL_DISJOINT_BAD = "48 83 ec 48 48 8d 3c 24 48 8d 74 24 10 e8 ee 00 00 00 48 83 c4 48 c3";
  const negDisjointCall = verifyBothEngines("call-stack-disjoint-bad", CALL_DISJOINT_BAD, SIMD_PROFILE, ctxDisjoint);
  assert.equal(negDisjointCall.ok, false);
  assert.equal(negDisjointCall.code, "aliasing-unproven");

  // Negative: tail call passing local stack pointer (even with no_capture: true) -> REFUSED
  const TAIL_STACK_X64 = "48 8d 3c 24 e9 f7 00 00 00"; // lea rdi, [rsp]; jmp 0x1100 (next=0x1009, rel32=0xf7)
  const ctxZeroSpan = makeCallCtx(0x1000, [{ range_id: "cat_init", entry_va: 0x1100, contract: makeX64Callee(true, 1, 0) }]);
  const negTail = verifyBothEngines("tail-call-stack-x64", TAIL_STACK_X64, SIMD_PROFILE, ctxZeroSpan);
  assert.equal(negTail.ok, false);
  assert.equal(negTail.code, "contract-precondition-failed");

  // AArch64 positive + negative: passing add x0, sp, #16 to a no_capture callee
  const makeArm64Callee = (noCapture: boolean): RoutineContract =>
    makeContract(
      baseContractFields("test/init_arm64", "linux-aarch64", "zerolang-func-arm64-v2", 16, {
        abi: {
          params: [
            {
              reg: "x0",
              name: "dst",
              kind: "ptr",
              access: "write",
              regions: ["scratch", "stack"],
              span_bytes: { op: "const", value: 32 },
              align: 16,
              nullable: false,
              ...(noCapture ? { no_capture: true } : {}),
            },
          ],
          returns: [{ reg: "x0", name: "rc", kind: "int", width: 64, signed: false, min: 0, max: 1 }],
          clobbers: ["x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7", "x8", "x9", "x10", "x11", "x12", "x13", "x14", "x15", "x16", "x17", "flags"],
          preserves: ["x18", "x19", "x20", "x21", "x22", "x23", "x24", "x25", "x26", "x27", "x28", "x29", "x30", "sp"],
          stack_bytes: 0,
          stack_align: 16,
        },
        memory: { side_effect_class: "mem_write", disjoint_pairs: [], writes_only_declared_params: true },
        termination: { kind: "straight_line", max_iterations: null },
      }),
    );
  // Caller at 0x1000, bl at offset 0x0c -> target 0x1100 (delta = 0xf4 = 61 words = 0x3d -> 0x9400003d)
  const CALL_STACK_ARM64 = a64([
    0xa9bf7bfd, // 00: stp x29, x30, [sp, #-16]!
    0xd10103ff, // 04: sub sp, sp, #64
    0x910043e0, // 08: add x0, sp, #16
    0x9400003d, // 0c: bl +0xf4 (-> 0x1100)
    0x910103ff, // 10: add sp, sp, #64
    0xa8c17bfd, // 14: ldp x29, x30, [sp], #16
    0xd65f03c0, // 18: ret
  ]);
  const armCtxOk = makeCallCtx(0x1000, [{ range_id: "cat_arm", entry_va: 0x1100, contract: makeArm64Callee(true) }]);
  const okArmCall = verifyBothEngines("call-stack-nocap-arm64", CALL_STACK_ARM64, FUNC_ARM64_V2_PROFILE, armCtxOk);
  assert.equal(okArmCall.ok, true, okArmCall.ok ? "" : okArmCall.message);

  const armCtxBad = makeCallCtx(0x1000, [{ range_id: "cat_arm", entry_va: 0x1100, contract: makeArm64Callee(false) }]);
  const negArmCall = verifyBothEngines("call-stack-missing-nocap-arm64", CALL_STACK_ARM64, FUNC_ARM64_V2_PROFILE, armCtxBad);
  assert.equal(negArmCall.ok, false);
  assert.equal(negArmCall.code, "contract-precondition-failed");
  assert.match(negArmCall.message, /no_capture/);
});

test("mandatory non-escape invariant: storing to non-stack memory, XMM laundering, and returning stack or no_capture pointers are unconditionally refused", () => {
  const scratchContractX64 = (noCaptureRsi: boolean = false, retU64: boolean = false): RoutineContract =>
    makeContract(
      baseContractFields("test/escape_x64", "linux-x86_64", "zerolang-simd-v1", 64, {
        abi: {
          params: [
            {
              reg: "rdi",
              name: "out",
              kind: "ptr",
              access: "write",
              regions: ["scratch"],
              span_bytes: { op: "const", value: 64 },
              align: 8,
              nullable: false,
            },
            {
              reg: "rsi",
              name: "arg",
              kind: "ptr",
              access: "readwrite",
              regions: ["scratch", "stack"],
              span_bytes: { op: "const", value: 32 },
              align: 8,
              nullable: false,
              ...(noCaptureRsi ? { no_capture: true } : {}),
            },
          ],
          returns: retU64
            ? [{ reg: "rax", name: "r", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_u64" }]
            : [],
          clobbers: ["rax", "rcx", "flags"],
          preserves: ["rbx", "rbp", "rsp", "r12", "r13", "r14", "r15", "rdi", "rsi", "rdx", "r8", "r9", "r10", "r11"],
          stack_bytes: 64,
          stack_align: 8,
        },
        memory: { side_effect_class: "mem_write", disjoint_pairs: [], writes_only_declared_params: true },
        termination: { kind: "straight_line", max_iterations: null },
      }),
    );

  // (a) x86-64: storing lea [rsp+16] into non-stack memory [rdi] -> REFUSED
  const ESCAPE_STORE_X64 = "48 83 ec 40 48 8d 44 24 10 48 89 07 48 83 c4 40 c3";
  const rStore = verifyBothEngines("escape-store-x64", ESCAPE_STORE_X64, SIMD_PROFILE, null, scratchContractX64());
  assert.equal(rStore.ok, false);
  assert.equal(rStore.code, "illegal-memory-access");
  assert.match(rStore.message, /non-escaping/);

  // (a) x86-64: storing rsp directly into non-stack memory [rdi] -> REFUSED
  const ESCAPE_RSP_X64 = "48 83 ec 40 48 89 27 48 83 c4 40 c3";
  const rRsp = verifyBothEngines("escape-rsp-x64", ESCAPE_RSP_X64, SIMD_PROFILE, null, scratchContractX64());
  assert.equal(rRsp.ok, false);
  assert.equal(rRsp.code, "illegal-memory-access");
  assert.match(rRsp.message, /non-escaping/);

  // (a) x86-64: GPR->XMM laundering (movq xmm0, rax) -> REFUSED
  const ESCAPE_XMM_X64 = "48 83 ec 40 48 8d 44 24 10 66 48 0f 6e c0 48 83 c4 40 c3";
  const rXmm = verifyBothEngines("escape-xmm-x64", ESCAPE_XMM_X64, SIMD_PROFILE);
  assert.equal(rXmm.ok, false);
  assert.equal(rXmm.code, "illegal-memory-access");
  assert.match(rXmm.message, /vector or mask/);

  // (a) x86-64: callee with no_capture: true on rsi stores rsi into [rdi] -> REFUSED
  const CALLEE_STORE_NOCAP_X64 = "48 89 37 c3";
  const rCalleeStore = verifyBothEngines(
    "callee-store-nocap-x64",
    CALLEE_STORE_NOCAP_X64,
    SIMD_PROFILE,
    null,
    scratchContractX64(true),
  );
  assert.equal(rCalleeStore.ok, false);
  assert.equal(rCalleeStore.code, "illegal-memory-access");
  assert.match(rCalleeStore.message, /non-escaping/);

  // (d) x86-64: callee with no_capture: true on rsi returns rsi in rax (even as profile.max_u64 int!) -> REFUSED
  const CALLEE_RET_NOCAP_X64 = "48 89 f0 c3";
  const rCalleeRet = verifyBothEngines(
    "callee-ret-nocap-x64",
    CALLEE_RET_NOCAP_X64,
    SIMD_PROFILE,
    null,
    scratchContractX64(true, true),
  );
  assert.equal(rCalleeRet.ok, false);
  assert.equal(rCalleeRet.code, "return-value");
  assert.match(rCalleeRet.message, /non-escaping/);

  // (d) x86-64: returning lea rax, [rsp] without contract -> REFUSED
  const RET_STACK_LEAF = "48 8d 04 24 c3";
  const rRetLeaf = verifyBothEngines("ret-stack-leaf-x64", RET_STACK_LEAF, LEAF_PROFILE);
  assert.equal(rRetLeaf.ok, false);
  assert.equal(rRetLeaf.code, "return-value");
  assert.match(rRetLeaf.message, /non-escaping/);

  // (d) x86-64: returning lea rax, [rsp] with profile.max_u64 contract -> REFUSED
  const rRetContract = verifyBothEngines(
    "ret-stack-u64-x64",
    RET_STACK_LEAF,
    SIMD_PROFILE,
    null,
    scratchContractX64(false, true),
  );
  assert.equal(rRetContract.ok, false);
  assert.equal(rRetContract.code, "return-value");

  // (a) & (d) AArch64: storing add x2, sp, #16 to [x0] and returning mov x0, sp -> REFUSED
  const scratchArm64 = makeContract(
    baseContractFields("test/escape_arm64", "linux-aarch64", "zerolang-func-arm64-v2", 64, {
      abi: {
        params: [
          {
            reg: "x0",
            name: "out",
            kind: "ptr",
            access: "write",
            regions: ["scratch"],
            span_bytes: { op: "const", value: 64 },
            align: 8,
            nullable: false,
          },
          {
            reg: "x1",
            name: "arg",
            kind: "ptr",
            access: "readwrite",
            regions: ["scratch", "stack"],
            span_bytes: { op: "const", value: 32 },
            align: 8,
            nullable: false,
            no_capture: true,
          },
        ],
        returns: [],
        clobbers: ["x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7", "x8", "x9", "x10", "x11", "x12", "x13", "x14", "x15", "x16", "x17", "flags"],
        preserves: ["x18", "x19", "x20", "x21", "x22", "x23", "x24", "x25", "x26", "x27", "x28", "x29", "x30", "sp"],
        stack_bytes: 64,
        stack_align: 16,
      },
      memory: { side_effect_class: "mem_write", disjoint_pairs: [], writes_only_declared_params: true },
      termination: { kind: "straight_line", max_iterations: null },
    }),
  );
  const ESCAPE_STORE_ARM64 = a64([
    0xd10103ff, // sub sp, sp, #64
    0x910043e2, // add x2, sp, #16
    0xf9000002, // str x2, [x0]
    0x910103ff, // add sp, sp, #64
    0xd65f03c0, // ret
  ]);
  const rArmStore = verifyBothEngines("escape-store-arm64", ESCAPE_STORE_ARM64, FUNC_ARM64_V2_PROFILE, null, scratchArm64);
  assert.equal(rArmStore.ok, false);
  assert.equal(rArmStore.code, "illegal-memory-access");
  assert.match(rArmStore.message, /non-escaping/);

  const CALLEE_STORE_NOCAP_ARM64 = a64([
    0xf9000001, // str x1, [x0]
    0xd65f03c0, // ret
  ]);
  const rArmNoCap = verifyBothEngines("callee-store-nocap-arm64", CALLEE_STORE_NOCAP_ARM64, FUNC_ARM64_V2_PROFILE, null, scratchArm64);
  assert.equal(rArmNoCap.ok, false);
  assert.equal(rArmNoCap.code, "illegal-memory-access");

  const RET_STACK_ARM64 = a64([
    0x910003e0, // mov x0, sp
    0xd65f03c0, // ret
  ]);
  const rArmRet = verifyBothEngines("ret-stack-arm64", RET_STACK_ARM64, FUNC_ARM64_V2_PROFILE);
  assert.equal(rArmRet.ok, false);
  assert.equal(rArmRet.code, "return-value");

  // Unwaivable: even via verifyLeaf, non-escape refusal is enforced
  const leafCheck = verifyLeaf(bytesOf(RET_STACK_LEAF), LEAF_PROFILE);
  assert.equal(leafCheck.ok, false);
  assert.equal(leafCheck.code, "return-value");
});

test("alias and spill invalidation on partial overlap, frame deallocation/reuse, calls/red-zone loss, and saved-slot creation", () => {
  // 1. Partial overlap via stack pointer invalidates 8-byte pointer spill at [rsp+16]
  //   sub rsp, 32; mov [rsp+16], rdi; lea rdx, [rsp+20]; mov dword ptr [rdx], 0;
  //   mov rax, [rsp+16]; test rsi, rsi; jz +2; mov cl, [rax]; add rsp, 32; ret
  const PARTIAL_PTR_SPILL =
    "48 83 ec 20 48 89 7c 24 10 48 8d 54 24 14 c7 02 00 00 00 00 48 8b 44 24 10 48 85 f6 74 02 8a 08 48 83 c4 20 c3";
  const rPartial = verifyBothEngines("partial-ptr-overlap-x64", PARTIAL_PTR_SPILL, SIMD_PROFILE);
  assert.equal(rPartial.ok, false);
  assert.equal(rPartial.code, "illegal-memory-access");
  assert.match(rPartial.message, /not a proven pointer/);

  // 2a. Frame deallocation + reuse invalidates stack pointer held in register r8:
  //   sub rsp, 64; lea r8, [rsp+16]; add rsp, 64; sub rsp, 64; mov dword ptr [r8], 0; add rsp, 64; ret
  const DEALLOC_REUSE_REG =
    "48 83 ec 40 4c 8d 44 24 10 48 83 c4 40 48 83 ec 40 41 c7 00 00 00 00 00 48 83 c4 40 c3";
  const rDeallocReg = verifyBothEngines("dealloc-reuse-reg-x64", DEALLOC_REUSE_REG, SIMD_PROFILE);
  assert.equal(rDeallocReg.ok, false);
  assert.equal(rDeallocReg.code, "illegal-memory-access");
  assert.match(rDeallocReg.message, /not a proven pointer/);

  // 2b. Frame deallocation + reuse ALSO invalidates dangling stack pointer held in a surviving spill slot!
  //   sub rsp, 64; lea r8, [rsp+0]; mov [rsp+48], r8; add rsp, 32; sub rsp, 32;
  //   mov r9, [rsp+48]; mov dword ptr [r9], 0; add rsp, 64; ret
  const DEALLOC_REUSE_SPILL =
    "48 83 ec 40 4c 8d 04 24 4c 89 44 24 30 48 83 c4 20 48 83 ec 20 4c 8b 4c 24 30 41 c7 01 00 00 00 00 48 83 c4 40 c3";
  const rDeallocSpill = verifyBothEngines("dealloc-reuse-spill-x64", DEALLOC_REUSE_SPILL, SIMD_PROFILE);
  assert.equal(rDeallocSpill.ok, false);
  assert.equal(rDeallocSpill.code, "illegal-memory-access");
  assert.match(rDeallocSpill.message, /not a proven pointer/);

  // 3a. Call invalidates red-zone stack pointer (even if later frame allocation makes depth look live)
  const pureCallee = makeContract(
    baseContractFields("test/noop", "linux-x86_64", "zerolang-simd-v1", 4, {
      abi: {
        params: [],
        returns: [],
        clobbers: ["flags"],
        preserves: ["rbx", "rbp", "rsp", "r12", "r13", "r14", "r15", "rdi", "rsi", "rax", "rcx", "rdx", "r8", "r9", "r10", "r11"],
        stack_bytes: 0,
        stack_align: 16,
      },
      memory: { side_effect_class: "pure", disjoint_pairs: [], writes_only_declared_params: true },
      termination: { kind: "straight_line", max_iterations: null },
    }),
  );
  const ctxPure = makeCallCtx(0x1000, [{ range_id: "cat_noop", entry_va: 0x1100, contract: pureCallee }]);
  //   00: 48 83 ec 08          sub rsp, 8
  //   04: 4c 8d 44 24 f0       lea r8, [rsp-16]  ; red-zone stack ptr (off=-24 < -8)
  //   09: e8 f2 00 00 00       call 0x1100       ; invalidates r8!
  //   0e: 48 83 ec 20          sub rsp, 32       ; rspOffset=40 now covers -24
  //   12: 41 c7 00 00 00 00 00 mov dword ptr [r8], 0
  //   19: 48 83 c4 28          add rsp, 40
  //   1d: c3                   ret
  const CALL_REDZONE_ALIAS =
    "48 83 ec 08 4c 8d 44 24 f0 e8 f2 00 00 00 48 83 ec 20 41 c7 00 00 00 00 00 48 83 c4 28 c3";
  const rCallRz = verifyBothEngines("call-redzone-alias-x64", CALL_REDZONE_ALIAS, SIMD_PROFILE, ctxPure);
  assert.equal(rCallRz.ok, false);
  assert.equal(rCallRz.code, "illegal-memory-access");
  assert.match(rCallRz.message, /not a proven pointer/);

  // 3b. Writable callee passed a local stack pointer invalidates overlapping caller spill slots!
  const writeCallee = makeContract(
    baseContractFields("test/write32", "linux-x86_64", "zerolang-simd-v1", 8, {
      abi: {
        params: [
          {
            reg: "rdi",
            name: "dst",
            kind: "ptr",
            access: "write",
            regions: ["scratch", "stack"],
            span_bytes: { op: "const", value: 32 },
            align: 8,
            nullable: false,
            no_capture: true,
          },
        ],
        returns: [],
        clobbers: ["flags"],
        preserves: ["rbx", "rbp", "rsp", "r12", "r13", "r14", "r15", "rdi", "rsi", "rax", "rcx", "rdx", "r8", "r9", "r10", "r11"],
        stack_bytes: 0,
        stack_align: 16,
      },
      memory: { side_effect_class: "mem_write", disjoint_pairs: [], writes_only_declared_params: true },
      termination: { kind: "straight_line", max_iterations: null },
    }),
  );
  const ctxWrite = makeCallCtx(0x1000, [{ range_id: "cat_w32", entry_va: 0x1100, contract: writeCallee }]);
  //   00: 48 83 ec 48          sub rsp, 72
  //   04: 48 89 7c 24 10       mov [rsp+16], rdi     ; spill input ptr at [rsp+16]
  //   09: 48 8d 7c 24 10       lea rdi, [rsp+16]     ; pass [rsp+16..48) as writable!
  //   0e: e8 ed 00 00 00       call 0x1100           ; next=0x1013, rel32=0xed -> invalidates [rsp+16]!
  //   13: 48 8b 44 24 10       mov rax, [rsp+16]     ; reload must be top!
  //   18: 48 85 f6             test rsi, rsi
  //   1b: 74 02                jz +2
  //   1d: 8a 08                mov cl, [rax]
  //   1f: 48 83 c4 48          add rsp, 72
  //   23: c3                   ret
  const CALL_CLOBBERS_SPILL =
    "48 83 ec 48 48 89 7c 24 10 48 8d 7c 24 10 e8 ed 00 00 00 48 8b 44 24 10 48 85 f6 74 02 8a 08 48 83 c4 48 c3";
  const rCallSpill = verifyBothEngines("call-clobbers-stack-spill-x64", CALL_CLOBBERS_SPILL, SIMD_PROFILE, ctxWrite);
  assert.equal(rCallSpill.ok, false);
  assert.equal(rCallSpill.code, "illegal-memory-access");
  assert.match(rCallSpill.message, /not a proven pointer/);

  // 4. Saved-slot creation invalidates pre-existing alias pointing into that slot:
  //   lea r8, [rsp-8]; push rbx (creates savedReg at [1, 8], invalidating r8!); pop rbx;
  //   sub rsp, 16; mov dword ptr [r8], 0; add rsp, 16; ret
  const SAVED_SLOT_INVALIDATES =
    "4c 8d 44 24 f8 53 5b 48 83 ec 10 41 c7 00 00 00 00 00 48 83 c4 10 c3";
  const rSavedInv = verifyBothEngines("saved-slot-invalidates-x64", SAVED_SLOT_INVALIDATES, SIMD_PROFILE);
  assert.equal(rSavedInv.ok, false);
  assert.equal(rSavedInv.code, "illegal-memory-access");
  assert.match(rSavedInv.message, /not a proven pointer/);

  // 5. Untrackable 4-byte partial local-stack store of a non-escaping pointer is refused (prevents spill laundering)
  const PARTIAL_STACK_PTR_SPILL = "48 83 ec 20 48 8d 44 24 10 89 04 24 48 83 c4 20 c3";
  const rPartialSpill = verifyBothEngines("partial-stack-ptr-spill-x64", PARTIAL_STACK_PTR_SPILL, SIMD_PROFILE);
  assert.equal(rPartialSpill.ok, false);
  assert.equal(rPartialSpill.code, "illegal-memory-access");
  assert.match(rPartialSpill.message, /untracked local stack slot/);

  // 6. Forwarding a no_capture parameter to a sub-callee requires no_capture: true on the sub-callee
  const callerWithNoCap = makeContract(
    baseContractFields("test/fwd_caller", "linux-x86_64", "zerolang-simd-v1", 32, {
      abi: {
        params: [
          {
            reg: "rdi",
            name: "buf",
            kind: "ptr",
            access: "write",
            regions: ["scratch", "stack"],
            span_bytes: { op: "const", value: 32 },
            align: 8,
            nullable: false,
            no_capture: true,
          },
        ],
        returns: [],
        clobbers: ["flags"],
        preserves: ["rbx", "rbp", "rsp", "r12", "r13", "r14", "r15", "rdi", "rsi", "rax", "rcx", "rdx", "r8", "r9", "r10", "r11"],
        stack_bytes: 8,
        stack_align: 16,
      },
      memory: { side_effect_class: "mem_write", disjoint_pairs: [], writes_only_declared_params: true },
      termination: { kind: "straight_line", max_iterations: null },
    }),
  );
  const subCalleeCapturing = makeContract(
    baseContractFields("test/sub_cap", "linux-x86_64", "zerolang-simd-v1", 8, {
      abi: {
        params: [
          {
            reg: "rdi",
            name: "dst",
            kind: "ptr",
            access: "write",
            regions: ["scratch", "stack"],
            span_bytes: { op: "const", value: 32 },
            align: 8,
            nullable: false,
          },
        ],
        returns: [],
        clobbers: ["flags"],
        preserves: ["rbx", "rbp", "rsp", "r12", "r13", "r14", "r15", "rdi", "rsi", "rax", "rcx", "rdx", "r8", "r9", "r10", "r11"],
        stack_bytes: 0,
        stack_align: 16,
      },
      memory: { side_effect_class: "mem_write", disjoint_pairs: [], writes_only_declared_params: true },
      termination: { kind: "straight_line", max_iterations: null },
    }),
  );
  // sub rsp, 8; call 0x1100; add rsp, 8; ret (00: 48 83 ec 08; 04: e8 f7 00 00 00; 09: 48 83 c4 08; 0d: c3)
  const FWD_CALL_X64 = "48 83 ec 08 e8 f7 00 00 00 48 83 c4 08 c3";
  const fwdOk = verifyBothEngines("fwd-nocap-ok", FWD_CALL_X64, SIMD_PROFILE, ctxWrite, callerWithNoCap);
  assert.equal(fwdOk.ok, true, fwdOk.ok ? "" : fwdOk.message);
  const ctxCapSub = makeCallCtx(0x1000, [{ range_id: "cat_cap", entry_va: 0x1100, contract: subCalleeCapturing }]);
  const fwdBad = verifyBothEngines("fwd-nocap-bad", FWD_CALL_X64, SIMD_PROFILE, ctxCapSub, callerWithNoCap);
  assert.equal(fwdBad.ok, false);
  assert.equal(fwdBad.code, "contract-precondition-failed");
  assert.match(fwdBad.message, /no_capture/);
});

test("indexed stack addressing under dynamic stack alignment fails closed", () => {
  // push rbx; push rbp; mov rbp, rsp; sub rsp, 32 (preAlignRspOffset=48);
  // and rsp, -32; sub rsp, 16 (alignedLocalOffset=16); xor ecx, ecx;
  // mov [rsp + rcx*8 + 24], rax (reaches above aligned base, though -48+24=-24 looked in-bounds pre-alignment);
  // mov rsp, rbp; pop rbp; pop rbx; ret
  const DYN_ALIGN_INDEXED =
    "53 55 48 89 e5 48 83 ec 20 48 83 e4 e0 48 83 ec 10 31 c9 48 89 44 cc 18 48 89 ec 5d 5b c3";
  const res = verifyBothEngines("dyn-align-indexed-oob", DYN_ALIGN_INDEXED, SIMD_PROFILE);
  assert.equal(res.ok, false, "indexed stack write while dynamically aligned must be refused");
  assert.equal(res.code, "illegal-memory-access");
});

test("indirect RMW stack write through self-modified base register invalidates spill slot", () => {
  const bufContract = makeContract(
    baseContractFields("test/cmpxchg_buf", "linux-x86_64", "zerolang-func-v3", 32, {
      abi: {
        params: [
          {
            reg: "rdi",
            name: "buf",
            kind: "ptr",
            access: "read",
            regions: ["buf"],
            span_bytes: { op: "const", value: 16 },
            align: 8,
            nullable: false,
          },
        ],
        returns: [],
        clobbers: ["rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11", "flags"],
        preserves: ["rbx", "rbp", "rsp", "r12", "r13", "r14", "r15"],
        stack_bytes: 16,
        stack_align: 16,
      },
      memory: { side_effect_class: "pure", disjoint_pairs: [], writes_only_declared_params: true },
      termination: { kind: "straight_line", max_iterations: null },
    }),
  );
  // sub rsp, 16; mov [rsp], rdi (spill buf ptr); lea rax, [rsp]; xor ecx, ecx;
  // cmpxchg [rax], rcx (clobbers rax AND overwrites [rsp]); mov rdx, [rsp];
  // mov eax, [rdx] (must fail closed — spill at [rsp] was overwritten); add rsp, 16; ret
  const CMPXCHG_SELF_BASE =
    "48 83 ec 10 48 89 3c 24 48 8d 04 24 31 c9 48 0f b1 08 48 8b 14 24 8b 02 48 83 c4 10 c3";
  const res = verifyBothEngines("cmpxchg-self-base-inval", CMPXCHG_SELF_BASE, FUNC_V3_PROFILE, null, bufContract);
  assert.equal(res.ok, false, "cmpxchg [rax], rcx must invalidate the spilled pointer at [rsp]");
  assert.equal(res.code, "illegal-memory-access");
});

test("vector load and partial GPR load from spilled no_capture pointer are refused as escapes", () => {
  const noCapContractX64 = makeContract(
    baseContractFields("test/nocap_vec_load_x64", "linux-x86_64", "zerolang-simd-v1", 32, {
      abi: {
        params: [
          {
            reg: "rdi",
            name: "src",
            kind: "ptr",
            access: "read",
            regions: ["buf", "stack"],
            span_bytes: { op: "const", value: 16 },
            align: 8,
            nullable: false,
            no_capture: true,
          },
          {
            reg: "rsi",
            name: "dst",
            kind: "ptr",
            access: "write",
            regions: ["scratch"],
            span_bytes: { op: "const", value: 16 },
            align: 8,
            nullable: false,
          },
        ],
        returns: [],
        clobbers: ["rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11", "flags"],
        preserves: ["rbx", "rbp", "rsp", "r12", "r13", "r14", "r15"],
        stack_bytes: 16,
        stack_align: 16,
      },
      memory: { side_effect_class: "mem_write", disjoint_pairs: [], writes_only_declared_params: true },
      termination: { kind: "straight_line", max_iterations: null },
    }),
  );

  // sub rsp, 16; mov [rsp], rdi; movq xmm0, [rsp]; movq [rsi], xmm0; add rsp, 16; ret
  const X64_SPILL_XMM_ESCAPE =
    "48 83 ec 10 48 89 3c 24 f3 0f 7e 04 24 66 0f d6 06 48 83 c4 10 c3";
  const rVec = verifyBothEngines("nocap-spill-xmm-escape", X64_SPILL_XMM_ESCAPE, SIMD_PROFILE, null, noCapContractX64);
  assert.equal(rVec.ok, false, "vector load from spilled no_capture pointer must fail closed");
  assert.equal(rVec.code, "illegal-memory-access");

  // sub rsp, 16; mov [rsp], rdi; mov eax, [rsp]; mov [rsi], eax; add rsp, 16; ret
  const X64_SPILL_PARTIAL_ESCAPE =
    "48 83 ec 10 48 89 3c 24 8b 04 24 89 06 48 83 c4 10 c3";
  const rPart = verifyBothEngines("nocap-spill-partial-escape", X64_SPILL_PARTIAL_ESCAPE, SIMD_PROFILE, null, noCapContractX64);
  assert.equal(rPart.ok, false, "partial 32-bit GPR load from spilled no_capture pointer must fail closed");
  assert.equal(rPart.code, "illegal-memory-access");

  // AArch64: sub sp, sp, #16; str x0, [sp]; ldr d0, [sp]; str d0, [x1]; add sp, sp, #16; ret
  const noCapContractArm = makeContract(
    baseContractFields("test/nocap_vec_load_arm", "linux-aarch64", NEON_ARM64_PROFILE.id, 24, {
      abi: {
        params: [
          {
            reg: "x0",
            name: "src",
            kind: "ptr",
            access: "read",
            regions: ["buf", "stack"],
            span_bytes: { op: "const", value: 16 },
            align: 8,
            nullable: false,
            no_capture: true,
          },
          {
            reg: "x1",
            name: "dst",
            kind: "ptr",
            access: "write",
            regions: ["scratch"],
            span_bytes: { op: "const", value: 16 },
            align: 8,
            nullable: false,
          },
        ],
        returns: [],
        clobbers: ["x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7", "x8", "x9", "x10", "x11", "x12", "x13", "x14", "x15", "x16", "x17", "flags"],
        preserves: ["x18", "x19", "x20", "x21", "x22", "x23", "x24", "x25", "x26", "x27", "x28", "x29", "x30", "sp"],
        stack_bytes: 16,
        stack_align: 16,
      },
      memory: { side_effect_class: "mem_write", disjoint_pairs: [], writes_only_declared_params: true },
      termination: { kind: "straight_line", max_iterations: null },
    }),
  );
  const ARM_SPILL_VEC_ESCAPE = a64([
    0xd10043ff, // sub sp, sp, #16
    0xf90003e0, // str x0, [sp]
    0xfd4003e0, // ldr d0, [sp]
    0xfd000020, // str d0, [x1]
    0x910043ff, // add sp, sp, #16
    0xd65f03c0, // ret
  ]);
  const rArm = verifyBothEngines("nocap-arm-spill-vec-escape", ARM_SPILL_VEC_ESCAPE, NEON_ARM64_PROFILE, null, noCapContractArm);
  assert.equal(rArm.ok, false, "AArch64 SIMD load from spilled no_capture pointer must fail closed");
  assert.equal(rArm.code, "illegal-memory-access");
  assert.match(rArm.message, /vector or mask/);
});

test("catalog verifier (verifyContractBytes) enforces no_capture on catalog bundles", () => {
  const mkCatalogContract = (
    id: string,
    bytes: readonly number[],
    mode: "self_verified" | "audited_syscall_primitive" = "self_verified",
    isaProfile: string = "zerolang-simd-v1",
    stackBytes: number = 0,
  ): RoutineContract => {
    const sha = "sha256:" + createHash("sha256").update(Buffer.from(bytes)).digest("hex");
    return makeContract(
      baseContractFields(id, "linux-x86_64", isaProfile, bytes.length, {
        verification_mode: mode,
        code_bytes: bytes.length,
        code_sha256: sha,
        abi: {
          params: [
            {
              reg: "rdi",
              name: "src",
              kind: "ptr",
              access: "read",
              regions: ["buf", "stack"],
              span_bytes: { op: "const", value: 16 },
              align: 8,
              nullable: false,
              no_capture: true,
            },
            {
              reg: "rsi",
              name: "dst",
              kind: "ptr",
              access: "write",
              regions: ["scratch"],
              span_bytes: { op: "const", value: 16 },
              align: 8,
              nullable: false,
            },
          ],
          returns: [],
          clobbers: ["rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11", "flags"],
          preserves: ["rbx", "rbp", "rsp", "r12", "r13", "r14", "r15"],
          stack_bytes: stackBytes,
          stack_align: 16,
        },
        memory: {
          side_effect_class: mode === "audited_syscall_primitive" ? "syscall:write" : "mem_write",
          disjoint_pairs: [],
          writes_only_declared_params: true,
        },
        termination: { kind: "straight_line", max_iterations: null },
      }),
    );
  };

  // Negative 1: captures no_capture pointer `rdi` by storing it into `[rsi]`
  const captureBytes = bytesOf("48 89 3e c3"); // mov [rsi], rdi; ret
  const rCap = verifyContractBytes(mkCatalogContract("test/cat_nocap_escape", captureBytes), captureBytes);
  assert.equal(rCap.ok, false, "catalog verifier must reject bundle that stores a no_capture pointer to non-stack memory");

  // Negative 2: launders no_capture pointer through stack spill + XMM load into `[rsi]`
  const xmmBytes = bytesOf("48 83 ec 10 48 89 3c 24 f3 0f 7e 04 24 66 0f d6 06 48 83 c4 10 c3");
  const rXmm = verifyContractBytes(mkCatalogContract("test/cat_nocap_xmm", xmmBytes, "self_verified", "zerolang-simd-v1", 16), xmmBytes);
  assert.equal(rXmm.ok, false, "catalog verifier must reject bundle that launders a no_capture pointer via XMM load");

  // Negative 3: audited_syscall_primitive declaring no_capture must be refused
  const sysBytes = bytesOf("0f 05 c3"); // syscall; ret
  const rSys = verifyContractBytes(
    mkCatalogContract("test/cat_nocap_sys", sysBytes, "audited_syscall_primitive", "zerolang-leaf-v1", 0),
    sysBytes,
  );
  assert.equal(rSys.ok, false, "audited_syscall_primitive cannot declare no_capture without static proof");

  // Positive: legitimate no_capture bundle reads byte from `[rdi]` and writes byte to `[rsi]`
  const okBytes = bytesOf("0f b6 07 88 06 c3"); // movzx eax, byte [rdi]; mov [rsi], al; ret
  const rOk = verifyContractBytes(mkCatalogContract("test/cat_nocap_ok", okBytes), okBytes);
  assert.equal(rOk.ok, true, rOk.ok ? "" : rOk.message);
});

test("no_capture refuses bundles and calls with interior allowed_entry_offsets", () => {
  // 0x00: xor edi, edi (clears no_capture rdi on offset-0 path)
  // 0x02: mov [rsi], rdi (stores 0 if entered at 0x00, captures rdi if entered at 0x02!)
  // 0x05: ret
  const INTERIOR_ESCAPE = "31 ff 48 89 3e c3";
  const interiorBytes = bytesOf(INTERIOR_ESCAPE);
  const sha = "sha256:" + createHash("sha256").update(Buffer.from(interiorBytes)).digest("hex");
  const interiorContract = makeContract(
    baseContractFields("test/cat_nocap_interior", "linux-x86_64", "zerolang-simd-v1", interiorBytes.length, {
      code_bytes: interiorBytes.length,
      code_sha256: sha,
      allowed_entry_offsets: [0, 2],
      abi: {
        params: [
          {
            reg: "rdi",
            name: "src",
            kind: "ptr",
            access: "read",
            regions: ["buf", "stack"],
            span_bytes: { op: "const", value: 16 },
            align: 8,
            nullable: false,
            no_capture: true,
          },
          {
            reg: "rsi",
            name: "dst",
            kind: "ptr",
            access: "write",
            regions: ["scratch"],
            span_bytes: { op: "const", value: 16 },
            align: 8,
            nullable: false,
          },
        ],
        returns: [],
        clobbers: ["rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11", "flags"],
        preserves: ["rbx", "rbp", "rsp", "r12", "r13", "r14", "r15"],
        stack_bytes: 0,
        stack_align: 16,
      },
      memory: { side_effect_class: "mem_write", disjoint_pairs: [], writes_only_declared_params: true },
      termination: { kind: "straight_line", max_iterations: null },
    }),
  );

  // 1. Catalog verifier must refuse interior entry on a no_capture contract
  const rCat = verifyContractBytes(interiorContract, interiorBytes);
  assert.equal(rCat.ok, false, "catalog verifier must reject no_capture contract with interior entry offset");

  // 2. Direct verifyStructure / verifyLeaf with a no_capture contract must also refuse interior entry
  const rLeaf = verifyBothEngines("nocap-interior-leaf", INTERIOR_ESCAPE, SIMD_PROFILE, null, interiorContract);
  assert.equal(rLeaf.ok, false, "verifyLeaf must reject no_capture contract with interior entry offset");

  // 3. Caller passing a local stack pointer to an interior entry of a no_capture callee must be refused
  const callerContract = makeContract(
    baseContractFields("test/call_interior_nocap", "linux-x86_64", "zerolang-simd-v1", 32, {
      abi: {
        params: [
          {
            reg: "rsi",
            name: "dst",
            kind: "ptr",
            access: "write",
            regions: ["scratch"],
            span_bytes: { op: "const", value: 16 },
            align: 8,
            nullable: false,
          },
        ],
        returns: [],
        clobbers: ["rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11", "flags"],
        preserves: ["rbx", "rbp", "rsp", "r12", "r13", "r14", "r15"],
        stack_bytes: 24,
        stack_align: 16,
      },
      memory: { side_effect_class: "mem_write", disjoint_pairs: [], writes_only_declared_params: true },
      termination: { kind: "straight_line", max_iterations: null },
    }),
  );
  // sub rsp, 24; lea rdi, [rsp]; call 0x1102 (interior offset +2!); add rsp, 24; ret
  // 00: 48 83 ec 18 (4)
  // 04: 48 8d 3c 24 (4)
  // 08: e8 f5 00 00 00 (5 -> target 0x100d + 0xf5 = 0x1102)
  // 0d: 48 83 c4 18 (4)
  // 11: c3 (1)
  const CALL_INTERIOR_X64 = "48 83 ec 18 48 8d 3c 24 e8 f5 00 00 00 48 83 c4 18 c3";
  const ctxInterior = makeCallCtx(0x1000, [
    { range_id: "cat_interior", entry_va: 0x1100, contract: interiorContract },
  ]);
  const rCall = verifyBothEngines("call-interior-nocap", CALL_INTERIOR_X64, SIMD_PROFILE, ctxInterior, callerContract);
  assert.equal(rCall.ok, false, "caller must not pass local stack pointer to interior entry of no_capture callee");
  assert.equal(rCall.code, "contract-precondition-failed");
});

test("pre-alignment stack-pointer alias restore while dynamic alignment is active fails closed", () => {
  // push rbp; mov rbp, rsp; mov r8, rsp; and rsp, -32; sub rsp, 32;
  // mov rsp, r8 (pre-alignment alias while dynamicAlign active — must fail closed!);
  // mov [rsp + 8], rax (would overwrite return address under stale alignedLocalOffset=32);
  // mov rsp, rbp; pop rbp; ret
  const ALIAS_RESTORE_UNDER_DYN_ALIGN =
    "55 48 89 e5 49 89 e0 48 83 e4 e0 48 83 ec 20 4c 89 c4 48 89 44 24 08 48 89 ec 5d c3";
  const res = verifyBothEngines("alias-restore-under-dyn-align", ALIAS_RESTORE_UNDER_DYN_ALIGN, SIMD_PROFILE);
  assert.equal(res.ok, false, "restoring rsp from a non-fp pre-alignment alias while dynamically aligned must fail closed");
  assert.equal(res.code, "stack-imbalance");
});

test("passing a local stack buffer span overlapping a spilled non-escaping pointer to a no_capture callee fails closed", () => {
  const copyNoCapCallee = makeContract(
    baseContractFields("test/copy_nocap", "linux-x86_64", "zerolang-simd-v1", 16, {
      abi: {
        params: [
          {
            reg: "rdi",
            name: "src",
            kind: "ptr",
            access: "read",
            regions: ["buf", "stack"],
            span_bytes: { op: "const", value: 16 },
            align: 8,
            nullable: false,
            no_capture: true,
          },
          {
            reg: "rsi",
            name: "dst",
            kind: "ptr",
            access: "write",
            regions: ["scratch"],
            span_bytes: { op: "const", value: 16 },
            align: 8,
            nullable: false,
          },
        ],
        returns: [],
        clobbers: ["rax", "rcx", "rdx", "r8", "r9", "r10", "r11", "flags"],
        preserves: ["rbx", "rbp", "rsp", "r12", "r13", "r14", "r15", "rdi", "rsi"],
        stack_bytes: 0,
        stack_align: 16,
      },
      memory: { side_effect_class: "mem_write", disjoint_pairs: [["rdi", "rsi"]], writes_only_declared_params: true },
      termination: { kind: "straight_line", max_iterations: null },
    }),
  );
  const callerContract = makeContract(
    baseContractFields("test/caller_spilled_ptr_span", "linux-x86_64", "zerolang-simd-v1", 40, {
      abi: {
        params: [
          {
            reg: "rsi",
            name: "dst",
            kind: "ptr",
            access: "write",
            regions: ["scratch"],
            span_bytes: { op: "const", value: 16 },
            align: 8,
            nullable: false,
          },
        ],
        returns: [],
        clobbers: ["rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11", "flags"],
        preserves: ["rbx", "rbp", "rsp", "r12", "r13", "r14", "r15"],
        stack_bytes: 24,
        stack_align: 16,
      },
      memory: { side_effect_class: "mem_write", disjoint_pairs: [], writes_only_declared_params: true },
      termination: { kind: "straight_line", max_iterations: null },
    }),
  );
  const ctxCopy = makeCallCtx(0x1000, [{ range_id: "cat_copy", entry_va: 0x1100, contract: copyNoCapCallee }]);

  // Negative: spill non-escaping ptr at [rsp+0], then pass [rsp..rsp+15] to copy_nocap
  // 00: 48 83 ec 18 (sub rsp, 24)
  // 04: 4c 8d 44 24 10 (lea r8, [rsp+16])
  // 09: 4c 89 04 24 (mov [rsp], r8)
  // 0d: 48 8d 3c 24 (lea rdi, [rsp])
  // 11: e8 ea 00 00 00 (call 0x1100 -> 0x1016 + 0xea = 0x1100)
  // 16: 48 83 c4 18 (add rsp, 24)
  // 1a: c3 (ret)
  const PASS_OVERLAPPING_SPILL =
    "48 83 ec 18 4c 8d 44 24 10 4c 89 04 24 48 8d 3c 24 e8 ea 00 00 00 48 83 c4 18 c3";
  const rBad = verifyBothEngines("call-stack-span-with-spilled-ptr", PASS_OVERLAPPING_SPILL, SIMD_PROFILE, ctxCopy, callerContract);
  assert.equal(rBad.ok, false, "passing a stack buffer containing a spilled non-escaping pointer must fail closed");
  assert.equal(rBad.code, "contract-precondition-failed");

  // Positive: spill non-escaping ptr at [rsp+16], pass disjoint [rsp..rsp+15] to copy_nocap
  // 00: 48 83 ec 18 (sub rsp, 24)
  // 04: 4c 8d 44 24 10 (lea r8, [rsp+16])
  // 09: 4c 89 44 24 10 (mov [rsp+16], r8)
  // 0e: 48 8d 3c 24 (lea rdi, [rsp])
  // 12: e8 e9 00 00 00 (call 0x1100 -> 0x1017 + 0xe9 = 0x1100)
  // 17: 48 83 c4 18 (add rsp, 24)
  // 1b: c3 (ret)
  const PASS_DISJOINT_SPILL =
    "48 83 ec 18 4c 8d 44 24 10 4c 89 44 24 10 48 8d 3c 24 e8 e9 00 00 00 48 83 c4 18 c3";
  const rOk = verifyBothEngines("call-stack-span-disjoint-spill", PASS_DISJOINT_SPILL, SIMD_PROFILE, ctxCopy, callerContract);
  assert.equal(rOk.ok, true, rOk.ok ? "" : rOk.message);
});

test("reversible GPR ops and branch merges cannot launder non-escaping pointer taint", () => {
  const noCapContractX64 = makeContract(
    baseContractFields("test/nocap_taint_x64", "linux-x86_64", "zerolang-simd-v1", 64, {
      abi: {
        params: [
          {
            reg: "rdi",
            name: "src",
            kind: "ptr",
            access: "read",
            regions: ["buf", "stack"],
            span_bytes: { op: "const", value: 16 },
            align: 8,
            nullable: false,
            no_capture: true,
          },
          {
            reg: "rsi",
            name: "dst",
            kind: "ptr",
            access: "write",
            regions: ["scratch"],
            span_bytes: { op: "const", value: 16 },
            align: 8,
            nullable: false,
          },
        ],
        returns: [],
        clobbers: ["rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11", "flags"],
        preserves: ["rbx", "rbp", "rsp", "r12", "r13", "r14", "r15"],
        stack_bytes: 16,
        stack_align: 16,
      },
      memory: { side_effect_class: "mem_write", disjoint_pairs: [], writes_only_declared_params: true },
      termination: { kind: "straight_line", max_iterations: null },
    }),
  );

  // 1. xor round-trip: mov rax, rdi; xor rax, 1; xor rax, 1; mov [rsi], rax; ret
  const XOR_LAUNDER = "48 89 f8 48 83 f0 01 48 83 f0 01 48 89 06 c3";
  const rXor = verifyBothEngines("taint-xor-launder", XOR_LAUNDER, SIMD_PROFILE, null, noCapContractX64);
  assert.equal(rXor.ok, false, "xor round-trip on no_capture pointer must remain non-escaping");
  assert.equal(rXor.code, "illegal-memory-access");

  // 2. ror/rol round-trip on local stack pointer escaped via ret:
  // sub rsp, 16; lea rax, [rsp]; ror rax, 7; rol rax, 7; add rsp, 16; ret
  const ROT_RET_LAUNDER = "48 83 ec 10 48 8d 04 24 48 c1 c8 07 48 c1 c0 07 48 83 c4 10 c3";
  const rRot = verifyBothEngines("taint-rot-ret-launder", ROT_RET_LAUNDER, SIMD_PROFILE);
  assert.equal(rRot.ok, false, "rotate round-trip on local stack pointer must fail at ret");
  assert.equal(rRot.code, "return-value");

  // 3. xor -> stack spill -> reload -> xor -> store to [rsi]:
  // sub rsp, 16; mov rax, rdi; xor rax, 1; mov [rsp], rax; mov rdx, [rsp]; xor rdx, 1; mov [rsi], rdx; add rsp, 16; ret
  const SPILL_XOR_LAUNDER =
    "48 83 ec 10 48 89 f8 48 83 f0 01 48 89 04 24 48 8b 14 24 48 83 f2 01 48 89 16 48 83 c4 10 c3";
  const rSpillXor = verifyBothEngines("taint-spill-xor-launder", SPILL_XOR_LAUNDER, SIMD_PROFILE, null, noCapContractX64);
  assert.equal(rSpillXor.ok, false, "spilling and reloading an xor-obfuscated no_capture pointer must remain non-escaping");
  assert.equal(rSpillXor.code, "illegal-memory-access");

  // 4. Branch merge of tainted rdi and untainted 0 through stack spill into [rsi]:
  // sub rsp, 16; xor eax, eax; test ecx, ecx; jz +3; mov rax, rdi; mov [rsp], rax; mov rdx, [rsp]; mov [rsi], rdx; add rsp, 16; ret
  const JOIN_SPILL_LAUNDER =
    "48 83 ec 10 31 c0 85 c9 74 03 48 89 f8 48 89 04 24 48 8b 14 24 48 89 16 48 83 c4 10 c3";
  const rJoin = verifyBothEngines("taint-join-spill-launder", JOIN_SPILL_LAUNDER, SIMD_PROFILE, null, noCapContractX64);
  assert.equal(rJoin.ok, false, "joining a no_capture pointer with 0 must keep non-escaping taint");
  assert.equal(rJoin.code, "illegal-memory-access");

  // 5. AArch64 eor round-trip escape of no_capture x0 into [x1]
  const noCapContractArm = makeContract(
    baseContractFields("test/nocap_taint_arm", "linux-aarch64", FUNC_ARM64_V2_PROFILE.id, 16, {
      abi: {
        params: [
          {
            reg: "x0",
            name: "src",
            kind: "ptr",
            access: "read",
            regions: ["buf", "stack"],
            span_bytes: { op: "const", value: 16 },
            align: 8,
            nullable: false,
            no_capture: true,
          },
          {
            reg: "x1",
            name: "dst",
            kind: "ptr",
            access: "write",
            regions: ["scratch"],
            span_bytes: { op: "const", value: 16 },
            align: 8,
            nullable: false,
          },
        ],
        returns: [],
        clobbers: ["x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7", "x8", "x9", "x10", "x11", "x12", "x13", "x14", "x15", "x16", "x17", "flags"],
        preserves: ["x18", "x19", "x20", "x21", "x22", "x23", "x24", "x25", "x26", "x27", "x28", "x29", "x30", "sp"],
        stack_bytes: 0,
        stack_align: 16,
      },
      memory: { side_effect_class: "mem_write", disjoint_pairs: [], writes_only_declared_params: true },
      termination: { kind: "straight_line", max_iterations: null },
    }),
  );
  const ARM_EOR_LAUNDER = a64([
    0xd2400002, // eor x2, x0, #1
    0xd2400042, // eor x2, x2, #1
    0xf9000022, // str x2, [x1]
    0xd65f03c0, // ret
  ]);
  const rArmEor = verifyBothEngines("taint-arm-eor-launder", ARM_EOR_LAUNDER, FUNC_ARM64_V2_PROFILE, null, noCapContractArm);
  assert.equal(rArmEor.ok, false, "AArch64 eor round-trip on no_capture pointer must remain non-escaping");
  assert.equal(rArmEor.code, "illegal-memory-access");

  // 6. Positive: same-base pointer difference cancels base address and clears taint, and xor eax, eax clears taint
  // sub rsp, 16; lea rax, [rsp+8]; lea rdx, [rsp]; sub rax, rdx; mov [rsi], rax; xor eax, eax; add rsp, 16; ret
  const PTR_DIFF_OK = "48 83 ec 10 48 8d 44 24 08 48 8d 14 24 48 29 d0 48 89 06 31 c0 48 83 c4 10 c3";
  const rDiffOk = verifyBothEngines("taint-ptr-diff-ok", PTR_DIFF_OK, SIMD_PROFILE, null, noCapContractX64);
  assert.equal(rDiffOk.ok, true, rDiffOk.ok ? "" : rDiffOk.message);
});
