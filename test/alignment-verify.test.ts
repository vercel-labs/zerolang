import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync, writeFileSync, mkdirSync } from "node:fs";
import { createHash } from "node:crypto";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { ROOT, readCatalogContract } from "./harness.ts";
import { discoverCatalogBundles } from "./catalog-discovery.ts";
import { NON_OVERRIDABLE_CODES } from "../src/audit/exceptions.ts";
import { parseJson } from "../src/catalog/json.ts";
import { validateContract, type RoutineContract } from "../src/catalog/schema.ts";
import { computeBundleDigest, computeTestsDigest } from "../src/catalog/validate.ts";
import { verifyCatalogBundle } from "../src/catalog/verify.ts";
import { decodeLeaf } from "../src/verify/decode-x64.ts";
import { decodeArm64Leaf } from "../src/verify/decode-arm64.ts";
import { verifyLeaf, verifyLeafWithStates } from "../src/verify/index.ts";
import { verifyStructure } from "../src/verify/bounds.ts";
import {
  AVX2_PROFILE,
  AVX512_PROFILE,
  SIMD_PROFILE,
} from "../src/verify/isa-profile.ts";
import { NEON_ARM64_PROFILE } from "../src/verify/isa-arm64.ts";
import { emptyFrame, frameLeq } from "../src/verify/domain.ts";
import { verifyLeafShadow } from "../src/verify/shadow-ir.ts";
import { parseHexInput } from "../src/verify/parse-hex.ts";
import { inferContract } from "../src/verify/infer-contract.ts";
import type { CallContext } from "../src/verify/calls.ts";

function hexBytes(hex: string): number[] {
  return hex.trim().split(/\s+/).map((p) => Number.parseInt(p, 16));
}

function sha256Buf(buf: Buffer): string {
  return "sha256:" + createHash("sha256").update(buf).digest("hex");
}

function makeContract(
  bytesHex: string,
  opts: {
    isaProfile: string;
    align: number;
    spanBytes?: number;
    access?: "read" | "write" | "readwrite";
    stackBytes?: number;
    stackAlign?: 8 | 16;
    clobbers?: string[];
    preserves?: string[];
  },
): RoutineContract {
  const bytes = hexBytes(bytesHex);
  const allGpr = [
    "rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp",
    "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15",
  ];
  const allXmm = [
    "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5", "xmm6", "xmm7",
    "xmm8", "xmm9", "xmm10", "xmm11", "xmm12", "xmm13", "xmm14", "xmm15",
  ];
  const trackXmm = opts.isaProfile !== "zerolang-avx512-v1";
  const clobbers = opts.clobbers ?? ["xmm0", "flags"];
  const preserves =
    opts.preserves ??
    [
      ...allGpr.filter((r) => clobbers.indexOf(r) < 0),
      ...(clobbers.indexOf("flags") >= 0 ? [] : ["flags"]),
      ...(trackXmm ? allXmm.filter((r) => clobbers.indexOf(r) < 0) : []),
    ];
  const raw = {
    schema: "zerolang-contract-v2",
    id: "test/align_check",
    version: "0.0.0",
    target: "linux-x86_64",
    isa_profile: opts.isaProfile,
    verification_mode: "self_verified",
    code_sha256: sha256Buf(Buffer.from(bytes)),
    code_bytes: bytes.length,
    rodata: null,
    allowed_entry_offsets: [0],
    abi: {
      params: [
        {
          reg: "rdi",
          name: "buf",
          kind: "ptr",
          access: opts.access ?? "readwrite",
          regions: [(opts.access ?? "readwrite") === "read" ? "buf" : "scratch"],
          span_bytes: { op: "const", value: opts.spanBytes ?? 64 },
          align: opts.align,
          nullable: false,
        },
      ],
      returns: [],
      clobbers,
      preserves,
      stack_bytes: opts.stackBytes ?? 0,
      stack_align: opts.stackAlign ?? 8,
    },
    memory: {
      side_effect_class: opts.access === "read" ? "pure" : "mem_write",
      disjoint_pairs: [],
      writes_only_declared_params: true,
    },
    termination: {
      kind: "straight_line",
      max_iterations: { op: "const", value: 0 },
    },
  };
  const parsed = parseJson(JSON.stringify(raw));
  assert.equal(parsed.ok, true);
  if (!parsed.ok) throw new Error("parseJson failed");
  const validated = validateContract(parsed.value);
  assert.equal(validated.ok, true, validated.ok ? "" : JSON.stringify(validated.errors));
  if (!validated.ok) throw new Error("invalid contract");
  return validated.value;
}

test("non-overridable codes include decoder-missing-align and unaligned-memory-access, and decoders emit requiredAlign", () => {
  assert.equal(NON_OVERRIDABLE_CODES.indexOf("decoder-missing-align") >= 0, true);
  assert.equal(NON_OVERRIDABLE_CODES.indexOf("unaligned-memory-access") >= 0, true);

  // x86-64: movaps [rdi] (16), movups [rdi] (1), addps [rdi] (16), vmovdqa ymm0,[rdi] (32), vmovdqu ymm0,[rdi] (1), vmovdqa64 zmm0,[rdi] (64)
  const cases: { name: string; hex: string; expected: number }[] = [
    { name: "movaps xmm0, [rdi]", hex: "0f 28 07 c3", expected: 16 },
    { name: "movdqa xmm0, [rdi]", hex: "66 0f 6f 07 c3", expected: 16 },
    { name: "addps xmm0, [rdi]", hex: "0f 58 07 c3", expected: 16 },
    { name: "movups xmm0, [rdi]", hex: "0f 10 07 c3", expected: 1 },
    { name: "movdqu xmm0, [rdi]", hex: "f3 0f 6f 07 c3", expected: 1 },
    { name: "vmovdqa ymm0, [rdi]", hex: "c5 fd 6f 07 c3", expected: 32 },
    { name: "vmovdqu ymm0, [rdi]", hex: "c5 fe 6f 07 c3", expected: 1 },
    { name: "vmovdqa64 zmm0, [rdi]", hex: "62 f1 fd 48 6f 07 c3", expected: 64 },
    { name: "vmovdqa64 [rdi], zmm0", hex: "62 f1 fd 48 7f 07 c3", expected: 64 },
    { name: "vmovdqu64 zmm0, [rdi]", hex: "62 f1 fe 48 6f 07 c3", expected: 1 },
    { name: "lock cmpxchg16b [rdi]", hex: "f0 48 0f c7 0f c3", expected: 16 },
    { name: "cmpxchg16b [rdi]", hex: "48 0f c7 0f c3", expected: 16 },
  ];
  for (const c of cases) {
    const dec = decodeLeaf(hexBytes(c.hex));
    assert.equal(dec.ok, true, c.name);
    if (!dec.ok) continue;
    assert.equal(dec.insns[0]!.memAccess[0]!.requiredAlign, c.expected, c.name);
  }

  // AArch64: ldr q0, [x0]; ret -> requiredAlign: 1
  const armDec = decodeArm64Leaf(hexBytes("00 00 c0 3d c0 03 5f d6"));
  assert.equal(armDec.ok, true);
  if (armDec.ok) {
    assert.equal(armDec.insns[0]!.memAccess[0]!.requiredAlign, 1);
  }
});

test("missing requiredAlign fails closed with non-overridable decoder-missing-align", () => {
  const bytes = hexBytes("0f 28 07 c3");
  const dec = decodeLeaf(bytes);
  assert.equal(dec.ok, true);
  if (!dec.ok) return;
  const tampered = dec.insns.map((insn, idx) =>
    idx === 0
      ? {
          ...insn,
          memAccess: insn.memAccess.map((m) => ({
            kind: m.kind,
            base: m.base,
            index: m.index,
            scale: m.scale,
            disp: m.disp,
            width: m.width,
            ripRelative: m.ripRelative,
          })),
        }
      : insn,
  );
  const res = verifyStructure(tampered, bytes.length, SIMD_PROFILE, null, makeContract("0f 28 07 c3", { isaProfile: "zerolang-simd-v1", align: 16, access: "read" }));
  assert.equal(res.ok, false);
  if (!res.ok) {
    assert.equal(res.code, "decoder-missing-align");
  }
});

test("vmovdqa64 (64B), vmovdqa ymm (32B), and movaps/movdqa (16B) enforce exact alignment with 0 shadow diffs", () => {
  // 1. AVX-512 vmovdqa64 zmm0, [rdi]; ret and vmovdqa64 [rdi], zmm0; ret:
  //    MUST refuse at align=32 (32B-not-64B) and accept at align=64.
  for (const [name, hex, access] of [
    ["vmovdqa64 load", "62 f1 fd 48 6f 07 c3", "read"],
    ["vmovdqa64 store", "62 f1 fd 48 7f 07 c3", "write"],
  ] as const) {
    const bytes = hexBytes(hex);
    const c32 = makeContract(hex, { isaProfile: "zerolang-avx512-v1", align: 32, spanBytes: 64, access });
    const s32 = verifyLeafShadow(`${name}-32`, bytes, AVX512_PROFILE, null, c32);
    assert.equal(s32.diff, null, `${name} align=32 shadow diff: ${JSON.stringify(s32.diff)}`);
    assert.equal(s32.oldResult.ok, false, `${name} at align=32 must fail`);
    assert.equal(s32.oldResult.code, "unaligned-memory-access", `${name} align=32 code`);

    const c64 = makeContract(hex, { isaProfile: "zerolang-avx512-v1", align: 64, spanBytes: 64, access });
    const s64 = verifyLeafShadow(`${name}-64`, bytes, AVX512_PROFILE, null, c64);
    assert.equal(s64.diff, null, `${name} align=64 shadow diff: ${JSON.stringify(s64.diff)}`);
    assert.equal(s64.oldResult.ok, true, `${name} at align=64 must pass: ${s64.oldResult.code}: ${s64.oldResult.message}`);
  }

  // 2. AVX2 vmovdqa ymm0, [rdi]; ret: refuse at align=16, accept at align=32.
  const ymmHex = "c5 fd 6f 07 c3";
  const ymm16 = verifyLeafShadow("vmovdqa-ymm-16", hexBytes(ymmHex), AVX2_PROFILE, null, makeContract(ymmHex, { isaProfile: "zerolang-avx2-v1", align: 16, spanBytes: 32, access: "read" }));
  assert.equal(ymm16.diff, null);
  assert.equal(ymm16.oldResult.ok, false);
  assert.equal(ymm16.oldResult.code, "unaligned-memory-access");
  const ymm32 = verifyLeafShadow("vmovdqa-ymm-32", hexBytes(ymmHex), AVX2_PROFILE, null, makeContract(ymmHex, { isaProfile: "zerolang-avx2-v1", align: 32, spanBytes: 32, access: "read" }));
  assert.equal(ymm32.diff, null);
  assert.equal(ymm32.oldResult.ok, true, `${ymm32.oldResult.code}: ${ymm32.oldResult.message}`);

  // 3. SSE2 movaps xmm0, [rdi]; ret: refuse at align=8, accept at align=16.
  const xmmHex = "0f 28 07 c3";
  const xmm8 = verifyLeafShadow("movaps-8", hexBytes(xmmHex), SIMD_PROFILE, null, makeContract(xmmHex, { isaProfile: "zerolang-simd-v1", align: 8, spanBytes: 16, access: "read" }));
  assert.equal(xmm8.diff, null);
  assert.equal(xmm8.oldResult.ok, false);
  assert.equal(xmm8.oldResult.code, "unaligned-memory-access");
  const xmm16 = verifyLeafShadow("movaps-16", hexBytes(xmmHex), SIMD_PROFILE, null, makeContract(xmmHex, { isaProfile: "zerolang-simd-v1", align: 16, spanBytes: 16, access: "read" }));
  assert.equal(xmm16.diff, null);
  assert.equal(xmm16.oldResult.ok, true);

  // 4. Peel loop (`test rdi, 15; jnz done; movaps xmm0, [rdi]; ret; done: ret`) proves 16B absAlign even on align=1!
  // 48 f7 c7 0f 00 00 00 (7B) | 75 04 (2B -> +4 to 0x0d) | 0f 28 07 (3B) | c3 (1B) | c3 (1B)
  const peelHex = "48 f7 c7 0f 00 00 00 75 04 0f 28 07 c3 c3";
  const peelShadow = verifyLeafShadow(
    "peel-align16",
    hexBytes(peelHex),
    SIMD_PROFILE,
    null,
    makeContract(peelHex, { isaProfile: "zerolang-simd-v1", align: 1, spanBytes: 16, access: "read" }),
  );
  assert.equal(peelShadow.diff, null, JSON.stringify(peelShadow.diff));
  assert.equal(peelShadow.oldResult.ok, true, `${peelShadow.oldResult.code}: ${peelShadow.oldResult.message}`);

  // 5. Safe downward `add rdi, 16; and rdi, -16; movaps xmm0, [rdi]; ret` proves 16B absAlign on align=1!
  const alignDownHex = "48 83 c7 10 48 83 e7 f0 0f 28 07 c3";
  const downShadow = verifyLeafShadow(
    "and-down-align16",
    hexBytes(alignDownHex),
    SIMD_PROFILE,
    null,
    makeContract(alignDownHex, { isaProfile: "zerolang-simd-v1", align: 1, spanBytes: 32, access: "read", clobbers: ["rdi", "xmm0", "flags"] }),
  );
  assert.equal(downShadow.diff, null, JSON.stringify(downShadow.diff));
  assert.equal(downShadow.oldResult.ok, true, `${downShadow.oldResult.code}: ${downShadow.oldResult.message}`);
});

test("entryStackResidue refuses aligned 16B stack spills under stack_align 8, misaligned frames, cross-residue calls, and 32B/64B stack spills", () => {
  // sub rsp, 24; movaps [rsp], xmm0; add rsp, 24; ret  (under mod16_8: 8 - 24 = -16 ≡ 0 mod 16 -> OK under stack_align=16, REFUSED under stack_align=8!)
  const stackOkHex = "48 83 ec 18 0f 29 04 24 48 83 c4 18 c3";
  const s8 = verifyLeafShadow(
    "stack-align8-fail",
    hexBytes(stackOkHex),
    SIMD_PROFILE,
    null,
    makeContract(stackOkHex, { isaProfile: "zerolang-simd-v1", align: 1, spanBytes: 16, access: "read", stackBytes: 24, stackAlign: 8 }),
  );
  assert.equal(s8.diff, null);
  assert.equal(s8.oldResult.ok, false);
  assert.equal(s8.oldResult.code, "unaligned-memory-access");

  const s16 = verifyLeafShadow(
    "stack-align16-ok",
    hexBytes(stackOkHex),
    SIMD_PROFILE,
    null,
    makeContract(stackOkHex, { isaProfile: "zerolang-simd-v1", align: 1, spanBytes: 16, access: "read", stackBytes: 24, stackAlign: 16 }),
  );
  assert.equal(s16.diff, null);
  assert.equal(s16.oldResult.ok, true, `${s16.oldResult.code}: ${s16.oldResult.message}`);

  // Misaligned 16B stack spill under stack_align=16: sub rsp, 16; movaps [rsp], xmm0; add rsp, 16; ret (8 - 16 = -8 ≡ 8 mod 16 -> REFUSED!)
  const stackBadOffHex = "48 83 ec 10 0f 29 04 24 48 83 c4 10 c3";
  const s16Bad = verifyLeafShadow(
    "stack-align16-bad-off",
    hexBytes(stackBadOffHex),
    SIMD_PROFILE,
    null,
    makeContract(stackBadOffHex, { isaProfile: "zerolang-simd-v1", align: 1, spanBytes: 16, access: "read", stackBytes: 16, stackAlign: 16 }),
  );
  assert.equal(s16Bad.diff, null);
  assert.equal(s16Bad.oldResult.ok, false);
  assert.equal(s16Bad.oldResult.code, "unaligned-memory-access");

  // 32B aligned YMM stack spill MUST be refused unconditionally even under stack_align=16!
  // sub rsp, 40; vmovdqa [rsp], ymm0; add rsp, 40; ret
  const ymmSpillHex = "48 83 ec 28 c5 fd 7f 04 24 48 83 c4 28 c3";
  const ymmSpill = verifyLeafShadow(
    "stack-ymm-spill-refused",
    hexBytes(ymmSpillHex),
    AVX2_PROFILE,
    null,
    makeContract(ymmSpillHex, { isaProfile: "zerolang-avx2-v1", align: 1, spanBytes: 16, access: "read", stackBytes: 40, stackAlign: 16 }),
  );
  assert.equal(ymmSpill.diff, null);
  assert.equal(ymmSpill.oldResult.ok, false);
  assert.equal(ymmSpill.oldResult.code, "unaligned-memory-access");

  // stack_align: 8 caller tail-calling a stack_align: 16 callee MUST be refused with stack-imbalance!
  const calleeContract = makeContract(stackOkHex, {
    isaProfile: "zerolang-simd-v1",
    align: 1,
    spanBytes: 16,
    access: "read",
    stackBytes: 24,
    stackAlign: 16,
  });
  // jmp +0x100 (e9 fb 00 00 00) -> tail call to VA 0x1100 from callerVa 0x1000
  const tailHex = "e9 fb 00 00 00";
  const callerContract8 = makeContract(tailHex, {
    isaProfile: "zerolang-simd-v1",
    align: 1,
    spanBytes: 16,
    access: "read",
    stackBytes: 0,
    stackAlign: 8,
  });
  const callCtx: CallContext = {
    callerRangeId: "caller",
    callerVa: 0x1000,
    targets: [
      {
        rangeId: "callee",
        entryVa: 0x1100,
        allowedOffsets: [0],
        callees: [],
        contract: calleeContract,
      },
    ],
  };
  const tailRefused = verifyLeaf(hexBytes(tailHex), SIMD_PROFILE, callCtx, callerContract8);
  assert.equal(tailRefused.ok, false);
  assert.equal(tailRefused.code, "stack-imbalance");

  // Same tail call from a stack_align: 16 caller passes!
  const callerContract16 = makeContract(tailHex, {
    isaProfile: "zerolang-simd-v1",
    align: 1,
    spanBytes: 16,
    access: "read",
    stackBytes: 0,
    stackAlign: 16,
  });
  const tailOk = verifyLeaf(hexBytes(tailHex), SIMD_PROFILE, callCtx, callerContract16);
  assert.equal(tailOk.ok, true, `${tailOk.code}: ${tailOk.message}`);
});

test("infer-contract emits stack_align: 16 when a routine performs an aligned 16B stack access", () => {
  // sub rsp, 24; movaps [rsp], xmm0; movaps xmm0, [rsp]; add rsp, 24; ret
  const alignedStackBytes = hexBytes("48 83 ec 18 0f 29 04 24 0f 28 04 24 48 83 c4 18 c3");
  const inferred = inferContract(alignedStackBytes, {
    id: "test/inferred_stack16",
    profile: SIMD_PROFILE,
  });
  assert.equal(inferred.ok, true, inferred.ok ? "" : inferred.message);
  if (inferred.ok) {
    assert.equal(inferred.contract.abi.stack_align, 16);
  }
});

test("cross-engine alignment parity holds across all zerolang-simd-v1 catalog bundles", () => {
  const { native } = discoverCatalogBundles(ROOT);

  let simdCount = 0;
  let threeEngineParityCount = 0;
  for (const b of native) {
    if (b.isa_profile !== "zerolang-simd-v1") continue;
    simdCount += 1;
    const dir = join(ROOT, b.path);
    const catRep = verifyCatalogBundle(dir, false);
    assert.equal(catRep.ok, true, `${b.path} catalog_verify failed (${catRep.code}: ${catRep.message})`);
    assert.notEqual(catRep.code, "unaligned-memory-access", `${b.path} failed catalog alignment: ${catRep.message}`);
    assert.notEqual(catRep.code, "decoder-missing-align", `${b.path} missing align metadata`);

    const parsed = parseJson(JSON.stringify(readCatalogContract(dir)));
    assert.equal(parsed.ok, true);
    if (!parsed.ok) continue;
    const valid = validateContract(parsed.value);
    assert.equal(valid.ok, true);
    if (!valid.ok) continue;
    const hex = parseHexInput(readFileSync(join(dir, "code.hex"), "utf8"));
    assert.equal(hex.ok, true);
    if (!hex.ok) continue;

    const leaf = verifyLeafWithStates(hex.bytes, SIMD_PROFILE, null, valid.value);
    const shadow = verifyLeafShadow(`align-parity:${b.path}`, hex.bytes, SIMD_PROFILE, null, valid.value);
    assert.equal(shadow.diff, null, `${b.path} shadow diff: ${JSON.stringify(shadow.diff)}`);
    if (leaf.ok) {
      threeEngineParityCount += 1;
      assert.equal(catRep.ok, true, `${b.path}: leaf passed but catalog failed (${catRep.code})`);
    }
  }
  assert.ok(simdCount >= 49, `expected >= 49 zerolang-simd-v1 bundles, checked ${simdCount}`);
  assert.ok(threeEngineParityCount >= 31, `expected >= 31 three-engine parity bundles, got ${threeEngineParityCount}`);
});

test("catalog verify refuses constant-offset misaligned aligned-vector accesses after add or lea", () => {
  // Both routines start with an align=16 pointer in rdi (span=32) and step by +4 before `movaps xmm0, [rdi]`.
  const cases: { name: string; hex: string }[] = [
    // add rdi, 4; movaps xmm0, [rdi]; ret
    { name: "add rdi, 4 + movaps", hex: "48 83 c7 04 0f 28 07 c3" },
    // lea rdi, [rdi + 4]; movaps xmm0, [rdi]; ret
    { name: "lea rdi, [rdi + 4] + movaps", hex: "48 8d 7f 04 0f 28 07 c3" },
  ];
  for (const c of cases) {
    const dir = mkdtempSync(join(tmpdir(), "zl-cat-align-reg-"));
    try {
      mkdirSync(join(dir, "tests"), { recursive: true });
      mkdirSync(join(dir, "x86_64"), { recursive: true });
      const contract = makeContract(c.hex, {
        isaProfile: "zerolang-simd-v1",
        align: 16,
        spanBytes: 32,
        access: "read",
        clobbers: ["rdi", "xmm0", "flags"],
      });
      const files: { path: string; data: Buffer }[] = [
        { path: "intent.md", data: Buffer.from("# test\n", "utf8") },
        { path: "tests/public.json", data: Buffer.from('{"cases":[]}\n', "utf8") },
        { path: "contract.json", data: Buffer.from(JSON.stringify(contract, null, 2) + "\n", "utf8") },
        { path: "x86_64/convention.md", data: Buffer.from("# test\n", "utf8") },
        { path: "x86_64/proof-card.md", data: Buffer.from("# test\n", "utf8") },
        { path: "x86_64/code.hex", data: Buffer.from(c.hex + "\n", "utf8") },
      ];
      const manifestFiles: Record<string, string> = {};
      const entries: { path: string; sha256: string }[] = [];
      for (const f of files) {
        writeFileSync(join(dir, f.path), f.data);
        const d = sha256Buf(f.data);
        manifestFiles[f.path] = d;
        entries.push({ path: f.path, sha256: d });
      }
      const manifest = {
        schema: "zerolang-manifest-v1",
        id: contract.id,
        version: contract.version,
        files: manifestFiles,
        bundle_digest: computeBundleDigest(entries),
    tests_digest: computeTestsDigest(entries),
      };
      writeFileSync(join(dir, "manifest.json"), JSON.stringify(manifest, null, 2) + "\n");
      const rep = verifyCatalogBundle(dir, false);
      assert.equal(rep.ok, false, `${c.name}: catalog verify must refuse misaligned movaps`);
      assert.equal(rep.code, "unaligned-memory-access", `${c.name}: ${rep.code}: ${rep.message}`);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  }
});

test("AArch64 defaults to AAPCS64 mod16_0 entry stack residue for 16-byte-aligned stack SIMD accesses", () => {
  // Positive: sub sp, sp, #16; ld1 {v0.16b}, [sp]; add sp, sp, #16; ret
  const alignedLd1 = hexBytes("ff 43 00 d1 e0 73 40 4c ff 43 00 91 c0 03 5f d6");
  const ver = verifyLeaf(alignedLd1, NEON_ARM64_PROFILE);
  assert.equal(ver.ok, true, `${ver.code}: ${ver.message}`);

  // Contract inference on the same leaf infers stack_align: 16 and verifies under mod16_0.
  const inf = inferContract(alignedLd1, { id: "test/arm64_ld1_sp", profile: NEON_ARM64_PROFILE });
  assert.equal(inf.ok, true, inf.ok ? "" : `${inf.code}: ${inf.message}`);
  if (inf.ok) {
    assert.equal(inf.contract.abi.stack_align, 16);
  }

  // Negative 1: unaligned SP adjustment before ld1 [sp] is refused.
  const unalignedSp = hexBytes("ff 23 00 d1 e0 73 40 4c ff 23 00 91 c0 03 5f d6");
  const badVer = verifyLeaf(unalignedSp, NEON_ARM64_PROFILE);
  assert.equal(badVer.ok, false);
  assert.equal(badVer.code, "stack-imbalance");

  // Negative 2: frameLeq respects the mod16_0 / mod16_8 / mod8_any lattice symmetrically.
  assert.equal(frameLeq(emptyFrame("mod16_0"), emptyFrame("mod16_0")), true);
  assert.equal(frameLeq(emptyFrame("mod16_0"), emptyFrame("mod8_any")), true);
  assert.equal(frameLeq(emptyFrame("mod8_any"), emptyFrame("mod16_0")), false);
  assert.equal(frameLeq(emptyFrame("mod16_8"), emptyFrame("mod16_0")), false);
  assert.equal(frameLeq(emptyFrame("mod16_0"), emptyFrame("mod16_8")), false);
});
