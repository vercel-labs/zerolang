import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { writeFileSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

import { decodeLeaf } from "../src/verify/decode-x64.ts";
import { crossCheck } from "../src/verify/cross-check.ts";
import { verifyLeaf } from "../src/verify/index.ts";
import { verifyLeafIr } from "../src/verify/shadow-ir.ts";
import {
  isFormDeniedByProfile,
  parseProfileSpec,
  profileAdmits,
  requiredCpuFeaturesForInsns,
} from "../src/verify/isa-policy.ts";
import { profileById } from "../src/verify/isa-profile.ts";
import { liftAndCheckX64 } from "../src/verify/lift-x64.ts";
import { createConcreteState, evalX64Ir, evalX64Program } from "../src/verify/eval-x64-ir.ts";
import { parseProofHints, validateHintExprMachineRefs } from "../src/experimental/prove/hints.ts";
import { parseAndValidateSpec } from "../src/experimental/prove/schema.ts";
import { emitX64DiffCheckSmt2, emitX64ProofVcs, type X64DiffConcreteState } from "../src/experimental/prove/smt-x64.ts";
import { runSmt2 } from "../src/experimental/prove/solver.ts";
import { spawnSync } from "node:child_process";

const HAS_Z3 = spawnSync("z3", ["--version"], { encoding: "utf8" }).status === 0;

function parseHex(src: string): number[] {
  const out: number[] = [];
  for (const rawLine of src.split("\n")) {
    const code = rawLine.split(";")[0]!.trim();
    if (code.length === 0) continue;
    for (const tok of code.split(/\s+/)) {
      out.push(Number.parseInt(tok, 16));
    }
  }
  return out;
}

function runZeroCli(args: string[]): { status: number; stdout: string } {
  const bin = process.env["ZERO_BIN"];
  const cmd = bin !== undefined && bin.length > 0 ? bin : process.execPath;
  const fullArgs = bin !== undefined && bin.length > 0 ? args : ["src/cli.ts", ...args];
  try {
    const stdout = execFileSync(cmd, fullArgs, { encoding: "utf8" });
    return { status: 0, stdout };
  } catch (err) {
    const e = err as { status?: number; stdout?: string | Buffer };
    return {
      status: typeof e.status === "number" ? e.status : 1,
      stdout: typeof e.stdout === "string" ? e.stdout : e.stdout !== undefined ? e.stdout.toString("utf8") : "",
    };
  }
}

test("Phase 0b EVEX forms decode cleanly and pass dual-decoder cross-check", () => {
  // vpdpbusd zmm3, zmm7, zmm5; vcvtph2ps zmm11, [rdi]; vcvtdq2ps zmm14, zmm3;
  // vmulps zmm11, zmm11, zmm13; vfmadd231ps zmm0, zmm14, zmm11; vzeroupper; ret
  const bytes = parseHex(`
    62 f2 45 48 50 dd   ; vpdpbusd zmm3, zmm7, zmm5
    62 72 7d 48 13 1f   ; vcvtph2ps zmm11, ymmword [rdi]
    62 71 7c 48 5b f3   ; vcvtdq2ps zmm14, zmm3
    62 51 24 48 59 dd   ; vmulps zmm11, zmm11, zmm13
    62 d2 0d 48 b8 c3   ; vfmadd231ps zmm0, zmm14, zmm11
    c5 f8 77            ; vzeroupper
    c3                  ; ret
  `);
  const dec = decodeLeaf(bytes);
  assert.equal(dec.ok, true);
  if (!dec.ok) return;
  assert.equal(dec.insns.length, 7);
  assert.equal(dec.insns[0]!.opName, "vpdpbusd");
  assert.ok(dec.insns[0]!.readsRegs.includes("zmm3"), "vpdpbusd must read its accumulator dst");
  assert.ok(dec.insns[0]!.readsRegs.includes("zmm7"));
  assert.ok(dec.insns[0]!.readsRegs.includes("zmm5"));
  assert.equal(dec.insns[1]!.opName, "vcvtph2ps");
  assert.equal(dec.insns[1]!.memAccess[0]!.width, 32, "ZMM vcvtph2ps reads 32-byte m256");
  assert.equal(dec.insns[2]!.opName, "vcvtdq2ps");
  assert.equal(dec.insns[3]!.opName, "vmulps");
  assert.equal(dec.insns[4]!.opName, "vfmadd231ps");
  assert.ok(dec.insns[4]!.readsRegs.includes("zmm0"), "vfmadd231ps must read its accumulator dst");

  const cross = crossCheck(bytes, dec.insns);
  assert.equal(cross.ok, true);

  const feats = requiredCpuFeaturesForInsns(dec.insns, "linux-x86_64");
  assert.deepEqual(feats, ["avx512_vnni"]);
});

test("Negative EVEX encodings fail closed (non-zero vvvv, broadcast bit, zeroing with k0)", () => {
  // vcvtph2ps with non-zero vvvv (P1 = 0x75 -> vvvv=1)
  const badCvtPh = parseHex("62 72 75 48 13 1f c3");
  assert.equal(decodeLeaf(badCvtPh).ok, false);
  // vcvtdq2ps with non-zero vvvv (P1 = 0x74 -> vvvv=1)
  const badCvtDq = parseHex("62 71 74 48 5b f3 c3");
  assert.equal(decodeLeaf(badCvtDq).ok, false);
  // vpdpbusd with EVEX broadcast bit b=1 (P2 = 0x58)
  const badBcast = parseHex("62 f2 45 58 50 dd c3");
  assert.equal(decodeLeaf(badBcast).ok, false);
  // vpdpbusd with zeroing z=1 and k0 (P2 = 0xc8)
  const badZeroK0 = parseHex("62 f2 45 c8 50 dd c3");
  assert.equal(decodeLeaf(badZeroK0).ok, false);
});

test("vpdpbusd requires +vnni; zerolang-kernel-avx512-v1 denies div/idiv and legacy SSE FP", () => {
  assert.ok(parseProfileSpec("zerolang-kernel-avx512-v1+vnni") !== null);
  assert.equal(profileAdmits("zerolang-avx512-v1", "zerolang-kernel-avx512-v1"), true);
  assert.equal(profileAdmits("zerolang-kernel-avx512-v1+vnni", "zerolang-leaf-v1"), true);
  assert.equal(profileAdmits("zerolang-kernel-avx512-v1+vnni", "zerolang-kernel-avx512-v1"), true);
  // Call-lattice containment: kernel profile refuses callees whose profiles admit div/idiv or legacy-SSE FP
  assert.equal(profileAdmits("zerolang-kernel-avx512-v1+vnni", "zerolang-func-v2"), false);
  assert.equal(profileAdmits("zerolang-kernel-avx512-v1+vnni", "zerolang-simd-v1"), false);
  assert.equal(profileAdmits("zerolang-kernel-avx512-v1+vnni", "zerolang-avx512-v1"), false);
  assert.equal(isFormDeniedByProfile("zerolang-kernel-avx512-v1+vnni", "base:div:reg"), true);
  assert.equal(isFormDeniedByProfile("zerolang-kernel-avx512-v1+vnni", "base:idiv:reg"), true);
  assert.equal(isFormDeniedByProfile("zerolang-kernel-avx512-v1+vnni", "sse:divss:reg"), true);
  assert.equal(isFormDeniedByProfile("zerolang-avx512-v1", "base:div:reg"), false);

  const kernelBase = profileById("zerolang-kernel-avx512-v1")!;
  const kernelVnni = profileById("zerolang-kernel-avx512-v1+vnni")!;
  const avx512Base = profileById("zerolang-avx512-v1")!;
  const avx512Vnni = profileById("zerolang-avx512-v1+vnni")!;

  // vpdpbusd zmm0, zmm0, zmm0; vzeroupper; ret (init zmm0 first)
  const vnniLeaf = parseHex(`
    62 f1 7d 48 ef c0   ; vpxord zmm0, zmm0, zmm0
    62 f2 7d 48 50 c0   ; vpdpbusd zmm0, zmm0, zmm0
    c5 f8 77            ; vzeroupper
    c3                  ; ret
  `);
  assert.equal(verifyLeaf(vnniLeaf, avx512Base).ok, false);
  assert.equal(verifyLeaf(vnniLeaf, kernelBase).ok, false);
  assert.equal(verifyLeaf(vnniLeaf, avx512Vnni).ok, true);
  assert.equal(verifyLeaf(vnniLeaf, kernelVnni).ok, true);
  assert.equal(verifyLeafIr(vnniLeaf, kernelVnni).ok, true);

  // div ecx (f7 f1) denied in zerolang-kernel-avx512-v1+vnni, still admitted in zerolang-avx512-v1
  const divLeaf = parseHex(`
    31 d2               ; xor edx, edx
    b8 0a 00 00 00      ; mov eax, 10
    b9 02 00 00 00      ; mov ecx, 2
    f7 f1               ; div ecx
    c3                  ; ret
  `);
  const divInKernel = verifyLeaf(divLeaf, kernelVnni);
  assert.equal(divInKernel.ok, false);
  assert.equal(divInKernel.code, "opcode-not-allowed");
  assert.equal(verifyLeaf(divLeaf, avx512Base).ok, true);

  // legacy SSE FP divss xmm0, xmm0 (f3 0f 5e c0) denied in kernel profile, admitted in avx512-v1
  const sseFpLeaf = parseHex(`
    66 0f ef c0         ; pxor xmm0, xmm0
    f3 0f 5e c0         ; divss xmm0, xmm0
    c3                  ; ret
  `);
  const sseInKernel = verifyLeaf(sseFpLeaf, kernelVnni);
  assert.equal(sseInKernel.ok, false);
  assert.equal(sseInKernel.code, "opcode-not-allowed");
  assert.equal(verifyLeaf(sseFpLeaf, avx512Base).ok, true);
});

test("vpdpbusd lifts to exact Tier-2 IR and evaluates bit-exactly (u8 * s8 + acc)", () => {
  // Set zmm0 = bcast(100), zmm1 = bcast(0x03020100), zmm2 = bcast(0xfffefd01) -> u8*s8 = 0*1 + 1*(-3) + 2*(-2) + 3*(-1) = -10 -> 100 - 10 = 90
  const bytes = parseHex(`
    b8 64 00 00 00      ; mov eax, 100
    62 f2 7d 48 7c c0   ; vpbroadcastd zmm0, eax
    b8 00 01 02 03      ; mov eax, 0x03020100
    62 f2 7d 48 7c c8   ; vpbroadcastd zmm1, eax
    b8 01 fd fe ff      ; mov eax, 0xfffefd01  (bytes: +1, -3, -2, -1)
    62 f2 7d 48 7c d0   ; vpbroadcastd zmm2, eax
    62 f2 75 48 50 c2   ; vpdpbusd zmm0, zmm1, zmm2
    c5 f9 7e c0         ; vmovd eax, xmm0
    c5 f8 77            ; vzeroupper
    c3                  ; ret
  `);
  const dec = decodeLeaf(bytes);
  assert.equal(dec.ok, true);
  if (!dec.ok) return;
  const lifted = liftAndCheckX64(dec.insns);
  assert.equal(lifted.ok, true);
  if (!lifted.ok) return;
  assert.equal(lifted.lifted[6]!.tier, "exact");
  const init = createConcreteState();
  const ev = evalX64Program(lifted.lifted, init, 100);
  assert.equal(ev.ok, true);
  if (!ev.ok) return;
  assert.equal(ev.state.regs[0]!.lo, 90);
  assert.equal(ev.state.regs[0]!.hi, 0);
});

test("hints validate zmm0..zmm31 and reject out-of-range zmm32 or wrong width", () => {
  assert.equal(
    validateHintExprMachineRefs({ op: "vec_eq", reg: "zmm31", hex: "00".repeat(64) }, "linux-x86_64"),
    null,
  );
  assert.ok(
    validateHintExprMachineRefs({ op: "vec_eq", reg: "zmm32", hex: "00".repeat(64) }, "linux-x86_64") !== null,
  );
  assert.ok(
    validateHintExprMachineRefs({ op: "vec_eq", reg: "zmm0", hex: "00".repeat(32) }, "linux-x86_64") !== null,
  );
});

test("CLI verify-leaf accepts minimal AVX-512 VNNI+FP kernel contract and rejects out-of-bounds read", () => {
  const dir = mkdtempSync(join(tmpdir(), "zl-p0b-test-"));
  try {
    // 1-block Q4_0-style leaf: vcvtph2ps zmm0, [rdi]; vpbroadcastd zmm1, [rsi]; vmulps zmm0, zmm0, zmm1;
    // vpxord zmm2, zmm2, zmm2; vpdpbusd zmm2, zmm2, zmm2; vcvtdq2ps zmm2, zmm2; vfmadd231ps zmm0, zmm2, zmm1;
    // vmovdqu32 [rdx], zmm0; vzeroupper; ret
    const goodHex = [
      "62 f2 7d 48 13 07",
      "62 f2 7d 48 58 0e",
      "62 f1 7c 48 59 c1",
      "62 f1 6d 48 ef d2",
      "62 f2 6d 48 50 d2",
      "62 f1 7c 48 5b d2",
      "62 f2 6d 48 b8 c1",
      "62 f1 7e 48 7f 02",
      "c5 f8 77",
      "c3",
    ].join("\n") + "\n";
    const goodBytes = parseHex(goodHex);
    const goodSha = "sha256:" + createHash("sha256").update(Uint8Array.from(goodBytes)).digest("hex");
    const hexPath = join(dir, "leaf.hex");
    const contractPath = join(dir, "contract.json");
    writeFileSync(hexPath, goodHex);
    const contract = {
      schema: "zerolang-contract-v2",
      id: "test/avx512_vnni_fp_leaf",
      version: "0.0.0",
      target: "linux-x86_64",
      isa_profile: "zerolang-kernel-avx512-v1+vnni",
      verification_mode: "self_verified",
      code_sha256: goodSha,
      code_bytes: goodBytes.length,
      rodata: null,
      allowed_entry_offsets: [0],
      abi: {
        params: [
          { reg: "rdi", name: "d", kind: "ptr", access: "read", regions: ["buf"], span_bytes: { op: "const", value: 32 }, align: 1, nullable: false },
          { reg: "rsi", name: "s", kind: "ptr", access: "read", regions: ["buf"], span_bytes: { op: "const", value: 4 }, align: 1, nullable: false },
          { reg: "rdx", name: "out", kind: "ptr", access: "write", regions: ["scratch"], span_bytes: { op: "const", value: 64 }, align: 1, nullable: false },
        ],
        returns: [],
        clobbers: [
          "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5", "xmm6", "xmm7",
          "xmm8", "xmm9", "xmm10", "xmm11", "xmm12", "xmm13", "xmm14", "xmm15",
        ],
        preserves: ["rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15", "flags"],
        stack_bytes: 0,
        stack_align: 8,
      },
      memory: {
        side_effect_class: "mem_write",
        disjoint_pairs: [["rdx", "rdi"], ["rdx", "rsi"]],
        writes_only_declared_params: true,
      },
      termination: { kind: "straight_line", max_iterations: null },
    };
    writeFileSync(contractPath, JSON.stringify(contract, null, 2));
    const okRes = runZeroCli([
      "verify-leaf", "--profile", "zerolang-kernel-avx512-v1+vnni",
      "--contract", contractPath, "--file", hexPath, "--json",
    ]);
    assert.equal(okRes.status, 0, okRes.stdout);
    assert.equal((JSON.parse(okRes.stdout) as { ok: boolean }).ok, true);

    // Negative: shrink d span to 31 bytes (1 byte too small for vcvtph2ps m256 read)
    contract.abi.params[0]!.span_bytes.value = 31;
    writeFileSync(contractPath, JSON.stringify(contract, null, 2));
    const oobRes = runZeroCli([
      "verify-leaf", "--profile", "zerolang-kernel-avx512-v1+vnni",
      "--contract", contractPath, "--file", hexPath, "--json",
    ]);
    assert.notEqual(oobRes.status, 0);
    assert.equal((JSON.parse(oobRes.stdout) as { ok: boolean }).ok, false);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("Tier-2 Z3 SMT fragment proof verifies exact repack16 nibble-unpack + vpdpbusd sequence and refutes mutated output", () => {
  // Exact nibble-unpack + vpdpbusd integer dot-product fragment from zl_gemv_q4_0_repack16x2_avx512vnni.hex:
  //   zmm2 = mask0f (0x0f0f0f0f), zmm3 = acc0, zmm5 = y_lo, zmm6 = y_hi, zmm7 = packed nibbles q0
  //   vpsrlw zmm8, zmm7, 4; vpandd zmm7, zmm7, zmm2; vpandd zmm8, zmm8, zmm2;
  //   vpdpbusd zmm3, zmm7, zmm5; vpdpbusd zmm3, zmm8, zmm6
  const fragInsns: { label: string; bytes: number[] }[] = [
    { label: "vpsrlw zmm8, zmm7, 4", bytes: parseHex("62 f1 3d 48 71 d7 04") },
    { label: "vpandd zmm7, zmm7, zmm2", bytes: parseHex("62 f1 45 48 db fa") },
    { label: "vpandd zmm8, zmm8, zmm2", bytes: parseHex("62 71 3d 48 db c2") },
    { label: "vpdpbusd zmm3, zmm7, zmm5", bytes: parseHex("62 f2 45 48 50 dd") },
    { label: "vpdpbusd zmm3, zmm8, zmm6", bytes: parseHex("62 f2 3d 48 50 de") },
  ];
  const fragBytes = fragInsns.flatMap((x) => x.bytes);
  const dec = decodeLeaf([...fragBytes, 0xc3]);
  assert.equal(dec.ok, true);
  if (!dec.ok) return;
  const lifted = liftAndCheckX64(dec.insns);
  assert.equal(lifted.ok, true);
  if (!lifted.ok) return;
  for (let i = 0; i < 5; i++) {
    assert.equal(lifted.lifted[i]!.tier, "exact", `fragment insn ${i} must lift to exact tier`);
  }

  const stIn = createConcreteState();
  const zmmIn = stIn.zmm!;
  // zmm2 = 0x0f0f0f0f across all 16 lanes; zmm3 = -8*sum(y) = -8*(1-2+3-4 + 5-6+7-8) = +32
  // zmm5 (y_lo) = bytes [+1, -2, +3, -4] = 0xfc03fe01; zmm6 (y_hi) = bytes [+5, -6, +7, -8] = 0xf807fa05
  // zmm7 (packed q0) = bytes [0x21, 0x43, 0x65, 0x87] -> lo=[1,3,5,7], hi=[2,4,6,8]
  // Exact dot per lane: 32 + (1*1 + 3*(-2) + 5*3 + 7*(-4)) + (2*5 + 4*(-6) + 6*7 + 8*(-8))
  //   = 32 + (1 - 6 + 15 - 28) + (10 - 24 + 42 - 64) = 32 + (-18) + (-36) = -22 (0xffffffea)
  for (let lane = 0; lane < 16; lane++) {
    zmmIn[2 * 16 + lane] = 0x0f0f0f0f;
    zmmIn[3 * 16 + lane] = 32;
    zmmIn[5 * 16 + lane] = 0xfc03fe01;
    zmmIn[6 * 16 + lane] = 0xf807fa05;
    zmmIn[7 * 16 + lane] = 0x87654321;
  }

  const gprNames = ["rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"] as const;
  const toDiff = (st: typeof stIn): X64DiffConcreteState => {
    const regs = new Map<string, { lo: number; hi: number }>();
    for (let i = 0; i < gprNames.length; i++) regs.set(gprNames[i]!, { lo: st.regs[i]!.lo, hi: st.regs[i]!.hi });
    return {
      regs,
      ymm: new Uint32Array(st.ymm),
      zmm: new Uint32Array(st.zmm!),
      k: st.k!.map((w) => ({ lo: w.lo, hi: w.hi })),
      cf: st.flags.cf,
      zf: st.flags.zf,
      sf: st.flags.sf,
      of: st.flags.of,
      memBase: { lo: st.memBase.lo, hi: st.memBase.hi },
      mem: new Uint8Array(st.mem),
    };
  };

  let cur = stIn;
  for (let i = 0; i < fragInsns.length; i++) {
    const step = evalX64Ir(lifted.lifted[i]!, cur);
    assert.equal(step.ok, true, `step ${i} (${fragInsns[i]!.label}) failed`);
    if (!step.ok) return;
    const diff = emitX64DiffCheckSmt2(fragInsns[i]!.bytes, toDiff(cur), toDiff(step.state));
    assert.equal(diff.ok, true, diff.ok ? "" : `${fragInsns[i]!.label}: ${diff.message}`);
    if (!diff.ok) return;
    if (HAS_Z3) {
      const feas = runSmt2("z3", diff.feasibleSmt2, 15_000);
      assert.equal(feas.status, "sat", `Z3 feasibility SAT on ${fragInsns[i]!.label}`);
      const mis = runSmt2("z3", diff.mismatchSmt2, 15_000);
      assert.equal(mis.status, "unsat", `Z3 mismatch UNSAT on ${fragInsns[i]!.label}`);
      if (i === fragInsns.length - 1) {
        // Negative mutation: corrupt lane 0 of expected zmm3 by +1 -> Z3 MUST refute (SAT)
        const badOut = toDiff(step.state);
        badOut.zmm![3 * 16] = (badOut.zmm![3 * 16]! + 1) >>> 0;
        const badDiff = emitX64DiffCheckSmt2(fragInsns[i]!.bytes, toDiff(cur), badOut);
        assert.equal(badDiff.ok, true);
        if (badDiff.ok) {
          const badMis = runSmt2("z3", badDiff.mismatchSmt2, 15_000);
          assert.equal(badMis.status, "sat", "Mutated vpdpbusd output MUST be refuted (SAT) by Z3");
        }
      }
    }
    cur = step.state;
  }
  const zmmOut = cur.zmm!;
  for (let lane = 0; lane < 16; lane++) {
    assert.equal(zmmOut[3 * 16 + lane], 0xffffffea >>> 0, `lane ${lane} mismatch`);
  }
});

test("512-bit ZMM hints parse and lower at full 512-bit width in Z3 (checking upper 384 bits)", () => {
  const makeSpec = (expectedPostVal: number) => {
    const specText = JSON.stringify({
      schema: "zerolang-spec-v1",
      params: [],
      returns: [{ name: "ok", sort: "u64" }],
      requires: [],
      ensures: [{ op: "eq", a: { op: "result", name: "ok" }, b: { op: "lit", sort: "u64", v: expectedPostVal } }],
    });
    const r = parseAndValidateSpec(specText, null);
    if (!r.ok) throw new Error(r.message);
    return r.spec;
  };

  // 512-bit broadcast: mov eax, 0x11111111; vpbroadcastd zmm0, eax; mov eax, 1; ret
  const zmm512Leaf = parseHex(`
    b8 11 11 11 11      ; mov eax, 0x11111111
    62 f2 7d 48 7c c0   ; vpbroadcastd zmm0, eax (512-bit)
    b8 01 00 00 00      ; mov eax, 1
    c3                  ; ret
  `);
  // 128-bit broadcast (zeroes upper 384 bits of zmm0!): mov eax, 0x11111111; vpbroadcastd xmm0, eax; mov eax, 1; ret
  const xmm128Leaf = parseHex(`
    b8 11 11 11 11      ; mov eax, 0x11111111
    62 f2 7d 08 7c c0   ; vpbroadcastd xmm0, eax (128-bit, upper 384 bits zeroed)
    b8 01 00 00 00      ; mov eax, 1
    c3                  ; ret
  `);
  // 512-bit broadcast of 1 across all 16 32-bit lanes: sum of lanes = 16 (not 4)
  const zmmOnesLeaf = parseHex(`
    b8 01 00 00 00      ; mov eax, 1
    62 f2 7d 48 7c c0   ; vpbroadcastd zmm0, eax
    b8 01 00 00 00      ; mov eax, 1
    c3                  ; ret
  `);

  const checkZmmHint = (
    leaf: number[],
    retExpr: Record<string, unknown>,
    expectedPostVal: number,
  ): { parsedOk: boolean; z3Status: string | null } => {
    const spec = makeSpec(expectedPostVal);
    const hintsObj = {
      schema: "zerolang-proof-hints-v1",
      target: "linux-x86_64",
      reg_bindings: {},
      ret_bindings: {},
      ret_exprs: { ok: retExpr },
      invariants: [],
    };
    const hRes = parseProofHints(JSON.stringify(hintsObj), spec);
    if (!hRes.ok) return { parsedOk: false, z3Status: null };
    const vcs = emitX64ProofVcs(leaf, spec, hRes.hints);
    assert.equal(vcs.ok, true, vcs.ok ? "" : vcs.message);
    if (!vcs.ok) return { parsedOk: true, z3Status: null };
    if (!HAS_Z3) return { parsedOk: true, z3Status: null };
    for (const vc of vcs.vcs) {
      const r = runSmt2("z3", vc.smt2, 15_000);
      if (vc.name === "vc_non_vacuity") {
        assert.equal(r.status, "sat", "non-vacuity VC must be SAT");
        continue;
      }
      if (r.status !== "unsat") return { parsedOk: true, z3Status: r.status };
    }
    return { parsedOk: true, z3Status: "unsat" };
  };

  // 1. vec_eq (128 hex chars = 512 bits): positive passes, upper-384-bit mutation fails
  const vecEqGood = checkZmmHint(
    zmm512Leaf,
    { op: "ite", cond: { op: "vec_eq", reg: "zmm0", hex: "11".repeat(64) }, then: { op: "lit", sort: "u64", v: 1 }, else: { op: "lit", sort: "u64", v: 0 } },
    1,
  );
  assert.equal(vecEqGood.parsedOk, true);
  if (HAS_Z3) assert.equal(vecEqGood.z3Status, "unsat");

  const vecEqBadUpper = checkZmmHint(
    zmm512Leaf,
    { op: "ite", cond: { op: "vec_eq", reg: "zmm0", hex: "22" + "11".repeat(63) }, then: { op: "lit", sort: "u64", v: 1 }, else: { op: "lit", sort: "u64", v: 0 } },
    1,
  );
  assert.equal(vecEqBadUpper.parsedOk, true);
  if (HAS_Z3) assert.equal(vecEqBadUpper.z3Status, "sat", "vec_eq must check upper 384 bits");

  // 2. vec_broadcast_eq: passes on 512-bit broadcast, fails on 128-bit broadcast (upper 384 bits zeroed)
  const bcastGood = checkZmmHint(
    zmm512Leaf,
    { op: "ite", cond: { op: "vec_broadcast_eq", reg: "zmm0", value: { op: "lit", sort: "u8", v: 0x11 } }, then: { op: "lit", sort: "u64", v: 1 }, else: { op: "lit", sort: "u64", v: 0 } },
    1,
  );
  assert.equal(bcastGood.parsedOk, true);
  if (HAS_Z3) assert.equal(bcastGood.z3Status, "unsat");

  const bcastBadUpper = checkZmmHint(
    xmm128Leaf,
    { op: "ite", cond: { op: "vec_broadcast_eq", reg: "zmm0", value: { op: "lit", sort: "u8", v: 0x11 } }, then: { op: "lit", sort: "u64", v: 1 }, else: { op: "lit", sort: "u64", v: 0 } },
    1,
  );
  assert.equal(bcastBadUpper.parsedOk, true);
  if (HAS_Z3) assert.equal(bcastBadUpper.z3Status, "sat", "vec_broadcast_eq on zmm0 must fail when upper 384 bits are zero");

  // 3. vec_lane at index 15 (bits 511:480): passes on 512-bit broadcast, rejects out-of-range index 16
  const lane15Good = checkZmmHint(
    zmm512Leaf,
    { op: "zext", target: "u64", x: { op: "vec_lane", reg: "zmm0", lane_bits: 32, index: 15 } },
    0x11111111,
  );
  assert.equal(lane15Good.parsedOk, true);
  if (HAS_Z3) assert.equal(lane15Good.z3Status, "unsat");

  const lane16Bad = checkZmmHint(
    zmm512Leaf,
    { op: "zext", target: "u64", x: { op: "vec_lane", reg: "zmm0", lane_bits: 32, index: 16 } },
    0x11111111,
  );
  assert.equal(lane16Bad.parsedOk, false, "vec_lane index 16 must be rejected for 512-bit 32-bit lanes");

  // 4. vec_lane_sum over all 16 32-bit lanes: sum == 16 passes, old 128-bit sum == 4 fails
  const sum16Good = checkZmmHint(
    zmmOnesLeaf,
    { op: "vec_lane_sum", reg: "zmm0", lane_bits: 32 },
    16,
  );
  assert.equal(sum16Good.parsedOk, true);
  if (HAS_Z3) assert.equal(sum16Good.z3Status, "unsat");

  const sum4Bad = checkZmmHint(
    zmmOnesLeaf,
    { op: "vec_lane_sum", reg: "zmm0", lane_bits: 32 },
    4,
  );
  assert.equal(sum4Bad.parsedOk, true);
  if (HAS_Z3) assert.equal(sum4Bad.z3Status, "sat", "vec_lane_sum on zmm0 must sum all 16 lanes, not only low 4");
});
