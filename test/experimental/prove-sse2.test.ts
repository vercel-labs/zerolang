import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";

import { cli, ROOT } from "../harness.ts";
import { X86_64_ARCH } from "../../src/arch/descriptor.ts";
import { isMnemonicForArch, lintRegisterNamesForArch } from "../../src/arch/dispatch.ts";
import { parseJson } from "../../src/catalog/json.ts";
import { validateContract, type RoutineContract } from "../../src/catalog/schema.ts";
import { lintSource } from "../../src/lint/lint.ts";
import { parseHexInput } from "../../src/verify/parse-hex.ts";
import { parseHexWithMap } from "../../src/verify/source-map.ts";
import { verifyLeafShadow } from "../../src/verify/shadow-ir.ts";
import { crossCheck } from "../../src/verify/cross-check.ts";
import { decodeLeaf } from "../../src/verify/decode-x64.ts";
import { evalX64Ir, type X64ConcreteState } from "../../src/verify/eval-x64-ir.ts";
import { u64FromLoHi, type U64Word } from "../../src/verify/ir-x64.ts";
import { gprIndex, SIMD_PROFILE } from "../../src/verify/isa-profile.ts";
import { liftAndCheckX64 } from "../../src/verify/lift-x64.ts";
import { verifyLeafWithStates } from "../../src/verify/index.ts";
import { parseProofHints } from "../../src/experimental/prove/hints.ts";
import { parseAndValidateSpec, verifySideChannelX64, type RoutineSpec } from "../../src/experimental/prove/index.ts";
import { emitX64DiffCheckSmt2, emitX64ProofVcs, type X64DiffConcreteState } from "../../src/experimental/prove/smt-x64.ts";
import { runSmt2 } from "../../src/experimental/prove/solver.ts";

const FIXTURES = resolve(ROOT, "test/experimental/fixtures/prove");
const HAS_Z3 = spawnSync("z3", ["--version"], { encoding: "utf8" }).status === 0;

function hexBytes(hex: string): number[] {
  return hex.trim().split(/\s+/).map((p) => Number.parseInt(p, 16));
}

function runZero(
  args: readonly string[],
  timeoutMs: number = 120_000,
): { status: number | null; stdout: string; stderr: string } {
  const { file, prefix } = cli();
  const res = spawnSync(file, [...prefix, ...args], {
    cwd: ROOT,
    encoding: "utf8",
    timeout: timeoutMs,
  });
  return { status: res.status ?? -1, stdout: res.stdout ?? "", stderr: res.stderr ?? "" };
}

function toDiffState(s: X64ConcreteState): X64DiffConcreteState {
  const names = [
    "rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi",
    "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15",
  ];
  const regs = new Map<string, U64Word>();
  for (let i = 0; i < names.length; i++) {
    regs.set(names[i] as string, s.regs[gprIndex(names[i] as string)] as U64Word);
  }
  return {
    regs,
    ymm: new Uint32Array(s.ymm),
    cf: s.flags.cf,
    zf: s.flags.zf,
    sf: s.flags.sf,
    of: s.flags.of,
    mem: new Uint8Array(s.mem),
    memBase: s.memBase,
  };
}

test("all SSE2 integer forms and 16/32/64-bit bsf/bsr pass dual-decoder cross-check and exact-tier lifting", () => {
  const samples: { name: string; hex: string }[] = [
    { name: "movdqa reg", hex: "66 0f 6f c1" },
    { name: "movdqu load", hex: "f3 0f 6f 07" },
    { name: "movdqu store", hex: "f3 0f 7f 07" },
    { name: "movd xmm, r32", hex: "66 0f 6e c0" },
    { name: "movd r32, xmm", hex: "66 0f 7e c0" },
    { name: "movq xmm, r64", hex: "66 48 0f 6e c0" },
    { name: "movq r64, xmm", hex: "66 48 0f 7e c0" },
    { name: "movq xmm, xmm", hex: "f3 0f 7e c1" },
    { name: "movq m64, xmm", hex: "66 0f d6 07" },
    { name: "pand/pandn/por/pxor", hex: "66 0f db c1 66 0f df c1 66 0f eb c1 66 0f ef c1" },
    { name: "paddb/w/d/q", hex: "66 0f fc c1 66 0f fd c1 66 0f fe c1 66 0f d4 c1" },
    { name: "psubb/w/d/q", hex: "66 0f f8 c1 66 0f f9 c1 66 0f fa c1 66 0f fb c1" },
    { name: "paddusb/w psubusb/w", hex: "66 0f dc c1 66 0f dd c1 66 0f d8 c1 66 0f d9 c1" },
    { name: "paddsb/w psubsb/w", hex: "66 0f ec c1 66 0f ed c1 66 0f e8 c1 66 0f e9 c1" },
    { name: "pmin/pmax pmullw pmuludq psadbw", hex: "66 0f da c1 66 0f de c1 66 0f ea c1 66 0f ee c1 66 0f d5 c1 66 0f f4 c1 66 0f f6 c1" },
    { name: "pcmpeq/pcmpgt", hex: "66 0f 74 c1 66 0f 75 c1 66 0f 76 c1 66 0f 64 c1 66 0f 65 c1 66 0f 66 c1" },
    { name: "shifts imm", hex: "66 0f 71 f0 05 66 0f 72 f0 07 66 0f 73 f0 25 66 0f 71 d0 05 66 0f 72 d0 07 66 0f 73 d0 25 66 0f 71 e0 05 66 0f 72 e0 07 66 0f 73 f8 03 66 0f 73 d8 03" },
    { name: "shifts reg", hex: "66 0f f1 c1 66 0f f2 c1 66 0f f3 c1 66 0f d1 c1 66 0f d2 c1 66 0f d3 c1 66 0f e1 c1 66 0f e2 c1" },
    { name: "shuffles/unpacks/packs/pmovmskb", hex: "66 0f 70 c1 93 f2 0f 70 c1 b1 f3 0f 70 c1 4e 66 0f 60 c1 66 0f 68 c1 66 0f 61 c1 66 0f 69 c1 66 0f 62 c1 66 0f 6a c1 66 0f 6c c1 66 0f 6d c1 66 0f 63 c1 66 0f 67 c1 66 0f 6b c1 66 0f d7 c1" },
    { name: "bsf/bsr 16/32/64", hex: "66 0f bc c3 0f bc c3 48 0f bc c3 66 0f bd c3 0f bd c3 48 0f bd c3" },
  ];
  for (const s of samples) {
    const bytes = hexBytes(s.hex);
    const dec = decodeLeaf(bytes);
    assert.equal(dec.ok, true, `${s.name}: decodeLeaf failed`);
    if (!dec.ok) continue;
    const cc = crossCheck(bytes, dec.insns);
    assert.equal(cc.ok, true, cc.ok ? "" : `${s.name}: crossCheck disagreed: ${JSON.stringify(cc.disagreements)}`);
    const lifted = liftAndCheckX64(dec.insns);
    assert.equal(lifted.ok, true, `${s.name}: lifter mismatch: ${lifted.ok ? "" : lifted.mismatches.join("; ")}`);
    if (!lifted.ok) continue;
    for (const l of lifted.lifted) {
      assert.equal(l.tier, "exact", `${s.name}: ${l.opName} must be exact-tier`);
    }
  }
});

test("two-phase 256-bit emitX64DiffCheckSmt2 verifies SSE2 ops, upper-128 preservation, and bsf/bsr zero-source havoc", () => {
  const diffFixtures: {
    name: string;
    hex: string;
    setup: (s: X64ConcreteState) => void;
    checkFlags?: { cf: boolean; zf: boolean; sf: boolean; of: boolean };
    maskUndefDstReg?: string | null;
  }[] = [
    {
      name: "psllw count=65536 (full 64-bit count saturation)",
      hex: "66 0f f1 c1",
      setup: (s) => {
        s.ymm[0] = 0x12345678; s.ymm[1] = 0x9abcdef0;
        s.ymm[4] = 0xdeadbeef; // upper 128 sentinel must be preserved!
        s.ymm[8] = 0x00010000; s.ymm[9] = 0x00000000; // count = 65536
      },
    },
    {
      name: "packuswb signed clamping (negative -> 0, >255 -> 255)",
      hex: "66 0f 67 c1",
      setup: (s) => {
        s.ymm[0] = 0xff808000; s.ymm[1] = 0x0100007f;
        s.ymm[4] = 0xcafebabe;
        s.ymm[8] = 0xffff00ff; s.ymm[9] = 0x7fff0000;
      },
    },
    {
      name: "packssdw signed 32->16 clamping (-32768 / -100000 -> -32768 = 0x8000, not -32767)",
      hex: "66 0f 6b c1",
      setup: (s) => {
        s.ymm[0] = 0xffff8000; // -32768
        s.ymm[1] = 0xfffe7960; // -100000
        s.ymm[2] = 0x80000000; // INT32_MIN
        s.ymm[3] = 0x000186a0; // +100000
        s.ymm[4] = 0xfeedface;
        s.ymm[8] = 0xffff7fff; // -32769
        s.ymm[9] = 0x00007fff; // +32767
        s.ymm[10] = 0x00008000; // +32768
        s.ymm[11] = 0xffffffff; // -1
      },
    },
    {
      name: "packsswb signed 16->8 clamping (-128 / -1000 -> -128 = 0x80)",
      hex: "66 0f 63 c1",
      setup: (s) => {
        s.ymm[0] = 0xff80fc18; // -128, -1000
        s.ymm[1] = 0x80000080; // -32768, +128
        s.ymm[4] = 0xdeadbeef;
        s.ymm[8] = 0xff7f007f; // -129, +127
        s.ymm[9] = 0x7fffffff; // +32767, -1
      },
    },
    {
      name: "paddsb / psubsb / paddsw / psubsw saturating 9-bit and 17-bit clamps",
      hex: "66 0f ed c1",
      setup: (s) => {
        s.ymm[0] = 0x80008000;
        s.ymm[1] = 0x7fff7fff;
        s.ymm[4] = 0x13572468;
        s.ymm[8] = 0xffff8000;
        s.ymm[9] = 0x00017fff;
      },
    },
    {
      name: "pmuludq odd lanes ignored",
      hex: "66 0f f4 c1",
      setup: (s) => {
        s.ymm[0] = 0x00010002; s.ymm[1] = 0xdeadbeef; s.ymm[2] = 0xffffffff; s.ymm[3] = 0xfeedface;
        s.ymm[4] = 0x11223344;
        s.ymm[8] = 0x00000003; s.ymm[9] = 0x99999999; s.ymm[10] = 0x00000002; s.ymm[11] = 0x88888888;
      },
    },
    {
      name: "pmovmskb eax, xmm1",
      hex: "66 0f d7 c1",
      setup: (s) => {
        s.ymm[8] = 0x80018000; s.ymm[9] = 0x7f8000ff; s.ymm[10] = 0x80808080; s.ymm[11] = 0x00000000;
        s.regs[gprIndex("rax")] = u64FromLoHi(0x11111111, 0xdeadbeef);
      },
    },
    {
      name: "16-bit bsf ax, bx with non-zero slice merges upper 48 bits",
      hex: "66 0f bc c3",
      setup: (s) => {
        s.regs[gprIndex("rax")] = u64FromLoHi(0x12345678, 0xdeadbeef);
        s.regs[gprIndex("rbx")] = u64FromLoHi(0x00000040, 0);
      },
      checkFlags: { cf: false, zf: true, sf: false, of: false },
    },
    {
      name: "16-bit bsf ax, bx on zero low-16 slice (0x00010000) havocs dst and sets ZF=true",
      hex: "66 0f bc c3",
      setup: (s) => {
        s.regs[gprIndex("rax")] = u64FromLoHi(0x12345678, 0xdeadbeef);
        s.regs[gprIndex("rbx")] = u64FromLoHi(0x00010000, 0);
      },
      checkFlags: { cf: false, zf: true, sf: false, of: false },
      maskUndefDstReg: "rax",
    },
  ];

  for (const f of diffFixtures) {
    const bytes = hexBytes(f.hex);
    const dec = decodeLeaf(bytes);
    assert.equal(dec.ok, true);
    if (!dec.ok) continue;
    const lifted = liftAndCheckX64(dec.insns);
    assert.equal(lifted.ok, true);
    if (!lifted.ok) continue;

    const pre: X64ConcreteState = {
      regs: Array.from({ length: 16 }, () => u64FromLoHi(0, 0)),
      ymm: new Uint32Array(128),
      flags: { cf: false, zf: false, sf: false, of: false, pf: false, df: false },
      mem: new Uint8Array(32),
      memBase: u64FromLoHi(0x406000, 0),
      rip: 0,
      halted: false,
      indirectTarget: null,
    };
    f.setup(pre);
    const stepped = evalX64Ir(lifted.lifted[0]!, pre);
    assert.equal(stepped.ok, true, `${f.name}: evalX64Ir failed`);
    if (!stepped.ok) continue;

    const diff = emitX64DiffCheckSmt2(bytes, toDiffState(pre), toDiffState(stepped.state), {
      checkFlags: f.checkFlags,
      maskUndefDstReg: f.maskUndefDstReg,
    });
    assert.equal(diff.ok, true, `${f.name}: emitX64DiffCheckSmt2 failed: ${diff.ok ? "" : diff.message}`);
    if (!diff.ok) continue;

    // Must declare full 256-bit ymm0..ymm15 even for SSE2 instructions!
    assert.ok(diff.feasibleSmt2.includes("(declare-const s0_ymm0 (_ BitVec 256))"), `${f.name}: missing 256-bit ymm0`);
    assert.ok(diff.mismatchSmt2.includes("(assert (not "), `${f.name}: missing negated postcondition`);
    if (f.maskUndefDstReg === "rax") {
      assert.ok(diff.havocWitnessZeroSmt2 !== undefined && diff.havocWitnessOneSmt2 !== undefined);
    }

    if (HAS_Z3) {
      const q1 = runSmt2("z3", diff.feasibleSmt2, 10_000);
      assert.equal(q1.status, "sat", `${f.name}: Query 1 feasibility must be SAT, got ${q1.status} (${q1.detail})`);
      const q2 = runSmt2("z3", diff.mismatchSmt2, 10_000);
      assert.equal(q2.status, "unsat", `${f.name}: Query 2 mismatch must be UNSAT, got ${q2.status} (${q2.detail})`);
      if (diff.havocWitnessZeroSmt2 !== undefined && diff.havocWitnessOneSmt2 !== undefined) {
        const w0 = runSmt2("z3", diff.havocWitnessZeroSmt2, 10_000);
        const w1 = runSmt2("z3", diff.havocWitnessOneSmt2, 10_000);
        assert.equal(w0.status, "sat", `${f.name}: havoc witness dst==0 must be SAT`);
        assert.equal(w1.status, "sat", `${f.name}: havoc witness dst==1 must be SAT`);
      }
    }
  }
});

test("SSE2 kernels (memchr_sse2, memcmp_sse2, strnlen_sse2, pmovmskb_drain) emit VCs, infer simd-v1 profile, bind receipt fields, and prove live on Z3", () => {
  const kernels: {
    name: string;
    hex: string;
    spec: string;
    hints: string;
    contract: string | null;
    profileFlag: string | null;
  }[] = [
    {
      name: "core/memchr_sse2",
      hex: join(ROOT, "catalog/core/x86_64/memchr_sse2@0.0.0/x86_64/code.hex"),
      spec: join(FIXTURES, "core-memchr_sse2.spec.json"),
      hints: join(FIXTURES, "core-memchr_sse2.x86_64.proof.json"),
      contract: join(ROOT, "catalog/core/x86_64/memchr_sse2@0.0.0/contract.json"),
      profileFlag: null, // Must auto-default from contract.isa_profile ("zerolang-simd-v1")!
    },
    {
      name: "core/memcmp_sse2",
      hex: join(ROOT, "catalog/core/x86_64/memcmp_sse2@0.0.0/x86_64/code.hex"),
      spec: join(FIXTURES, "core-memcmp_sse2.spec.json"),
      hints: join(FIXTURES, "core-memcmp_sse2.x86_64.proof.json"),
      contract: join(ROOT, "catalog/core/x86_64/memcmp_sse2@0.0.0/contract.json"),
      profileFlag: null,
    },
    {
      name: "core/strnlen_sse2",
      hex: join(ROOT, "catalog/core/x86_64/strnlen_sse2@0.0.0/x86_64/code.hex"),
      spec: join(FIXTURES, "core-strnlen_sse2.spec.json"),
      hints: join(FIXTURES, "core-strnlen_sse2.x86_64.proof.json"),
      contract: join(ROOT, "catalog/core/x86_64/strnlen_sse2@0.0.0/contract.json"),
      profileFlag: null,
    },
    {
      name: "sse2-pmovmskb_drain",
      hex: join(FIXTURES, "sse2-pmovmskb_drain.hex"),
      spec: join(FIXTURES, "sse2-pmovmskb_drain.spec.json"),
      hints: join(FIXTURES, "sse2-pmovmskb_drain.x86_64.proof.json"),
      contract: join(FIXTURES, "sse2-pmovmskb_drain.contract.json"),
      profileFlag: null,
    },
  ];

  for (const k of kernels) {
    const baseArgs = [
      "--experimental=prove", "prove",
      "--hex", k.hex,
      "--spec", k.spec,
      "--hints", k.hints,
    ];
    if (k.contract !== null) baseArgs.push("--contract", k.contract);
    if (k.profileFlag !== null) baseArgs.push("--profile", k.profileFlag);

    const emitted = runZero([...baseArgs, "--solver", "none"]);
    assert.equal(emitted.status, 1, `${k.name} emit failed: ${emitted.stdout}${emitted.stderr}`);
    const rec = JSON.parse(emitted.stdout) as Record<string, unknown>;
    assert.equal(rec["ok"], false);
    assert.equal(rec["verdict"], "UNPROVED");
    assert.equal(rec["code"], "prove-no-solver");
    assert.equal(rec["profile"], "zerolang-simd-v1");
    assert.ok("code_va" in rec && "rodata_va" in rec && "rodata_offset" in rec && "rodata_bytes" in rec && "rodata_sha256" in rec && "elf_segment_align" in rec);

    if (HAS_Z3) {
      // Multi-VC SSE2 kernels (especially memcmp_sse2) can exceed runCli's 30 s spawn cap on busy runners;
      // runZero uses cli() with a 120 s subprocess timeout while keeping per-VC --timeout-ms 30000.
      const proved = runZero([...baseArgs, "--solver", "z3", "--timeout-ms", "30000"], 120_000);
      assert.equal(proved.status, 0, `${k.name} live Z3 proof failed: ${proved.stdout}${proved.stderr}`);
      const pRec = JSON.parse(proved.stdout) as { ok: boolean; verdict: string };
      assert.equal(pRec.ok, true);
      assert.equal(pRec.verdict, "PROVED");
    }
  }

  // Concrete execution check on sse2-pmovmskb_drain.hex: verify 40 0f b6 c6 reads `sil` (not `dh`)
  // and returns the last matching index (11) even when `dh` matches a later byte (index 14).
  const drainText = readFileSync(join(FIXTURES, "sse2-pmovmskb_drain.hex"), "utf8");
  const drainParsed = parseHexInput(drainText);
  assert.equal(drainParsed.ok, true);
  if (drainParsed.ok) {
    const dec = decodeLeaf(drainParsed.bytes);
    assert.equal(dec.ok, true);
    if (dec.ok) {
      assert.equal(dec.insns[0]!.opName, "movzx");
      assert.equal(dec.insns[0]!.srcReg, "sil");
      const lifted = liftAndCheckX64(dec.insns);
      assert.equal(lifted.ok, true);
      if (lifted.ok) {
        const byOff = new Map(lifted.lifted.map((ins) => [ins.offset, ins]));
        const runDrain = (bufBytes: Uint8Array, rsiLo: number, rdxLo: number): number => {
          let st: X64ConcreteState = {
            regs: Array.from({ length: 16 }, () => u64FromLoHi(0, 0)),
            ymm: new Uint32Array(128),
            flags: { cf: false, zf: false, sf: false, of: false, pf: false, df: false },
            mem: new Uint8Array(bufBytes),
            memBase: u64FromLoHi(0x406000, 0),
            rip: 0,
            halted: false,
            indirectTarget: null,
          };
          st.regs[gprIndex("rdi")] = u64FromLoHi(0x406000, 0);
          st.regs[gprIndex("rsi")] = u64FromLoHi(rsiLo, 0);
          st.regs[gprIndex("rdx")] = u64FromLoHi(rdxLo, 0);
          for (let step = 0; step < 64 && !st.halted; step++) {
            const ins = byOff.get(st.rip);
            assert.ok(ins !== undefined, `missing lifted insn at 0x${st.rip.toString(16)}`);
            const r = evalX64Ir(ins, st);
            assert.equal(r.ok, true, r.ok ? "" : r.message);
            if (!r.ok) break;
            st = r.state;
          }
          assert.equal(st.halted, true);
          return st.regs[gprIndex("rax")]!.lo;
        };
        const buf = new Uint8Array(16).fill(0x20);
        buf[3] = 0x58;
        buf[11] = 0x58;
        buf[14] = 0xaa;
        // sil = 0x58, dh = 0xaa -> must return 11 (not 14!)
        assert.equal(runDrain(buf, 0x58, 0x0000aa00), 11);
        // absent needle 0x99 -> must return 16 even when dh = 0xaa matches index 14
        assert.equal(runDrain(buf, 0x99, 0x0000aa00), 16);
      }
    }
  }
});

test("sound opt-in auto_frame does NOT frame registers written in predecessor loops or 2-entry branches", () => {
  // Negative test 1: predecessor loop A (0x04..0x0d) writes rdi = 9 on its back-edge before exiting to loop C (0x0d..0x15).
  // 0000: b8 01 00 00 00  ; mov eax, 1        (5 -> 0x05)
  // 0005: 48 83 e8 01     ; sub rax, 1        (4 -> 0x09)
  // 0009: bf 09 00 00 00  ; mov edi, 9        (5 -> 0x0e)
  // 000e: 75 f5           ; jne 0x05          (2 -> 0x10)
  // 0010: 48 85 f6        ; test rsi, rsi     (3 -> 0x13)
  // 0013: 74 06           ; je 0x1b           (2 -> 0x15)
  // 0015: 48 83 ee 01     ; sub rsi, 1        (4 -> 0x19)
  // 0019: eb f5           ; jmp 0x10          (2 -> 0x1b)
  // 001b: 48 89 f8        ; mov rax, rdi      (3 -> 0x1e)
  // 001e: c3              ; ret               (1 -> 0x1f)
  const predLoopBytes = hexBytes("b8 01 00 00 00 48 83 e8 01 bf 09 00 00 00 75 f5 48 85 f6 74 06 48 83 ee 01 eb f5 48 89 f8 c3");
  const specRaw = JSON.stringify({
    schema: "zerolang-spec-v1",
    params: [
      { name: "x", kind: "int", sort: "u64" },
      { name: "n", kind: "int", sort: "u64" },
    ],
    returns: [{ name: "out", sort: "u64" }],
    requires: [{ op: "eq", a: { op: "param", name: "x" }, b: { op: "lit", sort: "u64", v: 7 } }],
    ensures: [{ op: "eq", a: { op: "result", name: "out" }, b: { op: "lit", sort: "u64", v: 7 } }],
  });
  const specRes = parseAndValidateSpec(specRaw, null);
  assert.equal(specRes.ok, true);
  if (!specRes.ok) return;
  const hintsRaw = JSON.stringify({
    schema: "zerolang-proof-hints-v1",
    target: "linux-x86_64",
    auto_frame: true,
    reg_bindings: { x: "rdi", n: "rsi" },
    ret_bindings: { out: "rax" },
    invariants: [
      {
        label: "loopA",
        offset: "0x05",
        expr: { op: "ule", a: { op: "reg", name: "rax", sort: "u64" }, b: { op: "lit", sort: "u64", v: 1 } },
        ranking: { op: "reg", name: "rax", sort: "u64" },
      },
      {
        label: "loopC",
        offset: "0x10",
        expr: { op: "ule", a: { op: "reg", name: "rsi", sort: "u64" }, b: { op: "param", name: "n" } },
        ranking: { op: "reg", name: "rsi", sort: "u64" },
      },
    ],
  });
  const hintsRes = parseProofHints(hintsRaw, specRes.spec);
  assert.equal(hintsRes.ok, true, hintsRes.ok ? "" : hintsRes.message);
  if (!hintsRes.ok) return;
  const vcs = emitX64ProofVcs(predLoopBytes, specRes.spec, hintsRes.hints);
  assert.equal(vcs.ok, true, vcs.ok ? "" : vcs.message);
  if (!vcs.ok) return;
  // Loop C's VCs MUST NOT auto-frame rdi == s0_rdi because predecessor loop A writes rdi!
  const loopCVc = vcs.vcs.find((v) => v.name.startsWith("vc_loop_10_"));
  assert.ok(loopCVc !== undefined);
  assert.equal(loopCVc.smt2.includes("(= sl_10_rdi s0_rdi)"), false, "auto_frame must NOT frame rdi written in predecessor loop A");
  if (HAS_Z3) {
    const retVc = vcs.vcs.find((v) => v.name.startsWith("vc_loop_10_") && v.name.endsWith("_ret"));
    assert.ok(retVc !== undefined);
    const ans = runSmt2("z3", retVc.smt2, 10_000);
    assert.equal(ans.status, "sat", "false assertion out == 7 must be REFUTED (sat counterexample)");
  }

  // Negative test 2: 2-entry loop writing different values into xmm0 on the two incoming branches.
  // 0000: 48 85 ff        ; test rdi, rdi     (3 -> 0x03)
  // 0003: 74 06           ; je 0x0b           (2 -> 0x05)
  // 0005: 66 0f ef c0     ; pxor xmm0, xmm0   (4 -> 0x09)
  // 0009: eb 04           ; jmp 0x0f          (2 -> 0x0b)
  // 000b: 66 0f 74 c0     ; pcmpeqb xmm0, xmm0 (4 -> 0x0f)
  // 000f: 48 85 f6        ; test rsi, rsi     (3 -> 0x12)
  // 0012: 74 06           ; je 0x1a           (2 -> 0x14)
  // 0014: 48 83 ee 01     ; sub rsi, 1        (4 -> 0x18)
  // 0018: eb f5           ; jmp 0x0f          (2 -> 0x1a)
  // 001a: 66 0f d7 c0     ; pmovmskb eax, xmm0 (4 -> 0x1e)
  // 001e: c3              ; ret               (1 -> 0x1f)
  const twoEntryBytes = hexBytes("48 85 ff 74 06 66 0f ef c0 eb 04 66 0f 74 c0 48 85 f6 74 06 48 83 ee 01 eb f5 66 0f d7 c0 c3");
  const hints2Raw = JSON.stringify({
    schema: "zerolang-proof-hints-v1",
    target: "linux-x86_64",
    auto_frame: true,
    reg_bindings: { x: "rdi", n: "rsi" },
    ret_bindings: { out: "rax" },
    invariants: [
      {
        label: "join_loop",
        offset: "0x0f",
        expr: { op: "ule", a: { op: "reg", name: "rsi", sort: "u64" }, b: { op: "param", name: "n" } },
        ranking: { op: "reg", name: "rsi", sort: "u64" },
      },
    ],
  });
  const hints2Res = parseProofHints(hints2Raw, specRes.spec);
  assert.equal(hints2Res.ok, true);
  if (!hints2Res.ok) return;
  const vcs2 = emitX64ProofVcs(twoEntryBytes, specRes.spec, hints2Res.hints);
  assert.equal(vcs2.ok, true);
  if (!vcs2.ok) return;
  const joinVc = vcs2.vcs.find((v) => v.name.startsWith("vc_loop_f_"));
  assert.ok(joinVc !== undefined);
  assert.equal(joinVc.smt2.includes("(= sl_f_xmm0 s0_xmm0)"), false, "auto_frame must NOT frame xmm0 written on incoming paths");
});

test("auto_frame infers a prologue constant only when every entry path writes it and no cutpoint on its cycle disagrees", () => {
  // 0000: 48 85 f6        test rsi, rsi        (3 -> 0x03)
  // 0003: 74 11           je 0x16              (2 -> 0x05) short path reaches loop B without writing r8
  // 0005: 4c 8d 42 f0     lea r8, [rdx-0x10]   (4 -> 0x09)
  // 0009: 48 83 e9 01     sub rcx, 1           (4 -> 0x0d) cutpoint A
  // 000d: 75 fa           jne 0x09             (2 -> 0x0f)
  // 000f: eb 05           jmp 0x16             (2 -> 0x11)
  // 0011: 90 90 90 90 90  nop x5               (5 -> 0x16)
  // 0016: 48 85 f6        test rsi, rsi        (3 -> 0x19) cutpoint B
  // 0019: 74 0a           je 0x25              (2 -> 0x1b)
  // 001b: 48 83 ee 01     sub rsi, 1           (4 -> 0x1f)
  // 001f: eb f5           jmp 0x16             (2 -> 0x21)
  // 0021: 90 90 90 90     nop x4               (4 -> 0x25)
  // 0025: 48 89 f8        mov rax, rdi         (3 -> 0x28)
  // 0028: c3              ret                  (1 -> 0x29)
  const bytes = hexBytes(
    "48 85 f6 74 11 4c 8d 42 f0 48 83 e9 01 75 fa eb 05 90 90 90 90 90 48 85 f6 74 0a 48 83 ee 01 eb f5 90 90 90 90 48 89 f8 c3",
  );
  const specRaw = JSON.stringify({
    schema: "zerolang-spec-v1",
    params: [
      { name: "n", kind: "int", sort: "u64" },
      { name: "x", kind: "int", sort: "u64" },
      { name: "cnt", kind: "int", sort: "u64" },
    ],
    returns: [{ name: "out", sort: "u64" }],
    requires: [{ op: "uge", a: { op: "param", name: "cnt" }, b: { op: "lit", sort: "u64", v: 1 } }],
    ensures: [{ op: "eq", a: { op: "result", name: "out" }, b: { op: "param", name: "n" } }],
  });
  const specRes = parseAndValidateSpec(specRaw, null);
  assert.equal(specRes.ok, true, specRes.ok ? "" : specRes.message);
  if (!specRes.ok) return;
  const hintsRaw = JSON.stringify({
    schema: "zerolang-proof-hints-v1",
    target: "linux-x86_64",
    auto_frame: true,
    reg_bindings: { n: "rdi", x: "rsi", cnt: "rcx" },
    ret_bindings: { out: "rax" },
    invariants: [
      {
        label: "loopA",
        offset: "0x09",
        expr: {
          op: "and",
          args: [
            { op: "ule", a: { op: "reg", name: "rcx", sort: "u64" }, b: { op: "param", name: "cnt" } },
            { op: "uge", a: { op: "reg", name: "rcx", sort: "u64" }, b: { op: "lit", sort: "u64", v: 1 } },
          ],
        },
        ranking: { op: "reg", name: "rcx", sort: "u64" },
      },
      {
        label: "loopB",
        offset: "0x16",
        expr: { op: "ule", a: { op: "reg", name: "rsi", sort: "u64" }, b: { op: "param", name: "x" } },
        ranking: { op: "reg", name: "rsi", sort: "u64" },
      },
    ],
  });
  const hintsRes = parseProofHints(hintsRaw, specRes.spec);
  assert.equal(hintsRes.ok, true, hintsRes.ok ? "" : hintsRes.message);
  if (!hintsRes.ok) return;
  const vcs = emitX64ProofVcs(bytes, specRes.spec, hintsRes.hints);
  assert.equal(vcs.ok, true, vcs.ok ? "" : vcs.message);
  if (!vcs.ok) return;
  // Every entry path to loop A writes r8, so its prologue constant is still inferred there.
  const loopAVcs = vcs.vcs.filter((v) => v.name.startsWith("vc_loop_9_"));
  assert.ok(loopAVcs.length > 0);
  assert.ok(
    loopAVcs.some((v) => v.smt2.includes("sl_9_r8 (bv")),
    "auto_frame must still infer r8's prologue constant at loop A where every entry path writes it",
  );
  // Loop B's short entry path never writes r8, so no constant may be required at B. Before the
  // multi-predecessor fix this VC demanded r8 == its entry value and Z3 found a counterexample.
  for (const v of vcs.vcs) {
    if (!v.name.startsWith("vc_loop_16_")) continue;
    assert.equal(v.smt2.includes("(= sl_16_r8 s0_r8)"), false, `${v.name} must not frame r8 from the short entry path`);
    assert.equal(v.smt2.includes("sl_16_r8 (bv"), false, `${v.name} must not infer an r8 constant the short entry path never writes`);
  }
  if (HAS_Z3) {
    for (const v of vcs.vcs) {
      const ans = runSmt2("z3", v.smt2, 10_000);
      if (v.name === "vc_non_vacuity") {
        assert.equal(ans.status, "sat", `${v.name} must be SAT`);
      } else {
        assert.equal(ans.status, "unsat", `${v.name} must be valid, got ${ans.status} (${ans.detail})`);
      }
    }
  }
});

test("side-channel taint-x64 rejects secret psllw xmm, xmm and psllw xmm, [mem] shift counts while allowing immediate psllw", () => {
  function runCt(bytesHex: string, secretShift: boolean, model: "x86_64-doitm-v1" | "x86_64-no-mul-v1") {
    const bytes = hexBytes(bytesHex);
    const codeSha = "sha256:" + createHash("sha256").update(Uint8Array.from(bytes)).digest("hex");
    const rawContract = {
      schema: "zerolang-contract-v2",
      id: "test/sse_shift_ct",
      version: "0.0.0",
      target: "linux-x86_64",
      isa_profile: "zerolang-simd-v1",
      verification_mode: "self_verified",
      rodata: null,
      allowed_entry_offsets: [0],
      abi: {
        params: [
          { name: "val", reg: "rdi", kind: "int", width: 64, signed: false, min: 0, max: 4294967295 },
          { name: "cnt", reg: "rsi", kind: "int", width: 64, signed: false, min: 0, max: 64 },
        ],
        returns: [
          { name: "out", reg: "rax", kind: "int", width: 64, signed: false, min: 0, max: 4294967295 },
        ],
        clobbers: ["rax", "rdx", "xmm0", "xmm1", "flags"],
        preserves: [
          "rbx", "rcx", "rsi", "rdi", "rbp", "rsp",
          "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15",
          "xmm2", "xmm3", "xmm4", "xmm5", "xmm6", "xmm7",
          "xmm8", "xmm9", "xmm10", "xmm11", "xmm12", "xmm13", "xmm14", "xmm15",
        ],
        stack_bytes: 0,
        stack_align: 8,
      },
      memory: {
        side_effect_class: "pure",
        disjoint_pairs: [],
        writes_only_declared_params: true,
      },
      termination: { kind: "straight_line", max_iterations: { op: "const", value: 0 } },
      code_sha256: codeSha,
      code_bytes: bytes.length,
    };
    const contractText = JSON.stringify(rawContract);
    const parsedC = parseJson(contractText);
    assert.equal(parsedC.ok, true);
    if (!parsedC.ok) throw new Error("contract json");
    const validC = validateContract(parsedC.value);
    assert.equal(validC.ok, true, validC.ok ? "" : JSON.stringify(validC.errors));
    if (!validC.ok) throw new Error("contract validate");
    const contract: RoutineContract = validC.value;

    const specRes = parseAndValidateSpec(
      JSON.stringify({
        schema: "zerolang-spec-v1",
        requires: [],
        ensures: [{ op: "eq", a: { op: "result", name: "out" }, b: { op: "result", name: "out" } }],
        secrets: {
          params: secretShift
            ? [{ name: "cnt", scope: "value" }]
            : [{ name: "val", scope: "value" }],
          returns: [{ name: "out", classification: "declassified", reason: "test" }],
          erase: {},
        },
      }),
      contractText,
    );
    assert.equal(specRes.ok, true, specRes.ok ? "" : specRes.message);
    if (!specRes.ok) throw new Error("spec");
    const spec: RoutineSpec = specRes.spec;

    const leaf = verifyLeafWithStates(bytes, SIMD_PROFILE, null, contract);
    assert.equal(leaf.ok, true, leaf.ok ? "" : `${leaf.result.code}: ${leaf.result.message}`);
    if (!leaf.ok) throw new Error("verify");
    return verifySideChannelX64(leaf.insns, leaf.states, spec, contract, null, SIMD_PROFILE, model);
  }

  // movq xmm0, rdi; movq xmm1, rsi; psllw xmm0, xmm1; movq rax, xmm0; and eax, 0xffff; pxor xmm0, xmm0; pxor xmm1, xmm1; xor edx, edx; add edx, 0; ret
  const regShiftHex = "66 48 0f 6e c7 66 48 0f 6e ce 66 0f f1 c1 66 48 0f 7e c0 25 ff ff 00 00 66 0f ef c0 66 0f ef c9 31 d2 83 c2 00 c3";
  for (const model of ["x86_64-doitm-v1", "x86_64-no-mul-v1"] as const) {
    const secretCnt = runCt(regShiftHex, true, model);
    assert.equal(secretCnt.ok, false, `secret psllw count must fail under ${model}`);
    if (!secretCnt.ok) {
      assert.equal(secretCnt.code, "ct-secret-var-latency");
    }
    // Same instruction with secret DATA in val (xmm0) and PUBLIC count in cnt (xmm1) MUST pass!
    const publicCnt = runCt(regShiftHex, false, model);
    assert.equal(publicCnt.ok, true, publicCnt.ok ? "" : `${model}: ${publicCnt.code}: ${publicCnt.message}`);
  }

  // Immediate shift `psllw xmm0, 3` on secret data in val (xmm0) MUST pass under both models!
  const immShiftHex = "66 48 0f 6e c7 66 0f 71 f0 03 66 48 0f 7e c0 25 ff ff 00 00 66 0f ef c0 31 d2 83 c2 00 c3";
  for (const model of ["x86_64-doitm-v1", "x86_64-no-mul-v1"] as const) {
    const res = runCt(immShiftHex, false, model);
    assert.equal(res.ok, true, res.ok ? "" : `${model}: ${res.code}: ${res.message}`);
  }
});

test("read-only lens recognizes jmp/js/jns, SSE2 integer mnemonics, and xmm registers with 0 problems across catalog x86_64 hex files", () => {
  assert.equal(isMnemonicForArch(X86_64_ARCH, "jmp"), true);
  assert.equal(isMnemonicForArch(X86_64_ARCH, "js"), true);
  assert.equal(isMnemonicForArch(X86_64_ARCH, "jns"), true);
  assert.equal(isMnemonicForArch(X86_64_ARCH, "packsswb"), true);
  assert.equal(isMnemonicForArch(X86_64_ARCH, "pmuludq"), true);
  assert.equal(isMnemonicForArch(X86_64_ARCH, "pshuflw"), true);
  assert.equal(lintRegisterNamesForArch(X86_64_ARCH).includes("xmm0"), true);
  assert.equal(lintRegisterNamesForArch(X86_64_ARCH).includes("xmm15"), true);

  // Sweep every x86_64 catalog code.hex file and verify 0 lint problems.
  const catRoot = join(ROOT, "catalog");
  let checked = 0;
  for (const ns of readdirSync(catRoot, { withFileTypes: true })) {
    if (!ns.isDirectory()) continue;
    const nsDir = join(catRoot, ns.name);
    for (const bundle of readdirSync(nsDir, { withFileTypes: true })) {
      if (!bundle.isDirectory()) continue;
      const hexPath = join(nsDir, bundle.name, "x86_64", "code.hex");
      try {
        const text = readFileSync(hexPath, "utf8");
        const parsed = parseHexWithMap(text, hexPath);
        assert.equal(parsed.ok, true, `${hexPath}: parseHexWithMap failed`);
        if (!parsed.ok) continue;
        const rep = lintSource(parsed.map, null, X86_64_ARCH);
        assert.equal(rep.ok, true, `${hexPath}: lintSource failed`);
        if (!rep.ok) continue;
        const problems = rep.report.problems;
        assert.equal(
          problems.length,
          0,
          `${hexPath} had lint problems: ${JSON.stringify(problems)}`,
        );
        checked += 1;
      } catch (e) {
        if ((e as NodeJS.ErrnoException).code !== "ENOENT") throw e;
      }
    }
  }
  assert.ok(checked >= 80, `expected >= 80 x86_64 catalog hex files checked, got ${String(checked)}`);
});

test("security regressions: packssdw exact -32768 SMT bound (refutes -32767 bug) and 16-bit lea bitmask-drain loop refusal", () => {
  // 1. PACKSSDW exact 32-bit signed lower clamp (-32768 = (bvneg #x00008000), never #xffff8001 = -32767).
  const packBytes = hexBytes("66 0f 6b c1");
  const dec = decodeLeaf(packBytes);
  assert.equal(dec.ok, true);
  if (!dec.ok) return;
  const lifted = liftAndCheckX64(dec.insns);
  assert.equal(lifted.ok, true);
  if (!lifted.ok) return;
  const pre: X64ConcreteState = {
    regs: Array.from({ length: 16 }, () => u64FromLoHi(0, 0)),
    ymm: new Uint32Array(128),
    flags: { cf: false, zf: false, sf: false, of: false, pf: false, df: false },
    mem: new Uint8Array(16),
    memBase: u64FromLoHi(0x406000, 0),
    rip: 0,
    halted: false,
    indirectTarget: null,
  };
  pre.ymm[0] = 0xffff8000; // -32768
  pre.ymm[1] = 0x80000000; // INT32_MIN
  pre.ymm[8] = 0xfffe0000; // -131072
  const postRes = evalX64Ir(lifted.lifted[0]!, pre);
  assert.equal(postRes.ok, true);
  if (!postRes.ok) return;
  // Evaluator saturates both negative lanes to 0x8000 (-32768).
  assert.equal(postRes.state.ymm[0], 0x80008000);
  const diffOk = emitX64DiffCheckSmt2(packBytes, toDiffState(pre), toDiffState(postRes.state));
  assert.equal(diffOk.ok, true);
  if (!diffOk.ok) return;
  assert.ok(diffOk.mismatchSmt2.includes("(bvneg #x00008000)"), "packssdw SMT clamp must use exact (bvneg #x00008000)");
  assert.equal(diffOk.mismatchSmt2.includes("#xffff8001"), false, "packssdw SMT clamp must never emit -32767 (#xffff8001)");

  // Wrong-answer post-state (saturating to -32767 = 0x8001 instead of -32768 = 0x8000) MUST be REFUTED (sat)!
  const wrongPost = toDiffState(postRes.state);
  wrongPost.ymm[0] = 0x80018001;
  const diffWrong = emitX64DiffCheckSmt2(packBytes, toDiffState(pre), wrongPost);
  assert.equal(diffWrong.ok, true);
  if (diffWrong.ok && HAS_Z3) {
    assert.equal(runSmt2("z3", diffOk.feasibleSmt2, 10_000).status, "sat");
    assert.equal(runSmt2("z3", diffOk.mismatchSmt2, 10_000).status, "unsat");
    assert.equal(runSmt2("z3", diffWrong.mismatchSmt2, 10_000).status, "sat", "wrong -32767 packssdw output must be REFUTED");
  }

  // 2. Bitmask-drain loop recognizer must refuse 16-bit LEA (which preserves upper bits of tmp) and width-mismatched LEA/AND!
  // Positive control: 32-bit `lea r8d, [rcx - 1]; and ecx, r8d; jne`
  // 0000: b9 10 00 00 00    ; mov ecx, 16
  // 0005: 44 8d 41 ff       ; lea r8d, [rcx - 1]
  // 0009: 44 21 c1          ; and ecx, r8d
  // 000c: 75 f7             ; jne 0x05
  // 000e: 31 c0 c3          ; xor eax, eax; ret
  const okDrain = hexBytes("b9 10 00 00 00 44 8d 41 ff 44 21 c1 75 f7 31 c0 c3");
  const okShadow = verifyLeafShadow("drain-32-ok", okDrain, SIMD_PROFILE);
  assert.equal(okShadow.diff, null);
  assert.equal(okShadow.oldResult.ok, true, okShadow.oldResult.message);

  // Negative 1: 16-bit `lea r8w, [rcx - 1]; and ecx, r8d; jne` (66 44 8d 41 ff keeps upper bits of r8!)
  // 0000: b9 00 00 01 00    ; mov ecx, 0x10000
  // 0005: 41 b8 00 00 01 00 ; mov r8d, 0x10000
  // 000b: 66 44 8d 41 ff    ; lea r8w, [rcx - 1]  -> r8d stays 0x0001ffff!
  // 0010: 44 21 c1          ; and ecx, r8d        -> ecx stays 0x10000 (INFINITE LOOP!)
  // 0013: 75 f6             ; jne 0x0b
  // 0015: 31 c0 c3          ; xor eax, eax; ret
  const bad16Lea32And = hexBytes("b9 00 00 01 00 41 b8 00 00 01 00 66 44 8d 41 ff 44 21 c1 75 f6 31 c0 c3");
  const bad1Shadow = verifyLeafShadow("drain-16lea-32and", bad16Lea32And, SIMD_PROFILE);
  assert.equal(bad1Shadow.diff, null);
  assert.equal(bad1Shadow.oldResult.ok, false, "16-bit lea + 32-bit and bitmask-drain loop MUST be refused");
  assert.equal(bad1Shadow.oldResult.code, "non-monotone-back-edge");

  // Negative 2: 16-bit `lea r8w, [rcx - 1]; and rcx, r8; jne`
  const bad16Lea64And = hexBytes("b9 00 00 01 00 41 b8 00 00 01 00 66 44 8d 41 ff 4c 21 c1 75 f6 31 c0 c3");
  const bad2Shadow = verifyLeafShadow("drain-16lea-64and", bad16Lea64And, SIMD_PROFILE);
  assert.equal(bad2Shadow.diff, null);
  assert.equal(bad2Shadow.oldResult.ok, false, "16-bit lea + 64-bit and bitmask-drain loop MUST be refused");
  assert.equal(bad2Shadow.oldResult.code, "non-monotone-back-edge");

  // Negative 3: width-mismatched 32-bit `lea r8d, [rcx - 1]; and rcx, r8; jne`
  const badWidthMismatch = hexBytes("b9 10 00 00 00 44 8d 41 ff 4c 21 c1 75 f7 31 c0 c3");
  const bad3Shadow = verifyLeafShadow("drain-32lea-64and", badWidthMismatch, SIMD_PROFILE);
  assert.equal(bad3Shadow.diff, null);
  assert.equal(bad3Shadow.oldResult.ok, false, "width-mismatched 32-bit lea + 64-bit and MUST be refused");
  assert.equal(bad3Shadow.oldResult.code, "non-monotone-back-edge");
});

test("security regression: --smt-only enforces MemAccess.requiredAlign on movdqa loads/stores while allowing aligned movdqa and movdqu", () => {
  const tmpDir = mkdtempSync(join(tmpdir(), "zl-smt-only-align-"));
  try {
    const hintsJson = JSON.stringify({
      schema: "zerolang-proof-hints-v1",
      target: "linux-x86_64",
      reg_bindings: { buf: "rdi", len: "rsi" },
      ret_bindings: { out: "rax" },
    });
    const hintsPath = join(tmpDir, "align.x86_64.proof.json");
    writeFileSync(hintsPath, hintsJson, "utf8");

    const makeLoadSpec = (requireAlign16: boolean, minLen: number): string =>
      JSON.stringify({
        schema: "zerolang-spec-v1",
        params: [
          { name: "buf", kind: "ptr", elem: "u8", access: "read", span_param: "len", nullable: false },
          { name: "len", kind: "int", sort: "u64" },
        ],
        returns: [{ name: "out", sort: "u64" }],
        requires: [
          { op: "uge", a: { op: "param", name: "len" }, b: { op: "lit", sort: "u64", v: minLen } },
          ...(requireAlign16
            ? [
                {
                  op: "eq",
                  a: {
                    op: "bitand",
                    a: { op: "param", name: "buf" },
                    b: { op: "lit", sort: "u64", v: 15 },
                  },
                  b: { op: "lit", sort: "u64", v: 0 },
                },
              ]
            : []),
        ],
        ensures: [{ op: "mem_unchanged_all" }],
      });

    const makeStoreSpec = (requireAlign16: boolean, minLen: number): string =>
      JSON.stringify({
        schema: "zerolang-spec-v1",
        params: [
          { name: "buf", kind: "ptr", elem: "u8", access: "readwrite", span_param: "len", nullable: false },
          { name: "len", kind: "int", sort: "u64" },
        ],
        returns: [{ name: "out", sort: "u64" }],
        requires: [
          { op: "uge", a: { op: "param", name: "len" }, b: { op: "lit", sort: "u64", v: minLen } },
          ...(requireAlign16
            ? [
                {
                  op: "eq",
                  a: {
                    op: "bitand",
                    a: { op: "param", name: "buf" },
                    b: { op: "lit", sort: "u64", v: 15 },
                  },
                  b: { op: "lit", sort: "u64", v: 0 },
                },
              ]
            : []),
        ],
        ensures: [
          { op: "eq", a: { op: "result", name: "out" }, b: { op: "lit", sort: "u64", v: 0 } },
        ],
      });

    // Routines:
    // A. movdqa xmm0, [rdi]; movd eax, xmm0; ret
    const alignedLoadHex = "66 0f 6f 07 66 0f 7e c0 c3";
    // B. movdqa xmm0, [rdi + 1]; movd eax, xmm0; ret (in-bounds for len>=17, misaligned by 1)
    const misalignedLoadHex = "66 0f 6f 47 01 66 0f 7e c0 c3";
    // C. pxor xmm0, xmm0; movdqa [rdi], xmm0; xor eax, eax; ret
    const alignedStoreHex = "66 0f ef c0 66 0f 7f 07 31 c0 c3";
    // D. pxor xmm0, xmm0; movdqa [rdi + 1], xmm0; xor eax, eax; ret (in-bounds for len>=17, misaligned by 1)
    const misalignedStoreHex = "66 0f ef c0 66 0f 7f 47 01 31 c0 c3";
    // E. movdqu xmm0, [rdi + 1]; movd eax, xmm0; ret (unaligned load allowed without align16)
    const unalignedLoadHex = "f3 0f 6f 47 01 66 0f 7e c0 c3";

    // Structural VC checks (always run, with or without local Z3):
    const checkVc = (
      hexStr: string,
      specJson: string,
      expectAlignClause: boolean,
      label: string,
    ): void => {
      const specRes = parseAndValidateSpec(specJson, null);
      assert.equal(specRes.ok, true, specRes.ok ? "" : `${label}: ${specRes.message}`);
      if (!specRes.ok) return;
      const hintsRes = parseProofHints(hintsJson, specRes.spec);
      assert.equal(hintsRes.ok, true, hintsRes.ok ? "" : `${label}: ${hintsRes.message}`);
      if (!hintsRes.ok) return;
      const emitted = emitX64ProofVcs(hexBytes(hexStr), specRes.spec, hintsRes.hints, false, true);
      assert.equal(emitted.ok, true, emitted.ok ? "" : `${label}: ${emitted.message}`);
      if (!emitted.ok) return;
      const memVcs = emitted.vcs.filter((v) => v.name.includes("_mem_bounds_"));
      assert.ok(memVcs.length >= 1, `${label}: expected at least one --smt-only mem_bounds VC`);
      const hasAlign = memVcs.some((v) => v.smt2.includes("#x000000000000000f) #x0000000000000000)"));
      assert.equal(hasAlign, expectAlignClause, `${label}: unexpected requiredAlign clause presence`);
    };

    checkVc(misalignedLoadHex, makeLoadSpec(true, 17), true, "misaligned-movdqa-load");
    checkVc(alignedLoadHex, makeLoadSpec(false, 16), true, "unconstrained-movdqa-load");
    checkVc(misalignedStoreHex, makeStoreSpec(true, 17), true, "misaligned-movdqa-store");
    checkVc(alignedLoadHex, makeLoadSpec(true, 16), true, "aligned-movdqa-load");
    checkVc(alignedStoreHex, makeStoreSpec(true, 16), true, "aligned-movdqa-store");
    checkVc(unalignedLoadHex, makeLoadSpec(false, 17), false, "unaligned-movdqu-load");

    // End-to-end live Z3 checks via `zero --experimental=prove prove --smt-only`:
    if (HAS_Z3) {
      const runCase = (name: string, hexStr: string, specJson: string, expectProved: boolean): void => {
        const hexFile = join(tmpDir, `${name}.hex`);
        const specFile = join(tmpDir, `${name}.spec.json`);
        writeFileSync(hexFile, hexStr + "\n", "utf8");
        writeFileSync(specFile, specJson, "utf8");
        const res = runZero(
          [
            "--experimental=prove",
            "prove",
            "--hex",
            hexFile,
            "--spec",
            specFile,
            "--hints",
            hintsPath,
            "--smt-only",
            "--no-cache",
            "--solver",
            "z3",
          ],
          60_000,
        );
        const out = JSON.parse(res.stdout) as { ok: boolean; verdict: string };
        if (expectProved) {
          assert.equal(res.status, 0, `${name} expected PROVED, got ${res.stdout}`);
          assert.equal(out.ok, true);
          assert.equal(out.verdict, "PROVED");
        } else {
          assert.equal(res.status, 1, `${name} expected REFUTED, got ${res.stdout}`);
          assert.equal(out.ok, false);
          assert.equal(out.verdict, "REFUTED");
        }
      };

      runCase("misaligned-movdqa-load", misalignedLoadHex, makeLoadSpec(true, 17), false);
      runCase("unconstrained-movdqa-load", alignedLoadHex, makeLoadSpec(false, 16), false);
      runCase("misaligned-movdqa-store", misalignedStoreHex, makeStoreSpec(true, 17), false);
      runCase("aligned-movdqa-load", alignedLoadHex, makeLoadSpec(true, 16), true);
      runCase("aligned-movdqa-store", alignedStoreHex, makeStoreSpec(true, 16), true);
      runCase("unaligned-movdqu-load", unalignedLoadHex, makeLoadSpec(false, 17), true);
    }
  } finally {
    rmSync(tmpDir, { recursive: true, force: true });
  }
});
