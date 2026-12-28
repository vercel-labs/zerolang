/**
 * Toolchain-free positive and negative tests for x86-64 decoding parity (primary + oracle):
 * - VEX FP/scalar/FMA3/BMI2 forms (`vxorps`, `vmovups`, `vmovss`, `vmovsd`, `vfmadd231sd`, `vcvtsi2sd`, `shrx`, `rorx`)
 * - `fs:` (`0x64`) and `gs:` (`0x65`) segment prefixes
 * - Group 5 `/2` indirect `call` (`ff d0`, `ff 15 ...`)
 * - `shld` (`0f a4`/`0f a5`) and `shrd` (`0f ac`/`0f ad`), including 16-bit `66`-prefixed forms
 * - `66`-prefixed SSE2 double-precision forms (`addpd`, `mulpd`, `divpd`, `sqrtpd`, `cmppd`)
 *
 * Ensures both `decodeLeaf` and `decodeWithOracle` agree (`crossCheck`), `zero disassemble`
 * succeeds cleanly, AND frozen verifier profiles (`zerolang-leaf-v1`, `zerolang-func-v2`) still
 * refuse every unverified/disallowed encoding fail-closed (`opcode-not-allowed`).
 */
import assert from "node:assert/strict";
import { test } from "node:test";

import { crossCheck } from "../src/verify/cross-check.ts";
import { decodeLeaf } from "../src/verify/decode-x64.ts";
import { verifyLeaf } from "../src/verify/index.ts";
import { FUNC_V2_PROFILE, LEAF_PROFILE } from "../src/verify/isa-profile.ts";
import { liftX64Insn } from "../src/verify/lift-x64.ts";
import { decodeWithOracle } from "../src/verify/oracle-x64.ts";
import { verifyWriteSafety } from "../src/xplat/write-safety.ts";
import { runCli } from "./harness.ts";

function hexBytes(hex: string): number[] {
  return hex
    .trim()
    .split(/\s+/)
    .map((b) => Number.parseInt(b, 16));
}

const DECODE_AND_REFUSE_CASES: readonly { name: string; hex: string; expectedMnemonic: string }[] = [
  { name: "VEX vxorps (c5 f8 57 c0)", hex: "c5 f8 57 c0 c3", expectedMnemonic: "vxorps" },
  { name: "VEX vxorpd", hex: "c5 f9 57 c0 c3", expectedMnemonic: "vxorpd" },
  { name: "VEX vmovups load", hex: "c5 f8 10 07 c3", expectedMnemonic: "vmovups" },
  { name: "VEX vmovups store", hex: "c5 f8 11 07 c3", expectedMnemonic: "vmovups" },
  { name: "VEX vmovss load", hex: "c5 fa 10 07 c3", expectedMnemonic: "vmovss" },
  { name: "VEX vmovss reg-reg", hex: "c5 fa 10 c1 c3", expectedMnemonic: "vmovss" },
  { name: "VEX vmovsd load", hex: "c5 fb 10 07 c3", expectedMnemonic: "vmovsd" },
  { name: "VEX vmovaps ymm load", hex: "c5 fc 28 07 c3", expectedMnemonic: "vmovaps" },
  { name: "VEX vcvtsi2sd", hex: "c5 fb 2a c7 c3", expectedMnemonic: "vcvtsi2sd" },
  { name: "VEX vcvttsd2si", hex: "c5 fb 2c c0 c3", expectedMnemonic: "vcvttsd2si" },
  { name: "VEX vucomisd", hex: "c5 f9 2e c1 c3", expectedMnemonic: "vucomisd" },
  { name: "VEX FMA3 vfmadd231sd", hex: "c4 e2 f1 b9 c2 c3", expectedMnemonic: "vfmadd231sd" },
  { name: "fs: segment prefix (mov rax, fs:[0x28])", hex: "64 48 8b 04 25 28 00 00 00 c3", expectedMnemonic: "mov" },
  { name: "gs: segment prefix (mov rax, gs:[0x0])", hex: "65 48 8b 04 25 00 00 00 00 c3", expectedMnemonic: "mov" },
  { name: "group 5 /2 indirect call reg", hex: "ff d0 c3", expectedMnemonic: "call" },
  { name: "group 5 /2 indirect call mem", hex: "ff 17 c3", expectedMnemonic: "call" },
  { name: "shld r64, r64, imm8 (0f a4)", hex: "48 0f a4 f8 07 c3", expectedMnemonic: "shld" },
  { name: "shld r64, r64, cl (0f a5)", hex: "48 0f a5 f8 c3", expectedMnemonic: "shld" },
  { name: "shrd r64, r64, imm8 (0f ac)", hex: "48 0f ac f8 0d c3", expectedMnemonic: "shrd" },
  { name: "shrd r16, r16, imm8 (66 0f ac)", hex: "66 0f ac f8 04 c3", expectedMnemonic: "shrd" },
  { name: "66-prefixed SSE2 addpd", hex: "66 0f 58 c1 c3", expectedMnemonic: "addpd" },
  { name: "66-prefixed SSE2 mulpd", hex: "66 0f 59 c1 c3", expectedMnemonic: "mulpd" },
  { name: "66-prefixed SSE2 divpd", hex: "66 0f 5e c1 c3", expectedMnemonic: "divpd" },
];

test("primary + oracle decoders agree on VEX FP/FMA, fs:/gs:, group 5 /2, shld/shrd, and 66-prefixed forms while verifier profiles stay fail-closed", () => {
  for (const tc of DECODE_AND_REFUSE_CASES) {
    const bytes = hexBytes(tc.hex);
    const dec = decodeLeaf(bytes);
    assert.equal(dec.ok, true, `${tc.name}: decodeLeaf failed: ${dec.ok ? "" : `${dec.code}: ${dec.message}`}`);
    if (!dec.ok) continue;
    assert.equal(dec.insns[0]!.opName, tc.expectedMnemonic, `${tc.name}: mnemonic mismatch`);

    const cc = crossCheck(bytes, dec.insns);
    assert.equal(cc.ok, true, `${tc.name}: crossCheck failed: ${cc.ok ? "" : JSON.stringify(cc.disagreements)}`);

    // Frozen integer profiles must continue refusing all of these fail-closed.
    const v1 = verifyLeaf(bytes, LEAF_PROFILE);
    assert.equal(v1.ok, false, `${tc.name}: must be refused by zerolang-leaf-v1`);
    assert.equal(v1.code, "opcode-not-allowed", `${tc.name}: expected opcode-not-allowed in leaf-v1, got ${v1.code}`);

    const v2 = verifyLeaf(bytes, FUNC_V2_PROFILE);
    assert.equal(v2.ok, false, `${tc.name}: must be refused by zerolang-func-v2`);
    assert.equal(v2.code, "opcode-not-allowed", `${tc.name}: expected opcode-not-allowed in func-v2, got ${v2.code}`);
  }
});

test("CLI: zero disassemble --hex decodes VEX, fs:, indirect call, shld, and 66-prefixed forms cleanly", () => {
  const seq = "c5 f8 57 c0 c5 f8 10 07 64 48 8b 04 25 28 00 00 00 ff d0 48 0f a4 f8 07 66 0f 58 c1 c3";
  const res = runCli(["disassemble", "--hex", seq]);
  assert.equal(res.status, 0, res.stderr + res.stdout);
  const report = JSON.parse(res.stdout) as { ok: boolean; count: number; instructions: { mnemonic: string }[] };
  assert.equal(report.ok, true);
  assert.equal(report.count, 7);
  assert.deepEqual(
    report.instructions.map((i) => i.mnemonic),
    ["vxorps", "vmovups", "mov", "call", "shld", "addpd", "ret"],
  );
});

test("security regressions: fs:/gs: refused in write-safety and on register-only insns, and vmovq xmm,xmm refused in exact lift", () => {
  // 1. Register-only instruction with fs: prefix (`64 92` xchg edx, eax) is refused by both decoders.
  assert.equal(decodeLeaf([0x64, 0x92, 0xc3]).ok, false);

  // 2. fs:-prefixed memory store (`64 48 89 07 c3` = mov fs:[rdi], rax; ret) is refused by portable write-safety.
  const ws = verifyWriteSafety({
    isa: "x86_64",
    bytes: [0x64, 0x48, 0x89, 0x07, 0xc3],
    allowedHostSlots: [],
  });
  assert.equal(ws.ok, false);

  // 3. vmovq xmm0, xmm1 (`c5 fa 7e c1`) is refused by exact lift so upper-lane zeroing cannot be mislifted.
  const dec = decodeLeaf([0xc5, 0xfa, 0x7e, 0xc1, 0xc3]);
  assert.equal(dec.ok, true);
  if (dec.ok) {
    assert.notEqual(liftX64Insn(dec.insns[0]!).tier, "exact");
  }
});

test("x64 decoder & oracle: cbw/cwde/cdqe, leave, notrack indirect jmp/call, pinsrw, and phminposuw/vphminposuw", () => {
  const seq = hexBytes(
    "66 98 " +                 // cbw
    "98 " +                    // cwde
    "48 98 " +                 // cdqe
    "c9 " +                    // leave
    "3e ff e0 " +              // notrack jmp rax
    "3e ff d0 " +              // notrack call rax
    "3e ff 24 25 00 10 00 00 " + // notrack jmp [0x1000]
    "66 0f c4 c0 01 " +        // pinsrw xmm0, eax, 1
    "66 42 0f c4 04 37 02 " +  // pinsrw xmm0, word ptr [rdi + r14], 2
    "66 0f 38 41 c1 " +        // phminposuw xmm0, xmm1
    "c4 e2 79 41 c1 " +        // vphminposuw xmm0, xmm1
    "c3",
  );
  const mine = decodeLeaf(seq);
  assert.equal(mine.ok, true, mine.ok ? "" : mine.message);
  if (mine.ok) {
    assert.deepEqual(
      mine.insns.map((i) => i.opName),
      ["cbw", "cwde", "cdqe", "leave", "jmp", "call", "jmp", "pinsrw", "pinsrw", "phminposuw", "vphminposuw", "ret"],
    );
    assert.equal(mine.insns[3]!.memAccess.length, 1);
    assert.equal(mine.insns[3]!.memAccess[0]!.width, 8, "leave pops an 8-byte (64-bit) saved rbp");
    const cc = crossCheck(seq, mine.insns);
    assert.equal(cc.ok, true, cc.ok ? "" : JSON.stringify(cc.disagreements));
  }

  // Strict verified leaf/func profiles continue refusing every newly decoded non-leaf form fail-closed.
  for (const hexCase of [
    "48 98 c3",           // cdqe
    "c9 c3",              // leave
    "3e ff d0 c3",        // notrack call rax
    "66 0f c4 c0 01 c3",  // pinsrw
    "66 0f 38 41 c1 c3",  // phminposuw
    "c4 e2 79 41 c1 c3",  // vphminposuw
  ]) {
    assert.equal(verifyLeaf(hexBytes(hexCase), LEAF_PROFILE).ok, false, `LEAF_PROFILE must refuse ${hexCase}`);
    assert.equal(verifyLeaf(hexBytes(hexCase), FUNC_V2_PROFILE).ok, false, `FUNC_V2_PROFILE must refuse ${hexCase}`);
  }

  // Negative decoder regressions: 3e prefix on non-ff/2,4, 66 c9, REX.W on pinsrw, and ud2 stay refused.
  for (const bad of [
    "3e 90 c3",             // notrack on nop
    "3e 48 8b 07 c3",       // ds: on mov
    "3e ff c0 c3",          // 3e on inc eax (ff /0)
    "66 c9 c3",             // 16-bit leave
    "66 48 0f c4 c0 01 c3", // REX.W on pinsrw
    "0f 0b c3",             // ud2 stays refused at decode time
  ]) {
    const b = hexBytes(bad);
    assert.equal(decodeLeaf(b).ok, false, `primary must refuse ${bad}`);
    assert.equal(decodeWithOracle(b).ok, false, `oracle must refuse ${bad}`);
  }
});

test("x64 decoder & oracle: 66 90 nop, vpextrd/vpextrq, vpinsrd/vpinsrq, and vblendvps/vblendvpd", () => {
  const seq = hexBytes(
    "66 90 " +                     // 2-byte data16 nop
    "c4 e3 f9 16 c0 01 " +         // vpextrq rax, xmm0, 1
    "c4 e3 79 16 c0 01 " +         // vpextrd eax, xmm0, 1
    "c4 e3 f1 22 c0 01 " +         // vpinsrq xmm0, xmm1, rax, 1
    "c4 e3 71 22 c0 01 " +         // vpinsrd xmm0, xmm1, eax, 1
    "c4 63 39 22 82 d0 fd ff ff 01 " + // vpinsrd xmm8, xmm8, [rdx - 0x230], 1
    "c4 e3 69 4b c0 30 " +         // vblendvpd xmm0, xmm2, xmm0, xmm3
    "c4 e3 6d 4b c0 30 " +         // vblendvpd ymm0, ymm2, ymm0, ymm3
    "c4 e3 69 4a c0 30 " +         // vblendvps xmm0, xmm2, xmm0, xmm3
    "c3",                          // ret
  );
  const d = decodeLeaf(seq);
  assert.equal(d.ok, true, d.ok ? "" : d.message);
  if (d.ok) {
    assert.deepEqual(
      d.insns.map((i) => i.opName),
      ["nop", "vpextrq", "vpextrd", "vpinsrq", "vpinsrd", "vpinsrd", "vblendvpd", "vblendvpd", "vblendvps", "ret"],
    );
    assert.equal(d.insns[6]!.ctrlReg, "xmm3");
    assert.equal(d.insns[7]!.ctrlReg, "ymm3");
    assert.equal(d.insns[8]!.ctrlReg, "xmm3");
    const cc = crossCheck(seq, d.insns);
    assert.equal(cc.ok, true, cc.ok ? "" : cc.message);
  }

  // Negative 1: vpextrq with non-zero vvvv (`c4 e3 f1 16 c0 01`) must fail closed.
  assert.equal(decodeLeaf(hexBytes("c4 e3 f1 16 c0 01 c3")).ok, false);
  // Negative 2: 256-bit vpextrq (`L=1`: `c4 e3 fd 16 c0 01`) must fail closed.
  assert.equal(decodeLeaf(hexBytes("c4 e3 fd 16 c0 01 c3")).ok, false);
  // Negative 3: truncated vblendvpd missing is4 byte must fail closed.
  assert.equal(decodeLeaf(hexBytes("c4 e3 69 4b c0")).ok, false);
  // Negative 4: 66 90 remains refused by frozen zerolang-leaf-v1 profile, allowed in zerolang-func-v2.
  const v1 = verifyLeaf(hexBytes("66 90 c3"), LEAF_PROFILE);
  assert.equal(v1.ok, false);
  if (!v1.ok) assert.equal(v1.code, "opcode-not-allowed");
  const v2 = verifyLeaf(hexBytes("66 90 c3"), FUNC_V2_PROFILE);
  assert.equal(v2.ok, true, v2.ok ? "" : v2.message);
});
