/**
 * Positive and negative regression tests for x86-64 `66 0F` SSE2 REX shape validation.
 *
 * Ensures every SSE2 `66 0F <op2>` instruction decoded by `decode-x64.ts` accepts meaningful
 * `REX.R` (`xmm8..xmm15`) and `REX.B` prefixes (such as GCC 15 `-O2` emitting `66 44 0f 62 c2`
 * `punpckldq xmm8, xmm2`), agrees with the independent oracle decoder, and still fails closed
 * on redundant `REX.W`, bare `0x40` REX, and redundant `REX.R` on immediate shift groups
 * (`0x71`, `0x72`, `0x73`).
 */
import assert from "node:assert/strict";
import { test } from "node:test";

import { decodeLeaf } from "../src/verify/decode-x64.ts";
import { crossCheck } from "../src/verify/cross-check.ts";
import { runCli } from "./harness.ts";

const SSE2_REG_REG_OPCODES: readonly { op2: number; mnemonic: string }[] = [
  { op2: 0x60, mnemonic: "punpcklbw" },
  { op2: 0x61, mnemonic: "punpcklwd" },
  { op2: 0x62, mnemonic: "punpckldq" },
  { op2: 0x63, mnemonic: "packsswb" },
  { op2: 0x64, mnemonic: "pcmpgtb" },
  { op2: 0x65, mnemonic: "pcmpgtw" },
  { op2: 0x66, mnemonic: "pcmpgtd" },
  { op2: 0x68, mnemonic: "punpckhbw" },
  { op2: 0x69, mnemonic: "punpckhwd" },
  { op2: 0x6a, mnemonic: "punpckhdq" },
  { op2: 0x6d, mnemonic: "punpckhqdq" },
  { op2: 0x75, mnemonic: "pcmpeqw" },
  { op2: 0x76, mnemonic: "pcmpeqd" },
  { op2: 0xd1, mnemonic: "psrlw" },
  { op2: 0xd2, mnemonic: "psrld" },
  { op2: 0xd3, mnemonic: "psrlq" },
  { op2: 0xd5, mnemonic: "pmullw" },
  { op2: 0xd8, mnemonic: "psubusb" },
  { op2: 0xd9, mnemonic: "psubusw" },
  { op2: 0xda, mnemonic: "pminub" },
  { op2: 0xdc, mnemonic: "paddusb" },
  { op2: 0xdd, mnemonic: "paddusw" },
  { op2: 0xde, mnemonic: "pmaxub" },
  { op2: 0xdf, mnemonic: "pandn" },
  { op2: 0xe1, mnemonic: "psraw" },
  { op2: 0xe2, mnemonic: "psrad" },
  { op2: 0xe8, mnemonic: "psubsb" },
  { op2: 0xe9, mnemonic: "psubsw" },
  { op2: 0xea, mnemonic: "pminsw" },
  { op2: 0xec, mnemonic: "paddsb" },
  { op2: 0xed, mnemonic: "paddsw" },
  { op2: 0xee, mnemonic: "pmaxsw" },
  { op2: 0xf1, mnemonic: "psllw" },
  { op2: 0xf2, mnemonic: "pslld" },
  { op2: 0xf3, mnemonic: "psllq" },
  { op2: 0xf4, mnemonic: "pmuludq" },
  { op2: 0xf8, mnemonic: "psubb" },
  { op2: 0xf9, mnemonic: "psubw" },
  { op2: 0xfb, mnemonic: "psubq" },
  { op2: 0xfc, mnemonic: "paddb" },
  { op2: 0xfd, mnemonic: "paddw" },
];

test("positive: all 66 0F SSE2 register-register opcodes accept REX.R (xmm8..xmm15) and cross-check cleanly", () => {
  for (const entry of SSE2_REG_REG_OPCODES) {
    // 66 44 0f <op2> c2 => <mnemonic> xmm8, xmm2
    const bytes = [0x66, 0x44, 0x0f, entry.op2, 0xc2, 0xc3];
    const dec = decodeLeaf(bytes);
    if (dec.ok === false) {
      assert.fail(`66 44 0f ${entry.op2.toString(16)} c2 (${entry.mnemonic}) failed: ${dec.code}: ${dec.message}`);
    }
    assert.equal(dec.insns[0]?.opName, entry.mnemonic);
    const xchk = crossCheck(bytes, dec.insns);
    if (!xchk.ok) assert.fail(`${entry.mnemonic} oracle cross-check failed: ${xchk.message}`);
  }

  // Immediate shift group 0x72 with REX.B: 66 41 0f 72 f0 01 => pslld xmm8, 1
  const shiftBytes = [0x66, 0x41, 0x0f, 0x72, 0xf0, 0x01, 0xc3];
  const shiftDec = decodeLeaf(shiftBytes);
  if (shiftDec.ok === false) assert.fail(shiftDec.message);
  assert.equal(shiftDec.insns[0]?.opName, "pslld");
  assert.equal(crossCheck(shiftBytes, shiftDec.insns).ok, true);
});

test("negative: redundant REX.W, bare REX 0x40, and REX.R on SSE2 immediate shift groups remain refused", () => {
  // 66 48 0f 62 c2 (redundant REX.W on punpckldq)
  const rexW = decodeLeaf([0x66, 0x48, 0x0f, 0x62, 0xc2, 0xc3]);
  assert.equal(rexW.ok, false);
  assert.equal(rexW.code, "opcode-not-allowed");

  // 66 40 0f 62 c2 (bare REX 0x40 changes nothing)
  const bareRex = decodeLeaf([0x66, 0x40, 0x0f, 0x62, 0xc2, 0xc3]);
  assert.equal(bareRex.ok, false);
  assert.equal(bareRex.code, "opcode-not-allowed");

  // 66 44 0f 72 f0 01 (REX.R changes nothing on immediate shift group /6)
  const shiftRexR = decodeLeaf([0x66, 0x44, 0x0f, 0x72, 0xf0, 0x01, 0xc3]);
  assert.equal(shiftRexR.ok, false);
  assert.equal(shiftRexR.code, "opcode-not-allowed");

  // 66 44 0f 71 d0 01 (REX.R changes nothing on immediate shift group 0x71 /2)
  const shift71RexR = decodeLeaf([0x66, 0x44, 0x0f, 0x71, 0xd0, 0x01, 0xc3]);
  assert.equal(shift71RexR.ok, false);
  assert.equal(shift71RexR.code, "opcode-not-allowed");

  // CLI disassemble parity check on 66 44 0f 62 c2 c3
  const cliOk = runCli(["disassemble", "--hex", "66 44 0f 62 c2 c3", "--compact"]);
  assert.equal(cliOk.status, 0, cliOk.stderr + cliOk.stdout);
  const cliBad = runCli(["disassemble", "--hex", "66 48 0f 62 c2 c3", "--compact"]);
  assert.equal(cliBad.status, 1);
});
