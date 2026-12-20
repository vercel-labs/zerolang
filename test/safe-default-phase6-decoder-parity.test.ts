import { test } from "node:test";
import assert from "node:assert/strict";

import { crossCheck } from "../src/verify/cross-check.ts";
import { decodeLeaf } from "../src/verify/decode-x64.ts";

test("EVEX vpbroadcastb from GPR decodes R' high registers zmm16..zmm31 in exact oracle parity", () => {
  // Exact bytes from 0grep 0x1a81: `62 62 7d 48 7a fa` -> `vpbroadcastb zmm31, edx`
  const exact = [0x62, 0x62, 0x7d, 0x48, 0x7a, 0xfa];
  const dec = decodeLeaf(exact);
  assert.equal(dec.ok, true);
  if (dec.ok) {
    assert.equal(dec.insns.length, 1);
    assert.equal(dec.insns[0]!.opName, "vpbroadcastb");
    assert.equal(dec.insns[0]!.dstReg, "zmm31");
    assert.equal(dec.insns[0]!.srcReg, "edx");
    const cc = crossCheck(exact, dec.insns);
    assert.equal(cc.ok, true, `oracle disagreement: ${cc.ok ? "" : cc.message}`);
  }

  // Sweep all 32 destination registers zmm0..zmm31 with src=edx (rm=2)
  for (let reg = 0; reg < 32; reg++) {
    const rBit = (reg & 8) ? 0 : 0x80; // EVEX.R (inverted)
    const rPrime = (reg & 16) ? 0 : 0x10; // EVEX.R' (inverted)
    const p0 = rBit | 0x40 | 0x20 | rPrime | 0x02; // X=1, B=1, map=0F38 (2)
    const modrm = 0xc0 | ((reg & 7) << 3) | 2; // mod=3, reg=low3, rm=edx(2)
    const bytes = [0x62, p0, 0x7d, 0x48, 0x7a, modrm];
    const d = decodeLeaf(bytes);
    assert.equal(d.ok, true, `reg=${reg} decode failed`);
    if (d.ok) {
      assert.equal(d.insns[0]!.dstReg, `zmm${reg}`);
      const c = crossCheck(bytes, d.insns);
      assert.equal(c.ok, true, `reg=${reg} oracle disagreement: ${c.ok ? "" : c.message}`);
    }
  }

  // Negative: masked EVEX vpbroadcastb (aaa=1) fails closed!
  const masked = [0x62, 0x62, 0x7d, 0x49, 0x7a, 0xfa];
  const bad = decodeLeaf(masked);
  assert.equal(bad.ok, false);
  assert.equal(bad.code, "opcode-not-allowed");
});
