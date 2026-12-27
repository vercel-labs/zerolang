import assert from "node:assert/strict";
import { test } from "node:test";

import {
  classifyOracleX64Mnemonic,
  classOfMnemonic,
  compareWithOracle,
} from "../src/verify/cross-check.ts";
import { decodeLeaf } from "../src/verify/decode-x64.ts";
import { decodeWithOracle } from "../src/verify/oracle-x64.ts";

test("x86-64 oracle class derivation never conditions on primary opClass and fails closed on empty mnemonic", () => {
  // 1. Empty mnemonic MUST fail closed (never echo expectedClass).
  assert.equal(classifyOracleX64Mnemonic("", "", ""), "");
  assert.equal(classOfMnemonic("", "alu"), "");

  // 2. Compare against a live decoded instruction with an empty oracle mnemonic -> must report class disagreement!
  const dec = decodeLeaf([0x31, 0xc0, 0xc3]); // xor eax, eax; ret
  assert.equal(dec.ok, true);
  const ora = decodeWithOracle([0x31, 0xc0, 0xc3]);
  assert.equal(ora.ok, true);
  if (dec.ok && ora.ok) {
    assert.deepEqual(compareWithOracle(dec.insns, ora.insns), []);
    const blanked = ora.insns.map((ins, i) => (i === 0 ? { ...ins, mnemonic: "" } : ins));
    const diffs = compareWithOracle(dec.insns, blanked);
    assert.ok(diffs.some((d) => d.field === "class"), "empty oracle mnemonic must trigger class disagreement");
  }

  // 3. `jmp` vs `jcc` determined purely from mnemonic.
  assert.equal(classifyOracleX64Mnemonic("jmp", "0x10", "eb 0e"), "jmp");
  assert.equal(classifyOracleX64Mnemonic("je", "0x10", "74 0e"), "jcc");

  // 4. `movsd` disambiguated purely by oracle operands (`xmm` -> sse_mov, no `xmm` -> string).
  assert.equal(classifyOracleX64Mnemonic("movsd", "xmm0, xmm1", "f2 0f 10 c1"), "sse_mov");
  assert.equal(classifyOracleX64Mnemonic("movsd", "", "a5"), "string");

  // 5. EVEX (`0x62` prefix or `zmm`/`{k1}`) vs VEX (`0xc4`/`0xc5`) disambiguated purely from oracle bytes/operands.
  assert.equal(classifyOracleX64Mnemonic("vpaddb", "ymm0, ymm1, ymm2", "c5 f5 fc c2"), "avx_arith");
  assert.equal(classifyOracleX64Mnemonic("vpaddb", "zmm0, zmm1, zmm2", "62 f1 75 48 fc c2"), "evex_arith");
  assert.equal(classifyOracleX64Mnemonic("vpaddb", "ymm0{k1}, ymm1, ymm2", "62 f1 75 29 fc c2"), "evex_arith");
});
