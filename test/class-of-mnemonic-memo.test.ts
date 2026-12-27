import assert from "node:assert/strict";
import { test } from "node:test";

import { classifyOracleX64Mnemonic, classOfMnemonic } from "../src/verify/cross-check.ts";

test("classOfMnemonic and classifyOracleX64Mnemonic fail closed on empty mnemonics without cross-contamination", () => {
  assert.equal(classOfMnemonic("", "mov"), "");
  assert.equal(classOfMnemonic("", "jmp"), "");
  assert.equal(classOfMnemonic("", ""), "");
  assert.equal(classOfMnemonic("", "custom_unseen_class"), "");
  assert.equal(classOfMnemonic("", "evex_cmp"), "");
  assert.equal(classifyOracleX64Mnemonic("", "rax, rbx", "48 89 d8"), "");
  assert.equal(classifyOracleX64Mnemonic("   ", "", ""), "");
});

test("classOfMnemonic and classifyOracleX64Mnemonic preserve all disambiguation rules across repeated memoized lookups", () => {
  const legacyCases: readonly [string, string, string][] = [
    // jcc vs jmp (never conditioned on expectedClass)
    ["jmp", "jmp", "jmp"],
    ["je", "jcc", "jcc"],
    ["je", "jmp", "jcc"],
    ["jne", "jcc", "jcc"],
    ["jne", "jmp", "jcc"],
    // avx_ vs evex_
    ["vpshufb", "avx_shuffle", "avx_shuffle"],
    ["vpshufb", "evex_shuffle", "evex_shuffle"],
    ["vpaddb", "avx_arith", "avx_arith"],
    ["vpaddb", "evex_arith", "evex_arith"],
    ["vmovdqa", "avx_mov", "avx_mov"],
    ["vmovdqa64", "evex_mov", "evex_mov"],
    ["vpbroadcastb", "avx_broadcast", "avx_broadcast"],
    ["vpbroadcastb", "evex_broadcast", "evex_broadcast"],
    ["vpsrldq", "avx_shift", "avx_shift"],
    ["vpsrldq", "evex_shift", "evex_shift"],
    // sse_ vs string
    ["movsd", "sse_mov", "sse_mov"],
    ["movsd", "string", "string"],
    ["movsb", "string", "string"],
    ["cmpsd", "sse_cmp", "sse_cmp"],
    ["cmpsd", "string", "string"],
    // longest-prefix wins + case folding + unknown fallback
    ["movzx", "movzx", "movzx"],
    ["MOVZX", "movzx", "movzx"],
    ["movsxd", "movsx", "movsx"],
    ["MOV", "mov", "mov"],
    ["Add", "alu", "alu"],
    ["unknown_op", "mov", "unknown_op"],
    ["UNKNOWN_OP", "mov", "unknown_op"],
  ];

  const oracleCases: readonly [string, string, string, string][] = [
    ["jmp", "0x10", "eb 0e", "jmp"],
    ["je", "0x10", "74 0e", "jcc"],
    ["vpshufb", "ymm0, ymm1, ymm2", "c4 e2 75 00 c2", "avx_shuffle"],
    ["vpshufb", "zmm0, zmm1, zmm2", "62 f2 75 48 00 c2", "evex_shuffle"],
    ["movsd", "xmm0, xmm1", "f2 0f 10 c1", "sse_mov"],
    ["movsd", "", "a5", "string"],
    ["cmpsd", "xmm0, xmm1, 0", "f2 0f c2 c1 00", "sse_cmp"],
    ["cmpsd", "", "a7", "string"],
  ];

  // Cold pass + warm memo pass must produce identical answers.
  for (let pass = 0; pass < 3; pass++) {
    for (const [mnemonic, opClass, expected] of legacyCases) {
      assert.equal(
        classOfMnemonic(mnemonic, opClass),
        expected,
        `pass ${String(pass)}: classOfMnemonic(${JSON.stringify(mnemonic)}, ${JSON.stringify(opClass)})`,
      );
    }
    for (const [mnemonic, operands, bytesHex, expected] of oracleCases) {
      assert.equal(
        classifyOracleX64Mnemonic(mnemonic, operands, bytesHex),
        expected,
        `pass ${String(pass)}: classifyOracleX64Mnemonic(${JSON.stringify(mnemonic)})`,
      );
    }
  }
});

test("classOfMnemonic and classifyOracleX64Mnemonic stay exact even when exceeding memo entry cap", () => {
  for (let i = 0; i < 4500; i++) {
    const unknown = "synth_mnemonic_" + String(i);
    assert.equal(classOfMnemonic(unknown, "mov"), unknown);
  }
  // Known mnemonics still resolve accurately after cap saturation.
  assert.equal(classOfMnemonic("vpshufb", "evex_shuffle"), "evex_shuffle");
  assert.equal(classOfMnemonic("vpshufb", "avx_shuffle"), "avx_shuffle");
  assert.equal(classOfMnemonic("movsd", "string"), "string");
  assert.equal(classOfMnemonic("movsd", "sse_mov"), "sse_mov");
  assert.equal(classOfMnemonic("je", "jmp"), "jcc");
  assert.equal(classOfMnemonic("", "custom_after_cap"), "");
  assert.equal(classifyOracleX64Mnemonic("vpshufb", "zmm0, zmm1, zmm2", "62 f2 75 48 00 c2"), "evex_shuffle");
  assert.equal(classifyOracleX64Mnemonic("", "", ""), "");
});
