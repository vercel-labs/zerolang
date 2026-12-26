import assert from "node:assert/strict";
import { test } from "node:test";

import { classOfMnemonic } from "../src/verify/cross-check.ts";

test("classOfMnemonic early-returns opClass for empty mnemonics without cross-contamination", () => {
  assert.equal(classOfMnemonic("", "mov"), "mov");
  assert.equal(classOfMnemonic("", "jmp"), "jmp");
  assert.equal(classOfMnemonic("", ""), "");
  assert.equal(classOfMnemonic("", "custom_unseen_class"), "custom_unseen_class");
  // Subsequent empty-mnemonic calls still return the supplied opClass verbatim.
  assert.equal(classOfMnemonic("", "evex_cmp"), "evex_cmp");
});

test("classOfMnemonic preserves all disambiguation rules across repeated memoized lookups", () => {
  const cases: readonly [string, string, string][] = [
    // jcc vs jmp
    ["jmp", "jmp", "jmp"],
    ["je", "jcc", "jcc"],
    ["je", "jmp", "je"],
    ["jne", "jcc", "jcc"],
    ["jne", "jmp", "jne"],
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

  // Cold pass + warm memo pass must produce identical answers.
  for (let pass = 0; pass < 3; pass++) {
    for (const [mnemonic, opClass, expected] of cases) {
      assert.equal(
        classOfMnemonic(mnemonic, opClass),
        expected,
        `pass ${String(pass)}: classOfMnemonic(${JSON.stringify(mnemonic)}, ${JSON.stringify(opClass)})`,
      );
    }
  }
});

test("classOfMnemonic stays exact even when exceeding memo entry cap", () => {
  for (let i = 0; i < 4500; i++) {
    const unknown = "synth_mnemonic_" + String(i);
    assert.equal(classOfMnemonic(unknown, "mov"), unknown);
  }
  // Known mnemonics still resolve accurately after cap saturation.
  assert.equal(classOfMnemonic("vpshufb", "evex_shuffle"), "evex_shuffle");
  assert.equal(classOfMnemonic("vpshufb", "avx_shuffle"), "avx_shuffle");
  assert.equal(classOfMnemonic("movsd", "string"), "string");
  assert.equal(classOfMnemonic("movsd", "sse_mov"), "sse_mov");
  assert.equal(classOfMnemonic("je", "jmp"), "je");
  assert.equal(classOfMnemonic("", "custom_after_cap"), "custom_after_cap");
});
