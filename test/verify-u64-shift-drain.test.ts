import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { join } from "node:path";

import { parseJson } from "../src/catalog/json.ts";
import { validateContract, type RoutineContract } from "../src/catalog/schema.ts";
import { verifyCatalogBundle, verifyContractBytes } from "../src/catalog/verify.ts";
import { effectiveMaxBitWidth, intVal, joinVal, shrConstVal, topVal, valLeq } from "../src/verify/domain.ts";
import { verifyLeaf } from "../src/verify/index.ts";
import { LEAF_ARM64_PROFILE } from "../src/verify/isa-arm64.ts";
import { LEAF_PROFILE } from "../src/verify/isa-profile.ts";
import { parseHexInput } from "../src/verify/parse-hex.ts";

const ROOT = join(import.meta.dirname, "..");

function withCodeDigest(contract: RoutineContract, code: readonly number[]): RoutineContract {
  return {
    ...contract,
    code_bytes: code.length,
    code_sha256: "sha256:" + createHash("sha256").update(Buffer.from(code)).digest("hex"),
  };
}

test("maxBitWidth and shrConstVal track full-u64 effective nonzero shifts and drop progress on effective-zero shifts", () => {
  const t64 = topVal();
  assert.equal(effectiveMaxBitWidth(t64), 64);

  // Effective nonzero 64-bit shift reduces maxBitWidth without forcing into 32-bit IntVal
  const after4 = shrConstVal(t64, 4, 64);
  assert.equal(after4.tag, "top");
  assert.equal(effectiveMaxBitWidth(after4), 60);

  // Shifting by 32 drops into 32-bit IntVal [0, 0xffffffff]
  const after32 = shrConstVal(t64, 32, 64);
  assert.equal(after32.tag, "int");
  if (after32.tag === "int") {
    assert.equal(after32.lo, 0);
    assert.equal(after32.hi, 0xffffffff);
  }
  assert.equal(effectiveMaxBitWidth(after32), 32);

  // Shifting 60-bit top by 60 -> exact 0
  const after60 = shrConstVal(after4, 60, 64);
  assert.equal(after60.tag, "int");
  if (after60.tag === "int") {
    assert.equal(after60.lo, 0);
    assert.equal(after60.hi, 0);
  }

  // Effective zero shifts (`shr r64, 64` -> eff 0; `shr r32, 32` -> eff 0) MUST NOT shrink maxBitWidth
  const zeroEff64 = shrConstVal(after4, 64, 64);
  assert.equal(zeroEff64.tag, "top");
  assert.equal(effectiveMaxBitWidth(zeroEff64), 64);

  const zeroEff32 = shrConstVal(intVal(1, 255, null, null), 32, 32);
  assert.equal(zeroEff32.tag, "int");
  if (zeroEff32.tag === "int") {
    assert.equal(zeroEff32.lo, 1);
    assert.equal(zeroEff32.hi, 255);
  }

  // Lattice join and order on maxBitWidth
  const j = joinVal(after4, after32);
  assert.equal(j.tag, "top");
  assert.equal(effectiveMaxBitWidth(j), 60);
  assert.equal(valLeq(after32, j), true);
  assert.equal(valLeq(t64, j), false);
});

test("x86-64 and AArch64 verifiers prove full-u64 constant shift-drain loops and refuse zero/variable shifts", () => {
  // Positive x86-64: full-u64 `top` register `rdx` drained by `shr rdx, 4; test rdx, rdx; jne loop`
  const x64Drain = [
    0x48, 0x85, 0xd2,       // 00: test rdx, rdx
    0x74, 0x09,             // 03: jz +9 (-> 0e)
    0x48, 0xc1, 0xea, 0x04, // 05: shr rdx, 4
    0x48, 0x85, 0xd2,       // 09: test rdx, rdx
    0x75, 0xf7,             // 0c: jne -9 (-> 05)
    0x31, 0xc0,             // 0e: xor eax, eax
    0xc3,                   // 10: ret
  ];
  const rx = verifyLeaf(x64Drain, LEAF_PROFILE);
  assert.equal(rx.ok, true, rx.ok ? "" : `${rx.code}: ${rx.message}`);

  // Negative x86-64: effective-zero shift (`shr rdx, 64` -> count & 63 == 0) MUST fail closed!
  const x64ZeroShift = [
    0x48, 0x85, 0xd2,       // 00: test rdx, rdx
    0x74, 0x09,             // 03: jz +9 (-> 0e)
    0x48, 0xc1, 0xea, 0x40, // 05: shr rdx, 64 (effective shift 0!)
    0x48, 0x85, 0xd2,       // 09: test rdx, rdx
    0x75, 0xf7,             // 0c: jne -9 (-> 05)
    0x31, 0xc0,             // 0e: xor eax, eax
    0xc3,                   // 10: ret
  ];
  const rxBad0 = verifyLeaf(x64ZeroShift, LEAF_PROFILE);
  assert.equal(rxBad0.ok, false);
  assert.equal(rxBad0.code, "non-monotone-back-edge");

  // Negative x86-64: variable shift (`shr rdx, cl`) MUST fail closed!
  const x64VarShift = [
    0x48, 0x85, 0xd2,       // 00: test rdx, rdx
    0x74, 0x08,             // 03: jz +8 (-> 0d)
    0x48, 0xd3, 0xea,       // 05: shr rdx, cl
    0x48, 0x85, 0xd2,       // 08: test rdx, rdx
    0x75, 0xf8,             // 0b: jne -8 (-> 05)
    0x31, 0xc0,             // 0d: xor eax, eax
    0xc3,                   // 0f: ret
  ];
  const rxVar = verifyLeaf(x64VarShift, LEAF_PROFILE);
  assert.equal(rxVar.ok, false);
  assert.equal(rxVar.code, "non-monotone-back-edge");

  // Positive AArch64: full-u64 `top` register `x2` drained by `lsr x2, x2, #4; cbnz x2, loop`
  // cbz x2, +12 (0x0c); loop: lsr x2, x2, #4; cbnz x2, -4; done: mov x0, #0; ret
  const arm64Drain = [
    0x62, 0x00, 0x00, 0xb4, // 00: cbz x2, +12 (-> 0c)
    0x42, 0xfc, 0x44, 0xd3, // 04: lsr x2, x2, #4
    0xe2, 0xff, 0xff, 0xb5, // 08: cbnz x2, -4 (-> 04)
    0x00, 0x00, 0x80, 0xd2, // 0c: mov x0, #0
    0xc0, 0x03, 0x5f, 0xd6, // 10: ret
  ];
  const ra = verifyLeaf(arm64Drain, LEAF_ARM64_PROFILE);
  assert.equal(ra.ok, true, ra.ok ? "" : `${ra.code}: ${ra.message}`);
});

test("core/fmt_u64_hex@0.0.0 verifies cleanly without exceptions and fails closed on every mutated scan invariant", () => {
  const dir = join(ROOT, "catalog", "core", "fmt_u64_hex@0.0.0");
  const rep = verifyCatalogBundle(dir);
  assert.equal(rep.ok, true, `${rep.code}: ${rep.message}`);
  assert.equal(rep.code, "verified");
  assert.equal(rep.facts?.loops, 2);

  // Load raw contract + code bytes for fail-closed mutation tests
  const rawC = parseJson(readFileSync(join(dir, "contract.json"), "utf8"));
  assert.equal(rawC.ok, true);
  if (!rawC.ok) return;
  const valC = validateContract(rawC.value);
  assert.equal(valC.ok, true);
  if (!valC.ok) return;
  const contract = valC.value;
  const parsedHex = parseHexInput(readFileSync(join(dir, "x86_64", "code.hex"), "utf8"));
  assert.equal(parsedHex.ok, true);
  if (!parsedHex.ok) return;
  const baseCode = parsedHex.bytes;

  // Mutation 1: replace `0003: jne 0xe` with unconditional `jmp 0xe` so `rsi == 0` can enter Loop 1!
  // Without `rsi != 0`, fallthrough `ecx == -4` is reachable -> MUST fail closed!
  const mutNoNz = baseCode.slice();
  mutNoNz[3] = 0xeb; // jmp rel8 +9
  const rNoNz = verifyContractBytes(withCodeDigest(contract, mutNoNz), mutNoNz);
  assert.equal(rNoNz.ok, false, "removing rsi != 0 guard must fail closed");

  // Mutation 2: start `ecx` at 56 (`0x38`) instead of 60 (`0x3c`), leaving bits 63..60 unchecked -> MUST fail closed!
  const mutBadStart = baseCode.slice();
  assert.equal(mutBadStart[0x0f], 0x3c);
  mutBadStart[0x0f] = 0x38;
  const rBadStart = verifyContractBytes(withCodeDigest(contract, mutBadStart), mutBadStart);
  assert.equal(rBadStart.ok, false, "starting nibble scan at bit 56 leaves top nibble unchecked and must fail closed");

  // Mutation 3: step `sub ecx, 8` instead of `sub ecx, 4` (skipping odd nibbles while testing 4-bit mask) -> MUST fail closed!
  const mutBadStep = baseCode.slice();
  assert.equal(mutBadStep[0x23], 0x04);
  mutBadStep[0x23] = 0x08;
  const rBadStep = verifyContractBytes(withCodeDigest(contract, mutBadStep), mutBadStep);
  assert.equal(rBadStep.ok, false, "stepping shift by 8 while testing 4-bit mask must fail closed");
});
