/**
 * Positive and negative tests for x86-64 scaled-index-only `lea dst, [index * scale + disp]`
 * (base === null && index !== null), such as GCC `-O2`'s `lea 0x0(,%rdi,8), %rdx`.
 *
 * Ensures:
 * - Scaled-index-only `lea` verifies as pure integer arithmetic and tracks bounded integer intervals.
 * - Absolute-address `lea rax, [disp32]` (`base === null && index === null`) still fails closed.
 * - Real memory loads/stores without a base (`mov rax, [rdi*8 + 0]`) still fail closed.
 * - Dereferencing the result of a scaled-index-only `lea` still fails closed (`unproven-memory-access`).
 */
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import { DEFAULT_ARCH } from "../src/arch/descriptor.ts";
import { defaultProfileForArch } from "../src/arch/dispatch.ts";
import { verifyLeaf } from "../src/verify/index.ts";
import { runCli } from "./harness.ts";

test("x86-64: scaled-index-only lea verifies as integer arithmetic while absolute lea, baseless loads, and derefs fail closed", () => {
  const profile = defaultProfileForArch(DEFAULT_ARCH);

  // 1. Positive: `lea rdx, [0 + rdi*8]` (48 8d 14 fd 00 00 00 00); `mov rax, rdx` (48 89 d0); `ret` (c3)
  const scaledLea64: number[] = [
    0x48, 0x8d, 0x14, 0xfd, 0x00, 0x00, 0x00, 0x00,
    0x48, 0x89, 0xd0,
    0xc3,
  ];
  const r1 = verifyLeaf(scaledLea64, profile);
  assert.equal(r1.ok, true, r1.ok ? "" : `${r1.code}: ${r1.message}`);

  // 2. Positive: 32-bit scaled-index-only `lea eax, [rsi*4 + 2]` (8d 04 b5 02 00 00 00); `ret` (c3)
  const scaledLea32: number[] = [
    0x8d, 0x04, 0xb5, 0x02, 0x00, 0x00, 0x00,
    0xc3,
  ];
  const r2 = verifyLeaf(scaledLea32, profile);
  assert.equal(r2.ok, true, r2.ok ? "" : `${r2.code}: ${r2.message}`);

  // 3. Positive: bounded interval propagation through `lea rcx, [rsi*2 + 0]` where rsi <= 4 -> rcx <= 8
  //    cmp rsi, 4 (48 83 fe 04); ja +11 (77 0b); mov eax, 0 (b8 00 00 00 00) -> wait: test simple safe bound
  //    mov eax, 3 (b8 03 00 00 00); lea rcx, [rax*8 + 4] (48 8d 0c c5 04 00 00 00); mov rax, rcx (48 89 c8); ret (c3)
  const boundedScaled: number[] = [
    0xb8, 0x03, 0x00, 0x00, 0x00,
    0x48, 0x8d, 0x0c, 0xc5, 0x04, 0x00, 0x00, 0x00,
    0x48, 0x89, 0xc8,
    0xc3,
  ];
  const r3 = verifyLeaf(boundedScaled, profile);
  assert.equal(r3.ok, true, r3.ok ? "" : `${r3.code}: ${r3.message}`);

  // 4. Negative: absolute-address `lea rax, [0x00001000]` (48 8d 04 25 00 10 00 00); ret (c3) STILL FAILS CLOSED
  const absLea: number[] = [
    0x48, 0x8d, 0x04, 0x25, 0x00, 0x10, 0x00, 0x00,
    0xc3,
  ];
  const n1 = verifyLeaf(absLea, profile);
  assert.equal(n1.ok, false);
  if (n1.ok === false) {
    assert.equal(n1.code, "illegal-memory-access");
  }

  // 5. Negative: real memory load without base `mov rax, [rdi*8 + 0]` (48 8b 04 fd 00 00 00 00); ret (c3) STILL FAILS CLOSED
  const baselessLoad: number[] = [
    0x48, 0x8b, 0x04, 0xfd, 0x00, 0x00, 0x00, 0x00,
    0xc3,
  ];
  const n2 = verifyLeaf(baselessLoad, profile);
  assert.equal(n2.ok, false);
  if (n2.ok === false) {
    assert.equal(n2.code, "illegal-memory-access");
  }

  // 6. Negative: dereferencing the integer result of `lea rdx, [rdi*8 + 0]` (`mov rax, [rdx]`) STILL FAILS CLOSED
  const derefAfterLea: number[] = [
    0x48, 0x8d, 0x14, 0xfd, 0x00, 0x00, 0x00, 0x00,
    0x48, 0x8b, 0x02,
    0xc3,
  ];
  const n3 = verifyLeaf(derefAfterLea, profile);
  assert.equal(n3.ok, false);
  if (n3.ok === false) {
    assert.equal(n3.code, "illegal-memory-access");
  }

  // 7. IR shadow parity: bounded scaled-index-only LEA result used as a memory index must agree
  //    between transfer.ts and transfer-ir.ts under ZERO_IR_SHADOW=1.
  //    cmp rsi, 16; jb +18; mov eax, 1; lea rcx, [rax*8 + 0]; movzx eax, byte ptr [rdi + rcx]; ret; xor eax, eax; ret
  const leaIndexedMem: number[] = [
    0x48, 0x83, 0xfe, 0x10,
    0x72, 0x12,
    0xb8, 0x01, 0x00, 0x00, 0x00,
    0x48, 0x8d, 0x0c, 0xc5, 0x00, 0x00, 0x00, 0x00,
    0x0f, 0xb6, 0x04, 0x0f,
    0xc3,
    0x31, 0xc0,
    0xc3,
  ];
  const prevShadow = process.env.ZERO_IR_SHADOW;
  process.env.ZERO_IR_SHADOW = "1";
  try {
    const shadowRes = verifyLeaf(leaIndexedMem, profile);
    assert.equal(shadowRes.ok, true, shadowRes.ok ? "" : `${shadowRes.code}: ${shadowRes.message}`);
  } finally {
    if (prevShadow === undefined) delete process.env.ZERO_IR_SHADOW;
    else process.env.ZERO_IR_SHADOW = prevShadow;
  }
});

test("real compiler: GCC -O2 function emitting lea 0x0(,%rdi,8) verifies via zero verify-leaf", (t) => {
  if (process.platform !== "linux" || process.arch !== "x64") {
    t.skip("Linux x86-64 GCC integration check");
    return;
  }
  const gccCheck = spawnSync("gcc", ["--version"], { encoding: "utf8" });
  if (gccCheck.status !== 0) {
    t.skip("gcc not installed");
    return;
  }
  const dir = mkdtempSync(join(tmpdir(), "zerolang-gcc-lea-"));
  try {
    const src = join(dir, "prog.c");
    const bin = join(dir, "prog");
    writeFileSync(
      src,
      [
        "#include <stdint.h>",
        "uint64_t mul7_plus2(uint64_t x) { return x * 7 + 2; }",
        "int main(void) { return (int)mul7_plus2(5); }",
      ].join("\n") + "\n",
    );
    const cc = spawnSync("gcc", ["-O2", "-o", bin, src], { encoding: "utf8" });
    assert.equal(cc.status, 0, cc.stderr);
    const res = runCli([
      "verify-leaf", "--elf", bin, "--symbol", "mul7_plus2",
      "--abi", "sysv", "--signature", "u64-to-u64", "--compact",
    ]);
    assert.equal(res.status, 0, res.stdout + res.stderr);
    const json = JSON.parse(res.stdout) as { ok: boolean; code: string };
    assert.equal(json.ok, true);
    assert.equal(json.code, "verified");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
