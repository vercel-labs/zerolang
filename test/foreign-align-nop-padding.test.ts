/**
 * Positive and negative tests for disconnected unreachable pure `nop` alignment padding under both
 * native leaf verification (`abiCtx === null`) and foreign ABI leaf verification (`abiCtx !== null`).
 *
 * Compilers and hand-tuned loops routinely emit multi-byte `nop` padding (`0f 1f ...`, `66 90`, `90`,
 * or AArch64 `1f 20 03 d5`) after `ret`/`jmp` to align a subsequent branch target or function end.
 * Pure `nop` padding with zero predecessors is disconnected and skipped unconditionally while:
 * - unreachable non-`nop` instructions still fail closed under both native and foreign ABI;
 * - reachable trailing `nop` instructions that fall off the end still fail closed (`edge-into-trap`).
 */
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import { AARCH64_ARCH, DEFAULT_ARCH } from "../src/arch/descriptor.ts";
import { defaultProfileForArch } from "../src/arch/dispatch.ts";
import { resolveForeignAbiContext } from "../src/foreign/abi.ts";
import { verifyLeaf } from "../src/verify/index.ts";
import { runCli } from "./harness.ts";

function x64SysvU64Ctx() {
  const profile = defaultProfileForArch(DEFAULT_ARCH);
  const abi = resolveForeignAbiContext({
    abi: "sysv",
    target: "linux-x86_64",
    signature: "u64-to-u64",
    callerStackBytes: 0,
    profile,
    hasExplicitContract: false,
  });
  if (abi.ok === false) throw new Error(abi.message);
  return { profile, abiCtx: abi.verifyCtx };
}

function arm64AapcsU64Ctx() {
  const profile = defaultProfileForArch(AARCH64_ARCH);
  const abi = resolveForeignAbiContext({
    abi: "aapcs64",
    target: "linux-aarch64",
    signature: "u64-to-u64",
    callerStackBytes: 0,
    profile,
    hasExplicitContract: false,
  });
  if (abi.ok === false) throw new Error(abi.message);
  return { profile, abiCtx: abi.verifyCtx };
}

test("x86-64: disconnected unreachable pure nop padding is allowed unconditionally while non-nops and fallthrough nops stay fail-closed", () => {
  const { profile, abiCtx } = x64SysvU64Ctx();

  // test rdi, rdi (48 85 ff)
  // jz +14 (74 0e) -> skips mov eax,1; ret; 8-byte nopl
  // mov eax, 1 (b8 01 00 00 00)  [5 bytes]
  // ret (c3)                     [1 byte]
  // nopl 0(%rax,%rax,1) (0f 1f 84 00 00 00 00 00) [8 bytes — unreachable alignment padding]
  // xor eax, eax (31 c0)
  // ret (c3)
  // trailing nop (90) [unreachable trailing padding]
  const withNopPadding: number[] = [
    0x48, 0x85, 0xff,
    0x74, 0x0e,
    0xb8, 0x01, 0x00, 0x00, 0x00,
    0xc3,
    0x0f, 0x1f, 0x84, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x31, 0xc0,
    0xc3,
    0x90,
  ];

  // 1. Positive: both foreign ABI and native leaf verify cleanly.
  const foreignOk = verifyLeaf(withNopPadding, profile, null, null, null, "bytes", null, null, abiCtx);
  assert.equal(foreignOk.ok, true, foreignOk.ok ? "" : `${foreignOk.code}: ${foreignOk.message}`);

  const nativeOk = verifyLeaf(withNopPadding, profile);
  assert.equal(nativeOk.ok, true, nativeOk.ok ? "" : `${nativeOk.code}: ${nativeOk.message}`);

  // 2. Positive: consecutive unreachable 1-byte nops between ret and label verify under both ABIs.
  const multiNop: number[] = [
    0x48, 0x85, 0xff,
    0x74, 0x05,
    0x31, 0xc0,
    0xc3,
    0x90, 0x90,
    0xb8, 0x02, 0x00, 0x00, 0x00,
    0xc3,
  ];
  const multiOk = verifyLeaf(multiNop, profile, null, null, null, "bytes", null, null, abiCtx);
  assert.equal(multiOk.ok, true, multiOk.ok ? "" : `${multiOk.code}: ${multiOk.message}`);
  const multiNativeOk = verifyLeaf(multiNop, profile);
  assert.equal(multiNativeOk.ok, true, multiNativeOk.ok ? "" : `${multiNativeOk.code}: ${multiNativeOk.message}`);

  // 3. Negative: unreachable non-nop (`xor eax, eax`) after `ret` still fails closed under both ABIs.
  const unreachableNonNop: number[] = [
    0x48, 0x85, 0xff,
    0x74, 0x05,
    0x31, 0xc0,
    0xc3,
    0x31, 0xc0, // unreachable non-nop
    0xb8, 0x02, 0x00, 0x00, 0x00,
    0xc3,
  ];
  const nonNopRes = verifyLeaf(unreachableNonNop, profile, null, null, null, "bytes", null, null, abiCtx);
  assert.equal(nonNopRes.ok, false);
  if (nonNopRes.ok === false) {
    assert.equal(nonNopRes.code, "unreachable-instruction");
  }
  const nonNopNativeRes = verifyLeaf(unreachableNonNop, profile);
  assert.equal(nonNopNativeRes.ok, false);
  if (nonNopNativeRes.ok === false) {
    assert.equal(nonNopNativeRes.code, "unreachable-instruction");
  }

  // 4. Negative: reachable trailing nop that falls through the end still fails closed with edge-into-trap.
  const reachableTrailingNop: number[] = [
    0x31, 0xc0, // xor eax, eax
    0x90,       // reachable nop falling off the end
  ];
  const fallRes = verifyLeaf(reachableTrailingNop, profile, null, null, null, "bytes", null, null, abiCtx);
  assert.equal(fallRes.ok, false);
  if (fallRes.ok === false) {
    assert.equal(fallRes.code, "edge-into-trap");
  }
  const fallNativeRes = verifyLeaf(reachableTrailingNop, profile);
  assert.equal(fallNativeRes.ok, false);
  if (fallNativeRes.ok === false) {
    assert.equal(fallNativeRes.code, "edge-into-trap");
  }
});

test("AArch64: disconnected unreachable pure nop padding is allowed unconditionally while non-nops stay fail-closed", () => {
  const { profile, abiCtx } = arm64AapcsU64Ctx();

  // cbz x0, +16  (80 00 00 b4) -> jumps to offset 16
  // movz x0, #1  (20 00 80 d2)
  // ret          (c0 03 5f d6)
  // nop          (1f 20 03 d5) [unreachable alignment padding]
  // movz x0, #0  (00 00 80 d2)
  // ret          (c0 03 5f d6)
  // nop          (1f 20 03 d5) [unreachable trailing padding]
  const armWithNop: number[] = [
    0x80, 0x00, 0x00, 0xb4,
    0x20, 0x00, 0x80, 0xd2,
    0xc0, 0x03, 0x5f, 0xd6,
    0x1f, 0x20, 0x03, 0xd5,
    0x00, 0x00, 0x80, 0xd2,
    0xc0, 0x03, 0x5f, 0xd6,
    0x1f, 0x20, 0x03, 0xd5,
  ];

  const foreignOk = verifyLeaf(armWithNop, profile, null, null, null, "bytes", null, null, abiCtx);
  assert.equal(foreignOk.ok, true, foreignOk.ok ? "" : `${foreignOk.code}: ${foreignOk.message}`);
  const nativeOk = verifyLeaf(armWithNop, profile);
  assert.equal(nativeOk.ok, true, nativeOk.ok ? "" : `${nativeOk.code}: ${nativeOk.message}`);

  // Negative: unreachable non-nop (`movz x0, #2`) between ret and target fails closed.
  const armNonNop: number[] = [
    0x80, 0x00, 0x00, 0xb4,
    0x20, 0x00, 0x80, 0xd2,
    0xc0, 0x03, 0x5f, 0xd6,
    0x40, 0x00, 0x80, 0xd2, // unreachable movz x0, #2
    0x00, 0x00, 0x80, 0xd2,
    0xc0, 0x03, 0x5f, 0xd6,
  ];
  const nonNopRes = verifyLeaf(armNonNop, profile, null, null, null, "bytes", null, null, abiCtx);
  assert.equal(nonNopRes.ok, false);
  if (nonNopRes.ok === false) {
    assert.equal(nonNopRes.code, "unreachable-instruction");
  }
  const nonNopNativeRes = verifyLeaf(armNonNop, profile);
  assert.equal(nonNopNativeRes.ok, false);
  if (nonNopNativeRes.ok === false) {
    assert.equal(nonNopNativeRes.code, "unreachable-instruction");
  }
});

test("real compiler: GCC -O2 function with interior multi-byte alignment nop verifies via zero verify-leaf", (t) => {
  if (process.platform !== "linux" || process.arch !== "x64") {
    t.skip("Linux x86-64 GCC integration check");
    return;
  }
  const gccCheck = spawnSync("gcc", ["--version"], { encoding: "utf8" });
  if (gccCheck.status !== 0) {
    t.skip("gcc not installed");
    return;
  }
  const dir = mkdtempSync(join(tmpdir(), "zerolang-gcc-nop-"));
  try {
    const src = join(dir, "prog.c");
    const bin = join(dir, "prog");
    writeFileSync(
      src,
      [
        "#include <stdint.h>",
        "uint64_t classify_nop(uint64_t x) {",
        "  if (x == 0) return 11;",
        "  if (x < 10) return x * 3 + 1;",
        "  if (x < 100) return x + 20;",
        "  return x ^ 0x55;",
        "}",
        "int main(void) { return (int)classify_nop(5); }",
      ].join("\n") + "\n",
    );
    const cc = spawnSync("gcc", ["-O2", "-o", bin, src], { encoding: "utf8" });
    assert.equal(cc.status, 0, cc.stderr);
    const res = runCli([
      "verify-leaf", "--elf", bin, "--symbol", "classify_nop",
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
