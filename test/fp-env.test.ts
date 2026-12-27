import assert from "node:assert/strict";
import { test } from "node:test";

import type { DecodedInsn } from "../src/arch/insn.ts";
import { checkBytesFpEnvNoWrite, checkDecodedFpEnvNoWrite } from "../src/verify/fp-env.ts";

test("checkBytesFpEnvNoWrite statically discharges valid x86-64 and AArch64 FP routines and rejects raw ldmxcsr / msr fpcr bytes", () => {
  // Positive x86-64: `addsd xmm0, xmm1; ret` (f2 0f 58 c1 c3)
  const x64Ok = checkBytesFpEnvNoWrite("linux-x86_64", [0xf2, 0x0f, 0x58, 0xc1, 0xc3]);
  assert.equal(x64Ok.ok, true, x64Ok.ok ? "" : x64Ok.message);
  if (x64Ok.ok) {
    assert.equal(x64Ok.routineModifiesFpEnv, false);
    assert.equal(x64Ok.checkedInsns, 2);
  }

  // Positive AArch64: `fadd d0, d0, d1; ret` (00 28 61 1e c0 03 5f d6)
  const armOk = checkBytesFpEnvNoWrite("linux-aarch64", [0x00, 0x28, 0x61, 0x1e, 0xc0, 0x03, 0x5f, 0xd6]);
  assert.equal(armOk.ok, true, armOk.ok ? "" : armOk.message);
  if (armOk.ok) {
    assert.equal(armOk.routineModifiesFpEnv, false);
    assert.equal(armOk.checkedInsns, 2);
  }

  // Negative x86-64: `ldmxcsr [rdi]; ret` (`0f ae 17 c3`) MUST fail closed!
  const x64Ldmxcsr = checkBytesFpEnvNoWrite("linux-x86_64", [0x0f, 0xae, 0x17, 0xc3]);
  assert.equal(x64Ldmxcsr.ok, false, "ldmxcsr bytes must never discharge A-FPENV no-write");

  // Negative AArch64: `msr fpcr, x0; ret` (`00 44 1b d5 c0 03 5f d6`) MUST fail closed!
  const armMsrFpcr = checkBytesFpEnvNoWrite("linux-aarch64", [0x00, 0x44, 0x1b, 0xd5, 0xc0, 0x03, 0x5f, 0xd6]);
  assert.equal(armMsrFpcr.ok, false, "msr fpcr bytes must never discharge A-FPENV no-write");
});

test("checkDecodedFpEnvNoWrite catches decoded FP control writes by opName or writesRegs", () => {
  const mkStub = (opName: string, writesRegs: string[]): DecodedInsn =>
    ({
      offset: 0,
      length: 4,
      bytesHex: "00000000",
      opClass: "alu",
      opName,
      dstReg: null,
      srcReg: null,
      src2Reg: null,
      immediate: null,
      immediateU32: null,
      branchKind: null,
      branchTarget: null,
      stackDelta: 0,
      writesRegs,
      readsRegs: [],
      memAccess: [],
      writesFlags: false,
      readsFlags: false,
    }) as unknown as DecodedInsn;

  const r1 = checkDecodedFpEnvNoWrite("linux-x86_64", [mkStub("ldmxcsr", [])]);
  assert.equal(r1.ok, false);
  if (!r1.ok) assert.equal(r1.code, "fp-env-control-write");

  const r2 = checkDecodedFpEnvNoWrite("linux-aarch64", [mkStub("msr", [])]);
  assert.equal(r2.ok, false);
  if (!r2.ok) assert.equal(r2.code, "fp-env-control-write");

  const r3 = checkDecodedFpEnvNoWrite("linux-aarch64", [mkStub("custom_fp", ["FPCR"])]);
  assert.equal(r3.ok, false);
  if (!r3.ok) assert.equal(r3.code, "fp-env-control-write");
});
