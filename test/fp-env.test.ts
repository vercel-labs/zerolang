import assert from "node:assert/strict";
import { test } from "node:test";

import type { DecodedInsn } from "../src/arch/insn.ts";
import { checkBytesFpEnvNoWrite, checkDecodedFpEnvNoWrite } from "../src/verify/fp-env.ts";

test("checkBytesFpEnvNoWrite statically discharges closed x86-64/AArch64 FP routines and rejects ldmxcsr, msr fpcr, mid-instruction jumps, external branches, and fallthrough", () => {
  const x64Ok = checkBytesFpEnvNoWrite("linux-x86_64", [0xf2, 0x0f, 0x58, 0xc1, 0xc3]);
  assert.equal(x64Ok.ok, true, x64Ok.ok ? "" : x64Ok.message);
  if (x64Ok.ok) {
    assert.equal(x64Ok.routineModifiesFpEnv, false);
    assert.equal(x64Ok.checkedInsns, 2);
  }

  const armOk = checkBytesFpEnvNoWrite("linux-aarch64", [0x00, 0x28, 0x61, 0x1e, 0xc0, 0x03, 0x5f, 0xd6]);
  assert.equal(armOk.ok, true, armOk.ok ? "" : armOk.message);
  if (armOk.ok) {
    assert.equal(armOk.routineModifiesFpEnv, false);
    assert.equal(armOk.checkedInsns, 2);
  }

  const x64Ldmxcsr = checkBytesFpEnvNoWrite("linux-x86_64", [0x0f, 0xae, 0x17, 0xc3]);
  assert.equal(x64Ldmxcsr.ok, false);

  const armMsrFpcr = checkBytesFpEnvNoWrite("linux-aarch64", [0x00, 0x44, 0x1b, 0xd5, 0xc0, 0x03, 0x5f, 0xd6]);
  assert.equal(armMsrFpcr.ok, false);

  // Jump into middle of `mov eax, imm32` immediate (smuggling `0f ae 17 c3` = `ldmxcsr [rdi]; ret`)!
  const midInsnJmp = checkBytesFpEnvNoWrite("linux-x86_64", [0xeb, 0x01, 0xb8, 0x0f, 0xae, 0x17, 0xc3]);
  assert.equal(midInsnJmp.ok, false, "jump into instruction immediate MUST fail closed");
  if (!midInsnJmp.ok) assert.equal(midInsnJmp.code, "fp-env-unclosed-cfg");

  // External call escaping slice (`call +0x40; ret`) -> fail closed.
  const extCall = checkBytesFpEnvNoWrite("linux-x86_64", [0xe8, 0x40, 0x00, 0x00, 0x00, 0xc3]);
  assert.equal(extCall.ok, false, "call to external unchecked code MUST fail closed");
  if (!extCall.ok) assert.equal(extCall.code, "fp-env-unclosed-cfg");

  // Fallthrough past end of slice without `ret` -> fail closed.
  const fallthrough = checkBytesFpEnvNoWrite("linux-x86_64", [0xf2, 0x0f, 0x58, 0xc1]);
  assert.equal(fallthrough.ok, false, "fallthrough past end of slice MUST fail closed");
  if (!fallthrough.ok) assert.equal(fallthrough.code, "fp-env-unclosed-cfg");

  // AArch64 external branch (`b +0x40` = 0x14000010) and `ret x0` (`0xd65f0000`) -> fail closed.
  const armExtBranch = checkBytesFpEnvNoWrite("linux-aarch64", [0x10, 0x00, 0x00, 0x14]);
  assert.equal(armExtBranch.ok, false, "AArch64 branch outside slice MUST fail closed");
  if (!armExtBranch.ok) assert.equal(armExtBranch.code, "fp-env-unclosed-cfg");

  const armRetX0 = checkBytesFpEnvNoWrite("linux-aarch64", [0x00, 0x00, 0x5f, 0xd6]);
  assert.equal(armRetX0.ok, false, "AArch64 ret x0 indirect return MUST fail closed");
  if (!armRetX0.ok) assert.equal(armRetX0.code, "fp-env-unclosed-cfg");
});

test("checkDecodedFpEnvNoWrite catches fldenv, ldmxcsr, msr, and explicit FP control register writes", () => {
  const mkStub = (opName: string, writesRegs: string[], opClass: string = "alu"): DecodedInsn =>
    ({
      offset: 0,
      length: 4,
      bytesHex: "00000000",
      opClass,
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

  const r1 = checkDecodedFpEnvNoWrite("linux-x86_64", [mkStub("ldmxcsr", []), mkStub("ret", [], "ret")]);
  assert.equal(r1.ok, false);
  if (!r1.ok) assert.equal(r1.code, "fp-env-control-write");

  const rFldenv = checkDecodedFpEnvNoWrite("linux-x86_64", [mkStub("fldenv", []), mkStub("ret", [], "ret")]);
  assert.equal(rFldenv.ok, false, "fldenv restores x87 FCW and MUST fail closed");
  if (!rFldenv.ok) assert.equal(rFldenv.code, "fp-env-control-write");

  // `fnstenv`/`fstenv` masks all x87 exceptions in FCW and `fnsave`/`fsave` resets x87 FCW (`#discussion_r5069601252`).
  for (const op of ["fnstenv", "fstenv", "fnsave", "fsave"]) {
    const r = checkDecodedFpEnvNoWrite("linux-x86_64", [mkStub(op, []), mkStub("ret", [], "ret")]);
    assert.equal(r.ok, false, `${op} implicitly modifies x87 FCW and MUST fail closed`);
    if (!r.ok) assert.equal(r.code, "fp-env-control-write");
  }

  const r2 = checkDecodedFpEnvNoWrite("linux-aarch64", [mkStub("msr", []), mkStub("ret", [], "ret")]);
  assert.equal(r2.ok, false);
  if (!r2.ok) assert.equal(r2.code, "fp-env-control-write");

  const r3 = checkDecodedFpEnvNoWrite("linux-aarch64", [mkStub("custom_fp", ["FPCR"]), mkStub("ret", [], "ret")]);
  assert.equal(r3.ok, false);
  if (!r3.ok) assert.equal(r3.code, "fp-env-control-write");
});
