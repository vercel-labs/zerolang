import assert from "node:assert/strict";
import { test } from "node:test";

import type { DecodedInsn } from "../src/arch/insn.ts";
import { checkBytesFpEnvNoWrite, checkDecodedFpEnvNoWrite } from "../src/verify/fp-env.ts";
import type { CertifiedJumpTable } from "../src/verify/jump-tables.ts";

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

test("fp-env admits verifiedCallees, certifiedJumpTables (x86-64 & AArch64 parity), and AArch64 NZCV-only msr, while failing closed on unsound inputs", () => {
  // 1. verifiedCallees on x86-64 (`call +0x40; ret` -> target 0x45, tail `jmp +0x40` -> target 0x45)
  const x64CallOk = checkBytesFpEnvNoWrite("linux-x86_64", [0xe8, 0x40, 0x00, 0x00, 0x00, 0xc3], {
    verifiedCallees: new Set([0x45]),
  });
  assert.equal(x64CallOk.ok, true, x64CallOk.ok ? "" : x64CallOk.message);

  const x64TailOk = checkBytesFpEnvNoWrite("linux-x86_64", [0xe9, 0x40, 0x00, 0x00, 0x00], {
    verifiedCallees: new Set([0x45]),
  });
  assert.equal(x64TailOk.ok, true, x64TailOk.ok ? "" : x64TailOk.message);

  // Negative x86-64: unlisted target & external conditional `je +0x40; ret`
  assert.equal(
    checkBytesFpEnvNoWrite("linux-x86_64", [0xe8, 0x40, 0x00, 0x00, 0x00, 0xc3], {
      verifiedCallees: new Set([0x99]),
    }).ok,
    false,
  );
  assert.equal(
    checkBytesFpEnvNoWrite("linux-x86_64", [0x74, 0x40, 0xc3], {
      verifiedCallees: new Set([0x42]),
    }).ok,
    false,
  );

  // verifiedCallees parity on AArch64 (`bl +0x40; ret`, tail `b +0x40`)
  const armCallOk = checkBytesFpEnvNoWrite(
    "linux-aarch64",
    [0x10, 0x00, 0x00, 0x94, 0xc0, 0x03, 0x5f, 0xd6],
    { verifiedCallees: new Set([0x40]) },
  );
  assert.equal(armCallOk.ok, true, armCallOk.ok ? "" : armCallOk.message);

  const armTailOk = checkBytesFpEnvNoWrite("linux-aarch64", [0x10, 0x00, 0x00, 0x14], {
    verifiedCallees: new Set([0x40]),
  });
  assert.equal(armTailOk.ok, true, armTailOk.ok ? "" : armTailOk.message);

  assert.equal(
    checkBytesFpEnvNoWrite("linux-aarch64", [0x00, 0x02, 0x00, 0x54, 0xc0, 0x03, 0x5f, 0xd6], {
      verifiedCallees: new Set([0x40]),
    }).ok,
    false,
  );

  // 2. Certified jump tables parity on x86-64 and AArch64
  const x64JtBytes = [
    0xff, 0xe0,                         // 0x00: jmp rax
    0xf2, 0x0f, 0x58, 0xc1, 0xc3,       // 0x02: addsd xmm0, xmm1; 0x06: ret
    0xf2, 0x0f, 0x5c, 0xc1, 0xc3,       // 0x07: subsd xmm0, xmm1; 0x0b: ret
  ];
  const x64Jt: CertifiedJumpTable = {
    leaIndex: 0,
    baseDefIndex: 0,
    loadIndex: 0,
    loadOffset: 0,
    addIndex: null,
    jmpIndex: 0,
    jmpOffset: 0,
    indexReg: "rax",
    baseReg: "rcx",
    tableBaseReg: "rcx",
    baseLeaIndex: null,
    offShift: 0,
    maxIndex: 1,
    tableVa: 0x2000,
    tableBaseVa: 0x2000,
    roRegionIndex: 0,
    tableBaseOffset: 0,
    entryCount: 2,
    entrySize: 4,
    encoding: "rel32s",
    targetOffsets: [2, 7],
    targetIndices: [1, 3],
  };
  const x64JtOk = checkBytesFpEnvNoWrite("linux-x86_64", x64JtBytes, {
    certifiedJumpTables: [x64Jt],
  });
  assert.equal(x64JtOk.ok, true, x64JtOk.ok ? "" : x64JtOk.message);

  // Negative x86-64 jump tables: uncertified, mid-instruction target, call_indirect, empty
  assert.equal(checkBytesFpEnvNoWrite("linux-x86_64", x64JtBytes).ok, false);
  const x64JtMid = checkBytesFpEnvNoWrite("linux-x86_64", x64JtBytes, {
    certifiedJumpTables: [{ ...x64Jt, targetOffsets: [3, 7], targetIndices: [1, 3] }],
  });
  assert.equal(x64JtMid.ok, false);
  if (!x64JtMid.ok) assert.equal(x64JtMid.code, "fp-env-unclosed-cfg");

  const x64CallInd = checkBytesFpEnvNoWrite("linux-x86_64", [0xff, 0xd0, 0xc3], {
    certifiedJumpTables: [{ ...x64Jt, entryCount: 1, targetOffsets: [2], targetIndices: [1] }],
  });
  assert.equal(x64CallInd.ok, false);
  if (!x64CallInd.ok) assert.equal(x64CallInd.code, "fp-env-unclosed-cfg");

  // AArch64 certified jump table (`br x0`)
  const armJtBytes = [
    0x00, 0x00, 0x1f, 0xd6, // 0x00: br x0
    0x00, 0x28, 0x21, 0x1e, // 0x04: fadd s0, s0, s1
    0xc0, 0x03, 0x5f, 0xd6, // 0x08: ret
    0x00, 0x38, 0x21, 0x1e, // 0x0c: fsub s0, s0, s1
    0xc0, 0x03, 0x5f, 0xd6, // 0x10: ret
  ];
  const armJt: CertifiedJumpTable = {
    ...x64Jt,
    indexReg: "x0",
    baseReg: "x1",
    tableBaseReg: "x1",
    targetOffsets: [4, 12],
    targetIndices: [1, 3],
  };
  const armJtOk = checkBytesFpEnvNoWrite("linux-aarch64", armJtBytes, {
    certifiedJumpTables: [armJt],
  });
  assert.equal(armJtOk.ok, true, armJtOk.ok ? "" : armJtOk.message);
  assert.equal(checkBytesFpEnvNoWrite("linux-aarch64", armJtBytes).ok, false);

  // 3. Closed AArch64 MSR allowlist (NZCV only) & fallthrough gap check
  const mkArmInsn = (
    offset: number,
    opName: string,
    opClass: string,
    bytesHex: string,
    immediate: number | null,
    writesRegs: string[],
  ): DecodedInsn =>
    ({
      offset,
      length: 4,
      bytesHex,
      opClass,
      opName,
      dstReg: null,
      srcReg: opClass === "ret" ? "x30" : "x0",
      opWidth: 64,
      immediate,
      immediateU32: immediate,
      readsRegs: [],
      writesRegs,
      memAccess: [],
      branchKind: opClass === "ret" ? "ret" : null,
      branchTarget: null,
      flagEffect: "none",
      readsFlags: false,
    }) as unknown as DecodedInsn;

  const nzcvOk = checkDecodedFpEnvNoWrite("linux-aarch64", [
    mkArmInsn(0, "msr", "sysreg", "00 42 1b d5", 0x5a10, ["nzcv"]),
    mkArmInsn(4, "ret", "ret", "c0 03 5f d6", null, []),
  ]);
  assert.equal(nzcvOk.ok, true, nzcvOk.ok ? "" : nzcvOk.message);

  // Non-NZCV msr (FPCR, FPSR, DIT, forged raw bytes, unknown sysreg) MUST fail closed.
  for (const badMsr of [
    mkArmInsn(0, "msr", "sysreg", "00 44 1b d5", 0x5a20, ["fpcr"]),
    mkArmInsn(0, "msr", "sysreg", "20 44 1b d5", 0x5a21, ["fpsr"]),
    mkArmInsn(0, "msr", "sysreg", "a0 42 1b d5", 0x5a15, ["dit"]),
    mkArmInsn(0, "msr", "sysreg", "00 44 1b d5", 0x5a10, ["nzcv"]), // raw word is FPCR!
    mkArmInsn(0, "msr", "sysreg", "00 00 00 00", 0x5e82, []),
  ]) {
    const r = checkDecodedFpEnvNoWrite("linux-aarch64", [
      badMsr,
      mkArmInsn(4, "ret", "ret", "c0 03 5f d6", null, []),
    ]);
    assert.equal(r.ok, false);
    if (!r.ok) assert.equal(r.code, "fp-env-control-write");
  }

  // Fallthrough gap in middle of decoded stream MUST fail closed.
  const gapRes = checkDecodedFpEnvNoWrite("linux-aarch64", [
    mkArmInsn(0, "fadd", "fp", "00 28 21 1e", null, ["v0"]),
    mkArmInsn(8, "ret", "ret", "c0 03 5f d6", null, []),
  ]);
  assert.equal(gapRes.ok, false);
  if (!gapRes.ok) assert.equal(gapRes.code, "fp-env-unclosed-cfg");
});
