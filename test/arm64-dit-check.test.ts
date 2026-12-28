import assert from "node:assert/strict";
import { test } from "node:test";

import type { DecodedInsn } from "../src/arch/insn.ts";
import {
  checkBytesArm64DitPreserved,
  checkDecodedArm64DitPreserved,
} from "../src/verify/arm64-dit-check.ts";

test("checkBytesArm64DitPreserved admits closed AArch64 CT routines and rejects raw msr dit writes and unclosed CFG", () => {
  // Positive: `eor x0, x0, x1; ret` (`00 00 01 ca c0 03 5f d6`)
  const ok = checkBytesArm64DitPreserved([0x00, 0x00, 0x01, 0xca, 0xc0, 0x03, 0x5f, 0xd6]);
  assert.equal(ok.ok, true, ok.ok ? "" : ok.message);
  if (ok.ok) {
    assert.equal(ok.routinePreservesDit, true);
    assert.equal(ok.checkedInsns, 2);
  }

  // Negative 1: raw `msr dit, #0; ret` (`5f 40 03 d5 c0 03 5f d6`) MUST fail closed.
  const msrImm0 = checkBytesArm64DitPreserved([0x5f, 0x40, 0x03, 0xd5, 0xc0, 0x03, 0x5f, 0xd6]);
  assert.equal(msrImm0.ok, false);
  if (!msrImm0.ok) assert.equal(msrImm0.code, "dit-state-write");

  // Negative 2: raw `msr dit, x0; ret` (`a0 42 1b d5 c0 03 5f d6`) MUST fail closed.
  const msrReg = checkBytesArm64DitPreserved([0xa0, 0x42, 0x1b, 0xd5, 0xc0, 0x03, 0x5f, 0xd6]);
  assert.equal(msrReg.ok, false);
  if (!msrReg.ok) assert.equal(msrReg.code, "dit-state-write");

  // Negative 3: non-LR return `ret x0` (`00 00 5f d6`) MUST fail closed.
  const retX0 = checkBytesArm64DitPreserved([0x00, 0x00, 0x5f, 0xd6]);
  assert.equal(retX0.ok, false);
  if (!retX0.ok) assert.equal(retX0.code, "dit-unclosed-cfg");

  // Negative 4: external branch `b +0x40` (`10 00 00 14`) MUST fail closed.
  const extBranch = checkBytesArm64DitPreserved([0x10, 0x00, 0x00, 0x14]);
  assert.equal(extBranch.ok, false);
  if (!extBranch.ok) assert.equal(extBranch.code, "dit-unclosed-cfg");

  // Negative 5: fallthrough without `ret` (`00 00 01 ca`) MUST fail closed.
  const fall = checkBytesArm64DitPreserved([0x00, 0x00, 0x01, 0xca]);
  assert.equal(fall.ok, false);
  if (!fall.ok) assert.equal(fall.code, "dit-unclosed-cfg");

  // Negative 6: unaligned byte stream MUST fail closed.
  const unaligned = checkBytesArm64DitPreserved([0xc0, 0x03, 0x5f]);
  assert.equal(unaligned.ok, false);
  if (!unaligned.ok) assert.equal(unaligned.code, "dit-invalid-length");
});

test("checkDecodedArm64DitPreserved rejects decoded msr ops and explicit DIT register writes", () => {
  const mkStub = (opName: string, writesRegs: string[], opClass: string = "alu"): DecodedInsn =>
    ({
      offset: 0,
      length: 4,
      bytesHex: "00000000",
      opClass,
      opName,
      dstReg: null,
      srcReg: null,
      opWidth: 64,
      immediate: null,
      readsRegs: [],
      writesRegs,
      memAccess: [],
      branchKind: opClass === "ret" ? "ret" : null,
      branchTarget: null,
      flagEffect: "none",
      readsFlags: false,
    }) as unknown as DecodedInsn;

  const rMsr = checkDecodedArm64DitPreserved([mkStub("msr", []), mkStub("ret", [], "ret")]);
  assert.equal(rMsr.ok, false);
  if (!rMsr.ok) assert.equal(rMsr.code, "dit-state-write");

  const rReg = checkDecodedArm64DitPreserved([mkStub("custom", ["DIT"]), mkStub("ret", [], "ret")]);
  assert.equal(rReg.ok, false);
  if (!rReg.ok) assert.equal(rReg.code, "dit-state-write");
});
