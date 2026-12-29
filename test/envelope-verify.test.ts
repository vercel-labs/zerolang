import assert from "node:assert/strict";
import { test } from "node:test";

import { templateEnvelope, TEMPLATES } from "../src/templates/templates.ts";
import {
  verifyAllPinnedStartupEnvelopes,
  verifyStartupEnvelope,
} from "../src/verify/envelope-verify.ts";

test("verifyAllPinnedStartupEnvelopes proves all 15 x86-64/AArch64 pinned startup envelopes including SVE-gated rdvl probes", () => {
  const report = verifyAllPinnedStartupEnvelopes();
  assert.equal(report.totalEnvelopes, 15);
  assert.equal(report.provedEnvelopes, 15);
  assert.equal(report.unprovedEnvelopes, 0);
  assert.equal(report.provedExecBytes, report.totalExecBytes);
  assert.ok(report.provedExecBytes > 0);

  // Core x86-64, AArch64 PIE, and SVE-gated AArch64 envelopes MUST all be proved.
  for (const id of [
    "linux-x86_64:elf64-pie",
    "linux-aarch64:elf64-pie-arm64",
    "linux-aarch64:elf64-pie-gated-arm64",
    "linux-aarch64:elf64-pie-bti-gated-arm64",
  ]) {
    const item = report.items.find((x) => x.id === id);
    assert.ok(item !== undefined && item.ok, `expected ${id} to be proved: ${JSON.stringify(item)}`);
  }
});

test("verifyStartupEnvelope negative controls reject disallowed syscall, wrong handoff target, indirect jump, and fallthrough", () => {
  const pie = TEMPLATES.find((t) => t.name === "elf64-pie")!;
  const goodBytes = Array.from(templateEnvelope(pie)!);
  const leafRel = pie.file_offset - pie.envelope_offset!;

  // 1. Wrong expected leaf handoff offset MUST fail closed.
  const wrongHandoff = verifyStartupEnvelope({
    id: "wrong-handoff",
    arch: "linux-x86_64",
    bytes: goodBytes,
    expectedLeafRelativeOffset: leafRel + 0x100,
  });
  assert.equal(wrongHandoff.ok, false);
  if (!wrongHandoff.ok) assert.equal(wrongHandoff.code, "envelope-handoff-mismatch");

  // 2. Disallowed syscall `execve` (nr=59): `mov eax, 59; syscall` (`b8 3b 00 00 00 0f 05`) MUST fail closed.
  const badSyscall = verifyStartupEnvelope({
    id: "execve-envelope",
    arch: "linux-x86_64",
    bytes: [0xe8, 0xfb, 0x00, 0x00, 0x00, 0xb8, 0x3b, 0x00, 0x00, 0x00, 0x0f, 0x05],
    expectedLeafRelativeOffset: 0x100,
  });
  assert.equal(badSyscall.ok, false);
  if (!badSyscall.ok) assert.equal(badSyscall.code, "envelope-disallowed-syscall");

  // 3. Indirect jump `jmp rax` (`ff e0`) MUST fail closed.
  const indJmp = verifyStartupEnvelope({
    id: "indirect-jmp",
    arch: "linux-x86_64",
    bytes: [0xff, 0xe0],
    expectedLeafRelativeOffset: 0x100,
  });
  assert.equal(indJmp.ok, false);
  if (!indJmp.ok) assert.equal(indJmp.code, "envelope-indirect-transfer");

  // 4. Fallthrough without `exit_group` tail (`call +0x100; nop`) MUST fail closed.
  const fall = verifyStartupEnvelope({
    id: "fallthrough-tail",
    arch: "linux-x86_64",
    bytes: [0xe8, 0xfb, 0x00, 0x00, 0x00, 0x90],
    expectedLeafRelativeOffset: 0x100,
  });
  assert.equal(fall.ok, false);
  if (!fall.ok) assert.equal(fall.code, "envelope-unclosed-tail");
});

test("verifyStartupEnvelope security regressions reject movk syscall spoofing, internal-call syscall bypass, _start ret, mid-envelope leaf offset, and non-byte inputs", () => {
  // 1. AArch64 `movz x8, #221 (execve); movk x8, #64, lsl #32; svc #0` spoofs `write` (64)
  //    while w8 remains 221 (execve) -> MUST fail closed!
  //    bl +0x100:          0x94000040 -> 40 00 00 94
  //    movz x8, #221:      0xd2801ba8 -> a8 1b 80 d2
  //    movk x8, #64, lsl #32: 0xf2c00808 -> 08 08 c0 f2
  //    svc #0:             0xd4000001 -> 01 00 00 d4
  //    movz x8, #94:       0xd2800bc8 -> c8 0b 80 d2
  //    svc #0:             0xd4000001 -> 01 00 00 d4
  const movkSpoof = verifyStartupEnvelope({
    id: "arm64-movk-execve-spoof",
    arch: "linux-aarch64",
    bytes: [
      0x40, 0x00, 0x00, 0x94,
      0xa8, 0x1b, 0x80, 0xd2,
      0x08, 0x08, 0xc0, 0xf2,
      0x01, 0x00, 0x00, 0xd4,
      0xc8, 0x0b, 0x80, 0xd2,
      0x01, 0x00, 0x00, 0xd4,
    ],
    expectedLeafRelativeOffset: 0x100,
  });
  assert.equal(movkSpoof.ok, false);
  if (!movkSpoof.ok) assert.equal(movkSpoof.code, "envelope-disallowed-syscall");

  // 2. Internal `call` landing directly onto `syscall` bypassing `mov eax, 231`:
  //    00: call +0x100 (e8 fb 00 00 00) -> 5 B
  //    05: mov eax, 59 (b8 3b 00 00 00) -> 5 B
  //    0a: call +0x05  (e8 05 00 00 00) -> targets 0x14 (the syscall!)
  //    0f: mov eax, 231 (b8 e7 00 00 00) -> 5 B
  //    14: syscall (0f 05) -> 2 B
  const internalCallBypass = verifyStartupEnvelope({
    id: "x64-internal-call-syscall-bypass",
    arch: "linux-x86_64",
    bytes: [
      0xe8, 0xfb, 0x00, 0x00, 0x00,
      0xb8, 0x3b, 0x00, 0x00, 0x00,
      0xe8, 0x05, 0x00, 0x00, 0x00,
      0xb8, 0xe7, 0x00, 0x00, 0x00,
      0x0f, 0x05,
    ],
    expectedLeafRelativeOffset: 0x100,
  });
  assert.equal(internalCallBypass.ok, false);
  if (!internalCallBypass.ok) assert.equal(internalCallBypass.code, "envelope-disallowed-syscall");

  // 3. `ret` inside `_start` startup envelope (both x86-64 and AArch64) MUST fail closed!
  const x64Ret = verifyStartupEnvelope({
    id: "x64-start-ret",
    arch: "linux-x86_64",
    bytes: [0xe8, 0xfb, 0x00, 0x00, 0x00, 0xc3, 0xb8, 0xe7, 0x00, 0x00, 0x00, 0x0f, 0x05],
    expectedLeafRelativeOffset: 0x100,
  });
  assert.equal(x64Ret.ok, false);
  if (!x64Ret.ok) assert.equal(x64Ret.code, "envelope-indirect-transfer");

  const armRet = verifyStartupEnvelope({
    id: "arm64-start-ret",
    arch: "linux-aarch64",
    bytes: [0x40, 0x00, 0x00, 0x94, 0xc0, 0x03, 0x5f, 0xd6, 0xc8, 0x0b, 0x80, 0xd2, 0x01, 0x00, 0x00, 0xd4],
    expectedLeafRelativeOffset: 0x100,
  });
  assert.equal(armRet.ok, false);
  if (!armRet.ok) assert.equal(armRet.code, "envelope-indirect-transfer");

  // 4. `expectedLeafRelativeOffset` pointing inside the envelope (mid-instruction) MUST fail closed!
  const innerLeaf = verifyStartupEnvelope({
    id: "mid-envelope-leaf-offset",
    arch: "linux-x86_64",
    bytes: [0xe8, 0xfc, 0xff, 0xff, 0xff, 0xb8, 0xe7, 0x00, 0x00, 0x00, 0x0f, 0x05],
    expectedLeafRelativeOffset: 1,
  });
  assert.equal(innerLeaf.ok, false);
  if (!innerLeaf.ok) assert.equal(innerLeaf.code, "envelope-invalid-input");

  // 5. Out-of-range byte value in `input.bytes` MUST fail closed!
  const badByte = verifyStartupEnvelope({
    id: "bad-byte-input",
    arch: "linux-x86_64",
    bytes: [0xe8, 0xfb, 0x00, 0x00, 0x100, 0xb8, 0xe7, 0x00, 0x00, 0x00, 0x0f, 0x05],
    expectedLeafRelativeOffset: 0x100,
  });
  assert.equal(badByte.ok, false);
  if (!badByte.ok) assert.equal(badByte.code, "envelope-invalid-input");
});
