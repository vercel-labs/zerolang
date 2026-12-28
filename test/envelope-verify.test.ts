import assert from "node:assert/strict";
import { test } from "node:test";

import { templateEnvelope, TEMPLATES } from "../src/templates/templates.ts";
import {
  verifyAllPinnedStartupEnvelopes,
  verifyStartupEnvelope,
} from "../src/verify/envelope-verify.ts";

test("verifyAllPinnedStartupEnvelopes proves all decodable x86-64/AArch64 pinned startup envelopes and reports unproved SVE-gated ones honestly", () => {
  const report = verifyAllPinnedStartupEnvelopes();
  assert.equal(report.totalEnvelopes, 15);
  assert.equal(report.provedEnvelopes, 13);
  assert.equal(report.unprovedEnvelopes, 2);
  assert.ok(report.provedExecBytes > 0 && report.provedExecBytes < report.totalExecBytes);

  // Core x86-64 and AArch64 PIE envelopes MUST be proved.
  const x64Pie = report.items.find((x) => x.id === "linux-x86_64:elf64-pie");
  assert.ok(x64Pie !== undefined && x64Pie.ok);
  const armPie = report.items.find((x) => x.id === "linux-aarch64:elf64-pie-arm64");
  assert.ok(armPie !== undefined && armPie.ok);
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
