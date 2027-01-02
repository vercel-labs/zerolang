/**
 * Targeted mutation-survivor regression tests for `src/xplat/write-safety.ts` (`DEF-28` / `FB2-18`).
 *
 * Every negative control is paired with an otherwise-identical positive baseline so no refusal
 * can pass accidentally on an unrelated error code.
 */
import assert from "node:assert/strict";
import { test } from "node:test";

import { slotOffset, verifyWriteSafety } from "../src/xplat/index.ts";

function le32(n: number): number[] {
  return [n & 0xff, (n >>> 8) & 0xff, (n >>> 16) & 0xff, (n >>> 24) & 0xff];
}

function x64Call(pc: number, targetOffset: number): number[] {
  return [0xe8, ...le32(targetOffset - (pc + 5))];
}

test("write-safety: in-frame stack store passes while red-zone and out-of-frame stores fail closed", () => {
  const okBytes = [
    0x48, 0x83, 0xec, 0x10,
    0x48, 0xc7, 0x04, 0x24, 0x00, 0x00, 0x00, 0x00,
    0x48, 0x83, 0xc4, 0x10,
    0xc3,
  ];
  const okRes = verifyWriteSafety({ isa: "x86_64", bytes: okBytes, allowedHostSlots: [] });
  assert.equal(okRes.ok, true, okRes.ok ? "" : okRes.message);

  // Red-zone store below RSP (`mov qword [rsp - 8], 0`).
  const redZone = [
    0x48, 0x83, 0xec, 0x10,
    0x48, 0xc7, 0x44, 0x24, 0xf8, 0x00, 0x00, 0x00, 0x00,
    0x48, 0x83, 0xc4, 0x10,
    0xc3,
  ];
  const rzRes = verifyWriteSafety({ isa: "x86_64", bytes: redZone, allowedHostSlots: [] });
  assert.equal(rzRes.ok, false);
  if (!rzRes.ok) assert.equal(rzRes.code, "core-red-zone-forbidden");

  // Caller return-address overwrite (`mov qword [rsp + 0x10], 0`).
  const retClobber = [
    0x48, 0x83, 0xec, 0x10,
    0x48, 0xc7, 0x44, 0x24, 0x10, 0x00, 0x00, 0x00, 0x00,
    0x48, 0x83, 0xc4, 0x10,
    0xc3,
  ];
  const rcRes = verifyWriteSafety({ isa: "x86_64", bytes: retClobber, allowedHostSlots: [] });
  assert.equal(rcRes.ok, false);
  if (!rcRes.ok) assert.equal(rcRes.code, "core-unproved-store");

  // Straddling 8-byte store at `[rsp + 0x0c]` crossing 16-byte frame boundary.
  const straddle = [
    0x48, 0x83, 0xec, 0x10,
    0x48, 0xc7, 0x44, 0x24, 0x0c, 0x00, 0x00, 0x00, 0x00,
    0x48, 0x83, 0xc4, 0x10,
    0xc3,
  ];
  const stRes = verifyWriteSafety({ isa: "x86_64", bytes: straddle, allowedHostSlots: [] });
  assert.equal(stRes.ok, false);
  if (!stRes.ok) assert.equal(stRes.code, "core-unproved-store");
});

test("write-safety: host_write buffer bounds enforce exact stack length and refuse over-length or unproved length", () => {
  // sub rsp, 16; mov edi, 1; mov rsi, rsp; mov edx, len (or mov rdx, rcx); call host_write; add rsp, 16; xor edi, edi; call host_exit
  const buildHostWrite = (lenImm: number | null): number[] => {
    const out: number[] = [
      0x48, 0x83, 0xec, 0x10, // sub rsp, 16
      0xbf, 0x01, 0x00, 0x00, 0x00, // mov edi, 1
      0x48, 0x89, 0xe6, // mov rsi, rsp
    ];
    if (lenImm !== null) {
      out.push(0xba, ...le32(lenImm)); // mov edx, lenImm
    } else {
      out.push(0x48, 0x8b, 0x14, 0x24); // mov rdx, [rsp] (runtime unknown length = top)
    }
    out.push(...x64Call(out.length, slotOffset(2))); // host_write
    out.push(0x48, 0x83, 0xc4, 0x10, 0x31, 0xff); // add rsp, 16; xor edi, edi
    out.push(...x64Call(out.length, slotOffset(0))); // host_exit
    return out;
  };

  const okRes = verifyWriteSafety({
    isa: "x86_64",
    bytes: buildHostWrite(16),
    allowedHostSlots: ["host_write", "host_exit"],
  });
  assert.equal(okRes.ok, true, okRes.ok ? "" : okRes.message);

  const overRes = verifyWriteSafety({
    isa: "x86_64",
    bytes: buildHostWrite(17),
    allowedHostSlots: ["host_write", "host_exit"],
  });
  assert.equal(overRes.ok, false);
  if (!overRes.ok) assert.equal(overRes.code, "core-unproved-host-buffer");

  const unprovedRes = verifyWriteSafety({
    isa: "x86_64",
    bytes: buildHostWrite(null),
    allowedHostSlots: ["host_write", "host_exit"],
  });
  assert.equal(unprovedRes.ok, false);
  if (!unprovedRes.ok) assert.equal(unprovedRes.code, "core-unproved-host-buffer");
});

test("write-safety: host_mem_alloc/free enforces base pointer, exact size, and refuses use-after-free", () => {
  const buildAllocFree = (mode: "ok" | "non_base" | "over_len" | "uaf"): number[] => {
    const out: number[] = [
      0x53, // push rbx
      0xbf, 0x40, 0x00, 0x00, 0x00, // mov edi, 64
    ];
    out.push(...x64Call(out.length, slotOffset(4))); // host_mem_alloc
    out.push(0x48, 0x85, 0xc0); // test rax, rax
    const jsPos = out.length;
    out.push(0x78, 0x00); // js done (patched below)
    const bodyStart = out.length;
    out.push(0x48, 0x89, 0xc3); // mov rbx, rax

    out.push(0x48, 0xc7, 0x43, 0x38, 0x00, 0x00, 0x00, 0x00); // mov qword [rbx + 56], 0
    if (mode === "non_base") {
      out.push(0x48, 0x8d, 0x7b, 0x08); // lea rdi, [rbx + 8]
      out.push(0xbe, ...le32(56)); // mov esi, 56
    } else if (mode === "over_len") {
      out.push(0x48, 0x89, 0xdf); // mov rdi, rbx
      out.push(0xbe, ...le32(65)); // mov esi, 65
    } else {
      out.push(0x48, 0x89, 0xdf); // mov rdi, rbx
      out.push(0xbe, ...le32(64)); // mov esi, 64
    }
    out.push(...x64Call(out.length, slotOffset(5))); // host_mem_free
    if (mode === "uaf") {
      out.push(0x48, 0xc7, 0x03, 0x00, 0x00, 0x00, 0x00); // mov qword [rbx], 0 (UAF!)
    }

    out[jsPos + 1] = out.length - bodyStart;
    out.push(0x5b, 0x31, 0xff); // pop rbx; xor edi, edi
    out.push(...x64Call(out.length, slotOffset(0))); // host_exit
    return out;
  };

  const okRes = verifyWriteSafety({
    isa: "x86_64",
    bytes: buildAllocFree("ok"),
    allowedHostSlots: ["host_mem_alloc", "host_mem_free", "host_exit"],
  });
  assert.equal(okRes.ok, true, okRes.ok ? "" : okRes.message);

  const nonBase = verifyWriteSafety({
    isa: "x86_64",
    bytes: buildAllocFree("non_base"),
    allowedHostSlots: ["host_mem_alloc", "host_mem_free", "host_exit"],
  });
  assert.equal(nonBase.ok, false);
  if (!nonBase.ok) assert.equal(nonBase.code, "core-unproved-host-buffer");

  const overLen = verifyWriteSafety({
    isa: "x86_64",
    bytes: buildAllocFree("over_len"),
    allowedHostSlots: ["host_mem_alloc", "host_mem_free", "host_exit"],
  });
  assert.equal(overLen.ok, false);
  if (!overLen.ok) assert.equal(overLen.code, "core-unproved-host-buffer");

  const uaf = verifyWriteSafety({
    isa: "x86_64",
    bytes: buildAllocFree("uaf"),
    allowedHostSlots: ["host_mem_alloc", "host_mem_free", "host_exit"],
  });
  assert.equal(uaf.ok, false);
  if (!uaf.ok) assert.equal(uaf.code, "core-unproved-store");
});
