import assert from "node:assert/strict";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import { packLinuxPortableElf } from "../src/xplat/pack-linux.ts";
import { PORTABLE_ECHO_X64, PORTABLE_WC_X64, parsePilotBytes } from "../src/xplat/portable-pilots.ts";
import { validatePortableReceipt, type PortableReceipt } from "../src/xplat/receipt.ts";
import { verifyWriteSafety } from "../src/xplat/write-safety.ts";
import { runCli } from "./harness.ts";

function x64Call(fromOffset: number, targetOffset: number): number[] {
  const rel = (targetOffset - (fromOffset + 5)) | 0;
  return [0xe8, rel & 0xff, (rel >>> 8) & 0xff, (rel >>> 16) & 0xff, (rel >>> 24) & 0xff];
}

function slotOffset(index: number): number {
  return -(index + 1) * 16;
}

test("xplat-verify refuses NULL/OOB/UAF loads with core-unproved-read and reports full memory_spatial on verified cores", () => {
  const work = mkdtempSync(join(tmpdir(), "zerolang-xplat-load-"));
  try {
    // 1. Negative (xplat-verify CLI): NULL-pointer load (`xor rax, rax; mov eax, [rax]`) MUST be refused!
    const nullReadHex = join(work, "null-read.hex");
    writeFileSync(
      nullReadHex,
      "48 31 c0 ; xor rax, rax\n8b 00 ; mov eax, [rax] (NULL load)\n31 ff ; xor edi, edi\ne8 e4 ff ff ff ; call host_exit (-0x10)\n",
      "utf8",
    );
    const badRes = runCli(["xplat-verify", "--isa", "x86_64", "--file", nullReadHex, "--entry", "core-program", "--slots", "host_exit"]);
    assert.equal(badRes.status, 1, "NULL-pointer load must fail closed with exit 1");
    const badJson = JSON.parse(badRes.stdout) as { ok: boolean; code: string };
    assert.equal(badJson.ok, false);
    assert.equal(badJson.code, "core-unproved-read");

    // 2. Positive (xplat-verify CLI): valid portable core reports load_safety=proved-in-bounds and memory_spatial=reads-and-stores.
    const echoHex = join(work, "echo.hex");
    writeFileSync(echoHex, PORTABLE_ECHO_X64.hex, "utf8");
    const goodRes = runCli([
      "xplat-verify", "--isa", "x86_64", "--file", echoHex, "--entry", "core-program", "--slots", "host_exit,host_write",
    ]);
    assert.equal(goodRes.status, 0, goodRes.stdout + goodRes.stderr);
    const j = JSON.parse(goodRes.stdout) as Record<string, unknown>;
    assert.equal(j["write_safety"], "proved-in-bounds");
    assert.equal(j["load_safety"], "proved-in-bounds");
    assert.equal(j["memory_spatial"], "reads-and-stores");

    const compactRes = runCli([
      "xplat-verify", "--isa", "x86_64", "--file", echoHex, "--entry", "core-program", "--slots", "host_exit,host_write", "--compact",
    ]);
    assert.equal(compactRes.status, 0, compactRes.stdout + compactRes.stderr);
    const jc = JSON.parse(compactRes.stdout) as Record<string, unknown>;
    assert.equal(jc["load_safety"], "proved-in-bounds");
    assert.equal(jc["memory_spatial"], "reads-and-stores");

    // 3. Packed Linux portable receipt carries load_safety=proved-in-bounds and memory_spatial=reads-and-stores.
    const packed = packLinuxPortableElf({
      coreBytes: parsePilotBytes(PORTABLE_WC_X64),
      rodataBytes: [],
      allowedHostSlots: PORTABLE_WC_X64.allowedHostSlots,
    });
    assert.equal(packed.ok, true, packed.ok ? "" : packed.message);
    if (!packed.ok) return;
    assert.equal(packed.receipt.write_safety, "proved-in-bounds");
    assert.equal(packed.receipt.load_safety, "proved-in-bounds");
    assert.equal(packed.receipt.memory_spatial, "reads-and-stores");
    assert.equal(validatePortableReceipt(packed.receipt).ok, true);

    // 4. Negative: validatePortableReceipt rejects inconsistent load_safety / memory_spatial claims.
    const inconsistentSpatial = {
      ...packed.receipt,
      load_safety: "unchecked",
      memory_spatial: "reads-and-stores",
    } as unknown as PortableReceipt;
    assert.equal(validatePortableReceipt(inconsistentSpatial).ok, false);

    const forgedUncheckedWrite = {
      ...packed.receipt,
      write_safety: "not-checked",
      load_safety: "proved-in-bounds",
      memory_spatial: "reads-and-stores",
    } as unknown as PortableReceipt;
    assert.equal(validatePortableReceipt(forgedUncheckedWrite).ok, false);
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
});

test("verifyWriteSafety refuses OOB scratch reads, UAF alloc reads, unchecked alloc_result reads, stack OOB reads, and AArch64 NULL reads", () => {
  // 1. x86-64 OOB scratch read: `[scratch + 65536]`
  const scratchOob = [
    0x48, 0x8b, 0x47, 0x28,             // mov rax, [rdi + 40] (scratch_ptr)
    0x8b, 0x80, 0x00, 0x00, 0x01, 0x00, // mov eax, [rax + 65536] (OOB!)
    0x31, 0xff,                         // xor edi, edi
  ];
  scratchOob.push(...x64Call(scratchOob.length, slotOffset(0)));
  const rScratch = verifyWriteSafety({ isa: "x86_64", bytes: scratchOob, allowedHostSlots: ["host_exit"] });
  assert.equal(rScratch.ok, false);
  if (!rScratch.ok) assert.equal(rScratch.code, "core-unproved-read");

  // 2. x86-64 use-after-free read after `host_mem_free`
  const uafRead: number[] = [
    0xbf, 0x00, 0x10, 0x00, 0x00,       // mov edi, 4096
  ];
  uafRead.push(...x64Call(uafRead.length, slotOffset(4))); // host_mem_alloc
  uafRead.push(
    0x48, 0x85, 0xc0,                   // test rax, rax
    0x78, 0x12,                         // js +18 -> .exit
    0x48, 0x89, 0xc3,                   // mov rbx, rax (3)
    0x48, 0x89, 0xc7,                   // mov rdi, rax (3)
    0xbe, 0x00, 0x10, 0x00, 0x00,       // mov esi, 4096 (5)
  );
  uafRead.push(...x64Call(uafRead.length, slotOffset(5))); // host_mem_free
  uafRead.push(
    0x8b, 0x03,                         // mov eax, [rbx] (UAF read!)
    0x31, 0xff,                         // .exit: xor edi, edi
  );
  uafRead.push(...x64Call(uafRead.length, slotOffset(0)));
  const rUaf = verifyWriteSafety({
    isa: "x86_64",
    bytes: uafRead,
    allowedHostSlots: ["host_exit", "host_mem_alloc", "host_mem_free"],
  });
  assert.equal(rUaf.ok, false);
  if (!rUaf.ok) assert.equal(rUaf.code, "core-unproved-read");

  // 3. x86-64 unchecked `host_mem_alloc` read (no `test rax, rax; js`)
  const uncheckedAlloc: number[] = [0xbf, 0x00, 0x10, 0x00, 0x00];
  uncheckedAlloc.push(...x64Call(uncheckedAlloc.length, slotOffset(4)));
  uncheckedAlloc.push(0x8b, 0x00, 0x31, 0xff); // mov eax, [rax]; xor edi, edi
  uncheckedAlloc.push(...x64Call(uncheckedAlloc.length, slotOffset(0)));
  const rUnchk = verifyWriteSafety({
    isa: "x86_64",
    bytes: uncheckedAlloc,
    allowedHostSlots: ["host_exit", "host_mem_alloc"],
  });
  assert.equal(rUnchk.ok, false);
  if (!rUnchk.ok) assert.equal(rUnchk.code, "core-unproved-read");

  // 4. x86-64 stack read into saved return address `[rsp]` when frame depth is 0
  const stackOob: number[] = [0x48, 0x8b, 0x04, 0x24, 0x31, 0xff]; // mov rax, [rsp]; xor edi, edi
  stackOob.push(...x64Call(stackOob.length, slotOffset(0)));
  const rStack = verifyWriteSafety({ isa: "x86_64", bytes: stackOob, allowedHostSlots: ["host_exit"] });
  assert.equal(rStack.ok, false);
  if (!rStack.ok) assert.equal(rStack.code, "core-unproved-read");

  // 5. AArch64 NULL-pointer load: `movz x1, #0; ldr w2, [x1]; movz x0, #0; bl -0x10`
  const armNull = [
    0x01, 0x00, 0x80, 0xd2, // movz x1, #0
    0x22, 0x00, 0x40, 0xb9, // ldr w2, [x1]
    0x00, 0x00, 0x80, 0xd2, // movz x0, #0
    0xf9, 0xff, 0xff, 0x97, // bl -0x1c (from 0x0c -> -0x10 = host_exit)
  ];
  const rArmNull = verifyWriteSafety({ isa: "aarch64", bytes: armNull, allowedHostSlots: ["host_exit"] });
  assert.equal(rArmNull.ok, false);
  if (!rArmNull.ok) assert.equal(rArmNull.code, "core-unproved-read");
});
