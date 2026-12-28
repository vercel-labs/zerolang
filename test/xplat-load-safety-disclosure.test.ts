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

test("security regressions: unsigned negative-RHS bound, stale cursor byte fact, NUL-test condition confusion, and suffix cursor strId reuse all fail closed", () => {
  // 1. Unsigned `cmp rcx, rax; jae` where `rax` is unchecked `host_read` return (`[-4095, 16]`):
  //    if `host_read` fails with `-1` (`0xffffffffffffffff` unsigned), `0x20000 <u -1` is true -> OOB store!
  const negRhsUnsigned: number[] = [
    0x48, 0x8b, 0x5f, 0x28,             // mov rbx, [rdi + 0x28] (scratch_ptr)
    0x31, 0xff,                         // xor edi, edi
    0x48, 0x89, 0xde,                   // mov rsi, rbx
    0xba, 0x10, 0x00, 0x00, 0x00,       // mov edx, 16
  ];
  negRhsUnsigned.push(...x64Call(negRhsUnsigned.length, slotOffset(1))); // host_read
  negRhsUnsigned.push(
    0x48, 0x8b, 0x0b,                   // mov rcx, [rbx] (arbitrary unbounded 64-bit index!)
    0x48, 0x39, 0xc1,                   // cmp rcx, rax (rax may be negative errno -1!)
    0x73, 0x04,                         // jae +4 -> .exit
    0xc6, 0x04, 0x0b, 0x00,             // mov byte [rbx + rcx], 0  <-- OOB store when rax < 0!
    0x31, 0xff,                         // .exit: xor edi, edi
  );
  negRhsUnsigned.push(...x64Call(negRhsUnsigned.length, slotOffset(0))); // host_exit
  const r1 = verifyWriteSafety({
    isa: "x86_64",
    bytes: negRhsUnsigned,
    allowedHostSlots: ["host_read", "host_exit"],
  });
  assert.equal(r1.ok, false, "unsigned cmp against potentially negative host_read return must fail closed");

  // 2. Stale cursor digit fact (`__ptr_sub__:rsi:48`) MUST be invalidated when `rsi` advances via `inc rsi`.
  const staleCursorFact: number[] = [
    0x48, 0x83, 0x7f, 0x08, 0x02,       // 00: cmp qword [rdi + 8], 2
    0x72, 32,                           // 05: jb +32 -> 0x27 (.exit)
    0x48, 0x8b, 0x47, 0x10,             // 07: mov rax, [rdi + 16]
    0x48, 0x8b, 0x70, 0x08,             // 0b: mov rsi, [rax + 8]
    0x0f, 0xb6, 0x0e,                   // 0f: movzx ecx, byte [rsi]
    0x83, 0xe9, 0x30,                   // 12: sub ecx, 0x30
    0x83, 0xf9, 0x09,                   // 15: cmp ecx, 9
    0x77, 13,                           // 18: ja +13 -> 0x27 (.exit)
    0x48, 0xff, 0xc6,                   // 1a: inc rsi  (invalidates ecx's fact for rsi!)
    0x83, 0xf9, 0x09,                   // 1d: cmp ecx, 9  (stale ecx!)
    0x77, 5,                            // 20: ja +5 -> 0x27 (.exit)
    0x48, 0xff, 0xc6,                   // 22: inc rsi  (advances past NUL!)
    0x8a, 0x06,                         // 25: mov al, byte [rsi]  (read past NUL!)
    0x31, 0xff,                         // 27: .exit: xor edi, edi
  ];
  staleCursorFact.push(...x64Call(staleCursorFact.length, slotOffset(0))); // host_exit
  const r2 = verifyWriteSafety({
    isa: "x86_64",
    bytes: staleCursorFact,
    allowedHostSlots: ["host_exit"],
  });
  assert.equal(r2.ok, false, "stale cursor digit fact must be invalidated on inc rsi");

  // 3. Direct NUL test `cmp byte [rsi], 0; ja .exit` falls through on `be` (`byte == 0`, AT NUL!) -> must NOT advance `rsi`.
  const nulTestBeConfusion: number[] = [
    0x48, 0x83, 0x7f, 0x08, 0x02,       // cmp qword [rdi + 8], 2
    0x72, 0x12,                         // jb +18 -> .exit
    0x48, 0x8b, 0x47, 0x10,             // mov rax, [rdi + 16] (4)
    0x48, 0x8b, 0x70, 0x08,             // mov rsi, [rax + 8]  (4) -> 8
    0x80, 0x3e, 0x00,                   // cmp byte [rsi], 0   (3) -> 11
    0x77, 0x05,                         // ja +5 -> .exit      (2) -> 13 (fallthrough is be => byte == 0!)
    0x48, 0xff, 0xc6,                   // inc rsi             (3) -> 16 (advances past NUL!)
    0x8a, 0x06,                         // mov al, byte [rsi]  (2) -> 18 (OOB read past NUL!)
    0x31, 0xff,                         // .exit: xor edi, edi
  ];
  nulTestBeConfusion.push(...x64Call(nulTestBeConfusion.length, slotOffset(0))); // host_exit
  const r3 = verifyWriteSafety({
    isa: "x86_64",
    bytes: nulTestBeConfusion,
    allowedHostSlots: ["host_exit"],
  });
  assert.equal(r3.ok, false, "cmp byte [rsi], 0 + jbe/ja-fallthrough must NOT prove rsi is before NUL");

  // 4. Advancing cursor `rsi` (argv[1] + 1) must NOT reuse original `argv[1]`'s `cstr_bound` length for `host_write`.
  const suffixStrIdReuse: number[] = [
    0x48, 0x83, 0x7f, 0x08, 0x02,       // 00: cmp qword [rdi + 8], 2
    0x72, 0x00,                         // 05: jb -> .exit (patched below)
    0x48, 0x8b, 0x47, 0x10,             // 07: mov rax, [rdi + 16]
    0x48, 0x8b, 0x70, 0x08,             // 0b: mov rsi, [rax + 8]  (argv[1])
    0x48, 0x89, 0xf3,                   // 0f: mov rbx, rsi
    0x31, 0xc9,                         // 12: xor ecx, ecx
    // .scan (0x14):
    0x80, 0x3c, 0x0b, 0x00,             // 14: cmp byte [rbx + rcx], 0
    0x74, 0x05,                         // 18: je +5 -> .scanned (0x1f)
    0x48, 0xff, 0xc1,                   // 1a: inc rcx
    0xeb, 0xf5,                         // 1d: jmp -11 -> .scan (0x14)
    // .scanned (0x1f): rcx == strlen(argv[1])
    0x80, 0x3e, 0x00,                   // 1f: cmp byte [rsi], 0
    0x74, 0x00,                         // 22: je -> .exit (patched below)
    0x48, 0xff, 0xc6,                   // 24: inc rsi  (now argv[1] + 1, length is rcx - 1!)
    0xbf, 0x01, 0x00, 0x00, 0x00,       // 27: mov edi, 1
    0x48, 0x89, 0xca,                   // 2c: mov rdx, rcx  (stale full strlen!)
  ];
  suffixStrIdReuse.push(...x64Call(suffixStrIdReuse.length, slotOffset(2))); // host_write
  const exitOff = suffixStrIdReuse.length;
  suffixStrIdReuse[6] = exitOff - 7;
  suffixStrIdReuse[0x23] = exitOff - 0x24;
  suffixStrIdReuse.push(0x31, 0xff); // .exit: xor edi, edi
  suffixStrIdReuse.push(...x64Call(suffixStrIdReuse.length, slotOffset(0))); // host_exit
  const r4 = verifyWriteSafety({
    isa: "x86_64",
    bytes: suffixStrIdReuse,
    allowedHostSlots: ["host_write", "host_exit"],
  });
  assert.equal(r4.ok, false, "advanced argv suffix cursor must NOT reuse original string's cstr_bound in host_write");

  // 5. Positive control: after `cmp byte [rsi], 0; je .exit`, reading `[rsi]` at the unchanged
  //    non-NUL cursor (`cstr_ptr_lt`) is in-bounds and MUST succeed!
  const readAfterNonNul: number[] = [
    0x48, 0x83, 0x7f, 0x08, 0x02,       // 00: cmp qword [rdi + 8], 2
    0x72, 18,                           // 05: jb +18 -> 0x19 (.exit)
    0x48, 0x8b, 0x47, 0x10,             // 07: mov rax, [rdi + 16]
    0x48, 0x8b, 0x70, 0x08,             // 0b: mov rsi, [rax + 8]
    0x80, 0x3e, 0x00,                   // 0f: cmp byte [rsi], 0
    0x74, 5,                            // 12: je +5 -> 0x19 (.exit)
    0x8a, 0x06,                         // 14: mov al, byte [rsi]  (in-bounds read at cstr_ptr_lt!)
    0x48, 0xff, 0xc6,                   // 16: inc rsi
    0x31, 0xff,                         // 19: .exit: xor edi, edi
  ];
  readAfterNonNul.push(...x64Call(readAfterNonNul.length, slotOffset(0))); // host_exit
  const r5 = verifyWriteSafety({
    isa: "x86_64",
    bytes: readAfterNonNul,
    allowedHostSlots: ["host_exit"],
  });
  assert.equal(r5.ok, true, r5.ok ? "" : `read at unchanged cstr_ptr_lt cursor must pass: ${r5.message}`);
});
