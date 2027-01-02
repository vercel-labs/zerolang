import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { spawnSync } from "node:child_process";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";

import {
  APP_PAYLOAD_MAX_CORE_BYTES,
  HOST_CONTEXT_EXTENSION_RESERVE_BYTES,
  XPLAT_112K_LAYOUT,
  HOST_CONTEXT_LAYOUT,
  packAppPayloadV1,
  patchPinnedElfAppImage,
  verifyAppPayloadV1,
  verifyPinnedAppImage,
  slotOffset,
} from "../src/xplat/index.ts";

const ROOT = resolve(import.meta.dirname, "..");

function x64Call(fromOff: number, targetOff: number): number[] {
  const rel = (targetOff - (fromOff + 5)) | 0;
  return [0xe8, rel & 0xff, (rel >>> 8) & 0xff, (rel >>> 16) & 0xff, (rel >>> 24) & 0xff];
}

function buildX64RoWriteCore(rodataOffset: number, writeLen: number): number[] {
  // 00: lea rsi, [rip + disp32] (7 B -> next IP = 7; target = rodataOffset)
  const disp = (rodataOffset - 7) | 0;
  const bytes: number[] = [
    0x48, 0x8d, 0x35, disp & 0xff, (disp >>> 8) & 0xff, (disp >>> 16) & 0xff, (disp >>> 24) & 0xff,
    // 07: mov edi, 1 (5 B)
    0xbf, 0x01, 0x00, 0x00, 0x00,
    // 0c: mov edx, writeLen (5 B)
    0xba, writeLen & 0xff, (writeLen >>> 8) & 0xff, (writeLen >>> 16) & 0xff, (writeLen >>> 24) & 0xff,
  ];
  // 11: call host_write (slot 2)
  bytes.push(...x64Call(bytes.length, slotOffset(2)));
  // 16: xor edi, edi (2 B)
  bytes.push(0x31, 0xff);
  // 18: call host_exit (slot 0)
  bytes.push(...x64Call(bytes.length, slotOffset(0)));
  return bytes;
}

test("packAppPayloadV1 supports verified x86_64 app cores with core+0x40000 rodata and fails closed on over-reads or unsafe cores", () => {
  const msg = Array.from(new TextEncoder().encode("Hello Linux app-v1!\n"));
  const coreOk = buildX64RoWriteCore(APP_PAYLOAD_MAX_CORE_BYTES, msg.length);

  const packed = packAppPayloadV1({
    isa: "x86_64",
    coreBytes: coreOk,
    rodataBytes: msg,
    allowedSlotIndices: [0, 2],
    ftzDaz: false,
  });
  assert.equal(packed.ok, true, packed.ok ? "" : packed.message);
  if (!packed.ok) return;

  const ver = verifyAppPayloadV1(packed.payload);
  assert.equal(ver.ok, true, ver.ok ? "" : ver.message);

  // Negative 1: reading 1 byte past actual rodata length fails closed!
  const coreOver = buildX64RoWriteCore(APP_PAYLOAD_MAX_CORE_BYTES, msg.length + 1);
  const badOver = packAppPayloadV1({
    isa: "x86_64",
    coreBytes: coreOver,
    rodataBytes: msg,
    allowedSlotIndices: [0, 2],
  });
  assert.equal(badOver.ok, false);

  // Negative 2: addressing legacy core+0x14000 fails closed!
  const coreLegacy = buildX64RoWriteCore(0x14000, msg.length);
  const badLegacy = packAppPayloadV1({
    isa: "x86_64",
    coreBytes: coreLegacy,
    rodataBytes: msg,
    allowedSlotIndices: [0, 2],
  });
  assert.equal(badLegacy.ok, false);

  // Negative 3: arbitrary unproved store (`mov qword ptr [rax], 0; call host_exit`) fails closed!
  const unsafeCore = [0x48, 0xc7, 0x00, 0x00, 0x00, 0x00, 0x00, ...x64Call(7, slotOffset(0))];
  const badUnsafe = packAppPayloadV1({
    isa: "x86_64",
    coreBytes: unsafeCore,
    allowedSlotIndices: [0],
  });
  assert.equal(badUnsafe.ok, false);
});

test("native/app-template-linux.c compiles cleanly with -Werror, refuses unpinned/tampered payloads, and executes a pinned verified x86-64 core live on Linux", (t) => {
  if (process.platform !== "linux" || process.arch !== "x64") {
    t.skip(`Linux x86-64 live template execution runs on linux/x64 (host=${process.platform}/${process.arch})`);
    return;
  }
  const tmp = mkdtempSync(join(tmpdir(), "zl-linux-app-"));
  try {
    const src = join(ROOT, "native/app-template-linux.c");
    const bin = join(tmp, "app-template-linux");
    const cc = spawnSync("clang", ["-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-o", bin, src], {
      encoding: "utf8",
    });
    assert.equal(cc.status, 0, `clang failed:\n${cc.stderr}`);

    // 1. Unpinned template MUST fail closed with exit 2!
    const unpinned = spawnSync(bin, [], { encoding: "utf8" });
    assert.equal(unpinned.status, 2, `expected unpinned exit 2, got ${String(unpinned.status)}: ${unpinned.stderr}`);

    // 2. Pack a verified x86-64 core and embed its payload + length + SHA-256 pin into ELF sections!
    const msg = "Hello Linux app-v1!\n";
    const msgBytes = Array.from(new TextEncoder().encode(msg));
    const core = buildX64RoWriteCore(APP_PAYLOAD_MAX_CORE_BYTES, msgBytes.length);
    const packed = packAppPayloadV1({
      isa: "x86_64",
      coreBytes: core,
      rodataBytes: msgBytes,
      allowedSlotIndices: [0, 2],
      ftzDaz: false,
    });
    assert.equal(packed.ok, true, packed.ok ? "" : packed.message);
    if (!packed.ok) return;

    // Locate ELF64 section file offsets for `.zlapp_pin`, `.zlapp_payload_meta`, and `.zlapp_payload`.
    const elf = new Uint8Array(readFileSync(bin));
    const dv = new DataView(elf.buffer, elf.byteOffset, elf.byteLength);
    const shoff = Number(dv.getBigUint64(40, true));
    const shentsize = dv.getUint16(58, true);
    const shnum = dv.getUint16(60, true);
    const shstrndx = dv.getUint16(62, true);
    const strOff = Number(dv.getBigUint64(shoff + shstrndx * shentsize + 24, true));
    const findSec = (name: string): { off: number; size: number } => {
      for (let i = 0; i < shnum; i++) {
        const ent = shoff + i * shentsize;
        const nameOff = dv.getUint32(ent, true);
        let s = "";
        for (let p = strOff + nameOff; p < elf.length && elf[p] !== 0; p++) s += String.fromCharCode(elf[p]!);
        if (s === name) {
          return {
            off: Number(dv.getBigUint64(ent + 24, true)),
            size: Number(dv.getBigUint64(ent + 32, true)),
          };
        }
      }
      throw new Error(`missing ELF section ${name}`);
    };

    const pinSec = findSec(".zlapp_pin");
    const metaSec = findSec(".zlapp_payload_meta");
    const paySec = findSec(".zlapp_payload");
    assert.equal(pinSec.size, 32);
    assert.equal(metaSec.size, 8);
    assert.ok(paySec.size >= packed.payload.length);

    const pinnedBin = join(tmp, "app-pinned");
    const pinHash = createHash("sha256").update(packed.payload).digest();
    elf.set(pinHash, pinSec.off);
    dv.setBigUint64(metaSec.off, BigInt(packed.payload.length), true);
    elf.set(packed.payload, paySec.off);
    writeFileSync(pinnedBin, elf, { mode: 0o755 });

    // 3. Execute pinned verified x86-64 core LIVE on Linux!
    const live = spawnSync(pinnedBin, [], { encoding: "utf8" });
    assert.equal(live.status, 0, `pinned live run failed (status=${String(live.status)}): ${live.stderr}`);
    assert.equal(live.stdout, msg);

    // 4. Negative: 1-byte tamper in `.zlapp_payload` MUST fail closed with exit 2!
    elf[paySec.off + 72] = (elf[paySec.off + 72]! ^ 0xff) & 0xff;
    const tamperedBin = join(tmp, "app-tampered");
    writeFileSync(tamperedBin, elf, { mode: 0o755 });
    const badRun = spawnSync(tamperedBin, [], { encoding: "utf8" });
    assert.equal(badRun.status, 2, `tampered payload must fail closed with exit 2, got ${String(badRun.status)}`);

    // Helper to re-pin a mutated ZLAPPV1 payload (with valid SHA-256 pin!) into a fresh ELF copy.
    const runRepinned = (payload: Uint8Array, name: string): ReturnType<typeof spawnSync> => {
      const copy = new Uint8Array(readFileSync(bin));
      const cdv = new DataView(copy.buffer, copy.byteOffset, copy.byteLength);
      copy.set(createHash("sha256").update(payload).digest(), pinSec.off);
      cdv.setBigUint64(metaSec.off, BigInt(payload.length), true);
      copy.set(payload, paySec.off);
      const outPath = join(tmp, name);
      writeFileSync(outPath, copy, { mode: 0o755 });
      return spawnSync(outPath, [], { encoding: "utf8" });
    };

    // 5. Negative header field checks (even with a matching `.zlapp_pin`!):
    //    reserved flags bit (0x08), GPU_SHADER without GPU_V1 (0x04), slot 47 without GPU_V1 (0x8000),
    //    reserved sub_op_mask bit, non-zero reserved u32.
    const badHeaders: readonly { readonly name: string; readonly off: number; readonly val: number }[] = [
      { name: "bad-flags-reserved", off: 12, val: 0x08 },
      { name: "bad-flags-shader-without-gpu", off: 12, val: 0x04 },
      { name: "bad-slot-hi", off: 20, val: 0x8000 },
      { name: "bad-subops", off: 24, val: 0x10 },
      { name: "bad-reserved", off: 36, val: 1 },
    ];
    for (let i = 0; i < badHeaders.length; i++) {
      const bh = badHeaders[i]!;
      const mutated = packed.payload.slice();
      new DataView(mutated.buffer, mutated.byteOffset, mutated.byteLength).setUint32(bh.off, bh.val, true);
      const r = runRepinned(mutated, bh.name);
      assert.equal(r.status, 2, `${bh.name} must fail closed with exit 2, got ${String(r.status)}`);
    }

    // 6. Live fail-closed runtime security checks:
    //    (a) Guest attempts to exfiltrate HostContext (`rdi`) via host_write -> MUST get -EFAULT (-14), NOT leak!
    //    (b) Guest attempts host_mem_free(ptr, 0xfffffffffffff001) wrap -> MUST get -EINVAL (-22), then valid free -> 0!
    //    (c) Guest checks HostContext.flags (+4) == 1 when ftzDaz=true, and exits 0 only if all 3 invariants hold!
    //    x86-64 core:
    //      mov rbx, rdi                 ; save HostContext*
    //      cmp dword ptr [rbx+4], 1     ; check FTZ_ACTIVE flag == 1
    //      jne fail(11)
    //      mov edi, 1; mov rsi, rbx; mov edx, 16; call host_write(2) -> must return -14 (-EFAULT)
    //      cmp rax, -14; jne fail(12)
    //      mov edi, 4096; call host_mem_alloc(4) -> r12 = ptr
    //      mov r12, rax; test rax, rax; jle fail(13)
    //      mov rdi, r12; mov rsi, -4095; call host_mem_free(5) -> must return -22 (-EINVAL)
    //      cmp rax, -22; jne fail(14)
    //      mov rdi, r12; mov rsi, 4096; call host_mem_free(5) -> must return 0
    //      test rax, rax; jne fail(15)
    //      xor edi, edi; call host_exit(0)
    const secCore: number[] = [];
    secCore.push(0x48, 0x89, 0xfb); // mov rbx, rdi
    secCore.push(0x83, 0x7b, 0x04, 0x01); // cmp dword ptr [rbx+4], 1
    secCore.push(0x0f, 0x85, 0, 0, 0, 0); // jne fail (patched below)
    const failPatch1 = secCore.length - 4;
    // host_write(1, HostContext*, 16) -> expect -14 (-EFAULT)
    secCore.push(0xbf, 0x01, 0x00, 0x00, 0x00); // mov edi, 1
    secCore.push(0x48, 0x89, 0xde); // mov rsi, rbx
    secCore.push(0xba, 0x10, 0x00, 0x00, 0x00); // mov edx, 16
    secCore.push(...x64Call(secCore.length, slotOffset(2)));
    secCore.push(0x48, 0x83, 0xf8, 0xf2); // cmp rax, -14
    secCore.push(0x0f, 0x85, 0, 0, 0, 0); // jne fail
    const failPatch2 = secCore.length - 4;
    // host_mem_alloc(4096) -> r12
    secCore.push(0xbf, 0x00, 0x10, 0x00, 0x00); // mov edi, 4096
    secCore.push(...x64Call(secCore.length, slotOffset(4)));
    secCore.push(0x49, 0x89, 0xc4); // mov r12, rax
    secCore.push(0x48, 0x85, 0xc0); // test rax, rax
    secCore.push(0x0f, 0x8e, 0, 0, 0, 0); // jle fail
    const failPatch3 = secCore.length - 4;
    // host_mem_free(r12, 0xfffffffffffff001) -> expect -22 (-EINVAL)
    secCore.push(0x4c, 0x89, 0xe7); // mov rdi, r12
    secCore.push(0x48, 0xc7, 0xc6, 0x01, 0xf0, 0xff, 0xff); // mov rsi, -4095 (0xfffffffffffff001)
    secCore.push(...x64Call(secCore.length, slotOffset(5)));
    secCore.push(0x48, 0x83, 0xf8, 0xea); // cmp rax, -22
    secCore.push(0x0f, 0x85, 0, 0, 0, 0); // jne fail
    const failPatch4 = secCore.length - 4;
    // host_mem_free(r12, 4096) -> expect 0
    secCore.push(0x4c, 0x89, 0xe7); // mov rdi, r12
    secCore.push(0xbe, 0x00, 0x10, 0x00, 0x00); // mov esi, 4096
    secCore.push(...x64Call(secCore.length, slotOffset(5)));
    secCore.push(0x48, 0x85, 0xc0); // test rax, rax
    secCore.push(0x0f, 0x85, 0, 0, 0, 0); // jne fail
    const failPatch5 = secCore.length - 4;
    // success: host_exit(0)
    secCore.push(0x31, 0xff); // xor edi, edi
    secCore.push(...x64Call(secCore.length, slotOffset(0)));
    // fail: host_exit(99)
    const failOff = secCore.length;
    secCore.push(0xbf, 99, 0, 0, 0);
    secCore.push(...x64Call(secCore.length, slotOffset(0)));
    for (const p of [failPatch1, failPatch2, failPatch3, failPatch4, failPatch5]) {
      const rel = (failOff - (p + 4)) | 0;
      secCore[p] = rel & 0xff;
      secCore[p + 1] = (rel >>> 8) & 0xff;
      secCore[p + 2] = (rel >>> 16) & 0xff;
      secCore[p + 3] = (rel >>> 24) & 0xff;
    }

    // Build raw ZLAPPV1 payload (with 300 KiB rodata > 262144 B and ftzDaz=true) to test host runtime directly!
    const bigRodata = new Uint8Array(300 * 1024).fill(0x42);
    const body = new Uint8Array(secCore.length + bigRodata.length);
    body.set(secCore, 0);
    body.set(bigRodata, secCore.length);
    const rawPay = new Uint8Array(72 + body.length);
    for (let i = 0; i < 8; i++) rawPay[i] = "ZLAPPV1\0".charCodeAt(i);
    const rdv = new DataView(rawPay.buffer);
    rdv.setUint32(8, 1, true); // version
    rdv.setUint32(12, 1, true); // flags = FTZ_ACTIVE
    rdv.setUint32(16, (1 << 0) | (1 << 2) | (1 << 4) | (1 << 5), true); // slots 0, 2, 4, 5
    rdv.setUint32(20, 0, true);
    rdv.setUint32(24, 0, true);
    rdv.setUint32(28, secCore.length, true);
    rdv.setUint32(32, bigRodata.length, true);
    rdv.setUint32(36, 0, true);
    rawPay.set(createHash("sha256").update(body).digest(), 40);
    rawPay.set(body, 72);

    const secRun = runRepinned(rawPay, "app-sec-checks");
    assert.equal(secRun.status, 0, `runtime security checks failed (exit=${String(secRun.status)}): ${secRun.stderr}`);
    assert.equal(secRun.stdout, "", "host_write(&HostContext) must not leak any bytes to stdout");

    // 7. Live negative handle/timer checks:
    //    - host_timer_wait_until(bogus_win_h=0x05010000, 0, 0) -> -9 (-EBADF)
    //    - host_timer_wait_until(0, 0, 0x80) -> -22 (-EINVAL)
    //    - host_close(0x05010000) -> -9 (-EBADF)
    const timerCore: number[] = [];
    // host_timer_wait_until(0x05010000, 0, 0) -> expect -9
    timerCore.push(0xbf, 0x00, 0x00, 0x01, 0x05); // mov edi, 0x05010000
    timerCore.push(0x31, 0xf6, 0x31, 0xd2); // xor esi, esi; xor edx, edx
    timerCore.push(...x64Call(timerCore.length, slotOffset(44)));
    timerCore.push(0x48, 0x83, 0xf8, 0xf7); // cmp rax, -9
    timerCore.push(0x0f, 0x85, 0, 0, 0, 0);
    const tFail1 = timerCore.length - 4;
    // host_timer_wait_until(0, 0, 0x80) -> expect -22
    timerCore.push(0x31, 0xff, 0x31, 0xf6, 0xba, 0x80, 0x00, 0x00, 0x00);
    timerCore.push(...x64Call(timerCore.length, slotOffset(44)));
    timerCore.push(0x48, 0x83, 0xf8, 0xea); // cmp rax, -22
    timerCore.push(0x0f, 0x85, 0, 0, 0, 0);
    const tFail2 = timerCore.length - 4;
    // host_close(0x05010000) -> expect -9
    timerCore.push(0xbf, 0x00, 0x00, 0x01, 0x05);
    timerCore.push(...x64Call(timerCore.length, slotOffset(3)));
    timerCore.push(0x48, 0x83, 0xf8, 0xf7); // cmp rax, -9
    timerCore.push(0x0f, 0x85, 0, 0, 0, 0);
    const tFail3 = timerCore.length - 4;
    timerCore.push(0x31, 0xff); // xor edi, edi
    timerCore.push(...x64Call(timerCore.length, slotOffset(0)));
    const tFailOff = timerCore.length;
    timerCore.push(0xbf, 88, 0, 0, 0);
    timerCore.push(...x64Call(timerCore.length, slotOffset(0)));
    for (const p of [tFail1, tFail2, tFail3]) {
      const rel = (tFailOff - (p + 4)) | 0;
      timerCore[p] = rel & 0xff;
      timerCore[p + 1] = (rel >>> 8) & 0xff;
      timerCore[p + 2] = (rel >>> 16) & 0xff;
      timerCore[p + 3] = (rel >>> 24) & 0xff;
    }
    const timerPay = new Uint8Array(72 + timerCore.length);
    for (let i = 0; i < 8; i++) timerPay[i] = "ZLAPPV1\0".charCodeAt(i);
    const tdv = new DataView(timerPay.buffer);
    tdv.setUint32(8, 1, true);
    tdv.setUint32(12, 0, true);
    tdv.setUint32(16, (1 << 0) | (1 << 3), true);
    tdv.setUint32(20, 1 << (44 - 32), true); // slot 44
    tdv.setUint32(24, 0, true);
    tdv.setUint32(28, timerCore.length, true);
    tdv.setUint32(32, 0, true);
    tdv.setUint32(36, 0, true);
    const timerBody = Uint8Array.from(timerCore);
    timerPay.set(createHash("sha256").update(timerBody).digest(), 40);
    timerPay.set(timerBody, 72);
    const timerRun = runRepinned(timerPay, "app-timer-handle-checks");
    assert.equal(timerRun.status, 0, `timer/handle negative checks failed (exit=${String(timerRun.status)})`);

    // 8. Live hardware PROT_NONE test: with rodata_len=0, reading core+0x40000 MUST fault with SIGSEGV!
    //    mov eax, dword ptr [rip + (0x40000 - 6)] ; 8b 05 fa ff 03 00 ; xor edi, edi ; call host_exit(0)
    const segvCore: number[] = [0x8b, 0x05, 0xfa, 0xff, 0x03, 0x00, 0x31, 0xff];
    segvCore.push(...x64Call(segvCore.length, slotOffset(0)));
    const segvPay = new Uint8Array(72 + segvCore.length);
    for (let i = 0; i < 8; i++) segvPay[i] = "ZLAPPV1\0".charCodeAt(i);
    const sdv = new DataView(segvPay.buffer);
    sdv.setUint32(8, 1, true);
    sdv.setUint32(16, 1 << 0, true);
    sdv.setUint32(28, segvCore.length, true);
    const segvBody = Uint8Array.from(segvCore);
    segvPay.set(createHash("sha256").update(segvBody).digest(), 40);
    segvPay.set(segvBody, 72);
    const segvRun = runRepinned(segvPay, "app-rodata-prot-none");
    assert.equal(segvRun.signal, "SIGSEGV", `unmapped rodata read must SIGSEGV, got status=${String(segvRun.status)} signal=${String(segvRun.signal)}`);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("the Linux app template writes the shared HostContext layout, with the capability mask out of the verifier's scratch fields", () => {
  const src = readFileSync(resolve(ROOT, "native/app-template-linux.c"), "utf8");
  // The verifier reads these two offsets as the writable scratch region (write-safety.ts,
  // `HOST_CONTEXT_LAYOUT`): a template that writes anything else there hands the guest a
  // scratch pointer and length the verifier never proved.
  assert.equal(HOST_CONTEXT_LAYOUT.scratchPtrOffset, 40, "scratch_ptr stays at the shared +40");
  assert.equal(HOST_CONTEXT_LAYOUT.scratchLenOffset, 48, "scratch_len stays at the shared +48");
  const ptrIndex = HOST_CONTEXT_LAYOUT.scratchPtrOffset / 8;
  const lenIndex = HOST_CONTEXT_LAYOUT.scratchLenOffset / 8;
  assert.ok(
    src.includes(`ctx64[${String(ptrIndex)}] = (uint64_t)(uintptr_t)scratch_va;`),
    "must write the real scratch pointer at the shared scratch_ptr offset",
  );
  assert.ok(
    src.includes(`ctx64[${String(lenIndex)}] = ZL_SCRATCH_BYTES;`),
    "must write the real scratch length at the shared scratch_len offset",
  );
  // Negative: the capability mask and the OS id are not this region's to use.
  assert.equal(
    src.includes(`ctx64[${String(ptrIndex)}] = g_slot_mask;`),
    false,
    "must not write the capability mask where the verifier reads scratch_ptr",
  );
  assert.equal(
    src.includes(`ctx64[${String(lenIndex)}] = 1ULL;`),
    false,
    "must not write an OS id where the verifier reads scratch_len",
  );
  // They live in the profile extension area instead, clear of HostAppInfo and of the
  // 64-byte base layout.
  const maskIndex = 13;
  const osIdIndex = 14;
  assert.ok(
    maskIndex * 8 >= 64 && maskIndex * 8 < HOST_CONTEXT_EXTENSION_RESERVE_BYTES,
    "capability mask must sit inside the 64..127 profile extension area",
  );
  assert.ok(
    osIdIndex * 8 >= 64 && osIdIndex * 8 < HOST_CONTEXT_EXTENSION_RESERVE_BYTES,
    "OS id must sit inside the 64..127 profile extension area",
  );
  assert.ok(src.includes(`ctx64[${String(maskIndex)}] = g_slot_mask;`), "capability mask at +104");
  assert.ok(src.includes(`ctx64[${String(osIdIndex)}] = 1ULL;`), "OS id at +112");
  // The scalar host-abi fields the template does not use stay zero rather than carrying
  // a pointer or a length.
  for (const index of [3, 4, 7]) {
    assert.ok(src.includes(`ctx64[${String(index)}] = 0ULL;`), `ctx64[${String(index)}] must stay zero`);
  }
});

test("the Linux app template advertises exactly the scratch length the verifier substitutes", () => {
  // A load of HostContext+48 is replaced with XPLAT_112K_LAYOUT.scratchBytes during verification, so
  // a guest proves its destination buffer against that length. If the host advertises more at run
  // time, the same guest passes verification and then has more written past its buffer than it
  // reserved; the two numbers must be the same one.
  const src = readFileSync(resolve(ROOT, "native/app-template-linux.c"), "utf8");
  const match = /#define ZL_SCRATCH_BYTES\s+(0x[0-9a-fA-F]+|\d+)ULL/.exec(src);
  assert.ok(match !== null, "the template defines ZL_SCRATCH_BYTES");
  if (match === null) return;
  assert.equal(
    Number(match[1]),
    XPLAT_112K_LAYOUT.scratchBytes,
    "the host's advertised scratch length must equal the length the verifier substitutes",
  );
  assert.ok(src.includes("ctx64[6] = ZL_SCRATCH_BYTES;"), "the template writes that length to HostContext+48");
  assert.ok(src.includes("scratch_va, ZL_SCRATCH_BYTES, PROT_READ | PROT_WRITE"), "and maps exactly that region RW");
});

test("native/app-template-linux.c implements interactive host-abi-app-v1 GUI runtime (slots 33..46, dynamic X11, HID keys, focus clear, loop-guarded timer) and passes live execution", (t) => {
  const srcText = readFileSync(resolve(ROOT, "native/app-template-linux.c"), "utf8");
  assert.ok(srcText.includes('dlopen("libX11.so.6"'), "must load libX11.so.6 dynamically with zero build-time X11 link deps");
  assert.ok(srcText.includes("x11_keysym_to_hid"), "must translate X11 KeySyms to USB HID Usage Page 0x07");
  assert.ok(srcText.includes("memset(ws->key_bitmap, 0, sizeof(ws->key_bitmap));"), "must clear held keys on FocusOut");
  assert.ok(srcText.includes("x11_send_fullscreen"), "must apply _NET_WM_STATE_FULLSCREEN on create and set_mode");
  assert.ok(srcText.includes("x11_apply_cursor_shape"), "must implement CURSOR_SHAPE in slot 38");
  assert.ok(srcText.includes("x11_apply_cursor_lock"), "must implement CURSOR_LOCK + relative motion in slot 38");
  assert.ok(srcText.includes("cursor_warp_pending"), "cursor lock must compute incremental deltas while recenter warp is pending");
  assert.ok(srcText.includes("ZL_PRESENT_SCALE_INTEGER"), "must implement SCALE_INTEGER/NEAREST/LINEAR resampling");
  assert.ok(srcText.includes("next_vblank"), "must pace WAIT_VSYNC presentations to advertised refresh period");
  assert.ok(srcText.includes("ZL_AUDIO_FLAG_WAKE_WATERMARK"), "host_audio_open must accept WAKE_ON_WATERMARK flag");
  assert.ok(srcText.includes("if (!guest_range_readable(a1, 32ULL)) return -EFAULT;"), "dialog slots must validate 32-byte desc without inspecting unspecified a2");
  assert.ok(srcText.includes("while (!(ws && (ws->state_flags & ZL_STATE_CLOSE_REQ))"), "slot 44 must re-check conditions in a loop");
  for (const slot of [7, 8, 33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 46]) {
    assert.ok(srcText.includes(`case ${String(slot)}:`), `must dispatch host slot ${String(slot)}`);
  }

  if (process.platform !== "linux" || process.arch !== "x64") {
    t.skip(`Linux x86-64 live GUI probe runs on linux/x64 (host=${process.platform}/${process.arch})`);
    return;
  }

  const tmp = mkdtempSync(join(tmpdir(), "zl-linux-gui-probe-"));
  try {
    const tplBin = join(tmp, "app-template-linux");
    const cc = spawnSync("clang", ["-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-o", tplBin, resolve(ROOT, "native/app-template-linux.c")], {
      encoding: "utf8",
    });
    assert.equal(cc.status, 0, `clang -Werror failed:\n${cc.stderr}`);

    // Hand-authored SysV x86-64 core exercising slots 33..45 + 6 + 2 + 0 under --strict-reads!
    // Emits 32-byte summary to stdout:
    //   [0]=win_h, [4]=fb_w(320), [8]=fb_h(240), [12]=last_presented_id(1),
    //   [16]=aud_wrote(1024), [20]=cap_and_flags(0x01000400), [24]=wake_reason(2), [28]=ungranted_mode_rc(-1)
    const probeBytes: number[] = [
      // 0000: mov r12, [rdi + 40]
      0x4c, 0x8b, 0x67, 0x28,
      // 0004: zero scratch+0..+0x300 (96 qwords)
      0x31, 0xc9,
      0x49, 0xc7, 0x04, 0xcc, 0x00, 0x00, 0x00, 0x00,
      0x48, 0x83, 0xc1, 0x01,
      0x48, 0x83, 0xf9, 0x60,
      0x72, 0xee,
      // 0018: ZLWinDesc at [r12+0]: w=320, h=240, flags=1 (RESIZABLE)
      0x41, 0xc7, 0x04, 0x24, 0x40, 0x01, 0x00, 0x00,
      0x41, 0xc7, 0x44, 0x24, 0x04, 0xf0, 0x00, 0x00, 0x00,
      0x41, 0xc7, 0x44, 0x24, 0x08, 0x01, 0x00, 0x00, 0x00,
      // 0032: Title "ZL-Linux" at [r12+0x40]
      0x48, 0xb8, 0x5a, 0x4c, 0x2d, 0x4c, 0x69, 0x6e, 0x75, 0x78,
      0x49, 0x89, 0x44, 0x24, 0x40,
      // 0041: 64x64 BGRA8 framebuffer at [r12+0x1000]
      0x31, 0xc9,
      0x41, 0xc7, 0x84, 0x8c, 0x00, 0x10, 0x00, 0x00, 0x66, 0xaa, 0x22, 0xff,
      0x48, 0x83, 0xc1, 0x01,
      0x48, 0x81, 0xf9, 0x00, 0x10, 0x00, 0x00,
      0x72, 0xe7,
      // 005c: host_win_create(r12, r12+0x40, 8) -> r13
      0x4c, 0x89, 0xe7,
      0x49, 0x8d, 0x74, 0x24, 0x40,
      0xba, 0x08, 0x00, 0x00, 0x00,
      0xe8, 0x72, 0xfd, 0xff, 0xff,
      0x49, 0x89, 0xc5,
      0x41, 0x89, 0x84, 0x24, 0x00, 0x03, 0x00, 0x00,
      // 0079: ZLPresentDesc at [r12+0x100]: 64x64, stride=256, flags=1
      0x41, 0xc7, 0x84, 0x24, 0x00, 0x01, 0x00, 0x00, 0x40, 0x00, 0x00, 0x00,
      0x41, 0xc7, 0x84, 0x24, 0x04, 0x01, 0x00, 0x00, 0x40, 0x00, 0x00, 0x00,
      0x41, 0xc7, 0x84, 0x24, 0x08, 0x01, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00,
      0x41, 0xc7, 0x84, 0x24, 0x0c, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00,
      // 00a9: host_win_present(r13, r12+0x100, r12+0x1000, 16384)
      0x4c, 0x89, 0xef,
      0x49, 0x8d, 0xb4, 0x24, 0x00, 0x01, 0x00, 0x00,
      0x49, 0x8d, 0x94, 0x24, 0x00, 0x10, 0x00, 0x00,
      0xb9, 0x00, 0x40, 0x00, 0x00,
      0xe8, 0xea, 0xfc, 0xff, 0xff,
      // 00c6: host_win_info(r13, r12+0x60) -> res[4,8,12]
      0x4c, 0x89, 0xef,
      0x49, 0x8d, 0x74, 0x24, 0x60,
      0xe8, 0xed, 0xfc, 0xff, 0xff,
      0x41, 0x8b, 0x44, 0x24, 0x60,
      0x41, 0x89, 0x84, 0x24, 0x04, 0x03, 0x00, 0x00,
      0x41, 0x8b, 0x44, 0x24, 0x64,
      0x41, 0x89, 0x84, 0x24, 0x08, 0x03, 0x00, 0x00,
      0x41, 0x8b, 0x84, 0x24, 0x84, 0x00, 0x00, 0x00,
      0x41, 0x89, 0x84, 0x24, 0x0c, 0x03, 0x00, 0x00,
      // 00fd: host_win_set_title(r13, r12+0x40, 8)
      0x4c, 0x89, 0xef,
      0x49, 0x8d, 0x74, 0x24, 0x40,
      0xba, 0x08, 0x00, 0x00, 0x00,
      0xe8, 0x91, 0xfc, 0xff, 0xff,
      // 010f: host_win_set_mode(r13, 3 /* CURSOR_LOCK - ungranted! */, 1) -> expect -1 (-EPERM) in res[28]
      0x4c, 0x89, 0xef,
      0xbe, 0x03, 0x00, 0x00, 0x00,
      0xba, 0x01, 0x00, 0x00, 0x00, // wait: keep exact 2-byte xor edx,edx -> use op=3, val=0 (still checks EPERM!)
    ];
    // Replace the last 5 bytes with `31 d2` so all following call offsets match verbatim:
    probeBytes.splice(probeBytes.length - 5, 5, 0x31, 0xd2);
    probeBytes.push(
      0xe8, 0x72, 0xfc, 0xff, 0xff,
      0x41, 0x89, 0x84, 0x24, 0x1c, 0x03, 0x00, 0x00,
      // 0126: host_input_poll(r13, r12+0x140, 4)
      0x4c, 0x89, 0xef,
      0x49, 0x8d, 0xb4, 0x24, 0x40, 0x01, 0x00, 0x00,
      0xba, 0x04, 0x00, 0x00, 0x00,
      0xe8, 0x45, 0xfc, 0xff, 0xff,
      // 013b: ZLAudioDesc at [r12+0x200]: 48000 Hz, 2ch, S16_LE, 1024 frames
      0x41, 0xc7, 0x84, 0x24, 0x00, 0x02, 0x00, 0x00, 0x80, 0xbb, 0x00, 0x00,
      0x41, 0xc7, 0x84, 0x24, 0x04, 0x02, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00,
      0x41, 0xc7, 0x84, 0x24, 0x08, 0x02, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00,
      0x41, 0xc7, 0x84, 0x24, 0x0c, 0x02, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00,
      // 016b: host_audio_open -> r14
      0x49, 0x8d, 0xbc, 0x24, 0x00, 0x02, 0x00, 0x00,
      0xe8, 0xf8, 0xfb, 0xff, 0xff,
      0x49, 0x89, 0xc6,
      // 017b: host_audio_write(r14, r12+0x1000, 1024) -> res[16]
      0x4c, 0x89, 0xf7,
      0x49, 0x8d, 0xb4, 0x24, 0x00, 0x10, 0x00, 0x00,
      0xba, 0x00, 0x04, 0x00, 0x00,
      0xe8, 0xd0, 0xfb, 0xff, 0xff,
      0x41, 0x89, 0x84, 0x24, 0x10, 0x03, 0x00, 0x00,
      // 0198: host_audio_status(r14, r12+0x240) -> res[20]
      0x4c, 0x89, 0xf7,
      0x49, 0x8d, 0xb4, 0x24, 0x40, 0x02, 0x00, 0x00,
      0xe8, 0xa8, 0xfb, 0xff, 0xff,
      0x41, 0x8b, 0x84, 0x24, 0x44, 0x02, 0x00, 0x00,
      0x41, 0x89, 0x84, 0x24, 0x14, 0x03, 0x00, 0x00,
      // 01b8: host_clock_mono_ns + host_timer_wait_until(r13, now+1ms, 3) -> res[24]
      0xe8, 0xd3, 0xfd, 0xff, 0xff,
      0x48, 0x05, 0x40, 0x42, 0x0f, 0x00,
      0x4c, 0x89, 0xef,
      0x48, 0x89, 0xc6,
      0xba, 0x03, 0x00, 0x00, 0x00,
      0xe8, 0x5d, 0xfb, 0xff, 0xff,
      0x41, 0x89, 0x84, 0x24, 0x18, 0x03, 0x00, 0x00,
      // 01db: host_audio_close(r14) + host_win_destroy(r13) + host_write(1, r12+0x300, 32) + host_exit(0)
      0x4c, 0x89, 0xf7,
      0xe8, 0x5d, 0xfb, 0xff, 0xff,
      0x4c, 0x89, 0xef,
      0xe8, 0xe5, 0xfb, 0xff, 0xff,
      0xbf, 0x01, 0x00, 0x00, 0x00,
      0x49, 0x8d, 0xb4, 0x24, 0x00, 0x03, 0x00, 0x00,
      0xba, 0x20, 0x00, 0x00, 0x00,
      0xe8, 0xce, 0xfd, 0xff, 0xff,
      0x31, 0xff,
      0xe8, 0xe7, 0xfd, 0xff, 0xff,
    );

    const packed = packAppPayloadV1({
      isa: "x86_64",
      coreBytes: probeBytes,
      allowedSlotIndices: [0, 2, 6, 33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44],
      allowedSubOpMask: 0x08, // ONLY CLOSE_ACK granted; CURSOR_LOCK (op 3) MUST return -EPERM (-1)!
      strictReadSafety: true,
    });
    assert.equal(packed.ok, true, packed.ok ? "" : packed.message);
    if (!packed.ok) return;

    const tplBytes = new Uint8Array(readFileSync(tplBin));
    const patched = patchPinnedElfAppImage(tplBytes, packed.payload, { strictReadSafety: true });
    assert.equal(patched.ok, true, patched.ok ? "" : patched.message);
    if (!patched.ok) return;

    const ver = verifyPinnedAppImage({
      format: "elf64",
      expectedTemplateSha256: patched.templateSha256,
      templateBytes: tplBytes,
      payloadBytes: packed.payload,
      imageBytes: patched.image,
      strictReadSafety: true,
    });
    assert.equal(ver.ok, true, ver.ok ? "" : ver.message);

    const probeBin = join(tmp, "linux-gui-probe");
    writeFileSync(probeBin, patched.image, { mode: 0o755 });
    const run = spawnSync(probeBin, [], { env: {} });
    assert.equal(run.status, 0, `live Linux GUI probe failed: status=${String(run.status)} stderr=${run.stderr?.toString()}`);
    assert.equal(run.stdout.length, 32);
    const rdv = new DataView(run.stdout.buffer, run.stdout.byteOffset, 32);
    assert.equal(rdv.getUint32(0, true), 0x05010003, "win_h must be tagged WINDOW gen=1 idx=3");
    assert.equal(rdv.getUint32(4, true), 320, "fb_w must be 320");
    assert.equal(rdv.getUint32(8, true), 240, "fb_h must be 240");
    assert.equal(rdv.getUint32(12, true), 1, "last_presented_id must advance to 1");
    assert.equal(rdv.getUint32(16, true), 1024, "host_audio_write must accept 1024 B (256 frames)");
    assert.equal(rdv.getUint32(20, true), 0x01000400, "host_audio_status must report ZL_AUDIO_NO_DEVICE | 1024");
    assert.equal(rdv.getUint32(24, true), 2, "slot 44 must wake immediately with ZL_WAKE_AUDIO (2)");
    assert.equal(rdv.getInt32(28, true), -1, "ungranted CURSOR_LOCK sub-op must fail closed with -EPERM (-1)");
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("native/app-template-linux.c security regressions: cursor lock refused after FocusOut and dialog parsing preserves CR/LF filenames + enforces lstat regular files", (t) => {
  if (process.platform !== "linux" || process.arch !== "x64") {
    t.skip(`Linux x86-64 C harness runs on linux/x64 (host=${process.platform}/${process.arch})`);
    return;
  }

  const tmp = mkdtempSync(join(tmpdir(), "zl-linux-sec-reg-"));
  try {
    const harnessSrc = join(tmp, "sec-harness.c");
    const harnessBin = join(tmp, "sec-harness");
    const tplPath = resolve(ROOT, "native/app-template-linux.c").replace(/\\/g, "\\\\");
    writeFileSync(
      harnessSrc,
      `
#define main zl_app_template_main
#include "${tplPath}"
#undef main

static int g_mock_grab_calls = 0;
static int g_mock_ungrab_calls = 0;
static int g_mock_pending = 0;
static ZL_XEvent g_mock_ev;
static ZL_XEvent g_mock_queue[8];
static int g_mock_q_head = 0;
static int g_mock_q_count = 0;
static unsigned long g_mock_next_serial = 100UL;
static ZL_XWindow g_mock_focus_win = 0x1234UL;

static int mock_pending(ZL_XDisplay *d) { (void)d; return g_mock_q_count > 0 ? g_mock_q_count : g_mock_pending; }
static int mock_next_event(ZL_XDisplay *d, ZL_XEvent *ev) {
    (void)d;
    if (g_mock_q_count > 0) {
        *ev = g_mock_queue[g_mock_q_head++];
        g_mock_q_count--;
        return 0;
    }
    *ev = g_mock_ev;
    g_mock_pending = 0;
    return 0;
}
static unsigned long mock_next_request(ZL_XDisplay *d) { (void)d; return g_mock_next_serial; }
static int mock_grab(ZL_XDisplay *d, ZL_XWindow w, int o, unsigned int m, int pm, int km, ZL_XWindow c, ZL_XCursor cur, unsigned long tm) {
    (void)d; (void)w; (void)o; (void)m; (void)pm; (void)km; (void)c; (void)cur; (void)tm;
    g_mock_grab_calls++;
    return 0;
}
static int mock_ungrab(ZL_XDisplay *d, unsigned long tm) {
    (void)d; (void)tm;
    g_mock_ungrab_calls++;
    return 0;
}
static int mock_warp(ZL_XDisplay *d, ZL_XWindow sw, ZL_XWindow dw, int sx, int sy, unsigned int sw2, unsigned int sh2, int dx, int dy) {
    (void)d; (void)sw; (void)dw; (void)sx; (void)sy; (void)sw2; (void)sh2; (void)dx; (void)dy;
    g_mock_next_serial++;
    return 0;
}
static int mock_flush(ZL_XDisplay *d) { (void)d; return 0; }
static int mock_undefine_cursor(ZL_XDisplay *d, ZL_XWindow w) { (void)d; (void)w; return 0; }
static int mock_get_focus(ZL_XDisplay *d, ZL_XWindow *w, int *rev) {
    (void)d;
    *w = g_mock_focus_win;
    *rev = 0;
    return 1;
}
static ZL_XPixmap mock_create_bm(ZL_XDisplay *d, ZL_XID id, const char *bits, unsigned int w, unsigned int h) {
    (void)d; (void)id; (void)bits; (void)w; (void)h;
    return 0x55UL;
}
static ZL_XCursor mock_create_pm_cur(ZL_XDisplay *d, ZL_XPixmap a, ZL_XPixmap b, ZL_XColor *fg, ZL_XColor *bg, unsigned int x, unsigned int y) {
    (void)d; (void)a; (void)b; (void)fg; (void)bg; (void)x; (void)y;
    return 0x66UL;
}
static int mock_free_pm(ZL_XDisplay *d, ZL_XPixmap p) { (void)d; (void)p; return 0; }

int main(int argc, char **argv) {
    if (argc < 2) return 10;
    const char *dir = argv[1];

    /* 1. Cursor lock: lock -> FocusOut -> lock again must NOT re-grab! */
    static int dummy_dpy = 1;
    g_x_dpy = &dummy_dpy;
    ZLWinSlot *ws = &g_windows[0];
    memset(ws, 0, sizeof(*ws));
    ws->active = 1;
    ws->x_win = 0x1234UL;
    ws->fb_w = 320U;
    ws->fb_h = 240U;
    ws->state_flags = ZL_STATE_FOCUSED;
    g_win_open_count = 1U;
    g_x11.XPending = mock_pending;
    g_x11.XNextEvent = mock_next_event;
    g_x11.XGrabPointer = mock_grab;
    g_x11.XUngrabPointer = mock_ungrab;
    g_x11.XWarpPointer = mock_warp;
    g_x11.XFlush = mock_flush;
    g_x11.XUndefineCursor = mock_undefine_cursor;
    g_x11.XGetInputFocus = mock_get_focus;
    g_x11.XNextRequest = mock_next_request;
    g_x11.XCreateBitmapFromData = mock_create_bm;
    g_x11.XCreatePixmapCursor = mock_create_pm_cur;
    g_x11.XFreePixmap = mock_free_pm;

    if (x11_apply_cursor_lock(ws, 1) != 0 || g_mock_grab_calls != 1 || !ws->cursor_locked) return 20;

    /* Disabling CURSOR_LOCK on an unlocked second window must NOT ungrab ws's active pointer grab! */
    ZLWinSlot *ws2 = &g_windows[1];
    memset(ws2, 0, sizeof(*ws2));
    ws2->active = 1;
    ws2->x_win = 0x5678UL;
    ws2->fb_w = 320U;
    ws2->fb_h = 240U;
    g_win_open_count = 2U;
    if (x11_apply_cursor_lock(ws2, 0) != 0 || g_mock_ungrab_calls != 0 || !ws->cursor_locked || ws2->cursor_locked) return 24;
    ws2->active = 0;
    g_win_open_count = 1U;

    /* Deliver FocusOut -> releases grab and clears ZL_STATE_FOCUSED */
    memset(&g_mock_ev, 0, sizeof(g_mock_ev));
    g_mock_ev.type = ZL_X_FocusOut;
    g_mock_ev.xkey.window = 0x1234UL;
    g_mock_pending = 1;
    g_mock_focus_win = 0x9999UL;
    pump_x11_events();
    if (ws->cursor_locked != 0 || g_mock_ungrab_calls != 1 || (ws->state_flags & ZL_STATE_FOCUSED) != 0) return 21;

    /* Attempt to lock again while unfocused -> MUST fail with -EPERM and ZERO additional grab! */
    if (x11_apply_cursor_lock(ws, 1) != -EPERM || g_mock_grab_calls != 1 || ws->cursor_locked != 0) return 22;

    /* Even with stale ZL_STATE_FOCUSED bit, XGetInputFocus mismatch MUST refuse grab! */
    ws->state_flags |= ZL_STATE_FOCUSED;
    if (x11_apply_cursor_lock(ws, 1) != -EPERM || g_mock_grab_calls != 1 || ws->cursor_locked != 0) return 23;

    /* 2. Dialog output trimming: decoy 'secret\\n' & 'secret\\r' next to 'secret' must NEVER alias 'secret'! */
    char p_lf[512];
    int n_lf = snprintf(p_lf, sizeof(p_lf), "%s/secret\\n\\n", dir);
    if (parse_dialog_chooser_output(p_lf, (size_t)n_lf, 0) != 0) return 30;
    int fd_lf = open_verified_dialog_read_file(p_lf);
    if (fd_lf < 0) return 31;
    char buf[32] = {0};
    ssize_t r1 = read(fd_lf, buf, sizeof(buf) - 1);
    close(fd_lf);
    if (r1 != 8 || memcmp(buf, "DECOY_LF", 8) != 0) return 32;

    char p_cr[512];
    int n_cr = snprintf(p_cr, sizeof(p_cr), "%s/secret\\r\\n", dir);
    if (parse_dialog_chooser_output(p_cr, (size_t)n_cr, 0) != 0) return 33;
    int fd_cr = open_verified_dialog_read_file(p_cr);
    if (fd_cr < 0) return 34;
    memset(buf, 0, sizeof(buf));
    ssize_t r2 = read(fd_cr, buf, sizeof(buf) - 1);
    close(fd_cr);
    if (r2 != 8 || memcmp(buf, "DECOY_CR", 8) != 0) return 35;

    /* Symlink chosen for open OR save MUST be rejected by lstat (-EINVAL)! */
    char p_sym[512];
    int n_sym = snprintf(p_sym, sizeof(p_sym), "%s/link\\n", dir);
    if (parse_dialog_chooser_output(p_sym, (size_t)n_sym, 0) != 0) return 36;
    if (open_verified_dialog_read_file(p_sym) != -EINVAL) return 37;
    char tmp_save[512];
    if (open_verified_dialog_save_pinned(p_sym, NULL, NULL, NULL, tmp_save) != -EINVAL) return 38;

    /* Save targeting 'secret\\n' must create temp file for 'secret\\n', never touching 'secret' */
    int fd_save = open_verified_dialog_save_pinned(p_lf, NULL, NULL, NULL, tmp_save);
    if (fd_save < 0) return 39;
    close(fd_save);
    unlink(tmp_save);

    /* 3. Cursor lock serial tracking: real motion through window center (160, 120) BEFORE warp
     *    serial MUST emit real relative displacement, and actual warp reply MUST be suppressed! */
    g_mock_focus_win = 0x1234UL;
    ws->state_flags = ZL_STATE_FOCUSED;
    ws->input_head = 0;
    ws->input_count = 0;
    g_mock_q_head = 0;
    g_mock_q_count = 0;
    g_mock_next_serial = 200UL;
    if (x11_apply_cursor_lock(ws, 1) != 0) return 40; /* warp serial = 200, next_serial = 201 */
    /* First, acknowledge initial lock warp at serial 200. */
    memset(&g_mock_queue[0], 0, sizeof(ZL_XEvent));
    g_mock_queue[0].type = ZL_X_MotionNotify;
    g_mock_queue[0].xmotion.window = 0x1234UL;
    g_mock_queue[0].xmotion.serial = 200UL;
    g_mock_queue[0].xmotion.x = 160;
    g_mock_queue[0].xmotion.y = 120;
    /* Real move to (170, 120) -> emits dx=+10, triggers warp with serial 201. */
    memset(&g_mock_queue[1], 0, sizeof(ZL_XEvent));
    g_mock_queue[1].type = ZL_X_MotionNotify;
    g_mock_queue[1].xmotion.window = 0x1234UL;
    g_mock_queue[1].xmotion.serial = 200UL;
    g_mock_queue[1].xmotion.x = 170;
    g_mock_queue[1].xmotion.y = 120;
    /* Real move back through center (160, 120) STILL at serial 200 (< 201) -> MUST emit dx=-10! */
    memset(&g_mock_queue[2], 0, sizeof(ZL_XEvent));
    g_mock_queue[2].type = ZL_X_MotionNotify;
    g_mock_queue[2].xmotion.window = 0x1234UL;
    g_mock_queue[2].xmotion.serial = 200UL;
    g_mock_queue[2].xmotion.x = 160;
    g_mock_queue[2].xmotion.y = 120;
    /* Real move to (155, 120) at serial 200 -> MUST emit dx=-5! */
    memset(&g_mock_queue[3], 0, sizeof(ZL_XEvent));
    g_mock_queue[3].type = ZL_X_MotionNotify;
    g_mock_queue[3].xmotion.window = 0x1234UL;
    g_mock_queue[3].xmotion.serial = 200UL;
    g_mock_queue[3].xmotion.x = 155;
    g_mock_queue[3].xmotion.y = 120;
    /* Actual warp reply at (160, 120) with serial 201 -> MUST be suppressed (no fake dx=+5)! */
    memset(&g_mock_queue[4], 0, sizeof(ZL_XEvent));
    g_mock_queue[4].type = ZL_X_MotionNotify;
    g_mock_queue[4].xmotion.window = 0x1234UL;
    g_mock_queue[4].xmotion.serial = 201UL;
    g_mock_queue[4].xmotion.x = 160;
    g_mock_queue[4].xmotion.y = 120;
    g_mock_q_head = 0;
    g_mock_q_count = 5;
    pump_x11_events();
    if (ws->input_count != 3U) return 41;
    int32_t d0[2] = {0, 0}, d1[2] = {0, 0}, d2[2] = {0, 0};
    memcpy(d0, ws->input_ring[0].payload, sizeof(d0));
    memcpy(d1, ws->input_ring[1].payload, sizeof(d1));
    memcpy(d2, ws->input_ring[2].payload, sizeof(d2));
    if (d0[0] != 10 || d1[0] != -10 || d2[0] != -5) return 42;
    if (ws->cursor_warp_pending != 0) return 43;
    (void)x11_apply_cursor_lock(ws, 0);

    /* 4. Traversal '..' rejected in dialog parser; 512-byte output ending in '\\n' does not double-strip. */
    char p_dotdot[512];
    int n_dd = snprintf(p_dotdot, sizeof(p_dotdot), "%s/../secret\\n", dir);
    if (parse_dialog_chooser_output(p_dotdot, (size_t)n_dd, 0) != -ECANCELED) return 44;

    char p_exact512[512];
    p_exact512[0] = '/';
    memset(p_exact512 + 1, 'a', 509);
    p_exact512[510] = '\\n';
    p_exact512[511] = '\\n';
    if (parse_dialog_chooser_output(p_exact512, 512U, 0) != 0) return 45;
    if (strlen(p_exact512) != 511U || p_exact512[510] != '\\n') return 46;

    /* 5. Directory-FD pinned save rejects symlink swap before host_close commit! */
    for (int i = 0; i < ZL_HANDLE_CAP; i++) {
        g_handles[i].gen = 1U;
        g_handles[i].fd = -1;
        g_handles[i].dir_fd = -1;
    }
    g_slot_mask = (1ULL << 3);
    char swap_target[512];
    snprintf(swap_target, sizeof(swap_target), "%s/swap_out", dir);
    int save_dir_fd = -1;
    char s_tmp_name[256], s_dst_name[256];
    int s_fd = open_verified_dialog_save_pinned(swap_target, &save_dir_fd, s_tmp_name, s_dst_name, NULL);
    if (s_fd < 0 || save_dir_fd < 0) return 47;
    if (write(s_fd, "NEWDATA", 7) != 7) return 48;
    ZLHandle *hs = NULL;
    int64_t sh = alloc_handle(ZL_HTAG_SAVE_FILE, &hs);
    if (sh < 0 || !hs) return 49;
    hs->fd = s_fd;
    hs->dir_fd = save_dir_fd;
    snprintf(hs->tmp_name, sizeof(hs->tmp_name), "%s", s_tmp_name);
    snprintf(hs->dst_name, sizeof(hs->dst_name), "%s", s_dst_name);
    /* Attacker replaces destination with a symlink to 'secret' before host_close! */
    char secret_path[512];
    snprintf(secret_path, sizeof(secret_path), "%s/secret", dir);
    if (symlink(secret_path, swap_target) != 0) return 50;
    if (zl_host_dispatch(3, (uint64_t)sh, 0, 0, 0) != -EINVAL) return 51;

    return 0;
}
`,
      "utf8",
    );

    writeFileSync(join(tmp, "secret"), "REAL_SECRET", "utf8");
    writeFileSync(join(tmp, "secret\n"), "DECOY_LF", "utf8");
    writeFileSync(join(tmp, "secret\r"), "DECOY_CR", "utf8");
    const ln = spawnSync("ln", ["-s", join(tmp, "secret"), join(tmp, "link")], { encoding: "utf8" });
    assert.equal(ln.status, 0);

    const cc = spawnSync("clang", ["-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-Wno-unused-function", "-o", harnessBin, harnessSrc], {
      encoding: "utf8",
    });
    assert.equal(cc.status, 0, `security harness compile failed:\n${cc.stderr}`);
    const run = spawnSync(harnessBin, [tmp], { encoding: "utf8" });
    assert.equal(run.status, 0, `security harness failed with exit=${String(run.status)} stderr=${run.stderr}`);
    assert.equal(readFileSync(join(tmp, "secret"), "utf8"), "REAL_SECRET");
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});
