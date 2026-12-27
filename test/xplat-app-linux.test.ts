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
  verifyAppPayloadV1,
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
    //    reserved flags bit, reserved slot_mask_hi bit (slot 47), reserved sub_op_mask bit, non-zero reserved u32.
    const badHeaders: readonly { readonly name: string; readonly off: number; readonly val: number }[] = [
      { name: "bad-flags", off: 12, val: 0x02 },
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
