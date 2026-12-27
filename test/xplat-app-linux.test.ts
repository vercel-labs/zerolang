import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { spawnSync } from "node:child_process";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";

import {
  APP_PAYLOAD_MAX_CORE_BYTES,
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
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});
