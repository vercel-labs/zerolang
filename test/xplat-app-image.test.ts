import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { spawnSync } from "node:child_process";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";

import { parseHexInput } from "../src/verify/parse-hex.ts";
import {
  packAppPayloadV1,
  patchPinnedAppImage,
  patchPinnedElfAppImage,
  patchPinnedMachOAppImage,
  patchPinnedPeAppImage,
  runArm64PortableEmulated,
  verifyPinnedAppImage,
} from "../src/xplat/index.ts";

const ROOT = resolve(import.meta.dirname, "..");

function sha256Prefixed(bytes: Uint8Array): string {
  return "sha256:" + createHash("sha256").update(bytes).digest("hex");
}

function buildSyntheticPe32Plus(payCapacity: number, overlap = false): Uint8Array {
  // Minimal valid PE32+ with 3 sections: .zlpin (32 B @ 0x200), .zlmeta (8 B @ 0x240), .zlpay (payCapacity @ 0x280)
  const pinOff = 0x200;
  const metaOff = overlap ? 0x210 : 0x240;
  const payOff = 0x280;
  const buf = new Uint8Array(payOff + payCapacity);
  const dv = new DataView(buf.buffer);
  buf[0] = 0x4d; buf[1] = 0x5a; // MZ
  dv.setUint32(0x3c, 0x40, true); // e_lfanew = 0x40
  buf[0x40] = 0x50; buf[0x41] = 0x45; // PE\0\0
  dv.setUint16(0x40 + 6, 3, true); // NumberOfSections = 3
  dv.setUint16(0x40 + 20, 0x70, true); // SizeOfOptionalHeader = 112
  dv.setUint16(0x40 + 24, 0x20b, true); // PE32+ magic
  dv.setUint32(0x40 + 24 + 64, 0xdeadbeef, true); // non-zero CheckSum (must be zeroed on patch!)

  const secBase = 0x40 + 24 + 0x70;
  const writeSec = (idx: number, name: string, rawSize: number, rawPtr: number): void => {
    const o = secBase + idx * 40;
    for (let i = 0; i < name.length; i++) buf[o + i] = name.charCodeAt(i);
    dv.setUint32(o + 16, rawSize, true);
    dv.setUint32(o + 20, rawPtr, true);
  };
  writeSec(0, ".zlpin", 32, pinOff);
  writeSec(1, ".zlmeta", 8, metaOff);
  writeSec(2, ".zlpay", payCapacity, payOff);
  buf.fill(0xff, pinOff, pinOff + 32);
  buf.fill(0x5a, payOff, payOff + payCapacity);
  return buf;
}

function buildSyntheticMachO64(payCapacity: number, opts?: { zerofill?: boolean; overlap?: boolean }): Uint8Array {
  // Mach-O 64-bit LE header (32 B) + 1 LC_SEGMENT_64 (72 B + 2 * 80 B = 232 B)
  const cmdSize = 72 + 2 * 80;
  const pinOff = 0x200;
  const payOff = opts?.overlap ? 0x210 : 0x240;
  const buf = new Uint8Array(payOff + payCapacity);
  const dv = new DataView(buf.buffer);
  dv.setUint32(0, 0xfeedfacf, true); // MH_MAGIC_64
  dv.setUint32(16, 1, true); // ncmds = 1
  dv.setUint32(20, cmdSize, true); // sizeofcmds

  const segOff = 32;
  dv.setUint32(segOff, 0x19, true); // LC_SEGMENT_64
  dv.setUint32(segOff + 4, cmdSize, true);
  const segName = "__ZEROLANG";
  for (let i = 0; i < segName.length; i++) buf[segOff + 8 + i] = segName.charCodeAt(i);
  dv.setBigUint64(segOff + 40, BigInt(pinOff), true); // fileoff
  dv.setBigUint64(segOff + 48, BigInt(payOff + payCapacity - pinOff), true); // filesize
  dv.setUint32(segOff + 64, 2, true); // nsects = 2

  const writeSect = (idx: number, sName: string, size: number, fileOff: number, flags: number): void => {
    const o = segOff + 72 + idx * 80;
    for (let i = 0; i < sName.length; i++) buf[o + i] = sName.charCodeAt(i);
    for (let i = 0; i < segName.length; i++) buf[o + 16 + i] = segName.charCodeAt(i);
    dv.setBigUint64(o + 40, BigInt(size), true);
    dv.setUint32(o + 48, fileOff, true);
    dv.setUint32(o + 64, flags, true);
  };
  writeSect(0, "__pin", 32, pinOff, 0);
  writeSect(1, "__payload", payCapacity, payOff, opts?.zerofill ? 1 : 0);
  buf.fill(0xff, pinOff, pinOff + 32);
  buf.fill(0x5a, payOff, payOff + payCapacity);
  return buf;
}

test("patchPinnedPeAppImage & patchPinnedMachOAppImage patch deterministically, pass strict byte-for-byte re-derivation, and fail closed on malformed/tampered inputs", () => {
  const x64Hex = parseHexInput(readFileSync(join(ROOT, "examples/app-arcade-v1/x86_64/core.hex"), "utf8"));
  const armHex = parseHexInput(readFileSync(join(ROOT, "examples/app-arcade-v1/aarch64/core.hex"), "utf8"));
  assert.equal(x64Hex.ok, true);
  assert.equal(armHex.ok, true);
  if (!x64Hex.ok || !armHex.ok) return;

  const x64Pay = packAppPayloadV1({ isa: "x86_64", coreBytes: x64Hex.bytes, allowedSlotIndices: [0, 1, 2] });
  const armPay = packAppPayloadV1({ isa: "aarch64", coreBytes: armHex.bytes, allowedSlotIndices: [0, 1, 2] });
  assert.equal(x64Pay.ok, true, x64Pay.ok ? "" : x64Pay.message);
  assert.equal(armPay.ok, true, armPay.ok ? "" : armPay.message);
  if (!x64Pay.ok || !armPay.ok) return;

  // 1. PE32+ positive + determinism + re-derivation + CheckSum cleared + slack zeroed!
  const peTpl = buildSyntheticPe32Plus(4096);
  const pe1 = patchPinnedPeAppImage(peTpl, x64Pay.payload);
  const pe2 = patchPinnedAppImage("pe32plus", peTpl, x64Pay.payload);
  assert.equal(pe1.ok, true, pe1.ok ? "" : pe1.message);
  assert.equal(pe2.ok, true);
  if (!pe1.ok || !pe2.ok) return;
  assert.equal(pe1.imageSha256, pe2.imageSha256, "PE32+ patching must be deterministic");
  assert.equal(new DataView(pe1.image.buffer).getUint32(0x40 + 24 + 64, true), 0, "PE CheckSum must be zeroed");
  assert.equal(pe1.image[0x280 + x64Pay.payload.length], 0, "PE trailing slack must be zero-filled");

  const peVerify = verifyPinnedAppImage({
    format: "pe32plus",
    expectedTemplateSha256: sha256Prefixed(peTpl),
    templateBytes: peTpl,
    payloadBytes: x64Pay.payload,
    imageBytes: pe1.image,
  });
  assert.equal(peVerify.ok, true, peVerify.ok ? "" : peVerify.message);

  // PE32+ negatives: 1-byte tamper, undersized capacity, overlapping sections, bad magic, unverified payload!
  const peTamper = pe1.image.slice();
  peTamper[0x280 + 72] = (peTamper[0x280 + 72]! ^ 0xff) & 0xff;
  assert.equal(
    verifyPinnedAppImage({
      format: "pe32plus",
      expectedTemplateSha256: sha256Prefixed(peTpl),
      templateBytes: peTpl,
      payloadBytes: x64Pay.payload,
      imageBytes: peTamper,
    }).ok,
    false,
    "1-byte PE tamper must fail byte-for-byte re-derivation",
  );
  assert.equal(patchPinnedPeAppImage(buildSyntheticPe32Plus(16), x64Pay.payload).ok, false, "undersized .zlpay must fail");
  assert.equal(patchPinnedPeAppImage(buildSyntheticPe32Plus(4096, true), x64Pay.payload).ok, false, "overlapping PE sections must fail");
  assert.equal(patchPinnedPeAppImage(new Uint8Array(128), x64Pay.payload).ok, false, "bad PE magic must fail");

  // 2. Mach-O 64-bit positive + exact section_64.size update + determinism + re-derivation!
  const machTpl = buildSyntheticMachO64(4096);
  const m1 = patchPinnedMachOAppImage(machTpl, armPay.payload);
  const m2 = patchPinnedAppImage("macho64", machTpl, armPay.payload);
  assert.equal(m1.ok, true, m1.ok ? "" : m1.message);
  assert.equal(m2.ok, true);
  if (!m1.ok || !m2.ok) return;
  assert.equal(m1.imageSha256, m2.imageSha256, "Mach-O patching must be deterministic");
  // Check __payload section_64.size at segOff(32) + 72 + 1*80 + 40 = 224!
  assert.equal(new DataView(m1.image.buffer).getBigUint64(32 + 72 + 80 + 40, true), BigInt(armPay.payload.length));
  assert.equal(m1.image[0x240 + armPay.payload.length], 0, "Mach-O trailing slack must be zero-filled");

  const machVerify = verifyPinnedAppImage({
    format: "macho64",
    expectedTemplateSha256: sha256Prefixed(machTpl),
    templateBytes: machTpl,
    payloadBytes: armPay.payload,
    imageBytes: m1.image,
  });
  assert.equal(machVerify.ok, true, machVerify.ok ? "" : machVerify.message);

  // Mach-O negatives: S_ZEROFILL, overlapping sections, undersized __payload, truncated header, tampered payload!
  assert.equal(patchPinnedMachOAppImage(buildSyntheticMachO64(4096, { zerofill: true }), armPay.payload).ok, false);
  assert.equal(patchPinnedMachOAppImage(buildSyntheticMachO64(4096, { overlap: true }), armPay.payload).ok, false);
  assert.equal(patchPinnedMachOAppImage(buildSyntheticMachO64(16), armPay.payload).ok, false);
  assert.equal(patchPinnedMachOAppImage(new Uint8Array(16), armPay.payload).ok, false);
  const badPayload = armPay.payload.slice();
  badPayload[72] = (badPayload[72]! ^ 1) & 0xff;
  assert.equal(patchPinnedMachOAppImage(machTpl, badPayload).ok, false, "tampered ZLAPPV1 payload must fail before patching");

  // 3. Security hardening negatives (reproduced failing-first on 00a84957):
  //    (a) Duplicate PE `.zlpay` section smuggling:
  const dupPe = new Uint8Array(0x280 + 4096 + 4096);
  dupPe.set(buildSyntheticPe32Plus(4096), 0);
  {
    const ddv = new DataView(dupPe.buffer);
    ddv.setUint16(0x40 + 6, 4, true); // 4 sections
    const s3 = 0x40 + 24 + 0x70 + 3 * 40;
    for (let i = 0; i < ".zlpay".length; i++) dupPe[s3 + i] = ".zlpay".charCodeAt(i);
    ddv.setUint32(s3 + 8, 4096, true); // VirtualSize
    ddv.setUint32(s3 + 16, 4096, true); // SizeOfRawData
    ddv.setUint32(s3 + 20, 0x280 + 4096, true); // second .zlpay
  }
  assert.equal(patchPinnedPeAppImage(dupPe, x64Pay.payload).ok, false, "duplicate PE .zlpay must fail closed");

  //    (b) PE `.zlpin` overlapping PE header (`rawPtr = 0x40`):
  const hdrOverlapPe = buildSyntheticPe32Plus(4096);
  new DataView(hdrOverlapPe.buffer).setUint32(0x40 + 24 + 0x70 + 20, 0x40, true);
  assert.equal(patchPinnedPeAppImage(hdrOverlapPe, x64Pay.payload).ok, false, "PE section overlapping header must fail closed");

  //    (c) PE `.zlpay` with `VirtualSize` smaller than payload length (OS maps fewer bytes than on disk!):
  const smallVSizePe = buildSyntheticPe32Plus(4096);
  new DataView(smallVSizePe.buffer).setUint32(0x40 + 24 + 0x70 + 2 * 40 + 8, 16, true);
  assert.equal(patchPinnedPeAppImage(smallVSizePe, x64Pay.payload).ok, false, "PE VirtualSize < payload length must fail closed");

  //    (d) Mach-O non-regular `S_GB_ZEROFILL` (type 12) section must fail closed:
  const gbZfMach = buildSyntheticMachO64(4096);
  new DataView(gbZfMach.buffer).setUint32(32 + 72 + 80 + 64, 12, true);
  assert.equal(patchPinnedMachOAppImage(gbZfMach, armPay.payload).ok, false, "Mach-O S_GB_ZEROFILL must fail closed");

  //    (e) Mach-O `__pin` overlapping load commands (`secFileOff = 32`):
  const cmdOverlapMach = buildSyntheticMachO64(4096);
  new DataView(cmdOverlapMach.buffer).setUint32(32 + 72 + 48, 32, true);
  assert.equal(patchPinnedMachOAppImage(cmdOverlapMach, armPay.payload).ok, false, "Mach-O section overlapping load commands must fail closed");

  //    (f) `verifyPinnedAppImage` MUST reject wrong `expectedTemplateSha256` BEFORE parsing untrusted template bytes!
  const badTplVerify = verifyPinnedAppImage({
    format: "pe32plus",
    expectedTemplateSha256: "sha256:" + "0".repeat(64),
    templateBytes: new Uint8Array(8),
    payloadBytes: x64Pay.payload,
    imageBytes: new Uint8Array(8),
  });
  assert.equal(badTplVerify.ok, false);
  if (!badTplVerify.ok) {
    assert.equal(badTplVerify.code, "app-template-digest-mismatch", "must check template digest before parsing headers");
  }
});

test("patchPinnedElfAppImage packs, re-derives, and live-executes app-arcade-v1, app-ocean-3d-v1, and app-carve-3d-v1 on Linux x86-64 with bit-for-bit AArch64 parity", () => {
  if (process.platform !== "linux" || process.arch !== "x64") return;
  const cc = spawnSync("clang", ["--version"], { encoding: "utf8" });
  if (cc.status !== 0) return;

  const tmp = mkdtempSync(join(tmpdir(), "zl-app-image-elf-"));
  try {
    const tplPath = join(tmp, "app-template-linux");
    const comp = spawnSync(
      "clang",
      ["-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", join(ROOT, "native/app-template-linux.c"), "-o", tplPath],
      { encoding: "utf8" },
    );
    assert.equal(comp.status, 0, `clang failed:\n${comp.stderr}`);
    const tplBytes = new Uint8Array(readFileSync(tplPath));
    const tplSha = sha256Prefixed(tplBytes);

    // Negative ELF checks: truncated & bad magic fail closed!
    assert.equal(patchPinnedElfAppImage(new Uint8Array(32), new Uint8Array(80)).ok, false);

    const demos: readonly { readonly dir: string; readonly stdin: Uint8Array }[] = [
      { dir: "examples/app-synth-v1", stdin: new Uint8Array(0) },
      { dir: "examples/app-pixel-editor-v1", stdin: Uint8Array.from([4, 4, 0x11, 0x22, 0x33, 0xff]) },
      { dir: "examples/app-arcade-v1", stdin: Uint8Array.from([1, 2, 0, 2, 1, 0, 2, 2]) },
      { dir: "examples/app-ocean-3d-v1", stdin: Uint8Array.from([0, 1, 2, 3]) },
      { dir: "examples/app-carve-3d-v1", stdin: Uint8Array.from([1, 8, 8, 8]) },
    ];

    for (const demo of demos) {
      const x64Hex = parseHexInput(readFileSync(join(ROOT, demo.dir, "x86_64/core.hex"), "utf8"));
      const armHex = parseHexInput(readFileSync(join(ROOT, demo.dir, "aarch64/core.hex"), "utf8"));
      assert.equal(x64Hex.ok, true, `${demo.dir} x64`);
      assert.equal(armHex.ok, true, `${demo.dir} arm64`);
      if (!x64Hex.ok || !armHex.ok) continue;

      const pay = packAppPayloadV1({ isa: "x86_64", coreBytes: x64Hex.bytes, allowedSlotIndices: [0, 1, 2] });
      assert.equal(pay.ok, true, `${demo.dir}: ${pay.ok ? "" : pay.message}`);
      if (!pay.ok) continue;

      const patched = patchPinnedElfAppImage(tplBytes, pay.payload);
      assert.equal(patched.ok, true, `${demo.dir}: ${patched.ok ? "" : patched.message}`);
      if (!patched.ok) continue;

      const v = verifyPinnedAppImage({
        format: "elf64",
        expectedTemplateSha256: tplSha,
        templateBytes: tplBytes,
        payloadBytes: pay.payload,
        imageBytes: patched.image,
      });
      assert.equal(v.ok, true, `${demo.dir} re-derivation: ${v.ok ? "" : v.message}`);

      const binPath = join(tmp, demo.dir.replace(/\//g, "-"));
      writeFileSync(binPath, patched.image, { mode: 0o755 });
      const live = spawnSync(binPath, [], { input: Buffer.from(demo.stdin) });
      assert.equal(live.status, 0, `${demo.dir} live Linux run failed: ${live.stderr.toString("utf8")}`);
      assert.ok(live.stdout.length > 0, `${demo.dir} stdout must be non-empty`);

      const armRun = runArm64PortableEmulated({
        coreBytes: armHex.bytes,
        allowedHostSlots: ["host_exit", "host_read", "host_write"],
        stdin: demo.stdin,
      });
      assert.equal(armRun.ok, true, `${demo.dir} arm64 emu failed`);
      if (armRun.ok) {
        assert.deepEqual(
          new Uint8Array(live.stdout),
          armRun.stdout,
          `${demo.dir}: Linux ELF64 pinned app host MUST match AArch64 core bit-for-bit!`,
        );
      }
    }
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});
