import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join, resolve } from "node:path";

import { parseJson } from "../src/catalog/json.ts";
import { validateContract } from "../src/catalog/schema.ts";
import { validateBundleDir } from "../src/catalog/validate.ts";
import { verifyCatalogBundle } from "../src/catalog/verify.ts";
import { parseHexInput } from "../src/verify/parse-hex.ts";
import {
  packAppPayloadV1,
  qualifyCatalogBundle,
  runHeadlessAppV2,
  slotOffset,
  verifyAppPayloadV1ForIsa,
  type ComposedPlacement,
} from "../src/xplat/index.ts";
import { resolveCatalogRef } from "./harness.ts";

const ROOT = resolve(import.meta.dirname, "..");

const NEW_BUNDLES = [
  "audio/fft_butterfly_f32@0.0.0",
  "audio-arm64/fft_butterfly_f32@0.0.0",
  "audio/soft_clip_cubic_f32@0.0.0",
  "audio-arm64/soft_clip_cubic_f32@0.0.0",
  "audio/fm_op_step@0.0.0",
  "audio-arm64/fm_op_step@0.0.0",
] as const;

function arm64Bl(from: number, target: number): number {
  return (0x94000000 | (((target - from) >> 2) & 0x03ffffff)) >>> 0;
}

function wordsToBytes(words: readonly number[]): number[] {
  const out: number[] = [];
  for (let i = 0; i < words.length; i++) {
    const w = words[i]! >>> 0;
    out.push(w & 0xff, (w >>> 8) & 0xff, (w >>> 16) & 0xff, (w >>> 24) & 0xff);
  }
  return out;
}

function loadBundleCodeAndContract(relDir: string) {
  const dir = resolveCatalogRef(relDir);
  const cJson = parseJson(readFileSync(join(dir, "contract.json"), "utf8"));
  if (!cJson.ok) throw new Error(cJson.message);
  const cv = validateContract(cJson.value);
  if (!cv.ok) throw new Error(cv.errors.map((e) => e.message).join("; "));
  const sub = cv.value.target.includes("aarch64") ? "aarch64" : "x86_64";
  const hex = parseHexInput(readFileSync(join(dir, sub, "code.hex"), "utf8"));
  if (!hex.ok) throw new Error(hex.error.message);
  return { dir, contract: cv.value, code: Array.from(hex.bytes) };
}

test("PR 5a paired-ISA audio DSP bundles pass catalog validate, self_verified verify, and xplat-qualify", () => {
  for (const rel of NEW_BUNDLES) {
    const dir = resolveCatalogRef(rel);
    const val = validateBundleDir(dir);
    assert.equal(val.ok, true, `${rel} validate failed: ${val.errors.map((e) => e.message).join("; ")}`);

    const ver = verifyCatalogBundle(dir);
    assert.equal(ver.ok, true, `${rel} verify failed: ${ver.message}`);

    const qual = qualifyCatalogBundle(dir, join(ROOT, "catalog"));
    assert.equal(qual.status, "qualified", `${rel} xplat-qualify failed: ${qual.reason_message ?? ""}`);
  }
});

test("PR 5a audio bundles compose through packAppPayloadV1 (--strict-reads) on both ISAs and pass dual IEEE + FTZ/DAZ FP modes", () => {
  // 1. Composed AArch64 app core placing `audio-arm64/soft_clip_cubic_f32@0.0.0` at offset 0x48:
  //    Writes 4 f32 values to scratch (-2.0, +0.5, +2.0, subnormal ~1e-43f),
  //    calls placed soft_clip_cubic_f32(scratch, 4), writes 16 bytes to stdout, exits 0.
  const armClip = loadBundleCodeAndContract("audio-arm64/soft_clip_cubic_f32@0.0.0");
  const armCallerWords = [
    0xf9401413, // 00: ldr x19, [x0, #40] (scratch)
    0x52b80001, // 04: movz w1, #0xc000, lsl #16 (-2.0f)
    0xb9000261, // 08: str w1, [x19, #0]
    0x52a7e001, // 0c: movz w1, #0x3f00, lsl #16 (+0.5f)
    0xb9000661, // 10: str w1, [x19, #4]
    0x52a80001, // 14: movz w1, #0x4000, lsl #16 (+2.0f)
    0xb9000a61, // 18: str w1, [x19, #8]
    0x528008e1, // 1c: movz w1, #0x47 (subnormal ~1e-43f)
    0xb9000e61, // 20: str w1, [x19, #12]
    0xaa1303e0, // 24: mov x0, x19
    0xd2800081, // 28: mov x1, #4
    arm64Bl(0x2c, 0x48), // 2c: bl placed soft_clip_cubic_f32 @ 0x48
    0xd2800020, // 30: mov x0, #1
    0xaa1303e1, // 34: mov x1, x19
    0xd2800202, // 38: mov x2, #16
    arm64Bl(0x3c, slotOffset(2)), // 3c: bl host_write
    0xd2800000, // 40: mov x0, #0
    arm64Bl(0x44, slotOffset(0)), // 44: bl host_exit
  ];
  const armCallerBytes = wordsToBytes(armCallerWords);
  const armCombined = [...armCallerBytes, ...armClip.code];

  const armPlacement: ComposedPlacement = {
    rangeStart: armCallerBytes.length,
    rangeEnd: armCallerBytes.length + armClip.code.length,
    entryOffset: armCallerBytes.length,
    contract: armClip.contract,
  };

  // Positive: pack & verify composed AArch64 app payload with strictReadSafety=true
  const packedArm = packAppPayloadV1({
    isa: "aarch64",
    coreBytes: armCombined,
    allowedSlotIndices: [0, 2],
    strictReadSafety: true,
    placements: [armPlacement],
  });
  assert.equal(packedArm.ok, true, packedArm.ok ? "" : packedArm.message);
  if (packedArm.ok) {
    assert.equal(packedArm.authoredCoreBytes, armCallerBytes.length);
    assert.equal(packedArm.catalogBytes, armClip.code.length);
    const verArm = verifyAppPayloadV1ForIsa(packedArm.payload, "aarch64", {
      strictReadSafety: true,
      placements: [armPlacement],
    });
    assert.equal(verArm.ok, true, verArm.ok ? "" : verArm.message);
  }

  // Dual FP-mode execution (R2-FP-01): IEEE FP ("ieee-default") vs FTZ/DAZ ("ftz-daz")
  const ieeeRun = runHeadlessAppV2({
    coreBytes: armCombined,
    allowedHostSlots: ["host_exit", "host_write"],
    fpMode: "ieee-default",
  });
  const ftzRun = runHeadlessAppV2({
    coreBytes: armCombined,
    allowedHostSlots: ["host_exit", "host_write"],
    fpMode: "ftz-daz",
  });
  assert.equal(ieeeRun.ok, true, ieeeRun.ok ? "" : ieeeRun.message);
  assert.equal(ftzRun.ok, true, ftzRun.ok ? "" : ftzRun.message);
  if (ieeeRun.ok && ftzRun.ok) {
    assert.equal(ieeeRun.outcome, "exited");
    assert.equal(ftzRun.outcome, "exited");
    const ieeeOut = Buffer.from(ieeeRun.stdout);
    const ftzOut = Buffer.from(ftzRun.stdout);
    assert.equal(ieeeOut.length, 16);
    assert.equal(ftzOut.length, 16);
    // Normal-range outputs (-2.0->-1.0, 0.5->0.4814815, +2.0->+1.0) are 0-ULP bit-identical!
    assert.equal(ieeeOut.subarray(0, 12).toString("hex"), ftzOut.subarray(0, 12).toString("hex"));
    assert.ok(Math.abs(ieeeOut.readFloatLE(0) - -1.0) < 1e-6);
    assert.ok(Math.abs(ieeeOut.readFloatLE(8) - 1.0) < 1e-6);
    // Subnormal sample flushes cleanly to +0.0 under FTZ/DAZ and stays finite under IEEE!
    assert.equal(ftzOut.readUInt32LE(12), 0);
    assert.equal(Number.isFinite(ieeeOut.readFloatLE(12)), true);
  }

  // Negative: calling placed soft_clip_cubic_f32 with count=20000 (80 KiB > 64 KiB scratch) MUST fail closed!
  const badCaller = armCallerWords.slice();
  badCaller[0x28 / 4] = 0xd289c401; // mov x1, #0x4e20 (20000)
  const badCombined = [...wordsToBytes(badCaller), ...armClip.code];
  const badPack = packAppPayloadV1({
    isa: "aarch64",
    coreBytes: badCombined,
    allowedSlotIndices: [0, 2],
    strictReadSafety: true,
    placements: [armPlacement],
  });
  assert.equal(badPack.ok, false, "out-of-bounds composed call to soft_clip_cubic_f32 must fail closed");

  // 2. Composed x86_64 app core placing `audio/soft_clip_cubic_f32@0.0.0`:
  const x64Clip = loadBundleCodeAndContract("audio/soft_clip_cubic_f32@0.0.0");
  // Hand-authored x86-64 caller (36 bytes):
  //   00: mov r12, [rdi+40]     (4c 8b 67 28)
  //   04: mov dword [r12], 0    (41 c7 04 24 00 00 00 00)
  //   0c: mov rdi, r12          (4c 89 e7)
  //   0f: mov esi, 1            (be 01 00 00 00)
  //   14: call +0x0b (0x24)     (e8 0b 00 00 00)
  //   19: xor edi, edi          (31 ff)
  //   1b: call slot 0 (-0x10)   (e8 d0 ff ff ff)
  //   20: nop; nop; nop; nop    (90 90 90 90)
  const x64Caller = [
    0x4c, 0x8b, 0x67, 0x28,
    0x41, 0xc7, 0x04, 0x24, 0x00, 0x00, 0x00, 0x00,
    0x4c, 0x89, 0xe7,
    0xbe, 0x01, 0x00, 0x00, 0x00,
    0xe8, 0x0b, 0x00, 0x00, 0x00,
    0x31, 0xff,
    0xe8, 0xd0, 0xff, 0xff, 0xff,
    0x90, 0x90, 0x90, 0x90,
  ];
  const x64Combined = [...x64Caller, ...x64Clip.code];
  const x64Placement: ComposedPlacement = {
    rangeStart: x64Caller.length,
    rangeEnd: x64Caller.length + x64Clip.code.length,
    entryOffset: x64Caller.length,
    contract: x64Clip.contract,
  };
  const packedX64 = packAppPayloadV1({
    isa: "x86_64",
    coreBytes: x64Combined,
    allowedSlotIndices: [0],
    strictReadSafety: true,
    placements: [x64Placement],
  });
  assert.equal(packedX64.ok, true, packedX64.ok ? "" : packedX64.message);
  if (packedX64.ok) {
    assert.equal(packedX64.authoredCoreBytes, x64Caller.length);
    assert.equal(packedX64.catalogBytes, x64Clip.code.length);
  }
});
