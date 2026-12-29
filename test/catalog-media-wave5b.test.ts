import { test } from "node:test";
import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";

import { validateBundleDir } from "../src/catalog/validate.ts";
import { verifyCatalogBundle } from "../src/catalog/verify.ts";
import { resolveCatalogBundleDir } from "../src/catalog/layout.ts";
import { DEFAULT_LIMITS, runGuest } from "../src/host/guest-exec.ts";
import { parseHexInput } from "../src/verify/parse-hex.ts";
import { ROOT } from "./harness.ts";

const CATALOG_DIR = join(ROOT, "catalog");

const WAVE5B_ROUTINES: readonly string[] = [
  // Containers & raw streams
  "isobmff_box_hdr_parse",
  "isobmff_stts_sample_time",
  "isobmff_stsz_sample_offset",
  "ivf_header_parse",
  "ivf_frame_hdr_parse",
  "ebml_vint_decode",
  "ebml_elem_hdr_parse",
  "y4m_header_parse",
  // YUV <-> RGB & chroma resampling
  "yuv444_to_rgb8",
  "rgb8_to_yuv444",
  "yuv422_to_rgb8",
  "yuv420_quad_to_rgb8",
  "chroma_downsample_420",
  "chroma_upsample_422_h",
  // Compositing, blending, keying, matte & depth
  "porter_duff_premul_rgba8",
  "layer_blend_rgba8",
  "chroma_key_spill_rgba8",
  "luma_key_rgba8",
  "matte_edge_refine_u8",
  "depth_composite_rgba8",
  // Frame blend, warp, motion, optical flow, features & stabilization
  "frame_blend_u8",
  "homography_project_q16",
  "perspective_warp_u8",
  "block_match_sad_8x8",
  "lucas_kanade_flow_q8",
  "harris_corner_score",
  "fast9_corner_test",
  "stab_smooth_transforms_q16",
  // Timecode, EDL & OpenTimelineIO
  "smpte_tc_to_frames",
  "smpte_frames_to_tc",
  "edl_cmx3600_event_parse",
  "otio_rational_time_parse",
];

type ArchKind = "x64" | "arm64";

function isHostUnavailable(error: string): boolean {
  return (
    error === "guest-exec-missing" ||
    error === "guest-build" ||
    error === "arch-mismatch" ||
    error === "namespaces-unavailable" ||
    error === "isolation-unavailable" ||
    error === "guest-spawn" ||
    error === "guest-nonsense" ||
    error === "wsl-missing" ||
    error === "wsl-no-distribution" ||
    error === "wsl-not-wsl2"
  );
}

let cachedX64Probe: { available: boolean; reason: string } | null = null;

function probeNativeX64Guest(): { available: boolean; reason: string } {
  if (cachedX64Probe !== null) return cachedX64Probe;
  const reply = runGuest({
    code: Uint8Array.from([0x31, 0xc0, 0xc3]),
    stdin: new Uint8Array(0),
    limits: DEFAULT_LIMITS,
    maxInput: 4096,
    trace: false,
    maxSteps: 0,
    unverified: true,
    requireNamespaces: true,
    targetArch: "linux-x86_64",
  });
  if (reply.error === "" && reply.run.outcome === "returned") {
    cachedX64Probe = { available: true, reason: "" };
  } else if (isHostUnavailable(reply.error)) {
    cachedX64Probe = { available: false, reason: `native x86-64 guest-exec unavailable: ${reply.error}` };
  } else {
    assert.fail(`unexpected x86-64 guest probe error: ${reply.error}: ${reply.detail}`);
  }
  return cachedX64Probe;
}

function loadCatalogCode(relHexPath: string): Uint8Array {
  const parsed = parseHexInput(readFileSync(join(ROOT, relHexPath), "utf8"));
  assert.equal(parsed.ok, true, `failed to parse ${relHexPath}`);
  return Uint8Array.from(parsed.bytes);
}

function u64Hex(n: number | bigint): string {
  const v = typeof n === "bigint" ? n : BigInt(n);
  return "0x" + BigInt.asUintN(64, v).toString(16);
}

function packBuffers(buffers: readonly Uint8Array[]): { image: Uint8Array; offsets: number[] } {
  const offsets: number[] = [];
  let total = 0;
  for (const buf of buffers) {
    const aligned = (total + 15) & ~15;
    offsets.push(aligned);
    total = aligned + Math.max(buf.length, 16);
  }
  const image = new Uint8Array(total);
  for (let i = 0; i < buffers.length; i++) {
    image.set(buffers[i]!, offsets[i]!);
  }
  return { image, offsets };
}

function callCatalog(
  arch: ArchKind,
  code: Uint8Array,
  buffers: readonly Uint8Array[],
  buildRegs: (offsets: readonly number[]) => Record<string, string>,
  rwInput: boolean,
): { result: bigint; imageAfter: Uint8Array; offsets: number[] } {
  const { image, offsets } = packBuffers(buffers);
  const reply = runGuest({
    code,
    stdin: image,
    limits: DEFAULT_LIMITS,
    maxInput: 1 << 20,
    trace: false,
    maxSteps: 0,
    unverified: true,
    requireNamespaces: true,
    targetArch: arch === "arm64" ? "linux-aarch64" : "linux-x86_64",
    regs: buildRegs(offsets),
    rwInput,
    dumpInput: rwInput,
  });
  assert.equal(reply.error, "", `guest run failed (${arch}): ${reply.error}: ${reply.detail}`);
  assert.equal(reply.run.outcome, "returned", `guest outcome=${reply.run.outcome} (${arch}): ${reply.detail}`);
  return {
    result: BigInt(reply.run.result),
    imageAfter: reply.inputAfter ?? image,
    offsets,
  };
}

function archRegs(arch: ArchKind): readonly [string, string, string, string, string, string] {
  return arch === "arm64" ? ["x0", "x1", "x2", "x3", "x4", "x5"] : ["rdi", "rsi", "rdx", "rcx", "r8", "r9"];
}

test("Wave 5b v3 layout & full tri-arch verification: all 32 video routines validate and verify on x86_64, arm64, and wasm32", () => {
  const x64Host = probeNativeX64Guest();
  assert.equal(WAVE5B_ROUTINES.length, 32);

  for (const name of WAVE5B_ROUTINES) {
    const bundleRoot = join(CATALOG_DIR, "video", `${name}@0.0.0`);
    assert.equal(existsSync(join(bundleRoot, "manifest.json")), true, `missing root manifest for ${name}`);
    assert.equal(existsSync(join(bundleRoot, "intent.md")), true, `missing intent.md for ${name}`);
    assert.equal(existsSync(join(bundleRoot, "tests", "public.json")), true, `missing shared tests for ${name}`);

    const rootVal = validateBundleDir(bundleRoot);
    assert.equal(rootVal.ok, true, `root validate failed for ${name}: ${rootVal.message}`);

    const ids: readonly (readonly [string, string])[] = [
      ["x86_64", `video/${name}`],
      ["arm64", `video-arm64/${name}`],
      ["wasm32", `video-wasm/${name}`],
    ];
    for (const [arch, id] of ids) {
      const resolved = resolveCatalogBundleDir(CATALOG_DIR, id, "0.0.0");
      const archDir = join(bundleRoot, arch);
      assert.equal(resolved, archDir, `resolveCatalogBundleDir(${id}@0.0.0)`);
      assert.equal(existsSync(join(archDir, "code.hex")), true, `missing ${arch}/code.hex for ${name}`);

      const val = validateBundleDir(archDir);
      assert.equal(val.ok, true, `validate failed for ${id}: ${val.message}`);

      const runCases = arch !== "x86_64" || x64Host.available;
      const rep = verifyCatalogBundle(archDir, runCases);
      assert.equal(rep.ok, true, `verify failed for ${id}: ${rep.code}: ${rep.message}`);
      if (runCases) {
        const cases = rep.cases;
        assert.ok(cases !== undefined && cases !== null && cases.executed > 0, `expected executed cases for ${id}`);
        assert.equal(cases.failed, 0, `failed cases for ${id}`);
        assert.equal(cases.skipped, 0, `skipped cases for ${id}`);
      }
    }
  }
});

test("Wave 5b cross-arch pipeline parity: YUV round-trip, SMPTE DF bijection + EDL/OTIO, and compositing agree bit-for-bit across x86-64 and AArch64", (t) => {
  const x64Host = probeNativeX64Guest();
  const arches: readonly ArchKind[] = x64Host.available ? ["arm64", "x64"] : ["arm64"];

  const rgbIn = Uint8Array.from([
    0, 0, 0,
    255, 255, 255,
    200, 50, 30,
    40, 180, 90,
  ]);
  const edlLine = Buffer.from(
    "002  BL       AA    D    030 00:01:00;02 00:01:10;02 01:00:05;12 01:00:15;12",
    "ascii",
  );
  const otioJson = Buffer.from(
    '{ "value" : -12.5 , "OTIO_SCHEMA" : "RationalTime.1" , "metadata" : {} , "rate" : 29.97 }',
    "ascii",
  );

  const archDigest: Record<string, string> = {};
  for (const arch of arches) {
    const archDir = arch === "arm64" ? "arm64" : "x86_64";
    const [r0, r1, r2, r3] = archRegs(arch);

    // 1. BT.709 RGB8 -> YUV444 -> RGB8 round-trip
    const yuvRes = callCatalog(
      arch,
      loadCatalogCode(`catalog/video/rgb8_to_yuv444@0.0.0/${archDir}/code.hex`),
      [new Uint8Array(12), rgbIn],
      ([dOff, sOff]) => ({
        [r0]: `input+0x${dOff!.toString(16)}`,
        [r1]: `input+0x${sOff!.toString(16)}`,
        [r2]: u64Hex(4),
        [r3]: u64Hex(1), // BT.709
      }),
      true,
    );
    assert.equal(yuvRes.result, 0n);
    const yuvOut = yuvRes.imageAfter.slice(yuvRes.offsets[0]!, yuvRes.offsets[0]! + 12);
    // Studio black = (16, 128, 128), studio white = (235, 128, 128)
    assert.deepEqual(Array.from(yuvOut.slice(0, 6)), [16, 128, 128, 235, 128, 128]);

    const rgbRes = callCatalog(
      arch,
      loadCatalogCode(`catalog/video/yuv444_to_rgb8@0.0.0/${archDir}/code.hex`),
      [new Uint8Array(12), yuvOut],
      ([dOff, sOff]) => ({
        [r0]: `input+0x${dOff!.toString(16)}`,
        [r1]: `input+0x${sOff!.toString(16)}`,
        [r2]: u64Hex(4),
        [r3]: u64Hex(1), // BT.709
      }),
      true,
    );
    assert.equal(rgbRes.result, 0n);
    const rgbRt = rgbRes.imageAfter.slice(rgbRes.offsets[0]!, rgbRes.offsets[0]! + 12);
    assert.deepEqual(Array.from(rgbRt.slice(0, 6)), [0, 0, 0, 255, 255, 255]);

    // 1b. BT.601 green-channel regression check (y=128, u=18, v=128 -> g=173 for -6418 coeff)
    const bt601In = Uint8Array.from([128, 18, 128]);
    const bt601Res = callCatalog(
      arch,
      loadCatalogCode(`catalog/video/yuv444_to_rgb8@0.0.0/${archDir}/code.hex`),
      [new Uint8Array(3), bt601In],
      ([dOff, sOff]) => ({
        [r0]: `input+0x${dOff!.toString(16)}`,
        [r1]: `input+0x${sOff!.toString(16)}`,
        [r2]: u64Hex(1),
        [r3]: u64Hex(0), // BT.601
      }),
      true,
    );
    assert.equal(bt601Res.result, 0n);
    const bt601Out = bt601Res.imageAfter.slice(bt601Res.offsets[0]!, bt601Res.offsets[0]! + 3);
    assert.equal(bt601Out[1], 173);

    // 2. EDL CMX 3600 -> SMPTE DF tc_to_frames -> frames_to_tc exact round-trip
    const edlRes = callCatalog(
      arch,
      loadCatalogCode(`catalog/video/edl_cmx3600_event_parse@0.0.0/${archDir}/code.hex`),
      [new Uint8Array(32), edlLine],
      ([oOff, sOff]) => ({
        [r0]: `input+0x${oOff!.toString(16)}`,
        [r1]: `input+0x${sOff!.toString(16)}`,
        [r2]: u64Hex(edlLine.length),
      }),
      true,
    );
    assert.equal(edlRes.result, 0n);
    const edlOut = edlRes.imageAfter.slice(edlRes.offsets[0]!, edlRes.offsets[0]! + 32);
    const dv = new DataView(edlOut.buffer, edlOut.byteOffset, edlOut.byteLength);
    const srcInRaw = dv.getUint32(16, true);
    const dfFlag = (srcInRaw >>> 30) & 1;
    const packedTc = srcInRaw & 0x3fffffff;
    assert.equal(dfFlag, 1);
    assert.equal(packedTc, 0x00010002); // 00:01:00;02

    const fRes = callCatalog(
      arch,
      loadCatalogCode(`catalog/video/smpte_tc_to_frames@0.0.0/${archDir}/code.hex`),
      [new Uint8Array(16)],
      () => ({ [r0]: u64Hex(packedTc), [r1]: u64Hex(30), [r2]: u64Hex(dfFlag) }),
      false,
    );
    assert.equal(fRes.result, 1800n);

    const tcRt = callCatalog(
      arch,
      loadCatalogCode(`catalog/video/smpte_frames_to_tc@0.0.0/${archDir}/code.hex`),
      [new Uint8Array(16)],
      () => ({ [r0]: u64Hex(fRes.result), [r1]: u64Hex(30), [r2]: u64Hex(dfFlag) }),
      false,
    );
    assert.equal(tcRt.result, BigInt(packedTc));

    // 3. OpenTimelineIO JSON RationalTime parse
    const otioRes = callCatalog(
      arch,
      loadCatalogCode(`catalog/video/otio_rational_time_parse@0.0.0/${archDir}/code.hex`),
      [new Uint8Array(16), otioJson],
      ([oOff, sOff]) => ({
        [r0]: `input+0x${oOff!.toString(16)}`,
        [r1]: `input+0x${sOff!.toString(16)}`,
        [r2]: u64Hex(otioJson.length),
      }),
      true,
    );
    assert.equal(otioRes.result, 0n);
    const otioOut = otioRes.imageAfter.slice(otioRes.offsets[0]!, otioRes.offsets[0]! + 16);
    const otioDv = new DataView(otioOut.buffer, otioOut.byteOffset, otioOut.byteLength);
    assert.equal(otioDv.getBigInt64(0, true), -819200n); // -12.5 in Q16.16
    assert.equal(otioDv.getBigInt64(8, true), 1964114n); // 29.97 in Q16.16

    archDigest[arch] = Buffer.concat([yuvOut, rgbRt, edlOut, otioOut]).toString("hex");
  }

  if (x64Host.available) {
    assert.equal(
      archDigest.x64,
      archDigest.arm64,
      "x86-64 and AArch64 Wave 5b video pipeline outputs must match bit-for-bit",
    );
  } else {
    t.skip(`${x64Host.reason} (AArch64 Wave 5b video pipeline verified)`);
  }
});
