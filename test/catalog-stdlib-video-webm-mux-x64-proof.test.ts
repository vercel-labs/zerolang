import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";
import { scanCatalogSpecStrength } from "../scripts/check-spec-strength.ts";
import { validateBundleDir } from "../src/catalog/validate.ts";
import { evaluateCasesJson } from "../src/experimental/prove/eval.ts";
import { parseAndValidateSpec } from "../src/experimental/prove/schema.ts";

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const BUNDLE_DIR = join(ROOT, "catalog", "video", "webm_mux_write@0.0.0");

function metaHex(w: number, h: number, ts: number, kf: number): string {
  const b = Buffer.alloc(16);
  b.writeUInt32LE(w >>> 0, 0);
  b.writeUInt32LE(h >>> 0, 4);
  b.writeUInt32LE(ts >>> 0, 8);
  b.writeUInt32LE(kf >>> 0, 12);
  return b.toString("hex");
}

function buildExpectedWebm(frame: Uint8Array, w: number, h: number, ts: number, kf: number): string {
  const out = Buffer.alloc(4096);
  // EBML header (0..35)
  out.writeUInt32LE(0xa3df451a, 0);
  out.writeUInt32LE(0x8186429f, 4);
  out.writeUInt32LE(0x81f74201, 8);
  out.writeUInt32LE(0x81f24201, 12);
  out.writeUInt32LE(0x81f34204, 16);
  out.writeUInt32LE(0x84824208, 20);
  out.writeUInt32LE(0x6d626577, 24);
  out.writeUInt32LE(0x02818742, 28);
  out.writeUInt32LE(0x02818542, 32);
  // Segment (36..43)
  out.writeUInt32LE(0x67805318, 36);
  const segSz = 69 + frame.length;
  out[40] = 0x10; out[41] = 0x00; out[42] = (segSz >>> 8) & 0xff; out[43] = segSz & 0xff;
  // Info + Tracks (44..89)
  out.writeUInt32LE(0x66a94915, 44);
  out.writeUInt32LE(0xb1d72a87, 48);
  out.writeUInt32LE(0x40420f83, 52);
  out.writeUInt32LE(0x6bae5416, 56);
  out.writeUInt32LE(0xd79bae9d, 60);
  out.writeUInt32LE(0xc5730181, 64);
  out.writeUInt32LE(0x81830181, 68);
  out.writeUInt32LE(0x56858601, 72);
  out.writeUInt32LE(0x3850565f, 76);
  out.writeUInt32LE(0x82b088e0, 80);
  out[84] = (w >>> 8) & 0xff; out[85] = w & 0xff;
  out[86] = 0xba; out[87] = 0x82;
  out[88] = (h >>> 8) & 0xff; out[89] = h & 0xff;
  // Cluster (90..112)
  out.writeUInt32LE(0x75b6431f, 90);
  const cluSz = 15 + frame.length;
  out[94] = 0x10; out[95] = 0x00; out[96] = (cluSz >>> 8) & 0xff; out[97] = cluSz & 0xff;
  out[98] = 0xe7; out[99] = 0x84;
  out.writeUInt32BE(ts >>> 0, 100);
  out[104] = 0xa3;
  const blkSz = 4 + frame.length;
  out[105] = 0x10; out[106] = 0x00; out[107] = (blkSz >>> 8) & 0xff; out[108] = blkSz & 0xff;
  out[109] = 0x81; out[110] = 0x00; out[111] = 0x00; out[112] = (kf << 7) & 0xff;
  Buffer.from(frame).copy(out, 113);
  return out.toString("hex");
}

describe("catalog/video/webm_mux_write x86_64 full-functional proof", () => {
  it("validates sealed bundle with x86_64 spec and 5-cutpoint proof hints", () => {
    const res = validateBundleDir(BUNDLE_DIR);
    assert.equal(res.ok, true, res.ok ? "" : JSON.stringify(res));
    assert.equal(existsSync(join(BUNDLE_DIR, "x86_64", "spec.json")), true);
    assert.equal(existsSync(join(BUNDLE_DIR, "x86_64", "proof.json")), true);
    const hints = JSON.parse(readFileSync(join(BUNDLE_DIR, "x86_64", "proof.json"), "utf8"));
    assert.equal(hints.target, "linux-x86_64");
    assert.ok(Array.isArray(hints.invariants) && hints.invariants.length === 5);
  });

  it("classifies x86_64 obligation as strong memory-coupled and non-safety-only", () => {
    const scan = scanCatalogSpecStrength(join(ROOT, "catalog"));
    const id = "video/webm_mux_write@0.0.0:linux-x86_64";
    assert.equal(scan.safetyOnlyIds.includes(id), false, `${id} must not be safety-only`);
    assert.equal(scan.vacuousIds.includes(id), false, `${id} must not be vacuous`);
  });

  it("evaluates concretely on valid keyframe/inter-frame and invalid length/capacity/metadata cases", () => {
    const manifest = JSON.parse(readFileSync(join(BUNDLE_DIR, "manifest.json"), "utf8"));
    const specText = readFileSync(join(BUNDLE_DIR, "x86_64", "spec.json"), "utf8");
    const loaded = parseAndValidateSpec(specText, JSON.stringify(manifest.arches.x86_64.contract));
    assert.equal(loaded.ok, true, loaded.ok ? "" : loaded.message);

    const zero4k = "00".repeat(4096);
    const frame2 = Uint8Array.from([0xab, 0xcd]);
    const frame1 = Uint8Array.from([0x5a]);
    const kfOut = buildExpectedWebm(frame2, 320, 240, 1000, 1);
    const interOut = buildExpectedWebm(frame1, 640, 480, 0x01020304, 0);

    const cases = [
      {
        name: "valid_keyframe",
        inputs: { frame_hex: "abcd", frame_len: 2, meta_hex: metaHex(320, 240, 1000, 1), out_buf_hex: zero4k, out_cap: 256 },
        expected: { status: "115", out_buf_post_hex: kfOut },
      },
      {
        name: "valid_interframe",
        inputs: { frame_hex: "5a", frame_len: 1, meta_hex: metaHex(640, 480, 0x01020304, 0), out_buf_hex: zero4k, out_cap: 128 },
        expected: { status: "114", out_buf_post_hex: interOut },
      },
      {
        name: "zero_frame_len",
        inputs: { frame_hex: "", frame_len: 0, meta_hex: metaHex(320, 240, 0, 1), out_buf_hex: zero4k, out_cap: 256 },
        expected: { status: "0xffffffffffffffff", out_buf_post_hex: zero4k },
      },
      {
        name: "cap_too_small",
        inputs: { frame_hex: "ab".repeat(20), frame_len: 20, meta_hex: metaHex(320, 240, 0, 1), out_buf_hex: zero4k, out_cap: 128 },
        expected: { status: "0xffffffffffffffff", out_buf_post_hex: zero4k },
      },
      {
        name: "zero_width",
        inputs: { frame_hex: "ab", frame_len: 1, meta_hex: metaHex(0, 240, 0, 1), out_buf_hex: zero4k, out_cap: 256 },
        expected: { status: "0xffffffffffffffff", out_buf_post_hex: zero4k },
      },
      {
        name: "bad_kf_flag",
        inputs: { frame_hex: "ab", frame_len: 1, meta_hex: metaHex(320, 240, 0, 2), out_buf_hex: zero4k, out_cap: 256 },
        expected: { status: "0xffffffffffffffff", out_buf_post_hex: zero4k },
      },
    ];
    const evalRes = evaluateCasesJson(loaded.spec, JSON.stringify({ cases }));
    assert.equal(evalRes.ok, true, evalRes.ok ? "" : JSON.stringify(evalRes));
    assert.equal(evalRes.passed, cases.length);

    // Negative controls: corruption in any header byte, past payload byte 2, or in untouched tail MUST fail spec!
    const frame4 = Uint8Array.from([0x11, 0x22, 0x33, 0x44]);
    const valid4Hex = buildExpectedWebm(frame4, 320, 240, 1000, 1);
    const flipByte = (hex: string, byteOff: number): string => {
      const b = Buffer.from(hex, "hex");
      b[byteOff] = ((b[byteOff] ?? 0) ^ 0xff) & 0xff;
      return b.toString("hex");
    };
    const corruptCases = [
      { name: "corrupt_ebml_byte20", out: flipByte(valid4Hex, 20) },
      { name: "corrupt_info_byte50", out: flipByte(valid4Hex, 50) },
      { name: "corrupt_simpleblock_byte110", out: flipByte(valid4Hex, 110) },
      { name: "corrupt_payload_byte3", out: flipByte(valid4Hex, 115) },
      { name: "corrupt_untouched_tail", out: flipByte(valid4Hex, 117) },
    ];
    for (const cc of corruptCases) {
      const neg = evaluateCasesJson(
        loaded.spec,
        JSON.stringify({
          cases: [
            {
              name: cc.name,
              inputs: { frame_hex: "11223344", frame_len: 4, meta_hex: metaHex(320, 240, 1000, 1), out_buf_hex: zero4k, out_cap: 256 },
              expected: { status: "117", out_buf_post_hex: cc.out },
            },
          ],
        }),
      );
      assert.equal(neg.ok, false, `${cc.name} must be rejected by spec`);
    }
  });
});
