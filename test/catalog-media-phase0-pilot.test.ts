import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { inflateRawSync, inflateSync } from "node:zlib";

import { DEFAULT_LIMITS, runGuest } from "../src/host/guest-exec.ts";
import { parseHexInput } from "../src/verify/parse-hex.ts";
import { ROOT, runCli } from "./harness.ts";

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

function div255Rounded(t: number): number {
  return (t + 1 + (t >> 8)) >> 8;
}

function referencePipeline(rgb4x4: Uint8Array, overlay4x4: Uint8Array): Uint8Array {
  const rgba = new Uint8Array(16 * 4);
  for (let p = 0; p < 16; p++) {
    rgba[p * 4] = rgb4x4[p * 3]!;
    rgba[p * 4 + 1] = rgb4x4[p * 3 + 1]!;
    rgba[p * 4 + 2] = rgb4x4[p * 3 + 2]!;
    rgba[p * 4 + 3] = 255;
  }
  for (let p = 0; p < 16; p++) {
    const i = p * 4;
    const sa = overlay4x4[i + 3]!;
    const inv = 255 - sa;
    for (let c = 0; c < 3; c++) {
      rgba[i + c] = div255Rounded(overlay4x4[i + c]! * sa + rgba[i + c]! * inv + 127);
    }
    rgba[i + 3] = sa + div255Rounded(rgba[i + 3]! * inv + 127);
  }
  const rgbComp = new Uint8Array(16 * 3);
  for (let p = 0; p < 16; p++) {
    rgbComp[p * 3] = rgba[p * 4]!;
    rgbComp[p * 3 + 1] = rgba[p * 4 + 1]!;
    rgbComp[p * 3 + 2] = rgba[p * 4 + 2]!;
  }
  const rgb2x2 = new Uint8Array(4 * 3);
  for (let oy = 0; oy < 2; oy++) {
    const row0 = (oy * 2) * 4 * 3;
    const row1 = (oy * 2 + 1) * 4 * 3;
    for (let ox = 0; ox < 2; ox++) {
      for (let c = 0; c < 3; c++) {
        const a = rgbComp[row0 + ox * 6 + c]!;
        const b = rgbComp[row0 + ox * 6 + 3 + c]!;
        const d = rgbComp[row1 + ox * 6 + c]!;
        const e = rgbComp[row1 + ox * 6 + 3 + c]!;
        rgb2x2[(oy * 2 + ox) * 3 + c] = (a + b + d + e + 2) >> 2;
      }
    }
  }
  return rgb2x2;
}

function extractFirstIdatPayload(png: Uint8Array): Uint8Array {
  let pos = 8;
  while (pos + 12 <= png.length) {
    const len = ((png[pos]! << 24) | (png[pos + 1]! << 16) | (png[pos + 2]! << 8) | png[pos + 3]!) >>> 0;
    const type = String.fromCharCode(png[pos + 4]!, png[pos + 5]!, png[pos + 6]!, png[pos + 7]!);
    if (type === "IDAT") {
      return png.slice(pos + 8, pos + 8 + len);
    }
    pos += 12 + len;
  }
  throw new Error("no IDAT chunk found");
}

test("Phase 0 deps.json pilot: catalog place --with-deps resolves compress/fixed_huff_litlen DAG on x86-64 and AArch64 and fails closed on insufficient ranges", () => {
  const dir = mkdtempSync(join(tmpdir(), "zl-p0-deps-"));
  try {
    // Positive x86-64 placement
    const x64Proj = join(dir, "proj-x64");
    const c1 = runCli([
      "create", x64Proj,
      "--abi", "zerolang-func-v2",
      "--range", "caller:4096:128",
      "--range", "dep0:4224:128",
      "--range", "top:4352:256",
      "--leaf", "c3",
      "--json",
    ]);
    assert.equal(c1.status, 0, c1.stderr || c1.stdout);

    const p1 = runCli([
      "catalog", "place",
      "--project", x64Proj,
      "--id", "compress/fixed_huff_litlen",
      "--with-deps",
      "--range", "top",
      "--range", "dep0",
      "--compact",
    ]);
    assert.equal(p1.status, 0, p1.stderr || p1.stdout);
    const p1Json = JSON.parse(p1.stdout) as {
      ok: boolean;
      bundle: string;
      range: string;
      placed_deps: Array<{ bundle: string; range: string; reused: boolean }>;
    };
    assert.equal(p1Json.ok, true);
    assert.equal(p1Json.bundle, "compress/fixed_huff_litlen@0.0.0");
    assert.equal(p1Json.range, "top");
    assert.equal(p1Json.placed_deps.length, 1);
    assert.equal(p1Json.placed_deps[0]!.bundle, "compress/bit_rev_u16@0.0.0");
    assert.equal(p1Json.placed_deps[0]!.range, "dep0");
    assert.equal(p1Json.placed_deps[0]!.reused, false);
    const v1 = runCli(["verify", "--project", x64Proj, "--compact"]);
    assert.equal(v1.status, 0, v1.stderr || v1.stdout);

    // Positive AArch64 placement
    const armProj = join(dir, "proj-arm64");
    const c2 = runCli([
      "create", armProj,
      "--target", "linux-aarch64",
      "--abi", "zerolang-func-arm64-v2",
      "--range", "caller:4096:128",
      "--range", "dep0:4224:128",
      "--range", "top:4352:256",
      "--leaf", "c0 03 5f d6",
      "--json",
    ]);
    assert.equal(c2.status, 0, c2.stderr || c2.stdout);

    const p2 = runCli([
      "catalog", "place",
      "--project", armProj,
      "--id", "compress-arm64/fixed_huff_litlen",
      "--with-deps",
      "--range", "top",
      "--range", "dep0",
      "--compact",
    ]);
    assert.equal(p2.status, 0, p2.stderr || p2.stdout);
    const p2Json = JSON.parse(p2.stdout) as {
      ok: boolean;
      bundle: string;
      range: string;
      placed_deps: Array<{ bundle: string; range: string; reused: boolean }>;
    };
    assert.equal(p2Json.ok, true);
    assert.equal(p2Json.bundle, "compress-arm64/fixed_huff_litlen@0.0.0");
    assert.equal(p2Json.range, "top");
    assert.equal(p2Json.placed_deps.length, 1);
    assert.equal(p2Json.placed_deps[0]!.bundle, "compress-arm64/bit_rev_u16@0.0.0");
    assert.equal(p2Json.placed_deps[0]!.range, "dep0");
    assert.equal(p2Json.placed_deps[0]!.reused, false);
    const v2 = runCli(["verify", "--project", armProj, "--compact"]);
    assert.equal(v2.status, 0, v2.stderr || v2.stdout);

    // Negative fail-closed test: only 1 range provided for a 2-bundle DAG
    const negProj = join(dir, "proj-neg");
    const c3 = runCli(["create", negProj, "--abi", "zerolang-func-v2", "--range", "top:4096:256", "--leaf", "c3", "--json"]);
    assert.equal(c3.status, 0, c3.stderr || c3.stdout);
    const p3 = runCli([
      "catalog", "place",
      "--project", negProj,
      "--id", "compress/fixed_huff_litlen",
      "--with-deps",
      "--range", "top",
      "--json",
    ]);
    assert.notEqual(p3.status, 0, "expected fail-closed exit when fewer ranges than DAG nodes are supplied");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("Phase 0 vertical-slice pilot: PNG encode -> header validate -> DEFLATE stored inflate -> RGB8/RGBA8 alpha-over -> 2x2 box resize -> PNG encode -> SSE QA achieves bit-exact x86-64/AArch64/oracle parity", (t) => {
  const x64Host = probeNativeX64Guest();
  if (!x64Host.available) {
    t.skip(x64Host.reason);
    return;
  }
  const rgb4x4 = new Uint8Array(16 * 3);
  for (let i = 0; i < rgb4x4.length; i++) {
    rgb4x4[i] = (i * 19 + 11) & 0xff;
  }
  const overlay4x4 = new Uint8Array(16 * 4);
  for (let p = 0; p < 16; p++) {
    overlay4x4[p * 4] = (p * 17) & 0xff;
    overlay4x4[p * 4 + 1] = (255 - p * 13) & 0xff;
    overlay4x4[p * 4 + 2] = (64 + p * 9) & 0xff;
    overlay4x4[p * 4 + 3] = p % 3 === 0 ? 0 : p % 3 === 1 ? 128 : 255;
  }

  // Step 0: Encode input 4x4 RGB8 image to a PNG using catalog/img/x86_64/write_png_stored@0.0.0
  const writePngCode = loadCatalogCode("catalog/img/x86_64/write_png_stored@0.0.0/x86_64/code.hex");
  const expectedPng4Len = 63 + 4 * (6 + 3 * 4);
  const enc4 = callCatalog(
    "x64",
    writePngCode,
    [rgb4x4, new Uint8Array(expectedPng4Len)],
    ([rgbOff, outOff]) => ({
      rdi: `input+0x${rgbOff!.toString(16)}`,
      rsi: u64Hex(4),
      rdx: u64Hex(4),
      rcx: `input+0x${outOff!.toString(16)}`,
    }),
    true,
  );
  assert.equal(enc4.result, BigInt(expectedPng4Len));
  const inputPng = enc4.imageAfter.slice(enc4.offsets[1]!, enc4.offsets[1]! + expectedPng4Len);
  const idatZlib = extractFirstIdatPayload(inputPng);
  // Raw DEFLATE stream sits after 2-byte zlib header and before 4-byte Adler-32 trailer
  const rawDeflate = idatZlib.slice(2, idatZlib.length - 4);

  const runArchPipeline = (arch: ArchKind): Uint8Array => {
    const nsCmp = arch === "arm64" ? "compress/arm64" : "compress/x86_64";
    const nsImg = arch === "arm64" ? "img/arm64" : "img/x86_64";
    const sub = arch === "arm64" ? "src/aarch64" : "src/x86_64";
    const r0 = arch === "arm64" ? "x0" : "rdi";
    const r1 = arch === "arm64" ? "x1" : "rsi";
    const r2 = arch === "arm64" ? "x2" : "rdx";
    const r3 = arch === "arm64" ? "x3" : "rcx";

    // 1. Validate PNG signature + IHDR color/depth
    const pngHex = (name: string): string =>
      arch === "arm64" ? `catalog/png/arm64/${name}@0.0.0/src/aarch64/${name}.hex` : `catalog/png/x86_64/${name}@0.0.0/x86_64/code.hex`;
    const sigRes = callCatalog(
      arch,
      loadCatalogCode(pngHex("has_signature")),
      [inputPng],
      ([pOff]) => ({ [r0]: `input+0x${pOff!.toString(16)}`, [r1]: u64Hex(inputPng.length) }),
      false,
    );
    assert.equal(sigRes.result, 1n, `${arch} png/has_signature`);

    const cdRes = callCatalog(
      arch,
      loadCatalogCode(pngHex("color_depth_valid")),
      [],
      () => ({ [r0]: u64Hex(inputPng[25]!), [r1]: u64Hex(inputPng[24]!) }),
      false,
    );
    assert.equal(cdRes.result, 1n, `${arch} png/color_depth_valid`);

    // 2. Inflate stored DEFLATE blocks via compress/deflate_stored_decode@0.0.0
    const deflateCode = loadCatalogCode(`catalog/${nsCmp}/deflate_stored_decode@0.0.0/${sub}/deflate_stored_decode.hex`);
    const scanlines = new Uint8Array(4 * (1 + 12));
    let srcPos = 0;
    let dstPos = 0;
    while (srcPos < rawDeflate.length) {
      const rem = rawDeflate.slice(srcPos);
      const blockLen = rem[1]! | (rem[2]! << 8);
      const chunkLen = 5 + blockLen;
      const chunk = rem.slice(0, chunkLen);
      const infRes = callCatalog(
        arch,
        deflateCode,
        [new Uint8Array(chunkLen), chunk],
        ([dstOff, srcOff]) => ({
          [r0]: `input+0x${dstOff!.toString(16)}`,
          [r1]: `input+0x${srcOff!.toString(16)}`,
          [r2]: u64Hex(chunkLen),
        }),
        true,
      );
      assert.equal(infRes.result, BigInt(blockLen), `${arch} deflate_stored_decode block len`);
      scanlines.set(infRes.imageAfter.slice(infRes.offsets[0]!, infRes.offsets[0]! + blockLen), dstPos);
      srcPos += chunkLen;
      dstPos += blockLen;
    }
    assert.equal(dstPos, scanlines.length, `${arch} total inflated scanline bytes`);

    // 3. Validate filter bytes & strip per-row filter byte (stored PNG uses filter 0 = None)
    const filterCode = loadCatalogCode(pngHex("filter_type_valid"));
    const decodedRgb = new Uint8Array(16 * 3);
    for (let y = 0; y < 4; y++) {
      const fByte = scanlines[y * 13]!;
      const fRes = callCatalog(arch, filterCode, [], () => ({ [r0]: u64Hex(fByte) }), false);
      assert.equal(fRes.result, 1n, `${arch} filter_type_valid row ${y}`);
      assert.equal(fByte, 0);
      decodedRgb.set(scanlines.slice(y * 13 + 1, y * 13 + 13), y * 12);
    }

    // 4. Expand RGB8 -> RGBA8 (alpha = 255)
    const toRgbaRes = callCatalog(
      arch,
      loadCatalogCode(`catalog/${nsImg}/rgb8_to_rgba8@0.0.0/${sub}/rgb8_to_rgba8.hex`),
      [new Uint8Array(16 * 4), decodedRgb],
      ([dstOff, srcOff]) => ({
        [r0]: `input+0x${dstOff!.toString(16)}`,
        [r1]: `input+0x${srcOff!.toString(16)}`,
        [r2]: u64Hex(16),
        [r3]: u64Hex(255),
      }),
      true,
    );
    assert.equal(toRgbaRes.result, 0n);
    const rgbaBuf = toRgbaRes.imageAfter.slice(toRgbaRes.offsets[0]!, toRgbaRes.offsets[0]! + 64);

    // 5. Composite translucent overlay via img/rgba8_alpha_over@0.0.0
    const overRes = callCatalog(
      arch,
      loadCatalogCode(`catalog/${nsImg}/rgba8_alpha_over@0.0.0/${sub}/rgba8_alpha_over.hex`),
      [rgbaBuf, overlay4x4],
      ([dstOff, srcOff]) => ({
        [r0]: `input+0x${dstOff!.toString(16)}`,
        [r1]: `input+0x${srcOff!.toString(16)}`,
        [r2]: u64Hex(16),
      }),
      true,
    );
    assert.equal(overRes.result, 0n);
    const compRgba = overRes.imageAfter.slice(overRes.offsets[0]!, overRes.offsets[0]! + 64);

    // 6. Pack RGBA8 -> RGB8
    const toRgbRes = callCatalog(
      arch,
      loadCatalogCode(`catalog/${nsImg}/rgba8_to_rgb8@0.0.0/${sub}/rgba8_to_rgb8.hex`),
      [new Uint8Array(16 * 3), compRgba],
      ([dstOff, srcOff]) => ({
        [r0]: `input+0x${dstOff!.toString(16)}`,
        [r1]: `input+0x${srcOff!.toString(16)}`,
        [r2]: u64Hex(16),
      }),
      true,
    );
    assert.equal(toRgbRes.result, 0n);
    const compRgb = toRgbRes.imageAfter.slice(toRgbRes.offsets[0]!, toRgbRes.offsets[0]! + 48);

    // 7. Downsample 4x4 -> 2x2 via img/box_downsample2x_rgb8@0.0.0 (2 output rows of 2 pixels)
    const boxCode = loadCatalogCode(`catalog/${nsImg}/box_downsample2x_rgb8@0.0.0/${sub}/box_downsample2x_rgb8.hex`);
    const rgb2x2 = new Uint8Array(4 * 3);
    for (let oy = 0; oy < 2; oy++) {
      const row0 = compRgb.slice((oy * 2) * 12, (oy * 2 + 1) * 12);
      const row1 = compRgb.slice((oy * 2 + 1) * 12, (oy * 2 + 2) * 12);
      const boxRes = callCatalog(
        arch,
        boxCode,
        [new Uint8Array(6), row0, row1],
        ([dstOff, r0Off, r1Off]) => ({
          [r0]: `input+0x${dstOff!.toString(16)}`,
          [r1]: `input+0x${r0Off!.toString(16)}`,
          [r2]: `input+0x${r1Off!.toString(16)}`,
          [r3]: u64Hex(2),
        }),
        true,
      );
      assert.equal(boxRes.result, 0n);
      rgb2x2.set(boxRes.imageAfter.slice(boxRes.offsets[0]!, boxRes.offsets[0]! + 6), oy * 6);
    }
    return rgb2x2;
  };

  const expected2x2 = referencePipeline(rgb4x4, overlay4x4);
  const x64Out = runArchPipeline("x64");
  const arm64Out = runArchPipeline("arm64");

  // 8. Re-encode 2x2 output back to a valid PNG and verify zlib.inflateSync recovers exact scanlines
  const expectedPng2Len = 63 + 2 * (6 + 3 * 2);
  const enc2 = callCatalog(
    "x64",
    writePngCode,
    [x64Out, new Uint8Array(expectedPng2Len)],
    ([rgbOff, outOff]) => ({
      rdi: `input+0x${rgbOff!.toString(16)}`,
      rsi: u64Hex(2),
      rdx: u64Hex(2),
      rcx: `input+0x${outOff!.toString(16)}`,
    }),
    true,
  );
  assert.equal(enc2.result, BigInt(expectedPng2Len));
  const outputPng = enc2.imageAfter.slice(enc2.offsets[1]!, enc2.offsets[1]! + expectedPng2Len);
  const inflated2x2 = inflateSync(extractFirstIdatPayload(outputPng));
  assert.equal(inflated2x2.length, 2 * (1 + 6));
  assert.deepEqual(Array.from(inflated2x2.slice(1, 7)), Array.from(expected2x2.slice(0, 6)));
  assert.deepEqual(Array.from(inflated2x2.slice(8, 14)), Array.from(expected2x2.slice(6, 12)));

  // 9. Visual QA via img/sse_u8@0.0.0 and img-arm64/sse_u8@0.0.0: exact SSE == 0 parity + non-zero on tamper
  const sseX64 = callCatalog(
    "x64",
    loadCatalogCode("catalog/img/x86_64/sse_u8@0.0.0/src/x86_64/sse_u8.hex"),
    [x64Out, expected2x2],
    ([aOff, bOff]) => ({ rdi: `input+0x${aOff!.toString(16)}`, rsi: `input+0x${bOff!.toString(16)}`, rdx: u64Hex(12) }),
    false,
  );
  assert.equal(sseX64.result, 0n, "x86-64 output must match oracle with SSE=0");

  const sseParity = callCatalog(
    "arm64",
    loadCatalogCode("catalog/img/arm64/sse_u8@0.0.0/src/aarch64/sse_u8.hex"),
    [arm64Out, x64Out],
    ([aOff, bOff]) => ({ x0: `input+0x${aOff!.toString(16)}`, x1: `input+0x${bOff!.toString(16)}`, x2: u64Hex(12) }),
    false,
  );
  assert.equal(sseParity.result, 0n, "AArch64 output must match x86-64 bit-for-bit with SSE=0");

  const perturbed = Uint8Array.from(expected2x2);
  perturbed[0] = (perturbed[0]! + 5) & 0xff;
  const sseDiff = callCatalog(
    "x64",
    loadCatalogCode("catalog/img/x86_64/sse_u8@0.0.0/src/x86_64/sse_u8.hex"),
    [perturbed, expected2x2],
    ([aOff, bOff]) => ({ rdi: `input+0x${aOff!.toString(16)}`, rsi: `input+0x${bOff!.toString(16)}`, rdx: u64Hex(12) }),
    false,
  );
  assert.equal(sseDiff.result, 25n, "SSE must detect a 5-unit channel perturbation as 25");
});

test("Phase 0 inflate kernels: bit_read_lsb -> fixed_huff_litlen -> lz77_copy_backref decode a real RFC 1951 fixed-Huffman stream identically on x86-64 and AArch64", (t) => {
  // Real RFC 1951 fixed-Huffman block encoding "ABABABAB":
  // BFINAL=1 (1b), BTYPE=01 (2b), lit 'A'=65 (8b), lit 'B'=66 (8b),
  // len=6 => sym 260 (7b, 0 extra), dist=2 => dist-code 1 (5b, 0 extra), EOB=256 (7b) => 38 bits (5 bytes)
  const bits: number[] = [];
  const pushLsb = (val: number, width: number): void => {
    for (let i = 0; i < width; i++) bits.push((val >>> i) & 1);
  };
  const pushMsb = (val: number, width: number): void => {
    for (let i = width - 1; i >= 0; i--) bits.push((val >>> i) & 1);
  };
  pushLsb(1, 1); // BFINAL = 1
  pushLsb(1, 2); // BTYPE = 01 (fixed Huffman)
  pushMsb(65 + 48, 8); // literal 'A' (65 -> 0b01110001)
  pushMsb(66 + 48, 8); // literal 'B' (66 -> 0b01110010)
  pushMsb(260 - 256, 7); // length 6 -> symbol 260 (0b0000100)
  pushMsb(1, 5); // distance 2 -> distance code 1 (0b00001)
  pushMsb(0, 7); // EOB -> symbol 256 (0b0000000)

  const stream = new Uint8Array(Math.ceil(bits.length / 8));
  for (let i = 0; i < bits.length; i++) {
    if (bits[i] === 1) stream[i >> 3]! |= 1 << (i & 7);
  }
  const expectedText = inflateRawSync(stream).toString("ascii");
  assert.equal(expectedText, "ABABABAB");

  const x64Host = probeNativeX64Guest();
  const arches: readonly ArchKind[] = x64Host.available ? ["arm64", "x64"] : ["arm64"];
  for (const arch of arches) {
    const ns = arch === "arm64" ? "compress/arm64" : "compress/x86_64";
    const sub = arch === "arm64" ? "src/aarch64" : "src/x86_64";
    const r0 = arch === "arm64" ? "x0" : "rdi";
    const r1 = arch === "arm64" ? "x1" : "rsi";
    const r2 = arch === "arm64" ? "x2" : "rdx";
    const r3 = arch === "arm64" ? "x3" : "rcx";
    const r4 = arch === "arm64" ? "x4" : "r8";
    const r5 = arch === "arm64" ? "x5" : "r9";

    const readCode = loadCatalogCode(`catalog/${ns}/bit_read_lsb@0.0.0/${sub}/bit_read_lsb.hex`);
    const huffCode = loadCatalogCode(`catalog/${ns}/fixed_huff_litlen@0.0.0/${sub}/fixed_huff_litlen.hex`);
    const lzCode = loadCatalogCode(`catalog/${ns}/lz77_copy_backref@0.0.0/${sub}/lz77_copy_backref.hex`);

    const readBits = (pos: number, n: number): number => {
      const res = callCatalog(
        arch,
        readCode,
        [stream],
        ([sOff]) => ({
          [r0]: `input+0x${sOff!.toString(16)}`,
          [r1]: u64Hex(stream.length),
          [r2]: u64Hex(pos),
          [r3]: u64Hex(n),
        }),
        false,
      );
      assert.ok(res.result >= 0n, `${arch} bit_read_lsb failed at pos=${pos}`);
      return Number(res.result);
    };

    const padded = new Uint8Array(stream.length + 2);
    padded.set(stream);
    const readPaddedBits = (pos: number, n: number): number => {
      const res = callCatalog(
        arch,
        readCode,
        [padded],
        ([sOff]) => ({
          [r0]: `input+0x${sOff!.toString(16)}`,
          [r1]: u64Hex(padded.length),
          [r2]: u64Hex(pos),
          [r3]: u64Hex(n),
        }),
        false,
      );
      assert.ok(res.result >= 0n);
      return Number(res.result);
    };

    let bitPos = 0;
    assert.equal(readBits(bitPos, 1), 1); bitPos += 1; // BFINAL
    assert.equal(readBits(bitPos, 2), 1); bitPos += 2; // BTYPE=01

    let out = new Uint8Array(16);
    let outPos = 0;
    for (let step = 0; step < 16; step++) {
      const peek9 = readPaddedBits(bitPos, 9);
      const hRes = callCatalog(arch, huffCode, [], () => ({ [r0]: u64Hex(peek9) }), false);
      assert.ok(hRes.result >= 0n, `${arch} fixed_huff_litlen failed`);
      const packed = Number(hRes.result);
      const sym = packed >>> 8;
      const nbits = packed & 0xff;
      bitPos += nbits;
      if (sym === 256) break;
      if (sym < 256) {
        out[outPos++] = sym;
      } else {
        assert.equal(sym, 260); // len = 6
        const distCodeMsb = readPaddedBits(bitPos, 5);
        bitPos += 5;
        // 5-bit reverse of 0b00001 (MSB) = 0b10000 -> wait: code 1 in MSB has LSB value 0b10000 = 16 -> dist = 2
        const distRev = callCatalog(
          arch,
          loadCatalogCode(`catalog/${ns}/bit_rev_u16@0.0.0/${sub}/bit_rev_u16.hex`),
          [],
          () => ({ [r0]: u64Hex(distCodeMsb), [r1]: u64Hex(5) }),
          false,
        );
        assert.equal(distRev.result, 1n);
        const dist = Number(distRev.result) + 1;
        const copyRes = callCatalog(
          arch,
          lzCode,
          [out],
          ([oOff]) => ({
            [r0]: `input+0x${oOff!.toString(16)}`,
            [r1]: u64Hex(out.length),
            [r2]: u64Hex(outPos),
            [r3]: u64Hex(dist),
            [r4]: u64Hex(6),
            ...(arch === "x64" ? {} : { [r5]: u64Hex(0) }),
          }),
          true,
        );
        assert.equal(copyRes.result, BigInt(outPos + 6), `${arch} lz77_copy_backref`);
        out = copyRes.imageAfter.slice(copyRes.offsets[0]!, copyRes.offsets[0]! + out.length);
        outPos += 6;
      }
    }
    assert.equal(Buffer.from(out.slice(0, outPos)).toString("ascii"), expectedText);
  }
  if (!x64Host.available) {
    t.skip(`${x64Host.reason} (AArch64 inflate verified)`);
  }
});
