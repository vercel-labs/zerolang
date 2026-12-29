import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import test from "node:test";
import { gunzipSync, inflateSync } from "node:zlib";

import { resolveBundleFileOnDisk } from "../src/catalog/layout.ts";
import { readBundle } from "../src/catalog/place.ts";
import { validateBundleDir } from "../src/catalog/validate.ts";
import { verifyCatalogBundle } from "../src/catalog/verify.ts";
import type { CallContext } from "../src/verify/calls.ts";
import { verifyLeaf } from "../src/verify/index.ts";
import { FUNC_V2_PROFILE } from "../src/verify/isa-profile.ts";
import { qualifyCatalog } from "../src/xplat/qualify-catalog.ts";
import { resolveCatalogRef } from "./harness.ts";

const COMPRESS_CRC_BLOCK_BUNDLES = [
  "compress/zlib_stored_encode@0.0.0",
  "compress/gzip_stored_encode@0.0.0",
  "compress/gzip_stored_decode@0.0.0",
  "compress-arm64/zlib_stored_encode@0.0.0",
  "compress-arm64/gzip_stored_encode@0.0.0",
  "compress-arm64/gzip_stored_decode@0.0.0",
] as const;

test("all 6 CRC/Adler-backed deflate container bundles validate, verify with live cases, and pass xplat-qualify", () => {
  for (const rel of COMPRESS_CRC_BLOCK_BUNDLES) {
    const dir = resolveCatalogRef(rel);
    const val = validateBundleDir(dir);
    assert.equal(val.ok, true, `${rel} validate failed: ${val.ok ? "" : JSON.stringify(val.errors)}`);
    const ver = verifyCatalogBundle(dir, true);
    assert.equal(ver.ok, true, `${rel} verify failed: ${ver.ok ? "" : ver.message}`);
  }

  const qual = qualifyCatalog("catalog");
  assert.equal(qual.ok, true);
  assert.equal(qual.unqualified, 0);
  const qualIds = new Set(qual.entries.filter((e) => e.status === "qualified").map((e) => e.id));
  for (const rel of COMPRESS_CRC_BLOCK_BUNDLES) {
    const id = rel.replace(/@0\.0\.0$/, "");
    assert.equal(qualIds.has(id), true, `${id} must be qualified by xplat-qualify`);
  }
});

test("zlib_stored_encode and gzip_stored_encode public vectors round-trip through node:zlib inflateSync / gunzipSync", () => {
  type PublicCases = {
    cases: Array<{
      name: string;
      buffers: { dst: string; src: string };
      params: { dst: { offset: number; len: number }; src: { offset: number; len: number }; src_len: number };
      post: { dst: string };
    }>;
  };
  const zlibCasesPath = resolveBundleFileOnDisk(join("catalog", "compress/x86_64/zlib_stored_encode@0.0.0"), "tests/public.json");
  assert.ok(zlibCasesPath !== null);
  const zlibCases = JSON.parse(
    readFileSync(zlibCasesPath.path, "utf8"),
  ) as PublicCases;
  for (const c of zlibCases.cases) {
    const outBytes = Buffer.from(c.post.dst, "hex").subarray(c.params.dst.offset, c.params.dst.offset + c.params.dst.len);
    const expected = Buffer.from(c.buffers.src, "hex");
    assert.deepEqual(inflateSync(outBytes), expected, `zlib inflateSync failed for ${c.name}`);
  }

  const gzipCasesPath = resolveBundleFileOnDisk(join("catalog", "compress/x86_64/gzip_stored_encode@0.0.0"), "tests/public.json");
  assert.ok(gzipCasesPath !== null);
  const gzipCases = JSON.parse(
    readFileSync(gzipCasesPath.path, "utf8"),
  ) as PublicCases;
  for (const c of gzipCases.cases) {
    const outBytes = Buffer.from(c.post.dst, "hex").subarray(c.params.dst.offset, c.params.dst.offset + c.params.dst.len);
    const expected = Buffer.from(c.buffers.src, "hex");
    assert.deepEqual(gunzipSync(outBytes), expected, `gzip gunzipSync failed for ${c.name}`);
  }
});

test("multi-callee caller closure composing compress/zlib_stored_encode + compress/zlib_hdr_valid enforces src_len + 11 writable span", () => {
  const zlibEnc = readBundle(join("catalog", "compress/x86_64/zlib_stored_encode@0.0.0"));
  const zlibHdr = readBundle(join("catalog", "compress/x86_64/zlib_hdr_valid@0.0.0"));
  if (zlibEnc.ok === false) assert.fail(zlibEnc.message);
  if (zlibHdr.ok === false) assert.fail(zlibHdr.message);

  // Caller (`0x401000`):
  //   0x00: ba 05 00 00 00     mov edx, 5
  //   0x05: e8 f6 00 00 00     call 0x401100 (compress/zlib_stored_encode)
  //   0x0a: be 10 00 00 00     mov esi, 16
  //   0x0f: e8 ec 01 00 00     call 0x401200 (compress/zlib_hdr_valid)
  //   0x14: c3                 ret
  const callerBytes = [
    0xba, 0x05, 0x00, 0x00, 0x00,
    0xe8, 0xf6, 0x00, 0x00, 0x00,
    0xbe, 0x10, 0x00, 0x00, 0x00,
    0xe8, 0xec, 0x01, 0x00, 0x00,
    0xc3,
  ];
  const makeCallerContract = (dstSpan: number, access: "readwrite" | "read", region: "scratch" | "rodata") => ({
    ...zlibHdr.contract,
    id: `test/zlib_pipeline_${String(dstSpan)}_${access}`,
    code_bytes: callerBytes.length,
    abi: {
      ...zlibHdr.contract.abi,
      params: [
        {
          reg: "rdi",
          name: "dst",
          kind: "ptr" as const,
          access,
          regions: [region],
          span_bytes: { op: "const" as const, value: dstSpan },
          align: 1 as const,
          nullable: false,
        },
        {
          reg: "rsi",
          name: "src",
          kind: "ptr" as const,
          access: "read" as const,
          regions: ["buf" as const],
          span_bytes: { op: "const" as const, value: 5 },
          align: 1 as const,
          nullable: false,
        },
      ],
      clobbers: ["rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11", "flags"],
      preserves: ["rbx", "rbp", "rsp", "r12", "r13", "r14", "r15"],
      stack_bytes: 8,
    },
    memory: {
      side_effect_class: "mem_write" as const,
      disjoint_pairs: [["rdi", "rsi"]] as [string, string][],
      writes_only_declared_params: true,
    },
  });
  const callCtx: CallContext = {
    callerRangeId: "caller",
    callerVa: 0x401000,
    targets: [
      { rangeId: "zlib_stored_encode", entryVa: 0x401100, allowedOffsets: [0], contract: zlibEnc.contract, callees: [] },
      { rangeId: "zlib_hdr_valid", entryVa: 0x401200, allowedOffsets: [0], contract: zlibHdr.contract, callees: [] },
    ],
  };

  // Positive: 16-byte readwrite scratch buffer (5 + 11) passes both encode and header check.
  const okRes = verifyLeaf(callerBytes, FUNC_V2_PROFILE, callCtx, makeCallerContract(16, "readwrite", "scratch"));
  assert.equal(okRes.ok, true, okRes.ok ? "" : okRes.message);

  // Negative 1: short 15-byte output buffer fails closed.
  const shortRes = verifyLeaf(callerBytes, FUNC_V2_PROFILE, callCtx, makeCallerContract(15, "readwrite", "scratch"));
  assert.equal(shortRes.ok, false);
  if (!shortRes.ok) assert.equal(shortRes.code, "contract-precondition-failed");

  // Negative 2: read-only rodata output buffer fails closed.
  const roRes = verifyLeaf(callerBytes, FUNC_V2_PROFILE, callCtx, makeCallerContract(16, "read", "rodata"));
  assert.equal(roRes.ok, false);
  if (!roRes.ok) assert.equal(roRes.code, "contract-precondition-failed");
});

test("multi-callee caller closure composing compress/gzip_stored_encode + compress/gzip_stored_decode enforces span and disjointness", () => {
  const gzipEnc = readBundle(join("catalog", "compress/x86_64/gzip_stored_encode@0.0.0"));
  const gzipDec = readBundle(join("catalog", "compress/x86_64/gzip_stored_decode@0.0.0"));
  if (gzipEnc.ok === false) assert.fail(gzipEnc.message);
  if (gzipDec.ok === false) assert.fail(gzipDec.message);

  // Caller (`0x401000`):
  //   0x00: ba 05 00 00 00     mov edx, 5
  //   0x05: e8 f6 00 00 00     call 0x401100 (compress/gzip_stored_encode)
  //   0x0a: ba 1c 00 00 00     mov edx, 28
  //   0x0f: e8 ec 01 00 00     call 0x401200 (compress/gzip_stored_decode)
  //   0x14: c3                 ret
  const callerBytes = [
    0xba, 0x05, 0x00, 0x00, 0x00,
    0xe8, 0xf6, 0x00, 0x00, 0x00,
    0xba, 0x1c, 0x00, 0x00, 0x00,
    0xe8, 0xec, 0x01, 0x00, 0x00,
    0xc3,
  ];
  const makeCallerContract = (dstSpan: number, srcRegion: "buf" | "scratch") => ({
    ...gzipDec.contract,
    id: `test/gzip_pipeline_${String(dstSpan)}_${srcRegion}`,
    code_bytes: callerBytes.length,
    abi: {
      ...gzipDec.contract.abi,
      params: [
        {
          reg: "rdi",
          name: "dst",
          kind: "ptr" as const,
          access: "write" as const,
          regions: ["scratch" as const],
          span_bytes: { op: "const" as const, value: dstSpan },
          align: 1 as const,
          nullable: false,
        },
        {
          reg: "rsi",
          name: "src",
          kind: "ptr" as const,
          access: "read" as const,
          regions: [srcRegion],
          span_bytes: { op: "const" as const, value: 28 },
          align: 1 as const,
          nullable: false,
        },
      ],
      clobbers: ["rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11", "flags"],
      preserves: ["rbx", "rbp", "rsp", "r12", "r13", "r14", "r15"],
      stack_bytes: 8,
    },
    memory: {
      side_effect_class: "mem_write" as const,
      disjoint_pairs: srcRegion === "buf" ? ([["rdi", "rsi"]] as [string, string][]) : ([] as [string, string][]),
      writes_only_declared_params: true,
    },
  });
  const callCtx: CallContext = {
    callerRangeId: "caller",
    callerVa: 0x401000,
    targets: [
      { rangeId: "gzip_stored_encode", entryVa: 0x401100, allowedOffsets: [0], contract: gzipEnc.contract, callees: [] },
      { rangeId: "gzip_stored_decode", entryVa: 0x401200, allowedOffsets: [0], contract: gzipDec.contract, callees: [] },
    ],
  };

  // Positive: disjoint 28-byte scratch dst and 28-byte buf src passes.
  const okRes = verifyLeaf(callerBytes, FUNC_V2_PROFILE, callCtx, makeCallerContract(28, "buf"));
  assert.equal(okRes.ok, true, okRes.ok ? "" : okRes.message);

  // Negative 1: short 27-byte dst fails closed.
  const shortRes = verifyLeaf(callerBytes, FUNC_V2_PROFILE, callCtx, makeCallerContract(27, "buf"));
  assert.equal(shortRes.ok, false);
  if (!shortRes.ok) assert.equal(shortRes.code, "contract-precondition-failed");

  // Negative 2: aliased dst and src in scratch fails closed.
  const aliasRes = verifyLeaf(callerBytes, FUNC_V2_PROFILE, callCtx, makeCallerContract(28, "scratch"));
  assert.equal(aliasRes.ok, false);
  if (!aliasRes.ok) assert.equal(aliasRes.code, "aliasing-unproven");
});
