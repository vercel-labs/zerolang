import assert from "node:assert/strict";
import { join } from "node:path";
import test from "node:test";

import { readBundle } from "../src/catalog/place.ts";
import { validateBundleDir } from "../src/catalog/validate.ts";
import { verifyCatalogBundle } from "../src/catalog/verify.ts";
import type { CallContext } from "../src/verify/calls.ts";
import { verifyLeaf } from "../src/verify/index.ts";
import { FUNC_V2_PROFILE } from "../src/verify/isa-profile.ts";
import { qualifyCatalog } from "../src/xplat/qualify-catalog.ts";
import { resolveCatalogRef } from "./harness.ts";

const UTF8_MEM_BUFFER_BUNDLES = [
  "mem/count_lines@0.0.0",
  "mem/split_lines@0.0.0",
  "utf8/decode_buf@0.0.0",
  "utf8/encode_buf@0.0.0",
  "mem-arm64/count_lines@0.0.0",
  "mem-arm64/split_lines@0.0.0",
  "utf8-arm64/decode_buf@0.0.0",
  "utf8-arm64/encode_buf@0.0.0",
] as const;

test("all 8 mem line-splitting and utf8 whole-buffer bundles validate, verify with live cases, and pass xplat-qualify", () => {
  for (const rel of UTF8_MEM_BUFFER_BUNDLES) {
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
  for (const rel of UTF8_MEM_BUFFER_BUNDLES) {
    const id = rel.replace(/@0\.0\.0$/, "");
    assert.equal(qualIds.has(id), true, `${id} must be qualified by xplat-qualify`);
  }
});

test("multi-callee caller closure composing mem/line_len + mem/split_lines + mem/trim_crlf_len enforces span, alignment, and disjointness", () => {
  const lineLen = readBundle(join("catalog", "mem/line_len@0.0.0/x86_64"));
  const splitLines = readBundle(join("catalog", "mem/split_lines@0.0.0/x86_64"));
  const trimCrlf = readBundle(join("catalog", "mem/trim_crlf_len@0.0.0/x86_64"));
  if (lineLen.ok === false) assert.fail(lineLen.message);
  if (splitLines.ok === false) assert.fail(splitLines.message);
  if (trimCrlf.ok === false) assert.fail(trimCrlf.message);

  // Caller (`0x401000`):
  //   0x00: be 04 00 00 00     mov esi, 4
  //   0x05: e8 f6 00 00 00     call 0x401100 (mem/line_len)
  //   0x0a: e8 f1 01 00 00     call 0x401200 (mem/split_lines)
  //   0x0f: e8 ec 02 00 00     call 0x401300 (mem/trim_crlf_len)
  //   0x14: c3                 ret
  const callerBytes = [
    0xbe, 0x04, 0x00, 0x00, 0x00,
    0xe8, 0xf6, 0x00, 0x00, 0x00,
    0xe8, 0xf1, 0x01, 0x00, 0x00,
    0xe8, 0xec, 0x02, 0x00, 0x00,
    0xc3,
  ];
  const makeCallerContract = (outSpan: number, outAlign: 1 | 8, bufRegion: "buf" | "scratch") => ({
    ...trimCrlf.contract,
    id: `test/line_pipeline_${String(outSpan)}_${String(outAlign)}_${bufRegion}`,
    code_bytes: callerBytes.length,
    abi: {
      ...trimCrlf.contract.abi,
      params: [
        {
          reg: "rdi",
          name: "buf",
          kind: "ptr" as const,
          access: "read" as const,
          regions: [bufRegion],
          span_bytes: { op: "const" as const, value: 4 },
          align: 1 as const,
          nullable: false,
        },
        {
          reg: "rdx",
          name: "out_pairs",
          kind: "ptr" as const,
          access: "write" as const,
          regions: ["scratch" as const],
          span_bytes: { op: "const" as const, value: outSpan },
          align: outAlign,
          nullable: false,
        },
      ],
      clobbers: ["rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11", "flags"],
      preserves: ["rbx", "rbp", "rsp", "r12", "r13", "r14", "r15"],
      stack_bytes: 8,
    },
    memory: {
      side_effect_class: "mem_write" as const,
      disjoint_pairs: bufRegion === "buf" ? ([["rdi", "rdx"]] as [string, string][]) : ([] as [string, string][]),
      writes_only_declared_params: true,
    },
  });
  const callCtx: CallContext = {
    callerRangeId: "caller",
    callerVa: 0x401000,
    targets: [
      { rangeId: "line_len", entryVa: 0x401100, allowedOffsets: [0], contract: lineLen.contract, callees: [] },
      { rangeId: "split_lines", entryVa: 0x401200, allowedOffsets: [0], contract: splitLines.contract, callees: [] },
      { rangeId: "trim_crlf_len", entryVa: 0x401300, allowedOffsets: [0], contract: trimCrlf.contract, callees: [] },
    ],
  };

  // Positive: disjoint 32-byte, 8-byte-aligned output buffer passes full pipeline.
  const okRes = verifyLeaf(callerBytes, FUNC_V2_PROFILE, callCtx, makeCallerContract(32, 8, "buf"));
  assert.equal(okRes.ok, true, okRes.ok ? "" : okRes.message);

  // Negative 1: short 16-byte out_spans span fails closed.
  const shortRes = verifyLeaf(callerBytes, FUNC_V2_PROFILE, callCtx, makeCallerContract(16, 8, "buf"));
  assert.equal(shortRes.ok, false);
  if (!shortRes.ok) assert.equal(shortRes.code, "contract-precondition-failed");

  // Negative 2: unaligned out_spans (align 1) fails closed.
  const unalignedRes = verifyLeaf(callerBytes, FUNC_V2_PROFILE, callCtx, makeCallerContract(32, 1, "buf"));
  assert.equal(unalignedRes.ok, false);
  if (!unalignedRes.ok) assert.equal(unalignedRes.code, "contract-precondition-failed");

  // Negative 3: buf and out_spans in the same region without disjointness fails closed.
  const aliasRes = verifyLeaf(callerBytes, FUNC_V2_PROFILE, callCtx, makeCallerContract(32, 8, "scratch"));
  assert.equal(aliasRes.ok, false);
  if (!aliasRes.ok) assert.equal(aliasRes.code, "aliasing-unproven");
});

test("multi-callee caller closure composing utf8/encode_buf + utf8/decode_buf enforces 4-byte alignment and span", () => {
  const encodeBuf = readBundle(join("catalog", "utf8/encode_buf@0.0.0/x86_64"));
  const decodeBuf = readBundle(join("catalog", "utf8/decode_buf@0.0.0/x86_64"));
  if (encodeBuf.ok === false) assert.fail(encodeBuf.message);
  if (decodeBuf.ok === false) assert.fail(decodeBuf.message);

  // Caller (`0x401000`): `mov edx, 4; call encode_buf@0x401100; call decode_buf@0x401400; ret`
  const callerBytes = [
    0xba, 0x04, 0x00, 0x00, 0x00,
    0xe8, 0xf6, 0x00, 0x00, 0x00,
    0xe8, 0xf1, 0x03, 0x00, 0x00,
    0xc3,
  ];
  const makeCallerContract = (dstSpan: number, dstAlign: 1 | 4) => ({
    ...decodeBuf.contract,
    id: `test/utf8_pipeline_${String(dstSpan)}_${String(dstAlign)}`,
    code_bytes: callerBytes.length,
    abi: {
      ...decodeBuf.contract.abi,
      params: [
        {
          reg: "rdi",
          name: "dst",
          kind: "ptr" as const,
          access: "write" as const,
          regions: ["scratch" as const],
          span_bytes: { op: "const" as const, value: dstSpan },
          align: dstAlign,
          nullable: false,
        },
        {
          reg: "rsi",
          name: "src",
          kind: "ptr" as const,
          access: "read" as const,
          regions: ["buf" as const],
          span_bytes: { op: "const" as const, value: 16 },
          align: 4 as const,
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
      { rangeId: "encode_buf", entryVa: 0x401100, allowedOffsets: [0], contract: encodeBuf.contract, callees: [] },
      { rangeId: "decode_buf", entryVa: 0x401400, allowedOffsets: [0], contract: decodeBuf.contract, callees: [] },
    ],
  };

  // Positive: 16-byte, 4-byte-aligned disjoint dst passes both encode_buf and decode_buf.
  const okRes = verifyLeaf(callerBytes, FUNC_V2_PROFILE, callCtx, makeCallerContract(16, 4));
  assert.equal(okRes.ok, true, okRes.ok ? "" : okRes.message);

  // Negative 1: unaligned dst (align 1) fails closed on decode_buf.
  const unalignedRes = verifyLeaf(callerBytes, FUNC_V2_PROFILE, callCtx, makeCallerContract(16, 1));
  assert.equal(unalignedRes.ok, false);
  if (!unalignedRes.ok) assert.equal(unalignedRes.code, "contract-precondition-failed");

  // Negative 2: short 8-byte dst span fails closed.
  const shortRes = verifyLeaf(callerBytes, FUNC_V2_PROFILE, callCtx, makeCallerContract(8, 4));
  assert.equal(shortRes.ok, false);
  if (!shortRes.ok) assert.equal(shortRes.code, "contract-precondition-failed");
});
