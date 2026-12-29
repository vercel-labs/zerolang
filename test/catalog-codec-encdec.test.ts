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

const CODEC_BUNDLES = [
  "codec/zigzag_encode_i64@0.0.0",
  "codec/zigzag_decode_u64@0.0.0",
  "codec/leb128_u64_len@0.0.0",
  "codec/leb128_encode_u64@0.0.0",
  "codec/hex_encode@0.0.0",
  "codec-arm64/zigzag_encode_i64@0.0.0",
  "codec-arm64/zigzag_decode_u64@0.0.0",
  "codec-arm64/leb128_u64_len@0.0.0",
  "codec-arm64/leb128_encode_u64@0.0.0",
  "codec-arm64/hex_encode@0.0.0",
] as const;

test("all 10 zigzag, leb128, and hex_encode codec bundles validate, verify with live cases, and pass xplat-qualify", () => {
  for (const rel of CODEC_BUNDLES) {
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
  for (const rel of CODEC_BUNDLES) {
    const id = rel.replace(/@0\.0\.0$/, "");
    assert.equal(qualIds.has(id), true, `${id} must be qualified by xplat-qualify`);
  }
});

test("calling codec/hex_encode enforces 2*len writable disjoint dst (short dst or aliasing fails closed)", () => {
  const loaded = readBundle(join("catalog", "codec/x86_64/hex_encode@0.0.0"));
  if (loaded.ok === false) assert.fail(loaded.message);

  // Caller (`0x401000`): `mov edx, 4; call codec/hex_encode@0x401100; ret`
  const callerBytes = [0xba, 0x04, 0x00, 0x00, 0x00, 0xe8, 0xf6, 0x00, 0x00, 0x00, 0xc3];
  const makeCallerContract = (dstSpan: number, srcRegion: "buf" | "scratch", disjoint: [string, string][]) => ({
    ...loaded.contract,
    id: `test/hex_encode_caller_${String(dstSpan)}_${srcRegion}`,
    code_bytes: callerBytes.length,
    abi: {
      ...loaded.contract.abi,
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
          span_bytes: { op: "const" as const, value: 4 },
          align: 1 as const,
          nullable: false,
        },
      ],
      clobbers: ["rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11", "flags"],
      preserves: ["rbx", "rbp", "rsp", "r12", "r13", "r14", "r15"],
      stack_bytes: 8,
    },
    memory: {
      ...loaded.contract.memory,
      disjoint_pairs: disjoint,
    },
  });
  const callCtx: CallContext = {
    callerRangeId: "caller",
    callerVa: 0x401000,
    targets: [
      {
        rangeId: "hex_encode",
        entryVa: 0x401100,
        allowedOffsets: [0],
        contract: loaded.contract,
        callees: [],
      },
    ],
  };

  // Positive: 8-byte writable scratch dst disjoint from 4-byte buf src passes.
  const okRes = verifyLeaf(callerBytes, FUNC_V2_PROFILE, callCtx, makeCallerContract(8, "buf", [["rdi", "rsi"]]));
  assert.equal(okRes.ok, true, okRes.ok ? "" : okRes.message);

  // Negative 1: short 7-byte dst for len=4 (needs 8) fails closed.
  const shortRes = verifyLeaf(callerBytes, FUNC_V2_PROFILE, callCtx, makeCallerContract(7, "buf", [["rdi", "rsi"]]));
  assert.equal(shortRes.ok, false);
  if (!shortRes.ok) assert.equal(shortRes.code, "contract-precondition-failed");

  // Negative 2: aliasing scratch/scratch without disjointness fails closed.
  const aliasRes = verifyLeaf(callerBytes, FUNC_V2_PROFILE, callCtx, makeCallerContract(8, "scratch", []));
  assert.equal(aliasRes.ok, false);
  if (!aliasRes.ok) assert.equal(aliasRes.code, "aliasing-unproven");
});
