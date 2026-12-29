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

const B64_SLEB_GCD_BUNDLES = [
  "codec/sleb128_i64_len@0.0.0",
  "codec/sleb128_encode_i64@0.0.0",
  "codec/b64_encode_block3@0.0.0",
  "codec/b64_decode_block4@0.0.0",
  "math/gcd_u64@0.0.0",
  "codec-arm64/sleb128_i64_len@0.0.0",
  "codec-arm64/sleb128_encode_i64@0.0.0",
  "codec-arm64/b64_encode_block3@0.0.0",
  "codec-arm64/b64_decode_block4@0.0.0",
  "math-arm64/gcd_u64@0.0.0",
] as const;

test("all 10 sleb128, base64 block, and gcd_u64 bundles validate, verify, and pass xplat-qualify", () => {
  for (const rel of B64_SLEB_GCD_BUNDLES) {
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
  for (const rel of B64_SLEB_GCD_BUNDLES) {
    const id = rel.replace(/@0\.0\.0$/, "");
    assert.equal(qualIds.has(id), true, `${id} must be qualified by xplat-qualify`);
  }
});

test("calling codec/b64_encode_block3 enforces 4-byte writable disjoint dst and 3-byte readable src", () => {
  const loaded = readBundle(join("catalog", "codec/x86_64/b64_encode_block3@0.0.0"));
  if (loaded.ok === false) assert.fail(loaded.message);

  // Caller (`0x401000`): `call codec/b64_encode_block3@0x401100; ret`
  const callerBytes = [0xe8, 0xfb, 0x00, 0x00, 0x00, 0xc3];
  const makeCallerContract = (dstSpan: number, srcRegion: "buf" | "scratch", disjoint: [string, string][]) => ({
    ...loaded.contract,
    id: `test/b64_enc_caller_${String(dstSpan)}_${srcRegion}`,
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
          span_bytes: { op: "const" as const, value: 3 },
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
        rangeId: "b64_encode_block3",
        entryVa: 0x401100,
        allowedOffsets: [0],
        contract: loaded.contract,
        callees: [],
      },
    ],
  };

  // Positive: 4-byte writable scratch dst disjoint from 3-byte buf src passes.
  const okRes = verifyLeaf(callerBytes, FUNC_V2_PROFILE, callCtx, makeCallerContract(4, "buf", [["rdi", "rsi"]]));
  assert.equal(okRes.ok, true, okRes.ok ? "" : okRes.message);

  // Negative 1: short 3-byte dst fails closed.
  const shortRes = verifyLeaf(callerBytes, FUNC_V2_PROFILE, callCtx, makeCallerContract(3, "buf", [["rdi", "rsi"]]));
  assert.equal(shortRes.ok, false);
  if (!shortRes.ok) assert.equal(shortRes.code, "contract-precondition-failed");

  // Negative 2: unproven aliasing fails closed.
  const aliasRes = verifyLeaf(callerBytes, FUNC_V2_PROFILE, callCtx, makeCallerContract(4, "scratch", []));
  assert.equal(aliasRes.ok, false);
  if (!aliasRes.ok) assert.equal(aliasRes.code, "aliasing-unproven");
});
