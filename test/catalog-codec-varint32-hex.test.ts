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

const CODEC_VARINT32_HEX_BUNDLES = [
  "codec/zigzag_encode_i32@0.0.0",
  "codec/zigzag_decode_u32@0.0.0",
  "codec/leb128_u32_len@0.0.0",
  "codec/hex_nibble_encode@0.0.0",
  "codec/hex_nibble_decode@0.0.0",
  "codec-arm64/zigzag_encode_i32@0.0.0",
  "codec-arm64/zigzag_decode_u32@0.0.0",
  "codec-arm64/leb128_u32_len@0.0.0",
  "codec-arm64/hex_nibble_encode@0.0.0",
  "codec-arm64/hex_nibble_decode@0.0.0",
] as const;

test("all 10 32-bit ZigZag, LEB128 length and hex nibble codec bundles validate, verify, and pass xplat-qualify", () => {
  for (const rel of CODEC_VARINT32_HEX_BUNDLES) {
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
  for (const rel of CODEC_VARINT32_HEX_BUNDLES) {
    const id = rel.replace(/@0\.0\.0$/, "");
    assert.equal(qualIds.has(id), true, `${id} must be qualified by xplat-qualify`);
  }
});

test("calling codec/leb128_u32_len enforces callee clobbers and 1..5 return range", () => {
  const loaded = readBundle(join("catalog", "codec/leb128_u32_len@0.0.0/x86_64"));
  if (loaded.ok === false) assert.fail(loaded.message);

  // Caller (`0x401000`): `mov edi, 300; call codec/leb128_u32_len@0x401100; ret`
  const callerBytes = [0xbf, 0x2c, 0x01, 0x00, 0x00, 0xe8, 0xf6, 0x00, 0x00, 0x00, 0xc3];
  const makeCallerContract = (preserves: string[], maxRet: number) => ({
    ...loaded.contract,
    id: `test/leb128_u32_len_caller_${String(maxRet)}`,
    code_bytes: callerBytes.length,
    abi: {
      ...loaded.contract.abi,
      params: [],
      returns: [{ reg: "rax", name: "len", kind: "int" as const, width: 64 as const, signed: false, min: 1, max: maxRet }],
      clobbers: ["rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11", "flags"].filter((r) => !preserves.includes(r)),
      preserves,
      stack_bytes: 8,
    },
  });
  const callCtx: CallContext = {
    callerRangeId: "caller",
    callerVa: 0x401000,
    targets: [
      {
        rangeId: "leb128_u32_len",
        entryVa: 0x401100,
        allowedOffsets: [0],
        contract: loaded.contract,
        callees: [],
      },
    ],
  };

  // Positive: 1..5 return range and callee-saved preserves passes.
  const okRes = verifyLeaf(
    callerBytes,
    FUNC_V2_PROFILE,
    callCtx,
    makeCallerContract(["rbx", "rbp", "rsp", "r12", "r13", "r14", "r15"], 5),
  );
  assert.equal(okRes.ok, true, okRes.ok ? "" : okRes.message);

  // Negative 1: claiming rcx preserved when callee clobbers rcx fails closed.
  const clobRes = verifyLeaf(
    callerBytes,
    FUNC_V2_PROFILE,
    callCtx,
    makeCallerContract(["rcx", "rbx", "rbp", "rsp", "r12", "r13", "r14", "r15"], 5),
  );
  assert.equal(clobRes.ok, false);

  // Negative 2: narrowing return max to 4 (< 5) fails closed.
  const rangeRes = verifyLeaf(
    callerBytes,
    FUNC_V2_PROFILE,
    callCtx,
    makeCallerContract(["rbx", "rbp", "rsp", "r12", "r13", "r14", "r15"], 4),
  );
  assert.equal(rangeRes.ok, false);
});
