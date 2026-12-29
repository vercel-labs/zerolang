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

const BASE32_HEX_BUNDLES = [
  "codec/b32_encode_char@0.0.0",
  "codec/b32_decode_char@0.0.0",
  "codec/b32_is_valid@0.0.0",
  "codec/hex_nibble@0.0.0",
  "codec/hex_encode_upper@0.0.0",
  "codec-arm64/b32_encode_char@0.0.0",
  "codec-arm64/b32_decode_char@0.0.0",
  "codec-arm64/b32_is_valid@0.0.0",
  "codec-arm64/hex_nibble@0.0.0",
  "codec-arm64/hex_encode_upper@0.0.0",
] as const;

test("all 10 base32 and hex-variant bundles validate, verify with live cases, and pass xplat-qualify", () => {
  for (const rel of BASE32_HEX_BUNDLES) {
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
  for (const rel of BASE32_HEX_BUNDLES) {
    const id = rel.replace(/@0\.0\.0$/, "");
    assert.equal(qualIds.has(id), true, `${id} must be qualified by xplat-qualify`);
  }
});

test("calling codec/b32_is_valid enforces buffer span >= len (positive 16B passes, negative 8B fails closed)", () => {
  const loaded = readBundle(join("catalog", "codec/x86_64/b32_is_valid@0.0.0"));
  if (loaded.ok === false) assert.fail(loaded.message);

  // Caller (`0x401000`): `mov esi, 16; call b32_is_valid@0x401100; ret`
  const callerBytes = [0xbe, 0x10, 0x00, 0x00, 0x00, 0xe8, 0xf6, 0x00, 0x00, 0x00, 0xc3];
  const makeCallerContract = (span: number) => ({
    ...loaded.contract,
    id: `test/codec_b32_is_valid_caller_${String(span)}`,
    code_bytes: callerBytes.length,
    abi: {
      ...loaded.contract.abi,
      params: [
        {
          reg: "rdi",
          name: "buf",
          kind: "ptr" as const,
          access: "read" as const,
          regions: ["buf" as const],
          span_bytes: { op: "const" as const, value: span },
          align: 1 as const,
          nullable: false,
        },
      ],
      clobbers: ["rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11", "flags"],
      preserves: ["rbx", "rbp", "rsp", "r12", "r13", "r14", "r15"],
      stack_bytes: 8,
    },
  });
  const callCtx: CallContext = {
    callerRangeId: "caller",
    callerVa: 0x401000,
    targets: [
      {
        rangeId: "b32_is_valid",
        entryVa: 0x401100,
        allowedOffsets: [0],
        contract: loaded.contract,
        callees: [],
      },
    ],
  };

  const okRes = verifyLeaf(callerBytes, FUNC_V2_PROFILE, callCtx, makeCallerContract(16));
  assert.equal(okRes.ok, true, okRes.ok ? "" : okRes.message);

  const badRes = verifyLeaf(callerBytes, FUNC_V2_PROFILE, callCtx, makeCallerContract(8));
  assert.equal(badRes.ok, false, "passing an 8-byte span with len=16 to codec/b32_is_valid must fail closed");
  if (!badRes.ok) assert.equal(badRes.code, "contract-precondition-failed");
});
