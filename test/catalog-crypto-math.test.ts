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

const CRYPTO_MATH_BUNDLES = [
  "crypto/ct_xor_buf@0.0.0",
  "crypto/ct_eq_u64@0.0.0",
  "crypto/rotl64@0.0.0",
  "crypto/rotr64@0.0.0",
  "crypto/ct_swap_u64@0.0.0",
  "crypto-arm64/ct_xor_buf@0.0.0",
  "crypto-arm64/ct_eq_u64@0.0.0",
  "crypto-arm64/rotl64@0.0.0",
  "crypto-arm64/rotr64@0.0.0",
  "crypto-arm64/ct_swap_u64@0.0.0",
] as const;

test("all 10 constant-time crypto and saturating math bundles validate, verify, and pass xplat-qualify", () => {
  for (const rel of CRYPTO_MATH_BUNDLES) {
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
  for (const rel of CRYPTO_MATH_BUNDLES) {
    const id = rel.replace(/@0\.0\.0$/, "");
    assert.equal(qualIds.has(id), true, `${id} must be qualified by xplat-qualify`);
  }
});

test("calling crypto/ct_xor_buf enforces writable dst and matching len span (read-only dst fails closed)", () => {
  const loaded = readBundle(join("catalog", "crypto/x86_64/ct_xor_buf@0.0.0"));
  if (loaded.ok === false) assert.fail(loaded.message);

  // Caller (`0x401000`): `mov edx, 16; call crypto/ct_xor_buf@0x401100; ret`
  const callerBytes = [0xba, 0x10, 0x00, 0x00, 0x00, 0xe8, 0xf6, 0x00, 0x00, 0x00, 0xc3];
  const makeCallerContract = (dstAccess: "readwrite" | "read", dstRegion: "scratch" | "rodata") => ({
    ...loaded.contract,
    id: `test/ct_xor_caller_${dstAccess}`,
    code_bytes: callerBytes.length,
    abi: {
      ...loaded.contract.abi,
      params: [
        {
          reg: "rdi",
          name: "dst",
          kind: "ptr" as const,
          access: dstAccess,
          regions: [dstRegion],
          span_bytes: { op: "const" as const, value: 16 },
          align: 1 as const,
          nullable: false,
        },
        {
          reg: "rsi",
          name: "mask",
          kind: "ptr" as const,
          access: "read" as const,
          regions: ["buf" as const],
          span_bytes: { op: "const" as const, value: 16 },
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
        rangeId: "ct_xor_buf",
        entryVa: 0x401100,
        allowedOffsets: [0],
        contract: loaded.contract,
        callees: [],
      },
    ],
  };

  // Positive: writable 16-byte scratch dst passes.
  const okRes = verifyLeaf(callerBytes, FUNC_V2_PROFILE, callCtx, makeCallerContract("readwrite", "scratch"));
  assert.equal(okRes.ok, true, okRes.ok ? "" : okRes.message);

  // Negative: read-only rodata dst fails closed.
  const roRes = verifyLeaf(callerBytes, FUNC_V2_PROFILE, callCtx, makeCallerContract("read", "rodata"));
  assert.equal(roRes.ok, false);
  if (!roRes.ok) assert.equal(roRes.code, "contract-precondition-failed");
});
