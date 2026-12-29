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

const SHA256_PRIMITIVE_BUNDLES = [
  "crypto/sha256_ch@0.0.0",
  "crypto/sha256_maj@0.0.0",
  "crypto/sha256_big_sigma0@0.0.0",
  "crypto/sha256_big_sigma1@0.0.0",
  "crypto/sha256_small_sigma0@0.0.0",
  "crypto/sha256_small_sigma1@0.0.0",
  "crypto-arm64/sha256_ch@0.0.0",
  "crypto-arm64/sha256_maj@0.0.0",
  "crypto-arm64/sha256_big_sigma0@0.0.0",
  "crypto-arm64/sha256_big_sigma1@0.0.0",
  "crypto-arm64/sha256_small_sigma0@0.0.0",
  "crypto-arm64/sha256_small_sigma1@0.0.0",
] as const;

test("all 12 FIPS 180-4 SHA-256 primitive bundles validate, verify, and pass xplat-qualify", () => {
  for (const rel of SHA256_PRIMITIVE_BUNDLES) {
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
  for (const rel of SHA256_PRIMITIVE_BUNDLES) {
    const id = rel.replace(/@0\.0\.0$/, "");
    assert.equal(qualIds.has(id), true, `${id} must be qualified by xplat-qualify`);
  }
});

test("calling crypto/sha256_big_sigma0 enforces callee clobbers and return range", () => {
  const loaded = readBundle(join("catalog", "crypto/sha256_big_sigma0@0.0.0/x86_64"));
  if (loaded.ok === false) assert.fail(loaded.message);

  // Caller (`0x401000`): `mov edi, 0x6a09e667; call crypto/sha256_big_sigma0@0x401100; ret`
  const callerBytes = [0xbf, 0x67, 0xe6, 0x09, 0x6a, 0xe8, 0xf6, 0x00, 0x00, 0x00, 0xc3];
  const makeCallerContract = (preserves: string[], maxRet: number) => ({
    ...loaded.contract,
    id: `test/sha256_sigma0_caller_${String(maxRet)}`,
    code_bytes: callerBytes.length,
    abi: {
      ...loaded.contract.abi,
      returns: [{ reg: "rax", name: "result", kind: "int" as const, width: 64 as const, signed: false, min: 0, max: maxRet }],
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
        rangeId: "sha256_big_sigma0",
        entryVa: 0x401100,
        allowedOffsets: [0],
        contract: loaded.contract,
        callees: [],
      },
    ],
  };

  // Positive: full u32 return range and callee-saved preserves passes.
  const okRes = verifyLeaf(
    callerBytes,
    FUNC_V2_PROFILE,
    callCtx,
    makeCallerContract(["rbx", "rbp", "rsp", "r12", "r13", "r14", "r15"], 4294967295),
  );
  assert.equal(okRes.ok, true, okRes.ok ? "" : okRes.message);

  // Negative 1: claiming rcx preserved when callee clobbers rcx fails closed.
  const clobRes = verifyLeaf(
    callerBytes,
    FUNC_V2_PROFILE,
    callCtx,
    makeCallerContract(["rcx", "rbx", "rbp", "rsp", "r12", "r13", "r14", "r15"], 4294967295),
  );
  assert.equal(clobRes.ok, false);

  // Negative 2: narrowing caller return range below callee max (0xffff < 0xffffffff) fails closed.
  const rangeRes = verifyLeaf(
    callerBytes,
    FUNC_V2_PROFILE,
    callCtx,
    makeCallerContract(["rbx", "rbp", "rsp", "r12", "r13", "r14", "r15"], 65535),
  );
  assert.equal(rangeRes.ok, false);
});
