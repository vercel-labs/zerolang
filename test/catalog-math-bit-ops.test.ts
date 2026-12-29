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

const MATH_BIT_OPS_BUNDLES = [
  "math/is_pow2_u64@0.0.0",
  "math/align_down_u64@0.0.0",
  "math/align_up_u64@0.0.0",
  "math/bit_extract_u64@0.0.0",
  "math/ilog2_u64@0.0.0",
  "math-arm64/is_pow2_u64@0.0.0",
  "math-arm64/align_down_u64@0.0.0",
  "math-arm64/align_up_u64@0.0.0",
  "math-arm64/bit_extract_u64@0.0.0",
  "math-arm64/ilog2_u64@0.0.0",
] as const;

test("all 10 bit manipulation and power-of-two alignment bundles validate, verify, and pass xplat-qualify", () => {
  for (const rel of MATH_BIT_OPS_BUNDLES) {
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
  for (const rel of MATH_BIT_OPS_BUNDLES) {
    const id = rel.replace(/@0\.0\.0$/, "");
    assert.equal(qualIds.has(id), true, `${id} must be qualified by xplat-qualify`);
  }
});

test("calling math/ilog2_u64 enforces callee clobbers and -1..63 return range", () => {
  const loaded = readBundle(join("catalog", "math/ilog2_u64@0.0.0/x86_64"));
  if (loaded.ok === false) assert.fail(loaded.message);

  // Caller (`0x401000`): `mov edi, 1024; call math/ilog2_u64@0x401100; ret`
  const callerBytes = [0xbf, 0x00, 0x04, 0x00, 0x00, 0xe8, 0xf6, 0x00, 0x00, 0x00, 0xc3];
  const makeCallerContract = (preserves: string[], minRet: number, maxRet: number) => ({
    ...loaded.contract,
    id: `test/ilog2_u64_caller_${String(minRet)}_${String(maxRet)}`,
    code_bytes: callerBytes.length,
    abi: {
      ...loaded.contract.abi,
      params: [],
      returns: [{ reg: "rax", name: "log2", kind: "int" as const, width: 64 as const, signed: true, min: minRet, max: maxRet }],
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
        rangeId: "ilog2_u64",
        entryVa: 0x401100,
        allowedOffsets: [0],
        contract: loaded.contract,
        callees: [],
      },
    ],
  };

  // Positive: -1..63 return range and callee-saved preserves passes.
  const okRes = verifyLeaf(
    callerBytes,
    FUNC_V2_PROFILE,
    callCtx,
    makeCallerContract(["rbx", "rbp", "rsp", "r12", "r13", "r14", "r15"], -1, 63),
  );
  assert.equal(okRes.ok, true, okRes.ok ? "" : okRes.message);

  // Negative 1: claiming rdx preserved when callee clobbers rdx fails closed.
  const clobRes = verifyLeaf(
    callerBytes,
    FUNC_V2_PROFILE,
    callCtx,
    makeCallerContract(["rdx", "rbx", "rbp", "rsp", "r12", "r13", "r14", "r15"], -1, 63),
  );
  assert.equal(clobRes.ok, false);

  // Negative 2: claiming unsigned/non-negative return (min: 0) when callee can return -1 fails closed.
  const rangeRes = verifyLeaf(
    callerBytes,
    FUNC_V2_PROFILE,
    callCtx,
    makeCallerContract(["rbx", "rbp", "rsp", "r12", "r13", "r14", "r15"], 0, 63),
  );
  assert.equal(rangeRes.ok, false);
});
