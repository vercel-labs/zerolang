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

const U128_BUNDLES = [
  "math/u128_add@0.0.0",
  "math/u128_sub@0.0.0",
  "math/u128_cmp@0.0.0",
  "math/u128_shl1@0.0.0",
  "math/u128_shr1@0.0.0",
  "math-arm64/u128_add@0.0.0",
  "math-arm64/u128_sub@0.0.0",
  "math-arm64/u128_cmp@0.0.0",
  "math-arm64/u128_shl1@0.0.0",
  "math-arm64/u128_shr1@0.0.0",
] as const;

test("all 10 fixed-width u128 arithmetic bundles validate, verify, and pass xplat-qualify", () => {
  for (const rel of U128_BUNDLES) {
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
  for (const rel of U128_BUNDLES) {
    const id = rel.replace(/@0\.0\.0$/, "");
    assert.equal(qualIds.has(id), true, `${id} must be qualified by xplat-qualify`);
  }
});

test("calling math/u128_add enforces 16-byte writable aligned out and 16-byte readable a/b", () => {
  const loaded = readBundle(join("catalog", "math/x86_64/u128_add@0.0.0"));
  if (loaded.ok === false) assert.fail(loaded.message);

  // Caller (`0x401000`): `call math/u128_add@0x401100; ret`
  const callerBytes = [0xe8, 0xfb, 0x00, 0x00, 0x00, 0xc3];
  const makeCallerContract = (outSpan: number, outAlign: 1 | 8) => ({
    ...loaded.contract,
    id: `test/u128_add_caller_${String(outSpan)}_${String(outAlign)}`,
    code_bytes: callerBytes.length,
    abi: {
      ...loaded.contract.abi,
      params: [
        {
          reg: "rdi",
          name: "out",
          kind: "ptr" as const,
          access: "write" as const,
          regions: ["scratch" as const],
          span_bytes: { op: "const" as const, value: outSpan },
          align: outAlign,
          nullable: false,
        },
        {
          reg: "rsi",
          name: "a",
          kind: "ptr" as const,
          access: "read" as const,
          regions: ["buf" as const],
          span_bytes: { op: "const" as const, value: 16 },
          align: 8 as const,
          nullable: false,
        },
        {
          reg: "rdx",
          name: "b",
          kind: "ptr" as const,
          access: "read" as const,
          regions: ["rodata" as const],
          span_bytes: { op: "const" as const, value: 16 },
          align: 8 as const,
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
        rangeId: "u128_add",
        entryVa: 0x401100,
        allowedOffsets: [0],
        contract: loaded.contract,
        callees: [],
      },
    ],
  };

  // Positive: 16-byte 8-aligned writable out passes.
  const okRes = verifyLeaf(callerBytes, FUNC_V2_PROFILE, callCtx, makeCallerContract(16, 8));
  assert.equal(okRes.ok, true, okRes.ok ? "" : okRes.message);

  // Negative 1: short 8-byte out fails closed.
  const shortRes = verifyLeaf(callerBytes, FUNC_V2_PROFILE, callCtx, makeCallerContract(8, 8));
  assert.equal(shortRes.ok, false);
  if (!shortRes.ok) assert.equal(shortRes.code, "contract-precondition-failed");

  // Negative 2: unaligned out fails closed.
  const alignRes = verifyLeaf(callerBytes, FUNC_V2_PROFILE, callCtx, makeCallerContract(16, 1));
  assert.equal(alignRes.ok, false);
  if (!alignRes.ok) assert.equal(alignRes.code, "contract-precondition-failed");
});
