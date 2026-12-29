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

const RNG_SORT_U64_BUNDLES = [
  "rng/xorshift64star@0.0.0",
  "sort/bsearch_u64@0.0.0",
  "sort/lower_bound_u64@0.0.0",
  "sort/reverse_u64@0.0.0",
  "sort/dedup_u64@0.0.0",
  "rng-arm64/xorshift64star@0.0.0",
  "sort-arm64/bsearch_u64@0.0.0",
  "sort-arm64/lower_bound_u64@0.0.0",
  "sort-arm64/reverse_u64@0.0.0",
  "sort-arm64/dedup_u64@0.0.0",
] as const;

test("all 10 xorshift64star and u64 sort/search bundles validate, verify, and pass xplat-qualify", () => {
  for (const rel of RNG_SORT_U64_BUNDLES) {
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
  for (const rel of RNG_SORT_U64_BUNDLES) {
    const id = rel.replace(/@0\.0\.0$/, "");
    assert.equal(qualIds.has(id), true, `${id} must be qualified by xplat-qualify`);
  }
});

test("calling sort/bsearch_u64 enforces 8-byte aligned 8*count buffer span (unaligned or short fails closed)", () => {
  const loaded = readBundle(join("catalog", "sort/x86_64/bsearch_u64@0.0.0"));
  if (loaded.ok === false) assert.fail(loaded.message);

  // Caller (`0x401000`): `mov esi, 4; mov edx, 42; call sort/bsearch_u64@0x401100; ret`
  const callerBytes = [0xbe, 0x04, 0x00, 0x00, 0x00, 0xba, 0x2a, 0x00, 0x00, 0x00, 0xe8, 0xf1, 0x00, 0x00, 0x00, 0xc3];
  const makeCallerContract = (span: number, align: 1 | 8) => ({
    ...loaded.contract,
    id: `test/bsearch_u64_caller_${String(span)}_${String(align)}`,
    code_bytes: callerBytes.length,
    abi: {
      ...loaded.contract.abi,
      params: [
        {
          reg: "rdi",
          name: "arr",
          kind: "ptr" as const,
          access: "read" as const,
          regions: ["buf" as const],
          span_bytes: { op: "const" as const, value: span },
          align,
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
        rangeId: "bsearch_u64",
        entryVa: 0x401100,
        allowedOffsets: [0],
        contract: loaded.contract,
        callees: [],
      },
    ],
  };

  // Positive: 32-byte, 8-byte aligned buffer for count=4 passes.
  const okRes = verifyLeaf(callerBytes, FUNC_V2_PROFILE, callCtx, makeCallerContract(32, 8));
  assert.equal(okRes.ok, true, okRes.ok ? "" : okRes.message);

  // Negative 1: align=1 fails closed.
  const unalignedRes = verifyLeaf(callerBytes, FUNC_V2_PROFILE, callCtx, makeCallerContract(32, 1));
  assert.equal(unalignedRes.ok, false);
  if (!unalignedRes.ok) assert.equal(unalignedRes.code, "contract-precondition-failed");

  // Negative 2: short 24-byte buffer for count=4 (needs 32) fails closed.
  const shortRes = verifyLeaf(callerBytes, FUNC_V2_PROFILE, callCtx, makeCallerContract(24, 8));
  assert.equal(shortRes.ok, false);
  if (!shortRes.ok) assert.equal(shortRes.code, "contract-precondition-failed");
});
