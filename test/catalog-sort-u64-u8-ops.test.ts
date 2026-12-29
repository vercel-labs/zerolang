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

const SORT_OPS_BUNDLES = [
  "sort/is_sorted_u64@0.0.0",
  "sort/is_unique_sorted_u64@0.0.0",
  "sort/upper_bound_u64@0.0.0",
  "sort/reverse_u8@0.0.0",
  "sort/dedup_u8@0.0.0",
  "sort-arm64/is_sorted_u64@0.0.0",
  "sort-arm64/is_unique_sorted_u64@0.0.0",
  "sort-arm64/upper_bound_u64@0.0.0",
  "sort-arm64/reverse_u8@0.0.0",
  "sort-arm64/dedup_u8@0.0.0",
] as const;

test("all 10 u64/u8 sort, search, reverse and dedup bundles validate, verify, and pass xplat-qualify", () => {
  for (const rel of SORT_OPS_BUNDLES) {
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
  for (const rel of SORT_OPS_BUNDLES) {
    const id = rel.replace(/@0\.0\.0$/, "");
    assert.equal(qualIds.has(id), true, `${id} must be qualified by xplat-qualify`);
  }
});

test("calling sort/upper_bound_u64 enforces 8-byte aligned 8*len readable arr", () => {
  const loaded = readBundle(join("catalog", "sort/x86_64/upper_bound_u64@0.0.0"));
  if (loaded.ok === false) assert.fail(loaded.message);

  // Caller (`0x401000`): `mov esi, 4; mov edx, 10; call sort/upper_bound_u64@0x401100; ret`
  const callerBytes = [0xbe, 0x04, 0x00, 0x00, 0x00, 0xba, 0x0a, 0x00, 0x00, 0x00, 0xe8, 0xf1, 0x00, 0x00, 0x00, 0xc3];
  const makeCallerContract = (span: number, align: 1 | 8) => ({
    ...loaded.contract,
    id: `test/upper_bound_u64_caller_${String(span)}_${String(align)}`,
    code_bytes: callerBytes.length,
    abi: {
      ...loaded.contract.abi,
      params: [
        {
          reg: "rdi",
          name: "arr",
          kind: "ptr" as const,
          access: "read" as const,
          regions: ["rodata" as const],
          span_bytes: { op: "const" as const, value: span },
          align,
          nullable: false,
        },
      ],
      returns: [{ reg: "rax", name: "index", kind: "int" as const, width: 64 as const, signed: false, min: 0, max: 1024 }],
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
        rangeId: "upper_bound_u64",
        entryVa: 0x401100,
        allowedOffsets: [0],
        contract: loaded.contract,
        callees: [],
      },
    ],
  };

  // Positive: 8-aligned 32-byte arr passes.
  const okRes = verifyLeaf(callerBytes, FUNC_V2_PROFILE, callCtx, makeCallerContract(32, 8));
  assert.equal(okRes.ok, true, okRes.ok ? "" : okRes.message);

  // Negative 1: short 24-byte arr fails closed.
  const shortRes = verifyLeaf(callerBytes, FUNC_V2_PROFILE, callCtx, makeCallerContract(24, 8));
  assert.equal(shortRes.ok, false);
  if (!shortRes.ok) assert.equal(shortRes.code, "contract-precondition-failed");

  // Negative 2: unaligned arr fails closed.
  const alignRes = verifyLeaf(callerBytes, FUNC_V2_PROFILE, callCtx, makeCallerContract(32, 1));
  assert.equal(alignRes.ok, false);
  if (!alignRes.ok) assert.equal(alignRes.code, "contract-precondition-failed");
});
