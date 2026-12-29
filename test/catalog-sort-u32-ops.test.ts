import assert from "node:assert/strict";
import { join } from "node:path";
import test from "node:test";

import { readBundle } from "../src/catalog/place.ts";
import type { PtrParam, RegionId } from "../src/catalog/schema.ts";
import { validateBundleDir } from "../src/catalog/validate.ts";
import { verifyCatalogBundle } from "../src/catalog/verify.ts";
import type { CallContext } from "../src/verify/calls.ts";
import { verifyLeaf } from "../src/verify/index.ts";
import { FUNC_V2_PROFILE } from "../src/verify/isa-profile.ts";
import { parseHexInput } from "../src/verify/parse-hex.ts";
import { qualifyCatalog } from "../src/xplat/qualify-catalog.ts";
import { resolveCatalogRef } from "./harness.ts";

const SORT_U32_BUNDLES = [
  "sort/is_sorted_u32@0.0.0",
  "sort/is_unique_sorted_u32@0.0.0",
  "sort/lower_bound_u32@0.0.0",
  "sort/upper_bound_u32@0.0.0",
  "sort/reverse_u32@0.0.0",
  "sort/dedup_u32@0.0.0",
  "sort-arm64/is_sorted_u32@0.0.0",
  "sort-arm64/is_unique_sorted_u32@0.0.0",
  "sort-arm64/lower_bound_u32@0.0.0",
  "sort-arm64/upper_bound_u32@0.0.0",
  "sort-arm64/reverse_u32@0.0.0",
  "sort-arm64/dedup_u32@0.0.0",
] as const;

test("all 12 u32 sorted-predicate, binary-search, reverse, and dedup bundles validate, verify, and pass xplat-qualify", () => {
  for (const rel of SORT_U32_BUNDLES) {
    const dir = resolveCatalogRef(rel);
    const val = validateBundleDir(dir);
    assert.equal(val.ok, true, `${rel} validate: ${JSON.stringify(val.errors)}`);
    const ver = verifyCatalogBundle(dir, true);
    assert.equal(ver.ok, true, `${rel} verify: ${ver.code} ${ver.message}`);
  }
  const report = qualifyCatalog("catalog");
  assert.equal(report.ok, true);
  assert.equal(report.unqualified, 0);
  const byId = new Map(report.entries.map((e) => [`${e.id}@${e.version}`, e.status]));
  for (const rel of SORT_U32_BUNDLES) {
    assert.equal(byId.get(rel), "qualified", `${rel} must be xplat-qualified`);
  }
});

test("calling sort/reverse_u32 enforces readwrite ptr and 4-byte-scaled span", () => {
  const loaded = readBundle(join("catalog", "sort/x86_64/reverse_u32@0.0.0"));
  assert.equal(loaded.ok, true);
  // 0x401000: mov esi, 4 (5B); call 0x402000 (rel32=0x0ff6, 5B); ret (1B)
  const parsed = parseHexInput("be 04 00 00 00 e8 f6 0f 00 00 c3");
  assert.equal(parsed.ok, true);
  const ctx: CallContext = {
    callerRangeId: "caller",
    callerVa: 0x401000,
    targets: [
      {
        rangeId: "sort/reverse_u32",
        entryVa: 0x402000,
        allowedOffsets: [0],
        contract: loaded.contract,
        callees: [],
      },
    ],
  };
  const ptrParam = loaded.contract.abi.params[0] as PtrParam;
  const makeCallerContract = (access: "read" | "readwrite", regions: RegionId[], spanBytes: number) => ({
    ...loaded.contract,
    id: "test/reverse_u32_caller",
    code_bytes: parsed.bytes.length,
    abi: {
      params: [{ ...ptrParam, access, regions, span_bytes: { op: "const" as const, value: spanBytes } }],
      returns: [{ reg: "rax", name: "count", kind: "int" as const, width: 64 as const, signed: false, min: 0, max: 1024 }],
      clobbers: ["rax", "rcx", "rdx", "rsi", "r8", "r9", "flags"],
      preserves: loaded.contract.abi.preserves.filter((r) => r !== "rsi"),
      stack_bytes: 0,
      stack_align: 8 as const,
    },
  });

  const pos = verifyLeaf(
    parsed.bytes,
    FUNC_V2_PROFILE,
    ctx,
    makeCallerContract("readwrite", ["scratch", "arena", "framebuf", "stack"], 16),
  );
  assert.equal(pos.ok, true, pos.message);

  // Negative 1: passing read-only buf region fails closed.
  const negRo = verifyLeaf(parsed.bytes, FUNC_V2_PROFILE, ctx, makeCallerContract("read", ["buf"], 16));
  assert.equal(negRo.ok, false);

  // Negative 2: undersized 12-byte span (< 4 * 4 = 16 bytes) fails closed.
  const negSpan = verifyLeaf(
    parsed.bytes,
    FUNC_V2_PROFILE,
    ctx,
    makeCallerContract("readwrite", ["scratch", "arena", "framebuf", "stack"], 12),
  );
  assert.equal(negSpan.ok, false);
});
