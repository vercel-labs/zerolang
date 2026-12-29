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

const HEAP_BITSET_BUNDLES = [
  "buf/bitset_test@0.0.0",
  "buf/bitset_set@0.0.0",
  "buf/bitset_clear@0.0.0",
  "buf/heap_u64_sift_up@0.0.0",
  "buf/heap_u64_sift_down@0.0.0",
  "buf-arm64/bitset_test@0.0.0",
  "buf-arm64/bitset_set@0.0.0",
  "buf-arm64/bitset_clear@0.0.0",
  "buf-arm64/heap_u64_sift_up@0.0.0",
  "buf-arm64/heap_u64_sift_down@0.0.0",
] as const;

test("all 10 bitset and binary min-heap u64 bundles validate, verify, and pass xplat-qualify", () => {
  for (const rel of HEAP_BITSET_BUNDLES) {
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
  for (const rel of HEAP_BITSET_BUNDLES) {
    const id = rel.replace(/@0\.0\.0$/, "");
    assert.equal(qualIds.has(id), true, `${id} must be qualified by xplat-qualify`);
  }
});

test("calling buf/heap_u64_sift_down enforces writable 8-byte aligned 8*count array (read-only or unaligned fails closed)", () => {
  const loaded = readBundle(join("catalog", "buf/x86_64/heap_u64_sift_down@0.0.0"));
  if (loaded.ok === false) assert.fail(loaded.message);

  // Caller (`0x401000`): `mov esi, 5; xor edx, edx; call buf/heap_u64_sift_down@0x401100; ret`
  const callerBytes = [0xbe, 0x05, 0x00, 0x00, 0x00, 0x31, 0xd2, 0xe8, 0xf4, 0x00, 0x00, 0x00, 0xc3];
  const makeCallerContract = (access: "readwrite" | "read", region: "scratch" | "rodata", align: 1 | 8) => ({
    ...loaded.contract,
    id: `test/heap_sift_down_caller_${access}_${String(align)}`,
    code_bytes: callerBytes.length,
    abi: {
      ...loaded.contract.abi,
      params: [
        {
          reg: "rdi",
          name: "arr",
          kind: "ptr" as const,
          access,
          regions: [region],
          span_bytes: { op: "const" as const, value: 40 },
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
        rangeId: "heap_u64_sift_down",
        entryVa: 0x401100,
        allowedOffsets: [0],
        contract: loaded.contract,
        callees: [],
      },
    ],
  };

  // Positive: writable 8-byte aligned 40-byte scratch array for count=5 passes.
  const okRes = verifyLeaf(callerBytes, FUNC_V2_PROFILE, callCtx, makeCallerContract("readwrite", "scratch", 8));
  assert.equal(okRes.ok, true, okRes.ok ? "" : okRes.message);

  // Negative 1: read-only rodata array fails closed.
  const roRes = verifyLeaf(callerBytes, FUNC_V2_PROFILE, callCtx, makeCallerContract("read", "rodata", 8));
  assert.equal(roRes.ok, false);
  if (!roRes.ok) assert.equal(roRes.code, "contract-precondition-failed");

  // Negative 2: unaligned align=1 scratch array fails closed.
  const alignRes = verifyLeaf(callerBytes, FUNC_V2_PROFILE, callCtx, makeCallerContract("readwrite", "scratch", 1));
  assert.equal(alignRes.ok, false);
  if (!alignRes.ok) assert.equal(alignRes.code, "contract-precondition-failed");
});
