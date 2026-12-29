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

const DEQUE_BUNDLES = [
  "buf/deque_u64_init@0.0.0",
  "buf/deque_u64_push_back@0.0.0",
  "buf/deque_u64_push_front@0.0.0",
  "buf/deque_u64_pop_front@0.0.0",
  "buf/deque_u64_pop_back@0.0.0",
  "buf-arm64/deque_u64_init@0.0.0",
  "buf-arm64/deque_u64_push_back@0.0.0",
  "buf-arm64/deque_u64_push_front@0.0.0",
  "buf-arm64/deque_u64_pop_front@0.0.0",
  "buf-arm64/deque_u64_pop_back@0.0.0",
] as const;

test("all 10 index-only deque_u64 bundles validate, verify, and pass xplat-qualify", () => {
  for (const rel of DEQUE_BUNDLES) {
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
  for (const rel of DEQUE_BUNDLES) {
    const id = rel.replace(/@0\.0\.0$/, "");
    assert.equal(qualIds.has(id), true, `${id} must be qualified by xplat-qualify`);
  }
});

test("calling buf/deque_u64_push_front enforces disjoint writable aligned hdr and 8*cap data", () => {
  const loaded = readBundle(join("catalog", "buf/x86_64/deque_u64_push_front@0.0.0"));
  if (loaded.ok === false) assert.fail(loaded.message);

  // Caller (`0x401000`): `mov edx, 4; mov ecx, 99; call buf/deque_u64_push_front@0x401100; ret`
  const callerBytes = [0xba, 0x04, 0x00, 0x00, 0x00, 0xb9, 0x63, 0x00, 0x00, 0x00, 0xe8, 0xf1, 0x00, 0x00, 0x00, 0xc3];
  const makeCallerContract = (dataAlign: 1 | 8, dataRegion: "scratch" | "rodata", dataAccess: "write" | "read", disjoint: [string, string][]) => ({
    ...loaded.contract,
    id: `test/deque_pf_caller_${String(dataAlign)}_${dataAccess}`,
    code_bytes: callerBytes.length,
    abi: {
      ...loaded.contract.abi,
      params: [
        {
          reg: "rdi",
          name: "hdr",
          kind: "struct_ptr" as const,
          struct_type: "deque_hdr_v1",
          access: "readwrite" as const,
          regions: ["stack" as const],
          span_bytes: { op: "const" as const, value: 24 },
          align: 8 as const,
          nullable: false,
        },
        {
          reg: "rsi",
          name: "data",
          kind: "ptr" as const,
          access: dataAccess,
          regions: [dataRegion],
          span_bytes: { op: "const" as const, value: 32 },
          align: dataAlign,
          nullable: false,
        },
      ],
      clobbers: ["rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11", "flags"],
      preserves: ["rbx", "rbp", "rsp", "r12", "r13", "r14", "r15"],
      stack_bytes: 8,
    },
    memory: {
      ...loaded.contract.memory,
      disjoint_pairs: disjoint,
    },
  });
  const callCtx: CallContext = {
    callerRangeId: "caller",
    callerVa: 0x401000,
    targets: [
      {
        rangeId: "deque_u64_push_front",
        entryVa: 0x401100,
        allowedOffsets: [0],
        contract: loaded.contract,
        callees: [],
      },
    ],
  };

  // Positive: disjoint 8-aligned writable stack hdr + scratch data passes.
  const okRes = verifyLeaf(callerBytes, FUNC_V2_PROFILE, callCtx, makeCallerContract(8, "scratch", "write", [["rdi", "rsi"]]));
  assert.equal(okRes.ok, true, okRes.ok ? "" : okRes.message);

  // Negative 1: unaligned data fails closed.
  const alignRes = verifyLeaf(callerBytes, FUNC_V2_PROFILE, callCtx, makeCallerContract(1, "scratch", "write", [["rdi", "rsi"]]));
  assert.equal(alignRes.ok, false);
  if (!alignRes.ok) assert.equal(alignRes.code, "contract-precondition-failed");

  // Negative 2: read-only data fails closed.
  const roRes = verifyLeaf(callerBytes, FUNC_V2_PROFILE, callCtx, makeCallerContract(8, "rodata", "read", [["rdi", "rsi"]]));
  assert.equal(roRes.ok, false);
  if (!roRes.ok) assert.equal(roRes.code, "contract-precondition-failed");
});
