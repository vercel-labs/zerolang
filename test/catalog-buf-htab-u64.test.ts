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

const HTAB_BUNDLES = [
  "buf/htab_u64_init@0.0.0",
  "buf/htab_u64_count@0.0.0",
  "buf/htab_u64_find@0.0.0",
  "buf/htab_u64_delete@0.0.0",
  "buf/htab_u64_insert_slot@0.0.0",
  "buf-arm64/htab_u64_init@0.0.0",
  "buf-arm64/htab_u64_count@0.0.0",
  "buf-arm64/htab_u64_find@0.0.0",
  "buf-arm64/htab_u64_delete@0.0.0",
  "buf-arm64/htab_u64_insert_slot@0.0.0",
] as const;

test("all 10 open-addressing htab_u64 bundles validate, verify, and pass xplat-qualify", () => {
  for (const rel of HTAB_BUNDLES) {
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
  for (const rel of HTAB_BUNDLES) {
    const id = rel.replace(/@0\.0\.0$/, "");
    assert.equal(qualIds.has(id), true, `${id} must be qualified by xplat-qualify`);
  }
});

test("calling buf/htab_u64_delete enforces writable disjoint states and aligned 8*cap keys", () => {
  const loaded = readBundle(join("catalog", "buf/htab_u64_delete@0.0.0/x86_64"));
  if (loaded.ok === false) assert.fail(loaded.message);

  // Caller (`0x401000`): `mov edx, 4; xor ecx, ecx; mov r8d, 42; call buf/htab_u64_delete@0x401100; ret`
  const callerBytes = [0xba, 0x04, 0x00, 0x00, 0x00, 0x31, 0xc9, 0x41, 0xb8, 0x2a, 0x00, 0x00, 0x00, 0xe8, 0xee, 0x00, 0x00, 0x00, 0xc3];
  const makeCallerContract = (statesAccess: "readwrite" | "read", statesRegion: "scratch" | "rodata", keysAlign: 1 | 8) => ({
    ...loaded.contract,
    id: `test/htab_del_caller_${statesAccess}_${String(keysAlign)}`,
    code_bytes: callerBytes.length,
    abi: {
      ...loaded.contract.abi,
      params: [
        {
          reg: "rdi",
          name: "states",
          kind: "ptr" as const,
          access: statesAccess,
          regions: [statesRegion],
          span_bytes: { op: "const" as const, value: 4 },
          align: 1 as const,
          nullable: false,
        },
        {
          reg: "rsi",
          name: "keys",
          kind: "ptr" as const,
          access: "read" as const,
          regions: ["buf" as const],
          span_bytes: { op: "const" as const, value: 32 },
          align: keysAlign,
          nullable: false,
        },
      ],
      clobbers: ["rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11", "flags"],
      preserves: ["rbx", "rbp", "rsp", "r12", "r13", "r14", "r15"],
      stack_bytes: 8,
    },
    memory: {
      ...loaded.contract.memory,
      disjoint_pairs: [["rdi", "rsi"]] as [string, string][],
    },
  });
  const callCtx: CallContext = {
    callerRangeId: "caller",
    callerVa: 0x401000,
    targets: [
      {
        rangeId: "htab_u64_delete",
        entryVa: 0x401100,
        allowedOffsets: [0],
        contract: loaded.contract,
        callees: [],
      },
    ],
  };

  // Positive: writable scratch states + 8-aligned 32-byte keys passes.
  const okRes = verifyLeaf(callerBytes, FUNC_V2_PROFILE, callCtx, makeCallerContract("readwrite", "scratch", 8));
  assert.equal(okRes.ok, true, okRes.ok ? "" : okRes.message);

  // Negative 1: read-only rodata states fails closed.
  const roRes = verifyLeaf(callerBytes, FUNC_V2_PROFILE, callCtx, makeCallerContract("read", "rodata", 8));
  assert.equal(roRes.ok, false);
  if (!roRes.ok) assert.equal(roRes.code, "contract-precondition-failed");

  // Negative 2: unaligned keys fails closed.
  const alignRes = verifyLeaf(callerBytes, FUNC_V2_PROFILE, callCtx, makeCallerContract("readwrite", "scratch", 1));
  assert.equal(alignRes.ok, false);
  if (!alignRes.ok) assert.equal(alignRes.code, "contract-precondition-failed");
});
