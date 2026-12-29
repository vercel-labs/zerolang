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

const BUF_U64_SLICE_BUNDLES = [
  "buf/u64_total@0.0.0",
  "buf/u64_fill@0.0.0",
  "buf/u64_count_eq@0.0.0",
  "buf/u64_index_of@0.0.0",
  "buf/u64_all_zero@0.0.0",
  "buf-arm64/u64_total@0.0.0",
  "buf-arm64/u64_fill@0.0.0",
  "buf-arm64/u64_count_eq@0.0.0",
  "buf-arm64/u64_index_of@0.0.0",
  "buf-arm64/u64_all_zero@0.0.0",
] as const;

test("all 10 u64 slice reduction, search and fill bundles validate, verify, and pass xplat-qualify", () => {
  for (const rel of BUF_U64_SLICE_BUNDLES) {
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
  for (const rel of BUF_U64_SLICE_BUNDLES) {
    const id = rel.replace(/@0\.0\.0$/, "");
    assert.equal(qualIds.has(id), true, `${id} must be qualified by xplat-qualify`);
  }
});

test("calling buf/u64_fill enforces writable 8-byte aligned 8*len arr", () => {
  const loaded = readBundle(join("catalog", "buf/u64_fill@0.0.0/x86_64"));
  if (loaded.ok === false) assert.fail(loaded.message);

  // Caller (`0x401000`): `mov esi, 4; mov edx, 7; call buf/u64_fill@0x401100; ret`
  const callerBytes = [0xbe, 0x04, 0x00, 0x00, 0x00, 0xba, 0x07, 0x00, 0x00, 0x00, 0xe8, 0xf1, 0x00, 0x00, 0x00, 0xc3];
  const makeCallerContract = (span: number, align: 1 | 8, region: "scratch" | "rodata", access: "write" | "read") => ({
    ...loaded.contract,
    id: `test/u64_fill_caller_${String(span)}_${String(align)}_${access}`,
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
          span_bytes: { op: "const" as const, value: span },
          align,
          nullable: false,
        },
      ],
      returns: [{ reg: "rax", name: "written", kind: "int" as const, width: 64 as const, signed: false, min: 0, max: 1024 }],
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
        rangeId: "u64_fill",
        entryVa: 0x401100,
        allowedOffsets: [0],
        contract: loaded.contract,
        callees: [],
      },
    ],
  };

  // Positive: writable 8-aligned 32-byte arr passes.
  const okRes = verifyLeaf(callerBytes, FUNC_V2_PROFILE, callCtx, makeCallerContract(32, 8, "scratch", "write"));
  assert.equal(okRes.ok, true, okRes.ok ? "" : okRes.message);

  // Negative 1: short 24-byte arr fails closed.
  const shortRes = verifyLeaf(callerBytes, FUNC_V2_PROFILE, callCtx, makeCallerContract(24, 8, "scratch", "write"));
  assert.equal(shortRes.ok, false);
  if (!shortRes.ok) assert.equal(shortRes.code, "contract-precondition-failed");

  // Negative 2: read-only rodata arr fails closed.
  const roRes = verifyLeaf(callerBytes, FUNC_V2_PROFILE, callCtx, makeCallerContract(32, 8, "rodata", "read"));
  assert.equal(roRes.ok, false);
  if (!roRes.ok) assert.equal(roRes.code, "contract-precondition-failed");
});
