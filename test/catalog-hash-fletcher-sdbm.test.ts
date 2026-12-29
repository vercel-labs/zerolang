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

const HASH_FLETCHER_SDBM_BUNDLES = [
  "hash/sdbm_64@0.0.0",
  "hash/fnv1_64@0.0.0",
  "hash/fletcher16@0.0.0",
  "hash/fletcher32_u8@0.0.0",
  "hash/murmur3_fmix32@0.0.0",
  "hash-arm64/sdbm_64@0.0.0",
  "hash-arm64/fnv1_64@0.0.0",
  "hash-arm64/fletcher16@0.0.0",
  "hash-arm64/fletcher32_u8@0.0.0",
  "hash-arm64/murmur3_fmix32@0.0.0",
] as const;

test("all 10 Fletcher, SDBM, FNV-1 and Murmur3-32 hash bundles validate, verify, and pass xplat-qualify", () => {
  for (const rel of HASH_FLETCHER_SDBM_BUNDLES) {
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
  for (const rel of HASH_FLETCHER_SDBM_BUNDLES) {
    const id = rel.replace(/@0\.0\.0$/, "");
    assert.equal(qualIds.has(id), true, `${id} must be qualified by xplat-qualify`);
  }
});

test("calling hash/fletcher16 enforces readable span and 0..65535 return range", () => {
  const loaded = readBundle(join("catalog", "hash/fletcher16@0.0.0/x86_64"));
  if (loaded.ok === false) assert.fail(loaded.message);

  // Caller (`0x401000`): `mov esi, 5; call hash/fletcher16@0x401100; ret`
  const callerBytes = [0xbe, 0x05, 0x00, 0x00, 0x00, 0xe8, 0xf6, 0x00, 0x00, 0x00, 0xc3];
  const makeCallerContract = (span: number, maxRet: number) => ({
    ...loaded.contract,
    id: `test/fletcher16_caller_${String(span)}_${String(maxRet)}`,
    code_bytes: callerBytes.length,
    abi: {
      ...loaded.contract.abi,
      params: [
        {
          reg: "rdi",
          name: "buf",
          kind: "ptr" as const,
          access: "read" as const,
          regions: ["rodata" as const],
          span_bytes: { op: "const" as const, value: span },
          align: 1 as const,
          nullable: false,
        },
      ],
      returns: [{ reg: "rax", name: "checksum", kind: "int" as const, width: 64 as const, signed: false, min: 0, max: maxRet }],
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
        rangeId: "fletcher16",
        entryVa: 0x401100,
        allowedOffsets: [0],
        contract: loaded.contract,
        callees: [],
      },
    ],
  };

  // Positive: 5-byte readable buf and 0..65535 return passes.
  const okRes = verifyLeaf(callerBytes, FUNC_V2_PROFILE, callCtx, makeCallerContract(5, 65535));
  assert.equal(okRes.ok, true, okRes.ok ? "" : okRes.message);

  // Negative 1: short 4-byte buf fails closed.
  const shortRes = verifyLeaf(callerBytes, FUNC_V2_PROFILE, callCtx, makeCallerContract(4, 65535));
  assert.equal(shortRes.ok, false);
  if (!shortRes.ok) assert.equal(shortRes.code, "contract-precondition-failed");

  // Negative 2: narrowed return range (0..255 < 0..65535) fails closed.
  const rangeRes = verifyLeaf(callerBytes, FUNC_V2_PROFILE, callCtx, makeCallerContract(5, 255));
  assert.equal(rangeRes.ok, false);
});
