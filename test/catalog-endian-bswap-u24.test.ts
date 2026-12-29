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

const ENDIAN_BSWAP_U24_BUNDLES = [
  "endian/bswap_u16@0.0.0",
  "endian/bswap_u32@0.0.0",
  "endian/bswap_u64@0.0.0",
  "endian/read_u24_be@0.0.0",
  "endian/write_u24_be@0.0.0",
  "endian-arm64/bswap_u16@0.0.0",
  "endian-arm64/bswap_u32@0.0.0",
  "endian-arm64/bswap_u64@0.0.0",
  "endian-arm64/read_u24_be@0.0.0",
  "endian-arm64/write_u24_be@0.0.0",
] as const;

test("all 10 endian bswap and u24_be bundles validate, verify, and pass xplat-qualify", () => {
  for (const rel of ENDIAN_BSWAP_U24_BUNDLES) {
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
  for (const rel of ENDIAN_BSWAP_U24_BUNDLES) {
    const id = rel.replace(/@0\.0\.0$/, "");
    assert.equal(qualIds.has(id), true, `${id} must be qualified by xplat-qualify`);
  }
});

test("calling endian/write_u24_be enforces writable 3-byte dst span", () => {
  const loaded = readBundle(join("catalog", "endian/x86_64/write_u24_be@0.0.0"));
  if (loaded.ok === false) assert.fail(loaded.message);

  // Caller (`0x401000`): `mov esi, 0x123456; call endian/write_u24_be@0x401100; ret`
  const callerBytes = [0xbe, 0x56, 0x34, 0x12, 0x00, 0xe8, 0xf6, 0x00, 0x00, 0x00, 0xc3];
  const makeCallerContract = (span: number, region: "scratch" | "rodata", access: "write" | "read") => ({
    ...loaded.contract,
    id: `test/write_u24_be_caller_${String(span)}_${access}`,
    code_bytes: callerBytes.length,
    abi: {
      ...loaded.contract.abi,
      params: [
        {
          reg: "rdi",
          name: "dst",
          kind: "ptr" as const,
          access,
          regions: [region],
          span_bytes: { op: "const" as const, value: span },
          align: 1 as const,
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
        rangeId: "write_u24_be",
        entryVa: 0x401100,
        allowedOffsets: [0],
        contract: loaded.contract,
        callees: [],
      },
    ],
  };

  // Positive: writable 3-byte scratch dst passes.
  const okRes = verifyLeaf(callerBytes, FUNC_V2_PROFILE, callCtx, makeCallerContract(3, "scratch", "write"));
  assert.equal(okRes.ok, true, okRes.ok ? "" : okRes.message);

  // Negative 1: short 2-byte dst fails closed.
  const shortRes = verifyLeaf(callerBytes, FUNC_V2_PROFILE, callCtx, makeCallerContract(2, "scratch", "write"));
  assert.equal(shortRes.ok, false);
  if (!shortRes.ok) assert.equal(shortRes.code, "contract-precondition-failed");

  // Negative 2: read-only rodata dst fails closed.
  const roRes = verifyLeaf(callerBytes, FUNC_V2_PROFILE, callCtx, makeCallerContract(3, "rodata", "read"));
  assert.equal(roRes.ok, false);
  if (!roRes.ok) assert.equal(roRes.code, "contract-precondition-failed");
});
