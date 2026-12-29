import assert from "node:assert/strict";
import { join } from "node:path";
import test from "node:test";

import { readBundle } from "../src/catalog/place.ts";
import { validateBundleDir } from "../src/catalog/validate.ts";
import { verifyCatalogBundle } from "../src/catalog/verify.ts";
import type { CallContext } from "../src/verify/calls.ts";
import { verifyLeaf } from "../src/verify/index.ts";
import { FUNC_V3_PROFILE } from "../src/verify/isa-profile.ts";
import { qualifyCatalog } from "../src/xplat/qualify-catalog.ts";
import { resolveCatalogRef } from "./harness.ts";

const ENDIAN_WRITE_BUNDLES = [
  "endian/write_u16_le@0.0.0",
  "endian/write_u16_be@0.0.0",
  "endian/write_u32_le@0.0.0",
  "endian/write_u32_be@0.0.0",
  "endian/write_u64_le@0.0.0",
  "endian/write_u64_be@0.0.0",
  "endian-arm64/write_u16_le@0.0.0",
  "endian-arm64/write_u16_be@0.0.0",
  "endian-arm64/write_u32_le@0.0.0",
  "endian-arm64/write_u32_be@0.0.0",
  "endian-arm64/write_u64_le@0.0.0",
  "endian-arm64/write_u64_be@0.0.0",
] as const;

test("all 12 endian write bundles validate, verify with canary-guarded live cases, and pass xplat-qualify", () => {
  for (const rel of ENDIAN_WRITE_BUNDLES) {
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
  for (const rel of ENDIAN_WRITE_BUNDLES) {
    const id = rel.replace(/@0\.0\.0$/, "");
    assert.equal(qualIds.has(id), true, `${id} must be qualified by xplat-qualify`);
  }
});

test("calling endian/write_u64_be enforces writable 8-byte dst (positive passes; 4-byte or read-only dst fails closed)", () => {
  const loaded = readBundle(join("catalog", "endian/x86_64/write_u64_be@0.0.0"));
  if (loaded.ok === false) assert.fail(loaded.message);

  // Caller (`0x401000`): `mov esi, 0x12345678; call write_u64_be@0x401100; ret`
  //   0x00: be 78 56 34 12     mov esi, 0x12345678
  //   0x05: e8 f6 00 00 00     call +0x100 (next=0x0a, rel32=0x0f6)
  //   0x0a: c3                 ret
  const callerBytes = [0xbe, 0x78, 0x56, 0x34, 0x12, 0xe8, 0xf6, 0x00, 0x00, 0x00, 0xc3];
  const makeCallerContract = (span: number, access: "write" | "read", region: "scratch" | "rodata") => ({
    ...loaded.contract,
    id: `test/write_caller_${String(span)}_${access}`,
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
        rangeId: "write_u64_be",
        entryVa: 0x401100,
        allowedOffsets: [0],
        contract: loaded.contract,
        callees: [],
      },
    ],
  };

  // Positive: writable 8-byte scratch buffer passes.
  const okRes = verifyLeaf(callerBytes, FUNC_V3_PROFILE, callCtx, makeCallerContract(8, "write", "scratch"));
  assert.equal(okRes.ok, true, okRes.ok ? "" : okRes.message);

  // Negative 1: short 4-byte writable scratch buffer fails closed.
  const shortRes = verifyLeaf(callerBytes, FUNC_V3_PROFILE, callCtx, makeCallerContract(4, "write", "scratch"));
  assert.equal(shortRes.ok, false);
  if (!shortRes.ok) assert.equal(shortRes.code, "contract-precondition-failed");

  // Negative 2: read-only rodata pointer fails closed.
  const roRes = verifyLeaf(callerBytes, FUNC_V3_PROFILE, callCtx, makeCallerContract(8, "read", "rodata"));
  assert.equal(roRes.ok, false);
  if (!roRes.ok) assert.equal(roRes.code, "contract-precondition-failed");
});
