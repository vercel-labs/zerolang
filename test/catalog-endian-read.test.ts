import assert from "node:assert/strict";
import { join } from "node:path";
import test from "node:test";

import { qualifyCatalog } from "../src/xplat/qualify-catalog.ts";
import { validateBundleDir } from "../src/catalog/validate.ts";
import { verifyCatalogBundle } from "../src/catalog/verify.ts";
import { readBundle } from "../src/catalog/place.ts";
import { verifyLeaf } from "../src/verify/index.ts";
import { FUNC_V3_PROFILE } from "../src/verify/isa-profile.ts";
import type { CallContext } from "../src/verify/calls.ts";
import { resolveCatalogRef } from "./harness.ts";

const ENDIAN_READ_BUNDLES = [
  "endian/read_u16_le@0.0.0",
  "endian/read_u16_be@0.0.0",
  "endian/read_u32_le@0.0.0",
  "endian/read_u32_be@0.0.0",
  "endian/read_u64_le@0.0.0",
  "endian/read_u64_be@0.0.0",
  "endian-arm64/read_u16_le@0.0.0",
  "endian-arm64/read_u16_be@0.0.0",
  "endian-arm64/read_u32_le@0.0.0",
  "endian-arm64/read_u32_be@0.0.0",
  "endian-arm64/read_u64_le@0.0.0",
  "endian-arm64/read_u64_be@0.0.0",
] as const;

test("all 12 endian read bundles validate, verify with live cases, and pass xplat-qualify", () => {
  for (const rel of ENDIAN_READ_BUNDLES) {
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
  for (const rel of ENDIAN_READ_BUNDLES) {
    const id = rel.replace(/@0\.0\.0$/, "");
    assert.equal(qualIds.has(id), true, `${id} must be qualified by xplat-qualify`);
  }
});

test("calling endian/read_u64_be enforces exact 8-byte buffer span (positive 8B passes, negative 4B fails closed)", () => {
  const loaded = readBundle(join("catalog", "endian/x86_64/read_u64_be@0.0.0"));
  if (loaded.ok === false) assert.fail(loaded.message);

  // Caller (`0x401000`) calls `endian/read_u64_be` (`0x401100`): `call +0xfb; ret` -> `e8 fb 00 00 00 c3`
  const callerBytes = [0xe8, 0xfb, 0x00, 0x00, 0x00, 0xc3];
  const makeCallerContract = (span: number) => ({
    ...loaded.contract,
    id: `test/caller_${String(span)}`,
    code_bytes: callerBytes.length,
    abi: {
      ...loaded.contract.abi,
      params: [
        {
          reg: "rdi",
          name: "buf",
          kind: "ptr" as const,
          access: "read" as const,
          regions: ["buf" as const],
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
        rangeId: "read_u64_be",
        entryVa: 0x401100,
        allowedOffsets: [0],
        contract: loaded.contract,
        callees: [],
      },
    ],
  };

  const okRes = verifyLeaf(callerBytes, FUNC_V3_PROFILE, callCtx, makeCallerContract(8));
  assert.equal(okRes.ok, true, okRes.ok ? "" : okRes.message);

  const badRes = verifyLeaf(callerBytes, FUNC_V3_PROFILE, callCtx, makeCallerContract(4));
  assert.equal(badRes.ok, false, "passing a 4-byte span to read_u64_be must fail closed");
  if (!badRes.ok) assert.equal(badRes.code, "contract-precondition-failed");
});
