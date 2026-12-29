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

const COMPRESS_UTF8_HELPER_BUNDLES = [
  "compress/rle_run_len@0.0.0",
  "compress/bit_width_u64@0.0.0",
  "compress/zlib_cmf_valid@0.0.0",
  "utf8/is_continuation@0.0.0",
  "utf8/is_valid_scalar@0.0.0",
  "compress-arm64/rle_run_len@0.0.0",
  "compress-arm64/bit_width_u64@0.0.0",
  "compress-arm64/zlib_cmf_valid@0.0.0",
  "utf8-arm64/is_continuation@0.0.0",
  "utf8-arm64/is_valid_scalar@0.0.0",
] as const;

test("all 10 compress and utf8 helper bundles validate, verify with live cases, and pass xplat-qualify", () => {
  for (const rel of COMPRESS_UTF8_HELPER_BUNDLES) {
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
  for (const rel of COMPRESS_UTF8_HELPER_BUNDLES) {
    const id = rel.replace(/@0\.0\.0$/, "");
    assert.equal(qualIds.has(id), true, `${id} must be qualified by xplat-qualify`);
  }
});

test("calling compress/rle_run_len via FUNC_V2_PROFILE enforces readable buffer span (positive 8B passes, negative 4B fails closed)", () => {
  const loaded = readBundle(join("catalog", "compress/x86_64/rle_run_len@0.0.0"));
  if (loaded.ok === false) assert.fail(loaded.message);

  // Caller (`0x401000`): `mov esi, 8; call rle_run_len@0x401100; ret`
  //   0x00: be 08 00 00 00     mov esi, 8
  //   0x05: e8 f6 00 00 00     call +0x100 (next=0x0a, rel32=0x0f6)
  //   0x0a: c3                 ret
  const callerBytes = [0xbe, 0x08, 0x00, 0x00, 0x00, 0xe8, 0xf6, 0x00, 0x00, 0x00, 0xc3];
  const makeCallerContract = (span: number) => ({
    ...loaded.contract,
    id: `test/rle_run_len_caller_${String(span)}`,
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
        rangeId: "rle_run_len",
        entryVa: 0x401100,
        allowedOffsets: [0],
        contract: loaded.contract,
        callees: [],
      },
    ],
  };

  // Positive: readable 8-byte buffer passes for len=8.
  const okRes = verifyLeaf(callerBytes, FUNC_V2_PROFILE, callCtx, makeCallerContract(8));
  assert.equal(okRes.ok, true, okRes.ok ? "" : okRes.message);

  // Negative: short 4-byte buffer fails closed for len=8.
  const badRes = verifyLeaf(callerBytes, FUNC_V2_PROFILE, callCtx, makeCallerContract(4));
  assert.equal(badRes.ok, false, "passing a 4-byte span with len=8 to rle_run_len must fail closed");
  if (!badRes.ok) assert.equal(badRes.code, "contract-precondition-failed");
});

test("calling utf8/is_continuation via FUNC_V2_PROFILE enforces u8 byte range [0, 255] (positive 0x80 passes, negative 300 fails closed)", () => {
  const loaded = readBundle(join("catalog", "utf8/x86_64/is_continuation@0.0.0"));
  if (loaded.ok === false) assert.fail(loaded.message);

  // Positive caller (`0x401000`): `mov edi, 0x80; call is_continuation@0x401100; ret`
  const okCallerBytes = [0xbf, 0x80, 0x00, 0x00, 0x00, 0xe8, 0xf6, 0x00, 0x00, 0x00, 0xc3];
  // Negative caller (`0x401000`): `mov edi, 300 (0x12c); call is_continuation@0x401100; ret`
  const badCallerBytes = [0xbf, 0x2c, 0x01, 0x00, 0x00, 0xe8, 0xf6, 0x00, 0x00, 0x00, 0xc3];
  const callerContract = {
    ...loaded.contract,
    id: "test/is_continuation_caller",
    code_bytes: okCallerBytes.length,
    abi: {
      ...loaded.contract.abi,
      params: [],
      clobbers: ["rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11", "flags"],
      preserves: ["rbx", "rbp", "rsp", "r12", "r13", "r14", "r15"],
      stack_bytes: 8,
    },
  };
  const callCtx: CallContext = {
    callerRangeId: "caller",
    callerVa: 0x401000,
    targets: [
      {
        rangeId: "is_continuation",
        entryVa: 0x401100,
        allowedOffsets: [0],
        contract: loaded.contract,
        callees: [],
      },
    ],
  };

  const okRes = verifyLeaf(okCallerBytes, FUNC_V2_PROFILE, callCtx, callerContract);
  assert.equal(okRes.ok, true, okRes.ok ? "" : okRes.message);

  const badRes = verifyLeaf(badCallerBytes, FUNC_V2_PROFILE, callCtx, callerContract);
  assert.equal(badRes.ok, false, "passing 300 to u8 byte param of utf8/is_continuation must fail closed");
  if (!badRes.ok) assert.equal(badRes.code, "contract-precondition-failed");
});
