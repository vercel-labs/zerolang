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

const NANOID_CORE_BUNDLES = [
  "nanoid/is_url_char@0.0.0",
  "nanoid/is_valid_str@0.0.0",
  "nanoid/is_valid_default@0.0.0",
  "nanoid/url_char_from_idx@0.0.0",
  "nanoid/encode_url_bytes@0.0.0",
  "nanoid/alphabet_mask@0.0.0",
  "nanoid-arm64/is_url_char@0.0.0",
  "nanoid-arm64/is_valid_str@0.0.0",
  "nanoid-arm64/is_valid_default@0.0.0",
  "nanoid-arm64/url_char_from_idx@0.0.0",
  "nanoid-arm64/encode_url_bytes@0.0.0",
  "nanoid-arm64/alphabet_mask@0.0.0",
] as const;

test("all 12 nanoid core bundles validate, verify with live cases, and pass xplat-qualify", () => {
  for (const rel of NANOID_CORE_BUNDLES) {
    const dir = resolveCatalogRef(rel);
    const val = validateBundleDir(dir);
    assert.equal(val.ok, true, `${rel} validate failed: ${val.ok ? "" : JSON.stringify(val.errors)}`);
    const ver = verifyCatalogBundle(dir, true);
    assert.equal(ver.ok, true, `${rel} verify failed: ${ver.ok ? "" : ver.message}`);
    if (ver.cases && ver.cases.host === "") {
      assert.equal(ver.cases.failed, 0, `${rel} live cases failed`);
      assert.equal(ver.cases.skipped, 0, `${rel} live cases skipped`);
      assert.ok(ver.cases.executed > 0, `${rel} executed 0 live cases`);
    }
  }

  const qual = qualifyCatalog("catalog");
  assert.equal(qual.ok, true);
  assert.equal(qual.unqualified, 0);
  const qualIds = new Set(qual.entries.filter((e) => e.status === "qualified").map((e) => e.id));
  for (const rel of NANOID_CORE_BUNDLES) {
    const id = rel.replace(/@0\.0\.0$/, "");
    assert.equal(qualIds.has(id), true, `${id} must be qualified by xplat-qualify`);
  }
});

test("calling nanoid/encode_url_bytes via FUNC_V2_PROFILE enforces writable dst and disjointness", () => {
  const loaded = readBundle(join("catalog", "nanoid/encode_url_bytes@0.0.0/x86_64"));
  if (loaded.ok === false) assert.fail(loaded.message);

  // Caller (`0x401000`): `call +0xfb; ret` -> `e8 fb 00 00 00 c3`
  const callerBytes = [0xe8, 0xfb, 0x00, 0x00, 0x00, 0xc3];
  const makeCallerContract = (
    dstSpan: number,
    dstAccess: "write" | "read",
    dstRegion: "scratch" | "rodata",
    srcRegion: "buf" | "scratch" = "buf",
    disjointPairs: [string, string][] = [["rdi", "rsi"]],
  ) => ({
    ...loaded.contract,
    id: `test/nanoid_encode_caller_${String(dstSpan)}_${dstAccess}_${srcRegion}`,
    isa_profile: "zerolang-func-v2",
    code_bytes: callerBytes.length,
    abi: {
      ...loaded.contract.abi,
      params: [
        {
          reg: "rdi",
          name: "src",
          kind: "ptr" as const,
          access: "read" as const,
          regions: [srcRegion],
          span_bytes: { op: "const" as const, value: 21 },
          align: 1 as const,
          nullable: false,
        },
        {
          reg: "rsi",
          name: "dst",
          kind: "ptr" as const,
          access: dstAccess,
          regions: [dstRegion],
          span_bytes: { op: "const" as const, value: dstSpan },
          align: 1 as const,
          nullable: false,
        },
        { reg: "rdx", name: "len", kind: "int" as const, width: 64 as const, signed: false, min: 0, max: 21 },
      ],
      clobbers: ["rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11", "flags"],
      preserves: ["rbx", "rbp", "rsp", "r12", "r13", "r14", "r15"],
      stack_bytes: 8,
    },
    memory: {
      ...loaded.contract.memory,
      disjoint_pairs: disjointPairs,
    },
  });
  const callCtx: CallContext = {
    callerRangeId: "caller",
    callerVa: 0x401000,
    targets: [
      {
        rangeId: "encode_url_bytes",
        entryVa: 0x401100,
        allowedOffsets: [0],
        contract: loaded.contract,
        callees: [],
      },
    ],
  };

  const okRes = verifyLeaf(callerBytes, FUNC_V2_PROFILE, callCtx, makeCallerContract(21, "write", "scratch"));
  assert.equal(okRes.ok, true, okRes.ok ? "" : okRes.message);

  const shortDst = verifyLeaf(callerBytes, FUNC_V2_PROFILE, callCtx, makeCallerContract(16, "write", "scratch"));
  assert.equal(shortDst.ok, false, "16-byte dst with len up to 21 must fail closed");
  if (!shortDst.ok) assert.equal(shortDst.code, "contract-precondition-failed");

  const roDst = verifyLeaf(callerBytes, FUNC_V2_PROFILE, callCtx, makeCallerContract(21, "read", "rodata"));
  assert.equal(roDst.ok, false, "read-only dst must fail closed");
  if (!roDst.ok) assert.equal(roDst.code, "contract-precondition-failed");

  const aliasDst = verifyLeaf(callerBytes, FUNC_V2_PROFILE, callCtx, makeCallerContract(21, "write", "scratch", "scratch", []));
  assert.equal(aliasDst.ok, false, "potentially overlapping src and dst must fail closed");
  if (!aliasDst.ok) assert.equal(aliasDst.code, "aliasing-unproven");
});

test("calling nanoid/alphabet_mask via FUNC_V2_PROFILE enforces alpha_len in [2, 256]", () => {
  const loaded = readBundle(join("catalog", "nanoid/alphabet_mask@0.0.0/x86_64"));
  if (loaded.ok === false) assert.fail(loaded.message);

  const callerBytes = [0xe8, 0xfb, 0x00, 0x00, 0x00, 0xc3];
  const makeCallerContract = (minLen: number, maxLen: number) => ({
    ...loaded.contract,
    id: `test/nanoid_mask_caller_${String(minLen)}_${String(maxLen)}`,
    isa_profile: "zerolang-func-v2",
    code_bytes: callerBytes.length,
    abi: {
      ...loaded.contract.abi,
      params: [{ reg: "rdi", name: "alpha_len", kind: "int" as const, width: 32 as const, signed: false, min: minLen, max: maxLen }],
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
        rangeId: "alphabet_mask",
        entryVa: 0x401100,
        allowedOffsets: [0],
        contract: loaded.contract,
        callees: [],
      },
    ],
  };

  const okRes = verifyLeaf(callerBytes, FUNC_V2_PROFILE, callCtx, makeCallerContract(2, 256));
  assert.equal(okRes.ok, true, okRes.ok ? "" : okRes.message);

  const tooSmall = verifyLeaf(callerBytes, FUNC_V2_PROFILE, callCtx, makeCallerContract(1, 256));
  assert.equal(tooSmall.ok, false, "alpha_len min=1 must fail closed");
  if (!tooSmall.ok) assert.equal(tooSmall.code, "contract-precondition-failed");

  const tooBig = verifyLeaf(callerBytes, FUNC_V2_PROFILE, callCtx, makeCallerContract(2, 257));
  assert.equal(tooBig.ok, false, "alpha_len max=257 must fail closed");
  if (!tooBig.ok) assert.equal(tooBig.code, "contract-precondition-failed");
});
