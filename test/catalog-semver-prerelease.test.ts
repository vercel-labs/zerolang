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

const SEMVER_PRERELEASE_BUNDLES = [
  "semver/prerelease_valid@0.0.0",
  "semver/build_meta_valid@0.0.0",
  "semver/has_v_prefix@0.0.0",
  "semver/is_numeric_ident@0.0.0",
  "semver/cmp_numeric_ident@0.0.0",
  "semver/next_ident_len@0.0.0",
  "semver-arm64/prerelease_valid@0.0.0",
  "semver-arm64/build_meta_valid@0.0.0",
  "semver-arm64/has_v_prefix@0.0.0",
  "semver-arm64/is_numeric_ident@0.0.0",
  "semver-arm64/cmp_numeric_ident@0.0.0",
  "semver-arm64/next_ident_len@0.0.0",
] as const;

test("all 12 semver prerelease/build bundles validate, verify with live cases, and pass xplat-qualify", () => {
  for (const rel of SEMVER_PRERELEASE_BUNDLES) {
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
  for (const rel of SEMVER_PRERELEASE_BUNDLES) {
    const id = rel.replace(/@0\.0\.0$/, "");
    assert.equal(qualIds.has(id), true, `${id} must be qualified by xplat-qualify`);
  }
});

test("calling semver/prerelease_valid via FUNC_V2_PROFILE enforces readable buffer span", () => {
  const loaded = readBundle(join("catalog", "semver/x86_64/prerelease_valid@0.0.0"));
  if (loaded.ok === false) assert.fail(loaded.message);

  // Caller (`0x401000`): `call +0xfb; ret` -> `e8 fb 00 00 00 c3`
  const callerBytes = [0xe8, 0xfb, 0x00, 0x00, 0x00, 0xc3];
  const makeCallerContract = (span: number, maxLen: number) => ({
    ...loaded.contract,
    id: `test/semver_prerelease_caller_${String(span)}_${String(maxLen)}`,
    isa_profile: "zerolang-func-v2",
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
        { reg: "rsi", name: "len", kind: "int" as const, width: 64 as const, signed: false, min: 0, max: maxLen },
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
        rangeId: "prerelease_valid",
        entryVa: 0x401100,
        allowedOffsets: [0],
        contract: loaded.contract,
        callees: [],
      },
    ],
  };

  const okRes = verifyLeaf(callerBytes, FUNC_V2_PROFILE, callCtx, makeCallerContract(32, 32));
  assert.equal(okRes.ok, true, okRes.ok ? "" : okRes.message);

  const shortRes = verifyLeaf(callerBytes, FUNC_V2_PROFILE, callCtx, makeCallerContract(16, 32));
  assert.equal(shortRes.ok, false, "16-byte span with len up to 32 must fail closed");
  if (!shortRes.ok) assert.equal(shortRes.code, "contract-precondition-failed");
});

test("calling semver/cmp_numeric_ident via FUNC_V2_PROFILE enforces both readable spans", () => {
  const loaded = readBundle(join("catalog", "semver/x86_64/cmp_numeric_ident@0.0.0"));
  if (loaded.ok === false) assert.fail(loaded.message);

  const callerBytes = [0xe8, 0xfb, 0x00, 0x00, 0x00, 0xc3];
  const makeCallerContract = (bSpan: number, bMaxLen: number) => ({
    ...loaded.contract,
    id: `test/semver_cmp_numeric_caller_${String(bSpan)}_${String(bMaxLen)}`,
    isa_profile: "zerolang-func-v2",
    code_bytes: callerBytes.length,
    abi: {
      ...loaded.contract.abi,
      params: [
        {
          reg: "rdi",
          name: "a",
          kind: "ptr" as const,
          access: "read" as const,
          regions: ["buf" as const],
          span_bytes: { op: "const" as const, value: 32 },
          align: 1 as const,
          nullable: false,
        },
        { reg: "rsi", name: "a_len", kind: "int" as const, width: 64 as const, signed: false, min: 0, max: 32 },
        {
          reg: "rdx",
          name: "b",
          kind: "ptr" as const,
          access: "read" as const,
          regions: ["buf" as const],
          span_bytes: { op: "const" as const, value: bSpan },
          align: 1 as const,
          nullable: false,
        },
        { reg: "rcx", name: "b_len", kind: "int" as const, width: 64 as const, signed: false, min: 0, max: bMaxLen },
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
        rangeId: "cmp_alpha_ident",
        entryVa: 0x401100,
        allowedOffsets: [0],
        contract: loaded.contract,
        callees: [],
      },
    ],
  };

  const okRes = verifyLeaf(callerBytes, FUNC_V2_PROFILE, callCtx, makeCallerContract(32, 32));
  assert.equal(okRes.ok, true, okRes.ok ? "" : okRes.message);

  const badRes = verifyLeaf(callerBytes, FUNC_V2_PROFILE, callCtx, makeCallerContract(8, 32));
  assert.equal(badRes.ok, false, "8-byte b span with b_len up to 32 must fail closed");
  if (!badRes.ok) assert.equal(badRes.code, "contract-precondition-failed");
});
