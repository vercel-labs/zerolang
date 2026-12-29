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

const SEMVER_CORE_BUNDLES = [
  "semver/cmp@0.0.0",
  "semver/eq@0.0.0",
  "semver/caret_matches@0.0.0",
  "semver/tilde_matches@0.0.0",
  "semver/bump@0.0.0",
  "semver/is_valid_core@0.0.0",
  "semver-arm64/cmp@0.0.0",
  "semver-arm64/eq@0.0.0",
  "semver-arm64/caret_matches@0.0.0",
  "semver-arm64/tilde_matches@0.0.0",
  "semver-arm64/bump@0.0.0",
  "semver-arm64/is_valid_core@0.0.0",
] as const;

test("all 12 semver core bundles validate, verify with live cases, and pass xplat-qualify", () => {
  for (const rel of SEMVER_CORE_BUNDLES) {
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
  for (const rel of SEMVER_CORE_BUNDLES) {
    const id = rel.replace(/@0\.0\.0$/, "");
    assert.equal(qualIds.has(id), true, `${id} must be qualified by xplat-qualify`);
  }
});

test("calling semver/bump via FUNC_V2_PROFILE enforces writable 12-byte buffer and level in [0, 2]", () => {
  const loaded = readBundle(join("catalog", "semver/x86_64/bump@0.0.0"));
  if (loaded.ok === false) assert.fail(loaded.message);

  // Caller (`0x401000`): `call +0xfb; ret` -> `e8 fb 00 00 00 c3`
  const callerBytes = [0xe8, 0xfb, 0x00, 0x00, 0x00, 0xc3];
  const makeCallerContract = (span: number, access: "readwrite" | "read", region: "scratch" | "rodata", maxLevel: number) => ({
    ...loaded.contract,
    id: `test/semver_bump_caller_${String(span)}_${access}_${String(maxLevel)}`,
    isa_profile: "zerolang-func-v2",
    code_bytes: callerBytes.length,
    abi: {
      ...loaded.contract.abi,
      params: [
        {
          reg: "rdi",
          name: "ver",
          kind: "ptr" as const,
          access,
          regions: [region],
          span_bytes: { op: "const" as const, value: span },
          align: 1 as const,
          nullable: false,
        },
        { reg: "rsi", name: "level", kind: "int" as const, width: 32 as const, signed: false, min: 0, max: maxLevel },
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
        rangeId: "bump",
        entryVa: 0x401100,
        allowedOffsets: [0],
        contract: loaded.contract,
        callees: [],
      },
    ],
  };

  const okRes = verifyLeaf(callerBytes, FUNC_V2_PROFILE, callCtx, makeCallerContract(12, "readwrite", "scratch", 2));
  assert.equal(okRes.ok, true, okRes.ok ? "" : okRes.message);

  const shortRes = verifyLeaf(callerBytes, FUNC_V2_PROFILE, callCtx, makeCallerContract(8, "readwrite", "scratch", 2));
  assert.equal(shortRes.ok, false, "8-byte ver buffer must fail closed");
  if (!shortRes.ok) assert.equal(shortRes.code, "contract-precondition-failed");

  const roRes = verifyLeaf(callerBytes, FUNC_V2_PROFILE, callCtx, makeCallerContract(12, "read", "rodata", 2));
  assert.equal(roRes.ok, false, "read-only ver buffer must fail closed");
  if (!roRes.ok) assert.equal(roRes.code, "contract-precondition-failed");

  const badLevel = verifyLeaf(callerBytes, FUNC_V2_PROFILE, callCtx, makeCallerContract(12, "readwrite", "scratch", 3));
  assert.equal(badLevel.ok, false, "level max=3 must fail closed");
  if (!badLevel.ok) assert.equal(badLevel.code, "contract-precondition-failed");
});

test("calling semver/caret_matches via FUNC_V2_PROFILE enforces two 12-byte readable buffers", () => {
  const loaded = readBundle(join("catalog", "semver/x86_64/caret_matches@0.0.0"));
  if (loaded.ok === false) assert.fail(loaded.message);

  const callerBytes = [0xe8, 0xfb, 0x00, 0x00, 0x00, 0xc3];
  const makeCallerContract = (candSpan: number) => ({
    ...loaded.contract,
    id: `test/semver_caret_caller_${String(candSpan)}`,
    isa_profile: "zerolang-func-v2",
    code_bytes: callerBytes.length,
    abi: {
      ...loaded.contract.abi,
      params: [
        {
          reg: "rdi",
          name: "req",
          kind: "ptr" as const,
          access: "read" as const,
          regions: ["buf" as const],
          span_bytes: { op: "const" as const, value: 12 },
          align: 1 as const,
          nullable: false,
        },
        {
          reg: "rsi",
          name: "cand",
          kind: "ptr" as const,
          access: "read" as const,
          regions: ["buf" as const],
          span_bytes: { op: "const" as const, value: candSpan },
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
        rangeId: "caret_matches",
        entryVa: 0x401100,
        allowedOffsets: [0],
        contract: loaded.contract,
        callees: [],
      },
    ],
  };

  const okRes = verifyLeaf(callerBytes, FUNC_V2_PROFILE, callCtx, makeCallerContract(12));
  assert.equal(okRes.ok, true, okRes.ok ? "" : okRes.message);

  const badRes = verifyLeaf(callerBytes, FUNC_V2_PROFILE, callCtx, makeCallerContract(8));
  assert.equal(badRes.ok, false, "8-byte cand buffer must fail closed");
  if (!badRes.ok) assert.equal(badRes.code, "contract-precondition-failed");
});
