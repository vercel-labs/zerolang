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

const CRON_CORE_BUNDLES = [
  "cron/bit_test@0.0.0",
  "cron/range_mask@0.0.0",
  "cron/next_set@0.0.0",
  "cron/first_set@0.0.0",
  "cron/matches_5field@0.0.0",
  "cron/field_chars_valid@0.0.0",
  "cron-arm64/bit_test@0.0.0",
  "cron-arm64/range_mask@0.0.0",
  "cron-arm64/next_set@0.0.0",
  "cron-arm64/first_set@0.0.0",
  "cron-arm64/matches_5field@0.0.0",
  "cron-arm64/field_chars_valid@0.0.0",
] as const;

test("all 12 cron core bundles validate, verify with live cases, and pass xplat-qualify", () => {
  for (const rel of CRON_CORE_BUNDLES) {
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
  for (const rel of CRON_CORE_BUNDLES) {
    const id = rel.replace(/@0\.0\.0$/, "");
    assert.equal(qualIds.has(id), true, `${id} must be qualified by xplat-qualify`);
  }
});

test("calling cron/matches_5field via FUNC_V2_PROFILE enforces 40-byte schedule and field bounds", () => {
  const loaded = readBundle(join("catalog", "cron/x86_64/matches_5field@0.0.0"));
  if (loaded.ok === false) assert.fail(loaded.message);

  // Caller (`0x401000`): `call +0xfb; ret` -> `e8 fb 00 00 00 c3`
  const callerBytes = [0xe8, 0xfb, 0x00, 0x00, 0x00, 0xc3];
  const makeCallerContract = (span: number, maxMin: number, maxDow: number) => ({
    ...loaded.contract,
    id: `test/cron_matches_5field_caller_${String(span)}_${String(maxMin)}_${String(maxDow)}`,
    isa_profile: "zerolang-func-v2",
    code_bytes: callerBytes.length,
    abi: {
      ...loaded.contract.abi,
      params: [
        {
          reg: "rdi",
          name: "sched",
          kind: "ptr" as const,
          access: "read" as const,
          regions: ["buf" as const],
          span_bytes: { op: "const" as const, value: span },
          align: 1 as const,
          nullable: false,
        },
        { reg: "rsi", name: "minute", kind: "int" as const, width: 32 as const, signed: false, min: 0, max: maxMin },
        { reg: "rdx", name: "hour", kind: "int" as const, width: 32 as const, signed: false, min: 0, max: 23 },
        { reg: "rcx", name: "dom", kind: "int" as const, width: 32 as const, signed: false, min: 1, max: 31 },
        { reg: "r8", name: "month", kind: "int" as const, width: 32 as const, signed: false, min: 1, max: 12 },
        { reg: "r9", name: "dow", kind: "int" as const, width: 32 as const, signed: false, min: 0, max: maxDow },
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
        rangeId: "matches_5field",
        entryVa: 0x401100,
        allowedOffsets: [0],
        contract: loaded.contract,
        callees: [],
      },
    ],
  };

  const okRes = verifyLeaf(callerBytes, FUNC_V2_PROFILE, callCtx, makeCallerContract(40, 59, 6));
  assert.equal(okRes.ok, true, okRes.ok ? "" : okRes.message);

  const shortSched = verifyLeaf(callerBytes, FUNC_V2_PROFILE, callCtx, makeCallerContract(32, 59, 6));
  assert.equal(shortSched.ok, false, "32-byte sched must fail closed");
  if (!shortSched.ok) assert.equal(shortSched.code, "contract-precondition-failed");

  const badDow = verifyLeaf(callerBytes, FUNC_V2_PROFILE, callCtx, makeCallerContract(40, 59, 7));
  assert.equal(badDow.ok, false, "dow max=7 must fail closed");
  if (!badDow.ok) assert.equal(badDow.code, "contract-precondition-failed");
});

test("calling cron/range_mask via FUNC_V2_PROFILE enforces step >= 1", () => {
  const loaded = readBundle(join("catalog", "cron/x86_64/range_mask@0.0.0"));
  if (loaded.ok === false) assert.fail(loaded.message);

  const callerBytes = [0xe8, 0xfb, 0x00, 0x00, 0x00, 0xc3];
  const makeCallerContract = (minStep: number) => ({
    ...loaded.contract,
    id: `test/cron_range_mask_caller_${String(minStep)}`,
    isa_profile: "zerolang-func-v2",
    code_bytes: callerBytes.length,
    abi: {
      ...loaded.contract.abi,
      params: [
        { reg: "rdi", name: "lo", kind: "int" as const, width: 32 as const, signed: false, min: 0, max: 63 },
        { reg: "rsi", name: "hi", kind: "int" as const, width: 32 as const, signed: false, min: 0, max: 63 },
        { reg: "rdx", name: "step", kind: "int" as const, width: 32 as const, signed: false, min: minStep, max: 63 },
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
        rangeId: "range_mask",
        entryVa: 0x401100,
        allowedOffsets: [0],
        contract: loaded.contract,
        callees: [],
      },
    ],
  };

  const okRes = verifyLeaf(callerBytes, FUNC_V2_PROFILE, callCtx, makeCallerContract(1));
  assert.equal(okRes.ok, true, okRes.ok ? "" : okRes.message);

  const zeroStep = verifyLeaf(callerBytes, FUNC_V2_PROFILE, callCtx, makeCallerContract(0));
  assert.equal(zeroStep.ok, false, "step min=0 must fail closed");
  if (!zeroStep.ok) assert.equal(zeroStep.code, "contract-precondition-failed");
});
