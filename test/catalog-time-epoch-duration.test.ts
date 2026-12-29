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

const TIME_EPOCH_DURATION_BUNDLES = [
  "time/unix_from_days_hms@0.0.0",
  "time/duration_clamp@0.0.0",
  "time/duration_from_us@0.0.0",
  "time/duration_from_sec@0.0.0",
  "time/duration_mul_u32_sat@0.0.0",
  "time/days_in_year@0.0.0",
  "time-arm64/unix_from_days_hms@0.0.0",
  "time-arm64/duration_clamp@0.0.0",
  "time-arm64/duration_from_us@0.0.0",
  "time-arm64/duration_from_sec@0.0.0",
  "time-arm64/duration_mul_u32_sat@0.0.0",
  "time-arm64/days_in_year@0.0.0",
] as const;

test("all 12 time epoch/duration bundles validate, verify with live cases, and pass xplat-qualify", () => {
  for (const rel of TIME_EPOCH_DURATION_BUNDLES) {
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
  for (const rel of TIME_EPOCH_DURATION_BUNDLES) {
    const id = rel.replace(/@0\.0\.0$/, "");
    assert.equal(qualIds.has(id), true, `${id} must be qualified by xplat-qualify`);
  }
});

test("calling time/unix_from_days_hms via FUNC_V2_PROFILE enforces hour/minute/second bounds", () => {
  const loaded = readBundle(join("catalog", "time/x86_64/unix_from_days_hms@0.0.0"));
  if (loaded.ok === false) assert.fail(loaded.message);

  // Caller (`0x401000`): `call +0xfb; ret` -> `e8 fb 00 00 00 c3`
  const callerBytes = [0xe8, 0xfb, 0x00, 0x00, 0x00, 0xc3];
  const makeCallerContract = (maxHour: number, maxMin: number, maxSec: number) => ({
    ...loaded.contract,
    id: `test/unix_from_days_hms_caller_${String(maxHour)}_${String(maxMin)}_${String(maxSec)}`,
    isa_profile: "zerolang-func-v2",
    code_bytes: callerBytes.length,
    abi: {
      ...loaded.contract.abi,
      params: [
        { reg: "rdi", name: "days", kind: "int" as const, width: 64 as const, signed: false, min: 0, max: 1000000 },
        { reg: "rsi", name: "hour", kind: "int" as const, width: 32 as const, signed: false, min: 0, max: maxHour },
        { reg: "rdx", name: "minute", kind: "int" as const, width: 32 as const, signed: false, min: 0, max: maxMin },
        { reg: "rcx", name: "second", kind: "int" as const, width: 32 as const, signed: false, min: 0, max: maxSec },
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
        rangeId: "unix_from_days_hms",
        entryVa: 0x401100,
        allowedOffsets: [0],
        contract: loaded.contract,
        callees: [],
      },
    ],
  };

  const okRes = verifyLeaf(callerBytes, FUNC_V2_PROFILE, callCtx, makeCallerContract(23, 59, 60));
  assert.equal(okRes.ok, true, okRes.ok ? "" : okRes.message);

  const badHour = verifyLeaf(callerBytes, FUNC_V2_PROFILE, callCtx, makeCallerContract(24, 59, 60));
  assert.equal(badHour.ok, false, "hour max=24 must fail closed");
  if (!badHour.ok) assert.equal(badHour.code, "contract-precondition-failed");

  const badSec = verifyLeaf(callerBytes, FUNC_V2_PROFILE, callCtx, makeCallerContract(23, 59, 61));
  assert.equal(badSec.ok, false, "second max=61 must fail closed");
  if (!badSec.ok) assert.equal(badSec.code, "contract-precondition-failed");
});

test("calling time/days_in_year via FUNC_V2_PROFILE preserves [365, 366] return postcondition", () => {
  const loaded = readBundle(join("catalog", "time/x86_64/days_in_year@0.0.0"));
  if (loaded.ok === false) assert.fail(loaded.message);

  const callerBytes = [0xe8, 0xfb, 0x00, 0x00, 0x00, 0xc3];
  const makeCallerContract = (maxRet: number) => ({
    ...loaded.contract,
    id: `test/days_in_year_caller_${String(maxRet)}`,
    isa_profile: "zerolang-func-v2",
    code_bytes: callerBytes.length,
    abi: {
      ...loaded.contract.abi,
      returns: [{ reg: "rax", name: "days", kind: "int" as const, width: 64 as const, signed: false, min: 365, max: maxRet }],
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
        rangeId: "days_in_year",
        entryVa: 0x401100,
        allowedOffsets: [0],
        contract: loaded.contract,
        callees: [],
      },
    ],
  };

  const okRes = verifyLeaf(callerBytes, FUNC_V2_PROFILE, callCtx, makeCallerContract(366));
  assert.equal(okRes.ok, true, okRes.ok ? "" : okRes.message);

  const tooTight = verifyLeaf(callerBytes, FUNC_V2_PROFILE, callCtx, makeCallerContract(365));
  assert.equal(tooTight.ok, false, "caller claiming max=365 when callee may return 366 must fail closed");
  if (!tooTight.ok) assert.equal(tooTight.code, "return-range-violation");
});
