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

const TIME_CALENDAR_BUNDLES = [
  "time/days_in_month@0.0.0",
  "time/day_of_year@0.0.0",
  "time/days_from_civil@0.0.0",
  "time/weekday_from_days@0.0.0",
  "time/rfc3339_time_valid@0.0.0",
  "time-arm64/days_in_month@0.0.0",
  "time-arm64/day_of_year@0.0.0",
  "time-arm64/days_from_civil@0.0.0",
  "time-arm64/weekday_from_days@0.0.0",
  "time-arm64/rfc3339_time_valid@0.0.0",
] as const;

test("all 10 time calendar bundles validate, verify with live cases, and pass xplat-qualify", () => {
  for (const rel of TIME_CALENDAR_BUNDLES) {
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
  for (const rel of TIME_CALENDAR_BUNDLES) {
    const id = rel.replace(/@0\.0\.0$/, "");
    assert.equal(qualIds.has(id), true, `${id} must be qualified by xplat-qualify`);
  }
});

test("calling time/days_from_civil via FUNC_V2_PROFILE enforces month/day bounds (positive passes, out-of-range month fails closed)", () => {
  const loaded = readBundle(join("catalog", "time/x86_64/days_from_civil@0.0.0"));
  if (loaded.ok === false) assert.fail(loaded.message);

  // Caller (`0x401000`) calls `time/days_from_civil` (`0x401100`): `call +0xfb; ret` -> `e8 fb 00 00 00 c3`
  const callerBytes = [0xe8, 0xfb, 0x00, 0x00, 0x00, 0xc3];
  const makeCallerContract = (monthMin: number) => ({
    ...loaded.contract,
    id: `test/time_civil_caller_${String(monthMin)}`,
    isa_profile: "zerolang-func-v2",
    code_bytes: callerBytes.length,
    abi: {
      ...loaded.contract.abi,
      params: [
        {
          reg: "rdi",
          name: "year",
          kind: "int" as const,
          width: 32 as const,
          signed: false,
          min: 1970,
          max: 2099,
        },
        {
          reg: "rsi",
          name: "month",
          kind: "int" as const,
          width: 32 as const,
          signed: false,
          min: monthMin,
          max: 12,
        },
        {
          reg: "rdx",
          name: "day",
          kind: "int" as const,
          width: 32 as const,
          signed: false,
          min: 1,
          max: 31,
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
        rangeId: "days_from_civil",
        entryVa: 0x401100,
        allowedOffsets: [0],
        contract: loaded.contract,
        callees: [],
      },
    ],
  };

  const okRes = verifyLeaf(callerBytes, FUNC_V2_PROFILE, callCtx, makeCallerContract(1));
  assert.equal(okRes.ok, true, okRes.ok ? "" : okRes.message);

  const badRes = verifyLeaf(callerBytes, FUNC_V2_PROFILE, callCtx, makeCallerContract(0));
  assert.equal(badRes.ok, false, "passing month_min=0 to days_from_civil must fail closed");
  if (!badRes.ok) assert.equal(badRes.code, "contract-precondition-failed");
});

test("calling time/rfc3339_time_valid via FUNC_V2_PROFILE enforces readable buffer span (positive passes, short span fails closed)", () => {
  const loaded = readBundle(join("catalog", "time/x86_64/rfc3339_time_valid@0.0.0"));
  if (loaded.ok === false) assert.fail(loaded.message);

  // Caller (`0x401000`): `mov esi, 8; call rfc3339_time_valid@0x401100; ret`
  //   0x00: be 08 00 00 00     mov esi, 8
  //   0x05: e8 f6 00 00 00     call +0x100 (next=0x0a, rel32=0x0f6)
  //   0x0a: c3                 ret
  const callerBytes = [0xbe, 0x08, 0x00, 0x00, 0x00, 0xe8, 0xf6, 0x00, 0x00, 0x00, 0xc3];
  const makeCallerContract = (span: number) => ({
    ...loaded.contract,
    id: `test/time_rfc3339_caller_${String(span)}`,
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
        rangeId: "rfc3339_time_valid",
        entryVa: 0x401100,
        allowedOffsets: [0],
        contract: loaded.contract,
        callees: [],
      },
    ],
  };

  const okRes = verifyLeaf(callerBytes, FUNC_V2_PROFILE, callCtx, makeCallerContract(8));
  assert.equal(okRes.ok, true, okRes.ok ? "" : okRes.message);

  const badRes = verifyLeaf(callerBytes, FUNC_V2_PROFILE, callCtx, makeCallerContract(4));
  assert.equal(badRes.ok, false, "passing a 4-byte span with len=8 must fail closed");
  if (!badRes.ok) assert.equal(badRes.code, "contract-precondition-failed");
});
