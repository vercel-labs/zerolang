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

const TIME_ISO_DURATION_BUNDLES = [
  "time/iso8601_fmt_date@0.0.0",
  "time/iso8601_fmt_time@0.0.0",
  "time/iso8601_parse_time@0.0.0",
  "time/iso8601_parse_offset@0.0.0",
  "time/duration_add_sat@0.0.0",
  "time/duration_sub_sat@0.0.0",
  "time-arm64/iso8601_fmt_date@0.0.0",
  "time-arm64/iso8601_fmt_time@0.0.0",
  "time-arm64/iso8601_parse_time@0.0.0",
  "time-arm64/iso8601_parse_offset@0.0.0",
  "time-arm64/duration_add_sat@0.0.0",
  "time-arm64/duration_sub_sat@0.0.0",
] as const;

test("all 12 ISO 8601 and duration bundles validate, verify with live cases, and pass xplat-qualify", () => {
  for (const rel of TIME_ISO_DURATION_BUNDLES) {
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
  for (const rel of TIME_ISO_DURATION_BUNDLES) {
    const id = rel.replace(/@0\.0\.0$/, "");
    assert.equal(qualIds.has(id), true, `${id} must be qualified by xplat-qualify`);
  }
});

test("calling time/iso8601_fmt_date via FUNC_V2_PROFILE enforces writable 10-byte dst and date bounds", () => {
  const loaded = readBundle(join("catalog", "time/iso8601_fmt_date@0.0.0/x86_64"));
  if (loaded.ok === false) assert.fail(loaded.message);

  // Caller (`0x401000`): `call +0xfb; ret` -> `e8 fb 00 00 00 c3`
  const callerBytes = [0xe8, 0xfb, 0x00, 0x00, 0x00, 0xc3];
  const makeCallerContract = (span: number, access: "write" | "read", region: "scratch" | "rodata") => ({
    ...loaded.contract,
    id: `test/iso8601_fmt_date_caller_${String(span)}_${access}`,
    isa_profile: "zerolang-func-v2",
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
        { reg: "rsi", name: "year", kind: "int" as const, width: 32 as const, signed: false, min: 1970, max: 2099 },
        { reg: "rdx", name: "month", kind: "int" as const, width: 32 as const, signed: false, min: 1, max: 12 },
        { reg: "rcx", name: "day", kind: "int" as const, width: 32 as const, signed: false, min: 1, max: 31 },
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
        rangeId: "iso8601_fmt_date",
        entryVa: 0x401100,
        allowedOffsets: [0],
        contract: loaded.contract,
        callees: [],
      },
    ],
  };

  const okRes = verifyLeaf(callerBytes, FUNC_V2_PROFILE, callCtx, makeCallerContract(10, "write", "scratch"));
  assert.equal(okRes.ok, true, okRes.ok ? "" : okRes.message);

  const shortRes = verifyLeaf(callerBytes, FUNC_V2_PROFILE, callCtx, makeCallerContract(8, "write", "scratch"));
  assert.equal(shortRes.ok, false, "8-byte dst for 10-byte YYYY-MM-DD must fail closed");
  if (!shortRes.ok) assert.equal(shortRes.code, "contract-precondition-failed");

  const roRes = verifyLeaf(callerBytes, FUNC_V2_PROFILE, callCtx, makeCallerContract(10, "read", "rodata"));
  assert.equal(roRes.ok, false, "read-only dst for iso8601_fmt_date must fail closed");
  if (!roRes.ok) assert.equal(roRes.code, "contract-precondition-failed");
});

test("calling time/iso8601_parse_offset via FUNC_V2_PROFILE enforces readable buffer span", () => {
  const loaded = readBundle(join("catalog", "time/iso8601_parse_offset@0.0.0/x86_64"));
  if (loaded.ok === false) assert.fail(loaded.message);

  // Caller (`0x401000`): `mov esi, 6; call iso8601_parse_offset@0x401100; ret`
  const callerBytes = [0xbe, 0x06, 0x00, 0x00, 0x00, 0xe8, 0xf6, 0x00, 0x00, 0x00, 0xc3];
  const makeCallerContract = (span: number) => ({
    ...loaded.contract,
    id: `test/iso8601_parse_offset_caller_${String(span)}`,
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
        rangeId: "iso8601_parse_offset",
        entryVa: 0x401100,
        allowedOffsets: [0],
        contract: loaded.contract,
        callees: [],
      },
    ],
  };

  const okRes = verifyLeaf(callerBytes, FUNC_V2_PROFILE, callCtx, makeCallerContract(6));
  assert.equal(okRes.ok, true, okRes.ok ? "" : okRes.message);

  const shortRes = verifyLeaf(callerBytes, FUNC_V2_PROFILE, callCtx, makeCallerContract(4));
  assert.equal(shortRes.ok, false, "4-byte span with len=6 must fail closed");
  if (!shortRes.ok) assert.equal(shortRes.code, "contract-precondition-failed");
});
