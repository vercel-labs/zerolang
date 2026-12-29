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

const KSUID_CORE_BUNDLES = [
  "ksuid/timestamp_unix@0.0.0",
  "ksuid/set_timestamp_unix@0.0.0",
  "ksuid/is_nil@0.0.0",
  "ksuid/eq@0.0.0",
  "ksuid/cmp@0.0.0",
  "ksuid/is_valid_base62@0.0.0",
  "ksuid-arm64/timestamp_unix@0.0.0",
  "ksuid-arm64/set_timestamp_unix@0.0.0",
  "ksuid-arm64/is_nil@0.0.0",
  "ksuid-arm64/eq@0.0.0",
  "ksuid-arm64/cmp@0.0.0",
  "ksuid-arm64/is_valid_base62@0.0.0",
] as const;

test("all 12 ksuid core bundles validate, verify with live cases, and pass xplat-qualify", () => {
  for (const rel of KSUID_CORE_BUNDLES) {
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
  for (const rel of KSUID_CORE_BUNDLES) {
    const id = rel.replace(/@0\.0\.0$/, "");
    assert.equal(qualIds.has(id), true, `${id} must be qualified by xplat-qualify`);
  }
});

test("calling ksuid/set_timestamp_unix via FUNC_V2_PROFILE enforces writable 20-byte buffer", () => {
  const loaded = readBundle(join("catalog", "ksuid/set_timestamp_unix@0.0.0/x86_64"));
  if (loaded.ok === false) assert.fail(loaded.message);

  // Caller (`0x401000`): `call +0xfb; ret` -> `e8 fb 00 00 00 c3`
  const callerBytes = [0xe8, 0xfb, 0x00, 0x00, 0x00, 0xc3];
  const makeCallerContract = (span: number, access: "readwrite" | "read", region: "scratch" | "rodata") => ({
    ...loaded.contract,
    id: `test/ksuid_set_ts_caller_${String(span)}_${access}`,
    isa_profile: "zerolang-func-v2",
    code_bytes: callerBytes.length,
    abi: {
      ...loaded.contract.abi,
      params: [
        {
          reg: "rdi",
          name: "buf",
          kind: "ptr" as const,
          access,
          regions: [region],
          span_bytes: { op: "const" as const, value: span },
          align: 1 as const,
          nullable: false,
        },
        { reg: "rsi", name: "unix_sec", kind: "int" as const, width: 64 as const, signed: false, min: 0, max: 2000000000 },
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
        rangeId: "set_timestamp_unix",
        entryVa: 0x401100,
        allowedOffsets: [0],
        contract: loaded.contract,
        callees: [],
      },
    ],
  };

  const okRes = verifyLeaf(callerBytes, FUNC_V2_PROFILE, callCtx, makeCallerContract(20, "readwrite", "scratch"));
  assert.equal(okRes.ok, true, okRes.ok ? "" : okRes.message);

  const shortRes = verifyLeaf(callerBytes, FUNC_V2_PROFILE, callCtx, makeCallerContract(16, "readwrite", "scratch"));
  assert.equal(shortRes.ok, false, "16-byte buf must fail closed");
  if (!shortRes.ok) assert.equal(shortRes.code, "contract-precondition-failed");

  const roRes = verifyLeaf(callerBytes, FUNC_V2_PROFILE, callCtx, makeCallerContract(20, "read", "rodata"));
  assert.equal(roRes.ok, false, "read-only buf must fail closed");
  if (!roRes.ok) assert.equal(roRes.code, "contract-precondition-failed");
});

test("calling ksuid/is_valid_base62 via FUNC_V2_PROFILE enforces readable span equal to len", () => {
  const loaded = readBundle(join("catalog", "ksuid/is_valid_base62@0.0.0/x86_64"));
  if (loaded.ok === false) assert.fail(loaded.message);

  const callerBytes = [0xe8, 0xfb, 0x00, 0x00, 0x00, 0xc3];
  const makeCallerContract = (span: number, maxLen: number) => ({
    ...loaded.contract,
    id: `test/ksuid_valid_caller_${String(span)}_${String(maxLen)}`,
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
        rangeId: "is_valid_base62",
        entryVa: 0x401100,
        allowedOffsets: [0],
        contract: loaded.contract,
        callees: [],
      },
    ],
  };

  const okRes = verifyLeaf(callerBytes, FUNC_V2_PROFILE, callCtx, makeCallerContract(27, 27));
  assert.equal(okRes.ok, true, okRes.ok ? "" : okRes.message);

  const badRes = verifyLeaf(callerBytes, FUNC_V2_PROFILE, callCtx, makeCallerContract(16, 27));
  assert.equal(badRes.ok, false, "16-byte span with len up to 27 must fail closed");
  if (!badRes.ok) assert.equal(badRes.code, "contract-precondition-failed");
});
