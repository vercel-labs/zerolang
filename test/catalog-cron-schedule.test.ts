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

const CRON_SCHED_BUNDLES = [
  "cron/sched_init_any@0.0.0",
  "cron/sched_is_empty@0.0.0",
  "cron/count_bits@0.0.0",
  "cron/prev_set@0.0.0",
  "cron/last_set@0.0.0",
  "cron/dow_normalize@0.0.0",
  "cron-arm64/sched_init_any@0.0.0",
  "cron-arm64/sched_is_empty@0.0.0",
  "cron-arm64/count_bits@0.0.0",
  "cron-arm64/prev_set@0.0.0",
  "cron-arm64/last_set@0.0.0",
  "cron-arm64/dow_normalize@0.0.0",
] as const;

test("all 12 cron schedule bundles validate, verify with live cases, and pass xplat-qualify", () => {
  for (const rel of CRON_SCHED_BUNDLES) {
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
  for (const rel of CRON_SCHED_BUNDLES) {
    const id = rel.replace(/@0\.0\.0$/, "");
    assert.equal(qualIds.has(id), true, `${id} must be qualified by xplat-qualify`);
  }
});

test("calling cron/sched_init_any via FUNC_V2_PROFILE enforces writable 40-byte buffer", () => {
  const loaded = readBundle(join("catalog", "cron/sched_init_any@0.0.0/x86_64"));
  if (loaded.ok === false) assert.fail(loaded.message);

  // Caller (`0x401000`): `call +0xfb; ret` -> `e8 fb 00 00 00 c3`
  const callerBytes = [0xe8, 0xfb, 0x00, 0x00, 0x00, 0xc3];
  const makeCallerContract = (span: number, access: "write" | "read", region: "scratch" | "rodata") => ({
    ...loaded.contract,
    id: `test/cron_sched_init_caller_${String(span)}_${access}`,
    isa_profile: "zerolang-func-v2",
    code_bytes: callerBytes.length,
    abi: {
      ...loaded.contract.abi,
      params: [
        {
          reg: "rdi",
          name: "sched",
          kind: "ptr" as const,
          access,
          regions: [region],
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
        rangeId: "sched_init_any",
        entryVa: 0x401100,
        allowedOffsets: [0],
        contract: loaded.contract,
        callees: [],
      },
    ],
  };

  const okRes = verifyLeaf(callerBytes, FUNC_V2_PROFILE, callCtx, makeCallerContract(40, "write", "scratch"));
  assert.equal(okRes.ok, true, okRes.ok ? "" : okRes.message);

  const shortRes = verifyLeaf(callerBytes, FUNC_V2_PROFILE, callCtx, makeCallerContract(32, "write", "scratch"));
  assert.equal(shortRes.ok, false, "32-byte sched must fail closed");
  if (!shortRes.ok) assert.equal(shortRes.code, "contract-precondition-failed");

  const roRes = verifyLeaf(callerBytes, FUNC_V2_PROFILE, callCtx, makeCallerContract(40, "read", "rodata"));
  assert.equal(roRes.ok, false, "read-only sched must fail closed");
  if (!roRes.ok) assert.equal(roRes.code, "contract-precondition-failed");
});

test("calling cron/dow_normalize via FUNC_V2_PROFILE preserves [0, 127] return postcondition", () => {
  const loaded = readBundle(join("catalog", "cron/dow_normalize@0.0.0/x86_64"));
  if (loaded.ok === false) assert.fail(loaded.message);

  const callerBytes = [0xe8, 0xfb, 0x00, 0x00, 0x00, 0xc3];
  const makeCallerContract = (maxRet: number) => ({
    ...loaded.contract,
    id: `test/cron_dow_norm_caller_${String(maxRet)}`,
    isa_profile: "zerolang-func-v2",
    code_bytes: callerBytes.length,
    abi: {
      ...loaded.contract.abi,
      params: [{ reg: "rdi", name: "mask", kind: "int" as const, width: 64 as const, signed: false, min: 0, max: 255 }],
      returns: [{ reg: "rax", name: "norm", kind: "int" as const, width: 64 as const, signed: false, min: 0, max: maxRet }],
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
        rangeId: "dow_normalize",
        entryVa: 0x401100,
        allowedOffsets: [0],
        contract: loaded.contract,
        callees: [],
      },
    ],
  };

  const okRes = verifyLeaf(callerBytes, FUNC_V2_PROFILE, callCtx, makeCallerContract(127));
  assert.equal(okRes.ok, true, okRes.ok ? "" : okRes.message);

  const tooTight = verifyLeaf(callerBytes, FUNC_V2_PROFILE, callCtx, makeCallerContract(63));
  assert.equal(tooTight.ok, false, "caller claiming max=63 when callee may return 127 must fail closed");
  if (!tooTight.ok) assert.equal(tooTight.code, "return-range-violation");
});
