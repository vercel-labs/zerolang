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

const RAT_BUNDLES = [
  "rat/is_valid_denom@0.0.0",
  "rat/cmp_u32@0.0.0",
  "rat/is_unit_frac@0.0.0",
  "rat/is_proper@0.0.0",
  "rat/dec_scale_valid@0.0.0",
  "rat/dec_pow10_u32@0.0.0",
  "rat-arm64/is_valid_denom@0.0.0",
  "rat-arm64/cmp_u32@0.0.0",
  "rat-arm64/is_unit_frac@0.0.0",
  "rat-arm64/is_proper@0.0.0",
  "rat-arm64/dec_scale_valid@0.0.0",
  "rat-arm64/dec_pow10_u32@0.0.0",
] as const;

test("all 12 rat-dec bundles validate, verify with live cases, and pass xplat-qualify", () => {
  for (const rel of RAT_BUNDLES) {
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
  for (const rel of RAT_BUNDLES) {
    const id = rel.replace(/@0\.0\.0$/, "");
    assert.equal(qualIds.has(id), true, `${id} must be qualified by xplat-qualify`);
  }
});

test("calling rat/dec_pow10_u32 enforces u32 exp precondition bounds under FUNC_V2_PROFILE", () => {
  const loaded = readBundle(join("catalog", "rat/dec_pow10_u32@0.0.0/x86_64"));
  if (loaded.ok === false) assert.fail(loaded.message);

  // Caller (`0x401000`) calls `rat/dec_pow10_u32` (`0x401100`): `call +0xfb; ret` -> `e8 fb 00 00 00 c3`
  const callerBytes = [0xe8, 0xfb, 0x00, 0x00, 0x00, 0xc3];
  const makeCallerContract = (maxExp: number | "profile.max_u64") => ({
    ...loaded.contract,
    id: `test/rat_pow10_caller_${String(maxExp)}`,
    isa_profile: "zerolang-func-v2",
    code_bytes: callerBytes.length,
    abi: {
      ...loaded.contract.abi,
      params: [
        {
          reg: "rdi",
          name: "exp",
          kind: "int" as const,
          width: 64 as const,
          signed: false,
          min: 0,
          max: maxExp,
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
        rangeId: "dec_pow10_u32",
        entryVa: 0x401100,
        allowedOffsets: [0],
        contract: loaded.contract,
        callees: [],
      },
    ],
  };

  // Positive: u32 exp satisfies precondition.
  const okRes = verifyLeaf(callerBytes, FUNC_V2_PROFILE, callCtx, makeCallerContract(4294967295));
  assert.equal(okRes.ok, true, okRes.ok ? "" : okRes.message);

  // Negative: unbounded u64 exp fails closed.
  const badRes = verifyLeaf(callerBytes, FUNC_V2_PROFILE, callCtx, makeCallerContract("profile.max_u64"));
  assert.equal(badRes.ok, false, "passing an unbounded u64 exp must fail closed");
  if (!badRes.ok) assert.equal(badRes.code, "contract-precondition-failed");
});
