import assert from "node:assert/strict";
import { join } from "node:path";
import test from "node:test";

import { readBundle } from "../src/catalog/place.ts";
import { validateBundleDir } from "../src/catalog/validate.ts";
import { verifyCatalogBundle } from "../src/catalog/verify.ts";
import type { CallContext } from "../src/verify/calls.ts";
import { verifyLeaf } from "../src/verify/index.ts";
import { FUNC_V2_PROFILE } from "../src/verify/isa-profile.ts";
import { parseHexInput } from "../src/verify/parse-hex.ts";
import { qualifyCatalog } from "../src/xplat/qualify-catalog.ts";
import { resolveCatalogRef } from "./harness.ts";

const CRYPTO_CT_ORDER_BUNDLES = [
  "crypto/ct_select_u8@0.0.0",
  "crypto/ct_lt_u64@0.0.0",
  "crypto/ct_gt_u64@0.0.0",
  "crypto/ct_min_u64@0.0.0",
  "crypto/ct_max_u64@0.0.0",
  "crypto/rotl32@0.0.0",
  "crypto-arm64/ct_select_u8@0.0.0",
  "crypto-arm64/ct_lt_u64@0.0.0",
  "crypto-arm64/ct_gt_u64@0.0.0",
  "crypto-arm64/ct_min_u64@0.0.0",
  "crypto-arm64/ct_max_u64@0.0.0",
  "crypto-arm64/rotl32@0.0.0",
] as const;

test("all 12 constant-time order/select/rotl32 crypto bundles validate, verify, and pass xplat-qualify", () => {
  for (const rel of CRYPTO_CT_ORDER_BUNDLES) {
    const dir = resolveCatalogRef(rel);
    const val = validateBundleDir(dir);
    assert.equal(val.ok, true, `${rel} validate: ${JSON.stringify(val.errors)}`);
    const ver = verifyCatalogBundle(dir, true);
    assert.equal(ver.ok, true, `${rel} verify: ${ver.code} ${ver.message}`);
  }
  const report = qualifyCatalog("catalog");
  assert.equal(report.ok, true);
  assert.equal(report.unqualified, 0);
  const byId = new Map(report.entries.map((e) => [`${e.id}@${e.version}`, e.status]));
  for (const rel of CRYPTO_CT_ORDER_BUNDLES) {
    assert.equal(byId.get(rel), "qualified", `${rel} must be xplat-qualified`);
  }
});

test("calling crypto/ct_lt_u64 propagates proven 0..1 return range and clobbers", () => {
  const loaded = readBundle(join("catalog", "crypto/x86_64/ct_lt_u64@0.0.0"));
  assert.equal(loaded.ok, true);
  // 0x401000: mov edi, 10 (5B); mov esi, 20 (5B); call 0x402000 (rel32=0x0ff1, 5B); ret (1B)
  const parsed = parseHexInput("bf 0a 00 00 00 be 14 00 00 00 e8 f1 0f 00 00 c3");
  assert.equal(parsed.ok, true);
  const ctx: CallContext = {
    callerRangeId: "caller",
    callerVa: 0x401000,
    targets: [
      {
        rangeId: "crypto/ct_lt_u64",
        entryVa: 0x402000,
        allowedOffsets: [0],
        contract: loaded.contract,
        callees: [],
      },
    ],
  };
  const callerClobbers = ["rax", "rcx", "rdi", "rsi", "flags"];
  const callerPreserves = loaded.contract.abi.preserves.filter((r) => r !== "rdi" && r !== "rsi");
  const makeCallerContract = (clobbers: string[], preserves: string[], maxRet: number) => ({
    ...loaded.contract,
    id: "test/ct_lt_caller",
    code_bytes: parsed.bytes.length,
    abi: {
      params: [],
      returns: [{ reg: "rax", name: "flag", kind: "int" as const, width: 64 as const, signed: false, min: 0, max: maxRet }],
      clobbers,
      preserves,
      stack_bytes: 0,
      stack_align: 8 as const,
    },
  });

  const pos = verifyLeaf(parsed.bytes, FUNC_V2_PROFILE, ctx, makeCallerContract(callerClobbers, callerPreserves, 1));
  assert.equal(pos.ok, true, pos.message);

  // Negative 1: claiming narrower return max 0 fails closed.
  const negRange = verifyLeaf(parsed.bytes, FUNC_V2_PROFILE, ctx, makeCallerContract(callerClobbers, callerPreserves, 0));
  assert.equal(negRange.ok, false);

  // Negative 2: claiming callee-clobbered rcx is preserved fails closed.
  const negPres = verifyLeaf(
    parsed.bytes,
    FUNC_V2_PROFILE,
    ctx,
    makeCallerContract(callerClobbers.filter((r) => r !== "rcx"), [...callerPreserves, "rcx"], 1),
  );
  assert.equal(negPres.ok, false);
});
