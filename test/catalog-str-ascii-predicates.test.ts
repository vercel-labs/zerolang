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

const STR_ASCII_PRED_BUNDLES = [
  "str/ascii_is_alpha@0.0.0",
  "str/ascii_is_digit@0.0.0",
  "str/ascii_is_alnum@0.0.0",
  "str/ascii_is_xdigit@0.0.0",
  "str/ascii_is_space@0.0.0",
  "str/ascii_to_lower@0.0.0",
  "str-arm64/ascii_is_alpha@0.0.0",
  "str-arm64/ascii_is_digit@0.0.0",
  "str-arm64/ascii_is_alnum@0.0.0",
  "str-arm64/ascii_is_xdigit@0.0.0",
  "str-arm64/ascii_is_space@0.0.0",
  "str-arm64/ascii_to_lower@0.0.0",
] as const;

test("all 12 ASCII character predicate and case bundles validate, verify, and pass xplat-qualify", () => {
  for (const rel of STR_ASCII_PRED_BUNDLES) {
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
  for (const rel of STR_ASCII_PRED_BUNDLES) {
    assert.equal(byId.get(rel), "qualified", `${rel} must be xplat-qualified`);
  }
});

test("calling str/ascii_to_lower propagates proven 0..255 return range and clobbers", () => {
  const loaded = readBundle(join("catalog", "str/x86_64/ascii_to_lower@0.0.0"));
  assert.equal(loaded.ok, true);
  // 0x401000: mov edi, 0x41 (5B); call 0x402000 (rel32=0x0ff6, 5B); ret (1B)
  const parsed = parseHexInput("bf 41 00 00 00 e8 f6 0f 00 00 c3");
  assert.equal(parsed.ok, true);
  const ctx: CallContext = {
    callerRangeId: "caller",
    callerVa: 0x401000,
    targets: [
      {
        rangeId: "str/ascii_to_lower",
        entryVa: 0x402000,
        allowedOffsets: [0],
        contract: loaded.contract,
        callees: [],
      },
    ],
  };
  const callerClobbers = ["rax", "rcx", "rdx", "rdi", "flags"];
  const callerPreserves = loaded.contract.abi.preserves.filter((r) => r !== "rdi");
  const makeCallerContract = (clobbers: string[], preserves: string[], maxRet: number) => ({
    ...loaded.contract,
    id: "test/ascii_to_lower_caller",
    code_bytes: parsed.bytes.length,
    abi: {
      params: [],
      returns: [{ reg: "rax", name: "lowered", kind: "int" as const, width: 64 as const, signed: false, min: 0, max: maxRet }],
      clobbers,
      preserves,
      stack_bytes: 0,
      stack_align: 8 as const,
    },
  });

  const pos = verifyLeaf(parsed.bytes, FUNC_V2_PROFILE, ctx, makeCallerContract(callerClobbers, callerPreserves, 255));
  assert.equal(pos.ok, true, pos.message);

  // Negative 1: claiming narrower return max 127 fails closed.
  const negRange = verifyLeaf(parsed.bytes, FUNC_V2_PROFILE, ctx, makeCallerContract(callerClobbers, callerPreserves, 127));
  assert.equal(negRange.ok, false);

  // Negative 2: claiming callee-clobbered rdx is preserved fails closed.
  const negPres = verifyLeaf(
    parsed.bytes,
    FUNC_V2_PROFILE,
    ctx,
    makeCallerContract(callerClobbers.filter((r) => r !== "rdx"), [...callerPreserves, "rdx"], 255),
  );
  assert.equal(negPres.ok, false);
});
