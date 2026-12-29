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

const STR_SLICE_BUNDLES = [
  "str/ascii_to_upper@0.0.0",
  "str/ascii_is_upper@0.0.0",
  "str/ascii_is_lower@0.0.0",
  "str/ascii_is_print@0.0.0",
  "str/ascii_eq_nocase@0.0.0",
  "str/ascii_lcp_len@0.0.0",
  "str-arm64/ascii_to_upper@0.0.0",
  "str-arm64/ascii_is_upper@0.0.0",
  "str-arm64/ascii_is_lower@0.0.0",
  "str-arm64/ascii_is_print@0.0.0",
  "str-arm64/ascii_eq_nocase@0.0.0",
  "str-arm64/ascii_lcp_len@0.0.0",
] as const;

test("all 12 ASCII case/print and byte-slice bundles validate, verify, and pass xplat-qualify", () => {
  for (const rel of STR_SLICE_BUNDLES) {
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
  for (const rel of STR_SLICE_BUNDLES) {
    assert.equal(byId.get(rel), "qualified", `${rel} must be xplat-qualified`);
  }
});

test("calling str/ascii_lcp_len enforces readable spans and proven 0..len return bound", () => {
  const loaded = readBundle(join("catalog", "str/ascii_lcp_len@0.0.0/x86_64"));
  assert.equal(loaded.ok, true);
  // 0x401000: call 0x402000 (rel32=0x0ffb, 5B); ret (1B)
  const parsed = parseHexInput("e8 fb 0f 00 00 c3");
  assert.equal(parsed.ok, true);
  const ctx: CallContext = {
    callerRangeId: "caller",
    callerVa: 0x401000,
    targets: [
      {
        rangeId: "str/ascii_lcp_len",
        entryVa: 0x402000,
        allowedOffsets: [0],
        contract: loaded.contract,
        callees: [],
      },
    ],
  };
  const makeCallerContract = (maxRet: number | "profile.max_input_bytes", clobbers: string[], preserves: string[]) => ({
    ...loaded.contract,
    id: "test/ascii_lcp_len_caller",
    code_bytes: parsed.bytes.length,
    abi: {
      params: loaded.contract.abi.params,
      returns: [{ reg: "rax", name: "lcp", kind: "int" as const, width: 64 as const, signed: false, min: 0, max: maxRet }],
      clobbers,
      preserves,
      stack_bytes: 0,
      stack_align: 8 as const,
    },
  });

  const pos = verifyLeaf(
    parsed.bytes,
    FUNC_V2_PROFILE,
    ctx,
    makeCallerContract("profile.max_input_bytes", loaded.contract.abi.clobbers, loaded.contract.abi.preserves),
  );
  assert.equal(pos.ok, true, pos.message);

  // Negative 1: claiming return max 16 (narrower than profile.max_input_bytes) fails closed.
  const negRet = verifyLeaf(
    parsed.bytes,
    FUNC_V2_PROFILE,
    ctx,
    makeCallerContract(16, loaded.contract.abi.clobbers, loaded.contract.abi.preserves),
  );
  assert.equal(negRet.ok, false);

  // Negative 2: claiming callee-clobbered r8 is preserved fails closed.
  const negPres = verifyLeaf(
    parsed.bytes,
    FUNC_V2_PROFILE,
    ctx,
    makeCallerContract(
      "profile.max_input_bytes",
      loaded.contract.abi.clobbers.filter((r) => r !== "r8"),
      [...loaded.contract.abi.preserves, "r8"],
    ),
  );
  assert.equal(negPres.ok, false);
});
