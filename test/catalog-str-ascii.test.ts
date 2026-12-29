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

const STR_ASCII_BUNDLES = [
  "str/ascii_lower@0.0.0",
  "str/ascii_upper@0.0.0",
  "str/ascii_eq_ci@0.0.0",
  "str/ascii_lower_inplace@0.0.0",
  "str/ascii_upper_inplace@0.0.0",
  "str/split_byte@0.0.0",
  "str-arm64/ascii_lower@0.0.0",
  "str-arm64/ascii_upper@0.0.0",
  "str-arm64/ascii_eq_ci@0.0.0",
  "str-arm64/ascii_lower_inplace@0.0.0",
  "str-arm64/ascii_upper_inplace@0.0.0",
  "str-arm64/split_byte@0.0.0",
] as const;

test("all 12 ASCII string bundles validate, verify with live cases, and pass xplat-qualify", () => {
  for (const rel of STR_ASCII_BUNDLES) {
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
  for (const rel of STR_ASCII_BUNDLES) {
    const id = rel.replace(/@0\.0\.0$/, "");
    assert.equal(qualIds.has(id), true, `${id} must be qualified by xplat-qualify`);
  }
});

test("calling str/ascii_lower enforces writable disjoint dst (negative read-only dst fails closed)", () => {
  const loaded = readBundle(join("catalog", "str/x86_64/ascii_lower@0.0.0"));
  if (loaded.ok === false) assert.fail(loaded.message);

  // Caller (`0x401000`): `call str/ascii_lower@0x401100; ret` -> `e8 fb 00 00 00 c3`
  const callerBytes = [0xe8, 0xfb, 0x00, 0x00, 0x00, 0xc3];
  const makeCallerContract = (access: "write" | "read", region: "scratch" | "rodata") => ({
    ...loaded.contract,
    id: `test/str_caller_${access}`,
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
          span_bytes: { op: "param" as const, reg: "rdx" },
          align: 1 as const,
          nullable: false,
        },
        loaded.contract.abi.params[1]!,
        loaded.contract.abi.params[2]!,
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
        rangeId: "ascii_lower",
        entryVa: 0x401100,
        allowedOffsets: [0],
        contract: loaded.contract,
        callees: [],
      },
    ],
  };

  // Positive: writable disjoint scratch dst passes.
  const okRes = verifyLeaf(callerBytes, FUNC_V2_PROFILE, callCtx, makeCallerContract("write", "scratch"));
  assert.equal(okRes.ok, true, okRes.ok ? "" : okRes.message);

  // Negative: read-only rodata dst fails closed with contract-precondition-failed.
  const badRes = verifyLeaf(callerBytes, FUNC_V2_PROFILE, callCtx, makeCallerContract("read", "rodata"));
  assert.equal(badRes.ok, false);
  if (!badRes.ok) assert.equal(badRes.code, "contract-precondition-failed");
});
