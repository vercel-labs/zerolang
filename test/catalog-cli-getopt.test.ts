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

const CLI_GETOPT_BUNDLES = [
  "cli/long_flag_name_len@0.0.0",
  "cli/getopt_short_arg_off@0.0.0",
  "cli/getopt_spec_lookup@0.0.0",
  "cli/envz_next_off@0.0.0",
  "cli/envz_count@0.0.0",
  "cli/env_key_prefix_match@0.0.0",
  "cli-arm64/long_flag_name_len@0.0.0",
  "cli-arm64/getopt_short_arg_off@0.0.0",
  "cli-arm64/getopt_spec_lookup@0.0.0",
  "cli-arm64/envz_next_off@0.0.0",
  "cli-arm64/envz_count@0.0.0",
  "cli-arm64/env_key_prefix_match@0.0.0",
] as const;

test("all 12 cli-getopt bundles validate, verify with live cases, and pass xplat-qualify", () => {
  for (const rel of CLI_GETOPT_BUNDLES) {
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
  for (const rel of CLI_GETOPT_BUNDLES) {
    const id = rel.replace(/@0\.0\.0$/, "");
    assert.equal(qualIds.has(id), true, `${id} must be qualified by xplat-qualify`);
  }
});

test("calling cli/getopt_spec_lookup enforces buffer span and flag byte range under FUNC_V2_PROFILE", () => {
  const loaded = readBundle(join("catalog", "cli/x86_64/getopt_spec_lookup@0.0.0"));
  if (loaded.ok === false) assert.fail(loaded.message);

  // Caller (`0x401000`) calls `cli/getopt_spec_lookup` (`0x401100`): `call +0xfb; ret` -> `e8 fb 00 00 00 c3`
  const callerBytes = [0xe8, 0xfb, 0x00, 0x00, 0x00, 0xc3];
  const makeCallerContract = (
    span: { op: "param"; reg: "rsi" } | { op: "const"; value: number },
    maxLen: number | "profile.max_input_bytes",
    maxFlag: number,
  ) => ({
    ...loaded.contract,
    id: `test/cli_getopt_spec_caller_${span.op}_${String(maxFlag)}`,
    isa_profile: "zerolang-func-v2",
    code_bytes: callerBytes.length,
    abi: {
      ...loaded.contract.abi,
      params: [
        {
          reg: "rdi",
          name: "optstr",
          kind: "ptr" as const,
          access: "read" as const,
          regions: ["buf" as const],
          span_bytes: span,
          align: 1 as const,
          nullable: false,
        },
        {
          reg: "rsi",
          name: "len",
          kind: "int" as const,
          width: 64 as const,
          signed: false,
          min: 0,
          max: maxLen,
        },
        {
          reg: "rdx",
          name: "flag",
          kind: "int" as const,
          width: 32 as const,
          signed: false,
          min: 0,
          max: maxFlag,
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
        rangeId: "getopt_spec_lookup",
        entryVa: 0x401100,
        allowedOffsets: [0],
        contract: loaded.contract,
        callees: [],
      },
    ],
  };

  // Positive: readable optstr spanning `rsi` bytes with `flag` in `0..255` passes.
  const okRes = verifyLeaf(
    callerBytes,
    FUNC_V2_PROFILE,
    callCtx,
    makeCallerContract({ op: "param", reg: "rsi" }, "profile.max_input_bytes", 255),
  );
  assert.equal(okRes.ok, true, okRes.ok ? "" : okRes.message);

  // Negative 1: short 4-byte optstr span with `len` up to 32 fails closed.
  const shortRes = verifyLeaf(
    callerBytes,
    FUNC_V2_PROFILE,
    callCtx,
    makeCallerContract({ op: "const", value: 4 }, 32, 255),
  );
  assert.equal(shortRes.ok, false, "passing a 4-byte optstr span with len up to 32 must fail closed");
  if (!shortRes.ok) assert.equal(shortRes.code, "contract-precondition-failed");

  // Negative 2: out-of-range flag value (>255) fails closed.
  const badFlagRes = verifyLeaf(
    callerBytes,
    FUNC_V2_PROFILE,
    callCtx,
    makeCallerContract({ op: "param", reg: "rsi" }, "profile.max_input_bytes", 1024),
  );
  assert.equal(badFlagRes.ok, false, "passing flag max > 255 must fail closed");
  if (!badFlagRes.ok) assert.equal(badFlagRes.code, "contract-precondition-failed");
});
