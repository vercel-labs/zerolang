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

const EMAIL_ADDR_BUNDLES = [
  "email/is_atext@0.0.0",
  "email/at_split_off@0.0.0",
  "email/local_part_valid@0.0.0",
  "email/plus_tag_off@0.0.0",
  "email/angle_addr_off@0.0.0",
  "email/smtp_reply_code@0.0.0",
  "email-arm64/is_atext@0.0.0",
  "email-arm64/at_split_off@0.0.0",
  "email-arm64/local_part_valid@0.0.0",
  "email-arm64/plus_tag_off@0.0.0",
  "email-arm64/angle_addr_off@0.0.0",
  "email-arm64/smtp_reply_code@0.0.0",
] as const;

test("all 12 email-addr bundles validate, verify with live cases, and pass xplat-qualify", () => {
  for (const rel of EMAIL_ADDR_BUNDLES) {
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
  for (const rel of EMAIL_ADDR_BUNDLES) {
    const id = rel.replace(/@0\.0\.0$/, "");
    assert.equal(qualIds.has(id), true, `${id} must be qualified by xplat-qualify`);
  }
});

test("calling email/local_part_valid enforces pointer span and non-null preconditions under FUNC_V2_PROFILE", () => {
  const loaded = readBundle(join("catalog", "email/x86_64/local_part_valid@0.0.0"));
  if (loaded.ok === false) assert.fail(loaded.message);

  // Caller (`0x401000`) calls `email/local_part_valid` (`0x401100`): `call +0xfb; ret` -> `e8 fb 00 00 00 c3`
  const callerBytes = [0xe8, 0xfb, 0x00, 0x00, 0x00, 0xc3];
  const makeCallerContract = (
    span: { op: "param"; reg: "rsi" } | { op: "const"; value: number },
    maxLen: number | "profile.max_input_bytes",
    nullable: boolean,
  ) => ({
    ...loaded.contract,
    id: `test/email_local_caller_${span.op}_${String(nullable)}`,
    isa_profile: "zerolang-func-v2",
    code_bytes: callerBytes.length,
    abi: {
      ...loaded.contract.abi,
      params: [
        {
          reg: "rdi",
          name: "local",
          kind: "ptr" as const,
          access: "read" as const,
          regions: ["buf" as const],
          span_bytes: span,
          align: 1 as const,
          nullable,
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
        rangeId: "local_part_valid",
        entryVa: 0x401100,
        allowedOffsets: [0],
        contract: loaded.contract,
        callees: [],
      },
    ],
  };

  // Positive: non-null readable buffer spanning `rsi` bytes passes.
  const okRes = verifyLeaf(
    callerBytes,
    FUNC_V2_PROFILE,
    callCtx,
    makeCallerContract({ op: "param", reg: "rsi" }, "profile.max_input_bytes", false),
  );
  assert.equal(okRes.ok, true, okRes.ok ? "" : okRes.message);

  // Negative 1: fixed 4-byte buffer with `len` up to 64 fails closed.
  const shortRes = verifyLeaf(
    callerBytes,
    FUNC_V2_PROFILE,
    callCtx,
    makeCallerContract({ op: "const", value: 4 }, 64, false),
  );
  assert.equal(shortRes.ok, false, "passing a 4-byte span with len up to 64 must fail closed");
  if (!shortRes.ok) assert.equal(shortRes.code, "contract-precondition-failed");

  // Negative 2: nullable pointer fails closed.
  const nullRes = verifyLeaf(
    callerBytes,
    FUNC_V2_PROFILE,
    callCtx,
    makeCallerContract({ op: "param", reg: "rsi" }, "profile.max_input_bytes", true),
  );
  assert.equal(nullRes.ok, false, "passing a nullable local pointer must fail closed");
  if (!nullRes.ok) assert.equal(nullRes.code, "contract-precondition-failed");
});
