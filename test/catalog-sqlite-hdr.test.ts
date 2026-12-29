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

const SQLITE_HDR_BUNDLES = [
  "sqlite/has_magic@0.0.0",
  "sqlite/page_size_valid@0.0.0",
  "sqlite/page_size_from_hdr@0.0.0",
  "sqlite/btree_page_kind@0.0.0",
  "sqlite/encoding_kind@0.0.0",
  "sqlite/serial_type_size@0.0.0",
  "sqlite-arm64/has_magic@0.0.0",
  "sqlite-arm64/page_size_valid@0.0.0",
  "sqlite-arm64/page_size_from_hdr@0.0.0",
  "sqlite-arm64/btree_page_kind@0.0.0",
  "sqlite-arm64/encoding_kind@0.0.0",
  "sqlite-arm64/serial_type_size@0.0.0",
] as const;

test("all 12 sqlite-hdr bundles validate, verify with live cases, and pass xplat-qualify", () => {
  for (const rel of SQLITE_HDR_BUNDLES) {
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
  for (const rel of SQLITE_HDR_BUNDLES) {
    const id = rel.replace(/@0\.0\.0$/, "");
    assert.equal(qualIds.has(id), true, `${id} must be qualified by xplat-qualify`);
  }
});

test("calling sqlite/page_size_from_hdr enforces pointer span and non-null preconditions under FUNC_V2_PROFILE", () => {
  const loaded = readBundle(join("catalog", "sqlite/x86_64/page_size_from_hdr@0.0.0"));
  if (loaded.ok === false) assert.fail(loaded.message);

  // Caller (`0x401000`) calls `sqlite/page_size_from_hdr` (`0x401100`): `call +0xfb; ret` -> `e8 fb 00 00 00 c3`
  const callerBytes = [0xe8, 0xfb, 0x00, 0x00, 0x00, 0xc3];
  const makeCallerContract = (
    span: { op: "param"; reg: "rsi" } | { op: "const"; value: number },
    maxLen: number | "profile.max_input_bytes",
    nullable: boolean,
  ) => ({
    ...loaded.contract,
    id: `test/sqlite_hdr_caller_${span.op}_${String(nullable)}`,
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
        rangeId: "page_size_from_hdr",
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

  // Negative 1: fixed 16-byte buffer with `len` up to 100 fails closed.
  const shortRes = verifyLeaf(
    callerBytes,
    FUNC_V2_PROFILE,
    callCtx,
    makeCallerContract({ op: "const", value: 16 }, 100, false),
  );
  assert.equal(shortRes.ok, false, "passing a 16-byte span with len up to 100 must fail closed");
  if (!shortRes.ok) assert.equal(shortRes.code, "contract-precondition-failed");

  // Negative 2: nullable pointer fails closed.
  const nullRes = verifyLeaf(
    callerBytes,
    FUNC_V2_PROFILE,
    callCtx,
    makeCallerContract({ op: "param", reg: "rsi" }, "profile.max_input_bytes", true),
  );
  assert.equal(nullRes.ok, false, "passing a nullable buf pointer must fail closed");
  if (!nullRes.ok) assert.equal(nullRes.code, "contract-precondition-failed");
});
