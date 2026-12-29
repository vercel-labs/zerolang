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

const UUID_EXTENDED_BUNDLES = [
  "uuid/eq@0.0.0",
  "uuid/cmp@0.0.0",
  "uuid/fmt_simple@0.0.0",
  "uuid/parse_simple@0.0.0",
  "uuid/fmt_urn@0.0.0",
  "uuid/v7_stamp@0.0.0",
  "uuid-arm64/eq@0.0.0",
  "uuid-arm64/cmp@0.0.0",
  "uuid-arm64/fmt_simple@0.0.0",
  "uuid-arm64/parse_simple@0.0.0",
  "uuid-arm64/fmt_urn@0.0.0",
  "uuid-arm64/v7_stamp@0.0.0",
] as const;

test("all 12 extended uuid bundles validate, verify with live cases, and pass xplat-qualify", () => {
  for (const rel of UUID_EXTENDED_BUNDLES) {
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
  for (const rel of UUID_EXTENDED_BUNDLES) {
    const id = rel.replace(/@0\.0\.0$/, "");
    assert.equal(qualIds.has(id), true, `${id} must be qualified by xplat-qualify`);
  }
});

test("calling uuid/fmt_urn via FUNC_V2_PROFILE enforces disjoint 16B src and 45B writable dst", () => {
  const loaded = readBundle(join("catalog", "uuid/x86_64/fmt_urn@0.0.0"));
  if (loaded.ok === false) assert.fail(loaded.message);

  const callerBytes = [0xe8, 0xfb, 0x00, 0x00, 0x00, 0xc3];
  const makeCallerContract = (dstSpan: number, dstRegion: "scratch" | "rodata", dstAccess: "write" | "read") => ({
    ...loaded.contract,
    id: `test/uuid_fmt_urn_caller_${String(dstSpan)}_${dstAccess}`,
    isa_profile: "zerolang-func-v2",
    code_bytes: callerBytes.length,
    abi: {
      ...loaded.contract.abi,
      params: [
        {
          reg: "rdi",
          name: "src",
          kind: "ptr" as const,
          access: "read" as const,
          regions: ["buf" as const],
          span_bytes: { op: "const" as const, value: 16 },
          align: 1 as const,
          nullable: false,
        },
        {
          reg: "rsi",
          name: "dst",
          kind: "ptr" as const,
          access: dstAccess,
          regions: [dstRegion],
          span_bytes: { op: "const" as const, value: dstSpan },
          align: 1 as const,
          nullable: false,
        },
      ],
      clobbers: ["rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11", "flags"],
      preserves: ["rbx", "rbp", "rsp", "r12", "r13", "r14", "r15"],
      stack_bytes: 8,
    },
    memory: {
      ...loaded.contract.memory,
      disjoint_pairs: [["rdi", "rsi"]] as [string, string][],
    },
  });
  const callCtx: CallContext = {
    callerRangeId: "caller",
    callerVa: 0x401000,
    targets: [
      {
        rangeId: "fmt_urn",
        entryVa: 0x401100,
        allowedOffsets: [0],
        contract: loaded.contract,
        callees: [],
      },
    ],
  };

  const okRes = verifyLeaf(callerBytes, FUNC_V2_PROFILE, callCtx, makeCallerContract(45, "scratch", "write"));
  assert.equal(okRes.ok, true, okRes.ok ? "" : okRes.message);

  const shortRes = verifyLeaf(callerBytes, FUNC_V2_PROFILE, callCtx, makeCallerContract(36, "scratch", "write"));
  assert.equal(shortRes.ok, false, "36-byte dst for 45-byte URN must fail closed");
  if (!shortRes.ok) assert.equal(shortRes.code, "contract-precondition-failed");

  const roRes = verifyLeaf(callerBytes, FUNC_V2_PROFILE, callCtx, makeCallerContract(45, "rodata", "read"));
  assert.equal(roRes.ok, false, "read-only dst for uuid/fmt_urn must fail closed");
  if (!roRes.ok) assert.equal(roRes.code, "contract-precondition-failed");
});

test("calling uuid/cmp via FUNC_V2_PROFILE enforces two 16-byte readable buffers", () => {
  const loaded = readBundle(join("catalog", "uuid/x86_64/cmp@0.0.0"));
  if (loaded.ok === false) assert.fail(loaded.message);

  const callerBytes = [0xe8, 0xfb, 0x00, 0x00, 0x00, 0xc3];
  const makeCallerContract = (bSpan: number) => ({
    ...loaded.contract,
    id: `test/uuid_cmp_caller_${String(bSpan)}`,
    isa_profile: "zerolang-func-v2",
    code_bytes: callerBytes.length,
    abi: {
      ...loaded.contract.abi,
      params: [
        {
          reg: "rdi",
          name: "a",
          kind: "ptr" as const,
          access: "read" as const,
          regions: ["buf" as const],
          span_bytes: { op: "const" as const, value: 16 },
          align: 1 as const,
          nullable: false,
        },
        {
          reg: "rsi",
          name: "b",
          kind: "ptr" as const,
          access: "read" as const,
          regions: ["buf" as const],
          span_bytes: { op: "const" as const, value: bSpan },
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
        rangeId: "cmp",
        entryVa: 0x401100,
        allowedOffsets: [0],
        contract: loaded.contract,
        callees: [],
      },
    ],
  };

  const okRes = verifyLeaf(callerBytes, FUNC_V2_PROFILE, callCtx, makeCallerContract(16));
  assert.equal(okRes.ok, true, okRes.ok ? "" : okRes.message);

  const badRes = verifyLeaf(callerBytes, FUNC_V2_PROFILE, callCtx, makeCallerContract(8));
  assert.equal(badRes.ok, false, "8-byte span for uuid/cmp must fail closed");
  if (!badRes.ok) assert.equal(badRes.code, "contract-precondition-failed");
});
