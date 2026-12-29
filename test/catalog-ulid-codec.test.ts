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

const ULID_CODEC_BUNDLES = [
  "ulid/fmt_str@0.0.0",
  "ulid/parse_str@0.0.0",
  "ulid/is_nil@0.0.0",
  "ulid/is_max@0.0.0",
  "ulid/rand_hi16@0.0.0",
  "ulid/rand_lo64@0.0.0",
  "ulid-arm64/fmt_str@0.0.0",
  "ulid-arm64/parse_str@0.0.0",
  "ulid-arm64/is_nil@0.0.0",
  "ulid-arm64/is_max@0.0.0",
  "ulid-arm64/rand_hi16@0.0.0",
  "ulid-arm64/rand_lo64@0.0.0",
] as const;

test("all 12 ulid codec bundles validate, verify with live cases, and pass xplat-qualify", () => {
  for (const rel of ULID_CODEC_BUNDLES) {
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
  for (const rel of ULID_CODEC_BUNDLES) {
    const id = rel.replace(/@0\.0\.0$/, "");
    assert.equal(qualIds.has(id), true, `${id} must be qualified by xplat-qualify`);
  }
});

test("calling ulid/fmt_str via FUNC_V2_PROFILE enforces 16-byte src, 26-byte writable dst, and disjointness", () => {
  const loaded = readBundle(join("catalog", "ulid/x86_64/fmt_str@0.0.0"));
  if (loaded.ok === false) assert.fail(loaded.message);

  // Caller (`0x401000`): `call +0xfb; ret` -> `e8 fb 00 00 00 c3`
  const callerBytes = [0xe8, 0xfb, 0x00, 0x00, 0x00, 0xc3];
  const makeCallerContract = (
    dstSpan: number,
    dstAccess: "write" | "read",
    dstRegion: "scratch" | "rodata",
    srcRegion: "buf" | "scratch" = "buf",
    disjointPairs: [string, string][] = [["rdi", "rsi"]],
  ) => ({
    ...loaded.contract,
    id: `test/ulid_fmt_str_caller_${String(dstSpan)}_${dstAccess}_${srcRegion}`,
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
          regions: [srcRegion],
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
      disjoint_pairs: disjointPairs,
    },
  });
  const callCtx: CallContext = {
    callerRangeId: "caller",
    callerVa: 0x401000,
    targets: [
      {
        rangeId: "fmt_str",
        entryVa: 0x401100,
        allowedOffsets: [0],
        contract: loaded.contract,
        callees: [],
      },
    ],
  };

  const okRes = verifyLeaf(callerBytes, FUNC_V2_PROFILE, callCtx, makeCallerContract(26, "write", "scratch"));
  assert.equal(okRes.ok, true, okRes.ok ? "" : okRes.message);

  const shortDst = verifyLeaf(callerBytes, FUNC_V2_PROFILE, callCtx, makeCallerContract(25, "write", "scratch"));
  assert.equal(shortDst.ok, false, "25-byte dst must fail closed");
  if (!shortDst.ok) assert.equal(shortDst.code, "contract-precondition-failed");

  const roDst = verifyLeaf(callerBytes, FUNC_V2_PROFILE, callCtx, makeCallerContract(26, "read", "rodata"));
  assert.equal(roDst.ok, false, "read-only dst must fail closed");
  if (!roDst.ok) assert.equal(roDst.code, "contract-precondition-failed");

  const aliasDst = verifyLeaf(callerBytes, FUNC_V2_PROFILE, callCtx, makeCallerContract(26, "write", "scratch", "scratch", []));
  assert.equal(aliasDst.ok, false, "potentially overlapping src and dst must fail closed");
  if (!aliasDst.ok) assert.equal(aliasDst.code, "aliasing-unproven");
});

test("calling ulid/parse_str via FUNC_V2_PROFILE enforces 26-byte src, 16-byte writable dst, and disjointness", () => {
  const loaded = readBundle(join("catalog", "ulid/x86_64/parse_str@0.0.0"));
  if (loaded.ok === false) assert.fail(loaded.message);

  const callerBytes = [0xe8, 0xfb, 0x00, 0x00, 0x00, 0xc3];
  const makeCallerContract = (
    srcSpan: number,
    dstSpan: number,
    srcRegion: "buf" | "scratch" = "buf",
    disjointPairs: [string, string][] = [["rdi", "rsi"]],
  ) => ({
    ...loaded.contract,
    id: `test/ulid_parse_str_caller_${String(srcSpan)}_${String(dstSpan)}_${srcRegion}`,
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
          regions: [srcRegion],
          span_bytes: { op: "const" as const, value: srcSpan },
          align: 1 as const,
          nullable: false,
        },
        {
          reg: "rsi",
          name: "dst",
          kind: "ptr" as const,
          access: "write" as const,
          regions: ["scratch" as const],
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
      disjoint_pairs: disjointPairs,
    },
  });
  const callCtx: CallContext = {
    callerRangeId: "caller",
    callerVa: 0x401000,
    targets: [
      {
        rangeId: "parse_str",
        entryVa: 0x401100,
        allowedOffsets: [0],
        contract: loaded.contract,
        callees: [],
      },
    ],
  };

  const okRes = verifyLeaf(callerBytes, FUNC_V2_PROFILE, callCtx, makeCallerContract(26, 16));
  assert.equal(okRes.ok, true, okRes.ok ? "" : okRes.message);

  const shortSrc = verifyLeaf(callerBytes, FUNC_V2_PROFILE, callCtx, makeCallerContract(25, 16));
  assert.equal(shortSrc.ok, false, "25-byte src must fail closed");
  if (!shortSrc.ok) assert.equal(shortSrc.code, "contract-precondition-failed");

  const aliasDst = verifyLeaf(callerBytes, FUNC_V2_PROFILE, callCtx, makeCallerContract(26, 16, "scratch", []));
  assert.equal(aliasDst.ok, false, "potentially overlapping src and dst must fail closed");
  if (!aliasDst.ok) assert.equal(aliasDst.code, "aliasing-unproven");
});
