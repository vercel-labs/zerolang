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

const PATH_GLOB_JOIN_BUNDLES = [
  "path/join_sep_needed@0.0.0",
  "path/first_component_len@0.0.0",
  "path/skip_leading_slashes@0.0.0",
  "path/basename_len@0.0.0",
  "path/glob_match_q@0.0.0",
  "path/win_to_posix_slashes@0.0.0",
  "path-arm64/join_sep_needed@0.0.0",
  "path-arm64/first_component_len@0.0.0",
  "path-arm64/skip_leading_slashes@0.0.0",
  "path-arm64/basename_len@0.0.0",
  "path-arm64/glob_match_q@0.0.0",
  "path-arm64/win_to_posix_slashes@0.0.0",
] as const;

test("all 12 path-glob-join bundles validate, verify with live cases, and pass xplat-qualify", () => {
  for (const rel of PATH_GLOB_JOIN_BUNDLES) {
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
  for (const rel of PATH_GLOB_JOIN_BUNDLES) {
    const id = rel.replace(/@0\.0\.0$/, "");
    assert.equal(qualIds.has(id), true, `${id} must be qualified by xplat-qualify`);
  }
});

test("calling path/win_to_posix_slashes enforces writable disjoint dst and span bounds under FUNC_V2_PROFILE", () => {
  const loaded = readBundle(join("catalog", "path/x86_64/win_to_posix_slashes@0.0.0"));
  if (loaded.ok === false) assert.fail(loaded.message);

  // Caller (`0x401000`) calls `path/win_to_posix_slashes` (`0x401100`): `call +0xfb; ret` -> `e8 fb 00 00 00 c3`
  const callerBytes = [0xe8, 0xfb, 0x00, 0x00, 0x00, 0xc3];
  const makeCallerContract = (
    dstAccess: "write" | "read",
    dstRegion: "scratch" | "rodata",
    dstSpan: { op: "param"; reg: "rdx" } | { op: "const"; value: number },
    disjoint: [string, string][],
  ) => ({
    ...loaded.contract,
    id: `test/path_win2posix_caller_${dstAccess}_${dstRegion}_${dstSpan.op}`,
    isa_profile: "zerolang-func-v2",
    code_bytes: callerBytes.length,
    abi: {
      ...loaded.contract.abi,
      params: [
        {
          reg: "rdi",
          name: "dst",
          kind: "ptr" as const,
          access: dstAccess,
          regions: [dstRegion],
          span_bytes: dstSpan,
          align: 1 as const,
          nullable: false,
        },
        {
          reg: "rsi",
          name: "src",
          kind: "ptr" as const,
          access: "read" as const,
          regions: ["buf" as const],
          span_bytes: { op: "param" as const, reg: "rdx" },
          align: 1 as const,
          nullable: false,
        },
        {
          reg: "rdx",
          name: "len",
          kind: "int" as const,
          width: 64 as const,
          signed: false,
          min: 0,
          max: 64,
        },
      ],
      clobbers: ["rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11", "flags"],
      preserves: ["rbx", "rbp", "rsp", "r12", "r13", "r14", "r15"],
      stack_bytes: 8,
    },
    memory: {
      side_effect_class: "mem_write" as const,
      disjoint_pairs: disjoint,
      writes_only_declared_params: true,
    },
  });
  const callCtx: CallContext = {
    callerRangeId: "caller",
    callerVa: 0x401000,
    targets: [
      {
        rangeId: "win_to_posix_slashes",
        entryVa: 0x401100,
        allowedOffsets: [0],
        contract: loaded.contract,
        callees: [],
      },
    ],
  };

  // Positive: writable disjoint scratch dst spanning `rdx` bytes passes.
  const okRes = verifyLeaf(
    callerBytes,
    FUNC_V2_PROFILE,
    callCtx,
    makeCallerContract("write", "scratch", { op: "param", reg: "rdx" }, [["rdi", "rsi"]]),
  );
  assert.equal(okRes.ok, true, okRes.ok ? "" : okRes.message);

  // Negative 1: short 4-byte dst buffer when len is up to 64 fails closed.
  const shortRes = verifyLeaf(
    callerBytes,
    FUNC_V2_PROFILE,
    callCtx,
    makeCallerContract("write", "scratch", { op: "const", value: 4 }, [["rdi", "rsi"]]),
  );
  assert.equal(shortRes.ok, false, "passing a 4-byte dst with len up to 64 must fail closed");
  if (!shortRes.ok) assert.equal(shortRes.code, "contract-precondition-failed");

  // Negative 2: read-only rodata dst fails closed.
  const roRes = verifyLeaf(
    callerBytes,
    FUNC_V2_PROFILE,
    callCtx,
    makeCallerContract("read", "rodata", { op: "param", reg: "rdx" }, [["rdi", "rsi"]]),
  );
  assert.equal(roRes.ok, false, "passing a read-only rodata dst must fail closed");
  if (!roRes.ok) assert.equal(roRes.code, "contract-precondition-failed");
});
