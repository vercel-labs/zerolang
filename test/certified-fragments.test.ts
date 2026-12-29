import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { test } from "node:test";

import {
  ARM64_SCALAR_LEAF_V1_FRAGMENT,
  ARM64_SCALAR_LEAF_V1_ID,
  classifyArm64ScalarLeafFragment,
  classifyX64ScalarLeafFragment,
  measureArm64CatalogFragmentCoverage,
  measureX64CatalogFragmentCoverage,
  X64_SCALAR_LEAF_V1_FRAGMENT,
  X64_SCALAR_LEAF_V1_ID,
} from "../src/verify/certified-fragments.ts";
import { parseHexWithMap } from "../src/verify/source-map.ts";

const REPO_ROOT = join(import.meta.dirname, "..");

test("classifyX64ScalarLeafFragment admits real pure-scalar x86-64 catalog routines and refuses non-scalar or unclosed instructions fail-closed", () => {
  const ctPath = join(REPO_ROOT, "catalog/codec/hex_nibble@0.0.0/x86_64/code.hex");
  const parsed = parseHexWithMap(readFileSync(ctPath, "utf8"), ctPath);
  assert.equal(parsed.ok, true);
  if (parsed.ok) {
    const cls = classifyX64ScalarLeafFragment(parsed.map.bytes);
    assert.equal(cls.admitted, true, cls.admitted ? "" : cls.reason);
    if (cls.admitted) {
      assert.equal(cls.fragmentId, X64_SCALAR_LEAF_V1_ID);
      assert.equal(cls.theoryDigest, X64_SCALAR_LEAF_V1_FRAGMENT.theoryDigest);
      assert.ok(cls.insnCount > 0);
      assert.equal(cls.execBytes, parsed.map.bytes.length);
    }
  }

  const rEmpty = classifyX64ScalarLeafFragment([]);
  assert.equal(rEmpty.admitted, false);
  if (!rEmpty.admitted) assert.equal(rEmpty.status, "unsupported");

  const rSys = classifyX64ScalarLeafFragment([0x0f, 0x05, 0xc3]);
  assert.equal(rSys.admitted, false);
  if (!rSys.admitted) assert.equal(rSys.code, "fragment-disallowed-opclass");

  const rFp = classifyX64ScalarLeafFragment([0xf2, 0x0f, 0x58, 0xc1, 0xc3]);
  assert.equal(rFp.admitted, false);
  if (!rFp.admitted) assert.equal(rFp.code, "fragment-disallowed-opclass");

  const rMem = classifyX64ScalarLeafFragment([0x48, 0x8b, 0x07, 0xc3]);
  assert.equal(rMem.admitted, false);
  if (!rMem.admitted) assert.equal(rMem.code, "fragment-memory-access-unsupported");

  const rCall = classifyX64ScalarLeafFragment([0xe8, 0x00, 0x00, 0x00, 0x00, 0xc3]);
  assert.equal(rCall.admitted, false);
  if (!rCall.admitted) assert.equal(rCall.code, "fragment-disallowed-opclass");

  const rOob = classifyX64ScalarLeafFragment([0xeb, 0x40, 0xc3]);
  assert.equal(rOob.admitted, false);
  if (!rOob.admitted) assert.equal(rOob.code, "fragment-branch-out-of-bounds");

  const rFall = classifyX64ScalarLeafFragment([0x31, 0xc0]);
  assert.equal(rFall.admitted, false);
  if (!rFall.admitted) assert.equal(rFall.code, "fragment-unclosed-cfg");

  // Pure scalar `lea eax, [rdi + rsi*2 + 1]; ret` (`8d 44 77 01 c3`) computes arithmetic without
  // touching memory and MUST be admitted (`#discussion_r5069591968`), whereas RIP-relative `lea`
  // (`48 8d 05 00 00 00 00 c3`) computes an image address and MUST be rejected.
  const leaScalar = classifyX64ScalarLeafFragment([0x8d, 0x44, 0x77, 0x01, 0xc3]);
  assert.equal(leaScalar.admitted, true, leaScalar.admitted ? "" : leaScalar.reason);

  const leaRip = classifyX64ScalarLeafFragment([0x48, 0x8d, 0x05, 0x00, 0x00, 0x00, 0x00, 0xc3]);
  assert.equal(leaRip.admitted, false, "RIP-relative lea must remain unsupported in scalar leaf fragment");
});

test("measureX64CatalogFragmentCoverage reports exact executable-byte coverage over catalog/", () => {
  const report = measureX64CatalogFragmentCoverage(join(REPO_ROOT, "catalog"));
  assert.equal(report.fragmentId, X64_SCALAR_LEAF_V1_ID);
  assert.ok(report.totalBundles > 50, `expected > 50 x86-64 catalog bundles, got ${String(report.totalBundles)}`);
  assert.ok(report.admittedBundles >= 1, "expected at least 1 pure-scalar catalog bundle admitted");
  assert.ok(report.admittedExecBytes > 0 && report.admittedExecBytes <= report.totalExecBytes);
  assert.ok(report.admittedBytePct > 0 && report.admittedBytePct <= 100);
  assert.ok(report.admittedBundleIds.includes("codec/hex_nibble@0.0.0"));
});

test("classifyArm64ScalarLeafFragment admits pure-scalar AArch64 catalog routines and fails closed on memory, NEON/FP, syscall, x30/sp/x18 writes, non-x30 ret, and unclosed CFG", () => {
  // Positive: `add x0, x0, x1; ret` (`00 00 01 8b c0 03 5f d6`)
  const pos = classifyArm64ScalarLeafFragment([0x00, 0x00, 0x01, 0x8b, 0xc0, 0x03, 0x5f, 0xd6]);
  assert.equal(pos.admitted, true, pos.admitted ? "" : pos.reason);
  if (pos.admitted) {
    assert.equal(pos.fragmentId, ARM64_SCALAR_LEAF_V1_ID);
    assert.equal(pos.theoryDigest, ARM64_SCALAR_LEAF_V1_FRAGMENT.theoryDigest);
    assert.equal(pos.insnCount, 2);
    assert.equal(pos.execBytes, 8);
  }

  // Negative 1: empty & unaligned streams
  assert.equal(classifyArm64ScalarLeafFragment([]).admitted, false);
  const unaligned = classifyArm64ScalarLeafFragment([0xc0, 0x03, 0x5f]);
  assert.equal(unaligned.admitted, false);
  if (!unaligned.admitted) assert.equal(unaligned.code, "fragment-unaligned-arm64");

  // Negative 2: syscall (`svc #0; ret`)
  const rSvc = classifyArm64ScalarLeafFragment([0x01, 0x00, 0x00, 0xd4, 0xc0, 0x03, 0x5f, 0xd6]);
  assert.equal(rSvc.admitted, false);
  if (!rSvc.admitted) assert.equal(rSvc.code, "fragment-disallowed-opclass");

  // Negative 3: NEON/FP (`fadd d0, d1, d2; ret`)
  const rFp = classifyArm64ScalarLeafFragment([0x20, 0x28, 0x62, 0x1e, 0xc0, 0x03, 0x5f, 0xd6]);
  assert.equal(rFp.admitted, false);
  if (!rFp.admitted) assert.equal(rFp.code, "fragment-disallowed-opclass");

  // Negative 4: memory load (`ldr x0, [x1]; ret`)
  const rMem = classifyArm64ScalarLeafFragment([0x20, 0x00, 0x40, 0xf9, 0xc0, 0x03, 0x5f, 0xd6]);
  assert.equal(rMem.admitted, false);
  if (!rMem.admitted) assert.equal(rMem.code, "fragment-memory-access-unsupported");

  // Negative 5: call (`bl +4; ret`)
  const rCall = classifyArm64ScalarLeafFragment([0x01, 0x00, 0x00, 0x94, 0xc0, 0x03, 0x5f, 0xd6]);
  assert.equal(rCall.admitted, false);
  if (!rCall.admitted) assert.equal(rCall.code, "fragment-disallowed-opclass");

  // Negative 6: write to x30 (`mov x30, x0; ret`)
  const rLr = classifyArm64ScalarLeafFragment([0xfe, 0x03, 0x00, 0xaa, 0xc0, 0x03, 0x5f, 0xd6]);
  assert.equal(rLr.admitted, false);
  if (!rLr.admitted) assert.equal(rLr.code, "fragment-forbidden-reg-write");

  // Negative 7: non-x30 return (`ret x1`)
  const rRetX1 = classifyArm64ScalarLeafFragment([0x20, 0x00, 0x5f, 0xd6]);
  assert.equal(rRetX1.admitted, false);
  if (!rRetX1.admitted) assert.equal(rRetX1.code, "fragment-disallowed-return");

  // Negative 8: out-of-bounds branch (`b +64; ret`)
  const rOob = classifyArm64ScalarLeafFragment([0x10, 0x00, 0x00, 0x14, 0xc0, 0x03, 0x5f, 0xd6]);
  assert.equal(rOob.admitted, false);
  if (!rOob.admitted) assert.equal(rOob.code, "fragment-branch-out-of-bounds");

  // Negative 9: unclosed CFG (fallthrough past end)
  const rFall = classifyArm64ScalarLeafFragment([0x00, 0x00, 0x01, 0x8b]);
  assert.equal(rFall.admitted, false);
  if (!rFall.admitted) assert.equal(rFall.code, "fragment-unclosed-cfg");
});

test("measureArm64CatalogFragmentCoverage reports exact executable-byte coverage over AArch64 catalog/", () => {
  const report = measureArm64CatalogFragmentCoverage(join(REPO_ROOT, "catalog"));
  assert.equal(report.fragmentId, ARM64_SCALAR_LEAF_V1_ID);
  assert.ok(report.totalBundles > 50, `expected > 50 AArch64 catalog bundles, got ${String(report.totalBundles)}`);
  assert.ok(report.admittedBundles >= 1, "expected at least 1 pure-scalar AArch64 catalog bundle admitted");
  assert.ok(report.admittedExecBytes > 0 && report.admittedExecBytes <= report.totalExecBytes);
  assert.ok(report.admittedBytePct > 0 && report.admittedBytePct <= 100);
});
