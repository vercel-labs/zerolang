import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { test } from "node:test";

import {
  ARM64_SCALAR_LEAF_V1_FRAGMENT,
  ARM64_SCALAR_LEAF_V1_ID,
  ARM64_SCALAR_LEAF_V2_FRAGMENT,
  ARM64_SCALAR_LEAF_V2_ID,
  CERTIFIED_FRAGMENTS,
  classifyArm64ScalarLeafFragment,
  classifyArm64ScalarLeafV2Fragment,
  classifyCertifiedFragment,
  classifyX64ScalarLeafFragment,
  classifyX64ScalarLeafV2Fragment,
  getCertifiedFragmentSpec,
  measureArm64CatalogFragmentCoverage,
  measureArm64CatalogFragmentV2Coverage,
  measureX64CatalogFragmentCoverage,
  measureX64CatalogFragmentV2Coverage,
  X64_SCALAR_LEAF_V1_FRAGMENT,
  X64_SCALAR_LEAF_V1_ID,
  X64_SCALAR_LEAF_V2_FRAGMENT,
  X64_SCALAR_LEAF_V2_ID,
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

test("v1 fragment theoryDigests stay pinned and v2 descriptors mint distinct theoryDigests with calls/syscalls/memory disabled", () => {
  // Pinned v1 digests must NEVER drift when adding v2 descriptors.
  assert.equal(
    X64_SCALAR_LEAF_V1_FRAGMENT.theoryDigest,
    "sha256:a7bc53a06644e8c3a338be1f945800661eb875104f99f001250461e0d16eddd1",
  );
  assert.equal(
    ARM64_SCALAR_LEAF_V1_FRAGMENT.theoryDigest,
    "sha256:d16428548515d9653e82a793fd32cedd5ae0440655dbff10908728b45226e092",
  );

  assert.equal(CERTIFIED_FRAGMENTS.length, 4);
  assert.equal(getCertifiedFragmentSpec(X64_SCALAR_LEAF_V1_ID), X64_SCALAR_LEAF_V1_FRAGMENT);
  assert.equal(getCertifiedFragmentSpec(X64_SCALAR_LEAF_V2_ID), X64_SCALAR_LEAF_V2_FRAGMENT);
  assert.equal(getCertifiedFragmentSpec(ARM64_SCALAR_LEAF_V1_ID), ARM64_SCALAR_LEAF_V1_FRAGMENT);
  assert.equal(getCertifiedFragmentSpec(ARM64_SCALAR_LEAF_V2_ID), ARM64_SCALAR_LEAF_V2_FRAGMENT);
  assert.equal(getCertifiedFragmentSpec("x64-scalar-leaf-v99"), null);

  const digests = new Set(CERTIFIED_FRAGMENTS.map((f) => f.theoryDigest));
  assert.equal(digests.size, 4, "all four certified fragment specs must have distinct theoryDigests");

  for (const spec of [X64_SCALAR_LEAF_V2_FRAGMENT, ARM64_SCALAR_LEAF_V2_FRAGMENT]) {
    assert.equal(spec.allowsMemoryAccess, false);
    assert.equal(spec.allowsCalls, false);
    assert.equal(spec.allowsSyscalls, false);
  }

  const unknownRes = classifyCertifiedFragment("x64-scalar-leaf-v99", [0xc3]);
  assert.equal(unknownRes.admitted, false);
  if (!unknownRes.admitted) {
    assert.equal(unknownRes.status, "unsupported");
    assert.equal(unknownRes.code, "fragment-unknown-id");
  }
});

test("classifyX64ScalarLeafV2Fragment admits register-only imul, idiv, adc/sbb, and endbr64 while failing closed on memory, LOCK, calls, syscalls, indirect jumps, and unclosed CFG", () => {
  const positives: readonly (readonly [string, readonly number[]])[] = [
    ["1-op imul rcx; ret", [0x48, 0xf7, 0xe9, 0xc3]],
    ["2-op imul rax, rdi; ret", [0x48, 0x0f, 0xaf, 0xc7, 0xc3]],
    ["3-op imul eax, edi, 7; ret", [0x6b, 0xc7, 0x07, 0xc3]],
    ["cdq; idiv ecx; ret", [0x99, 0xf7, 0xf9, 0xc3]],
    ["adc rax, rdi; sbb rax, rsi; ret", [0x48, 0x11, 0xf8, 0x48, 0x19, 0xf0, 0xc3]],
    ["endbr64; mov eax, edi; ret", [0xf3, 0x0f, 0x1e, 0xfa, 0x89, 0xf8, 0xc3]],
  ];
  for (const [label, bytes] of positives) {
    // v1 still rejects each newly added class fail-closed.
    const v1 = classifyX64ScalarLeafFragment(bytes);
    assert.equal(v1.admitted, false, `v1 must still reject ${label}`);
    if (!v1.admitted) assert.equal(v1.code, "fragment-disallowed-opclass");

    const v2 = classifyX64ScalarLeafV2Fragment(bytes);
    assert.equal(v2.admitted, true, `${label}: ${v2.admitted ? "" : v2.reason}`);
    if (v2.admitted) {
      assert.equal(v2.fragmentId, X64_SCALAR_LEAF_V2_ID);
      assert.equal(v2.theoryDigest, X64_SCALAR_LEAF_V2_FRAGMENT.theoryDigest);
      assert.equal(v2.execBytes, bytes.length);
    }

    const viaDispatch = classifyCertifiedFragment(X64_SCALAR_LEAF_V2_ID, bytes);
    assert.deepEqual(viaDispatch, v2);
  }

  // Real catalog routines using imul (`hash/murmur3_fmix64`) and idiv (`font/fvar_axis_normalize`)
  // remain rejected by v1 and are admitted by v2.
  for (const rel of [
    "catalog/hash/murmur3_fmix64@0.0.0/x86_64/code.hex",
    "catalog/font/fvar_axis_normalize@0.0.0/x86_64/code.hex",
  ]) {
    const full = join(REPO_ROOT, rel);
    const parsed = parseHexWithMap(readFileSync(full, "utf8"), full);
    assert.equal(parsed.ok, true);
    if (parsed.ok) {
      assert.equal(classifyX64ScalarLeafFragment(parsed.map.bytes).admitted, false, `v1 must reject ${rel}`);
      const v2 = classifyX64ScalarLeafV2Fragment(parsed.map.bytes);
      assert.equal(v2.admitted, true, `v2 must admit ${rel}: ${v2.admitted ? "" : v2.reason}`);
    }
  }

  // Negative controls: memory operands on new v2 classes, LOCK prefix, bare endbr64,
  // endbr32, syscalls, calls, indirect jumps, SSE/FP, RIP-relative lea, mid-insn branch.
  const negatives: readonly (readonly [string, readonly number[], string])[] = [
    ["2-op imul rax, [rdi]; ret", [0x48, 0x0f, 0xaf, 0x07, 0xc3], "fragment-memory-access-unsupported"],
    ["3-op imul eax, [rdi], 5; ret", [0x6b, 0x07, 0x05, 0xc3], "fragment-memory-access-unsupported"],
    ["idiv qword [rdi]; ret", [0x48, 0xf7, 0x3f, 0xc3], "fragment-memory-access-unsupported"],
    ["adc rax, [rdi]; ret", [0x48, 0x13, 0x07, 0xc3], "fragment-memory-access-unsupported"],
    ["sbb [rdi], rax; ret", [0x48, 0x19, 0x07, 0xc3], "fragment-memory-access-unsupported"],
    ["lock adc [rdi], rax; ret", [0xf0, 0x48, 0x11, 0x07, 0xc3], "fragment-memory-access-unsupported"],
    ["bare endbr64 (unclosed CFG)", [0xf3, 0x0f, 0x1e, 0xfa], "fragment-unclosed-cfg"],
    ["endbr32 (disallowed encoding)", [0xf3, 0x0f, 0x1e, 0xfb, 0xc3], "fragment-decode-failed"],
    ["syscall; ret", [0x0f, 0x05, 0xc3], "fragment-disallowed-opclass"],
    ["call rel32; ret", [0xe8, 0x00, 0x00, 0x00, 0x00, 0xc3], "fragment-disallowed-opclass"],
    ["indirect jmp rax", [0xff, 0xe0], "fragment-disallowed-opclass"],
    ["SSE addsd; ret", [0xf2, 0x0f, 0x58, 0xc1, 0xc3], "fragment-disallowed-opclass"],
    ["RIP-relative lea; ret", [0x48, 0x8d, 0x05, 0x00, 0x00, 0x00, 0x00, 0xc3], "fragment-memory-access-unsupported"],
    ["mid-insn backward jne", [0x48, 0x83, 0xc2, 0x01, 0x75, 0xfd, 0xc3], "fragment-branch-out-of-bounds"],
  ];
  for (const [label, bytes, expectedCode] of negatives) {
    const res = classifyX64ScalarLeafV2Fragment(bytes);
    assert.equal(res.admitted, false, `v2 must refuse ${label}`);
    if (!res.admitted) {
      assert.equal(res.status, "unsupported");
      assert.equal(res.code, expectedCode, `${label}: expected ${expectedCode}, got ${res.code}`);
    }
  }
});

test("measureX64CatalogFragmentV2Coverage strictly dominates v1 over catalog/", () => {
  const v1 = measureX64CatalogFragmentCoverage(join(REPO_ROOT, "catalog"));
  const v2 = measureX64CatalogFragmentV2Coverage(join(REPO_ROOT, "catalog"));
  assert.equal(v2.fragmentId, X64_SCALAR_LEAF_V2_ID);
  assert.equal(v2.theoryDigest, X64_SCALAR_LEAF_V2_FRAGMENT.theoryDigest);
  assert.equal(v2.totalBundles, v1.totalBundles);
  assert.equal(v2.totalExecBytes, v1.totalExecBytes);
  assert.ok(
    v2.admittedBundles > v1.admittedBundles,
    `expected x64 v2 (${String(v2.admittedBundles)}) > v1 (${String(v1.admittedBundles)})`,
  );
  assert.ok(v2.admittedExecBytes > v1.admittedExecBytes);
  const v2Set = new Set(v2.admittedBundleIds);
  for (const id of v1.admittedBundleIds) {
    assert.ok(v2Set.has(id), `v2 must remain a superset of v1 (missing ${id})`);
  }
  assert.ok(v2Set.has("hash/murmur3_fmix64@0.0.0"));
  assert.ok(v2Set.has("font/fvar_axis_normalize@0.0.0"));
});

test("classifyArm64ScalarLeafV2Fragment admits sdiv, rbit, alu_carry, and bti while failing closed on PAC, x30/x18 writes, memory, barriers, calls, syscalls, indirect branches, and unclosed CFG", () => {
  const positives: readonly (readonly [string, readonly number[]])[] = [
    ["sdiv x0, x0, x1; ret", [0x00, 0x0c, 0xc1, 0x9a, 0xc0, 0x03, 0x5f, 0xd6]],
    ["rbit x0, x0; ret", [0x00, 0x00, 0xc0, 0xda, 0xc0, 0x03, 0x5f, 0xd6]],
    [
      "adc/sbc/ngc; ret",
      [0x00, 0x00, 0x01, 0x9a, 0x00, 0x00, 0x02, 0xda, 0xe0, 0x03, 0x00, 0xda, 0xc0, 0x03, 0x5f, 0xd6],
    ],
    [
      "bti / bti c / bti j / bti jc; ret",
      [0x1f, 0x24, 0x03, 0xd5, 0x5f, 0x24, 0x03, 0xd5, 0x9f, 0x24, 0x03, 0xd5, 0xdf, 0x24, 0x03, 0xd5, 0xc0, 0x03, 0x5f, 0xd6],
    ],
  ];
  for (const [label, bytes] of positives) {
    // v1 still rejects each newly added class fail-closed.
    const v1 = classifyArm64ScalarLeafFragment(bytes);
    assert.equal(v1.admitted, false, `v1 must still reject ${label}`);
    if (!v1.admitted) assert.equal(v1.code, "fragment-disallowed-opclass");

    const v2 = classifyArm64ScalarLeafV2Fragment(bytes);
    assert.equal(v2.admitted, true, `${label}: ${v2.admitted ? "" : v2.reason}`);
    if (v2.admitted) {
      assert.equal(v2.fragmentId, ARM64_SCALAR_LEAF_V2_ID);
      assert.equal(v2.theoryDigest, ARM64_SCALAR_LEAF_V2_FRAGMENT.theoryDigest);
      assert.equal(v2.execBytes, bytes.length);
    }

    const viaDispatch = classifyCertifiedFragment(ARM64_SCALAR_LEAF_V2_ID, bytes);
    assert.deepEqual(viaDispatch, v2);
  }

  // Real AArch64 catalog routine using sdiv (`font/fvar_axis_normalize`) is rejected by v1 and admitted by v2.
  const fvarPath = join(REPO_ROOT, "catalog/font/fvar_axis_normalize@0.0.0/arm64/code.hex");
  const parsedFvar = parseHexWithMap(readFileSync(fvarPath, "utf8"), fvarPath);
  assert.equal(parsedFvar.ok, true);
  if (parsedFvar.ok) {
    assert.equal(classifyArm64ScalarLeafFragment(parsedFvar.map.bytes).admitted, false);
    const v2 = classifyArm64ScalarLeafV2Fragment(parsedFvar.map.bytes);
    assert.equal(v2.admitted, true, v2.admitted ? "" : v2.reason);
  }

  // Negative controls: forbidden x30/x18 writes via new v2 ops, bare bti, PAC, retaa,
  // memory load, syscall, call, indirect branch, barrier.
  const negatives: readonly (readonly [string, readonly number[], string])[] = [
    ["sdiv x30, x0, x1; ret", [0x1e, 0x0c, 0xc1, 0x9a, 0xc0, 0x03, 0x5f, 0xd6], "fragment-forbidden-reg-write"],
    ["rbit x18, x0; ret", [0x12, 0x00, 0xc0, 0xda, 0xc0, 0x03, 0x5f, 0xd6], "fragment-forbidden-reg-write"],
    ["adc x30, x0, x1; ret", [0x1e, 0x00, 0x01, 0x9a, 0xc0, 0x03, 0x5f, 0xd6], "fragment-forbidden-reg-write"],
    ["bare bti c (unclosed CFG)", [0x5f, 0x24, 0x03, 0xd5], "fragment-unclosed-cfg"],
    ["paciasp; ret (PAC excluded)", [0x3f, 0x23, 0x03, 0xd5, 0xc0, 0x03, 0x5f, 0xd6], "fragment-disallowed-opclass"],
    ["retaa (PAC return excluded)", [0xff, 0x0b, 0x5f, 0xd6], "fragment-disallowed-return"],
    ["ldr x0, [x1]; ret", [0x20, 0x00, 0x40, 0xf9, 0xc0, 0x03, 0x5f, 0xd6], "fragment-memory-access-unsupported"],
    ["svc #0; ret", [0x01, 0x00, 0x00, 0xd4, 0xc0, 0x03, 0x5f, 0xd6], "fragment-disallowed-opclass"],
    ["bl +4; ret", [0x01, 0x00, 0x00, 0x94, 0xc0, 0x03, 0x5f, 0xd6], "fragment-disallowed-opclass"],
    ["br x1 (indirect branch)", [0x20, 0x00, 0x1f, 0xd6], "fragment-disallowed-opclass"],
    ["dmb ish; ret (barrier)", [0xbf, 0x3b, 0x03, 0xd5, 0xc0, 0x03, 0x5f, 0xd6], "fragment-disallowed-opclass"],
  ];
  for (const [label, bytes, expectedCode] of negatives) {
    const res = classifyArm64ScalarLeafV2Fragment(bytes);
    assert.equal(res.admitted, false, `v2 must refuse ${label}`);
    if (!res.admitted) {
      assert.equal(res.status, "unsupported");
      assert.equal(res.code, expectedCode, `${label}: expected ${expectedCode}, got ${res.code}`);
    }
  }
});

test("measureArm64CatalogFragmentV2Coverage strictly dominates v1 over AArch64 catalog/", () => {
  const v1 = measureArm64CatalogFragmentCoverage(join(REPO_ROOT, "catalog"));
  const v2 = measureArm64CatalogFragmentV2Coverage(join(REPO_ROOT, "catalog"));
  assert.equal(v2.fragmentId, ARM64_SCALAR_LEAF_V2_ID);
  assert.equal(v2.theoryDigest, ARM64_SCALAR_LEAF_V2_FRAGMENT.theoryDigest);
  assert.equal(v2.totalBundles, v1.totalBundles);
  assert.equal(v2.totalExecBytes, v1.totalExecBytes);
  assert.ok(
    v2.admittedBundles > v1.admittedBundles,
    `expected arm64 v2 (${String(v2.admittedBundles)}) > v1 (${String(v1.admittedBundles)})`,
  );
  assert.ok(v2.admittedExecBytes > v1.admittedExecBytes);
  const v2Set = new Set(v2.admittedBundleIds);
  for (const id of v1.admittedBundleIds) {
    assert.ok(v2Set.has(id), `v2 must remain a superset of v1 (missing ${id})`);
  }
  assert.ok(v2Set.has("font-arm64/fvar_axis_normalize@0.0.0"));
});
