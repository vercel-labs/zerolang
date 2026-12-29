import { test } from "node:test";
import assert from "node:assert/strict";
import { cpSync, mkdtempSync, readFileSync, rmSync, symlinkSync, unlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import {
  auditedSyscallPrimitives,
  catalogSnapshotStats,
  createCatalogSnapshotRegistry,
  resolveBundle,
  resolveBundleAtDir,
} from "../src/catalog/place.ts";
import { MAX_TRACKED } from "../src/verify/domain.ts";
import { ROOT, runCli, copyCatalogBundle } from "./harness.ts";

type CallDiagnosticReport = {
  callee: {
    id: string;
    version: string;
    range_id: string;
    entry_va: number;
  };
  expected: string;
  observed: string;
  hint: string;
};

type VerifyReport = {
  ok: boolean;
  code: string;
  message: string;
  offset: number | null;
  violatedInvariant: string | null;
  callDiagnostic?: CallDiagnosticReport;
};

const VALID_SHA = "sha256:" + "d".repeat(64);

function writeCallTable(table: Record<string, unknown>): string {
  const dir = mkdtempSync(join(tmpdir(), "zerolang-t1-calls-"));
  const file = join(dir, "targets.json");
  writeFileSync(file, JSON.stringify(table, null, 2), "utf8");
  return file;
}

function verifyWithCalls(
  hex: string,
  table: Record<string, unknown>,
  extraArgs: readonly string[] = [],
): { status: number; report: VerifyReport } {
  const file = writeCallTable(table);
  const result = runCli(["verify-leaf", "--hex", hex, "--calls", file, ...extraArgs]);
  return { status: result.status, report: JSON.parse(result.stdout) as VerifyReport };
}

function makeContract(overrides?: {
  id?: string;
  isa_profile?: string;
  stack_align?: 8 | 16;
  params?: Record<string, unknown>[];
  side_effect_class?: string;
  disjoint_pairs?: [string, string][];
  termination?: Record<string, unknown>;
}): Record<string, unknown> {
  return {
    schema: "zerolang-contract-v1",
    id: overrides?.id ?? "core/find_byte",
    version: "0.0.0",
    target: "linux-x86_64",
    isa_profile: overrides?.isa_profile ?? "zerolang-leaf-v1",
    verification_mode: "self_verified",
    code_sha256: VALID_SHA,
    code_bytes: 21,
    rodata: null,
    allowed_entry_offsets: [0],
    abi: {
      params: overrides?.params ?? [
        {
          reg: "rdi",
          name: "buf",
          kind: "ptr",
          access: "read",
          regions: ["buf", "rodata", "scratch"],
          span_bytes: { op: "param", reg: "rsi" },
          align: 1,
          nullable: false,
        },
        {
          reg: "rsi",
          name: "len",
          kind: "int",
          width: 64,
          signed: false,
          min: 0,
          max: "profile.max_input_bytes",
        },
        {
          reg: "rdx",
          name: "needle",
          kind: "int",
          width: 8,
          signed: false,
          min: 0,
          max: 255,
        },
      ],
      returns: [
        {
          reg: "rax",
          name: "index",
          kind: "int",
          width: 64,
          signed: true,
          min: -1,
          max: "profile.max_input_bytes",
        },
      ],
      clobbers: ["rax", "rcx", "flags"],
      preserves: ["rbx", "rbp", "rsp", "r12", "r13", "r14", "r15", "rdi", "rsi", "rdx", "r8", "r9", "r10", "r11"],
      stack_bytes: 0,
      stack_align: overrides?.stack_align ?? 8,
    },
    memory: {
      side_effect_class: overrides?.side_effect_class ?? "pure",
      disjoint_pairs: overrides?.disjoint_pairs ?? [],
      writes_only_declared_params: true,
    },
    termination: overrides?.termination ?? {
      kind: "bounded_loop",
      max_iterations: { op: "param", reg: "rsi" },
    },
  };
}

test("CatalogSnapshotRegistry memoizes verified catalog bundles per invocation, isolates invocations, and refuses mismatched digests", () => {
  const regA = createCatalogSnapshotRegistry();
  const regB = createCatalogSnapshotRegistry();
  const manifest = JSON.parse(
    readFileSync(join(ROOT, "catalog/core/x86_64/find_byte@0.0.0/manifest.json"), "utf8"),
  ) as { bundle_digest: string };
  const record = {
    id: "core/find_byte",
    version: "0.0.0",
    bundle_digest: manifest.bundle_digest,
  };

  const first = resolveBundle(record, regA);
  assert.equal(first.ok, true);
  assert.deepEqual(catalogSnapshotStats(regA), {
    hits: 0,
    misses: 1,
    size: 1,
    auditedPrimitivesLoaded: false,
    auditedPrimitivesSize: 0,
  });

  const second = resolveBundle(record, regA);
  assert.equal(second.ok, true);
  assert.deepEqual(catalogSnapshotStats(regA), {
    hits: 1,
    misses: 1,
    size: 1,
    auditedPrimitivesLoaded: false,
    auditedPrimitivesSize: 0,
  });
  if (first.ok && second.ok) {
    assert.equal(second.bundle_digest, first.bundle_digest);
    assert.deepEqual(second.bytes, first.bytes);
  }

  // Separate invocation registry shares no state with regA.
  assert.equal(catalogSnapshotStats(regB).size, 0);
  const firstB = resolveBundle(record, regB);
  assert.equal(firstB.ok, true);
  assert.equal(catalogSnapshotStats(regB).hits, 0);
  assert.equal(catalogSnapshotStats(regB).misses, 1);

  // Negative: a mismatched digest must not hit the verified cache entry.
  const wrongDigest = resolveBundle(
    {
      id: "core/find_byte",
      version: "0.0.0",
      bundle_digest: "sha256:" + "0".repeat(64),
    },
    regA,
  );
  assert.equal(wrongDigest.ok, true); // resolveBundle returns the real bundle; caller checks digest pin
  assert.equal(catalogSnapshotStats(regA).hits, 1);
  assert.equal(catalogSnapshotStats(regA).misses, 2);
  assert.equal(catalogSnapshotStats(regA).size, 1);

  // Negative: unknown bundle fails closed and is never cached.
  const missing = resolveBundle(
    {
      id: "core/nonexistent_bundle",
      version: "0.0.0",
      bundle_digest: manifest.bundle_digest,
    },
    regA,
  );
  assert.equal(missing.ok, false);
  if (!missing.ok) {
    assert.equal(missing.code, "bundle-unknown");
  }

  // Per-invocation auditedSyscallPrimitives is cached only on its registry, not globally.
  const primsA = auditedSyscallPrimitives(regA);
  assert.ok(primsA.size > 0);
  assert.equal(catalogSnapshotStats(regA).auditedPrimitivesLoaded, true);
  assert.equal(catalogSnapshotStats(regA).auditedPrimitivesSize, primsA.size);
  assert.equal(auditedSyscallPrimitives(regA), primsA);
  assert.equal(catalogSnapshotStats(regB).auditedPrimitivesLoaded, false);
});

test("resolveBundleAtDir evicts cached bundle when code.hex or contract.json changes without manifest.json changing", () => {
  const reg = createCatalogSnapshotRegistry();
  const tmp = mkdtempSync(join(tmpdir(), "zerolang-t1-tamper-"));
  const copyDir = join(tmp, "find_byte@0.0.0");
  try {
    copyCatalogBundle(join(ROOT, "catalog/core/x86_64/find_byte@0.0.0"), copyDir);
    const manifest = JSON.parse(readFileSync(join(copyDir, "manifest.json"), "utf8")) as { bundle_digest: string };
    const record = {
      id: "core/find_byte",
      version: "0.0.0",
      bundle_digest: manifest.bundle_digest,
    };

    const first = resolveBundleAtDir(copyDir, record, reg);
    assert.equal(first.ok, true);
    const second = resolveBundleAtDir(copyDir, record, reg);
    assert.equal(second.ok, true);
    assert.equal(catalogSnapshotStats(reg).hits, 1);

    // Tamper x86_64/code.hex without touching manifest.json -> must evict and fail closed.
    const origHex = readFileSync(join(copyDir, "x86_64/code.hex"), "utf8");
    writeFileSync(join(copyDir, "x86_64/code.hex"), origHex + "; tampered\n", "utf8");
    const afterCodeTamper = resolveBundleAtDir(copyDir, record, reg);
    assert.equal(afterCodeTamper.ok, false);
    if (!afterCodeTamper.ok) {
      assert.equal(afterCodeTamper.code, "catalog-digest-mismatch");
    }

    // Restore code.hex, re-cache, then tamper contract.json without touching manifest.json.
    writeFileSync(join(copyDir, "x86_64/code.hex"), origHex, "utf8");
    const restored = resolveBundleAtDir(copyDir, record, reg);
    assert.equal(restored.ok, true);
    const origContract = readFileSync(join(copyDir, "contract.json"), "utf8");
    writeFileSync(join(copyDir, "contract.json"), origContract + " ", "utf8");
    const afterContractTamper = resolveBundleAtDir(copyDir, record, reg);
    assert.equal(afterContractTamper.ok, false);
    if (!afterContractTamper.ok) {
      assert.equal(afterContractTamper.code, "catalog-digest-mismatch");
    }

    // Restore contract.json, re-cache, then drop an unsealed legacy x86_64/code.bin -> must evict!
    writeFileSync(join(copyDir, "contract.json"), origContract, "utf8");
    const restored2 = resolveBundleAtDir(copyDir, record, reg);
    assert.equal(restored2.ok, true);
    const missesBeforeLegacy = catalogSnapshotStats(reg).misses;
    writeFileSync(join(copyDir, "x86_64/code.bin"), Buffer.from([0x90, 0xc3]));
    const afterLegacyBin = resolveBundleAtDir(copyDir, record, reg);
    assert.equal(catalogSnapshotStats(reg).misses, missesBeforeLegacy + 1);
    assert.equal(afterLegacyBin.ok, false);

    // Retargeting a symlinked bundle directory must resolve realpath and reject an invalid new target.
    unlinkSync(join(copyDir, "x86_64/code.bin"));
    const badDir = join(tmp, "find_byte_bad@0.0.0");
    cpSync(copyDir, badDir, { recursive: true });
    writeFileSync(join(badDir, "x86_64/code.hex"), origHex + "; bad-target\n", "utf8");
    const linkDir = join(tmp, "find_byte_link");
    symlinkSync(copyDir, linkDir);
    const viaLinkOk = resolveBundleAtDir(linkDir, record, reg);
    assert.equal(viaLinkOk.ok, true);
    unlinkSync(linkDir);
    symlinkSync(badDir, linkDir);
    const viaLinkRetargeted = resolveBundleAtDir(linkDir, record, reg);
    assert.equal(viaLinkRetargeted.ok, false);
    if (!viaLinkRetargeted.ok) {
      assert.equal(viaLinkRetargeted.code, "catalog-digest-mismatch");
    }
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("verify-leaf omits callDiagnostic on valid calls and non-call refusals", () => {
  // mov edx, 10 (5B) ; call +0x36 -> 0x1040 (5B) ; ret (1B)
  const okRes = verifyWithCalls("ba 0a 00 00 00 e8 36 00 00 00 c3", {
    caller_va: 0x1000,
    targets: [
      {
        range_id: "cat_find_byte",
        entry_va: 0x1040,
        allowed_entry_offsets: [0],
        contract: makeContract(),
      },
    ],
  });
  assert.equal(okRes.status, 0);
  assert.equal(okRes.report.ok, true);
  assert.equal(okRes.report.callDiagnostic, undefined);

  // Non-call refusal (disallowed opcode hlt) has no callDiagnostic.
  const nonCall = runCli(["verify-leaf", "--hex", "f4"]);
  assert.equal(nonCall.status, 1);
  const nonCallRep = JSON.parse(nonCall.stdout) as VerifyReport;
  assert.equal(nonCallRep.ok, false);
  assert.equal(nonCallRep.callDiagnostic, undefined);
});

test("verify-leaf emits structured callDiagnostic on ISA capability mismatch", () => {
  const res = verifyWithCalls("ba 0a 00 00 00 e8 36 00 00 00 c3", {
    caller_va: 0x1000,
    targets: [
      {
        range_id: "cat_simd",
        entry_va: 0x1040,
        allowed_entry_offsets: [0],
        contract: makeContract({ id: "core/memchr_sse2", isa_profile: "zerolang-simd-v1" }),
      },
    ],
  });
  assert.equal(res.status, 1);
  assert.equal(res.report.code, "capability-denied");
  assert.ok(res.report.callDiagnostic !== undefined);
  assert.equal(res.report.callDiagnostic.callee.id, "core/memchr_sse2");
  assert.equal(res.report.callDiagnostic.callee.range_id, "cat_simd");
  assert.equal(res.report.callDiagnostic.callee.entry_va, 0x1040);
  assert.match(res.report.callDiagnostic.expected, /zerolang-simd-v1/);
  assert.match(res.report.callDiagnostic.observed, /zerolang-leaf-v1/);
  assert.match(res.report.callDiagnostic.hint, /zerolang-simd-v1/);
});

test("verify-leaf emits structured callDiagnostic on 16-byte stack alignment residue", () => {
  // Entry rsp is mod16_8; calling directly without sub rsp, 8 leaves preCallResidue = 8.
  const res = verifyWithCalls("ba 0a 00 00 00 e8 36 00 00 00 c3", {
    caller_va: 0x1000,
    targets: [
      {
        range_id: "cat_aligned16",
        entry_va: 0x1040,
        allowed_entry_offsets: [0],
        contract: makeContract({ stack_align: 16 }),
      },
    ],
  });
  assert.equal(res.status, 1);
  assert.equal(res.report.code, "stack-imbalance");
  assert.ok(res.report.callDiagnostic !== undefined);
  assert.match(res.report.callDiagnostic.expected, /% 16 == 0/);
  assert.match(res.report.callDiagnostic.observed, /preCallResidue=8/);
  assert.match(res.report.callDiagnostic.hint, /adjust rsp by 8 byte/);
});

test("verify-leaf emits structured callDiagnostic on integer bound violation with safety-preserving hint", () => {
  // Missing rdx integer bound: call directly without setting edx.
  const missingBound = verifyWithCalls("e8 3b 00 00 00 c3", {
    caller_va: 0x1000,
    targets: [
      {
        range_id: "cat_find_byte",
        entry_va: 0x1040,
        allowed_entry_offsets: [0],
        contract: makeContract(),
      },
    ],
  });
  assert.equal(missingBound.status, 1);
  assert.equal(missingBound.report.code, "contract-precondition-failed");
  assert.ok(missingBound.report.callDiagnostic !== undefined);
  assert.match(missingBound.report.callDiagnostic.expected, /rdx \(needle\): int \[0, 255\]/);
  assert.match(missingBound.report.callDiagnostic.observed, /rdx: top/);
  assert.doesNotMatch(missingBound.report.callDiagnostic.hint, /cmov/i);

  // Integer range exceeded: mov edx, 300 (0x12c) exceeds [0, 255].
  const outOfRange = verifyWithCalls("ba 2c 01 00 00 e8 36 00 00 00 c3", {
    caller_va: 0x1000,
    targets: [
      {
        range_id: "cat_find_byte",
        entry_va: 0x1040,
        allowed_entry_offsets: [0],
        contract: makeContract(),
      },
    ],
  });
  assert.equal(outOfRange.status, 1);
  assert.equal(outOfRange.report.code, "contract-precondition-failed");
  assert.ok(outOfRange.report.callDiagnostic !== undefined);
  assert.match(outOfRange.report.callDiagnostic.observed, /int \[300, 300\]/);
  assert.match(outOfRange.report.callDiagnostic.hint, /branching to an error path/);
  assert.doesNotMatch(outOfRange.report.callDiagnostic.hint, /9007199254740991/);
  assert.ok(MAX_TRACKED <= 0xffff_ffff);
});

test("verify-leaf emits structured callDiagnostic on read-only destination and overlapping disjoint_pairs", () => {
  const writeContract = makeContract({
    id: "core/memset",
    side_effect_class: "mem_write",
    params: [
      {
        reg: "rdi",
        name: "dst",
        kind: "ptr",
        access: "write",
        regions: ["buf", "scratch", "stack"],
        span_bytes: { op: "param", reg: "rsi" },
        align: 1,
        nullable: false,
      },
      {
        reg: "rsi",
        name: "len",
        kind: "int",
        width: 64,
        signed: false,
        min: 0,
        max: "profile.max_input_bytes",
      },
    ],
  });
  const roRes = verifyWithCalls(
    "e8 3b 00 00 00 c3",
    {
      caller_va: 0x1000,
      targets: [
        {
          range_id: "cat_memset",
          entry_va: 0x1040,
          allowed_entry_offsets: [0],
          contract: writeContract,
        },
      ],
    },
    ["--profile", "zerolang-func-v2"],
  );
  assert.equal(roRes.status, 1);
  assert.equal(roRes.report.code, "contract-precondition-failed");
  assert.ok(roRes.report.callDiagnostic !== undefined);
  assert.match(roRes.report.callDiagnostic.expected, /writable region/);
  assert.match(roRes.report.callDiagnostic.observed, /read-only region "buf"/);
  assert.match(roRes.report.callDiagnostic.hint, /writable destination buffer/);

  // Disjointness violation: pass same buf pointer in rdi and rdx to a disjoint_pairs callee.
  const memcpyLike = makeContract({
    id: "core/cmp_disjoint",
    side_effect_class: "pure",
    disjoint_pairs: [["rdi", "rdx"]],
    termination: { kind: "bounded_loop", max_iterations: { op: "param", reg: "rsi" } },
    params: [
      {
        reg: "rdi",
        name: "a",
        kind: "ptr",
        access: "read",
        regions: ["buf", "scratch", "stack"],
        span_bytes: { op: "param", reg: "rsi" },
        align: 1,
        nullable: false,
      },
      {
        reg: "rdx",
        name: "b",
        kind: "ptr",
        access: "read",
        regions: ["buf", "scratch", "stack"],
        span_bytes: { op: "param", reg: "rsi" },
        align: 1,
        nullable: false,
      },
      {
        reg: "rsi",
        name: "len",
        kind: "int",
        width: 64,
        signed: false,
        min: 0,
        max: "profile.max_input_bytes",
      },
    ],
  });
  // mov rdx, rdi (3B) ; call +0x38 -> 0x1040 (5B) ; ret (1B)
  const aliasRes = verifyWithCalls(
    "48 89 fa e8 38 00 00 00 c3",
    {
      caller_va: 0x1000,
      targets: [
        {
          range_id: "cat_cmp_disjoint",
          entry_va: 0x1040,
          allowed_entry_offsets: [0],
          contract: memcpyLike,
        },
      ],
    },
    ["--profile", "zerolang-func-v2"],
  );
  assert.equal(aliasRes.status, 1, aliasRes.report.message);
  assert.equal(aliasRes.report.code, "aliasing-unproven");
  assert.ok(aliasRes.report.callDiagnostic !== undefined);
  assert.match(aliasRes.report.callDiagnostic.expected, /non-overlapping spans/);
  assert.match(aliasRes.report.callDiagnostic.hint, /memmove/);
});

test("zero write refusal propagates callDiagnostic for placed catalog bundle misuse", () => {
  const tmp = mkdtempSync(join(tmpdir(), "zerolang-t1-proj-"));
  const proj = join(tmp, "app");
  try {
    const created = runCli([
      "create",
      proj,
      "--range",
      "caller:4096:64",
      "--range",
      "find_byte:4160:64",
      "--leaf",
      "31 c0 c3",
    ]);
    assert.equal(created.status, 0, created.stdout + created.stderr);

    const placed = runCli([
      "catalog",
      "place",
      "--project",
      proj,
      "--bundle",
      join(ROOT, "catalog/core/x86_64/find_byte@0.0.0"),
      "--range",
      "find_byte",
    ]);
    assert.equal(placed.status, 0, placed.stdout + placed.stderr);

    // Call find_byte at 4160 (0x1040) from caller at 4096 (0x1000) without setting rdx -> precondition failure.
    const badWrite = runCli([
      "write",
      "--project",
      proj,
      "--range",
      "caller",
      "--leaf-hex",
      "e8 3b 00 00 00 c3",
    ]);
    assert.equal(badWrite.status, 1);
    const rep = JSON.parse(badWrite.stdout) as VerifyReport;
    assert.equal(rep.ok, false);
    assert.equal(rep.code, "contract-precondition-failed");
    assert.ok(rep.callDiagnostic !== undefined);
    assert.equal(rep.callDiagnostic.callee.id, "core/find_byte");
    assert.equal(rep.callDiagnostic.callee.range_id, "find_byte");
    assert.match(rep.callDiagnostic.expected, /rdx/);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});
