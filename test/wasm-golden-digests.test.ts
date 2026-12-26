/**
 * Golden digest baseline test for existing feature-free WebAssembly programs, proof cache keys,
 * canonical proof seals, side-channel latency/transfer tables, and wasm coverage map digests.
 *
 * Captured at base commit 0e91c602dce6c062be5412f18322b7b9d8d9826a (`test/fixtures/wasm-golden-digests.json`).
 * Runs under both Node (`pnpm run test:node`) and the `scriptc --strict` binary (`ZERO_BIN=dist/zero`).
 */
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

import { buildWasmCoverageMap } from "../src/coverage/map.ts";
import { computeProofReceiptSeal, type ProofSealPayload } from "../src/experimental/prove/attestation.ts";
import {
  computeProofCacheKey,
  PROVE_CACHE_CHECKER_VERSION,
  PROVE_CACHE_PROVER_VERSION,
  PROVE_CACHE_SEMANTICS_VERSION,
  type ProofCacheKeyInputs,
} from "../src/experimental/prove/cache.ts";
import {
  latencyTableWasm32Sha256,
  transferTablesWasm32Sha256,
  type WasmCtModelId,
} from "../src/experimental/prove/side-channel/index.ts";
import { parseHexInput } from "../src/verify/parse-hex.ts";
import { ROOT, runCli } from "./harness.ts";

type GoldenProveCase = {
  target: string;
  hex: string;
  func: string;
  spec: string;
  hints: string | null;
  extra: string[];
  vc_set_sha256: string;
  code_sha256: string;
  spec_sha256: string;
  vcs: { name: string; kind: string; sha256: string }[];
};

type GoldenManifest = {
  schema: string;
  base_commit: string;
  cache_versions: {
    semantics: string;
    prover: string;
    checker: string;
  };
  ct_tables: {
    transfer_tables_sha256: string;
    latency_tables: Record<string, string>;
  };
  cache_keys: Record<string, string>;
  seals: Record<string, string>;
  coverage_maps: Record<string, { target: string; hex: string; map_digest: string }>;
  prove_vcs: Record<string, GoldenProveCase>;
};

const MANIFEST_PATH = join(ROOT, "test/fixtures/wasm-golden-digests.json");
const GOLDEN: GoldenManifest = JSON.parse(readFileSync(MANIFEST_PATH, "utf8")) as GoldenManifest;

test("golden baseline: cache version constants remain frozen for feature-free programs", () => {
  assert.equal(GOLDEN.schema, "zerolang-wasm-golden-digests-v1");
  assert.equal(PROVE_CACHE_SEMANTICS_VERSION, GOLDEN.cache_versions.semantics);
  assert.equal(PROVE_CACHE_PROVER_VERSION, GOLDEN.cache_versions.prover);
  assert.equal(PROVE_CACHE_CHECKER_VERSION, GOLDEN.cache_versions.checker);
});

test("golden baseline: side-channel wasm latency and transfer table digests are byte-identical", () => {
  assert.equal(transferTablesWasm32Sha256(), GOLDEN.ct_tables.transfer_tables_sha256);
  const models = Object.keys(GOLDEN.ct_tables.latency_tables);
  assert.equal(models.length, 6);
  for (let i = 0; i < models.length; i++) {
    const model = models[i] as WasmCtModelId;
    assert.equal(
      latencyTableWasm32Sha256(model),
      GOLDEN.ct_tables.latency_tables[model],
      `latency table digest changed for ${model}`,
    );
  }
});

test("golden baseline: synthetic proof cache keys across all six proof targets are byte-identical", () => {
  const A64 = "sha256:" + "a".repeat(64);
  const B64 = "sha256:" + "b".repeat(64);
  const C64 = "sha256:" + "c".repeat(64);
  const D64 = "sha256:" + "d".repeat(64);

  const base: Omit<ProofCacheKeyInputs, "target"> = {
    profileId: "zerolang-wasm32-simd-v1",
    proofMode: "full",
    smtOnly: false,
    ctModel: null,
    codeSha256: A64,
    sliceOffset: 0,
    sliceLength: 128,
    linkedImageSha256: null,
    wasmFuncIndex: 0,
    specSha256: B64,
    hintsSha256: null,
    contractSha256: null,
    fragmentExits: [],
    callees: [],
    vcSetSha256: C64,
    lowering: "direct-wasm32-v1",
    irSchema: null,
    solverMode: "single",
    primarySolver: "z3",
    primarySolverVersion: "Z3 version 4.13.0",
    primarySolverBinarySha256: D64,
    secondarySolver: null,
    secondarySolverVersion: null,
    secondarySolverBinarySha256: null,
    crosscheckEnabled: false,
    timeoutMs: 30000,
    rlimit: null,
  };

  const cases: Record<string, ProofCacheKeyInputs> = {
    wasm32: { ...base, target: "wasm32" },
    wasm64: { ...base, target: "wasm64", profileId: "zerolang-wasm64-browser-v1", lowering: "direct-wasm64-v1" },
    wasm32_threads: {
      ...base,
      target: "wasm32-threads",
      profileId: "zerolang-wasm32-threads-v1",
      lowering: "direct-wasm32-threads-v1",
      concurrencyModel: "interference-havoc",
      sharedMemory: true,
      atomicsCount: 2,
      proofScope: "single-invocation",
      blockingContext: "worker",
      entryAbiGranted: false,
      ptrAlign: 4,
      hostMemoryModelUnverified: true,
    },
    wasm64_threads: {
      ...base,
      target: "wasm64-threads",
      profileId: "zerolang-wasm64-threads-v1",
      lowering: "direct-wasm64-threads-v1",
      concurrencyModel: "interference-havoc",
      sharedMemory: true,
      atomicsCount: 1,
      proofScope: "single-invocation",
      blockingContext: "main",
      entryAbiGranted: false,
      ptrAlign: 4,
      hostMemoryModelUnverified: true,
    },
    linux_x86_64: {
      ...base,
      target: "linux-x86_64",
      profileId: "zerolang-func-v2",
      wasmFuncIndex: null,
      lowering: "ir-x64-v1",
      irSchema: "zerolang-x64-ir-v1",
    },
    linux_aarch64: {
      ...base,
      target: "linux-aarch64",
      profileId: "zerolang-arm64-leaf-v1",
      wasmFuncIndex: null,
      lowering: "ir-arm64-v1",
      irSchema: "zerolang-arm64-ir-v1",
    },
  };

  for (const [name, inputs] of Object.entries(cases)) {
    assert.equal(computeProofCacheKey(inputs), GOLDEN.cache_keys[name], `cache key mismatch for ${name}`);
  }
});

test("golden baseline: canonical proof receipt seals are byte-identical", () => {
  const Z64 = "sha256:" + "0".repeat(64);
  const A64 = "sha256:" + "a".repeat(64);
  const B64 = "sha256:" + "b".repeat(64);
  const C64 = "sha256:" + "c".repeat(64);
  const D64 = "sha256:" + "d".repeat(64);
  const TEST_KEY = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";

  const basePayload: ProofSealPayload = {
    schema: "zerolang-proof-receipt-v2",
    lowering: "direct-wasm32-v1",
    ir_schema: null,
    ok: true,
    verdict: "PROVED",
    target: "wasm32",
    proof_mode: "full",
    profile: "zerolang-wasm32-simd-v1",
    code_sha256: A64,
    rodata_sha256: null,
    contract_sha256: null,
    spec_sha256: B64,
    hints_sha256: null,
    vc_set_sha256: C64,
    solved_query_set_sha256: Z64,
    solver: "z3",
    solver_version: "Z3 version 4.13.0",
    solver_mode: "single",
    solver_binary_sha256: D64,
    solver_trusted: true,
    rlimit: null,
    side_channel: { checked: false },
    subject: { image_sha256: A64, slice_offset: 0, slice_length: 128, wasm_func_index: 0, fragment_exits: [] },
    path_coverage: { mode: "routine-only", feasible_insns: [], feasible_arms: [], infeasible_arms: [], unknown_arms: [] },
  };

  assert.equal(computeProofReceiptSeal(basePayload, TEST_KEY), GOLDEN.seals["wasm32"]);
  assert.equal(
    computeProofReceiptSeal(
      {
        ...basePayload,
        target: "wasm32-threads",
        lowering: "direct-wasm32-threads-v1",
        profile: "zerolang-wasm32-threads-v1",
        threads: {
          concurrency_model: "interference-havoc",
          shared_memory: true,
          atomics_count: 2,
          proof_scope: "single-invocation",
          blocking_context: "worker",
          entry_abi_granted: false,
          ptr_align: 4,
          host_memory_model_unverified: true,
        },
      },
      TEST_KEY,
    ),
    GOLDEN.seals["wasm32_threads"],
  );
});

test("golden baseline: wasm coverage map digests are byte-identical", () => {
  for (const [id, entry] of Object.entries(GOLDEN.coverage_maps)) {
    const parsed = parseHexInput(readFileSync(join(ROOT, entry.hex), "utf8"));
    assert.equal(parsed.ok, true, `parseHex failed for ${id}`);
    if (!parsed.ok) continue;
    const res = buildWasmCoverageMap(new Uint8Array(parsed.bytes), entry.target, id, null);
    assert.equal(res.ok, true, `buildWasmCoverageMap failed for ${id}`);
    if (res.ok) {
      assert.equal(res.map.map_digest, entry.map_digest, `map_digest changed for ${id}`);
    }
  }
});

test("golden baseline: wasm prove --solver none VC digests match base commit under active CLI binary", () => {
  const tmp = mkdtempSync(join(tmpdir(), "zl-golden-prove-"));
  try {
    for (const [id, entry] of Object.entries(GOLDEN.prove_vcs)) {
      const parsed = parseHexInput(readFileSync(join(ROOT, entry.hex), "utf8"));
      assert.equal(parsed.ok, true, `parseHex failed for ${id}`);
      if (!parsed.ok) continue;
      const wasmPath = join(tmp, id.replace(/[^a-z0-9]/gi, "_") + ".wasm");
      writeFileSync(wasmPath, Buffer.from(parsed.bytes));

      const args = [
        "--experimental=prove",
        "prove",
        "--target",
        entry.target,
        "--wasm",
        wasmPath,
        "--func",
        entry.func,
        "--spec",
        entry.spec,
      ];
      if (entry.hints !== null) {
        args.push("--hints", entry.hints);
      }
      args.push(...entry.extra, "--solver", "none");

      const res = runCli(args);
      assert.equal(res.status, 1, `${id} expected exit 1 UNPROVED with --solver none: ${res.stdout}${res.stderr}`);
      const report = JSON.parse(res.stdout) as {
        ok: boolean;
        verdict: string;
        code: string;
        vc_set_sha256: string;
        code_sha256: string;
        spec_sha256: string;
        vcs: { name: string; kind: string; sha256: string }[];
      };
      assert.equal(report.ok, false, `${id} ok`);
      assert.equal(report.verdict, "UNPROVED", `${id} verdict`);
      assert.equal(report.code, "prove-no-solver", `${id} code`);
      assert.equal(report.code_sha256, entry.code_sha256, `${id} code_sha256`);
      assert.equal(report.spec_sha256, entry.spec_sha256, `${id} spec_sha256`);
      assert.equal(report.vc_set_sha256, entry.vc_set_sha256, `${id} vc_set_sha256`);
      assert.deepEqual(
        report.vcs.map((v) => ({ name: v.name, kind: v.kind, sha256: v.sha256 })),
        entry.vcs,
        `${id} per-VC digests`,
      );
    }
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});
