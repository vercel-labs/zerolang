import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import test from "node:test";

import {
  loadAndValidatePilotManifest,
  runCompositionPilot,
  type PilotManifest,
} from "../../scripts/media-composition-pilot.ts";
import { resolveSolver } from "../../src/experimental/prove/solver.ts";
import { parseHexInput } from "../../src/verify/parse-hex.ts";

const ROOT = resolve(import.meta.dirname, "../..");
const FIXTURES = join(ROOT, "test/experimental/fixtures/media-composition-pilot");
const MANIFEST_PATH = join(FIXTURES, "pilot.json");
const CLI = join(ROOT, "src/cli.ts");
const ZERO_BIN = process.env["ZERO_BIN"] ? resolve(ROOT, process.env["ZERO_BIN"]) : null;

function runZero(args: string[], timeoutMs = 120_000): { status: number | null; stdout: string; stderr: string } {
  const cmd = ZERO_BIN ?? process.execPath;
  const cmdArgs = ZERO_BIN ? args : [CLI, ...args];
  const r = spawnSync(cmd, cmdArgs, {
    cwd: ROOT,
    encoding: "utf8",
    timeout: timeoutMs,
    maxBuffer: 16 * 1024 * 1024,
  });
  return { status: r.status, stdout: r.stdout ?? "", stderr: r.stderr ?? "" };
}

test("PR-00a positive: sealed 3-arch paeth_reconstruct_byte -> png/paeth_predictor proves live across x86_64, arm64, and wasm32", () => {
  const z3 = resolveSolver("z3");
  const validated = loadAndValidatePilotManifest(MANIFEST_PATH, ROOT);
  assert.equal(validated.ok, true, validated.ok ? "" : `${validated.code}: ${validated.message}`);
  assert.equal(validated.manifest.targets.length, 3);

  if (process.env["ZERO_REQUIRE_Z3"] === "1") {
    assert.equal(z3.ok, true, "ZERO_REQUIRE_Z3=1 requires z3 on PATH");
  }
  if (!z3.ok) return;

  const report = runCompositionPilot({
    manifestPath: MANIFEST_PATH,
    repoRoot: ROOT,
    solver: "z3",
    noCache: true,
  });
  assert.equal(report.ok, true, JSON.stringify(report, null, 2));
  assert.equal(report.results.length, 3);
  for (const r of report.results) {
    assert.equal(r.ok, true, `${r.id} failed: ${String(r.message)}`);
    assert.equal(r.verdict, "PROVED", r.id);
    assert.equal(r.assumed_callees, 0, `${r.id} must use verified callee, never assume:`);
    assert.ok(r.vc_count >= 3, `${r.id} expected >= 3 VCs, got ${String(r.vc_count)}`);
  }
});

test("PR-00a negative: manifest validator fails closed on stale digest, assume: callee, and native opaque-bv", () => {
  const tmp = mkdtempSync(join(tmpdir(), "zl-comp-neg-"));
  try {
    const base = JSON.parse(readFileSync(MANIFEST_PATH, "utf8")) as PilotManifest;

    // 1. Stale SHA-256 digest
    const staleManifest = {
      ...base,
      digests: {
        ...base.digests,
        "test/experimental/fixtures/media-composition-pilot/paeth_reconstruct.x86_64.hex":
          "sha256:" + "0".repeat(64),
      },
    };
    const stalePath = join(tmp, "stale.json");
    writeFileSync(stalePath, JSON.stringify(staleManifest));
    const rStale = loadAndValidatePilotManifest(stalePath, ROOT);
    assert.equal(rStale.ok, false);
    assert.equal(rStale.code, "pilot-digest-mismatch");

    // 2. Native --fp-model opaque-bv forbidden
    const nativeOpaque = {
      ...base,
      targets: base.targets.map((t) =>
        t.target === "linux-x86_64" ? { ...t, fp_model: "opaque-bv" } : t,
      ),
    };
    const opaquePath = join(tmp, "opaque.json");
    writeFileSync(opaquePath, JSON.stringify(nativeOpaque));
    const rOpaque = loadAndValidatePilotManifest(opaquePath, ROOT);
    assert.equal(rOpaque.ok, false);
    assert.equal(rOpaque.code, "pilot-native-opaque-bv-forbidden");

    // 3. Assumed wasm callee forbidden
    const assumedWasm = {
      ...base,
      targets: base.targets.map((t) =>
        t.target === "wasm32"
          ? {
              ...t,
              callees: [{ kind: "wasm", func: "assume:paeth_predictor", spec: t.callees[0]!.spec }],
            }
          : t,
      ),
    };
    const assumePath = join(tmp, "assume.json");
    writeFileSync(assumePath, JSON.stringify(assumedWasm));
    const rAssume = loadAndValidatePilotManifest(assumePath, ROOT);
    assert.equal(rAssume.ok, false);
    assert.equal(rAssume.code, "pilot-assumed-callee-forbidden");

    // 4. Unsealed caller hints forbidden
    const unsealedCallerHints = {
      ...base,
      targets: base.targets.map((t) =>
        t.target === "linux-x86_64"
          ? { ...t, hints: "test/experimental/fixtures/media-composition-pilot/unsealed.proof.json" }
          : t,
      ),
    };
    const callerHintsPath = join(tmp, "unsealed-caller-hints.json");
    writeFileSync(callerHintsPath, JSON.stringify(unsealedCallerHints));
    const rCallerHints = loadAndValidatePilotManifest(callerHintsPath, ROOT);
    assert.equal(rCallerHints.ok, false);
    assert.equal(rCallerHints.code, "pilot-unsealed-hints");

    // 5. Unsealed callee hints forbidden (native & wasm)
    const unsealedCalleeHints = {
      ...base,
      targets: base.targets.map((t) =>
        t.target === "wasm32"
          ? {
              ...t,
              callees: [{ ...t.callees[0]!, hints: "test/experimental/fixtures/media-composition-pilot/unsealed.proof.json" }],
            }
          : t,
      ),
    };
    const calleeHintsPath = join(tmp, "unsealed-callee-hints.json");
    writeFileSync(calleeHintsPath, JSON.stringify(unsealedCalleeHints));
    const rCalleeHints = loadAndValidatePilotManifest(calleeHintsPath, ROOT);
    assert.equal(rCalleeHints.ok, false);
    assert.equal(rCalleeHints.code, "pilot-unsealed-callee-hints");

    // 6. Unsealed callee contract forbidden
    const unsealedCalleeContract = {
      ...base,
      targets: base.targets.map((t) =>
        t.target === "linux-x86_64"
          ? {
              ...t,
              callees: [{ ...t.callees[0]!, contract: "catalog/png/paeth_predictor@0.0.0/manifest.json" }],
            }
          : t,
      ),
    };
    const calleeContractPath = join(tmp, "unsealed-callee-contract.json");
    writeFileSync(calleeContractPath, JSON.stringify(unsealedCalleeContract));
    const rCalleeContract = loadAndValidatePilotManifest(calleeContractPath, ROOT);
    assert.equal(rCalleeContract.ok, false);
    assert.equal(rCalleeContract.code, "pilot-unsealed-callee-contract");
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("PR-00a negative: prover fails closed on missing --callee, tampered callee bytes, and wrong postcondition", () => {
  const z3 = resolveSolver("z3");
  const tmp = mkdtempSync(join(tmpdir(), "zl-comp-cli-neg-"));
  try {
    // Prepare wasm binary
    const wasmParsed = parseHexInput(readFileSync(join(FIXTURES, "paeth_reconstruct.wasm32.hex"), "utf8"));
    assert.equal(wasmParsed.ok, true);
    const wasmBin = join(tmp, "paeth_reconstruct.wasm");
    writeFileSync(wasmBin, Uint8Array.from(wasmParsed.bytes));

    // 1. Missing --callee fails closed on all 3 targets (no solver needed to catch unmodeled call/bl)
    const missingX64 = runZero([
      "prove", "--target", "linux-x86_64",
      "--hex", join(FIXTURES, "paeth_reconstruct.x86_64.hex"),
      "--offset", "0", "--length", "19",
      "--spec", join(FIXTURES, "paeth_reconstruct.x86_64.spec.json"),
      "--smt-only", "--solver", "none", "--json",
    ]);
    assert.notEqual(missingX64.status, 0);
    assert.equal((JSON.parse(missingX64.stdout) as { ok: boolean }).ok, false);

    const missingArm = runZero([
      "prove", "--target", "linux-aarch64",
      "--hex", join(FIXTURES, "paeth_reconstruct.arm64.hex"),
      "--offset", "0", "--length", "28",
      "--spec", join(FIXTURES, "paeth_reconstruct.arm64.spec.json"),
      "--smt-only", "--solver", "none", "--json",
    ]);
    assert.notEqual(missingArm.status, 0);
    assert.equal((JSON.parse(missingArm.stdout) as { ok: boolean }).ok, false);

    const missingWasm = runZero([
      "prove", "--target", "wasm32",
      "--wasm", wasmBin, "--func", "paeth_reconstruct_byte",
      "--spec", join(FIXTURES, "paeth_reconstruct.wasm32.spec.json"),
      "--solver", "none", "--json",
    ]);
    assert.notEqual(missingWasm.status, 0);
    assert.equal((JSON.parse(missingWasm.stdout) as { ok: boolean }).ok, false);

    // 2. Tampered linked callee bytes on x86_64 -> refused (prove-callee-bytes-mismatch)
    const x64HexText = readFileSync(join(FIXTURES, "paeth_reconstruct.x86_64.hex"), "utf8");
    const tamperedHexText = x64HexText.replace("0052: 48 89 d0", "0052: 48 89 f8");
    assert.notEqual(tamperedHexText, x64HexText);
    const tamperedHex = join(tmp, "tampered.x86_64.hex");
    writeFileSync(tamperedHex, tamperedHexText);
    const rTamper = runZero([
      "prove", "--target", "linux-x86_64",
      "--hex", tamperedHex, "--offset", "0", "--length", "19",
      "--spec", join(FIXTURES, "paeth_reconstruct.x86_64.spec.json"),
      "--callee", `0x13:${join(ROOT, "catalog/png/paeth_predictor@0.0.0/x86_64/code.hex")}:${join(FIXTURES, "paeth_predictor.native.spec.json")}`,
      "--smt-only", "--solver", "none", "--json",
    ]);
    assert.notEqual(rTamper.status, 0);
    const jTamper = JSON.parse(rTamper.stdout) as { ok: boolean; code: string };
    assert.equal(jTamper.ok, false);
    assert.equal(jTamper.code, "prove-callee-bytes-mismatch");

    // 3. Wrong postcondition on wasm32 (fast live Z3 refutation)
    if (process.env["ZERO_REQUIRE_Z3"] === "1") {
      assert.equal(z3.ok, true, "ZERO_REQUIRE_Z3=1 requires z3 on PATH");
    }
    if (z3.ok) {
      const badWasmSpec = JSON.parse(readFileSync(join(FIXTURES, "paeth_reconstruct.wasm32.spec.json"), "utf8")) as {
        ensures: { op: string; b?: { b?: { v: number } } }[];
      };
      badWasmSpec.ensures[1]!.b!.b!.v = 127; // wrong mask 0x7f instead of 0xff
      const badSpecPath = join(tmp, "bad.wasm32.spec.json");
      writeFileSync(badSpecPath, JSON.stringify(badWasmSpec));
      const rBad = runZero([
        "prove", "--target", "wasm32",
        "--wasm", wasmBin, "--func", "paeth_reconstruct_byte",
        "--spec", badSpecPath,
        "--callee", `paeth_predictor:${join(FIXTURES, "paeth_predictor.wasm32.spec.json")}`,
        "--solver", "z3", "--no-cache", "--json",
      ]);
      assert.equal(rBad.status, 1);
      const jBad = JSON.parse(rBad.stdout) as { ok: boolean; verdict: string };
      assert.equal(jBad.ok, false);
      assert.equal(jBad.verdict, "REFUTED");
    }
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});
