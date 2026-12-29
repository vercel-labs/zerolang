import assert from "node:assert/strict";
import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";
import { test } from "node:test";

import { discoverAnatomyProofTarget } from "../../src/experimental/prove/anatomy.ts";
import { ROOT, runCli } from "../harness.ts";

function findWasmCatalogProofBundles(): string[] {
  const out: string[] = [];
  const catRoot = join(ROOT, "catalog");
  for (const domain of readdirSync(catRoot).sort()) {
    const dp = join(catRoot, domain);
    if (!statSync(dp).isDirectory()) continue;
    for (const bundle of readdirSync(dp).sort()) {
      const bp = join(dp, bundle);
      if (!statSync(bp).isDirectory()) continue;
      if (existsSync(join(bp, "proof", "wasm32", "proof.json")) && existsSync(join(bp, "spec.json"))) {
        out.push(join("catalog", domain, bundle));
      }
    }
  }
  return out;
}

test("wasm32 --dir and --hex discovery skips incompatible sibling contract.json across all 14 catalog bundles", () => {
  const bundles = findWasmCatalogProofBundles();
  assert.ok(bundles.length >= 14, `expected >= 14 wasm32 catalog bundles with proof hints, got ${String(bundles.length)}`);

  for (const rel of bundles) {
    const abs = join(ROOT, rel);
    const hints = JSON.parse(readFileSync(join(abs, "proof", "wasm32", "proof.json"), "utf8")) as { target?: string };
    const target = hints.target === "wasm32-threads" ? "wasm32-threads" : "wasm32";
    const arch = target === "wasm32-threads" ? "wasm32" : "wasm32";

    const byDir = discoverAnatomyProofTarget({
      dir: abs,
      hexPath: null,
      specPath: null,
      contractPath: null,
      hintsPath: null,
      arch,
      routine: null,
    });
    assert.equal(byDir.ok, true, `${rel} (--dir): ${byDir.ok ? "" : byDir.message}`);
    if (byDir.ok) {
      assert.equal(byDir.contractPath, null, `${rel} (--dir) must not auto-discover native contract.json on wasm`);
      const byHex = discoverAnatomyProofTarget({
        dir: null,
        hexPath: byDir.hexPath,
        specPath: null,
        contractPath: null,
        hintsPath: null,
        arch,
        routine: null,
      });
      assert.equal(byHex.ok, true, `${rel} (--hex): ${byHex.ok ? "" : byHex.message}`);
      if (byHex.ok) {
        assert.equal(byHex.contractPath, null, `${rel} (--hex) must not auto-discover native contract.json on wasm`);
      }
    }
  }
});

test("CLI: wasm32 prove works via --dir and --hex without --contract and still rejects explicit --contract", () => {
  const bundle = "catalog/cli/wasm32/exit_status_from_err@0.0.0";
  const hexFile = join(bundle, "src", "wasm32", "exit_status_from_err.hex");

  // Positive: --dir --func 0 --solver none emits VCs cleanly (no contract-invalid refusal).
  const dirEmit = runCli([
    "--experimental=prove", "prove", "--target", "wasm32", "--dir", bundle, "--func", "0", "--solver", "none",
  ]);
  const dirJson = JSON.parse(dirEmit.stdout) as { code?: string; verdict?: string; vcs?: unknown[] };
  assert.equal(dirJson.code, "prove-no-solver", `unexpected --dir output: ${dirEmit.stdout}`);
  assert.equal(dirJson.verdict, "UNPROVED");
  assert.ok(Array.isArray(dirJson.vcs) && dirJson.vcs.length > 0);

  // Positive: --hex --func 0 --solver none emits VCs cleanly too.
  const hexEmit = runCli([
    "--experimental=prove", "prove", "--target", "wasm32", "--hex", hexFile, "--func", "0", "--solver", "none",
  ]);
  const hexJson = JSON.parse(hexEmit.stdout) as { code?: string; verdict?: string; vcs?: unknown[] };
  assert.equal(hexJson.code, "prove-no-solver", `unexpected --hex output: ${hexEmit.stdout}`);
  assert.equal(hexJson.verdict, "UNPROVED");
  assert.ok(Array.isArray(hexJson.vcs) && hexJson.vcs.length > 0);

  // Negative: explicit --contract on wasm32 still fails closed.
  const explicitContract = runCli([
    "--experimental=prove", "prove", "--target", "wasm32", "--dir", bundle,
    "--contract", join(bundle, "contract.json"), "--func", "0", "--solver", "none",
  ]);
  assert.equal(explicitContract.status, 1);
  const expJson = JSON.parse(explicitContract.stdout) as { ok?: boolean; code?: string };
  assert.equal(expJson.ok, false);
  assert.ok(expJson.code === "contract-invalid" || expJson.code === "prove-unsupported-target");
});
