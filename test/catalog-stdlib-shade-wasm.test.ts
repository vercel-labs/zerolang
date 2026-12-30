import assert from "node:assert/strict";
import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { validateBundleDir } from "../src/catalog/validate.ts";
import { verifyCatalogBundle } from "../src/catalog/verify.ts";

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");

const NEW_SHADE_WASM = [
  "brdf_ggx_eval",
  "brdf_ggx_sample",
  "bump_perturb",
  "fbm_ridged_2d",
  "noise_grad_2d",
  "noise_grad_3d",
  "sky_atmosphere",
  "sky_nishita",
] as const;

test("all 8 newly ported shade wasm32 bundles validate, statically verify, and execute public cases", () => {
  for (const routine of NEW_SHADE_WASM) {
    const dir = join(ROOT, "catalog", "shade", `${routine}@0.0.0`);
    const v = validateBundleDir(dir);
    assert.equal(v.ok, true, `${routine} validateBundleDir failed: ${JSON.stringify(v.errors)}`);

    const manifest = JSON.parse(readFileSync(join(dir, "manifest.json"), "utf8")) as {
      arches: Record<string, unknown>;
    };
    assert.ok(manifest.arches.wasm32, `${routine} missing wasm32 arch`);

    const ver = verifyCatalogBundle(join(dir, "wasm32"), true);
    assert.equal(
      ver.ok,
      true,
      `${routine}/wasm32 verifyCatalogBundle failed: ${ver.code ?? ""} ${ver.message ?? ""}`,
    );
    assert.ok(ver.cases !== undefined && ver.cases !== null, `${routine}/wasm32 missing cases`);
    assert.equal(ver.cases.failed, 0, `${routine}/wasm32 had failing cases`);
    assert.ok(ver.cases.executed > 0, `${routine}/wasm32 executed 0 cases`);
    assert.equal(ver.cases.skipped, 0, `${routine}/wasm32 had skipped cases`);
  }
});

test("shade wasm32 negative tamper check fails digest verification", () => {
  const tmp = mkdtempSync(join(tmpdir(), "zerolang-shade-wasm-tamper-"));
  try {
    const copy = join(tmp, "bump_perturb@0.0.0");
    cpSync(join(ROOT, "catalog", "shade", "bump_perturb@0.0.0"), copy, { recursive: true });
    const hexPath = join(copy, "wasm32", "code.hex");
    const orig = readFileSync(hexPath, "utf8");
    writeFileSync(hexPath, orig.replace("0000: 00 61 73 6d", "0000: 00 61 73 6e"));
    const v = validateBundleDir(copy);
    assert.equal(v.ok, false, "tampered wasm32/code.hex must fail digest verification");
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});
