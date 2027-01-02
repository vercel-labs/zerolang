import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";
import { scanCatalogSpecStrength } from "../scripts/check-spec-strength.ts";
import { validateBundleDir } from "../src/catalog/validate.ts";
import { evaluateCasesJson } from "../src/experimental/prove/eval.ts";
import { parseAndValidateSpec } from "../src/experimental/prove/schema.ts";

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const BUNDLE_DIR = join(REPO_ROOT, "catalog", "geom", "sdf_torus@0.0.0");

interface TorusPublicCase {
  name: string;
  buffers: { params_in: string; out: string };
  returns: { status: number };
  post: { out: string };
}

describe("catalog/geom/sdf_torus x86_64 universal IEEE-754 f32 3/3 parity proof", () => {
  it("validates sealed 3-arch bundle with x86_64, arm64, and wasm32 specs", () => {
    const res = validateBundleDir(BUNDLE_DIR);
    assert.equal(res.ok, true, res.ok ? "" : JSON.stringify(res));
    for (const arch of ["x86_64", "arm64", "wasm32"]) {
      assert.equal(existsSync(join(BUNDLE_DIR, arch, "spec.json")), true, `${arch}/spec.json`);
    }
  });

  it("classifies all 3 architectures as strong memory-coupled and non-safety-only", () => {
    const scan = scanCatalogSpecStrength(REPO_ROOT);
    for (const arch of ["x86_64", "arm64", "wasm32"]) {
      const id = `geom/sdf_torus@0.0.0:${arch}`;
      assert.equal(scan.safetyOnlyIds.includes(id), false, `${id} safetyOnly`);
      assert.equal(scan.vacuousIds.includes(id), false, `${id} vacuous`);
    }
  });

  it("evaluates concretely on all public torus SDF cases and rejects corrupted output distance", () => {
    const manifest = JSON.parse(readFileSync(join(BUNDLE_DIR, "manifest.json"), "utf8"));
    const specText = readFileSync(join(BUNDLE_DIR, "x86_64", "spec.json"), "utf8");
    const loaded = parseAndValidateSpec(specText, JSON.stringify(manifest.arches.x86_64.contract));
    assert.equal(loaded.ok, true, loaded.ok ? "" : JSON.stringify(loaded));
    if (!loaded.ok) return;

    const pub = JSON.parse(readFileSync(join(BUNDLE_DIR, "tests", "public.json"), "utf8")) as {
      cases: TorusPublicCase[];
    };
    const cases = pub.cases.map((c) => ({
      name: c.name,
      inputs: {
        params_in_hex: c.buffers.params_in,
        out_hex: c.buffers.out,
      },
      expected: {
        status: String(c.returns.status),
        out_post_hex: c.post.out,
      },
    }));
    assert.ok(cases.length >= 3, "expected public torus SDF cases");
    const evalRes = evaluateCasesJson(loaded.spec, JSON.stringify({ cases }));
    assert.equal(evalRes.ok, true, evalRes.ok ? "" : JSON.stringify(evalRes));
    assert.equal(evalRes.passed, cases.length);

    // Negative control: corrupting the output f32 distance must fail the spec.
    const baseCase = pub.cases[0];
    assert.ok(baseCase, "expected at least one public case");
    const corrupted = Buffer.from(baseCase.post.out, "hex");
    corrupted[3] = ((corrupted[3] ?? 0) ^ 0x40) & 0xff;
    const neg = evaluateCasesJson(
      loaded.spec,
      JSON.stringify({
        cases: [
          {
            name: "corrupt_torus_distance",
            inputs: { params_in_hex: baseCase.buffers.params_in, out_hex: baseCase.buffers.out },
            expected: { status: "0", out_post_hex: corrupted.toString("hex") },
          },
        ],
      }),
    );
    assert.equal(neg.ok, false, "corrupted torus distance must fail spec");
  });
});
