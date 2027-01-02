import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";

import { validateBundleDir } from "../src/catalog/validate.ts";
import { parseAndValidateSpec } from "../src/experimental/prove/schema.ts";
import { evaluateCasesJson } from "../src/experimental/prove/eval.ts";
import { scanCatalogSpecStrength } from "../scripts/check-spec-strength.ts";

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const CATALOG_DIR = join(ROOT, "catalog");
const BUNDLE_DIR = join(CATALOG_DIR, "math", "quat_mul@0.0.0");

function flipByte(hex: string, byteOff: number): string {
  const b = Buffer.from(hex, "hex");
  const prev = b[byteOff];
  if (prev === undefined) throw new Error(`byte offset ${byteOff} out of range`);
  b[byteOff] = prev ^ 0xff;
  return b.toString("hex");
}

describe("catalog/math/quat_mul@0.0.0:linux-x86_64 3/3 universal IEEE-754 f32 proof", () => {
  it("validates sealed bundle with 3/3 architecture specs", () => {
    const res = validateBundleDir(BUNDLE_DIR);
    assert.equal(res.ok, true, res.ok ? "" : JSON.stringify(res.errors));
    for (const arch of ["x86_64", "arm64", "wasm32"]) {
      assert.equal(
        existsSync(join(BUNDLE_DIR, arch, "spec.json")),
        true,
        `expected ${arch}/spec.json`,
      );
    }
  });

  it("matches all public cases and rejects corruption in each quaternion component (x, y, z, w)", () => {
    const manifest = JSON.parse(readFileSync(join(BUNDLE_DIR, "manifest.json"), "utf8")) as {
      arches: { x86_64: { contract: unknown } };
    };
    const specText = readFileSync(join(BUNDLE_DIR, "x86_64", "spec.json"), "utf8");
    const loaded = parseAndValidateSpec(specText, JSON.stringify(manifest.arches.x86_64.contract));
    assert.equal(loaded.ok, true, loaded.ok ? "" : JSON.stringify(loaded));
    if (!loaded.ok) return;

    const pub = JSON.parse(readFileSync(join(BUNDLE_DIR, "tests", "public.json"), "utf8")) as {
      cases: Array<{
        name: string;
        buffers: { dst: string; a: string; b: string };
        post: { dst: string };
      }>;
    };
    assert.ok(pub.cases.length > 0, "expected public cases");

    const cases = pub.cases.map((c) => ({
      name: c.name,
      inputs: {
        dst_base: 4096,
        dst_hex: c.buffers.dst,
        a_hex: c.buffers.a,
        b_hex: c.buffers.b,
      },
      expected: {
        dst_out: "4096",
        dst_post_hex: c.post.dst,
      },
    }));
    const evalRes = evaluateCasesJson(loaded.spec, JSON.stringify({ cases }));
    assert.equal(evalRes.ok, true, evalRes.ok ? "" : JSON.stringify(evalRes));
    if (evalRes.ok) {
      assert.equal(evalRes.failed, 0, JSON.stringify(evalRes.cases));
    }

    // Negative controls: flipping any of the 4 f32 output components (x, y, z, w) must fail the spec.
    const base = pub.cases[0]!;
    for (const off of [0, 4, 8, 12]) {
      const negCase = {
        name: `corrupt_dst_off_${off}`,
        inputs: {
          dst_base: 4096,
          dst_hex: base.buffers.dst,
          a_hex: base.buffers.a,
          b_hex: base.buffers.b,
        },
        expected: {
          dst_out: "4096",
          dst_post_hex: flipByte(base.post.dst, off),
        },
      };
      const negRes = evaluateCasesJson(loaded.spec, JSON.stringify({ cases: [negCase] }));
      assert.equal(negRes.ok, false, `corruption at dst+${off} must fail spec`);
    }
  });

  it("classifies all 3 architectures as strong memory-coupled and non-safety-only", () => {
    const scan = scanCatalogSpecStrength(CATALOG_DIR);
    assert.equal(scan.vacuousIds.length, 0, JSON.stringify(scan.vacuousIds));
    assert.equal(scan.hintBypassErrors.length, 0, JSON.stringify(scan.hintBypassErrors));
    const mineSafetyOnly = scan.safetyOnlyIds.filter((id) => id.includes("math/quat_mul@0.0.0"));
    assert.deepEqual(mineSafetyOnly, []);
  });
});
