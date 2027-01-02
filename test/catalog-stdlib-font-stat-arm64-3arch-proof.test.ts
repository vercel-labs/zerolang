import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";
import { validateBundleDir } from "../src/catalog/validate.ts";
import { evaluateCasesJson } from "../src/experimental/prove/eval.ts";
import { parseAndValidateSpec } from "../src/experimental/prove/schema.ts";
import { scanCatalogSpecStrength } from "../scripts/check-spec-strength.ts";

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const BUNDLE_DIR = join(REPO_ROOT, "catalog", "font", "stat_axis_value_parse@0.0.0");

interface PublicCase {
  name: string;
  buffers: { out: string; buf: string };
  params: { len: number; value_idx: number };
  returns: { format: number };
  post?: { out?: string };
}

describe("catalog/font/stat_axis_value_parse arm64 full-functional 3/3 parity proof", () => {
  it("validates sealed 3-arch bundle with arm64 spec and 12-cutpoint proof hints", () => {
    const res = validateBundleDir(BUNDLE_DIR);
    assert.equal(res.ok, true, res.ok ? "" : JSON.stringify(res));
    for (const arch of ["x86_64", "arm64", "wasm32"]) {
      assert.equal(existsSync(join(BUNDLE_DIR, arch, "spec.json")), true, `${arch}/spec.json`);
    }
    assert.equal(existsSync(join(BUNDLE_DIR, "arm64", "proof.json")), true);
    const hints = JSON.parse(readFileSync(join(BUNDLE_DIR, "arm64", "proof.json"), "utf8"));
    assert.equal(hints.target, "linux-aarch64");
    assert.ok(Array.isArray(hints.invariants) && hints.invariants.length === 12);
  });

  it("classifies all 3 architectures as strong memory-coupled and non-safety-only", () => {
    const scan = scanCatalogSpecStrength(REPO_ROOT);
    for (const arch of ["x86_64", "arm64", "wasm32"]) {
      const id = `font/stat_axis_value_parse@0.0.0:${arch}`;
      assert.equal(scan.safetyOnlyIds.includes(id), false, `${id} safetyOnly`);
      assert.equal(scan.vacuousIds.includes(id), false, `${id} vacuous`);
    }
  });

  it("evaluates concretely on all public STAT cases and rejects corruption in any output word", () => {
    const manifest = JSON.parse(readFileSync(join(BUNDLE_DIR, "manifest.json"), "utf8"));
    const specText = readFileSync(join(BUNDLE_DIR, "arm64", "spec.json"), "utf8");
    const loaded = parseAndValidateSpec(specText, JSON.stringify(manifest.arches.arm64.contract));
    assert.equal(loaded.ok, true, loaded.ok ? "" : JSON.stringify(loaded));
    if (!loaded.ok) return;

    const pub = JSON.parse(readFileSync(join(BUNDLE_DIR, "tests", "public.json"), "utf8")) as {
      cases: PublicCase[];
    };
    const cases = pub.cases.map((c) => {
      const fmtRet = c.returns.format < 0 ? "18446744073709551615" : String(c.returns.format);
      return {
        name: c.name,
        inputs: {
          out_hex: c.buffers.out,
          buf_hex: c.buffers.buf,
          len: c.params.len,
          value_idx: c.params.value_idx,
        },
        expected: {
          format: fmtRet,
          out_post_hex: c.post?.out ?? c.buffers.out,
        },
      };
    });
    assert.ok(cases.length >= 4, "expected public STAT cases");
    const evalRes = evaluateCasesJson(loaded.spec, JSON.stringify({ cases }));
    assert.equal(evalRes.ok, true, evalRes.ok ? "" : JSON.stringify(evalRes));
    assert.equal(evalRes.passed, cases.length);

    // Negative controls: flipping any of the 7 32-bit output words (offsets 0..24) must fail the spec.
    const validCase = pub.cases.find((c) => c.returns.format > 0 && c.post?.out);
    assert.ok(validCase && validCase.post?.out, "expected at least one positive STAT case");
    for (const off of [0, 4, 8, 12, 16, 20, 24]) {
      const buf = Buffer.from(validCase.post.out, "hex");
      buf[off] = ((buf[off] ?? 0) ^ 0xff) & 0xff;
      const neg = evaluateCasesJson(
        loaded.spec,
        JSON.stringify({
          cases: [
            {
              name: `corrupt_out_word_${off}`,
              inputs: {
                out_hex: validCase.buffers.out,
                buf_hex: validCase.buffers.buf,
                len: validCase.params.len,
                value_idx: validCase.params.value_idx,
              },
              expected: {
                format: String(validCase.returns.format),
                out_post_hex: buf.toString("hex"),
              },
            },
          ],
        }),
      );
      assert.equal(neg.ok, false, `corruption at out+${off} must fail spec`);
    }

    // Negative control: modifying out on an invalid input (!valid) must fail mem_unchanged_all.
    const invalidCase = pub.cases.find((c) => c.returns.format < 0);
    assert.ok(invalidCase, "expected at least one invalid STAT case");
    const dirtyOut = Buffer.from(invalidCase.buffers.out, "hex");
    dirtyOut[0] = ((dirtyOut[0] ?? 0) ^ 0xff) & 0xff;
    const negErrWrite = evaluateCasesJson(
      loaded.spec,
      JSON.stringify({
        cases: [
          {
            name: "corrupt_out_on_error",
            inputs: {
              out_hex: invalidCase.buffers.out,
              buf_hex: invalidCase.buffers.buf,
              len: invalidCase.params.len,
              value_idx: invalidCase.params.value_idx,
            },
            expected: {
              format: "18446744073709551615",
              out_post_hex: dirtyOut.toString("hex"),
            },
          },
        ],
      }),
    );
    assert.equal(negErrWrite.ok, false, "modifying out on !valid error path must fail spec");
  });
});
