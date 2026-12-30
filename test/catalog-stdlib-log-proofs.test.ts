import assert from "node:assert/strict";
import { existsSync, readdirSync, readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";
import { validateBundleDir } from "../src/catalog/validate.ts";
import { verifyCatalogBundle } from "../src/catalog/verify.ts";

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const LOG_DIR = join(ROOT, "catalog", "log");

const EXPECTED_ROUTINES = [
  "hdr_bucket_idx",
  "kv_pair_write",
  "level_filter",
  "level_parse",
  "logfmt_key_valid",
  "logfmt_next_pair_off",
  "logfmt_val_needs_quote",
  "prom_metric_name_valid",
  "sample_trace_u64",
  "secret_key_match",
  "secret_mask_span",
  "syslog_pri_encode",
  "syslog_pri_facility",
  "syslog_pri_parse",
  "syslog_pri_severity",
  "token_bucket_step",
  "traceparent_flags",
  "traceparent_valid",
] as const;

describe("catalog/log Z3 proof coverage (49/49 proved across 18 routines)", () => {
  it("contains all 18 routines with sealed spec/proof files across all provable arches", () => {
    const dirs = readdirSync(LOG_DIR)
      .filter((d) => d.endsWith("@0.0.0"))
      .map((d) => d.replace(/@0\.0\.0$/, ""))
      .sort();
    assert.deepEqual(dirs, [...EXPECTED_ROUTINES]);

    let totalSpecs = 0;
    for (const name of EXPECTED_ROUTINES) {
      const dir = join(LOG_DIR, `${name}@0.0.0`);
      const v = validateBundleDir(dir);
      assert.equal(v.ok, true, `${name} validateBundleDir failed: ${JSON.stringify(v)}`);
      const manifest = JSON.parse(readFileSync(join(dir, "manifest.json"), "utf8")) as {
        arches: Record<string, { files: Record<string, string> }>;
      };
      for (const arch of ["x86_64", "arm64", "wasm32"] as const) {
        const files = manifest.arches[arch]?.files ?? {};
        const archSpec = `${arch}/spec.json`;
        const hasSpec =
          archSpec in files || (arch !== "wasm32" && "spec.json" in files);
        if (hasSpec) {
          totalSpecs++;
          assert.ok(
            `${arch}/proof.json` in files,
            `${name}/${arch} should seal ${arch}/proof.json`,
          );
          assert.ok(
            existsSync(join(dir, `${arch}/proof.json`)),
            `${name}/${arch}/proof.json must exist`,
          );
        }
      }
    }
    assert.equal(totalSpecs, 49);
  });

  it("verifies all 18 routines x 3 arches via verifyCatalogBundle", () => {
    for (const name of EXPECTED_ROUTINES) {
      const dir = join(LOG_DIR, `${name}@0.0.0`);
      for (const arch of ["x86_64", "arm64", "wasm32"] as const) {
        const res = verifyCatalogBundle(join(dir, arch), true);
        assert.equal(res.ok, true, `${name}/${arch} verify failed: ${JSON.stringify(res)}`);
      }
    }
  });
});
