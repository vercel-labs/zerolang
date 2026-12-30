import assert from "node:assert/strict";
import { cpSync, existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import test from "node:test";

import { validateBundleDir } from "../src/catalog/validate.ts";
import { verifyCatalogBundle } from "../src/catalog/verify.ts";

const ROOT = resolve(".");

const YAML_BUNDLES = [
  "anchor_len@0.0.0",
  "block_scalar_hdr@0.0.0",
  "block_seq_off@0.0.0",
  "classify_line@0.0.0",
  "comment_off@0.0.0",
  "double_quoted_end@0.0.0",
  "indent_spaces@0.0.0",
  "is_bool_scalar@0.0.0",
  "is_doc_marker@0.0.0",
  "is_flow_indicator@0.0.0",
  "is_indicator@0.0.0",
  "is_line_break@0.0.0",
  "is_null_scalar@0.0.0",
  "is_ws@0.0.0",
  "line_end_off@0.0.0",
  "mapping_colon_off@0.0.0",
  "next_line_off@0.0.0",
  "single_quoted_end@0.0.0",
  "skip_ws@0.0.0",
  "tag_len@0.0.0",
] as const;

const ARCHES = ["x86_64", "arm64", "wasm32"] as const;

test("stdlib yaml: all 20 routines validate, verify, and pass public cases on x86_64, arm64, and wasm32", () => {
  for (const name of YAML_BUNDLES) {
    const bundleRoot = join(ROOT, "catalog", "yaml", name);
    assert.equal(existsSync(join(bundleRoot, "manifest.json")), true, `${name}: missing v3 manifest.json`);
    for (const arch of ARCHES) {
      const archDir = join(bundleRoot, arch);
      assert.equal(existsSync(join(archDir, "code.hex")), true, `${name}/${arch}: missing code.hex`);
      const hasSpec =
        existsSync(join(archDir, "spec.json")) || existsSync(join(bundleRoot, "spec.json"));
      assert.equal(hasSpec, true, `${name}/${arch}: missing spec.json`);

      const val = validateBundleDir(archDir);
      assert.equal(val.ok, true, `${name}/${arch} validate failed: ${val.code} ${val.message}`);

      const ver = verifyCatalogBundle(archDir, true);
      assert.equal(ver.ok, true, `${name}/${arch} verify failed: ${ver.code} ${ver.message}`);
      const cases = ver.cases;
      assert.ok(cases !== undefined && cases !== null, `${name}/${arch}: missing cases report`);
      assert.equal(cases.failed, 0, `${name}/${arch}: ${String(cases.failed)} public cases failed`);
      if (arch === "wasm32" || arch === "arm64") {
        assert.ok(cases.executed > 0, `${name}/${arch}: no public cases executed`);
      } else {
        assert.ok(cases.executed > 0 || cases.skipped > 0, `${name}/${arch}: no public cases executed or skipped`);
      }
    }
  }
});

test("stdlib yaml: tampered code.hex fails closed on manifest digest validation", () => {
  const tmp = mkdtempSync(join(tmpdir(), "zl-stdlib-yaml-tamper-"));
  try {
    const dst = join(tmp, "block_scalar_hdr@0.0.0");
    cpSync(join(ROOT, "catalog", "yaml", "block_scalar_hdr@0.0.0"), dst, { recursive: true });
    const hexPath = join(dst, "x86_64", "code.hex");
    const orig = readFileSync(hexPath, "utf8");
    writeFileSync(hexPath, orig.replace("0000: 48 85 f6", "0000: 90 90 90"));
    const val = validateBundleDir(join(dst, "x86_64"));
    assert.equal(val.ok, false, "tampered code.hex must fail validation");
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});
