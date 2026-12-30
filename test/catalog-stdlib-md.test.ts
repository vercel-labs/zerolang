import assert from "node:assert/strict";
import { cpSync, existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import test from "node:test";

import { validateBundleDir } from "../src/catalog/validate.ts";
import { verifyCatalogBundle } from "../src/catalog/verify.ts";

const ROOT = resolve(".");

const MD_BUNDLES = [
  "atx_heading_level@0.0.0",
  "autolink_end_off@0.0.0",
  "blockquote_off@0.0.0",
  "bullet_list_off@0.0.0",
  "code_fence_len@0.0.0",
  "code_span_end@0.0.0",
  "footnote_ref_end@0.0.0",
  "gfm_table_delim_align@0.0.0",
  "indented_code_off@0.0.0",
  "inline_link_label_end@0.0.0",
  "is_ascii_punct@0.0.0",
  "is_blank_line@0.0.0",
  "is_task_marker@0.0.0",
  "is_thematic_break@0.0.0",
  "ordered_list_off@0.0.0",
  "setext_underline_level@0.0.0",
] as const;

const ARCHES = ["x86_64", "arm64", "wasm32"] as const;

test("stdlib md: all 16 routines validate, verify, and pass public cases on x86_64, arm64, and wasm32", () => {
  for (const name of MD_BUNDLES) {
    const bundleRoot = join(ROOT, "catalog", "md", name);
    assert.equal(existsSync(join(bundleRoot, "manifest.json")), true, `${name}: missing v3 manifest.json`);
    for (const arch of ARCHES) {
      const archDir = join(bundleRoot, arch);
      assert.equal(existsSync(join(archDir, "code.hex")), true, `${name}/${arch}: missing code.hex`);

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

test("stdlib md: tampered code.hex fails closed on manifest digest validation", () => {
  const tmp = mkdtempSync(join(tmpdir(), "zl-stdlib-md-tamper-"));
  try {
    const dst = join(tmp, "code_span_end@0.0.0");
    cpSync(join(ROOT, "catalog", "md", "code_span_end@0.0.0"), dst, { recursive: true });
    const hexPath = join(dst, "x86_64", "code.hex");
    const orig = readFileSync(hexPath, "utf8");
    writeFileSync(hexPath, orig.replace("0000: 31 c9", "0000: 90 90"));
    const val = validateBundleDir(join(dst, "x86_64"));
    assert.equal(val.ok, false, "tampered code.hex must fail validation");
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});
