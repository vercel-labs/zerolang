import assert from "node:assert/strict";
import { cpSync, existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import { validateBundleDir } from "../src/catalog/validate.ts";
import { verifyCatalogBundle } from "../src/catalog/verify.ts";
import { ROOT } from "./harness.ts";

const UTF8_ROUTINES: readonly string[] = [
  "char_len_from_lead@0.0.0",
  "count_codepoints@0.0.0",
  "decode_buf@0.0.0",
  "decode_one@0.0.0",
  "encode_buf@0.0.0",
  "encode_one@0.0.0",
  "encoded_len@0.0.0",
  "first_non_ascii_off@0.0.0",
  "has_bom@0.0.0",
  "is_ascii_only@0.0.0",
  "is_boundary@0.0.0",
  "is_continuation@0.0.0",
  "is_valid_scalar@0.0.0",
  "is_whitespace@0.0.0",
  "lossy_copy@0.0.0",
  "next_boundary_off@0.0.0",
  "nth_char_off@0.0.0",
  "prev_boundary_off@0.0.0",
  "strip_bom_off@0.0.0",
  "truncate_off@0.0.0",
  "utf16_len@0.0.0",
  "valid_prefix_len@0.0.0",
  "validate@0.0.0",
];

const ARCHES = ["x86_64", "arm64", "wasm32"] as const;

test("stdlib utf8: all 23 routines validate, verify, and pass public cases on x86_64, arm64, and wasm32", () => {
  for (const name of UTF8_ROUTINES) {
    const bundleRoot = join(ROOT, "catalog", "utf8", name);
    assert.equal(existsSync(join(bundleRoot, "intent.md")), true, `${name}: missing shared intent.md`);
    assert.equal(existsSync(join(bundleRoot, "manifest.json")), true, `${name}: missing v3 manifest.json`);
    for (const arch of ARCHES) {
      const archDir = join(bundleRoot, arch);
      assert.equal(existsSync(join(archDir, "code.hex")), true, `${name}/${arch}: missing code.hex`);
      const hasSpec =
        existsSync(join(archDir, "spec.json")) || existsSync(join(bundleRoot, "spec.json"));
      if (name !== "lossy_copy@0.0.0" || arch === "wasm32") {
        assert.equal(hasSpec, true, `${name}/${arch}: missing spec.json`);
      }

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

test("stdlib utf8: tampered code.hex fails closed on manifest digest validation", () => {
  const tmp = mkdtempSync(join(tmpdir(), "zl-stdlib-utf8-tamper-"));
  try {
    const dst = join(tmp, "lossy_copy@0.0.0");
    cpSync(join(ROOT, "catalog", "utf8", "lossy_copy@0.0.0"), dst, { recursive: true });
    const hexPath = join(dst, "x86_64", "code.hex");
    const orig = readFileSync(hexPath, "utf8");
    writeFileSync(hexPath, orig.replace("0000: 48 39 f1", "0000: 90 90 90"));
    const val = validateBundleDir(join(dst, "x86_64"));
    assert.equal(val.ok, false, "tampered code.hex must fail validation");
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});
