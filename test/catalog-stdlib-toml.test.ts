import assert from "node:assert/strict";
import { cpSync, existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import test from "node:test";

import { validateBundleDir } from "../src/catalog/validate.ts";
import { verifyCatalogBundle } from "../src/catalog/verify.ts";

const ROOT = resolve(".");

const TOML_BUNDLES = [
  "bare_key_valid@0.0.0",
  "basic_str_end@0.0.0",
  "bool_parse@0.0.0",
  "classify_line@0.0.0",
  "dotted_bare_key_valid@0.0.0",
  "float_special_kind@0.0.0",
  "int_bin_valid@0.0.0",
  "int_dec_valid@0.0.0",
  "int_hex_valid@0.0.0",
  "int_oct_valid@0.0.0",
  "is_bare_key_char@0.0.0",
  "is_ws@0.0.0",
  "literal_str_end@0.0.0",
  "local_date_valid@0.0.0",
  "local_time_valid@0.0.0",
  "skip_ws_comment@0.0.0",
] as const;

const ARCHES = ["x86_64", "arm64", "wasm32"] as const;

test("stdlib toml: all 16 routines validate, verify, and pass public cases on x86_64, arm64, and wasm32", () => {
  for (const name of TOML_BUNDLES) {
    const bundleRoot = join(ROOT, "catalog", "toml", name);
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

test("stdlib toml: tampered code.hex fails closed on manifest digest validation", () => {
  const tmp = mkdtempSync(join(tmpdir(), "zl-stdlib-toml-tamper-"));
  try {
    const dst = join(tmp, "basic_str_end@0.0.0");
    cpSync(join(ROOT, "catalog", "toml", "basic_str_end@0.0.0"), dst, { recursive: true });
    const hexPath = join(dst, "x86_64", "code.hex");
    const orig = readFileSync(hexPath, "utf8");
    writeFileSync(hexPath, orig.replace("0000: 48 83 fe 02", "0000: 90 90 90 90"));
    const val = validateBundleDir(join(dst, "x86_64"));
    assert.equal(val.ok, false, "tampered code.hex must fail validation");
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});
