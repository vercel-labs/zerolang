import assert from "node:assert/strict";
import { cpSync, existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import { validateBundleDir } from "../src/catalog/validate.ts";
import { verifyCatalogBundle } from "../src/catalog/verify.ts";
import { ROOT } from "./harness.ts";

const JSON_ROUTINES: readonly string[] = [
  "array_count@0.0.0",
  "array_elem_off@0.0.0",
  "classify_token@0.0.0",
  "compact@0.0.0",
  "depth_delta@0.0.0",
  "escape_byte@0.0.0",
  "escaped_len@0.0.0",
  "find_key@0.0.0",
  "int_end@0.0.0",
  "is_key_sep@0.0.0",
  "is_literal@0.0.0",
  "is_ws@0.0.0",
  "needs_escape@0.0.0",
  "number_end@0.0.0",
  "object_count@0.0.0",
  "parse_bool@0.0.0",
  "parse_i64@0.0.0",
  "skip_value@0.0.0",
  "skip_ws@0.0.0",
  "string_end@0.0.0",
  "unescape_char@0.0.0",
  "unescape_str@0.0.0",
  "unescaped_len@0.0.0",
  "validate@0.0.0",
  "write_bool@0.0.0",
  "write_i64@0.0.0",
  "write_null@0.0.0",
];

const ARCHES = ["x86_64", "arm64", "wasm32"] as const;

test("stdlib json: all 27 routines validate, verify, and pass public cases on x86_64, arm64, and wasm32", () => {
  for (const name of JSON_ROUTINES) {
    const bundleRoot = join(ROOT, "catalog", "json", name);
    assert.equal(existsSync(join(bundleRoot, "intent.md")), true, `${name}: missing shared intent.md`);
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
      if (arch === "wasm32") {
        assert.ok(cases.executed > 0, `${name}/${arch}: no wasm32 public cases executed`);
      } else {
        assert.ok(cases.executed + cases.skipped > 0, `${name}/${arch}: no public cases present`);
      }
    }
  }
});

test("stdlib json: tampered code.hex fails closed on manifest digest validation", () => {
  const tmp = mkdtempSync(join(tmpdir(), "zl-stdlib-json-tamper-"));
  try {
    const dst = join(tmp, "validate@0.0.0");
    cpSync(join(ROOT, "catalog", "json", "validate@0.0.0"), dst, { recursive: true });
    const hexPath = join(dst, "x86_64", "code.hex");
    const orig = readFileSync(hexPath, "utf8");
    writeFileSync(hexPath, orig.replace("0000: 31 c0", "0000: 90 90"));
    const val = validateBundleDir(join(dst, "x86_64"));
    assert.equal(val.ok, false, "tampered code.hex must fail validation");
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});
