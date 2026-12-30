import assert from "node:assert/strict";
import { cpSync, existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import test from "node:test";

import { validateBundleDir } from "../src/catalog/validate.ts";
import { verifyCatalogBundle } from "../src/catalog/verify.ts";

const ROOT = resolve(".");

const MEM_BUNDLES = [
  "be64_load@0.0.0",
  "common_prefix_len@0.0.0",
  "count_byte@0.0.0",
  "count_lines@0.0.0",
  "fill_byte@0.0.0",
  "fill_u64@0.0.0",
  "find_ne_byte@0.0.0",
  "is_zero@0.0.0",
  "line_len@0.0.0",
  "memrchr@0.0.0",
  "memzero_explicit@0.0.0",
  "reverse_bytes@0.0.0",
  "rfind_byte@0.0.0",
  "split_lines@0.0.0",
  "trim_crlf_len@0.0.0",
  "xor_copy@0.0.0",
] as const;

const ARCHES = ["x86_64", "arm64", "wasm32"] as const;

test("stdlib mem: all 16 routines validate, verify, and pass public cases on x86_64, arm64, and wasm32", () => {
  for (const name of MEM_BUNDLES) {
    const bundleRoot = join(ROOT, "catalog", "mem", name);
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

test("stdlib mem: tampered code.hex fails closed on manifest digest validation", () => {
  const tmp = mkdtempSync(join(tmpdir(), "zl-stdlib-mem-tamper-"));
  try {
    const dst = join(tmp, "reverse_bytes@0.0.0");
    cpSync(join(ROOT, "catalog", "mem", "reverse_bytes@0.0.0"), dst, { recursive: true });
    const hexPath = join(dst, "x86_64", "code.hex");
    const orig = readFileSync(hexPath, "utf8");
    writeFileSync(hexPath, orig.replace("0000: 49 89 f0", "0000: 90 90 90"));
    const val = validateBundleDir(join(dst, "x86_64"));
    assert.equal(val.ok, false, "tampered code.hex must fail validation");
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});
