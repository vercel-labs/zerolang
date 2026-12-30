import assert from "node:assert/strict";
import { cpSync, existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import { validateBundleDir } from "../src/catalog/validate.ts";
import { verifyCatalogBundle } from "../src/catalog/verify.ts";
import { ROOT } from "./harness.ts";

const HTTP_ROUTINES: readonly string[] = [
  "chunk_frame_end@0.0.0",
  "chunk_size_parse@0.0.0",
  "content_length_parse@0.0.0",
  "cookie_octet_valid@0.0.0",
  "eoh_scan@0.0.0",
  "etag_valid@0.0.0",
  "find_crlf@0.0.0",
  "find_header@0.0.0",
  "header_colon@0.0.0",
  "header_count@0.0.0",
  "header_line_end@0.0.0",
  "header_val_valid@0.0.0",
  "is_retryable_status@0.0.0",
  "is_tchar@0.0.0",
  "method_id@0.0.0",
  "method_is_safe@0.0.0",
  "req_line_end@0.0.0",
  "req_line_method@0.0.0",
  "request_target_len@0.0.0",
  "skip_ows@0.0.0",
  "status_class@0.0.0",
  "status_code_parse@0.0.0",
  "status_line_code@0.0.0",
  "token_len@0.0.0",
  "version_parse@0.0.0",
];

const ARCHES = ["x86_64", "arm64", "wasm32"] as const;

test("stdlib http: all 25 routines validate, verify, and pass public cases on x86_64, arm64, and wasm32", () => {
  for (const name of HTTP_ROUTINES) {
    const bundleRoot = join(ROOT, "catalog", "http", name);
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
      if (arch === "wasm32" || arch === "arm64") {
        assert.ok(cases.executed > 0, `${name}/${arch}: no public cases executed`);
      } else {
        assert.ok(cases.executed > 0 || cases.skipped > 0, `${name}/${arch}: no public cases executed or skipped`);
      }
    }
  }
});

test("stdlib http: tampered code.hex fails closed on manifest digest validation", () => {
  const tmp = mkdtempSync(join(tmpdir(), "zl-stdlib-http-tamper-"));
  try {
    const dst = join(tmp, "req_line_end@0.0.0");
    cpSync(join(ROOT, "catalog", "http", "req_line_end@0.0.0"), dst, { recursive: true });
    const hexPath = join(dst, "x86_64", "code.hex");
    const orig = readFileSync(hexPath, "utf8");
    writeFileSync(hexPath, orig.replace("0000: 48 83 fe 0e", "0000: 90 90 90 90"));
    const val = validateBundleDir(join(dst, "x86_64"));
    assert.equal(val.ok, false, "tampered code.hex must fail validation");
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});
