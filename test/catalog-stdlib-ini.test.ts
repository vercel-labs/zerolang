import assert from "node:assert/strict";
import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { validateBundleDir } from "../src/catalog/validate.ts";
import { verifyCatalogBundle } from "../src/catalog/verify.ts";

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");

const INI_ROUTINES = [
  "bool_parse",
  "dotenv_export_off",
  "inline_comment_off",
  "is_comment_or_blank",
  "key_valid",
  "kv_sep_off",
  "line_kind",
  "quoted_val_end",
  "section_end_off",
  "trim_lws_off",
  "trim_rws_len",
  "unescape_dquote",
] as const;

const ARCHES = ["x86_64", "arm64", "wasm32"] as const;

test("Area 18 INI catalog bundles validate, verify statically, and pass public cases across x86_64, arm64, and wasm32", () => {
  for (const routine of INI_ROUTINES) {
    const dir = join(ROOT, "catalog", "ini", `${routine}@0.0.0`);
    const v = validateBundleDir(dir);
    assert.equal(v.ok, true, `${routine} validateBundleDir failed: ${JSON.stringify(v.errors)}`);

    const manifest = JSON.parse(readFileSync(join(dir, "manifest.json"), "utf8")) as {
      arches: Record<string, { files: Record<string, string> }>;
    };
    for (const arch of ARCHES) {
      assert.ok(manifest.arches[arch], `${routine} missing ${arch} arch`);
      const archDir = join(dir, arch);
      const ver = verifyCatalogBundle(archDir, true);
      assert.equal(
        ver.ok,
        true,
        `${routine}/${arch} verifyCatalogBundle failed: ${ver.code ?? ""} ${ver.message ?? ""}`,
      );
      assert.ok(
        ver.cases !== undefined && ver.cases !== null,
        `${routine}/${arch} missing cases report`,
      );
      assert.equal(ver.cases.failed, 0, `${routine}/${arch} had failing cases`);
      const totalCases = ver.cases.executed + ver.cases.skipped;
      assert.ok(totalCases > 0, `${routine}/${arch} has 0 public cases`);
      if (arch === "wasm32") {
        assert.ok(ver.cases.executed > 0, `${routine}/wasm32 executed 0 cases`);
        assert.equal(ver.cases.skipped, 0, `${routine}/wasm32 had skipped cases`);
      }
    }
  }
});

test("Area 18 INI negative tamper check fails digest verification", () => {
  const tmp = mkdtempSync(join(tmpdir(), "zerolang-ini-tamper-"));
  try {
    const copy = join(tmp, "bool_parse@0.0.0");
    cpSync(join(ROOT, "catalog", "ini", "bool_parse@0.0.0"), copy, { recursive: true });
    const hexPath = join(copy, "x86_64", "code.hex");
    const orig = readFileSync(hexPath, "utf8");
    writeFileSync(hexPath, orig.replace("0000: 48 83 fe 01", "0000: 48 83 fe 02"));
    const v = validateBundleDir(copy);
    assert.equal(v.ok, false, "tampered code.hex must fail digest verification");
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});
