import assert from "node:assert/strict";
import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { validateBundleDir } from "../src/catalog/validate.ts";
import { verifyCatalogBundle } from "../src/catalog/verify.ts";

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");

const DIFF_ROUTINES = [
  "classify_line",
  "file_header_path_end",
  "hunk_header_end_off",
  "hunk_new_start",
  "hunk_old_count",
  "hunk_old_start",
  "is_binary_notice",
  "is_file_mode_line",
  "is_git_header",
  "is_index_header",
  "is_rename_or_copy",
  "strip_path_prefix_off",
] as const;

const ARCHES = ["x86_64", "arm64", "wasm32"] as const;

test("Unified Diff & Patch catalog bundles validate, verify statically, and pass public cases across x86_64, arm64, and wasm32", () => {
  for (const routine of DIFF_ROUTINES) {
    const dir = join(ROOT, "catalog", "diff", `${routine}@0.0.0`);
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

test("Unified Diff negative tamper check fails digest verification", () => {
  const tmp = mkdtempSync(join(tmpdir(), "zerolang-diff-tamper-"));
  try {
    const copy = join(tmp, "strip_path_prefix_off@0.0.0");
    cpSync(join(ROOT, "catalog", "diff", "strip_path_prefix_off@0.0.0"), copy, {
      recursive: true,
    });
    const hexPath = join(copy, "x86_64", "code.hex");
    const orig = readFileSync(hexPath, "utf8");
    writeFileSync(hexPath, orig.replace("0018: 3c 2f", "0018: 3c 2e"));
    const v = validateBundleDir(copy);
    assert.equal(v.ok, false, "tampered code.hex must fail digest verification");
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});
