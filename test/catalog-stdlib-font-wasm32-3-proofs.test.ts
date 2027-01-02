import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { validateBundleDir } from "../src/catalog/validate.ts";

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");

const TARGETS = [
  "fvar_table_parse",
  "glyf_contour_flatten",
  "cff_charstring_eval",
] as const;

function hasZ3(): boolean {
  try {
    execFileSync("z3", ["--version"], { stdio: "ignore" });
    return true;
  } catch {
    return false;
  }
}

function decodeHexToBytes(hexPath: string): Uint8Array {
  const bytes: number[] = [];
  for (const line of readFileSync(hexPath, "utf8").split("\n")) {
    const stripped = line.replace(/;.*$/, "").trim();
    const m = stripped.match(/^[0-9a-fA-F]+:\s*(.*)$/);
    if (!m || m[1] === undefined) continue;
    for (const tok of m[1].trim().split(/\s+/).filter(Boolean)) {
      bytes.push(parseInt(tok, 16));
    }
  }
  return Uint8Array.from(bytes);
}

test("Stdlib Area (font-wasm32-3-proofs): all 3 catalog/font wasm32 bundles seal and validate", () => {
  for (const name of TARGETS) {
    const dir = join(ROOT, "catalog", "font", `${name}@0.0.0`);
    const v = validateBundleDir(dir);
    assert.equal(v.ok, true, `font/${name} failed validateBundleDir: ${JSON.stringify(v.errors)}`);
    const manifest = JSON.parse(readFileSync(join(dir, "manifest.json"), "utf8")) as {
      arches: { wasm32: { files: Record<string, string> } };
    };
    assert.ok("wasm32/spec.json" in manifest.arches.wasm32.files, `font/${name}/wasm32 missing sealed spec.json`);
    assert.ok("wasm32/proof.json" in manifest.arches.wasm32.files, `font/${name}/wasm32 missing sealed proof.json`);
  }
});

test("Stdlib Area (font-wasm32-3-proofs): all 3 catalog/font wasm32 proofs pass live under CI rlimit when Z3 is available", { timeout: 240_000 }, (t) => {
  const requireZ3 = process.env.ZERO_REQUIRE_Z3 === "1";
  if (!hasZ3()) {
    if (requireZ3) assert.fail("ZERO_REQUIRE_Z3=1 but z3 is not available on PATH");
    t.skip("z3 not available on PATH");
    return;
  }
  const tmp = mkdtempSync(join(tmpdir(), "zl-font-3-"));
  try {
    const zeroBin = process.env.ZERO_BIN;
    const cmd = zeroBin && zeroBin.length > 0 ? resolve(ROOT, zeroBin) : process.execPath;
    for (const name of TARGETS) {
      const dir = join(ROOT, "catalog", "font", `${name}@0.0.0`);
      const wp = join(tmp, `${name}.wasm`);
      writeFileSync(wp, decodeHexToBytes(join(dir, "wasm32/code.hex")));
      const args = [
        "prove",
        "--target", "wasm32",
        "--wasm", wp,
        "--func", name,
        "--spec", join(dir, "wasm32/spec.json"),
        "--hints", join(dir, "wasm32/proof.json"),
        "--solver", "z3",
        "--rlimit", "100000000",
        "--timeout-ms", "60000",
        "--json",
      ];
      const argv = zeroBin && zeroBin.length > 0 ? args : [join(ROOT, "src/cli.ts"), ...args];
      const out = execFileSync(cmd, argv, { cwd: ROOT, encoding: "utf8", maxBuffer: 64 * 1024 * 1024 });
      const receipt = JSON.parse(out) as { ok?: boolean; verdict?: string };
      assert.equal(receipt.ok, true, `font/${name}/wasm32 receipt.ok !== true`);
      assert.equal(receipt.verdict, "PROVED", `font/${name}/wasm32 verdict !== PROVED`);
    }
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});
