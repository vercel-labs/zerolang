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
  "bgra32_to_rgba32",
  "blur_gaussian_1d_u8",
  "chromatic_aberration_rgb8",
  "film_grain_rgb8",
  "glitch_scanline_rgb8",
  "glow_bloom_rgb8",
  "halation_rgb8",
  "jpeg_dequant_i16",
  "rgb8_to_rgba8",
  "rgba8_to_rgb8",
  "unsharp_mask_u8",
  "upscale_bicubic_1d_u8",
  "vignette_rgb8",
] as const;

function hasZ3(): boolean {
  try {
    execFileSync("z3", ["--version"], { stdio: "ignore" });
    return true;
  } catch {
    return false;
  }
}

function hexToBytes(text: string): Uint8Array {
  const bytes: number[] = [];
  for (const raw of text.split("\n")) {
    const line = raw.replace(/;.*$/, "").replace(/^[0-9a-fA-F]+:/, "").trim();
    if (!line) continue;
    for (const tok of line.split(/\s+/)) bytes.push(parseInt(tok, 16));
  }
  return Uint8Array.from(bytes);
}

test("Stdlib Area (img-wb-zero-safety-proofs): all 13 catalog/img wasm32 write-blind burn-downs seal and validate", () => {
  for (const name of TARGETS) {
    const dir = join(ROOT, "catalog", "img", `${name}@0.0.0`);
    const v = validateBundleDir(dir);
    assert.equal(v.ok, true, `img/${name} failed validateBundleDir: ${JSON.stringify(v.errors)}`);
    const manifest = JSON.parse(readFileSync(join(dir, "manifest.json"), "utf8")) as {
      arches: Record<string, { files: Record<string, string> }>;
    };
    const entry = manifest.arches.wasm32;
    assert.ok(entry !== undefined, `img/${name}/wasm32 missing manifest entry`);
    assert.ok("wasm32/spec.json" in entry.files, `img/${name}/wasm32 missing sealed spec.json`);
    assert.ok("wasm32/proof.json" in entry.files, `img/${name}/wasm32 missing sealed proof.json`);
  }
});

test("Stdlib Area (img-wb-zero-safety-proofs): all 13 catalog/img wasm32 proofs pass live under CI rlimit when Z3 is available", { timeout: 300_000 }, (t) => {
  const requireZ3 = process.env.ZERO_REQUIRE_Z3 === "1";
  if (!hasZ3()) {
    if (requireZ3) assert.fail("ZERO_REQUIRE_Z3=1 but z3 is not available on PATH");
    t.skip("z3 not available on PATH");
    return;
  }
  const tmp = mkdtempSync(join(tmpdir(), "zl-img-wb-"));
  try {
    for (const name of TARGETS) {
      const dir = join(ROOT, "catalog", "img", `${name}@0.0.0`);
      const wp = join(tmp, `${name}.wasm`);
      writeFileSync(wp, hexToBytes(readFileSync(join(dir, "wasm32/code.hex"), "utf8")));
      const out = execFileSync(
        "node",
        [
          join(ROOT, "src/cli.ts"), "prove",
          "--target", "wasm32",
          "--wasm", wp,
          "--func", name,
          "--spec", join(dir, "wasm32/spec.json"),
          "--hints", join(dir, "wasm32/proof.json"),
          "--solver", "z3",
          "--rlimit", "100000000",
          "--timeout-ms", "60000",
          "--json",
        ],
        { cwd: ROOT, encoding: "utf8", maxBuffer: 64 * 1024 * 1024 },
      );
      const receipt = JSON.parse(out) as { ok?: boolean; verdict?: string };
      assert.equal(receipt.ok, true, `img/${name}/wasm32 receipt.ok !== true`);
      assert.equal(receipt.verdict, "PROVED", `img/${name}/wasm32 verdict !== PROVED`);
    }
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});
