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
  { name: "ambisonics_foa_encode_f32", hasHints: true },
  { name: "biquad_coeffs_eq_f32", hasHints: false },
  { name: "biquad_filter_mono_f32", hasHints: true },
  { name: "clip_detect_count_f32", hasHints: true },
  { name: "comp_limiter_f32", hasHints: true },
  { name: "distance_atten_rolloff_f32", hasHints: true },
  { name: "fft_mag_phase_f32", hasHints: true },
  { name: "noise_white_pink_f32", hasHints: true },
  { name: "pan_stereo_law_f32", hasHints: true },
  { name: "phaser_4stage_f32", hasHints: true },
  { name: "pvoc_phase_advance_f32", hasHints: true },
  { name: "pvoc_resynth_bin_f32", hasHints: true },
  { name: "reverb_fdn4_mix_f32", hasHints: true },
  { name: "sidechain_duck_f32", hasHints: true },
  { name: "spectral_noise_gate_f32", hasHints: true },
  { name: "stereo_ms_width_f32", hasHints: true },
  { name: "waveshape_overdrive_f32", hasHints: true },
  { name: "window_hann_f32", hasHints: true },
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

test("Stdlib Area (audio-wb-zero-safety-proofs): all 18 catalog/audio wasm32 write-blind burn-downs seal and validate", () => {
  for (const { name, hasHints } of TARGETS) {
    const dir = join(ROOT, "catalog", "audio", `${name}@0.0.0`);
    const v = validateBundleDir(dir);
    assert.equal(v.ok, true, `audio/${name} failed validateBundleDir: ${JSON.stringify(v.errors)}`);
    const manifest = JSON.parse(readFileSync(join(dir, "manifest.json"), "utf8")) as {
      arches: Record<string, { files: Record<string, string> }>;
    };
    const entry = manifest.arches.wasm32;
    assert.ok(entry !== undefined, `audio/${name}/wasm32 missing manifest entry`);
    assert.ok("wasm32/spec.json" in entry.files, `audio/${name}/wasm32 missing sealed spec.json`);
    if (hasHints) assert.ok("wasm32/proof.json" in entry.files, `audio/${name}/wasm32 missing sealed proof.json`);
  }
});

test("Stdlib Area (audio-wb-zero-safety-proofs): all 18 catalog/audio wasm32 proofs pass live under CI rlimit when Z3 is available", { timeout: 360_000 }, (t) => {
  const requireZ3 = process.env.ZERO_REQUIRE_Z3 === "1";
  if (!hasZ3()) {
    if (requireZ3) assert.fail("ZERO_REQUIRE_Z3=1 but z3 is not available on PATH");
    t.skip("z3 not available on PATH");
    return;
  }
  const tmp = mkdtempSync(join(tmpdir(), "zl-audio-wb-"));
  try {
    for (const { name, hasHints } of TARGETS) {
      const dir = join(ROOT, "catalog", "audio", `${name}@0.0.0`);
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
          ...(hasHints ? ["--hints", join(dir, "wasm32/proof.json")] : []),
          "--solver", "z3",
          "--rlimit", "100000000",
          "--timeout-ms", "60000",
          "--json",
        ],
        { cwd: ROOT, encoding: "utf8", maxBuffer: 64 * 1024 * 1024 },
      );
      const receipt = JSON.parse(out) as { ok?: boolean; verdict?: string };
      assert.equal(receipt.ok, true, `audio/${name}/wasm32 receipt.ok !== true`);
      assert.equal(receipt.verdict, "PROVED", `audio/${name}/wasm32 verdict !== PROVED`);
    }
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});
