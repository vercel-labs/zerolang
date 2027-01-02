import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { validateBundleDir } from "../src/catalog/validate.ts";

const BUNDLES = [
  "rgb8_to_yuv444",
  "yuv444_to_rgb8",
  "yuv422_to_rgb8",
  "vp8_hadamard_satd",
  "vp8_ftx_4x4_wht_quant",
  "av1_tx_4x4_16x16_add",
  "vp8_frame_hdr_parse",
  "vp8_mc_sixtap_luma_chroma",
] as const;

function zeroCmd(): { cmd: string; prefix: string[] } {
  const bin = process.env.ZERO_BIN;
  if (bin && bin.length > 0) return { cmd: bin, prefix: [] };
  return { cmd: process.execPath, prefix: ["src/cli.ts"] };
}

function hasZ3(): boolean {
  try {
    execFileSync("z3", ["--version"], { stdio: "ignore" });
    return true;
  } catch {
    return false;
  }
}

function parseCodeHex(hexPath: string): Uint8Array {
  const raw: number[] = [];
  for (const line of readFileSync(hexPath, "utf8").split("\n")) {
    const stripped = line.replace(/;.*$/, "").trim();
    const m = stripped.match(/^[0-9a-fA-F]+:\s*(.*)$/);
    if (m && m[1]) {
      for (const tok of m[1].trim().split(/\s+/).filter(Boolean)) {
        raw.push(parseInt(tok, 16));
      }
    }
  }
  return Uint8Array.from(raw);
}

test("Stdlib Area (video-wasm32-pure-int-8-proofs): all 8 catalog/video wasm32 bundles seal and validate", () => {
  for (const name of BUNDLES) {
    const dir = `catalog/video/${name}@0.0.0`;
    const r = validateBundleDir(dir);
    assert.equal(r.ok, true, `${dir} failed validation: ${JSON.stringify(r.errors)}`);
  }
});

test("Stdlib Area (video-wasm32-pure-int-8-proofs): all 8 catalog/video wasm32 proofs pass live under CI rlimit when Z3 is available", (t) => {
  if (!hasZ3()) {
    if (process.env.ZERO_REQUIRE_Z3 === "1") {
      assert.fail("ZERO_REQUIRE_Z3=1 set but z3 is not available on PATH");
    }
    t.skip("z3 not available on PATH");
    return;
  }
  const { cmd, prefix } = zeroCmd();
  const tmp = mkdtempSync(join(tmpdir(), "zl-video-8-"));
  try {
    for (const name of BUNDLES) {
      const dir = `catalog/video/${name}@0.0.0`;
      const wasmPath = join(tmp, `${name}.wasm`);
      writeFileSync(wasmPath, parseCodeHex(join(dir, "wasm32/code.hex")));
      const out = execFileSync(
        cmd,
        [
          ...prefix,
          "prove",
          "--target",
          "wasm32",
          "--wasm",
          wasmPath,
          "--func",
          name,
          "--spec",
          join(dir, "wasm32/spec.json"),
          "--hints",
          join(dir, "wasm32/proof.json"),
          "--solver",
          "z3",
          "--rlimit",
          "100000000",
          "--timeout-ms",
          "60000",
          "--no-cache",
          "--json",
        ],
        { encoding: "utf8", maxBuffer: 64 * 1024 * 1024 },
      );
      const receipt = JSON.parse(out) as { ok: boolean; verdict: string };
      assert.equal(receipt.ok, true, `${name} failed live Z3 proof: ${receipt.verdict}`);
      assert.equal(receipt.verdict, "PROVED", `${name} verdict=${receipt.verdict}`);
    }
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});
