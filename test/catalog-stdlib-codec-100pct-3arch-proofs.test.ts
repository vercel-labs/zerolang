import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { validateBundleDir } from "../src/catalog/validate.ts";

const ROOT = process.cwd();
const WB_WASM32 = [
  "ascii85_encode_block4",
  "b32_decode_block8",
  "b32_encode_block5",
  "b64_decode_block4",
  "b64_encode_block3",
  "b64url_decode_block4",
  "b64url_encode_block3",
  "hex_decode",
  "hex_encode",
  "hex_encode_upper",
  "leb128_decode_u64",
  "leb128_encode_u64",
  "sleb128_encode_i64",
] as const;

const SL_3ARCH = [
  "b32_decode_char",
  "b32_encode_char",
  "hex_nibble",
  "hex_nibble_decode",
  "hex_nibble_encode",
  "leb128_u32_len",
  "qp_encode_byte",
  "url_is_unreserved",
  "url_percent_encode_byte",
  "utf8_lead_len",
  "zigzag_decode_u32",
  "zigzag_decode_u64",
  "zigzag_encode_i32",
  "zigzag_encode_i64",
] as const;

const ZERO_BIN = process.env.ZERO_BIN;
function runZero(args: string[]): string {
  if (ZERO_BIN) {
    return execFileSync(ZERO_BIN, args, { cwd: ROOT, encoding: "utf8" });
  }
  return execFileSync("node", ["src/cli.ts", ...args], { cwd: ROOT, encoding: "utf8" });
}

function hasZ3(): boolean {
  try {
    execFileSync("z3", ["--version"], { stdio: "ignore" });
    return true;
  } catch {
    return false;
  }
}

function hexToBuf(txt: string): Buffer {
  const bytes: number[] = [];
  for (const raw of txt.split("\n")) {
    const line = raw.replace(/;.*$/, "").replace(/^[0-9a-fA-F]+:/, "").trim();
    if (!line) continue;
    for (const tok of line.split(/\s+/)) bytes.push(parseInt(tok, 16));
  }
  return Buffer.from(bytes);
}

test("Stdlib Area (codec-100pct-3arch-proofs): all 27 touched catalog/codec bundles seal and validate", () => {
  for (const name of [...WB_WASM32, ...SL_3ARCH]) {
    const dir = join(ROOT, "catalog", "codec", `${name}@0.0.0`);
    const res = validateBundleDir(dir);
    assert.equal(res.ok, true, `codec/${name}: ${res.errors.join("; ")}`);
  }
});

test("Stdlib Area (codec-100pct-3arch-proofs): all 13 hardened wasm32 + 42 3-arch straight-line codec obligations prove live under CI rlimit when Z3 is available", (t) => {
  if (!hasZ3()) {
    if (process.env.ZERO_REQUIRE_Z3 === "1") {
      assert.fail("ZERO_REQUIRE_Z3=1 is set, but `z3` is not available on PATH");
    }
    t.skip("z3 not on PATH");
    return;
  }

  const tmp = mkdtempSync(join(tmpdir(), "zl-codec-z3-"));
  try {
    for (const name of WB_WASM32) {
      const dir = join(ROOT, "catalog", "codec", `${name}@0.0.0`);
      const wasmPath = join(tmp, `${name}.wasm`);
      writeFileSync(wasmPath, hexToBuf(readFileSync(join(dir, "wasm32", "code.hex"), "utf8")));
      const out = runZero([
        "prove",
        "--target", "wasm32",
        "--wasm", wasmPath,
        "--func", name,
        "--spec", join(dir, "wasm32", "spec.json"),
        "--hints", join(dir, "wasm32", "proof.json"),
        "--solver", "z3",
        "--rlimit", "100000000",
        "--timeout-ms", "60000",
        "--json",
      ]);
      const receipt = JSON.parse(out) as { ok: boolean; verdict: string };
      assert.equal(receipt.ok, true, `codec/${name}/wasm32 prove failed`);
      assert.equal(receipt.verdict, "PROVED", `codec/${name}/wasm32 verdict=${receipt.verdict}`);
    }

    for (const name of SL_3ARCH) {
      const dir = join(ROOT, "catalog", "codec", `${name}@0.0.0`);
      const manifest = JSON.parse(readFileSync(join(dir, "manifest.json"), "utf8")) as {
        arches: Record<string, { contract: unknown }>;
      };
      for (const arch of ["x86_64", "arm64", "wasm32"] as const) {
        const sp = existsSync(join(dir, arch, "spec.json"))
          ? join(dir, arch, "spec.json")
          : join(dir, "spec.json");
        const hp = join(dir, arch, "proof.json");
        let args: string[];
        if (arch === "wasm32") {
          const wasmPath = join(tmp, `${name}.wasm`);
          writeFileSync(wasmPath, hexToBuf(readFileSync(join(dir, "wasm32", "code.hex"), "utf8")));
          args = [
            "prove", "--target", "wasm32", "--wasm", wasmPath, "--func", name,
            "--spec", sp, "--hints", hp,
            "--solver", "z3", "--rlimit", "100000000", "--timeout-ms", "60000", "--json",
          ];
        } else {
          const cp = join(tmp, `${name}_${arch}_contract.json`);
          const archEntry = manifest.arches[arch];
          assert.ok(archEntry, `missing manifest.arches.${arch} for codec/${name}`);
          writeFileSync(cp, JSON.stringify(archEntry.contract));
          const cliT = arch === "arm64" ? "linux-aarch64" : "linux-x86_64";
          args = [
            "prove", "--target", cliT, "--hex", join(dir, arch, "code.hex"),
            "--contract", cp, "--spec", sp, "--hints", hp,
            "--solver", "z3", "--rlimit", "100000000", "--timeout-ms", "60000", "--json",
          ];
        }
        const out = runZero(args);
        const receipt = JSON.parse(out) as { ok: boolean; verdict: string };
        assert.equal(receipt.ok, true, `codec/${name}/${arch} prove failed`);
        assert.equal(receipt.verdict, "PROVED", `codec/${name}/${arch} verdict=${receipt.verdict}`);
      }
    }
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});
