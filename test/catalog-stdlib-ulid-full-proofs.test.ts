import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { validateBundleDir } from "../src/catalog/validate.ts";

const ROOT = process.cwd();
const ALL_BUNDLES = [
  "canonicalize_str",
  "fmt_str",
  "is_valid_str",
  "parse_str",
] as const;

const WASM_OBLIGATIONS = [
  "canonicalize_str",
  "fmt_str",
  "is_valid_str",
  "parse_str",
] as const;

const NATIVE_OBLIGATIONS: readonly [string, "x86_64" | "arm64", string, string][] = [
  ["canonicalize_str", "x86_64", "linux-x86_64", "spec.json"],
  ["canonicalize_str", "arm64", "linux-aarch64", "spec.json"],
  ["fmt_str", "arm64", "linux-aarch64", "arm64/spec.json"],
  ["parse_str", "arm64", "linux-aarch64", "arm64/spec.json"],
];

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

test("Stdlib Area (ulid-full-proofs): all 4 hardened catalog/ulid bundles seal and validate", () => {
  for (const name of ALL_BUNDLES) {
    const dir = join(ROOT, "catalog", "ulid", `${name}@0.0.0`);
    const res = validateBundleDir(dir);
    assert.equal(res.ok, true, `ulid/${name}: ${res.errors.join("; ")}`);
  }
});

test("Stdlib Area (ulid-full-proofs): all 8 upgraded catalog/ulid/ obligations prove live under CI rlimit when Z3 is available", (t) => {
  if (!hasZ3()) {
    if (process.env.ZERO_REQUIRE_Z3 === "1") {
      assert.fail("ZERO_REQUIRE_Z3=1 is set, but `z3` is not available on PATH");
    }
    t.skip("z3 not on PATH");
    return;
  }

  const tmp = mkdtempSync(join(tmpdir(), "zl-ulid-z3-"));
  try {
    for (const name of WASM_OBLIGATIONS) {
      const dir = join(ROOT, "catalog", "ulid", `${name}@0.0.0`);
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
        "--json",
      ]);
      const receipt = JSON.parse(out) as { ok: boolean; verdict: string };
      assert.equal(receipt.ok, true, `ulid/${name}/wasm32 prove failed`);
      assert.equal(receipt.verdict, "PROVED", `ulid/${name}/wasm32 verdict=${receipt.verdict}`);
    }

    for (const [name, arch, target, specRel] of NATIVE_OBLIGATIONS) {
      const dir = join(ROOT, "catalog", "ulid", `${name}@0.0.0`);
      const manifest = JSON.parse(readFileSync(join(dir, "manifest.json"), "utf8")) as {
        arches: Record<string, { contract: unknown }>;
      };
      const cPath = join(tmp, `${name}_${arch}.contract.json`);
      writeFileSync(cPath, JSON.stringify(manifest.arches[arch]?.contract ?? {}, null, 2));
      const out = runZero([
        "prove",
        "--target", target,
        "--hex", join(dir, arch, "code.hex"),
        "--contract", cPath,
        "--spec", join(dir, specRel),
        "--hints", join(dir, arch, "proof.json"),
        "--solver", "z3",
        "--rlimit", "100000000",
        "--json",
      ]);
      const receipt = JSON.parse(out) as { ok: boolean; verdict: string };
      assert.equal(receipt.ok, true, `ulid/${name}/${arch} prove failed`);
      assert.equal(receipt.verdict, "PROVED", `ulid/${name}/${arch} verdict=${receipt.verdict}`);
    }
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});
