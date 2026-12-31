import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { validateBundleDir } from "../src/catalog/validate.ts";

const ROOT = process.cwd();
const AREA_DIR = join(ROOT, "catalog", "tar");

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

const HARDENED_ROUTINES = ["header_checksum", "octal_parse"] as const;

test("Stdlib Area (tar-full-proofs): both hardened POSIX ustar TAR bundles seal and validate", () => {
  for (const name of HARDENED_ROUTINES) {
    const res = validateBundleDir(join(AREA_DIR, `${name}@0.0.0`));
    assert.equal(res.ok, true, `tar/${name}: ${res.errors.join("; ")}`);
  }
});

test("Stdlib Area (tar-full-proofs): both final catalog/tar/ wasm32 obligations prove live under CI rlimit when Z3 is available", (t) => {
  if (!hasZ3()) {
    if (process.env.ZERO_REQUIRE_Z3 === "1") {
      assert.fail("ZERO_REQUIRE_Z3=1 is set, but `z3` is not available on PATH");
    }
    t.skip("z3 not on PATH");
    return;
  }

  const tmp = mkdtempSync(join(tmpdir(), "zl-tar-z3-"));
  try {
    for (const name of HARDENED_ROUTINES) {
      const dir = join(AREA_DIR, `${name}@0.0.0`, "wasm32");
      const wasmPath = join(tmp, `${name}.wasm`);
      writeFileSync(wasmPath, hexToBuf(readFileSync(join(dir, "code.hex"), "utf8")));
      const out = runZero([
        "prove",
        "--target", "wasm32",
        "--wasm", wasmPath,
        "--func", name,
        "--spec", join(dir, "spec.json"),
        "--hints", join(dir, "proof.json"),
        "--solver", "z3",
        "--rlimit", "100000000",
        "--json",
      ]);
      const receipt = JSON.parse(out) as { ok: boolean; verdict: string };
      assert.equal(receipt.ok, true, `tar/${name}/wasm32 prove failed`);
      assert.equal(receipt.verdict, "PROVED", `tar/${name}/wasm32 verdict=${receipt.verdict}`);
    }
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});
