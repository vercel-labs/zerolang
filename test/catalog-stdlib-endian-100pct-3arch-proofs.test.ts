import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { existsSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { validateBundleDir } from "../src/catalog/validate.ts";

const ROOT = process.cwd();
const LIVE_SAMPLE = [
  "bswap_u16",
  "bswap_u32",
  "bswap_u64",
  "read_u64_be",
  "write_u64_be",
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

test("Stdlib Area (endian-100pct-3arch-proofs): all 29 catalog/endian bundles seal, carry 3-arch proof hints, and validate", () => {
  const endianDir = join(ROOT, "catalog", "endian");
  const routines = readdirSync(endianDir).filter((n) => statSync(join(endianDir, n)).isDirectory()).sort();
  assert.equal(routines.length, 29);
  for (const rname of routines) {
    const dir = join(endianDir, rname);
    for (const arch of ["x86_64", "arm64", "wasm32"] as const) {
      assert.equal(existsSync(join(dir, arch, "proof.json")), true, `missing ${rname}/${arch}/proof.json`);
    }
    const res = validateBundleDir(dir);
    assert.equal(res.ok, true, `endian/${rname}: ${res.errors.join("; ")}`);
  }
});

test("Stdlib Area (endian-100pct-3arch-proofs): representative 3-arch catalog/endian obligations prove live under CI rlimit when Z3 is available", (t) => {
  if (!hasZ3()) {
    if (process.env.ZERO_REQUIRE_Z3 === "1") {
      assert.fail("ZERO_REQUIRE_Z3=1 is set, but `z3` is not available on PATH");
    }
    t.skip("z3 not on PATH");
    return;
  }

  const tmp = mkdtempSync(join(tmpdir(), "zl-endian-z3-"));
  try {
    for (const name of LIVE_SAMPLE) {
      const dir = join(ROOT, "catalog", "endian", `${name}@0.0.0`);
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
          assert.ok(archEntry, `missing manifest.arches.${arch} for endian/${name}`);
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
        assert.equal(receipt.ok, true, `endian/${name}/${arch} prove failed`);
        assert.equal(receipt.verdict, "PROVED", `endian/${name}/${arch} verdict=${receipt.verdict}`);
      }
    }
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});
