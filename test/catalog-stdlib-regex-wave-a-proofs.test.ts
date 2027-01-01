import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { validateBundleDir } from "../src/catalog/validate.ts";

const ROOT = process.cwd();
const OBLIGATIONS = [
  { name: "cclass_compile", arch: "wasm32" },
  { name: "myers_peq_init", arch: "wasm32" },
  { name: "myers_search_dist", arch: "x86_64" },
  { name: "nfa_epsilon_close", arch: "x86_64" },
  { name: "nfa_step", arch: "x86_64" },
  { name: "quantifier_bounds", arch: "wasm32" },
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

test("Stdlib Area (regex-wave-a-proofs): all 6 touched catalog/regex bundles seal and validate", () => {
  for (const { name } of OBLIGATIONS) {
    const dir = join(ROOT, "catalog", "regex", `${name}@0.0.0`);
    const res = validateBundleDir(dir);
    assert.equal(res.ok, true, `regex/${name}: ${res.errors.join("; ")}`);
  }
});

test("Stdlib Area (regex-wave-a-proofs): all 4 new + 2 hardened catalog/regex obligations prove live under CI rlimit when Z3 is available", (t) => {
  if (!hasZ3()) {
    if (process.env.ZERO_REQUIRE_Z3 === "1") {
      assert.fail("ZERO_REQUIRE_Z3=1 is set, but `z3` is not available on PATH");
    }
    t.skip("z3 not on PATH");
    return;
  }

  const tmp = mkdtempSync(join(tmpdir(), "zl-regex-wa-"));
  try {
    for (const { name, arch } of OBLIGATIONS) {
      const dir = join(ROOT, "catalog", "regex", `${name}@0.0.0`);
      const sp = join(dir, arch, "spec.json");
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
        const manifest = JSON.parse(readFileSync(join(dir, "manifest.json"), "utf8")) as {
          arches: Record<string, { contract: unknown }>;
        };
        const archEntry = manifest.arches[arch];
        assert.ok(archEntry, `missing manifest.arches.${arch} for regex/${name}`);
        const cp = join(tmp, `${name}_${arch}_contract.json`);
        writeFileSync(cp, JSON.stringify(archEntry.contract));
        args = [
          "prove", "--target", "linux-x86_64", "--hex", join(dir, arch, "code.hex"),
          "--contract", cp, "--spec", sp, "--hints", hp,
          "--solver", "z3", "--rlimit", "100000000", "--timeout-ms", "60000", "--json",
        ];
      }
      const out = runZero(args);
      const receipt = JSON.parse(out) as { ok: boolean; verdict: string };
      assert.equal(receipt.ok, true, `regex/${name}/${arch} prove failed`);
      assert.equal(receipt.verdict, "PROVED", `regex/${name}/${arch} verdict=${receipt.verdict}`);
    }
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});
