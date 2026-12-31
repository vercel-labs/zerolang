import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { validateBundleDir } from "../src/catalog/validate.ts";

const ROOT = process.cwd();
const AREA_DIR = join(ROOT, "catalog", "sort");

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

const HARDENED_ROUTINES = [
  "lower_bound_u32",
  "upper_bound_u32",
  "lower_bound_u64",
  "upper_bound_u64",
  "bsearch_u8",
  "reverse_u8",
] as const;

const LIVE_Z3_OBLIGATIONS: Array<{ name: string; arch: "x86_64" | "arm64" | "wasm32" }> = [
  { name: "lower_bound_u32", arch: "x86_64" },
  { name: "lower_bound_u32", arch: "arm64" },
  { name: "lower_bound_u32", arch: "wasm32" },
  { name: "upper_bound_u32", arch: "x86_64" },
  { name: "upper_bound_u32", arch: "arm64" },
  { name: "upper_bound_u32", arch: "wasm32" },
  { name: "lower_bound_u64", arch: "x86_64" },
  { name: "lower_bound_u64", arch: "arm64" },
  { name: "lower_bound_u64", arch: "wasm32" },
  { name: "upper_bound_u64", arch: "x86_64" },
  { name: "upper_bound_u64", arch: "arm64" },
  { name: "upper_bound_u64", arch: "wasm32" },
  { name: "bsearch_u8", arch: "arm64" },
  { name: "reverse_u8", arch: "x86_64" },
];

test("Stdlib Area (sort-full-proofs): all 6 hardened sorting/search bundles seal and validate", () => {
  for (const name of HARDENED_ROUTINES) {
    const res = validateBundleDir(join(AREA_DIR, `${name}@0.0.0`));
    assert.equal(res.ok, true, `sort/${name}: ${res.errors.join("; ")}`);
  }
});

test("Stdlib Area (sort-full-proofs): hardened specs pass spec-eval on empty, duplicate, boundary, and reverse cases", () => {
  const tmp = mkdtempSync(join(tmpdir(), "zl-sort-se-"));
  try {
    const u32s = (xs: number[]) => {
      const b = Buffer.alloc(xs.length * 4);
      xs.forEach((x, i) => b.writeUInt32LE(x >>> 0, i * 4));
      return b.toString("hex");
    };
    const u64s = (xs: bigint[]) => {
      const b = Buffer.alloc(xs.length * 8);
      xs.forEach((x, i) => b.writeBigUInt64LE(x, i * 8));
      return b.toString("hex");
    };
    const evalRoutine = (
      name: string,
      arch: "x86_64" | "arm64",
      specRel: string,
      cases: Array<{ id: string; inputs: Record<string, unknown>; expected: Record<string, unknown> }>,
    ) => {
      const dir = join(AREA_DIR, `${name}@0.0.0`);
      const m = JSON.parse(readFileSync(join(dir, "manifest.json"), "utf8")) as {
        arches: Record<string, { contract: unknown }>;
      };
      const cPath = join(tmp, `${name}-${arch}-c.json`);
      const casesPath = join(tmp, `${name}-${arch}-cases.json`);
      const archEntry = m.arches[arch];
      assert.ok(archEntry, `missing arch ${arch} in sort/${name}`);
      writeFileSync(cPath, JSON.stringify(archEntry.contract));
      writeFileSync(casesPath, JSON.stringify({ cases }));
      const target = arch === "x86_64" ? "linux-x86_64" : "linux-aarch64";
      const out = runZero([
        "spec-eval",
        "--spec", join(dir, specRel),
        "--contract", cPath,
        "--target", target,
        "--cases", casesPath,
        "--json",
      ]);
      const res = JSON.parse(out) as { ok: boolean; passed: number; total: number };
      assert.equal(res.ok, true, `sort/${name}/${arch} spec-eval failed`);
      assert.equal(res.passed, res.total);
    };

    const arr32 = u32s([10, 20, 20, 40]);
    evalRoutine("lower_bound_u32", "x86_64", "spec.json", [
      { id: "empty", inputs: { ptr_hex: "", count: 0, target: 20 }, expected: { index: 0 } },
      { id: "below", inputs: { ptr_hex: arr32, count: 4, target: 5 }, expected: { index: 0 } },
      { id: "dup", inputs: { ptr_hex: arr32, count: 4, target: 20 }, expected: { index: 1 } },
      { id: "above", inputs: { ptr_hex: arr32, count: 4, target: 99 }, expected: { index: 4 } },
    ]);
    evalRoutine("upper_bound_u32", "x86_64", "spec.json", [
      { id: "empty", inputs: { ptr_hex: "", count: 0, target: 20 }, expected: { index: 0 } },
      { id: "below", inputs: { ptr_hex: arr32, count: 4, target: 5 }, expected: { index: 0 } },
      { id: "dup", inputs: { ptr_hex: arr32, count: 4, target: 20 }, expected: { index: 3 } },
      { id: "above", inputs: { ptr_hex: arr32, count: 4, target: 99 }, expected: { index: 4 } },
    ]);

    const arr64 = u64s([10n, 20n, 20n, 40n]);
    evalRoutine("lower_bound_u64", "x86_64", "spec.json", [
      { id: "empty", inputs: { arr_hex: "", count: 0, target: 20 }, expected: { index: 0 } },
      { id: "dup", inputs: { arr_hex: arr64, count: 4, target: 20 }, expected: { index: 1 } },
      { id: "above", inputs: { arr_hex: arr64, count: 4, target: 41 }, expected: { index: 4 } },
    ]);
    evalRoutine("upper_bound_u64", "x86_64", "spec.json", [
      { id: "empty", inputs: { arr_hex: "", len: 0, key: 20 }, expected: { index: 0 } },
      { id: "dup", inputs: { arr_hex: arr64, len: 4, key: 20 }, expected: { index: 3 } },
      { id: "above", inputs: { arr_hex: arr64, len: 4, key: 41 }, expected: { index: 4 } },
    ]);
    evalRoutine("bsearch_u8", "arm64", "arm64/spec.json", [
      { id: "empty", inputs: { buf_hex: "", len: 0, target: 5 }, expected: { index: "18446744073709551615" } },
      { id: "hit", inputs: { buf_hex: "010509", len: 3, target: 5 }, expected: { index: 1 } },
      { id: "miss", inputs: { buf_hex: "010509", len: 3, target: 6 }, expected: { index: "18446744073709551615" } },
    ]);
    evalRoutine("reverse_u8", "x86_64", "x86_64/spec.json", [
      { id: "empty", inputs: { buf_hex: "", len: 0 }, expected: { len_out: 0, buf_post_hex: "" } },
      { id: "odd", inputs: { buf_hex: "0102030405", len: 5 }, expected: { len_out: 5, buf_post_hex: "0504030201" } },
      { id: "even", inputs: { buf_hex: "0a0b0c0d", len: 4 }, expected: { len_out: 4, buf_post_hex: "0d0c0b0a" } },
    ]);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("Stdlib Area (sort-full-proofs): all 14 hardened sorting/search obligations prove live under CI rlimit when Z3 is available", (t) => {
  if (!hasZ3()) {
    if (process.env.ZERO_REQUIRE_Z3 === "1") {
      assert.fail("ZERO_REQUIRE_Z3=1 is set, but `z3` is not available on PATH");
    }
    t.skip("z3 not on PATH");
    return;
  }

  const tmp = mkdtempSync(join(tmpdir(), "zl-sort-z3-"));
  try {
    for (const ob of LIVE_Z3_OBLIGATIONS) {
      const dir = join(AREA_DIR, `${ob.name}@0.0.0`, ob.arch);
      let out: string;
      if (ob.arch === "wasm32") {
        const wasmPath = join(tmp, `${ob.name}.wasm`);
        writeFileSync(wasmPath, hexToBuf(readFileSync(join(dir, "code.hex"), "utf8")));
        out = runZero([
          "prove",
          "--target", "wasm32",
          "--wasm", wasmPath,
          "--func", ob.name,
          "--spec", join(dir, "spec.json"),
          "--hints", join(dir, "proof.json"),
          "--solver", "z3",
          "--rlimit", "100000000",
          "--json",
        ]);
      } else {
        const target = ob.arch === "x86_64" ? "linux-x86_64" : "linux-aarch64";
        out = runZero(["prove", "--target", target, "--dir", dir, "--solver", "z3", "--rlimit", "100000000", "--json"]);
      }
      const receipt = JSON.parse(out) as { ok: boolean; verdict: string };
      assert.equal(receipt.ok, true, `sort/${ob.name}/${ob.arch} prove failed`);
      assert.equal(receipt.verdict, "PROVED", `sort/${ob.name}/${ob.arch} verdict=${receipt.verdict}`);
    }
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});
