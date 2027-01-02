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
  { name: "pcg32", arch: "x86_64" as const },
  { name: "sample_disk", arch: "wasm32" as const },
  { name: "sample_hemi_cos", arch: "wasm32" as const },
];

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

test("Stdlib Area (rng-100pct-3arch-closure): final 3 prover-supported catalog/rng bundles seal and validate", () => {
  for (const { name, arch } of TARGETS) {
    const dir = join(ROOT, "catalog", "rng", `${name}@0.0.0`);
    const v = validateBundleDir(dir);
    assert.equal(v.ok, true, `rng/${name} failed validateBundleDir: ${JSON.stringify(v.errors)}`);
    const manifest = JSON.parse(readFileSync(join(dir, "manifest.json"), "utf8")) as {
      arches: Record<string, { files: Record<string, string> }>;
    };
    const entry = manifest.arches[arch];
    assert.ok(entry !== undefined, `rng/${name}/${arch} missing manifest entry`);
    assert.ok(`${arch}/spec.json` in entry.files, `rng/${name}/${arch} missing sealed spec.json`);
  }
});

test("Stdlib Area (rng-100pct-3arch-closure): final 3 prover-supported catalog/rng proofs pass live under CI rlimit when Z3 is available", { timeout: 180_000 }, (t) => {
  const requireZ3 = process.env.ZERO_REQUIRE_Z3 === "1";
  if (!hasZ3()) {
    if (requireZ3) assert.fail("ZERO_REQUIRE_Z3=1 but z3 is not available on PATH");
    t.skip("z3 not available on PATH");
    return;
  }
  const tmp = mkdtempSync(join(tmpdir(), "zl-rng-100-"));
  try {
    for (const { name, arch } of TARGETS) {
      const dir = join(ROOT, "catalog", "rng", `${name}@0.0.0`);
      let args: string[];
      if (arch === "wasm32") {
        const wp = join(tmp, `${name}.wasm`);
        writeFileSync(wp, hexToBytes(readFileSync(join(dir, "wasm32/code.hex"), "utf8")));
        args = [
          join(ROOT, "src/cli.ts"), "prove",
          "--target", "wasm32",
          "--wasm", wp,
          "--func", name,
          "--spec", join(dir, "wasm32/spec.json"),
          "--solver", "z3",
          "--rlimit", "100000000",
          "--timeout-ms", "60000",
          "--json",
        ];
      } else {
        const manifest = JSON.parse(readFileSync(join(dir, "manifest.json"), "utf8")) as {
          arches: Record<string, { contract: unknown }>;
        };
        const x64Entry = manifest.arches.x86_64;
        assert.ok(x64Entry !== undefined, `rng/${name}/x86_64 missing manifest entry`);
        const cp = join(tmp, `${name}.contract.json`);
        writeFileSync(cp, JSON.stringify(x64Entry.contract, null, 2));
        args = [
          join(ROOT, "src/cli.ts"), "prove",
          "--target", "linux-x86_64",
          "--hex", join(dir, "x86_64/code.hex"),
          "--contract", cp,
          "--spec", join(dir, "x86_64/spec.json"),
          "--solver", "z3",
          "--rlimit", "100000000",
          "--timeout-ms", "60000",
          "--json",
        ];
      }
      const out = execFileSync("node", args, { cwd: ROOT, encoding: "utf8", maxBuffer: 64 * 1024 * 1024 });
      const receipt = JSON.parse(out) as { ok?: boolean; verdict?: string };
      assert.equal(receipt.ok, true, `rng/${name}/${arch} receipt.ok !== true`);
      assert.equal(receipt.verdict, "PROVED", `rng/${name}/${arch} verdict !== PROVED`);
    }
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});
