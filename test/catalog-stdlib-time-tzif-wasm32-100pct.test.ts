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
  "tzif_v2_offset",
  "tzif_lookup_utc_offset",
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

test("Stdlib Area (time-tzif-100pct-closure): final 2 catalog/time wasm32 TZif bundles seal and validate", () => {
  for (const name of TARGETS) {
    const dir = join(ROOT, "catalog", "time", `${name}@0.0.0`);
    const v = validateBundleDir(dir);
    assert.equal(v.ok, true, `time/${name} failed validateBundleDir: ${JSON.stringify(v.errors)}`);
    const manifest = JSON.parse(readFileSync(join(dir, "manifest.json"), "utf8")) as {
      arches: Record<string, { files: Record<string, string> }>;
    };
    const entry = manifest.arches.wasm32;
    assert.ok(entry !== undefined, `time/${name}/wasm32 missing manifest entry`);
    assert.ok("wasm32/spec.json" in entry.files, `time/${name}/wasm32 missing sealed spec.json`);
    assert.ok("wasm32/proof.json" in entry.files, `time/${name}/wasm32 missing sealed proof.json`);
  }
});

test("Stdlib Area (time-tzif-100pct-closure): final 2 catalog/time wasm32 TZif proofs pass live under CI rlimit when Z3 is available", { timeout: 180_000 }, (t) => {
  const requireZ3 = process.env.ZERO_REQUIRE_Z3 === "1";
  if (!hasZ3()) {
    if (requireZ3) assert.fail("ZERO_REQUIRE_Z3=1 but z3 is not available on PATH");
    t.skip("z3 not available on PATH");
    return;
  }
  const tmp = mkdtempSync(join(tmpdir(), "zl-tzif-w32-"));
  try {
    for (const name of TARGETS) {
      const dir = join(ROOT, "catalog", "time", `${name}@0.0.0`);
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
      assert.equal(receipt.ok, true, `time/${name}/wasm32 receipt.ok !== true`);
      assert.equal(receipt.verdict, "PROVED", `time/${name}/wasm32 verdict !== PROVED`);
    }
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});
