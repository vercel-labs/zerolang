import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { parseHexInput } from "../src/verify/parse-hex.ts";
import { validateBundleDir } from "../src/catalog/validate.ts";

const ROOT = process.cwd();
const AREA_DIR = join(ROOT, "catalog", "midi");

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

const HARDENED_ROUTINES = [
  "vlq_encode",
  "vlq_decode",
  "smf_hdr_write",
  "smf_hdr_parse",
  "event_write",
  "event_parse",
] as const;

const WASM_HINTS = new Set<string>(["vlq_decode", "event_write", "event_parse"]);

test("Stdlib Area (midi-full-proofs): all 6 hardened MIDI bundles seal and validate", () => {
  for (const name of HARDENED_ROUTINES) {
    const res = validateBundleDir(join(AREA_DIR, `${name}@0.0.0`));
    assert.equal(res.ok, true, `midi/${name}: ${res.errors.join("; ")}`);
  }
});

test("Stdlib Area (midi-full-proofs): all 18 hardened 3-arch MIDI obligations prove live under CI rlimit when Z3 is available", (t) => {
  if (!hasZ3()) {
    if (process.env.ZERO_REQUIRE_Z3 === "1") {
      assert.fail("ZERO_REQUIRE_Z3=1 is set, but `z3` is not available on PATH");
    }
    t.skip("z3 not on PATH");
    return;
  }

  for (const name of HARDENED_ROUTINES) {
    for (const [arch, target] of [["x86_64", "linux-x86_64"], ["arm64", "linux-aarch64"]] as const) {
      const dir = join(AREA_DIR, `${name}@0.0.0`, arch);
      const out = runZero([
        "prove", "--target", target, "--dir", dir,
        "--solver", "z3", "--rlimit", "100000000", "--timeout-ms", "60000", "--json",
      ]);
      const receipt = JSON.parse(out) as { ok: boolean; verdict: string };
      assert.equal(receipt.ok, true, `midi/${name}/${arch} prove failed`);
      assert.equal(receipt.verdict, "PROVED", `midi/${name}/${arch} verdict=${receipt.verdict}`);
    }
  }

  const tmp = mkdtempSync(join(tmpdir(), "zl-midi-z3-"));
  try {
    for (const name of HARDENED_ROUTINES) {
      const dir = join(AREA_DIR, `${name}@0.0.0`);
      const wasmPath = join(tmp, `${name}.wasm`);
      const parsed = parseHexInput(readFileSync(join(dir, "wasm32", "code.hex"), "utf8"));
      if (!parsed.ok) assert.fail(`parseHexInput failed for midi/${name}/wasm32`);
      writeFileSync(wasmPath, Buffer.from(parsed.bytes));
      const args = [
        "prove", "--target", "wasm32", "--wasm", wasmPath, "--func", name,
        "--spec", join(dir, "wasm32", "spec.json"),
      ];
      if (WASM_HINTS.has(name)) {
        args.push("--hints", join(dir, "wasm32", "proof.json"));
      }
      args.push("--solver", "z3", "--rlimit", "100000000", "--timeout-ms", "60000", "--json");
      const out = runZero(args);
      const receipt = JSON.parse(out) as { ok: boolean; verdict: string };
      assert.equal(receipt.ok, true, `midi/${name}/wasm32 prove failed`);
      assert.equal(receipt.verdict, "PROVED", `midi/${name}/wasm32 verdict=${receipt.verdict}`);
    }
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});
