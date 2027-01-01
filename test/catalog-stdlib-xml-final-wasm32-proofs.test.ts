import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { validateBundleDir } from "../src/catalog/validate.ts";

const ROOT = process.cwd();
const ROUTINES = [
  "attr_count",
  "attr_val_end",
  "cdata_end_off",
  "comment_end_off",
  "decode_entity",
  "entity_ref_len",
  "escaped_len",
  "ns_split_qname",
  "pi_end_off",
  "tag_end_off",
  "tag_name_len",
  "text_end_off",
  "unescape_text",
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

test("Stdlib Area (xml-final-wasm32-proofs): all 13 hardened catalog/xml bundles seal and validate", () => {
  for (const name of ROUTINES) {
    const dir = join(ROOT, "catalog", "xml", `${name}@0.0.0`);
    const res = validateBundleDir(dir);
    assert.equal(res.ok, true, `xml/${name}: ${res.errors.join("; ")}`);
  }
});

test("Stdlib Area (xml-final-wasm32-proofs): all 13 remaining catalog/xml/ wasm32 obligations prove live under CI rlimit when Z3 is available", (t) => {
  if (!hasZ3()) {
    if (process.env.ZERO_REQUIRE_Z3 === "1") {
      assert.fail("ZERO_REQUIRE_Z3=1 is set, but `z3` is not available on PATH");
    }
    t.skip("z3 not on PATH");
    return;
  }

  const tmp = mkdtempSync(join(tmpdir(), "zl-xml-z3-"));
  try {
    for (const name of ROUTINES) {
      const dir = join(ROOT, "catalog", "xml", `${name}@0.0.0`);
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
      assert.equal(receipt.ok, true, `xml/${name}/wasm32 prove failed`);
      assert.equal(receipt.verdict, "PROVED", `xml/${name}/wasm32 verdict=${receipt.verdict}`);
    }
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});
