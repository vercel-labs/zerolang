import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { validateBundleDir } from "../src/catalog/validate.ts";

const ROOT = process.cwd();
const AREA_DIR = join(ROOT, "catalog", "ini");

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
  "inline_comment_off",
  "quoted_val_end",
  "line_kind",
  "dotenv_export_off",
] as const;

test("Stdlib Area (ini-full-proofs): all 4 hardened INI bundles seal and validate", () => {
  for (const name of HARDENED_ROUTINES) {
    const res = validateBundleDir(join(AREA_DIR, `${name}@0.0.0`));
    assert.equal(res.ok, true, `ini/${name}: ${res.errors.join("; ")}`);
  }
});

test("Stdlib Area (ini-full-proofs): hardened specs pass spec-eval on empty, quoted, escape, and boundary cases", () => {
  const tmp = mkdtempSync(join(tmpdir(), "zl-ini-se-"));
  try {
    const evalRoutine = (
      name: string,
      cases: Array<{ id: string; inputs: Record<string, unknown>; expected: Record<string, unknown> }>,
    ) => {
      const dir = join(AREA_DIR, `${name}@0.0.0`);
      const m = JSON.parse(readFileSync(join(dir, "manifest.json"), "utf8")) as {
        arches: { x86_64: { contract: unknown } };
      };
      const cPath = join(tmp, `${name}-c.json`);
      const casesPath = join(tmp, `${name}-cases.json`);
      writeFileSync(cPath, JSON.stringify(m.arches.x86_64.contract));
      writeFileSync(casesPath, JSON.stringify({ cases }));
      const out = runZero([
        "spec-eval",
        "--spec", join(dir, "spec.json"),
        "--contract", cPath,
        "--target", "linux-x86_64",
        "--cases", casesPath,
        "--json",
      ]);
      const res = JSON.parse(out) as { ok: boolean; passed: number; total: number };
      assert.equal(res.ok, true, `ini/${name} spec-eval failed`);
      assert.equal(res.passed, res.total);
    };

    const hex = (s: string) => Buffer.from(s, "utf8").toString("hex");
    evalRoutine("inline_comment_off", [
      { id: "empty", inputs: { val_hex: "", len: 0 }, expected: { cmt_off: 0 } },
      { id: "quoted_hash", inputs: { val_hex: hex('"a#b" #c'), len: 8 }, expected: { cmt_off: 6 } },
      { id: "escaped_quote", inputs: { val_hex: hex('"\\"#";x'), len: 7 }, expected: { cmt_off: 5 } },
    ]);
    evalRoutine("quoted_val_end", [
      { id: "empty", inputs: { val_hex: "", len: 0 }, expected: { close_off: "0xffffffffffffffff" } },
      { id: "escaped_dq", inputs: { val_hex: hex('"a\\"b"'), len: 6 }, expected: { close_off: 5 } },
      { id: "unclosed", inputs: { val_hex: hex('"abc'), len: 4 }, expected: { close_off: "0xffffffffffffffff" } },
    ]);
    evalRoutine("line_kind", [
      { id: "blank", inputs: { line_hex: hex("  \t"), len: 3 }, expected: { kind: 0 } },
      { id: "comment", inputs: { line_hex: hex(" ;hi"), len: 4 }, expected: { kind: 1 } },
      { id: "section", inputs: { line_hex: hex(" [s]"), len: 4 }, expected: { kind: 2 } },
      { id: "kv", inputs: { line_hex: hex(" k=v"), len: 4 }, expected: { kind: 3 } },
      { id: "other", inputs: { line_hex: hex(" =v"), len: 3 }, expected: { kind: 4 } },
    ]);
    evalRoutine("dotenv_export_off", [
      { id: "empty", inputs: { line_hex: "", len: 0 }, expected: { key_off: 0 } },
      { id: "export_kv", inputs: { line_hex: hex("  export  FOO=1"), len: 15 }, expected: { key_off: 10 } },
      { id: "export_only", inputs: { line_hex: hex(" export  "), len: 9 }, expected: { key_off: 1 } },
      { id: "plain_kv", inputs: { line_hex: hex(" FOO=1"), len: 6 }, expected: { key_off: 1 } },
    ]);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("Stdlib Area (ini-full-proofs): all 8 hardened native INI obligations prove live under CI rlimit when Z3 is available", (t) => {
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
      const out = runZero(["prove", "--target", target, "--dir", dir, "--solver", "z3", "--rlimit", "100000000", "--json"]);
      const receipt = JSON.parse(out) as { ok: boolean; verdict: string };
      assert.equal(receipt.ok, true, `ini/${name}/${arch} prove failed`);
      assert.equal(receipt.verdict, "PROVED", `ini/${name}/${arch} verdict=${receipt.verdict}`);
    }
  }
});
