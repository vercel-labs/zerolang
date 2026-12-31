import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { validateBundleDir } from "../src/catalog/validate.ts";

const ROOT = process.cwd();
const AREA_DIR = join(ROOT, "catalog", "html");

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

const HARDENED_ROUTINES = ["is_void_tag", "tag_kind"] as const;

test("Stdlib Area (html-full-proofs): both hardened HTML5 bundles seal and validate", () => {
  for (const name of HARDENED_ROUTINES) {
    const res = validateBundleDir(join(AREA_DIR, `${name}@0.0.0`));
    assert.equal(res.ok, true, `html/${name}: ${res.errors.join("; ")}`);
  }
});

test("Stdlib Area (html-full-proofs): hardened specs pass spec-eval on empty, case-insensitive, and edge cases", () => {
  const tmp = mkdtempSync(join(tmpdir(), "zl-html-se-"));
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
      assert.equal(res.ok, true, `html/${name} spec-eval failed`);
      assert.equal(res.passed, res.total);
    };

    const hex = (s: string) => Buffer.from(s, "utf8").toString("hex");
    evalRoutine("is_void_tag", [
      { id: "empty", inputs: { buf_hex: "", len: 0 }, expected: { is_void: 0 } },
      { id: "BR", inputs: { buf_hex: hex("BR"), len: 2 }, expected: { is_void: 1 } },
      { id: "img", inputs: { buf_hex: hex("ImG"), len: 3 }, expected: { is_void: 1 } },
      { id: "meta", inputs: { buf_hex: hex("META"), len: 4 }, expected: { is_void: 1 } },
      { id: "input", inputs: { buf_hex: hex("Input"), len: 5 }, expected: { is_void: 1 } },
      { id: "source", inputs: { buf_hex: hex("SOURCE"), len: 6 }, expected: { is_void: 1 } },
      { id: "div", inputs: { buf_hex: hex("div"), len: 3 }, expected: { is_void: 0 } },
    ]);
    evalRoutine("tag_kind", [
      { id: "empty", inputs: { buf_hex: "", len: 0 }, expected: { kind: 0 } },
      { id: "open", inputs: { buf_hex: hex("<div>"), len: 5 }, expected: { kind: 1 } },
      { id: "close", inputs: { buf_hex: hex("</P>"), len: 4 }, expected: { kind: 2 } },
      { id: "comment", inputs: { buf_hex: hex("<!--x-->"), len: 8 }, expected: { kind: 3 } },
      { id: "doctype", inputs: { buf_hex: hex("<!DoCtYpE html>"), len: 15 }, expected: { kind: 4 } },
      { id: "cdata", inputs: { buf_hex: hex("<![CDATA[x]]>"), len: 13 }, expected: { kind: 5 } },
      { id: "bad", inputs: { buf_hex: hex("<1>"), len: 3 }, expected: { kind: 0 } },
    ]);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("Stdlib Area (html-full-proofs): all 4 hardened HTML5 native obligations prove live under CI rlimit when Z3 is available", (t) => {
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
      assert.equal(receipt.ok, true, `html/${name}/${arch} prove failed`);
      assert.equal(receipt.verdict, "PROVED", `html/${name}/${arch} verdict=${receipt.verdict}`);
    }
  }
});
