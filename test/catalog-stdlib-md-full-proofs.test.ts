import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { validateBundleDir } from "../src/catalog/validate.ts";
import { parseHexInput } from "../src/verify/parse-hex.ts";

const ROOT = process.cwd();
const AREA_DIR = join(ROOT, "catalog", "md");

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
  "ordered_list_off",
  "inline_link_label_end",
  "setext_underline_level",
  "code_fence_len",
  "gfm_table_delim_align",
  "autolink_end_off",
] as const;

test("Stdlib Area (md-full-proofs): all 6 hardened Markdown/GFM bundles seal and validate", () => {
  for (const name of HARDENED_ROUTINES) {
    const res = validateBundleDir(join(AREA_DIR, `${name}@0.0.0`));
    assert.equal(res.ok, true, `md/${name}: ${res.errors.join("; ")}`);
  }
});

test("Stdlib Area (md-full-proofs): hardened specs pass spec-eval on empty, boundary, and edge cases", () => {
  const tmp = mkdtempSync(join(tmpdir(), "zl-md-se-"));
  try {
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
      const cPath = join(tmp, `${name}-c.json`);
      const casesPath = join(tmp, `${name}-cases.json`);
      const archEntry = m.arches[arch];
      assert.ok(archEntry, `missing arch ${arch} in md/${name}`);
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
      assert.equal(res.ok, true, `md/${name} spec-eval failed`);
      assert.equal(res.passed, res.total);
    };

    const hex = (s: string) => Buffer.from(s, "utf8").toString("hex");
    evalRoutine("ordered_list_off", "x86_64", "spec.json", [
      { id: "empty", inputs: { line_hex: "", len: 0 }, expected: { content_off: "0xffffffffffffffff" } },
      { id: "sp3_num_dot_sp", inputs: { line_hex: hex("   123. hi"), len: 10 }, expected: { content_off: 8 } },
      { id: "eol_after_paren", inputs: { line_hex: hex("1)"), len: 2 }, expected: { content_off: 2 } },
      { id: "too_many_digits", inputs: { line_hex: hex("1234567890. "), len: 12 }, expected: { content_off: "0xffffffffffffffff" } },
    ]);
    evalRoutine("inline_link_label_end", "x86_64", "spec.json", [
      { id: "empty_label", inputs: { buf_hex: hex("[]"), len: 2 }, expected: { close_off: "0xffffffffffffffff" } },
      { id: "escaped_bracket", inputs: { buf_hex: hex("[a\\]b]"), len: 6 }, expected: { close_off: 5 } },
      { id: "nested_open", inputs: { buf_hex: hex("[a[b]"), len: 5 }, expected: { close_off: "0xffffffffffffffff" } },
    ]);
    evalRoutine("setext_underline_level", "x86_64", "spec.json", [
      { id: "h1", inputs: { line_hex: hex("  === \n"), len: 7 }, expected: { level: 1 } },
      { id: "h2", inputs: { line_hex: hex("---\t"), len: 4 }, expected: { level: 2 } },
      { id: "sp4_invalid", inputs: { line_hex: hex("    ==="), len: 7 }, expected: { level: 0 } },
    ]);
    evalRoutine("code_fence_len", "x86_64", "spec.json", [
      { id: "bt4_info", inputs: { line_hex: hex("  ````ts\n"), len: 9 }, expected: { fence_len: 4 } },
      { id: "bt_in_info", inputs: { line_hex: hex("```a`b"), len: 6 }, expected: { fence_len: 0 } },
      { id: "tilde3_bt_ok", inputs: { line_hex: hex("~~~a`b"), len: 6 }, expected: { fence_len: 3 } },
    ]);
    evalRoutine("gfm_table_delim_align", "arm64", "arm64/spec.json", [
      { id: "default", inputs: { cell_hex: hex(" --- "), len: 5 }, expected: { align: 1 } },
      { id: "left", inputs: { cell_hex: hex(":--"), len: 3 }, expected: { align: 2 } },
      { id: "right", inputs: { cell_hex: hex("--:"), len: 3 }, expected: { align: 3 } },
      { id: "center", inputs: { cell_hex: hex(" :---:\t"), len: 7 }, expected: { align: 4 } },
      { id: "no_dash", inputs: { cell_hex: hex("::"), len: 2 }, expected: { align: 0 } },
    ]);
    evalRoutine("autolink_end_off", "arm64", "arm64/spec.json", [
      { id: "https", inputs: { buf_hex: hex("<https://a.b>x"), len: 14 }, expected: { close_off: 12 } },
      { id: "short_scheme", inputs: { buf_hex: hex("<a:b>"), len: 5 }, expected: { close_off: "0xffffffffffffffff" } },
      { id: "space_in_uri", inputs: { buf_hex: hex("<ab:c d>"), len: 8 }, expected: { close_off: "0xffffffffffffffff" } },
    ]);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("Stdlib Area (md-full-proofs): all 11 hardened Markdown/GFM obligations prove live under CI rlimit when Z3 is available", (t) => {
  if (!hasZ3()) {
    if (process.env.ZERO_REQUIRE_Z3 === "1") {
      assert.fail("ZERO_REQUIRE_Z3=1 is set, but `z3` is not available on PATH");
    }
    t.skip("z3 not on PATH");
    return;
  }

  const nativeTargets: Array<[string, "x86_64" | "arm64"]> = [
    ["ordered_list_off", "x86_64"],
    ["ordered_list_off", "arm64"],
    ["inline_link_label_end", "x86_64"],
    ["inline_link_label_end", "arm64"],
    ["setext_underline_level", "x86_64"],
    ["setext_underline_level", "arm64"],
    ["code_fence_len", "x86_64"],
    ["code_fence_len", "arm64"],
    ["gfm_table_delim_align", "arm64"],
    ["autolink_end_off", "arm64"],
  ];

  for (const [name, arch] of nativeTargets) {
    const target = arch === "x86_64" ? "linux-x86_64" : "linux-aarch64";
    const dir = join(AREA_DIR, `${name}@0.0.0`, arch);
    const out = runZero(["prove", "--target", target, "--dir", dir, "--solver", "z3", "--rlimit", "100000000", "--timeout-ms", "60000", "--json"]);
    const receipt = JSON.parse(out) as { ok: boolean; verdict: string };
    assert.equal(receipt.ok, true, `md/${name}/${arch} prove failed`);
    assert.equal(receipt.verdict, "PROVED", `md/${name}/${arch} verdict=${receipt.verdict}`);
  }

  // wasm32 proof for ordered_list_off (3/3 parity)
  const tmp = mkdtempSync(join(tmpdir(), "zl-md-w32-"));
  try {
    const dir = join(AREA_DIR, "ordered_list_off@0.0.0", "wasm32");
    const wasmPath = join(tmp, "ordered_list_off.wasm");
    const parsed = parseHexInput(readFileSync(join(dir, "code.hex"), "utf8"));
    assert.equal(parsed.ok, true, "failed to parse ordered_list_off/wasm32/code.hex");
    if (!parsed.ok) assert.fail("unreachable");
    writeFileSync(wasmPath, Buffer.from(parsed.bytes));
    const out = runZero([
      "prove",
      "--target", "wasm32",
      "--wasm", wasmPath,
      "--func", "ordered_list_off",
      "--spec", join(dir, "spec.json"),
      "--hints", join(dir, "proof.json"),
      "--solver", "z3",
      "--rlimit", "100000000",
      "--json",
    ]);
    const receipt = JSON.parse(out) as { ok: boolean; verdict: string };
    assert.equal(receipt.ok, true, "md/ordered_list_off/wasm32 prove failed");
    assert.equal(receipt.verdict, "PROVED", `md/ordered_list_off/wasm32 verdict=${receipt.verdict}`);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});
