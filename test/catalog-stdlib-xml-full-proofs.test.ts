import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { validateBundleDir } from "../src/catalog/validate.ts";
import { parseHexInput } from "../src/verify/parse-hex.ts";

const ROOT = process.cwd();
const AREA_DIR = join(ROOT, "catalog", "xml");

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
  "classify_node",
  "skip_ws",
  "comment_end_off",
  "pi_end_off",
  "attr_val_end",
  "ns_split_qname",
  "text_end_off",
  "cdata_end_off",
] as const;

test("Stdlib Area (xml-full-proofs): all 8 hardened XML 1.0 bundles seal and validate", () => {
  for (const name of HARDENED_ROUTINES) {
    const res = validateBundleDir(join(AREA_DIR, `${name}@0.0.0`));
    assert.equal(res.ok, true, `xml/${name}: ${res.errors.join("; ")}`);
  }
});

test("Stdlib Area (xml-full-proofs): hardened specs pass spec-eval on empty, entity, framing, and edge cases", () => {
  const tmp = mkdtempSync(join(tmpdir(), "zl-xml-se-"));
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
      const archEntry = m.arches[arch];
      assert.ok(archEntry, `missing arch ${arch} in xml/${name}`);
      const cPath = join(tmp, `${name}-c.json`);
      const casesPath = join(tmp, `${name}-cases.json`);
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
      assert.equal(res.ok, true, `xml/${name} spec-eval failed`);
      assert.equal(res.passed, res.total);
    };

    const hex = (s: string) => Buffer.from(s, "utf8").toString("hex");
    const NEG1 = "0xffffffffffffffff";

    evalRoutine("classify_node", "x86_64", "spec.json", [
      { id: "empty", inputs: { buf_hex: "", len: 0 }, expected: { kind: 0 } },
      { id: "text", inputs: { buf_hex: hex("hello"), len: 5 }, expected: { kind: 7 } },
      { id: "open", inputs: { buf_hex: hex("<a>"), len: 3 }, expected: { kind: 1 } },
      { id: "close", inputs: { buf_hex: hex("</a>"), len: 4 }, expected: { kind: 2 } },
      { id: "comment", inputs: { buf_hex: hex("<!--x-->"), len: 8 }, expected: { kind: 3 } },
      { id: "cdata", inputs: { buf_hex: hex("<![CDATA[x]]>"), len: 13 }, expected: { kind: 4 } },
      { id: "pi", inputs: { buf_hex: hex("<?xml?>"), len: 7 }, expected: { kind: 5 } },
      { id: "doctype", inputs: { buf_hex: hex("<!DOCTYPE html>"), len: 15 }, expected: { kind: 6 } },
      { id: "bad", inputs: { buf_hex: hex("<1>"), len: 3 }, expected: { kind: NEG1 } },
    ]);
    evalRoutine("skip_ws", "x86_64", "spec.json", [
      { id: "empty", inputs: { buf_hex: "", len: 0 }, expected: { offset: 0 } },
      { id: "mixed", inputs: { buf_hex: hex(" \t\r\n<a/>"), len: 8 }, expected: { offset: 4 } },
    ]);
    evalRoutine("comment_end_off", "x86_64", "spec.json", [
      { id: "ok", inputs: { buf_hex: hex("<!--hi-->x"), len: 10 }, expected: { end_off: 9 } },
      { id: "double_dash_invalid", inputs: { buf_hex: hex("<!--a--b-->"), len: 11 }, expected: { end_off: NEG1 } },
    ]);
    evalRoutine("pi_end_off", "x86_64", "spec.json", [
      { id: "empty_body", inputs: { buf_hex: hex("<?pi?>x"), len: 7 }, expected: { end_off: 6 } },
      { id: "with_body", inputs: { buf_hex: hex("<?xml a?b?>"), len: 11 }, expected: { end_off: 11 } },
      { id: "bad_q_after_target", inputs: { buf_hex: hex("<?pi?x?>"), len: 8 }, expected: { end_off: NEG1 } },
    ]);
    evalRoutine("attr_val_end", "x86_64", "spec.json", [
      { id: "entity_dq", inputs: { buf_hex: hex('"a&amp;&#x41;b"x'), len: 16 }, expected: { end_off: 15 } },
      { id: "lt_invalid", inputs: { buf_hex: hex('"a<b"'), len: 5 }, expected: { end_off: NEG1 } },
      { id: "sq", inputs: { buf_hex: hex("'&#65;'"), len: 7 }, expected: { end_off: 7 } },
    ]);
    evalRoutine("ns_split_qname", "x86_64", "spec.json", [
      { id: "prefixed", inputs: { buf_hex: hex("svg:rect"), len: 8 }, expected: { colon_off: 3 } },
      { id: "unprefixed", inputs: { buf_hex: hex("div"), len: 3 }, expected: { colon_off: 3 } },
      { id: "double_colon", inputs: { buf_hex: hex("a:b:c"), len: 5 }, expected: { colon_off: NEG1 } },
    ]);
    evalRoutine("text_end_off", "arm64", "arm64/spec.json", [
      { id: "until_lt", inputs: { buf_hex: hex("hi]a<b"), len: 6 }, expected: { end_off: 4 } },
      { id: "cdata_close_err", inputs: { buf_hex: hex("a]]>b"), len: 5 }, expected: { end_off: NEG1 } },
    ]);
    evalRoutine("cdata_end_off", "arm64", "arm64/spec.json", [
      { id: "found", inputs: { buf_hex: hex("ab]]]>x"), len: 7 }, expected: { end_off: 3 } },
      { id: "missing", inputs: { buf_hex: hex("ab]]c"), len: 5 }, expected: { end_off: NEG1 } },
    ]);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("Stdlib Area (xml-full-proofs): all 15 hardened XML 1.0 obligations prove live under CI rlimit when Z3 is available", (t) => {
  if (!hasZ3()) {
    if (process.env.ZERO_REQUIRE_Z3 === "1") {
      assert.fail("ZERO_REQUIRE_Z3=1 is set, but `z3` is not available on PATH");
    }
    t.skip("z3 not on PATH");
    return;
  }

  const nativeTargets: Array<[string, "x86_64" | "arm64"]> = [
    ["classify_node", "x86_64"],
    ["classify_node", "arm64"],
    ["skip_ws", "x86_64"],
    ["skip_ws", "arm64"],
    ["comment_end_off", "x86_64"],
    ["comment_end_off", "arm64"],
    ["pi_end_off", "x86_64"],
    ["pi_end_off", "arm64"],
    ["attr_val_end", "x86_64"],
    ["attr_val_end", "arm64"],
    ["ns_split_qname", "x86_64"],
    ["ns_split_qname", "arm64"],
    ["text_end_off", "arm64"],
    ["cdata_end_off", "arm64"],
  ];

  for (const [name, arch] of nativeTargets) {
    const target = arch === "x86_64" ? "linux-x86_64" : "linux-aarch64";
    const dir = join(AREA_DIR, `${name}@0.0.0`, arch);
    const out = runZero(["prove", "--target", target, "--dir", dir, "--solver", "z3", "--rlimit", "100000000", "--json"]);
    const receipt = JSON.parse(out) as { ok: boolean; verdict: string };
    assert.equal(receipt.ok, true, `xml/${name}/${arch} prove failed`);
    assert.equal(receipt.verdict, "PROVED", `xml/${name}/${arch} verdict=${receipt.verdict}`);
  }

  // wasm32 proof for classify_node (3/3 parity)
  const tmp = mkdtempSync(join(tmpdir(), "zl-xml-w32-"));
  try {
    const dir = join(AREA_DIR, "classify_node@0.0.0", "wasm32");
    const wasmPath = join(tmp, "classify_node.wasm");
    const parsed = parseHexInput(readFileSync(join(dir, "code.hex"), "utf8"));
    assert.equal(parsed.ok, true, "failed to parse classify_node/wasm32/code.hex");
    if (!parsed.ok) assert.fail("unreachable");
    writeFileSync(wasmPath, Buffer.from(parsed.bytes));
    const out = runZero([
      "prove",
      "--target", "wasm32",
      "--wasm", wasmPath,
      "--func", "classify_node",
      "--spec", join(dir, "spec.json"),
      "--solver", "z3",
      "--rlimit", "100000000",
      "--json",
    ]);
    const receipt = JSON.parse(out) as { ok: boolean; verdict: string };
    assert.equal(receipt.ok, true, "xml/classify_node/wasm32 prove failed");
    assert.equal(receipt.verdict, "PROVED", `xml/classify_node/wasm32 verdict=${receipt.verdict}`);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});
