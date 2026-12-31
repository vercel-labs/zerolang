import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { validateBundleDir } from "../src/catalog/validate.ts";

const ROOT = process.cwd();
const AREA_DIR = join(ROOT, "catalog", "http");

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
  "content_length_parse",
  "chunk_size_parse",
  "header_line_end",
] as const;

const LIVE_Z3_OBLIGATIONS: Array<{ name: string; arch: "x86_64" | "arm64" | "wasm32" }> = [
  { name: "content_length_parse", arch: "x86_64" },
  { name: "content_length_parse", arch: "arm64" },
  { name: "content_length_parse", arch: "wasm32" },
  { name: "chunk_size_parse", arch: "arm64" },
  { name: "chunk_size_parse", arch: "wasm32" },
  { name: "header_line_end", arch: "x86_64" },
  { name: "header_line_end", arch: "arm64" },
];

test("Stdlib Area (http-framing-proofs): all 3 hardened HTTP framing bundles seal and validate", () => {
  for (const name of HARDENED_ROUTINES) {
    const res = validateBundleDir(join(AREA_DIR, `${name}@0.0.0`));
    assert.equal(res.ok, true, `http/${name}: ${res.errors.join("; ")}`);
  }
});

test("Stdlib Area (http-framing-proofs): hardened specs pass spec-eval on empty, overflow, chunk, and CRLF cases", () => {
  const tmp = mkdtempSync(join(tmpdir(), "zl-http-f-se-"));
  try {
    const hex = (s: string) => Buffer.from(s, "utf8").toString("hex");
    const NEG1 = "18446744073709551615";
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
      const entry = m.arches[arch];
      assert.ok(entry, `missing arch ${arch} for http/${name}`);
      const cPath = join(tmp, `${name}-${arch}-c.json`);
      const casesPath = join(tmp, `${name}-${arch}-cases.json`);
      writeFileSync(cPath, JSON.stringify(entry.contract));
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
      assert.equal(res.ok, true, `http/${name}/${arch} spec-eval failed`);
      assert.equal(res.passed, res.total);
    };

    evalRoutine("content_length_parse", "x86_64", "spec.json", [
      { id: "empty", inputs: { buf_hex: "", len: 0 }, expected: { content_length: NEG1 } },
      { id: "zero", inputs: { buf_hex: hex("0"), len: 1 }, expected: { content_length: 0 } },
      { id: "num", inputs: { buf_hex: hex("12345"), len: 5 }, expected: { content_length: 12345 } },
      { id: "bad", inputs: { buf_hex: hex("12a"), len: 3 }, expected: { content_length: NEG1 } },
    ]);
    evalRoutine("chunk_size_parse", "arm64", "arm64/spec.json", [
      { id: "empty", inputs: { buf_hex: "", len: 0 }, expected: { chunk_size: NEG1 } },
      { id: "hex", inputs: { buf_hex: hex("1aF\r\n"), len: 5 }, expected: { chunk_size: 0x1af } },
      { id: "ext", inputs: { buf_hex: hex("ff;ext=1\r\n"), len: 10 }, expected: { chunk_size: 0xff } },
      { id: "bad", inputs: { buf_hex: hex("g\r\n"), len: 3 }, expected: { chunk_size: NEG1 } },
    ]);
    evalRoutine("header_line_end", "x86_64", "spec.json", [
      { id: "empty", inputs: { buf_hex: "", len: 0 }, expected: { end_offset: NEG1 } },
      { id: "ok", inputs: { buf_hex: hex("Host: a\r\n"), len: 9 }, expected: { end_offset: 9 } },
      { id: "no_crlf", inputs: { buf_hex: hex("Host: a\n"), len: 8 }, expected: { end_offset: NEG1 } },
    ]);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("Stdlib Area (http-framing-proofs): all 7 hardened HTTP framing obligations prove live under CI rlimit when Z3 is available", (t) => {
  if (!hasZ3()) {
    if (process.env.ZERO_REQUIRE_Z3 === "1") {
      assert.fail("ZERO_REQUIRE_Z3=1 is set, but `z3` is not available on PATH");
    }
    t.skip("z3 not on PATH");
    return;
  }

  const tmp = mkdtempSync(join(tmpdir(), "zl-http-f-z3-"));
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
      assert.equal(receipt.ok, true, `http/${ob.name}/${ob.arch} prove failed`);
      assert.equal(receipt.verdict, "PROVED", `http/${ob.name}/${ob.arch} verdict=${receipt.verdict}`);
    }
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});
