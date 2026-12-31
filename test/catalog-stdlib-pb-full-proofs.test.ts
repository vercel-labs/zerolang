import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { parseHexInput } from "../src/verify/parse-hex.ts";
import { validateBundleDir } from "../src/catalog/validate.ts";

const ROOT = process.cwd();
const AREA_DIR = join(ROOT, "catalog", "pb");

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
  "varint_len_u32",
  "varint_len",
  "varint_decode_u32",
  "tag_parse_u32",
] as const;

test("Stdlib Area (pb-full-proofs): all 4 hardened Protobuf bundles seal and validate", () => {
  for (const name of HARDENED_ROUTINES) {
    const res = validateBundleDir(join(AREA_DIR, `${name}@0.0.0`));
    assert.equal(res.ok, true, `pb/${name}: ${res.errors.join("; ")}`);
  }
});

test("Stdlib Area (pb-full-proofs): hardened specs pass spec-eval on empty, short, boundary, and overflow cases", () => {
  const tmp = mkdtempSync(join(tmpdir(), "zl-pb-se-"));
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
        "--spec", join(dir, "x86_64", "spec.json"),
        "--contract", cPath,
        "--target", "linux-x86_64",
        "--cases", casesPath,
        "--json",
      ]);
      const res = JSON.parse(out) as { ok: boolean; passed: number; total: number };
      assert.equal(res.ok, true, `pb/${name} spec-eval failed`);
      assert.equal(res.passed, res.total);
    };

    evalRoutine("varint_len_u32", [
      { id: "empty", inputs: { buf_hex: "", len: 0 }, expected: { vlen: 0 } },
      { id: "one_byte", inputs: { buf_hex: "7f", len: 1 }, expected: { vlen: 1 } },
      { id: "max_u32", inputs: { buf_hex: "ffffffff0f", len: 5 }, expected: { vlen: 5 } },
      { id: "overflow_u32", inputs: { buf_hex: "ffffffff10", len: 5 }, expected: { vlen: 0 } },
    ]);
    evalRoutine("varint_len", [
      { id: "empty", inputs: { buf_hex: "", len: 0 }, expected: { vlen: 0 } },
      { id: "max_u64", inputs: { buf_hex: "ffffffffffffffffff01", len: 10 }, expected: { vlen: 10 } },
      { id: "overflow_u64", inputs: { buf_hex: "ffffffffffffffffff02", len: 10 }, expected: { vlen: 0 } },
    ]);
    evalRoutine("varint_decode_u32", [
      { id: "empty", inputs: { buf_hex: "", len: 0 }, expected: { val: "0xffffffffffffffff" } },
      { id: "val_150", inputs: { buf_hex: "9601", len: 2 }, expected: { val: 150 } },
      { id: "max_u32", inputs: { buf_hex: "ffffffff0f", len: 5 }, expected: { val: 4294967295 } },
      { id: "overflow", inputs: { buf_hex: "ffffffff10", len: 5 }, expected: { val: "0xffffffffffffffff" } },
    ]);
    evalRoutine("tag_parse_u32", [
      { id: "empty", inputs: { buf_hex: "", len: 0 }, expected: { tag: "0xffffffffffffffff" } },
      { id: "field1_varint", inputs: { buf_hex: "08", len: 1 }, expected: { tag: 8 } },
      { id: "field0_bad", inputs: { buf_hex: "00", len: 1 }, expected: { tag: "0xffffffffffffffff" } },
      { id: "wire6_bad", inputs: { buf_hex: "0e", len: 1 }, expected: { tag: "0xffffffffffffffff" } },
    ]);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("Stdlib Area (pb-full-proofs): all 12 hardened 3-arch Protobuf obligations prove live when Z3 is available", (t) => {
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
      const out = runZero(["prove", "--target", target, "--dir", dir, "--solver", "z3", "--json"]);
      const receipt = JSON.parse(out) as { ok: boolean; verdict: string };
      assert.equal(receipt.ok, true, `pb/${name}/${arch} prove failed`);
      assert.equal(receipt.verdict, "PROVED", `pb/${name}/${arch} verdict=${receipt.verdict}`);
    }
  }

  const tmp = mkdtempSync(join(tmpdir(), "zl-pb-z3-"));
  try {
    for (const name of HARDENED_ROUTINES) {
      const dir = join(AREA_DIR, `${name}@0.0.0`);
      const wasmPath = join(tmp, `${name}.wasm`);
      const parsed = parseHexInput(readFileSync(join(dir, "wasm32", "code.hex"), "utf8"));
      if (!parsed.ok) assert.fail(`parseHexInput failed for pb/${name}/wasm32`);
      writeFileSync(wasmPath, Buffer.from(parsed.bytes));
      const out = runZero([
        "prove", "--target", "wasm32", "--wasm", wasmPath, "--func", name,
        "--spec", join(dir, "wasm32", "spec.json"),
        "--hints", join(dir, "wasm32", "proof.json"),
        "--solver", "z3", "--json",
      ]);
      const receipt = JSON.parse(out) as { ok: boolean; verdict: string };
      assert.equal(receipt.ok, true, `pb/${name}/wasm32 prove failed`);
      assert.equal(receipt.verdict, "PROVED", `pb/${name}/wasm32 verdict=${receipt.verdict}`);
    }
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});
