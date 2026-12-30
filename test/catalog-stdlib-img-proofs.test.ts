import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { parseHexInput } from "../src/verify/parse-hex.ts";
import { validateBundleDir } from "../src/catalog/validate.ts";

const ROOT = process.cwd();
const AREA_DIR = join(ROOT, "catalog", "img");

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

test("Stdlib Area (img-proofs): bmp_infohdr_parse and qoi_op_decode_rgba seal and validate", () => {
  for (const name of ["bmp_infohdr_parse", "qoi_op_decode_rgba"] as const) {
    const res = validateBundleDir(join(AREA_DIR, `${name}@0.0.0`));
    assert.equal(res.ok, true, `img/${name}: ${res.errors.join("; ")}`);
  }
});

test("Stdlib Area (img-proofs): bmp_infohdr_parse and qoi_op_decode_rgba specs pass spec-eval on short spans", () => {
  const tmp = mkdtempSync(join(tmpdir(), "zl-img-se-"));
  try {
    const bmpDir = join(AREA_DIR, "bmp_infohdr_parse@0.0.0");
    const bmpManifest = JSON.parse(readFileSync(join(bmpDir, "manifest.json"), "utf8")) as {
      arches: Record<string, { contract: unknown }>;
    };
    const validBmp = Buffer.alloc(54, 0);
    validBmp[0] = 0x42;
    validBmp[1] = 0x4d;
    validBmp.writeUInt32LE(54, 10);
    validBmp.writeUInt32LE(40, 14);
    validBmp.writeInt32LE(16, 18);
    validBmp.writeInt32LE(8, 22);
    validBmp.writeUInt16LE(1, 26);
    validBmp.writeUInt16LE(24, 28);
    const bmpCases = join(tmp, "bmp-cases.json");
    writeFileSync(
      bmpCases,
      JSON.stringify({
        cases: [
          { id: "empty", inputs: { buf_hex: "", len: 0 }, expected: { packed: "0xffffffffffffffff" } },
          { id: "short53", inputs: { buf_hex: validBmp.subarray(0, 53).toString("hex"), len: 53 }, expected: { packed: "0xffffffffffffffff" } },
          { id: "valid24", inputs: { buf_hex: validBmp.toString("hex"), len: 54 }, expected: { packed: ((24n << 32n) | (8n << 16n) | 16n).toString() } },
        ],
      }),
    );
    for (const [arch, target] of [["x86_64", "linux-x86_64"], ["arm64", "linux-aarch64"]] as const) {
      const cPath = join(tmp, `bmp-${arch}.json`);
      writeFileSync(cPath, JSON.stringify(bmpManifest.arches[arch]!.contract));
      const out = runZero(["spec-eval", "--spec", join(bmpDir, "spec.json"), "--contract", cPath, "--target", target, "--cases", bmpCases, "--json"]);
      const res = JSON.parse(out) as { ok: boolean; passed: number; total: number };
      assert.equal(res.ok, true, `bmp/${arch} spec-eval failed`);
      assert.equal(res.passed, res.total);
    }

    const qoiDir = join(AREA_DIR, "qoi_op_decode_rgba@0.0.0");
    const qoiManifest = JSON.parse(readFileSync(join(qoiDir, "manifest.json"), "utf8")) as {
      arches: Record<string, { contract: unknown }>;
    };
    const zeroIdx = Buffer.alloc(256, 0).toString("hex");
    const qoiCases = join(tmp, "qoi-cases.json");
    writeFileSync(
      qoiCases,
      JSON.stringify({
        cases: [
          { id: "empty", inputs: { src_hex: "", src_len: 0, index_hex: zeroIdx, prev_rgba: 0xff000000 }, expected: { packed: "0xffffffffffffffff" } },
          { id: "short_rgb", inputs: { src_hex: "fe0a14", src_len: 3, index_hex: zeroIdx, prev_rgba: 0xff000000 }, expected: { packed: "0xffffffffffffffff" } },
        ],
      }),
    );
    const qcPath = join(tmp, "qoi-arm64.json");
    writeFileSync(qcPath, JSON.stringify(qoiManifest.arches.arm64!.contract));
    const qOut = runZero(["spec-eval", "--spec", join(qoiDir, "arm64", "spec.json"), "--contract", qcPath, "--target", "linux-aarch64", "--cases", qoiCases, "--json"]);
    const qRes = JSON.parse(qOut) as { ok: boolean; passed: number; total: number };
    assert.equal(qRes.ok, true, "qoi/arm64 spec-eval failed");
    assert.equal(qRes.passed, qRes.total);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("Stdlib Area (img-proofs): bmp_infohdr_parse (3/3) and qoi_op_decode_rgba (arm64+wasm32) prove live when Z3 is available", (t) => {
  if (!hasZ3()) {
    if (process.env.ZERO_REQUIRE_Z3 === "1") {
      assert.fail("ZERO_REQUIRE_Z3=1 is set, but `z3` is not available on PATH");
    }
    t.skip("z3 not on PATH");
    return;
  }

  for (const [name, arch, target] of [
    ["bmp_infohdr_parse", "x86_64", "linux-x86_64"],
    ["bmp_infohdr_parse", "arm64", "linux-aarch64"],
    ["qoi_op_decode_rgba", "arm64", "linux-aarch64"],
  ] as const) {
    const dir = join(AREA_DIR, `${name}@0.0.0`, arch);
    const out = runZero(["prove", "--target", target, "--dir", dir, "--solver", "z3", "--json"]);
    const receipt = JSON.parse(out) as { ok: boolean; verdict: string };
    assert.equal(receipt.ok, true, `img/${name}/${arch} prove failed`);
    assert.equal(receipt.verdict, "PROVED", `img/${name}/${arch} verdict=${receipt.verdict}`);
  }

  const tmp = mkdtempSync(join(tmpdir(), "zl-img-z3-"));
  try {
    for (const [name, hasHints] of [
      ["bmp_infohdr_parse", false],
      ["qoi_op_decode_rgba", true],
    ] as const) {
      const dir = join(AREA_DIR, `${name}@0.0.0`);
      const wasmPath = join(tmp, `${name}.wasm`);
      const parsed = parseHexInput(readFileSync(join(dir, "wasm32", "code.hex"), "utf8"));
      if (!parsed.ok) assert.fail(`parseHexInput failed for img/${name}/wasm32`);
      writeFileSync(wasmPath, Buffer.from(parsed.bytes));
      const args = [
        "prove", "--target", "wasm32", "--wasm", wasmPath, "--func", name,
        "--spec", join(dir, "wasm32", "spec.json"),
        ...(hasHints ? ["--hints", join(dir, "wasm32", "proof.json")] : []),
        "--solver", "z3", "--json",
      ];
      const out = runZero(args);
      const receipt = JSON.parse(out) as { ok: boolean; verdict: string };
      assert.equal(receipt.ok, true, `img/${name}/wasm32 prove failed`);
      assert.equal(receipt.verdict, "PROVED", `img/${name}/wasm32 verdict=${receipt.verdict}`);
    }
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});
