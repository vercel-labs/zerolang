import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";

import { validateBundleDir } from "../src/catalog/validate.ts";
import { parseHexInput } from "../src/verify/parse-hex.ts";

const ROOT = resolve(".");
const WS_DIR = join(ROOT, "catalog", "ws");
const ROUTINES = ["frame_hdr_valid", "frame_is_complete"] as const;

function runZero(args: readonly string[]): string {
  const bin = process.env.ZERO_BIN;
  if (bin && bin.length > 0) {
    return execFileSync(bin, args, { cwd: ROOT, encoding: "utf8" });
  }
  return execFileSync("node", ["src/cli.ts", ...args], { cwd: ROOT, encoding: "utf8" });
}

test("Stdlib Area (ws-proofs): frame_hdr_valid and frame_is_complete seal and validate 3-arch specs", () => {
  for (const name of ROUTINES) {
    const dir = join(WS_DIR, `${name}@0.0.0`);
    const m = JSON.parse(readFileSync(join(dir, "manifest.json"), "utf8"));
    for (const arch of ["x86_64", "arm64", "wasm32"] as const) {
      const val = validateBundleDir(join(dir, arch));
      assert.equal(val.ok, true, `${name}/${arch} validate failed: ${val.errors.map((e) => e.message).join("; ")}`);
    }
    assert.ok(m.arches.x86_64.files["spec.json"], `${name}/x86_64 missing sealed spec.json`);
    assert.ok(m.arches.arm64.files["spec.json"], `${name}/arm64 missing sealed spec.json`);
    assert.ok(m.arches.wasm32.files["wasm32/spec.json"], `${name}/wasm32 missing sealed wasm32/spec.json`);
  }
});

test("Stdlib Area (ws-proofs): native specs guard load_u8 on short spans via spec-eval", () => {
  const tmp = mkdtempSync(join(tmpdir(), "zl-ws-se-"));
  try {
    const suites: Record<(typeof ROUTINES)[number], object> = {
      frame_hdr_valid: {
        cases: [
          { id: "len_0", inputs: { buf_hex: "", len: 0 }, expected: { valid: 0 } },
          { id: "len_1", inputs: { buf_hex: "81", len: 1 }, expected: { valid: 0 } },
          { id: "ext127_short", inputs: { buf_hex: "827f000000", len: 5 }, expected: { valid: 0 } },
          { id: "valid_text", inputs: { buf_hex: "8105", len: 2 }, expected: { valid: 1 } },
        ],
      },
      frame_is_complete: {
        cases: [
          { id: "len_0", inputs: { buf_hex: "", len: 0 }, expected: { complete: 0 } },
          { id: "len_1", inputs: { buf_hex: "81", len: 1 }, expected: { complete: 0 } },
          { id: "ext127_short", inputs: { buf_hex: "827f00000000000000", len: 9 }, expected: { complete: 0 } },
          { id: "complete_empty", inputs: { buf_hex: "8100", len: 2 }, expected: { complete: 1 } },
        ],
      },
    };
    for (const name of ROUTINES) {
      const dir = join(WS_DIR, `${name}@0.0.0`);
      const m = JSON.parse(readFileSync(join(dir, "manifest.json"), "utf8"));
      const cp = join(tmp, `${name}-contract.json`);
      const sp = join(tmp, `${name}-cases.json`);
      writeFileSync(cp, JSON.stringify(m.arches.x86_64.contract, null, 2));
      writeFileSync(sp, JSON.stringify(suites[name], null, 2));
      const r = JSON.parse(
        runZero([
          "spec-eval",
          "--spec",
          join(dir, "spec.json"),
          "--contract",
          cp,
          "--target",
          "linux-x86_64",
          "--cases",
          sp,
          "--json",
        ]),
      );
      assert.equal(r.ok, true, `${name} spec-eval failed`);
      assert.equal(r.failed, 0, `${name} spec-eval had failures`);
    }
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("Stdlib Area (ws-proofs): frame_hdr_valid and frame_is_complete prove live across all 3 arches when ZERO_REQUIRE_Z3=1", (t) => {
  if (process.env.ZERO_REQUIRE_Z3 !== "1") {
    t.skip("set ZERO_REQUIRE_Z3=1 to run live Z3 proofs in-process (CI runs sharded live proofs)");
    return;
  }
  const tmp = mkdtempSync(join(tmpdir(), "zl-ws-z3-"));
  try {
    for (const name of ROUTINES) {
      const dir = join(WS_DIR, `${name}@0.0.0`);
      for (const [arch, target] of [
        ["x86_64", "linux-x86_64"],
        ["arm64", "linux-aarch64"],
      ] as const) {
        const out = JSON.parse(runZero(["prove", "--target", target, "--dir", join(dir, arch), "--solver", "z3", "--json"]));
        assert.equal(out.verdict, "PROVED", `${name}/${arch} expected PROVED`);
      }
      const parsed = parseHexInput(readFileSync(join(dir, "wasm32", "code.hex"), "utf8"));
      assert.equal(parsed.ok, true);
      const wp = join(tmp, `${name}.wasm`);
      writeFileSync(wp, Buffer.from(parsed.bytes));
      const outW = JSON.parse(
        runZero([
          "prove",
          "--target",
          "wasm32",
          "--wasm",
          wp,
          "--func",
          name,
          "--spec",
          join(dir, "wasm32", "spec.json"),
          "--solver",
          "z3",
          "--json",
        ]),
      );
      assert.equal(outW.verdict, "PROVED", `${name}/wasm32 expected PROVED`);
    }
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});
