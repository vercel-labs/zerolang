import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";

import { validateBundleDir } from "../src/catalog/validate.ts";
import { verifyCatalogBundle } from "../src/catalog/verify.ts";
import { parseHexInput } from "../src/verify/parse-hex.ts";
import { qualifyCatalog } from "../src/xplat/qualify-catalog.ts";

const ROOT = resolve(".");
const TIME_DIR = join(ROOT, "catalog", "time");

test("Stdlib Area 23 (time-proofs): all 37 bundles validate and verify across x86_64, arm64, wasm32 with sealed specs", () => {
  const entries = readdirSync(TIME_DIR).filter((e) => e.endsWith("@0.0.0")).sort();
  assert.equal(entries.length, 37, "expected 37 catalog/time bundles");

  for (const entry of entries) {
    const dir = join(TIME_DIR, entry);
    for (const arch of ["x86_64", "arm64", "wasm32"] as const) {
      const adir = join(dir, arch);
      const val = validateBundleDir(adir);
      assert.equal(val.ok, true, `${entry}/${arch} validate failed: ${val.errors.map((e) => e.message).join("; ")}`);
      const ver = verifyCatalogBundle(adir, true);
      assert.equal(ver.ok, true, `${entry}/${arch} verify failed: ${ver.code}: ${ver.message}`);
      assert.equal(ver.cases?.failed ?? 0, 0, `${entry}/${arch} had failing cases`);
    }
  }

  const qual = qualifyCatalog(TIME_DIR);
  assert.equal(qual.unqualified, 0, "all 37 catalog/time bundles must qualify cleanly");
});

test("Stdlib Area 23 (time-proofs): rfc3339_time_valid native spec evaluates cleanly under spec-eval on short spans", () => {
  const tmp = mkdtempSync(join(tmpdir(), "zl-time-speceval-"));
  try {
    const dir = join(TIME_DIR, "rfc3339_time_valid@0.0.0");
    const m = JSON.parse(readFileSync(join(dir, "manifest.json"), "utf8"));
    const cPath = join(tmp, "rfc3339_time_valid.contract.json");
    const casesPath = join(tmp, "rfc3339_time_valid.cases.json");
    writeFileSync(cPath, JSON.stringify(m.arches.arm64.contract, null, 2));
    writeFileSync(
      casesPath,
      JSON.stringify({
        cases: [
          { name: "empty_0b", inputs: { buf_hex: "", len: 0 }, expected: { valid: 0 } },
          { name: "short_7b", inputs: { buf_hex: "31323a33343a35", len: 7 }, expected: { valid: 0 } },
          { name: "valid_123456", inputs: { buf_hex: "31323a33343a3536", len: 8 }, expected: { valid: 1 } },
        ],
      }),
    );
    const ev = JSON.parse(
      execFileSync(
        "node",
        ["src/cli.ts", "spec-eval", "--spec", join(dir, "arm64", "spec.json"), "--contract", cPath, "--cases", casesPath, "--json"],
        { cwd: ROOT, encoding: "utf8" },
      ),
    );
    assert.equal(ev.ok, true, "rfc3339_time_valid spec-eval failed");
    assert.equal(ev.failed, 0, "rfc3339_time_valid spec-eval had failures");
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("Stdlib Area 23 (time-proofs): all 94 sealed Z3 obligations prove live when Z3 is available", (t) => {
  try {
    execFileSync("z3", ["--version"], { stdio: "pipe" });
  } catch {
    t.skip("z3 not available on PATH");
    return;
  }
  const tmp = mkdtempSync(join(tmpdir(), "zl-time-z3-"));
  let proved = 0;
  try {
    const entries = readdirSync(TIME_DIR).filter((e) => e.endsWith("@0.0.0")).sort();
    for (const entry of entries) {
      const name = entry.replace("@0.0.0", "");
      const dir = join(TIME_DIR, entry);
      const m = JSON.parse(readFileSync(join(dir, "manifest.json"), "utf8"));
      for (const [arch, target] of [
        ["x86_64", "linux-x86_64"],
        ["arm64", "linux-aarch64"],
      ] as const) {
        const files = m.arches[arch].files as Record<string, string>;
        if (!files["spec.json"] && !files[`${arch}/spec.json`]) continue;
        const out = JSON.parse(
          execFileSync("node", ["src/cli.ts", "prove", "--target", target, "--dir", join(dir, arch), "--solver", "z3", "--json"], {
            cwd: ROOT,
            encoding: "utf8",
          }),
        );
        assert.equal(out.verdict, "PROVED", `${name}/${arch} expected PROVED`);
        proved++;
      }
      if (existsSync(join(dir, "wasm32", "spec.json"))) {
        const hex = readFileSync(join(dir, "wasm32", "code.hex"), "utf8");
        const parsed = parseHexInput(hex);
        assert.equal(parsed.ok, true);
        const wasmPath = join(tmp, `${name}.wasm`);
        writeFileSync(wasmPath, Buffer.from(parsed.bytes));
        const outW = JSON.parse(
          execFileSync(
            "node",
            [
              "src/cli.ts",
              "prove",
              "--target",
              "wasm32",
              "--wasm",
              wasmPath,
              "--func",
              name,
              "--spec",
              join(dir, "wasm32", "spec.json"),
              "--solver",
              "z3",
              "--json",
            ],
            { cwd: ROOT, encoding: "utf8" },
          ),
        );
        assert.equal(outW.verdict, "PROVED", `${name}/wasm32 expected PROVED`);
        proved++;
      }
    }
    assert.equal(proved, 94, "expected 94 live Z3 proofs across catalog/time");
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});
