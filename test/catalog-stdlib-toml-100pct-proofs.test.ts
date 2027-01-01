import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, it } from "node:test";
import { scanCatalogSpecStrength } from "../scripts/check-spec-strength.ts";

const ROOT = join(import.meta.dirname, "..");

function hasZ3(): boolean {
  try {
    execFileSync("z3", ["--version"], { stdio: "ignore", timeout: 5000 });
    return true;
  } catch {
    return false;
  }
}

function runZero(args: string[], timeoutMs = 60_000): string {
  const zeroBin = process.env["ZERO_BIN"];
  if (zeroBin) {
    return execFileSync(zeroBin, args, {
      cwd: ROOT,
      encoding: "utf8",
      timeout: timeoutMs,
    });
  }
  return execFileSync(process.execPath, [join(ROOT, "src/cli.ts"), ...args], {
    cwd: ROOT,
    encoding: "utf8",
    timeout: timeoutMs,
  });
}

const TARGETS: Array<{ bundle: string; arch: "x86_64" | "arm64" | "wasm32"; target: string; func?: string }> = [
  { bundle: "bool_parse@0.0.0", arch: "x86_64", target: "linux-x86_64" },
  { bundle: "bool_parse@0.0.0", arch: "arm64", target: "linux-aarch64" },
  { bundle: "bool_parse@0.0.0", arch: "wasm32", target: "wasm32", func: "bool_parse" },
  { bundle: "float_special_kind@0.0.0", arch: "x86_64", target: "linux-x86_64" },
  { bundle: "float_special_kind@0.0.0", arch: "arm64", target: "linux-aarch64" },
  { bundle: "float_special_kind@0.0.0", arch: "wasm32", target: "wasm32", func: "float_special_kind" },
  { bundle: "is_bare_key_char@0.0.0", arch: "x86_64", target: "linux-x86_64" },
  { bundle: "is_bare_key_char@0.0.0", arch: "arm64", target: "linux-aarch64" },
  { bundle: "is_bare_key_char@0.0.0", arch: "wasm32", target: "wasm32", func: "is_bare_key_char" },
  { bundle: "is_ws@0.0.0", arch: "x86_64", target: "linux-x86_64" },
  { bundle: "is_ws@0.0.0", arch: "arm64", target: "linux-aarch64" },
  { bundle: "is_ws@0.0.0", arch: "wasm32", target: "wasm32", func: "is_ws" },
  { bundle: "local_date_valid@0.0.0", arch: "wasm32", target: "wasm32", func: "local_date_valid" },
];

describe("catalog/toml 100% 3-arch Z3 proved coverage (48/48 obligations, 0 safety-only)", () => {
  it("achieves 100% 3-arch spec+proof coverage with 0 safety-only across all 16 bundles in catalog/toml/", () => {
    const tomlDir = join(ROOT, "catalog/toml");
    const bundles = readdirSync(tomlDir).filter((d) => d.includes("@")).sort();
    assert.equal(bundles.length, 16);
    let totalProved = 0;
    for (const b of bundles) {
      const m = JSON.parse(readFileSync(join(tomlDir, b, "manifest.json"), "utf8")) as {
        arches: Record<string, { files: Record<string, string> }>;
      };
      for (const arch of ["x86_64", "arm64", "wasm32"]) {
        const files = m.arches[arch]?.files ?? {};
        assert.ok(files[`${arch}/spec.json`] || files["spec.json"], `${b}/${arch} has spec.json`);
        assert.ok(files[`${arch}/proof.json`], `${b}/${arch} has proof.json`);
        totalProved++;
      }
    }
    assert.equal(totalProved, 48);
    const scan = scanCatalogSpecStrength(join(ROOT, "catalog"));
    const tomlSafetyOnly = [...scan.safetyOnlyIds].filter((id) => id.startsWith("toml/"));
    assert.deepEqual(tomlSafetyOnly, [], `Remaining safety-only in catalog/toml/: ${tomlSafetyOnly.join(", ")}`);
  });

  it("proves all 13 newly-added catalog/toml obligations cold under CI rlimit", { timeout: 180_000 }, (t) => {
    if (!hasZ3() && process.env["ZERO_REQUIRE_Z3"] !== "1") {
      t.skip("z3 not available on PATH");
      return;
    }
    for (const item of TARGETS) {
      const dir = join(ROOT, "catalog/toml", item.bundle, item.arch);
      const args = [
        "prove",
        "--target",
        item.target,
        "--dir",
        dir,
        "--solver",
        "z3",
        "--no-cache",
        "--timeout-ms",
        "15000",
        "--rlimit",
        "100000000",
        "--json",
      ];
      if (item.func) args.push("--func", item.func);
      const out = runZero(args);
      const receipt = JSON.parse(out) as { verdict: string; ok: boolean };
      assert.equal(receipt.ok, true, `${item.bundle}/${item.arch} ok`);
      assert.equal(receipt.verdict, "PROVED", `${item.bundle}/${item.arch} PROVED`);
    }
  });
});
