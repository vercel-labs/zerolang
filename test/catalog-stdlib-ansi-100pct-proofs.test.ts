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

const BUNDLES = [
  "is_c0_control",
  "is_csi_final",
  "is_csi_inter",
  "is_csi_param",
  "sgr_is_basic_bg",
  "sgr_is_basic_fg",
];

describe("catalog/ansi 100% 3-arch Z3 proved coverage (30/30 obligations, 0 safety-only)", () => {
  it("achieves 100% 3-arch spec+proof coverage with 0 safety-only across all 10 bundles in catalog/ansi/", () => {
    const dir = join(ROOT, "catalog/ansi");
    const bundles = readdirSync(dir).filter((d) => d.includes("@")).sort();
    assert.equal(bundles.length, 10);
    for (const b of bundles) {
      const m = JSON.parse(readFileSync(join(dir, b, "manifest.json"), "utf8")) as {
        arches: Record<string, { files: Record<string, string> }>;
      };
      for (const arch of ["x86_64", "arm64", "wasm32"]) {
        const files = m.arches[arch]?.files ?? {};
        assert.ok(files[`${arch}/spec.json`] || files["spec.json"], `${b}/${arch} has spec.json`);
        assert.ok(files[`${arch}/proof.json`], `${b}/${arch} has proof.json`);
      }
    }
    const scan = scanCatalogSpecStrength(join(ROOT, "catalog"));
    const safetyOnly = [...scan.safetyOnlyIds].filter((id) => id.startsWith("ansi/"));
    assert.deepEqual(safetyOnly, [], `Remaining safety-only in catalog/ansi/: ${safetyOnly.join(", ")}`);
  });

  it("proves all 18 newly-added catalog/ansi obligations cold under CI rlimit", { timeout: 180_000 }, (t) => {
    if (!hasZ3() && process.env["ZERO_REQUIRE_Z3"] !== "1") {
      t.skip("z3 not available on PATH");
      return;
    }
    for (const name of BUNDLES) {
      for (const [arch, target] of [
        ["x86_64", "linux-x86_64"],
        ["arm64", "linux-aarch64"],
        ["wasm32", "wasm32"],
      ] as const) {
        const dir = join(ROOT, "catalog/ansi", `${name}@0.0.0`, arch);
        const args = [
          "prove",
          "--target",
          target,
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
        if (arch === "wasm32") args.push("--func", name);
        const out = runZero(args);
        const receipt = JSON.parse(out) as { verdict: string; ok: boolean };
        assert.equal(receipt.ok, true, `${name}/${arch} ok`);
        assert.equal(receipt.verdict, "PROVED", `${name}/${arch} PROVED`);
      }
    }
  });
});
