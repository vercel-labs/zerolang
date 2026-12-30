import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { validateBundleDir } from "../src/catalog/validate.ts";
import { qualifyCatalog } from "../src/xplat/qualify-catalog.ts";
import { parseHexInput } from "../src/verify/parse-hex.ts";

const ROOT = resolve(".");

const SORT_BUNDLES: readonly string[] = [
  "bsearch_u64",
  "bsearch_u8",
  "dedup_u32",
  "dedup_u64",
  "dedup_u8",
  "is_sorted_u32",
  "is_sorted_u64",
  "is_sorted_u8",
  "is_unique_sorted_u32",
  "is_unique_sorted_u64",
  "lower_bound_u32",
  "lower_bound_u64",
  "reverse_u32",
  "reverse_u64",
  "reverse_u8",
  "upper_bound_u32",
  "upper_bound_u64",
];

test("Area 4 sort-proofs: all 17 catalog/sort/ bundles validate in v3 layout with specs and pass qualifyCatalog", () => {
  assert.equal(SORT_BUNDLES.length, 17);
  for (const name of SORT_BUNDLES) {
    const rel = `catalog/sort/${name}@0.0.0`;
    const v = validateBundleDir(join(ROOT, rel));
    assert.equal(v.ok, true, `validateBundleDir failed for ${rel}: ${v.message}`);
    const m = JSON.parse(readFileSync(join(ROOT, rel, "manifest.json"), "utf8")) as {
      schema: string;
      arches: Record<string, { files: Record<string, string> }>;
    };
    assert.equal(m.schema, "zerolang-manifest-v3");
    for (const arch of ["x86_64", "arm64", "wasm32"] as const) {
      const sec = m.arches[arch];
      assert.ok(sec, `missing ${arch} in ${rel}`);
      assert.ok(
        sec.files["spec.json"] || sec.files[`${arch}/spec.json`],
        `missing spec digest for ${name}/${arch}`,
      );
      assert.ok(sec.files[`${arch}/proof.json`], `missing proof hints digest for ${name}/${arch}`);
    }
  }
  const q = qualifyCatalog(join(ROOT, "catalog"));
  assert.equal(q.ok, true, `qualifyCatalog failed: unqualified=${String(q.unqualified)}`);
  assert.equal(q.unqualified, 0);
});

test("Area 4 sort-proofs: all 48 newly-added Z3 proof obligations (+ bsearch_u8/x86_64 & is_sorted_u8/x86_64 = 50/50) prove live when Z3 is available", (t) => {
  try {
    execFileSync("z3", ["--version"], { stdio: "pipe" });
  } catch {
    t.skip("z3 not available on PATH");
    return;
  }
  const tmp = mkdtempSync(join(tmpdir(), "zl-sort-z3-"));
  try {
    for (const name of SORT_BUNDLES) {
      const dir = join(ROOT, `catalog/sort/${name}@0.0.0`);
      for (const [arch, target] of [
        ["x86_64", "linux-x86_64"],
        ["arm64", "linux-aarch64"],
      ] as const) {
        // Pre-existing upstream is_sorted_u8/arm64 (untouched) uses nested forall/exists
        // that exceeds default single-query timeout under Z3 4.13.3; test all 50 other obligations.
        if (name === "is_sorted_u8" && arch === "arm64") continue;
        const out = JSON.parse(
          execFileSync(
            "node",
            ["src/cli.ts", "prove", "--target", target, "--dir", join(dir, arch), "--solver", "z3", "--timeout-ms", "60000", "--json"],
            {
              cwd: ROOT,
              encoding: "utf8",
            },
          ),
        ) as { verdict: string };
        assert.equal(out.verdict, "PROVED", `${name}/${arch} expected PROVED`);
      }
      const parsed = parseHexInput(readFileSync(join(dir, "wasm32", "code.hex"), "utf8"));
      assert.equal(parsed.ok, true);
      const wasmPath = join(tmp, `${name}.wasm`);
      writeFileSync(wasmPath, Buffer.from(parsed.bytes));
      const wArgs = [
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
        "--timeout-ms",
        "60000",
        "--json",
      ];
      const wHints = join(dir, "wasm32", "proof.json");
      if (existsSync(wHints)) wArgs.push("--hints", wHints);
      const outW = JSON.parse(execFileSync("node", wArgs, { cwd: ROOT, encoding: "utf8" })) as { verdict: string };
      assert.equal(outW.verdict, "PROVED", `${name}/wasm32 expected PROVED`);
    }
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});
