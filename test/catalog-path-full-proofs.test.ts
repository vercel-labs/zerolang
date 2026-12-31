import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import test from "node:test";

import { validateBundleDir } from "../src/catalog/validate.ts";
import { verifyCatalogBundle } from "../src/catalog/verify.ts";
import { parseHexInput } from "../src/verify/parse-hex.ts";
import { qualifyCatalog } from "../src/xplat/qualify-catalog.ts";

const ROOT = resolve(".");
const PATH_DIR = join(ROOT, "catalog", "path");

const ROUTINES = [
  "basename_len",
  "count_components",
  "glob_has_meta",
  "has_single_dot",
  "is_hidden_name",
  "is_unc_root",
  "normalize_slashes",
  "search_list_count",
  "win_to_posix_slashes",
] as const;

const HARDENED: ReadonlyArray<{
  readonly name: (typeof ROUTINES)[number];
  readonly arch: "x86_64" | "arm64" | "wasm32";
  readonly target: "linux-x86_64" | "linux-aarch64" | "wasm32";
}> = [
  { name: "basename_len", arch: "wasm32", target: "wasm32" },
  { name: "count_components", arch: "wasm32", target: "wasm32" },
  { name: "glob_has_meta", arch: "wasm32", target: "wasm32" },
  { name: "has_single_dot", arch: "wasm32", target: "wasm32" },
  { name: "is_hidden_name", arch: "wasm32", target: "wasm32" },
  { name: "search_list_count", arch: "wasm32", target: "wasm32" },
  { name: "win_to_posix_slashes", arch: "wasm32", target: "wasm32" },
  { name: "is_unc_root", arch: "x86_64", target: "linux-x86_64" },
  { name: "is_unc_root", arch: "arm64", target: "linux-aarch64" },
  { name: "is_unc_root", arch: "wasm32", target: "wasm32" },
  { name: "normalize_slashes", arch: "x86_64", target: "linux-x86_64" },
  { name: "normalize_slashes", arch: "wasm32", target: "wasm32" },
];

test("all 27 touched catalog/path bundles validate, verify live, and qualify cleanly", () => {
  for (const name of ROUTINES) {
    const base = join(PATH_DIR, `${name}@0.0.0`);
    for (const arch of ["x86_64", "arm64", "wasm32"] as const) {
      const adir = join(base, arch);
      const val = validateBundleDir(adir);
      assert.equal(val.ok, true, `${name}/${arch} validate failed: ${val.ok ? "" : JSON.stringify(val.errors)}`);
      const ver = verifyCatalogBundle(adir, true);
      assert.equal(ver.ok, true, `${name}/${arch} verify failed: ${ver.ok ? "" : ver.message}`);
      assert.equal(ver.cases?.failed ?? 0, 0, `${name}/${arch} had failing cases`);
    }
  }
  const qual = qualifyCatalog("catalog");
  assert.equal(qual.ok, true, "xplat-qualify failed");
});

test("all 12 hardened catalog/path obligations prove live under CI --rlimit 100000000", (t) => {
  try {
    execFileSync("z3", ["--version"], { stdio: "pipe" });
  } catch {
    t.skip("z3 not available on PATH");
    return;
  }

  const tmp = mkdtempSync(join(tmpdir(), "zl-path-full-z3-"));
  try {
    for (const item of HARDENED) {
      const dir = join(PATH_DIR, `${item.name}@0.0.0`);
      if (item.arch !== "wasm32") {
        const out = JSON.parse(
          execFileSync(
            "node",
            [
              "src/cli.ts",
              "prove",
              "--target",
              item.target,
              "--dir",
              join(dir, item.arch),
              "--solver",
              "z3",
              "--rlimit",
              "100000000",
              "--timeout-ms",
              "60000",
              "--json",
            ],
            { cwd: ROOT, encoding: "utf8" },
          ),
        );
        assert.equal(out.verdict, "PROVED", `${item.name}/${item.arch} expected PROVED`);
      } else {
        const parsed = parseHexInput(readFileSync(join(dir, "wasm32", "code.hex"), "utf8"));
        assert.equal(parsed.ok, true);
        const wasmPath = join(tmp, `${item.name}.wasm`);
        writeFileSync(wasmPath, Buffer.from(parsed.bytes));
        const out = JSON.parse(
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
              item.name,
              "--spec",
              join(dir, "wasm32", "spec.json"),
              "--hints",
              join(dir, "wasm32", "proof.json"),
              "--solver",
              "z3",
              "--rlimit",
              "100000000",
              "--timeout-ms",
              "60000",
              "--json",
            ],
            { cwd: ROOT, encoding: "utf8" },
          ),
        );
        assert.equal(out.verdict, "PROVED", `${item.name}/wasm32 expected PROVED`);
      }
    }
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});
