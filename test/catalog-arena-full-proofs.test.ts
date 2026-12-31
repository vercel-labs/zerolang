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
const ARENA_DIR = join(ROOT, "catalog", "arena");

const ROUTINES = ["init", "slab_alloc", "slab_free"] as const;

const HARDENED: ReadonlyArray<{
  readonly name: (typeof ROUTINES)[number];
  readonly arch: "x86_64" | "arm64" | "wasm32";
  readonly target: "linux-x86_64" | "linux-aarch64" | "wasm32";
}> = [
  { name: "init", arch: "arm64", target: "linux-aarch64" },
  { name: "slab_alloc", arch: "x86_64", target: "linux-x86_64" },
  { name: "slab_alloc", arch: "arm64", target: "linux-aarch64" },
  { name: "slab_free", arch: "x86_64", target: "linux-x86_64" },
  { name: "slab_free", arch: "arm64", target: "linux-aarch64" },
  { name: "slab_free", arch: "wasm32", target: "wasm32" },
];

test("all 9 touched catalog/arena bundles validate, verify live, and qualify cleanly", () => {
  for (const name of ROUTINES) {
    const base = join(ARENA_DIR, `${name}@0.0.0`);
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

test("all 6 hardened catalog/arena obligations prove live under CI --rlimit 100000000", (t) => {
  try {
    execFileSync("z3", ["--version"], { stdio: "pipe" });
  } catch {
    t.skip("z3 not available on PATH");
    return;
  }

  const tmp = mkdtempSync(join(tmpdir(), "zl-arena-full-z3-"));
  try {
    for (const item of HARDENED) {
      const dir = join(ARENA_DIR, `${item.name}@0.0.0`);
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
