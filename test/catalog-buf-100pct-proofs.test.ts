import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { describe, it } from "node:test";
import { parseHexInput } from "../src/verify/parse-hex.ts";

const ROOT = resolve(import.meta.dirname, "..");

function hasZ3(): boolean {
  try {
    execFileSync("z3", ["--version"], { stdio: "ignore" });
    return true;
  } catch {
    return false;
  }
}

const NEW_PROOFS: ReadonlyArray<{
  routine: string;
  arch: "x86_64" | "arm64" | "wasm32";
}> = [
  { routine: "bitset_first_set", arch: "wasm32" },
  { routine: "deque_u64_pop_back", arch: "x86_64" },
  { routine: "deque_u64_pop_front", arch: "x86_64" },
  { routine: "deque_u64_push_back", arch: "x86_64" },
  { routine: "deque_u64_push_front", arch: "x86_64" },
  { routine: "heap_u64_sift_down", arch: "x86_64" },
  { routine: "heap_u64_sift_down", arch: "arm64" },
];

describe("catalog/buf 100% provable coverage live Z3 proofs", () => {
  it("proves all 7 newly specced catalog/buf bundles with Z3 under CI rlimit", (t) => {
    if (!hasZ3()) {
      if (process.env.ZERO_REQUIRE_Z3 === "1") {
        assert.fail("ZERO_REQUIRE_Z3=1 is set but z3 is not on PATH");
      }
      t.skip("z3 not available on PATH");
      return;
    }
    const tmp = mkdtempSync(join(tmpdir(), "zl-buf-100pct-"));
    try {
      for (const { routine, arch } of NEW_PROOFS) {
        const dir = join(ROOT, "catalog", "buf", `${routine}@0.0.0`);
        let args: string[];
        if (arch === "wasm32") {
          const wasmPath = join(tmp, `${routine}.wasm`);
          const hex = readFileSync(join(dir, "wasm32", "code.hex"), "utf8");
          const parsed = parseHexInput(hex);
          assert.ok(parsed.ok, `parseHexInput failed for ${routine}`);
          writeFileSync(wasmPath, Buffer.from(parsed.bytes));
          args = [
            "src/cli.ts",
            "prove",
            "--target",
            "wasm32",
            "--wasm",
            wasmPath,
            "--func",
            routine,
            "--spec",
            join(dir, "wasm32", "spec.json"),
            "--hints",
            join(dir, "wasm32", "proof.json"),
          ];
        } else {
          const target = arch === "x86_64" ? "linux-x86_64" : "linux-aarch64";
          args = ["src/cli.ts", "prove", "--target", target, "--dir", join(dir, arch)];
        }
        const out = execFileSync(
          "node",
          [...args, "--solver", "z3", "--rlimit", "100000000", "--timeout-ms", "60000", "--json"],
          { cwd: ROOT, encoding: "utf8" },
        );
        const receipt = JSON.parse(out);
        assert.equal(receipt.verdict, "PROVED", `expected PROVED for buf/${routine}/${arch}`);
      }
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  });
});
