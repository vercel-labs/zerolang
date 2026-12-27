/**
 * Foreign-compiler Go ABI acceptance test (`pnpm run test:foreign`).
 *
 * Compiles a real Go leaf function with `go build -gcflags=-l` (`//go:nosplit`) when `go`
 * is installed on PATH, verifies it with `zero verify-leaf --elf --symbol --abi go-internal`,
 * and checks that a non-nosplit function with a `runtime.morestack_noctxt` call fails closed.
 */
import assert from "node:assert/strict";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import test from "node:test";

const CLI_PATH = fileURLToPath(new URL("../../src/cli.ts", import.meta.url));

function hasGo(): boolean {
  const r = spawnSync("go", ["version"], { encoding: "utf8" });
  return r.status === 0;
}

test("foreign Go compiler: go-internal leaf verifies and stack-growth split fails closed", { skip: !hasGo() }, () => {
  const dir = mkdtempSync(join(tmpdir(), "zero-go-abi-"));
  try {
    writeFileSync(join(dir, "go.mod"), "module example.com/zeroabi\n\ngo 1.24\n");
    writeFileSync(
      join(dir, "main.go"),
      [
        "package main",
        "",
        "//go:noinline",
        "//go:nosplit",
        "func AddOne(x uint64) uint64 {",
        "  return x + 1",
        "}",
        "",
        "//go:noinline",
        "func SplitStack(x uint64) uint64 {",
        "  var arr [1024]uint64",
        "  arr[0] = x",
        "  return arr[0] + 1",
        "}",
        "",
        "func main() {",
        "  _ = AddOne(41)",
        "  _ = SplitStack(41)",
        "}",
        "",
      ].join("\n"),
    );
    const binPath = join(dir, "goabi");
    const build = spawnSync("go", ["build", "-gcflags=-l", "-o", binPath, "."], { cwd: dir, encoding: "utf8" });
    assert.equal(build.status, 0, build.stderr || build.stdout);

    const okLeaf = spawnSync(
      process.execPath,
      [
        CLI_PATH,
        "verify-leaf",
        "--elf", binPath,
        "--symbol", "main.AddOne",
        "--abi", "go-internal",
        "--signature", "u64-to-u64",
        "--caller-stack-bytes", "32",
      ],
      { encoding: "utf8" },
    );
    assert.equal(okLeaf.status, 0, okLeaf.stderr || okLeaf.stdout);
    const okJson = JSON.parse(okLeaf.stdout);
    assert.equal(okJson.ok, true);
    assert.equal(okJson.elf_symbol.abi_id, "go-internal");

    const badSplit = spawnSync(
      process.execPath,
      [
        CLI_PATH,
        "verify-leaf",
        "--elf", binPath,
        "--symbol", "main.SplitStack",
        "--abi", "go-internal",
        "--signature", "u64-to-u64",
        "--caller-stack-bytes", "32",
      ],
      { encoding: "utf8" },
    );
    assert.notEqual(badSplit.status, 0);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
