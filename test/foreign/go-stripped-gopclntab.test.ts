/**
 * Real-compiler integration tests for stripped Go binaries (`go build -ldflags="-s -w"`)
 * across `linux/amd64` (default + `-buildmode=pie`) and `linux/arm64` via `.gopclntab`.
 */
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import { runCli } from "../harness.ts";

function hasGo(): boolean {
  const r = spawnSync("go", ["version"], { encoding: "utf8" });
  return r.status === 0;
}

test("real stripped Go binaries (amd64, amd64-pie, arm64) resolve symbols and disassemble via .gopclntab", (t) => {
  if (!hasGo()) {
    t.skip("go toolchain not installed");
    return;
  }
  const dir = mkdtempSync(join(tmpdir(), "zerolang-go-gopclntab-"));
  try {
    writeFileSync(join(dir, "go.mod"), "module goapp\ngo 1.21\n");
    writeFileSync(
      join(dir, "main.go"),
      [
        "package main",
        'import "fmt"',
        "//go:noinline",
        "func SumBytes(b []byte) uint64 {",
        "  var acc uint64",
        "  for _, x := range b { acc += uint64(x) }",
        "  return acc",
        "}",
        'func main() { fmt.Println(SumBytes([]byte("abc"))) }',
        "",
      ].join("\n"),
    );

    const cases: { name: string; goarch: string; pie: boolean }[] = [
      { name: "amd64", goarch: "amd64", pie: false },
      { name: "amd64-pie", goarch: "amd64", pie: true },
      { name: "arm64", goarch: "arm64", pie: false },
    ];

    for (const tc of cases) {
      const bin = join(dir, `strip_${tc.name}`);
      const buildArgs = ["build", "-ldflags=-s -w", "-o", bin, "."];
      if (tc.pie) buildArgs.splice(1, 0, "-buildmode=pie");
      const built = spawnSync("go", buildArgs, {
        cwd: dir,
        encoding: "utf8",
        env: { ...process.env, GOOS: "linux", GOARCH: tc.goarch, CGO_ENABLED: "0" },
      });
      assert.equal(built.status, 0, `${tc.name} go build failed: ${built.stderr}`);

      const symRes = runCli(["symbols", "--elf", bin, "--match", "main.SumBytes"]);
      assert.equal(symRes.status, 0, `${tc.name} symbols failed: ${symRes.stderr + symRes.stdout}`);
      const symJson = JSON.parse(symRes.stdout) as {
        ok: boolean;
        symtab_present: boolean;
        source_table: string;
        symbols: { name: string; size: number }[];
      };
      assert.equal(symJson.ok, true);
      assert.equal(symJson.symtab_present, false);
      assert.equal(symJson.source_table, "gopclntab");
      const sumSym = symJson.symbols.find((s) => s.name === "main.SumBytes");
      assert.ok(sumSym !== undefined && sumSym.size > 0, `${tc.name}: expected main.SumBytes from .gopclntab`);

      const disRes = runCli(["disassemble", "--elf", bin, "--symbol", "main.SumBytes"]);
      assert.equal(disRes.status, 0, `${tc.name} disassemble failed: ${disRes.stderr + disRes.stdout}`);
      const disJson = JSON.parse(disRes.stdout) as {
        ok: boolean;
        instructions: { opName: string }[];
      };
      assert.equal(disJson.ok, true);
      assert.ok(disJson.instructions.length >= 5, `${tc.name}: expected >=5 instructions in main.SumBytes`);
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
