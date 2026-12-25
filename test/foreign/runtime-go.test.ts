/**
 * Foreign-compiler Go runtime acceptance test (`pnpm run test:foreign`).
 *
 * Exercises real multi-threaded Go binaries under `runtime-go`:
 * - When `go` is installed: compiles a real `CGO_ENABLED=0` multi-goroutine Go CLI and verifies
 *   `run-elf --allow-syscalls runtime-go`, `fuzz --elf --iterations 50`, and the documented
 *   nil-pointer `SIGSEGV` -> `fault` divergence (Go `recover()` cannot catch fatal SIGSEGV).
 * - When a prebuilt static Go binary (`/usr/bin/pebble`) is present on Linux x86-64: runs
 *   `/usr/bin/pebble --version` under `runtime-go` and checks clean `exited: 0` output.
 */
import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const CLI = join(process.cwd(), "src", "cli.ts");
const IS_X64_LINUX = process.platform === "linux" && process.arch === "x64";

function runCli(args: string[]): { status: number; stdout: string; stderr: string } {
  const res = spawnSync(process.execPath, [CLI, ...args], {
    encoding: "utf8",
    timeout: 60_000,
  });
  return {
    status: res.status ?? -1,
    stdout: res.stdout ?? "",
    stderr: res.stderr ?? "",
  };
}

function hasGo(): boolean {
  const res = spawnSync("go", ["version"], { encoding: "utf8" });
  return res.status === 0;
}

test(
  "test:foreign — real Go CLI under runtime-go (goroutines, fuzz, and documented nil-pointer SIGSEGV divergence)",
  { skip: !IS_X64_LINUX || !hasGo() },
  () => {
    const dir = mkdtempSync(join(tmpdir(), "zerolang-foreign-go-"));
    try {
      const mainGo = join(dir, "main.go");
      const binPath = join(dir, "go-cli");
      writeFileSync(
        mainGo,
        [
          "package main",
          'import ("fmt"; "io"; "os"; "sync")',
          "func main() {",
          '  if len(os.Args) > 1 && os.Args[1] == "nil" {',
          "    defer func() { _ = recover() }()",
          "    var p *int",
          "    *p = 1",
          "    return",
          "  }",
          "  data, _ := io.ReadAll(os.Stdin)",
          "  var wg sync.WaitGroup",
          "  ch := make(chan int, 2)",
          "  for g := 0; g < 2; g++ {",
          "    wg.Add(1)",
          "    go func(id int) {",
          "      defer wg.Done()",
          "      sum := id",
          "      for _, b := range data { sum += int(b) }",
          "      ch <- sum",
          "    }(g)",
          "  }",
          "  wg.Wait()",
          "  close(ch)",
          "  total := 0",
          "  for v := range ch { total += v }",
          '  fmt.Printf("sum=%d\\n", total)',
          "}",
          "",
        ].join("\n"),
      );
      const build = spawnSync("go", ["build", "-o", binPath, mainGo], {
        cwd: dir,
        env: { ...process.env, CGO_ENABLED: "0" },
        encoding: "utf8",
      });
      assert.equal(build.status, 0, build.stderr);

      const memFlags = [
        "--rss-bytes",
        String(128 * 1024 * 1024),
        "--max-virtual-bytes",
        String(2 * 1024 * 1024 * 1024),
        "--allow-advisory-rss",
      ];

      const rRun = runCli([
        "run-elf",
        "--allow-no-namespaces",
        "--unverified",
        "--elf",
        binPath,
        "--allow-syscalls",
        "runtime-go",
        ...memFlags,
        "--stdin-hex",
        "010203",
      ]);
      assert.equal(rRun.status, 0, rRun.stderr || rRun.stdout);
      const jRun = JSON.parse(rRun.stdout);
      assert.equal(jRun.outcome, "exited");
      assert.equal(jRun.exit, 0);
      assert.equal(Buffer.from(jRun.stdout, "hex").toString("utf8").trim(), "sum=13");

      // Documented nil-pointer SIGSEGV divergence: fails closed with `fault` (`SIGSEGV`).
      const rNil = runCli([
        "run-elf",
        "--allow-no-namespaces",
        "--unverified",
        "--elf",
        binPath,
        "--allow-syscalls",
        "runtime-go",
        ...memFlags,
        "--argv",
        "nil",
      ]);
      assert.equal(rNil.status, 1);
      const jNil = JSON.parse(rNil.stdout);
      assert.equal(jNil.outcome, "fault");
      assert.equal(jNil.signalName, "SIGSEGV");

      const rFuzz = runCli([
        "fuzz",
        "--allow-no-namespaces",
        "--elf",
        binPath,
        "--allow-syscalls",
        "runtime-go",
        ...memFlags,
        "--iterations",
        "50",
        "--seed",
        "10",
      ]);
      assert.equal(rFuzz.status, 0, rFuzz.stderr || rFuzz.stdout);
      const jFuzz = JSON.parse(rFuzz.stdout);
      assert.equal(jFuzz.ok, true);
      assert.equal(jFuzz.iterations, 50);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  },
);

test(
  "test:foreign — shipped static Go binary (/usr/bin/pebble --version) runs cleanly under runtime-go",
  { skip: !IS_X64_LINUX || !existsSync("/usr/bin/pebble") },
  () => {
    const r = runCli([
      "run-elf",
      "--allow-no-namespaces",
      "--unverified",
      "--elf",
      "/usr/bin/pebble",
      "--allow-syscalls",
      "runtime-go",
      "--rss-bytes",
      String(128 * 1024 * 1024),
      "--max-virtual-bytes",
      String(2 * 1024 * 1024 * 1024),
      "--allow-advisory-rss",
      "--argv",
      "--version",
    ]);
    assert.equal(r.status, 0, r.stderr || r.stdout);
    const j = JSON.parse(r.stdout);
    assert.equal(j.outcome, "exited");
    assert.equal(j.exit, 0);
    assert.match(Buffer.from(j.stdout, "hex").toString("utf8").trim(), /^v\d+\.\d+/);
  },
);
