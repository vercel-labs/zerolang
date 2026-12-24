/**
 * Tests for PR 9: kernel-enforced cgroup v2 memory boundary (`--max-virtual-bytes`),
 * fail-closed `memory-boundary-unavailable` refusal on non-delegated hosts,
 * opt-in `--allow-advisory-rss` fallback with honest `memoryEnforcement` reporting,
 * `--cgroup-root` cgroupfs verification, and zero behavior change for default runs.
 */
import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import {
  accessSync,
  constants as fsConstants,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const CLI = join(process.cwd(), "src", "cli.ts");
const IS_X64_LINUX = process.platform === "linux" && process.arch === "x64";

function runCli(args: string[]): { status: number; stdout: string; stderr: string } {
  const res = spawnSync(process.execPath, [CLI, ...args], {
    encoding: "utf8",
    timeout: 30_000,
  });
  return {
    status: res.status ?? -1,
    stdout: res.stdout ?? "",
    stderr: res.stderr ?? "",
  };
}

function hasClang(): boolean {
  const res = spawnSync("clang", ["--version"], { encoding: "utf8" });
  return res.status === 0;
}

/** Discovers whether the current process has a writable delegated cgroup v2 parent with `memory`. */
function discoverWritableCgroupV2Root(): string | null {
  try {
    const cgText = readFileSync("/proc/self/cgroup", "utf8");
    let rel = "";
    for (const line of cgText.split("\n")) {
      if (line.startsWith("0::")) {
        rel = line.slice(3).trim();
        break;
      }
    }
    if (rel === "") return null;
    const dir = rel === "/" ? "/sys/fs/cgroup" : "/sys/fs/cgroup" + rel;
    const sub = readFileSync(join(dir, "cgroup.subtree_control"), "utf8");
    if (!sub.split(/\s+/).includes("memory")) return null;
    accessSync(dir, fsConstants.W_OK);
    return dir;
  } catch {
    return null;
  }
}

test(
  "PR 9: default runs emit no memoryEnforcement field; --max-virtual-bytes enforces fail-closed refusal or cgroup-v2/advisory-poll",
  { skip: !IS_X64_LINUX || !hasClang() },
  () => {
    const dir = mkdtempSync(join(tmpdir(), "zerolang-pr9-"));
    try {
      // Build a real static-PIE C program supporting three modes via argv[1]:
      //   "ok"    -> reserves a 256 MiB anonymous virtual mapping (PROT_NONE, 0 RSS) and exits 0
      //   "touch" -> reserves and dirties 48 MiB of resident pages (triggers rss-limit when capped at 16 MiB)
      //   "enomem"-> asks mmap for 8 GiB (exceeds RLIMIT_AS = max-virtual-bytes), catches ENOMEM, exits 42
      const srcPath = join(dir, "memprobe.c");
      const binPath = join(dir, "memprobe.elf");
      writeFileSync(
        srcPath,
        [
          "#include <errno.h>",
          "#include <stdint.h>",
          "#include <stdio.h>",
          "#include <string.h>",
          "#include <sys/mman.h>",
          "#include <unistd.h>",
          "int main(int argc, char **argv) {",
          '  const char *mode = argc > 1 ? argv[1] : "ok";',
          '  if (strcmp(mode, "ok") == 0) {',
          "    size_t span = 256ULL * 1024 * 1024;",
          "    void *p = mmap(NULL, span, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);",
          "    if (p == MAP_FAILED) return 11;",
          '    puts("reserved-256m-ok");',
          "    return 0;",
          "  }",
          '  if (strcmp(mode, "enomem") == 0) {',
          "    size_t huge = 4ULL * 1024 * 1024 * 1024;",
          "    void *p = mmap(NULL, huge, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);",
          "    if (p == MAP_FAILED && errno == ENOMEM) return 42;",
          "    return 12;",
          "  }",
          '  if (strcmp(mode, "touch") == 0) {',
          "    size_t len = 48ULL * 1024 * 1024;",
          "    uint8_t *p = mmap(NULL, len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);",
          "    if (p == MAP_FAILED) return 13;",
          "    for (size_t off = 0; off < len; off += 4096) {",
          "      p[off] = (uint8_t)(off >> 12);",
          "      if ((off & ((1ULL << 20) - 1)) == 0) usleep(2000);",
          "    }",
          "    usleep(50000);",
          "    return 0;",
          "  }",
          "  return 1;",
          "}",
          "",
        ].join("\n"),
      );
      const cc = spawnSync("clang", ["-O2", "-fPIE", "-static-pie", "-o", binPath, srcPath], {
        encoding: "utf8",
      });
      assert.equal(cc.status, 0, cc.stderr);

      // 1. Default run-elf without `--max-virtual-bytes` does NOT emit `memoryEnforcement`
      //    and preserves default RLIMIT_AS behavior (`ok` fails to reserve 256 MiB under 16 MiB RLIMIT_AS).
      const rDefault = runCli([
        "run-elf",
        "--allow-no-namespaces",
        "--unverified",
        "--elf",
        binPath,
        "--elf-mode",
        "static-pie",
        "--allow-syscalls",
        "runtime-libc",
        "--argv",
        "ok",
      ]);
      assert.equal(rDefault.status, 0, rDefault.stderr || rDefault.stdout);
      const jDefault = JSON.parse(rDefault.stdout);
      assert.equal(jDefault.outcome, "exited");
      assert.equal(jDefault.exit, 11); // mmap 256 MiB refused by default 16 MiB RLIMIT_AS
      assert.equal("memoryEnforcement" in jDefault, false);

      // 2. Non-cgroupfs / symlink `--cgroup-root` MUST ALWAYS be refused with `memory-boundary-unavailable` (exit 2),
      //    preventing any caller from spoofing cgroup v2 enforcement via `/tmp` or a symlink!
      const fakeDir = join(dir, "fake-cgroup");
      const symLink = join(dir, "sym-cgroup");
      symlinkSync("/sys/fs/cgroup", symLink);
      for (const badRoot of [fakeDir, symLink, "/tmp", "/sys/fs/cgroup/../tmp"]) {
        const rBad = runCli([
          "run-elf",
          "--allow-no-namespaces",
          "--unverified",
          "--elf",
          binPath,
          "--elf-mode",
          "static-pie",
          "--allow-syscalls",
          "runtime-libc",
          "--rss-bytes",
          String(16 * 1024 * 1024),
          "--max-virtual-bytes",
          String(512 * 1024 * 1024),
          "--cgroup-root",
          badRoot,
          "--argv",
          "ok",
        ]);
        assert.equal(rBad.status, 2, `bad cgroup root ${badRoot} must exit 2`);
        const errBad = JSON.parse(rBad.stderr);
        assert.equal(errBad.error, "memory-boundary-unavailable");
        assert.match(errBad.detail, /cgroupV2Memory=false/);
      }

      // 3. When `--max-virtual-bytes <= --rss-bytes`, no cgroup is needed and `memoryEnforcement` reports `"rlimit-as"`.
      const rRlimit = runCli([
        "run-elf",
        "--allow-no-namespaces",
        "--unverified",
        "--elf",
        binPath,
        "--elf-mode",
        "static-pie",
        "--allow-syscalls",
        "runtime-libc",
        "--rss-bytes",
        String(16 * 1024 * 1024),
        "--max-virtual-bytes",
        String(16 * 1024 * 1024),
        "--argv",
        "enomem",
      ]);
      assert.equal(rRlimit.status, 0, rRlimit.stderr || rRlimit.stdout);
      const jRlimit = JSON.parse(rRlimit.stdout);
      assert.equal(jRlimit.outcome, "exited");
      assert.equal(jRlimit.exit, 42);
      assert.equal(jRlimit.memoryEnforcement, "rlimit-as");

      const delegatedRoot = discoverWritableCgroupV2Root();
      if (delegatedRoot === null) {
        // 4A. Non-delegated host: `--max-virtual-bytes > --rss-bytes` WITHOUT `--allow-advisory-rss`
        //     MUST refuse closed with exit 2 and `memory-boundary-unavailable`!
        const rNoCg = runCli([
          "run-elf",
          "--allow-no-namespaces",
          "--unverified",
          "--elf",
          binPath,
          "--elf-mode",
          "static-pie",
          "--allow-syscalls",
          "runtime-libc",
          "--rss-bytes",
          String(16 * 1024 * 1024),
          "--max-virtual-bytes",
          String(512 * 1024 * 1024),
          "--argv",
          "ok",
        ]);
        assert.equal(rNoCg.status, 2);
        const errNoCg = JSON.parse(rNoCg.stderr);
        assert.equal(errNoCg.error, "memory-boundary-unavailable");
        assert.match(errNoCg.detail, /hostCapabilities:/);

        // 4B. With opt-in `--allow-advisory-rss`:
        //     - `ok` reserves 256 MiB virtually while keeping RSS low -> exits 0 with `"advisory-poll"`
        const rAdvOk = runCli([
          "run-elf",
          "--allow-no-namespaces",
          "--unverified",
          "--elf",
          binPath,
          "--elf-mode",
          "static-pie",
          "--allow-syscalls",
          "runtime-libc",
          "--rss-bytes",
          String(16 * 1024 * 1024),
          "--max-virtual-bytes",
          String(512 * 1024 * 1024),
          "--allow-advisory-rss",
          "--argv",
          "ok",
        ]);
        assert.equal(rAdvOk.status, 0, rAdvOk.stderr || rAdvOk.stdout);
        const jAdvOk = JSON.parse(rAdvOk.stdout);
        assert.equal(jAdvOk.outcome, "exited");
        assert.equal(jAdvOk.exit, 0);
        assert.equal(jAdvOk.memoryEnforcement, "advisory-poll");

        //     - `enomem` hits RLIMIT_AS cleanly and exits 42 (NOT falsely labeled `rss-limit`!)
        const rAdvEnomem = runCli([
          "run-elf",
          "--allow-no-namespaces",
          "--unverified",
          "--elf",
          binPath,
          "--elf-mode",
          "static-pie",
          "--allow-syscalls",
          "runtime-libc",
          "--rss-bytes",
          String(16 * 1024 * 1024),
          "--max-virtual-bytes",
          String(512 * 1024 * 1024),
          "--allow-advisory-rss",
          "--argv",
          "enomem",
        ]);
        assert.equal(rAdvEnomem.status, 0, rAdvEnomem.stderr || rAdvEnomem.stdout);
        const jAdvEnomem = JSON.parse(rAdvEnomem.stdout);
        assert.equal(jAdvEnomem.outcome, "exited");
        assert.equal(jAdvEnomem.exit, 42);
        assert.equal(jAdvEnomem.memoryEnforcement, "advisory-poll");

        //     - `touch` dirties 48 MiB against a 16 MiB RSS cap -> stopped as `outcome: "rss-limit"`!
        const rAdvTouch = runCli([
          "run-elf",
          "--allow-no-namespaces",
          "--unverified",
          "--elf",
          binPath,
          "--elf-mode",
          "static-pie",
          "--allow-syscalls",
          "runtime-libc",
          "--rss-bytes",
          String(16 * 1024 * 1024),
          "--max-virtual-bytes",
          String(512 * 1024 * 1024),
          "--allow-advisory-rss",
          "--argv",
          "touch",
        ]);
        assert.equal(rAdvTouch.status, 1);
        const jAdvTouch = JSON.parse(rAdvTouch.stdout);
        assert.equal(jAdvTouch.outcome, "rss-limit");
        assert.equal(jAdvTouch.memoryEnforcement, "advisory-poll");
      } else {
        // 5. Delegated cgroup v2 host: verify kernel-enforced `cgroup-v2` mode, real OOM attribution,
        //    non-OOM ENOMEM preservation, and zero leaked `zero-guest-*` cgroup directories!
        const beforeEntries = readdirSync(delegatedRoot).filter((e) => e.startsWith("zero-guest-"));

        const rCgOk = runCli([
          "run-elf",
          "--allow-no-namespaces",
          "--unverified",
          "--elf",
          binPath,
          "--elf-mode",
          "static-pie",
          "--allow-syscalls",
          "runtime-libc",
          "--rss-bytes",
          String(16 * 1024 * 1024),
          "--max-virtual-bytes",
          String(512 * 1024 * 1024),
          "--argv",
          "ok",
        ]);
        assert.equal(rCgOk.status, 0, rCgOk.stderr || rCgOk.stdout);
        const jCgOk = JSON.parse(rCgOk.stdout);
        assert.equal(jCgOk.outcome, "exited");
        assert.equal(jCgOk.exit, 0);
        assert.equal(jCgOk.memoryEnforcement, "cgroup-v2");

        const rCgEnomem = runCli([
          "run-elf",
          "--allow-no-namespaces",
          "--unverified",
          "--elf",
          binPath,
          "--elf-mode",
          "static-pie",
          "--allow-syscalls",
          "runtime-libc",
          "--rss-bytes",
          String(16 * 1024 * 1024),
          "--max-virtual-bytes",
          String(512 * 1024 * 1024),
          "--argv",
          "enomem",
        ]);
        assert.equal(rCgEnomem.status, 0, rCgEnomem.stderr || rCgEnomem.stdout);
        const jCgEnomem = JSON.parse(rCgEnomem.stdout);
        assert.equal(jCgEnomem.outcome, "exited");
        assert.equal(jCgEnomem.exit, 42);
        assert.equal(jCgEnomem.memoryEnforcement, "cgroup-v2");

        const rCgTouch = runCli([
          "run-elf",
          "--allow-no-namespaces",
          "--unverified",
          "--elf",
          binPath,
          "--elf-mode",
          "static-pie",
          "--allow-syscalls",
          "runtime-libc",
          "--rss-bytes",
          String(16 * 1024 * 1024),
          "--max-virtual-bytes",
          String(512 * 1024 * 1024),
          "--argv",
          "touch",
        ]);
        assert.equal(rCgTouch.status, 1);
        const jCgTouch = JSON.parse(rCgTouch.stdout);
        assert.equal(jCgTouch.outcome, "rss-limit");
        assert.equal(jCgTouch.memoryEnforcement, "cgroup-v2");

        const afterEntries = readdirSync(delegatedRoot).filter((e) => e.startsWith("zero-guest-"));
        assert.deepEqual(afterEntries, beforeEntries, "transient cgroup leaf must be removed after every run");
      }
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  },
);
