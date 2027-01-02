/**
 * Foreign-compiler execution acceptance tests (`pnpm run test:foreign`).
 *
 * Exercises `zero run-leaf --elf --symbol` on real compiler-emitted ELF binaries when
 * `rustc` or `go` are installed on PATH (and always runs `scriptc --strict` when on Linux x86-64).
 */
import assert from "node:assert/strict";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import test from "node:test";

const CLI_PATH = fileURLToPath(new URL("../../src/cli.ts", import.meta.url));

function hasCmd(cmd: string, args: readonly string[] = ["--version"]): boolean {
  const r = spawnSync(cmd, args, { encoding: "utf8" });
  return r.status === 0;
}

test("foreign rustc: run-leaf --elf --symbol executes FNV-1a and CRC32 RODATA lookup table", { skip: !hasCmd("rustc") || process.platform !== "linux" || process.arch !== "x64" }, () => {
  const dir = mkdtempSync(join(tmpdir(), "zero-rust-run-"));
  try {
    const src = join(dir, "lib.rs");
    const bin = join(dir, "rust_leaves");
    writeFileSync(
      src,
      [
        "static LUT: [u8; 16] = [3, 1, 4, 1, 5, 9, 2, 6, 5, 3, 5, 8, 9, 7, 9, 3];",
        "",
        "#[no_mangle]",
        "#[inline(never)]",
        "pub unsafe extern \"C\" fn fnv1a_rust(ptr: *const u8, len: usize) -> u64 {",
        "    let mut h: u64 = 0xcbf29ce484222325;",
        "    let mut i: usize = 0;",
        "    while i < len {",
        "        h ^= *ptr.add(i) as u64;",
        "        h = h.wrapping_mul(0x100000001b3);",
        "        i += 1;",
        "    }",
        "    h",
        "}",
        "",
        "#[no_mangle]",
        "#[inline(never)]",
        "pub unsafe extern \"C\" fn lut_sum_rust(ptr: *const u8, len: usize) -> u64 {",
        "    let mut s: u64 = 0;",
        "    let mut i: usize = 0;",
        "    while i < len {",
        "        let b = (*ptr.add(i) & 0x0f) as usize;",
        "        s = s.wrapping_add(LUT[b] as u64);",
        "        i += 1;",
        "    }",
        "    s",
        "}",
        "",
        "fn main() {",
        "    let data = [1u8, 2, 3];",
        "    let _ = unsafe { fnv1a_rust(data.as_ptr(), data.len()) + lut_sum_rust(data.as_ptr(), data.len()) };",
        "}",
        "",
      ].join("\n"),
    );
    const build = spawnSync("rustc", ["-O", "-C", "target-cpu=x86-64", "-o", bin, src], { encoding: "utf8" });
    assert.equal(build.status, 0, build.stderr || build.stdout);

    const rFnv = spawnSync(
      process.execPath,
      [
        CLI_PATH,
        "run-leaf",
        "--allow-no-namespaces",
        "--elf", bin,
        "--symbol", "fnv1a_rust",
        "--profile", "zerolang-func-v2",
        "--abi", "sysv",
        "--signature", "buf-len-to-u64",
        "--stdin-hex", "616263",
      ],
      { encoding: "utf8" },
    );
    assert.equal(rFnv.status, 0, rFnv.stderr || rFnv.stdout);
    const jFnv = JSON.parse(rFnv.stdout);
    assert.equal(jFnv.ok, true);
    assert.equal(jFnv.result, "0xe71fa2190541574b"); // FNV-1a 64-bit("abc")

    const rLut = spawnSync(
      process.execPath,
      [
        CLI_PATH,
        "run-leaf",
        "--allow-no-namespaces",
        "--elf", bin,
        "--symbol", "lut_sum_rust",
        "--profile", "zerolang-func-v2",
        "--abi", "sysv",
        "--signature", "buf-len-to-u64",
        "--stdin-hex", "000102",
      ],
      { encoding: "utf8" },
    );
    assert.equal(rLut.status, 0, rLut.stderr || rLut.stdout);
    assert.equal(JSON.parse(rLut.stdout).resultDec, "8"); // 3 + 1 + 4
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("foreign go: run-leaf --elf --symbol executes Go ABIInternal []byte FNV-1a", { skip: !hasCmd("go", ["version"]) || process.platform !== "linux" || process.arch !== "x64" }, () => {
  const dir = mkdtempSync(join(tmpdir(), "zero-go-run-"));
  try {
    writeFileSync(join(dir, "go.mod"), "module example.com/zerorun\n\ngo 1.24\n");
    writeFileSync(
      join(dir, "main.go"),
      [
        "package main",
        "",
        "//go:noinline",
        "//go:nosplit",
        "func Fnv1a(b []byte) uint64 {",
        "    var h uint64 = 0xcbf29ce484222325",
        "    for i := 0; i < len(b); i++ {",
        "        h ^= uint64(b[i])",
        "        h *= 0x100000001b3",
        "    }",
        "    return h",
        "}",
        "",
        "func main() {",
        "    _ = Fnv1a([]byte(\"abc\"))",
        "}",
        "",
      ].join("\n"),
    );
    const bin = join(dir, "gorun");
    const build = spawnSync("go", ["build", "-gcflags=-l", "-o", bin, "."], {
      cwd: dir,
      env: { ...process.env, CGO_ENABLED: "0" },
      encoding: "utf8",
    });
    assert.equal(build.status, 0, build.stderr || build.stdout);

    const rGo = spawnSync(
      process.execPath,
      [
        CLI_PATH,
        "run-leaf",
        "--allow-no-namespaces",
        "--elf", bin,
        "--symbol", "main.Fnv1a",
        "--profile", "zerolang-func-v2",
        "--abi", "go-internal",
        "--signature", "bytes-slice-to-u64",
        "--caller-stack-bytes", "64",
        "--stdin-hex", "616263",
      ],
      { encoding: "utf8" },
    );
    assert.equal(rGo.status, 0, rGo.stderr || rGo.stdout);
    const jGo = JSON.parse(rGo.stdout);
    assert.equal(jGo.ok, true);
    assert.equal(jGo.result, "0xe71fa2190541574b");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
