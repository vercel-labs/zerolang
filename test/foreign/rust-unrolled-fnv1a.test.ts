/**
 * Real-compiler integration test: verifies unmodified `rustc -O` x86-64 8x unrolled
 * down-counting (`add rsi, -8; jne`) + scalar-tail leaf functions end-to-end via
 * `zero verify-leaf --elf --symbol`.
 */
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

const ROOT = process.cwd();
const CLI = join(ROOT, "src", "cli.ts");

function hasRustc(): boolean {
  const r = spawnSync("rustc", ["--version"], { encoding: "utf8" });
  return r.status === 0;
}

test("foreign rustc -O: verify-leaf proves 8x unrolled add rsi,-8 + scalar tail on real compiled ELF", (t) => {
  if (process.platform !== "linux" || process.arch !== "x64" || !hasRustc()) {
    t.skip("requires Linux x86-64 with rustc");
    return;
  }
  const dir = mkdtempSync(join(tmpdir(), "zerolang-rustc-unrolled-"));
  try {
    const srcPath = join(dir, "fnv1a.rs");
    const binPath = join(dir, "fnv1a");
    writeFileSync(
      srcPath,
      [
        "#[unsafe(no_mangle)]",
        "#[inline(never)]",
        'pub extern "C" fn fnv1a_rust(ptr: *const u8, len: usize) -> u64 {',
        "    let slice = unsafe { std::slice::from_raw_parts(ptr, len) };",
        "    let mut h: u64 = 0xcbf29ce484222325;",
        "    for &b in slice {",
        "        h ^= b as u64;",
        "        h = h.wrapping_mul(0x100000001b3);",
        "    }",
        "    h",
        "}",
        "fn main() {",
        '    let s = b"zerolang";',
        '    println!("{}", fnv1a_rust(s.as_ptr(), s.len()));',
        "}",
        "",
      ].join("\n"),
    );
    const build = spawnSync("rustc", ["-O", srcPath, "-o", binPath], { encoding: "utf8" });
    assert.equal(build.status, 0, build.stderr + build.stdout);

    const res = spawnSync(
      process.execPath,
      [
        CLI,
        "verify-leaf",
        "--elf", binPath,
        "--symbol", "fnv1a_rust",
        "--abi", "sysv",
        "--signature", "buf-len-to-u64",
        "--profile", "zerolang-func-v2",
      ],
      { cwd: ROOT, encoding: "utf8" },
    );
    assert.equal(res.status, 0, res.stderr + res.stdout);
    const verdict = JSON.parse(res.stdout) as { ok: boolean; code: string; bytes: number; instructions: number };
    assert.equal(verdict.ok, true);
    assert.equal(verdict.code, "verified");
    assert.ok(verdict.instructions >= 20, `expected optimized unrolled loop, got ${String(verdict.instructions)} insns`);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
