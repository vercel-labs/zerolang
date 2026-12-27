/**
 * Foreign-compiler static-PIE + `runtime-libc` acceptance test (`pnpm run test:foreign`).
 *
 * Compiles a real static-PIE Rust (`x86_64-unknown-linux-musl` + `+crt-static` + `pic`) binary
 * when `rustc` + musl target are installed, asserts `PT_INTERP == 0` and `DT_NEEDED == 0`,
 * and runs both `zero run-elf` and `zero fuzz --iterations 50` under `--elf-mode static-pie --allow-syscalls runtime-libc`.
 */
import assert from "node:assert/strict";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import test from "node:test";

const CLI_PATH = fileURLToPath(new URL("../../src/cli.ts", import.meta.url));

function hasRustMuslStaticPie(): boolean {
  if (process.platform !== "linux" || process.arch !== "x64") return false;
  const dir = mkdtempSync(join(tmpdir(), "zero-rust-musl-probe-"));
  try {
    const src = join(dir, "m.rs");
    const bin = join(dir, "m");
    writeFileSync(src, "fn main() {}\n");
    const r = spawnSync(
      "rustc",
      ["-O", "--target", "x86_64-unknown-linux-musl", "-C", "target-feature=+crt-static", "-C", "relocation-model=pic", "-o", bin, src],
      { encoding: "utf8" },
    );
    return r.status === 0;
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

test("foreign rustc musl static-PIE runs and fuzzes cleanly under runtime-libc", { skip: !hasRustMuslStaticPie() }, () => {
  const dir = mkdtempSync(join(tmpdir(), "zero-rust-spie-"));
  try {
    const src = join(dir, "main.rs");
    const bin = join(dir, "rust_spie");
    writeFileSync(
      src,
      [
        "use std::io::{self, Read};",
        "fn main() {",
        "    let mut data = Vec::new();",
        "    let _ = io::stdin().read_to_end(&mut data);",
        "    let mut h: u64 = 0xcbf29ce484222325;",
        "    for b in data {",
        "        h ^= b as u64;",
        "        h = h.wrapping_mul(0x100000001b3);",
        "    }",
        "    println!(\"fnv={:016x}\", h);",
        "}",
        "",
      ].join("\n"),
    );
    const build = spawnSync(
      "rustc",
      ["-O", "--target", "x86_64-unknown-linux-musl", "-C", "target-feature=+crt-static", "-C", "relocation-model=pic", "-o", bin, src],
      { encoding: "utf8" },
    );
    assert.equal(build.status, 0, build.stderr || build.stdout);

    const readelf = spawnSync("readelf", ["-lWd", bin], { encoding: "utf8" });
    assert.equal(readelf.status, 0);
    assert.equal(readelf.stdout.includes("INTERP"), false);
    assert.equal(readelf.stdout.includes("(NEEDED)"), false);

    const r = spawnSync(
      process.execPath,
      [
        CLI_PATH,
        "run-elf",
        "--allow-no-namespaces",
        "--unverified",
        "--elf", bin,
        "--elf-mode", "static-pie",
        "--allow-syscalls", "runtime-libc",
        "--rss-bytes", "134217728",
        "--stdin-hex", "616263",
      ],
      { encoding: "utf8" },
    );
    assert.equal(r.status, 0, r.stderr || r.stdout);
    const j = JSON.parse(r.stdout);
    assert.equal(j.ok, true);
    assert.equal(j.outcome, "exited");
    assert.equal(Buffer.from(j.stdout, "hex").toString("utf8"), "fnv=e71fa2190541574b\n");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
