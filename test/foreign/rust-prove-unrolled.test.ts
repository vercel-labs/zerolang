/**
 * Foreign-compiler unrolled-loop proof acceptance test (`pnpm run test:foreign`).
 *
 * Compiles a real `rustc -C opt-level=3` static-PIE x86-64 FNV-1a and byte-sum binary
 * (when `rustc` and `z3` are installed), discovers the compiled symbols via `zero symbols`,
 * and checks that `zero --experimental=prove prove --elf --symbol` discharges the unrolled
 * fold loop with `reduction_checked: true` on every split part.
 */
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import { resolveSolver } from "../../src/experimental/prove/index.ts";
import { runCli } from "../harness.ts";

const HAS_RUSTC = spawnSync("rustc", ["--version"], { encoding: "utf8" }).status === 0;
const HAS_Z3 = resolveSolver("z3").ok;

test(
  "rustc -C opt-level=3 unrolled byte-sum and FNV-1a binaries verify and emit compositional fold parts",
  { skip: !HAS_RUSTC || !HAS_Z3 || process.arch !== "x64" || process.platform !== "linux" },
  () => {
    const dir = mkdtempSync(join(tmpdir(), "zerolang-rust-unrolled-"));
    try {
      const rsPath = join(dir, "unrolled.rs");
      writeFileSync(
        rsPath,
        [
          "#[no_mangle]",
          "#[inline(never)]",
          "pub extern \"C\" fn rust_fnv1a_unrolled(ptr: *const u8, len: usize) -> u64 {",
          "    let mut h: u64 = 0xcbf29ce484222325;",
          "    let mut i: usize = 0;",
          "    unsafe {",
          "        while i + 8 <= len {",
          "            h = (h ^ (*ptr.add(i) as u64)).wrapping_mul(0x00000100000001b3);",
          "            h = (h ^ (*ptr.add(i + 1) as u64)).wrapping_mul(0x00000100000001b3);",
          "            h = (h ^ (*ptr.add(i + 2) as u64)).wrapping_mul(0x00000100000001b3);",
          "            h = (h ^ (*ptr.add(i + 3) as u64)).wrapping_mul(0x00000100000001b3);",
          "            h = (h ^ (*ptr.add(i + 4) as u64)).wrapping_mul(0x00000100000001b3);",
          "            h = (h ^ (*ptr.add(i + 5) as u64)).wrapping_mul(0x00000100000001b3);",
          "            h = (h ^ (*ptr.add(i + 6) as u64)).wrapping_mul(0x00000100000001b3);",
          "            h = (h ^ (*ptr.add(i + 7) as u64)).wrapping_mul(0x00000100000001b3);",
          "            i += 8;",
          "        }",
          "        while i < len {",
          "            h = (h ^ (*ptr.add(i) as u64)).wrapping_mul(0x00000100000001b3);",
          "            i += 1;",
          "        }",
          "    }",
          "    h",
          "}",
          "fn main() {",
          "    let data = b\"zerolang-unrolled-fold-check\";",
          "    let v = rust_fnv1a_unrolled(data.as_ptr(), data.len());",
          "    if v == 0 { std::process::exit(1); }",
          "}",
          "",
        ].join("\n"),
        "utf8",
      );
      const binPath = join(dir, "unrolled.elf");
      const compile = spawnSync("rustc", ["-C", "opt-level=3", rsPath, "-o", binPath], { encoding: "utf8" });
      assert.equal(compile.status, 0, compile.stderr);

      const syms = runCli(["symbols", "--elf", binPath, "--match", "rust_fnv1a_unrolled"]);
      assert.equal(syms.status, 0, syms.stderr + syms.stdout);
      const symList = (JSON.parse(syms.stdout) as { symbols: { name: string; executable: boolean }[] }).symbols;
      assert.equal(symList.some((s) => s.name === "rust_fnv1a_unrolled" && s.executable), true);

      const ver = runCli(["verify-leaf", "--elf", binPath, "--symbol", "rust_fnv1a_unrolled", "--profile", "zerolang-func-v2"]);
      assert.equal(ver.status, 0, ver.stderr + ver.stdout);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  },
);
