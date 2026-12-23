import { spawnSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

import { parseHexInput } from "../src/verify/parse-hex.ts";

/** Decodes a committed instruction-framed `.hex` file into raw bytes. */
export function readHexFile(filePath: string): Buffer {
  const parsed = parseHexInput(readFileSync(filePath, "utf8"));
  if (parsed.ok === false) {
    throw new Error(`failed to parse hex file ${filePath}: ${parsed.error.message}`);
  }
  return Buffer.from(parsed.bytes);
}

/**
 * Materializes decoded temporary `.bin` copies of catalog bundles (under
 * `<tmp>/catalog/<rel>/x86_64/{code,rodata}.bin`) for native C/Python mmap harnesses,
 * then deletes the temporary directory in `finally`.
 */
export function withTempDecodedCatalog<T>(fn: (tempRoot: string) => T, relDirs?: readonly string[]): T {
  const tempRoot = mkdtempSync(join(tmpdir(), "zerolang-decoded-"));
  try {
    const dirs: string[] = [];
    if (relDirs !== undefined) {
      for (const r of relDirs) dirs.push(r.replace(/^catalog\//, ""));
    } else {
      const catRoot = join(ROOT, "catalog");
      for (const domain of readdirSync(catRoot)) {
        const dp = join(catRoot, domain);
        if (!statSync(dp).isDirectory()) continue;
        for (const bundle of readdirSync(dp)) {
          const bp = join(dp, bundle);
          if (statSync(bp).isDirectory() && existsSync(join(bp, "x86_64", "code.hex"))) {
            dirs.push(join(domain, bundle));
          }
        }
      }
    }
    for (const rel of dirs) {
      const bundleSrc = join(ROOT, "catalog", rel);
      const srcDir = join(bundleSrc, "x86_64");
      const dstDir = join(tempRoot, "catalog", rel, "x86_64");
      mkdirSync(dstDir, { recursive: true });
      writeFileSync(join(dstDir, "code.bin"), readHexFile(join(srcDir, "code.hex")));
      const roHex = join(srcDir, "rodata.hex");
      if (existsSync(roHex)) {
        writeFileSync(join(dstDir, "rodata.bin"), readHexFile(roHex));
      }
      const pubSrc = join(bundleSrc, "tests", "public.json");
      if (existsSync(pubSrc)) {
        mkdirSync(join(tempRoot, "catalog", rel, "tests"), { recursive: true });
        writeFileSync(join(tempRoot, "catalog", rel, "tests", "public.json"), readFileSync(pubSrc));
      }
      const conSrc = join(bundleSrc, "contract.json");
      if (existsSync(conSrc)) {
        writeFileSync(join(tempRoot, "catalog", rel, "contract.json"), readFileSync(conSrc));
      }
    }
    return fn(tempRoot);
  } finally {
    rmSync(tempRoot, { recursive: true, force: true });
  }
}

/**
 * The repository root, one level above this module. A URL's `pathname` is not a file
 * path: it keeps percent-escapes (`%20` for a space), and on Windows it keeps the slash
 * before the drive letter (`/C:/...`).
 */
export function rootFromModuleUrl(url: string | URL): string {
  return fileURLToPath(new URL("..", url));
}

/** Repository root, so tests behave the same however they are invoked. */
export const ROOT: string = rootFromModuleUrl(import.meta.url);

/**
 * The evaluator's receipt key never lives in a project, so a suite keeps its own in a
 * temp file instead of the user's home. A test that needs its own key sets this first.
 */
if (process.env.ZEROLANG_KEY_FILE === undefined) {
  process.env.ZEROLANG_KEY_FILE = join(mkdtempSync(join(tmpdir(), "zerolang-key-")), "key");
}

/** The key file the tests use, created by the first `zero create`. */
export const KEY_FILE: string = process.env.ZEROLANG_KEY_FILE;

/** Set by `pnpm run test:strict` to point every suite at the shipped `zero` binary. */
export const BIN: string = process.env.ZERO_BIN ?? "";

export type CliResult = {
  status: number;
  stdout: string;
  stderr: string;
};

/** The command line that runs `zero` for this test process. */
export function cli(): { file: string; prefix: string[] } {
  if (BIN !== "") {
    return { file: BIN, prefix: [] };
  }
  return { file: process.execPath, prefix: ["src/cli.ts"] };
}

export function runCli(args: readonly string[]): CliResult {
  const { file, prefix } = cli();
  const result = spawnSync(file, [...prefix, ...args], {
    cwd: ROOT,
    encoding: "utf8",
    timeout: 30_000,
  });
  return {
    status: result.status ?? -1,
    stdout: result.stdout ?? "",
    stderr: result.stderr ?? "",
  };
}

export type PackageJson = {
  name: string;
  version: string;
};

export function packageJson(): PackageJson {
  const text = readFileSync(new URL("../package.json", import.meta.url), "utf8");
  return JSON.parse(text) as PackageJson;
}

/** Argument lists exercised by both the Node build and the shipped binary. */
export const CASES: readonly (readonly string[])[] = [
  ["--version", "--json"],
  ["verify-leaf", "--hex", "31 c0 c3"],
  ["verify-leaf", "--target", "linux-aarch64", "--hex", "e0 03 01 aa c0 03 5f d6"],
  ["verify-leaf", "--target", "linux-aarch64", "--hex", "020080d2 e10000b4 03144038 7f280071 41000054 42040091 210400f1 61ffff54 e00302aa c0035fd6"],
  ["verify-leaf", "--target", "linux-aarch64", "--profile", "zerolang-neon-arm64-v1", "--hex", "22ec7c92 030080d2 7f0002eb a2000054 0068e33c 63400091 7f0002eb a3ffff54 000080d2 c0035fd6"],
  ["verify-leaf", "--target", "linux-aarch64", "--hex", "01 00 00 d4 c0 03 5f d6"],
  ["verify-leaf", "--target", "linux-aarch64", "--hex", "bf 3f 03 d5 c0 03 5f d6"],
  ["verify-leaf", "--target", "linux-aarch64", "--profile", "zerolang-neon-arm64-v1", "--hex", "20 84 0c 0f c0 03 5f d6"],
  ["catalog", "validate", "--dir", "catalog/sys-arm64/exit@0.0.0", "--json"],
  ["catalog", "verify", "--dir", "catalog/sys-arm64/exit@0.0.0", "--json"],
  ["verify-leaf", "--target", "linux-aarch64", "--hex", "00 00 40 39 c0 03 5f d6"],
  ["verify-leaf", "--target", "linux-aarch64", "--hex", "ff 23 00 d1 e0 03 40 f9 ff 23 00 91 c0 03 5f d6"],
  [
    "verify-leaf",
    "--target",
    "linux-aarch64",
    "--hex",
    "0000: 02 00 80 d2 ; movz x2, #0\n0004: e1 00 00 b4 ; cbz x1, done\n0008: 03 14 40 38 ; loop: ldrb w3, [x0], #1\n000c: 7f 28 00 71 ; cmp w3, #0x0a\n0010: 41 00 00 54 ; b.ne skip\n0014: 42 04 00 91 ; add x2, x2, #1\n0018: 21 04 00 f1 ; skip: subs x1, x1, #1\n001c: 61 ff ff 54 ; b.ne loop\n0020: e0 03 02 aa ; done: mov x0, x2\n0024: c0 03 5f d6 ; ret",
  ],
  ["verify-leaf", "--target", "linux-aarch64", "--profile", "zerolang-leaf-v1", "--hex", "e0 03 01 aa c0 03 5f d6"],
  ["verify-leaf", "--profile", "zerolang-func-v2", "--hex", "48 83 ec 10 48 89 3c 24 48 8b 04 24 48 83 c4 10 c3"],
  ["verify-leaf", "--profile", "zerolang-func-v2", "--hex", "0f 28 c0 c3"],
  ["verify-leaf", "--profile", "zerolang-leaf-v1", "--hex", "f8 c3"],
  ["verify-leaf", "--profile", "zerolang-func-v2", "--hex", "f8 c3"],
  ["verify-leaf", "--profile", "zerolang-func-v2", "--hex", "f9 c3"],
  ["verify-leaf", "--profile", "zerolang-func-v2", "--hex", "fc c3"],
  ["verify-leaf", "--profile", "zerolang-func-v2", "--hex", "fd c3"],
  ["verify-leaf", "--profile", "zerolang-simd-v1", "--hex", "0f 28 c0 c3"],
  ["verify-leaf", "--profile", "zerolang-simd-v1", "--hex", "0f 28 07 c3"],
  ["verify-leaf", "--profile", "no-such-profile", "--hex", "31 c0 c3"],
  ["verify-leaf", "--hex", "0f 05 c3"],
  ["verify-leaf", "--hex", "31 c0 eb fd"],
  ["verify-leaf", "--hex", "31 c0 48 85 f6 74 13 31 d2 80 3c 17 0a 75 03 48 ff c0 48 ff c2 48 39 f2 72 ef c3"],
  [
    "verify-leaf",
    "--hex",
    "0000: 31 c0                 ; xor eax, eax\n0002: 48 85 f6              ; test rsi, rsi\n0005: 74 13                 ; jz done\n0007: 31 d2                 ; xor edx, edx\n0009: 80 3c 17 0a           ; loop: cmp byte [rdi+rdx], 0x0a\n000d: 75 03                 ; jne skip\n000f: 48 ff c0              ; inc rax\n0012: 48 ff c2              ; skip: inc rdx\n0015: 48 39 f2              ; cmp rdx, rsi\n0018: 72 ef                 ; jb loop\n001a: c3                    ; done: ret",
  ],
  [
    "verify-leaf",
    "--hex",
    "0000: 53\n0001: 48 85 f6\n0004: 74 03 ; jz done\n0006: 48 ff c3\n0009: 5b\n000a: c3 ; done: ret",
  ],
  ["verify-leaf", "--hex", "0000: 53\n0001: 48 85 f6\n0004: 74 03 ; jz nowhere\n0006: 48 ff c3\n0009: 5b\n000a: c3"],
  ["verify-leaf", "--hex", "zz"],
  ["verify-leaf"],
  ["verify-elf"],
  ["verify-elf", "--elf", "/nonexistent/image.elf", "--json"],
  ["verify-elf", "--elf", "/nonexistent/image.elf", "--project", "test/fixtures/nonexistent-project"],
  ["verify-elf", "--elf", "/nonexistent/image.elf", "--project", "test/fixtures/nonexistent-project", "--layout", "bogus"],
  ["catalog"],
  ["catalog", "validate"],
  ["--version"],
  ["-v"],
  ["version"],
  ["--help"],
  ["--help", "--json"],
  ["-h"],
  [],
  ["bogus"],
  ["--experimental"],
  ["--experimental=paint"],
  ["--experimental=paint", "--help"],
  ["--help", "--experimental=paint"],
  ["--experimental=paint", "--version"],
  ["--experimental=", "--help"],
  ["--experimental=echo,"],
  ["--version", "--json", "extra"],
  ["run-leaf", "--code-hex", "31c0c3"],
  ["run-leaf", "--code-hex", "31c0c3", "--allow-no-namespaces"],
  ["run-leaf", "--target", "linux-aarch64", "--code-hex", "e00301aac0035fd6", "--stdin-hex", "616263"],
  ["run-leaf", "--target", "linux-aarch64", "--code-hex", "010000d4"],
  ["trace-leaf", "--target", "linux-aarch64", "--code-hex", "e00301aac0035fd6", "--stdin-hex", "6162"],
  ["run-elf"],
  ["run-elf", "--elf", "/nonexistent/image.elf", "--json"],
  ["run-elf", "--allow-syscalls"],
  ["fuzz"],
  ["fuzz", "--elf", "/nonexistent/image.elf"],
  ["fuzz", "--elf", "/nonexistent/image.elf", "--iterations", "0"],
  ["profile", "--file", "test/fixtures/perf/drop.hex", "--perf-input", "test/fixtures/perf/ip-period-event.perf-script.txt", "--load-va", "0x555555554000"],
  ["profile", "--file", "test/fixtures/perf/drop.hex", "--perf-input", "test/fixtures/perf/default-script.perf-script.txt", "--load-va", "555555554000", "--top", "1"],
  ["profile", "--file", "test/fixtures/perf/drop.hex", "--perf-input", "test/fixtures/perf/default-script.perf-script.txt"],
  ["profile", "--file", "test/fixtures/perf/drop.hex", "--perf-input", "test/fixtures/perf/bad-sample.perf-script.txt", "--load-va", "555555554000"],
  ["profile", "--file", "test/fixtures/perf/drop.hex", "--perf-input", "test/fixtures/perf/no-samples.perf-script.txt"],
  ["profile", "--file", "test/fixtures/perf/drop.hex", "--perf-input", "test/fixtures/perf/no-samples.perf-script.txt", "--top", "0"],
  ["profile", "--file", "test/fixtures/perf/drop.hex", "--perf-input", "test/fixtures/perf/recorded-ip-period-event.perf-script.txt", "--load-va", "0x555555554000"],
  ["profile", "--file", "test/fixtures/perf/drop.hex", "--perf-input", "test/fixtures/perf/recorded-ip-period.perf-script.txt"],
  ["profile", "--file", "test/fixtures/perf/drop.hex", "--perf-input", "test/fixtures/perf/ip-count.perf-script.txt", "--load-va", "555555554000"],
  ["profile", "--file", "test/fixtures/perf/drop.hex"],
  ["fmt"],
  ["fmt", "--file", "catalog/core/strlen@0.0.0/x86_64/code.hex", "--check"],
  ["lint"],
  ["lint", "--file", "catalog/core/strlen@0.0.0/x86_64/code.hex"],
  ["lint", "--file", "catalog/core/strlen@0.0.0/x86_64/code.hex", "--base", "0x1000"],
  ["validate-wasm"],
  ["validate-wasm", "--hex", "00 61 73 6d 01 00 00 00"],
  ["validate-wasm", "--hex", "00 61 73 6d 01 00 00 00 01 04 01 60 00 00 03 02 01 00 0a 05 01 03 00 01 0b"],
  ["validate-wasm", "--hex", "00 61 73 6d 01 00 00 00 01 05 01 60 00 01 7f 03 02 01 00 0a 04 01 02 00 0b"],
  ["validate-wasm", "--wasm", "/nonexistent/module.wasm"],
  ["trace"],
  ["trace", "--hex", "00 61 73 6d 01 00 00 00 01 07 01 60 02 7f 7f 01 7f 03 02 01 00 07 07 01 03 61 64 64 00 00 0a 09 01 07 00 20 00 20 01 6a 0b", "--invoke", "add", "--arg", "i32:17", "--arg", "i32:25"],
  ["trace", "--hex", "00 61 73 6d 01 00 00 00 01 04 01 60 00 00 03 02 01 00 07 08 01 04 74 72 61 70 00 00 0a 05 01 03 00 00 0b", "--invoke", "trap"],
  ["trace", "--wasm", "/nonexistent/module.wasm"],
  ["verify-wasm-leaf"],
  ["verify-wasm-leaf", "--hex", "00 20 01 0f"],
  ["verify-wasm-leaf", "--hex", "00 41 00 28 02 fc ff ff ff 0f 0f"],
  ["verify-wasm-leaf", "--hex", "00 03 40 0c 00 0b 41 00 0f"],
  ["verify-wasm-leaf", "--profile", "zerolang-wasm32-simd-v1", "--hex", "00 fd 0c 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 1a 20 01 0f"],
  ["verify-wasm-leaf", "--wasm", "/nonexistent/leaf.wasm"],
  ["verify-wasm-leaf", "--target", "wasm32-browser", "--memory-pages", "1", "--hex", "00 20 01 2d 00 00 0b"],
  ["verify-wasm-leaf", "--target", "wasm32-browser", "--memory-pages", "1", "--hex", "00 20 01 2d 00 00 0b", "--no-abi-grant"],
  ["verify-wasm-leaf", "--target", "wasm32-browser", "--memory-pages", "1", "--hex", "00 20 01 41 07 71 2d 00 00 0b", "--no-abi-grant"],
  ["verify-wasm-leaf", "--hex", "00 20 01 0f", "--no-abi-grants"],
  ["verify-wasm-leaf", "--file", "test/fixtures/wasm/ptr-len-read.hex", "--target", "wasm32-browser", "--memory-pages", "1", "--json"],
  ["verify-wasm-leaf", "--file", "test/fixtures/wasm/ptr-len-read.hex", "--target", "wasm32-browser", "--memory-pages", "1", "--no-abi-grant", "--json"],
  ["verify-wasm-leaf", "--file", "test/fixtures/wasm/ptr-len-read-masked.hex", "--target", "wasm32-browser", "--memory-pages", "1", "--no-abi-grant", "--json"],
  ["verify-wasm-leaf", "--wasm", "examples/ocean-wasm/ocean.wasm", "--target", "wasm32-browser", "--func", "step_frame", "--json"],
  ["verify-wasm-leaf", "--wasm", "examples/ocean-wasm/ocean.wasm", "--target", "wasm32-browser", "--func", "step_frame", "--no-abi-grant", "--json"],
  ["verify-wasm-leaf", "--target", "wasm64-core", "--hex", "00 20 01 29 03 00 0b", "--json"],
  ["verify-wasm-leaf", "--target", "wasm64-core", "--hex", "00 20 01 29 03 00 0b", "--no-abi-grant", "--json"],
  ["verify-wasm-leaf", "--hex", "zz", "--no-abi-grant", "--json"],
  ["--experimental=hex-index", "verify-wasm-leaf", "--hex", "00 20 01 2d 00 00 0b", "--target", "wasm32-browser", "--memory-pages", "1", "--scope", "0x0..0x4", "--json"],
  ["--experimental=hex-index", "verify-wasm-leaf", "--hex", "00 20 01 2d 00 00 0b", "--scope", "0x0..0x4", "--no-abi-grants"],
  ["profile", "--wasm", "/nonexistent/module.wasm"],
  ["fuzz", "--wasm", "/nonexistent/module.wasm"],
  ["fuzz", "--wasm", "/nonexistent/module.wasm", "--iterations", "0"],
  ["fmt", "--target", "wasm32-core", "--file", "test/fixtures/wasm/sum-loop.hex", "--check"],
  ["lint-offsets", "--target", "wasm32-core", "--file", "test/fixtures/wasm/sum-loop.hex"],
  ["lint", "--target", "wasm32-core", "--file", "test/fixtures/wasm/sum-loop.hex"],
  ["fmt", "--target", "linux-aarch64", "--file", "test/fixtures/arm64/count-newlines.hex", "--check"],
  ["lint-offsets", "--target", "linux-aarch64", "--file", "test/fixtures/arm64/count-newlines.hex"],
  ["lint", "--target", "linux-aarch64", "--file", "test/fixtures/arm64/count-newlines.hex"],
  ["lint", "--target", "linux-aarch64", "--file", "test/fixtures/arm64/count-newlines.hex", "--base", "0x1000"],
  ["offset", "propose", "--target", "wasm32-core", "--file", "test/fixtures/wasm/sum-loop.hex", "--at", "13", "--expected", "41 01", "--new", "41 01 01", "--json"],
  ["offset", "propose", "--target", "linux-aarch64", "--file", "test/fixtures/arm64/count-newlines.hex", "--at", "0x0c", "--expected", "7f 28 00 71", "--new", "1f 20 03 d5 7f 28 00 71", "--json"],
  ["skills"],
  ["skills", "list", "--json"],
  ["skills", "get", "zerolang"],
  ["skills", "path"],
  ["skills", "path", "zerolang"],
  ["skills", "get", "zerolang-programs"],
  ["skills", "install"],
  ["mcp", "--extra"],
];
