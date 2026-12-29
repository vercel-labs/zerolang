import { spawnSync } from "node:child_process";
import { cpSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { basename, join } from "node:path";
import { fileURLToPath } from "node:url";

import {
  bundleSharedDir,
  discoverCatalogBundleDirs,
  isAreaArchDirName,
  resolveBundleFileOnDisk,
  resolveCatalogBundleDir,
  resolveV3BundleContext,
} from "../src/catalog/layout.ts";
import { computeBundleDigest, computeTestsDigest, sha256Buffer } from "../src/catalog/validate.ts";
import { parseHexInput } from "../src/verify/parse-hex.ts";

/** Reads the contract JSON object for either a v3 arch dir or a legacy flat bundle dir. */
export function readCatalogContract<T = Record<string, unknown>>(bundleDir: string): T {
  const v3 = resolveV3BundleContext(bundleDir);
  if (v3 !== null) {
    const m = JSON.parse(readFileSync(v3.manifestPath, "utf8")) as {
      arches: Record<string, { contract: T }>;
    };
    const entry = m.arches[v3.archKey];
    if (!entry) throw new Error(`missing arches.${v3.archKey} in ${v3.manifestPath}`);
    return entry.contract;
  }
  return JSON.parse(readFileSync(join(bundleDir, "contract.json"), "utf8")) as T;
}

/** Reads the normalized manifest summary for either a v3 arch dir or a legacy flat bundle dir. */
export function readCatalogManifestEntry(bundleDir: string): {
  id: string;
  version: string;
  bundle_digest: string;
  tests_digest: string | null;
  files: Record<string, string>;
} {
  const v3 = resolveV3BundleContext(bundleDir);
  if (v3 !== null) {
    const m = JSON.parse(readFileSync(v3.manifestPath, "utf8")) as {
      version: string;
      arches: Record<string, {
        id: string;
        bundle_digest: string;
        tests_digest?: string | null;
        files: Record<string, string>;
      }>;
    };
    const entry = m.arches[v3.archKey];
    if (!entry) throw new Error(`missing arches.${v3.archKey} in ${v3.manifestPath}`);
    return {
      id: entry.id,
      version: m.version,
      bundle_digest: entry.bundle_digest,
      tests_digest: entry.tests_digest ?? null,
      files: entry.files,
    };
  }
  const m = JSON.parse(readFileSync(join(bundleDir, "manifest.json"), "utf8")) as {
    id: string;
    version: string;
    bundle_digest: string;
    tests_digest?: string | null;
    files: Record<string, string>;
  };
  return {
    id: m.id,
    version: m.version,
    bundle_digest: m.bundle_digest,
    tests_digest: m.tests_digest ?? null,
    files: m.files,
  };
}

/**
 * Copies one catalog bundle directory to `dstDir`, materializing a self-contained sealed
 * standalone bundle (with `manifest.json`, `contract.json`, `tests/public.json`, `intent.md`,
 * `code.hex`, etc.) so temp tamper/cache/deps tests work uniformly on both v3 and legacy bundles.
 */
export function copyCatalogBundle(srcDir: string, dstDir: string): void {
  const v3 = resolveV3BundleContext(srcDir);
  if (v3 !== null) {
    mkdirSync(dstDir, { recursive: true });
    const m = JSON.parse(readFileSync(v3.manifestPath, "utf8")) as {
      kind?: string;
      version: string;
      arches: Record<string, {
        id: string;
        contract: Record<string, unknown>;
        deps?: Record<string, unknown>;
        files: Record<string, string>;
      }>;
    };
    const archEntry = m.arches[v3.archKey];
    if (!archEntry) throw new Error(`copyCatalogBundle: missing arches.${v3.archKey} in ${v3.manifestPath}`);
    const contractText = JSON.stringify(archEntry.contract, null, 2) + "\n";
    writeFileSync(join(dstDir, "contract.json"), contractText, "utf8");
    const newFiles: Record<string, string> = {
      "contract.json": sha256Buffer(Buffer.from(contractText, "utf8")),
    };
    if (archEntry.deps !== undefined) {
      const depsText = JSON.stringify(archEntry.deps, null, 2) + "\n";
      writeFileSync(join(dstDir, "deps.json"), depsText, "utf8");
      newFiles["deps.json"] = sha256Buffer(Buffer.from(depsText, "utf8"));
    }
    const archPrefix = v3.archKey + "/";
    const isWasm = String(archEntry.contract["target"] ?? "").startsWith("wasm");
    const isaSub = v3.archKey === "arm64" ? "aarch64" : v3.archKey;
    const routineName = archEntry.id.includes("/") ? archEntry.id.slice(archEntry.id.indexOf("/") + 1) : "code";
    const useV2Anatomy = isWasm || v3.archKey === "arm64" || routineName === "validate";
    for (const [rel, sha] of Object.entries(archEntry.files)) {
      const srcPath = join(v3.bundleRoot, rel);
      const stripped = rel.startsWith(archPrefix) ? rel.slice(archPrefix.length) : rel;
      let dstRel = stripped;
      if (stripped === "code.hex") {
        dstRel = useV2Anatomy ? `src/${isaSub}/${routineName}.hex` : `${isaSub}/code.hex`;
      } else if (stripped === "rodata.hex") {
        dstRel = `${isaSub}/rodata.hex`;
      } else if (stripped === "proof.json") {
        dstRel = `proof/${isaSub}/proof.json`;
      }
      const dstPath = join(dstDir, dstRel);
      mkdirSync(join(dstPath, ".."), { recursive: true });
      cpSync(srcPath, dstPath);
      newFiles[dstRel] = sha;
    }
    if (!useV2Anatomy) {
      const convRel = `${isaSub}/convention.md`;
      const cardRel = `${isaSub}/proof-card.md`;
      const convBuf = Buffer.from(`# ${archEntry.id} convention\n`, "utf8");
      const cardBuf = Buffer.from(`# ${archEntry.id} proof card\n`, "utf8");
      mkdirSync(join(dstDir, isaSub), { recursive: true });
      writeFileSync(join(dstDir, convRel), convBuf);
      writeFileSync(join(dstDir, cardRel), cardBuf);
      newFiles[convRel] = sha256Buffer(convBuf);
      newFiles[cardRel] = sha256Buffer(cardBuf);
    }
    const entries = Object.keys(newFiles)
      .sort()
      .map((p) => ({ path: p, sha256: newFiles[p]! }));
    const kind = (m.kind ?? "routine") as "routine" | "set" | "data" | "program";
    const sortedFiles: Record<string, string> = {};
    for (const e of entries) sortedFiles[e.path] = e.sha256;
    const standaloneManifest: Record<string, unknown> = useV2Anatomy
      ? {
          schema: "zerolang-manifest-v2",
          kind,
          id: archEntry.id,
          version: m.version,
          files: sortedFiles,
          bundle_digest: computeBundleDigest(entries, kind),
        }
      : {
          schema: "zerolang-manifest-v1",
          id: archEntry.id,
          version: m.version,
          files: sortedFiles,
          bundle_digest: computeBundleDigest(entries),
        };
    const td = computeTestsDigest(entries);
    if (td !== null) standaloneManifest["tests_digest"] = td;
    writeFileSync(join(dstDir, "manifest.json"), JSON.stringify(standaloneManifest, null, 2) + "\n", "utf8");
    return;
  }

  cpSync(srcDir, dstDir, { recursive: true, force: true });
  const shared = bundleSharedDir(srcDir);
  if (shared !== null && existsSync(shared)) {
    for (const entry of readdirSync(shared)) {
      if (isAreaArchDirName(entry)) continue;
      const srcEntry = join(shared, entry);
      const dstEntry = join(dstDir, entry);
      if (existsSync(dstEntry)) {
        if (statSync(srcEntry).isDirectory() && statSync(dstEntry).isDirectory()) {
          cpSync(srcEntry, dstEntry, { recursive: true, force: false });
        }
        continue;
      }
      cpSync(srcEntry, dstEntry, { recursive: true });
    }
  }
}

/** Resolves a canonical catalog bundle ref `<domain>/<name>@<version>` (or area/arch rel path) to its on-disk path. */
export function resolveCatalogRef(ref: string, catalogRootDir: string = join(ROOT, "catalog")): string {
  const clean = ref.replace(/^catalog\//, "");
  const direct = join(catalogRootDir, clean);
  if (resolveV3BundleContext(direct) !== null) {
    return direct;
  }
  if (existsSync(join(direct, "manifest.json")) && existsSync(join(direct, "contract.json"))) {
    return direct;
  }
  const at = clean.indexOf("@");
  if (at > 0 && at < clean.length - 1) {
    const id = clean.slice(0, at);
    const version = clean.slice(at + 1);
    const resolved = resolveCatalogBundleDir(catalogRootDir, id, version);
    if (resolved !== null) return resolved;
  }
  return direct;
}

/**
 * Reads a catalog bundle's `intent.md`, slicing out the target `## <arch>` section when
 * a multi-arch v3 bundle shares one root `intent.md` with per-arch subsections.
 */
export function readCatalogIntentForArch(bundleDir: string): string {
  const resolved = resolveBundleFileOnDisk(bundleDir, "intent.md");
  const full = readFileSync(resolved !== null ? resolved.path : join(bundleDir, "intent.md"), "utf8");
  const arch = basename(bundleDir);
  if (!isAreaArchDirName(arch)) return full;
  const heading = `\n## ${arch}\n`;
  const start = full.indexOf(heading);
  if (start < 0) return full;
  const bodyStart = start + heading.length;
  const next = full.indexOf("\n## ", bodyStart);
  return next >= 0 ? full.slice(bodyStart, next) : full.slice(bodyStart);
}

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
    const catRoot = join(ROOT, "catalog");
    const items: { rel: string; src: string }[] = [];
    if (relDirs !== undefined) {
      for (const r of relDirs) {
        const clean = r.replace(/^catalog\//, "");
        items.push({ rel: clean, src: resolveCatalogRef(clean, catRoot) });
      }
    } else {
      for (const b of discoverCatalogBundleDirs(catRoot)) {
        const hasX64Code =
          (b.archDir === "x86_64" && existsSync(join(b.absDir, "code.hex"))) ||
          existsSync(join(b.absDir, "x86_64", "code.hex"));
        if (hasX64Code) {
          items.push({ rel: b.relDir, src: b.absDir });
          if (b.archDir === "x86_64") {
            items.push({ rel: `${b.area}/${b.bundleName}`, src: b.absDir });
          }
        }
      }
    }
    for (const item of items) {
      const bundleSrc = item.src;
      const flatCode = join(bundleSrc, "code.hex");
      const codeHexPath = existsSync(flatCode) ? flatCode : join(bundleSrc, "x86_64", "code.hex");
      const dstDir = join(tempRoot, "catalog", item.rel, "x86_64");
      mkdirSync(dstDir, { recursive: true });
      writeFileSync(join(dstDir, "code.bin"), readHexFile(codeHexPath));
      const flatRo = join(bundleSrc, "rodata.hex");
      const roHex = existsSync(flatRo) ? flatRo : join(bundleSrc, "x86_64", "rodata.hex");
      if (existsSync(roHex)) {
        writeFileSync(join(dstDir, "rodata.bin"), readHexFile(roHex));
      }
      const pubRes = resolveBundleFileOnDisk(bundleSrc, "tests/public.json");
      if (pubRes !== null) {
        mkdirSync(join(tempRoot, "catalog", item.rel, "tests"), { recursive: true });
        writeFileSync(join(tempRoot, "catalog", item.rel, "tests", "public.json"), readFileSync(pubRes.path));
      }
      try {
        const contractObj = readCatalogContract(bundleSrc);
        writeFileSync(join(tempRoot, "catalog", item.rel, "contract.json"), JSON.stringify(contractObj, null, 2) + "\n");
      } catch {
        // ignore missing contract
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
/** Default CLI contract tests to full JSON even when invoked from inside a coding-agent shell. */
if (process.env.ZERO_OUTPUT === undefined) {
  process.env.ZERO_OUTPUT = "full";
}
/** Keep disk verify cache off by default across the test suite; cache tests opt in with ZERO_NO_CACHE=0. */
if (process.env.ZERO_NO_CACHE === undefined) {
  process.env.ZERO_NO_CACHE = "1";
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
  ["catalog", "validate", "--dir", "catalog/sys/exit@0.0.0/arm64", "--json"],
  ["catalog", "verify", "--dir", "catalog/sys/exit@0.0.0/arm64", "--json"],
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
