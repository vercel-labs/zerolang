/**
 * Shared dev + release compiler driver for `dist/zero`.
 *
 * Deterministically hashes all `src/**\/*.ts` (excluding `src/verify/build-fingerprint.ts`),
 * `package.json`, `pnpm-lock.yaml`, the target triple, and the installed `scriptc` version
 * into `VERIFIER_BUILD_FINGERPRINT` before invoking `scriptc build --strict --no-keep-llvm`,
 * then restores the committed `null` stub in `finally` so the working tree stays clean.
 *
 * Usage:
 *   node scripts/build-zero.ts [--out <path>] [--print-fingerprint]
 */
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, readdirSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { dirname, join, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const HERE = dirname(fileURLToPath(import.meta.url));
const ROOT = resolve(HERE, "..");
const FINGERPRINT_FILE = join(ROOT, "src", "verify", "build-fingerprint.ts");
const EXCLUDED_REL = "src/verify/build-fingerprint.ts";

function collectTsFiles(dir: string, out: string[]): void {
  const entries = readdirSync(dir).sort();
  for (let i = 0; i < entries.length; i++) {
    const name = entries[i] as string;
    const full = join(dir, name);
    const st = statSync(full);
    if (st.isDirectory()) {
      collectTsFiles(full, out);
    } else if (st.isFile() && name.endsWith(".ts")) {
      const rel = relative(ROOT, full).replace(/\\/g, "/");
      if (rel !== EXCLUDED_REL) {
        out.push(rel);
      }
    }
  }
}

function readScriptcVersion(): string {
  const installedPkg = join(ROOT, "node_modules", "scriptc", "package.json");
  if (existsSync(installedPkg)) {
    try {
      const parsed = JSON.parse(readFileSync(installedPkg, "utf8")) as { version?: unknown };
      if (typeof parsed.version === "string" && parsed.version.length > 0) {
        return parsed.version;
      }
    } catch {
      // fall through to root package.json
    }
  }
  const rootPkg = JSON.parse(readFileSync(join(ROOT, "package.json"), "utf8")) as {
    devDependencies?: { scriptc?: unknown };
  };
  return typeof rootPkg.devDependencies?.scriptc === "string" ? rootPkg.devDependencies.scriptc : "unknown";
}

export function computeVerifierBuildFingerprint(): string {
  const hash = createHash("sha256");
  hash.update("zerolang-verifier-build-fingerprint-v1\0");

  const targetTriple =
    process.env.SCRIPTC_TARGET !== undefined && process.env.SCRIPTC_TARGET.length > 0
      ? process.env.SCRIPTC_TARGET
      : `${process.platform}-${process.arch}`;
  hash.update(`target:${targetTriple}\0`);
  hash.update(`scriptc:${readScriptcVersion()}\0`);

  const files: string[] = [];
  collectTsFiles(join(ROOT, "src"), files);
  files.sort();
  files.push("package.json");
  if (existsSync(join(ROOT, "pnpm-lock.yaml"))) {
    files.push("pnpm-lock.yaml");
  }

  for (let i = 0; i < files.length; i++) {
    const rel = files[i] as string;
    const data = readFileSync(join(ROOT, rel));
    hash.update(`file:${rel}:${String(data.length)}\0`);
    hash.update(data);
    hash.update("\0");
  }
  return "sha256:" + hash.digest("hex");
}

function main(): void {
  const argv = process.argv.slice(2);
  let outPath = "dist/zero";
  let printOnly = false;
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i] as string;
    if (arg === "--print-fingerprint") {
      printOnly = true;
    } else if (arg === "--out" && i + 1 < argv.length) {
      outPath = argv[++i] as string;
    } else if (arg.startsWith("--out=")) {
      outPath = arg.slice("--out=".length);
    } else {
      process.stderr.write(`build-zero: unknown argument '${arg}'\n`);
      process.exit(2);
    }
  }

  const fingerprint = computeVerifierBuildFingerprint();
  if (printOnly) {
    process.stdout.write(fingerprint + "\n");
    return;
  }

  const originalStub = readFileSync(FINGERPRINT_FILE, "utf8");
  const injected = originalStub.replace(
    "export const VERIFIER_BUILD_FINGERPRINT: string | null = null;",
    `export const VERIFIER_BUILD_FINGERPRINT: string | null = ${JSON.stringify(fingerprint)};`,
  );
  if (injected === originalStub) {
    process.stderr.write("build-zero: could not locate VERIFIER_BUILD_FINGERPRINT stub\n");
    process.exit(1);
  }

  const restore = (): void => {
    try {
      if (readFileSync(FINGERPRINT_FILE, "utf8") !== originalStub) {
        writeFileSync(FINGERPRINT_FILE, originalStub, "utf8");
      }
    } catch {
      // best-effort restore
    }
  };

  const onSignal = (sig: NodeJS.Signals): void => {
    restore();
    process.exit(sig === "SIGINT" ? 130 : 143);
  };
  process.on("SIGINT", onSignal);
  process.on("SIGTERM", onSignal);

  try {
    writeFileSync(FINGERPRINT_FILE, injected, "utf8");
    const scriptcBin = join(
      ROOT,
      "node_modules",
      ".bin",
      process.platform === "win32" ? "scriptc.cmd" : "scriptc",
    );
    const cmd = existsSync(scriptcBin) ? scriptcBin : "scriptc";
    const res = spawnSync(
      cmd,
      ["build", "--strict", "--no-keep-llvm", "src/cli.ts", "-o", outPath],
      {
        cwd: ROOT,
        stdio: "inherit",
        shell: process.platform === "win32",
      },
    );
    if (res.error !== undefined) {
      process.stderr.write(`build-zero: failed to run scriptc: ${res.error.message}\n`);
      process.exitCode = 1;
      return;
    }
    if (res.status !== 0) {
      process.exitCode = res.status ?? 1;
      return;
    }
  } finally {
    process.off("SIGINT", onSignal);
    process.off("SIGTERM", onSignal);
    restore();
  }
}

if (process.argv[1] !== undefined && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main();
}
