/**
 * Build audited native `host-abi-app-v1` + `host-abi-gpu-v1` OS host templates from source
 * (`native/app-template-{linux.c,macos.m,win32.c}` + `native/zl-gpu-v1.h`), optionally verify
 * byte-for-byte build reproducibility (`--verify-repro`), and emit `app-templates.manifest.json`
 * (`schema: "zerolang-app-templates-v1"`) beside the compiled templates.
 *
 * Host templates are lab/runtime equipment (never guest code), with zero third-party
 * dependencies and zero prebuilt binaries committed to git.
 */
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import {
  chmodSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  renameSync,
  rmSync,
  statSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { basename, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import { verifyPinnedHostShims } from "../src/xplat/shim-attestation.ts";

const ROOT: string = fileURLToPath(new URL("..", import.meta.url));

export type AppTemplateTargetId = "linux-x86_64" | "darwin-aarch64" | "win32-x86_64";
export type AppTemplateFormat = "elf64" | "macho64" | "pe32plus";

export type AppTemplateSpec = {
  readonly target: AppTemplateTargetId;
  readonly format: AppTemplateFormat;
  readonly filename: string;
  readonly sourceRel: string;
  readonly defaultCompiler: string;
};

export const APP_TEMPLATE_SPECS: Readonly<Record<AppTemplateTargetId, AppTemplateSpec>> = {
  "linux-x86_64": {
    target: "linux-x86_64",
    format: "elf64",
    filename: "app-template-linux-x86_64",
    sourceRel: "native/app-template-linux.c",
    defaultCompiler: "clang",
  },
  "darwin-aarch64": {
    target: "darwin-aarch64",
    format: "macho64",
    filename: "app-template-darwin-aarch64",
    sourceRel: "native/app-template-macos.m",
    defaultCompiler: "clang",
  },
  "win32-x86_64": {
    target: "win32-x86_64",
    format: "pe32plus",
    filename: "app-template-win32-x86_64.exe",
    sourceRel: "native/app-template-win32.c",
    defaultCompiler: "gcc",
  },
};

export const APP_TEMPLATE_MANIFEST_SCHEMA = "zerolang-app-templates-v1";
export const APP_TEMPLATE_MANIFEST_FILENAME = "app-templates.manifest.json";
/** Fixed payload section size (`72 B` header + `16 MiB` core + `64 MiB` rodata) for Mach-O `-sectcreate`. */
export const MACOS_PAYLOAD_SECTION_BYTES = 72 + 16 * 1024 * 1024 + 64 * 1024 * 1024;
export const MACOS_PIN_SECTION_BYTES = 32;

export type AppTemplateManifestEntry = {
  readonly target: AppTemplateTargetId;
  readonly format: AppTemplateFormat;
  readonly filename: string;
  readonly bytes: number;
  readonly sha256: string;
  readonly source: string;
  readonly source_sha256: string;
  readonly gpu_header_sha256: string;
};

export type AppTemplateManifestV1 = {
  readonly schema: typeof APP_TEMPLATE_MANIFEST_SCHEMA;
  readonly entries: readonly AppTemplateManifestEntry[];
};

export type BuildTemplatePlan = {
  readonly spec: AppTemplateSpec;
  readonly command: string;
  readonly args: readonly string[];
  readonly outPath: string;
};

export function detectHostTemplateTarget(
  platform: string = process.platform,
  arch: string = process.arch,
): AppTemplateTargetId | null {
  if (platform === "linux" && arch === "x64") return "linux-x86_64";
  if (platform === "darwin" && arch === "arm64") return "darwin-aarch64";
  if (platform === "win32" && arch === "x64") return "win32-x86_64";
  return null;
}

export function isAppTemplateTargetId(value: string): value is AppTemplateTargetId {
  return value === "linux-x86_64" || value === "darwin-aarch64" || value === "win32-x86_64";
}

function sha256Prefixed(bytes: Uint8Array): string {
  return "sha256:" + createHash("sha256").update(bytes).digest("hex");
}

function assertNotSymlinkIfExists(p: string, label: string): void {
  try {
    const st = lstatSync(p);
    if (st.isSymbolicLink()) {
      throw new Error(`${label} must not be a symbolic link: ${p}`);
    }
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === "ENOENT") return;
    throw err;
  }
}

export function planAppTemplateBuild(
  target: AppTemplateTargetId,
  opts: {
    readonly root?: string;
    readonly outPath: string;
    readonly compiler?: string;
    readonly macosPayloadFile?: string;
    readonly macosPinFile?: string;
  },
): BuildTemplatePlan {
  const root = opts.root ?? ROOT;
  const spec = APP_TEMPLATE_SPECS[target];
  const command = opts.compiler !== undefined && opts.compiler.length > 0 ? opts.compiler : spec.defaultCompiler;
  const srcPath = join(root, spec.sourceRel);
  const outPath = opts.outPath;

  if (target === "linux-x86_64") {
    return {
      spec,
      command,
      args: [
        "-std=c11",
        "-O2",
        "-Wall",
        "-Wextra",
        "-Werror",
        "-Wl,--build-id=none",
        "-o",
        outPath,
        srcPath,
      ],
      outPath,
    };
  }
  if (target === "win32-x86_64") {
    return {
      spec,
      command,
      args: [
        "-O2",
        "-Wall",
        "-Wextra",
        "-Werror",
        "-Wl,--no-insert-timestamp",
        srcPath,
        "-o",
        outPath,
        "-lgdi32",
        "-luser32",
        "-lkernel32",
      ],
      outPath,
    };
  }
  // darwin-aarch64
  const payFile = opts.macosPayloadFile ?? join(root, "dist", ".zl-empty.pay");
  const pinFile = opts.macosPinFile ?? join(root, "dist", ".zl-empty.pin");
  return {
    spec,
    command,
    args: [
      "-O2",
      "-Wall",
      "-Wextra",
      "-Werror",
      "-fobjc-arc",
      "-framework",
      "Cocoa",
      "-framework",
      "Metal",
      "-framework",
      "QuartzCore",
      `-Wl,-sectcreate,__ZEROLANG,__payload,${payFile}`,
      `-Wl,-sectcreate,__ZEROLANG,__pin,${pinFile}`,
      srcPath,
      "-o",
      outPath,
    ],
    outPath,
  };
}

const MH_MAGIC_64 = 0xfeedfacf;
const LC_UUID = 0x1b;

export type ZeroMachOUuidResult =
  | { readonly ok: true; readonly bytes: Uint8Array; readonly uuidOffset: number }
  | { readonly ok: false; readonly code: string; readonly message: string };

/**
 * Keeps the Mach-O 64-bit `LC_UUID` load command required by macOS 26/27 dyld while zeroing its
 * 16-byte UUID payload for deterministic builds. Fails closed if `LC_UUID` is missing, malformed,
 * or duplicated.
 */
export function zeroMachOUuid(bytes: Uint8Array): ZeroMachOUuidResult {
  if (bytes.length < 32) {
    return { ok: false, code: "template-macho-truncated", message: "Mach-O template shorter than 32-byte header" };
  }
  const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const magic = dv.getUint32(0, true);
  if (magic !== MH_MAGIC_64) {
    return {
      ok: false,
      code: "template-macho-bad-magic",
      message: `expected Mach-O 64-bit LE magic 0xfeedfacf, got 0x${magic.toString(16)}`,
    };
  }
  const ncmds = dv.getUint32(16, true);
  const sizeofcmds = dv.getUint32(20, true);
  if (BigInt(32) + BigInt(sizeofcmds) > BigInt(bytes.length)) {
    return { ok: false, code: "template-macho-bad-cmds", message: "Mach-O load commands extend past EOF" };
  }

  let cmdOff = 32;
  const cmdsEnd = 32 + sizeofcmds;
  let uuidOff = -1;
  for (let c = 0; c < ncmds; c++) {
    if (cmdOff + 8 > cmdsEnd) {
      return { ok: false, code: "template-macho-bad-cmds", message: "truncated Mach-O load command" };
    }
    const cmd = dv.getUint32(cmdOff, true);
    const cmdsize = dv.getUint32(cmdOff + 4, true);
    if (cmdsize < 8 || (cmdsize & 3) !== 0 || BigInt(cmdOff) + BigInt(cmdsize) > BigInt(cmdsEnd)) {
      return { ok: false, code: "template-macho-bad-cmds", message: "invalid Mach-O load command size" };
    }
    if (cmd === LC_UUID) {
      if (cmdsize !== 24) {
        return {
          ok: false,
          code: "template-macho-bad-uuid",
          message: `invalid LC_UUID cmdsize ${String(cmdsize)} (expected 24)`,
        };
      }
      if (uuidOff !== -1) {
        return { ok: false, code: "template-macho-duplicate-uuid", message: "duplicate LC_UUID load command" };
      }
      uuidOff = cmdOff + 8;
    }
    cmdOff += cmdsize;
  }

  if (uuidOff === -1) {
    return {
      ok: false,
      code: "template-macho-missing-uuid",
      message: "Mach-O template is missing required LC_UUID load command",
    };
  }

  const out = new Uint8Array(bytes);
  out.fill(0, uuidOff, uuidOff + 16);
  return { ok: true, bytes: out, uuidOffset: uuidOff };
}

function compileOnce(
  target: AppTemplateTargetId,
  outPath: string,
  opts: { readonly root: string; readonly compiler?: string },
): { readonly ok: true; readonly bytes: Uint8Array; readonly sha256: string } | { readonly ok: false; readonly message: string } {
  const scratchDir = target === "darwin-aarch64" ? mkdtempSync(join(tmpdir(), "zl-tpl-sec-")) : null;
  try {
    let macosPayloadFile: string | undefined;
    let macosPinFile: string | undefined;
    if (scratchDir !== null) {
      macosPayloadFile = join(scratchDir, "empty.pay");
      macosPinFile = join(scratchDir, "empty.pin");
      writeFileSync(macosPayloadFile, new Uint8Array(MACOS_PAYLOAD_SECTION_BYTES));
      writeFileSync(macosPinFile, new Uint8Array(MACOS_PIN_SECTION_BYTES));
    }
    const plan = planAppTemplateBuild(target, {
      root: opts.root,
      outPath,
      compiler: opts.compiler,
      macosPayloadFile,
      macosPinFile,
    });
    const res = spawnSync(plan.command, plan.args, {
      cwd: opts.root,
      encoding: "utf8",
      shell: false,
    });
    if (res.error !== undefined) {
      return { ok: false, message: `failed to run ${plan.command}: ${res.error.message}` };
    }
    if (res.status !== 0) {
      const detail = (res.stderr || res.stdout || "").trim();
      return { ok: false, message: `${plan.command} exited ${String(res.status)}${detail ? `: ${detail}` : ""}` };
    }
    if (target === "darwin-aarch64") {
      const raw = new Uint8Array(readFileSync(outPath));
      const zeroed = zeroMachOUuid(raw);
      if (!zeroed.ok) {
        return { ok: false, message: `${zeroed.code}: ${zeroed.message}` };
      }
      writeFileSync(outPath, zeroed.bytes);
      const sign = spawnSync("codesign", ["--force", "--sign", "-", outPath], {
        cwd: opts.root,
        encoding: "utf8",
        shell: false,
      });
      if (sign.error !== undefined) {
        return { ok: false, message: `failed to run codesign: ${sign.error.message}` };
      }
      if (sign.status !== 0) {
        const detail = (sign.stderr || sign.stdout || "").trim();
        return { ok: false, message: `codesign exited ${String(sign.status)}${detail ? `: ${detail}` : ""}` };
      }
    }
    const bytes = readFileSync(outPath);
    return { ok: true, bytes, sha256: sha256Prefixed(bytes) };
  } finally {
    if (scratchDir !== null) {
      rmSync(scratchDir, { recursive: true, force: true });
    }
  }
}

function writeAtomicFile(destPath: string, content: Uint8Array | string, executable = false): void {
  assertNotSymlinkIfExists(destPath, basename(destPath));
  const tmpPath = `${destPath}.tmp.${String(process.pid)}.${String(Date.now())}`;
  writeFileSync(tmpPath, content);
  if (executable && process.platform !== "win32") {
    chmodSync(tmpPath, 0o755);
  }
  renameSync(tmpPath, destPath);
}

function readExistingManifestEntries(manifestPath: string): readonly AppTemplateManifestEntry[] {
  try {
    const lst = lstatSync(manifestPath);
    if (lst.isSymbolicLink() || !lst.isFile()) return [];
    const parsed = JSON.parse(readFileSync(manifestPath, "utf8")) as Partial<AppTemplateManifestV1>;
    if (parsed.schema !== APP_TEMPLATE_MANIFEST_SCHEMA || !Array.isArray(parsed.entries)) return [];
    const valid: AppTemplateManifestEntry[] = [];
    for (const e of parsed.entries) {
      if (
        e !== null &&
        typeof e === "object" &&
        typeof e.target === "string" &&
        isAppTemplateTargetId(e.target) &&
        typeof e.format === "string" &&
        typeof e.filename === "string" &&
        typeof e.bytes === "number" &&
        typeof e.sha256 === "string" &&
        typeof e.source === "string" &&
        typeof e.source_sha256 === "string" &&
        typeof e.gpu_header_sha256 === "string"
      ) {
        valid.push(e);
      }
    }
    return valid;
  } catch {
    return [];
  }
}

export type BuildAppTemplateResult =
  | {
      readonly ok: true;
      readonly entry: AppTemplateManifestEntry;
      readonly outPath: string;
      readonly manifestPath: string;
      readonly reproVerified: boolean;
    }
  | {
      readonly ok: false;
      readonly code: string;
      readonly message: string;
    };

export function buildAppTemplate(
  target: AppTemplateTargetId,
  opts: {
    readonly root?: string;
    readonly outDir?: string;
    readonly compiler?: string;
    readonly verifyRepro?: boolean;
  } = {},
): BuildAppTemplateResult {
  const root = opts.root ?? ROOT;
  const shimCheck = verifyPinnedHostShims(root);
  if (!shimCheck.ok) {
    return { ok: false, code: shimCheck.code, message: shimCheck.message };
  }
  const outDir = resolve(opts.outDir ?? join(root, "dist"));
  try {
    assertNotSymlinkIfExists(outDir, "out-dir");
    mkdirSync(outDir, { recursive: true });
    if (!statSync(outDir).isDirectory()) {
      return { ok: false, code: "out-dir-not-directory", message: `output path is not a directory: ${outDir}` };
    }
  } catch (err) {
    return { ok: false, code: "out-dir-invalid", message: (err as Error).message };
  }

  const spec = APP_TEMPLATE_SPECS[target];
  const srcBytes = readFileSync(join(root, spec.sourceRel));
  const gpuHdrBytes = readFileSync(join(root, "native/zl-gpu-v1.h"));
  const outPath = join(outDir, spec.filename);
  const manifestPath = join(outDir, APP_TEMPLATE_MANIFEST_FILENAME);

  const stageDir = mkdtempSync(join(tmpdir(), "zl-tpl-build-"));
  try {
    const run1Dir = join(stageDir, "run1");
    mkdirSync(run1Dir, { recursive: true });
    const build1Path = join(run1Dir, spec.filename);
    const r1 = compileOnce(target, build1Path, { root, compiler: opts.compiler });
    if (!r1.ok) {
      return { ok: false, code: "template-compile-failed", message: r1.message };
    }

    let reproVerified = false;
    if (opts.verifyRepro === true) {
      const run2Dir = join(stageDir, "run2");
      mkdirSync(run2Dir, { recursive: true });
      const build2Path = join(run2Dir, spec.filename);
      const r2 = compileOnce(target, build2Path, { root, compiler: opts.compiler });
      if (!r2.ok) {
        return { ok: false, code: "template-repro-compile-failed", message: r2.message };
      }
      if (r1.sha256 !== r2.sha256 || r1.bytes.length !== r2.bytes.length || Buffer.compare(r1.bytes, r2.bytes) !== 0) {
        return {
          ok: false,
          code: "template-repro-mismatch",
          message: `rebuild-and-compare failed for ${target}: build1=${r1.sha256} (${String(r1.bytes.length)} B) != build2=${r2.sha256} (${String(r2.bytes.length)} B)`,
        };
      }
      reproVerified = true;
    }

    writeAtomicFile(outPath, r1.bytes, true);
    const entry: AppTemplateManifestEntry = {
      target,
      format: spec.format,
      filename: spec.filename,
      bytes: r1.bytes.length,
      sha256: r1.sha256,
      source: spec.sourceRel,
      source_sha256: sha256Prefixed(srcBytes),
      gpu_header_sha256: sha256Prefixed(gpuHdrBytes),
    };

    const existing = readExistingManifestEntries(manifestPath).filter((e) => e.target !== target);
    const entries = [...existing, entry].sort((a, b) => a.target.localeCompare(b.target));
    const manifest: AppTemplateManifestV1 = {
      schema: APP_TEMPLATE_MANIFEST_SCHEMA,
      entries,
    };
    writeAtomicFile(manifestPath, JSON.stringify(manifest, null, 2) + "\n");

    return {
      ok: true,
      entry,
      outPath,
      manifestPath,
      reproVerified,
    };
  } catch (err) {
    return { ok: false, code: "template-write-failed", message: (err as Error).message };
  } finally {
    rmSync(stageDir, { recursive: true, force: true });
  }
}

export function runBuildAppTemplates(
  argv: readonly string[],
  io: {
    readonly stdout?: (line: string) => void;
    readonly stderr?: (line: string) => void;
  } = {},
): number {
  const out = io.stdout ?? ((line: string) => process.stdout.write(line + "\n"));
  const err = io.stderr ?? ((line: string) => process.stderr.write(line + "\n"));

  let targetRaw: string | null = null;
  let outDir: string | undefined;
  let compiler: string | undefined;
  let verifyRepro = false;
  let jsonOut = false;

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i]!;
    if (arg === "--help" || arg === "-h") {
      out(
        "Usage: node scripts/build-app-templates.ts [--target linux-x86_64|darwin-aarch64|win32-x86_64] [--out-dir <dir>] [--cc <compiler>] [--verify-repro] [--json]",
      );
      return 0;
    } else if (arg === "--target" && i + 1 < argv.length) {
      targetRaw = argv[++i]!;
    } else if (arg === "--out-dir" && i + 1 < argv.length) {
      outDir = argv[++i]!;
    } else if (arg === "--cc" && i + 1 < argv.length) {
      compiler = argv[++i]!;
    } else if (arg === "--verify-repro") {
      verifyRepro = true;
    } else if (arg === "--json") {
      jsonOut = true;
    } else {
      err(`build-app-templates: unknown argument '${arg}'`);
      return 2;
    }
  }

  let target: AppTemplateTargetId | null;
  if (targetRaw !== null) {
    if (!isAppTemplateTargetId(targetRaw)) {
      err(`build-app-templates: unsupported target '${targetRaw}' (expected linux-x86_64 | darwin-aarch64 | win32-x86_64)`);
      return 2;
    }
    target = targetRaw;
  } else {
    target = detectHostTemplateTarget();
    if (target === null) {
      out(`skipping app template build on unsupported host ${process.platform}/${process.arch}`);
      return 0;
    }
  }

  const res = buildAppTemplate(target, { outDir, compiler, verifyRepro });
  if (!res.ok) {
    if (jsonOut) {
      out(JSON.stringify({ ok: false, code: res.code, message: res.message }));
    } else {
      err(`build-app-templates: ${res.code}: ${res.message}`);
    }
    return 1;
  }

  if (jsonOut) {
    out(
      JSON.stringify({
        ok: true,
        target: res.entry.target,
        format: res.entry.format,
        out: res.outPath,
        manifest: res.manifestPath,
        bytes: res.entry.bytes,
        sha256: res.entry.sha256,
        repro_verified: res.reproVerified,
      }),
    );
  } else {
    out(
      `built ${res.entry.target} -> ${res.outPath} (${String(res.entry.bytes)} B, ${res.entry.sha256}${res.reproVerified ? ", repro-verified" : ""})`,
    );
  }
  return 0;
}

if (process.argv[1] !== undefined && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  process.exitCode = runBuildAppTemplates(process.argv.slice(2));
}
