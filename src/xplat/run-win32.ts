/**
 * Non-admin Windows x86-64 (`win32-x86_64`) portable PE32+ runner driver (`native/guest-exec-win32.c`).
 *
 * Enforces Plan v3 `R2` + `AR6` discipline:
 *  - Refuses `--unverified` / unverified native execution on Windows (`win32-unverified-native-refused`),
 *    routing unverified runs to the emulator instead.
 *  - Stages the packed PE32+ into a private temp directory, re-reads that exact staged file, and
 *    verifies BOTH `verifyWin32X64PeRederivation` AND `inspectWin32X64PeHeaders` on those exact bytes
 *    before invoking `guest-exec-win32.exe` (non-admin Job Object + ACG + `FORCE_RELOCATE_IMAGES`).
 *  - Typed JSON parsing and helper execution compatible with both Node 24 and `scriptc build --strict`.
 */
import { spawnSync } from "node:child_process";
import { existsSync, lstatSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { basename, dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import {
  inspectWin32X64PeHeaders,
  packWin32X64PortablePe,
  verifyWin32X64PeRederivation,
} from "./pack-win32.ts";
import {
  inspectWin32Arm64PeHeaders,
  packWin32Arm64PortablePe,
  verifyWin32Arm64PeRederivation,
} from "./pack-win32-arm64.ts";
import type { PortableReceipt } from "./receipt.ts";

export type Win32UnwindFrame = {
  readonly rva: string;
  readonly hasPdata: boolean;
  readonly hasEhandler: boolean;
};

export type Win32GuestExecResult = {
  readonly ok: boolean;
  readonly outcome: "exited" | "timeout" | "trap" | "fault" | "exec_error" | "refused";
  readonly exit: number;
  readonly faultCode?: string;
  readonly faultName?: string;
  readonly faultInImage?: boolean;
  readonly faultRva?: string;
  readonly imageBase?: string;
  readonly relocated?: boolean;
  readonly sawStartupBreakpoint?: boolean;
  readonly acgApplied?: boolean;
  readonly forceRelocApplied?: boolean;
  readonly wallMs?: number;
  readonly unwindFrames?: readonly Win32UnwindFrame[];
  readonly stdout: string;
  readonly stderr: string;
  readonly stdoutTruncated: boolean;
  readonly stderrTruncated: boolean;
  readonly error?: string;
  readonly code?: string;
  readonly receipt?: PortableReceipt;
};

export type RunWin32PortableOptions = {
  readonly coreBytes: readonly number[] | Uint8Array;
  readonly rodataBytes?: readonly number[] | Uint8Array;
  readonly allowedHostSlots: readonly string[];
  readonly args?: readonly string[];
  readonly stdin?: string | Uint8Array;
  readonly timeoutMs?: number;
  readonly memoryMb?: number;
  readonly maxOutputBytes?: number;
  readonly noAcg?: boolean;
  readonly debugEvents?: boolean;
  readonly unwindProbe?: boolean;
  readonly helperPath?: string;
  /** Must be false; passing true fails closed per Plan v3 R2 (`win32-unverified-native-refused`). */
  readonly unverified?: boolean;
};

type RawUnwindFrameJson = {
  rva?: string;
  has_pdata?: boolean;
  has_ehandler?: boolean;
};

type RawWin32GuestExecJson = {
  ok?: boolean;
  outcome?: string;
  exit?: number;
  fault_code?: string;
  fault_name?: string;
  fault_in_image?: boolean;
  fault_rva?: string;
  image_base?: string;
  relocated?: boolean;
  saw_startup_breakpoint?: boolean;
  acg_applied?: boolean;
  force_reloc_applied?: boolean;
  wall_ms?: number;
  unwind_frames?: RawUnwindFrameJson[];
  stdout?: string;
  stderr?: string;
  stdout_truncated?: boolean;
  stderr_truncated?: boolean;
  error?: string;
};

/**
 * Parses the single-line JSON emitted by `guest-exec-win32.exe` into a normalized
 * `Win32GuestExecResult` (compatible with `scriptc --strict`).
 */
export function parseWin32GuestExecJson(raw: string): Win32GuestExecResult {
  const trimmed = raw.trim();
  if (trimmed.length === 0) {
    return {
      ok: false,
      outcome: "exec_error",
      exit: -1,
      stdout: "",
      stderr: "",
      stdoutTruncated: false,
      stderrTruncated: false,
      error: "empty output from guest-exec-win32",
    };
  }
  let parsed: RawWin32GuestExecJson;
  try {
    parsed = JSON.parse(trimmed) as RawWin32GuestExecJson;
  } catch {
    return {
      ok: false,
      outcome: "exec_error",
      exit: -1,
      stdout: "",
      stderr: "",
      stdoutTruncated: false,
      stderrTruncated: false,
      error: "invalid JSON from guest-exec-win32",
    };
  }

  const outcomeRaw = parsed.outcome ?? "exec_error";
  const outcome: Win32GuestExecResult["outcome"] =
    outcomeRaw === "exited" ||
    outcomeRaw === "timeout" ||
    outcomeRaw === "trap" ||
    outcomeRaw === "fault" ||
    outcomeRaw === "exec_error" ||
    outcomeRaw === "refused"
      ? outcomeRaw
      : "exec_error";

  let unwindFrames: Win32UnwindFrame[] | undefined;
  if (Array.isArray(parsed.unwind_frames)) {
    unwindFrames = [];
    for (let i = 0; i < parsed.unwind_frames.length; i++) {
      const f = parsed.unwind_frames[i];
      if (f !== undefined && typeof f.rva === "string") {
        unwindFrames.push({
          rva: f.rva,
          hasPdata: f.has_pdata === true,
          hasEhandler: f.has_ehandler === true,
        });
      }
    }
  }

  return {
    ok: parsed.ok === true,
    outcome,
    exit: typeof parsed.exit === "number" ? parsed.exit : -1,
    faultCode: typeof parsed.fault_code === "string" ? parsed.fault_code : undefined,
    faultName: typeof parsed.fault_name === "string" ? parsed.fault_name : undefined,
    faultInImage: typeof parsed.fault_in_image === "boolean" ? parsed.fault_in_image : undefined,
    faultRva: typeof parsed.fault_rva === "string" ? parsed.fault_rva : undefined,
    imageBase: typeof parsed.image_base === "string" ? parsed.image_base : undefined,
    relocated: typeof parsed.relocated === "boolean" ? parsed.relocated : undefined,
    sawStartupBreakpoint:
      typeof parsed.saw_startup_breakpoint === "boolean" ? parsed.saw_startup_breakpoint : undefined,
    acgApplied: typeof parsed.acg_applied === "boolean" ? parsed.acg_applied : undefined,
    forceRelocApplied:
      typeof parsed.force_reloc_applied === "boolean" ? parsed.force_reloc_applied : undefined,
    wallMs: typeof parsed.wall_ms === "number" ? parsed.wall_ms : undefined,
    unwindFrames,
    stdout: typeof parsed.stdout === "string" ? parsed.stdout : "",
    stderr: typeof parsed.stderr === "string" ? parsed.stderr : "",
    stdoutTruncated: parsed.stdout_truncated === true,
    stderrTruncated: parsed.stderr_truncated === true,
    error: typeof parsed.error === "string" ? parsed.error : undefined,
  };
}

const WIN32_MODULE_URL: string = import.meta.url;

function isRegularWin32File(path: string): boolean {
  try {
    const st = lstatSync(path);
    return st.isFile() && !st.isSymbolicLink();
  } catch {
    return false;
  }
}

function win32InstallRootFromModuleUrl(moduleUrl: string): string | null {
  try {
    const filePath = fileURLToPath(moduleUrl);
    return resolve(dirname(filePath), "..", "..");
  } catch {
    return null;
  }
}

/**
 * Builds a minimal, secret-free environment for spawning `guest-exec-win32.exe`
 * (keeping only `SystemRoot` / `WINDIR` for the Windows DLL loader, stripping all
 * host credentials/API keys). `guest-exec-win32.exe` then launches the guest PE32+
 * with an empty Unicode environment block.
 */
export function buildScrubbedWin32HelperEnv(
  sourceEnv: Record<string, string | undefined> = process.env,
): Record<string, string> {
  const out: Record<string, string> = {};
  const sysRoot = sourceEnv["SystemRoot"] ?? sourceEnv["SYSTEMROOT"];
  if (typeof sysRoot === "string" && sysRoot.length > 0) {
    out["SystemRoot"] = sysRoot;
  }
  const winDir = sourceEnv["WINDIR"] ?? sourceEnv["windir"];
  if (typeof winDir === "string" && winDir.length > 0) {
    out["WINDIR"] = winDir;
  }
  return out;
}

function isNodeBinary(execPath: string): boolean {
  const name = basename(execPath).toLowerCase();
  return name === "node" || name === "node.exe" || name === "nodejs";
}

/**
 * Resolves `guest-exec-win32-{x64,arm64}.exe` / `guest-exec-win32.exe` strictly from the
 * `zero` installation directory (beside a compiled `zero` binary or `<packageRoot>/dist/`),
 * never from `process.cwd()` or any workspace path.
 */
export function resolveWin32GuestExecHelper(
  arch: "x64" | "arm64",
  execPath: string = process.execPath,
  moduleUrl: string = WIN32_MODULE_URL,
): string | null {
  const archAsset = arch === "arm64" ? "guest-exec-win32-arm64.exe" : "guest-exec-win32-x64.exe";
  const candidates: string[] = [];
  if (execPath.length > 0 && !isNodeBinary(execPath)) {
    const execDir = resolve(dirname(execPath));
    candidates.push(join(execDir, archAsset));
    candidates.push(join(execDir, "guest-exec-win32.exe"));
  }
  const pkgRoot = win32InstallRootFromModuleUrl(moduleUrl);
  if (pkgRoot !== null) {
    candidates.push(join(pkgRoot, "dist", archAsset));
    candidates.push(join(pkgRoot, "dist", "guest-exec-win32.exe"));
  }
  for (let i = 0; i < candidates.length; i++) {
    const c = candidates[i]!;
    if (isRegularWin32File(c)) return c;
  }
  return null;
}

/**
 * Ensures `dist/guest-exec-win32.exe` is built on native Windows (`win32`) without admin rights.
 */
export function ensureWin32GuestExecHelper(repoRoot: string = process.cwd()): string {
  const outPath = resolve(repoRoot, "dist", "guest-exec-win32.exe");
  if (existsSync(outPath)) return outPath;
  if (process.platform !== "win32") {
    throw new Error(`guest-exec-win32.exe is not present at ${outPath} (host=${process.platform})`);
  }
  const srcPath = resolve(repoRoot, "native", "guest-exec-win32.c");
  mkdirSync(dirname(outPath), { recursive: true });

  // On ARM64 Windows, prefer MSVC `cl.exe` so x64 MinGW `gcc` on PATH cannot produce an x64 helper.
  if (process.arch === "arm64") {
    const cl = spawnSync("cl", ["/nologo", "/O2", "/W4", "/WX", srcPath, `/Fe:${outPath}`, "kernel32.lib"], {
      encoding: "utf8",
    });
    if (cl.status === 0 && existsSync(outPath)) return outPath;
    throw new Error(
      `Failed to compile native/guest-exec-win32.c for arm64 (cl=${String(cl.status)}: ${cl.stderr ?? ""})`,
    );
  }

  // Try GCC/Clang first if on PATH, otherwise MSVC `cl.exe`.
  const gcc = spawnSync("gcc", ["-O2", "-Wall", "-Wextra", "-Werror", srcPath, "-o", outPath], {
    encoding: "utf8",
  });
  if (gcc.status === 0 && existsSync(outPath)) return outPath;

  const cl = spawnSync("cl", ["/nologo", "/O2", "/W4", "/WX", srcPath, `/Fe:${outPath}`, "kernel32.lib"], {
    encoding: "utf8",
  });
  if (cl.status === 0 && existsSync(outPath)) return outPath;

  throw new Error(
    `Failed to compile native/guest-exec-win32.c (gcc=${String(gcc.status)}: ${gcc.stderr ?? ""}; cl=${String(cl.status)}: ${cl.stderr ?? ""})`,
  );
}

/**
 * Verifies, packs, stages, re-verifies the exact staged PE32+ bytes, and executes a portable
 * `arch-x86_64` core natively on Windows x64 via `guest-exec-win32.exe` (non-admin Job+ACG).
 */
export function runWin32PortableNative(opts: RunWin32PortableOptions): Win32GuestExecResult {
  // Hard R2 guard: never execute unverified bytes natively on Windows.
  if (opts.unverified === true) {
    return {
      ok: false,
      outcome: "refused",
      exit: -1,
      code: "win32-unverified-native-refused",
      stdout: "",
      stderr: "",
      stdoutTruncated: false,
      stderrTruncated: false,
      error:
        "Unverified native execution is refused on win32-x86_64 (no mandatory OS I/O sandbox in v1); run in the emulator instead.",
    };
  }

  if (process.platform !== "win32" || process.arch !== "x64") {
    return {
      ok: false,
      outcome: "exec_error",
      exit: -1,
      code: "win32-host-required",
      stdout: "",
      stderr: "",
      stdoutTruncated: false,
      stderrTruncated: false,
      error: `runWin32PortableNative requires win32/x64 host (got ${process.platform}/${process.arch})`,
    };
  }

  const packed = packWin32X64PortablePe({
    coreBytes: opts.coreBytes,
    rodataBytes: opts.rodataBytes,
    allowedHostSlots: opts.allowedHostSlots,
  });
  if (!packed.ok) {
    return {
      ok: false,
      outcome: "refused",
      exit: -1,
      code: packed.code,
      stdout: "",
      stderr: "",
      stdoutTruncated: false,
      stderrTruncated: false,
      error: packed.message,
    };
  }

  const helper = opts.helperPath ?? resolveWin32GuestExecHelper("x64");
  if (helper === null || !existsSync(helper)) {
    return {
      ok: false,
      outcome: "exec_error",
      exit: -1,
      code: "win32-guest-exec-missing",
      stdout: "",
      stderr: "",
      stdoutTruncated: false,
      stderrTruncated: false,
      error:
        helper === null
          ? "guest-exec-win32-x64.exe / guest-exec-win32.exe not found in zero install directory"
          : `guest-exec-win32 helper not found at ${helper}`,
    };
  }
  const stageDir = mkdtempSync(join(tmpdir(), "zero-win32-run-"));
  const exePath = join(stageDir, "program.exe");

  try {
    writeFileSync(exePath, packed.image);
    // R2 TOCTOU discipline: re-read and re-verify the EXACT staged file before spawning.
    const stagedBytes = new Uint8Array(readFileSync(exePath));
    const rederiv = verifyWin32X64PeRederivation(
      stagedBytes,
      opts.coreBytes,
      opts.allowedHostSlots,
      opts.rodataBytes,
    );
    if (!rederiv.ok) {
      return {
        ok: false,
        outcome: "refused",
        exit: -1,
        code: rederiv.code,
        stdout: "",
        stderr: "",
        stdoutTruncated: false,
        stderrTruncated: false,
        error: rederiv.message,
      };
    }
    const audit = inspectWin32X64PeHeaders(stagedBytes);
    if (!audit.ok) {
      return {
        ok: false,
        outcome: "refused",
        exit: -1,
        code: audit.code,
        stdout: "",
        stderr: "",
        stdoutTruncated: false,
        stderrTruncated: false,
        error: audit.message,
      };
    }

    const maxOutput = opts.maxOutputBytes ?? 1048576;
    const args: string[] = [
      "--timeout-ms",
      String(opts.timeoutMs ?? 5000),
      "--memory-mb",
      String(opts.memoryMb ?? 64),
      "--max-output",
      String(maxOutput),
    ];
    if (opts.noAcg === true) args.push("--no-acg");
    if (opts.debugEvents === true) args.push("--debug-events");
    if (opts.unwindProbe === true) args.push("--unwind-probe");
    args.push("--", exePath);
    if (opts.args !== undefined) {
      for (let i = 0; i < opts.args.length; i++) args.push(opts.args[i]!);
    }

    const maxBuffer = Math.max(4 * 1024 * 1024, maxOutput * 12 + 65536);
    const stdinLatin1 =
      opts.stdin === undefined
        ? ""
        : typeof opts.stdin === "string"
          ? Buffer.from(opts.stdin, "utf8").toString("latin1")
          : Buffer.from(opts.stdin).toString("latin1");
    const res = spawnSync(helper, args, {
      encoding: "latin1",
      input: stdinLatin1,
      timeout: (opts.timeoutMs ?? 5000) + 5000,
      maxBuffer,
      env: buildScrubbedWin32HelperEnv(),
    });
    const stdoutText = typeof res.stdout === "string" ? Buffer.from(res.stdout, "latin1").toString("utf8") : "";
    const stderrText = typeof res.stderr === "string" ? Buffer.from(res.stderr, "latin1").toString("utf8") : "";
    if (res.error !== undefined || stdoutText.length === 0) {
      return {
        ok: false,
        outcome: "exec_error",
        exit: -1,
        stdout: "",
        stderr: stderrText,
        stdoutTruncated: false,
        stderrTruncated: false,
        error:
          res.error !== undefined
            ? `Failed to spawn guest-exec-win32: ${res.error.message}`
            : "guest-exec-win32 returned no stdout",
      };
    }

    const parsed = parseWin32GuestExecJson(stdoutText);
    const receipt: PortableReceipt = {
      ...packed.receipt,
      launcher_policy: "win32-job-acg",
    };
    return { ...parsed, receipt };
  } finally {
    rmSync(stageDir, { recursive: true, force: true });
  }
}

/**
 * Verifies, packs, stages, re-verifies the exact staged PE32+ ARM64 bytes, and executes a
 * portable `arch-aarch64` core natively on Windows ARM64 via `guest-exec-win32.exe`
 * (non-admin Job Object + ACG + `FORCE_RELOCATE_IMAGES`).
 */
export function runWin32Arm64PortableNative(opts: RunWin32PortableOptions): Win32GuestExecResult {
  // Hard R2 guard: never execute unverified bytes natively on Windows.
  if (opts.unverified === true) {
    return {
      ok: false,
      outcome: "refused",
      exit: -1,
      code: "win32-unverified-native-refused",
      stdout: "",
      stderr: "",
      stdoutTruncated: false,
      stderrTruncated: false,
      error:
        "Unverified native execution is refused on win32-aarch64 (no mandatory OS I/O sandbox in v1); run in the emulator instead.",
    };
  }

  if (process.platform !== "win32" || process.arch !== "arm64") {
    return {
      ok: false,
      outcome: "exec_error",
      exit: -1,
      code: "win32-arm64-host-required",
      stdout: "",
      stderr: "",
      stdoutTruncated: false,
      stderrTruncated: false,
      error: `runWin32Arm64PortableNative requires win32/arm64 host (got ${process.platform}/${process.arch})`,
    };
  }

  const packed = packWin32Arm64PortablePe({
    coreBytes: opts.coreBytes,
    rodataBytes: opts.rodataBytes,
    allowedHostSlots: opts.allowedHostSlots,
  });
  if (!packed.ok) {
    return {
      ok: false,
      outcome: "refused",
      exit: -1,
      code: packed.code,
      stdout: "",
      stderr: "",
      stdoutTruncated: false,
      stderrTruncated: false,
      error: packed.message,
    };
  }

  const helper = opts.helperPath ?? resolveWin32GuestExecHelper("arm64");
  if (helper === null || !existsSync(helper)) {
    return {
      ok: false,
      outcome: "exec_error",
      exit: -1,
      code: "win32-guest-exec-missing",
      stdout: "",
      stderr: "",
      stdoutTruncated: false,
      stderrTruncated: false,
      error:
        helper === null
          ? "guest-exec-win32-arm64.exe / guest-exec-win32.exe not found in zero install directory"
          : `guest-exec-win32 helper not found at ${helper}`,
    };
  }
  const stageDir = mkdtempSync(join(tmpdir(), "zero-win32-arm64-run-"));
  const exePath = join(stageDir, "program.exe");

  try {
    writeFileSync(exePath, packed.image);
    // R2 TOCTOU discipline: re-read and re-verify the EXACT staged file before spawning.
    const stagedBytes = new Uint8Array(readFileSync(exePath));
    const rederiv = verifyWin32Arm64PeRederivation(
      stagedBytes,
      opts.coreBytes,
      opts.allowedHostSlots,
      opts.rodataBytes,
    );
    if (!rederiv.ok) {
      return {
        ok: false,
        outcome: "refused",
        exit: -1,
        code: rederiv.code,
        stdout: "",
        stderr: "",
        stdoutTruncated: false,
        stderrTruncated: false,
        error: rederiv.message,
      };
    }
    const audit = inspectWin32Arm64PeHeaders(stagedBytes);
    if (!audit.ok) {
      return {
        ok: false,
        outcome: "refused",
        exit: -1,
        code: audit.code,
        stdout: "",
        stderr: "",
        stdoutTruncated: false,
        stderrTruncated: false,
        error: audit.message,
      };
    }

    const maxOutput = opts.maxOutputBytes ?? 1048576;
    const args: string[] = [
      "--timeout-ms",
      String(opts.timeoutMs ?? 5000),
      "--memory-mb",
      String(opts.memoryMb ?? 64),
      "--max-output",
      String(maxOutput),
    ];
    if (opts.noAcg === true) args.push("--no-acg");
    if (opts.debugEvents === true) args.push("--debug-events");
    if (opts.unwindProbe === true) args.push("--unwind-probe");
    args.push("--", exePath);
    if (opts.args !== undefined) {
      for (let i = 0; i < opts.args.length; i++) args.push(opts.args[i]!);
    }

    const maxBuffer = Math.max(4 * 1024 * 1024, maxOutput * 12 + 65536);
    const stdinLatin1 =
      opts.stdin === undefined
        ? ""
        : typeof opts.stdin === "string"
          ? Buffer.from(opts.stdin, "utf8").toString("latin1")
          : Buffer.from(opts.stdin).toString("latin1");
    const res = spawnSync(helper, args, {
      encoding: "latin1",
      input: stdinLatin1,
      timeout: (opts.timeoutMs ?? 5000) + 5000,
      maxBuffer,
      env: buildScrubbedWin32HelperEnv(),
    });
    const stdoutText = typeof res.stdout === "string" ? Buffer.from(res.stdout, "latin1").toString("utf8") : "";
    const stderrText = typeof res.stderr === "string" ? Buffer.from(res.stderr, "latin1").toString("utf8") : "";
    if (res.error !== undefined || stdoutText.length === 0) {
      return {
        ok: false,
        outcome: "exec_error",
        exit: -1,
        stdout: "",
        stderr: stderrText,
        stdoutTruncated: false,
        stderrTruncated: false,
        error:
          res.error !== undefined
            ? `Failed to spawn guest-exec-win32: ${res.error.message}`
            : "guest-exec-win32 returned no stdout",
      };
    }

    const parsed = parseWin32GuestExecJson(stdoutText);
    const receipt: PortableReceipt = {
      ...packed.receipt,
      launcher_policy: "win32-job-acg",
    };
    return { ...parsed, receipt };
  } finally {
    rmSync(stageDir, { recursive: true, force: true });
  }
}
