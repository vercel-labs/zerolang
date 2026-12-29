/**
 * Non-admin macOS (`darwin-aarch64`) portable Mach-O runner driver, Seatbelt profile
 * builder, `LC_CODE_SIGNATURE` lab-trace rejection inspector, and deterministic fault/trap
 * fixtures for Phase 7 (`PR 7/15`).
 *
 * Enforces:
 *  - `R2`: Unverified native execution is ALWAYS refused on macOS (`unverified-native-refused`).
 *  - Normal mode rejects lab-trace / `CS_GET_TASK_ALLOW` / `CS_DEBUGGED` / embedded entitlements.
 *  - Optional Seatbelt profiles strictly allowlist characters in interpolated paths (zero injection).
 *  - Normalized JSON run schema shared across Linux and macOS runners.
 */
import { spawnSync } from "node:child_process";
import { chmodSync, existsSync, lstatSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { basename, dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import { hostSlotByName, slotOffset } from "./host-abi.ts";
import {
  packDarwinArm64PortableMachO,
  verifyDarwinArm64MachORederivation,
} from "./pack-darwin.ts";
import {
  packDarwinX64PortableMachO,
  verifyDarwinX64MachORederivation,
} from "./pack-darwin-x64.ts";
import type { PortableReceipt } from "./receipt.ts";

const MH_MAGIC_64 = 0xfeedfacf;
const CPU_TYPE_ARM64 = 0x0100000c;
const CPU_TYPE_X86_64 = 0x01000007;
const MH_EXECUTE = 2;
const LC_CODE_SIGNATURE = 0x1d;

const CSMAGIC_EMBEDDED_SIGNATURE = 0xfade0cc0;
const CSMAGIC_CODEDIRECTORY = 0xfade0c02;
const CSMAGIC_EMBEDDED_ENTITLEMENTS = 0xfade7171;
const CSMAGIC_EMBEDDED_DER_ENTITLEMENTS = 0xfade7172;

export const DARWIN_CS_FLAGS = {
  ADHOC: 0x00000002,
  GET_TASK_ALLOW: 0x00000004,
  RUNTIME: 0x00010000,
  DEBUGGED: 0x10000000,
} as const;

export type MachoSignatureAuditOk = {
  readonly ok: true;
  readonly flags: number;
  readonly adhoc: boolean;
  readonly hardenedRuntime: boolean;
  readonly labTrace: boolean;
};

export type MachoSignatureAuditFail = {
  readonly ok: false;
  readonly code:
    | "invalid-macho"
    | "missing-signature"
    | "lab-trace-rejected"
    | "missing-required-flags";
  readonly message: string;
  readonly rejectedLabTrace: boolean;
};

export type MachoSignatureAuditResult = MachoSignatureAuditOk | MachoSignatureAuditFail;

/**
 * Pure-TS pre-flight audit of a Mach-O 64-bit (`arm64` or `x86_64`) `LC_CODE_SIGNATURE` SuperBlob.
 * Mirrors `native/guest-exec-macos.c`'s `inspect_macho_fd()` bit-for-bit:
 * requires `CS_ADHOC | CS_RUNTIME` and rejects `CS_GET_TASK_ALLOW`, `CS_DEBUGGED`,
 * and any embedded entitlement blob in normal mode.
 */
export function inspectMachoSignatureFlags(
  image: Uint8Array,
  expectedCpu: "arm64" | "x86_64" = "arm64",
): MachoSignatureAuditResult {
  if (image.length < 32) {
    return {
      ok: false,
      code: "invalid-macho",
      message: "image smaller than mach_header_64",
      rejectedLabTrace: false,
    };
  }
  const view = new DataView(image.buffer, image.byteOffset, image.byteLength);
  const magic = view.getUint32(0, true);
  const cpuType = view.getUint32(4, true);
  const fileType = view.getUint32(12, true);
  const ncmds = view.getUint32(16, true);
  const sizeofcmds = view.getUint32(20, true);

  const wantCpu = expectedCpu === "x86_64" ? CPU_TYPE_X86_64 : CPU_TYPE_ARM64;
  if (magic !== MH_MAGIC_64 || cpuType !== wantCpu || fileType !== MH_EXECUTE) {
    return {
      ok: false,
      code: "invalid-macho",
      message: `expected 64-bit ${expectedCpu === "x86_64" ? "x86_64" : "ARM64"} MH_EXECUTE Mach-O`,
      rejectedLabTrace: false,
    };
  }
  if (32 + sizeofcmds > image.length) {
    return {
      ok: false,
      code: "invalid-macho",
      message: "Mach-O load commands exceed file size",
      rejectedLabTrace: false,
    };
  }

  let off = 32;
  const cmdEnd = 32 + sizeofcmds;
  let sigOff = -1;
  let sigSize = 0;

  for (let i = 0; i < ncmds; i++) {
    if (off + 8 > cmdEnd) {
      return {
        ok: false,
        code: "invalid-macho",
        message: "truncated Mach-O load command",
        rejectedLabTrace: false,
      };
    }
    const cmd = view.getUint32(off, true);
    const cmdsize = view.getUint32(off + 4, true);
    if (cmdsize < 8 || (cmdsize & 3) !== 0 || off + cmdsize > cmdEnd) {
      return {
        ok: false,
        code: "invalid-macho",
        message: "invalid load command size",
        rejectedLabTrace: false,
      };
    }
    if (cmd === LC_CODE_SIGNATURE) {
      if (cmdsize < 16) {
        return {
          ok: false,
          code: "missing-signature",
          message: "truncated LC_CODE_SIGNATURE command",
          rejectedLabTrace: false,
        };
      }
      sigOff = view.getUint32(off + 8, true);
      sigSize = view.getUint32(off + 12, true);
    }
    off += cmdsize;
  }

  if (sigOff < 0 || sigSize < 12 || sigOff + sigSize > image.length) {
    return {
      ok: false,
      code: "missing-signature",
      message: "missing or truncated LC_CODE_SIGNATURE",
      rejectedLabTrace: false,
    };
  }

  const sbMagic = view.getUint32(sigOff, false);
  const sbLen = view.getUint32(sigOff + 4, false);
  const sbCount = view.getUint32(sigOff + 8, false);
  if (
    sbMagic !== CSMAGIC_EMBEDDED_SIGNATURE ||
    sbLen < 12 ||
    sbLen > sigSize ||
    sbCount === 0 ||
    sbCount > 32 ||
    12 + sbCount * 8 > sbLen
  ) {
    return {
      ok: false,
      code: "missing-signature",
      message: "invalid LC_CODE_SIGNATURE SuperBlob",
      rejectedLabTrace: false,
    };
  }

  let foundCd = false;
  let cdFlags = 0;

  for (let i = 0; i < sbCount; i++) {
    const blobOff = view.getUint32(sigOff + 12 + i * 8 + 4, false);
    if (blobOff + 16 > sbLen) {
      return {
        ok: false,
        code: "missing-signature",
        message: "SuperBlob entry offset out of bounds",
        rejectedLabTrace: false,
      };
    }
    const bMagic = view.getUint32(sigOff + blobOff, false);
    if (
      bMagic === CSMAGIC_EMBEDDED_ENTITLEMENTS ||
      bMagic === CSMAGIC_EMBEDDED_DER_ENTITLEMENTS
    ) {
      return {
        ok: false,
        code: "lab-trace-rejected",
        message: "embedded entitlements (lab-trace) rejected in normal mode",
        rejectedLabTrace: true,
      };
    }
    if (bMagic === CSMAGIC_CODEDIRECTORY) {
      foundCd = true;
      cdFlags = view.getUint32(sigOff + blobOff + 12, false);
    }
  }

  if (!foundCd) {
    return {
      ok: false,
      code: "missing-signature",
      message: "missing CS_CodeDirectory in LC_CODE_SIGNATURE",
      rejectedLabTrace: false,
    };
  }
  if ((cdFlags & (DARWIN_CS_FLAGS.GET_TASK_ALLOW | DARWIN_CS_FLAGS.DEBUGGED)) !== 0) {
    return {
      ok: false,
      code: "lab-trace-rejected",
      message: "lab-trace / CS_GET_TASK_ALLOW signing rejected in normal mode",
      rejectedLabTrace: true,
    };
  }
  const required = DARWIN_CS_FLAGS.ADHOC | DARWIN_CS_FLAGS.RUNTIME;
  if ((cdFlags & required) !== required) {
    return {
      ok: false,
      code: "missing-required-flags",
      message: "CodeDirectory missing required CS_ADHOC | CS_RUNTIME flags",
      rejectedLabTrace: false,
    };
  }

  return {
    ok: true,
    flags: cdFlags,
    adhoc: true,
    hardenedRuntime: true,
    labTrace: false,
  };
}

export function isSafeSeatbeltPath(path: string): boolean {
  if (path.length === 0 || path.length > 1024 || path.charCodeAt(0) !== 47) return false;
  for (let i = 0; i < path.length; i++) {
    const c = path.charCodeAt(i);
    const ok =
      (c >= 65 && c <= 90) || // A-Z
      (c >= 97 && c <= 122) || // a-z
      (c >= 48 && c <= 57) || // 0-9
      c === 47 || // /
      c === 95 || // _
      c === 46 || // .
      c === 58 || // :
      c === 43 || // +
      c === 45; // -
    if (!ok) return false;
    if (c === 46 && i + 1 < path.length && path.charCodeAt(i + 1) === 46) {
      const prevSlash = i === 0 || path.charCodeAt(i - 1) === 47;
      const nextSlash = i + 2 === path.length || path.charCodeAt(i + 2) === 47;
      if (prevSlash && nextSlash) return false;
    }
  }
  return true;
}

export type DarwinSeatbeltOptions = {
  readonly binaryPath: string;
  readonly allowDir?: string;
  readonly allowReadOnlyDir?: string;
  readonly allowLoopbackNet?: boolean;
};

export type BuildSeatbeltResult =
  | { readonly ok: true; readonly profile: string }
  | { readonly ok: false; readonly code: "unsafe-seatbelt-path"; readonly message: string };

export function buildDarwinSeatbeltProfile(opts: DarwinSeatbeltOptions): BuildSeatbeltResult {
  if (!isSafeSeatbeltPath(opts.binaryPath)) {
    return {
      ok: false,
      code: "unsafe-seatbelt-path",
      message: "binaryPath contains characters disallowed in Seatbelt profile",
    };
  }
  const parts: string[] = [
    "(version 1)",
    "(deny default)",
    `(allow process-exec (literal "${opts.binaryPath}"))`,
    "(allow process-info* (target self))",
    '(allow file-read-data (literal "/"))',
    `(allow file-read-data file-map-executable (literal "${opts.binaryPath}"))`,
    "(allow file-read-metadata)",
    '(allow file-read-data file-map-executable (subpath "/usr/lib"))',
    '(allow file-read-data file-map-executable (subpath "/System/Library"))',
    '(allow file-read-data file-map-executable (subpath "/System/Cryptexes"))',
    '(allow file-read-data (subpath "/System/Volumes/Preboot"))',
    "(allow sysctl-read)",
  ];
  if (opts.allowReadOnlyDir !== undefined) {
    if (!isSafeSeatbeltPath(opts.allowReadOnlyDir)) {
      return {
        ok: false,
        code: "unsafe-seatbelt-path",
        message: "allowReadOnlyDir contains characters disallowed in Seatbelt profile",
      };
    }
    parts.push(`(allow file-read* (subpath "${opts.allowReadOnlyDir}"))`);
  }
  if (opts.allowDir !== undefined) {
    if (!isSafeSeatbeltPath(opts.allowDir)) {
      return {
        ok: false,
        code: "unsafe-seatbelt-path",
        message: "allowDir contains characters disallowed in Seatbelt profile",
      };
    }
    parts.push(`(allow file-read* file-write* (subpath "${opts.allowDir}"))`);
  }
  if (opts.allowLoopbackNet === true) {
    parts.push('(allow network* (local ip "localhost:*"))');
    parts.push('(allow network* (remote ip "localhost:*"))');
  }
  return { ok: true, profile: parts.join("") };
}

export type DarwinRunOutcome = "exited" | "signal" | "timeout" | "oom" | "exec_error";

export type DarwinRunResult = {
  readonly ok: boolean;
  readonly outcome: DarwinRunOutcome;
  readonly exit: number | null;
  readonly signal: number | null;
  readonly signalName: string | null;
  readonly stdout: string;
  readonly stderr: string;
  readonly stdoutTruncated: boolean;
  readonly stderrTruncated: boolean;
  readonly elapsedMs: number;
  readonly peakRssBytes: number;
  readonly sandbox: "none" | "seatbelt";
  readonly rejectedLabTrace: boolean;
  readonly receipt?: PortableReceipt;
  readonly error?: string;
};

export type RunDarwinPortableOptions = {
  readonly coreBytes: readonly number[];
  readonly rodataBytes?: readonly number[];
  readonly allowedHostSlots: readonly string[];
  readonly argv?: readonly string[];
  readonly stdin?: string | Uint8Array;
  readonly cwd?: string;
  readonly timeoutMs?: number;
  readonly cpuSec?: number;
  readonly maxRssMb?: number;
  readonly maxOutputBytes?: number;
  readonly sandbox?: boolean;
  readonly sandboxAllowDir?: string;
  readonly sandboxAllowNet?: boolean;
  readonly unverified?: boolean;
  readonly guestExecPath?: string;
};

type RawDarwinGuestExecJson = {
  ok?: boolean;
  outcome?: string;
  exit?: number | null;
  signal?: number | null;
  signalName?: string | null;
  stdout?: string;
  stderr?: string;
  stdoutTruncated?: boolean;
  stderrTruncated?: boolean;
  elapsedMs?: number;
  peakRssBytes?: number;
  sandbox?: string;
  rejectedLabTrace?: boolean;
  error?: string;
};

/**
 * Parse a single-line JSON output emitted by `native/guest-exec-macos`.
 * Fails closed on malformed JSON or missing required fields.
 */
export function parseDarwinGuestExecJson(raw: string): DarwinRunResult {
  let rec: RawDarwinGuestExecJson | null = null;
  try {
    const parsed = JSON.parse(raw.trim()) as RawDarwinGuestExecJson | null;
    if (typeof parsed === "object" && parsed !== null) {
      rec = parsed;
    }
  } catch {
    rec = null;
  }
  if (rec === null) {
    return {
      ok: false,
      outcome: "exec_error",
      exit: null,
      signal: null,
      signalName: null,
      stdout: "",
      stderr: "",
      stdoutTruncated: false,
      stderrTruncated: false,
      elapsedMs: 0,
      peakRssBytes: 0,
      sandbox: "none",
      rejectedLabTrace: false,
      error: "failed to parse guest-exec-macos JSON output",
    };
  }
  const outcomeRaw = rec.outcome;
  const outcome: DarwinRunOutcome =
    outcomeRaw === "exited" ||
    outcomeRaw === "signal" ||
    outcomeRaw === "timeout" ||
    outcomeRaw === "oom" ||
    outcomeRaw === "exec_error"
      ? outcomeRaw
      : "exec_error";
  const sandbox: "none" | "seatbelt" = rec.sandbox === "seatbelt" ? "seatbelt" : "none";
  const errorVal = rec.error;
  return {
    ok: rec.ok === true,
    outcome,
    exit: typeof rec.exit === "number" ? rec.exit : null,
    signal: typeof rec.signal === "number" ? rec.signal : null,
    signalName: typeof rec.signalName === "string" ? rec.signalName : null,
    stdout: typeof rec.stdout === "string" ? rec.stdout : "",
    stderr: typeof rec.stderr === "string" ? rec.stderr : "",
    stdoutTruncated: rec.stdoutTruncated === true,
    stderrTruncated: rec.stderrTruncated === true,
    elapsedMs: typeof rec.elapsedMs === "number" ? rec.elapsedMs : 0,
    peakRssBytes: typeof rec.peakRssBytes === "number" ? rec.peakRssBytes : 0,
    sandbox,
    rejectedLabTrace: rec.rejectedLabTrace === true,
    ...(typeof errorVal === "string" ? { error: errorVal } : {}),
  };
}

const DARWIN_MODULE_URL: string = import.meta.url;

function isRegularFilePath(path: string): boolean {
  try {
    const st = lstatSync(path);
    return st.isFile() && !st.isSymbolicLink();
  } catch {
    return false;
  }
}

function installRootFromModuleUrl(moduleUrl: string): string | null {
  try {
    const filePath = fileURLToPath(moduleUrl);
    return resolve(dirname(filePath), "..", "..");
  } catch {
    return null;
  }
}

function isNodeHostBinary(execPath: string): boolean {
  const name = basename(execPath).toLowerCase();
  return name === "node" || name === "node.exe" || name === "nodejs";
}

/**
 * Resolves `guest-exec-macos` / `guest-exec-darwin-arm64` strictly from the `zero`
 * installation directory (beside a compiled `zero` binary or `<packageRoot>/dist/`),
 * never from `process.cwd()` or any workspace path.
 */
export function resolveDarwinGuestExecHelper(
  execPath: string = process.execPath,
  moduleUrl: string = DARWIN_MODULE_URL,
  hostArch: string = process.arch,
): string | null {
  const archHelper = hostArch === "x64" || hostArch === "x86_64"
    ? "guest-exec-darwin-x64"
    : "guest-exec-darwin-arm64";
  const candidates: string[] = [];
  if (execPath.length > 0 && !isNodeHostBinary(execPath)) {
    const execDir = resolve(dirname(execPath));
    candidates.push(join(execDir, archHelper));
    candidates.push(join(execDir, "guest-exec-macos"));
  }
  const pkgRoot = installRootFromModuleUrl(moduleUrl);
  if (pkgRoot !== null) {
    candidates.push(join(pkgRoot, "dist", archHelper));
    candidates.push(join(pkgRoot, "dist", "guest-exec-macos"));
  }
  for (let i = 0; i < candidates.length; i++) {
    const c = candidates[i]!;
    if (isRegularFilePath(c)) return c;
  }
  return null;
}

/**
 * Pack, re-derive, audit signature flags, and run an OS-free `arch-aarch64` portable core
 * natively on Apple Silicon macOS via `guest-exec-macos` (non-admin).
 *
 * Refuses `--unverified` (`R2`) on every host and fails closed if `guest-exec-macos` is
 * unavailable or if running on a non-`darwin`/`arm64` host.
 */
export function runDarwinPortableNative(opts: RunDarwinPortableOptions): DarwinRunResult {
  const sandboxMode: "none" | "seatbelt" = opts.sandbox === true ? "seatbelt" : "none";
  if (opts.unverified === true) {
    return {
      ok: false,
      outcome: "exec_error",
      exit: null,
      signal: null,
      signalName: null,
      stdout: "",
      stderr: "",
      stdoutTruncated: false,
      stderrTruncated: false,
      elapsedMs: 0,
      peakRssBytes: 0,
      sandbox: sandboxMode,
      rejectedLabTrace: false,
      error: "unverified-native-refused: macOS native execution requires verified write-safe cores (use emulator for unverified bytes)",
    };
  }

  const packed = packDarwinArm64PortableMachO({
    coreBytes: opts.coreBytes,
    ...(opts.rodataBytes !== undefined ? { rodataBytes: opts.rodataBytes } : {}),
    allowedHostSlots: opts.allowedHostSlots,
  });
  if (!packed.ok) {
    return {
      ok: false,
      outcome: "exec_error",
      exit: null,
      signal: null,
      signalName: null,
      stdout: "",
      stderr: "",
      stdoutTruncated: false,
      stderrTruncated: false,
      elapsedMs: 0,
      peakRssBytes: 0,
      sandbox: sandboxMode,
      rejectedLabTrace: false,
      error: `${packed.code}: ${packed.message}`,
    };
  }

  const rederiv = verifyDarwinArm64MachORederivation(packed.image, {
    coreBytes: opts.coreBytes,
    ...(opts.rodataBytes !== undefined ? { rodataBytes: opts.rodataBytes } : {}),
    allowedHostSlots: opts.allowedHostSlots,
  });
  if (!rederiv.ok) {
    return {
      ok: false,
      outcome: "exec_error",
      exit: null,
      signal: null,
      signalName: null,
      stdout: "",
      stderr: "",
      stdoutTruncated: false,
      stderrTruncated: false,
      elapsedMs: 0,
      peakRssBytes: 0,
      sandbox: sandboxMode,
      rejectedLabTrace: false,
      error: `${rederiv.code}: ${rederiv.message}`,
    };
  }

  const sigAudit = inspectMachoSignatureFlags(packed.image);
  if (!sigAudit.ok) {
    return {
      ok: false,
      outcome: "exec_error",
      exit: null,
      signal: null,
      signalName: null,
      stdout: "",
      stderr: "",
      stdoutTruncated: false,
      stderrTruncated: false,
      elapsedMs: 0,
      peakRssBytes: 0,
      sandbox: sandboxMode,
      rejectedLabTrace: sigAudit.rejectedLabTrace,
      error: `${sigAudit.code}: ${sigAudit.message}`,
    };
  }

  // Enforce least-privilege Seatbelt grants before host/helper checks so missing or unsafe
  // Seatbelt capability grants fail closed deterministically on every host platform.
  let effectiveSandboxAllowDir: string | undefined = undefined;
  let effectiveSandboxAllowNet = false;
  if (opts.sandbox === true) {
    let hasFsSlot = false;
    let hasNetSlot = false;
    for (let i = 0; i < opts.allowedHostSlots.length; i++) {
      const slotName = opts.allowedHostSlots[i]!;
      const spec = hostSlotByName(slotName);
      if (spec !== null) {
        if (spec.tier === "fs") hasFsSlot = true;
        else if (
          slotName === "host_tcp_listen" ||
          slotName === "host_tcp_accept" ||
          slotName === "host_tcp_connect" ||
          slotName === "host_tcp_shutdown"
        ) {
          hasNetSlot = true;
        }
      }
    }
    if (opts.sandboxAllowDir !== undefined && !isSafeSeatbeltPath(opts.sandboxAllowDir)) {
      return {
        ok: false,
        outcome: "exec_error",
        exit: null,
        signal: null,
        signalName: null,
        stdout: "",
        stderr: "",
        stdoutTruncated: false,
        stderrTruncated: false,
        elapsedMs: 0,
        peakRssBytes: 0,
        sandbox: sandboxMode,
        rejectedLabTrace: false,
        receipt: packed.receipt,
        error: "unsafe-seatbelt-path: sandboxAllowDir contains characters disallowed in Seatbelt profile",
      };
    }
    if (hasFsSlot) {
      if (opts.sandboxAllowDir === undefined || opts.sandboxAllowDir.length === 0) {
        return {
          ok: false,
          outcome: "exec_error",
          exit: null,
          signal: null,
          signalName: null,
          stdout: "",
          stderr: "",
          stdoutTruncated: false,
          stderrTruncated: false,
          elapsedMs: 0,
          peakRssBytes: 0,
          sandbox: sandboxMode,
          rejectedLabTrace: false,
          receipt: packed.receipt,
          error: "seatbelt-dir-grant-required: Seatbelt requires sandboxAllowDir for filesystem host slots",
        };
      }
      effectiveSandboxAllowDir = opts.sandboxAllowDir;
    }
    if (hasNetSlot) {
      if (opts.sandboxAllowNet !== true) {
        return {
          ok: false,
          outcome: "exec_error",
          exit: null,
          signal: null,
          signalName: null,
          stdout: "",
          stderr: "",
          stdoutTruncated: false,
          stderrTruncated: false,
          elapsedMs: 0,
          peakRssBytes: 0,
          sandbox: sandboxMode,
          rejectedLabTrace: false,
          receipt: packed.receipt,
          error: "seatbelt-net-grant-required: Seatbelt requires sandboxAllowNet for networking host slots",
        };
      }
      effectiveSandboxAllowNet = true;
    }
  }

  if (process.platform !== "darwin" || process.arch !== "arm64") {
    return {
      ok: false,
      outcome: "exec_error",
      exit: null,
      signal: null,
      signalName: null,
      stdout: "",
      stderr: "",
      stdoutTruncated: false,
      stderrTruncated: false,
      elapsedMs: 0,
      peakRssBytes: 0,
      sandbox: sandboxMode,
      rejectedLabTrace: false,
      receipt: packed.receipt,
      error: `host-unavailable: darwin-aarch64 native launch requires darwin/arm64 (got ${process.platform}/${process.arch})`,
    };
  }

  const helper = opts.guestExecPath ?? resolveDarwinGuestExecHelper();
  if (helper === null || !existsSync(helper)) {
    return {
      ok: false,
      outcome: "exec_error",
      exit: null,
      signal: null,
      signalName: null,
      stdout: "",
      stderr: "",
      stdoutTruncated: false,
      stderrTruncated: false,
      elapsedMs: 0,
      peakRssBytes: 0,
      sandbox: sandboxMode,
      rejectedLabTrace: false,
      receipt: packed.receipt,
      error:
        helper === null
          ? "darwin-guest-exec-missing: guest-exec-darwin-arm64 / guest-exec-macos not found in zero install directory"
          : `guest-exec-macos helper not found at ${helper}`,
    };
  }

  const stageDir = mkdtempSync(join(tmpdir(), "zl-darwin-run-"));
  try {
    chmodSync(stageDir, 0o700);
    const binPath = join(stageDir, "portable.macho");
    writeFileSync(binPath, packed.image, { mode: 0o500 });

    const args: string[] = [
      "--macho",
      binPath,
      "--timeout-ms",
      String(opts.timeoutMs ?? 5000),
      "--cpu-sec",
      String(opts.cpuSec ?? 5),
      "--max-rss-mb",
      String(opts.maxRssMb ?? 128),
      "--max-output",
      String(opts.maxOutputBytes ?? 65536),
    ];
    if (opts.cwd !== undefined) {
      args.push("--cwd", opts.cwd);
    }
    if (opts.sandbox === true) {
      args.push("--sandbox");
      if (effectiveSandboxAllowDir !== undefined) {
        args.push("--sandbox-allow-dir", effectiveSandboxAllowDir);
      }
      if (effectiveSandboxAllowNet) {
        args.push("--sandbox-allow-net");
      }
    }
    if (opts.argv !== undefined && opts.argv.length > 0) {
      args.push("--");
      for (let i = 0; i < opts.argv.length; i++) args.push(opts.argv[i]!);
    }

    const maxOut = opts.maxOutputBytes ?? 65536;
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
      // stdout + stderr can each reach maxOutputBytes and expand up to 6x under \u00XX escapes.
      maxBuffer: Math.max(16 * 1024 * 1024, maxOut * 14 + 65536),
      env: {},
    });
    const stdoutText = typeof res.stdout === "string" ? Buffer.from(res.stdout, "latin1").toString("utf8") : "";
    const stderrText = typeof res.stderr === "string" ? res.stderr : "";
    if (res.error !== undefined || stdoutText.trim().length === 0) {
      const errDetail =
        res.error !== undefined
          ? `spawn guest-exec-macos failed: ${res.error.message}`
          : `guest-exec-macos produced no output (status=${String(res.status)})`;
      return {
        ok: false,
        outcome: "exec_error",
        exit: null,
        signal: null,
        signalName: null,
        stdout: "",
        stderr: stderrText,
        stdoutTruncated: false,
        stderrTruncated: false,
        elapsedMs: 0,
        peakRssBytes: 0,
        sandbox: sandboxMode,
        rejectedLabTrace: false,
        receipt: packed.receipt,
        error: errDetail,
      };
    }
    const parsed = parseDarwinGuestExecJson(stdoutText);
    return { ...parsed, receipt: packed.receipt };
  } finally {
    rmSync(stageDir, { recursive: true, force: true });
  }
}

function u32le(w: number): number[] {
  return [w & 0xff, (w >>> 8) & 0xff, (w >>> 16) & 0xff, (w >>> 24) & 0xff];
}

/**
 * Deterministic AArch64 runtime fault/trap test fixtures for `guest-exec-macos`:
 *  1. `infiniteLoop`: valid write-safe core (`b .`) that exercises `kqueue` timeout (`outcome: "timeout"`).
 *  2. `disabledSlotTrap`: packs a valid core calling `host_open` (`slot 12`), then swaps only the
 *     trampoline slot to `brk #0` (re-signed ad-hoc) to verify deterministic `SIGTRAP` normalization.
 *  3. `roContextWrite`: writes to read-only `HostContext` (`str xzr, [x0]`) to verify hardware
 *     `mprotect(PROT_READ)` fault (`SIGBUS` / `SIGSEGV`) when run under `guest-exec-macos`.
 */
export function buildDarwinTimeoutLoopCore(): readonly number[] {
  // Infinite tight loop: `b +0` (`0x14000000`) — passes verifyWriteSafety (zero stores, infinite server loop).
  return u32le(0x14000000);
}

/**
 * Build a minimal AArch64 core that jumps to `slotOffset(12)` (`host_open`) and exits 0.
 * Used as a positive-write-safety base for testing disabled-slot `brk #0` (`SIGTRAP`) handling
 * at the native Mach-O trampoline boundary.
 */
export function buildDarwinDisabledSlotCore(): readonly number[] {
  // Valid write-safe core: stp x29,x30,[sp,#-16]!; ldr x0,[x0,#40]; mov x1,#1; mov x2,#1; mov x3,#0;
  // bl slotOffset(12); mov x0,#0; ldp x29,x30,[sp],#16; ret
  const code: number[] = [
    ...u32le(0xa9bf7bfd), // stp x29, x30, [sp, #-16]!
    ...u32le(0xf9401400), // ldr x0, [x0, #40] (scratch_ptr)
    ...u32le(0xd2800021), // movz x1, #1
    ...u32le(0xd2800022), // movz x2, #1
    ...u32le(0xd2800003), // movz x3, #0
  ];
  const bl = (0x94000000 | (((slotOffset(12) - code.length) >> 2) & 0x03ffffff)) >>> 0;
  code.push(
    ...u32le(bl),
    ...u32le(0xd2800000), // movz x0, #0
    ...u32le(0xa8c17bfd), // ldp x29, x30, [sp], #16
    ...u32le(0xd65f03c0), // ret
  );
  return code;
}

/**
 * Pack, re-derive, audit signature flags (`CPU_TYPE_X86_64`), and run an OS-free
 * `arch-x86_64` portable core natively on Intel macOS (`darwin/x64`) via `guest-exec-macos`.
 * Refuses unverified native execution (`R2`) and non-`darwin/x64` hosts fail-closed.
 */
export function runDarwinX64PortableNative(opts: RunDarwinPortableOptions): DarwinRunResult {
  const sandboxMode: "seatbelt" | "none" = opts.sandbox === true ? "seatbelt" : "none";
  if (opts.unverified === true) {
    return {
      ok: false,
      outcome: "exec_error",
      exit: null,
      signal: null,
      signalName: null,
      stdout: "",
      stderr: "",
      stdoutTruncated: false,
      stderrTruncated: false,
      elapsedMs: 0,
      peakRssBytes: 0,
      sandbox: sandboxMode,
      rejectedLabTrace: false,
      error: "unverified-native-refused: macOS native execution requires proved write safety (R2)",
    };
  }

  const packed = packDarwinX64PortableMachO({
    coreBytes: opts.coreBytes,
    ...(opts.rodataBytes !== undefined ? { rodataBytes: opts.rodataBytes } : {}),
    allowedHostSlots: opts.allowedHostSlots,
  });
  if (!packed.ok) {
    return {
      ok: false,
      outcome: "exec_error",
      exit: null,
      signal: null,
      signalName: null,
      stdout: "",
      stderr: "",
      stdoutTruncated: false,
      stderrTruncated: false,
      elapsedMs: 0,
      peakRssBytes: 0,
      sandbox: sandboxMode,
      rejectedLabTrace: false,
      error: `${packed.code}: ${packed.message}`,
    };
  }

  const rederive = verifyDarwinX64MachORederivation(packed.image, {
    coreBytes: opts.coreBytes,
    ...(opts.rodataBytes !== undefined ? { rodataBytes: opts.rodataBytes } : {}),
    allowedHostSlots: opts.allowedHostSlots,
  });
  if (!rederive.ok) {
    return {
      ok: false,
      outcome: "exec_error",
      exit: null,
      signal: null,
      signalName: null,
      stdout: "",
      stderr: "",
      stdoutTruncated: false,
      stderrTruncated: false,
      elapsedMs: 0,
      peakRssBytes: 0,
      sandbox: sandboxMode,
      rejectedLabTrace: false,
      receipt: packed.receipt,
      error: `${rederive.code}: ${rederive.message}`,
    };
  }

  const sigCheck = inspectMachoSignatureFlags(packed.image, "x86_64");
  if (!sigCheck.ok) {
    return {
      ok: false,
      outcome: "exec_error",
      exit: null,
      signal: null,
      signalName: null,
      stdout: "",
      stderr: "",
      stdoutTruncated: false,
      stderrTruncated: false,
      elapsedMs: 0,
      peakRssBytes: 0,
      sandbox: sandboxMode,
      rejectedLabTrace: sigCheck.rejectedLabTrace,
      receipt: packed.receipt,
      error: `${sigCheck.code}: ${sigCheck.message}`,
    };
  }

  if (process.platform !== "darwin" || process.arch !== "x64") {
    return {
      ok: false,
      outcome: "exec_error",
      exit: null,
      signal: null,
      signalName: null,
      stdout: "",
      stderr: "",
      stdoutTruncated: false,
      stderrTruncated: false,
      elapsedMs: 0,
      peakRssBytes: 0,
      sandbox: sandboxMode,
      rejectedLabTrace: false,
      receipt: packed.receipt,
      error: `host-unavailable: darwin-x86_64 native launch requires darwin/x64 (got ${process.platform}/${process.arch})`,
    };
  }

  const helper =
    opts.guestExecPath ?? resolveDarwinGuestExecHelper(process.execPath, DARWIN_MODULE_URL, "x64");
  if (helper === null || !existsSync(helper)) {
    return {
      ok: false,
      outcome: "exec_error",
      exit: null,
      signal: null,
      signalName: null,
      stdout: "",
      stderr: "",
      stdoutTruncated: false,
      stderrTruncated: false,
      elapsedMs: 0,
      peakRssBytes: 0,
      sandbox: sandboxMode,
      rejectedLabTrace: false,
      receipt: packed.receipt,
      error:
        helper === null
          ? "darwin-guest-exec-missing: guest-exec-darwin-x64 / guest-exec-macos not found in zero install directory"
          : `guest-exec-macos helper not found at ${helper}`,
    };
  }

  const stageDir = mkdtempSync(join(tmpdir(), "zl-darwin-x64-run-"));
  try {
    chmodSync(stageDir, 0o700);
    const binPath = join(stageDir, "portable.macho");
    writeFileSync(binPath, packed.image, { mode: 0o500 });
    const maxOut = opts.maxOutputBytes ?? 65536;
    const args: string[] = [
      "--macho",
      binPath,
      "--timeout-ms",
      String(opts.timeoutMs ?? 5000),
      "--cpu-sec",
      String(opts.cpuSec ?? 5),
      "--max-rss-mb",
      String(opts.maxRssMb ?? 128),
      "--max-output",
      String(maxOut),
    ];
    if (opts.cwd !== undefined) {
      args.push("--cwd", opts.cwd);
    }
    if (opts.sandbox === true) {
      args.push("--sandbox");
      if (opts.sandboxAllowDir !== undefined) {
        args.push("--sandbox-allow-dir", opts.sandboxAllowDir);
      }
      if (opts.sandboxAllowNet === true) {
        args.push("--sandbox-allow-net");
      }
    }
    if (opts.argv !== undefined && opts.argv.length > 0) {
      args.push("--", ...opts.argv);
    }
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
      maxBuffer: Math.max(16 * 1024 * 1024, maxOut * 14 + 65536),
      env: {},
    });
    const stdoutText = typeof res.stdout === "string" ? Buffer.from(res.stdout, "latin1").toString("utf8") : "";
    const stderrText = typeof res.stderr === "string" ? res.stderr : "";
    if (res.error !== undefined || stdoutText.trim().length === 0) {
      return {
        ok: false,
        outcome: "exec_error",
        exit: null,
        signal: null,
        signalName: null,
        stdout: "",
        stderr: stderrText,
        stdoutTruncated: false,
        stderrTruncated: false,
        elapsedMs: 0,
        peakRssBytes: 0,
        sandbox: sandboxMode,
        rejectedLabTrace: false,
        receipt: packed.receipt,
        error:
          res.error !== undefined
            ? `spawn guest-exec-macos failed: ${res.error.message}`
            : `guest-exec-macos produced no output (status=${String(res.status)})`,
      };
    }
    return { ...parseDarwinGuestExecJson(stdoutText), receipt: packed.receipt };
  } finally {
    rmSync(stageDir, { recursive: true, force: true });
  }
}
