/**
 * Phase 13 cross-platform (`xplat`) CLI command implementations.
 *
 * Exposes one uniform command, flag, exit-code, and JSON/`--compact` surface across Linux,
 * macOS, and Windows:
 * - `xplat-abi`: read-only target-offset & `host-abi-v1` slot reference helper
 * - `xplat-verify`: verify an OS-free `.hex` core (`verifyCore` + `verifyWriteSafety`)
 * - `xplat-pack`: pack an OS-free `.hex` core into an ELF64 PIE, Mach-O 64 PIE, or PE32+ image
 * - `xplat-verify-image`: verify a packed binary by exact byte-for-byte re-derivation
 * - `xplat-run`: run a verified portable core natively (when host matches) or in the arm64 virtual host
 * - `xplat-test`: execute a `tests/public.json`-style case suite against a portable `.hex` core
 * - `xplat-qualify`: qualify native `self_verified` catalog bundles under `verify-core`
 *
 * Strictly isolated under `src/xplat/` (zero imports from `src/experimental/`).
 */
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import {
  chmodSync,
  existsSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  renameSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { basename, dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import { parseHexInput } from "../verify/parse-hex.ts";

import {
  HOST_ABI_SEALED,
  HOST_ABI_SLOTS,
  HOST_ABI_VERSION,
  HOST_CONTEXT_LAYOUT,
  HOST_ERRNO,
  HOST_OPEN_FLAGS,
  HOST_POLL_EVENTS,
  HOST_POLL_OP,
  HOST_SEEK_WHENCE,
  HOST_SHUTDOWN_HOW,
  HOST_STAT_LAYOUT,
  HOST_UNLINK_FLAGS,
  XPLAT_112K_LAYOUT,
  computeHostAbiSummaryDigest,
  hostSlotByIndex,
  hostSlotByName,
  slotOffset,
} from "./host-abi.ts";
import { resolveXplatCapabilityPolicy } from "./capability-policy.ts";
import {
  packDarwinArm64PortableMachO,
  verifyDarwinArm64MachORederivation,
} from "./pack-darwin.ts";
import {
  XPLAT_VERIFIER_VERSION,
  packLinuxPortableElf,
  verifyLinuxPortableElf,
} from "./pack-linux.ts";
import {
  packWin32Arm64PortablePe,
  verifyWin32Arm64PeRederivation,
} from "./pack-win32-arm64.ts";
import {
  packWin32X64PortablePe,
  verifyWin32X64PeRederivation,
} from "./pack-win32.ts";
import { qualifyCatalog } from "./qualify-catalog.ts";
import {
  canonicalizeHostSlots,
  computeVerifiedSubjectDigest,
  type CoreEntryMode,
  type PortableReceipt,
} from "./receipt.ts";
import { runDarwinPortableNative } from "./run-darwin.ts";
import { runWin32Arm64PortableNative, runWin32PortableNative } from "./run-win32.ts";
import {
  MAX_PORTABLE_STACK_BYTES,
  PORTABLE_LAYOUT_112K_V1,
  hostExecutionCapability,
  isNativeXplatTarget,
  targetById,
  type IsaId,
  type NativeXplatTargetId,
  type XplatOs,
} from "./targets.ts";
import { verifyCore } from "./verify-core.ts";
import { runArm64PortableEmulated } from "./virtual-host.ts";
import { verifyWriteSafety } from "./write-safety.ts";

export const XPLAT_CLI_EXIT_OK = 0;
export const XPLAT_CLI_EXIT_REFUSED = 1;
export const XPLAT_CLI_EXIT_USAGE = 2;

export type XplatCliOutcome = {
  readonly status: number;
  readonly json: string | null;
  readonly text: string | null;
  readonly error: string;
};

function sha256Prefixed(bytes: Uint8Array): string {
  return "sha256:" + createHash("sha256").update(bytes).digest("hex");
}

function usageErr(message: string): XplatCliOutcome {
  return {
    status: XPLAT_CLI_EXIT_USAGE,
    json: null,
    text: null,
    error: JSON.stringify({ ok: false, code: "usage", message }) + "\n",
  };
}

function jsonOutcome(status: number, jsonText: string): XplatCliOutcome {
  return {
    status,
    json: jsonText,
    text: null,
    error: "",
  };
}

function helpOutcome(usageLine: string, flags: readonly string[]): XplatCliOutcome {
  const lines = [usageLine, "", "Flags:"];
  for (let i = 0; i < flags.length; i++) lines.push("  " + flags[i]!);
  lines.push("", "Exit codes: 0 pass, 1 refusal/failure, 2 usage error.");
  return {
    status: XPLAT_CLI_EXIT_OK,
    json: null,
    text: lines.join("\n") + "\n",
    error: "",
  };
}

function hasHelpFlag(args: readonly string[]): boolean {
  for (let i = 0; i < args.length; i++) {
    const a = args[i]!;
    if (a === "--") break;
    if (a === "--help" || a === "-h") return true;
    if (a.startsWith("--") && !XPLAT_BOOL_FLAGS.has(a) && !a.includes("=")) {
      i += 1;
    }
  }
  return false;
}

type ParsedXplatFlags = {
  readonly values: Map<string, string[]>;
  readonly booleans: Set<string>;
  readonly positionals: string[];
};

const XPLAT_BOOL_FLAGS: ReadonlySet<string> = new Set([
  "--compact",
  "--no-compact",
  "--unverified",
  "--seatbelt",
  "--strict-reads",
  "--json",
]);

function parseXplatArgs(
  args: readonly string[],
  allowedFlags: ReadonlySet<string>,
): { ok: true; parsed: ParsedXplatFlags } | { ok: false; error: string } {
  const values = new Map<string, string[]>();
  const booleans = new Set<string>();
  const positionals: string[] = [];

  for (let i = 0; i < args.length; i++) {
    const tok = args[i]!;
    if (!tok.startsWith("--")) {
      positionals.push(tok);
      continue;
    }
    const eq = tok.indexOf("=");
    const flagName = eq >= 0 ? tok.slice(0, eq) : tok;
    if (!allowedFlags.has(flagName)) {
      return { ok: false, error: `unknown flag '${flagName}'` };
    }
    if (XPLAT_BOOL_FLAGS.has(flagName)) {
      if (eq >= 0) return { ok: false, error: `flag '${flagName}' does not take a value` };
      booleans.add(flagName);
      continue;
    }
    let val: string;
    if (eq >= 0) {
      val = tok.slice(eq + 1);
    } else {
      if (i + 1 >= args.length) return { ok: false, error: `flag '${flagName}' requires a value` };
      i += 1;
      val = args[i]!;
    }
    const list = values.get(flagName);
    if (list === undefined) values.set(flagName, [val]);
    else list.push(val);
  }
  return { ok: true, parsed: { values, booleans, positionals } };
}

function lastFlag(parsed: ParsedXplatFlags, name: string): string | null {
  const list = parsed.values.get(name);
  if (list === undefined || list.length === 0) return null;
  return list[list.length - 1]!;
}

function allFlags(parsed: ParsedXplatFlags, name: string): string[] {
  const list = parsed.values.get(name);
  return list === undefined ? [] : list.slice();
}

function wantsCompact(parsed: ParsedXplatFlags): boolean {
  if (parsed.booleans.has("--no-compact")) return false;
  if (parsed.booleans.has("--compact")) return true;
  const env = process.env["ZERO_OUTPUT"];
  if (env === "full") return false;
  if (env === "compact") return true;
  return false;
}

function parseSlotsList(raw: string | null): string[] {
  if (raw === null || raw.trim().length === 0) return [];
  const parts = raw.split(",");
  const out: string[] = [];
  for (let i = 0; i < parts.length; i++) {
    const s = parts[i]!.trim();
    if (s.length > 0) out.push(s);
  }
  return canonicalizeHostSlots(out);
}

function parseCoreFile(
  filePath: string,
  isa: IsaId,
): { ok: true; bytes: number[] } | { ok: false; code: string; message: string } {
  if (!existsSync(filePath)) {
    return { ok: false, code: "file-not-found", message: `core hex file not found: ${filePath}` };
  }
  const raw = readFileSync(filePath, "utf8");
  const parsed = parseHexInput(raw);
  if (!parsed.ok) {
    return { ok: false, code: "invalid-hex", message: parsed.error.message };
  }
  if (isa === "aarch64" && /;\s*word-order:\s*le32\b/i.test(raw)) {
    if (parsed.bytes.length % 4 !== 0) {
      return {
        ok: false,
        code: "invalid-hex",
        message: `le32 AArch64 hex length ${String(parsed.bytes.length)} is not a multiple of 4`,
      };
    }
    const swapped: number[] = [];
    for (let i = 0; i < parsed.bytes.length; i += 4) {
      swapped.push(
        parsed.bytes[i + 3]!,
        parsed.bytes[i + 2]!,
        parsed.bytes[i + 1]!,
        parsed.bytes[i]!,
      );
    }
    return { ok: true, bytes: swapped };
  }
  return { ok: true, bytes: parsed.bytes.slice() };
}

function loadRodataBytes(
  parsed: ParsedXplatFlags,
): { ok: true; bytes: Uint8Array } | { ok: false; code: string; message: string } {
  const rodataFile = lastFlag(parsed, "--rodata");
  const rodataHex = lastFlag(parsed, "--rodata-hex");
  if (rodataFile !== null && rodataHex !== null) {
    return { ok: false, code: "usage", message: "pass at most one of --rodata or --rodata-hex" };
  }
  if (rodataFile !== null) {
    if (!existsSync(rodataFile)) {
      return { ok: false, code: "file-not-found", message: `rodata file not found: ${rodataFile}` };
    }
    return { ok: true, bytes: new Uint8Array(readFileSync(rodataFile)) };
  }
  if (rodataHex !== null) {
    const p = parseHexInput(rodataHex);
    if (!p.ok) return { ok: false, code: "invalid-hex", message: p.error.message };
    return { ok: true, bytes: Uint8Array.from(p.bytes) };
  }
  return { ok: true, bytes: new Uint8Array(0) };
}

function detectHostOs(): XplatOs | null {
  if (process.platform === "linux") return "linux";
  if (process.platform === "darwin") return "darwin";
  if (process.platform === "win32") return "win32";
  return null;
}

function detectHostIsa(): IsaId | null {
  if (process.arch === "x64") return "x86_64";
  if (process.arch === "arm64") return "aarch64";
  return null;
}

function defaultHostTarget(): NativeXplatTargetId | null {
  const os = detectHostOs();
  const isa = detectHostIsa();
  if (os === "linux" && isa === "x86_64") return "linux-x86_64";
  if (os === "linux" && isa === "aarch64") return "linux-aarch64";
  if (os === "darwin" && isa === "aarch64") return "darwin-aarch64";
  if (os === "win32" && isa === "x86_64") return "win32-x86_64";
  if (os === "win32" && isa === "aarch64") return "win32-aarch64";
  return null;
}

function parseIsaArg(raw: string | null): IsaId | null {
  if (raw === "x86_64" || raw === "arch-x86_64") return "x86_64";
  if (raw === "aarch64" || raw === "arch-aarch64") return "aarch64";
  return null;
}

function parseStdinBytes(
  stdinText: string | null,
  stdinHex: string | null,
): { ok: true; bytes: Uint8Array } | { ok: false; message: string } {
  if (stdinText !== null && stdinHex !== null) {
    return { ok: false, message: "pass at most one of --stdin or --stdin-hex" };
  }
  if (stdinText !== null) return { ok: true, bytes: new Uint8Array(Buffer.from(stdinText, "utf8")) };
  if (stdinHex !== null) {
    const p = parseHexInput(stdinHex);
    if (!p.ok) return { ok: false, message: p.error.message };
    return { ok: true, bytes: Uint8Array.from(p.bytes) };
  }
  return { ok: true, bytes: new Uint8Array(0) };
}

/** `xplat-abi`: read-only host-ABI slot, offset, flag, errno, and HostContext reference helper. */
export function runXplatAbiCommand(args: readonly string[]): XplatCliOutcome {
  if (hasHelpFlag(args)) {
    return helpOutcome("Usage: zero xplat-abi [--slot <name|index>] [--compact]", [
      "--slot <name|index>   Print one host slot's exact negative offset and signature",
      "--compact             Single-line compact JSON output (or ZERO_OUTPUT=compact)",
      "--no-compact          Full JSON output",
      "--help, -h            Show this help",
    ]);
  }
  const allowed = new Set(["--slot", "--compact", "--no-compact", "--json"]);
  const p = parseXplatArgs(args, allowed);
  if (!p.ok) return usageErr(p.error);
  const compact = wantsCompact(p.parsed);
  const slotQuery = lastFlag(p.parsed, "--slot");

  if (slotQuery !== null) {
    const asNum = /^\d+$/.test(slotQuery) ? Number(slotQuery) : -1;
    const spec = asNum >= 0 ? hostSlotByIndex(asNum) : hostSlotByName(slotQuery);
    if (spec === null) {
      return jsonOutcome(XPLAT_CLI_EXIT_REFUSED, JSON.stringify({
        ok: false,
        code: "host-slot-unknown",
        message: `unknown host-abi slot '${slotQuery}'`,
      }));
    }
    const off = slotOffset(spec.index);
    return jsonOutcome(XPLAT_CLI_EXIT_OK, JSON.stringify({
      ok: true,
      abi_version: HOST_ABI_VERSION,
      sealed: HOST_ABI_SEALED,
      slot: {
        index: spec.index,
        name: spec.name,
        tier: spec.tier,
        offset_bytes: off,
        offset_hex: `-0x${(-off).toString(16)}`,
        args: spec.args,
        returns: spec.returnKind,
        alloc_effect: spec.allocEffect,
      },
    }));
  }

  const slotRows = HOST_ABI_SLOTS.map((s) => ({
    index: s.index,
    name: s.name,
    tier: s.tier,
    offset: slotOffset(s.index),
    offset_hex: `-0x${(-slotOffset(s.index)).toString(16)}`,
    args: s.args.map((a) => `${a.name}:${a.kind}`),
    returns: s.returnKind,
  }));

  const summaryDigest = computeHostAbiSummaryDigest();
  if (compact) {
    return jsonOutcome(XPLAT_CLI_EXIT_OK, JSON.stringify({
      ok: true,
      abi_version: HOST_ABI_VERSION,
      sealed: HOST_ABI_SEALED,
      summary_digest: summaryDigest,
      active_slots: slotRows.length,
      slots: slotRows.map((r) => `${String(r.index)}:${r.name}@${r.offset_hex}`),
    }));
  }

  return jsonOutcome(XPLAT_CLI_EXIT_OK, JSON.stringify({
    ok: true,
    abi_version: HOST_ABI_VERSION,
    sealed: HOST_ABI_SEALED,
    summary_digest: summaryDigest,
    layout_112k: XPLAT_112K_LAYOUT,
    host_context: HOST_CONTEXT_LAYOUT,
    host_stat: HOST_STAT_LAYOUT,
    open_flags: HOST_OPEN_FLAGS,
    seek_whence: HOST_SEEK_WHENCE,
    unlink_flags: HOST_UNLINK_FLAGS,
    shutdown_how: HOST_SHUTDOWN_HOW,
    poll_op: HOST_POLL_OP,
    poll_events: HOST_POLL_EVENTS,
    errno: HOST_ERRNO,
    slots: slotRows,
  }));
}

/** `xplat-verify`: verifies an OS-free portable `.hex` core (`verifyCore` + `verifyWriteSafety`). */
export function runXplatVerifyCommand(args: readonly string[]): XplatCliOutcome {
  if (hasHelpFlag(args)) {
    return helpOutcome(
      "Usage: zero xplat-verify --isa x86_64|aarch64 --file <core.hex> [--slots <csv>] [--rodata <file>|--rodata-hex <hex>] [--entry core-program|leaf] [--cpu-level <level>] [--compact]",
      [
        "--isa x86_64|aarch64      Target ISA",
        "--file <core.hex>         OS-free portable hex core file",
        "--slots <csv>             Comma-separated allowed host slot names (e.g. host_exit,host_read,host_write)",
        "--rodata <file>           Optional raw binary rodata file (mapped at core_base + 0x14000, <= 16 KiB)",
        "--rodata-hex <hex>        Optional inline hex rodata bytes",
        "--entry core-program|leaf Entry mode (default: core-program)",
        "--cpu-level <level>       Declared CPU level (x86-64-v1..v4 on x86_64, armv8.0-a on aarch64)",
        "--strict-reads            Fail closed on all explicit/implicit memory reads & uninitialized stack reads",
        "--compact / --no-compact  Toggle compact JSON",
        "--help, -h                Show this help",
      ],
    );
  }
  const allowed = new Set([
    "--isa",
    "--file",
    "--slots",
    "--entry",
    "--cpu-level",
    "--strict-reads",
    "--rodata",
    "--rodata-hex",
    "--compact",
    "--no-compact",
    "--json",
  ]);
  const p = parseXplatArgs(args, allowed);
  if (!p.ok) return usageErr(p.error);
  const isa = parseIsaArg(lastFlag(p.parsed, "--isa"));
  const filePath = lastFlag(p.parsed, "--file");
  if (isa === null || filePath === null) {
    return usageErr("xplat-verify requires --isa x86_64|aarch64 and --file <core.hex>");
  }
  const entryRaw = lastFlag(p.parsed, "--entry") ?? "core-program";
  if (entryRaw !== "core-program" && entryRaw !== "leaf") {
    return usageErr("--entry must be 'core-program' or 'leaf'");
  }
  const entryMode: CoreEntryMode = entryRaw;
  const slots = parseSlotsList(lastFlag(p.parsed, "--slots"));
  const coreParsed = parseCoreFile(filePath, isa);
  if (!coreParsed.ok) {
    return jsonOutcome(XPLAT_CLI_EXIT_REFUSED, JSON.stringify({
      ok: false,
      code: coreParsed.code,
      message: coreParsed.message,
    }));
  }
  const rodataRes = loadRodataBytes(p.parsed);
  if (!rodataRes.ok) {
    if (rodataRes.code === "usage") return usageErr(rodataRes.message);
    return jsonOutcome(XPLAT_CLI_EXIT_REFUSED, JSON.stringify({
      ok: false,
      code: rodataRes.code,
      message: rodataRes.message,
    }));
  }

  const cpuLevelRaw = lastFlag(p.parsed, "--cpu-level");
  const strictReads = p.parsed.booleans.has("--strict-reads");
  const coreRes = verifyCore({
    isa,
    bytes: coreParsed.bytes,
    allowedHostSlots: slots,
    entryMode,
    cpuLevel: cpuLevelRaw !== null ? cpuLevelRaw : (isa === "x86_64" ? "x86-64-v1" : "armv8.0-a"),
    deferCalleeSpillCheck: entryMode === "core-program",
  });
  if (!coreRes.ok) {
    return jsonOutcome(XPLAT_CLI_EXIT_REFUSED, JSON.stringify({
      ok: false,
      isa,
      entry_mode: entryMode,
      code: coreRes.code,
      offset: coreRes.offset,
      message: coreRes.message,
    }));
  }

  let writeSafetyStatus: "proved-in-bounds" | "not-checked" = "not-checked";
  if (entryMode === "core-program") {
    const ws = verifyWriteSafety({
      isa,
      bytes: coreParsed.bytes,
      allowedHostSlots: slots,
      cpuLevel: coreRes.cpuLevel,
      strictReadSafety: strictReads,
      actualRodataBytes: strictReads
        ? rodataRes.bytes.length
        : (rodataRes.bytes.length > 0 ? rodataRes.bytes.length : XPLAT_112K_LAYOUT.rodataBytes),
    });
    if (!ws.ok) {
      return jsonOutcome(XPLAT_CLI_EXIT_REFUSED, JSON.stringify({
        ok: false,
        isa,
        entry_mode: entryMode,
        code: ws.code,
        offset: ws.offset,
        message: ws.message,
      }));
    }
    writeSafetyStatus = "proved-in-bounds";
  }

  const coreSha = sha256Prefixed(Uint8Array.from(coreParsed.bytes));
  const rodataSha = sha256Prefixed(rodataRes.bytes);
  const subjectDigest = computeVerifiedSubjectDigest({
    isa,
    cpu_level: coreRes.cpuLevel,
    entry_mode: entryMode,
    core_sha256: coreSha,
    rodata_sha256: rodataSha,
    relative_layout_id: entryMode === "leaf" ? "portable-leaf-v1" : PORTABLE_LAYOUT_112K_V1,
    allowed_host_slots: slots,
    max_stack_bytes: MAX_PORTABLE_STACK_BYTES,
    host_abi_summary_digest: computeHostAbiSummaryDigest(),
    verifier_version: XPLAT_VERIFIER_VERSION,
  });

  const loadSafetyStatus = writeSafetyStatus === "proved-in-bounds" && strictReads ? "strict-all-reads" : "unchecked";
  const memorySpatialScope =
    writeSafetyStatus === "proved-in-bounds"
      ? (strictReads ? "reads-and-stores" : "stores-only")
      : "none";

  if (wantsCompact(p.parsed)) {
    return jsonOutcome(XPLAT_CLI_EXIT_OK, JSON.stringify({
      ok: true,
      isa,
      cpu_level: coreRes.cpuLevel,
      entry_mode: entryMode,
      core_bytes: coreParsed.bytes.length,
      write_safety: writeSafetyStatus,
      load_safety: loadSafetyStatus,
      memory_spatial: memorySpatialScope,
      core_sha256: coreSha,
      verified_subject_digest: subjectDigest,
    }));
  }

  return jsonOutcome(XPLAT_CLI_EXIT_OK, JSON.stringify({
    ok: true,
    isa,
    cpu_level: coreRes.cpuLevel,
    entry_mode: entryMode,
    core_bytes: coreParsed.bytes.length,
    rodata_bytes: rodataRes.bytes.length,
    insn_count: coreRes.insnCount,
    max_stack_bytes: coreRes.maxStackBytes,
    called_host_slots: coreRes.calledHostSlots,
    write_safety: writeSafetyStatus,
    load_safety: loadSafetyStatus,
    memory_spatial: memorySpatialScope,
    core_sha256: coreSha,
    rodata_sha256: rodataSha,
    verified_subject_digest: subjectDigest,
  }));
}

function writeAtomicFile(destPath: string, bytes: Uint8Array, executable: boolean): void {
  const abs = resolve(destPath);
  const dir = dirname(abs);
  mkdirSync(dir, { recursive: true });
  const tmpPath = join(
    dir,
    `.zero-xplat-${String(process.pid)}-${String(Date.now())}-${Math.random().toString(16).slice(2, 10)}.tmp`,
  );
  writeFileSync(tmpPath, bytes);
  if (executable && process.platform !== "win32") {
    chmodSync(tmpPath, 0o755);
  }
  renameSync(tmpPath, abs);
}

type PackedImageResult =
  | {
      readonly ok: true;
      readonly image: Uint8Array;
      readonly receipt: PortableReceipt;
      readonly coreSha256: string;
      readonly rodataSha256: string;
    }
  | { readonly ok: false; readonly code: string; readonly message: string };

function packForNativeTarget(
  target: NativeXplatTargetId,
  coreBytes: readonly number[],
  rodataBytes: Uint8Array,
  slots: readonly string[],
): PackedImageResult {
  const coreSha = sha256Prefixed(Uint8Array.from(coreBytes));
  const rodataSha = sha256Prefixed(rodataBytes);
  const rodataArr = Array.from(rodataBytes);
  if (target === "linux-x86_64") {
    const res = packLinuxPortableElf({
      coreBytes,
      rodataBytes: rodataArr,
      allowedHostSlots: slots,
    });
    if (!res.ok) return { ok: false, code: res.code, message: res.message };
    return {
      ok: true,
      image: res.image,
      receipt: res.receipt,
      coreSha256: coreSha,
      rodataSha256: rodataSha,
    };
  }
  if (target === "darwin-aarch64") {
    const res = packDarwinArm64PortableMachO({
      coreBytes,
      rodataBytes: rodataArr,
      allowedHostSlots: slots,
    });
    if (!res.ok) return { ok: false, code: res.code, message: res.message };
    return {
      ok: true,
      image: res.image,
      receipt: res.receipt,
      coreSha256: coreSha,
      rodataSha256: rodataSha,
    };
  }
  if (target === "win32-x86_64") {
    const res = packWin32X64PortablePe({
      coreBytes,
      rodataBytes,
      allowedHostSlots: slots,
    });
    if (!res.ok) return { ok: false, code: res.code, message: res.message };
    return {
      ok: true,
      image: res.image,
      receipt: res.receipt,
      coreSha256: coreSha,
      rodataSha256: rodataSha,
    };
  }
  if (target === "win32-aarch64") {
    const res = packWin32Arm64PortablePe({
      coreBytes,
      rodataBytes,
      allowedHostSlots: slots,
    });
    if (!res.ok) return { ok: false, code: res.code, message: res.message };
    return {
      ok: true,
      image: res.image,
      receipt: res.receipt,
      coreSha256: coreSha,
      rodataSha256: rodataSha,
    };
  }
  return {
    ok: false,
    code: "target-pack-not-supported",
    message: `packing target '${target}' is not supported by xplat-pack`,
  };
}

/** `xplat-pack`: packs an OS-free core into an ELF64 PIE, Mach-O 64 PIE, or PE32+ executable. */
export function runXplatPackCommand(args: readonly string[]): XplatCliOutcome {
  if (hasHelpFlag(args)) {
    return helpOutcome(
      "Usage: zero xplat-pack --target <id> --file <core.hex> --out <path> [--slots <csv>] [--rodata <file>|--rodata-hex <hex>] [--receipt <path>] [--compact]",
      [
        "--target <id>             linux-x86_64 | darwin-aarch64 | win32-x86_64 | win32-aarch64",
        "--file <core.hex>         OS-free portable hex core file",
        "--out <path>              Output executable path (written atomically)",
        "--slots <csv>             Comma-separated allowed host slot names",
        "--rodata <file>           Optional raw binary rodata file (mapped at core_base + 0x14000, <= 16 KiB)",
        "--rodata-hex <hex>        Optional inline hex rodata bytes",
        "--receipt <path>          Optional output path for portable JSON receipt",
        "--compact / --no-compact  Toggle compact JSON",
        "--help, -h                Show this help",
      ],
    );
  }
  const allowed = new Set([
    "--target",
    "--file",
    "--out",
    "--slots",
    "--rodata",
    "--rodata-hex",
    "--receipt",
    "--compact",
    "--no-compact",
    "--json",
  ]);
  const p = parseXplatArgs(args, allowed);
  if (!p.ok) return usageErr(p.error);
  const targetRaw = lastFlag(p.parsed, "--target");
  const filePath = lastFlag(p.parsed, "--file");
  const outPath = lastFlag(p.parsed, "--out");
  if (targetRaw === null || filePath === null || outPath === null) {
    return usageErr("xplat-pack requires --target <id>, --file <core.hex>, and --out <path>");
  }
  if (!isNativeXplatTarget(targetRaw)) {
    return usageErr(`unknown native xplat target '${targetRaw}'`);
  }
  const targetDesc = targetById(targetRaw);
  if (targetDesc === null) return usageErr(`unknown native xplat target '${targetRaw}'`);
  const slots = parseSlotsList(lastFlag(p.parsed, "--slots"));
  const coreParsed = parseCoreFile(filePath, targetDesc.isa);
  if (!coreParsed.ok) {
    return jsonOutcome(XPLAT_CLI_EXIT_REFUSED, JSON.stringify({
      ok: false,
      code: coreParsed.code,
      message: coreParsed.message,
    }));
  }
  const rodataRes = loadRodataBytes(p.parsed);
  if (!rodataRes.ok) {
    if (rodataRes.code === "usage") return usageErr(rodataRes.message);
    return jsonOutcome(XPLAT_CLI_EXIT_REFUSED, JSON.stringify({
      ok: false,
      code: rodataRes.code,
      message: rodataRes.message,
    }));
  }

  const packed = packForNativeTarget(targetRaw, coreParsed.bytes, rodataRes.bytes, slots);
  if (!packed.ok) {
    return jsonOutcome(XPLAT_CLI_EXIT_REFUSED, JSON.stringify({
      ok: false,
      target: targetRaw,
      code: packed.code,
      message: packed.message,
    }));
  }

  writeAtomicFile(outPath, packed.image, true);
  const receiptPath = lastFlag(p.parsed, "--receipt");
  if (receiptPath !== null) {
    writeAtomicFile(
      receiptPath,
      new Uint8Array(Buffer.from(JSON.stringify(packed.receipt, null, 2) + "\n", "utf8")),
      false,
    );
  }
  const imageSha = sha256Prefixed(packed.image);

  if (wantsCompact(p.parsed)) {
    return jsonOutcome(XPLAT_CLI_EXIT_OK, JSON.stringify({
      ok: true,
      target: targetRaw,
      isa: targetDesc.isa,
      out: outPath,
      bytes: packed.image.length,
      core_sha256: packed.coreSha256,
      rodata_sha256: packed.rodataSha256,
      image_sha256: imageSha,
      verified_subject_digest: packed.receipt.verified_subject_digest,
    }));
  }

  return jsonOutcome(XPLAT_CLI_EXIT_OK, JSON.stringify({
    ok: true,
    target: targetRaw,
    isa: targetDesc.isa,
    format: targetDesc.container,
    out: outPath,
    bytes: packed.image.length,
    core_bytes: coreParsed.bytes.length,
    rodata_bytes: rodataRes.bytes.length,
    core_sha256: packed.coreSha256,
    rodata_sha256: packed.rodataSha256,
    image_sha256: imageSha,
    verified_subject_digest: packed.receipt.verified_subject_digest,
    receipt: packed.receipt,
  }));
}

/** `xplat-verify-image`: exact byte-for-byte re-derivation verification for a packed container. */
export function runXplatVerifyImageCommand(args: readonly string[]): XplatCliOutcome {
  if (hasHelpFlag(args)) {
    return helpOutcome(
      "Usage: zero xplat-verify-image --target <id> --file <core.hex> --image <path> [--slots <csv>] [--rodata <file>|--rodata-hex <hex>] [--compact]",
      [
        "--target <id>             linux-x86_64 | darwin-aarch64 | win32-x86_64 | win32-aarch64",
        "--file <core.hex>         OS-free portable hex core file",
        "--image <path>            Packed binary to verify by exact byte-for-byte re-derivation",
        "--slots <csv>             Comma-separated allowed host slot names",
        "--rodata <file>           Optional raw binary rodata file",
        "--rodata-hex <hex>        Optional inline hex rodata bytes",
        "--compact / --no-compact  Toggle compact JSON",
        "--help, -h                Show this help",
      ],
    );
  }
  const allowed = new Set([
    "--target",
    "--file",
    "--image",
    "--slots",
    "--rodata",
    "--rodata-hex",
    "--compact",
    "--no-compact",
    "--json",
  ]);
  const p = parseXplatArgs(args, allowed);
  if (!p.ok) return usageErr(p.error);
  const targetRaw = lastFlag(p.parsed, "--target");
  const filePath = lastFlag(p.parsed, "--file");
  const imagePath = lastFlag(p.parsed, "--image");
  if (targetRaw === null || filePath === null || imagePath === null) {
    return usageErr("xplat-verify-image requires --target <id>, --file <core.hex>, and --image <path>");
  }
  if (!isNativeXplatTarget(targetRaw)) {
    return usageErr(`unknown native xplat target '${targetRaw}'`);
  }
  if (!existsSync(imagePath)) {
    return jsonOutcome(XPLAT_CLI_EXIT_REFUSED, JSON.stringify({
      ok: false,
      code: "file-not-found",
      message: `image file not found: ${imagePath}`,
    }));
  }
  const targetDesc = targetById(targetRaw);
  if (targetDesc === null) return usageErr(`unknown native xplat target '${targetRaw}'`);
  const slots = parseSlotsList(lastFlag(p.parsed, "--slots"));
  const coreParsed = parseCoreFile(filePath, targetDesc.isa);
  if (!coreParsed.ok) {
    return jsonOutcome(XPLAT_CLI_EXIT_REFUSED, JSON.stringify({
      ok: false,
      code: coreParsed.code,
      message: coreParsed.message,
    }));
  }
  const rodataRes = loadRodataBytes(p.parsed);
  if (!rodataRes.ok) {
    if (rodataRes.code === "usage") return usageErr(rodataRes.message);
    return jsonOutcome(XPLAT_CLI_EXIT_REFUSED, JSON.stringify({
      ok: false,
      code: rodataRes.code,
      message: rodataRes.message,
    }));
  }

  const imageBytes = new Uint8Array(readFileSync(imagePath));
  const rodataArr = Array.from(rodataRes.bytes);
  let ok = false;
  let code = "";
  let message = "";
  let mismatchOffset: number | null = null;

  if (targetRaw === "linux-x86_64") {
    const r = verifyLinuxPortableElf(imageBytes, {
      coreBytes: coreParsed.bytes,
      rodataBytes: rodataArr,
      allowedHostSlots: slots,
    });
    ok = r.ok;
    if (!r.ok) {
      code = r.code;
      message = r.message;
      mismatchOffset = r.offset;
    }
  } else if (targetRaw === "darwin-aarch64") {
    const r = verifyDarwinArm64MachORederivation(imageBytes, {
      coreBytes: coreParsed.bytes,
      rodataBytes: rodataArr,
      allowedHostSlots: slots,
    });
    ok = r.ok;
    if (!r.ok) {
      code = r.code;
      message = r.message;
      mismatchOffset = r.mismatchOffset ?? null;
    }
  } else if (targetRaw === "win32-x86_64") {
    const r = verifyWin32X64PeRederivation(imageBytes, coreParsed.bytes, slots, rodataRes.bytes);
    ok = r.ok;
    if (!r.ok) {
      code = r.code;
      message = r.message;
      mismatchOffset = r.offset;
    }
  } else if (targetRaw === "win32-aarch64") {
    const r = verifyWin32Arm64PeRederivation(imageBytes, coreParsed.bytes, slots, rodataRes.bytes);
    ok = r.ok;
    if (!r.ok) {
      code = r.code;
      message = r.message;
      mismatchOffset = r.offset;
    }
  } else {
    return jsonOutcome(XPLAT_CLI_EXIT_REFUSED, JSON.stringify({
      ok: false,
      target: targetRaw,
      code: "target-rederivation-not-supported",
      message: `re-derivation for target '${targetRaw}' is not supported`,
    }));
  }

  if (!ok) {
    return jsonOutcome(XPLAT_CLI_EXIT_REFUSED, JSON.stringify({
      ok: false,
      target: targetRaw,
      code,
      mismatch_offset: mismatchOffset,
      message,
    }));
  }
  return jsonOutcome(XPLAT_CLI_EXIT_OK, JSON.stringify({
    ok: true,
    target: targetRaw,
    bytes: imageBytes.length,
    image_sha256: sha256Prefixed(imageBytes),
    core_sha256: sha256Prefixed(Uint8Array.from(coreParsed.bytes)),
  }));
}

type SinglePortableRun = {
  readonly ok: boolean;
  readonly target: string;
  readonly mode: "native" | "emu";
  readonly outcome: string;
  readonly exit: number | null;
  readonly stdout: string;
  readonly stdout_hex?: string;
  readonly stderr: string;
  readonly stdout_truncated?: boolean;
  readonly stderr_truncated?: boolean;
  readonly core_sha256: string;
  readonly verified_subject_digest: string | null;
  readonly code?: string;
  readonly message?: string;
};

const LINUX_CLI_MODULE_URL: string = import.meta.url;

function isRegularLinuxHelper(path: string): boolean {
  try {
    const st = lstatSync(path);
    return st.isFile() && !st.isSymbolicLink();
  } catch {
    return false;
  }
}

function isNodeHostBinary(execPath: string): boolean {
  const name = basename(execPath).toLowerCase();
  return name === "node" || name === "node.exe" || name === "nodejs";
}

/**
 * Resolves the Linux `guest-exec` sandbox helper strictly from `zero`'s own installation
 * directory (beside a compiled `zero` binary or `<packageRoot>/dist/guest-exec`), never from
 * `process.cwd()` or any workspace path.
 */
export function resolveLinuxGuestExecHelper(
  execPath: string = process.execPath,
  moduleUrl: string = LINUX_CLI_MODULE_URL,
): string | null {
  const candidates: string[] = [];
  if (execPath.length > 0 && !isNodeHostBinary(execPath)) {
    const execDir = resolve(dirname(execPath));
    candidates.push(join(execDir, "guest-exec"));
  }
  try {
    const filePath = fileURLToPath(moduleUrl);
    const pkgRoot = resolve(dirname(filePath), "..", "..");
    candidates.push(join(pkgRoot, "dist", "guest-exec"));
  } catch {
    // ignore invalid URL
  }
  for (let i = 0; i < candidates.length; i++) {
    const c = candidates[i]!;
    if (isRegularLinuxHelper(c)) return c;
  }
  return null;
}

type RawLinuxGuestExecJson = {
  ok?: boolean;
  outcome?: string;
  exit?: number;
  signalName?: string | null;
  stdout?: string;
  stderr?: string;
  stdoutTruncated?: boolean;
  stderrTruncated?: boolean;
  isolation?: {
    seccomp?: boolean;
    namespaces?: boolean;
    root?: boolean;
  };
  error?: string;
};

function executePortableCoreOnce(opts: {
  readonly target: NativeXplatTargetId;
  readonly mode: "auto" | "native" | "emu";
  readonly coreBytes: readonly number[];
  readonly rodataBytes: Uint8Array;
  readonly slots: readonly string[];
  readonly argv: readonly string[];
  readonly stdin: Uint8Array;
  readonly timeoutMs: number;
  readonly unverified: boolean;
  readonly seatbelt: boolean;
}): SinglePortableRun {
  const targetDesc = targetById(opts.target);
  const coreSha = sha256Prefixed(Uint8Array.from(opts.coreBytes));
  if (targetDesc === null) {
    return {
      ok: false,
      target: opts.target,
      mode: "native",
      outcome: "refused",
      exit: null,
      stdout: "",
      stderr: "",
      core_sha256: coreSha,
      verified_subject_digest: null,
      code: "unknown-target",
      message: `unknown target '${opts.target}'`,
    };
  }
  const rodataArr = Array.from(opts.rodataBytes);
  const hostOs = detectHostOs();
  const hostIsa = detectHostIsa();

  // R2 boundary: macOS and Windows ALWAYS refuse native unverified execution.
  if (opts.unverified && opts.mode !== "emu") {
    if (targetDesc.os === "darwin" || targetDesc.os === "win32" || hostOs === "darwin" || hostOs === "win32") {
      return {
        ok: false,
        target: opts.target,
        mode: "native",
        outcome: "refused",
        exit: null,
        stdout: "",
        stderr: "",
        core_sha256: coreSha,
        verified_subject_digest: null,
        code: "unverified-native-forbidden",
        message: `unverified native execution is forbidden on ${targetDesc.os} (R2); re-run with --mode emu for aarch64 emulation or remove --unverified`,
      };
    }
  }

  const resolvedMode: "native" | "emu" =
    opts.mode === "emu"
      ? "emu"
      : opts.mode === "native"
        ? "native"
        : hostOs === targetDesc.os && hostIsa === targetDesc.isa
          ? "native"
          : targetDesc.isa === "aarch64"
            ? "emu"
            : "native";

  if (resolvedMode === "emu") {
    if (targetDesc.isa !== "aarch64") {
      return {
        ok: false,
        target: opts.target,
        mode: "emu",
        outcome: "refused",
        exit: null,
        stdout: "",
        stderr: "",
        core_sha256: coreSha,
        verified_subject_digest: null,
        code: "emu-isa-unsupported",
        message: `virtual host emulator supports aarch64 cores; cannot emulate '${targetDesc.isa}'`,
      };
    }
    const emu = runArm64PortableEmulated({
      coreBytes: opts.coreBytes,
      rodataBytes: rodataArr,
      allowedHostSlots: opts.slots,
      argv: ["prog", ...opts.argv],
      stdin: opts.stdin,
      allowUnverified: opts.unverified,
    });
    if (!emu.ok) {
      return {
        ok: false,
        target: opts.target,
        mode: "emu",
        outcome: "refused",
        exit: null,
        stdout: "",
        stderr: "",
        core_sha256: coreSha,
        verified_subject_digest: null,
        code: emu.code,
        message: emu.message,
      };
    }
    const emuStdoutBuf = Buffer.from(emu.stdout);
    return {
      ok: true,
      target: opts.target,
      mode: "emu",
      outcome: emu.outcome,
      exit: emu.exitCode,
      stdout: emuStdoutBuf.toString("utf8"),
      stdout_hex: emuStdoutBuf.toString("hex"),
      stderr: Buffer.from(emu.stderr).toString("utf8"),
      core_sha256: coreSha,
      verified_subject_digest: null,
    };
  }

  // Native execution path: check host matrix!
  if (hostOs === null || hostIsa === null) {
    return {
      ok: false,
      target: opts.target,
      mode: "native",
      outcome: "refused",
      exit: null,
      stdout: "",
      stderr: "",
      core_sha256: coreSha,
      verified_subject_digest: null,
      code: "unsupported-host",
      message: `unsupported host platform ${process.platform}/${process.arch}`,
    };
  }
  const cap = hostExecutionCapability(hostOs, hostIsa, targetDesc.isa);
  if (cap.mode !== "native" || hostOs !== targetDesc.os || hostIsa !== targetDesc.isa) {
    return {
      ok: false,
      target: opts.target,
      mode: "native",
      outcome: "refused",
      exit: null,
      stdout: "",
      stderr: "",
      core_sha256: coreSha,
      verified_subject_digest: null,
      code: "host-target-mismatch",
      message: `cannot run '${opts.target}' natively on host ${hostOs}/${hostIsa}`,
    };
  }

  if (opts.target === "darwin-aarch64") {
    const r = runDarwinPortableNative({
      coreBytes: opts.coreBytes,
      rodataBytes: rodataArr,
      allowedHostSlots: opts.slots,
      argv: opts.argv,
      stdin: opts.stdin,
      timeoutMs: opts.timeoutMs,
      sandbox: opts.seatbelt,
      unverified: opts.unverified,
    });
    return {
      ok: r.ok,
      target: opts.target,
      mode: "native",
      outcome: r.outcome,
      exit: r.exit,
      stdout: r.stdout,
      stderr: r.stderr,
      stdout_truncated: r.stdoutTruncated,
      stderr_truncated: r.stderrTruncated,
      core_sha256: coreSha,
      verified_subject_digest: r.receipt ? r.receipt.verified_subject_digest : null,
      ...(r.ok ? {} : { code: r.outcome, message: r.error ?? r.outcome }),
    };
  }

  if (opts.target === "win32-x86_64" || opts.target === "win32-aarch64") {
    const fn = opts.target === "win32-x86_64" ? runWin32PortableNative : runWin32Arm64PortableNative;
    const r = fn({
      coreBytes: opts.coreBytes,
      rodataBytes: opts.rodataBytes,
      allowedHostSlots: opts.slots,
      args: opts.argv,
      stdin: opts.stdin,
      timeoutMs: opts.timeoutMs,
      unverified: opts.unverified,
    });
    return {
      ok: r.ok,
      target: opts.target,
      mode: "native",
      outcome: r.outcome,
      exit: r.exit,
      stdout: r.stdout,
      stderr: r.stderr,
      stdout_truncated: r.stdoutTruncated,
      stderr_truncated: r.stderrTruncated,
      core_sha256: coreSha,
      verified_subject_digest: r.receipt ? r.receipt.verified_subject_digest : null,
      ...(r.ok ? {} : { code: r.code ?? r.outcome, message: r.error ?? r.outcome }),
    };
  }

  if (opts.target === "linux-x86_64") {
    const helper = resolveLinuxGuestExecHelper();
    if (helper === null) {
      return {
        ok: false,
        target: opts.target,
        mode: "native",
        outcome: "refused",
        exit: null,
        stdout: "",
        stderr: "",
        core_sha256: coreSha,
        verified_subject_digest: null,
        code: "guest-exec-missing",
        message: "guest-exec sandbox helper not found in zero install directory (build dist/guest-exec before native Linux xplat execution)",
      };
    }
    const policy = resolveXplatCapabilityPolicy({
      target: opts.target,
      allowedHostSlots: opts.slots,
    });
    if (!policy.ok || policy.linuxSyscalls === undefined) {
      return {
        ok: false,
        target: opts.target,
        mode: "native",
        outcome: "refused",
        exit: null,
        stdout: "",
        stderr: "",
        core_sha256: coreSha,
        verified_subject_digest: null,
        code: policy.ok ? "syscall-policy-missing" : policy.code,
        message: policy.ok ? "failed to resolve Linux xplat syscall allowlist" : policy.message,
      };
    }
    const linuxAllowNames = policy.linuxSyscalls;
    const packed = packLinuxPortableElf({
      coreBytes: opts.coreBytes,
      rodataBytes: rodataArr,
      allowedHostSlots: opts.slots,
    });
    if (!packed.ok) {
      return {
        ok: false,
        target: opts.target,
        mode: "native",
        outcome: "refused",
        exit: null,
        stdout: "",
        stderr: "",
        core_sha256: coreSha,
        verified_subject_digest: null,
        code: packed.code,
        message: packed.message,
      };
    }
    const dir = mkdtempSync(join(tmpdir(), "zl-xplat-run-"));
    try {
      const binPath = join(dir, "prog");
      const stdinPath = join(dir, "stdin.bin");
      writeAtomicFile(binPath, packed.image, true);
      writeFileSync(stdinPath, opts.stdin);
      const geArgs: string[] = [
        "--elf",
        binPath,
        "--elf-mode",
        "static-pie",
        "--stdin",
        stdinPath,
        "--timeout-ms",
        String(opts.timeoutMs),
        "--cpu-ms",
        String(Math.max(1000, opts.timeoutMs)),
        "--rss-bytes",
        String(64 * 1024 * 1024),
        "--stdout-cap",
        String(262144),
        "--stderr-cap",
        String(65536),
        "--max-code",
        String(1024 * 1024),
        "--max-input",
        String(Math.max(4096, opts.stdin.length)),
        "--stack-bytes",
        String(256 * 1024),
        "--allow-syscalls",
        linuxAllowNames.join(","),
        "--require-namespaces",
      ];
      for (let ai = 0; ai < opts.argv.length; ai++) {
        geArgs.push("--argv", opts.argv[ai]!);
      }
      const child = spawnSync(helper, geArgs, {
        encoding: "utf8",
        env: {},
        cwd: dir,
        timeout: opts.timeoutMs + 5000,
      });
      if (child.error !== undefined) {
        const isTimeout = child.error.message.includes("ETIMEDOUT");
        return {
          ok: false,
          target: opts.target,
          mode: "native",
          outcome: isTimeout ? "timeout" : "error",
          exit: null,
          stdout: "",
          stdout_hex: "",
          stderr: "",
          core_sha256: coreSha,
          verified_subject_digest: packed.receipt.verified_subject_digest,
          code: isTimeout ? "timeout" : "exec-error",
          message: child.error.message,
        };
      }
      const rawStdout = typeof child.stdout === "string" ? child.stdout.trim() : "";
      let parsed: RawLinuxGuestExecJson | null = null;
      try {
        if (rawStdout.length > 0) parsed = JSON.parse(rawStdout) as RawLinuxGuestExecJson;
      } catch {
        parsed = null;
      }
      if (parsed === null) {
        return {
          ok: false,
          target: opts.target,
          mode: "native",
          outcome: "error",
          exit: null,
          stdout: "",
          stdout_hex: "",
          stderr: typeof child.stderr === "string" ? child.stderr : "",
          core_sha256: coreSha,
          verified_subject_digest: packed.receipt.verified_subject_digest,
          code: "guest-exec-protocol-error",
          message: "guest-exec did not return valid JSON",
        };
      }
      const outHex = typeof parsed.stdout === "string" ? parsed.stdout : "";
      const errHex = typeof parsed.stderr === "string" ? parsed.stderr : "";
      const outBuf = outHex.length > 0 ? Buffer.from(outHex, "hex") : Buffer.alloc(0);
      const errBuf = errHex.length > 0 ? Buffer.from(errHex, "hex") : Buffer.alloc(0);
      const stdoutTruncated = parsed.stdoutTruncated === true;
      const stderrTruncated = parsed.stderrTruncated === true;
      const outcome = typeof parsed.outcome === "string" ? parsed.outcome : "error";
      const isolated =
        parsed.isolation !== undefined &&
        parsed.isolation.seccomp === true &&
        parsed.isolation.namespaces === true;
      if (outcome === "exited" && !isolated) {
        return {
          ok: false,
          target: opts.target,
          mode: "native",
          outcome: "refused",
          exit: null,
          stdout: "",
          stdout_hex: "",
          stderr: "",
          core_sha256: coreSha,
          verified_subject_digest: packed.receipt.verified_subject_digest,
          code: "guest-exec-unisolated",
          message: "guest-exec did not confirm both seccomp and namespace isolation",
        };
      }
      // A helper that refuses a syscall the packed contract allows did not run the program:
      // report it as a fail-closed refusal with the helper's own code rather than as an error.
      const helperError = typeof parsed.error === "string" ? parsed.error : undefined;
      const refusedByHelper =
        helperError === "unknown-syscall" ||
        helperError === "seccomp" ||
        helperError === "output-dir-required" ||
        helperError === "net-grant-required" ||
        helperError === "net-requires-namespaces";
      const reportedOutcome = refusedByHelper ? "refused" : outcome;
      const okFlag = parsed.ok === true && reportedOutcome === "exited" && isolated;
      return {
        ok: okFlag,
        target: opts.target,
        mode: "native",
        outcome: reportedOutcome,
        exit: typeof parsed.exit === "number" ? parsed.exit : null,
        stdout: outBuf.toString("utf8"),
        stdout_hex: outBuf.toString("hex"),
        stderr: errBuf.toString("utf8"),
        stdout_truncated: stdoutTruncated,
        stderr_truncated: stderrTruncated,
        core_sha256: coreSha,
        verified_subject_digest: packed.receipt.verified_subject_digest,
        code: refusedByHelper
          ? (helperError as string)
          : (typeof parsed.signalName === "string" ? parsed.signalName : undefined),
        message: helperError,
      };
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  }

  return {
    ok: false,
    target: opts.target,
    mode: "native",
    outcome: "refused",
    exit: null,
    stdout: "",
    stderr: "",
    core_sha256: coreSha,
    verified_subject_digest: null,
    code: "target-run-not-supported",
    message: `native run for target '${opts.target}' is not supported`,
  };
}

/** `xplat-run`: runs a verified portable `.hex` core natively or in the virtual host emulator. */
export function runXplatRunCommand(args: readonly string[]): XplatCliOutcome {
  if (hasHelpFlag(args)) {
    return helpOutcome(
      "Usage: zero xplat-run --target <id> --file <core.hex> [--mode auto|native|emu] [--slots <csv>] [--rodata <file>|--rodata-hex <hex>] [--stdin <str>|--stdin-hex <hex>] [--arg <val>...] [--timeout-ms <ms>]",
      [
        "--target <id>             linux-x86_64 | darwin-aarch64 | win32-x86_64 | win32-aarch64",
        "--file <core.hex>         OS-free portable hex core file",
        "--mode auto|native|emu    Execution mode (emu supports aarch64 virtual host)",
        "--slots <csv>             Comma-separated allowed host slot names",
        "--rodata <file>           Optional raw binary rodata file",
        "--rodata-hex <hex>        Optional inline hex rodata bytes",
        "--stdin <str>             Optional UTF-8 stdin text",
        "--stdin-hex <hex>         Optional binary stdin bytes (hex)",
        "--arg <val>               Repeatable argv[1..] argument",
        "--timeout-ms <ms>         Execution timeout in milliseconds (default: 5000)",
        "--seatbelt                Enable macOS Seatbelt profile (darwin-aarch64)",
        "--unverified              Allow unverified execution in --mode emu only (refused natively on macOS/Windows)",
        "--compact / --no-compact  Toggle compact JSON",
        "--help, -h                Show this help",
      ],
    );
  }
  const allowed = new Set([
    "--file",
    "--target",
    "--mode",
    "--slots",
    "--rodata",
    "--rodata-hex",
    "--stdin",
    "--stdin-hex",
    "--arg",
    "--timeout-ms",
    "--unverified",
    "--seatbelt",
    "--compact",
    "--no-compact",
    "--json",
  ]);
  const p = parseXplatArgs(args, allowed);
  if (!p.ok) return usageErr(p.error);
  const filePath = lastFlag(p.parsed, "--file");
  if (filePath === null) return usageErr("xplat-run requires --file <core.hex>");

  const targetRaw = lastFlag(p.parsed, "--target") ?? defaultHostTarget();
  if (targetRaw === null || !isNativeXplatTarget(targetRaw)) {
    return usageErr(`invalid or unknown --target '${String(targetRaw)}'`);
  }
  const modeRaw = lastFlag(p.parsed, "--mode") ?? "auto";
  if (modeRaw !== "auto" && modeRaw !== "native" && modeRaw !== "emu") {
    return usageErr("--mode must be 'auto', 'native', or 'emu'");
  }
  const timeoutRaw = lastFlag(p.parsed, "--timeout-ms");
  const timeoutMs = timeoutRaw !== null ? Number(timeoutRaw) : 5000;
  if (!Number.isFinite(timeoutMs) || timeoutMs <= 0) {
    return usageErr("--timeout-ms must be a positive number");
  }

  const targetDesc = targetById(targetRaw);
  if (targetDesc === null) return usageErr(`unknown native xplat target '${targetRaw}'`);
  const slots = parseSlotsList(lastFlag(p.parsed, "--slots"));
  const coreParsed = parseCoreFile(filePath, targetDesc.isa);
  if (!coreParsed.ok) {
    return jsonOutcome(XPLAT_CLI_EXIT_REFUSED, JSON.stringify({
      ok: false,
      code: coreParsed.code,
      message: coreParsed.message,
    }));
  }
  const rodataRes = loadRodataBytes(p.parsed);
  if (!rodataRes.ok) {
    if (rodataRes.code === "usage") return usageErr(rodataRes.message);
    return jsonOutcome(XPLAT_CLI_EXIT_REFUSED, JSON.stringify({
      ok: false,
      code: rodataRes.code,
      message: rodataRes.message,
    }));
  }
  const stdinRes = parseStdinBytes(lastFlag(p.parsed, "--stdin"), lastFlag(p.parsed, "--stdin-hex"));
  if (!stdinRes.ok) return usageErr(stdinRes.message);

  const res = executePortableCoreOnce({
    target: targetRaw,
    mode: modeRaw,
    coreBytes: coreParsed.bytes,
    rodataBytes: rodataRes.bytes,
    slots,
    argv: allFlags(p.parsed, "--arg"),
    stdin: stdinRes.bytes,
    timeoutMs,
    unverified: p.parsed.booleans.has("--unverified"),
    seatbelt: p.parsed.booleans.has("--seatbelt"),
  });

  return jsonOutcome(res.ok ? XPLAT_CLI_EXIT_OK : XPLAT_CLI_EXIT_REFUSED, JSON.stringify(res));
}

type PortableTestCase = {
  readonly name: string;
  readonly argv?: readonly string[];
  readonly stdin?: string;
  readonly stdin_hex?: string;
  readonly stdout?: string;
  readonly exit?: number;
};

type PortableTestCaseVerdict = {
  readonly name: string;
  readonly ok: boolean;
  readonly outcome: string;
  readonly exit: number | null;
  readonly expected_exit: number | null;
  readonly stdout_match: boolean;
  readonly message: string | null;
};

/** `xplat-test`: executes a `tests/public.json`-style case suite against a portable `.hex` core. */
export function runXplatTestCommand(args: readonly string[]): XplatCliOutcome {
  if (hasHelpFlag(args)) {
    return helpOutcome(
      "Usage: zero xplat-test --target <id> --file <core.hex> --cases <cases.json> [--mode auto|native|emu] [--slots <csv>] [--rodata <file>|--rodata-hex <hex>] [--timeout-ms <ms>]",
      [
        "--target <id>             linux-x86_64 | darwin-aarch64 | win32-x86_64 | win32-aarch64",
        "--file <core.hex>         OS-free portable hex core file",
        "--cases <cases.json>      JSON file with { \"cases\": [{ name, argv?, stdin?|stdin_hex?, stdout?, exit? }] }",
        "--mode auto|native|emu    Execution mode (emu supports aarch64 virtual host)",
        "--slots <csv>             Comma-separated allowed host slot names",
        "--rodata <file>           Optional raw binary rodata file",
        "--rodata-hex <hex>        Optional inline hex rodata bytes",
        "--timeout-ms <ms>         Per-case timeout in milliseconds (default: 5000)",
        "--seatbelt                Enable macOS Seatbelt profile (darwin-aarch64)",
        "--compact / --no-compact  Toggle compact JSON",
        "--help, -h                Show this help",
      ],
    );
  }
  const allowed = new Set([
    "--file",
    "--cases",
    "--target",
    "--mode",
    "--slots",
    "--rodata",
    "--rodata-hex",
    "--timeout-ms",
    "--seatbelt",
    "--compact",
    "--no-compact",
    "--json",
  ]);
  const p = parseXplatArgs(args, allowed);
  if (!p.ok) return usageErr(p.error);
  const filePath = lastFlag(p.parsed, "--file");
  const casesPath = lastFlag(p.parsed, "--cases");
  if (filePath === null || casesPath === null) {
    return usageErr("xplat-test requires --file <core.hex> and --cases <cases.json>");
  }
  const targetRaw = lastFlag(p.parsed, "--target") ?? defaultHostTarget();
  if (targetRaw === null || !isNativeXplatTarget(targetRaw)) {
    return usageErr(`invalid or unknown --target '${String(targetRaw)}'`);
  }
  const modeRaw = lastFlag(p.parsed, "--mode") ?? "auto";
  if (modeRaw !== "auto" && modeRaw !== "native" && modeRaw !== "emu") {
    return usageErr("--mode must be 'auto', 'native', or 'emu'");
  }
  const timeoutRaw = lastFlag(p.parsed, "--timeout-ms");
  const timeoutMs = timeoutRaw !== null ? Number(timeoutRaw) : 5000;
  if (!Number.isFinite(timeoutMs) || timeoutMs <= 0) {
    return usageErr("--timeout-ms must be a positive number");
  }
  if (!existsSync(casesPath)) {
    return jsonOutcome(XPLAT_CLI_EXIT_REFUSED, JSON.stringify({
      ok: false,
      code: "file-not-found",
      message: `cases file not found: ${casesPath}`,
    }));
  }

  let parsedCases: PortableTestCase[] = [];
  try {
    type RawCaseItem = {
      name?: string;
      argv?: string[];
      stdin?: string;
      stdin_hex?: string;
      stdout?: string;
      exit?: number;
    };
    type RawCasesFile = { cases?: RawCaseItem[] };
    const raw = JSON.parse(readFileSync(casesPath, "utf8")) as RawCasesFile;
    const arr: RawCaseItem[] = Array.isArray(raw.cases) ? raw.cases : [];
    if (arr.length === 0) {
      return jsonOutcome(XPLAT_CLI_EXIT_REFUSED, JSON.stringify({
        ok: false,
        code: "invalid-cases",
        message: "cases file must contain a non-empty 'cases' array",
      }));
    }
    for (let i = 0; i < arr.length; i++) {
      const item = arr[i]!;
      const name = typeof item.name === "string" ? item.name : `case_${String(i)}`;
      const argv: string[] = [];
      const rawArgv: string[] = Array.isArray(item.argv) ? item.argv : [];
      for (let j = 0; j < rawArgv.length; j++) argv.push(String(rawArgv[j]));
      parsedCases.push({
        name,
        argv,
        ...(typeof item.stdin === "string" ? { stdin: item.stdin } : {}),
        ...(typeof item.stdin_hex === "string" ? { stdin_hex: item.stdin_hex } : {}),
        ...(typeof item.stdout === "string" ? { stdout: item.stdout } : {}),
        ...(typeof item.exit === "number" ? { exit: item.exit } : {}),
      });
    }
  } catch (err) {
    return jsonOutcome(XPLAT_CLI_EXIT_REFUSED, JSON.stringify({
      ok: false,
      code: "invalid-cases",
      message: err instanceof Error ? err.message : String(err),
    }));
  }

  const targetDesc = targetById(targetRaw);
  if (targetDesc === null) return usageErr(`unknown native xplat target '${targetRaw}'`);
  const slots = parseSlotsList(lastFlag(p.parsed, "--slots"));
  const coreParsed = parseCoreFile(filePath, targetDesc.isa);
  if (!coreParsed.ok) {
    return jsonOutcome(XPLAT_CLI_EXIT_REFUSED, JSON.stringify({
      ok: false,
      code: coreParsed.code,
      message: coreParsed.message,
    }));
  }
  const rodataRes = loadRodataBytes(p.parsed);
  if (!rodataRes.ok) {
    if (rodataRes.code === "usage") return usageErr(rodataRes.message);
    return jsonOutcome(XPLAT_CLI_EXIT_REFUSED, JSON.stringify({
      ok: false,
      code: rodataRes.code,
      message: rodataRes.message,
    }));
  }

  const verdicts: PortableTestCaseVerdict[] = [];
  let passed = 0;
  let failed = 0;
  for (let i = 0; i < parsedCases.length; i++) {
    const tc = parsedCases[i]!;
    const stdinRes = parseStdinBytes(tc.stdin ?? null, tc.stdin_hex ?? null);
    if (!stdinRes.ok) {
      failed += 1;
      verdicts.push({
        name: tc.name,
        ok: false,
        outcome: "invalid-case",
        exit: null,
        expected_exit: tc.exit ?? null,
        stdout_match: false,
        message: stdinRes.message,
      });
      continue;
    }
    const runRes = executePortableCoreOnce({
      target: targetRaw,
      mode: modeRaw,
      coreBytes: coreParsed.bytes,
      rodataBytes: rodataRes.bytes,
      slots,
      argv: tc.argv ?? [],
      stdin: stdinRes.bytes,
      timeoutMs,
      unverified: false,
      seatbelt: p.parsed.booleans.has("--seatbelt"),
    });
    const expExit = tc.exit ?? 0;
    const normalOutcome = runRes.outcome === "exited" || runRes.outcome === "returned";
    const exitOk = runRes.ok && normalOutcome && runRes.exit === expExit;
    const stdoutTrunc = runRes.stdout_truncated === true;
    const stdoutOk = tc.stdout === undefined || (!stdoutTrunc && runRes.stdout === tc.stdout);
    const caseOk = exitOk && stdoutOk;
    if (caseOk) passed += 1;
    else failed += 1;
    verdicts.push({
      name: tc.name,
      ok: caseOk,
      outcome: runRes.outcome,
      exit: runRes.exit,
      expected_exit: expExit,
      stdout_match: stdoutOk,
      message: caseOk
        ? null
        : runRes.message ??
          (!exitOk
            ? `exit ${String(runRes.exit)} != expected ${String(expExit)}`
            : stdoutTrunc
              ? "stdout truncated at capture cap"
              : "stdout mismatch"),
    });
  }

  const allOk = failed === 0;
  const coreSha = sha256Prefixed(Uint8Array.from(coreParsed.bytes));
  if (wantsCompact(p.parsed)) {
    return jsonOutcome(allOk ? XPLAT_CLI_EXIT_OK : XPLAT_CLI_EXIT_REFUSED, JSON.stringify({
      ok: allOk,
      target: targetRaw,
      passed,
      failed,
      total: parsedCases.length,
      core_sha256: coreSha,
    }));
  }
  return jsonOutcome(allOk ? XPLAT_CLI_EXIT_OK : XPLAT_CLI_EXIT_REFUSED, JSON.stringify({
    ok: allOk,
    target: targetRaw,
    passed,
    failed,
    total: parsedCases.length,
    core_sha256: coreSha,
    cases: verdicts,
  }));
}

/** `xplat-qualify`: qualifies native `self_verified` catalog bundles under `verify-core`. */
export function runXplatQualifyCommand(args: readonly string[]): XplatCliOutcome {
  if (hasHelpFlag(args)) {
    return helpOutcome("Usage: zero xplat-qualify [--catalog <dir>] [--id <prefix>] [--compact]", [
      "--catalog <dir>           Catalog root directory (default: catalog)",
      "--id <prefix>             Optional bundle ID filter",
      "--compact / --no-compact  Toggle compact JSON",
      "--help, -h                Show this help",
    ]);
  }
  const allowed = new Set(["--catalog", "--id", "--compact", "--no-compact", "--json"]);
  const p = parseXplatArgs(args, allowed);
  if (!p.ok) return usageErr(p.error);
  const catalogDir = resolve(lastFlag(p.parsed, "--catalog") ?? "catalog");
  if (!existsSync(catalogDir)) {
    return jsonOutcome(XPLAT_CLI_EXIT_REFUSED, JSON.stringify({
      ok: false,
      code: "catalog-not-found",
      message: `catalog directory not found: ${catalogDir}`,
    }));
  }
  const report = qualifyCatalog(catalogDir);
  const filterId = lastFlag(p.parsed, "--id");
  if (filterId !== null) {
    const match = report.entries.find((e) => e.id === filterId || `${e.id}@${e.version}` === filterId);
    if (match === undefined) {
      return jsonOutcome(XPLAT_CLI_EXIT_REFUSED, JSON.stringify({
        ok: false,
        code: "catalog-bundle-not-found",
        message: `catalog bundle '${filterId}' not found under ${catalogDir}`,
      }));
    }
    return jsonOutcome(
      match.status === "qualified" ? XPLAT_CLI_EXIT_OK : XPLAT_CLI_EXIT_REFUSED, JSON.stringify({
        schema: report.schema,
        ok: match.status === "qualified",
        entry: match,
      },));
  }
  if (wantsCompact(p.parsed)) {
    return jsonOutcome(report.ok ? XPLAT_CLI_EXIT_OK : XPLAT_CLI_EXIT_REFUSED, JSON.stringify({
      schema: report.schema,
      ok: report.ok,
      total: report.total,
      eligible: report.eligible,
      qualified: report.qualified,
      unqualified: report.unqualified,
      ineligible: report.ineligible,
      by_isa: report.by_isa,
    }));
  }
  return jsonOutcome(report.ok ? XPLAT_CLI_EXIT_OK : XPLAT_CLI_EXIT_REFUSED, JSON.stringify(report));
}
