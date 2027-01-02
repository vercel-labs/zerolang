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
  hostShimOsForAppTarget,
  verifyPinnedHostShimGpuHeaderSha256,
  verifyPinnedHostShimSourceSha256,
} from "./shim-attestation.ts";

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
  XPLAT_LARGE_V1_LAYOUT,
  computeHostAbiSummaryDigest,
  hostSlotByIndex,
  hostSlotByName,
  resolvePortableLayout,
  slotOffset,
} from "./host-abi.ts";
import {
  APP_IMAGE_MAX_TEMPLATE_BYTES,
  patchPinnedAppImage,
  verifyPinnedAppImage,
  type AppImageFormat,
} from "./app-image.ts";
import {
  APP_PAYLOAD_MAX_RODATA_BYTES,
  APP_SUB_OP_BITS,
  packAppPayloadV1,
} from "./app-payload.ts";
import {
  APP_V1_PROFILE_ID,
  APP_V2_CAP_LIMITS,
  APP_V2_PROFILE_ID,
  HOST_APP_SUB_OP_NAMES,
  resolveAppV2Caps,
  resolveHostSlotsWithProfiles,
} from "./app-v1.ts";
import { GPU_V1_PROFILE_ID } from "./gpu-v1.ts";
import { runHeadlessAppV2 } from "./headless-app.ts";
import { resolveXplatCapabilityPolicy } from "./capability-policy.ts";
import {
  packDarwinArm64PortableMachO,
  verifyDarwinArm64MachORederivation,
} from "./pack-darwin.ts";
import {
  packDarwinX64PortableMachO,
  verifyDarwinX64MachORederivation,
} from "./pack-darwin-x64.ts";
import {
  XPLAT_VERIFIER_VERSION,
  packLinuxPortableElf,
  verifyLinuxPortableElf,
} from "./pack-linux.ts";
import {
  packLinuxArm64PortableElf,
  verifyLinuxArm64PortableElf,
} from "./pack-linux-arm64.ts";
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
import { runDarwinPortableNative, runDarwinX64PortableNative } from "./run-darwin.ts";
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
  "--bundled-template",
  "--unverified",
  "--seatbelt",
  "--strict-reads",
  "--json",
  "--ftz-daz",
  "--app-v2",
  "--gpu",
  "--allow-unverified-shaders",
  "--verify-image",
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
  if (os === "darwin" && isa === "x86_64") return "darwin-x86_64";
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
    layout_large_v1: XPLAT_LARGE_V1_LAYOUT,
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

function parseOptionalMaxStackFlag(
  parsed: ParsedXplatFlags,
): { readonly ok: true; readonly value: number | undefined } | { readonly ok: false; readonly message: string } {
  const raw = lastFlag(parsed, "--max-stack-bytes");
  if (raw === null) return { ok: true, value: undefined };
  if (!/^(?:0|[1-9][0-9]*)$/.test(raw)) {
    return { ok: false, message: `invalid --max-stack-bytes '${raw}' (expected non-negative integer)` };
  }
  const n = Number(raw);
  if (!Number.isSafeInteger(n)) {
    return { ok: false, message: `invalid --max-stack-bytes '${raw}'` };
  }
  return { ok: true, value: n };
}

/** `xplat-verify`: verifies an OS-free portable `.hex` core (`verifyCore` + `verifyWriteSafety`). */
export function runXplatVerifyCommand(args: readonly string[]): XplatCliOutcome {
  if (hasHelpFlag(args)) {
    return helpOutcome(
      "Usage: zero xplat-verify --isa x86_64|aarch64 --file <core.hex> [--slots <csv>] [--rodata <file>|--rodata-hex <hex>] [--entry core-program|leaf] [--layout xplat-112k-v1|xplat-large-v1] [--cpu-level <level>] [--max-stack-bytes <n>] [--compact]",
      [
        "--isa x86_64|aarch64      Target ISA",
        "--file <core.hex>         OS-free portable hex core file",
        "--slots <csv>             Comma-separated allowed host slot names (e.g. host_exit,host_read,host_write)",
        "--rodata <file>           Optional raw binary rodata file (<= 16 KiB in xplat-112k-v1, <= 1 MiB in xplat-large-v1)",
        "--rodata-hex <hex>        Optional inline hex rodata bytes",
        "--entry core-program|leaf Entry mode (default: core-program)",
        "--layout <id>             Portable layout (xplat-112k-v1 default, or xplat-large-v1)",
        "--cpu-level <level>       Declared CPU level (x86-64-v1..v4 on x86_64, armv8.0-a|armv8.2-a on aarch64)",
        "--max-stack-bytes <n>     Optional stack ceiling (default 196608; >196608 requires 4 KiB stack probes)",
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
    "--layout",
    "--cpu-level",
    "--max-stack-bytes",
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
  const layoutFlag = lastFlag(p.parsed, "--layout");
  const layoutRes = resolvePortableLayout(layoutFlag ?? undefined);
  if (!layoutRes.ok) {
    return jsonOutcome(XPLAT_CLI_EXIT_REFUSED, JSON.stringify({
      ok: false,
      isa,
      entry_mode: entryMode,
      code: layoutRes.code,
      message: layoutRes.message,
    }));
  }
  const maxStackFlag = parseOptionalMaxStackFlag(p.parsed);
  if (!maxStackFlag.ok) return usageErr(maxStackFlag.message);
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
    maxStackBytes: maxStackFlag.value,
    cpuLevel: cpuLevelRaw !== null ? cpuLevelRaw : (isa === "x86_64" ? "x86-64-v1" : "armv8.0-a"),
    layout: layoutRes.id,
    ...(rodataRes.bytes.length > 0 ? { rodataBytes: rodataRes.bytes } : {}),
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
      maxStackBytes: maxStackFlag.value,
      cpuLevel: coreRes.cpuLevel,
      layout: layoutRes.id,
      ...(rodataRes.bytes.length > 0 ? { rodataBytes: rodataRes.bytes } : {}),
      strictReadSafety: strictReads,
      actualRodataBytes: strictReads
        ? rodataRes.bytes.length
        : (rodataRes.bytes.length > 0 ? rodataRes.bytes.length : layoutRes.rodataMaxBytes),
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
    relative_layout_id: entryMode === "leaf" ? "portable-leaf-v1" : layoutRes.id,
    allowed_host_slots: slots,
    max_stack_bytes: maxStackFlag.value ?? MAX_PORTABLE_STACK_BYTES,
    host_abi_summary_digest: computeHostAbiSummaryDigest(),
    verifier_version: XPLAT_VERIFIER_VERSION,
  });

  const loadSafetyStatus =
    writeSafetyStatus === "proved-in-bounds"
      ? (strictReads ? "strict-all-reads" : "proved-in-bounds")
      : "unchecked";
  const memorySpatialScope = writeSafetyStatus === "proved-in-bounds" ? "reads-and-stores" : "none";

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

type PackExtraOptions = {
  readonly layout?: string;
  readonly cpuLevel?: string;
  readonly maxStackBytes?: number;
  readonly codeSigIdentifier?: string;
};

function packForNativeTarget(
  target: NativeXplatTargetId,
  coreBytes: readonly number[],
  rodataBytes: Uint8Array,
  slots: readonly string[],
  extra?: PackExtraOptions,
): PackedImageResult {
  const coreSha = sha256Prefixed(Uint8Array.from(coreBytes));
  const rodataSha = sha256Prefixed(rodataBytes);
  const rodataArr = Array.from(rodataBytes);
  if (target === "linux-x86_64") {
    const res = packLinuxPortableElf({
      coreBytes,
      rodataBytes: rodataArr,
      allowedHostSlots: slots,
      layout: extra?.layout,
      cpuLevel: extra?.cpuLevel,
      maxStackBytes: extra?.maxStackBytes,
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
  if (target === "linux-aarch64") {
    const res = packLinuxArm64PortableElf({
      coreBytes,
      rodataBytes: rodataArr,
      allowedHostSlots: slots,
      layout: extra?.layout,
      cpuLevel: extra?.cpuLevel,
      maxStackBytes: extra?.maxStackBytes,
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
      layout: extra?.layout,
      cpuLevel: extra?.cpuLevel,
      maxStackBytes: extra?.maxStackBytes,
      codeSigIdentifier: extra?.codeSigIdentifier,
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
  if (target === "darwin-x86_64") {
    const res = packDarwinX64PortableMachO({
      coreBytes,
      rodataBytes: rodataArr,
      allowedHostSlots: slots,
      layout: extra?.layout,
      cpuLevel: extra?.cpuLevel,
      maxStackBytes: extra?.maxStackBytes,
      codeSigIdentifier: extra?.codeSigIdentifier,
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
      layout: extra?.layout,
      cpuLevel: extra?.cpuLevel,
      maxStackBytes: extra?.maxStackBytes,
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
      layout: extra?.layout,
      cpuLevel: extra?.cpuLevel,
      maxStackBytes: extra?.maxStackBytes,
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
      "Usage: zero xplat-pack --target <id> --file <core.hex> --out <path> [--slots <csv>] [--rodata <file>|--rodata-hex <hex>] [--layout xplat-112k-v1|xplat-large-v1] [--cpu-level <level>] [--max-stack-bytes <n>] [--codesig-id <ident>] [--receipt <path>] [--compact]",
      [
        "--target <id>             linux-x86_64 | linux-aarch64 | darwin-aarch64 | darwin-x86_64 | win32-x86_64 | win32-aarch64",
        "--file <core.hex>         OS-free portable hex core file",
        "--out <path>              Output executable path (written atomically)",
        "--slots <csv>             Comma-separated allowed host slot names",
        "--rodata <file>           Optional raw binary rodata file (<= 16 KiB in xplat-112k-v1, <= 1 MiB in xplat-large-v1)",
        "--rodata-hex <hex>        Optional inline hex rodata bytes",
        "--layout <id>             Portable layout (xplat-112k-v1 default, or xplat-large-v1)",
        "--cpu-level <level>       Declared CPU level (x86-64-v1..v4 on x86_64, armv8.0-a|armv8.2-a on aarch64)",
        "--max-stack-bytes <n>     Optional stack ceiling (default 196608; >196608 requires 4 KiB stack probes)",
        "--codesig-id <ident>      Optional Mach-O CodeDirectory identifier (1..255 UTF-8 bytes, darwin-* only)",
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
    "--layout",
    "--cpu-level",
    "--max-stack-bytes",
    "--codesig-id",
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
  const maxStackFlag = parseOptionalMaxStackFlag(p.parsed);
  if (!maxStackFlag.ok) return usageErr(maxStackFlag.message);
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

  const packed = packForNativeTarget(targetRaw, coreParsed.bytes, rodataRes.bytes, slots, {
    layout: lastFlag(p.parsed, "--layout") ?? undefined,
    cpuLevel: lastFlag(p.parsed, "--cpu-level") ?? undefined,
    maxStackBytes: maxStackFlag.value,
    codeSigIdentifier: lastFlag(p.parsed, "--codesig-id") ?? undefined,
  });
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
      "Usage: zero xplat-verify-image --target <id> --file <core.hex> --image <path> [--slots <csv>] [--rodata <file>|--rodata-hex <hex>] [--layout xplat-112k-v1|xplat-large-v1] [--cpu-level <level>] [--max-stack-bytes <n>] [--codesig-id <ident>] [--compact]",
      [
        "--target <id>             linux-x86_64 | linux-aarch64 | darwin-aarch64 | darwin-x86_64 | win32-x86_64 | win32-aarch64",
        "--file <core.hex>         OS-free portable hex core file",
        "--image <path>            Packed binary to verify by exact byte-for-byte re-derivation",
        "--slots <csv>             Comma-separated allowed host slot names",
        "--rodata <file>           Optional raw binary rodata file",
        "--rodata-hex <hex>        Optional inline hex rodata bytes",
        "--layout <id>             Portable layout (xplat-112k-v1 default, or xplat-large-v1)",
        "--cpu-level <level>       Declared CPU level",
        "--max-stack-bytes <n>     Optional stack ceiling",
        "--codesig-id <ident>      Optional Mach-O CodeDirectory identifier (darwin-* only)",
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
    "--layout",
    "--cpu-level",
    "--max-stack-bytes",
    "--codesig-id",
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
  const maxStackFlag = parseOptionalMaxStackFlag(p.parsed);
  if (!maxStackFlag.ok) return usageErr(maxStackFlag.message);
  const layoutFlag = lastFlag(p.parsed, "--layout") ?? undefined;
  const cpuLevelFlag = lastFlag(p.parsed, "--cpu-level") ?? undefined;
  const codeSigIdFlag = lastFlag(p.parsed, "--codesig-id") ?? undefined;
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
      layout: layoutFlag,
      cpuLevel: cpuLevelFlag,
      maxStackBytes: maxStackFlag.value,
    });
    ok = r.ok;
    if (!r.ok) {
      code = r.code;
      message = r.message;
      mismatchOffset = r.offset;
    }
  } else if (targetRaw === "linux-aarch64") {
    const r = verifyLinuxArm64PortableElf(imageBytes, {
      coreBytes: coreParsed.bytes,
      rodataBytes: rodataArr,
      allowedHostSlots: slots,
      layout: layoutFlag,
      cpuLevel: cpuLevelFlag,
      maxStackBytes: maxStackFlag.value,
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
      layout: layoutFlag,
      cpuLevel: cpuLevelFlag,
      maxStackBytes: maxStackFlag.value,
      codeSigIdentifier: codeSigIdFlag,
    });
    ok = r.ok;
    if (!r.ok) {
      code = r.code;
      message = r.message;
      mismatchOffset = r.mismatchOffset ?? null;
    }
  } else if (targetRaw === "darwin-x86_64") {
    const r = verifyDarwinX64MachORederivation(imageBytes, {
      coreBytes: coreParsed.bytes,
      rodataBytes: rodataArr,
      allowedHostSlots: slots,
      layout: layoutFlag,
      cpuLevel: cpuLevelFlag,
      maxStackBytes: maxStackFlag.value,
      codeSigIdentifier: codeSigIdFlag,
    });
    ok = r.ok;
    if (!r.ok) {
      code = r.code;
      message = r.message;
      mismatchOffset = r.mismatchOffset ?? null;
    }
  } else if (targetRaw === "win32-x86_64") {
    const r = verifyWin32X64PeRederivation(imageBytes, coreParsed.bytes, slots, rodataRes.bytes, {
      layout: layoutFlag,
      cpuLevel: cpuLevelFlag,
      maxStackBytes: maxStackFlag.value,
    });
    ok = r.ok;
    if (!r.ok) {
      code = r.code;
      message = r.message;
      mismatchOffset = r.offset;
    }
  } else if (targetRaw === "win32-aarch64") {
    const r = verifyWin32Arm64PeRederivation(imageBytes, coreParsed.bytes, slots, rodataRes.bytes, {
      layout: layoutFlag,
      cpuLevel: cpuLevelFlag,
      maxStackBytes: maxStackFlag.value,
    });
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

  if (opts.target === "darwin-aarch64" || opts.target === "darwin-x86_64") {
    const fn = opts.target === "darwin-x86_64" ? runDarwinX64PortableNative : runDarwinPortableNative;
    const r = fn({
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

  if (opts.target === "linux-x86_64" || opts.target === "linux-aarch64") {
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
      coreBytes: opts.coreBytes,
      ...(rodataArr.length > 0 ? { rodataBytes: rodataArr } : {}),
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
    const packed =
      opts.target === "linux-aarch64"
        ? packLinuxArm64PortableElf({
            coreBytes: opts.coreBytes,
            rodataBytes: rodataArr,
            allowedHostSlots: opts.slots,
          })
        : packLinuxPortableElf({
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
        "--target <id>             linux-x86_64 | linux-aarch64 | darwin-aarch64 | darwin-x86_64 | win32-x86_64 | win32-aarch64",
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
        "--target <id>             linux-x86_64 | linux-aarch64 | darwin-aarch64 | darwin-x86_64 | win32-x86_64 | win32-aarch64",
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

type AppTargetSpec = {
  readonly target: "linux-x86_64" | "win32-x86_64" | "win32-aarch64" | "darwin-aarch64";
  readonly os: XplatOs;
  readonly isa: "x86_64" | "aarch64";
  readonly format: AppImageFormat;
};

function resolveAppTargetSpec(targetRaw: string): AppTargetSpec | null {
  if (targetRaw === "linux-x86_64") {
    return { target: "linux-x86_64", os: "linux", isa: "x86_64", format: "elf64" };
  }
  if (targetRaw === "win32-x86_64") {
    return { target: "win32-x86_64", os: "win32", isa: "x86_64", format: "pe32plus" };
  }
  if (targetRaw === "win32-aarch64") {
    return { target: "win32-aarch64", os: "win32", isa: "aarch64", format: "pe32plus" };
  }
  if (targetRaw === "darwin-aarch64") {
    return { target: "darwin-aarch64", os: "darwin", isa: "aarch64", format: "macho64" };
  }
  return null;
}

function defaultAppTarget(): string {
  const hostOs = detectHostOs();
  const hostIsa = detectHostIsa();
  if (hostOs === "linux" && hostIsa === "x86_64") return "linux-x86_64";
  if (hostOs === "win32" && hostIsa === "x86_64") return "win32-x86_64";
  return "darwin-aarch64";
}

function readRegularBoundedFile(
  filePath: string,
  maxBytes: number,
  label: string,
): { readonly ok: true; readonly bytes: Uint8Array } | { readonly ok: false; readonly code: string; readonly message: string } {
  const abs = resolve(filePath);
  let st: ReturnType<typeof lstatSync>;
  try {
    st = lstatSync(abs);
  } catch {
    return { ok: false, code: "file-not-found", message: `${label} file not found: ${filePath}` };
  }
  if (st.isSymbolicLink()) {
    return { ok: false, code: "symlink-refused", message: `${label} path must not be a symlink: ${filePath}` };
  }
  if (!st.isFile()) {
    return { ok: false, code: "not-regular-file", message: `${label} path must be a regular file: ${filePath}` };
  }
  if (st.size > maxBytes) {
    return {
      ok: false,
      code: "file-too-large",
      message: `${label} file exceeds ceiling (${String(st.size)} > ${String(maxBytes)} bytes)`,
    };
  }
  return { ok: true, bytes: new Uint8Array(readFileSync(abs)) };
}

function checkSafeOutputPath(
  outPath: string,
): { readonly ok: true } | { readonly ok: false; readonly code: string; readonly message: string } {
  const abs = resolve(outPath);
  try {
    const st = lstatSync(abs);
    if (st.isSymbolicLink()) {
      return { ok: false, code: "symlink-refused", message: `output path must not be a symlink: ${outPath}` };
    }
    if (st.isDirectory()) {
      return { ok: false, code: "output-is-directory", message: `output path is a directory: ${outPath}` };
    }
  } catch {
    // Destination does not exist yet; safe to create atomically.
  }
  return { ok: true };
}

function parseAppSubOpsMask(
  raw: string | null,
): { readonly ok: true; readonly mask: number; readonly names: readonly string[] } | { readonly ok: false; readonly message: string } {
  if (raw === null || raw.trim().length === 0) return { ok: true, mask: 0, names: [] };
  const subOpTable: readonly { readonly bit: number; readonly name: string }[] = [
    { bit: APP_SUB_OP_BITS.CURSOR_SHAPE, name: HOST_APP_SUB_OP_NAMES.get(1) ?? "gui-cursor-shape" },
    { bit: APP_SUB_OP_BITS.FULLSCREEN, name: HOST_APP_SUB_OP_NAMES.get(2) ?? "gui-fullscreen" },
    { bit: APP_SUB_OP_BITS.CURSOR_LOCK, name: HOST_APP_SUB_OP_NAMES.get(3) ?? "gui-cursor-lock" },
    { bit: APP_SUB_OP_BITS.CLOSE_ACK, name: HOST_APP_SUB_OP_NAMES.get(4) ?? "gui-close-ack" },
  ];
  const trimmed = raw.trim();
  if (/^(0x[0-9a-fA-F]+|[0-9]+)$/.test(trimmed)) {
    const n = trimmed.startsWith("0x") || trimmed.startsWith("0X") ? Number.parseInt(trimmed.slice(2), 16) : Number.parseInt(trimmed, 10);
    if (!Number.isSafeInteger(n) || n < 0 || (n & ~APP_SUB_OP_BITS.ALL_MASK) !== 0) {
      return { ok: false, message: `invalid --sub-ops mask '${raw}' (allowed bits: 0..0x${APP_SUB_OP_BITS.ALL_MASK.toString(16)})` };
    }
    const names: string[] = [];
    for (let i = 0; i < subOpTable.length; i++) {
      const entry = subOpTable[i]!;
      if ((n & entry.bit) !== 0) names.push(entry.name);
    }
    return { ok: true, mask: n, names };
  }
  let mask = 0;
  const names: string[] = [];
  const parts = trimmed.split(",");
  for (let i = 0; i < parts.length; i++) {
    const name = parts[i]!.trim();
    if (name.length === 0) continue;
    const found = subOpTable.find((e) => e.name === name);
    if (found === undefined) {
      return { ok: false, message: `unknown --sub-ops entry '${name}'` };
    }
    if ((mask & found.bit) === 0) {
      mask |= found.bit;
      names.push(found.name);
    }
  }
  return { ok: true, mask, names };
}

function parseAppV2Flags(
  parsed: ParsedXplatFlags,
):
  | {
      readonly ok: true;
      readonly enableAppV2: boolean;
      readonly maxWindows: number | undefined;
      readonly maxAudioStreams: number | undefined;
    }
  | { readonly ok: false; readonly message: string } {
  const enableAppV2 = parsed.booleans.has("--app-v2");
  const maxWinRaw = lastFlag(parsed, "--max-windows");
  const maxAudRaw = lastFlag(parsed, "--max-audio-streams");
  if (!enableAppV2) {
    if (maxWinRaw !== null) return { ok: false, message: "--max-windows requires --app-v2" };
    if (maxAudRaw !== null) return { ok: false, message: "--max-audio-streams requires --app-v2" };
    return { ok: true, enableAppV2: false, maxWindows: undefined, maxAudioStreams: undefined };
  }
  let maxWindows: number | undefined = undefined;
  if (maxWinRaw !== null) {
    const trimmed = maxWinRaw.trim();
    if (!/^[0-9]+$/.test(trimmed)) {
      return { ok: false, message: `invalid --max-windows '${maxWinRaw}'` };
    }
    maxWindows = Number.parseInt(trimmed, 10);
  }
  let maxAudioStreams: number | undefined = undefined;
  if (maxAudRaw !== null) {
    const trimmed = maxAudRaw.trim();
    if (!/^[0-9]+$/.test(trimmed)) {
      return { ok: false, message: `invalid --max-audio-streams '${maxAudRaw}'` };
    }
    maxAudioStreams = Number.parseInt(trimmed, 10);
  }
  const capsRes = resolveAppV2Caps({ maxWindows, maxAudioStreams });
  if (!capsRes.ok) {
    return { ok: false, message: capsRes.message };
  }
  return {
    ok: true,
    enableAppV2: true,
    maxWindows: capsRes.caps.maxWindows,
    maxAudioStreams: capsRes.caps.maxAudioStreams,
  };
}

function parseAppSlots(
  raw: string | null,
  enableGpuV1: boolean = false,
  enableAppV2: boolean = false,
):
  | { readonly ok: true; readonly names: readonly string[]; readonly indices: readonly number[] }
  | { readonly ok: false; readonly code: string; readonly message: string } {
  const defaultNames = ["host_exit", "host_read", "host_write"];
  const requested = raw === null || raw.trim().length === 0 ? defaultNames : parseSlotsList(raw);
  const appProfileId = enableAppV2 ? APP_V2_PROFILE_ID : APP_V1_PROFILE_ID;
  const profiles = enableGpuV1 ? [appProfileId, GPU_V1_PROFILE_ID] : [appProfileId];
  const res = resolveHostSlotsWithProfiles(requested, profiles);
  if (!res.ok) {
    return { ok: false, code: res.code, message: res.message };
  }
  const names: string[] = [];
  const indices: number[] = [];
  for (let i = 0; i < res.slots.length; i++) {
    const s = res.slots[i]!;
    names.push(s.name);
    indices.push(s.index);
  }
  return { ok: true, names, indices };
}

function loadAppRodataBytes(
  parsed: ParsedXplatFlags,
): { readonly ok: true; readonly bytes: Uint8Array } | { readonly ok: false; readonly code: string; readonly message: string } {
  const rodataFile = lastFlag(parsed, "--rodata");
  const rodataHex = lastFlag(parsed, "--rodata-hex");
  if (rodataFile !== null && rodataHex !== null) {
    return { ok: false, code: "usage", message: "pass at most one of --rodata or --rodata-hex" };
  }
  if (rodataFile !== null) {
    return readRegularBoundedFile(rodataFile, APP_PAYLOAD_MAX_RODATA_BYTES, "rodata");
  }
  if (rodataHex !== null) {
    const p = parseHexInput(rodataHex);
    if (!p.ok) return { ok: false, code: "invalid-hex", message: p.error.message };
    if (p.bytes.length > APP_PAYLOAD_MAX_RODATA_BYTES) {
      return {
        ok: false,
        code: "file-too-large",
        message: `rodata exceeds ceiling (${String(p.bytes.length)} > ${String(APP_PAYLOAD_MAX_RODATA_BYTES)} bytes)`,
      };
    }
    return { ok: true, bytes: Uint8Array.from(p.bytes) };
  }
  return { ok: true, bytes: new Uint8Array(0) };
}

function parseAppCoreFile(
  filePath: string,
  isa: "x86_64" | "aarch64",
): { readonly ok: true; readonly bytes: number[] } | { readonly ok: false; readonly code: string; readonly message: string } {
  const rd = readRegularBoundedFile(filePath, 2 * 1024 * 1024, "core");
  if (!rd.ok) return rd;
  const raw = Buffer.from(rd.bytes).toString("utf8");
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

function parseAppStdinBytes(
  parsed: ParsedXplatFlags,
): { readonly ok: true; readonly bytes: Uint8Array } | { readonly ok: false; readonly message: string } {
  const stdinStr = lastFlag(parsed, "--stdin");
  const stdinHex = lastFlag(parsed, "--stdin-hex");
  if (stdinStr !== null && stdinHex !== null) {
    return { ok: false, message: "pass at most one of --stdin or --stdin-hex" };
  }
  if (stdinHex !== null) {
    const p = parseHexInput(stdinHex);
    if (!p.ok) return { ok: false, message: `invalid --stdin-hex: ${p.error.message}` };
    return { ok: true, bytes: Uint8Array.from(p.bytes) };
  }
  if (stdinStr !== null) {
    return { ok: true, bytes: new Uint8Array(Buffer.from(stdinStr, "utf8")) };
  }
  return { ok: true, bytes: new Uint8Array(0) };
}

/**
 * `xplat-app-pack`: verifies an OS-free `host-abi-app-v1` core, builds a deterministic `ZLAPPV1`
 * payload, and optionally patches + verifies a compiled pinned OS host template (`elf64`, `pe32plus`, `macho64`).
 */
type RawAppTemplateManifestEntry = {
  target?: string;
  format?: string;
  filename?: string;
  bytes?: number;
  sha256?: string;
  source_sha256?: string;
  gpu_header_sha256?: string;
};

type RawAppTemplateManifest = {
  schema?: string;
  entries?: RawAppTemplateManifestEntry[];
};

const APP_TEMPLATE_MANIFEST_SCHEMA = "zerolang-app-templates-v1";
const APP_TEMPLATE_MANIFEST_FILENAME = "app-templates.manifest.json";

/**
 * Compiled-in release SHA-256 pins shipped inside `zero` itself (`null` in dev builds until
 * release builds stamp exact template digests). A manifest next to a template is never a trust
 * anchor on its own: `--bundled-template` always requires either a shipped pin or an explicit
 * operator-provided `--expected-template-sha256`.
 */
const SHIPPED_APP_TEMPLATE_PINS: Readonly<Record<AppTargetSpec["target"], string | null>> = {
  "linux-x86_64": null,
  "darwin-aarch64": null,
  "win32-x86_64": null,
  "win32-aarch64": null,
};

function bundledAppTemplateFilename(target: AppTargetSpec["target"]): string {
  if (target === "linux-x86_64") return "app-template-linux-x86_64";
  if (target === "darwin-aarch64") return "app-template-darwin-aarch64";
  if (target === "win32-aarch64") return "app-template-win32-aarch64.exe";
  return "app-template-win32-x86_64.exe";
}

function resolveAppTemplateBytes(opts: {
  readonly spec: AppTargetSpec;
  readonly explicitPath: string | null;
  readonly useBundled: boolean;
  readonly templateDir: string | null;
  readonly expectedSha256: string | null;
}):
  | { readonly ok: true; readonly path: string; readonly bytes: Uint8Array; readonly sha256: string; readonly manifestPinned: boolean }
  | { readonly ok: false; readonly code: string; readonly message: string } {
  if (opts.explicitPath !== null && (opts.useBundled || opts.templateDir !== null)) {
    return {
      ok: false,
      code: "usage",
      message: "--template cannot be combined with --bundled-template or --template-dir",
    };
  }
  if (opts.templateDir !== null && !opts.useBundled) {
    return {
      ok: false,
      code: "usage",
      message: "--template-dir requires --bundled-template",
    };
  }

  const shippedPin: string | null = SHIPPED_APP_TEMPLATE_PINS[opts.spec.target];
  const trustedPin: string | null = opts.expectedSha256 !== null ? opts.expectedSha256 : shippedPin;

  let resolvedPath: string | null = opts.explicitPath;
  let bundledDir: string | null = null;
  if (opts.useBundled) {
    // Never search process.cwd() (e.g. cwd/dist): an untrusted workspace must never be able to
    // plant a native host template. Only look beside the installed `zero` binary or in an
    // explicit `--template-dir` passed by the user.
    const filename = bundledAppTemplateFilename(opts.spec.target);
    const searchDir = opts.templateDir !== null ? resolve(opts.templateDir) : dirname(process.execPath);
    const cand = join(searchDir, filename);
    let exists = false;
    try {
      const lst = lstatSync(cand);
      exists = true;
      if (lst.isSymbolicLink()) {
        return {
          ok: false,
          code: "template-symlink-refused",
          message: `refusing bundled template symlink '${cand}'`,
        };
      }
    } catch {
      exists = false;
    }
    if (!exists) {
      return {
        ok: false,
        code: "bundled-template-not-found",
        message: `bundled template '${filename}' not found in '${searchDir}'; pass --template <bin> or --bundled-template --template-dir <dir> --expected-template-sha256 <sha256:...>`,
      };
    }
    if (trustedPin === null) {
      return {
        ok: false,
        code: "app-template-pin-required",
        message: `bundled template '${cand}' has no compiled-in release SHA-256 pin for '${opts.spec.target}'; pass --expected-template-sha256 <sha256:...>`,
      };
    }
    resolvedPath = cand;
    bundledDir = searchDir;
  }

  if (resolvedPath === null) {
    return {
      ok: false,
      code: "template-required",
      message: `missing compiled host template for '${opts.spec.target}'`,
    };
  }

  const tplRead = readRegularBoundedFile(resolvedPath, APP_IMAGE_MAX_TEMPLATE_BYTES, "template");
  if (!tplRead.ok) return tplRead;
  const actualSha = "sha256:" + createHash("sha256").update(tplRead.bytes).digest("hex");

  // Always enforce the independently trusted pin (shipped with `zero` or explicitly provided
  // via `--expected-template-sha256`) before trusting any template bytes.
  if (trustedPin !== null && trustedPin !== actualSha) {
    return {
      ok: false,
      code: "app-template-digest-mismatch",
      message: `template digest mismatch: expected ${trustedPin}, got ${actualSha}`,
    };
  }

  // Secondary consistency check: if a sibling `app-templates.manifest.json` exists alongside the
  // bundled template, it must also be valid and agree (never sufficient on its own).
  let manifestPinned = false;
  if (bundledDir !== null) {
    const manifestPath = join(bundledDir, APP_TEMPLATE_MANIFEST_FILENAME);
    let manifestExists = false;
    try {
      const mlst = lstatSync(manifestPath);
      manifestExists = true;
      if (mlst.isSymbolicLink() || !mlst.isFile()) {
        return {
          ok: false,
          code: "app-template-manifest-invalid",
          message: `template manifest '${manifestPath}' must be a regular non-symlink file`,
        };
      }
      if (mlst.size > 1024 * 1024) {
        return {
          ok: false,
          code: "app-template-manifest-invalid",
          message: `template manifest '${manifestPath}' exceeds 1 MiB cap`,
        };
      }
    } catch {
      manifestExists = false;
    }
    if (manifestExists) {
      let parsed: RawAppTemplateManifest | null = null;
      try {
        parsed = JSON.parse(readFileSync(manifestPath, "utf8")) as RawAppTemplateManifest;
      } catch {
        parsed = null;
      }
      if (
        parsed === null ||
        typeof parsed !== "object" ||
        parsed.schema !== APP_TEMPLATE_MANIFEST_SCHEMA ||
        !Array.isArray(parsed.entries)
      ) {
        return {
          ok: false,
          code: "app-template-manifest-invalid",
          message: `template manifest '${manifestPath}' is malformed or has unsupported schema`,
        };
      }
      const expectedFilename = bundledAppTemplateFilename(opts.spec.target);
      let matched: RawAppTemplateManifestEntry | null = null;
      for (let ei = 0; ei < parsed.entries.length; ei++) {
        const entry = parsed.entries[ei]!;
        if (entry !== null && typeof entry === "object" && entry.target === opts.spec.target) {
          matched = entry;
          break;
        }
      }
      if (
        matched === null ||
        matched.format !== opts.spec.format ||
        matched.filename !== expectedFilename ||
        typeof matched.bytes !== "number" ||
        typeof matched.sha256 !== "string" ||
        !/^sha256:[0-9a-f]{64}$/.test(matched.sha256)
      ) {
        return {
          ok: false,
          code: "app-template-manifest-invalid",
          message: `template manifest '${manifestPath}' has missing or invalid entry for '${opts.spec.target}'`,
        };
      }
      if (matched.bytes !== tplRead.bytes.length || matched.sha256 !== actualSha) {
        return {
          ok: false,
          code: "app-template-manifest-mismatch",
          message: `bundled template '${resolvedPath}' (${actualSha}, ${String(tplRead.bytes.length)} B) disagrees with manifest pin (${matched.sha256}, ${String(matched.bytes)} B)`,
        };
      }
      if (typeof matched.source_sha256 === "string") {
        const shimCheck = verifyPinnedHostShimSourceSha256(
          hostShimOsForAppTarget(opts.spec.target),
          matched.source_sha256,
        );
        if (!shimCheck.ok) {
          return {
            ok: false,
            code: "app-template-shim-tampered",
            message: shimCheck.message,
          };
        }
      }
      if (typeof matched.gpu_header_sha256 === "string") {
        const hdrCheck = verifyPinnedHostShimGpuHeaderSha256(matched.gpu_header_sha256);
        if (!hdrCheck.ok) {
          return {
            ok: false,
            code: "app-template-shim-tampered",
            message: hdrCheck.message,
          };
        }
      }
      manifestPinned = true;
    }
  }

  return { ok: true, path: resolvedPath, bytes: tplRead.bytes, sha256: actualSha, manifestPinned };
}

export function runXplatAppPackCommand(args: readonly string[]): XplatCliOutcome {
  if (hasHelpFlag(args)) {
    return helpOutcome(
      "Usage: zero xplat-app-pack --target <id> --file <core.hex> --out <path> [--template <bin>] [--receipt <path>] [--slots <csv>] [--rodata <file>|--rodata-hex <hex>] [--sub-ops <mask|csv>] [--ftz-daz] [--strict-reads] [--verify-image] [--compact]",
      [
        "--target <id>             linux-x86_64 | win32-x86_64 | darwin-aarch64",
        "--file <core.hex>         OS-free portable app-v1 hex core file",
        "--out <path>              Output path (ZLAPPV1 payload, or patched executable when --template/--bundled-template is given)",
        "--template <bin>          Optional compiled OS host template to patch & pin (elf64, pe32plus, or macho64)",
        "--bundled-template        Use sibling bundled app-template-<target> (verified against app-templates.manifest.json if present)",
        "--template-dir <dir>      Optional directory for --bundled-template lookup",
        "--expected-template-sha256 <sha256>  Optional pinned SHA-256 digest (sha256:<64 hex>) for template",
        "--receipt <path>          Optional path to write a canonical zerolang-app-receipt-v1 JSON receipt",
        "--slots <csv>             Comma-separated allowed host slots (default: host_exit,host_read,host_write)",
        "--rodata <file>           Optional raw binary rodata file (<= 1 MiB)",
        "--rodata-hex <hex>        Optional inline hex rodata bytes",
        "--sub-ops <mask|csv>      Optional app-v1 window sub-op mask (0..0x0f or comma-separated names)",
        "--ftz-daz                 Set FTZ/DAZ deterministic floating-point flag in payload header",
        `--app-v2                  Opt into host-abi-app-v2 profile (multi-window & multi-audio, default ${String(APP_V2_CAP_LIMITS.DEFAULT_MAX_WINDOWS)}/${String(APP_V2_CAP_LIMITS.DEFAULT_MAX_AUDIO_STREAMS)})`,
        `--max-windows <n>         Concurrent window cap (${String(APP_V2_CAP_LIMITS.MIN_WINDOWS)}..${String(APP_V2_CAP_LIMITS.MAX_WINDOWS_CEILING)}, requires --app-v2)`,
        `--max-audio-streams <n>   Concurrent audio stream cap (${String(APP_V2_CAP_LIMITS.MIN_AUDIO_STREAMS)}..${String(APP_V2_CAP_LIMITS.MAX_AUDIO_STREAMS_CEILING)}, requires --app-v2)`,
        "--gpu                     Opt into host-abi-gpu-v1 profile (slots 47..50)",
        "--allow-unverified-shaders Opt into custom unverified GPU shaders (requires --gpu)",
        "--strict-reads            Enable Phase 3 strict full read safety (proves every read & stack init)",
        "--verify-image            Re-derive patched output byte-for-byte via verifyPinnedAppImage",
        "--compact / --no-compact  Toggle compact JSON",
        "--help, -h                Show this help",
      ],
    );
  }
  const allowed = new Set([
    "--target",
    "--file",
    "--out",
    "--template",
    "--bundled-template",
    "--template-dir",
    "--expected-template-sha256",
    "--receipt",
    "--slots",
    "--rodata",
    "--rodata-hex",
    "--sub-ops",
    "--ftz-daz",
    "--app-v2",
    "--max-windows",
    "--max-audio-streams",
    "--gpu",
    "--allow-unverified-shaders",
    "--strict-reads",
    "--verify-image",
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
    return usageErr("xplat-app-pack requires --target <id>, --file <core.hex>, and --out <path>");
  }
  const spec = resolveAppTargetSpec(targetRaw);
  if (spec === null) {
    return usageErr(`unsupported xplat-app-pack target '${targetRaw}' (expected linux-x86_64, win32-x86_64, or darwin-aarch64)`);
  }

  const outSafe = checkSafeOutputPath(outPath);
  if (!outSafe.ok) {
    return jsonOutcome(XPLAT_CLI_EXIT_REFUSED, JSON.stringify({
      ok: false,
      target: spec.target,
      code: outSafe.code,
      message: outSafe.message,
    }));
  }

  const receiptPath = lastFlag(p.parsed, "--receipt");
  if (receiptPath !== null) {
    if (resolve(receiptPath) === resolve(outPath)) {
      return usageErr("--receipt path must be distinct from --out path");
    }
    const receiptSafe = checkSafeOutputPath(receiptPath);
    if (!receiptSafe.ok) {
      return jsonOutcome(XPLAT_CLI_EXIT_REFUSED, JSON.stringify({
        ok: false,
        target: spec.target,
        code: receiptSafe.code,
        message: receiptSafe.message,
      }));
    }
  }

  const appV2Res = parseAppV2Flags(p.parsed);
  if (!appV2Res.ok) return usageErr(appV2Res.message);
  const enableAppV2 = appV2Res.enableAppV2;

  const enableGpuV1 = p.parsed.booleans.has("--gpu");
  const allowUnverifiedShaders = p.parsed.booleans.has("--allow-unverified-shaders");
  if (allowUnverifiedShaders && !enableGpuV1) {
    return usageErr("--allow-unverified-shaders requires --gpu");
  }

  const slotsRes = parseAppSlots(lastFlag(p.parsed, "--slots"), enableGpuV1, enableAppV2);
  if (!slotsRes.ok) {
    return jsonOutcome(XPLAT_CLI_EXIT_REFUSED, JSON.stringify({
      ok: false,
      target: spec.target,
      code: slotsRes.code,
      message: slotsRes.message,
    }));
  }

  const subOpsRes = parseAppSubOpsMask(lastFlag(p.parsed, "--sub-ops"));
  if (!subOpsRes.ok) return usageErr(subOpsRes.message);

  const coreParsed = parseAppCoreFile(filePath, spec.isa);
  if (!coreParsed.ok) {
    return jsonOutcome(XPLAT_CLI_EXIT_REFUSED, JSON.stringify({
      ok: false,
      target: spec.target,
      code: coreParsed.code,
      message: coreParsed.message,
    }));
  }

  const rodataRes = loadAppRodataBytes(p.parsed);
  if (!rodataRes.ok) {
    if (rodataRes.code === "usage") return usageErr(rodataRes.message);
    return jsonOutcome(XPLAT_CLI_EXIT_REFUSED, JSON.stringify({
      ok: false,
      target: spec.target,
      code: rodataRes.code,
      message: rodataRes.message,
    }));
  }

  const ftzDaz = p.parsed.booleans.has("--ftz-daz");
  const strictReads = p.parsed.booleans.has("--strict-reads");
  const packed = packAppPayloadV1({
    isa: spec.isa,
    coreBytes: coreParsed.bytes,
    rodataBytes: Array.from(rodataRes.bytes),
    allowedSlotIndices: slotsRes.indices,
    allowedSubOpMask: subOpsRes.mask,
    ftzDaz,
    strictReadSafety: strictReads,
    enableAppV2,
    maxWindows: appV2Res.maxWindows,
    maxAudioStreams: appV2Res.maxAudioStreams,
    enableGpuV1,
    allowUnverifiedShaders,
  });
  if (!packed.ok) {
    return jsonOutcome(XPLAT_CLI_EXIT_REFUSED, JSON.stringify({
      ok: false,
      target: spec.target,
      code: packed.code,
      message: packed.message,
    }));
  }

  const templatePath = lastFlag(p.parsed, "--template");
  const useBundledTemplate = p.parsed.booleans.has("--bundled-template");
  const templateDir = lastFlag(p.parsed, "--template-dir");
  const expectedTplPin = lastFlag(p.parsed, "--expected-template-sha256");
  if (expectedTplPin !== null && !/^sha256:[0-9a-f]{64}$/.test(expectedTplPin)) {
    return usageErr(`invalid --expected-template-sha256 '${expectedTplPin}' (expected sha256:<64 lowercase hex>)`);
  }
  if (templatePath === null && !useBundledTemplate) {
    if (templateDir !== null) return usageErr("--template-dir requires --bundled-template");
    if (expectedTplPin !== null) return usageErr("--expected-template-sha256 requires --template or --bundled-template");
    writeAtomicFile(outPath, packed.payload, false);
    if (receiptPath !== null) {
      const receiptProfile = enableAppV2
        ? (enableGpuV1 ? "app-v2+gpu-v1" : "app-v2")
        : (enableGpuV1 ? "app-v1+gpu-v1" : "app-v1");
      const receipt = JSON.stringify({
        schema: "zerolang-app-receipt-v1",
        profile: receiptProfile,
        target: spec.target,
        isa: spec.isa,
        mode: "payload",
        format: "zlappv1",
        strict_reads: strictReads,
        ftz_daz: ftzDaz,
        app_v2: enableAppV2,
        max_windows: packed.maxWindows,
        max_audio_streams: packed.maxAudioStreams,
        gpu_v1: enableGpuV1,
        gpu_shader_unverified: allowUnverifiedShaders,
        slots: slotsRes.names,
        sub_ops_mask: subOpsRes.mask,
        authored_core_bytes: packed.authoredCoreBytes,
        catalog_bytes: packed.catalogBytes,
        rodata_bytes: rodataRes.bytes.length,
        host_template_bytes: 0,
        shader_bytes: packed.shaderBytes,
        total_image_bytes: packed.payload.length,
        payload_sha256: packed.payloadSha256,
        body_sha256: packed.bodySha256,
        template_sha256: null,
        image_sha256: null,
      }) + "\n";
      writeAtomicFile(receiptPath, new Uint8Array(Buffer.from(receipt, "utf8")), false);
    }
    if (wantsCompact(p.parsed)) {
      return jsonOutcome(XPLAT_CLI_EXIT_OK, JSON.stringify({
        ok: true,
        target: spec.target,
        isa: spec.isa,
        mode: "payload",
        out: outPath,
        bytes: packed.payload.length,
        payload_sha256: packed.payloadSha256,
        body_sha256: packed.bodySha256,
      }));
    }
    return jsonOutcome(XPLAT_CLI_EXIT_OK, JSON.stringify({
      ok: true,
      target: spec.target,
      isa: spec.isa,
      mode: "payload",
      format: "zlappv1",
      out: outPath,
      receipt: receiptPath,
      bytes: packed.payload.length,
      core_bytes: coreParsed.bytes.length,
      authored_core_bytes: packed.authoredCoreBytes,
      catalog_bytes: packed.catalogBytes,
      rodata_bytes: rodataRes.bytes.length,
      host_template_bytes: 0,
      shader_bytes: packed.shaderBytes,
      total_image_bytes: packed.payload.length,
      slots: slotsRes.names,
      sub_ops_mask: subOpsRes.mask,
      ftz_daz: ftzDaz,
      app_v2: enableAppV2,
      max_windows: packed.maxWindows,
      max_audio_streams: packed.maxAudioStreams,
      gpu_v1: enableGpuV1,
      gpu_shader_unverified: allowUnverifiedShaders,
      strict_reads: strictReads,
      payload_sha256: packed.payloadSha256,
      body_sha256: packed.bodySha256,
      template_sha256: null,
      image_sha256: null,
    }));
  }

  const tplRead = resolveAppTemplateBytes({
    spec,
    explicitPath: templatePath,
    useBundled: useBundledTemplate,
    templateDir,
    expectedSha256: expectedTplPin,
  });
  if (!tplRead.ok) {
    if (tplRead.code === "usage") return usageErr(tplRead.message);
    return jsonOutcome(XPLAT_CLI_EXIT_REFUSED, JSON.stringify({
      ok: false,
      target: spec.target,
      code: tplRead.code,
      message: tplRead.message,
    }));
  }

  const patched = patchPinnedAppImage(spec.format, tplRead.bytes, packed.payload, {
    strictReadSafety: strictReads,
  });
  if (!patched.ok) {
    return jsonOutcome(XPLAT_CLI_EXIT_REFUSED, JSON.stringify({
      ok: false,
      target: spec.target,
      code: patched.code,
      message: patched.message,
    }));
  }

  if (p.parsed.booleans.has("--verify-image")) {
    const ver = verifyPinnedAppImage({
      format: spec.format,
      expectedTemplateSha256: patched.templateSha256,
      templateBytes: tplRead.bytes,
      payloadBytes: packed.payload,
      imageBytes: patched.image,
      strictReadSafety: strictReads,
    });
    if (!ver.ok) {
      return jsonOutcome(XPLAT_CLI_EXIT_REFUSED, JSON.stringify({
        ok: false,
        target: spec.target,
        code: ver.code,
        message: ver.message,
      }));
    }
  }

  writeAtomicFile(outPath, patched.image, true);
  if (receiptPath !== null) {
    const receiptProfile = enableAppV2
      ? (enableGpuV1 ? "app-v2+gpu-v1" : "app-v2")
      : (enableGpuV1 ? "app-v1+gpu-v1" : "app-v1");
    const receipt = JSON.stringify({
      schema: "zerolang-app-receipt-v1",
      profile: receiptProfile,
      target: spec.target,
      isa: spec.isa,
      mode: "pinned-image",
      format: patched.format,
      strict_reads: strictReads,
      ftz_daz: ftzDaz,
      app_v2: enableAppV2,
      max_windows: packed.maxWindows,
      max_audio_streams: packed.maxAudioStreams,
      gpu_v1: enableGpuV1,
      gpu_shader_unverified: allowUnverifiedShaders,
      slots: slotsRes.names,
      sub_ops_mask: subOpsRes.mask,
      authored_core_bytes: packed.authoredCoreBytes,
      catalog_bytes: packed.catalogBytes,
      rodata_bytes: rodataRes.bytes.length,
      host_template_bytes: tplRead.bytes.length,
      shader_bytes: packed.shaderBytes,
      total_image_bytes: patched.image.length,
      payload_sha256: patched.payloadSha256,
      body_sha256: packed.bodySha256,
      template_sha256: patched.templateSha256,
      image_sha256: patched.imageSha256,
    }) + "\n";
    writeAtomicFile(receiptPath, new Uint8Array(Buffer.from(receipt, "utf8")), false);
  }
  if (wantsCompact(p.parsed)) {
    return jsonOutcome(XPLAT_CLI_EXIT_OK, JSON.stringify({
      ok: true,
      target: spec.target,
      isa: spec.isa,
      mode: "pinned-image",
      format: patched.format,
      out: outPath,
      bytes: patched.image.length,
      payload_sha256: patched.payloadSha256,
      template_sha256: patched.templateSha256,
      image_sha256: patched.imageSha256,
    }));
  }
  return jsonOutcome(XPLAT_CLI_EXIT_OK, JSON.stringify({
    ok: true,
    target: spec.target,
    isa: spec.isa,
    mode: "pinned-image",
    format: patched.format,
    out: outPath,
    receipt: receiptPath,
    bytes: patched.image.length,
    core_bytes: coreParsed.bytes.length,
    authored_core_bytes: packed.authoredCoreBytes,
    catalog_bytes: packed.catalogBytes,
    rodata_bytes: rodataRes.bytes.length,
    host_template_bytes: tplRead.bytes.length,
    shader_bytes: packed.shaderBytes,
    total_image_bytes: patched.image.length,
    slots: slotsRes.names,
    sub_ops_mask: subOpsRes.mask,
    ftz_daz: ftzDaz,
    app_v2: enableAppV2,
    max_windows: packed.maxWindows,
    max_audio_streams: packed.maxAudioStreams,
    gpu_v1: enableGpuV1,
    gpu_shader_unverified: allowUnverifiedShaders,
    strict_reads: strictReads,
    payload_sha256: patched.payloadSha256,
    body_sha256: packed.bodySha256,
    template_sha256: patched.templateSha256,
    image_sha256: patched.imageSha256,
  }));
}

/**
 * `xplat-app-verify-image`: strict 100% byte-for-byte re-derivation verifier for a pinned
 * `host-abi-app-v1` OS executable (`elf64`, `pe32plus`, or `macho64`). Zero excluded bytes.
 */
export function runXplatAppVerifyImageCommand(args: readonly string[]): XplatCliOutcome {
  if (hasHelpFlag(args)) {
    return helpOutcome(
      "Usage: zero xplat-app-verify-image --target <id> --file <core.hex> --template <bin> --image <bin> [--slots <csv>] [--rodata <file>|--rodata-hex <hex>] [--sub-ops <mask|csv>] [--ftz-daz] [--strict-reads] [--expected-template-sha256 <sha256:...>] [--compact]",
      [
        "--target <id>                         linux-x86_64 | win32-x86_64 | darwin-aarch64",
        "--file <core.hex>                     OS-free portable app-v1 hex core file",
        "--template <bin>                      Compiled pinned OS host template (or pass --bundled-template)",
        "--bundled-template                    Use sibling bundled app-template-<target>",
        "--template-dir <dir>                  Optional directory for --bundled-template lookup",
        "--image <bin>                         Packed OS executable image to verify byte-for-byte",
        "--slots <csv>                         Comma-separated allowed host slots (default: host_exit,host_read,host_write)",
        "--rodata <file>                       Optional raw binary rodata file (<= 1 MiB)",
        "--rodata-hex <hex>                    Optional inline hex rodata bytes",
        "--sub-ops <mask|csv>                  Optional app-v1 window sub-op mask (0..0x0f or comma-separated names)",
        "--ftz-daz                             Expect FTZ/DAZ deterministic floating-point flag in payload header",
        `--app-v2                              Expect host-abi-app-v2 profile (multi-window & multi-audio, default ${String(APP_V2_CAP_LIMITS.DEFAULT_MAX_WINDOWS)}/${String(APP_V2_CAP_LIMITS.DEFAULT_MAX_AUDIO_STREAMS)})`,
        `--max-windows <n>                     Expect concurrent window cap (${String(APP_V2_CAP_LIMITS.MIN_WINDOWS)}..${String(APP_V2_CAP_LIMITS.MAX_WINDOWS_CEILING)}, requires --app-v2)`,
        `--max-audio-streams <n>               Expect concurrent audio stream cap (${String(APP_V2_CAP_LIMITS.MIN_AUDIO_STREAMS)}..${String(APP_V2_CAP_LIMITS.MAX_AUDIO_STREAMS_CEILING)}, requires --app-v2)`,
        "--gpu                                 Expect host-abi-gpu-v1 profile (slots 47..50)",
        "--allow-unverified-shaders            Expect custom unverified GPU shaders opt-in (requires --gpu)",
        "--strict-reads                        Enable Phase 3 strict full read safety",
        "--expected-template-sha256 <sha256>   Optional pinned SHA-256 digest (sha256:<64 hex>) for --template",
        "--compact / --no-compact              Toggle compact JSON",
        "--help, -h                            Show this help",
      ],
    );
  }
  const allowed = new Set([
    "--target",
    "--file",
    "--template",
    "--bundled-template",
    "--template-dir",
    "--image",
    "--slots",
    "--rodata",
    "--rodata-hex",
    "--sub-ops",
    "--ftz-daz",
    "--app-v2",
    "--max-windows",
    "--max-audio-streams",
    "--gpu",
    "--allow-unverified-shaders",
    "--strict-reads",
    "--expected-template-sha256",
    "--compact",
    "--no-compact",
    "--json",
  ]);
  const p = parseXplatArgs(args, allowed);
  if (!p.ok) return usageErr(p.error);

  const targetRaw = lastFlag(p.parsed, "--target");
  const filePath = lastFlag(p.parsed, "--file");
  const templatePath = lastFlag(p.parsed, "--template");
  const useBundledTemplate = p.parsed.booleans.has("--bundled-template");
  const templateDir = lastFlag(p.parsed, "--template-dir");
  const imagePath = lastFlag(p.parsed, "--image");
  if (targetRaw === null || filePath === null || (templatePath === null && !useBundledTemplate) || imagePath === null) {
    return usageErr("xplat-app-verify-image requires --target <id>, --file <core.hex>, --template <bin> (or --bundled-template), and --image <bin>");
  }
  const spec = resolveAppTargetSpec(targetRaw);
  if (spec === null) {
    return usageErr(`unsupported xplat-app-verify-image target '${targetRaw}' (expected linux-x86_64, win32-x86_64, or darwin-aarch64)`);
  }

  const expectedTplPin = lastFlag(p.parsed, "--expected-template-sha256");
  if (expectedTplPin !== null && !/^sha256:[0-9a-f]{64}$/.test(expectedTplPin)) {
    return usageErr(`invalid --expected-template-sha256 '${expectedTplPin}' (expected sha256:<64 lowercase hex>)`);
  }

  const appV2Res = parseAppV2Flags(p.parsed);
  if (!appV2Res.ok) return usageErr(appV2Res.message);
  const enableAppV2 = appV2Res.enableAppV2;

  const enableGpuV1 = p.parsed.booleans.has("--gpu");
  const allowUnverifiedShaders = p.parsed.booleans.has("--allow-unverified-shaders");
  if (allowUnverifiedShaders && !enableGpuV1) {
    return usageErr("--allow-unverified-shaders requires --gpu");
  }

  const slotsRes = parseAppSlots(lastFlag(p.parsed, "--slots"), enableGpuV1, enableAppV2);
  if (!slotsRes.ok) {
    return jsonOutcome(XPLAT_CLI_EXIT_REFUSED, JSON.stringify({
      ok: false,
      target: spec.target,
      code: slotsRes.code,
      message: slotsRes.message,
    }));
  }

  const subOpsRes = parseAppSubOpsMask(lastFlag(p.parsed, "--sub-ops"));
  if (!subOpsRes.ok) return usageErr(subOpsRes.message);

  const coreParsed = parseAppCoreFile(filePath, spec.isa);
  if (!coreParsed.ok) {
    return jsonOutcome(XPLAT_CLI_EXIT_REFUSED, JSON.stringify({
      ok: false,
      target: spec.target,
      code: coreParsed.code,
      message: coreParsed.message,
    }));
  }

  const rodataRes = loadAppRodataBytes(p.parsed);
  if (!rodataRes.ok) {
    if (rodataRes.code === "usage") return usageErr(rodataRes.message);
    return jsonOutcome(XPLAT_CLI_EXIT_REFUSED, JSON.stringify({
      ok: false,
      target: spec.target,
      code: rodataRes.code,
      message: rodataRes.message,
    }));
  }

  const tplRead = resolveAppTemplateBytes({
    spec,
    explicitPath: templatePath,
    useBundled: useBundledTemplate,
    templateDir,
    expectedSha256: expectedTplPin,
  });
  if (!tplRead.ok) {
    if (tplRead.code === "usage") return usageErr(tplRead.message);
    return jsonOutcome(XPLAT_CLI_EXIT_REFUSED, JSON.stringify({
      ok: false,
      target: spec.target,
      code: tplRead.code,
      message: tplRead.message,
    }));
  }

  const imgRead = readRegularBoundedFile(imagePath, APP_IMAGE_MAX_TEMPLATE_BYTES, "image");
  if (!imgRead.ok) {
    return jsonOutcome(XPLAT_CLI_EXIT_REFUSED, JSON.stringify({
      ok: false,
      target: spec.target,
      code: imgRead.code,
      message: imgRead.message,
    }));
  }

  const ftzDaz = p.parsed.booleans.has("--ftz-daz");
  const strictReads = p.parsed.booleans.has("--strict-reads");
  const packed = packAppPayloadV1({
    isa: spec.isa,
    coreBytes: coreParsed.bytes,
    rodataBytes: Array.from(rodataRes.bytes),
    allowedSlotIndices: slotsRes.indices,
    allowedSubOpMask: subOpsRes.mask,
    ftzDaz,
    strictReadSafety: strictReads,
    enableAppV2,
    maxWindows: appV2Res.maxWindows,
    maxAudioStreams: appV2Res.maxAudioStreams,
    enableGpuV1,
    allowUnverifiedShaders,
  });
  if (!packed.ok) {
    return jsonOutcome(XPLAT_CLI_EXIT_REFUSED, JSON.stringify({
      ok: false,
      target: spec.target,
      code: packed.code,
      message: packed.message,
    }));
  }

  const actualTplSha = sha256Prefixed(tplRead.bytes);
  const ver = verifyPinnedAppImage({
    format: spec.format,
    expectedTemplateSha256: expectedTplPin ?? actualTplSha,
    templateBytes: tplRead.bytes,
    payloadBytes: packed.payload,
    imageBytes: imgRead.bytes,
    strictReadSafety: strictReads,
  });
  if (!ver.ok) {
    return jsonOutcome(XPLAT_CLI_EXIT_REFUSED, JSON.stringify({
      ok: false,
      target: spec.target,
      format: spec.format,
      verified: false,
      code: ver.code,
      message: ver.message,
    }));
  }

  if (wantsCompact(p.parsed)) {
    return jsonOutcome(XPLAT_CLI_EXIT_OK, JSON.stringify({
      ok: true,
      target: spec.target,
      isa: spec.isa,
      format: spec.format,
      verified: true,
      bytes: imgRead.bytes.length,
      payload_sha256: packed.payloadSha256,
      template_sha256: actualTplSha,
      image_sha256: ver.imageSha256,
    }));
  }
  return jsonOutcome(XPLAT_CLI_EXIT_OK, JSON.stringify({
    ok: true,
    target: spec.target,
    isa: spec.isa,
    format: spec.format,
    verified: true,
    image: imagePath,
    bytes: imgRead.bytes.length,
    authored_core_bytes: packed.authoredCoreBytes,
    catalog_bytes: packed.catalogBytes,
    rodata_bytes: rodataRes.bytes.length,
    host_template_bytes: tplRead.bytes.length,
    shader_bytes: packed.shaderBytes,
    total_image_bytes: imgRead.bytes.length,
    slots: slotsRes.names,
    sub_ops_mask: subOpsRes.mask,
    ftz_daz: ftzDaz,
    app_v2: enableAppV2,
    max_windows: packed.maxWindows,
    max_audio_streams: packed.maxAudioStreams,
    gpu_v1: enableGpuV1,
    gpu_shader_unverified: allowUnverifiedShaders,
    strict_reads: strictReads,
    payload_sha256: packed.payloadSha256,
    body_sha256: packed.bodySha256,
    template_sha256: actualTplSha,
    image_sha256: ver.imageSha256,
  }));
}

/**
 * `xplat-app-run`: runs a verified `host-abi-app-v1` core headlessly (Headless Replay v2 on any
 * OS for `darwin-aarch64`) or natively via a patched pinned OS host template (`--template <bin>`).
 */
export function runXplatAppRunCommand(args: readonly string[]): XplatCliOutcome {
  if (hasHelpFlag(args)) {
    return helpOutcome(
      "Usage: zero xplat-app-run --file <core.hex> [--target <id>] [--mode auto|headless|native] [--template <bin>] [--image <bin>] [--slots <csv>] [--rodata <file>|--rodata-hex <hex>] [--stdin <str>|--stdin-hex <hex>] [--sub-ops <mask|csv>] [--ftz-daz] [--strict-reads] [--timeout-ms <ms>] [--max-steps <n>] [--compact]",
      [
        "--file <core.hex>         OS-free portable app-v1 hex core file (always verified before execution)",
        "--target <id>             linux-x86_64 | win32-x86_64 | darwin-aarch64 (default: host or darwin-aarch64)",
        "--mode <mode>             auto | headless | native (default: auto)",
        "--template <bin>          Compiled pinned OS host template (or pass --bundled-template for native mode)",
        "--bundled-template        Use sibling bundled app-template-<target> (verified against app-templates.manifest.json if present)",
        "--template-dir <dir>      Optional directory for --bundled-template lookup",
        "--expected-template-sha256 <sha256>  Optional pinned SHA-256 digest (sha256:<64 hex>) for template",
        "--image <bin>             Optional pre-packed executable; verified byte-for-byte against --file + --template before launch",
        "--slots <csv>             Comma-separated allowed host slots (default: host_exit,host_read,host_write)",
        "--rodata <file>           Optional raw binary rodata file (<= 1 MiB)",
        "--rodata-hex <hex>        Optional inline hex rodata bytes",
        "--stdin <str>             UTF-8 stdin payload",
        "--stdin-hex <hex>         Hex stdin payload",
        "--sub-ops <mask|csv>      Optional app-v1 window sub-op mask (0..0x0f or comma-separated names)",
        "--ftz-daz                 Enable FTZ/DAZ deterministic floating-point mode",
        `--app-v2                  Opt into host-abi-app-v2 profile (multi-window & multi-audio, default ${String(APP_V2_CAP_LIMITS.DEFAULT_MAX_WINDOWS)}/${String(APP_V2_CAP_LIMITS.DEFAULT_MAX_AUDIO_STREAMS)})`,
        `--max-windows <n>         Concurrent window cap (${String(APP_V2_CAP_LIMITS.MIN_WINDOWS)}..${String(APP_V2_CAP_LIMITS.MAX_WINDOWS_CEILING)}, requires --app-v2)`,
        `--max-audio-streams <n>   Concurrent audio stream cap (${String(APP_V2_CAP_LIMITS.MIN_AUDIO_STREAMS)}..${String(APP_V2_CAP_LIMITS.MAX_AUDIO_STREAMS_CEILING)}, requires --app-v2)`,
        "--gpu                     Opt into host-abi-gpu-v1 profile (slots 47..50)",
        "--allow-unverified-shaders Opt into custom unverified GPU shaders (requires --gpu)",
        "--strict-reads            Enable Phase 3 strict full read safety (proves every read & stack init)",
        "--timeout-ms <ms>         Native execution timeout in milliseconds (100..60000, default: 5000)",
        "--max-steps <n>           Headless Replay v2 instruction step cap (1..20000000, default: 2000000)",
        "--compact / --no-compact  Toggle compact JSON",
        "--help, -h                Show this help",
      ],
    );
  }
  const allowed = new Set([
    "--file",
    "--target",
    "--mode",
    "--template",
    "--bundled-template",
    "--template-dir",
    "--expected-template-sha256",
    "--image",
    "--slots",
    "--rodata",
    "--rodata-hex",
    "--stdin",
    "--stdin-hex",
    "--sub-ops",
    "--ftz-daz",
    "--app-v2",
    "--max-windows",
    "--max-audio-streams",
    "--gpu",
    "--allow-unverified-shaders",
    "--strict-reads",
    "--timeout-ms",
    "--max-steps",
    "--compact",
    "--no-compact",
    "--json",
  ]);
  const p = parseXplatArgs(args, allowed);
  if (!p.ok) return usageErr(p.error);

  const filePath = lastFlag(p.parsed, "--file");
  if (filePath === null) return usageErr("xplat-app-run requires --file <core.hex>");

  const targetRaw = lastFlag(p.parsed, "--target") ?? defaultAppTarget();
  const spec = resolveAppTargetSpec(targetRaw);
  if (spec === null) {
    return usageErr(`unsupported xplat-app-run target '${targetRaw}' (expected linux-x86_64, win32-x86_64, or darwin-aarch64)`);
  }

  const modeRaw = lastFlag(p.parsed, "--mode") ?? "auto";
  if (modeRaw !== "auto" && modeRaw !== "headless" && modeRaw !== "native") {
    return usageErr(`invalid --mode '${modeRaw}' (expected auto, headless, or native)`);
  }

  const timeoutRaw = lastFlag(p.parsed, "--timeout-ms");
  let timeoutMs = 5000;
  if (timeoutRaw !== null) {
    if (!/^[0-9]+$/.test(timeoutRaw.trim())) return usageErr(`invalid --timeout-ms '${timeoutRaw}'`);
    timeoutMs = Number.parseInt(timeoutRaw.trim(), 10);
    if (!Number.isSafeInteger(timeoutMs) || timeoutMs < 100 || timeoutMs > 60_000) {
      return usageErr("--timeout-ms must be an integer in [100, 60000]");
    }
  }

  const maxStepsRaw = lastFlag(p.parsed, "--max-steps");
  let maxSteps = 2_000_000;
  if (maxStepsRaw !== null) {
    if (!/^[0-9]+$/.test(maxStepsRaw.trim())) return usageErr(`invalid --max-steps '${maxStepsRaw}'`);
    maxSteps = Number.parseInt(maxStepsRaw.trim(), 10);
    if (!Number.isSafeInteger(maxSteps) || maxSteps < 1 || maxSteps > 20_000_000) {
      return usageErr("--max-steps must be an integer in [1, 20000000]");
    }
  }

  const subOpsRes = parseAppSubOpsMask(lastFlag(p.parsed, "--sub-ops"));
  if (!subOpsRes.ok) return usageErr(subOpsRes.message);

  const stdinRes = parseAppStdinBytes(p.parsed);
  if (!stdinRes.ok) return usageErr(stdinRes.message);

  const appV2Res = parseAppV2Flags(p.parsed);
  if (!appV2Res.ok) return usageErr(appV2Res.message);
  const enableAppV2 = appV2Res.enableAppV2;

  const enableGpuV1 = p.parsed.booleans.has("--gpu");
  const allowUnverifiedShaders = p.parsed.booleans.has("--allow-unverified-shaders");
  if (allowUnverifiedShaders && !enableGpuV1) {
    return usageErr("--allow-unverified-shaders requires --gpu");
  }

  const slotsRes = parseAppSlots(lastFlag(p.parsed, "--slots"), enableGpuV1, enableAppV2);
  if (!slotsRes.ok) {
    return jsonOutcome(XPLAT_CLI_EXIT_REFUSED, JSON.stringify({
      ok: false,
      target: spec.target,
      code: slotsRes.code,
      message: slotsRes.message,
    }));
  }

  const coreParsed = parseAppCoreFile(filePath, spec.isa);
  if (!coreParsed.ok) {
    return jsonOutcome(XPLAT_CLI_EXIT_REFUSED, JSON.stringify({
      ok: false,
      target: spec.target,
      code: coreParsed.code,
      message: coreParsed.message,
    }));
  }

  const rodataRes = loadAppRodataBytes(p.parsed);
  if (!rodataRes.ok) {
    if (rodataRes.code === "usage") return usageErr(rodataRes.message);
    return jsonOutcome(XPLAT_CLI_EXIT_REFUSED, JSON.stringify({
      ok: false,
      target: spec.target,
      code: rodataRes.code,
      message: rodataRes.message,
    }));
  }

  const ftzDaz = p.parsed.booleans.has("--ftz-daz");
  const strictReads = p.parsed.booleans.has("--strict-reads");
  const templatePath = lastFlag(p.parsed, "--template");
  const useBundledTemplate = p.parsed.booleans.has("--bundled-template");
  const templateDir = lastFlag(p.parsed, "--template-dir");
  const expectedTplPin = lastFlag(p.parsed, "--expected-template-sha256");
  if (expectedTplPin !== null && !/^sha256:[0-9a-f]{64}$/.test(expectedTplPin)) {
    return usageErr(`invalid --expected-template-sha256 '${expectedTplPin}' (expected sha256:<64 lowercase hex>)`);
  }
  const imagePath = lastFlag(p.parsed, "--image");
  const hostOs = detectHostOs();
  const hostIsa = detectHostIsa();
  const hostMatches = hostOs === spec.os && hostIsa === spec.isa;

  const resolvedMode: "headless" | "native" =
    modeRaw === "headless"
      ? "headless"
      : modeRaw === "native"
        ? "native"
        : (templatePath !== null || useBundledTemplate || imagePath !== null) && hostMatches
          ? "native"
          : spec.isa === "aarch64"
            ? "headless"
            : "native";

  if (resolvedMode === "headless" && imagePath !== null) {
    return usageErr("--image is only supported in native mode (pass --mode native and --template <bin>)");
  }

  // Always pack + verify guest core safety first (`verifyAppPayloadCodeSafety` -> verifyCore + verifyWriteSafety).
  const packed = packAppPayloadV1({
    isa: spec.isa,
    coreBytes: coreParsed.bytes,
    rodataBytes: Array.from(rodataRes.bytes),
    allowedSlotIndices: slotsRes.indices,
    allowedSubOpMask: subOpsRes.mask,
    ftzDaz,
    strictReadSafety: strictReads,
    enableAppV2,
    maxWindows: appV2Res.maxWindows,
    maxAudioStreams: appV2Res.maxAudioStreams,
    enableGpuV1,
    allowUnverifiedShaders,
  });
  if (!packed.ok) {
    return jsonOutcome(XPLAT_CLI_EXIT_REFUSED, JSON.stringify({
      ok: false,
      target: spec.target,
      mode: resolvedMode,
      code: packed.code,
      message: packed.message,
    }));
  }

  if (resolvedMode === "headless") {
    if (spec.isa !== "aarch64") {
      return jsonOutcome(XPLAT_CLI_EXIT_REFUSED, JSON.stringify({
        ok: false,
        target: spec.target,
        mode: "headless",
        code: "headless-requires-aarch64",
        message: `headless Replay v2 requires an aarch64 core (got '${spec.target}'); pass --template <bin> for native execution`,
      }));
    }
    const hRun = runHeadlessAppV2({
      coreBytes: coreParsed.bytes,
      rodataBytes: Array.from(rodataRes.bytes),
      allowedHostSlots: slotsRes.names,
      allowedSubOps: subOpsRes.names,
      stdin: stdinRes.bytes,
      fpMode: ftzDaz ? "ftz-daz" : "ieee-default",
      enableAppV2,
      maxWindows: appV2Res.maxWindows,
      maxAudioStreams: appV2Res.maxAudioStreams,
      enableGpuV1,
      allowUnverifiedShaders,
      maxSteps,
    });
    if (!hRun.ok) {
      return jsonOutcome(XPLAT_CLI_EXIT_REFUSED, JSON.stringify({
        ok: false,
        target: spec.target,
        mode: "headless",
        code: hRun.code,
        message: hRun.message,
      }));
    }
    const stdoutBuf = Buffer.from(hRun.stdout);
    const stderrBuf = Buffer.from(hRun.stderr);
    const succeeded = hRun.outcome === "exited" && hRun.exitCode === 0;
    const status = succeeded ? XPLAT_CLI_EXIT_OK : XPLAT_CLI_EXIT_REFUSED;
    if (wantsCompact(p.parsed)) {
      return jsonOutcome(status, JSON.stringify({
        ok: succeeded,
        target: spec.target,
        mode: "headless",
        outcome: hRun.outcome,
        exit: hRun.exitCode,
        stdout_hex: stdoutBuf.toString("hex"),
        frames: hRun.framesPresented,
        audio_writes: hRun.audioWrites,
        payload_sha256: packed.payloadSha256,
        transcript_sha256: hRun.transcript.transcript_sha256,
      }));
    }
    return jsonOutcome(status, JSON.stringify({
      ok: succeeded,
      target: spec.target,
      mode: "headless",
      strict_reads: strictReads,
      app_v2: enableAppV2,
      max_windows: packed.maxWindows,
      max_audio_streams: packed.maxAudioStreams,
      gpu_v1: enableGpuV1,
      gpu_shader_unverified: allowUnverifiedShaders,
      outcome: hRun.outcome,
      exit: hRun.exitCode,
      signal: hRun.signal,
      steps: hRun.steps,
      stdout: stdoutBuf.toString("utf8"),
      stdout_hex: stdoutBuf.toString("hex"),
      stderr: stderrBuf.toString("utf8"),
      frames: hRun.framesPresented,
      audio_writes: hRun.audioWrites,
      gpu_submits: hRun.gpuSubmits,
      gpu_frames: hRun.gpuFramesRendered,
      shader_bytes: hRun.gpuShaderBytes,
      payload_sha256: packed.payloadSha256,
      transcript_sha256: hRun.transcript.transcript_sha256,
      detail: hRun.detail,
    }));
  }

  // Native execution mode: requires host OS + ISA match and a verified pinned OS host template.
  if (!hostMatches) {
    return jsonOutcome(XPLAT_CLI_EXIT_REFUSED, JSON.stringify({
      ok: false,
      target: spec.target,
      mode: "native",
      code: "host-target-mismatch",
      message: `cannot run '${spec.target}' natively on host ${String(hostOs)}/${String(hostIsa)}`,
    }));
  }
  if (templatePath === null && !useBundledTemplate) {
    if (templateDir !== null) return usageErr("--template-dir requires --bundled-template");
    return jsonOutcome(XPLAT_CLI_EXIT_REFUSED, JSON.stringify({
      ok: false,
      target: spec.target,
      mode: "native",
      code: "template-required",
      message: `native xplat-app-run requires --template <compiled-host-template> (or --bundled-template) for '${spec.target}'`,
    }));
  }

  const tplRead = resolveAppTemplateBytes({
    spec,
    explicitPath: templatePath,
    useBundled: useBundledTemplate,
    templateDir,
    expectedSha256: expectedTplPin,
  });
  if (!tplRead.ok) {
    if (tplRead.code === "usage") return usageErr(tplRead.message);
    return jsonOutcome(XPLAT_CLI_EXIT_REFUSED, JSON.stringify({
      ok: false,
      target: spec.target,
      mode: "native",
      code: tplRead.code,
      message: tplRead.message,
    }));
  }

  const patched = patchPinnedAppImage(spec.format, tplRead.bytes, packed.payload, {
    strictReadSafety: strictReads,
  });
  if (!patched.ok) {
    return jsonOutcome(XPLAT_CLI_EXIT_REFUSED, JSON.stringify({
      ok: false,
      target: spec.target,
      mode: "native",
      code: patched.code,
      message: patched.message,
    }));
  }

  let launchImageBytes: Uint8Array = patched.image;
  if (imagePath !== null) {
    const imgRead = readRegularBoundedFile(imagePath, APP_IMAGE_MAX_TEMPLATE_BYTES, "image");
    if (!imgRead.ok) {
      return jsonOutcome(XPLAT_CLI_EXIT_REFUSED, JSON.stringify({
        ok: false,
        target: spec.target,
        mode: "native",
        code: imgRead.code,
        message: imgRead.message,
      }));
    }
    const ver = verifyPinnedAppImage({
      format: spec.format,
      expectedTemplateSha256: patched.templateSha256,
      templateBytes: tplRead.bytes,
      payloadBytes: packed.payload,
      imageBytes: imgRead.bytes,
      strictReadSafety: strictReads,
    });
    if (!ver.ok) {
      return jsonOutcome(XPLAT_CLI_EXIT_REFUSED, JSON.stringify({
        ok: false,
        target: spec.target,
        mode: "native",
        code: ver.code,
        message: ver.message,
      }));
    }
    launchImageBytes = imgRead.bytes;
  }

  const runDir = mkdtempSync(join(tmpdir(), "zl-xplat-app-run-"));
  try {
    const ext = spec.os === "win32" ? ".exe" : "";
    const binPath = join(runDir, `app${ext}`);
    writeAtomicFile(binPath, launchImageBytes, true);
    let executedImageSha256 = patched.imageSha256;
    if (spec.os === "darwin") {
      const sign = spawnSync("codesign", ["-s", "-", "--force", binPath], { encoding: "utf8", timeout: 10_000 });
      if (sign.status !== 0) {
        return jsonOutcome(XPLAT_CLI_EXIT_REFUSED, JSON.stringify({
          ok: false,
          target: spec.target,
          mode: "native",
          code: "codesign-failed",
          message: `ad-hoc codesign failed for patched macOS app: ${(sign.stderr ?? "").trim()}`,
        }));
      }
      // `codesign` mutates the Mach-O binary in-place; report the exact executed binary digest.
      executedImageSha256 = sha256Prefixed(new Uint8Array(readFileSync(binPath)));
    }
    const stdinLatin1 = Buffer.from(stdinRes.bytes).toString("latin1");
    const childEnv: Record<string, string> =
      spec.os === "win32"
        ? { SystemRoot: process.env["SystemRoot"] ?? "C:\\Windows" }
        : {};
    const execRes = spawnSync(binPath, [], {
      cwd: runDir,
      env: childEnv,
      input: stdinLatin1,
      timeout: timeoutMs,
      maxBuffer: 1024 * 1024,
      encoding: "latin1",
    });
    const outBuf = execRes.stdout ? Buffer.from(execRes.stdout, "latin1") : Buffer.alloc(0);
    const errBuf = execRes.stderr ? Buffer.from(execRes.stderr, "latin1") : Buffer.alloc(0);
    const timedOut = execRes.error !== undefined && execRes.error.message.includes("ETIMEDOUT");
    const outcome = timedOut ? "timeout" : execRes.signal !== null ? "signal" : "exited";
    const succeeded = outcome === "exited" && execRes.status === 0;
    const status = succeeded ? XPLAT_CLI_EXIT_OK : XPLAT_CLI_EXIT_REFUSED;
    if (wantsCompact(p.parsed)) {
      return jsonOutcome(status, JSON.stringify({
        ok: succeeded,
        target: spec.target,
        mode: "native",
        outcome,
        exit: execRes.status,
        stdout_hex: outBuf.toString("hex"),
        payload_sha256: patched.payloadSha256,
        template_sha256: patched.templateSha256,
        image_sha256: executedImageSha256,
      }));
    }
    return jsonOutcome(status, JSON.stringify({
      ok: succeeded,
      target: spec.target,
      mode: "native",
      strict_reads: strictReads,
      app_v2: enableAppV2,
      max_windows: packed.maxWindows,
      max_audio_streams: packed.maxAudioStreams,
      verified_prebuilt_image: imagePath !== null,
      outcome,
      exit: execRes.status,
      signal: execRes.signal,
      stdout: outBuf.toString("utf8"),
      stdout_hex: outBuf.toString("hex"),
      stderr: errBuf.toString("utf8"),
      payload_sha256: patched.payloadSha256,
      template_sha256: patched.templateSha256,
      image_sha256: executedImageSha256,
    }));
  } finally {
    rmSync(runDir, { recursive: true, force: true });
  }
}
