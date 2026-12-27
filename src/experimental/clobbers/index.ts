/**
 * `zero --experimental=clobbers clobbers`: standalone read-only register liveness,
 * clobber-set, and ABI summary command for `.hex` sources, raw `--hex` bytes, and
 * foreign ELF64 symbols (`--elf <path> --symbol <name>`).
 */
import { DEFAULT_ARCH, archById } from "../../arch/descriptor.ts";
import { decodeForArch } from "../../arch/dispatch.ts";
import { resolveOutputModeFromFlags } from "../../cli/output-mode.ts";
import {
  MAX_FOREIGN_ELF_BYTES,
  parseForeignElf,
  readForeignElfFileBounded,
  resolveElfSymbol,
} from "../../foreign/elf-symbols.ts";
import {
  MAX_CLOBBER_INSNS,
  analyzeClobbers,
  defaultAbiForArchId,
  type ClobberAbiId,
} from "../../verify/clobbers.ts";
import { parseHexInput } from "../../verify/parse-hex.ts";
import type { ExperimentalFeature, ExperimentalResult } from "../registry.ts";

const EXIT_OK = 0;
const EXIT_REFUSED = 1;
const EXIT_USAGE = 2;
const MAX_CLOBBERS_HEX_BYTES = 2 * 1024 * 1024;

const KNOWN_FLAGS: ReadonlySet<string> = new Set([
  "file", "hex", "elf", "symbol", "symbol-va", "target", "abi", "compact", "no-compact", "json",
]);

type Flag = { name: string; value: string | null };

function parseFlags(argv: readonly string[]): { flags: Flag[]; unknown: string | null } {
  const flags: Flag[] = [];
  let i = 0;
  while (i < argv.length) {
    const arg = argv[i]!;
    i += 1;
    if (!arg.startsWith("--")) continue;
    const eq = arg.indexOf("=");
    if (eq > 0) {
      const name = arg.slice(2, eq);
      if (!KNOWN_FLAGS.has(name)) return { flags, unknown: name };
      flags.push({ name, value: arg.slice(eq + 1) });
      continue;
    }
    const name = arg.slice(2);
    if (!KNOWN_FLAGS.has(name)) return { flags, unknown: name };
    if (name === "compact" || name === "no-compact" || name === "json") {
      flags.push({ name, value: null });
      continue;
    }
    const next = i < argv.length ? argv[i]! : null;
    if (next !== null && !next.startsWith("--")) {
      flags.push({ name, value: next });
      i += 1;
    } else {
      flags.push({ name, value: null });
    }
  }
  return { flags, unknown: null };
}

function flagValue(flags: readonly Flag[], name: string): string | null {
  for (let i = 0; i < flags.length; i++) {
    if (flags[i]!.name === name) return flags[i]!.value;
  }
  return null;
}

function hasFlag(flags: readonly Flag[], name: string): boolean {
  for (let i = 0; i < flags.length; i++) {
    if (flags[i]!.name === name) return true;
  }
  return false;
}

function usageErr(message: string): ExperimentalResult {
  return {
    status: EXIT_USAGE,
    report: null,
    text: null,
    error: JSON.stringify({ ok: false, code: "usage", message }),
  };
}

function jsonReply(status: number, json: string): ExperimentalResult {
  return {
    status,
    report: null,
    json,
    text: null,
    error: "",
  };
}

function isClobberAbi(v: string): v is ClobberAbiId {
  return v === "sysv" || v === "aapcs64" || v === "go-internal" || v === "go-abi0";
}

function isAbiCompatibleWithTarget(abi: ClobberAbiId, targetId: string): boolean {
  if (abi === "sysv") return targetId === "linux-x86_64";
  if (abi === "aapcs64") return targetId === "linux-aarch64";
  return true;
}

function runClobbers(args: readonly string[]): ExperimentalResult {
  const parsed = parseFlags(args);
  if (parsed.unknown !== null) {
    return usageErr(`clobbers has no flag --${parsed.unknown}`);
  }
  const flags = parsed.flags;
  const mode = resolveOutputModeFromFlags(hasFlag(flags, "compact"), hasFlag(flags, "no-compact"));
  if (!mode.ok) return usageErr(mode.detail);

  const fileArg = flagValue(flags, "file");
  const hexArg = flagValue(flags, "hex");
  const elfArg = flagValue(flags, "elf");
  const symArg = flagValue(flags, "symbol");
  const symVaArg = flagValue(flags, "symbol-va");
  const targetArg = flagValue(flags, "target");
  const abiArg = flagValue(flags, "abi");

  const inputCount = (fileArg !== null ? 1 : 0) + (hexArg !== null ? 1 : 0) + (elfArg !== null ? 1 : 0);
  if (inputCount !== 1) {
    return usageErr("clobbers requires exactly one of --file <path>, --hex <hex>, or --elf <path> --symbol <name>");
  }

  let bytes: number[];
  let targetId: string = targetArg ?? DEFAULT_ARCH.id;
  let subject: string;

  if (elfArg !== null) {
    if (symArg === null || symArg.length === 0) {
      return usageErr("clobbers --elf requires --symbol <name>");
    }
    let symbolVa: number | null = null;
    if (symVaArg !== null) {
      const n = /^0x[0-9a-fA-F]+$/.test(symVaArg)
        ? parseInt(symVaArg.slice(2), 16)
        : /^[0-9]+$/.test(symVaArg)
          ? parseInt(symVaArg, 10)
          : NaN;
      if (!Number.isSafeInteger(n) || n < 0) return usageErr(`invalid --symbol-va value: ${symVaArg}`);
      symbolVa = n;
    }
    const read = readForeignElfFileBounded(elfArg, MAX_FOREIGN_ELF_BYTES);
    if (read.ok === false) {
      if (read.kind === "too-large") {
        return jsonReply(
          EXIT_REFUSED,
          JSON.stringify({
            ok: false,
            code: "elf-too-large",
            message: `${elfArg} exceeds ${String(MAX_FOREIGN_ELF_BYTES)}-byte limit`,
          }),
        );
      }
      return usageErr(read.detail);
    }
    const elf = parseForeignElf(read.bytes);
    if (elf.ok === false) {
      return jsonReply(EXIT_REFUSED, JSON.stringify({ ok: false, code: elf.code, message: elf.message }));
    }
    if (targetArg !== null && targetArg !== elf.elf.target) {
      return usageErr(`--target "${targetArg}" conflicts with ELF e_machine target "${elf.elf.target}"`);
    }
    const resolved = resolveElfSymbol(read.bytes, elf.elf, symArg, symbolVa);
    if (resolved.ok === false) {
      return jsonReply(EXIT_REFUSED, JSON.stringify(resolved));
    }
    bytes = resolved.resolved.codeBytes;
    targetId = resolved.resolved.target;
    subject = `${elfArg}#${resolved.resolved.symbol}`;
  } else {
    let hexText: string;
    if (fileArg !== null) {
      const readHex = readForeignElfFileBounded(fileArg, MAX_CLOBBERS_HEX_BYTES);
      if (readHex.ok === false) {
        if (readHex.kind === "too-large") {
          return jsonReply(
            EXIT_REFUSED,
            JSON.stringify({
              ok: false,
              code: "file-too-large",
              message: `${fileArg} exceeds ${String(MAX_CLOBBERS_HEX_BYTES)}-byte limit`,
            }),
          );
        }
        return usageErr(readHex.detail);
      }
      hexText = Buffer.from(readHex.bytes.buffer, readHex.bytes.byteOffset, readHex.bytes.byteLength).toString("utf8");
      subject = fileArg;
    } else {
      hexText = hexArg as string;
      subject = "<hex>";
    }
    const hexParsed = parseHexInput(hexText);
    if (hexParsed.ok === false) {
      return jsonReply(
        EXIT_REFUSED,
        JSON.stringify({
          ok: false,
          code: hexParsed.error.code,
          message: hexParsed.error.message,
          line: hexParsed.error.line,
        }),
      );
    }
    bytes = hexParsed.bytes;
  }

  const arch = archById(targetId);
  if (arch === null) {
    return usageErr(`unknown target "${targetId}"`);
  }
  const abi: ClobberAbiId = abiArg !== null ? (isClobberAbi(abiArg) ? abiArg : "sysv") : defaultAbiForArchId(arch.id);
  if (abiArg !== null && !isClobberAbi(abiArg)) {
    return usageErr(`unknown --abi "${abiArg}"; expected sysv, aapcs64, go-internal, or go-abi0`);
  }
  if (!isAbiCompatibleWithTarget(abi, arch.id)) {
    return usageErr(`--abi "${abi}" is incompatible with target "${arch.id}"`);
  }

  const decoded = decodeForArch(arch, bytes, MAX_CLOBBER_INSNS);
  if (decoded.ok === false) {
    return jsonReply(EXIT_REFUSED, JSON.stringify({ ok: false, code: decoded.code, message: decoded.message }));
  }

  const report = analyzeClobbers(decoded.insns, arch, abi);
  return jsonReply(
    EXIT_OK,
    JSON.stringify({
      ok: true,
      code: report.complete ? "clobbers-complete" : "clobbers-partial",
      subject,
      target: report.target,
      abi: report.abi,
      instructions: report.instructions,
      bytes: report.bytes,
      complete: report.complete,
      unknown_clobbers: report.unknown_clobbers,
      incomplete_reasons: report.incomplete_reasons,
      live_in: report.live_in,
      writes: report.writes,
      clobbers_caller_saved: report.clobbers_caller_saved,
      callee_saved_touched: report.callee_saved_touched,
      callee_saved_restored: report.callee_saved_restored,
      callee_saved_clobbered: report.callee_saved_clobbered,
      simd_upper_clobbers: report.simd_upper_clobbers,
      flags_modified: report.flags_modified,
      memory_effects: report.memory_effects,
      stack_bytes: report.stack_bytes,
      calls_out: report.calls_out,
    }),
  );
}

export const CLOBBERS_FEATURE: ExperimentalFeature = {
  name: "clobbers",
  summary: "standalone read-only register liveness and clobber-set reporting for .hex and ELF64 symbols",
  commands: [
    {
      name: "clobbers",
      summary: "report live-in, written, caller-saved, and callee-saved register clobbers",
      run: runClobbers,
    },
  ],
};
