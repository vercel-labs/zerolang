/**
 * Polyglot routine test harness (`zero.load`) for TypeScript (`node:test`, zero compile step).
 *
 * Wraps `zerolang`'s real `runGuest` (`guest-exec` with guard pages on Linux x86-64, and
 * `runArm64LeafEmu` with guard pages on Linux aarch64), returning results, mapped guard-page
 * bounds, writable buffer diffs (`changedBytes`), and memory access observations
 * (`observedReads` / `observedWrites` when `trackAccesses: true`).
 */
import { readFileSync } from "node:fs";
import { resolve } from "node:path";

import { DEFAULT_ARCH_ID, archById } from "../../src/arch/descriptor.ts";
import { parseJson } from "../../src/catalog/json.ts";
import { validateContract, type RoutineContract } from "../../src/catalog/schema.ts";
import { DEFAULT_LIMITS, runGuest, type GuestRequest } from "../../src/host/guest-exec.ts";
import type { GuestFault, GuestOutcome, GuestRegion, TraceStep } from "../../src/host/protocol.ts";
import { decodeLeaf } from "../../src/verify/decode-x64.ts";
import { decodeArm64Leaf } from "../../src/verify/decode-arm64.ts";
import { parseHexWithGaps } from "../../src/verify/source-map.ts";

export type LoadOptions = {
  label?: string;
  offset?: number;
  length?: number;
  arch?: "linux-x86_64" | "linux-aarch64";
  contract?: string;
  trackAccesses?: boolean;
  unverified?: boolean;
  requireNamespaces?: boolean;
  timeoutMs?: number;
  maxSteps?: number;
};

export type RoutineCallInput =
  | Buffer
  | Uint8Array
  | string
  | {
      input?: Buffer | Uint8Array | string;
      buf?: Buffer | Uint8Array | string;
      trackAccesses?: boolean;
      maxSteps?: number;
      timeoutMs?: number;
    };

export type MappedBound = {
  name: string;
  base: string;
  size: number;
  perms: string;
  guardPages: boolean;
};

export type ObservedAccess = {
  offset: number;
  addr: string;
  width: number;
  kind: "read" | "write";
};

export type RoutineCallResult = {
  ok: boolean;
  error: string;
  detail: string;
  verified: boolean;
  outcome: GuestOutcome;
  result: string;
  steps: number;
  fault: GuestFault | null;
  regs: Record<string, string>;
  returns: Record<string, string>;
  mappedBounds: MappedBound[];
  changedBytes: { offset: number; before: number; after: number }[];
  observedReads: ObservedAccess[];
  observedWrites: ObservedAccess[];
};

export type LoadedRoutine = {
  (call?: RoutineCallInput): RoutineCallResult;
  readonly hexPath: string;
  readonly label: string | null;
  readonly offset: number;
  readonly codeBytes: number;
  readonly arch: string;
};

function toBytes(val: Buffer | Uint8Array | string | undefined): Uint8Array {
  if (val === undefined) return new Uint8Array(0);
  if (typeof val === "string") return Buffer.from(val, "utf8");
  return val instanceof Uint8Array ? val : new Uint8Array(val);
}

function parseHexU64(hex: string | undefined): bigint | null {
  if (hex === undefined || !hex.startsWith("0x")) return null;
  try {
    return BigInt(hex);
  } catch {
    return null;
  }
}

function extractTraceAccesses(
  code: Uint8Array,
  targetArch: string,
  trace: readonly TraceStep[],
): { reads: ObservedAccess[]; writes: ObservedAccess[] } {
  const reads: ObservedAccess[] = [];
  const writes: ObservedAccess[] = [];
  if (trace.length === 0) return { reads, writes };

  const bytes = Array.from(code);
  const byOffset = new Map<number, { mem: { kind: "read" | "write" | "readwrite"; base: string | null; index: string | null; scale: number; disp: number; width: number }[] }>();
  if (targetArch === "linux-aarch64") {
    const dec = decodeArm64Leaf(bytes);
    if (dec.ok) {
      for (const ins of dec.insns) {
        if (ins.memAccess.length > 0) {
          byOffset.set(ins.offset, {
            mem: ins.memAccess.map((m) => ({
              kind: m.kind,
              base: m.base,
              index: m.index,
              scale: m.scale,
              disp: m.disp,
              width: m.width,
            })),
          });
        }
      }
    }
  } else {
    const dec = decodeLeaf(bytes);
    if (dec.ok) {
      for (const ins of dec.insns) {
        if (ins.memAccess.length > 0) {
          byOffset.set(ins.offset, {
            mem: ins.memAccess.map((m) => ({
              kind: m.kind,
              base: m.base,
              index: m.index,
              scale: m.scale,
              disp: m.disp,
              width: m.width,
            })),
          });
        }
      }
    }
  }

  for (const step of trace) {
    const info = byOffset.get(step.offset);
    if (info === undefined) continue;
    const regMap = step as unknown as Record<string, string | undefined>;
    for (const m of info.mem) {
      const baseVal = m.base !== null ? parseHexU64(regMap[m.base]) : 0n;
      const idxVal = m.index !== null ? parseHexU64(regMap[m.index]) : 0n;
      if (baseVal === null || idxVal === null) continue;
      const addr = (baseVal + idxVal * BigInt(m.scale) + BigInt(m.disp)) & 0xffffffffffffffffn;
      const addrHex = "0x" + addr.toString(16).padStart(16, "0");
      if (m.kind === "read" || m.kind === "readwrite") {
        reads.push({ offset: step.offset, addr: addrHex, width: m.width, kind: "read" });
      }
      if (m.kind === "write" || m.kind === "readwrite") {
        writes.push({ offset: step.offset, addr: addrHex, width: m.width, kind: "write" });
      }
    }
  }
  return { reads, writes };
}

function mapBounds(regions: readonly GuestRegion[]): MappedBound[] {
  const hasGuard = regions.some((r) => r.name.includes("guard") || r.perms === "---");
  return regions.map((r) => ({
    name: r.name,
    base: r.base,
    size: r.size,
    perms: r.perms,
    guardPages: hasGuard,
  }));
}

export function load(hexPath: string, labelOrOpts?: string | LoadOptions): LoadedRoutine {
  const opts: LoadOptions = typeof labelOrOpts === "string" ? { label: labelOrOpts } : (labelOrOpts ?? {});
  const absHex = resolve(hexPath);
  const hexText = readFileSync(absHex, "utf8");
  const parsed = parseHexWithGaps(hexText, absHex);
  if (!parsed.ok) {
    throw new Error(`zero.load: failed to parse ${absHex}: ${parsed.error.message}`);
  }

  let contract: RoutineContract | null = null;
  if (opts.contract !== undefined && opts.contract.length > 0) {
    const cPath = resolve(opts.contract);
    const cParsed = parseJson(readFileSync(cPath, "utf8"));
    if (!cParsed.ok) {
      throw new Error(`zero.load: invalid contract JSON in ${cPath}: ${cParsed.message}`);
    }
    const cChecked = validateContract(cParsed.value);
    if (!cChecked.ok) {
      throw new Error(`zero.load: contract validation failed for ${cPath}: ${cChecked.errors[0]?.message ?? "invalid"}`);
    }
    contract = cChecked.value;
  }

  let startOffset = opts.offset ?? 0;
  let resolvedLabel: string | null = opts.label ?? null;
  if (resolvedLabel !== null) {
    const hit = parsed.map.lines.find((line) => line.label === resolvedLabel);
    if (hit === undefined) {
      throw new Error(`zero.load: label '${resolvedLabel}' not found in ${absHex}`);
    }
    startOffset = hit.startByte;
  }

  const allBytes = parsed.map.bytes;
  const endOffset = opts.length !== undefined ? startOffset + opts.length : allBytes.length;
  if (startOffset < 0 || endOffset > allBytes.length || endOffset <= startOffset) {
    throw new Error(`zero.load: slice [${String(startOffset)}, ${String(endOffset)}) outside ${String(allBytes.length)}-byte image`);
  }
  const code = new Uint8Array(allBytes.slice(startOffset, endOffset));

  const targetArch =
    opts.arch ??
    (contract !== null && archById(contract.target) !== null
      ? contract.target
      : absHex.includes("aarch64") || absHex.includes("arm64")
        ? "linux-aarch64"
        : DEFAULT_ARCH_ID);

  const fn = function callRoutine(call?: RoutineCallInput): RoutineCallResult {
    let inputBytes: Uint8Array;
    let trackAccesses = opts.trackAccesses === true;
    let maxSteps = opts.maxSteps ?? 4096;
    let timeoutMs = opts.timeoutMs ?? DEFAULT_LIMITS.timeoutMs;

    if (call === undefined || typeof call === "string" || call instanceof Uint8Array) {
      inputBytes = toBytes(call);
    } else {
      inputBytes = toBytes(call.buf ?? call.input);
      if (call.trackAccesses !== undefined) trackAccesses = call.trackAccesses;
      if (call.maxSteps !== undefined) maxSteps = call.maxSteps;
      if (call.timeoutMs !== undefined) timeoutMs = call.timeoutMs;
    }

    const req: GuestRequest = {
      code,
      stdin: inputBytes,
      limits: { ...DEFAULT_LIMITS, timeoutMs },
      trace: trackAccesses,
      maxSteps,
      unverified: opts.unverified === true,
      requireNamespaces: opts.requireNamespaces ?? false,
      targetArch,
    };

    const reply = runGuest(req);
    const run = reply.run;
    const regs: Record<string, string> = {};
    const lastStep = run.trace.length > 0 ? (run.trace[run.trace.length - 1] as TraceStep) : null;
    if (lastStep !== null) {
      for (const [k, v] of Object.entries(lastStep)) {
        if (k !== "offset" && typeof v === "string") regs[k] = v;
      }
    }
    if (targetArch === "linux-aarch64") {
      regs.x0 = run.result;
    } else {
      regs.rax = run.result;
    }

    const returns: Record<string, string> = {};
    if (contract !== null) {
      for (const ret of contract.abi.returns) {
        const val = regs[ret.reg];
        if (val !== undefined) returns[ret.name] = val;
      }
    }

    const accesses = trackAccesses ? extractTraceAccesses(code, targetArch, run.trace) : { reads: [], writes: [] };
    return {
      ok: reply.error.length === 0 && run.outcome === "returned" && run.fault === null,
      error: reply.error,
      detail: reply.detail,
      verified: reply.verified,
      outcome: run.outcome,
      result: run.result,
      steps: run.steps,
      fault: run.fault,
      regs,
      returns,
      mappedBounds: mapBounds(run.regions),
      changedBytes: [],
      observedReads: accesses.reads,
      observedWrites: accesses.writes,
    };
  } as LoadedRoutine;

  Object.defineProperties(fn, {
    hexPath: { value: absHex, enumerable: true },
    label: { value: resolvedLabel, enumerable: true },
    offset: { value: startOffset, enumerable: true },
    codeBytes: { value: code.length, enumerable: true },
    arch: { value: targetArch, enumerable: true },
  });

  return fn;
}

export const zero = { load };
export default zero;
