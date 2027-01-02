/**
 * Experimental proof integration bridge for `zero --experimental=prove lsp` (Roadmap v3 Section 5.2).
 *
 * Kept strictly under `src/experimental/prove/` and injected into `src/lsp/server.ts` exclusively
 * from `src/cli.ts` when `--experimental=prove` is active, so `src/lsp/` never imports
 * `src/experimental/` and default `zero lsp` behavior stays byte-for-byte unchanged.
 *
 * Guarantees:
 *  - Writes 0 bytes to disk (strictly read-only cache lookup with `touchMtime = false`, and
 *    `--no-cache` on `didSave` and `zero.proveRange`).
 *  - `didOpen`, `didChange`, and `textDocument/hover` never spawn a solver and answer in <= 20 ms.
 *  - A 1-byte edit to a cached-`PROVED` routine immediately marks it `STALE`; saving runs
 *    read-only incremental re-proving and publishes `PROVED` or `REFUTED` diagnostics mapped to
 *    exact `.hex` lines.
 */
import { createHash } from "node:crypto";
import { closeSync, constants, existsSync, fstatSync, lstatSync, openSync, readSync, statSync } from "node:fs";
import { basename, dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import { archById, DEFAULT_ARCH, type ArchDescriptor } from "../../arch/descriptor.ts";
import { asArr, asBool, asObj, asString, objGet, parseJson } from "../../catalog/json.ts";
import { resolveLspWasmTarget, type Diagnostic, type Position, type Range } from "../../lsp/handlers.ts";
import type { JsonObject, JsonValue } from "../../lsp/protocol.ts";
import { PROVE_RANGE_COMMAND, runLspServer, type LspProofHook } from "../../lsp/server.ts";
import { decodeWasmModule } from "../../wasm/decode.ts";
import type { WasmTargetId } from "../../wasm/types.ts";
import { parseLineByteColumns } from "../../verify/parse-hex.ts";
import { parseHexWithGaps, type ByteSourceMap, type SourceLine } from "../../verify/source-map.ts";
import { discoverAnatomyProofTarget } from "./anatomy.ts";
import { defaultProveCacheDir } from "./cache.ts";
import { checkProveCacheReadOnly, parseContiguousWasmHex, runProveReadOnly } from "./cli.ts";
import { parseProofHints } from "./hints.ts";
import { buildProofScaffold } from "./scaffold.ts";
import { parseAndValidateSpec } from "./schema.ts";

export type LspProofStatus = "PROVED" | "STALE" | "REFUTED" | "UNPROVED";

export type LspProofHookOptions = {
  cacheDir?: string;
  timeoutMs?: number;
};

type LspProofTarget = "linux-x86_64" | "linux-aarch64" | "wasm32" | "wasm64" | "wasm32-threads" | "wasm64-threads";

export type WasmFuncSelection =
  | {
      readonly ok: true;
      readonly selector: string;
      readonly funcIndex: number;
      readonly byteStart: number;
      readonly byteEnd: number;
    }
  | {
      readonly ok: false;
      readonly reason: string;
    };

type DiscoveredProofBundle = {
  target: LspProofTarget;
  hexPath: string;
  specPath: string;
  contractPath: string | null;
  hintsPath: string | null;
  wasmFuncSelection?: WasmFuncSelection | null;
};

type SavedProofEntry = {
  bundleKey: string;
  status: LspProofStatus;
  verdict: string;
  code: string;
  message: string;
  failingOffset: number | null;
  solver: string | null;
  profile: string | null;
  vcSetSha256: string | null;
  receiptJson: string;
};

type CutpointInfo = {
  label: string;
  offset: number;
};

const PROOF_SOURCE = "zero-prove";
export const MAX_LSP_COMPANION_BYTES = 1_048_576;
export const MAX_LSP_HEX_EXPANDED_BYTES = 65_536;

const O_NOFOLLOW_FLAG: number = process.platform === "win32" ? 0 : constants.O_NOFOLLOW;
const O_NONBLOCK_FLAG: number = process.platform === "win32" ? 0 : constants.O_NONBLOCK;
const REGULAR_READ_FLAGS: number = constants.O_RDONLY | O_NONBLOCK_FLAG | O_NOFOLLOW_FLAG;

/**
 * Reads a regular non-symlink UTF-8 file strictly bounded by `maxBytes`, checking `fstatSync`
 * before allocating so huge companion files cannot exhaust memory.
 */
function readBoundedCompanionUtf8(path: string, maxBytes: number = MAX_LSP_COMPANION_BYTES): string | null {
  let fd = -1;
  try {
    const lst = lstatSync(path);
    if (lst.isSymbolicLink() || !lst.isFile() || lst.size < 0 || lst.size > maxBytes) {
      return null;
    }
    fd = openSync(path, REGULAR_READ_FLAGS);
    const st = fstatSync(fd);
    if (!st.isFile() || st.size < 0 || st.size > maxBytes) {
      return null;
    }
    if (st.size === 0) return "";
    const buf = Buffer.allocUnsafe(st.size);
    let offset = 0;
    while (offset < st.size) {
      const n = readSync(fd, buf, offset, st.size - offset, null);
      if (n <= 0) break;
      offset += n;
    }
    return buf.subarray(0, offset).toString("utf8");
  } catch {
    return null;
  } finally {
    if (fd >= 0) {
      try {
        closeSync(fd);
      } catch {
        // Ignore close failure
      }
    }
  }
}

function uriToSafeFilePath(uri: string): string | null {
  if (!uri.startsWith("file://")) return null;
  let fsPath: string;
  try {
    fsPath = fileURLToPath(uri);
  } catch {
    return null;
  }
  try {
    const st = lstatSync(fsPath);
    if (st.isSymbolicLink() || !st.isFile()) return null;
  } catch {
    return null;
  }
  return fsPath;
}

function isRegularNonSymlink(path: string): boolean {
  try {
    if (!existsSync(path)) return false;
    const st = lstatSync(path);
    return !st.isSymbolicLink() && st.isFile();
  } catch {
    return false;
  }
}

function archToTarget(arch: ArchDescriptor, wasmTarget?: WasmTargetId | null): LspProofTarget {
  if (wasmTarget !== undefined && wasmTarget !== null) {
    const is64 = wasmTarget.startsWith("wasm64");
    const isThreads = wasmTarget.endsWith("-threads");
    if (is64 && isThreads) return "wasm64-threads";
    if (is64) return "wasm64";
    if (isThreads) return "wasm32-threads";
    return "wasm32";
  }
  return arch.id === "linux-aarch64" ? "linux-aarch64" : "linux-x86_64";
}

function isWasmProofTarget(target: LspProofTarget): boolean {
  return target === "wasm32" || target === "wasm64" || target === "wasm32-threads" || target === "wasm64-threads";
}

function wasmDecodeOptionsForTarget(target: LspProofTarget): { memory64: boolean; threads: boolean } {
  return {
    memory64: target === "wasm64" || target === "wasm64-threads",
    threads: target === "wasm32-threads" || target === "wasm64-threads",
  };
}

/**
 * Resolves the exact WebAssembly function to prove and its byte range `[byteStart, byteEnd)`.
 *
 * Security invariant: NEVER infers the first export of a multi-export / multi-function module.
 * Requires an explicit `func` selector in `spec.json` (validated by `parseAndValidateSpec`),
 * and fails closed (`"not proved: no function selected"`) when none is selected on a multi-export module.
 */
export function resolveWasmFuncSelection(
  specPath: string,
  hexPath: string,
  target: LspProofTarget,
  hexTextOverride?: string | null,
): WasmFuncSelection {
  let explicitSelector: string | null = null;
  const specText = readBoundedCompanionUtf8(specPath, MAX_LSP_COMPANION_BYTES);
  if (specText !== null) {
    const parsed = parseJson(specText);
    if (parsed.ok) {
      const obj = asObj(parsed.value);
      if (obj !== null) {
        const explicitFunc = asString(objGet(obj, "func"));
        if (explicitFunc !== null && explicitFunc.length > 0) {
          explicitSelector = explicitFunc;
        }
      }
    }
  }

  const hexText =
    hexTextOverride !== undefined && hexTextOverride !== null
      ? hexTextOverride
      : readBoundedCompanionUtf8(hexPath, MAX_LSP_COMPANION_BYTES);
  if (hexText === null || hexText.length > MAX_LSP_COMPANION_BYTES) {
    return { ok: false, reason: "not proved: unable to read WebAssembly hex module" };
  }
  const parsed = parseContiguousWasmHex(hexText);
  if (!parsed.ok) {
    return { ok: false, reason: `not proved: invalid WebAssembly hex module (${parsed.error})` };
  }
  const decoded = decodeWasmModule(parsed.bytes, wasmDecodeOptionsForTarget(target));
  if (!decoded.ok) {
    return { ok: false, reason: `not proved: WebAssembly decode failed (${decoded.message})` };
  }

  const mod = decoded.module;
  const funcExports: { name: string; index: number }[] = [];
  for (let i = 0; i < mod.exports.length; i++) {
    const exp = mod.exports[i];
    if (exp !== undefined && exp.kind === "func") {
      funcExports.push({ name: exp.name, index: exp.index });
    }
  }

  const findCodeRange = (funcIndex: number): { start: number; end: number } | null => {
    for (let i = 0; i < mod.codes.length; i++) {
      const body = mod.codes[i];
      if (body !== undefined && body.funcIndex === funcIndex) {
        return { start: body.sizeOffset, end: body.bodyOffset + body.bodySize };
      }
    }
    return null;
  };

  // 1. Explicit spec selector (`func` or `export`): resolve by export name or numeric funcIndex
  if (explicitSelector !== null) {
    for (let i = 0; i < funcExports.length; i++) {
      const fe = funcExports[i]!;
      if (fe.name === explicitSelector) {
        const range = findCodeRange(fe.index);
        if (range === null) {
          return { ok: false, reason: `not proved: exported function "${explicitSelector}" has no defined code body` };
        }
        return { ok: true, selector: fe.name, funcIndex: fe.index, byteStart: range.start, byteEnd: range.end };
      }
    }
    if (/^[0-9]+$/.test(explicitSelector)) {
      const idx = Number(explicitSelector);
      const range = findCodeRange(idx);
      if (range !== null) {
        return { ok: true, selector: explicitSelector, funcIndex: idx, byteStart: range.start, byteEnd: range.end };
      }
    }
    return { ok: false, reason: `not proved: selected function "${explicitSelector}" not found in module` };
  }

  // 2. Multi-export or multi-function module with no explicit `func` selector: FAIL CLOSED!
  if (funcExports.length > 1 || mod.codes.length > 1) {
    return {
      ok: false,
      reason: "not proved: no function selected (module has multiple exports/functions; specify func in spec)",
    };
  }

  // 4. Single-export, single-body module: bind strictly to that sole function's exact byte range
  if (funcExports.length === 1 && mod.codes.length === 1) {
    const fe = funcExports[0]!;
    const range = findCodeRange(fe.index);
    if (range !== null) {
      return { ok: true, selector: fe.name, funcIndex: fe.index, byteStart: range.start, byteEnd: range.end };
    }
  }

  return { ok: false, reason: "not proved: no function selected" };
}

function discoverBundleForHex(
  hexPath: string,
  arch: ArchDescriptor,
  wasmTarget?: WasmTargetId | null,
  hexTextOverride?: string | null,
): DiscoveredProofBundle | null {
  const target = archToTarget(arch, wasmTarget);
  const archTag =
    target === "linux-aarch64"
      ? "aarch64"
      : target === "linux-x86_64"
        ? "x86_64"
        : target;

  // 1. Catalog / anatomy bundle layout (`src/<arch>/<routine>.hex` + `spec.json` + `proof.json`)
  const disc = discoverAnatomyProofTarget({
    dir: null,
    hexPath,
    specPath: null,
    contractPath: null,
    hintsPath: null,
    arch: archTag,
    routine: null,
  });
  if (disc.ok && disc.hexPath !== null && disc.specPath !== null) {
    return {
      target,
      hexPath: disc.hexPath,
      specPath: disc.specPath,
      contractPath: disc.contractPath,
      hintsPath: disc.hintsPath,
      wasmFuncSelection: isWasmProofTarget(target)
        ? resolveWasmFuncSelection(disc.specPath, disc.hexPath, target, hexTextOverride)
        : null,
    };
  }

  // 2. Sibling `<stem>.spec.json` + optional `<stem>.<arch>.proof.json` / `<stem>.proof.json`
  const dir = dirname(hexPath);
  const file = basename(hexPath);
  const stem = file.endsWith(".hex") ? file.slice(0, file.length - 4) : file;
  const specCandidate = join(dir, stem + ".spec.json");
  const plainSpecCandidate = join(dir, "spec.json");
  const specPath = isRegularNonSymlink(specCandidate)
    ? specCandidate
    : isRegularNonSymlink(plainSpecCandidate)
      ? plainSpecCandidate
      : null;
  if (specPath === null) return null;

  const contractCandidate = join(dir, stem + ".contract.json");
  const plainContractCandidate = join(dir, "contract.json");
  const contractPath = isRegularNonSymlink(contractCandidate)
    ? contractCandidate
    : isRegularNonSymlink(plainContractCandidate)
      ? plainContractCandidate
      : null;

  const archHintsCandidate = join(dir, stem + "." + archTag + ".proof.json");
  const stemHintsCandidate = join(dir, stem + ".proof.json");
  const plainHintsCandidate = join(dir, "proof.json");
  const hintsPath = isRegularNonSymlink(archHintsCandidate)
    ? archHintsCandidate
    : isRegularNonSymlink(stemHintsCandidate)
      ? stemHintsCandidate
      : isRegularNonSymlink(plainHintsCandidate)
        ? plainHintsCandidate
        : null;

  return {
    target,
    hexPath,
    specPath,
    contractPath,
    hintsPath,
    wasmFuncSelection: isWasmProofTarget(target)
      ? resolveWasmFuncSelection(specPath, hexPath, target, hexTextOverride)
      : null,
  };
}

function buildProveCliArgs(
  bundle: DiscoveredProofBundle,
  cacheDir: string,
  timeoutMs: number,
  noCache: boolean,
): string[] {
  const args: string[] = [
    "--target=" + bundle.target,
    "--hex=" + bundle.hexPath,
    "--spec=" + bundle.specPath,
    "--solver=z3",
    "--timeout-ms=" + String(timeoutMs),
  ];
  if (isWasmProofTarget(bundle.target)) {
    const sel = bundle.wasmFuncSelection;
    if (sel !== undefined && sel !== null && sel.ok) {
      args.push("--func=" + sel.selector);
    }
  }
  if (bundle.contractPath !== null) args.push("--contract=" + bundle.contractPath);
  if (bundle.hintsPath !== null) args.push("--hints=" + bundle.hintsPath);
  if (noCache) {
    args.push("--no-cache");
  } else {
    args.push("--cache-dir=" + cacheDir);
  }
  return args;
}

function sha256OfHexText(text: string, file: string): string | null {
  if (text.length > MAX_LSP_COMPANION_BYTES) return null;
  const parsed = parseHexWithGaps(text, file, MAX_LSP_HEX_EXPANDED_BYTES);
  if (!parsed.ok) return null;
  const buf = Buffer.allocUnsafe(parsed.map.bytes.length);
  for (let i = 0; i < parsed.map.bytes.length; i++) {
    buf[i] = (parsed.map.bytes[i] as number) & 0xff;
  }
  return "sha256:" + createHash("sha256").update(buf).digest("hex");
}

type CompanionTexts = {
  specText: string;
  contractText: string | null;
  hintsText: string | null;
};

function loadBoundedCompanions(bundle: DiscoveredProofBundle): CompanionTexts | null {
  const specText = readBoundedCompanionUtf8(bundle.specPath, MAX_LSP_COMPANION_BYTES);
  if (specText === null) return null;
  let contractText: string | null = null;
  if (bundle.contractPath !== null) {
    contractText = readBoundedCompanionUtf8(bundle.contractPath, MAX_LSP_COMPANION_BYTES);
    if (contractText === null) return null;
  }
  let hintsText: string | null = null;
  if (bundle.hintsPath !== null) {
    hintsText = readBoundedCompanionUtf8(bundle.hintsPath, MAX_LSP_COMPANION_BYTES);
    if (hintsText === null) return null;
  }
  return { specText, contractText, hintsText };
}

function computeBundleKey(
  target: LspProofTarget,
  hexSha: string,
  companions: CompanionTexts,
): string {
  const h = createHash("sha256");
  h.update("target:");
  h.update(target);
  h.update("\0hex:");
  h.update(hexSha);
  h.update("\0spec:");
  h.update(companions.specText);
  h.update("\0contract:");
  h.update(companions.contractText ?? "");
  h.update("\0hints:");
  h.update(companions.hintsText ?? "");
  return "sha256:" + h.digest("hex");
}

function lineRangeForLineIndex(text: string, zeroBasedLine: number): Range {
  const lines = text.split("\n");
  const clamped = Math.max(0, Math.min(zeroBasedLine, Math.max(0, lines.length - 1)));
  const len = (lines[clamped] ?? "").length;
  return {
    start: { line: clamped, character: 0 },
    end: { line: clamped, character: Math.max(1, len) },
  };
}

function findLineForOffset(map: ByteSourceMap | null, offset: number | null): number {
  if (map === null || map.lines.length === 0) return 0;
  if (offset === null) {
    for (let i = 0; i < map.lines.length; i++) {
      const ln = map.lines[i] as SourceLine;
      if (ln.endByte > ln.startByte) return Math.max(0, ln.line - 1);
    }
    return 0;
  }
  for (let i = 0; i < map.lines.length; i++) {
    const ln = map.lines[i] as SourceLine;
    if (offset >= ln.startByte && offset < ln.endByte) {
      return Math.max(0, ln.line - 1);
    }
  }
  return Math.max(0, (map.lines[0] as SourceLine).line - 1);
}

/**
 * Resolves the exact byte offset at `position` using `parseLineByteColumns` from the real hex
 * parser (`parse-hex.ts`), respecting Unicode whitespace and `map.wordOrder` (`bytes` or `le32`).
 * Fails closed (`null`) for any ambiguous position (whitespace, ruler, comment, or parse mismatch).
 */
function offsetAtPosition(map: ByteSourceMap | null, position: Position): number | null {
  if (map === null) return null;
  if (!Number.isInteger(position.line) || !Number.isInteger(position.character)) return null;
  if (position.line < 0 || position.character < 0) return null;
  const targetOneBased = position.line + 1;
  let rec: SourceLine | null = null;
  for (let i = 0; i < map.lines.length; i++) {
    const ln = map.lines[i] as SourceLine;
    if (ln.line === targetOneBased) {
      rec = ln;
      break;
    }
  }
  if (rec === null || rec.endByte <= rec.startByte) return null;
  const lineWordOrder =
    map.lineWordOrders !== undefined && rec.line >= 1 && rec.line <= map.lineWordOrders.length
      ? (map.lineWordOrders[rec.line - 1] ?? map.wordOrder)
      : map.wordOrder;
  const cols = parseLineByteColumns(rec.rawText, lineWordOrder);
  const expectedCount = rec.endByte - rec.startByte;
  if (cols === null || cols.length !== expectedCount) return null;
  let matched: number | null = null;
  for (let k = 0; k < cols.length; k++) {
    const col = cols[k] as number;
    if (position.character >= col && position.character < col + 2) {
      if (matched !== null) return null; // ambiguous
      matched = rec.startByte + k;
    }
  }
  return matched;
}

function loadCutpointsFromCompanions(companions: CompanionTexts): CutpointInfo[] {
  if (companions.hintsText === null) return [];
  try {
    const specRes = parseAndValidateSpec(companions.specText, companions.contractText);
    if (!specRes.ok) return [];
    const hintsRes = parseProofHints(companions.hintsText, specRes.spec);
    if (!hintsRes.ok) return [];
    const out: CutpointInfo[] = [];
    for (let i = 0; i < hintsRes.hints.invariants.length; i++) {
      const inv = hintsRes.hints.invariants[i]!;
      out.push({ label: inv.label ?? `inv_${String(i)}`, offset: inv.offset });
    }
    return out;
  } catch {
    return [];
  }
}

function findMissingLoopHeaders(
  bundle: DiscoveredProofBundle,
  text: string,
  cutpoints: readonly CutpointInfo[],
): number[] {
  if (bundle.target !== "linux-x86_64" && bundle.target !== "linux-aarch64") return [];
  if (text.length > MAX_LSP_COMPANION_BYTES) return [];
  const parsed = parseHexWithGaps(text, bundle.hexPath, MAX_LSP_HEX_EXPANDED_BYTES);
  if (!parsed.ok) return [];
  const sc = buildProofScaffold({
    target: bundle.target,
    bytes: parsed.map.bytes,
    spec: null,
    contract: null,
  });
  if (!sc.ok) return [];
  const covered = new Set<number>();
  for (let i = 0; i < cutpoints.length; i++) covered.add(cutpoints[i]!.offset);
  const missing: number[] = [];
  for (let i = 0; i < sc.report.analysis.loops.length; i++) {
    const hdr = sc.report.analysis.loops[i]!.header_offset;
    if (!covered.has(hdr)) missing.push(hdr);
  }
  return missing;
}

export function extractReceiptMeta(jsonText: string): {
  ok: boolean;
  verdict: string;
  code: string;
  message: string;
  solver: string | null;
  profile: string | null;
  vcSetSha256: string | null;
  failingOffset: number | null;
} {
  const parsed = parseJson(jsonText);
  if (!parsed.ok) {
    return {
      ok: false,
      verdict: "ERROR",
      code: "prove-parse-error",
      message: "could not parse proof receipt",
      solver: null,
      profile: null,
      vcSetSha256: null,
      failingOffset: null,
    };
  }
  const obj = asObj(parsed.value);
  if (obj === null) {
    return {
      ok: false,
      verdict: "ERROR",
      code: "prove-parse-error",
      message: "proof receipt is not an object",
      solver: null,
      profile: null,
      vcSetSha256: null,
      failingOffset: null,
    };
  }
  const rawOk = asBool(objGet(obj, "ok")) === true;
  const rawVerdict = asString(objGet(obj, "verdict"));
  const solver = asString(objGet(obj, "solver"));
  const profile = asString(objGet(obj, "profile"));
  const vcSetSha256 = asString(objGet(obj, "vc_set_sha256"));
  if (rawVerdict === null || rawVerdict.length === 0) {
    return {
      ok: false,
      verdict: "ERROR",
      code: "prove-missing-verdict",
      message: "proof receipt is missing an explicit verdict",
      solver,
      profile,
      vcSetSha256,
      failingOffset: null,
    };
  }
  const isPositiveVerdict =
    rawVerdict === "PROVED" ||
    rawVerdict === "FUNCTIONAL_PROVED" ||
    rawVerdict === "SIDE_CHANNEL_PROVED";
  if (isPositiveVerdict && (solver === "none" || profile === "smt-only")) {
    return {
      ok: false,
      verdict: "UNPROVED",
      code: profile === "smt-only" ? "prove-smt-only-refused" : "prove-no-solver",
      message:
        profile === "smt-only"
          ? "smt-only receipt is not accepted as proved"
          : "receipt without an active solver is not accepted as proved",
      solver,
      profile,
      vcSetSha256,
      failingOffset: null,
    };
  }
  const ok = rawOk && isPositiveVerdict;
  const verdict = rawVerdict;
  const code = asString(objGet(obj, "code")) ?? (ok ? "ok" : "prove-failed");
  let message = asString(objGet(obj, "message")) ?? "";
  const offNode = objGet(obj, "offset");
  let failingOffset: number | null = offNode !== null && offNode.kind === "num" ? offNode.value : null;

  const vcs = asArr(objGet(obj, "vcs"));
  if (vcs !== null) {
    for (let i = 0; i < vcs.length; i++) {
      const vcObj = asObj(vcs[i]!);
      if (vcObj === null) continue;
      const st = asString(objGet(vcObj, "status"));
      if (st !== null && st !== "unsat") {
        const vcName = asString(objGet(vcObj, "name")) ?? "vc";
        const detail = asString(objGet(vcObj, "detail")) ?? "";
        if (message.length === 0) {
          message = detail.length > 0 ? `${vcName}: ${detail}` : `${vcName} (${st})`;
        }
        if (failingOffset === null) {
          const hexOff = vcName.match(/0x([0-9a-fA-F]+)/);
          if (hexOff !== null) {
            failingOffset = parseInt(hexOff[1] as string, 16);
          }
        }
        break;
      }
    }
  }
  if (message.length === 0) {
    message = ok ? "Proof verified" : `Proof ${verdict} (${code})`;
  }
  return { ok, verdict, code, message, solver, profile, vcSetSha256, failingOffset };
}

type CachedViewResult = {
  bundle: DiscoveredProofBundle;
  status: LspProofStatus;
  message: string;
  failingOffset: number | null;
  solver: string | null;
  profile: string | null;
  vcSetSha256: string | null;
  cached: boolean;
  cutpoints: CutpointInfo[];
};

function safeMtimeMs(path: string | null): number {
  if (path === null) return -1;
  try {
    return Math.floor(statSync(path).mtimeMs);
  } catch {
    return -1;
  }
}

/**
 * Creates a strictly read-only `LspProofHook` for `zero --experimental=prove lsp`.
 */
export function createExperimentalLspProofHook(opts?: LspProofHookOptions): LspProofHook {
  const cacheDir = opts?.cacheDir ?? defaultProveCacheDir();
  const timeoutMs = opts?.timeoutMs ?? 5_000;

  const lastProvedKeyByUri = new Map<string, string>();
  const savedVerdictByUri = new Map<string, SavedProofEntry>();
  const viewCacheByUri = new Map<string, { sig: string; view: CachedViewResult }>();

  function resolveCachedView(
    uri: string,
    text: string,
    arch: ArchDescriptor,
    wasmTarget?: WasmTargetId | null,
  ): CachedViewResult | null {
    const hexPath = uriToSafeFilePath(uri);
    if (hexPath === null) return null;
    const bundle = discoverBundleForHex(hexPath, arch, wasmTarget, text);
    if (bundle === null) return null;

    if (
      bundle.wasmFuncSelection !== undefined &&
      bundle.wasmFuncSelection !== null &&
      bundle.wasmFuncSelection.ok === false
    ) {
      return {
        bundle,
        status: "UNPROVED",
        message: bundle.wasmFuncSelection.reason,
        failingOffset: null,
        solver: null,
        profile: null,
        vcSetSha256: null,
        cached: false,
        cutpoints: [],
      };
    }

    const companions = loadBoundedCompanions(bundle);
    if (companions === null) {
      return {
        bundle,
        status: "UNPROVED",
        message: `Companion spec/contract/hints file exceeds ${String(MAX_LSP_COMPANION_BYTES)} byte limit or is unreadable`,
        failingOffset: null,
        solver: null,
        profile: null,
        vcSetSha256: null,
        cached: false,
        cutpoints: [],
      };
    }

    const currentHexSha = sha256OfHexText(text, hexPath);
    if (currentHexSha === null) {
      return {
        bundle,
        status: lastProvedKeyByUri.has(uri) ? "STALE" : "UNPROVED",
        message: `Hex document is invalid or exceeds ${String(MAX_LSP_HEX_EXPANDED_BYTES)} byte expanded limit`,
        failingOffset: null,
        solver: null,
        profile: null,
        vcSetSha256: null,
        cached: false,
        cutpoints: loadCutpointsFromCompanions(companions),
      };
    }

    const currentBundleKey = computeBundleKey(bundle.target, currentHexSha, companions);
    const saved = savedVerdictByUri.get(uri);
    const savedSig = saved !== undefined ? saved.bundleKey + ":" + saved.status : "";
    const sig = bundle.target + "|" + currentBundleKey + "|" + String(safeMtimeMs(cacheDir)) + "|" + savedSig;

    const memo = viewCacheByUri.get(uri);
    if (memo !== undefined && memo.sig === sig) {
      return memo.view;
    }

    const cutpoints = loadCutpointsFromCompanions(companions);
    const args = buildProveCliArgs(bundle, cacheDir, timeoutMs, false);

    // 1. Check in-memory didSave verdict keyed on composite (hex + spec + contract + hints)
    if (saved !== undefined && saved.bundleKey === currentBundleKey) {
      const view: CachedViewResult = {
        bundle,
        status: saved.status,
        message: saved.message,
        failingOffset: saved.failingOffset,
        solver: saved.solver,
        profile: saved.profile,
        vcSetSha256: saved.vcSetSha256,
        cached: false,
        cutpoints,
      };
      viewCacheByUri.set(uri, { sig, view });
      return view;
    }

    // 2. Check external proof cache (strictly read-only, no solver, no mtime touch)
    const probe = checkProveCacheReadOnly(args, text);
    if (probe.kind === "hit") {
      const meta = extractReceiptMeta(probe.json);
      if (meta.ok && (meta.verdict === "PROVED" || meta.verdict === "FUNCTIONAL_PROVED" || meta.verdict === "SIDE_CHANNEL_PROVED")) {
        lastProvedKeyByUri.set(uri, currentBundleKey);
        const view: CachedViewResult = {
          bundle,
          status: "PROVED",
          message: "Proof verified (cached)",
          failingOffset: null,
          solver: meta.solver,
          profile: meta.profile,
          vcSetSha256: meta.vcSetSha256,
          cached: true,
          cutpoints,
        };
        viewCacheByUri.set(uri, { sig, view });
        return view;
      }
    }

    // 3. Determine STALE vs UNPROVED: previously proved bundle key changed (hex, spec, contract, or hints)
    //    OR on-disk hex matches a cached PROVED receipt.
    const prevProvedKey = lastProvedKeyByUri.get(uri);
    if (prevProvedKey !== undefined && currentBundleKey !== prevProvedKey) {
      const view: CachedViewResult = {
        bundle,
        status: "STALE",
        message: "Proof is STALE after edit — save to re-prove",
        failingOffset: null,
        solver: null,
        profile: probe.kind === "miss" ? probe.profile : null,
        vcSetSha256: probe.kind === "miss" ? probe.vcSetSha256 : null,
        cached: false,
        cutpoints,
      };
      viewCacheByUri.set(uri, { sig, view });
      return view;
    }

    const diskText = readBoundedCompanionUtf8(hexPath, MAX_LSP_COMPANION_BYTES);
    if (diskText !== null) {
      const diskSha = sha256OfHexText(diskText, hexPath);
      if (diskSha !== null && diskSha !== currentHexSha) {
        const diskProbe = checkProveCacheReadOnly(args, diskText);
        if (diskProbe.kind === "hit") {
          lastProvedKeyByUri.set(uri, computeBundleKey(bundle.target, diskSha, companions));
          const view: CachedViewResult = {
            bundle,
            status: "STALE",
            message: "Proof is STALE after edit — save to re-prove",
            failingOffset: null,
            solver: null,
            profile: probe.kind === "miss" ? probe.profile : null,
            vcSetSha256: probe.kind === "miss" ? probe.vcSetSha256 : null,
            cached: false,
            cutpoints,
          };
          viewCacheByUri.set(uri, { sig, view });
          return view;
        }
      }
    }

    const view: CachedViewResult = {
      bundle,
      status: "UNPROVED",
      message: "Routine is UNPROVED (no cached proof receipt)",
      failingOffset: null,
      solver: null,
      profile: probe.kind === "miss" ? probe.profile : null,
      vcSetSha256: probe.kind === "miss" ? probe.vcSetSha256 : null,
      cached: false,
      cutpoints,
    };
    viewCacheByUri.set(uri, { sig, view });
    return view;
  }

  function buildDiagnosticsFromView(
    text: string,
    map: ByteSourceMap | null,
    view: NonNullable<ReturnType<typeof resolveCachedView>>,
  ): Diagnostic[] {
    const out: Diagnostic[] = [];
    if (view.status === "PROVED") {
      return out;
    }
    if (view.status === "REFUTED") {
      const lineIdx = findLineForOffset(map, view.failingOffset);
      out.push({
        range: lineRangeForLineIndex(text, lineIdx),
        severity: 1,
        source: PROOF_SOURCE,
        code: "prove-refuted",
        message: "REFUTED: " + view.message,
      });
      return out;
    }
    if (view.status === "STALE") {
      const lineIdx = findLineForOffset(map, null);
      out.push({
        range: lineRangeForLineIndex(text, lineIdx),
        severity: 2,
        source: PROOF_SOURCE,
        code: "prove-stale",
        message: view.message,
      });
    } else {
      const lineIdx = findLineForOffset(map, null);
      out.push({
        range: lineRangeForLineIndex(text, lineIdx),
        severity: 3,
        source: PROOF_SOURCE,
        code: "prove-unproved",
        message: view.message,
      });
    }

    // Also map missing-invariant loop headers to their exact .hex lines
    const missingHeaders = findMissingLoopHeaders(view.bundle, text, view.cutpoints);
    for (let i = 0; i < missingHeaders.length; i++) {
      const hdr = missingHeaders[i] as number;
      const lineIdx = findLineForOffset(map, hdr);
      out.push({
        range: lineRangeForLineIndex(text, lineIdx),
        severity: 2,
        source: PROOF_SOURCE,
        code: "prove-missing-invariant",
        message: `Loop header at 0x${hdr.toString(16)} has no invariant in proof.json`,
      });
    }
    return out;
  }

  return {
    diagnosticsForDocument(uri, text, map, arch, wasmTarget) {
      const view = resolveCachedView(uri, text, arch, wasmTarget);
      if (view === null) return [];
      return buildDiagnosticsFromView(text, map, view);
    },

    hoverSummaryForPosition(uri, text, map, position, arch, wasmTarget) {
      const view = resolveCachedView(uri, text, arch, wasmTarget);
      if (view === null) return null;

      const hoveredOff = offsetAtPosition(map, position);
      const sel = view.bundle.wasmFuncSelection;
      if (sel !== undefined && sel !== null) {
        if (sel.ok === false) {
          return `**Proof:** \`UNPROVED\`\n- detail: ${sel.reason}`;
        }
        if (hoveredOff === null || hoveredOff < sel.byteStart || hoveredOff >= sel.byteEnd) {
          return (
            `**Proof:** \`UNPROVED\`\n` +
            `- detail: not proved: cursor is outside proved function \`${sel.selector}\` (func #${String(sel.funcIndex)}, bytes 0x${sel.byteStart.toString(16)}..0x${sel.byteEnd.toString(16)})`
          );
        }
      }

      const lines: string[] = [];
      const tag = view.cached ? `${view.status} (cached)` : view.status;
      if (sel !== undefined && sel !== null && sel.ok) {
        lines.push(`**Proof:** \`${tag}\` (func \`${sel.selector}\` #${String(sel.funcIndex)})`);
      } else {
        lines.push(`**Proof:** \`${tag}\``);
      }
      if (view.profile !== null) lines.push(`- profile: \`${view.profile}\``);
      if (view.solver !== null) lines.push(`- solver: \`${view.solver}\``);
      if (view.vcSetSha256 !== null) lines.push(`- vc_set: \`${view.vcSetSha256}\``);
      if (view.status !== "PROVED") lines.push(`- detail: ${view.message}`);

      if (hoveredOff !== null) {
        for (let i = 0; i < view.cutpoints.length; i++) {
          const cp = view.cutpoints[i]!;
          if (cp.offset === hoveredOff) {
            lines.push(`- cutpoint: \`${cp.label}\` at \`0x${cp.offset.toString(16)}\``);
          }
        }
      }
      return lines.join("\n");
    },

    onDidSave(uri, text, map, arch, wasmTarget) {
      const hexPath = uriToSafeFilePath(uri);
      if (hexPath === null) return [];
      const bundle = discoverBundleForHex(hexPath, arch, wasmTarget, text);
      if (bundle === null) return [];

      if (
        bundle.wasmFuncSelection !== undefined &&
        bundle.wasmFuncSelection !== null &&
        bundle.wasmFuncSelection.ok === false
      ) {
        return buildDiagnosticsFromView(text, map, {
          bundle,
          status: "UNPROVED",
          message: bundle.wasmFuncSelection.reason,
          failingOffset: null,
          solver: null,
          profile: null,
          vcSetSha256: null,
          cached: false,
          cutpoints: [],
        });
      }

      const companions = loadBoundedCompanions(bundle);
      if (companions === null) {
        return buildDiagnosticsFromView(text, map, {
          bundle,
          status: "UNPROVED",
          message: `Companion spec/contract/hints file exceeds ${String(MAX_LSP_COMPANION_BYTES)} byte limit or is unreadable`,
          failingOffset: null,
          solver: null,
          profile: null,
          vcSetSha256: null,
          cached: false,
          cutpoints: [],
        });
      }

      const currentHexSha = sha256OfHexText(text, hexPath);
      const cutpoints = loadCutpointsFromCompanions(companions);
      if (currentHexSha === null) {
        return buildDiagnosticsFromView(text, map, {
          bundle,
          status: "UNPROVED",
          message: `Hex document is invalid or exceeds ${String(MAX_LSP_HEX_EXPANDED_BYTES)} byte expanded limit`,
          failingOffset: null,
          solver: null,
          profile: null,
          vcSetSha256: null,
          cached: false,
          cutpoints,
        });
      }

      const currentBundleKey = computeBundleKey(bundle.target, currentHexSha, companions);
      const args = buildProveCliArgs(bundle, cacheDir, timeoutMs, true);
      const res = runProveReadOnly(args, text);
      const rawJson = res.json ?? "";
      const meta = extractReceiptMeta(rawJson);

      const status: LspProofStatus =
        res.status === 0 && meta.ok && meta.verdict === "PROVED"
          ? "PROVED"
          : meta.verdict === "REFUTED"
            ? "REFUTED"
            : "UNPROVED";
      viewCacheByUri.delete(uri);
      if (status === "PROVED") lastProvedKeyByUri.set(uri, currentBundleKey);
      savedVerdictByUri.set(uri, {
        bundleKey: currentBundleKey,
        status,
        verdict: meta.verdict,
        code: meta.code,
        message: meta.message,
        failingOffset: meta.failingOffset,
        solver: meta.solver,
        profile: meta.profile,
        vcSetSha256: meta.vcSetSha256,
        receiptJson: rawJson,
      });

      return buildDiagnosticsFromView(text, map, {
        bundle,
        status,
        message: meta.message,
        failingOffset: meta.failingOffset,
        solver: meta.solver,
        profile: meta.profile,
        vcSetSha256: meta.vcSetSha256,
        cached: false,
        cutpoints,
      });
    },

    onDidClose(uri) {
      lastProvedKeyByUri.delete(uri);
      savedVerdictByUri.delete(uri);
      viewCacheByUri.delete(uri);
    },

    proveRange(uri, text, line, arch, wasmTarget) {
      const hexPath = uriToSafeFilePath(uri);
      if (hexPath === null) {
        return {
          ok: false,
          command: PROVE_RANGE_COMMAND,
          reads_only: true,
          uri,
          line,
          code: "prove-lsp-invalid-uri",
          message: "URI must point to an existing non-symlink local .hex file",
          verdict: "ERROR",
          receipt: null,
        };
      }
      const bundle = discoverBundleForHex(hexPath, arch, wasmTarget, text);
      if (bundle === null) {
        return {
          ok: false,
          command: PROVE_RANGE_COMMAND,
          reads_only: true,
          uri,
          line,
          code: "prove-lsp-no-spec",
          message: "no sibling spec.json found for this .hex document",
          verdict: "UNPROVED",
          receipt: null,
        };
      }
      if (
        bundle.wasmFuncSelection !== undefined &&
        bundle.wasmFuncSelection !== null &&
        bundle.wasmFuncSelection.ok === false
      ) {
        return {
          ok: false,
          command: PROVE_RANGE_COMMAND,
          reads_only: true,
          uri,
          line,
          status: "UNPROVED",
          verdict: "UNPROVED",
          code: "prove-lsp-no-function-selected",
          message: bundle.wasmFuncSelection.reason,
          receipt: null,
        };
      }

      const companions = loadBoundedCompanions(bundle);
      if (companions === null) {
        return {
          ok: false,
          command: PROVE_RANGE_COMMAND,
          reads_only: true,
          uri,
          line,
          status: "UNPROVED",
          verdict: "ERROR",
          code: "prove-lsp-companion-too-large",
          message: `companion spec/contract/hints file exceeds ${String(MAX_LSP_COMPANION_BYTES)} byte limit or is unreadable`,
          receipt: null,
        };
      }

      const effectiveText = text !== null ? text : readBoundedCompanionUtf8(hexPath, MAX_LSP_COMPANION_BYTES);
      if (effectiveText === null || sha256OfHexText(effectiveText, hexPath) === null) {
        return {
          ok: false,
          command: PROVE_RANGE_COMMAND,
          reads_only: true,
          uri,
          line,
          status: "UNPROVED",
          verdict: "ERROR",
          code: "prove-lsp-hex-invalid-or-too-large",
          message: `hex document is invalid or exceeds ${String(MAX_LSP_HEX_EXPANDED_BYTES)} byte expanded limit`,
          receipt: null,
        };
      }
      const args = buildProveCliArgs(bundle, cacheDir, timeoutMs, true);
      const res = runProveReadOnly(args, effectiveText);
      const rawJson = res.json ?? "";
      const meta = extractReceiptMeta(rawJson);

      let receiptVal: JsonValue = null;
      if (rawJson.length > 0) {
        try {
          receiptVal = JSON.parse(rawJson) as JsonValue;
        } catch {
          receiptVal = null;
        }
      }

      const ok = res.status === 0 && meta.ok && meta.verdict === "PROVED";
      const status: LspProofStatus = ok ? "PROVED" : meta.verdict === "REFUTED" ? "REFUTED" : "UNPROVED";
      const out: JsonObject = {
        ok,
        command: PROVE_RANGE_COMMAND,
        reads_only: true,
        uri,
        line,
        status,
        verdict: meta.verdict,
        code: meta.code,
        message: meta.message,
        receipt: receiptVal,
      };
      return out;
    },
  };
}

/**
 * CLI entry point for `zero lsp --with-proofs [--target <id>] [--cache-dir <dir>] [--timeout-ms <ms>]`.
 */
export function runExperimentalProveLsp(args: readonly string[], version: string): number {
  let arch: ArchDescriptor = DEFAULT_ARCH;
  let wasmTarget: WasmTargetId | null = null;
  let cacheDir: string | undefined = undefined;
  let timeoutMs: number | undefined = undefined;

  for (let i = 0; i < args.length; i++) {
    const tok = args[i] as string;
    if (tok === "--with-proofs") {
      continue;
    }
    if (tok === "--target" || tok.startsWith("--target=")) {
      const val = tok === "--target" ? args[++i] : tok.slice("--target=".length);
      if (val === undefined || val.length === 0) {
        process.stderr.write(JSON.stringify({ ok: false, code: "usage", message: "missing value for --target" }) + "\n");
        return 2;
      }
      const resolvedWasm = resolveLspWasmTarget(val);
      if (resolvedWasm !== null) {
        wasmTarget = resolvedWasm;
      } else {
        const resolved = archById(val);
        if (resolved === null) {
          process.stderr.write(
            JSON.stringify({
              ok: false,
              code: "usage",
              message: "unknown target: " + val + " (supported: linux-x86_64, linux-aarch64, wasm32, wasm64, wasm32-*, wasm64-*)",
            }) + "\n",
          );
          return 2;
        }
        arch = resolved;
      }
    } else if (tok === "--cache-dir" || tok.startsWith("--cache-dir=")) {
      const val = tok === "--cache-dir" ? args[++i] : tok.slice("--cache-dir=".length);
      if (val === undefined || val.length === 0) {
        process.stderr.write(JSON.stringify({ ok: false, code: "usage", message: "missing value for --cache-dir" }) + "\n");
        return 2;
      }
      cacheDir = val;
    } else if (tok === "--timeout-ms" || tok.startsWith("--timeout-ms=")) {
      const val = tok === "--timeout-ms" ? args[++i] : tok.slice("--timeout-ms=".length);
      const n = val !== undefined ? Number(val) : NaN;
      if (!Number.isFinite(n) || n < 100 || n > 60_000) {
        process.stderr.write(JSON.stringify({ ok: false, code: "usage", message: "--timeout-ms must be in [100, 60000]" }) + "\n");
        return 2;
      }
      timeoutMs = n;
    } else {
      process.stderr.write(JSON.stringify({ ok: false, code: "usage", message: "unknown option for lsp: " + tok }) + "\n");
      return 2;
    }
  }

  const hookOpts: LspProofHookOptions = {};
  if (cacheDir !== undefined) hookOpts.cacheDir = cacheDir;
  if (timeoutMs !== undefined) hookOpts.timeoutMs = timeoutMs;
  const hook = createExperimentalLspProofHook(hookOpts);
  return runLspServer(version, arch, hook, wasmTarget);
}
