/**
 * A zerolang project on disk: the artifacts and the ranges that bound an edit.
 *
 * A project is untrusted input, so it holds no secret. The evaluator's receipt key
 * lives outside it (see `receipt/key.ts`), which is what makes a receipt the
 * evaluator's own: a receipt written by hand, copied from another project, or edited
 * afterwards fails authentication, and a key file placed in the project is ignored.
 */
import { existsSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";

import { DEFAULT_ARCH, SUPPORTED_ARCHS, archById, type ArchDescriptor } from "../arch/descriptor.ts";
import { defaultProfileForArch, profileForAbiForArch } from "../arch/dispatch.ts";
import { asArr, asBool, asObj, asSafeInt, asString, objGet, parseJson } from "../catalog/json.ts";
import { ABSENT_FILE_DIGEST, digestBytes, digestText } from "../receipt/receipt.ts";
import {
  MAX_HARDENING_IMAGE_BYTES,
  normalizeMaxImageBytes,
  type CatalogRange,
} from "../verify/elf.ts";
import { isProjectSupportedProfile } from "../verify/isa-policy.ts";
import { FUNC_V2_PROFILE, LEAF_PROFILE, MODULE_PROFILE, SIMD_PROFILE, type LeafProfile } from "../verify/isa-profile.ts";
import { MAX_ALLOWED_SYSCALLS, validateAllowedSyscalls } from "../verify/syscalls.ts";
import {
  RUN_ELF_DEFAULT_CEILING_ARM64,
  RUN_ELF_DEFAULT_CEILING_X64,
  isPermanentlyForbiddenSyscall,
  lookupSyscallCatalog,
} from "../verify/syscall-catalog.ts";
import { isWasmTarget, validateWasmTargetAndAbi, wasmTargetById } from "../wasm/targets.ts";
import { WASM_TARGETS, WASM_TRAP_BYTE } from "../wasm/types.ts";
import { validateSubRegionsStructure, type WasmMemorySubRegion } from "../wasm/verify-leaf.ts";

/** The catalog bundle a range holds: its name, its version, and the digest that pins it. */
export type CatalogRecord = {
  id: string;
  version: string;
  bundle_digest: string;
};

export type RangeKind = "code" | "data";
export type WasmDataSegmentMode = "active" | "passive";
export type WasmDataRangeAccess = "read" | "read_write";

/**
 * Optional cross-boundary secret-handling interface annotation on a code range.
 * Declares interface obligations checked during whole-image linking; never grants
 * `ct_timing` or `secret_erasure` proof axes on its own.
 */
export type RangeSecretInterface = {
  /** Whether this range accepts secret inputs across a cross-range call boundary (default false). */
  accepts_secret: boolean;
  /** Whether outgoing calls from this range pass secret values by default (default false). */
  passes_secret?: boolean;
  /** Optional explicit list of callee range_ids to which this range passes secret values. */
  secret_callees?: string[];
  /** When true, checked linking fails closed unless `ct_timing` holds on this range's effective axes. */
  requires_ct?: boolean;
  /** When true, checked linking fails closed unless `secret_erasure` holds on this range's effective axes. */
  requires_secret_erasure?: boolean;
};

export const MAX_SECRET_CALLEES = 1024;

export type RangeSpec = {
  range_id: string;
  file_offset: number;
  capacity: number;
  /**
   * The number of bytes the range actually holds. It is fixed when the project is
   * created, because an edit replaces bytes in place. A byte with the value 0xCC is
   * ordinary data: only this number says where the program ends.
   */
  used_length: number;
  allowed_edges: number[];
  /**
   * The catalog bundle placed into this range, when the range holds one. The bytes are the
   * bundle's and the record only names them: every command resolves the bundle from the
   * catalog and checks the digest before it reads a contract, so a hand-edited record
   * cannot loosen what a caller is held to.
   */
  catalog?: CatalogRecord;
  /**
   * Range kind (`"code"` by default; `"data"` for non-executable ELF headers/tables/metadata
   * or a WebAssembly Data section payload).
   */
  kind?: RangeKind;
  /** 0-based WebAssembly Data section segment index (required when `kind === "data"`). */
  wasm_data_segment?: number;
  /** WebAssembly data segment mode (`"active"` or `"passive"`; required when `kind === "data"`). */
  segment_mode?: WasmDataSegmentMode;
  /** Linear memory index for active WebAssembly data segments (defaults to `0`). */
  memory_index?: number;
  /** Linear-memory byte offset for active segments; `null` or omitted for passive segments. */
  memory_offset?: number | null;
  /** Optional access mode (`"read"` or `"read_write"`) checked against `memory_subregions`. */
  access?: WasmDataRangeAccess;
  /** Optional cross-boundary secret-handling interface annotation checked during whole-image linking. */
  secret_interface?: RangeSecretInterface;
};

export type ProjectFile = {
  schema: string;
  target: string;
  abi: string;
  ranges: RangeSpec[];
  /**
   * The catalog bundles the image carries, as the author wrote them. `verify-elf` reads
   * and validates this list, and it belongs to the image rather than to the range table:
   * a command that replaces the table writes this list back unchanged.
   */
  catalog_ranges?: CatalogRange[];
  /**
   * Optional wasm32 linear-memory sub-regions (`[{ name, base, size, access }]`).
   * Enforced by `zero verify --project` when target is a `wasm32-*` target; refused on
   * native ELF targets.
   */
  memory_subregions?: WasmMemorySubRegion[];
  /**
   * Optional per-project syscall allowlist of canonical Linux syscall names (`["read", "write", ...]`).
   * Enforced by `zero verify-elf` on native ELF targets: every authored `syscall` / `svc #0`
   * must carry a statically proved constant syscall number whose name is in this list.
   * Refused on `wasm32-*` targets.
   */
  allowed_syscalls?: string[];
};

export type Project = {
  dir: string;
  file: ProjectFile;
  intent: string;
  tests: string;
  /** `true` when `intent.md` was present on disk; `false` when tolerated as absent in non-evaluator verify. */
  intentPresent?: boolean;
  /** `true` when `tests/public.json` was present on disk; `false` when tolerated as absent in non-evaluator verify. */
  testsPresent?: boolean;
  app: number[];
};

export type LoadProjectOptions = {
  /**
   * Maximum accepted image size in bytes (`[MAX_IMAGE_BYTES, MAX_HARDENING_IMAGE_BYTES]`).
   * Defaults to `MAX_IMAGE_BYTES` (1 MiB).
   */
  maxImageBytes?: number;
  /**
   * When true (non-evaluator read-only verification commands), missing `intent.md` or
   * `tests/public.json` are recorded as absent (digest sentinel `ABSENT_FILE_DIGEST`)
   * rather than failing with `project-invalid`. Defaults to `false`.
   */
  allowMissingSpecFiles?: boolean;
};

export type Problem = { ok: false; code: string; message: string };

export const PROJECT_SCHEMA = "zerolang-project-v1";
export const DEFAULT_TARGET = "linux-x86_64";

export { ABSENT_FILE_DIGEST, MAX_HARDENING_IMAGE_BYTES };

export const KNOWN_TARGETS: readonly string[] = [
  ...SUPPORTED_ARCHS,
  ...WASM_TARGETS,
];

/**
 * The largest image a project may describe. `create` fills an image up to the furthest
 * range end, so an offset taken from a CLI token or from a hand-edited spec has to be
 * bounded by the profile, not by arithmetic on that token.
 */
export const MAX_IMAGE_BYTES = 1048576;

export function isKnownTarget(target: string): boolean {
  for (let i = 0; i < KNOWN_TARGETS.length; i++) {
    if (KNOWN_TARGETS[i] === target) {
      return true;
    }
  }
  return false;
}

export function defaultAbiForTarget(target: string): string | null {
  const arch = archById(target);
  if (arch !== null) {
    return defaultProfileForArch(arch).abi;
  }
  const wasm = wasmTargetById(target);
  return wasm === null ? null : wasm.defaultAbi;
}

export function trapByteForTarget(target: string): number {
  if (isWasmTarget(target)) {
    return WASM_TRAP_BYTE;
  }
  const arch = archById(target);
  if (arch !== null) {
    return arch.trapPattern[0] as number;
  }
  return LEAF_PROFILE.trapByte;
}

export type RangeBounds =
  | { ok: true; maxBytes: number; profileId: string }
  | { ok: false; code: string; message: string };

/** Resolves the slot capacity bound for a `(target, abi)` pair across native and wasm32 targets. */
export function rangeBoundsFor(target: string, abi: string): RangeBounds {
  const arch = archById(target);
  if (arch !== null) {
    if (!isProjectSupportedProfile(abi)) {
      return {
        ok: false,
        code: "profile-verify-only",
        message: `profile ${abi} is verify-only and is not supported for projects, ELF binaries, or functional proving`,
      };
    }
    const profile = profileForAbi(abi, arch);
    if (profile === null) {
      return { ok: false, code: "usage", message: `no verifier profile for abi ${abi}` };
    }
    return { ok: true, maxBytes: profile.maxLeafBytes, profileId: profile.id };
  }
  const wasm = validateWasmTargetAndAbi(target, abi);
  if (wasm.ok === false) {
    return { ok: false, code: wasm.code, message: wasm.message };
  }
  return { ok: true, maxBytes: wasm.profile.maxSlotBytes, profileId: wasm.profile.id };
}

/**
 * The profile a project's ABI names, or null when this build has no profile for it. A
 * range can only hold what its profile verifies, so the profile decides how large a
 * range may be: the leaf profile caps a range at its leaf size, and the SIMD profile
 * allows the larger slots its verifier accepts.
 */
export function profileForAbi(abi: string, arch: ArchDescriptor = DEFAULT_ARCH): LeafProfile | null {
  return profileForAbiForArch(arch, abi);
}

export function projectPath(dir: string): string {
  return join(dir, "project.json");
}

/**
 * The first pair of ranges that overlap, as a problem, or null. Ranges are disjoint slots
 * in one image: an overlap would let a write through one range change bytes the other
 * range's receipt covers, so `create` and `loadProject` both refuse it.
 *
 * The table is untrusted input and can hold as many entries as the image has bytes, so the
 * check sorts by offset and sweeps once. A project file with a hundred thousand entries
 * costs a sort and one pass, not every pair, before the receipt that describes it is
 * authenticated.
 */
export function rangeOverlap(ranges: readonly RangeSpec[]): Problem | null {
  const seen = new Set<string>();
  for (const range of ranges) {
    if (seen.has(range.range_id)) {
      return { ok: false, code: "usage", message: `two ranges are named ${range.range_id}` };
    }
    seen.add(range.range_id);
  }
  if (ranges.length < 2) {
    return null;
  }
  const ordered = ranges.slice().sort((left, right) => left.file_offset - right.file_offset);
  let furthest = ordered[0] as RangeSpec;
  for (let i = 1; i < ordered.length; i++) {
    const next = ordered[i] as RangeSpec;
    const furthestEnd = furthest.file_offset + furthest.capacity;
    if (next.file_offset < furthestEnd) {
      return {
        ok: false,
        code: "usage",
        message:
          `range ${furthest.range_id} at ${furthest.file_offset}..${furthestEnd} overlaps range ` +
          `${next.range_id} at ${next.file_offset}..${next.file_offset + next.capacity}`,
      };
    }
    if (next.file_offset + next.capacity > furthestEnd) {
      furthest = next;
    }
  }
  return null;
}

/** Maximum byte length of a range identifier. */
export const MAX_RANGE_ID_LENGTH = 64;

/**
 * Whether `id` is a safe range identifier: starts with an ASCII letter or digit and holds
 * only ASCII letters, digits, `.`, `_`, `/`, `@`, or `-` (with no `..`), up to 64
 * characters. Rejects leading `-`, whitespace, control characters, traversal, and shell
 * metacharacters.
 */
export function isSafeRangeId(id: string): boolean {
  return (
    id.length > 0 &&
    id.length <= MAX_RANGE_ID_LENGTH &&
    /^[A-Za-z0-9][A-Za-z0-9._/@-]*$/.test(id) &&
    id.indexOf("..") < 0
  );
}

/** Whether `path` contains NUL or ASCII control characters (including CR/LF). */
export function hasUnsafePathChars(path: string): boolean {
  for (let i = 0; i < path.length; i++) {
    const code = path.charCodeAt(i);
    if (code < 0x20 || code === 0x7f) {
      return true;
    }
  }
  return false;
}

/**
 * Quotes one CLI argument for the target platform's shell, or returns `null` when the
 * argument cannot be safely represented as a shell token (control characters on any
 * platform, or cmd.exe / PowerShell metacharacters and ambiguous escapes on `win32`).
 * Plain safe tokens stay unquoted.
 */
export function shellQuoteArgOrNull(arg: string, platform: string = process.platform): string | null {
  if (arg.length === 0 || hasUnsafePathChars(arg)) {
    return null;
  }
  if (platform === "win32") {
    if (/^[A-Za-z0-9_./:\\@+=,-]+$/.test(arg) && !arg.startsWith("-")) {
      return arg;
    }
    if (arg.endsWith("\\") || /[&|<>()^%!"`$;']/.test(arg)) {
      return null;
    }
    return '"' + arg + '"';
  }
  if (/^[A-Za-z0-9_./:@%+=,-]+$/.test(arg) && !arg.startsWith("-")) {
    return arg;
  }
  return "'" + arg.replace(/'/g, "'\\''") + "'";
}

/**
 * Quotes one CLI argument for the target platform's shell when it contains whitespace,
 * shell metacharacters, or a leading `-`. Plain safe tokens stay unquoted.
 */
export function shellQuoteArg(arg: string, platform: string = process.platform): string {
  const quoted = shellQuoteArgOrNull(arg, platform);
  if (quoted !== null) {
    return quoted;
  }
  if (platform === "win32") {
    return '"' + arg.replace(/[\r\n\0"]/g, "") + '"';
  }
  return "'" + arg.replace(/'/g, "'\\''") + "'";
}

export function parseRanges(
  texts: readonly string[],
  abi: string,
  target: string = DEFAULT_TARGET,
  maxImageBytes?: number,
): RangeSpec[] | Problem {
  const effectiveMaxImageBytes = normalizeMaxImageBytes(maxImageBytes);
  const bounds = rangeBoundsFor(target, abi);
  if (bounds.ok === false) {
    return { ok: false, code: "usage", message: bounds.message };
  }
  const ranges: RangeSpec[] = [];
  for (const text of texts) {
    // id:offset:capacity[:edge,edge|data]
    const parts = text.split(":");
    if (parts.length < 3) {
      return { ok: false, code: "usage", message: `range needs id:offset:capacity, got ${text}` };
    }
    const range_id = parts[0] as string;
    const file_offset = Number(parts[1]);
    const capacity = Number(parts[2]);
    if (range_id.length === 0 || Number.isInteger(file_offset) === false || Number.isInteger(capacity) === false) {
      return { ok: false, code: "usage", message: `range needs id:offset:capacity, got ${text}` };
    }
    if (!isSafeRangeId(range_id)) {
      return {
        ok: false,
        code: "usage",
        message: `range id "${range_id}" must start with an ASCII letter or digit and use only letters, digits, ., _, or -`,
      };
    }
    const isDataRange = parts.length === 4 && parts[3] === "data";
    const maxCap = isDataRange ? effectiveMaxImageBytes : bounds.maxBytes;
    if (file_offset < 0 || capacity <= 0 || capacity > maxCap) {
      return {
        ok: false,
        code: "capacity-overflow",
        message: `range ${range_id} has an impossible offset or capacity; profile ${bounds.profileId} caps a range at ${maxCap} bytes`,
      };
    }
    if (file_offset + capacity > effectiveMaxImageBytes) {
      return {
        ok: false,
        code: "capacity-overflow",
        message: `range ${range_id} ends at ${file_offset + capacity}, past the ${effectiveMaxImageBytes}-byte image bound`,
      };
    }
    const edges: number[] = [];
    if (parts.length > 3 && !isDataRange) {
      for (const piece of (parts[3] as string).split(",")) {
        if (piece.length === 0) {
          continue;
        }
        const edge = Number(piece);
        if (Number.isInteger(edge) === false || edge < 0 || edge >= capacity) {
          return { ok: false, code: "edge-out-of-range", message: `range ${range_id} has an impossible edge ${piece}` };
        }
        edges.push(edge);
      }
    }
    edges.sort((a, b) => a - b);
    for (let i = 1; i < edges.length; i++) {
      if (edges[i] === edges[i - 1]) {
        return { ok: false, code: "edge-out-of-range", message: `range ${range_id} lists edge ${edges[i]} twice` };
      }
    }
    if (isDataRange) {
      ranges.push({ range_id, file_offset, capacity, used_length: capacity, allowed_edges: [], kind: "data" });
    } else {
      ranges.push({ range_id, file_offset, capacity, used_length: capacity, allowed_edges: edges });
    }
  }
  const overlap = rangeOverlap(ranges);
  if (overlap !== null) {
    return overlap;
  }
  return ranges;
}

/**
 * Parses CLI `--allow-syscalls <list|elf-static|none>` for native ELF projects, rejecting
 * unknown, permanently forbidden, or non-target syscalls fail-closed.
 */
export function resolveProjectAllowedSyscallsArg(
  raw: string,
  target: string,
): { ok: true; syscalls: string[] | null } | { ok: false; code: string; message: string } {
  if (isWasmTarget(target)) {
    return { ok: false, code: "usage", message: "allowed_syscalls is only supported on native ELF targets" };
  }
  const trimmed = raw.trim();
  if (trimmed.length === 0) {
    return { ok: false, code: "usage", message: "--allow-syscalls requires a syscall list, \"elf-static\", or \"none\"" };
  }
  if (trimmed === "none") {
    return { ok: true, syscalls: null };
  }
  const arch = archById(target) ?? DEFAULT_ARCH;
  let names: string[];
  if (trimmed === "elf-static") {
    const base = arch.id === "linux-aarch64" ? RUN_ELF_DEFAULT_CEILING_ARM64 : RUN_ELF_DEFAULT_CEILING_X64;
    names = [];
    for (let i = 0; i < base.length; i++) names.push(base[i] as string);
  } else {
    names = [];
    const parts = trimmed.split(",");
    if (parts.length > MAX_ALLOWED_SYSCALLS) {
      return {
        ok: false,
        code: "usage",
        message: `--allow-syscalls lists ${String(parts.length)} entries, past the ${String(MAX_ALLOWED_SYSCALLS)}-entry bound`,
      };
    }
    for (let i = 0; i < parts.length; i++) {
      const s = (parts[i] as string).trim();
      if (s.length === 0) {
        return { ok: false, code: "usage", message: "empty syscall name in --allow-syscalls" };
      }
      if (isPermanentlyForbiddenSyscall(s)) {
        return { ok: false, code: "usage", message: `syscall "${s}" is permanently forbidden` };
      }
      if (lookupSyscallCatalog(s) === null) {
        return { ok: false, code: "usage", message: `unknown syscall "${s}" in --allow-syscalls` };
      }
      if (names.indexOf(s) < 0) names.push(s);
    }
  }
  const checked = validateAllowedSyscalls(names, arch);
  if (checked.ok === false) {
    return { ok: false, code: "usage", message: checked.message };
  }
  return { ok: true, syscalls: checked.syscalls };
}

export function loadProject(
  dir: string,
  options: LoadProjectOptions = {},
): { ok: true; project: Project } | Problem {
  const effectiveMaxImageBytes = normalizeMaxImageBytes(options.maxImageBytes);
  const allowMissingSpecFiles = options.allowMissingSpecFiles === true;
  if (hasUnsafePathChars(dir)) {
    return { ok: false, code: "project-invalid", message: "the project path contains control characters" };
  }
  const file = projectPath(dir);
  if (!existsSync(file)) {
    return { ok: false, code: "project-missing", message: `${dir} does not hold a project` };
  }
  let projectText = "";
  let parsed: ProjectFile;
  try {
    projectText = readFileSync(file, "utf8");
    parsed = JSON.parse(projectText) as ProjectFile;
  } catch (error) {
    return { ok: false, code: "project-invalid", message: (error as Error).message };
  }
  if (parsed === null || typeof parsed !== "object") {
    return { ok: false, code: "project-invalid", message: "the project file is not an object" };
  }
  if (parsed.schema !== PROJECT_SCHEMA) {
    return { ok: false, code: "project-invalid", message: `unknown project schema ${parsed.schema}` };
  }
  if (typeof parsed.target !== "string" || isKnownTarget(parsed.target) === false) {
    return { ok: false, code: "project-invalid", message: `the project names no known target: ${String(parsed.target)}` };
  }
  // The ranges a project file holds are bounded by the profile the project names, not by a
  // number written into this build: a range larger than its profile's slot could never
  // hold a leaf the verifier accepts.
  const bounds = rangeBoundsFor(parsed.target, parsed.abi);
  if (bounds.ok === false) {
    if (bounds.code === "profile-verify-only") {
      return { ok: false, code: "profile-verify-only", message: bounds.message };
    }
    return { ok: false, code: "project-invalid", message: `the project names no known abi: ${String(parsed.abi)}` };
  }
  // A native target also has to name an ABI its architecture descriptor knows. A wasm
  // target's ABI is the one its target names, and `rangeBoundsFor` has just checked it.
  if (isWasmTarget(parsed.target) === false) {
    const arch = archById(parsed.target) ?? DEFAULT_ARCH;
    if (profileForAbi(parsed.abi, arch) === null) {
      return { ok: false, code: "project-invalid", message: `the project names no known abi: ${String(parsed.abi)}` };
    }
  }
  if (Array.isArray(parsed.ranges) === false) {
    return { ok: false, code: "project-invalid", message: "the project has no ranges list" };
  }
  for (const range of parsed.ranges) {
    if (range === null || typeof range !== "object") {
      return { ok: false, code: "project-invalid", message: "the project has a range that is not an object" };
    }
    if (typeof range.range_id !== "string" || range.range_id.length === 0) {
      return { ok: false, code: "project-invalid", message: "the project has a range with no id" };
    }
    if (!isSafeRangeId(range.range_id)) {
      return {
        ok: false,
        code: "project-invalid",
        message: `range id "${range.range_id}" uses disallowed characters`,
      };
    }
    if (Number.isInteger(range.file_offset) === false || range.file_offset < 0) {
      return { ok: false, code: "project-invalid", message: `range ${range.range_id} has no usable offset` };
    }
    if (Number.isInteger(range.capacity) === false || range.capacity <= 0) {
      return { ok: false, code: "project-invalid", message: `range ${range.range_id} has no usable capacity` };
    }
    if (range.kind !== undefined && range.kind !== "code" && range.kind !== "data") {
      return {
        ok: false,
        code: "project-invalid",
        message: `range ${range.range_id} has invalid kind "${String(range.kind)}"; expected "code" or "data"`,
      };
    }
    const isData = range.kind === "data";
    if (!isData && range.capacity > bounds.maxBytes) {
      return {
        ok: false,
        code: "project-invalid",
        message: `range ${range.range_id} has capacity ${range.capacity}, past the ${bounds.maxBytes}-byte slot profile ${bounds.profileId} reserves`,
      };
    }
    if (range.file_offset + range.capacity > effectiveMaxImageBytes) {
      return {
        ok: false,
        code: "project-invalid",
        message: `range ${range.range_id} ends at ${range.file_offset + range.capacity}, past the ${effectiveMaxImageBytes}-byte image bound`,
      };
    }
    if (typeof range.used_length !== "number" || Number.isInteger(range.used_length) === false || range.used_length < 0 || range.used_length > range.capacity) {
      return { ok: false, code: "project-invalid", message: `range ${range.range_id} has no usable length` };
    }
    if (Array.isArray(range.allowed_edges) === false) {
      return { ok: false, code: "project-invalid", message: `range ${range.range_id} has no allowed edges list` };
    }
    if (isData && range.allowed_edges.length > 0) {
      return { ok: false, code: "project-invalid", message: `data range ${range.range_id} cannot declare allowed_edges` };
    }
    if (isData && range.catalog !== undefined) {
      return { ok: false, code: "project-invalid", message: `data range ${range.range_id} cannot hold a catalog placement` };
    }
    if (range.catalog !== undefined) {
      const record = range.catalog;
      if (
        record === null ||
        typeof record !== "object" ||
        typeof record.id !== "string" ||
        record.id.length === 0 ||
        typeof record.version !== "string" ||
        record.version.length === 0 ||
        typeof record.bundle_digest !== "string" ||
        /^sha256:[0-9a-f]{64}$/.test(record.bundle_digest) === false
      ) {
        return {
          ok: false,
          code: "project-invalid",
          message: `range ${range.range_id} has no usable catalog record`,
        };
      }
    }
    const edges = edgesProblem(range.allowed_edges, range.capacity);
    if (edges !== null) {
      return { ok: false, code: "project-invalid", message: `range ${range.range_id}: ${edges}` };
    }
    const kind = range.kind;
    if (kind !== undefined && kind !== "code" && kind !== "data") {
      return {
        ok: false,
        code: "project-invalid",
        message: `range ${range.range_id} has invalid kind "${String(kind)}"; expected "code" or "data"`,
      };
    }
    if (kind === "data" && isWasmTarget(parsed.target)) {
      if (range.catalog !== undefined) {
        return {
          ok: false,
          code: "project-invalid",
          message: `range ${range.range_id}: data ranges cannot carry a catalog placement`,
        };
      }
      if (range.allowed_edges.length > 0) {
        return {
          ok: false,
          code: "project-invalid",
          message: `range ${range.range_id}: data ranges must have empty allowed_edges`,
        };
      }
      if (
        typeof range.wasm_data_segment !== "number" ||
        Number.isSafeInteger(range.wasm_data_segment) === false ||
        range.wasm_data_segment < 0
      ) {
        return {
          ok: false,
          code: "project-invalid",
          message: `range ${range.range_id}: data range requires non-negative integer wasm_data_segment`,
        };
      }
      if (range.segment_mode !== "active" && range.segment_mode !== "passive") {
        return {
          ok: false,
          code: "project-invalid",
          message: `range ${range.range_id}: data range requires segment_mode "active" or "passive"`,
        };
      }
      if (range.segment_mode === "active") {
        if (
          range.memory_index !== undefined &&
          (typeof range.memory_index !== "number" ||
            Number.isSafeInteger(range.memory_index) === false ||
            range.memory_index < 0)
        ) {
          return {
            ok: false,
            code: "project-invalid",
            message: `range ${range.range_id}: active data range memory_index must be a non-negative integer`,
          };
        }
        if (
          typeof range.memory_offset !== "number" ||
          Number.isSafeInteger(range.memory_offset) === false ||
          range.memory_offset < 0
        ) {
          return {
            ok: false,
            code: "project-invalid",
            message: `range ${range.range_id}: active data range requires non-negative integer memory_offset`,
          };
        }
      } else {
        if (range.memory_offset !== undefined && range.memory_offset !== null) {
          return {
            ok: false,
            code: "project-invalid",
            message: `range ${range.range_id}: passive data range cannot declare a numeric memory_offset`,
          };
        }
        if (range.memory_index !== undefined) {
          return {
            ok: false,
            code: "project-invalid",
            message: `range ${range.range_id}: passive data range cannot declare memory_index`,
          };
        }
      }
      if (range.access !== undefined && range.access !== "read" && range.access !== "read_write") {
        return {
          ok: false,
          code: "project-invalid",
          message: `range ${range.range_id}: data range access must be "read" or "read_write"`,
        };
      }
    } else if (
      range.wasm_data_segment !== undefined ||
      range.segment_mode !== undefined ||
      range.memory_index !== undefined ||
      range.memory_offset !== undefined ||
      range.access !== undefined
    ) {
      return {
        ok: false,
        code: "project-invalid",
        message: `range ${range.range_id}: data-segment fields require kind "data"`,
      };
    }
    if (isData && range.secret_interface !== undefined) {
      return {
        ok: false,
        code: "project-invalid",
        message: `data range ${range.range_id} cannot declare secret_interface`,
      };
    }
  }
  const hasSecretInterface = parsed.ranges.some((r) => r.secret_interface !== undefined);
  if (hasSecretInterface) {
    const strictDoc = parseJson(projectText);
    if (strictDoc.ok === false) {
      return { ok: false, code: "project-invalid", message: strictDoc.message };
    }
    const rootObj = asObj(strictDoc.value);
    const rawRanges = rootObj !== null ? asArr(objGet(rootObj, "ranges")) : null;
    if (rawRanges === null || rawRanges.length !== parsed.ranges.length) {
      return { ok: false, code: "project-invalid", message: "ranges must be an array" };
    }
    const codeRangeIds = new Set<string>();
    for (let i = 0; i < parsed.ranges.length; i++) {
      const r = parsed.ranges[i]!;
      if (r.kind !== "data") codeRangeIds.add(r.range_id);
    }
    for (let i = 0; i < parsed.ranges.length; i++) {
      const range = parsed.ranges[i]!;
      if (range.secret_interface === undefined) continue;
      const rawRangeObj = asObj(rawRanges[i] ?? null);
      const rawSecretVal = rawRangeObj !== null ? objGet(rawRangeObj, "secret_interface") : null;
      const secretObj = asObj(rawSecretVal);
      if (secretObj === null) {
        return {
          ok: false,
          code: "project-invalid",
          message: `range ${range.range_id}: secret_interface must be an object`,
        };
      }
      for (let k = 0; k < secretObj.keys.length; k++) {
        const key = secretObj.keys[k] as string;
        if (
          key !== "accepts_secret" &&
          key !== "passes_secret" &&
          key !== "secret_callees" &&
          key !== "requires_ct" &&
          key !== "requires_secret_erasure"
        ) {
          return {
            ok: false,
            code: "project-invalid",
            message: `range ${range.range_id}: secret_interface has unexpected key "${key}"`,
          };
        }
      }
      const acceptsSecret = asBool(objGet(secretObj, "accepts_secret"));
      if (acceptsSecret === null) {
        return {
          ok: false,
          code: "project-invalid",
          message: `range ${range.range_id}: secret_interface.accepts_secret must be a boolean`,
        };
      }
      const validated: RangeSecretInterface = { accepts_secret: acceptsSecret };
      const passesSecretVal = objGet(secretObj, "passes_secret");
      if (passesSecretVal !== null) {
        const passesSecret = asBool(passesSecretVal);
        if (passesSecret === null) {
          return {
            ok: false,
            code: "project-invalid",
            message: `range ${range.range_id}: secret_interface.passes_secret must be a boolean`,
          };
        }
        validated.passes_secret = passesSecret;
      }
      const reqCtVal = objGet(secretObj, "requires_ct");
      if (reqCtVal !== null) {
        const reqCt = asBool(reqCtVal);
        if (reqCt === null) {
          return {
            ok: false,
            code: "project-invalid",
            message: `range ${range.range_id}: secret_interface.requires_ct must be a boolean`,
          };
        }
        validated.requires_ct = reqCt;
      }
      const reqErasureVal = objGet(secretObj, "requires_secret_erasure");
      if (reqErasureVal !== null) {
        const reqErasure = asBool(reqErasureVal);
        if (reqErasure === null) {
          return {
            ok: false,
            code: "project-invalid",
            message: `range ${range.range_id}: secret_interface.requires_secret_erasure must be a boolean`,
          };
        }
        validated.requires_secret_erasure = reqErasure;
      }
      const calleesVal = objGet(secretObj, "secret_callees");
      if (calleesVal !== null) {
        const calleesArr = asArr(calleesVal);
        if (calleesArr === null) {
          return {
            ok: false,
            code: "project-invalid",
            message: `range ${range.range_id}: secret_interface.secret_callees must be an array of range_ids`,
          };
        }
        if (calleesArr.length > MAX_SECRET_CALLEES) {
          return {
            ok: false,
            code: "project-invalid",
            message: `range ${range.range_id}: secret_interface.secret_callees exceeds cap of ${String(MAX_SECRET_CALLEES)} entries`,
          };
        }
        const callees: string[] = [];
        for (let ci = 0; ci < calleesArr.length; ci++) {
          const cid = asString(calleesArr[ci] ?? null);
          if (cid === null || cid.trim().length === 0 || !codeRangeIds.has(cid)) {
            return {
              ok: false,
              code: "project-invalid",
              message: `range ${range.range_id}: secret_interface.secret_callees[${String(ci)}] must name a declared code range`,
            };
          }
          if (callees.indexOf(cid) < 0) callees.push(cid);
        }
        validated.secret_callees = callees;
      }
      range.secret_interface = validated;
    }
  }
  const overlap = rangeOverlap(parsed.ranges);
  if (overlap !== null) {
    return { ok: false, code: "project-invalid", message: overlap.message };
  }
  if (parsed.memory_subregions !== undefined) {
    if (isWasmTarget(parsed.target) === false) {
      return {
        ok: false,
        code: "project-invalid",
        message: "memory_subregions is only supported on WebAssembly targets",
      };
    }
    const strictDoc = parseJson(projectText);
    if (strictDoc.ok === false) {
      return { ok: false, code: "project-invalid", message: strictDoc.message };
    }
    const rootObj = asObj(strictDoc.value);
    const rawArr = rootObj !== null ? asArr(objGet(rootObj, "memory_subregions")) : null;
    if (rawArr === null || rawArr.length === 0) {
      return {
        ok: false,
        code: "project-invalid",
        message: "memory_subregions must be a non-empty array of sub-region objects",
      };
    }
    const rawSubs: WasmMemorySubRegion[] = [];
    for (let i = 0; i < rawArr.length; i++) {
      const entry = asObj(rawArr[i] ?? null);
      if (entry === null) {
        return {
          ok: false,
          code: "project-invalid",
          message: `memory_subregions[${String(i)}] must be an object`,
        };
      }
      for (let k = 0; k < entry.keys.length; k++) {
        const key = entry.keys[k] as string;
        if (key !== "name" && key !== "base" && key !== "size" && key !== "access") {
          return {
            ok: false,
            code: "project-invalid",
            message: `memory_subregions[${String(i)}] has unexpected key "${key}"`,
          };
        }
      }
      const name = asString(objGet(entry, "name"));
      const base = asSafeInt(objGet(entry, "base"));
      const size = asSafeInt(objGet(entry, "size"));
      const access = asString(objGet(entry, "access"));
      if (
        name === null ||
        base === null ||
        size === null ||
        (access !== "read" && access !== "read_write")
      ) {
        return {
          ok: false,
          code: "project-invalid",
          message: `memory_subregions[${String(i)}] requires { name, base, size, access: "read" | "read_write" }`,
        };
      }
      rawSubs.push({ name, base, size, access });
    }
    const checkedSubs = validateSubRegionsStructure(rawSubs);
    if (checkedSubs.ok === false) {
      return { ok: false, code: "project-invalid", message: checkedSubs.message };
    }
    parsed.memory_subregions = checkedSubs.regions;
  }
  if (parsed.allowed_syscalls !== undefined) {
    if (isWasmTarget(parsed.target)) {
      return {
        ok: false,
        code: "project-invalid",
        message: "allowed_syscalls is only supported on native ELF targets",
      };
    }
    const strictDoc = parseJson(projectText);
    if (strictDoc.ok === false) {
      return { ok: false, code: "project-invalid", message: strictDoc.message };
    }
    const rootObj = asObj(strictDoc.value);
    const rawArr = rootObj !== null ? asArr(objGet(rootObj, "allowed_syscalls")) : null;
    if (rawArr === null) {
      return {
        ok: false,
        code: "project-invalid",
        message: "allowed_syscalls must be an array of syscall names",
      };
    }
    if (rawArr.length > MAX_ALLOWED_SYSCALLS) {
      return {
        ok: false,
        code: "project-invalid",
        message: `allowed_syscalls lists ${String(rawArr.length)} entries, past the ${String(MAX_ALLOWED_SYSCALLS)}-entry bound`,
      };
    }
    const names: string[] = [];
    for (let i = 0; i < rawArr.length; i++) {
      const s = asString(rawArr[i] ?? null);
      if (s === null) {
        return {
          ok: false,
          code: "project-invalid",
          message: `allowed_syscalls[${String(i)}] must be a string`,
        };
      }
      names.push(s);
    }
    const arch = archById(parsed.target) ?? DEFAULT_ARCH;
    const checked = validateAllowedSyscalls(names, arch);
    if (checked.ok === false) {
      return { ok: false, code: "project-invalid", message: checked.message };
    }
    parsed.allowed_syscalls = checked.syscalls;
  }
  let intent = "";
  let tests = "";
  let intentPresent = true;
  let testsPresent = true;
  const intentPath = join(dir, "intent.md");
  const testsPath = join(dir, "tests", "public.json");
  try {
    if (allowMissingSpecFiles && !existsSync(intentPath)) {
      intentPresent = false;
    } else {
      intent = readFileSync(intentPath, "utf8");
    }
    if (allowMissingSpecFiles && !existsSync(testsPath)) {
      testsPresent = false;
    } else {
      tests = readFileSync(testsPath, "utf8");
    }
  } catch (error) {
    return { ok: false, code: "project-invalid", message: (error as Error).message };
  }
  let app: number[] = [];
  const appPath = join(dir, "app");
  if (existsSync(appPath)) {
    try {
      const st = statSync(appPath);
      if (st.size > effectiveMaxImageBytes) {
        return {
          ok: false,
          code: "project-invalid",
          message: `the image is ${st.size} bytes, past the ${effectiveMaxImageBytes}-byte image bound`,
        };
      }
      const bytes = readFileSync(appPath);
      if (bytes.length > effectiveMaxImageBytes) {
        return {
          ok: false,
          code: "project-invalid",
          message: `the image is ${bytes.length} bytes, past the ${effectiveMaxImageBytes}-byte image bound`,
        };
      }
      app = new Array<number>(bytes.length);
      for (let i = 0; i < bytes.length; i++) {
        app[i] = bytes[i] as number;
      }
    } catch (error) {
      return { ok: false, code: "project-invalid", message: (error as Error).message };
    }
  }
  return { ok: true, project: { dir, file: parsed, intent, tests, intentPresent, testsPresent, app } };
}

/**
 * The first problem with a range's allowed edges, or null. The list is read from an
 * editable file, so it is treated as a plain value: a real array, no longer than the range
 * has offsets, holding integer offsets inside the range. A comparison that read an
 * array-like value with a huge length would run for its claimed length.
 */
export function edgesProblem(edges: readonly number[], capacity: number): string | null {
  if (Array.isArray(edges) === false) {
    return "the allowed edges are not a list";
  }
  if (Number.isInteger(capacity) === false || capacity <= 0 || edges.length > capacity) {
    return "the allowed edges are " + String(edges.length) + " entries for a capacity of " + String(capacity);
  }
  for (let i = 0; i < edges.length; i++) {
    const edge = edges[i] as unknown;
    if (typeof edge !== "number" || Number.isInteger(edge) === false || edge < 0 || edge >= capacity) {
      return "an allowed edge is not an offset inside the range";
    }
  }
  return null;
}

export function findRange(project: Project, rangeId: string): RangeSpec | null {
  for (const range of project.file.ranges) {
    if (range.range_id === rangeId) {
      return range;
    }
  }
  return null;
}

export function rangeBytes(app: readonly number[], range: RangeSpec): number[] {
  const out: number[] = [];
  for (let i = range.file_offset; i < range.file_offset + range.capacity && i < app.length; i++) {
    out.push(app[i] as number);
  }
  return out;
}

/** The bytes a range holds, from its declared length. */
export function usedBytes(app: readonly number[], range: RangeSpec): number[] {
  const out: number[] = [];
  for (let i = range.file_offset; i < range.file_offset + range.used_length && i < app.length; i++) {
    out.push(app[i] as number);
  }
  return out;
}

export function intentDigest(project: Project): string {
  return project.intentPresent === false ? ABSENT_FILE_DIGEST : digestText(project.intent);
}

export function testsDigest(project: Project): string {
  return project.testsPresent === false ? ABSENT_FILE_DIGEST : digestText(project.tests);
}

export function appDigest(project: Project): string {
  return digestBytes(project.app);
}
