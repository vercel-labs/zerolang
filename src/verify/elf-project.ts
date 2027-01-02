/**
 * One whole-image ELF64 verification, run against the project that describes the image.
 *
 * `zero verify-elf` and `zero run-elf` both use this: the verifier reads the image and the
 * project's range table, checks every catalog placement against the bundle it pins, and
 * returns the verdict the caller prints. The two commands differ in what they do next,
 * never in what they accept, so an image one of them refuses the other refuses too, with
 * the same code, the same message, and the same offset.
 *
 * Nothing here reads the image file. The caller reads the bytes, because a caller that
 * runs the image has already read them.
 */
import { readFileSync } from "node:fs";

import { DEFAULT_ARCH, archById, type ArchDescriptor } from "../arch/descriptor.ts";
import { decodeForArch, defaultProfileForArch } from "../arch/dispatch.ts";
import type { LeafProfile } from "./isa-profile.ts";
import { asArr, asObj, asSafeInt, asString, objGet, parseJson } from "../catalog/json.ts";
import {
  createCatalogSnapshotRegistry,
  envelopeEntryPlacementProblem,
  placedRangeProblem,
  resolveBundle,
  type CatalogBundle,
  type CatalogSnapshotRegistry,
  type PlacementProblem,
} from "../catalog/place.ts";
import { loadProject, profileForAbi, projectPath } from "../project/project.ts";
import {
  MAX_ELF_RANGES,
  matchStandaloneCpuGate,
  verifyElf,
  type AuthoredRange,
  type CatalogRange,
  type DataRange,
  type ElfCetPolicy,
  type ElfLayout,
  type ElfVerifyResult,
} from "./elf.ts";
import {
  RUN_ELF_DEFAULT_CEILING_ARM64,
  RUN_ELF_DEFAULT_CEILING_X64,
  closedAllowlistForGrant,
  isPermanentlyForbiddenSyscall,
  lookupSyscallCatalog,
  type OperatorGrantId,
} from "./syscall-catalog.ts";
import { MAX_ALLOWED_SYSCALLS, validateAllowedSyscalls } from "./syscalls.ts";

/**
 * The verdict on one image and one project. `ok` carries the verifier's report. `refused`
 * is the verifier's own refusal, printed whole. `project` is a project or catalog problem
 * the verifier never reaches, printed as `{ ok: false, code, message }`. `usage` is a
 * project file the command cannot read or parse: the command line could not be carried
 * out, so the caller reports a usage error rather than a verdict.
 */
export type ElfProjectVerdict =
  | { status: "ok"; report: ElfVerifyResult }
  | { status: "refused"; report: ElfVerifyResult }
  | { status: "project"; code: string; message: string }
  | { status: "usage"; message: string };

/**
 * The optional `catalog_ranges` list a project carries: the catalog bundles placed into
 * its image, each with the contract fields the syscall policy reads. A list that will not
 * parse is a refusal, never an empty list, so a placement cannot slip past the check.
 */
type CatalogRangesRead =
  | { ok: true; ranges: CatalogRange[] | null }
  | { ok: false; usage: string }
  | { ok: false; code: string; message: string };

function readCatalogRanges(dir: string): CatalogRangesRead {
  let text: string;
  try {
    text = readFileSync(projectPath(dir), "utf8");
  } catch (error) {
    return { ok: false, usage: `cannot read the project file in ${dir}: ${(error as Error).message}` };
  }
  const parsed = parseJson(text);
  if (parsed.ok === false) {
    return {
      ok: false,
      usage: `invalid JSON in ${projectPath(dir)} at offset ${String(parsed.offset)}: ${parsed.message}`,
    };
  }
  const root = asObj(parsed.value);
  if (root === null) {
    return { ok: false, usage: `the project file in ${dir} is not an object` };
  }
  const raw = objGet(root, "catalog_ranges");
  if (raw === null) {
    return { ok: true, ranges: null };
  }
  const items = asArr(raw);
  if (items === null) {
    return { ok: false, code: "project-invalid", message: "catalog_ranges is not a list" };
  }
  const out: CatalogRange[] = [];
  for (const item of items) {
    const obj = asObj(item);
    if (obj === null) {
      return { ok: false, code: "project-invalid", message: "a catalog range is not an object" };
    }
    const range_id = asString(objGet(obj, "range_id"));
    const file_offset = asSafeInt(objGet(obj, "file_offset"));
    const capacity = asSafeInt(objGet(obj, "capacity"));
    const used_length = asSafeInt(objGet(obj, "used_length"));
    const verification_mode = asString(objGet(obj, "verification_mode"));
    const side_effect_class = asString(objGet(obj, "side_effect_class"));
    if (
      range_id === null ||
      file_offset === null ||
      capacity === null ||
      used_length === null ||
      verification_mode === null ||
      side_effect_class === null
    ) {
      return {
        ok: false,
        code: "project-invalid",
        message: "a catalog range needs range_id, file_offset, capacity, used_length, verification_mode, and side_effect_class",
      };
    }
    out.push({ range_id, file_offset, capacity, used_length, verification_mode, side_effect_class });
  }
  return { ok: true, ranges: out };
}

/** The verifier options a caller sets beyond the project: the same ones `verify-elf` takes. */
export type ElfProjectOptions = {
  layout?: ElfLayout;
  maxBssBytes?: number;
  maxImageBytes?: number;
  cet?: ElfCetPolicy;
  btiPac?: ElfCetPolicy;
  requireGuardGaps?: boolean;
  indirectTargets?: readonly number[];
  catalogRegistry?: CatalogSnapshotRegistry;
};

/**
 * The verifier's verdict on `image` against the ranges, catalog placements, and target of
 * the project in `projectDir`. Every option defaults the way `verify-elf` defaults it, so
 * a caller that passes none gets the envelope layout and an optional CET policy.
 */
export function verifyElfAgainstProject(
  image: readonly number[],
  projectDir: string,
  options: ElfProjectOptions = {},
): ElfProjectVerdict {
  const layout: ElfLayout = options.layout ?? "envelope";
  const loaded = loadProject(projectDir, {
    maxImageBytes: options.maxImageBytes,
    allowMissingSpecFiles: true,
  });
  if (loaded.ok === false) {
    return { status: "project", code: loaded.code, message: loaded.message };
  }
  const ranges: AuthoredRange[] = [];
  const dataRanges: DataRange[] = [];
  for (const range of loaded.project.file.ranges) {
    if (range.kind === "data") {
      dataRanges.push({
        range_id: range.range_id,
        file_offset: range.file_offset,
        capacity: range.capacity,
        used_length: range.used_length,
      });
      continue;
    }
    ranges.push({
      range_id: range.range_id,
      file_offset: range.file_offset,
      capacity: range.capacity,
      used_length: range.used_length,
      allowed_edges: range.allowed_edges,
    });
  }
  const catalog = readCatalogRanges(projectDir);
  if (catalog.ok === false) {
    if ("usage" in catalog) return { status: "usage", message: catalog.usage };
    return { status: "project", code: catalog.code, message: catalog.message };
  }

  const arch = archById(loaded.project.file.target) ?? DEFAULT_ARCH;
  const elfProfile = profileForAbi(loaded.project.file.abi, arch);
  if (elfProfile === null) {
    return {
      status: "project",
      code: "project-invalid",
      message: `no ISA verifier profile for target ${loaded.project.file.target} and abi ${loaded.project.file.abi}`,
    };
  }
  /* Resolving a bundle validates it and statically verifies its routines, and the verifier
   * refuses a range table past `MAX_ELF_RANGES` before it reads a single placement. So the
   * same bound is applied here, in front of the pre-pass: a project that declares more
   * ranges than the bound is refused without resolving any bundle, so neither the number of
   * ranges nor their names decide how much catalog work an image costs. */
  const overRangeBound =
    loaded.project.file.ranges.length > MAX_ELF_RANGES ||
    (catalog.ranges !== null && catalog.ranges.length > MAX_ELF_RANGES);
  /* A placement whose bytes already match the bundle its record names holds the bundle's
   * own bytes, not the project's, so the syscall policy may trust its stack discipline. A
   * placement that does not match keeps no such trust and is refused below, as before. */
  const catalogRegistry = options.catalogRegistry ?? createCatalogSnapshotRegistry();
  const pinnedCatalog: string[] = [];
  const resolvedByRange = new Map<string, CatalogBundle>();
  /* One resolution per named bundle: a project may place the same bundle in many ranges,
   * and each of those ranges names a bundle that only has to be validated once. */
  const resolvedByRecord = new Map<string, CatalogBundle | PlacementProblem>();
  if (!overRangeBound) {
    for (const range of loaded.project.file.ranges) {
      if (range.catalog === undefined) {
        continue;
      }
      const record = range.catalog;
      /* `resolveBundle` reads the catalog entry `id@version` names and ignores the record's
       * digest, which `placedRangeProblem` checks afterwards, so the id and the version are
       * the whole identity of a resolution. */
      const key = record.id + "@" + record.version;
      let resolved = resolvedByRecord.get(key);
      if (resolved === undefined) {
        resolved = resolveBundle(record, catalogRegistry);
        resolvedByRecord.set(key, resolved);
      }
      if (resolved.ok === false) {
        /* The range names a bundle that is not in this catalog or does not verify. That is a
         * fact about the project, not the image, and the post-pass below reports it with the
         * bundle's own code; report it before the image policy so a placement problem is never
         * reported as a syscall problem. */
        return { status: "project", code: resolved.code, message: resolved.message };
      }
      resolvedByRange.set(range.range_id, resolved);
      if (placedRangeProblem(image, range, resolved) === null) {
        pinnedCatalog.push(range.range_id);
      }
    }
  }
  const report: ElfVerifyResult = verifyElf(image, {
    ranges,
    catalog: catalog.ranges === null ? [] : catalog.ranges,
    dataRanges,
    layout,
    arch,
    profile: elfProfile ?? undefined,
    maxBssBytes: options.maxBssBytes,
    maxImageBytes: options.maxImageBytes,
    requireGuardGaps: options.requireGuardGaps,
    cet: options.cet,
    btiPac: options.btiPac,
    indirectTargets: options.indirectTargets,
    allowedSyscalls: loaded.project.file.allowed_syscalls,
    pinnedCatalog,
    catalogRegistry,
  });
  if (report.ok === false) {
    return { status: "refused", report };
  }
  /* The range table records a catalog pin and the catalog pass checks the span. Neither
   * reads the bundle, so the bytes in the image are checked against the ones the bundle
   * was audited with here, before the image is reported as verified. */
  const envFileOffset = layout === "envelope" ? report.elf.envelope.file_offset : null;
  for (const range of loaded.project.file.ranges) {
    if (range.catalog === undefined) {
      continue;
    }
    /* The pre-pass above already resolved and verified this bundle. */
    const resolved = resolvedByRange.get(range.range_id);
    if (resolved === undefined) {
      return { status: "project", code: "project-invalid", message: "range " + range.range_id + " lost its catalog pin" };
    }
    const problem =
      placedRangeProblem(image, range, resolved) ??
      (elfProfile !== null ? envelopeEntryPlacementProblem(envFileOffset, range, resolved, elfProfile) : null);
    if (problem !== null) {
      return { status: "project", code: problem.code, message: problem.message };
    }
  }
  return { status: "ok", report };
}

export type StandaloneElfVerifyOptions = {
  target?: string | null;
  profile?: string | null;
  allowSyscalls?: string | null;
  operatorGrants?: readonly OperatorGrantId[];
  maxBssBytes?: number;
  maxImageBytes?: number;
  cet?: ElfCetPolicy;
  btiPac?: ElfCetPolicy;
  requireGuardGaps?: boolean;
  indirectTargets?: readonly number[];
};

function readU16Le(buf: readonly number[], off: number): number {
  return (buf[off] as number) | ((buf[off + 1] as number) << 8);
}

function readU32Le(buf: readonly number[], off: number): number {
  return (
    ((buf[off] as number) |
      ((buf[off + 1] as number) << 8) |
      ((buf[off + 2] as number) << 16) |
      ((buf[off + 3] as number) << 24)) >>>
    0
  );
}

function readU64LeSafe(buf: readonly number[], off: number): number | null {
  const lo = readU32Le(buf, off);
  const hi = readU32Le(buf, off + 4);
  if (hi > 0x001fffff) return null;
  return hi * 4294967296 + lo;
}

function detectStandaloneArch(image: readonly number[]): ArchDescriptor {
  if (image.length >= 20 && image[0] === 0x7f && image[1] === 0x45 && image[2] === 0x4c && image[3] === 0x46) {
    const machine = readU16Le(image, 18);
    if (machine === 183) {
      return archById("linux-aarch64") ?? DEFAULT_ARCH;
    }
    if (machine === 62) {
      return archById("linux-x86_64") ?? DEFAULT_ARCH;
    }
  }
  return DEFAULT_ARCH;
}

function trimTrailingTrapPadding(
  image: readonly number[],
  start: number,
  cap: number,
  arch: ArchDescriptor,
): number {
  const pat = arch.trapPattern;
  const step = pat.length;
  if (step === 0 || cap < step) return cap;
  // Skip a matched pinned standalone CPU gate prefix so trailing trap padding after the
  // authored body is still trimmed accurately even when the gate uses privileged/auxv ops.
  const gate = matchStandaloneCpuGate(arch, image, start);
  const decodeBase = gate !== null && gate.bytes.length < cap ? gate.bytes.length : 0;
  const slice = image.slice(start + decodeBase, start + cap);
  const decoded = decodeForArch(arch, slice);
  if (decoded.ok) {
    // Entire span decoded cleanly as instructions (including any instruction whose last operand
    // byte happens to be 0xCC on x86-64): no trailing trap padding to trim.
    return cap;
  }
  const tailStart = decoded.offset;
  if (tailStart < 0 || tailStart >= slice.length || (slice.length - tailStart) % step !== 0) {
    return cap;
  }
  // Trim `[tailStart, slice.length)` ONLY if every remaining byte from the first refused trap
  // instruction to the end of the segment matches the architecture's trap-padding pattern verbatim.
  for (let rel = tailStart; rel < slice.length; rel++) {
    if ((slice[rel] as number) !== (pat[(rel - tailStart) % step] as number)) {
      return cap;
    }
  }
  return decodeBase + tailStart;
}

/**
 * Derives disjoint executable `AuthoredRange` entries directly from a standalone ELF64 LE
 * image's `PT_LOAD` (`PF_X`) segments, skipping any leading ELF header + program-header
 * table, trimming trailing architecture trap padding from `used_length` (while preserving
 * full `capacity`), and splitting at `e_entry` when code precedes `_start` so `e_entry`
 * lands at offset 0 of a declared range.
 */
export function deriveStandaloneElfRanges(
  image: readonly number[],
  archOverride?: ArchDescriptor,
): AuthoredRange[] {
  if (
    image.length < 64 ||
    image[0] !== 0x7f ||
    image[1] !== 0x45 ||
    image[2] !== 0x4c ||
    image[3] !== 0x46 ||
    image[4] !== 2 ||
    image[5] !== 1
  ) {
    return [];
  }
  const arch = archOverride ?? detectStandaloneArch(image);
  const entryVa = readU64LeSafe(image, 24);
  const phOff = readU64LeSafe(image, 32);
  const phEntSize = readU16Le(image, 54);
  const phNum = readU16Le(image, 56);
  if (entryVa === null || phOff === null || phEntSize !== 56 || phNum < 1 || phNum > 64) {
    return [];
  }
  const phEnd = phOff + phEntSize * phNum;
  if (phEnd > image.length) return [];
  const headerEnd = phEnd > 64 ? phEnd : 64;

  // Pass 1 (structural only, zero decoding): collect executable PT_LOAD slices and reject any
  // overlapping executable segments BEFORE decoding, so crafted ELFs with up to 64 overlapping
  // program headers over the same bytes cannot amplify decode work.
  type RawStandaloneRange = { range_id: string; file_offset: number; capacity: number };
  const rawRanges: RawStandaloneRange[] = [];
  let entryAssigned = false;
  for (let i = 0; i < phNum; i++) {
    const p = phOff + i * phEntSize;
    const pType = readU32Le(image, p);
    const pFlags = readU32Le(image, p + 4);
    if (pType !== 1 || (pFlags & 1) === 0) continue; // PT_LOAD && PF_X
    const pOffset = readU64LeSafe(image, p + 8);
    const pVaddr = readU64LeSafe(image, p + 16);
    const pFilesz = readU64LeSafe(image, p + 32);
    if (pOffset === null || pVaddr === null || pFilesz === null || pFilesz === 0) continue;
    if (!Number.isSafeInteger(pVaddr + pFilesz)) continue;
    const segEnd = pOffset + pFilesz;
    if (segEnd > image.length) continue;
    const segStart = pOffset < headerEnd ? headerEnd : pOffset;
    if (segStart >= segEnd) continue;

    // Check whether `e_entry` falls inside this executable segment (at most once).
    const entryInSeg = !entryAssigned && entryVa >= pVaddr && entryVa < pVaddr + pFilesz;
    const entryFileOff = entryInSeg ? pOffset + (entryVa - pVaddr) : -1;
    if (entryInSeg && entryFileOff > segStart && entryFileOff < segEnd) {
      entryAssigned = true;
      const preLen = entryFileOff - segStart;
      rawRanges.push({
        range_id: "code_pre_" + String(i),
        file_offset: segStart,
        capacity: preLen,
      });
      const entLen = segEnd - entryFileOff;
      rawRanges.push({
        range_id: "entry",
        file_offset: entryFileOff,
        capacity: entLen,
      });
    } else {
      if (entryInSeg) entryAssigned = true;
      const len = segEnd - segStart;
      rawRanges.push({
        range_id: entryInSeg ? "entry" : "code_" + String(i),
        file_offset: segStart,
        capacity: len,
      });
    }
    if (rawRanges.length >= MAX_ELF_RANGES) break;
  }

  // Reject overlapping executable segments BEFORE any decoding.
  for (let i = 0; i < rawRanges.length; i++) {
    const a = rawRanges[i]!;
    const aEnd = a.file_offset + a.capacity;
    for (let j = i + 1; j < rawRanges.length; j++) {
      const b = rawRanges[j]!;
      const bEnd = b.file_offset + b.capacity;
      if (a.file_offset < bEnd && b.file_offset < aEnd) {
        return [];
      }
    }
  }

  // Pass 2: trim trailing architecture trap padding once per strictly disjoint executable range.
  const ranges: AuthoredRange[] = [];
  for (let i = 0; i < rawRanges.length; i++) {
    const r = rawRanges[i]!;
    ranges.push({
      range_id: r.range_id,
      file_offset: r.file_offset,
      capacity: r.capacity,
      used_length: trimTrailingTrapPadding(image, r.file_offset, r.capacity, arch),
      allowed_edges: [],
    });
  }
  return ranges;
}

/**
 * Parses `--allow-syscalls <list|elf-static>` for standalone `verify-elf`, enforcing
 * `MAX_ALLOWED_SYSCALLS`, `validateAllowedSyscalls`, permanent deny-list checks, and the
 * canonical `elf-static` baseline ceiling (`RUN_ELF_DEFAULT_CEILING_*`) so higher-tier
 * grant-gated syscalls (network, threads, IPC, fs-rw) fail closed.
 */
export function parseStandaloneAllowSyscalls(
  spec: string | null | undefined,
  archId: string,
  operatorGrants?: readonly OperatorGrantId[],
): { ok: true; syscalls: string[] } | { ok: false; message: string } {
  if (spec === null || spec === undefined) {
    return { ok: true, syscalls: [] };
  }
  const trimmed = spec.trim();
  if (trimmed.length === 0) {
    return { ok: false, message: "--allow-syscalls requires a comma-separated syscall list or \"elf-static\"" };
  }
  const arch = archById(archId) ?? DEFAULT_ARCH;
  const ceiling = arch.id === "linux-aarch64" ? RUN_ELF_DEFAULT_CEILING_ARM64 : RUN_ELF_DEFAULT_CEILING_X64;
  if (trimmed === "elf-static") {
    const out: string[] = [];
    for (let i = 0; i < ceiling.length; i++) out.push(ceiling[i] as string);
    return { ok: true, syscalls: out };
  }
  const parts = trimmed.split(",");
  if (parts.length > MAX_ALLOWED_SYSCALLS) {
    return {
      ok: false,
      message: `--allow-syscalls lists ${String(parts.length)} entries, past the ${String(MAX_ALLOWED_SYSCALLS)}-entry bound`,
    };
  }
  const ceilingSet = new Set<string>();
  for (let i = 0; i < ceiling.length; i++) ceilingSet.add(ceiling[i] as string);
  if (operatorGrants !== undefined && operatorGrants.length > 0) {
    for (let g = 0; g < operatorGrants.length; g++) {
      const granted = closedAllowlistForGrant(operatorGrants[g]!);
      for (let j = 0; j < granted.length; j++) {
        const name = granted[j]!;
        if (!isPermanentlyForbiddenSyscall(name)) {
          ceilingSet.add(name);
        }
      }
    }
  }
  const out: string[] = [];
  for (let i = 0; i < parts.length; i++) {
    const name = (parts[i] as string).trim();
    if (name.length === 0) {
      return { ok: false, message: "empty syscall name in --allow-syscalls" };
    }
    if (isPermanentlyForbiddenSyscall(name)) {
      return { ok: false, message: `syscall "${name}" is permanently forbidden` };
    }
    const entry = lookupSyscallCatalog(name);
    if (entry === null) {
      return { ok: false, message: `unknown syscall "${name}" in --allow-syscalls` };
    }
    const nr = arch.id === "linux-aarch64" ? entry.arm64Nr : entry.x64Nr;
    if (nr === null) {
      return { ok: false, message: `syscall "${name}" does not exist on ${arch.id}` };
    }
    if (!ceilingSet.has(name)) {
      return {
        ok: false,
        message: `syscall "${name}" exceeds the standalone elf-static ceiling (requires a project policy)`,
      };
    }
    if (out.indexOf(name) < 0) out.push(name);
  }
  const checked = validateAllowedSyscalls(out, arch);
  if (checked.ok === false) {
    return { ok: false, message: checked.message };
  }
  return { ok: true, syscalls: checked.syscalls };
}

/**
 * Verifies a standalone whole-image ELF64 binary (or packed `.hex` image) without requiring a
 * project directory. Derives executable ranges from `PT_LOAD` (`PF_X`) segments and enforces
 * the full ELF layout, W^X, hardening, ISA profile (defaulting to the target's fail-closed
 * default profile), and bounded syscall policies.
 */
export function verifyStandaloneElf(
  image: readonly number[],
  options: StandaloneElfVerifyOptions = {},
): ElfProjectVerdict {
  let arch: ArchDescriptor = DEFAULT_ARCH;
  if (options.target !== undefined && options.target !== null) {
    const resolved = archById(options.target);
    if (resolved === null) {
      return { status: "usage", message: `unknown target "${options.target}" for verify-elf` };
    }
    arch = resolved;
  } else if (image.length >= 20 && image[0] === 0x7f && image[1] === 0x45 && image[2] === 0x4c && image[3] === 0x46) {
    const machine = readU16Le(image, 18);
    if (machine === 183) {
      arch = archById("linux-aarch64") ?? DEFAULT_ARCH;
    } else if (machine === 62) {
      arch = archById("linux-x86_64") ?? DEFAULT_ARCH;
    }
  }

  let elfProfile: LeafProfile = defaultProfileForArch(arch);
  if (options.profile !== undefined && options.profile !== null) {
    const resolved = profileForAbi(options.profile, arch);
    if (resolved === null) {
      return { status: "usage", message: `unknown profile "${options.profile}" for target ${arch.id}` };
    }
    elfProfile = resolved;
  }

  const parsedSyscalls = parseStandaloneAllowSyscalls(options.allowSyscalls, arch.id, options.operatorGrants);
  if (parsedSyscalls.ok === false) {
    return { status: "usage", message: parsedSyscalls.message };
  }

  const ranges = deriveStandaloneElfRanges(image, arch);
  const report = verifyElf(image, {
    ranges,
    catalog: [],
    layout: "standalone",
    arch,
    profile: elfProfile,
    maxBssBytes: options.maxBssBytes,
    maxImageBytes: options.maxImageBytes,
    requireGuardGaps: options.requireGuardGaps,
    cet: options.cet,
    btiPac: options.btiPac,
    indirectTargets: options.indirectTargets,
    allowedSyscalls: parsedSyscalls.syscalls,
  });
  return report.ok ? { status: "ok", report } : { status: "refused", report };
}
