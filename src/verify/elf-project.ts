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

import { DEFAULT_ARCH, archById } from "../arch/descriptor.ts";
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
  verifyElf,
  type AuthoredRange,
  type CatalogRange,
  type DataRange,
  type ElfCetPolicy,
  type ElfLayout,
  type ElfVerifyResult,
} from "./elf.ts";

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
  const loaded = loadProject(projectDir);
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
