/**
 * Catalog placements: a bundle's bytes pinned into a project range.
 *
 * A placement is the one way a project holds bytes the author did not write. The bundle is
 * validated, statically verified, and copied verbatim; the project records its id, version,
 * and bundle digest, and every later command resolves that bundle from the catalog and
 * checks the pin again. A project file is untrusted input, so nothing it says about a
 * bundle's contract is trusted: the contract comes from the catalog entry the digest names.
 */
import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { dirname, join } from "node:path";

import {
  DEFAULT_ARCH,
  archById,
  firstNonTrapOffset,
  trapByteAt,
  type ArchId,
} from "../arch/descriptor.ts";
import type { CatalogRecord, RangeSpec } from "../project/project.ts";
import type { CallTarget } from "../verify/calls.ts";
import type { CatalogRange } from "../verify/elf.ts";
import type { LeafProfile } from "../verify/isa-profile.ts";
import { digestBytes } from "../receipt/receipt.ts";
import { parseJson } from "./json.ts";
import { ARCH_CODE_BIN, validateContract, type RoutineContract } from "./schema.ts";
import { validateBundleDir } from "./validate.ts";
import { verifyCatalogBundle } from "./verify.ts";

/** The region the leaf ABI's input pointer points into: the case's input bytes. */
const LEAF_INPUT_REGION = "buf";

export type PlacementProblem = { ok: false; code: string; message: string };

export type CatalogBundle = {
  ok: true;
  dir: string;
  id: string;
  version: string;
  bundle_digest: string;
  contract: RoutineContract;
  bytes: number[];
};

/* The module's own URL, fixed at build time, the same way the guest helper finds its build
 * directory. A checkout's catalog sits beside `src`, three levels above this module. */
const MODULE_URL: string = import.meta.url;

/** The catalog in the checkout this evaluator was built from. */
export function catalogRoot(): string {
  const path: string = MODULE_URL.startsWith("file://") ? MODULE_URL.slice("file://".length) : MODULE_URL;
  return join(dirname(dirname(dirname(path))), "catalog");
}

function readBytes(path: string): number[] | null {
  let buffer: Buffer;
  try {
    buffer = readFileSync(path);
  } catch {
    return null;
  }
  const out: number[] = [];
  for (let i = 0; i < buffer.length; i++) {
    out.push(buffer[i] as number);
  }
  return out;
}

/**
 * Reads one bundle directory. With `verify`, the bytes are also put through the bundle
 * verifier, which is what a placement does once; a later command only checks the pin, so
 * it passes `false` and the bundle is re-digested without being re-analyzed.
 */
function readBundleDir(dir: string, verify: boolean): CatalogBundle | PlacementProblem {
  const validated = validateBundleDir(dir);
  if (validated.ok === false) {
    return { ok: false, code: validated.code, message: validated.message };
  }
  if (verify) {
    const verified = verifyCatalogBundle(dir);
    if (verified.ok === false) {
      return { ok: false, code: verified.code, message: verified.message };
    }
  }
  // Security Review Finding 3: confirm `contract.json` is actually sealed in `manifest.json`
  // (never trust an unpinned root `contract.json` in a v2 bundle during placement resolution).
  const manifestParsed = parseJson(readFileSync(join(dir, "manifest.json"), "utf8"));
  if (manifestParsed.ok === false || manifestParsed.value.kind !== "obj") {
    return { ok: false, code: "contract-violation", message: `invalid manifest.json in ${dir}` };
  }
  const filesIdx = manifestParsed.value.keys.indexOf("files");
  const mFilesVal = filesIdx >= 0 ? manifestParsed.value.values[filesIdx] : undefined;
  const contractPinned =
    mFilesVal !== undefined &&
    mFilesVal.kind === "obj" &&
    mFilesVal.keys.indexOf("contract.json") >= 0;
  if (!contractPinned) {
    return {
      ok: false,
      code: "contract-violation",
      message: `bundle ${dir} does not seal contract.json in manifest.files and cannot be placed via root contract.json`,
    };
  }
  const contractText = readFileSync(join(dir, "contract.json"), "utf8");
  const parsed = parseJson(contractText);
  if (parsed.ok === false) {
    return { ok: false, code: "contract-violation", message: `invalid JSON in ${dir}/contract.json at offset ${String(parsed.offset)}: ${parsed.message}` };
  }
  const checked = validateContract(parsed.value);
  if (checked.ok === false) {
    const first = checked.errors[0];
    const detail = first === undefined ? "invalid contract" : `${first.path}: ${first.message}`;
    return { ok: false, code: "contract-violation", message: `contract.json invalid (${detail})` };
  }
  const contract = checked.value;
  const arch = archById(contract.target) ?? DEFAULT_ARCH;
  const bytes = readBytes(join(dir, arch.codeBinFile));
  if (bytes === null) {
    return { ok: false, code: "contract-violation", message: `${dir}/${arch.codeBinFile} cannot be read` };
  }
  if (validated.bundleDigest === null) {
    return { ok: false, code: "contract-violation", message: `manifest.json in ${dir} has no bundle digest` };
  }
  return {
    ok: true,
    dir,
    id: contract.id,
    version: contract.version,
    bundle_digest: validated.bundleDigest,
    contract,
    bytes,
  };
}

/** One verified audited syscall primitive from the local catalog, keyed by its code digest. */
export type AuditedSyscallEntry = {
  id: string;
  version: string;
  target: ArchId;
  bundle_digest: string;
  code_sha256: string;
  code_bytes: number;
  side_effect_class: string;
};

let cachedAuditedPrimitives: Map<string, AuditedSyscallEntry> | null = null;

function collectBundleDirs(root: string, out: string[]): void {
  if (existsSync(join(root, "manifest.json"))) {
    out.push(root);
    return;
  }
  let entries: string[];
  try {
    entries = readdirSync(root);
  } catch {
    return;
  }
  for (const name of entries) {
    const child = join(root, name);
    try {
      if (statSync(child).isDirectory()) {
        collectBundleDirs(child, out);
      }
    } catch {
      continue;
    }
  }
}

/**
 * Every verified `audited_syscall_primitive` bundle in the checkout's catalog, indexed by
 * its verified `code_sha256`. Bundles that fail validation or verification are excluded so
 * syscall exceptions are tied strictly to verified catalog digests.
 */
export function auditedSyscallPrimitives(): Map<string, AuditedSyscallEntry> {
  if (cachedAuditedPrimitives !== null) {
    return cachedAuditedPrimitives;
  }
  const map = new Map<string, AuditedSyscallEntry>();
  const dirs: string[] = [];
  collectBundleDirs(catalogRoot(), dirs);
  for (const dir of dirs) {
    let contractText: string;
    try {
      contractText = readFileSync(join(dir, "contract.json"), "utf8");
    } catch {
      continue;
    }
    if (contractText.indexOf("audited_syscall_primitive") < 0) {
      continue;
    }
    const bundle = readBundleDir(dir, true);
    if (bundle.ok === false) {
      continue;
    }
    if (
      bundle.contract.verification_mode !== "audited_syscall_primitive" ||
      bundle.contract.memory.side_effect_class.startsWith("syscall:") === false
    ) {
      continue;
    }
    map.set(bundle.contract.code_sha256, {
      id: bundle.id,
      version: bundle.version,
      target: bundle.contract.target,
      bundle_digest: bundle.bundle_digest,
      code_sha256: bundle.contract.code_sha256,
      code_bytes: bundle.contract.code_bytes,
      side_effect_class: bundle.contract.memory.side_effect_class,
    });
  }
  cachedAuditedPrimitives = map;
  return map;
}

/** The bundle a `--bundle` directory names, validated and statically verified. */
export function readBundle(dir: string): CatalogBundle | PlacementProblem {
  return readBundleDir(dir, true);
}

/** The bundle a placement record names, re-digested, or a refusal when it is not there. */
export function resolveBundle(record: CatalogRecord): CatalogBundle | PlacementProblem {
  const dir = join(catalogRoot(), record.id + "@" + record.version);
  if (existsSync(join(dir, "manifest.json")) === false) {
    return {
      ok: false,
      code: "bundle-unknown",
      message: `the catalog holds no ${record.id}@${record.version}`,
    };
  }
  return readBundleDir(dir, false);
}

/** The record a project range keeps for the bundle placed into it. */
export function recordOf(bundle: CatalogBundle): CatalogRecord {
  return { id: bundle.id, version: bundle.version, bundle_digest: bundle.bundle_digest };
}

/**
 * Checks one placed range against the bundle it names: the pin, the declared length, and
 * the bytes in the image in hand. Any disagreement is a refusal, never a warning.
 */
export function placedRangeProblem(
  app: readonly number[],
  range: RangeSpec,
  bundle: CatalogBundle,
): PlacementProblem | null {
  const record = range.catalog as CatalogRecord;
  const name = range.range_id;
  if (bundle.id !== record.id || bundle.version !== record.version) {
    return {
      ok: false,
      code: "catalog-digest-mismatch",
      message: `range ${name} records ${record.id}@${record.version}, the catalog returned ${bundle.id}@${bundle.version}`,
    };
  }
  if (bundle.bundle_digest !== record.bundle_digest) {
    return {
      ok: false,
      code: "catalog-digest-mismatch",
      message:
        `range ${name} records bundle digest ${record.bundle_digest}, ` +
        `${bundle.id}@${bundle.version} digests to ${bundle.bundle_digest}`,
    };
  }
  if (range.used_length !== bundle.contract.code_bytes) {
    return {
      ok: false,
      code: "catalog-digest-mismatch",
      message:
        `range ${name} holds ${String(range.used_length)} bytes, ` +
        `${bundle.id}@${bundle.version} declares ${String(bundle.contract.code_bytes)}`,
    };
  }
  const used: number[] = [];
  for (let i = range.file_offset; i < range.file_offset + range.used_length && i < app.length; i++) {
    used.push(app[i] as number);
  }
  const digest = digestBytes(used);
  if (digest !== bundle.contract.code_sha256) {
    return {
      ok: false,
      code: "catalog-digest-mismatch",
      message:
        `range ${name} digests to ${digest}, ` +
        `${bundle.id}@${bundle.version} declares ${bundle.contract.code_sha256}`,
    };
  }
  return null;
}

/**
 * The call targets every placement in the image in hand names, checked against that image.
 * A caller resolves a `call rel32` against these, so a placement whose bytes moved, whose
 * length changed, or whose bundle no longer matches its pin is refused before any leaf is
 * verified.
 */
export function placementTargets(
  app: readonly number[],
  ranges: readonly RangeSpec[],
): { ok: true; targets: CallTarget[] } | PlacementProblem {
  const targets: CallTarget[] = [];
  for (const range of ranges) {
    if (range.catalog === undefined) {
      continue;
    }
    const resolved = resolveBundle(range.catalog);
    if (resolved.ok === false) {
      return resolved;
    }
    const problem = placedRangeProblem(app, range, resolved);
    if (problem !== null) {
      return problem;
    }
    const allowedOffsets: number[] = [];
    for (const offset of resolved.contract.allowed_entry_offsets) {
      allowedOffsets.push(offset);
    }
    targets.push({
      rangeId: range.range_id,
      entryVa: range.file_offset,
      allowedOffsets,
      contract: resolved.contract,
      callees: [],
    });
  }
  return { ok: true, targets };
}

/**
 * The `catalog_ranges` list a project carries for `verify-elf`: one record per placement,
 * with the contract fields the syscall policy reads. A project with no placements has no
 * list, and the field stays absent.
 */
export function catalogRangesFor(
  ranges: readonly RangeSpec[],
): { ok: true; list: CatalogRange[] } | PlacementProblem {
  const list: CatalogRange[] = [];
  for (const range of ranges) {
    if (range.catalog === undefined) {
      continue;
    }
    const resolved = resolveBundle(range.catalog);
    if (resolved.ok === false) {
      return resolved;
    }
    list.push({
      range_id: range.range_id,
      file_offset: range.file_offset,
      capacity: range.capacity,
      used_length: range.used_length,
      verification_mode: resolved.contract.verification_mode,
      side_effect_class: resolved.contract.memory.side_effect_class,
    });
  }
  return { ok: true, list };
}

/**
 * Why the leaf ABI cannot enter a routine with this contract, or null when it can.
 *
 * The leaf ABI hands a routine one read-only input buffer in the profile's pointer register
 * and that buffer's length in the length register, and it reads the result from the result
 * register. No other register is established: one holds whatever the caller left there. A
 * routine that asks for more than that cannot stand where the leaf ABI enters it, and
 * matching the bytes of a bundle proves only that the bundle was copied, never that the
 * entry establishes what the routine's contract requires.
 */
export function leafAbiProblem(contract: RoutineContract, profile: LeafProfile): string | null {
  for (const param of contract.abi.params) {
    if (param.reg === profile.inputPointerReg) {
      if (param.kind !== "ptr") {
        return `it names ${param.reg} as a ${param.kind}, and the leaf ABI hands ${param.reg} a pointer to the input`;
      }
      if (param.access !== "read") {
        return `it writes through ${param.reg}, and the leaf ABI hands ${param.reg} a read-only input buffer`;
      }
      if (param.regions.indexOf(LEAF_INPUT_REGION) < 0) {
        return `it does not declare the leaf ABI's ${LEAF_INPUT_REGION} region for ${param.reg}`;
      }
      if (param.span_bytes.op !== "param" || param.span_bytes.reg !== profile.inputLengthReg) {
        return `it measures ${param.reg} by something other than ${profile.inputLengthReg}, which holds the input length`;
      }
      continue;
    }
    if (param.reg === profile.inputLengthReg) {
      if (param.kind !== "int") {
        return `it names ${param.reg} as a ${param.kind}, and the leaf ABI hands ${param.reg} the input length`;
      }
      if (param.signed) {
        return `it declares ${param.reg} signed, and the leaf ABI hands ${param.reg} an unsigned length`;
      }
      if (param.min !== 0) {
        return `it requires at least ${String(param.min)} input bytes, and the leaf ABI may hand it none`;
      }
      if (param.max !== "profile.max_input_bytes" && (typeof param.max !== "number" || param.max > profile.maxInputBytes)) {
        return `it accepts more input than the leaf ABI's ${String(profile.maxInputBytes)}-byte cap`;
      }
      continue;
    }
    return `it takes a parameter in ${param.reg}, which the leaf ABI proves nothing about`;
  }
  return null;
}

/**
 * The image and range table a placement produces: the bundle's bytes verbatim at the
 * range's offset, `0xCC` to the range's capacity, the range's length set to the bundle's
 * code, and the bundle's record on the range.
 */
export function placeInto(
  app: readonly number[],
  range: RangeSpec,
  bundle: CatalogBundle,
): { ok: true; app: number[]; range: RangeSpec } | PlacementProblem {
  if (bundle.bytes.length > range.capacity) {
    return {
      ok: false,
      code: "capacity-overflow",
      message:
        `the bundle is ${String(bundle.bytes.length)} bytes, past the range's capacity of ` +
        String(range.capacity),
    };
  }
  const end = range.file_offset + range.capacity;
  if (app.length < end) {
    return {
      ok: false,
      code: "capacity-overflow",
      message: `the image is ${String(app.length)} bytes, shorter than the range end at ${String(end)}`,
    };
  }
  // A placement fills a slot that holds nothing: a range with bytes in it is the author's,
  // and overwriting them would drop a leaf the receipt already covers.
  if (range.used_length !== 0) {
    return {
      ok: false,
      code: "range-occupied",
      message: `range ${range.range_id} already holds ${String(range.used_length)} bytes`,
    };
  }
  const arch = archById(bundle.contract.target) ?? DEFAULT_ARCH;
  const badOffset = firstNonTrapOffset(arch, app, range.file_offset, end);
  if (badOffset >= 0) {
    return {
      ok: false,
      code: "range-occupied",
      message: `range ${range.range_id} holds a byte at offset ${String(badOffset - range.file_offset)} that is not 0x${arch.trapPatternHex} padding`,
    };
  }
  const nextApp = app.slice();
  for (let i = 0; i < range.capacity; i++) {
    nextApp[range.file_offset + i] =
      i < bundle.bytes.length ? (bundle.bytes[i] as number) : trapByteAt(arch, i - bundle.bytes.length);
  }
  const placed: RangeSpec = {
    range_id: range.range_id,
    file_offset: range.file_offset,
    capacity: range.capacity,
    used_length: bundle.bytes.length,
    allowed_edges: range.allowed_edges.slice(),
    catalog: recordOf(bundle),
  };
  return { ok: true, app: nextApp, range: placed };
}
