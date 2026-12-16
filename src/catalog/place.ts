/**
 * Catalog placements: a bundle's bytes pinned into a project range.
 *
 * A placement is the one way a project holds bytes the author did not write. The bundle is
 * validated, statically verified, and copied verbatim; the project records its id, version,
 * and bundle digest, and every later command resolves that bundle from the catalog and
 * checks the pin again. A project file is untrusted input, so nothing it says about a
 * bundle's contract is trusted: the contract comes from the catalog entry the digest names.
 */
import { existsSync, readFileSync } from "node:fs";
import { dirname, join } from "node:path";

import type { CatalogRecord, RangeSpec } from "../project/project.ts";
import type { CallTarget } from "../verify/calls.ts";
import type { CatalogRange } from "../verify/elf.ts";
import { digestBytes } from "../receipt/receipt.ts";
import { parseJson } from "./json.ts";
import { validateContract, type RoutineContract } from "./schema.ts";
import { validateBundleDir } from "./validate.ts";
import { verifyCatalogBundle } from "./verify.ts";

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
  const bytes = readBytes(join(dir, "x86_64.bin"));
  if (bytes === null) {
    return { ok: false, code: "contract-violation", message: `${dir}/x86_64.bin cannot be read` };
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
  for (let i = range.file_offset; i < end; i++) {
    if ((app[i] as number) !== 0xcc) {
      return {
        ok: false,
        code: "range-occupied",
        message: `range ${range.range_id} holds a byte at offset ${String(i - range.file_offset)} that is not 0xcc padding`,
      };
    }
  }
  const nextApp = app.slice();
  for (let i = 0; i < range.capacity; i++) {
    nextApp[range.file_offset + i] = i < bundle.bytes.length ? (bundle.bytes[i] as number) : 0xcc;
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
