/**
 * The detached receipt: the evaluator's authenticated record of what it accepted.
 *
 * The receipt is written by the evaluator and authenticated with a key the evaluator
 * holds, so a receipt written by an author is not accepted on its own. Every digest in
 * it is re-derived from the artifacts before it is trusted.
 *
 * Serialization is explicit and ordered, so the seal never depends on how a JSON
 * library happens to lay out keys.
 */
import { createHash, createHmac, timingSafeEqual } from "node:crypto";

import {
  hasElfMagic,
  inspectImageEnvelope,
  isPinnedEnvelopeDigest,
  NONE_ENVELOPE_DIGEST,
} from "../verify/elf.ts";

export type CaseResult = { name: string; ok: boolean; detail: string };

export type RangeRecord = {
  range_id: string;
  file_offset: number;
  image_relative_va: number;
  capacity: number;
  used_length: number;
  digest: string;
  allowed_edges: number[];
  /** Present and equal to `"data"` only for non-executable data ranges (omitted for code ranges). */
  kind?: "data";
  /**
   * Optional WebAssembly Data-section metadata pinned when a project declares a WASM data
   * range (`wasm32-*` / `wasm64-*`). Omitted when absent so prior receipts keep identical bytes.
   */
  wasm_data_segment?: number;
  segment_mode?: "active" | "passive";
  memory_index?: number;
  memory_offset?: number | null;
  access?: "read" | "read_write";
  /**
   * The catalog bundle the range holds, when the range holds one. A range without a
   * placement has no such field, so a receipt written before placements existed serializes
   * to the same bytes it always did.
   */
  bundle?: BundleRecord;
};

/** The catalog bundle a range record names: its id, version, and bundle digest. */
export type BundleRecord = { id: string; version: string; digest: string };

export type Receipt = {
  schema: string;
  app_digest: string;
  intent_digest: string;
  tests_digest: string;
  parent_digest: string | null;
  verifier: { name: string; version: string; profile: string; build_fingerprint?: string };
  target: string;
  abi: string;
  envelope_digest: string;
  results: { public: CaseResult[]; hidden: CaseResult[] };
  ranges: RangeRecord[];
  /**
   * SHA-256 of `exceptions.json` when the project carries reviewed safety exceptions.
   * Omitted when absent so receipts without exceptions serialize identically to v1.
   */
  exceptions_digest?: string;
};

export type SealedReceipt = {
  receipt: Receipt;
  seal: { algorithm: string; digest: string; mac: string };
};

export type ReceiptProblem = { code: string; message: string; field: string };

export type ReceiptCheck =
  | { ok: true; digest: string }
  | { ok: false; code: string; message: string; field: string; problems: ReceiptProblem[] };

export const RECEIPT_SCHEMA = "zerolang-receipt-v1";

export function digestBuffer(buffer: Buffer): string {
  return "sha256:" + createHash("sha256").update(buffer).digest("hex");
}

export function digestBytes(bytes: readonly number[]): string {
  const buffer = Buffer.alloc(bytes.length);
  for (let i = 0; i < bytes.length; i++) {
    buffer[i] = bytes[i] as number;
  }
  return digestBuffer(buffer);
}

export function digestText(text: string): string {
  return "sha256:" + createHash("sha256").update(text, "utf8").digest("hex");
}

function quoted(value: string): string {
  return JSON.stringify(value);
}

function numberText(value: number): string {
  if (Number.isFinite(value) === false) {
    throw new Error("receipt contains a non-finite number");
  }
  return String(value);
}

function serializeResults(results: CaseResult[]): string {
  const parts: string[] = [];
  for (const result of results) {
    parts.push(
      "{" +
        quoted("name") + ":" + quoted(result.name) + "," +
        quoted("ok") + ":" + (result.ok ? "true" : "false") + "," +
        quoted("detail") + ":" + quoted(result.detail) +
        "}",
    );
  }
  return "[" + parts.join(",") + "]";
}

function serializeRange(range: RangeRecord): string {
  const edges: string[] = [];
  for (const edge of range.allowed_edges) {
    edges.push(numberText(edge));
  }
  /* A bundle, when the range holds one, comes last and only then: a range without a
   * placement serializes exactly as it did before placements existed. */
  const bundle =
    range.bundle === undefined
      ? ""
      : "," +
        quoted("bundle") + ":{" +
        quoted("id") + ":" + quoted(range.bundle.id) + "," +
        quoted("version") + ":" + quoted(range.bundle.version) + "," +
        quoted("digest") + ":" + quoted(range.bundle.digest) +
        "}";
  const kindField = range.kind === "data" ? "," + quoted("kind") + ":" + quoted("data") : "";
  const wasmDataFields =
    (range.wasm_data_segment !== undefined
      ? "," + quoted("wasm_data_segment") + ":" + numberText(range.wasm_data_segment)
      : "") +
    (range.segment_mode !== undefined
      ? "," + quoted("segment_mode") + ":" + quoted(range.segment_mode)
      : "") +
    (range.memory_index !== undefined
      ? "," + quoted("memory_index") + ":" + numberText(range.memory_index)
      : "") +
    (range.memory_offset !== undefined
      ? "," + quoted("memory_offset") + ":" + (range.memory_offset === null ? "null" : numberText(range.memory_offset))
      : "") +
    (range.access !== undefined
      ? "," + quoted("access") + ":" + quoted(range.access)
      : "");
  return (
    "{" +
    quoted("range_id") + ":" + quoted(range.range_id) + "," +
    quoted("file_offset") + ":" + numberText(range.file_offset) + "," +
    quoted("image_relative_va") + ":" + numberText(range.image_relative_va) + "," +
    quoted("capacity") + ":" + numberText(range.capacity) + "," +
    quoted("used_length") + ":" + numberText(range.used_length) + "," +
    quoted("digest") + ":" + quoted(range.digest) + "," +
    quoted("allowed_edges") + ":[" + edges.join(",") + "]" +
    kindField +
    wasmDataFields +
    bundle +
    "}"
  );
}

/** The canonical form of a receipt, in a fixed key and list order. */
export function serializeReceipt(receipt: Receipt): string {
  const ranges: string[] = [];
  for (const range of receipt.ranges) {
    ranges.push(serializeRange(range));
  }
  const parent = receipt.parent_digest === null ? "null" : quoted(receipt.parent_digest);
  const exceptions =
    receipt.exceptions_digest === undefined
      ? ""
      : "," + quoted("exceptions_digest") + ":" + quoted(receipt.exceptions_digest);
  return (
    "{" +
    quoted("schema") + ":" + quoted(receipt.schema) + "," +
    quoted("app_digest") + ":" + quoted(receipt.app_digest) + "," +
    quoted("intent_digest") + ":" + quoted(receipt.intent_digest) + "," +
    quoted("tests_digest") + ":" + quoted(receipt.tests_digest) + "," +
    quoted("parent_digest") + ":" + parent + "," +
    quoted("verifier") + ":{" +
    quoted("name") + ":" + quoted(receipt.verifier.name) + "," +
    quoted("version") + ":" + quoted(receipt.verifier.version) + "," +
    quoted("profile") + ":" + quoted(receipt.verifier.profile) +
    (receipt.verifier.build_fingerprint === undefined
      ? ""
      : "," + quoted("build_fingerprint") + ":" + quoted(receipt.verifier.build_fingerprint)) +
    "}," +
    quoted("target") + ":" + quoted(receipt.target) + "," +
    quoted("abi") + ":" + quoted(receipt.abi) + "," +
    quoted("envelope_digest") + ":" + quoted(receipt.envelope_digest) + "," +
    quoted("results") + ":{" +
    quoted("public") + ":" + serializeResults(receipt.results.public) + "," +
    quoted("hidden") + ":" + serializeResults(receipt.results.hidden) +
    "}," +
    quoted("ranges") + ":[" + ranges.join(",") + "]" +
    exceptions +
    "}"
  );
}

export function receiptDigest(receipt: Receipt): string {
  return "sha256:" + createHash("sha256").update(serializeReceipt(receipt), "utf8").digest("hex");
}

/** The evaluator's authentication of a receipt, keyed by a secret it holds. */
export function receiptMac(receipt: Receipt, key: string): string {
  return "hmac-sha256:" + createHmac("sha256", key).update(serializeReceipt(receipt), "utf8").digest("hex");
}

export function sealReceipt(receipt: Receipt, key: string): SealedReceipt {
  return {
    receipt,
    seal: { algorithm: "hmac-sha256", digest: receiptDigest(receipt), mac: receiptMac(receipt, key) },
  };
}

function rangeShapeProblems(range: RangeRecord): ReceiptProblem[] {
  const problems: ReceiptProblem[] = [];
  if (typeof range.range_id !== "string" || range.range_id.length === 0) {
    problems.push({ code: "range-unknown", message: "a range has an empty id", field: "range_id" });
  }
  if (range.kind !== undefined && range.kind !== "data") {
    problems.push({
      code: "envelope-mismatch",
      message: `range ${range.range_id} has invalid kind "${String(range.kind)}"`,
      field: "kind",
    });
  }
  const hasWasmDataMeta =
    range.wasm_data_segment !== undefined ||
    range.segment_mode !== undefined ||
    range.memory_index !== undefined ||
    range.memory_offset !== undefined ||
    range.access !== undefined;
  if (hasWasmDataMeta) {
    if (range.kind !== "data") {
      problems.push({
        code: "envelope-mismatch",
        message: `range ${range.range_id} carries WebAssembly data-segment fields without kind "data"`,
        field: "kind",
      });
    }
    if (
      typeof range.wasm_data_segment !== "number" ||
      Number.isSafeInteger(range.wasm_data_segment) === false ||
      range.wasm_data_segment < 0
    ) {
      problems.push({
        code: "envelope-mismatch",
        message: `range ${range.range_id} requires non-negative integer wasm_data_segment`,
        field: "wasm_data_segment",
      });
    }
    if (range.segment_mode !== "active" && range.segment_mode !== "passive") {
      problems.push({
        code: "envelope-mismatch",
        message: `range ${range.range_id} requires segment_mode "active" or "passive"`,
        field: "segment_mode",
      });
    } else if (range.segment_mode === "active") {
      if (
        range.memory_index !== undefined &&
        (typeof range.memory_index !== "number" ||
          Number.isSafeInteger(range.memory_index) === false ||
          range.memory_index < 0)
      ) {
        problems.push({
          code: "envelope-mismatch",
          message: `range ${range.range_id} active data segment requires non-negative integer memory_index`,
          field: "memory_index",
        });
      }
      if (
        typeof range.memory_offset !== "number" ||
        Number.isSafeInteger(range.memory_offset) === false ||
        range.memory_offset < 0
      ) {
        problems.push({
          code: "envelope-mismatch",
          message: `range ${range.range_id} active data segment requires non-negative integer memory_offset`,
          field: "memory_offset",
        });
      }
    } else {
      if (range.memory_offset !== undefined && range.memory_offset !== null) {
        problems.push({
          code: "envelope-mismatch",
          message: `range ${range.range_id} passive data segment cannot declare numeric memory_offset`,
          field: "memory_offset",
        });
      }
      if (range.memory_index !== undefined) {
        problems.push({
          code: "envelope-mismatch",
          message: `range ${range.range_id} passive data segment cannot declare memory_index`,
          field: "memory_index",
        });
      }
    }
    if (range.access !== undefined && range.access !== "read" && range.access !== "read_write") {
      problems.push({
        code: "envelope-mismatch",
        message: `range ${range.range_id} data segment access must be "read" or "read_write"`,
        field: "access",
      });
    }
  }
  if (typeof range.file_offset !== "number" || Number.isInteger(range.file_offset) === false || range.file_offset < 0) {
    problems.push({ code: "envelope-mismatch", message: `range ${range.range_id} has no usable file offset`, field: "file_offset" });
  }
  if (typeof range.capacity !== "number" || Number.isInteger(range.capacity) === false || range.capacity <= 0) {
    problems.push({ code: "capacity-overflow", message: `range ${range.range_id} has no capacity`, field: "capacity" });
  }
  if (typeof range.used_length !== "number" || Number.isInteger(range.used_length) === false || range.used_length < 0 || range.used_length > range.capacity) {
    problems.push({
      code: "capacity-overflow",
      message: `range ${range.range_id} uses ${range.used_length} of ${range.capacity} bytes`,
      field: "used_length",
    });
  }
  // The edge list is read from a file, so its shape is checked before anything iterates
  // it: an array-like value with a huge length would otherwise run the loop unbounded.
  if (Array.isArray(range.allowed_edges) === false) {
    problems.push({
      code: "envelope-mismatch",
      message: `range ${range.range_id} has no allowed edges list`,
      field: "allowed_edges",
    });
    return problems;
  }
  if (Number.isInteger(range.capacity) && range.capacity > 0 && range.allowed_edges.length > range.capacity) {
    problems.push({
      code: "edge-out-of-range",
      message: `range ${range.range_id} lists ${range.allowed_edges.length} allowed edges for a capacity of ${range.capacity}`,
      field: "allowed_edges",
    });
    return problems;
  }
  for (const edge of range.allowed_edges) {
    if (typeof edge !== "number" || Number.isInteger(edge) === false) {
      problems.push({
        code: "edge-out-of-range",
        message: `range ${range.range_id} lists an edge that is not an offset`,
        field: "allowed_edges",
      });
      break;
    }
  }
  return problems;
}

/**
 * The first pair of ranges that overlap, or null. Ranges are disjoint slots in one image,
 * so a receipt that stacks them over the same bytes would make a per-range pass copy those
 * bytes once per range. The sweep sorts a copy and stops at the first overlap.
 */
function rangeOverlapProblem(ranges: readonly RangeRecord[]): ReceiptProblem | null {
  const ordered: RangeRecord[] = [];
  for (const range of ranges) {
    ordered.push(range);
  }
  ordered.sort((left: RangeRecord, right: RangeRecord): number => left.file_offset - right.file_offset);
  for (let i = 1; i < ordered.length; i++) {
    const previous = ordered[i - 1] as RangeRecord;
    const range = ordered[i] as RangeRecord;
    if (range.file_offset < previous.file_offset + previous.capacity) {
      return {
        code: "envelope-mismatch",
        message: `range ${range.range_id} overlaps range ${previous.range_id}`,
        field: "ranges",
      };
    }
  }
  return null;
}

/** The edge order a checked range needs: strictly increasing, inside the used bytes. */
function rangeOrderProblems(range: RangeRecord): ReceiptProblem[] {
  const problems: ReceiptProblem[] = [];
  let previous = -1;
  for (const edge of range.allowed_edges) {
    if (edge <= previous) {
      problems.push({
        code: "envelope-mismatch",
        message: `range ${range.range_id} lists allowed edges out of order`,
        field: "allowed_edges",
      });
      break;
    }
    if (edge < 0 || edge >= range.used_length) {
      problems.push({
        code: "edge-out-of-range",
        message: `range ${range.range_id} allows an edge at ${edge}, outside its used bytes`,
        field: "allowed_edges",
      });
      break;
    }
    previous = edge;
  }
  return problems;
}

export type Artifacts = { app: readonly number[]; intent: string; tests: string; exceptions?: string | null };

/**
 * Checks a receipt against the artifacts it claims to describe and against the
 * evaluator's key. A receipt that was edited, forged, or carried over from another
 * project is rejected, and every problem is reported at once.
 */
export function checkReceipt(sealed: SealedReceipt, artifacts: Artifacts, key: string): ReceiptCheck {
  const problems: ReceiptProblem[] = [];
  const receipt = sealed.receipt;

  if (receipt.schema !== RECEIPT_SCHEMA) {
    problems.push({ code: "envelope-mismatch", message: `unknown receipt schema ${receipt.schema}`, field: "schema" });
  }

  // The shape of every range comes first. The receipt is serialized to check its seal and
  // the passes below read these values, so a value that is not the plain numbers and lists
  // the format names is refused before anything serializes, allocates, or iterates it. An
  // allowed edges value with a huge length, or a range that ends past the image, cannot
  // reach a loop this way.
  const shapeProblems: ReceiptProblem[] = [];
  if (Array.isArray(receipt.ranges) === false) {
    shapeProblems.push({ code: "envelope-mismatch", message: "the receipt has no ranges list", field: "ranges" });
  } else {
    const seen = new Set<string>();
    for (const range of receipt.ranges) {
      if (seen.has(range.range_id)) {
        shapeProblems.push({ code: "range-unknown", message: `range ${range.range_id} appears twice`, field: "ranges" });
      }
      seen.add(range.range_id);
      for (const problem of rangeShapeProblems(range)) {
        shapeProblems.push(problem);
      }
      if (range.file_offset + range.capacity > artifacts.app.length) {
        shapeProblems.push({
          code: "capacity-overflow",
          message: `range ${range.range_id} ends at ${range.file_offset + range.capacity}, past the ${artifacts.app.length}-byte image`,
          field: "ranges",
        });
      }
    }
    // Ranges are disjoint slots in one image. A receipt that stacks many ranges over the
    // same bytes would make the digest pass copy those bytes once per range, so an overlap
    // is refused here, before the pass runs.
    if (shapeProblems.length === 0) {
      const overlap = rangeOverlapProblem(receipt.ranges);
      if (overlap !== null) {
        shapeProblems.push(overlap);
      }
    }
  }
  if (shapeProblems.length > 0) {
    for (const problem of shapeProblems) {
      problems.push(problem);
    }
    const first = problems[0] as ReceiptProblem;
    return { ok: false, code: first.code, message: first.message, field: first.field, problems };
  }

  // Authentication comes before anything reads the image. A receipt this evaluator did not
  // sign is refused on its seal alone, so an untrusted project cannot make the checker
  // copy image bytes or allocate per range.
  if (sealed.seal.algorithm !== "hmac-sha256") {
    problems.push({ code: "envelope-mismatch", message: `unknown seal algorithm ${sealed.seal.algorithm}`, field: "seal" });
  }

  const actualDigest = receiptDigest(receipt);
  if (actualDigest !== sealed.seal.digest) {
    problems.push({
      code: "envelope-mismatch",
      message: `receipt contents hash to ${actualDigest}, seal says ${sealed.seal.digest}`,
      field: "seal",
    });
  }

  const expectedMac = receiptMac(receipt, key);
  if (macEquals(expectedMac, sealed.seal.mac) === false) {
    problems.push({
      code: "envelope-mismatch",
      message: "the receipt was not authenticated by this evaluator",
      field: "mac",
    });
  }

  if (problems.length > 0) {
    const first = problems[0] as ReceiptProblem;
    return { ok: false, code: first.code, message: first.message, field: first.field, problems };
  }

  const appDigest = digestBytes(artifacts.app);
  if (appDigest !== receipt.app_digest) {
    problems.push({
      code: "envelope-mismatch",
      message: `app digest is ${appDigest}, receipt says ${receipt.app_digest}`,
      field: "app_digest",
    });
  }
  const intentDigest = digestText(artifacts.intent);
  if (intentDigest !== receipt.intent_digest) {
    problems.push({
      code: "envelope-mismatch",
      message: `intent digest is ${intentDigest}, receipt says ${receipt.intent_digest}`,
      field: "intent_digest",
    });
  }
  const testsDigest = digestText(artifacts.tests);
  if (testsDigest !== receipt.tests_digest) {
    problems.push({
      code: "envelope-mismatch",
      message: `tests digest is ${testsDigest}, receipt says ${receipt.tests_digest}`,
      field: "tests_digest",
    });
  }
  if (typeof receipt.envelope_digest !== "string" || receipt.envelope_digest.length === 0) {
    problems.push({
      code: "envelope-mismatch",
      message: "the receipt has no envelope digest",
      field: "envelope_digest",
    });
  } else if (receipt.envelope_digest === NONE_ENVELOPE_DIGEST) {
    if (hasElfMagic(artifacts.app)) {
      problems.push({
        code: "envelope-mismatch",
        message: "an ELF64 image must carry a pinned envelope digest, not none:unpinned",
        field: "envelope_digest",
      });
    }
  } else if (isPinnedEnvelopeDigest(receipt.envelope_digest) === false) {
    problems.push({
      code: "envelope-mismatch",
      message: `receipt names unknown envelope digest ${receipt.envelope_digest}`,
      field: "envelope_digest",
    });
  } else {
    const checkedEnvelope = inspectImageEnvelope(artifacts.app);
    if (checkedEnvelope.kind !== "pinned") {
      const detail =
        checkedEnvelope.kind === "invalid"
          ? checkedEnvelope.message
          : "the image does not carry a pinned ELF64 envelope";
      problems.push({
        code: "envelope-mismatch",
        message: detail,
        field: "envelope_digest",
      });
    } else if (checkedEnvelope.digest !== receipt.envelope_digest) {
      problems.push({
        code: "envelope-mismatch",
        message: `envelope digest is ${checkedEnvelope.digest}, receipt says ${receipt.envelope_digest}`,
        field: "envelope_digest",
      });
    }
  }
  if (receipt.exceptions_digest !== undefined) {
    if (artifacts.exceptions === undefined || artifacts.exceptions === null) {
      problems.push({
        code: "receipt-untrusted",
        message: "receipt binds exceptions.json (" + receipt.exceptions_digest + "), but exceptions.json is absent",
        field: "exceptions_digest",
      });
    } else {
      const actualEx = digestText(artifacts.exceptions);
      if (actualEx !== receipt.exceptions_digest) {
        problems.push({
          code: "receipt-untrusted",
          message: `exceptions.json digest is ${actualEx}, receipt says ${receipt.exceptions_digest}`,
          field: "exceptions_digest",
        });
      }
    }
  } else if (artifacts.exceptions !== undefined && artifacts.exceptions !== null) {
    problems.push({
      code: "receipt-untrusted",
      message: "project carries exceptions.json, but the authenticated receipt does not bind it",
      field: "exceptions_digest",
    });
  }
  if (problems.length > 0) {
    const first = problems[0] as ReceiptProblem;
    return { ok: false, code: first.code, message: first.message, field: first.field, problems };
  }

  // The edge order and the range digests are checked once the shape, the seal, and the
  // artifacts hold. The ranges are disjoint and inside the image, so these passes copy each
  // image byte at most once.
  for (const range of receipt.ranges) {
    for (const problem of rangeOrderProblems(range)) {
      problems.push(problem);
    }
  }

  // The recorded range digests are re-derived from the image, never trusted as written: a
  // digest over different bytes means the receipt does not describe this app.
  for (const range of receipt.ranges) {
    if (range.image_relative_va !== range.file_offset) {
      problems.push({
        code: "envelope-mismatch",
        message: `range ${range.range_id} sits at va ${range.image_relative_va}, not its file offset ${range.file_offset}`,
        field: "ranges",
      });
    }
    // The shape check refuses a used_length outside the capacity; never size work from it
    // anyway, or a forged receipt could turn this loop into an unbounded allocation.
    if (range.used_length < 0 || range.used_length > range.capacity) {
      continue;
    }
    const used: number[] = [];
    for (let i = range.file_offset; i < range.file_offset + range.used_length; i++) {
      used.push(artifacts.app[i] as number);
    }
    const actualRangeDigest = digestBytes(used);
    if (actualRangeDigest !== range.digest) {
      problems.push({
        code: "envelope-mismatch",
        message: `range ${range.range_id} digest is ${actualRangeDigest}, receipt says ${range.digest}`,
        field: "ranges",
      });
    }
  }

  if (problems.length > 0) {
    const first = problems[0] as ReceiptProblem;
    return { ok: false, code: first.code, message: first.message, field: first.field, problems };
  }
  return { ok: true, digest: actualDigest };
}

function macEquals(expected: string, actual: string): boolean {
  const a = Buffer.from(expected, "utf8");
  const b = Buffer.from(actual, "utf8");
  if (a.length !== b.length) {
    return false;
  }
  return timingSafeEqual(a, b);
}

/**
 * The evaluator's signature on a receipt, on its own. A rollback consults this to walk
 * another revision's history, where the artifacts it recorded are not the ones the
 * project holds now; `checkReceipt` is the check for the artifacts in hand.
 */
export function receiptAuthentic(sealed: SealedReceipt, key: string): boolean {
  const receipt = sealed.receipt;
  if (sealed.seal.algorithm !== "hmac-sha256") {
    return false;
  }
  if (receiptDigest(receipt) !== sealed.seal.digest) {
    return false;
  }
  return macEquals(receiptMac(receipt, key), sealed.seal.mac);
}

export function allCasesPassed(receipt: Receipt): boolean {
  for (const result of receipt.results.public) {
    if (!result.ok) {
      return false;
    }
  }
  for (const result of receipt.results.hidden) {
    if (!result.ok) {
      return false;
    }
  }
  return true;
}
