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

export type CaseResult = { name: string; ok: boolean; detail: string };

export type RangeRecord = {
  range_id: string;
  file_offset: number;
  image_relative_va: number;
  capacity: number;
  used_length: number;
  digest: string;
  allowed_edges: number[];
};

export type Receipt = {
  schema: string;
  app_digest: string;
  intent_digest: string;
  tests_digest: string;
  parent_digest: string | null;
  verifier: { name: string; version: string; profile: string };
  target: string;
  abi: string;
  envelope_digest: string;
  results: { public: CaseResult[]; hidden: CaseResult[] };
  ranges: RangeRecord[];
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

export function digestBytes(bytes: readonly number[]): string {
  const buffer = Buffer.alloc(bytes.length);
  for (let i = 0; i < bytes.length; i++) {
    buffer[i] = bytes[i] as number;
  }
  return "sha256:" + createHash("sha256").update(buffer).digest("hex");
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
  return (
    "{" +
    quoted("range_id") + ":" + quoted(range.range_id) + "," +
    quoted("file_offset") + ":" + numberText(range.file_offset) + "," +
    quoted("image_relative_va") + ":" + numberText(range.image_relative_va) + "," +
    quoted("capacity") + ":" + numberText(range.capacity) + "," +
    quoted("used_length") + ":" + numberText(range.used_length) + "," +
    quoted("digest") + ":" + quoted(range.digest) + "," +
    quoted("allowed_edges") + ":[" + edges.join(",") + "]" +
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
    "}," +
    quoted("target") + ":" + quoted(receipt.target) + "," +
    quoted("abi") + ":" + quoted(receipt.abi) + "," +
    quoted("envelope_digest") + ":" + quoted(receipt.envelope_digest) + "," +
    quoted("results") + ":{" +
    quoted("public") + ":" + serializeResults(receipt.results.public) + "," +
    quoted("hidden") + ":" + serializeResults(receipt.results.hidden) +
    "}," +
    quoted("ranges") + ":[" + ranges.join(",") + "]" +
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

function rangeProblems(range: RangeRecord): ReceiptProblem[] {
  const problems: ReceiptProblem[] = [];
  if (range.range_id.length === 0) {
    problems.push({ code: "range-unknown", message: "a range has an empty id", field: "range_id" });
  }
  if (range.capacity <= 0) {
    problems.push({ code: "capacity-overflow", message: `range ${range.range_id} has no capacity`, field: "capacity" });
  }
  if (range.used_length < 0 || range.used_length > range.capacity) {
    problems.push({
      code: "capacity-overflow",
      message: `range ${range.range_id} uses ${range.used_length} of ${range.capacity} bytes`,
      field: "used_length",
    });
  }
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

export type Artifacts = { app: readonly number[]; intent: string; tests: string };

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

  const seen = new Set<string>();
  for (const range of receipt.ranges) {
    if (seen.has(range.range_id)) {
      problems.push({ code: "range-unknown", message: `range ${range.range_id} appears twice`, field: "ranges" });
    }
    seen.add(range.range_id);
    for (const problem of rangeProblems(range)) {
      problems.push(problem);
    }
  }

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

  // The recorded range digests and lengths are re-derived from the image, never
  // trusted as written: a digest over different bytes, or image bytes hiding in a
  // range's slack past its claimed used length, means the receipt does not describe
  // this app. These run after the seal checks so a forged seal still reports first.
  for (const range of receipt.ranges) {
    if (range.image_relative_va !== range.file_offset) {
      problems.push({
        code: "envelope-mismatch",
        message: `range ${range.range_id} sits at va ${range.image_relative_va}, not its file offset ${range.file_offset}`,
        field: "ranges",
      });
    }
    if (range.file_offset < 0 || range.file_offset + range.capacity > artifacts.app.length) {
      problems.push({
        code: "capacity-overflow",
        message: `range ${range.range_id} ends at ${range.file_offset + range.capacity}, past the ${artifacts.app.length}-byte image`,
        field: "ranges",
      });
      continue;
    }
    // An out-of-range used_length is already recorded by rangeProblems above; never
    // size work from it, or a forged receipt turns this loop into unbounded allocation.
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
    for (let i = range.file_offset + range.used_length; i < range.file_offset + range.capacity; i++) {
      if (artifacts.app[i] !== 0xcc) {
        problems.push({
          code: "envelope-mismatch",
          message: `range ${range.range_id} holds a non-padding byte at offset ${i - range.file_offset}, inside its slack`,
          field: "ranges",
        });
        break;
      }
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
