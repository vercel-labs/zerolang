import { test } from "node:test";
import assert from "node:assert/strict";
import { lstatSync, mkdirSync, mkdtempSync, readFileSync, rmSync, statSync, symlinkSync, unlinkSync, writeFileSync, existsSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { createHash } from "node:crypto";

import { digestBytes, receiptMac, sealReceipt, serializeReceipt, type RangeRecord, type SealedReceipt } from "../src/receipt/receipt.ts";
import { hexOf } from "../src/store/store.ts";
import { KEY_FILE, runCli as runZerolang } from "./harness.ts";

/** A leaf the verifier accepts: sum the input bytes in rax. */
const LEAF: string = "31 c0 48 85 f6 74 11 31 d2 0f b6 0c 17 48 01 c8 48 ff c2 48 39 f2 72 f1 c3";

function fresh(): string {
  return mkdtempSync(join(tmpdir(), "zerolang-project-"));
}

function json(result: { stdout: string }): Record<string, unknown> {
  return JSON.parse(result.stdout) as Record<string, unknown>;
}


function writeCases(dir: string, cases: { name: string; stdin_hex: string; stdout: string }[]): string {
  const full: { name: string; stdin_hex: string; stdout: string; exit: number }[] = [];
  for (const item of cases) {
    full.push({ name: item.name, stdin_hex: item.stdin_hex, stdout: item.stdout, exit: 0 });
  }
  const path = join(dir, "cases.json");
  writeFileSync(path, JSON.stringify({ cases: full }, null, 2) + "\n");
  return path;
}

function createProject(): string {
  const dir = fresh();
  const created = runZerolang(["create", dir, "--range", "leaf_sum:4096:64", "--leaf", LEAF]);
  assert.equal(created.status, 0, created.stderr);
  return dir;
}

test("create publishes a first revision and keeps the evaluator key out of the project", () => {
  const dir = fresh();
  const created = runZerolang(["create", dir, "--range", "leaf_sum:4096:64", "--leaf", LEAF]);
  assert.equal(created.status, 0, created.stdout + created.stderr);
  const report = json(created);
  assert.equal(report.ok, true);
  assert.match(String(report.revision), /^sha256:[0-9a-f]{64}$/);
  assert.equal(existsSync(join(dir, "intent.md")), true);
  assert.equal(existsSync(join(dir, "tests", "public.json")), true);
  assert.equal(existsSync(join(dir, "project.json")), true);
  assert.equal(existsSync(join(dir, "receipt.json")), false);
  // The key belongs to the evaluator: nothing in the project holds it.
  assert.equal(existsSync(join(dir, ".zerolang")), false, "create writes no key into the project");
  assert.equal(existsSync(KEY_FILE), true, "the evaluator key is created outside the project");
  if (process.platform !== "win32") {
    assert.equal(statSync(KEY_FILE).mode & 0o777, 0o600, "the evaluator key is readable by its owner only");
  }

  const revisions = json(runZerolang(["revisions", "--project", dir]));
  const list = revisions.revisions as string[];
  assert.equal(list.length, 1);
  assert.equal(list[0], report.revision);
});

test("create refuses a leaf the verifier rejects", () => {
  const dir = fresh();
  const created = runZerolang(["create", dir, "--range", "leaf_bad:0:32", "--leaf", "0f 05 c3"]);
  assert.equal(created.status, 1);
  assert.equal(json(created).code, "opcode-not-allowed");
  assert.equal(existsSync(join(dir, "project.json")), false);
});

test("create refuses a leaf larger than its range", () => {
  const dir = fresh();
  const created = runZerolang(["create", dir, "--range", "leaf_sum:0:8", "--leaf", LEAF]);
  assert.equal(created.status, 1);
  assert.equal(json(created).code, "capacity-overflow");
});

test("observe reports the range bytes and the receipt digest", () => {
  const dir = createProject();
  const observed = runZerolang(["observe", "--project", dir]);
  assert.equal(observed.status, 0);
  const report = json(observed);
  assert.equal(report.range_id, "leaf_sum");
  assert.equal(report.file_offset, 4096);
  assert.equal(report.capacity, 64);
  assert.equal(report.used_length, 25);
  assert.equal(String(report.bytes_hex).replace(/ /g, ""), LEAF.replace(/ /g, ""));
  assert.match(String(report.receipt_digest), /^sha256:[0-9a-f]{64}$/);
});

test("observe refuses a range that does not exist", () => {
  const dir = createProject();
  const observed = runZerolang(["observe", "--project", dir, "--range", "leaf_nope"]);
  assert.equal(observed.status, 1);
  assert.equal(json(observed).code, "range-unknown");
});

test("edit replaces bytes, verifies, and publishes a second revision", () => {
  const dir = createProject();
  const before = json(runZerolang(["revisions", "--project", dir])).current;
  const edited = runZerolang([
    "edit", "--project", dir, "--range", "leaf_sum", "--offset", "13", "--expected", "48 01 c8", "--new", "48 01 d0",
  ]);
  assert.equal(edited.status, 0, edited.stdout + edited.stderr);
  const report = json(edited);
  assert.equal(report.ok, true);
  assert.notEqual(report.revision, before);

  const revisions = json(runZerolang(["revisions", "--project", dir]));
  assert.equal((revisions.revisions as string[]).length, 2);
  assert.equal(revisions.current, report.revision);

  const app = readFileSync(join(dir, "app"));
  assert.equal(app[4096 + 13], 0x48);
  assert.equal(app[4096 + 14], 0x01);
  assert.equal(app[4096 + 15], 0xd0);
});

test("edit refuses bytes that do not match the expected values", () => {
  const dir = createProject();
  const edited = runZerolang([
    "edit", "--project", dir, "--range", "leaf_sum", "--offset", "13", "--expected", "90 90 90", "--new", "48 01 d0",
  ]);
  assert.equal(edited.status, 1);
  assert.equal(json(edited).code, "expected-mismatch");
  const revisions = json(runZerolang(["revisions", "--project", dir]));
  assert.equal((revisions.revisions as string[]).length, 1);
});

test("edit refuses a change that stops verifying", () => {
  const dir = createProject();
  const edited = runZerolang([
    "edit", "--project", dir, "--range", "leaf_sum", "--offset", "2", "--expected", "48 85 f6", "--new", "0f 05 90",
  ]);
  assert.equal(edited.status, 1);
  assert.equal(json(edited).code, "opcode-not-allowed");
  const revisions = json(runZerolang(["revisions", "--project", dir]));
  assert.equal((revisions.revisions as string[]).length, 1, "a refused edit publishes nothing");
});

test("edit refuses a length change and a change past the capacity", () => {
  const dir = createProject();
  const shorter = runZerolang([
    "edit", "--project", dir, "--range", "leaf_sum", "--offset", "0", "--expected", "31 c0", "--new", "31",
  ]);
  assert.equal(shorter.status, 1);
  assert.equal(json(shorter).code, "capacity-overflow");
  const past = runZerolang([
    "edit", "--project", dir, "--range", "leaf_sum", "--offset", "62",
    "--expected", "cc cc cc cc", "--new", "90 90 90 90",
  ]);
  assert.equal(past.status, 1);
  assert.equal(json(past).code, "capacity-overflow");
});

test("a stale range spec is refused by edit, test, and receipt", () => {
  const dir = fresh();
  const created = runZerolang(["create", dir, "--range", "leaf:0:16", "--leaf", "31 c0 c3"]);
  assert.equal(created.status, 0, created.stdout + created.stderr);
  // The spec is editable input; the receipt is the evaluator's record of what it verified.
  const path = join(dir, "project.json");
  const spec = JSON.parse(readFileSync(path, "utf8")) as { ranges: { used_length: number }[] };
  (spec.ranges[0] as { used_length: number }).used_length = 0;
  writeFileSync(path, JSON.stringify(spec, null, 2) + "\n");
  const edited = runZerolang([
    "edit", "--project", dir, "--range", "leaf", "--offset", "0", "--expected", "31 c0 c3", "--new", "0f 05 c3",
  ]);
  assert.equal(edited.status, 1, "a spec that shrinks a range must not let unverified bytes publish");
  assert.equal(json(edited).code, "receipt-untrusted");
  const revisions = json(runZerolang(["revisions", "--project", dir]));
  assert.equal((revisions.revisions as string[]).length, 1, "the refused edit published nothing");
  const tested = runZerolang(["test", "--project", dir]);
  assert.equal(tested.status, 1);
  assert.equal(json(tested).code, "receipt-untrusted");
  const receipt = runZerolang(["receipt", "--project", dir]);
  assert.equal(receipt.status, 1, "receipt must not report a revision the project no longer describes as verified");
  assert.equal(json(receipt).code, "receipt-untrusted");
});

test("edit refuses a spec whose allowed edges differ from the receipt", () => {
  const dir = fresh();
  const created = runZerolang(["create", dir, "--range", "leaf:0:16:0,1", "--leaf", "31 c0 c3"]);
  assert.equal(created.status, 0, created.stdout + created.stderr);
  const path = join(dir, "project.json");
  const spec = JSON.parse(readFileSync(path, "utf8")) as { ranges: { allowed_edges: number[] }[] };
  (spec.ranges[0] as { allowed_edges: number[] }).allowed_edges = [0];
  writeFileSync(path, JSON.stringify(spec, null, 2) + "\n");
  const edited = runZerolang([
    "edit", "--project", dir, "--range", "leaf", "--offset", "0", "--expected", "31 c0", "--new", "31 d2",
  ]);
  assert.equal(edited.status, 1);
  assert.equal(json(edited).code, "receipt-untrusted");
});

test("create refuses a range offset past the image bound", () => {
  const dir = fresh();
  const absurd = runZerolang(["create", dir, "--range", "leaf:2000000000:128", "--leaf", "31 c0 c3"]);
  assert.equal(absurd.status, 1, "an offset of two billion bytes must be refused, not allocated");
  assert.equal(json(absurd).code, "capacity-overflow");
  assert.equal(existsSync(join(dir, "project.json")), false, "nothing is written");

  const huge = runZerolang(["create", fresh(), "--range", "leaf:1e100:128", "--leaf", "31 c0 c3"]);
  assert.equal(huge.status, 1);
  assert.equal(json(huge).code, "capacity-overflow");

  const past = runZerolang(["create", fresh(), "--range", "leaf:1048449:128", "--leaf", "31 c0 c3"]);
  assert.equal(past.status, 1, "one byte past the bound is refused");
  assert.equal(json(past).code, "capacity-overflow");

  const atBound = fresh();
  const created = runZerolang(["create", atBound, "--range", "leaf:1048448:128", "--leaf", "31 c0 c3"]);
  assert.equal(created.status, 0, created.stdout + created.stderr);
  assert.equal(existsSync(join(atBound, "project.json")), true, "a range ending exactly at the bound creates");
});

test("a project spec with an absurd range offset is refused on load", () => {
  const dir = createProject();
  const path = join(dir, "project.json");
  const spec = JSON.parse(readFileSync(path, "utf8")) as { ranges: { file_offset: number }[] };
  (spec.ranges[0] as { file_offset: number }).file_offset = 2000000000;
  writeFileSync(path, JSON.stringify(spec, null, 2) + "\n");
  const tested = runZerolang(["test", "--project", dir]);
  assert.equal(tested.status, 1);
  assert.equal(json(tested).code, "project-invalid");
});

test("a project spec with an unusable capacity or ranges shape is refused on load", () => {
  const zero = createProject();
  const zeroPath = join(zero, "project.json");
  const zeroSpec = JSON.parse(readFileSync(zeroPath, "utf8")) as { ranges: { capacity: number }[] };
  (zeroSpec.ranges[0] as { capacity: number }).capacity = 0;
  writeFileSync(zeroPath, JSON.stringify(zeroSpec, null, 2) + "\n");
  const zeroRun = runZerolang(["test", "--project", zero]);
  assert.equal(zeroRun.status, 1, "a zero capacity must not reach the verifier");
  assert.equal(json(zeroRun).code, "project-invalid");

  const shape = createProject();
  const shapePath = join(shape, "project.json");
  const shapeSpec = JSON.parse(readFileSync(shapePath, "utf8")) as { ranges: unknown };
  shapeSpec.ranges = {};
  writeFileSync(shapePath, JSON.stringify(shapeSpec, null, 2) + "\n");
  const shapeRun = runZerolang(["observe", "--project", shape]);
  assert.equal(shapeRun.status, 1);
  assert.equal(json(shapeRun).code, "project-invalid");
});

test("test verifies every range and reports when a project has no cases", () => {
  const dir = createProject();
  const tested = runZerolang(["test", "--project", dir]);
  assert.equal(tested.status, 0, tested.stdout);
  const report = json(tested);
  assert.equal(report.ok, true);
  assert.equal(report.executed, false);
  assert.equal(report.ranges, 1);
});

test("receipt verifies the current revision", () => {
  const dir = createProject();
  const checked = runZerolang(["receipt", "--project", dir]);
  assert.equal(checked.status, 0, checked.stdout);
  const report = json(checked);
  assert.equal(report.ok, true);
  assert.equal(report.code, "verified");
  assert.match(String(report.receipt_digest), /^sha256:[0-9a-f]{64}$/);
});

test("receipt rejects a tampered receipt", () => {
  const dir = createProject();
  const current = String(json(runZerolang(["revisions", "--project", dir])).current);
  const path = join(dir, "revisions", current.slice("sha256:".length), "receipt.json");
  const stored = JSON.parse(readFileSync(path, "utf8")) as { receipt: { ranges: { used_length: number }[] } };
  (stored.receipt.ranges[0] as { used_length: number }).used_length = 24;
  writeFileSync(path, JSON.stringify(stored, null, 2) + "\n");

  const checked = runZerolang(["receipt", "--project", dir]);
  assert.equal(checked.status, 1);
  const report = json(checked);
  assert.equal(report.ok, false);
  assert.equal(report.field, "seal");
});

test("receipt rejects a forged receipt that re-seals itself without the evaluator key", () => {
  const dir = createProject();
  const current = String(json(runZerolang(["revisions", "--project", dir])).current);
  const path = join(dir, "revisions", current.slice("sha256:".length), "receipt.json");
  const stored = JSON.parse(readFileSync(path, "utf8")) as SealedReceipt;

  // A forger can recompute the canonical form and its digest, but not the MAC, which
  // needs the evaluator's key. Rewrite the receipt with a matching digest and a MAC
  // computed from a different key.
  stored.receipt.results.public.push({ name: "invented", ok: true, detail: "passed" });
  const canonical = serializeReceipt(stored.receipt);
  stored.seal.digest = "sha256:" + createHash("sha256").update(canonical).digest("hex");
  stored.seal.mac = receiptMac(stored.receipt, "not-the-project-key");
  writeFileSync(path, JSON.stringify(stored, null, 2) + "\n");

  const checked = runZerolang(["receipt", "--project", dir]);
  assert.equal(checked.status, 1);
  const report = json(checked);
  assert.equal(report.ok, false);
  assert.equal(report.field, "mac");
});

test("a key supplied inside the project cannot produce an accepted receipt", () => {
  const dir = createProject();
  const current = String(json(runZerolang(["revisions", "--project", dir])).current);

  // An author who picks the key can sign anything. Plant one in the project and seal a
  // rewritten receipt with it: the evaluator must ignore it and refuse the receipt.
  const projectKey = "author-chosen-key";
  const keyDir = join(dir, ".zerolang");
  mkdirSync(keyDir, { recursive: true });
  writeFileSync(join(keyDir, "key"), projectKey + "\n");

  const path = join(dir, "revisions", current.slice("sha256:".length), "receipt.json");
  const stored = JSON.parse(readFileSync(path, "utf8")) as SealedReceipt;
  stored.receipt.results.public.push({ name: "invented", ok: true, detail: "passed" });
  const canonical = serializeReceipt(stored.receipt);
  stored.seal.digest = "sha256:" + createHash("sha256").update(canonical).digest("hex");
  stored.seal.mac = receiptMac(stored.receipt, projectKey);
  writeFileSync(path, JSON.stringify(stored, null, 2) + "\n");

  const checked = runZerolang(["receipt", "--project", dir]);
  assert.equal(checked.status, 1, checked.stdout + checked.stderr);
  const report = json(checked);
  assert.equal(report.ok, false);
  assert.equal(report.field, "mac");

  // The same refusal reaches an edit that would build on the forged revision.
  const edited = runZerolang([
    "edit", "--project", dir, "--range", "leaf_sum", "--offset", "13", "--expected", "48 01 c8", "--new", "48 01 d0",
  ]);
  assert.equal(edited.status, 1);
  assert.equal(json(edited).code, "receipt-untrusted");
});

test("a project key file does not disturb a receipt the evaluator signed", () => {
  const dir = createProject();
  const keyDir = join(dir, ".zerolang");
  mkdirSync(keyDir, { recursive: true });
  writeFileSync(join(keyDir, "key"), "author-chosen-key\n");

  const checked = runZerolang(["receipt", "--project", dir]);
  assert.equal(checked.status, 0, checked.stdout + checked.stderr);
  assert.equal(json(checked).code, "verified");
});

test("receipt re-derives range digests from the image", () => {
  const dir = createProject();
  const current = String(json(runZerolang(["revisions", "--project", dir])).current);
  const path = join(dir, "revisions", current.slice("sha256:".length), "receipt.json");
  const stored = JSON.parse(readFileSync(path, "utf8")) as SealedReceipt;
  const key = readFileSync(KEY_FILE, "utf8").trim();
  (stored.receipt.ranges[0] as { digest: string }).digest = "sha256:" + "0".repeat(64);
  const canonical = serializeReceipt(stored.receipt);
  stored.seal.digest = "sha256:" + createHash("sha256").update(canonical).digest("hex");
  stored.seal.mac = receiptMac(stored.receipt, key);
  writeFileSync(path, JSON.stringify(stored, null, 2) + "\n");

  const checked = runZerolang(["receipt", "--project", dir]);
  assert.equal(checked.status, 1, checked.stdout);
  const report = json(checked);
  assert.equal(report.ok, false);
  assert.equal(report.code, "envelope-mismatch");
  assert.equal(report.field, "ranges");
});

test("receipt refuses a range whose image-relative va is not its file offset", () => {
  const dir = createProject();
  const current = String(json(runZerolang(["revisions", "--project", dir])).current);
  const path = join(dir, "revisions", current.slice("sha256:".length), "receipt.json");
  const stored = JSON.parse(readFileSync(path, "utf8")) as SealedReceipt;
  const key = readFileSync(KEY_FILE, "utf8").trim();
  (stored.receipt.ranges[0] as { image_relative_va: number }).image_relative_va = 9999;
  const canonical = serializeReceipt(stored.receipt);
  stored.seal.digest = "sha256:" + createHash("sha256").update(canonical).digest("hex");
  stored.seal.mac = receiptMac(stored.receipt, key);
  writeFileSync(path, JSON.stringify(stored, null, 2) + "\n");

  const checked = runZerolang(["receipt", "--project", dir]);
  assert.equal(checked.status, 1, checked.stdout);
  assert.equal(json(checked).field, "ranges");
});

test("create refuses duplicate allowed edges", () => {
  const dir = fresh();
  const dup = runZerolang(["create", join(dir, "dupedge"), "--range", "leaf:0:64:0,0", "--leaf", LEAF]);
  assert.equal(dup.status, 1, dup.stdout);
  assert.equal(json(dup).code, "edge-out-of-range");
  assert.equal(existsSync(join(dir, "dupedge")), false, "nothing is written");
});

test("observe refuses a stored receipt that does not authenticate", () => {
  const dir = createProject();
  const current = String(json(runZerolang(["revisions", "--project", dir])).current);
  const path = join(dir, "revisions", current.slice("sha256:".length), "receipt.json");
  const stored = JSON.parse(readFileSync(path, "utf8")) as SealedReceipt;
  (stored.receipt.ranges[0] as { used_length: number }).used_length = 3;
  writeFileSync(path, JSON.stringify(stored, null, 2) + "\n");

  const observed = runZerolang(["observe", "--project", dir]);
  assert.equal(observed.status, 1, observed.stdout);
  assert.equal(json(observed).code, "receipt-untrusted");
});

test("receipt and test refuse a working image that is not the current revision", () => {
  const dir = createProject();
  const first = String(json(runZerolang(["revisions", "--project", dir])).current);
  const firstApp = readFileSync(join(dir, "revisions", first.slice("sha256:".length), "app"));
  const edited = runZerolang([
    "edit", "--project", dir, "--range", "leaf_sum", "--offset", "13", "--expected", "48 01 c8", "--new", "48 01 d0",
  ]);
  assert.equal(edited.status, 0, edited.stdout + edited.stderr);
  // The first revision's image verifies on its own, but it is not the current revision.
  writeFileSync(join(dir, "app"), firstApp);

  const checked = runZerolang(["receipt", "--project", dir]);
  assert.equal(checked.status, 1, checked.stdout);
  assert.equal(json(checked).code, "stale-base");
  assert.match(String(json(checked).message), /the working image is not revision sha256:/);

  const tested = runZerolang(["test", "--project", dir]);
  assert.equal(tested.status, 1, tested.stdout);
  assert.equal(json(tested).code, "stale-base");
});

test("test verifies a project that has no published revision", () => {
  const dir = createProject();
  rmSync(join(dir, "current.json"));
  const tested = runZerolang(["test", "--project", dir]);
  assert.equal(tested.status, 0, tested.stdout);
  assert.equal(json(tested).code, "verified");
});

test("a temporary pointer symlink does not redirect the pointer write", () => {
  const dir = createProject();
  const outside = join(fresh(), "outside.json");
  writeFileSync(outside, "keep this\n");
  symlinkSync(outside, join(dir, "current.json.tmp"));

  const edited = runZerolang([
    "edit", "--project", dir, "--range", "leaf_sum", "--offset", "13", "--expected", "48 01 c8", "--new", "48 01 d0",
  ]);
  assert.equal(edited.status, 0, edited.stdout + edited.stderr);
  assert.equal(readFileSync(outside, "utf8"), "keep this\n", "the file the link names keeps its bytes");
  assert.equal(lstatSync(join(dir, "current.json")).isSymbolicLink(), false, "the pointer is a real file");
  assert.equal(json(runZerolang(["revisions", "--project", dir])).current, String(json(edited).revision));
});

test("an allowed edges value that is not a list is refused, not compared", () => {
  // An array-like value with a huge length would make a comparison loop run for its
  // claimed length, so the shape is refused before anything reads it.
  const dir = createProject();
  const path = join(dir, "project.json");
  const spec = JSON.parse(readFileSync(path, "utf8")) as { ranges: { allowed_edges: unknown }[] };
  (spec.ranges[0] as { allowed_edges: unknown }).allowed_edges = { length: 1000000000 };
  writeFileSync(path, JSON.stringify(spec, null, 2) + "\n");

  const tested = runZerolang(["test", "--project", dir]);
  assert.equal(tested.status, 1, tested.stdout);
  assert.equal(json(tested).code, "project-invalid");

  // A real list longer than the range has offsets is refused when the project is read.
  const long = createProject();
  const longPath = join(long, "project.json");
  const longSpec = JSON.parse(readFileSync(longPath, "utf8")) as { ranges: { capacity: number; allowed_edges: number[] }[] };
  const capacity = (longSpec.ranges[0] as { capacity: number }).capacity;
  const edges: number[] = [];
  for (let i = 0; i < capacity + 8; i++) {
    edges.push(i % capacity);
  }
  (longSpec.ranges[0] as { allowed_edges: number[] }).allowed_edges = edges;
  writeFileSync(longPath, JSON.stringify(longSpec, null, 2) + "\n");
  const longRun = runZerolang(["test", "--project", long]);
  assert.equal(longRun.status, 1, longRun.stdout);
  assert.equal(json(longRun).code, "project-invalid");
  assert.match(String(json(longRun).message), /allowed edges are 72 entries for a capacity of 64/);

  // The same shape in a stored receipt is a refusal from the receipt check itself.
  const other = createProject();
  const current = String(json(runZerolang(["revisions", "--project", other])).current);
  const receiptPath = join(other, "revisions", current.slice("sha256:".length), "receipt.json");
  const stored = JSON.parse(readFileSync(receiptPath, "utf8")) as {
    receipt: { ranges: { allowed_edges: unknown }[] };
  };
  (stored.receipt.ranges[0] as { allowed_edges: unknown }).allowed_edges = { length: 1000000000 };
  writeFileSync(receiptPath, JSON.stringify(stored, null, 2) + "\n");

  const checked = runZerolang(["receipt", "--project", other]);
  assert.equal(checked.status, 1, checked.stdout);
  // The Node build reaches the shape check in `checkReceipt`. The scriptc --strict build
  // refuses the same receipt in its typed parse, in the store, before any range is read.
  // Either way the claimed length is never used and the command refuses.
  const report = json(checked);
  assert.equal(report.ok, false);
  assert.ok(
    report.code === "envelope-mismatch" || report.code === "store-unavailable",
    "refused as envelope-mismatch or store-unavailable, got " + String(report.code),
  );
});

test("a receipt that fails its MAC skips the range digest pass", () => {
  const dir = createProject();
  const current = String(json(runZerolang(["revisions", "--project", dir])).current);
  const path = join(dir, "revisions", current.slice("sha256:".length), "receipt.json");
  const stored = JSON.parse(readFileSync(path, "utf8")) as SealedReceipt;
  // The range digest no longer matches the image, and the contents are re-hashed so the
  // seal digest holds. Only the MAC is wrong, so a checker that ran the digest pass anyway
  // would report a second problem.
  (stored.receipt.ranges[0] as { digest: string }).digest = "sha256:" + "0".repeat(64);
  stored.seal.digest = "sha256:" + createHash("sha256").update(serializeReceipt(stored.receipt)).digest("hex");
  stored.seal.mac = receiptMac(stored.receipt, "not-the-evaluator-key");
  writeFileSync(path, JSON.stringify(stored, null, 2) + "\n");

  const checked = runZerolang(["receipt", "--project", dir]);
  assert.equal(checked.status, 1, checked.stdout);
  const report = json(checked);
  assert.equal(report.code, "envelope-mismatch");
  assert.equal(report.field, "mac");
  assert.equal((report.problems as unknown[]).length, 1, "the range digest pass did not run");
});

test("a receipt whose ranges overlap is refused", () => {
  const dir = createProject();
  const current = String(json(runZerolang(["revisions", "--project", dir])).current);
  const path = join(dir, "revisions", current.slice("sha256:".length), "receipt.json");
  const stored = JSON.parse(readFileSync(path, "utf8")) as SealedReceipt;
  const key = readFileSync(KEY_FILE, "utf8").trim();
  // Many ranges over the same bytes, signed by the evaluator: a per-range pass would copy
  // the image once for each of them.
  const template = stored.receipt.ranges[0] as RangeRecord;
  const ranges: RangeRecord[] = [];
  for (let i = 0; i < 2000; i++) {
    ranges.push({
      range_id: "leaf_" + String(i),
      file_offset: template.file_offset,
      image_relative_va: template.image_relative_va,
      capacity: template.capacity,
      used_length: template.used_length,
      digest: template.digest,
      allowed_edges: [],
    });
  }
  writeFileSync(path, JSON.stringify(sealReceipt({ ...stored.receipt, ranges }, key), null, 2) + "\n");

  const checked = runZerolang(["receipt", "--project", dir]);
  assert.equal(checked.status, 1, checked.stdout);
  const report = json(checked);
  assert.equal(report.code, "envelope-mismatch");
  assert.equal(report.field, "ranges");
  assert.match(String(report.message), /overlaps/);
});

test("a receipt.json written by an author is refused by receipt and by edit", () => {
  const dir = createProject();
  writeFileSync(join(dir, "receipt.json"), JSON.stringify({ ok: true, app_digest: "sha256:00" }) + "\n");

  const receipt = runZerolang(["receipt", "--project", dir]);
  assert.equal(receipt.status, 1);
  assert.equal(json(receipt).code, "receipt-untrusted");

  const edited = runZerolang([
    "edit", "--project", dir, "--range", "leaf_sum", "--offset", "0", "--expected", "31 c0", "--new", "31 c0",
  ]);
  assert.equal(edited.status, 1);
  assert.equal(json(edited).code, "receipt-untrusted");
});

test("rollback points the project at an earlier revision without rewriting history", () => {
  const dir = createProject();
  const first = String(json(runZerolang(["revisions", "--project", dir])).current);
  const edited = runZerolang([
    "edit", "--project", dir, "--range", "leaf_sum", "--offset", "13", "--expected", "48 01 c8", "--new", "48 01 d0",
  ]);
  assert.equal(edited.status, 0);
  const second = String(json(edited).revision);

  const rolled = runZerolang(["rollback", "--project", dir, "--to", first]);
  assert.equal(rolled.status, 0, rolled.stdout);
  assert.equal(json(rolled).revision, first);

  const revisions = json(runZerolang(["revisions", "--project", dir]));
  assert.equal(revisions.current, first);
  assert.equal((revisions.revisions as string[]).length, 2, "both revisions remain stored");
  assert.ok((revisions.revisions as string[]).includes(second));

  const observed = json(runZerolang(["observe", "--project", dir]));
  assert.equal(String(observed.bytes_hex).replace(/ /g, ""), LEAF.replace(/ /g, ""));
});

test("rollback keeps a wasm32 project.json memory_subregions field", () => {
  const dir = createProject();
  const current = String(json(runZerolang(["revisions", "--project", dir])).current);
  const tablePath = join(dir, "project.json");
  // The project commands refuse a wasm32 target, so the table is edited directly to the
  // shape `zero verify --project` reads: a wasm32 target whose linear-memory sub-regions
  // are pinned in the project.
  const subRegions = [
    { name: "ro", base: 0, size: 1024, access: "read" },
    { name: "rw", base: 1024, size: 1024, access: "read_write" },
  ];
  const table = JSON.parse(readFileSync(tablePath, "utf8")) as Record<string, unknown>;
  table.target = "wasm32-core";
  table.abi = "zerolang-wasm32-simd-v1";
  table.memory_subregions = subRegions;
  writeFileSync(tablePath, JSON.stringify(table) + "\n");

  // A rollback rewrites the range table. The sub-regions belong to the project, not to a
  // revision, so the rewrite carries them over and the field the verifier reads stays.
  const rolled = runZerolang(["rollback", "--project", dir, "--to", current]);
  assert.equal(rolled.status, 0, rolled.stdout + rolled.stderr);
  const afterRollback = JSON.parse(readFileSync(tablePath, "utf8")) as Record<string, unknown>;
  assert.equal(afterRollback.target, "wasm32-core");
  assert.deepEqual(afterRollback.memory_subregions, subRegions);

  // A write refuses a wasm32 target before it rewrites the table, and the field is unchanged.
  const wrote = runZerolang(["write", "--project", dir, "--range", "leaf_sum", "--leaf-hex", LEAF]);
  assert.equal(wrote.status, 1, wrote.stdout);
  assert.equal(json(wrote).code, "target-not-implemented");
  assert.deepEqual((JSON.parse(readFileSync(tablePath, "utf8")) as Record<string, unknown>).memory_subregions, subRegions);
});

test("a command without a project fails cleanly", () => {
  const observed = runZerolang(["observe", "--project", join(fresh(), "missing")]);
  assert.equal(observed.status, 1);
  assert.equal(json(observed).code, "project-missing");

  const usage = runZerolang(["observe"]);
  assert.equal(usage.status, 2);
});


test("create records the public cases it ran, and test reruns them", () => {
  const dir = fresh();
  const cases = writeCases(dir, [
    { name: "empty", stdin_hex: "", stdout: "0\n" },
    { name: "abc", stdin_hex: "616263", stdout: "294\n" },
  ]);
  const created = runZerolang(["create", dir, "--range", "leaf_sum:4096:64", "--leaf", LEAF, "--tests-file", cases]);
  assert.equal(created.status, 0, created.stdout + created.stderr);

  const checked = json(runZerolang(["receipt", "--project", dir]));
  assert.equal(checked.ok, true);
  assert.equal(checked.cases, 2, "the receipt records both cases");

  const tested = runZerolang(["test", "--project", dir]);
  assert.equal(tested.status, 0, tested.stdout);
  const report = json(tested);
  assert.equal(report.executed, true);
  const ran = report.cases as { name: string; ok: boolean; detail: string }[];
  assert.equal(ran.length, 2);
  assert.equal((ran[0] as { ok: boolean }).ok, true);
  assert.equal((ran[0] as { detail: string }).detail, "returned 0");
  assert.equal((ran[1] as { detail: string }).detail, "returned 294");
});

test("create refuses a project whose cases fail, and writes nothing", () => {
  const dir = fresh();
  const cases = writeCases(dir, [{ name: "abc", stdin_hex: "616263", stdout: "999\n" }]);
  const created = runZerolang(["create", join(dir, "proj"), "--range", "leaf_sum:0:64", "--leaf", LEAF, "--tests-file", cases]);
  assert.equal(created.status, 1);
  assert.equal(json(created).code, "case-failed");
  assert.equal(existsSync(join(dir, "proj", "project.json")), false);
});

test("edit refuses an image whose behavior stops matching the cases", () => {
  const dir = fresh();
  const cases = writeCases(dir, [{ name: "abc", stdin_hex: "616263", stdout: "294\n" }]);
  const created = runZerolang(["create", dir, "--range", "leaf_sum:4096:64", "--leaf", LEAF, "--tests-file", cases]);
  assert.equal(created.status, 0, created.stdout + created.stderr);
  const before = json(runZerolang(["revisions", "--project", dir])).current;

  // add becomes sub: still a verified leaf, but the sum is no longer the sum.
  const edited = runZerolang([
    "edit", "--project", dir, "--range", "leaf_sum", "--offset", "13", "--expected", "48 01 c8", "--new", "48 29 c8",
  ]);
  assert.equal(edited.status, 1);
  assert.equal(json(edited).code, "case-failed");
  const after = json(runZerolang(["revisions", "--project", dir]));
  assert.equal(after.current, before, "a failing case publishes nothing");
});


test("create refuses a tests file that will not parse", () => {
  const dir = fresh();
  const broken = join(dir, "broken.json");
  writeFileSync(broken, "{ not json ");
  const created = runZerolang(["create", join(dir, "proj"), "--range", "leaf_sum:0:64", "--leaf", LEAF, "--tests-file", broken]);
  assert.equal(created.status, 1);
  assert.equal(json(created).code, "suite-invalid");
  assert.equal(existsSync(join(dir, "proj", "project.json")), false);
});

test("test refuses a project whose tests file stops parsing", () => {
  const dir = createProject();
  writeFileSync(join(dir, "tests", "public.json"), "{ broken ");
  const tested = runZerolang(["test", "--project", dir]);
  assert.equal(tested.status, 1);
  assert.equal(json(tested).code, "suite-invalid");
});

test("a leaf containing a 0xCC byte is not cut short", () => {
  const dir = fresh();
  const cases = writeCases(dir, [{ name: "trap-byte", stdin_hex: "", stdout: "204\n" }]);
  // xor eax, eax; mov al, 0xcc; ret. 0xCC is data here, not padding.
  const created = runZerolang(["create", dir, "--range", "leaf_trap:0:16", "--leaf", "31 c0 b0 cc c3", "--tests-file", cases]);
  assert.equal(created.status, 0, created.stdout + created.stderr);
  const tested = runZerolang(["test", "--project", dir]);
  assert.equal(tested.status, 0, tested.stdout);
  const observed = json(runZerolang(["observe", "--project", dir]));
  assert.equal(observed.used_length, 5);
  assert.equal(String(observed.bytes_hex), "31 c0 b0 cc c3");
});

test("edit refuses a base whose receipt does not authenticate", () => {
  const dir = createProject();
  const current = String(json(runZerolang(["revisions", "--project", dir])).current);
  const path = join(dir, "revisions", current.slice("sha256:".length), "receipt.json");
  const stored = JSON.parse(readFileSync(path, "utf8")) as { receipt: { results: { public: unknown[] } } };
  stored.receipt.results.public.push({ name: "invented", ok: true, detail: "" });
  writeFileSync(path, JSON.stringify(stored, null, 2) + "\n");

  const edited = runZerolang([
    "edit", "--project", dir, "--range", "leaf_sum", "--offset", "13", "--expected", "48 01 c8", "--new", "48 01 d0",
  ]);
  assert.equal(edited.status, 1);
  assert.equal(json(edited).code, "receipt-untrusted");
});

test("rollback restores the working image with the pointer", () => {
  const dir = createProject();
  const first = String(json(runZerolang(["revisions", "--project", dir])).current);
  const edited = runZerolang([
    "edit", "--project", dir, "--range", "leaf_sum", "--offset", "13", "--expected", "48 01 c8", "--new", "48 01 d0",
  ]);
  assert.equal(edited.status, 0);

  const rolled = runZerolang(["rollback", "--project", dir, "--to", first]);
  assert.equal(rolled.status, 0, rolled.stdout);

  const observed = json(runZerolang(["observe", "--project", dir]));
  assert.equal(String(observed.bytes_hex).replace(/ /g, ""), LEAF.replace(/ /g, ""));
  const app = readFileSync(join(dir, "app"));
  const leafAt = 4096;
  const bytes: string[] = [];
  for (let i = 0; i < 25; i++) {
    bytes.push((app[leafAt + i] as number).toString(16).padStart(2, "0"));
  }
  assert.equal(bytes.join(""), LEAF.replace(/ /g, ""), "the working image follows the pointer");

  const again = runZerolang([
    "edit", "--project", dir, "--range", "leaf_sum", "--offset", "13", "--expected", "48 01 c8", "--new", "48 01 d1",
  ]);
  assert.equal(again.status, 0, "an edit after a rollback builds on the restored image");
});

test("a write keeps the placements the project file carries, and a rollback rebuilds them", () => {
  const dir = createProject();
  const first = String(json(runZerolang(["revisions", "--project", dir])).current);
  // `verify-elf` reads the catalog placements from the project file. A write leaves the
  // field it does not set as it was. A rollback restores the range table the target receipt
  // recorded, so the list is rebuilt from that table: a record for a range the restored
  // table does not place would declare catalog bytes the restored image does not contain.
  const placements = [
    {
      range_id: "catalog/sys/exit@0.0.0/x86_64",
      file_offset: 4480,
      capacity: 16,
      used_length: 9,
      verification_mode: "audited_syscall_primitive",
      side_effect_class: "syscall:exit",
    },
  ];
  const table = JSON.parse(readFileSync(join(dir, "project.json"), "utf8")) as Record<string, unknown>;
  table.catalog_ranges = placements;
  writeFileSync(join(dir, "project.json"), JSON.stringify(table, null, 2) + "\n");

  const wrote = runZerolang(["write", "--project", dir, "--range", "leaf_sum", "--leaf-hex", "31c0c3"]);
  assert.equal(wrote.status, 0, wrote.stdout + wrote.stderr);
  const afterWrite = JSON.parse(readFileSync(join(dir, "project.json"), "utf8")) as {
    catalog_ranges?: unknown;
    ranges: { used_length: number }[];
  };
  assert.deepEqual(afterWrite.catalog_ranges, placements, "the write keeps the catalog placements");
  assert.equal(afterWrite.ranges[0]?.used_length, 3, "the write still sets the table it owns");

  const rolled = runZerolang(["rollback", "--project", dir, "--to", first]);
  assert.equal(rolled.status, 0, rolled.stdout + rolled.stderr);
  const afterRollback = JSON.parse(readFileSync(join(dir, "project.json"), "utf8")) as {
    catalog_ranges?: unknown;
    ranges: { used_length: number }[];
  };
  assert.equal(afterRollback.catalog_ranges, undefined, "the restored table places nothing, so it carries no record");
  assert.equal(afterRollback.ranges[0]?.used_length, LEAF.replace(/ /g, "").length / 2, "the rollback still restores the table it owns");
});

test("rollback refuses a working image that is a symlink to a file outside the project", () => {
  const dir = createProject();
  const first = String(json(runZerolang(["revisions", "--project", dir])).current);
  const edited = runZerolang([
    "edit", "--project", dir, "--range", "leaf_sum", "--offset", "13", "--expected", "48 01 c8", "--new", "48 01 d0",
  ]);
  assert.equal(edited.status, 0, edited.stdout + edited.stderr);
  const second = String(json(edited).revision);

  // An imported project can point its working image at a file it does not own.
  const outside = join(fresh(), "outside.bin");
  const untouched = Buffer.from("bytes outside the project\n", "utf8");
  writeFileSync(outside, untouched);
  const app = join(dir, "app");
  unlinkSync(app);
  symlinkSync(outside, app);

  const rolled = runZerolang(["rollback", "--project", dir, "--to", first]);
  assert.equal(rolled.status, 1, rolled.stdout);
  assert.equal(json(rolled).code, "app-symlink");
  assert.deepEqual(readFileSync(outside), untouched, "the file the link names keeps its bytes");
  assert.equal(lstatSync(app).isSymbolicLink(), true, "the working image is still the link");
  assert.equal(json(runZerolang(["revisions", "--project", dir])).current, second, "the pointer does not move");
});

test("rollback refuses a project directory reached through a symlink", () => {
  const dir = createProject();
  const first = String(json(runZerolang(["revisions", "--project", dir])).current);
  const edited = runZerolang([
    "edit", "--project", dir, "--range", "leaf_sum", "--offset", "13", "--expected", "48 01 c8", "--new", "48 01 d0",
  ]);
  assert.equal(edited.status, 0, edited.stdout + edited.stderr);
  const second = String(json(edited).revision);

  // The parent of the working image is a link, so a write through it lands nowhere near
  // the project the command named.
  const link = join(fresh(), "project");
  symlinkSync(dir, link);
  const untouched = readFileSync(join(dir, "app"));

  const rolled = runZerolang(["rollback", "--project", link, "--to", first]);
  assert.equal(rolled.status, 1, rolled.stdout);
  assert.equal(json(rolled).code, "app-symlink");
  assert.deepEqual(readFileSync(join(dir, "app")), untouched, "no write lands through the link");
  assert.equal(json(runZerolang(["revisions", "--project", dir])).current, second, "the pointer does not move");
});

test("rollback refuses a snapshot that is not in the project's revision history", () => {
  const dir = createProject();
  const edited = runZerolang([
    "edit", "--project", dir, "--range", "leaf_sum", "--offset", "13", "--expected", "48 01 c8", "--new", "48 01 d0",
  ]);
  assert.equal(edited.status, 0, edited.stdout + edited.stderr);
  const second = String(json(edited).revision);

  // A snapshot whose bytes match the name it is stored under, and whose receipt is
  // signed by the evaluator, but which no revision of this project points at. Only the
  // history check can tell it apart from a revision this project published.
  const forgedApp = Buffer.from(readFileSync(join(dir, "app")));
  forgedApp[0] = (forgedApp[0] as number) ^ 0xff;
  const forged = "sha256:" + createHash("sha256").update(forgedApp).digest("hex");
  const snapshot = join(dir, "revisions", forged.slice("sha256:".length));
  mkdirSync(snapshot, { recursive: true });
  writeFileSync(join(snapshot, "app"), forgedApp);
  const stored = JSON.parse(
    readFileSync(join(dir, "revisions", second.slice("sha256:".length), "receipt.json"), "utf8"),
  ) as SealedReceipt;
  const key = readFileSync(KEY_FILE, "utf8").trim();
  writeFileSync(
    join(snapshot, "receipt.json"),
    JSON.stringify(sealReceipt({ ...stored.receipt, app_digest: forged }, key), null, 2) + "\n",
  );

  const untouched = readFileSync(join(dir, "app"));
  const rolled = runZerolang(["rollback", "--project", dir, "--to", forged]);
  assert.equal(rolled.status, 1, rolled.stdout);
  assert.equal(json(rolled).code, "range-unknown");
  assert.deepEqual(readFileSync(join(dir, "app")), untouched, "the working image keeps its bytes");
  assert.equal(json(runZerolang(["revisions", "--project", dir])).current, second, "the pointer does not move");
});

test("rollback refuses a forged snapshot that does not carry this evaluator's signature", () => {
  const dir = createProject();
  const edited = runZerolang([
    "edit", "--project", dir, "--range", "leaf_sum", "--offset", "13", "--expected", "48 01 c8", "--new", "48 01 d0",
  ]);
  assert.equal(edited.status, 0, edited.stdout + edited.stderr);
  const second = String(json(edited).revision);

  // The receipt names an image the author chose and its own seal digest, but the
  // signature is the one the evaluator made over the revision it actually published.
  const forgedApp = Buffer.from(readFileSync(join(dir, "app")));
  forgedApp[0] = (forgedApp[0] as number) ^ 0xff;
  const forged = "sha256:" + createHash("sha256").update(forgedApp).digest("hex");
  const snapshot = join(dir, "revisions", forged.slice("sha256:".length));
  mkdirSync(snapshot, { recursive: true });
  writeFileSync(join(snapshot, "app"), forgedApp);
  const stored = JSON.parse(
    readFileSync(join(dir, "revisions", second.slice("sha256:".length), "receipt.json"), "utf8"),
  ) as SealedReceipt;
  const rewritten: SealedReceipt = {
    receipt: { ...stored.receipt, app_digest: forged },
    seal: { ...stored.seal },
  };
  rewritten.seal.digest = "sha256:" + createHash("sha256").update(serializeReceipt(rewritten.receipt)).digest("hex");
  writeFileSync(join(snapshot, "receipt.json"), JSON.stringify(rewritten, null, 2) + "\n");

  const untouched = readFileSync(join(dir, "app"));
  const rolled = runZerolang(["rollback", "--project", dir, "--to", forged]);
  assert.equal(rolled.status, 1, rolled.stdout);
  assert.equal(json(rolled).code, "receipt-untrusted");
  assert.deepEqual(readFileSync(join(dir, "app")), untouched, "the working image keeps its bytes");
  assert.equal(json(runZerolang(["revisions", "--project", dir])).current, second, "the pointer does not move");
});

test("edit refuses to write the working image through a symlink", () => {
  const dir = createProject();
  const before = String(json(runZerolang(["revisions", "--project", dir])).current);

  // The link names a file that holds the accepted image, so the base check passes and
  // only the write itself stands between the edit and a file outside the project.
  const outside = join(fresh(), "outside.bin");
  const accepted = readFileSync(join(dir, "app"));
  writeFileSync(outside, accepted);
  const app = join(dir, "app");
  unlinkSync(app);
  symlinkSync(outside, app);

  const edited = runZerolang([
    "edit", "--project", dir, "--range", "leaf_sum", "--offset", "13", "--expected", "48 01 c8", "--new", "48 01 d0",
  ]);
  assert.equal(edited.status, 1, edited.stdout);
  assert.equal(json(edited).code, "app-symlink");
  assert.deepEqual(readFileSync(outside), accepted, "the file the link names keeps its bytes");
  assert.equal(lstatSync(app).isSymbolicLink(), true, "the working image is still the link");
  assert.equal(json(runZerolang(["revisions", "--project", dir])).current, before, "no revision is published");
});

test("an unused range holds only trap padding, so an edit cannot publish bytes into it", () => {
  const dir = fresh();
  // The second range starts unused: create writes the leaf into the first range only and
  // leaves used_length 0 on the second. Every byte of the second range is trap padding.
  const created = runZerolang(["create", dir, "--range", "a:0:64", "--range", "b:64:64", "--leaf", LEAF]);
  assert.equal(created.status, 0, created.stdout + created.stderr);

  // syscall; ret is not a leaf the verifier accepts, and the range holds no used bytes.
  const edited = runZerolang([
    "edit", "--project", dir, "--range", "b", "--offset", "0", "--expected", "cc cc cc", "--new", "0f 05 c3",
  ]);
  assert.equal(edited.status, 1, edited.stdout + edited.stderr);
  assert.equal(json(edited).code, "capacity-overflow");
  const revisions = json(runZerolang(["revisions", "--project", dir]));
  assert.equal((revisions.revisions as string[]).length, 1, "a refused edit publishes nothing");
  const app = readFileSync(join(dir, "app"));
  assert.equal(app[64], 0xcc, "the unused range keeps its trap padding");
});

test("an app changed by hand inside an unused range is refused by test", () => {
  const dir = fresh();
  const created = runZerolang(["create", dir, "--range", "a:0:64", "--range", "b:64:64", "--leaf", LEAF]);
  assert.equal(created.status, 0, created.stdout + created.stderr);

  const appPath = join(dir, "app");
  const app = readFileSync(appPath);
  app[64] = 0x0f;
  app[65] = 0x05;
  app[66] = 0xc3;
  writeFileSync(appPath, app);

  const tested = runZerolang(["test", "--project", dir]);
  assert.equal(tested.status, 1, tested.stdout);
  const report = json(tested);
  assert.equal(report.code, "outside-span-changed");
  assert.equal(report.offset, 0, "the first non-trap byte in range b");
});

test("receipt refuses a stored revision that carries bytes in an unused range", () => {
  const dir = fresh();
  const created = runZerolang(["create", dir, "--range", "a:0:64", "--range", "b:64:64", "--leaf", LEAF]);
  assert.equal(created.status, 0, created.stdout + created.stderr);
  const first = String(json(created).revision);

  // A revision of the kind the trap-padding gap allowed to publish: range b uses no
  // bytes, the image holds a syscall there, and the evaluator signed the receipt.
  const stored = JSON.parse(
    readFileSync(join(dir, "revisions", first.slice("sha256:".length), "receipt.json"), "utf8"),
  ) as SealedReceipt;
  const app = readFileSync(join(dir, "app"));
  app[64] = 0x0f;
  app[65] = 0x05;
  app[66] = 0xc3;
  const digest = "sha256:" + createHash("sha256").update(app).digest("hex");
  const key = readFileSync(KEY_FILE, "utf8").trim();
  const sealed = sealReceipt({ ...stored.receipt, app_digest: digest }, key);
  const snapshot = join(dir, "revisions", digest.slice("sha256:".length));
  mkdirSync(snapshot, { recursive: true });
  writeFileSync(join(snapshot, "app"), app);
  writeFileSync(join(dir, "app"), app);
  writeFileSync(join(snapshot, "receipt.json"), JSON.stringify(sealed, null, 2) + "\n");
  writeFileSync(join(dir, "current.json"), JSON.stringify({ schema: "zerolang-current-v1", digest }, null, 2) + "\n");

  const checked = runZerolang(["receipt", "--project", dir]);
  assert.equal(checked.status, 1, checked.stdout);
  const report = json(checked);
  assert.equal(report.code, "outside-span-changed");
  assert.equal(report.offset, 0);
});

test("a multi-range project whose unused ranges are all trap padding verifies", () => {
  const dir = fresh();
  const created = runZerolang(["create", dir, "--range", "a:0:64", "--range", "b:64:64", "--leaf", LEAF]);
  assert.equal(created.status, 0, created.stdout + created.stderr);
  const tested = runZerolang(["test", "--project", dir]);
  assert.equal(tested.status, 0, tested.stdout + tested.stderr);
  assert.equal(json(tested).code, "verified");
  assert.equal(json(tested).ranges, 2);
});

test("test refuses a project whose ranges differ from the authenticated revision", () => {
  const dir = fresh();
  const created = runZerolang(["create", dir, "--range", "a:0:64", "--range", "b:64:64", "--leaf", LEAF]);
  assert.equal(created.status, 0, created.stdout + created.stderr);

  // Bytes written by hand into the unused range: the padding check refuses them.
  const appPath = join(dir, "app");
  const app = readFileSync(appPath);
  app[64] = 0x90;
  app[65] = 0x90;
  app[66] = 0xc3;
  writeFileSync(appPath, app);
  const first = runZerolang(["test", "--project", dir]);
  assert.equal(first.status, 1, first.stdout);
  assert.equal(json(first).code, "outside-span-changed");

  // Raising used_length in project.json would make those bytes look like a leaf that
  // starts at range b. The receipt still records 0 used bytes for range b, so the
  // project no longer describes the revision the evaluator verified.
  const specPath = join(dir, "project.json");
  const spec = JSON.parse(readFileSync(specPath, "utf8")) as { ranges: { range_id: string; used_length: number }[] };
  for (const range of spec.ranges) {
    if (range.range_id === "b") {
      range.used_length = 3;
    }
  }
  writeFileSync(specPath, JSON.stringify(spec, null, 2) + "\n");

  const second = runZerolang(["test", "--project", dir]);
  assert.equal(second.status, 1, second.stdout + second.stderr);
  const report = json(second);
  assert.equal(report.code, "receipt-untrusted");
  assert.match(String(report.message), /range b has used length 3, the authenticated revision has 0/);
});

test("edit refuses a hand-edited range list instead of publishing under a new receipt", () => {
  const dir = fresh();
  const created = runZerolang(["create", dir, "--range", "a:0:64", "--range", "b:64:64", "--leaf", LEAF]);
  assert.equal(created.status, 0, created.stdout + created.stderr);
  const before = json(runZerolang(["revisions", "--project", dir]));

  // The working image still matches the revision; only project.json claims range b uses
  // three bytes. Accepting the edit would publish those three bytes under a fresh receipt.
  const specPath = join(dir, "project.json");
  const spec = JSON.parse(readFileSync(specPath, "utf8")) as { ranges: { range_id: string; used_length: number }[] };
  for (const range of spec.ranges) {
    if (range.range_id === "b") {
      range.used_length = 3;
    }
  }
  writeFileSync(specPath, JSON.stringify(spec, null, 2) + "\n");

  const edited = runZerolang([
    "edit", "--project", dir, "--range", "b", "--offset", "0", "--expected", "cc cc cc", "--new", "90 90 c3",
  ]);
  assert.equal(edited.status, 1, edited.stdout + edited.stderr);
  assert.equal(json(edited).code, "receipt-untrusted");
  const after = json(runZerolang(["revisions", "--project", dir]));
  assert.deepEqual(after.revisions, before.revisions, "a refused edit publishes nothing");
  assert.equal(after.current, before.current);
});

test("test refuses a project with fewer ranges than the authenticated revision", () => {
  const dir = fresh();
  const created = runZerolang(["create", dir, "--range", "a:0:64", "--range", "b:64:64", "--leaf", LEAF]);
  assert.equal(created.status, 0, created.stdout + created.stderr);

  const specPath = join(dir, "project.json");
  const spec = JSON.parse(readFileSync(specPath, "utf8")) as { ranges: { range_id: string }[] };
  spec.ranges = spec.ranges.filter((range) => range.range_id !== "b");
  writeFileSync(specPath, JSON.stringify(spec, null, 2) + "\n");

  const tested = runZerolang(["test", "--project", dir]);
  assert.equal(tested.status, 1, tested.stdout);
  const report = json(tested);
  assert.equal(report.code, "receipt-untrusted");
  assert.match(String(report.message), /the project has 1 ranges, the authenticated revision has 2/);
});

test("--version and --help report the command surface", () => {
  const version = json(runZerolang(["--version", "--json"]));
  assert.equal(version.name, "zero");
  assert.equal(version.version, "0.21.0");

  const help = json(runZerolang(["--help", "--json"]));
  const commands = help.commands as string[];
  for (const command of ["create", "observe", "edit", "test", "revisions", "receipt", "rollback"]) {
    assert.ok(commands.includes(command), command);
  }
});

test("a refused publication never copies a host file through a planted project.json link", () => {
  const dir = createProject();
  const original = readFileSync(join(dir, "project.json"), "utf8");
  // A host file outside the project that still parses as this project's range table, so the
  // command loads the project and reaches the publication that refuses.
  const hostDir = fresh();
  const hostFile = join(hostDir, "evaluator-only.json");
  const hostText =
    JSON.stringify({ ...(JSON.parse(original) as Record<string, unknown>), evaluator_only_marker: "host-secret" }, null, 2) + "\n";
  writeFileSync(hostFile, hostText);

  // The image the write would publish, stored under a receipt that differs, so the commit
  // refuses with `revision-exists` after the table has already been replaced.
  const table = JSON.parse(original) as { ranges: { file_offset: number; capacity: number }[] };
  const app: number[] = [];
  for (const byte of readFileSync(join(dir, "app"))) {
    app.push(byte);
  }
  const range = table.ranges[0] as { file_offset: number; capacity: number };
  const leaf = [0x31, 0xc0, 0xc3];
  for (let i = 0; i < range.capacity; i++) {
    app[range.file_offset + i] = i < leaf.length ? (leaf[i] as number) : 0xcc;
  }
  const snapshot = join(dir, "revisions", hexOf(digestBytes(app)));
  mkdirSync(snapshot, { recursive: true });
  writeFileSync(join(snapshot, "app"), Uint8Array.from(app));
  writeFileSync(join(snapshot, "receipt.json"), "{}\n");

  // The entry a state race would leave behind: a link at project.json, planted after the
  // project was loaded and before the backup is read.
  unlinkSync(join(dir, "project.json"));
  symlinkSync(hostFile, join(dir, "project.json"));

  const written = runZerolang(["write", "--project", dir, "--range", "leaf_sum", "--leaf-hex", "31c0c3"]);
  assert.equal(written.status, 1, written.stdout + written.stderr);
  assert.equal(json(written).code, "revision-exists");

  assert.equal(readFileSync(hostFile, "utf8"), hostText, "the host file outside the project is untouched");
  assert.equal(lstatSync(join(dir, "project.json")).isSymbolicLink(), false, "the refused publication left a real file, not the link");
  assert.equal(
    readFileSync(join(dir, "project.json"), "utf8").includes("evaluator_only_marker"),
    false,
    "the host text was never copied into the project",
  );
});

test("a link planted at the pointer's temporary name is neither followed nor renamed over the pointer", () => {
  const dir = createProject();
  const before = String(json(runZerolang(["revisions", "--project", dir])).current);
  const hostDir = fresh();
  const hostFile = join(hostDir, "host.txt");
  const hostText = "bytes outside the project\n";
  writeFileSync(hostFile, hostText);
  const planted = join(dir, "current.json.tmp");
  symlinkSync(hostFile, planted);

  const wrote = runZerolang(["write", "--project", dir, "--range", "leaf_sum", "--leaf-hex", "31c0c3"]);
  assert.equal(wrote.status, 0, wrote.stdout + wrote.stderr);
  assert.equal(readFileSync(hostFile, "utf8"), hostText, "the link's target outside the project is untouched");
  assert.equal(lstatSync(planted).isSymbolicLink(), true, "the planted entry is still the link it was");

  const pointer = JSON.parse(readFileSync(join(dir, "current.json"), "utf8")) as { digest: string };
  assert.equal(lstatSync(join(dir, "current.json")).isSymbolicLink(), false, "the pointer is a plain file");
  assert.equal(pointer.digest, json(wrote).revision);
  assert.notEqual(pointer.digest, before, "the pointer moved to the new revision");
});

test("an entry that already holds the pointer's temporary name does not stop the pointer moving", () => {
  const dir = createProject();
  mkdirSync(join(dir, "current.json.tmp"));
  const wrote = runZerolang(["write", "--project", dir, "--range", "leaf_sum", "--leaf-hex", "31c0c3"]);
  assert.equal(wrote.status, 0, wrote.stdout + wrote.stderr);
  const pointer = JSON.parse(readFileSync(join(dir, "current.json"), "utf8")) as { digest: string };
  assert.equal(pointer.digest, json(wrote).revision);
});

/** Replaces bytes 13..15 of the leaf at offset 4096: `48 01 c8` (add rax, rcx) to `48 01 d0`. */
function changeLeafInPlace(dir: string): void {
  const app: number[] = [];
  for (const byte of readFileSync(join(dir, "app"))) {
    app.push(byte);
  }
  app[4096 + 13] = 0x48;
  app[4096 + 14] = 0x01;
  app[4096 + 15] = 0xd0;
  writeFileSync(join(dir, "app"), Uint8Array.from(app));
}

test("test refuses a working image that is not the image the revision published", () => {
  const dir = createProject();
  // `edit` accepts this substitution, so the leaf still verifies and every range check passes;
  // only the image digest says the receipt describes another image.
  changeLeafInPlace(dir);
  const tested = runZerolang(["test", "--project", dir]);
  assert.equal(tested.status, 1, tested.stdout + tested.stderr);
  const report = json(tested);
  assert.equal(report.code, "stale-base");
  assert.match(String(report.message), /the working image hashes to sha256:[0-9a-f]{64}/);
});

test("receipt refuses a working image that is not the image the revision published", () => {
  const dir = createProject();
  changeLeafInPlace(dir);
  const read = runZerolang(["receipt", "--project", dir]);
  assert.equal(read.status, 1, read.stdout + read.stderr);
  assert.equal(json(read).code, "stale-base");
});
