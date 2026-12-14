import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync, writeFileSync, existsSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { createHash } from "node:crypto";

import { receiptMac, serializeReceipt, type SealedReceipt } from "../src/receipt/receipt.ts";
import { runCli as runZerolang } from "./harness.ts";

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

test("create publishes a first revision with a receipt and a key", () => {
  const dir = fresh();
  const created = runZerolang(["create", dir, "--range", "leaf_sum:4096:64", "--leaf", LEAF]);
  assert.equal(created.status, 0, created.stdout + created.stderr);
  const report = json(created);
  assert.equal(report.ok, true);
  assert.match(String(report.revision), /^sha256:[0-9a-f]{64}$/);
  assert.equal(existsSync(join(dir, "intent.md")), true);
  assert.equal(existsSync(join(dir, "tests", "public.json")), true);
  assert.equal(existsSync(join(dir, "project.json")), true);
  assert.equal(existsSync(join(dir, ".zerolang", "key")), true);
  assert.equal(existsSync(join(dir, "receipt.json")), false);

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
  // needs the project's key. Rewrite the receipt with a matching digest and a MAC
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

test("edit refuses a project whose range spec no longer matches the authenticated receipt", () => {
  const dir = createProject();
  const path = join(dir, "project.json");
  const stored = JSON.parse(readFileSync(path, "utf8")) as { ranges: { used_length: number }[] };
  (stored.ranges[0] as { used_length: number }).used_length = 0;
  writeFileSync(path, JSON.stringify(stored, null, 2) + "\n");

  const edited = runZerolang([
    "edit", "--project", dir, "--range", "leaf_sum", "--offset", "0", "--expected", "31 c0 48", "--new", "0f 05 c3",
  ]);
  assert.equal(edited.status, 1, edited.stdout);
  assert.equal(json(edited).code, "envelope-mismatch");
  const revisions = json(runZerolang(["revisions", "--project", dir]));
  assert.equal((revisions.revisions as string[]).length, 1, "a refused edit publishes nothing");
});

test("test refuses a range whose slack is not trap padding", () => {
  const dir = createProject();
  const appPath = join(dir, "app");
  const app = readFileSync(appPath);
  app[4096 + 25] = 0x0f;
  app[4096 + 26] = 0x05;
  writeFileSync(appPath, app);

  const tested = runZerolang(["test", "--project", dir]);
  assert.equal(tested.status, 1, tested.stdout);
  assert.equal(json(tested).code, "envelope-mismatch");
});

test("receipt re-derives range digests from the image", () => {
  const dir = createProject();
  const current = String(json(runZerolang(["revisions", "--project", dir])).current);
  const path = join(dir, "revisions", current.slice("sha256:".length), "receipt.json");
  const stored = JSON.parse(readFileSync(path, "utf8")) as SealedReceipt;
  const key = readFileSync(join(dir, ".zerolang", "key"), "utf8").trim();
  (stored.receipt.ranges[0] as { digest: string }).digest = "sha256:" + "0".repeat(64);
  const canonical = serializeReceipt(stored.receipt);
  stored.seal.digest = "sha256:" + createHash("sha256").update(canonical).digest("hex");
  stored.seal.mac = receiptMac(stored.receipt, key);
  writeFileSync(path, JSON.stringify(stored, null, 2) + "\n");

  const checked = runZerolang(["receipt", "--project", dir]);
  assert.equal(checked.status, 1, checked.stdout);
  const report = json(checked);
  assert.equal(report.ok, false);
  assert.equal(report.field, "ranges");
});

test("receipt refuses an oversized used_length without allocating from it", () => {
  const dir = createProject();
  const current = String(json(runZerolang(["revisions", "--project", dir])).current);
  const path = join(dir, "revisions", current.slice("sha256:".length), "receipt.json");
  const stored = JSON.parse(readFileSync(path, "utf8")) as SealedReceipt;
  (stored.receipt.ranges[0] as { used_length: number }).used_length = 9007199254740991;
  writeFileSync(path, JSON.stringify(stored, null, 2) + "\n");

  const checked = runZerolang(["receipt", "--project", dir]);
  assert.equal(checked.status, 1, checked.stdout);
  assert.equal(json(checked).field, "used_length");
});

test("receipt refuses a sealed range that hides image bytes in its slack", () => {
  const dir = createProject();
  const current = String(json(runZerolang(["revisions", "--project", dir])).current);
  const path = join(dir, "revisions", current.slice("sha256:".length), "receipt.json");
  const stored = JSON.parse(readFileSync(path, "utf8")) as SealedReceipt;
  const key = readFileSync(join(dir, ".zerolang", "key"), "utf8").trim();
  const range = stored.receipt.ranges[0] as { used_length: number; digest: string; allowed_edges: number[] };
  range.used_length = 0;
  range.digest = "sha256:" + createHash("sha256").update("").digest("hex");
  range.allowed_edges = [];
  const canonical = serializeReceipt(stored.receipt);
  stored.seal.digest = "sha256:" + createHash("sha256").update(canonical).digest("hex");
  stored.seal.mac = receiptMac(stored.receipt, key);
  writeFileSync(path, JSON.stringify(stored, null, 2) + "\n");

  const checked = runZerolang(["receipt", "--project", dir]);
  assert.equal(checked.status, 1, checked.stdout);
  const report = json(checked);
  assert.equal(report.ok, false);
  assert.equal(report.field, "ranges");
});

test("test refuses a project with no published revision to authenticate against", () => {
  const dir = createProject();
  rmSync(join(dir, "current.json"));
  const tested = runZerolang(["test", "--project", dir]);
  assert.equal(tested.status, 1, tested.stdout);
  assert.equal(json(tested).code, "range-unknown");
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

test("rollback refuses a revision whose sealed ranges hide image bytes", () => {
  const dir = createProject();
  const first = String(json(runZerolang(["revisions", "--project", dir])).current);
  const edited = runZerolang([
    "edit", "--project", dir, "--range", "leaf_sum", "--offset", "13", "--expected", "48 01 c8", "--new", "48 01 d0",
  ]);
  assert.equal(edited.status, 0);
  const path = join(dir, "revisions", first.slice("sha256:".length), "receipt.json");
  const stored = JSON.parse(readFileSync(path, "utf8")) as SealedReceipt;
  const key = readFileSync(join(dir, ".zerolang", "key"), "utf8").trim();
  const range = stored.receipt.ranges[0] as { used_length: number; digest: string; allowed_edges: number[] };
  range.used_length = 0;
  range.digest = "sha256:" + createHash("sha256").update("").digest("hex");
  range.allowed_edges = [];
  const canonical = serializeReceipt(stored.receipt);
  stored.seal.digest = "sha256:" + createHash("sha256").update(canonical).digest("hex");
  stored.seal.mac = receiptMac(stored.receipt, key);
  writeFileSync(path, JSON.stringify(stored, null, 2) + "\n");

  const rolled = runZerolang(["rollback", "--project", dir, "--to", first]);
  assert.equal(rolled.status, 1, rolled.stdout);
  assert.equal(json(runZerolang(["revisions", "--project", dir])).current, String(json(edited).revision));
});

test("receipt refuses a range whose image-relative va is not its file offset", () => {
  const dir = createProject();
  const current = String(json(runZerolang(["revisions", "--project", dir])).current);
  const path = join(dir, "revisions", current.slice("sha256:".length), "receipt.json");
  const stored = JSON.parse(readFileSync(path, "utf8")) as SealedReceipt;
  const key = readFileSync(join(dir, ".zerolang", "key"), "utf8").trim();
  (stored.receipt.ranges[0] as { image_relative_va: number }).image_relative_va = 9999;
  const canonical = serializeReceipt(stored.receipt);
  stored.seal.digest = "sha256:" + createHash("sha256").update(canonical).digest("hex");
  stored.seal.mac = receiptMac(stored.receipt, key);
  writeFileSync(path, JSON.stringify(stored, null, 2) + "\n");

  const checked = runZerolang(["receipt", "--project", dir]);
  assert.equal(checked.status, 1, checked.stdout);
  assert.equal(json(checked).field, "ranges");
});

test("create refuses duplicate range ids and overlapping ranges", () => {
  const dir = fresh();
  const dup = runZerolang(["create", join(dir, "dup"), "--range", "leaf:0:64", "--range", "leaf:128:64", "--leaf", LEAF]);
  assert.equal(dup.status, 1, dup.stdout);
  const overlap = runZerolang(["create", join(dir, "over"), "--range", "a:0:64", "--range", "b:32:64", "--leaf", LEAF]);
  assert.equal(overlap.status, 1, overlap.stdout);
  const edge = runZerolang(["create", join(dir, "edge"), "--range", "leaf:0:64:30", "--leaf", LEAF]);
  assert.equal(edge.status, 1, edge.stdout);
  assert.equal(json(edge).code, "edge-out-of-range");
});

test("create refuses duplicate allowed edges", () => {
  const dir = fresh();
  const dup = runZerolang(["create", join(dir, "dupedge"), "--range", "leaf:0:64:0,0", "--leaf", LEAF]);
  assert.equal(dup.status, 1, dup.stdout);
  assert.equal(json(dup).code, "edge-out-of-range");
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

test("--version and --help report the command surface", () => {
  const version = json(runZerolang(["--version", "--json"]));
  assert.equal(version.name, "zero");
  assert.equal(version.version, "0.10.0");

  const help = json(runZerolang(["--help", "--json"]));
  const commands = help.commands as string[];
  for (const command of ["create", "observe", "edit", "test", "revisions", "receipt", "rollback"]) {
    assert.ok(commands.includes(command), command);
  }
});
