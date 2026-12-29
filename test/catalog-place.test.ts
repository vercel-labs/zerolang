import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { guestBinaryExists } from "../src/host/guest-exec.ts";
import { computeBundleDigest, computeTestsDigest, sha256Buffer } from "../src/catalog/validate.ts";
import { copyCatalogBundle, ROOT, readHexFile, runCli as runZero } from "./harness.ts";

/** A starter leaf the verifier accepts: clear rax and return. */
const STARTER = "31 c0 c3";

/**
 * A caller that reads one byte of its input through `core/memchr`: `mov edx, 10`, then a
 * `call rel32` to the placement, then `ret`. The placement sits at 4224 and the call ends at
 * 4106, so the displacement is 4224 - 4106 = 118 = 0x76.
 */
const CALLER: string = "ba 0a 00 00 00 e8 76 00 00 00 c3";

/** The same caller aimed one byte into the placement: a disallowed entry offset. */
const CALLER_INSIDE: string = "ba 0a 00 00 00 e8 77 00 00 00 c3";

const MEMCHR: string = "catalog/core/x86_64/memchr@0.0.0";

function fresh(): string {
  return mkdtempSync(join(tmpdir(), "zerolang-place-"));
}

function json(result: { stdout: string }): Record<string, unknown> {
  return JSON.parse(result.stdout) as Record<string, unknown>;
}

function readProject(dir: string): {
  ranges: { range_id: string; used_length: number; catalog?: { id: string; version: string; bundle_digest: string } }[];
  catalog_ranges?: unknown;
} {
  return JSON.parse(readFileSync(join(dir, "project.json"), "utf8")) as {
    ranges: { range_id: string; used_length: number; catalog?: { id: string; version: string; bundle_digest: string } }[];
    catalog_ranges?: unknown;
  };
}

/** A project with one authored range and one empty slot for a bundle. */
function placeableProject(): string {
  const dir = fresh();
  const created = runZero([
    "create", dir, "--range", "call:4096:128", "--range", "memchr:4224:128", "--leaf", STARTER,
  ]);
  assert.equal(created.status, 0, created.stdout + created.stderr);
  return dir;
}

function currentRevision(dir: string): string {
  return String(json(runZero(["revisions", "--project", dir])).current);
}

test("place pins a bundle into a range and records it in the project and the receipt", () => {
  const dir = placeableProject();
  const placed = runZero(["catalog", "place", "--project", dir, "--bundle", MEMCHR, "--range", "memchr"]);
  assert.equal(placed.status, 0, placed.stdout + placed.stderr);
  const report = json(placed);
  assert.equal(report.ok, true);
  assert.equal(report.range, "memchr");
  assert.equal(report.used_length, 28);

  const bundle = json(placed).bundle as { id: string; version: string; digest: string };
  assert.equal(bundle.id, "core/memchr");
  assert.equal(bundle.version, "0.0.0");
  assert.match(bundle.digest, /^sha256:[0-9a-f]{64}$/);

  const table = readProject(dir);
  const range = table.ranges[1] as { used_length: number; catalog?: { id: string; bundle_digest: string } };
  assert.equal(range.used_length, 28, "the range holds the bundle's bytes");
  assert.equal(range.catalog?.id, "core/memchr");
  assert.equal(range.catalog?.bundle_digest, bundle.digest, "the project pins the bundle digest");
  assert.deepEqual(table.catalog_ranges, [{
    range_id: "memchr",
    file_offset: 4224,
    capacity: 128,
    used_length: 28,
    verification_mode: "self_verified",
    side_effect_class: "pure",
  }]);

  // The receipt the evaluator sealed carries the same attribution, and it authenticates.
  const revision = currentRevision(dir);
  const sealed = JSON.parse(
    readFileSync(join(dir, "revisions", revision.replace("sha256:", ""), "receipt.json"), "utf8"),
  ) as { receipt: { ranges: { range_id: string; bundle?: { id: string; digest: string } }[] } };
  const recorded = sealed.receipt.ranges[1] as { bundle?: { id: string; digest: string } };
  assert.equal(recorded.bundle?.id, "core/memchr");
  assert.equal(recorded.bundle?.digest, bundle.digest);
  assert.equal(json(runZero(["receipt", "--project", dir])).ok, true, "the receipt authenticates");

  // The image's own bytes are the bundle's, padded with 0xCC to the capacity.
  const app = readFileSync(join(dir, "app"));
  const code = readHexFile(join(ROOT, "catalog", "core", "x86_64", "memchr@0.0.0", "x86_64", "code.hex"));
  assert.deepEqual(app.subarray(4224, 4224 + code.length), code);
  for (let i = 4224 + code.length; i < 4352; i++) {
    assert.equal(app[i], 0xcc, "the rest of the slot is trap padding");
  }
});

test("an authored range may call a placed bundle under write and test", () => {
  const dir = placeableProject();
  assert.equal(
    runZero(["catalog", "place", "--project", dir, "--bundle", MEMCHR, "--range", "memchr"]).status,
    0,
  );
  const wrote = runZero(["write", "--project", dir, "--range", "call", "--leaf-hex", CALLER]);
  assert.equal(wrote.status, 0, wrote.stdout + wrote.stderr);
  const tested = runZero(["test", "--project", dir]);
  assert.equal(tested.status, 0, tested.stdout + tested.stderr);
  assert.equal(json(tested).ok, true);
});

test("a call to a range with no placement is refused", () => {
  // The same bytes, in a project that placed nothing: the call has no pinned target.
  const dir = placeableProject();
  const wrote = runZero(["write", "--project", dir, "--range", "call", "--leaf-hex", CALLER]);
  assert.equal(wrote.status, 1, wrote.stdout);
  assert.equal(json(wrote).code, "edge-out-of-range");
});

test("a call into a placed bundle's interior is refused", () => {
  const dir = placeableProject();
  assert.equal(
    runZero(["catalog", "place", "--project", dir, "--bundle", MEMCHR, "--range", "memchr"]).status,
    0,
  );
  const wrote = runZero(["write", "--project", dir, "--range", "call", "--leaf-hex", CALLER_INSIDE]);
  assert.equal(wrote.status, 1, wrote.stdout);
  assert.equal(json(wrote).code, "entry-into-interior");
});

test("test refuses an image whose placed bytes changed", () => {
  const dir = placeableProject();
  assert.equal(
    runZero(["catalog", "place", "--project", dir, "--bundle", MEMCHR, "--range", "memchr"]).status,
    0,
  );
  const app = readFileSync(join(dir, "app"));
  app[4224] = (app[4224] as number) ^ 0xff;
  writeFileSync(join(dir, "app"), app);

  const tested = runZero(["test", "--project", dir]);
  assert.equal(tested.status, 1, tested.stdout);
  assert.equal(json(tested).code, "catalog-digest-mismatch");
});

test("write and edit refuse to replace a placed bundle's bytes", () => {
  const dir = placeableProject();
  assert.equal(
    runZero(["catalog", "place", "--project", dir, "--bundle", MEMCHR, "--range", "memchr"]).status,
    0,
  );
  const wrote = runZero(["write", "--project", dir, "--range", "memchr", "--leaf-hex", "c3"]);
  assert.equal(wrote.status, 1, wrote.stdout);
  assert.equal(json(wrote).code, "catalog-digest-mismatch");

  const app = readFileSync(join(dir, "app"));
  const first = (app[4224] as number).toString(16).padStart(2, "0");
  const edited = runZero([
    "edit", "--project", dir, "--range", "memchr", "--offset", "0", "--expected", first, "--new", "90",
  ]);
  assert.equal(edited.status, 1, edited.stdout);
  assert.equal(json(edited).code, "catalog-digest-mismatch");
});

test("test refuses a project file that repins a placement", () => {
  const dir = placeableProject();
  assert.equal(
    runZero(["catalog", "place", "--project", dir, "--bundle", MEMCHR, "--range", "memchr"]).status,
    0,
  );
  const table = JSON.parse(readFileSync(join(dir, "project.json"), "utf8")) as {
    ranges: { catalog?: { bundle_digest: string } }[];
  };
  (table.ranges[1] as { catalog: { bundle_digest: string } }).catalog.bundle_digest = "sha256:" + "0".repeat(64);
  writeFileSync(join(dir, "project.json"), JSON.stringify(table, null, 2) + "\n");

  const tested = runZero(["test", "--project", dir]);
  assert.equal(tested.status, 1, tested.stdout);
  assert.equal(json(tested).code, "receipt-untrusted");
});

test("place refuses an occupied range and a bundle that does not fit", () => {
  const dir = placeableProject();
  const occupied = runZero(["catalog", "place", "--project", dir, "--bundle", MEMCHR, "--range", "call"]);
  assert.equal(occupied.status, 1, occupied.stdout);
  assert.equal(json(occupied).code, "range-occupied");

  const tooLarge = runZero([
    "catalog", "place", "--project", dir, "--bundle", "catalog/geom/x86_64/ray_aabb@0.0.0", "--range", "memchr",
  ]);
  assert.equal(tooLarge.status, 1, tooLarge.stdout);
  assert.equal(json(tooLarge).code, "capacity-overflow");

  const missing = runZero(["catalog", "place", "--project", dir, "--bundle", join(fresh(), "nope")]);
  assert.equal(missing.status, 2, "the command needs --range as well");
});

test("a rollback restores the placement with the table", () => {
  const dir = placeableProject();
  const before = currentRevision(dir);
  assert.equal(
    runZero(["catalog", "place", "--project", dir, "--bundle", MEMCHR, "--range", "memchr"]).status,
    0,
  );
  const placed = currentRevision(dir);

  const back = runZero(["rollback", "--project", dir, "--to", before]);
  assert.equal(back.status, 0, back.stdout + back.stderr);
  const restored = readProject(dir);
  assert.equal(restored.ranges[1]?.used_length, 0, "the slot is empty again");
  assert.equal(restored.ranges[1]?.catalog, undefined, "and it names no bundle");

  const forward = runZero(["rollback", "--project", dir, "--to", placed]);
  assert.equal(forward.status, 0, forward.stdout + forward.stderr);
  const again = readProject(dir);
  assert.equal(again.ranges[1]?.used_length, 28);
  assert.equal(again.ranges[1]?.catalog?.id, "core/memchr");
  assert.equal(json(runZero(["test", "--project", dir])).ok, true);
});

test("a rollback to a revision before a placement drops the placement's catalog record", () => {
  const dir = placeableProject();
  const before = currentRevision(dir);
  assert.equal(
    runZero(["catalog", "place", "--project", dir, "--bundle", MEMCHR, "--range", "memchr"]).status,
    0,
  );
  const placed = currentRevision(dir);
  assert.equal(readProject(dir).catalog_ranges !== undefined, true, "the placement's record is in the file");

  const back = runZero(["rollback", "--project", dir, "--to", before]);
  assert.equal(back.status, 0, back.stdout + back.stderr);
  const restored = readProject(dir);
  assert.equal(restored.catalog_ranges, undefined, "the list the restored image no longer supports is gone");

  // The slot the placement filled is empty again and takes a bundle, so a rollback leaves a
  // project a placement can build on rather than one carrying a record of bytes it lost.
  const again = runZero(["catalog", "place", "--project", dir, "--bundle", MEMCHR, "--range", "memchr"]);
  assert.equal(again.status, 0, again.stdout + again.stderr);
  assert.equal(readProject(dir).catalog_ranges !== undefined, true);

  // Rolling forward re-derives the record from the bundle the restored range pins.
  const forward = runZero(["rollback", "--project", dir, "--to", placed]);
  assert.equal(forward.status, 0, forward.stdout + forward.stderr);
  const repinned = readProject(dir).catalog_ranges as { range_id: string; used_length: number }[];
  assert.equal(repinned.length, 1);
  assert.equal(repinned[0]?.range_id, "memchr");
  assert.equal(repinned[0]?.used_length, 28);
});

test("a rollback keeps the catalog record of a range the target revision still places", () => {
  const dir = placeableProject();
  assert.equal(
    runZero(["catalog", "place", "--project", dir, "--bundle", MEMCHR, "--range", "memchr"]).status,
    0,
  );
  const placed = currentRevision(dir);
  // An edit after the placement publishes a revision whose table still holds it, so a
  // rollback between the two keeps the record and its contract facts.
  const edited = runZero(["write", "--project", dir, "--range", "call", "--leaf-hex", CALLER]);
  assert.equal(edited.status, 0, edited.stdout + edited.stderr);
  const editedRevision = currentRevision(dir);

  const back = runZero(["rollback", "--project", dir, "--to", placed]);
  assert.equal(back.status, 0, back.stdout + back.stderr);
  const record = (readProject(dir).catalog_ranges as { range_id: string; used_length: number }[])[0];
  assert.equal(record?.range_id, "memchr");
  assert.equal(record?.used_length, 28);

  const forward = runZero(["rollback", "--project", dir, "--to", editedRevision]);
  assert.equal(forward.status, 0, forward.stdout + forward.stderr);
  assert.equal((readProject(dir).catalog_ranges as unknown[]).length, 1);
});

/* ---- a placement is trusted only when a revision recorded it, and only where the leaf ABI
 * ---- can enter it */

test("test refuses a placement that no published revision recorded", () => {
  const dir = placeableProject();
  assert.equal(
    runZero(["catalog", "place", "--project", dir, "--bundle", MEMCHR, "--range", "memchr"]).status,
    0,
  );
  // A copy of the project without its revision store is what a person or a tool can hand
  // over: `project.json` and `app` alone. The range still names the bundle, and nothing this
  // evaluator signed says a revision ever carried it.
  rmSync(join(dir, "revisions"), { recursive: true, force: true });
  rmSync(join(dir, "current.json"), { force: true });

  const tested = runZero(["test", "--project", dir]);
  assert.equal(tested.status, 1, tested.stdout + tested.stderr);
  const report = json(tested);
  assert.equal(report.ok, false);
  assert.equal(report.code, "placement-untrusted");
  assert.match(String(report.message), /memchr/);
});

test("test refuses a placed range whose contract the leaf ABI cannot enter", () => {
  const dir = placeableProject();
  // `core/memcpy` writes through rdi. The leaf ABI hands rdi the read-only input buffer, so
  // its preconditions hold for a caller that passes a writable region, never for this entry.
  const placed = runZero(["catalog", "place", "--project", dir, "--bundle", "catalog/core/x86_64/memcpy@0.0.0", "--range", "memchr"]);
  assert.equal(placed.status, 0, placed.stdout + placed.stderr);

  const tested = runZero(["test", "--project", dir, "--range", "memchr"]);
  assert.equal(tested.status, 1, tested.stdout + tested.stderr);
  const report = json(tested);
  assert.equal(report.ok, false);
  assert.equal(report.code, "contract-precondition-failed");
  assert.match(String(report.message), /read-only input/);
});

test("test runs a placed range whose contract is the leaf ABI", () => {
  const dir = placeableProject();
  assert.equal(
    runZero(["catalog", "place", "--project", dir, "--bundle", "catalog/core/x86_64/strlen@0.0.0", "--range", "memchr"]).status,
    0,
  );
  // `core/strlen` reads one read-only buffer measured by rsi and asks for no other register,
  // which is exactly what the leaf ABI hands its entry, so the placement stands there.
  const tested = runZero(["test", "--project", dir, "--range", "memchr"]);
  assert.equal(tested.status, 0, tested.stdout + tested.stderr);
  assert.equal(json(tested).ok, true);
});

/** A copy of a bundle whose cases file disagrees with its bytes, sealed like the original. */
function bundleWithWrongCase(source: string): string {
  const dir = join(fresh(), "bundle");
  copyCatalogBundle(join(ROOT, source), dir);
  const casesPath = join(dir, "tests", "public.json");
  const cases = JSON.parse(readFileSync(casesPath, "utf8")) as {
    cases: { returns?: Record<string, number> }[];
  };
  const first = cases.cases[0] as { returns?: Record<string, number> };
  const returns = first.returns as Record<string, number>;
  const name = Object.keys(returns)[0] as string;
  returns[name] = 4242;
  const text = JSON.stringify(cases, null, 2) + "\n";
  writeFileSync(casesPath, text);

  const manifestPath = join(dir, "manifest.json");
  const manifest = JSON.parse(readFileSync(manifestPath, "utf8")) as {
    files: Record<string, string>;
    bundle_digest: string;
  };
  manifest.files["tests/public.json"] = sha256Buffer(Buffer.from(text, "utf8"));
  const entries: { path: string; sha256: string }[] = [];
  for (const path of Object.keys(manifest.files)) {
    entries.push({ path, sha256: manifest.files[path] as string });
  }
  manifest.bundle_digest = computeBundleDigest(entries);
  (manifest as { tests_digest?: string | null }).tests_digest = computeTestsDigest(entries);
  writeFileSync(manifestPath, JSON.stringify(manifest, null, 2) + "\n");
  return dir;
}

test("catalog verify runs the public cases in the guest and refuses a failing vector", () => {
  if (guestBinaryExists() === false) {
    return;
  }
  const good = runZero(["catalog", "verify", "--dir", "catalog/core/x86_64/strlen@0.0.0"]);
  const report = json(good);
  const cases = report.cases as { executed: number; failed: number; host: string } | undefined;
  assert.ok(cases !== undefined, "the report carries the case results");
  if (cases.host !== "") {
    // The host gave the helper no namespace to isolate with: no case ran, and the report says so.
    assert.equal(cases.executed, 0);
    return;
  }
  assert.equal(good.status, 0, good.stdout);
  assert.equal(cases.executed, 10, "every case of core/strlen runs");
  assert.equal(cases.failed, 0);

  const broken = bundleWithWrongCase("catalog/core/x86_64/strlen@0.0.0");
  const failed = runZero(["catalog", "verify", "--dir", broken]);
  assert.equal(failed.status, 1, failed.stdout);
  const failure = json(failed);
  assert.equal(failure.code, "case-failed");
  assert.match(String(failure.message), /zero_max_len/);
});

test("catalog verify runs writable-buffer cases through the case-mode guest", () => {
  const good = runZero(["catalog", "verify", "--dir", "catalog/core/x86_64/memcpy@0.0.0"]);
  assert.equal(good.status, 0, good.stdout);
  const cases = json(good).cases as { executed: number; skipped: number; failed: number; host: string; cases: { detail: string }[] };
  if (cases.host !== "") {
    assert.equal(cases.executed, 0, "the host gave the helper no guest");
    return;
  }
  assert.equal(cases.executed, 10, "every memcpy case runs through the case-mode guest");
  assert.equal(cases.skipped, 0);
  assert.equal(cases.failed, 0);
});
