/**
 * Multi-range images, `zero write`, and the starting image a project can be created from.
 *
 * The images here are authored bytes. Nothing in this file assembles, synthesizes, or
 * rewrites an instruction or an ELF header field: the tests compare the bytes on disk with
 * the bytes the template holds, and read the header fields out of them.
 */
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, truncateSync, writeFileSync } from "node:fs";
import { execFileSync } from "node:child_process";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import { buildGuest } from "../src/host/guest-exec.ts";
import { findTemplate, TEMPLATES, templateEnvelope, templateHeader, templateLeaf } from "../src/templates/templates.ts";
import { PIE_ENVELOPE_BYTES, PIE_ENVELOPE_SHA256 } from "../src/verify/elf.ts";
import { verifyLeaf } from "../src/verify/index.ts";
import { parseHexInput } from "../src/verify/parse-hex.ts";
import { ROOT, runCli } from "./harness.ts";

/** Sums the input bytes into rax: the leaf the project tests have always used. */
const LEAF: string = "31 c0 48 85 f6 74 11 31 d2 0f b6 0c 17 48 01 c8 48 ff c2 48 39 f2 72 f1 c3";

/** `xor eax, eax` ; `ret`: returns 0 for every input. */
const RET_ZERO: string = "31 c0 c3";

/** `mov eax, 1` ; `ret`: six bytes, so a one-byte edit inside it leaves a leaf that verifies. */
const MOV_ONE: string = "b8 01 00 00 00 c3";

/** More bytes than the 64-byte ranges below hold. */
const OVER_CAPACITY: string = "90".repeat(65);

function fresh(): string {
  return mkdtempSync(join(tmpdir(), "zerolang-write-"));
}

function json(result: { stdout: string }): Record<string, unknown> {
  return JSON.parse(result.stdout) as Record<string, unknown>;
}

type RangeEntry = { range_id: string; file_offset: number; capacity: number; used_length: number; allowed_edges: number[] };
type ProjectJson = { schema: string; target: string; abi: string; ranges: RangeEntry[] };

function projectFile(dir: string): ProjectJson {
  return JSON.parse(readFileSync(join(dir, "project.json"), "utf8")) as ProjectJson;
}

function appBytes(dir: string): number[] {
  const out: number[] = [];
  for (const byte of readFileSync(join(dir, "app"))) {
    out.push(byte);
  }
  return out;
}

function revisionList(dir: string): string[] {
  return json(runCli(["revisions", "--project", dir])).revisions as string[];
}

/** A project whose first range holds `LEAF` and whose second range starts empty. */
function twoRanges(): string {
  const dir = fresh();
  const created = runCli(["create", dir, "--range", "leaf_a:0:64", "--range", "leaf_b:64:64", "--leaf", LEAF]);
  assert.equal(created.status, 0, created.stdout + created.stderr);
  return dir;
}

function allBytes(value: number, from: number, to: number, app: readonly number[]): boolean {
  for (let i = from; i < to; i++) {
    if ((app[i] as number) !== value) {
      return false;
    }
  }
  return true;
}

test("create places every range in one image and fills the image to the furthest range end", () => {
  const dir = twoRanges();
  const app = appBytes(dir);
  assert.equal(app.length, 128, "the image runs to the end of the last range");
  const file = projectFile(dir);
  assert.deepEqual(file.ranges.map((range) => range.range_id), ["leaf_a", "leaf_b"]);
  assert.equal(file.ranges[0]?.used_length, 25);
  assert.equal(file.ranges[1]?.used_length, 0);
  assert.equal(allBytes(0xcc, 25, 64, app), true, "the first range's slack is trap padding");
  assert.equal(allBytes(0xcc, 64, 128, app), true, "an empty range is trap padding across its capacity");
});

test("write sets a range's used length, refills its slack, and leaves the other range alone", () => {
  const dir = twoRanges();
  const before = appBytes(dir);
  const written = runCli(["write", "--project", dir, "--range", "leaf_b", "--leaf-hex", RET_ZERO]);
  assert.equal(written.status, 0, written.stdout + written.stderr);
  const report = json(written);
  assert.equal(report.ok, true);
  assert.equal(report.range, "leaf_b");
  assert.equal(report.used_length, 3);
  assert.equal(report.capacity, 64);
  assert.match(String(report.revision), /^sha256:[0-9a-f]{64}$/);

  const app = appBytes(dir);
  assert.equal(app.length, 128, "a write never changes the image length");
  assert.deepEqual(app.slice(64, 67), [0x31, 0xc0, 0xc3], "the range holds the leaf");
  assert.equal(allBytes(0xcc, 67, 128, app), true, "every byte past the leaf is trap padding");
  assert.deepEqual(app.slice(0, 64), before.slice(0, 64), "the other range is byte-identical");

  const file = projectFile(dir);
  assert.equal(file.ranges[1]?.used_length, 3, "the range table moves with the revision");
  assert.equal(file.ranges[1]?.file_offset, 64, "a range's offset never moves");
  assert.equal(file.ranges[1]?.capacity, 64, "a range's capacity never moves");
  assert.equal(file.ranges[0]?.used_length, 25);

  const observed = json(runCli(["observe", "--project", dir, "--range", "leaf_b"]));
  assert.equal(observed.used_length, 3);
  assert.equal(observed.bytes_hex, "31 c0 c3");

  const receipt = runCli(["receipt", "--project", dir]);
  assert.equal(receipt.status, 0, receipt.stdout);
  assert.equal(json(receipt).code, "verified");

  const tested = runCli(["test", "--project", dir]);
  assert.equal(tested.status, 0, tested.stdout);
  const table = json(tested).range_table as RangeEntry[];
  assert.deepEqual(table.map((entry) => [entry.range_id, entry.used_length]), [["leaf_a", 25], ["leaf_b", 3]]);
  assert.equal(revisionList(dir).length, 2);
});

test("a write leaves the range open to edits inside its new length and closed past it", () => {
  const dir = twoRanges();
  assert.equal(runCli(["write", "--project", dir, "--range", "leaf_b", "--leaf-hex", MOV_ONE]).status, 0);

  const edited = runCli([
    "edit", "--project", dir, "--range", "leaf_b", "--offset", "1", "--expected", "01", "--new", "02",
  ]);
  assert.equal(edited.status, 0, edited.stdout + edited.stderr);
  assert.deepEqual(appBytes(dir).slice(64, 70), [0xb8, 0x02, 0x00, 0x00, 0x00, 0xc3]);

  const past = runCli([
    "edit", "--project", dir, "--range", "leaf_b", "--offset", "5", "--expected", "c3", "--new", "c3 90",
  ]);
  assert.equal(past.status, 1);
  assert.equal(json(past).code, "capacity-overflow", "an edit may not run past the used length");
});

test("a leaf larger than the range's capacity is refused and publishes nothing", () => {
  const dir = twoRanges();
  const before = appBytes(dir);
  const table = readFileSync(join(dir, "project.json"), "utf8");
  const refused = runCli(["write", "--project", dir, "--range", "leaf_b", "--leaf-hex", OVER_CAPACITY]);
  assert.equal(refused.status, 1);
  assert.equal(json(refused).code, "capacity-overflow");
  assert.equal(revisionList(dir).length, 1, "no revision was published");
  assert.equal(readFileSync(join(dir, "project.json"), "utf8"), table, "the range table did not move");
  assert.deepEqual(appBytes(dir), before, "the image did not change");
});

test("write takes a leaf from a hex file that fits the range", () => {
  const dir = twoRanges();
  const leafPath = join(dir, "leaf.hex");
  writeFileSync(leafPath, "0000: 31 c0 c3        ; xor eax, eax; ret\n");

  const written = runCli(["write", "--project", dir, "--range", "leaf_b", "--leaf-file", leafPath]);
  assert.equal(written.status, 0, written.stdout + written.stderr);
  assert.equal(json(written).used_length, 3);
  assert.deepEqual(appBytes(dir).slice(64, 67), [0x31, 0xc0, 0xc3]);
});

test("a leaf file past the ceiling is refused without being read", () => {
  const dir = twoRanges();
  const before = appBytes(dir);
  const table = readFileSync(join(dir, "project.json"), "utf8");
  const leafPath = join(dir, "huge.hex");
  // A sparse file of one gibibyte: more text than any reader could hold in one string, so only
  // a refusal decided from the file's size can answer.
  writeFileSync(leafPath, "");
  truncateSync(leafPath, 1 << 30);

  const refused = runCli(["write", "--project", dir, "--range", "leaf_b", "--leaf-file", leafPath]);
  assert.equal(refused.status, 1);
  const report = json(refused);
  assert.equal(report.code, "leaf-file-too-large");
  assert.match(String(report.message), /1073741824 bytes/);
  assert.match(String(report.message), /past the 1048576-byte limit a leaf file holds/);
  assert.equal(revisionList(dir).length, 1, "no revision was published");
  assert.equal(readFileSync(join(dir, "project.json"), "utf8"), table, "the range table did not move");
  assert.deepEqual(appBytes(dir), before, "the image did not change");
});

test("a framed leaf file whose bytes fit the range is read however long its text is", () => {
  const dir = twoRanges();
  const relative = "catalog/core/x86_64/fnv1a_64@0.0.0/x86_64/code.hex";
  const framed = readFileSync(join(ROOT, relative), "utf8");
  const parsed = parseHexInput(framed);
  assert.equal(parsed.ok, true);
  const expected = parsed.ok ? parsed.bytes : [];
  assert.equal(expected.length, 41, "the routine fits the 64-byte range");
  assert.equal(framed.length > expected.length * 4, true, "rulers and comments make the text several times the bytes");

  const written = runCli(["write", "--project", dir, "--range", "leaf_b", "--leaf-file", relative]);
  assert.equal(written.status, 0, written.stdout + written.stderr);
  assert.equal(json(written).used_length, expected.length);
  assert.deepEqual(appBytes(dir).slice(64, 64 + expected.length), expected);
});

test("a leaf file inside the text bound whose bytes do not fit reports capacity-overflow", () => {
  const dir = twoRanges();
  const leafPath = join(dir, "long.hex");
  writeFileSync(leafPath, "90 ".repeat(65));

  const refused = runCli(["write", "--project", dir, "--range", "leaf_b", "--leaf-file", leafPath]);
  assert.equal(refused.status, 1);
  assert.equal(json(refused).code, "capacity-overflow");
  assert.match(String(json(refused).message), /65 bytes, past the range's capacity of 64/);
});

test("a leaf file with a 64 KiB comment-only chunk still reads all following bytes", () => {
  const dir = twoRanges();
  const commentChunk = "; " + "c".repeat(100) + "\n";
  const bigComment = commentChunk.repeat(700); // > 65536 bytes of comments
  assert.ok(bigComment.length > 65536);

  // Case 1: comment-only chunk before any hex bytes
  const leading = join(dir, "leading-comments.hex");
  writeFileSync(leading, bigComment + "31 c0 c3\n");
  const w1 = runCli(["write", "--project", dir, "--range", "leaf_b", "--leaf-file", leading]);
  assert.equal(w1.status, 0, w1.stdout + w1.stderr);
  assert.equal(json(w1).used_length, 3);
  assert.deepEqual(appBytes(dir).slice(64, 67), [0x31, 0xc0, 0xc3]);

  // Case 2: valid prefix, >64 KiB comment-only middle chunk, then trailing instruction bytes
  const middle = join(dir, "middle-comments.hex");
  writeFileSync(middle, "31 c0\n" + bigComment + "48 ff c0\nc3\n");
  const w2 = runCli(["write", "--project", dir, "--range", "leaf_b", "--leaf-file", middle]);
  assert.equal(w2.status, 0, w2.stdout + w2.stderr);
  assert.equal(json(w2).used_length, 6);
  assert.deepEqual(appBytes(dir).slice(64, 70), [0x31, 0xc0, 0x48, 0xff, 0xc0, 0xc3]);
});

test("a range table the authenticated revision does not record is refused before the write", () => {
  const dir = twoRanges();
  const file = projectFile(dir);
  (file.ranges[1] as RangeEntry).used_length = 10;
  writeFileSync(join(dir, "project.json"), JSON.stringify(file, null, 2) + "\n");

  const refused = runCli(["write", "--project", dir, "--range", "leaf_b", "--leaf-hex", RET_ZERO]);
  assert.equal(refused.status, 1);
  assert.equal(json(refused).code, "receipt-untrusted");
});

test("a write over a working image that is not the current revision is a stale base", () => {
  const dir = twoRanges();
  const app = appBytes(dir);
  app[0] = (app[0] as number) ^ 0xff;
  writeFileSync(join(dir, "app"), Uint8Array.from(app));

  const refused = runCli(["write", "--project", dir, "--range", "leaf_b", "--leaf-hex", RET_ZERO]);
  assert.equal(refused.status, 1);
  assert.equal(json(refused).code, "stale-base");
});

test("slack a write did not fill with trap bytes is refused by test", () => {
  const dir = twoRanges();
  assert.equal(runCli(["write", "--project", dir, "--range", "leaf_b", "--leaf-hex", RET_ZERO]).status, 0);
  const app = appBytes(dir);
  app[80] = 0x00;
  writeFileSync(join(dir, "app"), Uint8Array.from(app));

  const tested = runCli(["test", "--project", dir]);
  assert.equal(tested.status, 1);
  assert.equal(json(tested).code, "outside-span-changed");
  assert.match(String(json(tested).message), /past its used length 3/);

  // `receipt` authenticates the stored revision, whose bytes still carry the trap padding the
  // write published, but it reports on the project, and the project's working image is the one
  // `test` reads. An image the revision did not publish is refused there too.
  const receipt = runCli(["receipt", "--project", dir]);
  assert.equal(receipt.status, 1, receipt.stdout);
  assert.equal(json(receipt).code, "stale-base");
});

test("ranges that overlap or share a name are refused", () => {
  const overlap = runCli(["create", fresh(), "--range", "leaf_a:0:64", "--range", "leaf_b:32:64", "--leaf", LEAF]);
  assert.equal(overlap.status, 1);
  assert.equal(json(overlap).code, "usage");
  assert.match(String(json(overlap).message), /overlaps/);

  const repeated = runCli(["create", fresh(), "--range", "leaf_a:0:64", "--range", "leaf_a:64:64", "--leaf", LEAF]);
  assert.equal(repeated.status, 1);
  assert.equal(json(repeated).code, "usage");
  assert.match(String(json(repeated).message), /two ranges are named leaf_a/);
});

test("a range larger than the profile's slot is refused at create and when a project is read", () => {
  const created = runCli(["create", fresh(), "--range", "leaf_a:0:256", "--leaf", LEAF]);
  assert.equal(created.status, 1);
  assert.equal(json(created).code, "capacity-overflow");
  assert.match(String(json(created).message), /zerolang-leaf-v1 caps a range at 128 bytes/);

  const dir = twoRanges();
  const file = projectFile(dir);
  (file.ranges[1] as RangeEntry).capacity = 256;
  writeFileSync(join(dir, "project.json"), JSON.stringify(file, null, 2) + "\n");
  const observed = runCli(["observe", "--project", dir]);
  assert.equal(observed.status, 1);
  assert.equal(json(observed).code, "project-invalid");
  assert.match(String(json(observed).message), /128-byte slot/);
});

/* ---- the starting image ---------------------------------------------- */

function read16(bytes: readonly number[], at: number): number {
  return (bytes[at] as number) | ((bytes[at + 1] as number) << 8);
}

function read32(bytes: readonly number[], at: number): number {
  return read16(bytes, at) + read16(bytes, at + 2) * 0x10000;
}

function read64(bytes: readonly number[], at: number): number {
  return read32(bytes, at) + read32(bytes, at + 4) * 0x100000000;
}

type Segment = { type: number; flags: number; offset: number; vaddr: number; filesz: number; memsz: number };

function segments(bytes: readonly number[]): Segment[] {
  const phoff = read64(bytes, 32);
  const count = read16(bytes, 56);
  const out: Segment[] = [];
  for (let i = 0; i < count; i++) {
    const at = phoff + i * 56;
    out.push({
      type: read32(bytes, at),
      flags: read32(bytes, at + 4),
      offset: read64(bytes, at + 8),
      vaddr: read64(bytes, at + 16),
      filesz: read64(bytes, at + 32),
      memsz: read64(bytes, at + 40),
    });
  }
  return out;
}

test("the elf64-pie template is a static PIE ELF64 container with a pinned envelope and its range inside the code segment", () => {
  const template = findTemplate("elf64-pie");
  assert.notEqual(template, null);
  const image = template === null ? null : templateHeader(template);
  const envelope = template === null ? null : templateEnvelope(template);
  const leaf = template === null ? null : templateLeaf(template);
  assert.notEqual(image, null);
  assert.notEqual(envelope, null);
  assert.notEqual(leaf, null);

  const bytes = image as number[];
  assert.deepEqual(bytes.slice(0, 7), [0x7f, 0x45, 0x4c, 0x46, 0x02, 0x01, 0x01], "ELF64, little endian, current");
  assert.equal(read16(bytes, 16), 3, "ET_DYN: a position-independent executable");
  assert.equal(read16(bytes, 18), 62, "EM_X86_64");
  assert.equal(read64(bytes, 24), 0x1000, "the entry point is the pinned PIE envelope");
  assert.equal(read16(bytes, 54), 56, "one program header is 56 bytes");
  assert.equal(read16(bytes, 56), 4, "four program headers");

  const headers = segments(bytes);
  assert.equal(headers.length, 4);
  const text = headers[0] as Segment;
  const code = headers[1] as Segment;
  const data = headers[2] as Segment;
  const stack = headers[3] as Segment;
  assert.deepEqual(
    [text.type, text.flags, text.offset, text.vaddr, text.filesz],
    [1, 4, 0, 0x0, bytes.length],
    "the header page is mapped read-only at relative vaddr 0x0",
  );
  assert.deepEqual(
    [code.type, code.flags, code.offset, code.vaddr, code.filesz, code.memsz],
    [1, 5, 0x1000, 0x1000, 0x400, 0x400],
    "the code segment is mapped read-execute at relative vaddr 0x1000",
  );
  assert.deepEqual(
    [data.type, data.flags, data.offset, data.vaddr, data.filesz, data.memsz],
    [1, 6, 0x2000, 0x2000, 0, 0x2000],
    "the scratch segment is mapped read-write at relative vaddr 0x2000",
  );
  assert.deepEqual([stack.type, stack.flags], [0x6474e551, 6], "PT_GNU_STACK is non-executable");
  for (const segment of headers) {
    assert.equal(segment.type === 3, false, "no PT_INTERP: nothing is loaded from outside the image");
    assert.equal(segment.type === 2, false, "no PT_DYNAMIC: no relocation at load time");
    assert.equal(segment.vaddr % 0x1000, segment.offset % 0x1000, "each segment's bytes land where its address says");
    assert.equal((segment.flags & 2) !== 0 && (segment.flags & 1) !== 0, false, "no segment is writable and executable");
  }

  const placed = template as NonNullable<typeof template>;
  assert.deepEqual(envelope, [...PIE_ENVELOPE_BYTES], "the template carries the pinned PIE envelope bytes");
  assert.equal(bytes.length <= placed.file_offset, true, "the container ends before its range starts");
  assert.equal(placed.file_offset >= code.offset, true, "the range starts inside the code segment");
  assert.equal(placed.file_offset + placed.capacity <= code.offset + code.filesz, true, "the range ends inside the code segment");
  assert.equal(placed.capacity, 128, "the range takes the profile's whole slot");
  assert.equal(verifyLeaf(leaf as number[]).ok, true, "the starter leaf passes the verifier");
});

test("create from the template copies the container, pinned envelope, and starter leaf", () => {
  const dir = fresh();
  const created = runCli(["create", dir, "--template", "elf64-pie"]);
  assert.equal(created.status, 0, created.stdout + created.stderr);
  const template = findTemplate("elf64-pie");
  const image = templateHeader(template as NonNullable<typeof template>) as number[];
  const envelope = templateEnvelope(template as NonNullable<typeof template>) as number[];
  const leaf = templateLeaf(template as NonNullable<typeof template>) as number[];

  const app = appBytes(dir);
  assert.deepEqual(app.slice(0, image.length), image, "the container is copied byte for byte");
  assert.deepEqual(app.slice(0x1000, 0x1000 + envelope.length), envelope, "the pinned envelope sits at 0x1000");
  assert.deepEqual(app.slice(0x1100, 0x1100 + leaf.length), leaf, "the leaf sits at its range's offset");
  assert.equal(allBytes(0xcc, 0x1104, 0x1180, app), true, "the rest of the range is trap padding");
  assert.equal(app.length, 0x2000, "the image runs to its template size");

  const file = projectFile(dir);
  assert.equal(file.abi, "zerolang-leaf-v1");
  assert.equal(file.target, "linux-x86_64");
  assert.deepEqual(
    file.ranges.map((range) => [range.range_id, range.file_offset, range.capacity, range.used_length, range.allowed_edges.length]),
    [["leaf_main", 0x1100, 128, 4, 0]],
  );

  const observed = json(runCli(["observe", "--project", dir]));
  assert.equal(observed.file_offset, 0x1100);
  assert.equal(observed.used_length, 4);

  const tested = runCli(["test", "--project", dir]);
  assert.equal(tested.status, 0, tested.stdout);
  assert.equal(json(tested).code, "verified");
  const receipt = runCli(["receipt", "--project", dir]);
  assert.equal(receipt.status, 0, receipt.stdout);
  assert.equal(json(receipt).code, "verified");
  assert.equal(json(receipt).envelope_digest, PIE_ENVELOPE_SHA256);

  const verifiedElf = runCli(["verify-elf", "--elf", join(dir, "app"), "--project", dir]);
  assert.equal(verifiedElf.status, 0, verifiedElf.stdout + verifiedElf.stderr);
  assert.equal(json(verifiedElf).code, "verified");

  const written = runCli(["write", "--project", dir, "--range", "leaf_main", "--leaf-hex", LEAF]);
  assert.equal(written.status, 0, written.stdout + written.stderr);
  assert.deepEqual(appBytes(dir).slice(0, image.length), image, "a write never rewrites the container");
  assert.deepEqual(appBytes(dir).slice(0x1000, 0x1000 + envelope.length), envelope, "a write never rewrites the envelope");
});

test("create --template refuses a name it does not have and ranges passed beside it", () => {
  const unknown = runCli(["create", fresh(), "--template", "no-such-image"]);
  assert.equal(unknown.status, 2);
  assert.equal(unknown.stdout, "");
  assert.equal((JSON.parse(unknown.stderr) as Record<string, unknown>).code, "usage");
  assert.deepEqual(TEMPLATES.map((template) => template.name), [
    "elf64-pie",
    "elf64-pie-simd",
    "elf64-pie-avx2",
    "elf64-pie-avx2-cet",
    "elf64-pie-avx512",
    "elf64-pie-avx512-cet",
    "elf64-pie-cet",
    "elf64-pie-arm64",
    "elf64-pie-neon-arm64",
    "elf64-pie-bti-arm64",
    "elf64-pie-neon-bti-arm64",
    "elf64-pie-gated",
    "elf64-pie-gated-cet",
    "elf64-pie-gated-arm64",
    "elf64-pie-bti-gated-arm64",
  ]);

  const both = runCli(["create", fresh(), "--template", "elf64-pie", "--range", "leaf_a:0:64"]);
  assert.equal(both.status, 2);
  assert.match(String((JSON.parse(both.stderr) as Record<string, unknown>).message), /places its own range/);
});

test("a refused write puts the range table back", (context) => {
  const built = buildGuest();
  if (built.error !== "") {
    // A host that cannot build the guest cannot run the public cases, and publication is
    // what refuses the write.
    context.skip("no guest on this host: " + built.error);
    return;
  }
  const dir = fresh();
  const cases = join(dir, "cases.json");
  writeFileSync(cases, JSON.stringify({
    cases: [{ name: "abcd", stdin_hex: "61626364", stdout: "394\n", exit: 0 }],
  }, null, 2) + "\n");
  const created = runCli(["create", dir, "--range", "leaf_a:0:64", "--leaf", LEAF, "--tests-file", cases]);
  assert.equal(created.status, 0, created.stdout + created.stderr);
  const table = readFileSync(join(dir, "project.json"), "utf8");
  const revisions = revisionList(dir).length;

  // The leaf verifies, and it returns 0 where the recorded case expects the 394 its bytes sum to.
  const refused = runCli(["write", "--project", dir, "--range", "leaf_a", "--leaf-hex", RET_ZERO]);
  assert.equal(refused.status, 1);
  assert.equal(json(refused).code, "case-failed");
  assert.equal(readFileSync(join(dir, "project.json"), "utf8"), table, "the range table is put back");
  assert.equal(revisionList(dir).length, revisions);
});

test("a rollback brings the range table back with the image it restores", () => {
  const dir = twoRanges();
  const first = json(runCli(["revisions", "--project", dir])).current as string;
  assert.equal(runCli(["write", "--project", dir, "--range", "leaf_b", "--leaf-hex", RET_ZERO]).status, 0);
  assert.equal(projectFile(dir).ranges[1]?.used_length, 3);

  const rolled = runCli(["rollback", "--project", dir, "--to", first]);
  assert.equal(rolled.status, 0, rolled.stdout + rolled.stderr);
  assert.deepEqual(
    projectFile(dir).ranges.map((range) => [range.range_id, range.used_length]),
    [["leaf_a", 25], ["leaf_b", 0]],
    "the table the restored revision recorded is the table on disk",
  );
  assert.equal(allBytes(0xcc, 64, 128, appBytes(dir)), true, "the restored image carries the earlier padding");

  // The commands that refused the restored revision before the table came back now accept it.
  const tested = runCli(["test", "--project", dir]);
  assert.equal(tested.status, 0, tested.stdout);
  assert.equal(json(tested).code, "verified");
  const receipt = runCli(["receipt", "--project", dir]);
  assert.equal(receipt.status, 0, receipt.stdout);
  const written = runCli(["write", "--project", dir, "--range", "leaf_b", "--leaf-hex", RET_ZERO]);
  assert.equal(written.status, 0, written.stdout + written.stderr);
});

test("a rollback to a revision that is not there leaves the range table alone", () => {
  const dir = twoRanges();
  assert.equal(runCli(["write", "--project", dir, "--range", "leaf_b", "--leaf-hex", RET_ZERO]).status, 0);
  const table = readFileSync(join(dir, "project.json"), "utf8");

  const refused = runCli(["rollback", "--project", dir, "--to", "sha256:" + "0".repeat(64)]);
  assert.equal(refused.status, 1);
  assert.equal(json(refused).code, "range-unknown");
  assert.equal(readFileSync(join(dir, "project.json"), "utf8"), table, "the range table is put back");
});

test("a leaf path that is a FIFO is refused instead of waiting for a writer", () => {
  const dir = twoRanges();
  const fifo = join(dir, "leaf.fifo");
  execFileSync("mkfifo", [fifo]);
  const started = Date.now();
  const refused = runCli(["write", "--project", dir, "--range", "leaf_b", "--leaf-file", fifo]);
  const elapsed = Date.now() - started;
  assert.equal(refused.status, 2, refused.stdout + refused.stderr);
  const report = JSON.parse(refused.stderr) as Record<string, unknown>;
  assert.equal(report.code, "usage");
  assert.match(String(report.message), /is not a regular file/);
  assert.equal(elapsed < 5000, true, `the write took ${String(elapsed)} ms with no writer on the FIFO`);
  assert.equal(revisionList(dir).length, 1, "no revision was published");
});

test("a leaf path that is a directory is refused", () => {
  const dir = twoRanges();
  const refused = runCli(["write", "--project", dir, "--range", "leaf_b", "--leaf-file", dir]);
  assert.equal(refused.status, 2, refused.stdout + refused.stderr);
  assert.match(refused.stderr, /is not a regular file/);
});

test("a leaf file larger than the range is refused for the bytes it holds, before the read ends", () => {
  const dir = twoRanges();
  const leafPath = join(dir, "wide.hex");
  // Eight bytes per line: the first chunk of text already holds far more than the 64-byte
  // range, and the file holds more again, so the reported count shows where the read stopped.
  const line = "90 90 90 90 90 90 90 90\n";
  const lines = 12_000;
  writeFileSync(leafPath, line.repeat(lines));
  assert.equal(readFileSync(leafPath).length, line.length * lines);

  const refused = runCli(["write", "--project", dir, "--range", "leaf_b", "--leaf-file", leafPath]);
  assert.equal(refused.status, 1);
  const report = json(refused);
  assert.equal(report.code, "capacity-overflow");
  const message = String(report.message);
  const atLeast = Number(/holds at least (\d+) bytes/.exec(message)?.[1] ?? "0");
  assert.equal(atLeast > 64, true, message);
  assert.equal(atLeast < 8 * lines, true, `the read reported ${String(atLeast)} bytes, so it did not stop early`);
  assert.equal(readFileSync(join(dir, "project.json"), "utf8").includes("used_length"), true);
  assert.equal(revisionList(dir).length, 1, "no revision was published");
});
