import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import { AARCH64_ARCH, X86_64_ARCH } from "../src/arch/descriptor.ts";
import { auditProject, type ExceptionsSnapshot } from "../src/audit/audit.ts";
import { loadProject } from "../src/project/project.ts";
import { verifyProject } from "../src/verify/project-verify.ts";
import { createSpanDecodeMemo, decodeSpanMemoized } from "../src/verify/span-decode-memo.ts";
import { runCli } from "./harness.ts";

test("decodeSpanMemoized reuses digest-verified entries and fails closed on byte/digest/arch mismatch", () => {
  const memo = createSpanDecodeMemo();
  const validLeaf = [0x31, 0xc0, 0xc3]; // xor eax, eax; ret
  const badLeaf = [0x0f, 0x0b, 0xc3]; // ud2; ret (same length 3)

  const first = decodeSpanMemoized(memo, X86_64_ARCH, 0x1100, validLeaf);
  assert.equal(first.ok, true);
  assert.equal(memo.misses, 1);
  assert.equal(memo.hits, 0);

  // Same arch, offset, and bytes -> memo hit.
  const second = decodeSpanMemoized(memo, X86_64_ARCH, 0x1100, validLeaf);
  assert.equal(second, first);
  assert.equal(memo.misses, 1);
  assert.equal(memo.hits, 1);

  // Negative: different bytes at the same (arch, offset, length) must NOT hit stale decode.
  const mutated = decodeSpanMemoized(memo, X86_64_ARCH, 0x1100, badLeaf);
  assert.equal(memo.misses, 2);
  assert.equal(memo.hits, 1);
  assert.notEqual(mutated, first);
  if (mutated.ok) {
    assert.notEqual(mutated.insns[0]?.opName, "xor");
  }

  // Negative: tampered entry sha256 in memo must fail closed and re-decode live bytes.
  const key = X86_64_ARCH.id + ":" + String(0x1100) + ":" + String(validLeaf.length);
  memo.entries.set(key, {
    archId: X86_64_ARCH.id,
    length: validLeaf.length,
    sha256: "sha256:" + "0".repeat(64),
    result: mutated,
  });
  const afterTamper = decodeSpanMemoized(memo, X86_64_ARCH, 0x1100, validLeaf);
  assert.equal(afterTamper.ok, true);
  assert.equal(memo.misses, 3);
  if (afterTamper.ok) {
    assert.equal(afterTamper.insns[0]?.opName, "xor");
  }

  // Negative: different architecture at same offset/length never collides.
  const armWord = [0xc0, 0x03, 0x5f, 0xd6]; // ret
  const armDec = decodeSpanMemoized(memo, AARCH64_ARCH, 0x1100, armWord);
  assert.equal(armDec.ok, true);
  assert.equal(memo.misses, 4);
});

test("verifyProject shares one lazy digest-verified span decode memo across verifyElf and leaf checks", () => {
  const dir = mkdtempSync(join(tmpdir(), "zl-span-memo-proj-"));
  try {
    const mk = runCli(["create", dir, "--template", "elf64-pie"]);
    assert.equal(mk.status, 0, mk.stdout + mk.stderr);

    const memo = createSpanDecodeMemo();
    const report = verifyProject({
      projectDir: dir,
      verifierVersion: "0.18.1",
      full: true,
      decodeMemo: memo,
    });
    assert.equal(report.ok, true, report.message);
    // Envelope + leaf_main decoded lazily once each, then reused across ELF sweeps and verifyLeaf.
    assert.ok(memo.misses > 0, "expected initial lazy decodes");
    assert.ok(memo.hits >= 3, `expected memo reuse across verifyElf and verifyLeaf, got ${String(memo.hits)} hits`);
    assert.ok(
      memo.misses <= 2,
      `expected at most 2 fresh decodes for 1-range elf64-pie (envelope + leaf_main), got ${String(memo.misses)}`,
    );
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("auditProject uses caller-provided exceptionsSnapshot without re-reading disk", () => {
  const dir = mkdtempSync(join(tmpdir(), "zl-audit-snap-"));
  try {
    const mk = runCli(["create", dir, "--template", "elf64-pie"]);
    assert.equal(mk.status, 0, mk.stdout + mk.stderr);
    const loaded = loadProject(dir);
    assert.equal(loaded.ok, true);
    if (!loaded.ok) return;

    // Write malformed JSON to exceptions.json AFTER capturing an absent snapshot:
    // auditProject must honor the passed snapshot rather than re-reading disk.
    writeFileSync(join(dir, "exceptions.json"), "{ not valid json", "utf8");
    const absentSnap: ExceptionsSnapshot = { kind: "absent" };
    const withSnapshot = auditProject({
      project: loaded.project,
      exceptionsSnapshot: absentSnap,
    });
    assert.equal(withSnapshot.ok, true, withSnapshot.message);
    assert.equal(withSnapshot.exceptions_sha256, null);

    // Without exceptionsSnapshot, standalone auditProject reads disk and fails closed on malformed JSON.
    const fromDisk = auditProject({ project: loaded.project });
    assert.equal(fromDisk.ok, false);
    assert.equal(readFileSync(join(dir, "exceptions.json"), "utf8"), "{ not valid json");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
