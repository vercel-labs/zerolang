import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { chmodSync, existsSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { classifyFault } from "../src/host/fault-class.ts";
import { parseFuzzArgs } from "../src/host/cli.ts";
import { verifyLeaf } from "../src/verify/index.ts";
import {
  FUNC_V2_PROFILE,
  LEAF_PROFILE,
  MODULE_PROFILE,
  SIMD_PROFILE,
} from "../src/verify/isa-profile.ts";
import {
  PIE_CET_ENVELOPE_SHA256,
  PIE_CET_ENVELOPE_VA,
  verifyElf,
  type AuthoredRange,
} from "../src/verify/elf.ts";
import { runCli } from "./harness.ts";

function fresh(prefix: string = "zerolang-p1-"): string {
  return mkdtempSync(join(tmpdir(), prefix));
}

function writeU16(buf: Uint8Array, at: number, v: number): void {
  buf[at] = v & 0xff;
  buf[at + 1] = (v >> 8) & 0xff;
}

function writeU32(buf: Uint8Array, at: number, v: number): void {
  buf[at] = v & 0xff;
  buf[at + 1] = (v >>> 8) & 0xff;
  buf[at + 2] = (v >>> 16) & 0xff;
  buf[at + 3] = (v >>> 24) & 0xff;
}

function writeU64(buf: Uint8Array, at: number, v: number): void {
  const lo = v >>> 0;
  const hi = Math.floor(v / 4294967296) >>> 0;
  writeU32(buf, at, lo);
  writeU32(buf, at + 4, hi);
}

/** Hand-built standalone static PIE ELF64 with optional CET note, guard gaps, and large BSS. */
function standalonePie(options: {
  code: readonly number[];
  cetMask?: number | null;
  /** One note per mask, so a test can make the notes disagree about a feature bit. */
  cetMasks?: readonly number[];
  guardGaps?: boolean;
  bssBytes?: number;
}): { image: number[]; ranges: AuthoredRange[]; entryVa: number } {
  const guardGaps = options.guardGaps ?? true;
  const masks: readonly number[] =
    options.cetMasks ?? (options.cetMask === null || options.cetMask === undefined ? [] : [options.cetMask]);
  const hasCet = masks.length > 0;
  const phnum = hasCet ? 5 : 4;
  const noteOffset = 64 + phnum * 56;
  const noteBytes = masks.length * 32;
  const hdrEnd = hasCet ? noteOffset + noteBytes : noteOffset;
  const codeVa = guardGaps ? 0x2000 : 0x1000;
  const rwVa = guardGaps ? 0x4000 : 0x2000;
  const bssBytes = options.bssBytes ?? 0x2000;
  const buf = new Uint8Array(0x2000);
  buf.fill(0xcc, 0x1000, 0x1400);

  // ELF64 header
  buf[0] = 0x7f; buf[1] = 0x45; buf[2] = 0x4c; buf[3] = 0x46;
  buf[4] = 2; buf[5] = 1; buf[6] = 1; buf[7] = 0;
  writeU16(buf, 16, 3); // ET_DYN
  writeU16(buf, 18, 62); // EM_X86_64
  writeU32(buf, 20, 1);
  writeU64(buf, 24, codeVa); // e_entry
  writeU64(buf, 32, 64); // e_phoff
  writeU16(buf, 52, 64);
  writeU16(buf, 54, 56);
  writeU16(buf, 56, phnum);
  writeU16(buf, 58, 64);

  let ph = 64;
  // PH0: PT_LOAD R
  writeU32(buf, ph, 1); writeU32(buf, ph + 4, 4);
  writeU64(buf, ph + 8, 0); writeU64(buf, ph + 16, 0); writeU64(buf, ph + 24, 0);
  writeU64(buf, ph + 32, hdrEnd); writeU64(buf, ph + 40, hdrEnd); writeU64(buf, ph + 48, 0x1000);
  ph += 56;
  // PH1: PT_LOAD RX
  writeU32(buf, ph, 1); writeU32(buf, ph + 4, 5);
  writeU64(buf, ph + 8, 0x1000); writeU64(buf, ph + 16, codeVa); writeU64(buf, ph + 24, codeVa);
  writeU64(buf, ph + 32, 0x400); writeU64(buf, ph + 40, 0x400); writeU64(buf, ph + 48, 0x1000);
  ph += 56;
  // PH2: PT_LOAD RW (BSS)
  writeU32(buf, ph, 1); writeU32(buf, ph + 4, 6);
  writeU64(buf, ph + 8, 0x2000); writeU64(buf, ph + 16, rwVa); writeU64(buf, ph + 24, rwVa);
  writeU64(buf, ph + 32, 0); writeU64(buf, ph + 40, bssBytes); writeU64(buf, ph + 48, 0x1000);
  ph += 56;
  // PH3: PT_GNU_STACK RW
  writeU32(buf, ph, 0x6474e551); writeU32(buf, ph + 4, 6);
  writeU64(buf, ph + 48, 0x10);
  ph += 56;
  if (hasCet) {
    // PH4: PT_GNU_PROPERTY R
    writeU32(buf, ph, 0x6474e553); writeU32(buf, ph + 4, 4);
    writeU64(buf, ph + 8, noteOffset); writeU64(buf, ph + 16, noteOffset); writeU64(buf, ph + 24, noteOffset);
    writeU64(buf, ph + 32, noteBytes); writeU64(buf, ph + 40, noteBytes); writeU64(buf, ph + 48, 8);
    for (let note = 0; note < masks.length; note++) {
      const at = noteOffset + note * 32;
      // NT_GNU_PROPERTY_TYPE_0
      writeU32(buf, at, 4); // namesz
      writeU32(buf, at + 4, 16); // descsz
      writeU32(buf, at + 8, 5); // NT_GNU_PROPERTY_TYPE_0
      buf[at + 12] = 0x47; buf[at + 13] = 0x4e; buf[at + 14] = 0x55; buf[at + 15] = 0x00;
      writeU32(buf, at + 16, 0xc0000002); // GNU_PROPERTY_X86_FEATURE_1_AND
      writeU32(buf, at + 20, 4);
      writeU32(buf, at + 24, masks[note] as number);
      writeU32(buf, at + 28, 0);
    }
  }

  for (let i = 0; i < options.code.length; i++) {
    buf[0x1000 + i] = options.code[i] as number;
  }
  const ranges: AuthoredRange[] = [
    { range_id: "main", file_offset: 0x1000, capacity: 128, used_length: options.code.length, allowed_edges: [0] },
  ];
  return { image: Array.from(buf), ranges, entryVa: codeVa };
}

/**
 * A standalone CET static PIE whose executable segment is `endbr64` instructions every four
 * bytes, with a property note declaring `IBT | SHSTK` and one authored range covering the
 * whole segment. `edges` is the range's allowed-edge list as supplied.
 */
function endbrPie(
  codeBytes: number,
  edges: readonly number[],
): { image: number[]; ranges: AuthoredRange[]; entryVa: number } {
  const hdrEnd = 64 + 5 * 56 + 32;
  const codeOff = 0x1000;
  const codeVa = 0x1000;
  const noteAt = 64 + 5 * 56;
  const buf = new Uint8Array(codeOff + codeBytes);
  buf[0] = 0x7f; buf[1] = 0x45; buf[2] = 0x4c; buf[3] = 0x46;
  buf[4] = 2; buf[5] = 1; buf[6] = 1;
  writeU16(buf, 16, 3); // ET_DYN
  writeU16(buf, 18, 62); // EM_X86_64
  writeU32(buf, 20, 1);
  writeU64(buf, 24, codeVa); // e_entry
  writeU64(buf, 32, 64); // e_phoff
  writeU16(buf, 52, 64);
  writeU16(buf, 54, 56);
  writeU16(buf, 56, 5);
  writeU16(buf, 58, 64);
  let ph = 64;
  // PH0: PT_LOAD R over the header and the property note
  writeU32(buf, ph, 1); writeU32(buf, ph + 4, 4);
  writeU64(buf, ph + 8, 0); writeU64(buf, ph + 16, 0);
  writeU64(buf, ph + 32, hdrEnd); writeU64(buf, ph + 40, hdrEnd); writeU64(buf, ph + 48, 0x1000);
  ph += 56;
  // PH1: PT_LOAD RX over the code
  writeU32(buf, ph, 1); writeU32(buf, ph + 4, 5);
  writeU64(buf, ph + 8, codeOff); writeU64(buf, ph + 16, codeVa); writeU64(buf, ph + 24, codeVa);
  writeU64(buf, ph + 32, codeBytes); writeU64(buf, ph + 40, codeBytes); writeU64(buf, ph + 48, 0x1000);
  ph += 56;
  // PH2: PT_LOAD RW, zero-filled
  writeU32(buf, ph, 1); writeU32(buf, ph + 4, 6);
  writeU64(buf, ph + 8, codeOff + codeBytes); writeU64(buf, ph + 16, codeVa + codeBytes);
  writeU64(buf, ph + 24, codeVa + codeBytes);
  writeU64(buf, ph + 32, 0); writeU64(buf, ph + 40, 0x1000); writeU64(buf, ph + 48, 0x1000);
  ph += 56;
  // PH3: PT_GNU_STACK RW
  writeU32(buf, ph, 0x6474e551); writeU32(buf, ph + 4, 6);
  writeU64(buf, ph + 48, 0x10);
  ph += 56;
  // PH4: PT_GNU_PROPERTY R, NT_GNU_PROPERTY_TYPE_0 with IBT | SHSTK
  writeU32(buf, ph, 0x6474e553); writeU32(buf, ph + 4, 4);
  writeU64(buf, ph + 8, noteAt); writeU64(buf, ph + 16, noteAt); writeU64(buf, ph + 24, noteAt);
  writeU64(buf, ph + 32, 32); writeU64(buf, ph + 40, 32); writeU64(buf, ph + 48, 8);
  writeU32(buf, noteAt, 4);
  writeU32(buf, noteAt + 4, 16);
  writeU32(buf, noteAt + 8, 5);
  buf[noteAt + 12] = 0x47; buf[noteAt + 13] = 0x4e; buf[noteAt + 14] = 0x55; buf[noteAt + 15] = 0x00;
  writeU32(buf, noteAt + 16, 0xc0000002);
  writeU32(buf, noteAt + 20, 4);
  writeU32(buf, noteAt + 24, 0x3);
  for (let at = codeOff; at < codeOff + codeBytes; at += 4) {
    buf[at] = 0xf3; buf[at + 1] = 0x0f; buf[at + 2] = 0x1e; buf[at + 3] = 0xfa;
  }
  const ranges: AuthoredRange[] = [
    { range_id: "main", file_offset: codeOff, capacity: codeBytes, used_length: codeBytes, allowed_edges: edges },
  ];
  return { image: Array.from(buf), ranges, entryVa: codeVa };
}

test("endbr64 verifies under both decoders and all scalar/SIMD profiles, and malformed forms fail closed", () => {
  const good = [0xf3, 0x0f, 0x1e, 0xfa, 0x31, 0xc0, 0xc3]; // endbr64; xor eax, eax; ret
  for (const profile of [LEAF_PROFILE, FUNC_V2_PROFILE, SIMD_PROFILE, MODULE_PROFILE]) {
    const res = verifyLeaf(good, profile);
    assert.equal(res.ok, true, profile.id + ": " + res.message);
    assert.equal(res.instructions[0]?.opClass, "cet_endbr");
    assert.equal(res.disagreements.length, 0);
  }

  // Negative cases: endbr32, REX prefix, lock prefix, truncated
  assert.equal(verifyLeaf([0xf3, 0x0f, 0x1e, 0xfb, 0xc3], LEAF_PROFILE).ok, false);
  assert.equal(verifyLeaf([0xf3, 0x48, 0x0f, 0x1e, 0xfa, 0xc3], LEAF_PROFILE).ok, false);
  assert.equal(verifyLeaf([0xf0, 0xf3, 0x0f, 0x1e, 0xfa, 0xc3], LEAF_PROFILE).ok, false);
  assert.equal(verifyLeaf([0xf3, 0x0f, 0x1e], LEAF_PROFILE).ok, false);
});

test("verifyElf enforces maxBssBytes, guard gaps, CET notes, entry endbr64, indirect targets, and stray endbr64", () => {
  const endbrRet = [0xf3, 0x0f, 0x1e, 0xfa, 0x31, 0xc0, 0xc3];
  const plainRet = [0x31, 0xc0, 0xc3];

  // Positive: CET IBT|SHSTK + guard gaps + 18.3 MiB BSS
  const okFixture = standalonePie({ code: endbrRet, cetMask: 0x3, guardGaps: true, bssBytes: 18300928 });
  assert.equal(
    verifyElf(okFixture.image, { layout: "standalone", ranges: okFixture.ranges }).code,
    "elf-layout",
  );
  const okRes = verifyElf(okFixture.image, {
    layout: "standalone",
    ranges: okFixture.ranges,
    maxBssBytes: 32 * 1024 * 1024,
    requireGuardGaps: true,
    cet: "required",
    indirectTargets: [okFixture.entryVa],
  });
  assert.equal(okRes.ok, true, okRes.message);

  // A bound that is not a finite number falls back to the default bound, never to no bound.
  for (const unusable of [Number.NaN, Number.POSITIVE_INFINITY, Number.NEGATIVE_INFINITY]) {
    const fallback = verifyElf(okFixture.image, {
      layout: "standalone",
      ranges: okFixture.ranges,
      maxBssBytes: unusable,
    });
    assert.equal(fallback.ok, false, String(unusable));
    assert.equal(fallback.code, "elf-layout", String(unusable));
  }
  assert.deepEqual(okRes.elf.hardening, {
    wx: true,
    nx_stack: true,
    guard_gaps: true,
    cet_ibt: true,
    cet_shstk: true,
    cet_marker_present: true,
    cet_runtime_enforced: "unverified",
    entry_endbr64: true,
  });

  // Negative: missing guard gaps
  const noGap = standalonePie({ code: endbrRet, cetMask: 0x3, guardGaps: false });
  const gapFail = verifyElf(noGap.image, {
    layout: "standalone",
    ranges: noGap.ranges,
    requireGuardGaps: true,
  });
  assert.equal(gapFail.ok, false);
  assert.equal(gapFail.code, "elf-guard-gap");

  // Negative: CET required without PT_GNU_PROPERTY
  const noCet = standalonePie({ code: endbrRet, cetMask: null, guardGaps: true });
  const noCetRes = verifyElf(noCet.image, {
    layout: "standalone",
    ranges: noCet.ranges,
    cet: "required",
  });
  assert.equal(noCetRes.ok, false);
  assert.equal(noCetRes.code, "elf-cet");

  // Negative: CET required with IBT only (missing SHSTK)
  const ibtOnly = standalonePie({ code: endbrRet, cetMask: 0x1, guardGaps: true });
  const ibtOnlyRes = verifyElf(ibtOnly.image, {
    layout: "standalone",
    ranges: ibtOnly.ranges,
    cet: "required",
  });
  assert.equal(ibtOnlyRes.ok, false);
  assert.equal(ibtOnlyRes.code, "elf-cet");

  // Negative: CET required without endbr64 at e_entry
  const noEntryEndbr = standalonePie({ code: plainRet, cetMask: 0x3, guardGaps: true });
  const noEntryRes = verifyElf(noEntryEndbr.image, {
    layout: "standalone",
    ranges: noEntryEndbr.ranges,
    cet: "required",
  });
  assert.equal(noEntryRes.ok, false);
  assert.equal(noEntryRes.code, "elf-cet");

  // Negative: stray interior endbr64 not in allowed_edges or indirectTargets
  const strayCode = [0xf3, 0x0f, 0x1e, 0xfa, 0x31, 0xc0, 0xf3, 0x0f, 0x1e, 0xfa, 0xc3];
  const stray = standalonePie({ code: strayCode, cetMask: 0x3, guardGaps: true });
  const strayFail = verifyElf(stray.image, {
    layout: "standalone",
    ranges: stray.ranges,
    cet: "required",
  });
  assert.equal(strayFail.ok, false);
  assert.equal(strayFail.code, "elf-cet");

  // Positive: declaring that interior offset as an indirect target accepts it
  const strayPass = verifyElf(stray.image, {
    layout: "standalone",
    ranges: stray.ranges,
    cet: "required",
    indirectTargets: [stray.entryVa + 6],
  });
  assert.equal(strayPass.ok, true, strayPass.message);

  // Negative: indirect target not starting with endbr64
  const badTarget = verifyElf(okFixture.image, {
    layout: "standalone",
    ranges: okFixture.ranges,
    maxBssBytes: 32 * 1024 * 1024,
    cet: "required",
    indirectTargets: [okFixture.entryVa + 4],
  });
  assert.equal(badTarget.ok, false);
  assert.equal(badTarget.code, "elf-cet");
});

test("CET feature bits are ANDed across GNU property notes, the way a loader reads them", () => {
  const endbrRet = [0xf3, 0x0f, 0x1e, 0xfa, 0x31, 0xc0, 0xc3];

  // Every note declares both bits, so the AND keeps them.
  const agree = standalonePie({ code: endbrRet, cetMasks: [0x3, 0x3] });
  const agreeRes = verifyElf(agree.image, { layout: "standalone", ranges: agree.ranges, cet: "required" });
  assert.equal(agreeRes.ok, true, agreeRes.message);
  assert.equal(agreeRes.elf.hardening.cet_ibt, true);
  assert.equal(agreeRes.elf.hardening.cet_shstk, true);

  // One note sets IBT only and the next sets SHSTK only. A loader ANDs the entries, so the
  // image runs without either feature, and the verifier must not report them.
  const split = standalonePie({ code: endbrRet, cetMasks: [0x1, 0x2] });
  const splitOptional = verifyElf(split.image, { layout: "standalone", ranges: split.ranges });
  assert.equal(splitOptional.ok, true, splitOptional.message);
  assert.equal(splitOptional.elf.hardening.cet_ibt, false);
  assert.equal(splitOptional.elf.hardening.cet_shstk, false);
  const splitRequired = verifyElf(split.image, { layout: "standalone", ranges: split.ranges, cet: "required" });
  assert.equal(splitRequired.ok, false);
  assert.equal(splitRequired.code, "elf-cet");

  // One note clears both bits, so the AND clears them.
  const cleared = standalonePie({ code: endbrRet, cetMasks: [0x3, 0x0] });
  const clearedOptional = verifyElf(cleared.image, { layout: "standalone", ranges: cleared.ranges });
  assert.equal(clearedOptional.ok, true, clearedOptional.message);
  assert.equal(clearedOptional.elf.hardening.cet_ibt, false);
  assert.equal(clearedOptional.elf.hardening.cet_shstk, false);
  const clearedRequired = verifyElf(cleared.image, { layout: "standalone", ranges: cleared.ranges, cet: "required" });
  assert.equal(clearedRequired.ok, false);
  assert.equal(clearedRequired.code, "elf-cet");
});

test("elf64-pie-cet template passes verify-elf --require-guard-gaps --cet required, executes natively, and fuzzes in guest-exec", () => {
  const dir = fresh("zerolang-cet-tpl-");
  const created = runCli(["new", dir, "--template", "elf64-pie-cet"]);
  assert.equal(created.status, 0, created.stdout + created.stderr);
  const report = JSON.parse(created.stdout) as Record<string, unknown>;
  assert.equal(report.ok, true);
  assert.equal(report.template, "elf64-pie-cet");
  assert.equal(report.bytes, 8192);
  assert.equal(existsSync(join(dir, "tests", "fuzz.json")), true);

  const fuzzCfg = JSON.parse(readFileSync(join(dir, "tests", "fuzz.json"), "utf8")) as Record<string, unknown>;
  assert.equal(fuzzCfg.schema, "zerolang-fuzz-v1");
  assert.equal(fuzzCfg.allow_syscalls, "leaf");

  const appPath = join(dir, "app");
  const verified = runCli([
    "verify-elf",
    "--elf", appPath,
    "--project", dir,
    "--require-guard-gaps",
    "--cet", "required",
  ]);
  assert.equal(verified.status, 0, verified.stdout + verified.stderr);
  const vJson = JSON.parse(verified.stdout) as {
    ok: boolean;
    elf: {
      entry: number;
      envelope: { sha256: string };
      hardening: {
        wx: boolean;
        nx_stack: boolean;
        guard_gaps: boolean;
        cet_ibt: boolean;
        cet_shstk: boolean;
        entry_endbr64: boolean;
      };
    };
  };
  assert.equal(vJson.ok, true);
  assert.equal(vJson.elf.entry, PIE_CET_ENVELOPE_VA);
  assert.equal(vJson.elf.envelope.sha256, PIE_CET_ENVELOPE_SHA256);
  assert.deepEqual(vJson.elf.hardening, {
    wx: true,
    nx_stack: true,
    guard_gaps: true,
    cet_ibt: true,
    cet_shstk: true,
    cet_marker_present: true,
    cet_runtime_enforced: "unverified",
    entry_endbr64: true,
  });

  // Native execution check on Linux x86_64
  if (process.platform === "linux" && process.arch === "x64") {
    chmodSync(appPath, 0o755);
    const nativeRun = spawnSync(appPath, [], { input: "hello world", encoding: "utf8" });
    assert.equal(nativeRun.status, 0, nativeRun.stderr);
    assert.equal(nativeRun.stdout, "11\n");

    // Static PIE run-elf inside guest-exec with segment guard pages
    const inFile = join(dir, "in.txt");
    writeFileSync(inFile, "abcdef");
    const elfRun = runCli([
      "run-elf",
      "--elf", appPath,
      "--project", dir,
      "--stdin", inFile,
      "--allow-syscalls", "leaf",
    ]);
    assert.equal(elfRun.status, 0, elfRun.stdout + elfRun.stderr);
    const rJson = JSON.parse(elfRun.stdout) as {
      ok: boolean;
      outcome: string;
      exit: number;
      stdout: string;
      regions: { name: string; perms: string }[];
    };
    assert.equal(rJson.ok, true);
    assert.equal(rJson.outcome, "exited");
    assert.equal(rJson.exit, 0);
    assert.equal(Buffer.from(rJson.stdout, "hex").toString("utf8"), "6\n");
    const segGuards = rJson.regions.filter((r) => r.name === "segment-guard" && r.perms === "none");
    assert.ok(segGuards.length >= 2, "expected PROT_NONE segment-guard regions");

    // Fuzz the static PIE binary on stdin, argv, and fixture file
    const fuzzed = runCli([
      "fuzz",
      "--elf", appPath,
      "--allow-syscalls", "leaf",
      "--iterations", "5",
      "--seed", "1",
    ]);
    assert.equal(fuzzed.status, 0, fuzzed.stdout + fuzzed.stderr);
    assert.equal((JSON.parse(fuzzed.stdout) as { ok: boolean; crashes: number }).crashes, 0);

    const fuzzedArgv = runCli([
      "fuzz",
      "--elf", appPath,
      "--allow-syscalls", "leaf",
      "--fuzz-argv",
      "--fuzz-file", "input.bin",
      "--iterations", "4",
      "--seed", "2",
    ]);
    assert.equal(fuzzedArgv.status, 0, fuzzedArgv.stdout + fuzzedArgv.stderr);
    assert.equal((JSON.parse(fuzzedArgv.stdout) as { ok: boolean; crashes: number }).crashes, 0);
  }
});

test("CET required scans every executable byte for endbr64, not only decoded instruction starts", () => {
  const entryEndbr = [0xf3, 0x0f, 0x1e, 0xfa];

  // endbr64; mov eax, 0xfa1e0ff3 (the pattern sits inside an immediate); ret
  const immediate = standalonePie({
    code: [...entryEndbr, 0xb8, 0xf3, 0x0f, 0x1e, 0xfa, 0xc3],
    cetMask: 0x3,
    guardGaps: true,
  });
  const immediateRes = verifyElf(immediate.image, {
    layout: "standalone",
    ranges: immediate.ranges,
    cet: "required",
  });
  assert.equal(immediateRes.ok, false);
  assert.equal(immediateRes.code, "elf-cet");
  assert.match(immediateRes.message, /undeclared endbr64 landing pad/);

  // The same bytes pass under the optional policy: only `required` owns the landing pads.
  const immediateOptional = verifyElf(immediate.image, {
    layout: "standalone",
    ranges: immediate.ranges,
  });
  assert.equal(immediateOptional.ok, true, immediateOptional.message);

  // Positive: an interior landing pad a range edge declares stays accepted by the scan.
  const edgeCode = [...entryEndbr, 0x31, 0xc0, ...entryEndbr, 0xc3];
  const edgeFixture = standalonePie({ code: edgeCode, cetMask: 0x3, guardGaps: true });
  const edgeRanges: AuthoredRange[] = [
    { range_id: "main", file_offset: 0x1000, capacity: 128, used_length: edgeCode.length, allowed_edges: [0, 6] },
  ];
  const edgeRes = verifyElf(edgeFixture.image, {
    layout: "standalone",
    ranges: edgeRanges,
    cet: "required",
  });
  assert.equal(edgeRes.ok, true, edgeRes.message);

  // endbr64; mov rdi, [rax-0x5e1f00d] (the pattern sits inside a disp32); ret
  const displacement = standalonePie({
    code: [...entryEndbr, 0x48, 0x8b, 0xb8, 0xf3, 0x0f, 0x1e, 0xfa, 0xc3],
    cetMask: 0x3,
    guardGaps: true,
  });
  const displacementRes = verifyElf(displacement.image, {
    layout: "standalone",
    ranges: displacement.ranges,
    cet: "required",
  });
  assert.equal(displacementRes.ok, false);
  assert.equal(displacementRes.code, "elf-cet");
  assert.match(displacementRes.message, /undeclared endbr64 landing pad/);
  assert.equal(displacementRes.offset, 0x1007);

  /* endbr64; mov esi, 0x1e0ff300 ends with f3 0f 1e, and the next range starts with fa,
   * so the four-byte pattern straddles the boundary between the two ranges. */
  const straddle = standalonePie({
    code: [...entryEndbr, 0xbe, 0x00, 0xf3, 0x0f, 0x1e, 0xfa, 0xc3],
    cetMask: 0x3,
    guardGaps: true,
  });
  const straddleRanges: AuthoredRange[] = [
    { range_id: "head", file_offset: 0x1000, capacity: 9, used_length: 9, allowed_edges: [0] },
    { range_id: "tail", file_offset: 0x1009, capacity: 119, used_length: 2, allowed_edges: [0] },
  ];
  const straddleRes = verifyElf(straddle.image, {
    layout: "standalone",
    ranges: straddleRanges,
    cet: "required",
  });
  assert.equal(straddleRes.ok, false);
  assert.equal(straddleRes.code, "elf-cet");
  assert.match(straddleRes.message, /undeclared endbr64 landing pad/);
  assert.equal(straddleRes.offset, 0x1006);
});

test("parseFuzzArgs refuses invalid --fuzz-file paths and classifyFault names segment-guard-oob", () => {
  const dir = fresh("zerolang-fuzz-arg-");
  const dummyElf = join(dir, "dummy.elf");
  writeFileSync(dummyElf, Buffer.from([0x7f, 0x45, 0x4c, 0x46]));
  const badPath = parseFuzzArgs(["fuzz", "--elf", dummyElf, "--fuzz-file", "../escape"]);
  assert.equal(badPath.status, 2);
  assert.equal(badPath.error, "usage");

  const cls = classifyFault({
    outcome: "fault",
    signal: 11,
    addr: "0x60003000",
    rip: "0x60002010",
    registers: {},
    regions: [
      { name: "text", base: "0x60002000", size: 4096, perms: "rx", fileOffset: 4096 },
      { name: "segment-guard", base: "0x60003000", size: 4096, perms: "none", fileOffset: null },
    ],
  });
  assert.equal(cls, "segment-guard-oob");
});

test("CET allowed edges are looked up in a set, and an edge list past the image is refused", () => {
  const codeBytes = 0x60000;
  const edges: number[] = [];
  for (let i = 0; i < 290000; i++) {
    edges.push(0);
  }
  for (let off = 0; off < codeBytes; off += 4) {
    edges.push(off);
  }
  const built = endbrPie(codeBytes, edges);
  assert.ok(edges.length < built.image.length);
  const started = Date.now();
  const result = verifyElf(built.image, {
    layout: "standalone",
    ranges: built.ranges,
    cet: "required",
    indirectTargets: [built.entryVa],
  });
  const elapsed = Date.now() - started;
  assert.equal(result.ok, true, result.message);
  assert.ok(elapsed < 5000, "verification of a duplicate-heavy edge list took " + String(elapsed) + " ms");

  // The same image with one edge more than the image has bytes says nothing new, and is
  // refused before any instruction is decoded.
  const overlong = edges.slice();
  for (let i = edges.length; i <= built.image.length; i++) {
    overlong.push(0);
  }
  const refused = verifyElf(endbrPie(codeBytes, overlong).image, {
    layout: "standalone",
    ranges: [{ ...(built.ranges[0] as AuthoredRange), allowed_edges: overlong }],
    cet: "required",
    indirectTargets: [built.entryVa],
  });
  assert.equal(refused.ok, false);
  assert.equal(refused.code, "elf-region");
  assert.match(refused.message, /more allowed edges than the image has bytes/);

  // A short, unduplicated list still names the landing pads, and one it omits is refused.
  const missing = edges.slice(290000);
  missing.splice(missing.indexOf(8), 1);
  const missingRes = verifyElf(endbrPie(codeBytes, missing).image, {
    layout: "standalone",
    ranges: [{ ...(built.ranges[0] as AuthoredRange), allowed_edges: missing }],
    cet: "required",
    indirectTargets: [built.entryVa],
  });
  assert.equal(missingRes.ok, false);
  assert.equal(missingRes.code, "elf-cet");
});
