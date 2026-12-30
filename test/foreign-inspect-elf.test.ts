/**
 * Toolchain-free unit and CLI tests for `src/foreign/inspect-elf.ts` and
 * `zero inspect-elf --elf <path>`.
 *
 * Covers:
 * - Honest four-tier classification (`container`, `symbols`, `syscalls`, `leaf_audit`) with
 *   `whole_image_verified: false` on both x86-64 and AArch64 ELF64 images.
 * - Per-symbol tiering: `verified-leaf` (with `verification_subject_digest`), `decoded-only`
 *   (e.g. disallowed `syscall` opcode), `undecodable` (invalid opcode bytes), and `skipped`
 *   (oversized symbol past `--max-leaf-bytes`).
 * - Hardening pass (with non-executable `PT_GNU_STACK`) vs honest hardening failure (missing
 *   `PT_GNU_STACK` still completes symbol/syscall/leaf inspection with exit 0 and
 *   `tiers.container === "hardening-failed"`).
 * - Stripped ELF (`tiers.symbols === "stripped"`, `leaf_audit === "not-run"`).
 * - `--symbol`, `--match`, `--no-leaf-audit`, `--max-symbols`, `--compact`, and fail-closed
 *   refusals (malformed file, `--target` mismatch, missing symbol, invalid/conflicting flags).
 */
import assert from "node:assert/strict";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import {
  INSPECT_ELF_SCHEMA,
  inspectForeignElf,
  type InspectElfReport,
  type InspectElfReportHardeningFailed,
} from "../src/foreign/inspect-elf.ts";
import { runCli } from "./harness.ts";

function w16(b: Uint8Array, off: number, v: number): void {
  b[off] = v & 0xff;
  b[off + 1] = (v >>> 8) & 0xff;
}

function w32(b: Uint8Array, off: number, v: number): void {
  b[off] = v & 0xff;
  b[off + 1] = (v >>> 8) & 0xff;
  b[off + 2] = (v >>> 16) & 0xff;
  b[off + 3] = (v >>> 24) & 0xff;
}

function w64(b: Uint8Array, off: number, v: number): void {
  w32(b, off, v >>> 0);
  w32(b, off + 4, Math.floor(v / 4294967296) >>> 0);
}

function buildSyntheticElf(opts: {
  machine: number;
  elfType?: number;
  withNxStack?: boolean;
  execStack?: boolean;
  execMemszExtra?: number;
  badEntry?: boolean;
  gnuProperty?: "valid" | "writable" | "malformed";
  stripped?: boolean;
  symbols: readonly { name: string; bytes: readonly number[] }[];
}): Uint8Array {
  const codeOff = 0x1000;
  const codeVa = 0x401000;
  const codeChunks: number[] = [];
  const symMeta: { name: string; vaddr: number; size: number }[] = [];
  const padByte = opts.machine === 183 ? 0x00 : 0x90;
  for (const s of opts.symbols) {
    while (codeChunks.length % 16 !== 0) codeChunks.push(padByte);
    symMeta.push({ name: s.name, vaddr: codeVa + codeChunks.length, size: s.bytes.length });
    for (const byte of s.bytes) codeChunks.push(byte);
  }
  const codeLen = Math.max(codeChunks.length, 16);

  const strtabBytes: number[] = [0];
  const nameOffsets: number[] = [];
  for (const s of symMeta) {
    nameOffsets.push(strtabBytes.length);
    for (let i = 0; i < s.name.length; i++) strtabBytes.push(s.name.charCodeAt(i));
    strtabBytes.push(0);
  }
  const symCount = 1 + symMeta.length;
  const symtabSize = symCount * 24;
  const strtabSize = strtabBytes.length;

  const symtabOff = 0x2000;
  const strtabOff = symtabOff + ((symtabSize + 15) & ~15);
  const shdrOff = strtabOff + ((strtabSize + 15) & ~15);
  const includeSections = opts.stripped !== true;
  const shnum = includeSections ? 4 : 0;
  const hasStackHeader = opts.withNxStack === true || opts.execStack === true;
  const hasGnuProperty = opts.gnuProperty !== undefined;
  const phnum = 1 + (hasStackHeader ? 1 : 0) + (hasGnuProperty ? 2 : 0);
  const totalSize = includeSections ? shdrOff + shnum * 64 : codeOff + codeLen;
  const buf = new Uint8Array(totalSize);

  // ELF64 header
  buf[0] = 0x7f;
  buf[1] = 0x45;
  buf[2] = 0x4c;
  buf[3] = 0x46;
  buf[4] = 2; // ELFCLASS64
  buf[5] = 1; // ELFDATA2LSB
  buf[6] = 1; // EV_CURRENT
  w16(buf, 16, opts.elfType ?? 2); // ET_EXEC default
  w16(buf, 18, opts.machine);
  w32(buf, 20, 1);
  w64(buf, 24, opts.badEntry === true ? 0x500000 : codeVa);
  w64(buf, 32, 64);
  w64(buf, 40, includeSections ? shdrOff : 0);
  w16(buf, 52, 64);
  w16(buf, 54, 56);
  w16(buf, 56, phnum);
  w16(buf, 58, 64);
  w16(buf, 60, shnum);
  w16(buf, 62, 0);

  // PT_LOAD (PF_R | PF_X, optionally with zero-filled executable tail p_memsz > p_filesz)
  const ph0 = 64;
  w32(buf, ph0 + 0, 1); // PT_LOAD
  w32(buf, ph0 + 4, 5); // PF_R | PF_X
  w64(buf, ph0 + 8, codeOff);
  w64(buf, ph0 + 16, codeVa);
  w64(buf, ph0 + 24, codeVa);
  w64(buf, ph0 + 32, codeLen);
  w64(buf, ph0 + 40, codeLen + (opts.execMemszExtra ?? 0));
  w64(buf, ph0 + 48, 0x1000);

  let nextPh = 64 + 56;
  if (hasStackHeader) {
    w32(buf, nextPh + 0, 0x6474e551); // PT_GNU_STACK
    w32(buf, nextPh + 4, opts.execStack === true ? 7 : 6); // PF_R | PF_W (| PF_X if execStack)
    w64(buf, nextPh + 48, 16);
    nextPh += 56;
  }

  if (hasGnuProperty) {
    const roVa = 0x400000;
    const propOff = 0x200;
    const propSize = 32;
    // Read-only PT_LOAD containing the note at offset 0x200
    w32(buf, nextPh + 0, 1); // PT_LOAD
    w32(buf, nextPh + 4, 4); // PF_R
    w64(buf, nextPh + 8, 0);
    w64(buf, nextPh + 16, roVa);
    w64(buf, nextPh + 24, roVa);
    w64(buf, nextPh + 32, 0x400);
    w64(buf, nextPh + 40, 0x400);
    w64(buf, nextPh + 48, 0x1000);
    nextPh += 56;

    // PT_GNU_PROPERTY header
    w32(buf, nextPh + 0, 0x6474e553); // PT_GNU_PROPERTY
    w32(buf, nextPh + 4, opts.gnuProperty === "writable" ? 6 : 4);
    w64(buf, nextPh + 8, propOff);
    w64(buf, nextPh + 16, roVa + propOff);
    w64(buf, nextPh + 24, roVa + propOff);
    w64(buf, nextPh + 32, propSize);
    w64(buf, nextPh + 40, propSize);
    w64(buf, nextPh + 48, 8);
    nextPh += 56;

    if (opts.gnuProperty === "valid" || opts.gnuProperty === "writable") {
      w32(buf, propOff + 0, 4); // namesz = 4 ("GNU\0")
      w32(buf, propOff + 4, 16); // descsz = 16
      w32(buf, propOff + 8, 5); // NT_GNU_PROPERTY_TYPE_0
      buf[propOff + 12] = 0x47;
      buf[propOff + 13] = 0x4e;
      buf[propOff + 14] = 0x55;
      buf[propOff + 15] = 0x00;
      w32(buf, propOff + 16, 0xc0000002); // GNU_PROPERTY_X86_FEATURE_1_AND
      w32(buf, propOff + 20, 4);
      w32(buf, propOff + 24, 3); // IBT | SHSTK
    }
  }

  for (let i = 0; i < codeChunks.length; i++) {
    buf[codeOff + i] = codeChunks[i] as number;
  }

  if (includeSections) {
    for (let i = 0; i < symMeta.length; i++) {
      const s = symMeta[i] as { name: string; vaddr: number; size: number };
      const off = symtabOff + (i + 1) * 24;
      w32(buf, off + 0, nameOffsets[i] as number);
      buf[off + 4] = (1 << 4) | 2; // STB_GLOBAL | STT_FUNC
      buf[off + 5] = 0;
      w16(buf, off + 6, 1); // .text
      w64(buf, off + 8, s.vaddr);
      w64(buf, off + 16, s.size);
    }

    for (let i = 0; i < strtabBytes.length; i++) {
      buf[strtabOff + i] = strtabBytes[i] as number;
    }

    // Section 1: .text
    const sh1 = shdrOff + 64;
    w32(buf, sh1 + 4, 1); // SHT_PROGBITS
    w64(buf, sh1 + 8, 6); // SHF_ALLOC | SHF_EXECINSTR
    w64(buf, sh1 + 16, codeVa);
    w64(buf, sh1 + 24, codeOff);
    w64(buf, sh1 + 32, codeLen);

    // Section 2: .symtab
    const sh2 = shdrOff + 128;
    w32(buf, sh2 + 4, 2); // SHT_SYMTAB
    w64(buf, sh2 + 24, symtabOff);
    w64(buf, sh2 + 32, symtabSize);
    w32(buf, sh2 + 40, 3); // sh_link = .strtab
    w32(buf, sh2 + 44, 1);
    w64(buf, sh2 + 56, 24);

    // Section 3: .strtab
    const sh3 = shdrOff + 192;
    w32(buf, sh3 + 4, 3); // SHT_STRTAB
    w64(buf, sh3 + 24, strtabOff);
    w64(buf, sh3 + 32, strtabSize);
  }

  return buf;
}

/** Valid x86-64 `sum_bytes(rdi, rsi)` leaf (25 bytes). */
const X64_SUM_LEAF: readonly number[] = [
  0x31, 0xc0, 0x48, 0x85, 0xf6, 0x74, 0x11, 0x31, 0xd2, 0x0f, 0xb6, 0x0c, 0x17,
  0x48, 0x01, 0xc8, 0x48, 0xff, 0xc2, 0x48, 0x39, 0xf2, 0x72, 0xf1, 0xc3,
];

/** x86-64 function issuing `mov eax, 1; syscall; ret` (decodes, refused by leaf profile). */
const X64_SYSCALL_FN: readonly number[] = [
  0xb8, 0x01, 0x00, 0x00, 0x00, 0x0f, 0x05, 0xc3,
];

/** x86-64 undecodable opcode byte (`0x06` = invalid in 64-bit mode). */
const X64_BAD_INSN: readonly number[] = [0x06, 0xc3];

/** Valid AArch64 leaf (`mov x0, #0; ret`). */
const ARM64_ZERO_LEAF: readonly number[] = [0x00, 0x00, 0x80, 0xd2, 0xc0, 0x03, 0x5f, 0xd6];

/** AArch64 function issuing `mov x8, #64; svc #0; ret`. */
const ARM64_SVC_FN: readonly number[] = [
  0x08, 0x08, 0x80, 0xd2, 0x01, 0x00, 0x00, 0xd4, 0xc0, 0x03, 0x5f, 0xd6,
];

/** AArch64 undecodable word (`0x00000000` = UDF #0). */
const ARM64_BAD_INSN: readonly number[] = [0x00, 0x00, 0x00, 0x00];

test("inspectForeignElf: x86-64 honest four-tier report classifies verified, decoded-only, and undecodable symbols", () => {
  const elf = buildSyntheticElf({
    machine: 62,
    withNxStack: true,
    symbols: [
      { name: "sum_bytes", bytes: X64_SUM_LEAF },
      { name: "do_write", bytes: X64_SYSCALL_FN },
      { name: "bad_op", bytes: X64_BAD_INSN },
    ],
  });

  const res = inspectForeignElf(elf);
  if (res.ok === false) assert.fail(res.message);

  assert.equal(res.schema, INSPECT_ELF_SCHEMA);
  assert.equal(res.whole_image_verified, false);
  assert.equal(res.target, "linux-x86_64");
  assert.equal(res.elf_type, "ET_EXEC");
  assert.equal(res.binary_class, "static-exec");
  assert.equal(res.tiers.container, "hardening-verified");
  assert.equal(res.tiers.symbols, "present");
  assert.equal(res.tiers.syscalls, "conditional");
  assert.equal(res.tiers.leaf_audit, "partial");

  assert.equal(res.container.hardening_ok, true);
  assert.equal(res.container.hardening.nx_stack, true);
  assert.equal(res.container.hardening.wx, true);

  assert.equal(res.symbols.func_count, 3);
  assert.equal(res.symbols.source_table, "symtab");
  assert.ok(res.symbols.symbol_coverage_bp > 0);

  assert.equal(res.syscalls.ok, true);
  assert.ok(res.syscalls.conditional_syscalls.includes("write"));

  assert.equal(res.leaf_audit.inspected_count, 3);
  assert.equal(res.leaf_audit.verified_leaf_count, 1);
  assert.equal(res.leaf_audit.decoded_only_count, 1);
  assert.equal(res.leaf_audit.undecodable_count, 1);

  const byName = new Map(res.leaf_audit.symbols.map((s) => [s.name, s]));
  const sum = byName.get("sum_bytes");
  assert.ok(sum !== undefined);
  assert.equal(sum.tier, "verified-leaf");
  assert.ok(sum.verification_subject_digest !== null && sum.verification_subject_digest.startsWith("sha256:"));

  const wr = byName.get("do_write");
  assert.ok(wr !== undefined);
  assert.equal(wr.tier, "decoded-only");
  assert.equal(wr.code, "opcode-not-allowed");
  assert.equal(wr.verification_subject_digest, null);

  const bad = byName.get("bad_op");
  assert.ok(bad !== undefined);
  assert.equal(bad.tier, "undecodable");
  assert.equal(bad.offset, 0);
  assert.equal(bad.verification_subject_digest, null);
});

test("inspectForeignElf: AArch64 missing PT_GNU_STACK reports hardening-failed while completing symbol/syscall/leaf tiers", () => {
  const elf = buildSyntheticElf({
    machine: 183,
    elfType: 3, // ET_DYN static-pie
    withNxStack: false,
    symbols: [
      { name: "zero_leaf", bytes: ARM64_ZERO_LEAF },
      { name: "svc_write", bytes: ARM64_SVC_FN },
      { name: "udf_bad", bytes: ARM64_BAD_INSN },
    ],
  });

  const res = inspectForeignElf(elf);
  if (res.ok === false) assert.fail(res.message);

  assert.equal(res.whole_image_verified, false);
  assert.equal(res.target, "linux-aarch64");
  assert.equal(res.binary_class, "static-pie");
  assert.equal(res.recommended_elf_mode, "static-pie");
  assert.equal(res.tiers.container, "hardening-failed");
  assert.equal(res.container.hardening_ok, false);
  assert.equal(res.container.hardening_code, "elf-stack");
  assert.equal(res.tiers.leaf_audit, "partial");
  assert.equal(res.leaf_audit.abi, "aapcs64");
  assert.equal(res.leaf_audit.verified_leaf_count, 1);
  assert.equal(res.leaf_audit.decoded_only_count, 1);
  assert.equal(res.leaf_audit.undecodable_count, 1);
  assert.ok(res.syscalls.conditional_syscalls.includes("write"));
});

test("inspectForeignElf: stripped ELF reports stripped symbols and not-run leaf audit", () => {
  const elf = buildSyntheticElf({
    machine: 62,
    withNxStack: true,
    stripped: true,
    symbols: [{ name: "sum_bytes", bytes: X64_SUM_LEAF }],
  });

  const res = inspectForeignElf(elf);
  if (res.ok === false) assert.fail(res.message);

  assert.equal(res.whole_image_verified, false);
  assert.equal(res.tiers.container, "hardening-verified");
  assert.equal(res.tiers.symbols, "stripped");
  assert.equal(res.symbols.source_table, "none");
  assert.equal(res.symbols.total_count, 0);
  assert.equal(res.tiers.leaf_audit, "not-run");
  assert.equal(res.leaf_audit.inspected_count, 0);
});

test("CLI: zero inspect-elf handles flags, filters, --no-leaf-audit, --compact, and fail-closed refusals", () => {
  const dir = mkdtempSync(join(tmpdir(), "zerolang-inspect-elf-"));
  try {
    const elfPath = join(dir, "sample.elf");
    const badPath = join(dir, "not-an-elf");
    writeFileSync(
      elfPath,
      buildSyntheticElf({
        machine: 62,
        withNxStack: true,
        symbols: [
          { name: "sum_bytes", bytes: X64_SUM_LEAF },
          { name: "do_write", bytes: X64_SYSCALL_FN },
        ],
      }),
    );
    writeFileSync(badPath, Buffer.from("not an elf image"));

    // 1. Default invocation
    const okRes = runCli(["inspect-elf", "--elf", elfPath]);
    assert.equal(okRes.status, 0, okRes.stderr + okRes.stdout);
    const report = JSON.parse(okRes.stdout) as InspectElfReport;
    assert.equal(report.ok, true);
    assert.equal(report.schema, INSPECT_ELF_SCHEMA);
    assert.equal(report.whole_image_verified, false);
    assert.equal(report.leaf_audit.verified_leaf_count, 1);
    assert.equal(report.leaf_audit.decoded_only_count, 1);

    // 2. Single symbol focus with --compact and exact verification_subject_digest parity with verify-leaf
    const symRes = runCli(["inspect-elf", "--elf", elfPath, "--symbol", "sum_bytes", "--compact"]);
    assert.equal(symRes.status, 0, symRes.stderr + symRes.stdout);
    assert.equal(symRes.stdout.trim().includes("\n"), false, "--compact must emit single-line JSON");
    const symReport = JSON.parse(symRes.stdout) as InspectElfReport;
    assert.equal(symReport.tiers.leaf_audit, "all-verified");
    assert.equal(symReport.leaf_audit.inspected_count, 1);

    const vlRes = runCli(["verify-leaf", "--elf", elfPath, "--symbol", "sum_bytes", "--abi", "sysv"]);
    assert.equal(vlRes.status, 0, vlRes.stderr + vlRes.stdout);
    const vlJson = JSON.parse(vlRes.stdout) as { elf_symbol?: { verification_subject_digest?: string } };
    assert.equal(
      symReport.leaf_audit.symbols[0]?.verification_subject_digest,
      vlJson.elf_symbol?.verification_subject_digest,
      "inspect-elf verification_subject_digest must match verify-leaf byte-for-byte",
    );

    // 3. --max-leaf-bytes skips oversized symbol honestly
    const smallCap = runCli(["inspect-elf", "--elf", elfPath, "--symbol", "sum_bytes", "--max-leaf-bytes", "8"]);
    assert.equal(smallCap.status, 0, smallCap.stderr + smallCap.stdout);
    const smallReport = JSON.parse(smallCap.stdout) as InspectElfReport;
    assert.equal(smallReport.leaf_audit.skipped_count, 1);
    assert.equal(smallReport.leaf_audit.symbols[0]?.code, "exceeds-max-leaf-bytes");

    // 4. --no-leaf-audit skips Tier 4
    const noLeaf = runCli(["inspect-elf", "--elf", elfPath, "--no-leaf-audit"]);
    assert.equal(noLeaf.status, 0, noLeaf.stderr + noLeaf.stdout);
    const noLeafReport = JSON.parse(noLeaf.stdout) as InspectElfReport;
    assert.equal(noLeafReport.tiers.leaf_audit, "not-run");
    assert.equal(noLeafReport.leaf_audit.inspected_count, 0);

    // 5. Negative: malformed file -> exit 1
    const badRes = runCli(["inspect-elf", "--elf", badPath]);
    assert.equal(badRes.status, 1);
    const badJson = JSON.parse(badRes.stdout) as { ok: boolean; code: string };
    assert.equal(badJson.ok, false);
    assert.equal(badJson.code, "elf-malformed");

    // 6. Negative: --target mismatch -> exit 1
    const wrongTarget = runCli(["inspect-elf", "--elf", elfPath, "--target", "linux-aarch64"]);
    assert.equal(wrongTarget.status, 1);
    const wrongJson = JSON.parse(wrongTarget.stdout) as { ok: boolean; code: string };
    assert.equal(wrongJson.ok, false);
    assert.equal(wrongJson.code, "elf-machine");

    // 7. Negative: missing --symbol -> exit 1
    const missingSym = runCli(["inspect-elf", "--elf", elfPath, "--symbol", "no_such_fn"]);
    assert.equal(missingSym.status, 1);
    const missingJson = JSON.parse(missingSym.stdout) as { ok: boolean; code: string };
    assert.equal(missingJson.ok, false);
    assert.equal(missingJson.code, "elf-symbol-not-found");

    // 8. Focused --help and usage errors -> exit 0 / exit 2
    const helpRes = runCli(["inspect-elf", "--help"]);
    assert.equal(helpRes.status, 0, helpRes.stderr);
    assert.ok(helpRes.stdout.includes("zero inspect-elf --elf"));
    assert.ok(helpRes.stdout.includes("--require-hardening"));
    const helpJsonRes = runCli(["inspect-elf", "--help", "--json"]);
    assert.equal(helpJsonRes.status, 0, helpJsonRes.stderr);
    const helpJson = JSON.parse(helpJsonRes.stdout) as { ok: boolean; flags: string[]; usage: string[] };
    assert.equal(helpJson.ok, true);
    assert.ok(helpJson.flags.includes("--require-hardening"));
    assert.equal(runCli(["inspect-elf"]).status, 2);
    assert.equal(runCli(["inspect-elf", "--elf", elfPath, "--symbol", "sum_bytes", "--match", "sum"]).status, 2);
    assert.equal(runCli(["inspect-elf", "--elf", elfPath, "--no-leaf-audit", "--symbol", "sum_bytes"]).status, 2);
    assert.equal(runCli(["inspect-elf", "--elf", elfPath, "--require-hardening=true"]).status, 2);
    assert.equal(runCli(["inspect-elf", "--elf", elfPath, "--bogus-flag"]).status, 2);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("inspectForeignElf: requireHardening enforces hardening and reports every failing check", () => {
  const hardened = buildSyntheticElf({
    machine: 62,
    withNxStack: true,
    symbols: [{ name: "sum_bytes", bytes: X64_SUM_LEAF }],
  });
  const missingStack = buildSyntheticElf({
    machine: 62,
    withNxStack: false,
    symbols: [{ name: "sum_bytes", bytes: X64_SUM_LEAF }],
  });
  const wxTailOnly = buildSyntheticElf({
    machine: 62,
    withNxStack: true,
    execMemszExtra: 0x100,
    symbols: [{ name: "sum_bytes", bytes: X64_SUM_LEAF }],
  });
  const execStackAndWxTail = buildSyntheticElf({
    machine: 62,
    execStack: true,
    execMemszExtra: 0x100,
    badEntry: true,
    symbols: [{ name: "sum_bytes", bytes: X64_SUM_LEAF }],
  });

  // Hardened binary succeeds with requireHardening
  const okHardened = inspectForeignElf(hardened, { requireHardening: true });
  if (okHardened.ok === false) assert.fail(okHardened.message);
  assert.equal(okHardened.code, "inspected");
  assert.equal(okHardened.tiers.container, "hardening-verified");
  assert.equal(okHardened.container.hardening_ok, true);
  assert.deepEqual(okHardened.container.hardening_failed_checks, []);

  // Missing PT_GNU_STACK only: default stays ok: true, requireHardening fails with only nx_stack
  const defaultMissing = inspectForeignElf(missingStack);
  if (defaultMissing.ok === false) assert.fail(defaultMissing.message);
  assert.equal(defaultMissing.tiers.container, "hardening-failed");
  assert.equal(defaultMissing.container.hardening_failed_checks.length, 1);
  assert.equal(defaultMissing.container.hardening_failed_checks[0]?.check, "nx_stack");
  assert.equal(defaultMissing.container.hardening_failed_checks[0]?.code, "elf-stack");

  const reqMissing = inspectForeignElf(missingStack, { requireHardening: true });
  assert.equal(reqMissing.ok, false);
  assert.equal(reqMissing.code, "hardening-failed");
  const reqMissingReport = reqMissing as InspectElfReportHardeningFailed;
  assert.equal(reqMissingReport.schema, INSPECT_ELF_SCHEMA);
  assert.equal(reqMissingReport.whole_image_verified, false);
  assert.equal(reqMissingReport.tiers.container, "hardening-failed");
  assert.equal(reqMissingReport.leaf_audit.verified_leaf_count, 1);
  assert.deepEqual(
    reqMissingReport.failed_checks.map((c) => c.check),
    ["nx_stack"],
  );
  assert.ok(reqMissingReport.message.includes("nx_stack"));
  assert.ok(reqMissingReport.message.includes("elf-stack"));

  // Executable zero-filled tail only: requireHardening fails with only wx
  const reqWx = inspectForeignElf(wxTailOnly, { requireHardening: true });
  assert.equal(reqWx.ok, false);
  assert.equal(reqWx.code, "hardening-failed");
  const reqWxReport = reqWx as InspectElfReportHardeningFailed;
  assert.deepEqual(
    reqWxReport.failed_checks.map((c) => c.check),
    ["wx"],
  );
  assert.equal(reqWxReport.failed_checks[0]?.code, "elf-wx");
  assert.ok(reqWxReport.message.includes("wx"));

  // Executable stack + W^X tail + bad entry: all three checks are reported instead of stopping at the first
  const reqMulti = inspectForeignElf(execStackAndWxTail, { requireHardening: true });
  assert.equal(reqMulti.ok, false);
  assert.equal(reqMulti.code, "hardening-failed");
  const reqMultiReport = reqMulti as InspectElfReportHardeningFailed;
  assert.deepEqual(
    reqMultiReport.failed_checks.map((c) => c.check),
    ["nx_stack", "wx", "entry_point"],
  );
  assert.deepEqual(
    reqMultiReport.container.hardening_failed_checks.map((c) => c.check),
    ["nx_stack", "wx", "entry_point"],
  );
  assert.ok(reqMultiReport.message.includes("nx_stack"));
  assert.ok(reqMultiReport.message.includes("wx"));
  assert.ok(reqMultiReport.message.includes("entry_point"));

  // Stack failure + invalid PT_GNU_PROPERTY (writable header): both nx_stack and cet_property are reported
  const missingStackWritableProp = buildSyntheticElf({
    machine: 62,
    withNxStack: false,
    gnuProperty: "writable",
    symbols: [{ name: "sum_bytes", bytes: X64_SUM_LEAF }],
  });
  const reqStackWritableProp = inspectForeignElf(missingStackWritableProp, { requireHardening: true });
  assert.equal(reqStackWritableProp.ok, false);
  assert.equal(reqStackWritableProp.code, "hardening-failed");
  const reqStackWritablePropReport = reqStackWritableProp as InspectElfReportHardeningFailed;
  assert.deepEqual(
    reqStackWritablePropReport.failed_checks.map((c) => c.check),
    ["nx_stack", "cet_property"],
  );
  assert.equal(reqStackWritablePropReport.failed_checks[1]?.code, "elf-cet");
  assert.ok(reqStackWritablePropReport.message.includes("nx_stack"));
  assert.ok(reqStackWritablePropReport.message.includes("cet_property"));

  // Stack failure + malformed PT_GNU_PROPERTY note: both nx_stack and cet_property are reported
  const execStackMalformedProp = buildSyntheticElf({
    machine: 62,
    execStack: true,
    gnuProperty: "malformed",
    symbols: [{ name: "sum_bytes", bytes: X64_SUM_LEAF }],
  });
  const reqStackMalformedProp = inspectForeignElf(execStackMalformedProp, { requireHardening: true });
  assert.equal(reqStackMalformedProp.ok, false);
  assert.equal(reqStackMalformedProp.code, "hardening-failed");
  const reqStackMalformedPropReport = reqStackMalformedProp as InspectElfReportHardeningFailed;
  assert.deepEqual(
    reqStackMalformedPropReport.failed_checks.map((c) => c.check),
    ["nx_stack", "cet_property"],
  );
  assert.ok(reqStackMalformedPropReport.message.includes("nx_stack"));
  assert.ok(reqStackMalformedPropReport.message.includes("cet_property"));

  // Stack failure + valid PT_GNU_PROPERTY note: only nx_stack is reported
  const missingStackValidProp = buildSyntheticElf({
    machine: 62,
    withNxStack: false,
    gnuProperty: "valid",
    symbols: [{ name: "sum_bytes", bytes: X64_SUM_LEAF }],
  });
  const reqStackValidProp = inspectForeignElf(missingStackValidProp, { requireHardening: true });
  assert.equal(reqStackValidProp.ok, false);
  assert.equal(reqStackValidProp.code, "hardening-failed");
  const reqStackValidPropReport = reqStackValidProp as InspectElfReportHardeningFailed;
  assert.deepEqual(
    reqStackValidPropReport.failed_checks.map((c) => c.check),
    ["nx_stack"],
  );

  // Valid NX stack + malformed PT_GNU_PROPERTY note: only cet_property is reported
  const nxStackMalformedProp = buildSyntheticElf({
    machine: 62,
    withNxStack: true,
    gnuProperty: "malformed",
    symbols: [{ name: "sum_bytes", bytes: X64_SUM_LEAF }],
  });
  const reqMalformedPropOnly = inspectForeignElf(nxStackMalformedProp, { requireHardening: true });
  assert.equal(reqMalformedPropOnly.ok, false);
  assert.equal(reqMalformedPropOnly.code, "hardening-failed");
  const reqMalformedPropOnlyReport = reqMalformedPropOnly as InspectElfReportHardeningFailed;
  assert.deepEqual(
    reqMalformedPropOnlyReport.failed_checks.map((c) => c.check),
    ["cet_property"],
  );
  assert.equal(reqMalformedPropOnlyReport.failed_checks[0]?.code, "elf-cet");

  // Valid NX stack + valid PT_GNU_PROPERTY note: passes with requireHardening
  const nxStackValidProp = buildSyntheticElf({
    machine: 62,
    withNxStack: true,
    gnuProperty: "valid",
    symbols: [{ name: "sum_bytes", bytes: X64_SUM_LEAF }],
  });
  const okValidProp = inspectForeignElf(nxStackValidProp, { requireHardening: true });
  if (okValidProp.ok === false) assert.fail(okValidProp.message);
  assert.equal(okValidProp.tiers.container, "hardening-verified");
  assert.deepEqual(okValidProp.container.hardening_failed_checks, []);
});

test("CLI: zero inspect-elf --require-hardening gates hardened vs non-hardened fixtures without changing default behavior", () => {
  const dir = mkdtempSync(join(tmpdir(), "zerolang-inspect-hardening-"));
  try {
    const hardenedPath = join(dir, "hardened.elf");
    const unhardenedPath = join(dir, "unhardened.elf");
    writeFileSync(
      hardenedPath,
      buildSyntheticElf({
        machine: 62,
        withNxStack: true,
        symbols: [{ name: "sum_bytes", bytes: X64_SUM_LEAF }],
      }),
    );
    writeFileSync(
      unhardenedPath,
      buildSyntheticElf({
        machine: 62,
        withNxStack: false,
        execMemszExtra: 0x100,
        symbols: [{ name: "sum_bytes", bytes: X64_SUM_LEAF }],
      }),
    );

    // Default behavior on non-hardened ELF stays exit 0 with ok: true
    const defaultUnhardened = runCli(["inspect-elf", "--elf", unhardenedPath]);
    assert.equal(defaultUnhardened.status, 0, defaultUnhardened.stderr + defaultUnhardened.stdout);
    const defaultReport = JSON.parse(defaultUnhardened.stdout) as InspectElfReport;
    assert.equal(defaultReport.ok, true);
    assert.equal(defaultReport.code, "inspected");
    assert.equal(defaultReport.tiers.container, "hardening-failed");
    assert.deepEqual(
      defaultReport.container.hardening_failed_checks.map((c) => c.check),
      ["nx_stack", "wx"],
    );

    // Hardened fixture with --require-hardening passes with exit 0 (default and --json)
    for (const extra of [[], ["--json"], ["--no-leaf-audit"]]) {
      const okRes = runCli(["inspect-elf", "--elf", hardenedPath, "--require-hardening", ...extra]);
      assert.equal(okRes.status, 0, okRes.stderr + okRes.stdout);
      assert.equal(okRes.stderr, "");
      const okReport = JSON.parse(okRes.stdout) as InspectElfReport;
      assert.equal(okReport.ok, true);
      assert.equal(okReport.code, "inspected");
      assert.equal(okReport.tiers.container, "hardening-verified");
      assert.deepEqual(okReport.container.hardening_failed_checks, []);
    }

    // Non-hardened fixture with --require-hardening exits 1 and lists failing checks (default, --json, --compact)
    for (const extra of [[], ["--json"], ["--compact"], ["--compact", "--json"], ["--no-leaf-audit"]]) {
      const failRes = runCli(["inspect-elf", "--elf", unhardenedPath, "--require-hardening", ...extra]);
      assert.equal(failRes.status, 1, failRes.stderr + failRes.stdout);
      assert.equal(failRes.stderr, "");
      if (extra.includes("--compact")) {
        assert.equal(failRes.stdout.trim().includes("\n"), false);
      }
      const failReport = JSON.parse(failRes.stdout) as InspectElfReportHardeningFailed;
      assert.equal(failReport.ok, false);
      assert.equal(failReport.code, "hardening-failed");
      assert.equal(failReport.schema, INSPECT_ELF_SCHEMA);
      assert.equal(failReport.whole_image_verified, false);
      assert.equal(failReport.tiers.container, "hardening-failed");
      assert.ok(failReport.message.includes("nx_stack"));
      assert.ok(failReport.message.includes("wx"));
      assert.deepEqual(
        failReport.failed_checks.map((c) => c.check),
        ["nx_stack", "wx"],
      );
      assert.deepEqual(
        failReport.container.hardening_failed_checks.map((c) => c.check),
        ["nx_stack", "wx"],
      );
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
