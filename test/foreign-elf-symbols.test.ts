/**
 * Toolchain-free unit and CLI tests for `src/foreign/subject.ts`,
 * `src/foreign/elf-symbols.ts`, `zero symbols`, and `--elf --symbol` across
 * `verify-leaf`, `infer-contract`, and `--experimental=prove prove`.
 *
 * Uses hand-authored ELF64 binaries and machine-code bytes with zero external compiler
 * dependencies so the default suite enforces every parser cap, relocation check,
 * mapping invariant, and refusal code.
 */
import assert from "node:assert/strict";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import {
  intervalUnionBytes,
  parseForeignElf,
  resolveElfExecutableRange,
  resolveElfSymbol,
} from "../src/foreign/elf-symbols.ts";
import { buildForeignSymbolSubject } from "../src/foreign/subject.ts";
import { runCli } from "./harness.ts";

/** Hand-authored x86-64 `zerolang-leaf-v1` byte-sum leaf (25 bytes). */
const SUM_LEAF_X64: number[] = [
  0x31, 0xc0, 0x48, 0x85, 0xf6, 0x74, 0x11, 0x31, 0xd2, 0x0f, 0xb6, 0x0c, 0x17,
  0x48, 0x01, 0xc8, 0x48, 0xff, 0xc2, 0x48, 0x39, 0xf2, 0x72, 0xf1, 0xc3,
];

/**
 * Hand-authored x86-64 RIP-relative read from `.rodata` at VA `0x2000` when code sits at
 * VA `0x1000`: `mov eax, dword ptr [rip + 0xffa]` (6 bytes, next RIP = `0x1006`, target =
 * `0x2000`) followed by `ret` (1 byte).
 */
const RIP_RODATA_READ_X64: number[] = [0x8b, 0x05, 0xfa, 0x0f, 0x00, 0x00, 0xc3];

/** Hand-authored AArch64 pure leaf: `mov x0, #42`, `ret` (8 bytes). */
const RET42_ARM64: number[] = [0x40, 0x05, 0x80, 0xd2, 0xc0, 0x03, 0x5f, 0xd6];

type TestSymSpec = {
  name: string;
  vaddr: number;
  size: number;
  shndx?: number;
  type?: number; // default STT_FUNC (2)
  bind?: number; // default STB_GLOBAL (1)
};

type TestRelaSpec = {
  offset: number;
  rType: number;
};

type SyntheticElfOpts = {
  elfType?: number; // 2 = ET_EXEC, 3 = ET_DYN
  machine?: number; // 62 = x86_64, 183 = aarch64
  codeBytes?: readonly number[];
  codeVa?: number;
  rodataBytes?: readonly number[];
  rodataVa?: number;
  symbols?: readonly TestSymSpec[];
  omitSymtab?: boolean;
  dynamicRelas?: readonly TestRelaSpec[];
  dynamicRelrWords?: readonly [number, number][]; // [lo, hi] u32 pairs
  extraDynamicTags?: readonly [number, number][]; // [tagLo, val]
  includeRelaSection?: boolean;
  conflictingRelaSection?: boolean;
  omitAllSections?: boolean;
  overlappingLoads?: boolean;
  wxLoad?: boolean;
  omitRoSegments?: boolean;
};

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

/** Builds a clean, page-aligned synthetic ELF64 binary for deterministic parser testing. */
function buildSyntheticElf(opts: SyntheticElfOpts): Uint8Array {
  const elfType = opts.elfType ?? 3;
  const machine = opts.machine ?? 62;
  const code = opts.codeBytes ?? SUM_LEAF_X64;
  const codeVa = opts.codeVa ?? 0x1000;
  const rodata = opts.rodataBytes ?? [0x2a, 0x00, 0x00, 0x00, 0x11, 0x22, 0x33, 0x44];
  const rodataVa = opts.rodataVa ?? 0x2000;
  const rwVa = 0x3000;

  // Layout:
  // 0x0000: ELF header + program headers
  // 0x1000: RX code segment (vaddr = codeVa)
  // 0x2000: R rodata segment (vaddr = rodataVa)
  // 0x3000: RW data + PT_DYNAMIC + dynamic relocation tables (vaddr = rwVa)
  // 0x4000: non-alloc .strtab, .symtab, section headers
  const hasDyn =
    (opts.dynamicRelas !== undefined && opts.dynamicRelas.length > 0) ||
    (opts.dynamicRelrWords !== undefined && opts.dynamicRelrWords.length > 0) ||
    (opts.extraDynamicTags !== undefined && opts.extraDynamicTags.length > 0);

  // Build strtab + symtab bytes
  const syms = opts.symbols ?? [{ name: "leaf_sum", vaddr: codeVa, size: code.length }];
  const strChunks: number[] = [0];
  const symNameOffsets: number[] = [];
  for (const s of syms) {
    symNameOffsets.push(strChunks.length);
    const enc = Buffer.from(s.name, "utf8");
    for (let i = 0; i < enc.length; i++) strChunks.push(enc[i]!);
    strChunks.push(0);
  }
  const symEntries = new Uint8Array((syms.length + 1) * 24);
  for (let i = 0; i < syms.length; i++) {
    const s = syms[i]!;
    const pos = (i + 1) * 24;
    w32(symEntries, pos, symNameOffsets[i]!);
    const stType = s.type ?? 2;
    const stBind = s.bind ?? 1;
    symEntries[pos + 4] = ((stBind & 0x0f) << 4) | (stType & 0x0f);
    symEntries[pos + 5] = 0;
    w16(symEntries, pos + 6, s.shndx ?? 1);
    w64(symEntries, pos + 8, s.vaddr);
    w64(symEntries, pos + 16, s.size);
  }

  // Dynamic relocation tables inside RW page (0x3000..0x3fff)
  const relaOff = 0x3100;
  const relas = opts.dynamicRelas ?? [];
  const relaSize = relas.length * 24;
  const relrOff = 0x3400;
  const relrWords = opts.dynamicRelrWords ?? [];
  const relrSize = relrWords.length * 8;
  const dynOff = 0x3000;
  const dynEntries: [number, number][] = [];
  if (relaSize > 0) {
    dynEntries.push([7, rwVa + (relaOff - 0x3000)]); // DT_RELA
    dynEntries.push([8, relaSize]); // DT_RELASZ
    dynEntries.push([9, 24]); // DT_RELAENT
  }
  if (relrSize > 0) {
    dynEntries.push([36, rwVa + (relrOff - 0x3000)]); // DT_RELR
    dynEntries.push([35, relrSize]); // DT_RELRSZ
    dynEntries.push([37, 8]); // DT_RELRENT
  }
  if (opts.extraDynamicTags !== undefined) {
    for (const pair of opts.extraDynamicTags) dynEntries.push(pair);
  }
  dynEntries.push([0, 0]); // DT_NULL
  const dynSize = dynEntries.length * 16;

  // Sections after 0x4000
  const strtabOff = 0x4000;
  const symtabOff = Math.ceil((strtabOff + strChunks.length) / 8) * 8;
  const shoff = opts.omitAllSections ? 0 : Math.ceil((symtabOff + symEntries.length) / 8) * 8;

  // Sections:
  // 0: SHT_NULL
  // 1: .text (PROGBITS, ALLOC|EXEC)
  // 2: .strtab (SHT_STRTAB) [unless omitSymtab]
  // 3: .symtab (SHT_SYMTAB, link=2) [unless omitSymtab]
  // optional .rela.dyn (SHT_RELA, SHF_ALLOC)
  const shList: { type: number; flags: number; addr: number; off: number; size: number; link: number; entsize: number }[] = [];
  if (!opts.omitAllSections) {
    shList.push({ type: 0, flags: 0, addr: 0, off: 0, size: 0, link: 0, entsize: 0 });
    shList.push({ type: 1, flags: 6, addr: codeVa, off: 0x1000, size: code.length, link: 0, entsize: 0 });
    if (!opts.omitSymtab) {
      shList.push({ type: 3, flags: 0, addr: 0, off: strtabOff, size: strChunks.length, link: 0, entsize: 0 });
      shList.push({ type: 2, flags: 0, addr: 0, off: symtabOff, size: symEntries.length, link: 2, entsize: 24 });
    }
    if (opts.includeRelaSection && relaSize > 0) {
      shList.push({
        type: 4,
        flags: 2, // SHF_ALLOC
        addr: opts.conflictingRelaSection ? rwVa + 0x200 : rwVa + (relaOff - 0x3000),
        off: relaOff,
        size: relaSize,
        link: 0,
        entsize: 24,
      });
    }
  }

  const totalSize = opts.omitAllSections ? 0x4000 : shoff + shList.length * 64;
  const out = new Uint8Array(totalSize);

  // Program headers
  const phdrs: { type: number; flags: number; off: number; va: number; filesz: number; memsz: number }[] = [];
  if (!opts.omitRoSegments) {
    phdrs.push({ type: 1, flags: 4, off: 0, va: 0, filesz: 0x200, memsz: 0x200 });
  }
  phdrs.push({ type: 1, flags: opts.wxLoad ? 7 : 5, off: 0x1000, va: codeVa, filesz: code.length, memsz: code.length });
  if (!opts.omitRoSegments) {
    phdrs.push({
      type: 1,
      flags: 4,
      off: 0x2000,
      va: opts.overlappingLoads ? codeVa : rodataVa,
      filesz: rodata.length,
      memsz: rodata.length,
    });
  }
  phdrs.push({ type: 1, flags: 6, off: 0x3000, va: rwVa, filesz: 0x600, memsz: 0x600 });
  if (hasDyn) {
    phdrs.push({ type: 2, flags: 6, off: dynOff, va: rwVa, filesz: dynSize, memsz: dynSize });
  }

  // ELF header
  out[0] = 0x7f;
  out[1] = 0x45;
  out[2] = 0x4c;
  out[3] = 0x46;
  out[4] = 2;
  out[5] = 1;
  out[6] = 1;
  w16(out, 16, elfType);
  w16(out, 18, machine);
  w32(out, 20, 1);
  w64(out, 24, codeVa);
  w64(out, 32, 64);
  w64(out, 40, shoff);
  w16(out, 52, 64);
  w16(out, 54, 56);
  w16(out, 56, phdrs.length);
  w16(out, 58, 64);
  w16(out, 60, shList.length);

  for (let i = 0; i < phdrs.length; i++) {
    const p = phdrs[i]!;
    const at = 64 + i * 56;
    w32(out, at, p.type);
    w32(out, at + 4, p.flags);
    w64(out, at + 8, p.off);
    w64(out, at + 16, p.va);
    w64(out, at + 24, p.va);
    w64(out, at + 32, p.filesz);
    w64(out, at + 40, p.memsz);
    w64(out, at + 48, 0x1000);
  }

  for (let i = 0; i < code.length; i++) out[0x1000 + i] = code[i]!;
  for (let i = 0; i < rodata.length; i++) out[0x2000 + i] = rodata[i]!;

  if (hasDyn) {
    for (let i = 0; i < dynEntries.length; i++) {
      const [tag, val] = dynEntries[i]!;
      w64(out, dynOff + i * 16, tag);
      w64(out, dynOff + i * 16 + 8, val);
    }
    for (let i = 0; i < relas.length; i++) {
      const r = relas[i]!;
      w64(out, relaOff + i * 24, r.offset);
      w32(out, relaOff + i * 24 + 8, r.rType);
      w32(out, relaOff + i * 24 + 12, 0);
      w64(out, relaOff + i * 24 + 16, 0);
    }
    for (let i = 0; i < relrWords.length; i++) {
      const [lo, hi] = relrWords[i]!;
      w32(out, relrOff + i * 8, lo);
      w32(out, relrOff + i * 8 + 4, hi);
    }
  }

  if (!opts.omitAllSections) {
    if (!opts.omitSymtab) {
      for (let i = 0; i < strChunks.length; i++) out[strtabOff + i] = strChunks[i]!;
      out.set(symEntries, symtabOff);
    }
    for (let i = 0; i < shList.length; i++) {
      const s = shList[i]!;
      const at = shoff + i * 64;
      w32(out, at + 4, s.type);
      w64(out, at + 8, s.flags);
      w64(out, at + 16, s.addr);
      w64(out, at + 24, s.off);
      w64(out, at + 32, s.size);
      w32(out, at + 40, s.link);
      w64(out, at + 56, s.entsize);
    }
  }

  return out;
}

function withTempDir(fn: (dir: string) => void): void {
  const dir = mkdtempSync(join(tmpdir(), "zerolang-foreign-elf-"));
  try {
    fn(dir);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

test("intervalUnionBytes computes exact non-overlapping union length", () => {
  assert.equal(intervalUnionBytes([]), 0);
  assert.equal(
    intervalUnionBytes([
      { lo: 100, hi: 150 },
      { lo: 120, hi: 180 },
      { lo: 200, hi: 220 },
      { lo: 100, hi: 150 },
    ]),
    100,
  );
});

test("buildForeignSymbolSubject digest binds every verification assumption", () => {
  const base = {
    elf_sha256: "sha256:aaa",
    target: "linux-x86_64" as const,
    elf_type: "ET_DYN" as const,
    selected_ranges: [{ symbol: "f", vaddr: 0x1000, file_offset: 0x1000, size: 25 }],
    profile_id: "zerolang-leaf-v1",
    abi_id: "zerolang-leaf-v1",
    signature_id: null,
    caller_stack_bytes: 0,
    contract_sha256: null,
    ro_regions: [],
    reloc_audit_digest: "sha256:bbb",
    verified_callees: [],
  };
  const s1 = buildForeignSymbolSubject(base);
  const s2 = buildForeignSymbolSubject({ ...base, caller_stack_bytes: 64 });
  const s3 = buildForeignSymbolSubject({ ...base, signature_id: "buf-len-to-u64" });
  const s4 = buildForeignSymbolSubject({ ...base, contract_sha256: "sha256:ccc" });
  const s5 = buildForeignSymbolSubject({ ...base, spec_sha256: "sha256:ddd" });

  assert.notEqual(s1.verification_subject_digest, s2.verification_subject_digest);
  assert.notEqual(s1.verification_subject_digest, s3.verification_subject_digest);
  assert.notEqual(s1.verification_subject_digest, s4.verification_subject_digest);
  assert.notEqual(s1.verification_subject_digest, s5.verification_subject_digest);
});

test("zero symbols, verify-leaf, infer-contract, and prove work via --elf --symbol on x86-64 and arm64", () => {
  withTempDir((dir) => {
    // x86-64 static PIE with a harmless relocation in RW .got (0x3500)
    const x64Elf = buildSyntheticElf({
      elfType: 3,
      machine: 62,
      codeBytes: SUM_LEAF_X64,
      symbols: [
        { name: "_ZN4demo8fnv_like17h1234E", vaddr: 0x1000, size: SUM_LEAF_X64.length },
        // Identical-range alias must deduplicate cleanly
        { name: "_ZN4demo8fnv_like17h1234E", vaddr: 0x1000, size: SUM_LEAF_X64.length },
      ],
      dynamicRelas: [{ offset: 0x3500, rType: 8 }], // R_X86_64_RELATIVE in RW
      includeRelaSection: true,
    });
    const x64Path = join(dir, "x64.elf");
    writeFileSync(x64Path, x64Elf);

    const symsRes = runCli(["symbols", "--elf", x64Path, "--match", "fnv_like"]);
    assert.equal(symsRes.status, 0, symsRes.stderr + symsRes.stdout);
    const symsJson = JSON.parse(symsRes.stdout) as {
      ok: boolean;
      target: string;
      reloc_count: number;
      symbol_union_bytes: number;
      symbols: { name: string; vaddr: string; size: number }[];
    };
    assert.equal(symsJson.ok, true);
    assert.equal(symsJson.target, "linux-x86_64");
    assert.equal(symsJson.reloc_count, 1);
    assert.equal(symsJson.symbol_union_bytes, SUM_LEAF_X64.length);
    assert.equal(symsJson.symbols[0]?.name, "_ZN4demo8fnv_like17h1234E");

    const verRes = runCli(["verify-leaf", "--elf", x64Path, "--symbol", "_ZN4demo8fnv_like17h1234E"]);
    assert.equal(verRes.status, 0, verRes.stderr + verRes.stdout);
    const verJson = JSON.parse(verRes.stdout) as {
      ok: boolean;
      code: string;
      elf_symbol: {
        symbol: string;
        target: string;
        checked_reloc_count: number;
        verification_subject_digest: string;
      };
    };
    assert.equal(verJson.ok, true);
    assert.equal(verJson.code, "verified");
    assert.equal(verJson.elf_symbol.symbol, "_ZN4demo8fnv_like17h1234E");
    assert.equal(verJson.elf_symbol.target, "linux-x86_64");
    assert.equal(verJson.elf_symbol.checked_reloc_count, 1);
    assert.match(verJson.elf_symbol.verification_subject_digest, /^sha256:[0-9a-f]{64}$/);

    const infRes = runCli(["infer-contract", "--elf", x64Path, "--symbol", "_ZN4demo8fnv_like17h1234E"]);
    assert.equal(infRes.status, 0, infRes.stderr + infRes.stdout);
    const infJson = JSON.parse(infRes.stdout) as { ok: boolean; elf_symbol: { symbol: string } };
    assert.equal(infJson.ok, true);
    assert.equal(infJson.elf_symbol.symbol, "_ZN4demo8fnv_like17h1234E");

    // AArch64 ELF auto-detects linux-aarch64 and verifies + emits SMT VCs via prove --elf --symbol
    const armElf = buildSyntheticElf({
      elfType: 3,
      machine: 183,
      codeBytes: RET42_ARM64,
      symbols: [{ name: "ret42", vaddr: 0x1000, size: RET42_ARM64.length }],
    });
    const armPath = join(dir, "arm64.elf");
    writeFileSync(armPath, armElf);

    const armVer = runCli(["verify-leaf", "--elf", armPath, "--symbol", "ret42"]);
    assert.equal(armVer.status, 0, armVer.stderr + armVer.stdout);
    const armVerJson = JSON.parse(armVer.stdout) as {
      ok: boolean;
      leaf: { profile: string };
      elf_symbol: { target: string };
    };
    assert.equal(armVerJson.ok, true);
    assert.equal(armVerJson.leaf.profile, "zerolang-leaf-arm64-v1");
    assert.equal(armVerJson.elf_symbol.target, "linux-aarch64");

    const specPath = join(dir, "ret42.spec.json");
    writeFileSync(
      specPath,
      JSON.stringify({
        schema: "zerolang-spec-v1",
        params: [],
        returns: [{ name: "r", sort: "u64" }],
        requires: [],
        ensures: [{ op: "eq", a: { op: "result", name: "r" }, b: { op: "lit", sort: "u64", v: 42 } }],
      }),
      "utf8",
    );
    const proveRes = runCli([
      "--experimental=prove",
      "prove",
      "--elf",
      armPath,
      "--symbol",
      "ret42",
      "--spec",
      specPath,
      "--solver",
      "none",
    ]);
    assert.equal(proveRes.status, 1, proveRes.stderr + proveRes.stdout);
    const proveJson = JSON.parse(proveRes.stdout) as {
      ok: boolean;
      verdict: string;
      code: string;
      target: string;
      subject: { image_sha256: string; slice_offset: number; slice_length: number };
      elf_symbol: { symbol: string; vaddr: number; file_offset: number; verification_subject_digest: string };
    };
    assert.equal(proveJson.ok, false);
    assert.equal(proveJson.verdict, "UNPROVED");
    assert.equal(proveJson.code, "prove-no-solver");
    assert.equal(proveJson.target, "linux-aarch64");
    assert.equal(proveJson.elf_symbol.symbol, "ret42");
    assert.match(proveJson.elf_symbol.verification_subject_digest, /^sha256:[0-9a-f]{64}$/);
    // Regression: proof subject.slice_offset MUST be the ELF file offset (not vaddr), matching the hashed ELF bytes!
    assert.equal(proveJson.subject.slice_offset, proveJson.elf_symbol.file_offset);
    assert.equal(proveJson.subject.slice_length, RET42_ARM64.length);
    assert.deepEqual(
      Array.from(armElf.subarray(proveJson.subject.slice_offset, proveJson.subject.slice_offset + proveJson.subject.slice_length)),
      RET42_ARM64,
    );

    // Explicit vaddr !== file_offset regression (ET_EXEC with codeVa = 0x401000, fileOffset = 0x1000)
    const highVaElf = buildSyntheticElf({
      elfType: 2,
      machine: 183,
      codeVa: 0x401000,
      codeBytes: RET42_ARM64,
      symbols: [{ name: "ret42_hi", vaddr: 0x401000, size: RET42_ARM64.length }],
    });
    const highVaPath = join(dir, "arm64-highva.elf");
    writeFileSync(highVaPath, highVaElf);
    const highVaProve = runCli([
      "--experimental=prove",
      "prove",
      "--elf",
      highVaPath,
      "--symbol",
      "ret42_hi",
      "--spec",
      specPath,
      "--solver",
      "none",
    ]);
    assert.equal(highVaProve.status, 1, highVaProve.stderr + highVaProve.stdout);
    const highVaJson = JSON.parse(highVaProve.stdout) as {
      ok: boolean;
      verdict: string;
      code: string;
      subject: { slice_offset: number; slice_length: number };
      elf_symbol: { vaddr: number; file_offset: number };
    };
    assert.equal(highVaJson.ok, false);
    assert.equal(highVaJson.verdict, "UNPROVED");
    assert.equal(highVaJson.code, "prove-no-solver");
    assert.equal(highVaJson.elf_symbol.vaddr, 0x401000);
    assert.notEqual(highVaJson.elf_symbol.vaddr, highVaJson.elf_symbol.file_offset);
    assert.equal(highVaJson.subject.slice_offset, highVaJson.elf_symbol.file_offset);
    assert.deepEqual(
      Array.from(
        highVaElf.subarray(
          highVaJson.subject.slice_offset,
          highVaJson.subject.slice_offset + highVaJson.subject.slice_length,
        ),
      ),
      RET42_ARM64,
    );
  });
});

test("verify-leaf --elf --symbol verifies RIP-relative reads from relocation-free RODATA", () => {
  withTempDir((dir) => {
    const elf = buildSyntheticElf({
      codeBytes: RIP_RODATA_READ_X64,
      symbols: [{ name: "read_const", vaddr: 0x1000, size: RIP_RODATA_READ_X64.length }],
    });
    const path = join(dir, "rodata.elf");
    writeFileSync(path, elf);

    const res = runCli(["verify-leaf", "--elf", path, "--symbol", "read_const"]);
    assert.equal(res.status, 0, res.stderr + res.stdout);
    const json = JSON.parse(res.stdout) as { ok: boolean; elf_symbol: { ro_region_count: number } };
    assert.equal(json.ok, true);
    assert.equal(json.elf_symbol.ro_region_count >= 1, true);
  });
});

test("relocation audit refuses relocations in code or RODATA, sectionless dynamic relocs, RELR hits, conflicts, and unknown types", () => {
  // 1. Relocation intersecting code slice (without section header, via PT_DYNAMIC only)
  const relocInCode = buildSyntheticElf({
    dynamicRelas: [{ offset: 0x1004, rType: 8 }],
    includeRelaSection: false,
  });
  const p1 = parseForeignElf(relocInCode);
  assert.equal(p1.ok, true);
  if (p1.ok) {
    const r1 = resolveElfSymbol(relocInCode, p1.elf, "leaf_sum");
    assert.equal(r1.ok, false);
    if (!r1.ok) assert.equal(r1.code, "elf-reloc-in-slice");
  }

  // 2. Relocation intersecting RODATA segment
  const relocInRo = buildSyntheticElf({
    dynamicRelas: [{ offset: 0x2000, rType: 8 }],
  });
  const p2 = parseForeignElf(relocInRo);
  assert.equal(p2.ok, true);
  if (p2.ok) {
    const r2 = resolveElfSymbol(relocInRo, p2.elf, "leaf_sum");
    assert.equal(r2.ok, false);
    if (!r2.ok) assert.equal(r2.code, "elf-reloc-in-slice");
  }

  // 3. RELR bitmap entry hitting 0x2008 (base 0x2000, bitmap bit 1 -> 0x2008)
  const relrHit = buildSyntheticElf({
    rodataBytes: new Array(32).fill(0),
    dynamicRelrWords: [
      [0x2000, 0], // base address 0x2000 (even) -> relocates [0x2000, 0x2008)
      [0x00000003, 0], // odd bitmap: bit 1 set -> relocates [0x2008, 0x2010)
    ],
  });
  const p3 = parseForeignElf(relrHit);
  assert.equal(p3.ok, true);
  if (p3.ok) {
    assert.equal(p3.elf.relocCount, 2);
    const r3 = resolveElfSymbol(relrHit, p3.elf, "leaf_sum");
    assert.equal(r3.ok, false);
    if (!r3.ok) assert.equal(r3.code, "elf-reloc-in-slice");
  }

  // 4. Sectionless PT_DYNAMIC with unsupported relocation type -> elf-reloc-unsupported
  const sectionlessUnsupported = buildSyntheticElf({
    omitAllSections: true,
    dynamicRelas: [{ offset: 0x3500, rType: 999 }],
  });
  const p4 = parseForeignElf(sectionlessUnsupported);
  assert.equal(p4.ok, false);
  if (!p4.ok) assert.equal(p4.code, "elf-reloc-unsupported");

  // 5. Unsupported Android dynamic relocation tag -> elf-reloc-unsupported
  const androidTag = buildSyntheticElf({
    extraDynamicTags: [[0x60000011, 0x3100]],
  });
  const p5 = parseForeignElf(androidTag);
  assert.equal(p5.ok, false);
  if (!p5.ok) assert.equal(p5.code, "elf-reloc-unsupported");

  // 6. Conflicting PT_DYNAMIC vs. SHF_ALLOC .rela.dyn -> elf-reloc-conflict
  const conflict = buildSyntheticElf({
    dynamicRelas: [{ offset: 0x3500, rType: 8 }],
    includeRelaSection: true,
    conflictingRelaSection: true,
  });
  const p6 = parseForeignElf(conflict);
  assert.equal(p6.ok, false);
  if (!p6.ok) assert.equal(p6.code, "elf-reloc-conflict");
});

test("parser and resolver fail closed on IFUNC, overlapping loads, W^X, stripped binaries, ambiguity, empty symbols, and flag conflicts", () => {
  // Overlapping PT_LOAD pages
  const overlap = buildSyntheticElf({ overlappingLoads: true });
  const po = parseForeignElf(overlap);
  assert.equal(po.ok, false);
  if (!po.ok) assert.equal(po.code, "elf-segment-overlap");

  // W^X violation
  const wx = buildSyntheticElf({ wxLoad: true });
  const pw = parseForeignElf(wx);
  assert.equal(pw.ok, false);
  if (!pw.ok) assert.equal(pw.code, "elf-wx-violation");

  // STT_GNU_IFUNC symbol
  const ifunc = buildSyntheticElf({
    symbols: [{ name: "my_ifunc", vaddr: 0x1000, size: SUM_LEAF_X64.length, type: 10 }],
  });
  const pi = parseForeignElf(ifunc);
  assert.equal(pi.ok, true);
  if (pi.ok) {
    const ri = resolveElfSymbol(ifunc, pi.elf, "my_ifunc");
    assert.equal(ri.ok, false);
    if (!ri.ok) assert.equal(ri.code, "elf-symbol-ifunc");
  }

  // Stripped binary
  const stripped = buildSyntheticElf({ omitSymtab: true });
  const ps = parseForeignElf(stripped);
  assert.equal(ps.ok, true);
  if (ps.ok) {
    assert.equal(ps.elf.symtabPresent, false);
    const rs = resolveElfSymbol(stripped, ps.elf, "leaf_sum");
    assert.equal(rs.ok, false);
    if (!rs.ok) {
      assert.equal(rs.code, "elf-symbol-not-found");
      assert.equal(rs.symtab_present, false);
    }
  }

  // Ambiguous duplicate symbol disambiguated by --symbol-va
  const dup = buildSyntheticElf({
    codeBytes: [...SUM_LEAF_X64, ...SUM_LEAF_X64],
    symbols: [
      { name: "dup_fn", vaddr: 0x1000, size: SUM_LEAF_X64.length },
      { name: "dup_fn", vaddr: 0x1000 + SUM_LEAF_X64.length, size: SUM_LEAF_X64.length },
    ],
  });
  const pd = parseForeignElf(dup);
  assert.equal(pd.ok, true);
  if (pd.ok) {
    const rAmb = resolveElfSymbol(dup, pd.elf, "dup_fn");
    assert.equal(rAmb.ok, false);
    if (!rAmb.ok) assert.equal(rAmb.code, "elf-symbol-ambiguous");

    const rDis = resolveElfSymbol(dup, pd.elf, "dup_fn", 0x1000 + SUM_LEAF_X64.length);
    assert.equal(rDis.ok, true);
  }

  // Empty / undefined / non-executable symbols
  const badSyms = buildSyntheticElf({
    symbols: [
      { name: "zero_sz", vaddr: 0x1000, size: 0 },
      { name: "undef_fn", vaddr: 0, size: 16, shndx: 0 },
      { name: "in_rodata", vaddr: 0x2000, size: 4 },
    ],
  });
  const pb = parseForeignElf(badSyms);
  assert.equal(pb.ok, true);
  if (pb.ok) {
    const rz = resolveElfSymbol(badSyms, pb.elf, "zero_sz");
    assert.equal(rz.ok, false);
    if (!rz.ok) assert.equal(rz.code, "elf-symbol-empty");

    const ru = resolveElfSymbol(badSyms, pb.elf, "undef_fn");
    assert.equal(ru.ok, false);
    if (!ru.ok) assert.equal(ru.code, "elf-symbol-empty");

    const rr = resolveElfSymbol(badSyms, pb.elf, "in_rodata");
    assert.equal(rr.ok, false);
    if (!rr.ok) assert.equal(rr.code, "elf-symbol-not-executable");
  }

  // CLI usage errors: conflicting --target, --elf without --symbol, --symbol without --elf
  withTempDir((dir) => {
    const path = join(dir, "x64.elf");
    writeFileSync(path, buildSyntheticElf({ machine: 62 }));

    const conflictTarget = runCli(["verify-leaf", "--elf", path, "--symbol", "leaf_sum", "--target", "linux-aarch64"]);
    assert.equal(conflictTarget.status, 2);

    const noSym = runCli(["verify-leaf", "--elf", path]);
    assert.equal(noSym.status, 2);

    const symNoElf = runCli(["verify-leaf", "--hex", "c3", "--symbol", "leaf_sum"]);
    assert.equal(symNoElf.status, 2);
  });
});

test("security: PT_DYNAMIC p_offset vs PT_LOAD-mapped p_vaddr mismatch and unmapped PT_DYNAMIC fail closed", () => {
  // Valid dynamic ELF with a real relocation at 0x3500 inside PT_LOAD [va 0x3000 -> file 0x3000]
  const decoyDyn = buildSyntheticElf({
    dynamicRelas: [{ offset: 0x1004, rType: 8 }],
  });
  // Locate the PT_DYNAMIC program header (p_type === 2) and point its p_offset to a zeroed
  // decoy DT_NULL region at file offset 0x3500 while leaving p_vaddr at 0x3000.
  const phoff = 64;
  const phnum = decoyDyn[56]!;
  let dynPhPos = -1;
  for (let i = 0; i < phnum; i++) {
    const pos = phoff + i * 56;
    const pType = decoyDyn[pos]! | (decoyDyn[pos + 1]! << 8) | (decoyDyn[pos + 2]! << 16) | (decoyDyn[pos + 3]! << 24);
    if (pType === 2) {
      dynPhPos = pos;
      break;
    }
  }
  assert.notEqual(dynPhPos, -1, "PT_DYNAMIC program header must exist");

  // Mutate p_offset to 0x3500 (decoy empty table) while p_vaddr remains 0x3000.
  const mismatch = new Uint8Array(decoyDyn);
  w64(mismatch, dynPhPos + 8, 0x3500);
  const resMismatch = parseForeignElf(mismatch);
  assert.equal(resMismatch.ok, false);
  if (!resMismatch.ok) assert.equal(resMismatch.code, "elf-reloc-conflict");

  // Mutate p_vaddr to an unmapped virtual address 0x9000.
  const unmapped = new Uint8Array(decoyDyn);
  w64(unmapped, dynPhPos + 16, 0x9000);
  const resUnmapped = parseForeignElf(unmapped);
  assert.equal(resUnmapped.ok, false);
  if (!resUnmapped.ok) assert.equal(resUnmapped.code, "elf-reloc-conflict");

  // Truncate PT_DYNAMIC p_filesz/p_memsz to 16 bytes (one benign DT_DEBUG entry, BEFORE
  // DT_NULL) while real DT_RELA/DT_RELASZ/DT_RELAENT/DT_NULL entries sit right past p_filesz
  // in the same PT_LOAD segment so a real loader would still apply them.
  const truncated = new Uint8Array(decoyDyn);
  // Shift the existing 4 dynamic entries (DT_RELA, DT_RELASZ, DT_RELAENT, DT_NULL) down by 16 B
  // and place a benign DT_DEBUG (tag 21, val 0) in slot 0 at 0x3000.
  for (let off = 63; off >= 0; off--) {
    truncated[0x3010 + off] = truncated[0x3000 + off]!;
  }
  w64(truncated, 0x3000, 21); // DT_DEBUG
  w64(truncated, 0x3008, 0);
  // Truncate PT_DYNAMIC p_filesz (pos + 32) and p_memsz (pos + 40) to 16 bytes (before DT_NULL).
  w64(truncated, dynPhPos + 32, 16);
  w64(truncated, dynPhPos + 40, 16);
  const resTruncated = parseForeignElf(truncated);
  assert.equal(resTruncated.ok, false);
  if (!resTruncated.ok) assert.equal(resTruncated.code, "elf-reloc-conflict");
});

test("security: prove --elf --callee translates targets via PT_LOAD virtual mapping and refuses decoy raw file bytes", () => {
  // Caller at VA 0x1000 (file 0x1000): `call +0x3ffb; ret` -> target VA 0x5000 (offset +0x4000)
  const callerBytes = [0xe8, 0xfb, 0x3f, 0x00, 0x00, 0xc3];
  // Real callee at VA 0x5000 mapped to file offset 0x2000: `xor eax, eax; ret`
  const realCalleeBytes = [0x31, 0xc0, 0xc3];
  // Decoy callee placed at RAW FILE OFFSET 0x5000 (callerFileOffset + 0x4000, unmapped!): `mov eax, 42; ret`
  const decoyCalleeBytes = [0xb8, 0x2a, 0x00, 0x00, 0x00, 0xc3];

  // Build ELF with two non-contiguous RX PT_LOAD segments:
  //   seg 1: VA 0x1000 -> file 0x1000 (callerBytes)
  //   seg 2: VA 0x5000 -> file 0x2000 (realCalleeBytes)
  //   seg 3: R-only VA 0x3000 -> file 0x3000 (rodata)
  //   raw file padding up to 0x6000 with decoyCalleeBytes planted at file offset 0x5000
  const symName = Buffer.from("caller_fn", "utf8");
  const strtab = new Uint8Array(1 + symName.length + 1);
  strtab.set(symName, 1);
  const symtab = new Uint8Array(48);
  w32(symtab, 24, 1);
  symtab[28] = (1 << 4) | 2; // STB_GLOBAL | STT_FUNC
  w16(symtab, 30, 1);
  w64(symtab, 32, 0x1000);
  w64(symtab, 40, callerBytes.length);

  const strtabOff = 0x5200;
  const symtabOff = 0x5300;
  const shoff = 0x5400;
  const out = new Uint8Array(shoff + 4 * 64);

  out[0] = 0x7f;
  out[1] = 0x45;
  out[2] = 0x4c;
  out[3] = 0x46;
  out[4] = 2;
  out[5] = 1;
  out[6] = 1;
  w16(out, 16, 3); // ET_DYN
  w16(out, 18, 62); // EM_X86_64
  w32(out, 20, 1);
  w64(out, 24, 0x1000);
  w64(out, 32, 64);
  w64(out, 40, shoff);
  w16(out, 52, 64);
  w16(out, 54, 56);
  w16(out, 56, 3); // 3 PT_LOADs
  w16(out, 58, 64);
  w16(out, 60, 4);

  const phdrs = [
    { flags: 5, off: 0x1000, va: 0x1000, sz: callerBytes.length },
    { flags: 5, off: 0x2000, va: 0x5000, sz: realCalleeBytes.length },
    { flags: 4, off: 0x3000, va: 0x3000, sz: 16 },
  ];
  for (let i = 0; i < phdrs.length; i++) {
    const p = phdrs[i]!;
    const at = 64 + i * 56;
    w32(out, at, 1);
    w32(out, at + 4, p.flags);
    w64(out, at + 8, p.off);
    w64(out, at + 16, p.va);
    w64(out, at + 24, p.va);
    w64(out, at + 32, p.sz);
    w64(out, at + 40, p.sz);
    w64(out, at + 48, 0x1000);
  }
  for (let i = 0; i < callerBytes.length; i++) out[0x1000 + i] = callerBytes[i]!;
  for (let i = 0; i < realCalleeBytes.length; i++) out[0x2000 + i] = realCalleeBytes[i]!;
  // Plant decoy bytes at raw file offset 0x5000 (callerFileOffset + 0x4000).
  for (let i = 0; i < decoyCalleeBytes.length; i++) out[0x5000 + i] = decoyCalleeBytes[i]!;
  out.set(strtab, strtabOff);
  out.set(symtab, symtabOff);

  const shs = [
    { type: 0, flags: 0, addr: 0, off: 0, size: 0, link: 0, ent: 0 },
    { type: 1, flags: 6, addr: 0x1000, off: 0x1000, size: callerBytes.length, link: 0, ent: 0 },
    { type: 3, flags: 0, addr: 0, off: strtabOff, size: strtab.length, link: 0, ent: 0 },
    { type: 2, flags: 0, addr: 0, off: symtabOff, size: symtab.length, link: 2, ent: 24 },
  ];
  for (let i = 0; i < shs.length; i++) {
    const s = shs[i]!;
    const at = shoff + i * 64;
    w32(out, at + 4, s.type);
    w64(out, at + 8, s.flags);
    w64(out, at + 16, s.addr);
    w64(out, at + 24, s.off);
    w64(out, at + 32, s.size);
    w32(out, at + 40, s.link);
    w64(out, at + 56, s.ent);
  }

  // Direct unit check on resolveElfExecutableRange: VA 0x3000 (rodata, non-exec) and 0x9000 (unmapped) fail closed.
  const parsed = parseForeignElf(out);
  assert.equal(parsed.ok, true);
  if (parsed.ok) {
    const roRes = resolveElfExecutableRange(out, parsed.elf, 0x3000, 4);
    assert.equal(roRes.ok, false);
    if (!roRes.ok) assert.equal(roRes.code, "elf-symbol-not-executable");

    const unmappedRes = resolveElfExecutableRange(out, parsed.elf, 0x9000, 4);
    assert.equal(unmappedRes.ok, false);
    if (!unmappedRes.ok) assert.equal(unmappedRes.code, "elf-symbol-not-executable");

    const okRes = resolveElfExecutableRange(out, parsed.elf, 0x5000, realCalleeBytes.length);
    assert.equal(okRes.ok, true);
    if (okRes.ok) {
      assert.equal(okRes.fileOffset, 0x2000);
      assert.deepEqual([...okRes.bytes], realCalleeBytes);
    }
  }

  withTempDir((dir) => {
    const elfPath = join(dir, "split-exec.elf");
    writeFileSync(elfPath, out);

    const foldDef = {
      name: "lf_count",
      elem: "u8",
      ptr: "buf",
      count: "len",
      init: { op: "lit", sort: "u64", v: 0 },
      step: {
        op: "add",
        a: { op: "acc" },
        b: {
          op: "ite",
          cond: { op: "eq", a: { op: "elem" }, b: { op: "lit", sort: "u8", v: 10 } },
          then: { op: "lit", sort: "u64", v: 1 },
          else: { op: "lit", sort: "u64", v: 0 },
        },
      },
    };
    const foldSpecPath = join(dir, "fold.spec.json");
    writeFileSync(
      foldSpecPath,
      JSON.stringify({
        schema: "zerolang-spec-v1",
        stack_bytes: 16,
        params: [
          { name: "buf", kind: "ptr", elem: "u8", access: "read", span_param: "len", nullable: false },
          { name: "len", kind: "int", sort: "u64" },
        ],
        returns: [{ name: "r", sort: "u64" }],
        folds: [foldDef],
        requires: [{ op: "eq", a: { op: "param", name: "len" }, b: { op: "lit", sort: "u64", v: 0 } }],
        ensures: [
          { op: "mem_unchanged_all" },
          { op: "eq", a: { op: "result", name: "r" }, b: { op: "fold_at", name: "lf_count", index: { op: "param", name: "len" } } },
        ],
      }),
      "utf8",
    );
    const hintsPath = join(dir, "fold.proof.json");
    writeFileSync(
      hintsPath,
      JSON.stringify({
        schema: "zerolang-proof-hints-v1",
        target: "linux-x86_64",
        reg_bindings: { buf: "rdi", len: "rsi" },
        ret_bindings: { r: "rax" },
      }),
      "utf8",
    );
    const decoyHexPath = join(dir, "decoy42.hex");
    writeFileSync(decoyHexPath, "b8 2a 00 00 00 c3\n", "utf8");
    const realHexPath = join(dir, "real_zero.hex");
    writeFileSync(realHexPath, "31 c0 c3\n", "utf8");

    // Negative 1: decoy bytes at raw file offset 0x5000 MUST be refused because VA 0x5000 maps to file 0x2000.
    const badRes = runCli([
      "--experimental=prove",
      "prove",
      "--elf",
      elfPath,
      "--symbol",
      "caller_fn",
      "--spec",
      foldSpecPath,
      "--hints",
      hintsPath,
      "--callee",
      `0x4000:${decoyHexPath}:${foldSpecPath}:${hintsPath}`,
      "--smt-only",
      "--no-cache",
      "--solver",
      "none",
    ]);
    assert.equal(badRes.status, 1);
    const badJson = JSON.parse(badRes.stdout) as { ok: boolean; code: string };
    assert.equal(badJson.ok, false);
    assert.equal(badJson.code, "prove-callee-bytes-mismatch");

    // Negative 2 (regression): when caller vaddr (0x401000) !== fileOffset (0x1000),
    // callee validation MUST use caller vaddr (0x401000 + 0x4000 = VA 0x405000), NOT fileOffset
    // (0x1000 + 0x4000 = VA 0x5000), even when decoy executable bytes sit at VA 0x5000!
    // Meanwhile, proof subject.slice_offset MUST still equal fileOffset (0x1000).
    const hiOut = new Uint8Array(out.length);
    hiOut.set(out);
    w16(hiOut, 16, 2); // ET_EXEC
    w64(hiOut, 24, 0x401000);
    // Replace the 3 PT_LOADs:
    //   seg 1: caller at VA 0x401000 -> file 0x1000
    //   seg 2: real callee at VA 0x405000 -> file 0x2000 (xor eax, eax; ret)
    //   seg 3: DECOY executable segment at VA 0x5000 (callerFileOffset + 0x4000) -> file 0x5000 (mov eax, 42; ret)
    const hiPhdrs = [
      { flags: 5, off: 0x1000, va: 0x401000, sz: callerBytes.length },
      { flags: 5, off: 0x2000, va: 0x405000, sz: realCalleeBytes.length },
      { flags: 5, off: 0x5000, va: 0x5000, sz: decoyCalleeBytes.length },
    ];
    for (let i = 0; i < hiPhdrs.length; i++) {
      const p = hiPhdrs[i]!;
      const at = 64 + i * 56;
      w32(hiOut, at, 1);
      w32(hiOut, at + 4, p.flags);
      w64(hiOut, at + 8, p.off);
      w64(hiOut, at + 16, p.va);
      w64(hiOut, at + 24, p.va);
      w64(hiOut, at + 32, p.sz);
      w64(hiOut, at + 40, p.sz);
      w64(hiOut, at + 48, 0x1000);
    }
    // Update symbol caller_fn st_value -> 0x401000 and section .text sh_addr -> 0x401000
    w64(hiOut, symtabOff + 32, 0x401000);
    w64(hiOut, shoff + 1 * 64 + 16, 0x401000);
    const hiElfPath = join(dir, "split-highva-decoy.elf");
    writeFileSync(hiElfPath, hiOut);

    const hiDecoyRes = runCli([
      "--experimental=prove",
      "prove",
      "--elf",
      hiElfPath,
      "--symbol",
      "caller_fn",
      "--spec",
      foldSpecPath,
      "--hints",
      hintsPath,
      "--callee",
      `0x4000:${decoyHexPath}:${foldSpecPath}:${hintsPath}`,
      "--smt-only",
      "--no-cache",
      "--solver",
      "none",
    ]);
    assert.equal(hiDecoyRes.status, 1, hiDecoyRes.stdout + hiDecoyRes.stderr);
    const hiDecoyJson = JSON.parse(hiDecoyRes.stdout) as { ok: boolean; code: string };
    assert.equal(hiDecoyJson.ok, false);
    assert.equal(hiDecoyJson.code, "prove-callee-bytes-mismatch");

    const hiRealRes = runCli([
      "--experimental=prove",
      "prove",
      "--elf",
      hiElfPath,
      "--symbol",
      "caller_fn",
      "--spec",
      foldSpecPath,
      "--hints",
      hintsPath,
      "--callee",
      `0x4000:${realHexPath}:${foldSpecPath}:${hintsPath}`,
      "--smt-only",
      "--no-cache",
      "--solver",
      "none",
    ]);
    assert.equal(hiRealRes.status, 1, hiRealRes.stdout + hiRealRes.stderr);
    const hiRealJson = JSON.parse(hiRealRes.stdout) as {
      ok: boolean;
      verdict: string;
      code: string;
      subject: { slice_offset: number; slice_length: number };
      elf_symbol: { vaddr: number; file_offset: number };
    };
    assert.equal(hiRealJson.ok, false);
    assert.equal(hiRealJson.verdict, "UNPROVED");
    assert.equal(hiRealJson.code, "prove-no-solver");
    assert.equal(hiRealJson.elf_symbol.vaddr, 0x401000);
    assert.equal(hiRealJson.elf_symbol.file_offset, 0x1000);
    assert.equal(hiRealJson.subject.slice_offset, 0x1000);

    // Negative 2: target landing in non-executable rodata VA 0x3000 (offset +0x2000) MUST be refused.
    const roTargetRes = runCli([
      "--experimental=prove",
      "prove",
      "--elf",
      elfPath,
      "--symbol",
      "caller_fn",
      "--spec",
      foldSpecPath,
      "--hints",
      hintsPath,
      "--callee",
      `0x2000:${realHexPath}:${foldSpecPath}:${hintsPath}`,
      "--smt-only",
      "--no-cache",
      "--solver",
      "none",
    ]);
    assert.equal(roTargetRes.status, 1);
    const roTargetJson = JSON.parse(roTargetRes.stdout) as { ok: boolean; code: string };
    assert.equal(roTargetJson.ok, false);
    assert.equal(roTargetJson.code, "prove-callee-bytes-mismatch");

    // Positive: real callee bytes at mapped executable VA 0x5000 (file 0x2000) succeed end-to-end.
    const goodRes = runCli([
      "--experimental=prove",
      "prove",
      "--elf",
      elfPath,
      "--symbol",
      "caller_fn",
      "--spec",
      foldSpecPath,
      "--hints",
      hintsPath,
      "--callee",
      `0x4000:${realHexPath}:${foldSpecPath}:${hintsPath}`,
      "--smt-only",
      "--no-cache",
      "--solver",
      "none",
    ]);
    assert.equal(goodRes.status, 1, goodRes.stderr + goodRes.stdout);
    const goodJson = JSON.parse(goodRes.stdout) as { ok: boolean; verdict: string; code: string };
    assert.equal(goodJson.ok, false);
    assert.equal(goodJson.verdict, "UNPROVED");
    assert.equal(goodJson.code, "prove-no-solver");
  });
});

test("security: duplicate-symbol flood deduplicates in linear time with bounded candidates", () => {
  const manySyms: TestSymSpec[] = [];
  for (let i = 0; i < 4000; i++) {
    manySyms.push({ name: "dup_flood", vaddr: 0x1000 + (i % 2000), size: 4 });
  }
  const elf = buildSyntheticElf({
    codeBytes: new Array(2048).fill(0x90),
    symbols: manySyms,
  });
  const parsed = parseForeignElf(elf);
  assert.equal(parsed.ok, true);
  if (parsed.ok) {
    const res = resolveElfSymbol(elf, parsed.elf, "dup_flood");
    assert.equal(res.ok, false);
    if (!res.ok) {
      assert.equal(res.code, "elf-symbol-ambiguous");
      assert.equal((res.candidates?.length ?? 0) <= 16, true);
    }
  }
});

test("security: aliased read-only PT_LOAD file ranges fail closed with elf-rodata-limit and valid regions use Uint8Array views", () => {
  // First verify valid read-only regions are zero-copy Uint8Array views, not copied number arrays.
  const validElf = buildSyntheticElf({});
  const pv = parseForeignElf(validElf);
  assert.equal(pv.ok, true);
  if (pv.ok) {
    const rv = resolveElfSymbol(validElf, pv.elf, "leaf_sum");
    assert.equal(rv.ok, true);
    if (rv.ok) {
      assert.equal(rv.resolved.roRegions.length >= 1, true);
      assert.equal(rv.resolved.roRegions[0]?.bytes instanceof Uint8Array, true);
    }
  }

  // Construct an ELF with two non-overlapping-VA read-only PT_LOAD segments (VA 0x2000 and
  // VA 0x9000) both aliasing the same file range [0x2000, 0x2008).
  const base = buildSyntheticElf({});
  // Append one extra PT_LOAD header by building directly with 2 aliased RO segments.
  const symName = Buffer.from("leaf_sum", "utf8");
  const strtab = new Uint8Array(1 + symName.length + 1);
  strtab.set(symName, 1);
  const symtab = new Uint8Array(48);
  w32(symtab, 24, 1);
  symtab[28] = (1 << 4) | 2;
  w16(symtab, 30, 1);
  w64(symtab, 32, 0x1000);
  w64(symtab, 40, SUM_LEAF_X64.length);

  const strtabOff = 0x3000;
  const symtabOff = 0x3100;
  const shoff = 0x3200;
  const aliased = new Uint8Array(shoff + 4 * 64);
  aliased.set(base.subarray(0, 64), 0);
  w64(aliased, 40, shoff);
  w16(aliased, 56, 3); // 1 RX + 2 aliased R PT_LOADs
  w16(aliased, 60, 4);

  const phdrs = [
    { flags: 5, off: 0x1000, va: 0x1000, sz: SUM_LEAF_X64.length },
    { flags: 4, off: 0x2000, va: 0x2000, sz: 64 },
    { flags: 4, off: 0x2000, va: 0x9000, sz: 64 }, // aliases same file offset 0x2000!
  ];
  for (let i = 0; i < phdrs.length; i++) {
    const p = phdrs[i]!;
    const at = 64 + i * 56;
    w32(aliased, at, 1);
    w32(aliased, at + 4, p.flags);
    w64(aliased, at + 8, p.off);
    w64(aliased, at + 16, p.va);
    w64(aliased, at + 24, p.va);
    w64(aliased, at + 32, p.sz);
    w64(aliased, at + 40, p.sz);
    w64(aliased, at + 48, 0x1000);
  }
  for (let i = 0; i < SUM_LEAF_X64.length; i++) aliased[0x1000 + i] = SUM_LEAF_X64[i]!;
  aliased.set(strtab, strtabOff);
  aliased.set(symtab, symtabOff);
  const shs = [
    { type: 0, flags: 0, addr: 0, off: 0, size: 0, link: 0, ent: 0 },
    { type: 1, flags: 6, addr: 0x1000, off: 0x1000, size: SUM_LEAF_X64.length, link: 0, ent: 0 },
    { type: 3, flags: 0, addr: 0, off: strtabOff, size: strtab.length, link: 0, ent: 0 },
    { type: 2, flags: 0, addr: 0, off: symtabOff, size: symtab.length, link: 2, ent: 24 },
  ];
  for (let i = 0; i < shs.length; i++) {
    const s = shs[i]!;
    const at = shoff + i * 64;
    w32(aliased, at + 4, s.type);
    w64(aliased, at + 8, s.flags);
    w64(aliased, at + 16, s.addr);
    w64(aliased, at + 24, s.off);
    w64(aliased, at + 32, s.size);
    w32(aliased, at + 40, s.link);
    w64(aliased, at + 56, s.ent);
  }

  const pa = parseForeignElf(aliased);
  assert.equal(pa.ok, true);
  if (pa.ok) {
    const ra = resolveElfSymbol(aliased, pa.elf, "leaf_sum");
    assert.equal(ra.ok, false);
    if (!ra.ok) assert.equal(ra.code, "elf-rodata-limit");
  }
});

test("security: aliased allocated relocation sections and zero-width reloc floods fail closed within work cap", () => {
  // 1. Bounded-size static ELF (no PT_DYNAMIC) with 2,500 SHF_ALLOC SHT_REL sections all
  // aliasing the same 4 KiB page of 256 R_X86_64_NONE entries (640,000 entries > MAX_ELF_RELOCS).
  const aliasCount = 2500;
  const relPageSize = 4096; // 256 SHT_REL entries (16 bytes each), all zero => R_X86_64_NONE
  const shoff = 0x3000;
  const shCount = 2 + aliasCount;
  const aliasedRel = new Uint8Array(shoff + shCount * 64);
  aliasedRel[0] = 0x7f;
  aliasedRel[1] = 0x45;
  aliasedRel[2] = 0x4c;
  aliasedRel[3] = 0x46;
  aliasedRel[4] = 2; // ELF64
  aliasedRel[5] = 1; // LE
  aliasedRel[6] = 1;
  w16(aliasedRel, 16, 2); // ET_EXEC
  w16(aliasedRel, 18, 62); // x86_64
  w32(aliasedRel, 20, 1);
  w64(aliasedRel, 24, 0x1000);
  w64(aliasedRel, 32, 64);
  w64(aliasedRel, 40, shoff);
  w16(aliasedRel, 52, 64);
  w16(aliasedRel, 54, 56);
  w16(aliasedRel, 56, 2); // 1 RX + 1 RW PT_LOAD
  w16(aliasedRel, 58, 64);
  w16(aliasedRel, 60, shCount);
  // phdr 0: RX code at 0x1000
  w32(aliasedRel, 64, 1);
  w32(aliasedRel, 68, 5);
  w64(aliasedRel, 72, 0x1000);
  w64(aliasedRel, 80, 0x1000);
  w64(aliasedRel, 88, 0x1000);
  w64(aliasedRel, 96, SUM_LEAF_X64.length);
  w64(aliasedRel, 104, SUM_LEAF_X64.length);
  w64(aliasedRel, 112, 0x1000);
  // phdr 1: RW page at 0x2000 holding 256 zeroed SHT_REL entries
  w32(aliasedRel, 120, 1);
  w32(aliasedRel, 124, 6);
  w64(aliasedRel, 128, 0x2000);
  w64(aliasedRel, 136, 0x2000);
  w64(aliasedRel, 144, 0x2000);
  w64(aliasedRel, 152, relPageSize);
  w64(aliasedRel, 160, relPageSize);
  w64(aliasedRel, 168, 0x1000);
  for (let i = 0; i < SUM_LEAF_X64.length; i++) aliasedRel[0x1000 + i] = SUM_LEAF_X64[i]!;
  // shdr 1: .text
  w32(aliasedRel, shoff + 64 + 4, 1);
  w64(aliasedRel, shoff + 64 + 8, 6);
  w64(aliasedRel, shoff + 64 + 16, 0x1000);
  w64(aliasedRel, shoff + 64 + 24, 0x1000);
  w64(aliasedRel, shoff + 64 + 32, SUM_LEAF_X64.length);
  // shdr 2..2+aliasCount-1: aliased SHF_ALLOC SHT_REL sections all at VA/off 0x2000
  for (let i = 0; i < aliasCount; i++) {
    const at = shoff + (2 + i) * 64;
    w32(aliasedRel, at + 4, 9); // SHT_REL
    w64(aliasedRel, at + 8, 2); // SHF_ALLOC
    w64(aliasedRel, at + 16, 0x2000);
    w64(aliasedRel, at + 24, 0x2000);
    w64(aliasedRel, at + 32, relPageSize);
    w64(aliasedRel, at + 56, 16);
  }
  const aliasedRes = parseForeignElf(aliasedRel);
  assert.equal(aliasedRes.ok, false, "overlapping SHF_ALLOC SHT_REL sections must be rejected");

  // 2. Same attack with SHT_RELR empty bitmap words (base + 511 empty bitmaps x 1100 aliases).
  const aliasedRelr = new Uint8Array(aliasedRel);
  w64(aliasedRelr, 0x2000, 0x2000); // base word (even)
  for (let w = 1; w < relPageSize / 8; w++) {
    w64(aliasedRelr, 0x2000 + w * 8, 1); // empty bitmap word (odd, zero high bits)
  }
  for (let i = 0; i < aliasCount; i++) {
    const at = shoff + (2 + i) * 64;
    w32(aliasedRelr, at + 4, 19); // SHT_RELR
    w64(aliasedRelr, at + 56, 8);
  }
  const aliasedRelrRes = parseForeignElf(aliasedRelr);
  assert.equal(aliasedRelrRes.ok, false, "overlapping SHF_ALLOC SHT_RELR sections must be rejected");

  // 3. Non-overlapping DT_REL + DT_JMPREL totaling 600,000 R_X86_64_NONE entries (> MAX_ELF_RELOCS)
  // must still hit the per-entry work cap even though width === 0 pushes zero byte intervals.
  const entriesEach = 300_000;
  const tableBytes = entriesEach * 16; // 4,800,000 bytes each
  const dynOff = 0x2000;
  const rel1Off = 0x3000;
  const rel2Off = rel1Off + tableBytes;
  const bigRwSize = (rel2Off + tableBytes) - dynOff;
  const nonOverlap = new Uint8Array(rel2Off + tableBytes);
  nonOverlap[0] = 0x7f;
  nonOverlap[1] = 0x45;
  nonOverlap[2] = 0x4c;
  nonOverlap[3] = 0x46;
  nonOverlap[4] = 2;
  nonOverlap[5] = 1;
  nonOverlap[6] = 1;
  w16(nonOverlap, 16, 3); // ET_DYN
  w16(nonOverlap, 18, 62);
  w32(nonOverlap, 20, 1);
  w64(nonOverlap, 24, 0x1000);
  w64(nonOverlap, 32, 64);
  w16(nonOverlap, 52, 64);
  w16(nonOverlap, 54, 56);
  w16(nonOverlap, 56, 3); // RX + RW + PT_DYNAMIC
  // phdr 0: RX
  w32(nonOverlap, 64, 1);
  w32(nonOverlap, 68, 5);
  w64(nonOverlap, 72, 0x1000);
  w64(nonOverlap, 80, 0x1000);
  w64(nonOverlap, 88, 0x1000);
  w64(nonOverlap, 96, SUM_LEAF_X64.length);
  w64(nonOverlap, 104, SUM_LEAF_X64.length);
  w64(nonOverlap, 112, 0x1000);
  for (let i = 0; i < SUM_LEAF_X64.length; i++) nonOverlap[0x1000 + i] = SUM_LEAF_X64[i]!;
  // phdr 1: RW covering dyn + rel1 + rel2
  w32(nonOverlap, 120, 1);
  w32(nonOverlap, 124, 6);
  w64(nonOverlap, 128, dynOff);
  w64(nonOverlap, 136, dynOff);
  w64(nonOverlap, 144, dynOff);
  w64(nonOverlap, 152, bigRwSize);
  w64(nonOverlap, 160, bigRwSize);
  w64(nonOverlap, 168, 0x1000);
  // PT_DYNAMIC entries: DT_REL, DT_RELSZ, DT_RELENT, DT_JMPREL, DT_PLTRELSZ, DT_PLTREL=DT_REL, DT_NULL
  const dynPairs: [number, number][] = [
    [17, rel1Off],
    [18, tableBytes],
    [19, 16],
    [23, rel2Off],
    [2, tableBytes],
    [20, 17],
    [0, 0],
  ];
  const dynSize = dynPairs.length * 16;
  for (let i = 0; i < dynPairs.length; i++) {
    w64(nonOverlap, dynOff + i * 16, dynPairs[i]![0]);
    w64(nonOverlap, dynOff + i * 16 + 8, dynPairs[i]![1]);
  }
  // phdr 2: PT_DYNAMIC
  w32(nonOverlap, 176, 2);
  w32(nonOverlap, 180, 6);
  w64(nonOverlap, 184, dynOff);
  w64(nonOverlap, 192, dynOff);
  w64(nonOverlap, 200, dynOff);
  w64(nonOverlap, 208, dynSize);
  w64(nonOverlap, 216, dynSize);
  w64(nonOverlap, 224, 8);

  const zeroWidthRes = parseForeignElf(nonOverlap);
  assert.equal(zeroWidthRes.ok, false, "zero-width relocation entries must still count toward MAX_ELF_RELOCS");
  if (!zeroWidthRes.ok) assert.equal(zeroWidthRes.code, "elf-reloc-unsupported");

  // 4. Overlapping PT_DYNAMIC relocation tables (DT_RELA and DT_JMPREL aliasing the same VA) must be rejected.
  const overlapDyn = buildSyntheticElf({
    dynamicRelas: [{ offset: 0x3500, rType: 8 }],
    extraDynamicTags: [
      [23, 0x3100], // DT_JMPREL -> same VA as DT_RELA
      [2, 24],      // DT_PLTRELSZ
      [20, 7],      // DT_PLTREL = DT_RELA
    ],
  });
  const overlapDynRes = parseForeignElf(overlapDyn);
  assert.equal(overlapDynRes.ok, false, "overlapping PT_DYNAMIC relocation tables must be rejected");
  if (!overlapDynRes.ok) assert.equal(overlapDynRes.code, "elf-reloc-conflict");
});

test("security: verify-leaf --elf with a rodata-bearing contract validates RIP-relative reads against PT_LOAD read-only segments only", () => {
  /* Code at VA 0x1000 (7 bytes): `mov eax, dword ptr [rip + 2]; ret`.
   * Next RIP = 0x1006, target VA = 0x1008 — matches the synthetic appended rodata offset
   * alignUp(7, 8) = 8, NOT any read-only PT_LOAD segment (which sits at 0x2000). */
  const syntheticReadX64 = [0x8b, 0x05, 0x02, 0x00, 0x00, 0x00, 0xc3];
  /* Code at VA 0x1000 (8 bytes): `lea rax, [rip + 1]; ret`.
   * Next RIP = 0x1007, target VA = 0x1008 (synthetic appended rodata, outside PT_LOAD R). */
  const syntheticLeaX64 = [0x48, 0x8d, 0x05, 0x01, 0x00, 0x00, 0x00, 0xc3];
  /* Code at VA 0x1000 (8 bytes): `lea rax, [rip + 0xff9]; ret`.
   * Next RIP = 0x1007, target VA = 0x2000 (real PT_LOAD R segment). */
  const realLeaX64 = [0x48, 0x8d, 0x05, 0xf9, 0x0f, 0x00, 0x00, 0xc3];

  const rodataContract = {
    schema: "zerolang-contract-v2",
    id: "test/rodata_elf",
    version: "0.0.0",
    target: "linux-x86_64",
    isa_profile: "zerolang-leaf-v1",
    verification_mode: "self_verified",
    code_sha256: "sha256:" + "0".repeat(64),
    code_bytes: 7,
    rodata: {
      sha256: "sha256:" + "1".repeat(64),
      bytes: 16,
      align: 8,
    },
    allowed_entry_offsets: [0],
    abi: {
      params: [],
      returns: [{ reg: "rax", name: "val", kind: "int", signed: false, width: 64, min: 0, max: "profile.max_u64" }],
      clobbers: ["rax", "flags"],
      preserves: ["rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"],
      stack_bytes: 0,
      stack_align: 8,
    },
    memory: {
      side_effect_class: "pure",
      disjoint_pairs: [],
      writes_only_declared_params: true,
    },
    termination: {
      kind: "straight_line",
      max_iterations: null,
    },
  };

  withTempDir((dir) => {
    const contractPath = join(dir, "contract.json");
    writeFileSync(contractPath, JSON.stringify(rodataContract));

    // 1. ELF with real PT_LOAD R at 0x2000, but function reads synthetic appended offset 0x1008 -> MUST REJECT.
    const badElfPath = join(dir, "bad-read.elf");
    writeFileSync(
      badElfPath,
      buildSyntheticElf({
        codeBytes: syntheticReadX64,
        rodataBytes: [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16],
        symbols: [{ name: "bad_read", vaddr: 0x1000, size: syntheticReadX64.length }],
      }),
    );
    const badRes = runCli(["verify-leaf", "--elf", badElfPath, "--symbol", "bad_read", "--contract", contractPath]);
    assert.equal(badRes.status, 1, `synthetic appended rodata read must be rejected; got: ${badRes.stdout}`);
    const badJson = JSON.parse(badRes.stdout) as { ok: boolean; code: string };
    assert.equal(badJson.ok, false);
    assert.equal(badJson.code, "illegal-memory-access");

    // 2. Same contract, but function reads the ELF's real PT_LOAD R segment at 0x2000 -> MUST ACCEPT.
    const goodElfPath = join(dir, "good-read.elf");
    writeFileSync(
      goodElfPath,
      buildSyntheticElf({
        codeBytes: RIP_RODATA_READ_X64,
        rodataBytes: [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16],
        symbols: [{ name: "good_read", vaddr: 0x1000, size: RIP_RODATA_READ_X64.length }],
      }),
    );
    const goodRes = runCli(["verify-leaf", "--elf", goodElfPath, "--symbol", "good_read", "--contract", contractPath]);
    assert.equal(goodRes.status, 0, `real PT_LOAD rodata read must be accepted; got: ${goodRes.stdout}`);
    const goodJson = JSON.parse(goodRes.stdout) as { ok: boolean };
    assert.equal(goodJson.ok, true);

    // 3. ELF with ZERO read-only PT_LOAD segments + rodata-bearing contract -> synthetic read MUST REJECT.
    const noRoElfPath = join(dir, "no-ro.elf");
    writeFileSync(
      noRoElfPath,
      buildSyntheticElf({
        codeBytes: syntheticReadX64,
        omitRoSegments: true,
        symbols: [{ name: "bad_read", vaddr: 0x1000, size: syntheticReadX64.length }],
      }),
    );
    const noRoRes = runCli(["verify-leaf", "--elf", noRoElfPath, "--symbol", "bad_read", "--contract", contractPath]);
    assert.equal(noRoRes.status, 1, `synthetic rodata read in ELF with no RO segment must be rejected; got: ${noRoRes.stdout}`);
    const noRoJson = JSON.parse(noRoRes.stdout) as { ok: boolean; code: string; elf_symbol: { ro_region_count: number } };
    assert.equal(noRoJson.ok, false);
    assert.equal(noRoJson.code, "illegal-memory-access");
    assert.equal(noRoJson.elf_symbol.ro_region_count, 0);

    // 4. RIP-relative lea targeting synthetic offset vs real PT_LOAD R segment.
    const badLeaPath = join(dir, "bad-lea.elf");
    writeFileSync(
      badLeaPath,
      buildSyntheticElf({
        codeBytes: syntheticLeaX64,
        rodataBytes: [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16],
        symbols: [{ name: "bad_lea", vaddr: 0x1000, size: syntheticLeaX64.length }],
      }),
    );
    const badLeaRes = runCli(["verify-leaf", "--elf", badLeaPath, "--symbol", "bad_lea", "--contract", contractPath]);
    assert.equal(badLeaRes.status, 1, `synthetic rodata lea must be rejected; got: ${badLeaRes.stdout}`);

    const goodLeaPath = join(dir, "good-lea.elf");
    writeFileSync(
      goodLeaPath,
      buildSyntheticElf({
        codeBytes: realLeaX64,
        rodataBytes: [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16],
        symbols: [{ name: "good_lea", vaddr: 0x1000, size: realLeaX64.length }],
      }),
    );
    const goodLeaRes = runCli(["verify-leaf", "--elf", goodLeaPath, "--symbol", "good_lea", "--contract", contractPath]);
    assert.equal(goodLeaRes.status, 0, `real PT_LOAD rodata lea must be accepted; got: ${goodLeaRes.stdout}`);

    // 5. Passing synthetic --rodata-hex/--rodata-va together with --elf must be refused.
    const overrideRes = runCli([
      "verify-leaf",
      "--elf",
      badElfPath,
      "--symbol",
      "bad_read",
      "--rodata-hex",
      "00 00 00 00",
      "--rodata-va",
      "0x1008",
    ]);
    assert.equal(overrideRes.status, 2, "--rodata-hex must not override ELF PT_LOAD segments");
  });
});

test("security: a leaf returning a verified rodata address satisfies only a full-width unsigned integer return", () => {
  /* Code at VA 0x1000: `lea rax, [rip + 0xff9]; ret` -> target VA 0x2000, the real PT_LOAD R segment. */
  const realLeaX64 = [0x48, 0x8d, 0x05, 0xf9, 0x0f, 0x00, 0x00, 0xc3];
  const makeContract = (max: unknown): Record<string, unknown> => ({
    schema: "zerolang-contract-v2",
    id: "test/rodata_return",
    version: "0.0.0",
    target: "linux-x86_64",
    isa_profile: "zerolang-leaf-v1",
    verification_mode: "self_verified",
    code_sha256: "sha256:" + "0".repeat(64),
    code_bytes: 8,
    rodata: { sha256: "sha256:" + "1".repeat(64), bytes: 16, align: 8 },
    allowed_entry_offsets: [0],
    abi: {
      params: [],
      returns: [{ reg: "rax", name: "val", kind: "int", signed: false, width: 64, min: 0, max }],
      clobbers: ["rax", "flags"],
      preserves: ["rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"],
      stack_bytes: 0,
      stack_align: 8,
    },
    memory: { side_effect_class: "pure", disjoint_pairs: [], writes_only_declared_params: true },
    termination: { kind: "straight_line", max_iterations: null },
  });

  withTempDir((dir) => {
    const elfPath = join(dir, "rodata-return.elf");
    writeFileSync(
      elfPath,
      buildSyntheticElf({
        codeBytes: realLeaX64,
        rodataBytes: [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16],
        symbols: [{ name: "rodata_addr", vaddr: 0x1000, size: realLeaX64.length }],
      }),
    );

    // An address in a verified read-only region is an unsigned 64-bit value: a full-width return admits it.
    const widePath = join(dir, "wide.json");
    writeFileSync(widePath, JSON.stringify(makeContract("profile.max_u64")));
    const wide = runCli(["verify-leaf", "--elf", elfPath, "--symbol", "rodata_addr", "--contract", widePath]);
    assert.equal(wide.status, 0, `a full-width unsigned return must admit a verified rodata address; got: ${wide.stdout}`);

    // The same address is NOT provably inside a narrower bound, so a bounded return still fails closed.
    const boundedPath = join(dir, "bounded.json");
    writeFileSync(boundedPath, JSON.stringify(makeContract(4096)));
    const bounded = runCli(["verify-leaf", "--elf", elfPath, "--symbol", "rodata_addr", "--contract", boundedPath]);
    assert.equal(bounded.status, 1, `a bounded integer return must still refuse an address; got: ${bounded.stdout}`);
    const boundedJson = JSON.parse(bounded.stdout) as { ok: boolean; code: string };
    assert.equal(boundedJson.ok, false);
    assert.equal(boundedJson.code, "return-value");
  });
});
