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
  const phdrs: { type: number; flags: number; off: number; va: number; filesz: number; memsz: number }[] = [
    { type: 1, flags: 4, off: 0, va: 0, filesz: 0x200, memsz: 0x200 },
    { type: 1, flags: opts.wxLoad ? 7 : 5, off: 0x1000, va: codeVa, filesz: code.length, memsz: code.length },
    { type: 1, flags: 4, off: 0x2000, va: opts.overlappingLoads ? codeVa : rodataVa, filesz: rodata.length, memsz: rodata.length },
    { type: 1, flags: 6, off: 0x3000, va: rwVa, filesz: 0x600, memsz: 0x600 },
  ];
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
    assert.equal(proveRes.status, 0, proveRes.stderr + proveRes.stdout);
    const proveJson = JSON.parse(proveRes.stdout) as {
      ok: boolean;
      verdict: string;
      target: string;
      elf_symbol: { symbol: string; verification_subject_digest: string };
    };
    assert.equal(proveJson.ok, true);
    assert.equal(proveJson.verdict, "EMITTED");
    assert.equal(proveJson.target, "linux-aarch64");
    assert.equal(proveJson.elf_symbol.symbol, "ret42");
    assert.match(proveJson.elf_symbol.verification_subject_digest, /^sha256:[0-9a-f]{64}$/);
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
