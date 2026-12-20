import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { AARCH64_ARCH } from "../src/arch/descriptor.ts";
import type { RoutineContract } from "../src/catalog/schema.ts";
import { crossCheckArm64 } from "../src/verify/cross-check-arm64.ts";
import { decodeArm64Leaf } from "../src/verify/decode-arm64.ts";
import { verifyElf, type AuthoredRange } from "../src/verify/elf.ts";
import { verifyLeaf } from "../src/verify/index.ts";
import { LEAF_ARM64_PROFILE, NEON_ARM64_PROFILE } from "../src/verify/isa-arm64.ts";
import { runCli } from "./harness.ts";

function wordsToBytes(words: readonly number[]): number[] {
  const out: number[] = [];
  for (let i = 0; i < words.length; i++) {
    const w = (words[i] as number) >>> 0;
    out.push(w & 0xff, (w >>> 8) & 0xff, (w >>> 16) & 0xff, (w >>> 24) & 0xff);
  }
  return out;
}

const W_NOP = 0xd503201f;
const W_BTI_C = 0xd503245f;
const W_BTI_JC = 0xd50324df;
const W_PACIASP = 0xd503233f;
const W_AUTIASP = 0xd50323bf;
const W_PACIBSP = 0xd503237f;
const W_AUTIBSP = 0xd50323ff;
const W_XPACLRI = 0xd50320ff;
const W_RET = 0xd65f03c0;
const W_RETAA = 0xd65f0bff;
const W_RETAB = 0xd65f0fff;
const W_MOV_X0_0 = 0xd2800000;
const W_ADD_X0_X0_1 = 0x91000400;

test("arm64 register and stack rules: enforces 16-byte sp alignment, x18 ban, callee-saved x19, and ret x30 only", () => {
  // Positive: 16-byte stack frame saving/restoring x19
  // sub sp, sp, #16; str x19, [sp]; mov x19, x0; add x0, x19, #1; ldr x19, [sp]; add sp, sp, #16; ret
  const goodFrame = wordsToBytes([
    0xd10043ff, // sub sp, sp, #16
    0xf90003f3, // str x19, [sp]
    0xaa0003f3, // mov x19, x0
    0x91000660, // add x0, x19, #1
    0xf94003f3, // ldr x19, [sp]
    0x910043ff, // add sp, sp, #16
    W_RET,
  ]);
  const okRes = verifyLeaf(goodFrame, LEAF_ARM64_PROFILE);
  assert.equal(okRes.ok, true, `valid 16B arm64 frame must verify: ${okRes.code} ${okRes.message}`);
  assert.equal(okRes.facts?.stackBytes, 16);

  // Negative 1: non-16-byte sp adjustment (`sub sp, sp, #8; add sp, sp, #8; ret`) must fail closed!
  const unalignedSp = wordsToBytes([
    0xd10023ff, // sub sp, sp, #8
    0x910023ff, // add sp, sp, #8
    W_RET,
  ]);
  const badSp = verifyLeaf(unalignedSp, LEAF_ARM64_PROFILE);
  assert.equal(badSp.ok, false);
  assert.equal(badSp.code, "stack-imbalance");

  // Negative 2: platform register x18 (`mov x18, x0; ret`) is forbidden!
  const usesX18 = wordsToBytes([0xaa0003f2, W_RET]);
  const badX18 = verifyLeaf(usesX18, LEAF_ARM64_PROFILE);
  assert.equal(badX18.ok, false);
  assert.equal(badX18.code, "opcode-not-allowed");

  // Negative 3: callee-saved x19 clobbered without save/restore!
  const clobberX19 = wordsToBytes([0xaa0003f3, W_RET]);
  const badX19 = verifyLeaf(clobberX19, LEAF_ARM64_PROFILE);
  assert.equal(badX19.ok, false);
  assert.equal(badX19.code, "stack-imbalance");

  // Negative 4: `ret x0` (`0xd65f0000`) and `ret xzr` (`0xd65f03e0`) are forbidden!
  for (const w of [0xd65f0000, 0xd65f03e0]) {
    const r = verifyLeaf(wordsToBytes([w]), LEAF_ARM64_PROFILE);
    assert.equal(r.ok, false);
    assert.equal(r.code, "opcode-not-allowed");
  }
});

test("arm64 BTI and PAC: dual-decoder cross-check and strict PAC pairing fail closed on mismatches", () => {
  // Positive 1: `bti c; paciasp; add x0, x0, #1; autiasp; ret`
  const goodIa = wordsToBytes([W_BTI_C, W_PACIASP, W_ADD_X0_X0_1, W_AUTIASP, W_RET]);
  const rIa = verifyLeaf(goodIa, LEAF_ARM64_PROFILE);
  assert.equal(rIa.ok, true, `bti c + paciasp/autiasp/ret must verify: ${rIa.code} ${rIa.message}`);

  // Positive 2: `paciasp; add x0, x0, #1; retaa`
  const goodRetaa = wordsToBytes([W_PACIASP, W_ADD_X0_X0_1, W_RETAA]);
  assert.equal(verifyLeaf(goodRetaa, LEAF_ARM64_PROFILE).ok, true);

  // Positive 3: `bti jc; pacibsp; mov x0, #0; retab`
  const goodRetab = wordsToBytes([W_BTI_JC, W_PACIBSP, W_MOV_X0_0, W_RETAB]);
  assert.equal(verifyLeaf(goodRetab, NEON_ARM64_PROFILE).ok, true);

  // Positive 4: `pacibsp; autibsp; ret`
  assert.equal(verifyLeaf(wordsToBytes([W_PACIBSP, W_AUTIBSP, W_RET]), LEAF_ARM64_PROFILE).ok, true);

  // Negative PAC mismatches: every single one MUST fail closed with `pac-mismatch`!
  const badCases: readonly [string, readonly number[]][] = [
    ["paciasp without autiasp before ret", [W_PACIASP, W_RET]],
    ["autiasp without paciasp", [W_AUTIASP, W_RET]],
    ["paciasp with autibsp (wrong key)", [W_PACIASP, W_AUTIBSP, W_RET]],
    ["paciasp with retab (wrong key)", [W_PACIASP, W_RETAB]],
    ["retaa without paciasp", [W_RETAA]],
    ["double paciasp", [W_PACIASP, W_PACIASP, W_AUTIASP, W_RET]],
    ["paciasp stripped by xpaclri instead of autiasp", [W_PACIASP, W_XPACLRI, W_RET]],
    // cbz x0, +8 (skips paciasp -> merges signed and unsigned states at ret!)
    ["branch merge of signed and unsigned x30", [0xb4000040, W_PACIASP, W_RET]],
  ];
  for (const [label, words] of badCases) {
    const res = verifyLeaf(wordsToBytes(words), LEAF_ARM64_PROFILE);
    assert.equal(res.ok, false, `${label} must fail closed`);
    assert.equal(res.code, "pac-mismatch", `${label}: expected pac-mismatch, got ${res.code} (${res.message})`);
  }

  // Negative PAC return-check regressions: retaa and retab MUST enforce stack balance and callee-saved restores.
  const retAuthCases: readonly [string, readonly number[]][] = [
    ["retaa with unbalanced stack frame", [W_PACIASP, 0xd10043ff, W_RETAA]],
    ["retab with unbalanced stack frame", [W_PACIBSP, 0xd10043ff, W_RETAB]],
    ["retaa with clobbered callee-saved x19", [W_PACIASP, 0xaa0003f3, W_RETAA]],
    ["retab with clobbered callee-saved x19", [W_PACIBSP, 0xaa0003f3, W_RETAB]],
  ];
  for (const [label, words] of retAuthCases) {
    const res = verifyLeaf(wordsToBytes(words), LEAF_ARM64_PROFILE);
    assert.equal(res.ok, false, `${label} must fail closed`);
    assert.equal(res.code, "stack-imbalance", `${label}: expected stack-imbalance, got ${res.code} (${res.message})`);
  }

  // Negative PAC dataflow regression: PAC/AUT/XPAC clear integer facts on x30 so stale x30 cannot satisfy a bounded return contract.
  // sub sp, sp, #16; str x30, [sp]; movz x30, #5; paciasp; mov x0, x30; ldr x30, [sp]; add sp, sp, #16; autiasp; ret
  const stalePacBytes = wordsToBytes([
    0xd10043ff, // sub sp, sp, #16
    0xf90003fe, // str x30, [sp]
    0xd28000be, // movz x30, #5
    W_PACIASP,  // signs x30 -> clears integer fact on x30
    0xaa1e03e0, // mov x0, x30
    0xf94003fe, // ldr x30, [sp]
    0x910043ff, // add sp, sp, #16
    W_AUTIASP,
    W_RET,
  ]);
  const boundedRetContract: RoutineContract = {
    schema: "zerolang-contract-v1",
    id: "test/pac_stale_x30",
    version: "0.0.0",
    target: "linux-aarch64",
    isa_profile: "zerolang-leaf-arm64-v1",
    verification_mode: "self_verified",
    code_sha256: "sha256:" + "0".repeat(64),
    code_bytes: stalePacBytes.length,
    rodata: null,
    allowed_entry_offsets: [0],
    abi: {
      params: [],
      returns: [{ reg: "x0", name: "res", kind: "int", width: 64, signed: false, min: 0, max: 10 }],
      clobbers: ["x0", "x30", "flags"],
      preserves: ["x19", "x20", "x21", "x22", "x23", "x24", "x25", "x26", "x27", "x28", "x29", "sp"],
      stack_bytes: 16,
      stack_align: 16,
    },
    memory: { side_effect_class: "pure", disjoint_pairs: [], writes_only_declared_params: true },
    termination: { kind: "straight_line", max_iterations: null },
  };
  const stalePacRes = verifyLeaf(stalePacBytes, LEAF_ARM64_PROFILE, null, boundedRetContract);
  assert.equal(stalePacRes.ok, false, "paciasp must clear integer facts on x30");
  assert.equal(stalePacRes.code, "return-value", `expected return-value, got ${stalePacRes.code}: ${stalePacRes.message}`);

  // Same for xpaclri:
  const staleXpacBytes = wordsToBytes([
    0xd10043ff,
    0xf90003fe,
    0xd28000be,
    W_XPACLRI,
    0xaa1e03e0,
    0xf94003fe,
    0x910043ff,
    W_RET,
  ]);
  const staleXpacRes = verifyLeaf(staleXpacBytes, LEAF_ARM64_PROFILE, null, {
    ...boundedRetContract,
    code_bytes: staleXpacBytes.length,
  });
  assert.equal(staleXpacRes.ok, false, "xpaclri must clear integer facts on x30");
  assert.equal(staleXpacRes.code, "return-value", `expected return-value, got ${staleXpacRes.code}: ${staleXpacRes.message}`);
});

function writeU16(buf: Uint8Array, at: number, v: number): void {
  buf[at] = v & 0xff;
  buf[at + 1] = (v >>> 8) & 0xff;
}

function writeU32(buf: Uint8Array, at: number, v: number): void {
  buf[at] = v & 0xff;
  buf[at + 1] = (v >>> 8) & 0xff;
  buf[at + 2] = (v >>> 16) & 0xff;
  buf[at + 3] = (v >>> 24) & 0xff;
}

function writeU64(buf: Uint8Array, at: number, v: number): void {
  writeU32(buf, at, v >>> 0);
  writeU32(buf, at + 4, Math.floor(v / 4294967296) >>> 0);
}

function writePhdr(
  buf: Uint8Array,
  idx: number,
  type: number,
  flags: number,
  off: number,
  va: number,
  filesz: number,
  memsz: number,
  align: number,
): void {
  const at = 64 + idx * 56;
  writeU32(buf, at, type);
  writeU32(buf, at + 4, flags);
  writeU64(buf, at + 8, off);
  writeU64(buf, at + 16, va);
  writeU64(buf, at + 24, va);
  writeU64(buf, at + 32, filesz);
  writeU64(buf, at + 40, memsz);
  writeU64(buf, at + 48, align);
}

function buildArm64HardenedElf(opts: {
  rxGap?: number;
  rwGap?: number;
  featureMask?: number;
  includeProperty?: boolean;
  codeWords?: readonly number[];
}): { image: number[]; ranges: AuthoredRange[]; entryVa: number } {
  const rxGap = opts.rxGap ?? 0x10000; // 64 KiB guard gap after RO
  const rwGap = opts.rwGap ?? 0x10000; // 64 KiB guard gap after RX
  const includeProp = opts.includeProperty ?? true;
  const featureMask = opts.featureMask ?? 0x3; // BTI (1) | PAC (2)
  const codeWords = opts.codeWords ?? [W_PACIASP, W_MOV_X0_0, W_RETAA];

  // File layout (all 4 KiB file-aligned, 64 KiB VA gaps!):
  //   RO: file 0x0000..0x1000, VA 0x400000 (holds ELF hdr + 5 phdrs + 32B GNU property note at 0x200)
  //   RX: file 0x1000..0x2000, VA 0x410000 + rxGap
  //   RW: file 0x2000..0x3000, VA rxVa + 0x10000 + rwGap
  const roVa = 0x400000;
  const rxVa = roVa + 0x10000 + rxGap;
  const rwVa = rxVa + 0x10000 + rwGap;
  const noteOff = 0x200;
  const noteSize = 32; // 12B Nhdr + 4B "GNU\0" + 16B desc (4B type + 4B datasz + 4B mask + 4B pad)

  const phnum = includeProp ? 5 : 4;
  const buf = new Uint8Array(0x3000);
  // ELF64 LE EM_AARCH64 ET_EXEC header
  buf.set([0x7f, 0x45, 0x4c, 0x46, 2, 1, 1, 0], 0);
  writeU16(buf, 16, 2); // ET_EXEC
  writeU16(buf, 18, 183); // EM_AARCH64
  writeU32(buf, 20, 1);
  writeU64(buf, 24, rxVa); // e_entry
  writeU64(buf, 32, 64); // e_phoff
  writeU16(buf, 52, 64); // e_ehsize
  writeU16(buf, 54, 56); // e_phentsize
  writeU16(buf, 56, phnum);

  // Program headers: RO, RX, RW, PT_GNU_STACK (NX), [PT_GNU_PROPERTY]
  writePhdr(buf, 0, 1, 4, 0x0000, roVa, 0x1000, 0x1000, 0x1000);
  writePhdr(buf, 1, 1, 5, 0x1000, rxVa, 0x1000, 0x1000, 0x1000);
  writePhdr(buf, 2, 1, 6, 0x2000, rwVa, 0x1000, 0x1000, 0x1000);
  writePhdr(buf, 3, 0x6474e551, 6, 0, 0, 0, 0, 16); // PT_GNU_STACK RW (NX)
  if (includeProp) {
    writePhdr(buf, 4, 0x6474e553, 4, noteOff, roVa + noteOff, noteSize, noteSize, 8);
    // NT_GNU_PROPERTY_TYPE_0 (5), name "GNU\0", GNU_PROPERTY_AARCH64_FEATURE_1_AND (0xc0000000)
    writeU32(buf, noteOff, 4); // namesz
    writeU32(buf, noteOff + 4, 16); // descsz
    writeU32(buf, noteOff + 8, 5); // NT_GNU_PROPERTY_TYPE_0
    buf.set([0x47, 0x4e, 0x55, 0x00], noteOff + 12);
    writeU32(buf, noteOff + 16, 0xc0000000); // GNU_PROPERTY_AARCH64_FEATURE_1_AND
    writeU32(buf, noteOff + 20, 4); // pr_datasz
    writeU32(buf, noteOff + 24, featureMask);
    writeU32(buf, noteOff + 28, 0);
  }

  // Fill RX segment with AArch64 trap word `brk #0` (00 00 20 d4) then write code at 0x1000.
  for (let off = 0x1000; off < 0x2000; off += 4) {
    buf[off] = 0x00;
    buf[off + 1] = 0x00;
    buf[off + 2] = 0x20;
    buf[off + 3] = 0xd4;
  }
  const codeBytes = wordsToBytes(codeWords);
  buf.set(codeBytes, 0x1000);

  const ranges: AuthoredRange[] = [
    {
      range_id: "entry",
      file_offset: 0x1000,
      capacity: 0x1000,
      used_length: codeBytes.length,
      allowed_edges: [0],
    },
  ];
  return { image: Array.from(buf), ranges, entryVa: rxVa };
}

test("arm64 ELF checks: enforces 64 KiB guard gaps and GNU_PROPERTY_AARCH64 BTI/PAC + landing pads", () => {
  // Positive: 64 KiB guard gaps + BTI|PAC property + `bti c; paciasp; ...; retaa` entry
  const good = buildArm64HardenedElf({});
  const ok = verifyElf(good.image, {
    arch: AARCH64_ARCH,
    layout: "standalone",
    ranges: good.ranges,
    requireGuardGaps: true,
    btiPac: "required",
  });
  assert.equal(ok.ok, true, `hardened arm64 ELF must verify: ${ok.code} ${ok.message}`);
  assert.equal(ok.elf.hardening.guard_gaps, true);
  assert.equal(ok.elf.hardening.arm64_bti, true);
  assert.equal(ok.elf.hardening.arm64_pac, true);
  assert.equal(ok.elf.hardening.entry_bti, true);

  // Negative 1: 4 KiB guard gap (< 64 KiB required on AArch64!) fails closed with `elf-guard-gap`!
  const tightGap = buildArm64HardenedElf({ rwGap: 0x1000 });
  const badGap = verifyElf(tightGap.image, {
    arch: AARCH64_ARCH,
    layout: "standalone",
    ranges: tightGap.ranges,
    requireGuardGaps: true,
    btiPac: "required",
  });
  assert.equal(badGap.ok, false);
  assert.equal(badGap.code, "elf-guard-gap");

  // Negative 2: missing PAC bit in GNU_PROPERTY_AARCH64_FEATURE_1_AND fails closed!
  const noPac = buildArm64HardenedElf({ featureMask: 0x1 });
  const badProp = verifyElf(noPac.image, {
    arch: AARCH64_ARCH,
    layout: "standalone",
    ranges: noPac.ranges,
    requireGuardGaps: true,
    btiPac: "required",
  });
  assert.equal(badProp.ok, false);
  assert.equal(badProp.code, "elf-bti-pac");

  // Negative 3: e_entry starts with `nop` instead of `bti c`/`paciasp` fails closed!
  const noEntryBti = buildArm64HardenedElf({ codeWords: [W_NOP, W_MOV_X0_0, W_RET] });
  const badEntry = verifyElf(noEntryBti.image, {
    arch: AARCH64_ARCH,
    layout: "standalone",
    ranges: noEntryBti.ranges,
    requireGuardGaps: true,
    btiPac: "required",
  });
  assert.equal(badEntry.ok, false);
  assert.equal(badEntry.code, "elf-bti-pac");

  // Negative 4: undeclared stray interior `bti c` fails closed with `elf-bti-pac`!
  const strayBti = buildArm64HardenedElf({ codeWords: [W_PACIASP, W_BTI_C, W_MOV_X0_0, W_RETAA] });
  const badStray = verifyElf(strayBti.image, {
    arch: AARCH64_ARCH,
    layout: "standalone",
    ranges: strayBti.ranges,
    requireGuardGaps: true,
    btiPac: "required",
  });
  assert.equal(badStray.ok, false);
  assert.equal(badStray.code, "elf-bti-pac");
});

test("arm64 fuzzing: 5,000 pseudo-random A64 instruction streams and 200 mutated ELF images never crash or disagree with oracle", () => {
  let state = 0x9e3779b9;
  const nextU32 = (): number => {
    state ^= state << 13;
    state ^= state >>> 17;
    state ^= state << 5;
    return state >>> 0;
  };

  // Fuzz 5,000 single/multi-word A64 inputs across full 32-bit encoding space + structured HINT/RET neighborhoods.
  let decodedOk = 0;
  let verifiedOk = 0;
  for (let i = 0; i < 5000; i++) {
    const word =
      i < 500
        ? (0xd5032000 | (nextU32() & 0xfff)) >>> 0 // HINT/BTI/PAC neighborhood
        : i < 1000
        ? (0xd65f0000 | (nextU32() & 0xffff)) >>> 0 // RET/RETAA/RETAB neighborhood
        : nextU32();
    const bytes = wordsToBytes([word, W_RET]);
    const dec = decodeArm64Leaf(bytes);
    if (dec.ok) {
      decodedOk += 1;
      const cc = crossCheckArm64(bytes, dec.insns);
      assert.equal(cc.ok, true, `oracle disagreement on word 0x${word.toString(16)}: ${cc.ok ? "" : cc.message}`);
    }
    const vr = verifyLeaf(bytes, NEON_ARM64_PROFILE);
    if (vr.ok) verifiedOk += 1;
  }
  assert.ok(decodedOk > 100, `expected >100 decoded words, got ${decodedOk}`);
  assert.ok(verifiedOk >= 10, `expected >=10 verified fuzz sequences, got ${verifiedOk}`);

  // Fuzz 200 mutated AArch64 ELF64 images — must NEVER throw; corrupted images fail closed!
  const baseElf = buildArm64HardenedElf({});
  for (let i = 0; i < 200; i++) {
    const mutated = baseElf.image.slice();
    const flips = 1 + (nextU32() % 4);
    for (let f = 0; f < flips; f++) {
      const pos = nextU32() % mutated.length;
      mutated[pos] = ((mutated[pos] as number) ^ (1 + (nextU32() % 255))) & 0xff;
    }
    const res = verifyElf(mutated, {
      arch: AARCH64_ARCH,
      layout: "standalone",
      ranges: baseElf.ranges,
      requireGuardGaps: true,
      btiPac: "required",
    });
    assert.equal(typeof res.ok, "boolean");
    assert.equal(typeof res.code, "string");
  }
});

test("CLI verify-elf and verify --project enforce --bti-pac required and --require-guard-gaps on arm64 ELFs", () => {
  const dir = mkdtempSync(join(tmpdir(), "zl-p5-arm64-cli-"));
  try {
    const writeArm64Proj = (sub: string, built: { image: number[]; ranges: AuthoredRange[] }): { pdir: string; appPath: string } => {
      const pdir = join(dir, sub);
      mkdirSync(join(pdir, "tests"), { recursive: true });
      const appPath = join(pdir, "app");
      writeFileSync(appPath, Uint8Array.from(built.image));
      writeFileSync(join(pdir, "intent.md"), "# arm64 hardened ELF test\n");
      writeFileSync(join(pdir, "tests", "public.json"), '{"cases":[]}\n');
      writeFileSync(
        join(pdir, "project.json"),
        JSON.stringify({
          schema: "zerolang-project-v1",
          target: "linux-aarch64",
          abi: "zerolang-neon-arm64-v1",
          ranges: built.ranges,
        }),
      );
      return { pdir, appPath };
    };

    const good = writeArm64Proj("good", buildArm64HardenedElf({}));
    const rElfOk = runCli([
      "verify-elf",
      "--elf",
      good.appPath,
      "--project",
      good.pdir,
      "--layout",
      "standalone",
      "--require-guard-gaps",
      "--bti-pac",
      "required",
      "--json",
    ]);
    assert.equal(rElfOk.status, 0, rElfOk.stdout + rElfOk.stderr);
    assert.equal((JSON.parse(rElfOk.stdout) as { ok: boolean }).ok, true);

    const rProjOk = runCli([
      "verify",
      "--project",
      good.pdir,
      "--layout",
      "standalone",
      "--require-guard-gaps",
      "--bti-pac",
      "required",
      "--json",
    ]);
    assert.equal(rProjOk.status, 0, rProjOk.stdout + rProjOk.stderr);
    assert.equal((JSON.parse(rProjOk.stdout) as { ok: boolean }).ok, true);

    // Negative: missing PAC feature bit fails closed on CLI `--bti-pac required`
    const noPac = writeArm64Proj("no-pac", buildArm64HardenedElf({ featureMask: 0x1 }));
    const rElfBad = runCli([
      "verify-elf",
      "--elf",
      noPac.appPath,
      "--project",
      noPac.pdir,
      "--layout",
      "standalone",
      "--require-guard-gaps",
      "--bti-pac",
      "required",
      "--json",
    ]);
    assert.equal(rElfBad.status, 1, rElfBad.stdout + rElfBad.stderr);
    assert.equal((JSON.parse(rElfBad.stdout) as { code: string }).code, "elf-bti-pac");

    const rProjBad = runCli([
      "verify",
      "--project",
      noPac.pdir,
      "--layout",
      "standalone",
      "--require-guard-gaps",
      "--bti-pac",
      "required",
      "--json",
    ]);
    assert.equal(rProjBad.status, 1, rProjBad.stdout + rProjBad.stderr);
    assert.equal((JSON.parse(rProjBad.stdout) as { code: string }).code, "elf-bti-pac");

    // Negative: invalid --bti-pac value -> usage error (exit 2)
    const rUsage = runCli([
      "verify-elf",
      "--elf",
      good.appPath,
      "--project",
      good.pdir,
      "--layout",
      "standalone",
      "--bti-pac",
      "strict",
    ]);
    assert.equal(rUsage.status, 2);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
