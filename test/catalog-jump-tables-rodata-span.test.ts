import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

import { CLOSURE_SCHEMA, validateClosureManifest, verifyClosureBundle } from "../src/catalog/closure.ts";
import { DATA_PACK_SCHEMA, validateDataPack } from "../src/catalog/data-pack.ts";
import { parseJson } from "../src/catalog/json.ts";
import { placedRangeProblem, placeInto, readBundle } from "../src/catalog/place.ts";
import { validateContract, type RoutineContract } from "../src/catalog/schema.ts";
import { computeBundleDigest, computeTestsDigest, sha256Buffer, validateBundleDir } from "../src/catalog/validate.ts";
import { verifyCatalogBundle, verifyContractBytes } from "../src/catalog/verify.ts";
import { verifyCatalogBundleIr } from "../src/catalog/verify-ir.ts";
import type { RangeSpec } from "../src/project/project.ts";
import { digestBytes } from "../src/receipt/receipt.ts";
import { spanInterval } from "../src/verify/contract-check.ts";
import { verifyLeaf } from "../src/verify/index.ts";
import { FUNC_V2_PROFILE } from "../src/verify/isa-profile.ts";
import { serializeRoutineContract } from "../src/verify/leaf-cache.ts";

function toHexLines(bytes: readonly number[]): string {
  return bytes.map((b) => b.toString(16).padStart(2, "0")).join(" ") + "\n";
}

function parseContractOrThrow(obj: Record<string, unknown>): RoutineContract {
  const parsed = parseJson(JSON.stringify(obj));
  if (!parsed.ok) throw new Error(parsed.message);
  const checked = validateContract(parsed.value);
  assert.equal(checked.ok, true, checked.ok ? "" : JSON.stringify(checked.errors));
  if (!checked.ok) throw new Error("contract invalid");
  return checked.value;
}

function checkRawContract(obj: Record<string, unknown>) {
  const parsed = parseJson(JSON.stringify(obj));
  if (!parsed.ok) throw new Error(parsed.message);
  return validateContract(parsed.value);
}

function checkRawPack(obj: unknown) {
  const parsed = parseJson(JSON.stringify(obj));
  if (!parsed.ok) throw new Error(parsed.message);
  return validateDataPack(parsed.value);
}

function writeV1Bundle(
  dir: string,
  archDir: "x86_64" | "aarch64",
  contractObj: Record<string, unknown>,
  codeBytes: readonly number[],
  rodataBytes: readonly number[] | null = null,
  publicCasesObj: Record<string, unknown> = { schema: "zerolang-cases-v1", cases: [] },
): void {
  mkdirSync(join(dir, archDir), { recursive: true });
  mkdirSync(join(dir, "tests"), { recursive: true });
  const filesMap: Record<string, string> = {};
  const seal = (rel: string, content: string): void => {
    const buf = Buffer.from(content, "utf8");
    writeFileSync(join(dir, rel), buf);
    filesMap[rel] = sha256Buffer(buf);
  };
  seal("intent.md", "# Test bundle\nStatic verification fixture.\n");
  seal("contract.json", JSON.stringify(contractObj, null, 2) + "\n");
  seal("tests/public.json", JSON.stringify(publicCasesObj, null, 2) + "\n");
  seal(`${archDir}/code.hex`, toHexLines(codeBytes));
  seal(`${archDir}/convention.md`, "# Convention\n");
  seal(`${archDir}/proof-card.md`, "# Proof card\n");
  if (rodataBytes !== null) {
    seal(`${archDir}/rodata.hex`, toHexLines(rodataBytes));
  }
  const entries = Object.entries(filesMap).map(([path, sha256]) => ({ path, sha256 }));
  const manifestObj = {
    schema: "zerolang-manifest-v1",
    id: contractObj.id,
    version: contractObj.version,
    files: filesMap,
    bundle_digest: computeBundleDigest(entries),
    tests_digest: computeTestsDigest(entries),
  };
  writeFileSync(join(dir, "manifest.json"), JSON.stringify(manifestObj, null, 2) + "\n");
}

function writeSealedClosureSet(
  dir: string,
  archDir: "x86_64" | "aarch64",
  id: string,
  target: "linux-x86_64" | "linux-aarch64",
  baseVa: number,
  totalBytes: number,
  slots: readonly {
    slot_id: string;
    offset: number;
    capacity: number;
    bytes: readonly number[];
    contract: Record<string, unknown>;
    rodata_bytes?: readonly number[];
    rodata_va?: number;
  }[],
  edges: readonly { from: string; to: string }[],
): void {
  mkdirSync(join(dir, "src", archDir), { recursive: true });
  mkdirSync(join(dir, "contracts"), { recursive: true });

  const filesMap: Record<string, string> = {};
  const writeAndSeal = (rel: string, content: string): void => {
    const buf = Buffer.from(content, "utf8");
    writeFileSync(join(dir, rel), buf);
    filesMap[rel] = sha256Buffer(buf);
  };
  writeAndSeal("intent.md", `# ${id}\n\nClosure fixture.\n`);

  const slotSpecs: Record<string, unknown>[] = [];
  for (const s of slots) {
    const codeRel = `src/${archDir}/${s.slot_id}.hex`;
    const contractRel = `contracts/${s.slot_id}.json`;
    writeAndSeal(codeRel, toHexLines(s.bytes));
    writeAndSeal(contractRel, JSON.stringify(s.contract, null, 2) + "\n");
    const spec: Record<string, unknown> = {
      slot_id: s.slot_id,
      offset: s.offset,
      capacity: s.capacity,
      code_hex: codeRel,
      contract: contractRel,
      entry_offsets: [0],
    };
    if (s.rodata_bytes !== undefined) {
      const roRel = `src/${archDir}/${s.slot_id}.rodata.hex`;
      writeAndSeal(roRel, toHexLines(s.rodata_bytes));
      spec.rodata_hex = roRel;
    }
    if (s.rodata_va !== undefined) {
      spec.rodata_va = s.rodata_va;
    }
    slotSpecs.push(spec);
  }

  const closureObj = {
    schema: CLOSURE_SCHEMA,
    id,
    version: "0.0.0",
    target,
    base_va: baseVa,
    total_bytes: totalBytes,
    slots: slotSpecs,
    edges,
  };
  writeAndSeal("closure.json", JSON.stringify(closureObj, null, 2) + "\n");

  const entries = Object.entries(filesMap).map(([path, sha256]) => ({ path, sha256 }));
  const manifestObj = {
    schema: "zerolang-manifest-v2",
    kind: "set",
    id,
    version: "0.0.0",
    files: filesMap,
    bundle_digest: computeBundleDigest(entries, "set"),
  };
  writeFileSync(join(dir, "manifest.json"), JSON.stringify(manifestObj, null, 2) + "\n");
}

function writeU16LE(buf: number[], off: number, val: number): void {
  buf[off] = val & 0xff;
  buf[off + 1] = (val >>> 8) & 0xff;
}

function writeU32LE(buf: number[], off: number, val: number): void {
  buf[off] = val & 0xff;
  buf[off + 1] = (val >>> 8) & 0xff;
  buf[off + 2] = (val >>> 16) & 0xff;
  buf[off + 3] = (val >>> 24) & 0xff;
}

function writeU64LE(buf: number[], off: number, val: number): void {
  const lo = val >>> 0;
  const hi = Math.floor(val / 0x100000000) >>> 0;
  writeU32LE(buf, off, lo);
  writeU32LE(buf, off + 4, hi);
}

/**
 * Builds a minimal two-segment ELF64 image:
 * - Segment 0 (RX): file offset 0x1000..0x2000 mapped at `codeSegVa` (0x401000), trap-padded.
 * - Segment 1 (roFlags, default PF_R=4): file offset 0x2000..0x3000 mapped at `roSegVa` (0x402000).
 */
function buildTwoSegElf(opts: {
  readonly machine: 62 | 183;
  readonly codeSegVa: number;
  readonly roSegVa: number;
  readonly roFlags: number;
  readonly roBytes: readonly number[];
  readonly trapByte: number;
}): number[] {
  const img = new Array<number>(0x3000).fill(0);
  // ELF64 header
  img[0] = 0x7f;
  img[1] = 0x45;
  img[2] = 0x4c;
  img[3] = 0x46;
  img[4] = 2; // ELFCLASS64
  img[5] = 1; // ELFDATA2LSB
  img[6] = 1; // EV_CURRENT
  writeU16LE(img, 16, 2); // ET_EXEC
  writeU16LE(img, 18, opts.machine);
  writeU32LE(img, 20, 1);
  writeU64LE(img, 24, opts.codeSegVa);
  writeU64LE(img, 32, 64); // e_phoff
  writeU16LE(img, 52, 64); // e_ehsize
  writeU16LE(img, 54, 56); // e_phentsize
  writeU16LE(img, 56, 2); // e_phnum

  // PHDR 0: PT_LOAD RX (file 0x1000..0x2000 -> codeSegVa)
  const ph0 = 64;
  writeU32LE(img, ph0 + 0, 1); // PT_LOAD
  writeU32LE(img, ph0 + 4, 5); // PF_R | PF_X
  writeU64LE(img, ph0 + 8, 0x1000);
  writeU64LE(img, ph0 + 16, opts.codeSegVa);
  writeU64LE(img, ph0 + 24, opts.codeSegVa);
  writeU64LE(img, ph0 + 32, 0x1000);
  writeU64LE(img, ph0 + 40, 0x1000);
  writeU64LE(img, ph0 + 48, 0x1000);

  // PHDR 1: PT_LOAD roFlags (file 0x2000..0x3000 -> roSegVa)
  const ph1 = 64 + 56;
  writeU32LE(img, ph1 + 0, 1); // PT_LOAD
  writeU32LE(img, ph1 + 4, opts.roFlags);
  writeU64LE(img, ph1 + 8, 0x2000);
  writeU64LE(img, ph1 + 16, opts.roSegVa);
  writeU64LE(img, ph1 + 24, opts.roSegVa);
  writeU64LE(img, ph1 + 32, 0x1000);
  writeU64LE(img, ph1 + 40, 0x1000);
  writeU64LE(img, ph1 + 48, 0x1000);

  if (opts.machine === 183) {
    // AArch64 trap word: brk #0 (0xd4200000 LE = 00 00 20 d4)
    for (let i = 0x1000; i < 0x2000; i += 4) {
      img[i] = 0x00;
      img[i + 1] = 0x00;
      img[i + 2] = 0x20;
      img[i + 3] = 0xd4;
    }
  } else {
    for (let i = 0x1000; i < 0x2000; i++) {
      img[i] = opts.trapByte;
    }
  }

  for (let i = 0; i < opts.roBytes.length; i++) {
    img[0x2000 + i] = opts.roBytes[i]!;
  }
  return img;
}

// ---------------------------------------------------------------------------
// 1. 4 KiB data-pack alignment
// ---------------------------------------------------------------------------
test("data-pack VALID_ALIGN admits 4096 page alignment and refuses invalid alignments", () => {
  const tmp = mkdtempSync(join(tmpdir(), "zl-datapack-4k-"));
  try {
    const packDir = join(tmp, "page_tbl@0.0.0");
    mkdirSync(join(packDir, "data"), { recursive: true });
    const tableBuf = Buffer.alloc(4096, 0x5a);
    const tableSha = sha256Buffer(tableBuf);
    writeFileSync(join(packDir, "data/page.bin"), tableBuf);
    const intentBuf = Buffer.from("# Page aligned table\n", "utf8");
    writeFileSync(join(packDir, "intent.md"), intentBuf);

    const packObj = {
      schema: DATA_PACK_SCHEMA,
      id: "data/page_tbl",
      version: "0.0.0",
      format: "raw-table",
      license: "Apache-2.0",
      upstream_source: "test fixture",
      tables: [
        {
          name: "page",
          path: "data/page.bin",
          sha256: tableSha,
          bytes: 4096,
          align: 4096,
        },
      ],
    };
    const res = checkRawPack(packObj);
    assert.equal(res.ok, true, res.ok ? "" : JSON.stringify(res.errors));
    if (res.ok) {
      assert.equal(res.value.tables[0]!.align, 4096);
    }

    const packBuf = Buffer.from(JSON.stringify(packObj, null, 2) + "\n", "utf8");
    writeFileSync(join(packDir, "data-pack.json"), packBuf);
    const filesMap: Record<string, string> = {
      "intent.md": sha256Buffer(intentBuf),
      "data-pack.json": sha256Buffer(packBuf),
      "data/page.bin": tableSha,
    };
    const entries = Object.entries(filesMap).map(([path, sha256]) => ({ path, sha256 }));
    writeFileSync(
      join(packDir, "manifest.json"),
      JSON.stringify(
        {
          schema: "zerolang-manifest-v2",
          kind: "data",
          id: "data/page_tbl",
          version: "0.0.0",
          files: filesMap,
          bundle_digest: computeBundleDigest(entries, "data"),
        },
        null,
        2,
      ) + "\n",
    );
    const dirCheck = validateBundleDir(packDir);
    assert.equal(dirCheck.ok, true, dirCheck.ok ? "" : JSON.stringify(dirCheck.errors));

    // Negative controls: non-allowlisted alignments stay refused.
    for (const badAlign of [0, 3, 128, 2048, 4095, 8192]) {
      const badRes = checkRawPack({
        ...packObj,
        tables: [{ name: "page", path: "data/page.bin", sha256: tableSha, bytes: 4096, align: badAlign }],
      });
      assert.equal(badRes.ok, false, `align=${String(badAlign)} must be refused`);
    }
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

// ---------------------------------------------------------------------------
// 2. Monotone SpanExpr operators: div_const, shr_const, min, max, align_up
// ---------------------------------------------------------------------------
test("SpanExpr monotone operators validate, evaluate soundly, and fail closed on invalid args or OOB", () => {
  // x86-64: movzx eax, byte ptr [rdi + 15]; ret  (reads byte at offset 15, requires >= 16 bytes)
  const readByte15: readonly number[] = [0x0f, 0xb6, 0x47, 0x0f, 0xc3];
  // x86-64: movzx eax, byte ptr [rdi + 16]; ret  (reads byte at offset 16, requires >= 17 bytes)
  const readByte16: readonly number[] = [0x0f, 0xb6, 0x47, 0x10, 0xc3];

  const makeSpanContract = (bytes: readonly number[], spanExpr: unknown): Record<string, unknown> => ({
    schema: "zerolang-contract-v1",
    id: "test/span_ops",
    version: "0.0.0",
    target: "linux-x86_64",
    isa_profile: "zerolang-func-v2",
    verification_mode: "self_verified",
    code_sha256: sha256Buffer(Buffer.from(bytes)),
    code_bytes: bytes.length,
    rodata: null,
    allowed_entry_offsets: [0],
    abi: {
      params: [
        {
          reg: "rdi",
          name: "buf",
          kind: "ptr",
          access: "read",
          regions: ["buf"],
          span_bytes: spanExpr,
          align: 1,
          nullable: false,
        },
        {
          reg: "rsi",
          name: "n",
          kind: "int",
          width: 64,
          signed: false,
          min: 64,
          max: 256,
        },
      ],
      returns: [{ reg: "rax", name: "out", kind: "int", width: 64, signed: false, min: 0, max: 255 }],
      clobbers: ["rax"],
      preserves: ["rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15", "flags"],
      stack_bytes: 0,
      stack_align: 8,
    },
    memory: { side_effect_class: "pure", disjoint_pairs: [], writes_only_declared_params: true },
    termination: { kind: "straight_line", max_iterations: null },
  });

  // Positive: every monotone operator proves >= 16 bytes for n in [64, 256].
  const positiveSpans: { label: string; expr: unknown; expectedLo: number; expectedHi: number }[] = [
    {
      label: "div_const(n, 4)",
      expr: { op: "div_const", a: { op: "param", reg: "rsi" }, divisor: 4 },
      expectedLo: 16,
      expectedHi: 64,
    },
    {
      label: "shr_const(n, 2)",
      expr: { op: "shr_const", a: { op: "param", reg: "rsi" }, shift: 2 },
      expectedLo: 16,
      expectedHi: 64,
    },
    {
      label: "min(n, 32)",
      expr: { op: "min", a: { op: "param", reg: "rsi" }, b: { op: "const", value: 32 } },
      expectedLo: 32,
      expectedHi: 32,
    },
    {
      label: "max(div_const(n, 8), 16)",
      expr: {
        op: "max",
        a: { op: "div_const", a: { op: "param", reg: "rsi" }, divisor: 8 },
        b: { op: "const", value: 16 },
      },
      expectedLo: 16,
      expectedHi: 32,
    },
    {
      label: "align_up(const(13), 16)",
      expr: { op: "align_up", a: { op: "const", value: 13 }, align: 16 },
      expectedLo: 16,
      expectedHi: 16,
    },
  ];

  const tmp = mkdtempSync(join(tmpdir(), "zl-span-ops-"));
  try {
    for (let i = 0; i < positiveSpans.length; i++) {
      const sp = positiveSpans[i]!;
      const cOkObj = makeSpanContract(readByte15, sp.expr);
      const cOk = parseContractOrThrow(cOkObj);
      const ptrParam = cOk.abi.params[0]!;
      assert.equal(ptrParam.kind, "ptr");
      if (ptrParam.kind === "ptr") {
        const iv = spanInterval(ptrParam.span_bytes, [{ reg: "rsi", lo: 64, hi: 256 }], FUNC_V2_PROFILE);
        assert.deepEqual(iv, { lo: sp.expectedLo, hi: sp.expectedHi }, sp.label);
      }

      const bDir = join(tmp, `ok_${String(i)}`);
      writeV1Bundle(bDir, "x86_64", cOkObj, readByte15);
      const catRes = verifyCatalogBundle(bDir, false);
      assert.equal(catRes.ok, true, `${sp.label} catalog verify failed: ${catRes.code}: ${catRes.message}`);
      const irRes = verifyCatalogBundleIr(bDir);
      assert.equal(irRes.ok, true, `${sp.label} catalog IR verify failed: ${irRes.code}: ${irRes.message}`);
      const leafRes = verifyLeaf(readByte15, FUNC_V2_PROFILE, null, cOk);
      assert.equal(leafRes.ok, true, `${sp.label} verifyLeaf failed: ${leafRes.code}: ${leafRes.message}`);
    }

    // Negative OOB: align_up(const(13), 16) == 16; reading byte 16 MUST fail closed in both verifiers.
    const oobObj = makeSpanContract(readByte16, { op: "align_up", a: { op: "const", value: 13 }, align: 16 });
    const oobDir = join(tmp, "oob_align_up");
    writeV1Bundle(oobDir, "x86_64", oobObj, readByte16);
    assert.equal(verifyCatalogBundle(oobDir, false).ok, false);
    assert.equal(verifyCatalogBundleIr(oobDir).ok, false);

    // Negative OOB: div_const(n, 4) has min 16 for n in [64, 256]; reading byte 16 MUST fail closed.
    const oobDivObj = makeSpanContract(readByte16, { op: "div_const", a: { op: "param", reg: "rsi" }, divisor: 4 });
    const oobDivDir = join(tmp, "oob_div_const");
    writeV1Bundle(oobDivDir, "x86_64", oobDivObj, readByte16);
    assert.equal(verifyCatalogBundle(oobDivDir, false).ok, false);
    assert.equal(verifyCatalogBundleIr(oobDivDir).ok, false);

    // Leaf cache contract serialization distinguishes distinct SpanExpr operators.
    const cDiv = parseContractOrThrow(
      makeSpanContract(readByte15, { op: "div_const", a: { op: "param", reg: "rsi" }, divisor: 4 }),
    );
    const cShr = parseContractOrThrow(
      makeSpanContract(readByte15, { op: "shr_const", a: { op: "param", reg: "rsi" }, shift: 2 }),
    );
    assert.notEqual(serializeRoutineContract(cDiv), serializeRoutineContract(cShr));
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }

  // Negative schema validation for invalid divisors, shifts, and alignments.
  const badSpans: unknown[] = [
    { op: "div_const", a: { op: "param", reg: "rsi" }, divisor: 0 },
    { op: "div_const", a: { op: "param", reg: "rsi" }, divisor: -4 },
    { op: "shr_const", a: { op: "param", reg: "rsi" }, shift: -1 },
    { op: "shr_const", a: { op: "param", reg: "rsi" }, shift: 53 },
    { op: "align_up", a: { op: "param", reg: "rsi" }, align: 0 },
    { op: "align_up", a: { op: "param", reg: "rsi" }, align: 3 },
    { op: "align_up", a: { op: "param", reg: "rsi" }, align: 131072 },
  ];
  for (const badExpr of badSpans) {
    assert.equal(checkRawContract(makeSpanContract(readByte15, badExpr)).ok, false);
  }
});

// ---------------------------------------------------------------------------
// 3. Sealed PC-relative rodata + certified jump tables in catalog verify (x86-64 & AArch64)
// ---------------------------------------------------------------------------
test("catalog verify and verify-ir admit sealed PC-relative rodata and certified jump tables on x86-64 and AArch64, and fail closed on violations", () => {
  const tmp = mkdtempSync(join(tmpdir(), "zl-cat-jt-"));
  try {
    // --- x86-64 switch jump table with pc_rel_offset = 0x1000 ---
    // 00: 48 83 ff 02             cmp rdi, 2
    // 04: 77 1c                   ja  0x22 (default)
    // 06: 48 8d 0d f3 0f 00 00    lea rcx, [rip + 0x0ff3]   ; next_rip=0x0d -> target=0x1000
    // 0d: 48 63 04 b9             movsxd rax, dword [rcx + rdi*4]
    // 11: 48 01 c8                add rax, rcx
    // 14: ff e0                   jmp rax
    // 16: b8 01 00 00 00 c3       case 0: mov eax, 1; ret
    // 1c: b8 02 00 00 00 c3       case 1: mov eax, 2; ret
    // 22: b8 03 00 00 00 c3       case 2/default: mov eax, 3; ret
    const x64JtCode: readonly number[] = [
      0x48, 0x83, 0xff, 0x02,
      0x77, 0x1c,
      0x48, 0x8d, 0x0d, 0xf3, 0x0f, 0x00, 0x00,
      0x48, 0x63, 0x04, 0xb9,
      0x48, 0x01, 0xc8,
      0xff, 0xe0,
      0xb8, 0x01, 0x00, 0x00, 0x00, 0xc3,
      0xb8, 0x02, 0x00, 0x00, 0x00, 0xc3,
      0xb8, 0x03, 0x00, 0x00, 0x00, 0xc3,
    ];
    // rel32s entries relative to tableBaseVa (0x1000):
    // case 0: 0x16 - 0x1000 = -0xfea = 0xfffff016
    // case 1: 0x1c - 0x1000 = -0xfe4 = 0xfffff01c
    // case 2: 0x22 - 0x1000 = -0xfde = 0xfffff022
    const x64JtRo: readonly number[] = [
      0x16, 0xf0, 0xff, 0xff,
      0x1c, 0xf0, 0xff, 0xff,
      0x22, 0xf0, 0xff, 0xff,
      0x00, 0x00, 0x00, 0x00,
    ];

    const makeX64JtContract = (
      code: readonly number[],
      ro: readonly number[] | null,
      pcRelOffset: number | undefined,
      roAlign: 1 | 2 | 4 | 8 | 16 | 32 | 64 = 16,
    ): Record<string, unknown> => ({
      schema: "zerolang-contract-v1",
      id: "test/x64_jt",
      version: "0.0.0",
      target: "linux-x86_64",
      isa_profile: "zerolang-func-v2",
      verification_mode: "self_verified",
      code_sha256: sha256Buffer(Buffer.from(code)),
      code_bytes: code.length,
      rodata:
        ro === null
          ? null
          : {
              sha256: sha256Buffer(Buffer.from(ro)),
              bytes: ro.length,
              align: roAlign,
              ...(pcRelOffset !== undefined ? { pc_rel_offset: pcRelOffset } : {}),
            },
      allowed_entry_offsets: [0],
      abi: {
        params: [{ reg: "rdi", name: "tag", kind: "int", width: 64, signed: false, min: 0, max: 100 }],
        returns: [{ reg: "rax", name: "out", kind: "int", width: 64, signed: false, min: 0, max: 10 }],
        clobbers: ["rax", "rcx", "flags"],
        preserves: ["rbx", "rdx", "rsi", "rdi", "rbp", "rsp", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"],
        stack_bytes: 0,
        stack_align: 8,
      },
      memory: { side_effect_class: "pure", disjoint_pairs: [], writes_only_declared_params: true },
      termination: { kind: "straight_line", max_iterations: null },
    });

    const x64Dir = join(tmp, "x64_jt_ok");
    writeV1Bundle(x64Dir, "x86_64", makeX64JtContract(x64JtCode, x64JtRo, 0x1000), x64JtCode, x64JtRo);
    const x64Cat = verifyCatalogBundle(x64Dir, false);
    assert.equal(x64Cat.ok, true, `x64 catalog verify failed: ${x64Cat.code}: ${x64Cat.message}`);
    const x64Ir = verifyCatalogBundleIr(x64Dir);
    assert.equal(x64Ir.ok, true, `x64 catalog IR verify failed: ${x64Ir.code}: ${x64Ir.message}`);

    // Direct x86-64 RIP-relative read (`movzx eax, byte [rip + disp]; ret`):
    // 00: 0f b6 05 f9 0f 00 00   movzx eax, byte [rip + 0x0ff9]  ; next_rip=0x07 -> target=0x1000
    // 07: c3                     ret
    const x64RipRead: readonly number[] = [0x0f, 0xb6, 0x05, 0xf9, 0x0f, 0x00, 0x00, 0xc3];
    const x64RipRo: readonly number[] = [0x05, 0x00, 0x00, 0x00];
    const x64RipDir = join(tmp, "x64_rip_ok");
    const x64RipContract = makeX64JtContract(x64RipRead, x64RipRo, 0x1000, 4);
    (x64RipContract.abi as { returns: { max: number }[] }).returns[0]!.max = 255;
    writeV1Bundle(x64RipDir, "x86_64", x64RipContract, x64RipRead, x64RipRo);
    assert.equal(verifyCatalogBundle(x64RipDir, false).ok, true);
    assert.equal(verifyCatalogBundleIr(x64RipDir).ok, true);

    // Negative x86-64 1: RIP-relative read WITHOUT pc_rel_offset MUST fail closed (even when
    // targeting immediately after the code bytes where a standalone rodataSegment would land).
    const noPcRelDir = join(tmp, "x64_no_pcrel");
    const noPcRelContract = makeX64JtContract(x64RipRead, x64RipRo, undefined, 4);
    (noPcRelContract.abi as { returns: { max: number }[] }).returns[0]!.max = 255;
    writeV1Bundle(noPcRelDir, "x86_64", noPcRelContract, x64RipRead, x64RipRo);
    assert.equal(verifyCatalogBundle(noPcRelDir, false).ok, false);
    assert.equal(verifyCatalogBundleIr(noPcRelDir).ok, false);

    // 00: 0f b6 05 01 00 00 00   movzx eax, byte [rip + 1]  ; next_rip=0x07 -> target=0x08 (ceil(8/4)*4)
    // 07: c3                     ret
    const x64RipAfterCode: readonly number[] = [0x0f, 0xb6, 0x05, 0x01, 0x00, 0x00, 0x00, 0xc3];
    const noPcRelAdjDir = join(tmp, "x64_no_pcrel_adj");
    const noPcRelAdjContract = makeX64JtContract(x64RipAfterCode, x64RipRo, undefined, 4);
    (noPcRelAdjContract.abi as { returns: { max: number }[] }).returns[0]!.max = 255;
    writeV1Bundle(noPcRelAdjDir, "x86_64", noPcRelAdjContract, x64RipAfterCode, x64RipRo);
    assert.equal(verifyCatalogBundle(noPcRelAdjDir, false).ok, false);
    assert.equal(verifyCatalogBundleIr(noPcRelAdjDir).ok, false);

    // Negative x86-64 2: RIP-relative read past end of rodata MUST fail closed.
    // next_rip=0x07, disp=0x0ffd -> target=0x1004 (past 4-byte rodata at 0x1000..0x1004)
    const x64RipOob: readonly number[] = [0x0f, 0xb6, 0x05, 0xfd, 0x0f, 0x00, 0x00, 0xc3];
    const oobRipDir = join(tmp, "x64_rip_oob");
    const oobRipContract = makeX64JtContract(x64RipOob, x64RipRo, 0x1000, 4);
    (oobRipContract.abi as { returns: { max: number }[] }).returns[0]!.max = 255;
    writeV1Bundle(oobRipDir, "x86_64", oobRipContract, x64RipOob, x64RipRo);
    assert.equal(verifyCatalogBundle(oobRipDir, false).ok, false);
    assert.equal(verifyCatalogBundleIr(oobRipDir).ok, false);

    // Negative x86-64 3: RIP-relative WRITE (`mov byte [rip + 0x0ffa], al; xor eax, eax; ret`) MUST fail closed.
    // 00: 88 05 fa 0f 00 00   mov byte [rip + 0x0ffa], al  (next=6 -> 0x1000)
    // 06: 31 c0               xor eax, eax
    // 08: c3                  ret
    const x64RipWrite: readonly number[] = [0x88, 0x05, 0xfa, 0x0f, 0x00, 0x00, 0x31, 0xc0, 0xc3];
    const writeRipDir = join(tmp, "x64_rip_write");
    writeV1Bundle(writeRipDir, "x86_64", makeX64JtContract(x64RipWrite, x64RipRo, 0x1000, 4), x64RipWrite, x64RipRo);
    assert.equal(verifyCatalogBundle(writeRipDir, false).ok, false);
    assert.equal(verifyCatalogBundleIr(writeRipDir).ok, false);

    // Negative x86-64 4: jump table missing index upper bound (`cmp`/`ja` replaced with `nop`s) MUST fail closed.
    const x64UnboundedCode: readonly number[] = [
      0x90, 0x90, 0x90, 0x90,
      0x90, 0x90,
      0x48, 0x8d, 0x0d, 0xf3, 0x0f, 0x00, 0x00,
      0x48, 0x63, 0x04, 0xb9,
      0x48, 0x01, 0xc8,
      0xff, 0xe0,
      0xb8, 0x01, 0x00, 0x00, 0x00, 0xc3,
      0xb8, 0x02, 0x00, 0x00, 0x00, 0xc3,
      0xb8, 0x03, 0x00, 0x00, 0x00, 0xc3,
    ];
    const unbDir = join(tmp, "x64_jt_unbounded");
    writeV1Bundle(unbDir, "x86_64", makeX64JtContract(x64UnboundedCode, x64JtRo, 0x1000), x64UnboundedCode, x64JtRo);
    const unbCat = verifyCatalogBundle(unbDir, false);
    assert.equal(unbCat.ok, false);
    assert.equal(unbCat.code, "jump-table-unbounded");
    const unbIr = verifyCatalogBundleIr(unbDir);
    assert.equal(unbIr.ok, false);
    assert.equal(unbIr.code, "jump-table-unbounded");

    // Negative x86-64 5: jump table entry targeting mid-instruction interior byte (0x17 instead of 0x16) MUST fail closed.
    const badInteriorRo: readonly number[] = [
      0x17, 0xf0, 0xff, 0xff,
      0x1c, 0xf0, 0xff, 0xff,
      0x22, 0xf0, 0xff, 0xff,
      0x00, 0x00, 0x00, 0x00,
    ];
    const intDir = join(tmp, "x64_jt_interior");
    writeV1Bundle(intDir, "x86_64", makeX64JtContract(x64JtCode, badInteriorRo, 0x1000), x64JtCode, badInteriorRo);
    assert.equal(verifyCatalogBundle(intDir, false).ok, false);
    assert.equal(verifyCatalogBundleIr(intDir).ok, false);

    // Negative x86-64 6: direct verifyContractBytes without rodataBytes MUST fail closed.
    const x64ParsedContract = parseContractOrThrow(makeX64JtContract(x64JtCode, x64JtRo, 0x1000));
    const missingRoRes = verifyContractBytes(x64ParsedContract, x64JtCode, null, null, null, null);
    assert.equal(missingRoRes.ok, false);
    assert.equal(missingRoRes.code, "catalog-digest-mismatch");

    // Negative schema checks on pc_rel_offset: misaligned or overlapping code MUST fail closed.
    assert.equal(checkRawContract(makeX64JtContract(x64JtCode, x64JtRo, 0x1004, 16)).ok, false);
    assert.equal(checkRawContract(makeX64JtContract(x64JtCode, x64JtRo, 0x10, 16)).ok, false);

    // --- AArch64 compact lsl #2 jump table with pc_rel_offset = 0x1000 ---
    // 00: cmp x0, #2               -> f100081f -> 1f 08 00 f1
    // 04: b.hi +0x2c (0x30)        -> 54000168 -> 68 01 00 54
    // 08: adrp x8, #0x1000         -> b0000008 -> 08 00 00 b0  (pageDelta = +1: immlo=1<<29, 0x90000008)
    //     Wait: immlo=1 -> (1<<31)|(1<<29)|(0x10<<24)|8 = 0xb0000008!
    // 0c: add x8, x8, #0           -> 91000108 -> 08 01 00 91
    // 10: ldrb w9, [x8, x0]        -> 38606909 -> 09 69 60 38
    // 14: adr x10, #0x0c (0x20)    -> 1000006a -> 6a 00 00 10  (delta=+12: immlo=0, immhi=3 -> 3<<5 = 0x60 | 10 = 0x6a)
    // 18: add x9, x10, x9, lsl #2  -> 8b090949 -> 49 09 09 8b
    // 1c: br x9                    -> d61f0120 -> 20 01 1f d6
    // 20: movz x0, #1              -> d2800020 -> 20 00 80 d2
    // 24: ret                      -> d65f03c0 -> c0 03 5f d6
    // 28: movz x0, #2              -> d2800040 -> 40 00 80 d2
    // 2c: ret                      -> d65f03c0 -> c0 03 5f d6
    // 30: movz x0, #3              -> d2800060 -> 60 00 80 d2
    // 34: ret                      -> d65f03c0 -> c0 03 5f d6
    const arm64JtCode: readonly number[] = [
      0x1f, 0x08, 0x00, 0xf1,
      0x68, 0x01, 0x00, 0x54,
      0x08, 0x00, 0x00, 0xb0,
      0x08, 0x01, 0x00, 0x91,
      0x09, 0x69, 0x60, 0x38,
      0x6a, 0x00, 0x00, 0x10,
      0x49, 0x09, 0x09, 0x8b,
      0x20, 0x01, 0x1f, 0xd6,
      0x20, 0x00, 0x80, 0xd2,
      0xc0, 0x03, 0x5f, 0xd6,
      0x40, 0x00, 0x80, 0xd2,
      0xc0, 0x03, 0x5f, 0xd6,
      0x60, 0x00, 0x80, 0xd2,
      0xc0, 0x03, 0x5f, 0xd6,
    ];
    // Scaled by 4 from base 0x20: 0 -> 0x20, 2 -> 0x28, 4 -> 0x30
    const arm64JtRo: readonly number[] = [0, 2, 4, 0];
    const arm64Contract: Record<string, unknown> = {
      schema: "zerolang-contract-v1",
      id: "test/arm64_jt",
      version: "0.0.0",
      target: "linux-aarch64",
      isa_profile: "zerolang-func-arm64-v2",
      verification_mode: "self_verified",
      code_sha256: sha256Buffer(Buffer.from(arm64JtCode)),
      code_bytes: arm64JtCode.length,
      rodata: {
        sha256: sha256Buffer(Buffer.from(arm64JtRo)),
        bytes: arm64JtRo.length,
        align: 4,
        pc_rel_offset: 0x1000,
      },
      allowed_entry_offsets: [0],
      abi: {
        params: [{ reg: "x0", name: "tag", kind: "int", width: 64, signed: false, min: 0, max: 100 }],
        returns: [{ reg: "x0", name: "out", kind: "int", width: 64, signed: false, min: 0, max: 10 }],
        clobbers: ["x0", "x8", "x9", "x10", "flags"],
        preserves: [
          "x1", "x2", "x3", "x4", "x5", "x6", "x7",
          "x11", "x12", "x13", "x14", "x15", "x16", "x17", "x18",
          "x19", "x20", "x21", "x22", "x23", "x24", "x25", "x26", "x27", "x28", "x29", "x30", "sp",
        ],
        stack_bytes: 0,
        stack_align: 16,
      },
      memory: { side_effect_class: "pure", disjoint_pairs: [], writes_only_declared_params: true },
      termination: { kind: "straight_line", max_iterations: null },
    };

    const arm64Dir = join(tmp, "arm64_jt_ok");
    writeV1Bundle(arm64Dir, "aarch64", arm64Contract, arm64JtCode, arm64JtRo);
    const armCat = verifyCatalogBundle(arm64Dir, false);
    assert.equal(armCat.ok, true, `arm64 catalog verify failed: ${armCat.code}: ${armCat.message}`);
    const armIr = verifyCatalogBundleIr(arm64Dir);
    assert.equal(armIr.ok, true, `arm64 catalog IR verify failed: ${armIr.code}: ${armIr.message}`);

    // Negative AArch64: entry pointing past code (entry 20 -> 0x20 + 80 = 0x70 > 0x38) MUST fail closed.
    const arm64BadRo: readonly number[] = [0, 2, 20, 0];
    const arm64BadContract: Record<string, unknown> = {
      ...arm64Contract,
      rodata: {
        sha256: sha256Buffer(Buffer.from(arm64BadRo)),
        bytes: arm64BadRo.length,
        align: 4,
        pc_rel_offset: 0x1000,
      },
    };
    const armBadDir = join(tmp, "arm64_jt_bad");
    writeV1Bundle(armBadDir, "aarch64", arm64BadContract, arm64JtCode, arm64BadRo);
    assert.equal(verifyCatalogBundle(armBadDir, false).ok, false);
    assert.equal(verifyCatalogBundleIr(armBadDir).ok, false);

    // Positive end-to-end execution: public cases (`zerolang-catalog-cases-v2`) map sealed
    // PC-relative rodata at `codeVa + pc_rel_offset` and execute jump-table dispatch cleanly.
    const switchCases = {
      schema: "zerolang-catalog-cases-v2",
      cases: [
        { name: "case0", params: { tag: 0 }, returns: { out: 1 } },
        { name: "case1", params: { tag: 1 }, returns: { out: 2 } },
        { name: "case2", params: { tag: 2 }, returns: { out: 3 } },
        { name: "default", params: { tag: 9 }, returns: { out: 3 } },
      ],
    };
    const armExecDir = join(tmp, "arm64_jt_exec");
    writeV1Bundle(armExecDir, "aarch64", arm64Contract, arm64JtCode, arm64JtRo, switchCases);
    const armExecRes = verifyCatalogBundle(armExecDir, true);
    assert.equal(armExecRes.ok, true, `arm64 public cases failed: ${armExecRes.code}: ${armExecRes.message}`);
    assert.equal(armExecRes.cases?.failed, 0);
    assert.equal(armExecRes.cases?.executed, 4);

    const x64ExecDir = join(tmp, "x64_jt_exec");
    writeV1Bundle(x64ExecDir, "x86_64", makeX64JtContract(x64JtCode, x64JtRo, 0x1000), x64JtCode, x64JtRo, switchCases);
    const x64ExecRes = verifyCatalogBundle(x64ExecDir, true);
    assert.equal(x64ExecRes.ok, true, `x64 public cases failed: ${x64ExecRes.code}: ${x64ExecRes.message}`);
    assert.equal(x64ExecRes.cases?.failed, 0);
    if (x64ExecRes.cases !== undefined && x64ExecRes.cases.host === "") {
      assert.equal(x64ExecRes.cases.executed, 4);
    }

    // Negative: audited_syscall_primitive with sealed PC-relative rodata MUST still refuse
    // indirect jumps (`jmp rax` / `br x9`) and unverified AArch64 `adrp` before early return.
    const x64AuditIndCode: readonly number[] = [0x0f, 0x05, 0xff, 0xe0]; // syscall; jmp rax
    const x64AuditBase = makeX64JtContract(x64AuditIndCode, x64RipRo, 0x1000, 4);
    const x64AuditIndContract: Record<string, unknown> = {
      ...x64AuditBase,
      verification_mode: "audited_syscall_primitive",
      abi: {
        ...(x64AuditBase.abi as Record<string, unknown>),
        clobbers: ["rax", "rcx", "r11", "flags"],
        preserves: ["rbx", "rdx", "rsi", "rdi", "rbp", "rsp", "r8", "r9", "r10", "r12", "r13", "r14", "r15"],
      },
      memory: { side_effect_class: "syscall:write", disjoint_pairs: [], writes_only_declared_params: true },
      termination: { kind: "os_blocking", max_iterations: null },
    };
    const x64AuditDir = join(tmp, "x64_audit_ind");
    writeV1Bundle(x64AuditDir, "x86_64", x64AuditIndContract, x64AuditIndCode, x64RipRo);
    const x64AuditCat = verifyCatalogBundle(x64AuditDir, false);
    assert.equal(x64AuditCat.ok, false);
    assert.equal(x64AuditCat.code, "opcode-not-allowed", x64AuditCat.message);
    const x64AuditIr = verifyCatalogBundleIr(x64AuditDir);
    assert.equal(x64AuditIr.ok, false);
    assert.equal(x64AuditIr.code, "opcode-not-allowed", x64AuditIr.message);

    // AArch64: svc #0 (01 00 00 d4); br x9 (20 01 1f d6)
    const armAuditBrCode: readonly number[] = [0x01, 0x00, 0x00, 0xd4, 0x20, 0x01, 0x1f, 0xd6];
    const armAuditBrContract: Record<string, unknown> = {
      ...arm64Contract,
      code_sha256: sha256Buffer(Buffer.from(armAuditBrCode)),
      code_bytes: armAuditBrCode.length,
      verification_mode: "audited_syscall_primitive",
      memory: { side_effect_class: "syscall:write", disjoint_pairs: [], writes_only_declared_params: true },
      termination: { kind: "os_blocking", max_iterations: null },
    };
    const armAuditBrDir = join(tmp, "arm64_audit_br");
    writeV1Bundle(armAuditBrDir, "aarch64", armAuditBrContract, armAuditBrCode, arm64JtRo);
    const armAuditBrCat = verifyCatalogBundle(armAuditBrDir, false);
    assert.equal(armAuditBrCat.ok, false);
    assert.equal(armAuditBrCat.code, "opcode-not-allowed", armAuditBrCat.message);
    const armAuditBrIr = verifyCatalogBundleIr(armAuditBrDir);
    assert.equal(armAuditBrIr.ok, false);
    assert.equal(armAuditBrIr.code, "opcode-not-allowed", armAuditBrIr.message);

    // AArch64: svc #0 (01 00 00 d4); adrp x8, #0x1000 (08 00 00 b0); ret (c0 03 5f d6)
    const armAuditAdrpCode: readonly number[] = [0x01, 0x00, 0x00, 0xd4, 0x08, 0x00, 0x00, 0xb0, 0xc0, 0x03, 0x5f, 0xd6];
    const armAuditAdrpContract: Record<string, unknown> = {
      ...arm64Contract,
      code_sha256: sha256Buffer(Buffer.from(armAuditAdrpCode)),
      code_bytes: armAuditAdrpCode.length,
      verification_mode: "audited_syscall_primitive",
      memory: { side_effect_class: "syscall:write", disjoint_pairs: [], writes_only_declared_params: true },
      termination: { kind: "os_blocking", max_iterations: null },
    };
    const armAuditAdrpDir = join(tmp, "arm64_audit_adrp");
    writeV1Bundle(armAuditAdrpDir, "aarch64", armAuditAdrpContract, armAuditAdrpCode, arm64JtRo);
    const armAuditAdrpCat = verifyCatalogBundle(armAuditAdrpDir, false);
    assert.equal(armAuditAdrpCat.ok, false);
    assert.equal(armAuditAdrpCat.code, "opcode-not-allowed", armAuditAdrpCat.message);
    const armAuditAdrpIr = verifyCatalogBundleIr(armAuditAdrpDir);
    assert.equal(armAuditAdrpIr.ok, false);
    assert.equal(armAuditAdrpIr.code, "opcode-not-allowed", armAuditAdrpIr.message);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

// ---------------------------------------------------------------------------
// 4. Sealed rodata + certified jump tables in closure.ts
// ---------------------------------------------------------------------------
test("verifyClosureBundle admits sealed per-slot rodata and certified jump tables and fails closed on every violation", () => {
  const tmp = mkdtempSync(join(tmpdir(), "zl-closure-jt-"));
  try {
    // Helper slot at base_va + 0x00 = 0x401000:
    // 00: 48 8d 47 01   lea rax, [rdi + 1]
    // 04: c3            ret
    const helperCode: readonly number[] = [0x48, 0x8d, 0x47, 0x01, 0xc3];
    const helperContract: Record<string, unknown> = {
      schema: "zerolang-contract-v1",
      id: "test/helper",
      version: "0.0.0",
      target: "linux-x86_64",
      isa_profile: "zerolang-func-v2",
      verification_mode: "self_verified",
      code_sha256: sha256Buffer(Buffer.from(helperCode)),
      code_bytes: helperCode.length,
      rodata: null,
      allowed_entry_offsets: [0],
      abi: {
        params: [{ reg: "rdi", name: "x", kind: "int", width: 64, signed: false, min: 0, max: 100 }],
        returns: [{ reg: "rax", name: "out", kind: "int", width: 64, signed: false, min: 1, max: 101 }],
        clobbers: ["rax"],
        preserves: ["rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15", "flags"],
        stack_bytes: 0,
        stack_align: 8,
      },
      memory: { side_effect_class: "pure", disjoint_pairs: [], writes_only_declared_params: true },
      termination: { kind: "straight_line", max_iterations: null },
    };

    // Entry slot at base_va + 0x40 = 0x401040, rodata_va = 0x402040 (pc_rel_offset = 0x1000):
    // 00: 48 83 ff 01             cmp rdi, 1
    // 04: 77 1c                   ja  0x22 (default)
    // 06: 48 8d 0d f3 0f 00 00    lea rcx, [rip + 0x0ff3]   ; next=0x40104d -> 0x402040
    // 0d: 48 63 04 b9             movsxd rax, dword [rcx + rdi*4]
    // 11: 48 01 c8                add rax, rcx
    // 14: ff e0                   jmp rax
    // 16: e8 a5 ff ff ff          case 0: call 0x401000 (next=0x40105b -> rel=-0x5b = 0xffffffa5)
    // 1b: c3                      ret
    // 1c: b8 07 00 00 00          case 1: mov eax, 7
    // 21: c3                      ret
    // 22: b8 09 00 00 00          default: mov eax, 9
    // 27: c3                      ret
    const entryCode: readonly number[] = [
      0x48, 0x83, 0xff, 0x01,
      0x77, 0x1c,
      0x48, 0x8d, 0x0d, 0xf3, 0x0f, 0x00, 0x00,
      0x48, 0x63, 0x04, 0xb9,
      0x48, 0x01, 0xc8,
      0xff, 0xe0,
      0xe8, 0xa5, 0xff, 0xff, 0xff,
      0xc3,
      0xb8, 0x07, 0x00, 0x00, 0x00,
      0xc3,
      0xb8, 0x09, 0x00, 0x00, 0x00,
      0xc3,
    ];
    // rel32s from 0x402040:
    // case 0: 0x401056 - 0x402040 = -0xfea = 0xfffff016
    // case 1: 0x40105c - 0x402040 = -0xfe4 = 0xfffff01c
    const entryRo: readonly number[] = [
      0x16, 0xf0, 0xff, 0xff,
      0x1c, 0xf0, 0xff, 0xff,
    ];
    const makeEntryContract = (
      code: readonly number[],
      ro: readonly number[] | null,
      pcRelOffset?: number,
    ): Record<string, unknown> => ({
      schema: "zerolang-contract-v1",
      id: "test/entry",
      version: "0.0.0",
      target: "linux-x86_64",
      isa_profile: "zerolang-func-v2",
      verification_mode: "self_verified",
      code_sha256: sha256Buffer(Buffer.from(code)),
      code_bytes: code.length,
      rodata:
        ro === null
          ? null
          : {
              sha256: sha256Buffer(Buffer.from(ro)),
              bytes: ro.length,
              align: 8,
              ...(pcRelOffset !== undefined ? { pc_rel_offset: pcRelOffset } : {}),
            },
      allowed_entry_offsets: [0],
      abi: {
        params: [{ reg: "rdi", name: "tag", kind: "int", width: 64, signed: false, min: 0, max: 100 }],
        returns: [{ reg: "rax", name: "out", kind: "int", width: 64, signed: false, min: 0, max: 101 }],
        clobbers: ["rax", "rcx", "flags"],
        preserves: ["rbx", "rdx", "rsi", "rdi", "rbp", "rsp", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"],
        stack_bytes: 8,
        stack_align: 8,
      },
      memory: { side_effect_class: "pure", disjoint_pairs: [], writes_only_declared_params: true },
      termination: { kind: "straight_line", max_iterations: null },
    });

    // Positive: closure with jump table + sealed rodata + DAG call to helper!
    const okDir = join(tmp, "ok_closure");
    writeSealedClosureSet(
      okDir,
      "x86_64",
      "test/jt_closure",
      "linux-x86_64",
      0x401000,
      0x100,
      [
        { slot_id: "helper", offset: 0x00, capacity: 0x40, bytes: helperCode, contract: helperContract },
        {
          slot_id: "entry",
          offset: 0x40,
          capacity: 0x40,
          bytes: entryCode,
          contract: makeEntryContract(entryCode, entryRo, 0x1000),
          rodata_bytes: entryRo,
          rodata_va: 0x402040,
        },
      ],
      [{ from: "entry", to: "helper" }],
    );
    const okRes = verifyClosureBundle(okDir);
    assert.equal(okRes.ok, true, okRes.ok ? "" : `${okRes.code} (${okRes.slot_id}): ${okRes.message}`);
    assert.equal(verifyCatalogBundle(okDir, false).ok, true);

    // Negative 1: slot declares rodata without sealing rodata_hex -> closure-rodata-unsealed.
    const unsealedDir = join(tmp, "unsealed_ro");
    writeSealedClosureSet(
      unsealedDir,
      "x86_64",
      "test/jt_closure",
      "linux-x86_64",
      0x401000,
      0x100,
      [
        { slot_id: "helper", offset: 0x00, capacity: 0x40, bytes: helperCode, contract: helperContract },
        {
          slot_id: "entry",
          offset: 0x40,
          capacity: 0x40,
          bytes: entryCode,
          contract: makeEntryContract(entryCode, entryRo, 0x1000),
        },
      ],
      [{ from: "entry", to: "helper" }],
    );
    const unsealedRes = verifyClosureBundle(unsealedDir);
    assert.equal(unsealedRes.ok, false);
    if (!unsealedRes.ok) assert.equal(unsealedRes.code, "closure-rodata-unsealed");

    // Negative 2: rodata_va overlaps executable closure code [0x401000, 0x401100) -> catalog-rodata-mismatch.
    const overlapDir = join(tmp, "overlap_code_ro");
    writeSealedClosureSet(
      overlapDir,
      "x86_64",
      "test/jt_closure",
      "linux-x86_64",
      0x401000,
      0x100,
      [
        { slot_id: "helper", offset: 0x00, capacity: 0x40, bytes: helperCode, contract: helperContract },
        {
          slot_id: "entry",
          offset: 0x40,
          capacity: 0x40,
          bytes: entryCode,
          contract: makeEntryContract(entryCode, entryRo),
          rodata_bytes: entryRo,
          rodata_va: 0x401080,
        },
      ],
      [{ from: "entry", to: "helper" }],
    );
    const overlapRes = verifyClosureBundle(overlapDir);
    assert.equal(overlapRes.ok, false);
    if (!overlapRes.ok) assert.equal(overlapRes.code, "catalog-rodata-mismatch");

    // Negative 3: rodata_va disagrees with entryVa + pc_rel_offset -> catalog-rodata-mismatch.
    const mismatchVaDir = join(tmp, "mismatch_va");
    writeSealedClosureSet(
      mismatchVaDir,
      "x86_64",
      "test/jt_closure",
      "linux-x86_64",
      0x401000,
      0x100,
      [
        { slot_id: "helper", offset: 0x00, capacity: 0x40, bytes: helperCode, contract: helperContract },
        {
          slot_id: "entry",
          offset: 0x40,
          capacity: 0x40,
          bytes: entryCode,
          contract: makeEntryContract(entryCode, entryRo, 0x1000),
          rodata_bytes: entryRo,
          rodata_va: 0x403040,
        },
      ],
      [{ from: "entry", to: "helper" }],
    );
    const mismatchRes = verifyClosureBundle(mismatchVaDir);
    assert.equal(mismatchRes.ok, false);
    if (!mismatchRes.ok) assert.equal(mismatchRes.code, "catalog-rodata-mismatch");

    // Negative 4: indirect call (`call rax`: ff d0; ret) STILL fails closed even with sealed rodata!
    const indCallCode: readonly number[] = [0xff, 0xd0, 0xc3];
    const indCallDir = join(tmp, "ind_call");
    writeSealedClosureSet(
      indCallDir,
      "x86_64",
      "test/jt_closure",
      "linux-x86_64",
      0x401000,
      0x100,
      [
        {
          slot_id: "entry",
          offset: 0x00,
          capacity: 0x40,
          bytes: indCallCode,
          contract: makeEntryContract(indCallCode, entryRo, 0x1000),
          rodata_bytes: entryRo,
          rodata_va: 0x402000,
        },
      ],
      [],
    );
    const indCallRes = verifyClosureBundle(indCallDir);
    assert.equal(indCallRes.ok, false);
    if (!indCallRes.ok) assert.equal(indCallRes.code, "indirect-call-disallowed");

    // Negative 5: schema refuses rodata_va without rodata_hex.
    const parsedBad = parseJson(
      JSON.stringify({
        schema: CLOSURE_SCHEMA,
        id: "test/bad",
        version: "0.0.0",
        target: "linux-x86_64",
        base_va: 0x401000,
        total_bytes: 0x40,
        slots: [
          {
            slot_id: "s0",
            offset: 0,
            capacity: 0x40,
            code_hex: "src/x86_64/s0.hex",
            contract: "contracts/s0.json",
            entry_offsets: [0],
            rodata_va: 0x402000,
          },
        ],
        edges: [],
      }),
    );
    assert.equal(parsedBad.ok, true);
    if (parsedBad.ok) {
      assert.equal(validateClosureManifest(parsedBad.value).ok, false);
    }

    // Negative 6: slot declares rodata + rodata_hex but omits BOTH rodata_va and pc_rel_offset ->
    // MUST fail closed rather than falling back to an unplaced post-code segment in verifyLeaf.
    // 00: 0f b6 05 01 00 00 00   movzx eax, byte [rip + 1]  ; next_rip=0x07 -> target=0x08
    // 07: c3                     ret
    const unplacedRipCode: readonly number[] = [0x0f, 0xb6, 0x05, 0x01, 0x00, 0x00, 0x00, 0xc3];
    const unplacedRo: readonly number[] = [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08];
    const unplacedRoContract = makeEntryContract(unplacedRipCode, unplacedRo);
    (unplacedRoContract.abi as { returns: { max: number }[] }).returns[0]!.max = 255;
    const unplacedDir = join(tmp, "unplaced_closure_ro");
    writeSealedClosureSet(
      unplacedDir,
      "x86_64",
      "test/jt_closure",
      "linux-x86_64",
      0x401000,
      0x100,
      [
        {
          slot_id: "entry",
          offset: 0x00,
          capacity: 0x40,
          bytes: unplacedRipCode,
          contract: unplacedRoContract,
          rodata_bytes: unplacedRo,
        },
      ],
      [],
    );
    const unplacedRes = verifyClosureBundle(unplacedDir);
    assert.equal(unplacedRes.ok, false);
    if (!unplacedRes.ok) assert.equal(unplacedRes.code, "closure-rodata-unsealed");
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

// ---------------------------------------------------------------------------
// 5. Placement verification for sealed fixed-offset PC-relative rodata
// ---------------------------------------------------------------------------
test("placeInto and placedRangeProblem verify sealed PC-relative rodata in strict PF_R ELF segments and fail closed on tamper or W/X overlap", () => {
  const tmp = mkdtempSync(join(tmpdir(), "zl-place-ro-"));
  try {
    // x86-64 bundle with pc_rel_offset = 0x1000 (code at 0x401000 -> rodata at 0x402000).
    const x64RipRead: readonly number[] = [0x0f, 0xb6, 0x05, 0xf9, 0x0f, 0x00, 0x00, 0xc3];
    const x64RipRo: readonly number[] = [0x2a, 0x00, 0x00, 0x00];
    const x64Contract: Record<string, unknown> = {
      schema: "zerolang-contract-v1",
      id: "test/place_pcrel",
      version: "0.0.0",
      target: "linux-x86_64",
      isa_profile: "zerolang-func-v2",
      verification_mode: "self_verified",
      code_sha256: sha256Buffer(Buffer.from(x64RipRead)),
      code_bytes: x64RipRead.length,
      rodata: {
        sha256: sha256Buffer(Buffer.from(x64RipRo)),
        bytes: x64RipRo.length,
        align: 4,
        pc_rel_offset: 0x1000,
      },
      allowed_entry_offsets: [0],
      abi: {
        params: [],
        returns: [{ reg: "rax", name: "out", kind: "int", width: 64, signed: false, min: 0, max: 255 }],
        clobbers: ["rax"],
        preserves: ["rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15", "flags"],
        stack_bytes: 0,
        stack_align: 8,
      },
      memory: { side_effect_class: "pure", disjoint_pairs: [], writes_only_declared_params: true },
      termination: { kind: "straight_line", max_iterations: null },
    };

    const bDir = join(tmp, "place_pcrel@0.0.0");
    writeV1Bundle(bDir, "x86_64", x64Contract, x64RipRead, x64RipRo);
    const loaded = readBundle(bDir);
    assert.equal(loaded.ok, true, loaded.ok ? "" : `${loaded.code}: ${loaded.message}`);
    if (!loaded.ok) return;

    const emptyRange: RangeSpec = {
      range_id: "r_cat",
      file_offset: 0x1000,
      capacity: 0x40,
      used_length: 0,
      allowed_edges: [],
    };

    // Positive: ELF with strict PF_R (4) rodata at 0x402000 containing exact rodata bytes.
    const okElf = buildTwoSegElf({
      machine: 62,
      codeSegVa: 0x401000,
      roSegVa: 0x402000,
      roFlags: 4, // PF_R only
      roBytes: x64RipRo,
      trapByte: 0xcc,
    });
    const placed = placeInto(okElf, emptyRange, loaded);
    assert.equal(placed.ok, true, placed.ok ? "" : `${placed.code}: ${placed.message}`);
    if (placed.ok) {
      assert.equal(placedRangeProblem(placed.app, placed.range, loaded), null);
      // Negative 1: 1-byte tamper of ELF .rodata after placement MUST fail closed.
      const tampered = placed.app.slice();
      tampered[0x2000] = (tampered[0x2000]! ^ 0xff) & 0xff;
      const tamperProb = placedRangeProblem(tampered, placed.range, loaded);
      assert.notEqual(tamperProb, null);
      assert.equal(tamperProb!.code, "catalog-digest-mismatch");
    }

    // Negative 2: writable .rodata segment (PF_R | PF_W = 6) MUST fail closed at placeInto time.
    const rwElf = buildTwoSegElf({
      machine: 62,
      codeSegVa: 0x401000,
      roSegVa: 0x402000,
      roFlags: 6, // PF_R | PF_W
      roBytes: x64RipRo,
      trapByte: 0xcc,
    });
    const rwPlace = placeInto(rwElf, emptyRange, loaded);
    assert.equal(rwPlace.ok, false);
    if (!rwPlace.ok) assert.equal(rwPlace.code, "catalog-rodata-mismatch");

    // Negative 3: executable .rodata segment (PF_R | PF_X = 5) MUST fail closed.
    const rxElf = buildTwoSegElf({
      machine: 62,
      codeSegVa: 0x401000,
      roSegVa: 0x402000,
      roFlags: 5, // PF_R | PF_X
      roBytes: x64RipRo,
      trapByte: 0xcc,
    });
    const rxPlace = placeInto(rxElf, emptyRange, loaded);
    assert.equal(rxPlace.ok, false);
    if (!rxPlace.ok) assert.equal(rxPlace.code, "catalog-rodata-mismatch");

    // Negative 4: .rodata segment at wrong VA (0x403000 instead of 0x402000) MUST fail closed.
    const wrongVaElf = buildTwoSegElf({
      machine: 62,
      codeSegVa: 0x401000,
      roSegVa: 0x403000,
      roFlags: 4,
      roBytes: x64RipRo,
      trapByte: 0xcc,
    });
    const wrongVaPlace = placeInto(wrongVaElf, emptyRange, loaded);
    assert.equal(wrongVaPlace.ok, false);
    if (!wrongVaPlace.ok) assert.equal(wrongVaPlace.code, "catalog-rodata-mismatch");

    // Negative 5: AArch64 adrp bundle placed at non-4096-aligned VA (0x401010) MUST fail closed.
    // 00: adrp x8, #0x1000   -> 08 00 00 b0
    // 04: add x8, x8, #0     -> 08 01 00 91
    // 08: ldrb w0, [x8]      -> 00 01 40 39
    // 0c: ret                -> c0 03 5f d6
    const arm64AdrpCode: readonly number[] = [
      0x08, 0x00, 0x00, 0xb0,
      0x08, 0x01, 0x00, 0x91,
      0x00, 0x01, 0x40, 0x39,
      0xc0, 0x03, 0x5f, 0xd6,
    ];
    const arm64AdrpRo: readonly number[] = [0x07, 0x00, 0x00, 0x00];
    const arm64AdrpContract: Record<string, unknown> = {
      schema: "zerolang-contract-v1",
      id: "test/arm64_adrp",
      version: "0.0.0",
      target: "linux-aarch64",
      isa_profile: "zerolang-func-arm64-v2",
      verification_mode: "self_verified",
      code_sha256: digestBytes(arm64AdrpCode),
      code_bytes: arm64AdrpCode.length,
      rodata: {
        sha256: digestBytes(arm64AdrpRo),
        bytes: arm64AdrpRo.length,
        align: 4,
        pc_rel_offset: 0x1000,
      },
      allowed_entry_offsets: [0],
      abi: {
        params: [],
        returns: [{ reg: "x0", name: "out", kind: "int", width: 32, signed: false, min: 0, max: 4294967295 }],
        clobbers: ["x0", "x8"],
        preserves: [
          "x1", "x2", "x3", "x4", "x5", "x6", "x7",
          "x9", "x10", "x11", "x12", "x13", "x14", "x15", "x16", "x17", "x18",
          "x19", "x20", "x21", "x22", "x23", "x24", "x25", "x26", "x27", "x28", "x29", "x30", "sp", "flags",
        ],
        stack_bytes: 0,
        stack_align: 16,
      },
      memory: { side_effect_class: "pure", disjoint_pairs: [], writes_only_declared_params: true },
      termination: { kind: "straight_line", max_iterations: null },
    };
    const armDir = join(tmp, "arm64_adrp@0.0.0");
    writeV1Bundle(armDir, "aarch64", arm64AdrpContract, arm64AdrpCode, arm64AdrpRo);
    const armLoaded = readBundle(armDir);
    assert.equal(armLoaded.ok, true, armLoaded.ok ? "" : `${armLoaded.code}: ${armLoaded.message}`);
    if (armLoaded.ok) {
      const armElf = buildTwoSegElf({
        machine: 183,
        codeSegVa: 0x401000,
        roSegVa: 0x402000,
        roFlags: 4,
        roBytes: arm64AdrpRo,
        trapByte: 0,
      });
      // Positive at 4096-aligned offset 0x1000 (codeVa = 0x401000)
      const armOk = placeInto(armElf, { ...emptyRange, file_offset: 0x1000 }, armLoaded);
      assert.equal(armOk.ok, true, armOk.ok ? "" : `${armOk.code}: ${armOk.message}`);

      // Negative at non-4096-aligned offset 0x1010 (codeVa = 0x401010)
      const armMisaligned = placeInto(armElf, { ...emptyRange, file_offset: 0x1010 }, armLoaded);
      assert.equal(armMisaligned.ok, false);
      if (!armMisaligned.ok) assert.equal(armMisaligned.code, "catalog-rodata-mismatch");
    }
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});
