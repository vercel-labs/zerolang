import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, it } from "node:test";

import { type RoutineContract } from "../src/catalog/schema.ts";
import { validateBundleDir } from "../src/catalog/validate.ts";
import { verifyCatalogBundle, verifyContractBytes } from "../src/catalog/verify.ts";
import { DEFAULT_LIMITS, runGuest } from "../src/host/guest-exec.ts";
import { parseHexInput } from "../src/verify/parse-hex.ts";
import {
  DEFAULT_LIMITS as WASM_LIMITS,
  callExport,
  decodeWasmModule,
  instantiateModule,
  type WasmValue,
} from "../src/wasm/interp/index.ts";
import { parseWasmTypedArg, serializeWasmValue } from "../src/wasm/trace.ts";
import { qualifyCatalogBundle } from "../src/xplat/index.ts";
import { ROOT, readCatalogContract } from "./harness.ts";

type NativeArch = "x86_64" | "arm64";
type AllArch = "x86_64" | "arm64" | "wasm32";

const ARABIC_BUNDLES: readonly (readonly [string, number])[] = [
  ["catalog/font/arabic_joining_type@0.0.0", 46],
  ["catalog/font/arabic_contextual_forms@0.0.0", 7],
  ["catalog/font/arabic_lam_alef_ligature@0.0.0", 6],
  ["catalog/font/gsub_single_apply@0.0.0", 6],
  ["catalog/font/gsub_ligature_apply@0.0.0", 7],
];

const JT_U = 0;
const JT_R = 1;
const JT_D = 2;
const JT_C = 3;
const JT_T = 4;
const JT_L = 5;

const FORM_NONE = 0;
const FORM_ISOL = 1;
const FORM_INIT = 2;
const FORM_MEDI = 3;
const FORM_FINA = 4;

function isHostUnavailable(error: string): boolean {
  return (
    error === "guest-exec-missing" ||
    error === "guest-build" ||
    error === "arch-mismatch" ||
    error === "namespaces-unavailable" ||
    error === "isolation-unavailable" ||
    error === "guest-spawn" ||
    error === "guest-nonsense" ||
    error === "wsl-missing" ||
    error === "wsl-no-distribution" ||
    error === "wsl-not-wsl2"
  );
}

let cachedX64Probe: { available: boolean; reason: string } | null = null;

function probeNativeX64Guest(): { available: boolean; reason: string } {
  if (cachedX64Probe !== null) return cachedX64Probe;
  const reply = runGuest({
    code: Uint8Array.from([0x31, 0xc0, 0xc3]),
    stdin: new Uint8Array(0),
    limits: DEFAULT_LIMITS,
    maxInput: 4096,
    trace: false,
    maxSteps: 0,
    unverified: true,
    requireNamespaces: true,
    targetArch: "linux-x86_64",
  });
  if (reply.error === "" && reply.run.outcome === "returned") {
    cachedX64Probe = { available: true, reason: "" };
  } else if (isHostUnavailable(reply.error)) {
    cachedX64Probe = { available: false, reason: `native x86-64 guest-exec unavailable: ${reply.error}` };
  } else {
    assert.fail(`unexpected x86-64 guest probe error: ${reply.error}: ${reply.detail}`);
  }
  return cachedX64Probe;
}

const codeCache = new Map<string, Uint8Array>();

function loadFontCode(name: string, arch: AllArch): Uint8Array {
  const key = `${name}:${arch}`;
  const cached = codeCache.get(key);
  if (cached !== undefined) return cached;
  const rel = `catalog/font/${name}@0.0.0/${arch}/code.hex`;
  const parsed = parseHexInput(readFileSync(join(ROOT, rel), "utf8"));
  assert.equal(parsed.ok, true, `failed to parse ${rel}`);
  const bytes = Uint8Array.from(parsed.bytes);
  codeCache.set(key, bytes);
  return bytes;
}

function u64Hex(n: number | bigint): string {
  const v = typeof n === "bigint" ? n : BigInt(n);
  return "0x" + BigInt.asUintN(64, v).toString(16);
}

function packBuffers(buffers: readonly Uint8Array[]): { image: Uint8Array; offsets: number[] } {
  const offsets: number[] = [];
  let total = 16;
  for (const buf of buffers) {
    const aligned = (total + 15) & ~15;
    offsets.push(aligned);
    total = aligned + Math.max(buf.length, 16);
  }
  const image = new Uint8Array(total);
  for (let i = 0; i < buffers.length; i++) {
    image.set(buffers[i]!, offsets[i]!);
  }
  return { image, offsets };
}

function archRegs(arch: NativeArch): readonly [string, string, string, string, string, string] {
  return arch === "arm64" ? ["x0", "x1", "x2", "x3", "x4", "x5"] : ["rdi", "rsi", "rdx", "rcx", "r8", "r9"];
}

function callNative(
  arch: NativeArch,
  name: string,
  buffers: readonly Uint8Array[],
  args: readonly (number | bigint | { buf: number })[],
  rwInput: boolean,
): { result: bigint; buffersAfter: Uint8Array[] } {
  const { image, offsets } = packBuffers(buffers);
  const rnames = archRegs(arch);
  const regs: Record<string, string> = {};
  for (let i = 0; i < args.length; i++) {
    const a = args[i]!;
    if (typeof a === "object") {
      regs[rnames[i]!] = `input+0x${offsets[a.buf]!.toString(16)}`;
    } else {
      regs[rnames[i]!] = u64Hex(a);
    }
  }
  const reply = runGuest({
    code: loadFontCode(name, arch),
    stdin: image,
    limits: DEFAULT_LIMITS,
    maxInput: 1 << 20,
    trace: false,
    maxSteps: 0,
    unverified: true,
    requireNamespaces: true,
    targetArch: arch === "arm64" ? "linux-aarch64" : "linux-x86_64",
    regs,
    rwInput,
    dumpInput: rwInput,
  });
  assert.equal(reply.error, "", `native run failed (${arch} ${name}): ${reply.error}: ${reply.detail}`);
  assert.equal(reply.run.outcome, "returned", `native outcome=${reply.run.outcome} (${arch} ${name}): ${reply.detail}`);
  const after = reply.inputAfter ?? image;
  const buffersAfter = buffers.map((b, idx) => after.slice(offsets[idx]!, offsets[idx]! + b.length));
  return { result: BigInt.asIntN(64, BigInt(reply.run.result)), buffersAfter };
}

function callWasm(
  name: string,
  buffers: readonly Uint8Array[],
  args: readonly (number | bigint | { buf: number })[],
): { result: bigint; buffersAfter: Uint8Array[] } {
  const decoded = decodeWasmModule(loadFontCode(name, "wasm32"));
  assert.equal(decoded.ok, true, `wasm decode failed for ${name}`);
  const inst = instantiateModule(decoded.module, { limits: WASM_LIMITS, imports: [], hooks: null });
  assert.equal(inst.ok, true, `wasm instantiate failed for ${name}`);
  const mem = inst.instance.memories[0]!;
  const { image, offsets } = packBuffers(buffers);
  mem.bytes.set(image, 0);

  const wArgs: WasmValue[] = args.map((a) => {
    const n = typeof a === "object"
      ? offsets[a.buf]! | 0
      : (typeof a === "bigint" ? Number(BigInt.asIntN(32, a)) : a | 0);
    const parsed = parseWasmTypedArg(`i32:${String(n)}`);
    assert.ok(parsed !== null, `parseWasmTypedArg failed for ${String(n)}`);
    return parsed;
  });

  const res = callExport(inst.instance, name, wArgs);
  assert.equal(res.status, "returned", `wasm call failed for ${name}: ${res.status}`);
  const rv = res.values[0]!;
  const ser = serializeWasmValue(rv);
  assert.ok(ser.type === "i32" || ser.type === "i64", `unexpected wasm return type ${ser.type}`);
  const result = BigInt(ser.dec);
  const buffersAfter = buffers.map((b, idx) => mem.bytes.slice(offsets[idx]!, offsets[idx]! + b.length));
  return { result, buffersAfter };
}

function callAny(
  arch: AllArch,
  name: string,
  buffers: readonly Uint8Array[],
  args: readonly (number | bigint | { buf: number })[],
  rwInput: boolean = false,
): { result: bigint; buffersAfter: Uint8Array[] } {
  if (arch === "wasm32") return callWasm(name, buffers, args);
  return callNative(arch, name, buffers, args, rwInput);
}

function u32ArrayBytes(vals: readonly number[]): Uint8Array {
  const buf = new Uint8Array(vals.length * 4);
  const dv = new DataView(buf.buffer);
  for (let i = 0; i < vals.length; i++) dv.setUint32(i * 4, vals[i]! >>> 0, true);
  return buf;
}

function readU32Array(buf: Uint8Array, count?: number): number[] {
  const dv = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  const n = count ?? Math.floor(buf.length / 4);
  const out: number[] = [];
  for (let i = 0; i < n; i++) out.push(dv.getUint32(i * 4, true));
  return out;
}

function be16(vals: readonly number[]): Uint8Array {
  const buf = new Uint8Array(vals.length * 2);
  const dv = new DataView(buf.buffer);
  for (let i = 0; i < vals.length; i++) dv.setUint16(i * 2, vals[i]! & 0xffff, false);
  return buf;
}

function unicodeCodepoints(s: string): number[] {
  const out: number[] = [];
  for (const ch of s) {
    const cp = ch.codePointAt(0);
    if (cp !== undefined) out.push(cp);
  }
  return out;
}

/** Reference Unicode 9.2 Rules R1-R7 oracle for differential checking. */
function refContextualForms(jtypes: readonly number[]): number[] {
  const n = jtypes.length;
  const out = new Array<number>(n).fill(FORM_NONE);
  for (let i = 0; i < n; i++) {
    const jt = jtypes[i]!;
    if (jt === JT_U || jt === JT_C || jt === JT_T || jt > JT_L) {
      out[i] = FORM_NONE;
      continue;
    }
    let prevJt = JT_U;
    for (let p = i - 1; p >= 0; p--) {
      if (jtypes[p]! !== JT_T) {
        prevJt = jtypes[p]!;
        break;
      }
    }
    let nextJt = JT_U;
    for (let q = i + 1; q < n; q++) {
      if (jtypes[q]! !== JT_T) {
        nextJt = jtypes[q]!;
        break;
      }
    }
    const prevLeft = prevJt === JT_D || prevJt === JT_C || prevJt === JT_L;
    const nextRight = nextJt === JT_R || nextJt === JT_D || nextJt === JT_C;
    if (jt === JT_R) {
      out[i] = prevLeft ? FORM_FINA : FORM_ISOL;
    } else if (jt === JT_D) {
      if (prevLeft && nextRight) out[i] = FORM_MEDI;
      else if (prevLeft) out[i] = FORM_FINA;
      else if (nextRight) out[i] = FORM_INIT;
      else out[i] = FORM_ISOL;
    } else if (jt === JT_L) {
      out[i] = nextRight ? FORM_INIT : FORM_ISOL;
    }
  }
  return out;
}

/** Unicode 16.0 ArabicShaping.txt reference ranges for all 448 Arabic codepoints + controls/marks. */
function refArabicJoiningType(cp: number): number {
  if (cp === 0x0640 || cp === 0x200d || (cp >= 0x0883 && cp <= 0x0885)) return JT_C;
  const rRanges: readonly (readonly [number, number])[] = [
    [0x0622, 0x0625], [0x0627, 0x0627], [0x0629, 0x0629], [0x062f, 0x0632],
    [0x0648, 0x0648], [0x0671, 0x0673], [0x0675, 0x0677], [0x0688, 0x0699],
    [0x06c0, 0x06c0], [0x06c3, 0x06cb], [0x06cd, 0x06cd], [0x06cf, 0x06cf],
    [0x06d2, 0x06d3], [0x06d5, 0x06d5], [0x06ee, 0x06ef],
    [0x0759, 0x075b], [0x076b, 0x076c], [0x0771, 0x0771], [0x0773, 0x0774], [0x0778, 0x0779],
    [0x0870, 0x0882], [0x088e, 0x088e], [0x08aa, 0x08ac], [0x08ae, 0x08ae],
    [0x08b1, 0x08b2], [0x08b9, 0x08b9],
  ];
  for (const [s, e] of rRanges) if (cp >= s && cp <= e) return JT_R;

  const dRanges: readonly (readonly [number, number])[] = [
    [0x0620, 0x0620], [0x0626, 0x0626], [0x0628, 0x0628], [0x062a, 0x062e],
    [0x0633, 0x063f], [0x0641, 0x0647], [0x0649, 0x064a], [0x066e, 0x066f],
    [0x0678, 0x0687], [0x069a, 0x06bf], [0x06c1, 0x06c2], [0x06cc, 0x06cc],
    [0x06ce, 0x06ce], [0x06d0, 0x06d1], [0x06fa, 0x06fc], [0x06ff, 0x06ff],
    [0x0750, 0x0758], [0x075c, 0x076a], [0x076d, 0x0770], [0x0772, 0x0772],
    [0x0775, 0x0777], [0x077a, 0x077f],
    [0x0886, 0x0886], [0x0889, 0x088d], [0x08a0, 0x08a9], [0x08af, 0x08b0],
    [0x08b3, 0x08b8], [0x08ba, 0x08c8],
  ];
  for (const [s, e] of dRanges) if (cp >= s && cp <= e) return JT_D;

  const tRanges: readonly (readonly [number, number])[] = [
    [0x0300, 0x036f], [0x0610, 0x061a], [0x061c, 0x061c], [0x064b, 0x065f],
    [0x0670, 0x0670], [0x06d6, 0x06dc], [0x06df, 0x06e4], [0x06e7, 0x06e8],
    [0x06ea, 0x06ed], [0x0897, 0x089f], [0x08ca, 0x08e1], [0x08e3, 0x08ff],
    [0xfe00, 0xfe0f],
  ];
  for (const [s, e] of tRanges) if (cp >= s && cp <= e) return JT_T;
  return JT_U;
}

describe("catalog/font Arabic shaping & OpenType GSUB (5 routines x 3 arches)", () => {
  it("validates, statically verifies, executes live cases, and qualifies all 15 bundles for xplat", () => {
    for (const [rel, expectedCases] of ARABIC_BUNDLES) {
      const rootDir = join(ROOT, rel);
      const valRoot = validateBundleDir(rootDir);
      assert.equal(valRoot.ok, true, `${rel} root validate: ${valRoot.errors.map((e) => e.message).join("; ")}`);

      for (const arch of ["x86_64", "arm64", "wasm32"] as const) {
        const archDir = join(rootDir, arch);
        const valArch = validateBundleDir(archDir);
        assert.equal(valArch.ok, true, `${rel}/${arch} validate: ${valArch.errors.map((e) => e.message).join("; ")}`);
        const verArch = verifyCatalogBundle(archDir, true);
        assert.equal(
          verArch.ok,
          true,
          `${rel}/${arch} verify: ${verArch.code}: ${verArch.message} at ${String(verArch.offset)}`,
        );
        assert.equal(verArch.cases?.failed ?? 0, 0, `${rel}/${arch} cases: ${JSON.stringify(verArch.cases)}`);
        if (arch === "arm64" || arch === "wasm32") {
          assert.equal(
            verArch.cases?.executed ?? 0,
            expectedCases,
            `${rel}/${arch} expected ${String(expectedCases)} live executed cases`,
          );
        }
      }

      const qualX64 = qualifyCatalogBundle(join(rootDir, "x86_64"), join(ROOT, "catalog"));
      assert.equal(qualX64.status, "qualified", `${rel}/x86_64 xplat: ${qualX64.reason_code}: ${qualX64.reason_message}`);
      assert.deepEqual(qualX64.portable_targets, ["linux-x86_64", "win32-x86_64"]);

      const qualArm = qualifyCatalogBundle(join(rootDir, "arm64"), join(ROOT, "catalog"));
      assert.equal(qualArm.status, "qualified", `${rel}/arm64 xplat: ${qualArm.reason_code}: ${qualArm.reason_message}`);
      assert.deepEqual(qualArm.portable_targets, ["linux-aarch64", "darwin-aarch64", "win32-aarch64"]);
    }
  });

  it("arabic_joining_type matches Unicode 16.0 ArabicShaping across all 448 Arabic codepoints + marks/controls on arm64 & wasm32 (and x86_64 when available)", () => {
    const x64 = probeNativeX64Guest();
    const cps: number[] = [];
    for (let cp = 0x0600; cp <= 0x06ff; cp++) cps.push(cp);
    for (let cp = 0x0750; cp <= 0x077f; cp++) cps.push(cp);
    for (let cp = 0x0870; cp <= 0x08ff; cp++) cps.push(cp);
    cps.push(0x0000, 0x0020, 0x0041, 0x02ff, 0x0300, 0x036f, 0x0370, 0x200c, 0x200d, 0xfdff, 0xfe00, 0xfe0f, 0xfe10, 0x10ffff);

    // Exhaustive check on wasm32 + arm64 (fast in-process interpreter/emulator)
    for (const arch of ["arm64", "wasm32"] as const) {
      for (const cp of cps) {
        const expected = refArabicJoiningType(cp);
        const got = Number(callAny(arch, "arabic_joining_type", [], [cp]).result);
        assert.equal(got, expected, `${arch} arabic_joining_type(U+${cp.toString(16).toUpperCase()})`);
      }
    }

    // Representative boundary & every range transition check on live native x86_64 guest
    if (x64.available) {
      const sample = [
        0x0041, 0x0300, 0x036f, 0x0600, 0x0610, 0x061b, 0x061c, 0x0620, 0x0621, 0x0622,
        0x0626, 0x0627, 0x0628, 0x0629, 0x062f, 0x0633, 0x0640, 0x0644, 0x0648, 0x064a,
        0x064e, 0x0660, 0x066e, 0x0670, 0x0671, 0x0674, 0x0675, 0x0678, 0x0688, 0x06a0,
        0x06c0, 0x06c2, 0x06cc, 0x06d2, 0x06d5, 0x06dd, 0x06ee, 0x06ff, 0x0750, 0x0759,
        0x0773, 0x0870, 0x0883, 0x0886, 0x0897, 0x08a0, 0x08e2, 0x08e3, 0x200c, 0x200d,
        0xfe00, 0xfe0f, 0x10ffff,
      ];
      for (const cp of sample) {
        const expected = refArabicJoiningType(cp);
        const got = Number(callAny("x86_64", "arabic_joining_type", [], [cp]).result);
        assert.equal(got, expected, `x86_64 arabic_joining_type(U+${cp.toString(16).toUpperCase()})`);
      }
    }
  });

  it("HarfBuzz-style Arabic contextual shaping + Lam-Alef ligature matches expected forms bit-for-bit across x86_64, arm64, and wasm32", () => {
    const x64 = probeNativeX64Guest();
    const arches: readonly AllArch[] = x64.available ? ["x86_64", "arm64", "wasm32"] : ["arm64", "wasm32"];

    const phrases: readonly {
      name: string;
      text: string;
      expectedForms: readonly number[];
      expectedLigCps: readonly number[];
      expectedLigForms: readonly number[];
    }[] = [
      {
        name: "marhaba",
        text: "مرحبا",
        expectedForms: [FORM_INIT, FORM_FINA, FORM_INIT, FORM_MEDI, FORM_FINA],
        expectedLigCps: unicodeCodepoints("مرحبا"),
        expectedLigForms: [FORM_INIT, FORM_FINA, FORM_INIT, FORM_MEDI, FORM_FINA],
      },
      {
        name: "al_arabiyya",
        text: "العربية",
        expectedForms: [FORM_ISOL, FORM_INIT, FORM_MEDI, FORM_FINA, FORM_INIT, FORM_MEDI, FORM_FINA],
        expectedLigCps: unicodeCodepoints("العربية"),
        expectedLigForms: [FORM_ISOL, FORM_INIT, FORM_MEDI, FORM_FINA, FORM_INIT, FORM_MEDI, FORM_FINA],
      },
      {
        name: "al_salam_with_final_lam_alef",
        text: "السلام",
        // ALEF(ISOL), LAM(INIT), SEEN(MEDI), LAM(MEDI), ALEF(FINA), MEEM(ISOL) -> LAM+ALEF => 0xFEFC (FINA)
        expectedForms: [FORM_ISOL, FORM_INIT, FORM_MEDI, FORM_MEDI, FORM_FINA, FORM_ISOL],
        expectedLigCps: [0x0627, 0x0644, 0x0633, 0xfefc, 0x0645],
        expectedLigForms: [FORM_ISOL, FORM_INIT, FORM_MEDI, FORM_FINA, FORM_ISOL],
      },
      {
        name: "la_with_fatha_and_bila_with_marks",
        text: "\u0644\u064e\u0627 \u0628\u0650\u0644\u064e\u0627",
        expectedForms: [
          FORM_INIT, FORM_NONE, FORM_FINA,
          FORM_NONE,
          FORM_INIT, FORM_NONE, FORM_MEDI, FORM_NONE, FORM_FINA,
        ],
        expectedLigCps: [0xfefb, 0x064e, 0x0020, 0x0628, 0x0650, 0xfefc, 0x064e],
        expectedLigForms: [FORM_ISOL, FORM_NONE, FORM_NONE, FORM_INIT, FORM_NONE, FORM_FINA, FORM_NONE],
      },
      {
        name: "all_four_lam_alef_isol_and_fina",
        text: "\u0644\u0622\u0628\u0644\u0622\u0644\u0623\u0628\u0644\u0623\u0644\u0625\u0628\u0644\u0625\u0644\u0627\u0628\u0644\u0627",
        expectedForms: [
          FORM_INIT, FORM_FINA, FORM_INIT, FORM_MEDI, FORM_FINA,
          FORM_INIT, FORM_FINA, FORM_INIT, FORM_MEDI, FORM_FINA,
          FORM_INIT, FORM_FINA, FORM_INIT, FORM_MEDI, FORM_FINA,
          FORM_INIT, FORM_FINA, FORM_INIT, FORM_MEDI, FORM_FINA,
        ],
        expectedLigCps: [
          0xfef5, 0x0628, 0xfef6,
          0xfef7, 0x0628, 0xfef8,
          0xfef9, 0x0628, 0xfefa,
          0xfefb, 0x0628, 0xfefc,
        ],
        expectedLigForms: [
          FORM_ISOL, FORM_INIT, FORM_FINA,
          FORM_ISOL, FORM_INIT, FORM_FINA,
          FORM_ISOL, FORM_INIT, FORM_FINA,
          FORM_ISOL, FORM_INIT, FORM_FINA,
        ],
      },
      {
        name: "zwnj_and_zwj_controls",
        text: "\u0644\u200c\u0627 \u0644\u200d\u0627 \u200d\u0628\u200d \u0628\u0640\u0628",
        expectedForms: [
          FORM_ISOL, FORM_NONE, FORM_ISOL, FORM_NONE,
          FORM_INIT, FORM_NONE, FORM_FINA, FORM_NONE,
          FORM_NONE, FORM_MEDI, FORM_NONE, FORM_NONE,
          FORM_INIT, FORM_NONE, FORM_FINA,
        ],
        expectedLigCps: unicodeCodepoints("\u0644\u200c\u0627 \u0644\u200d\u0627 \u200d\u0628\u200d \u0628\u0640\u0628"),
        expectedLigForms: [
          FORM_ISOL, FORM_NONE, FORM_ISOL, FORM_NONE,
          FORM_INIT, FORM_NONE, FORM_FINA, FORM_NONE,
          FORM_NONE, FORM_MEDI, FORM_NONE, FORM_NONE,
          FORM_INIT, FORM_NONE, FORM_FINA,
        ],
      },
    ];

    for (const phrase of phrases) {
      const cps = unicodeCodepoints(phrase.text);
      const refJts = cps.map(refArabicJoiningType);
      assert.deepEqual(refContextualForms(refJts), phrase.expectedForms, `oracle mismatch for ${phrase.name}`);

      const digests: Record<string, string> = {};
      for (const arch of arches) {
        // Step 1: arabic_joining_type per codepoint
        const jts = new Uint8Array(cps.length);
        for (let i = 0; i < cps.length; i++) {
          jts[i] = Number(callAny(arch, "arabic_joining_type", [], [cps[i]!]).result);
        }
        assert.deepEqual(Array.from(jts), refJts, `${arch} joining types for ${phrase.name}`);

        // Step 2: arabic_contextual_forms
        const rForms = callAny(
          arch,
          "arabic_contextual_forms",
          [new Uint8Array(cps.length), jts],
          [{ buf: 0 }, { buf: 1 }, cps.length],
          true,
        );
        assert.equal(Number(rForms.result), cps.length);
        const forms = rForms.buffersAfter[0]!;
        assert.deepEqual(Array.from(forms), phrase.expectedForms, `${arch} contextual forms for ${phrase.name}`);

        // Step 3: arabic_lam_alef_ligature
        const rLig = callAny(
          arch,
          "arabic_lam_alef_ligature",
          [new Uint8Array(cps.length * 4), new Uint8Array(cps.length), u32ArrayBytes(cps), forms],
          [{ buf: 0 }, { buf: 1 }, { buf: 2 }, { buf: 3 }, cps.length],
          true,
        );
        const outLen = Number(rLig.result);
        assert.equal(outLen, phrase.expectedLigCps.length, `${arch} lam-alef outLen for ${phrase.name}`);
        const outCps = readU32Array(rLig.buffersAfter[0]!, outLen);
        const outForms = Array.from(rLig.buffersAfter[1]!.slice(0, outLen));
        assert.deepEqual(outCps, phrase.expectedLigCps, `${arch} lam-alef cps for ${phrase.name}`);
        assert.deepEqual(outForms, phrase.expectedLigForms, `${arch} lam-alef forms for ${phrase.name}`);

        digests[arch] = `${outLen}|${outCps.join(",")}|${outForms.join(",")}`;
      }
      for (let i = 1; i < arches.length; i++) {
        assert.equal(digests[arches[i]!], digests[arches[0]!], `${phrase.name}: ${arches[i]} must match ${arches[0]}`);
      }
    }
  });

  it("full OpenType GSUB Arabic pipeline (joining -> forms -> isol/init/medi/fina SingleSubst -> rlig LigatureSubst IgnoreMarks) matches across all 3 arches", () => {
    const x64 = probeNativeX64Guest();
    const arches: readonly AllArch[] = x64.available ? ["x86_64", "arm64", "wasm32"] : ["arm64", "wasm32"];

    // Word: "بِلَا" = BEH(0628) + KASRA(0650) + LAM(0644) + FATHA(064E) + ALEF(0627) + " " + MEEM(0645)
    // Synthetic font base GIDs: BEH=10, LAM=11, ALEF=12, MEEM=13, KASRA=50, FATHA=51, SPACE=1
    // GSUB features:
    //   isol (Form 1, SingleSubst Format 1 delta=+100, Coverage Format 2 10..13): GID -> GID + 100
    //   init (Form 2, SingleSubst Format 1 delta=+200, Coverage Format 2 10..13): GID -> GID + 200
    //   medi (Form 3, SingleSubst Format 2 array [310, 311, 313], Coverage Format 1 [10, 11, 13])
    //   fina (Form 4, SingleSubst Format 1 delta=+400, Coverage Format 2 10..13): GID -> GID + 400
    //   rlig (LigatureSubst Format 1, IgnoreMarks=1):
    //     LAM.init (211) + ALEF.fina (412) -> LAM_ALEF.isol (501)
    //     LAM.medi (311) + ALEF.fina (412) -> LAM_ALEF.fina (502)
    const cps = [0x0628, 0x0650, 0x0644, 0x064e, 0x0627, 0x0020, 0x0645];
    const baseGids = [10, 50, 11, 51, 12, 1, 13];

    const subIsol = be16([1, 6, 100, 2, 1, 10, 13, 0]);
    const subInit = be16([1, 6, 200, 2, 1, 10, 13, 0]);
    const subMedi = be16([2, 12, 3, 310, 311, 313, 1, 3, 10, 11, 13]);
    const subFina = be16([1, 6, 400, 2, 1, 10, 13, 0]);
    const subRlig = be16([
      1, 10, 2, 18, 28,           // header + 2 ligSetOffsets (18, 28)
      1, 2, 211, 311,             // Coverage1: [211 (LAM.init), 311 (LAM.medi)]
      1, 4, 501, 2, 412,          // LigSet0 at 18: 211 + 412 -> 501
      1, 4, 502, 2, 412,          // LigSet1 at 28: 311 + 412 -> 502
    ]);

    // Expected after isol/init/medi/fina:
    //   BEH(INIT)->210, KASRA(NONE)->50, LAM(MEDI)->311, FATHA(NONE)->51, ALEF(FINA)->412, SPACE->1, MEEM(ISOL)->113
    // Expected after rlig (IgnoreMarks=1):
    //   BEH.init(210), KASRA(50), LAM_ALEF.fina(502), FATHA(51), SPACE(1), MEEM.isol(113) (len=6)
    const expectedAfterSingle = [210, 50, 311, 51, 412, 1, 113];
    const expectedFinalGids = [210, 50, 502, 51, 1, 113];
    const expectedFinalForms = [FORM_INIT, FORM_NONE, FORM_MEDI, FORM_NONE, FORM_NONE, FORM_ISOL];

    for (const arch of arches) {
      const jts = new Uint8Array(cps.length);
      for (let i = 0; i < cps.length; i++) {
        jts[i] = Number(callAny(arch, "arabic_joining_type", [], [cps[i]!]).result);
      }
      const rForms = callAny(
        arch,
        "arabic_contextual_forms",
        [new Uint8Array(cps.length), jts],
        [{ buf: 0 }, { buf: 1 }, cps.length],
        true,
      );
      const forms = rForms.buffersAfter[0]!;

      let gidsBuf = u32ArrayBytes(baseGids);
      const featureSubs: readonly (readonly [number, Uint8Array, number])[] = [
        [FORM_ISOL, subIsol, 1],
        [FORM_INIT, subInit, 1],
        [FORM_MEDI, subMedi, 1],
        [FORM_FINA, subFina, 1],
      ];
      for (const [targetForm, sub, expectedCount] of featureSubs) {
        const rSub = callAny(
          arch,
          "gsub_single_apply",
          [gidsBuf, forms, sub],
          [{ buf: 0 }, { buf: 1 }, cps.length, targetForm, { buf: 2 }, sub.length],
          true,
        );
        assert.equal(Number(rSub.result), expectedCount, `${arch} gsub_single_apply form=${targetForm}`);
        gidsBuf = rSub.buffersAfter[0]!;
      }
      assert.deepEqual(readU32Array(gidsBuf), expectedAfterSingle, `${arch} after single subst`);

      const rLig = callAny(
        arch,
        "gsub_ligature_apply",
        [gidsBuf, forms, subRlig],
        [{ buf: 0 }, { buf: 1 }, cps.length, 1, { buf: 2 }, subRlig.length],
        true,
      );
      const finalLen = Number(rLig.result);
      assert.equal(finalLen, expectedFinalGids.length, `${arch} rlig out_len`);
      assert.deepEqual(readU32Array(rLig.buffersAfter[0]!, finalLen), expectedFinalGids, `${arch} rlig final gids`);
      assert.deepEqual(Array.from(rLig.buffersAfter[1]!.slice(0, finalLen)), expectedFinalForms, `${arch} rlig final forms`);
    }
  });

  it("negative: fails closed on shrunk spans, tampered code bytes, and malformed GSUB tables", () => {
    {
      const dir = join(ROOT, "catalog/font/arabic_contextual_forms@0.0.0/x86_64");
      const hex = parseHexInput(readFileSync(join(dir, "code.hex"), "utf8"));
      assert.equal(hex.ok, true);
      if (!hex.ok) return;
      const shrunk = readCatalogContract<RoutineContract>(dir);
      (shrunk.abi.params[0] as unknown as { span_bytes: unknown }).span_bytes = { op: "const", value: 4 };
      const res = verifyContractBytes(shrunk, hex.bytes);
      assert.equal(res.ok, false);
      assert.equal(res.code, "illegal-memory-access");
    }
    {
      const dir = join(ROOT, "catalog/font/gsub_single_apply@0.0.0/arm64");
      const hex = parseHexInput(readFileSync(join(dir, "code.hex"), "utf8"));
      assert.equal(hex.ok, true);
      if (!hex.ok) return;
      const shrunk = readCatalogContract<RoutineContract>(dir);
      (shrunk.abi.params[4] as unknown as { span_bytes: unknown }).span_bytes = { op: "const", value: 4 };
      const res = verifyContractBytes(shrunk, hex.bytes);
      assert.equal(res.ok, false);
      assert.equal(res.code, "illegal-memory-access");
    }
    {
      const dir = join(ROOT, "catalog/font/gsub_ligature_apply@0.0.0/arm64");
      const hex = parseHexInput(readFileSync(join(dir, "code.hex"), "utf8"));
      assert.equal(hex.ok, true);
      if (!hex.ok) return;
      const contract = readCatalogContract<RoutineContract>(dir);
      const bad = [...hex.bytes];
      bad[0] = (bad[0] ?? 0) ^ 0x01;
      assert.equal(verifyContractBytes(contract, bad).ok, false);
    }
    // Malformed componentCount=1 in GSUB LigatureSubst must fail closed (-1) across all arches
    const badComp1 = be16([1, 8, 1, 16, 1, 1, 10, 1, 4, 99, 1]);
    // Summed ligSetOff + ligOff = 0x0010 + 0xfff0 = 0x10000 must not wrap mod 65536 into offset 0
    const badWrapOff = be16([1, 8, 1, 16, 1, 1, 10, 0, 1, 0xfff0, 99, 2, 11]);
    const x64 = probeNativeX64Guest();
    const negArches: readonly AllArch[] = x64.available ? ["x86_64", "arm64", "wasm32"] : ["arm64", "wasm32"];
    for (const arch of negArches) {
      const r = callAny(
        arch,
        "gsub_ligature_apply",
        [u32ArrayBytes([10, 11]), Uint8Array.from([2, 4]), badComp1],
        [{ buf: 0 }, { buf: 1 }, 2, 0, { buf: 2 }, badComp1.length],
        true,
      );
      assert.equal(Number(r.result), -1, `${arch} must reject componentCount=1`);

      const rWrap = callAny(
        arch,
        "gsub_ligature_apply",
        [u32ArrayBytes([10, 11]), Uint8Array.from([2, 4]), badWrapOff],
        [{ buf: 0 }, { buf: 1 }, 2, 0, { buf: 2 }, badWrapOff.length],
        true,
      );
      assert.equal(Number(rWrap.result), -1, `${arch} must reject 16-bit wrapped ligature offset`);

      // LigatureSet with 65 candidates (> 64 cap) must fail closed (-1); 64 candidates (at cap) must succeed
      const lig65 = be16([1, 8, 1, 14, 1, 1, 10, 65, ...new Array<number>(65).fill(132), 900, 2, 11]);
      const r65 = callAny(
        arch,
        "gsub_ligature_apply",
        [u32ArrayBytes([10, 11]), Uint8Array.from([2, 4]), lig65],
        [{ buf: 0 }, { buf: 1 }, 2, 0, { buf: 2 }, lig65.length],
        true,
      );
      assert.equal(Number(r65.result), -1, `${arch} must reject ligatureCount=65 (> 64 cap)`);

      const lig64 = be16([1, 8, 1, 14, 1, 1, 10, 64, ...new Array<number>(64).fill(130), 900, 2, 11]);
      const r64 = callAny(
        arch,
        "gsub_ligature_apply",
        [u32ArrayBytes([10, 11]), Uint8Array.from([2, 4]), lig64],
        [{ buf: 0 }, { buf: 1 }, 2, 0, { buf: 2 }, lig64.length],
        true,
      );
      assert.equal(Number(r64.result), 1, `${arch} must accept ligatureCount=64 (at cap)`);
      assert.deepEqual(readU32Array(r64.buffersAfter[0]!, 1), [900], `${arch} ligatureCount=64 substitution`);
    }
  });

  it("proves arabic_joining_type (x86_64, arm64, wasm32) and arabic_contextual_forms (x86_64) live when Z3 is available", (t) => {
    try {
      execFileSync("z3", ["--version"], { stdio: "pipe" });
    } catch {
      t.skip("z3 not available on PATH");
      return;
    }
    const tmp = mkdtempSync(join(tmpdir(), "zl-arabic-z3-"));
    try {
      const nativeTargets: readonly (readonly [string, "x86_64" | "arm64", string])[] = [
        ["arabic_joining_type", "x86_64", "linux-x86_64"],
        ["arabic_joining_type", "arm64", "linux-aarch64"],
        ["arabic_contextual_forms", "x86_64", "linux-x86_64"],
      ];
      for (const [name, arch, target] of nativeTargets) {
        const dir = join(ROOT, "catalog", "font", `${name}@0.0.0`, arch);
        const out = JSON.parse(
          execFileSync(
            "node",
            ["src/cli.ts", "prove", "--target", target, "--dir", dir, "--solver", "z3", "--json"],
            { cwd: ROOT, encoding: "utf8" },
          ),
        ) as { verdict: string };
        assert.equal(out.verdict, "PROVED", `${name}/${arch} expected PROVED`);
      }

      const ajtWasmHex = readFileSync(join(ROOT, "catalog/font/arabic_joining_type@0.0.0/wasm32/code.hex"), "utf8");
      const parsed = parseHexInput(ajtWasmHex);
      assert.equal(parsed.ok, true);
      if (!parsed.ok) return;
      const wasmPath = join(tmp, "arabic_joining_type.wasm");
      writeFileSync(wasmPath, Buffer.from(parsed.bytes));
      const outW = JSON.parse(
        execFileSync(
          "node",
          [
            "src/cli.ts",
            "prove",
            "--target",
            "wasm32",
            "--wasm",
            wasmPath,
            "--func",
            "arabic_joining_type",
            "--spec",
            join(ROOT, "catalog/font/arabic_joining_type@0.0.0/wasm32/spec.json"),
            "--solver",
            "z3",
            "--json",
          ],
          { cwd: ROOT, encoding: "utf8" },
        ),
      ) as { verdict: string };
      assert.equal(outW.verdict, "PROVED", "arabic_joining_type/wasm32 expected PROVED");
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  });
});
