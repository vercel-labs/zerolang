import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, it } from "node:test";

import { validateBundleDir } from "../src/catalog/validate.ts";
import { verifyCatalogBundle } from "../src/catalog/verify.ts";
import { DEFAULT_LIMITS, runGuest } from "../src/host/guest-exec.ts";
import { parseHexInput } from "../src/verify/parse-hex.ts";
import { decodeWasmModule as decodeWasmModuleAst } from "../src/wasm/decode.ts";
import {
  DEFAULT_LIMITS as WASM_LIMITS,
  VAL_I32,
  callExport,
  decodeWasmModule,
  i32Val,
  instantiateModule,
  type WasmValue,
} from "../src/wasm/interp/index.ts";
import { qualifyCatalogBundle } from "../src/xplat/index.ts";
import { ROOT } from "./harness.ts";

type NativeArch = "x86_64" | "arm64";
type AllArch = "x86_64" | "arm64" | "wasm32";

const BIDI_ROUTINES = [
  "class_lookup",
  "bracket_lookup",
  "paragraph_level",
  "explicit_levels",
  "resolve_weak_neutral",
  "implicit_levels",
  "l2_reorder",
] as const;

const PROVED_ROUTINES = [
  "class_lookup",
  "bracket_lookup",
  "paragraph_level",
] as const;

function loadHexBytes(relPath: string): Uint8Array {
  const parsed = parseHexInput(readFileSync(join(ROOT, relPath), "utf8"));
  assert.equal(parsed.ok, true, `parseHexInput failed for ${relPath}`);
  return Uint8Array.from(parsed.bytes);
}

const CLS_TABLE = loadHexBytes("catalog/bidi/class_lookup@0.0.0/x86_64/rodata.hex");
const BRK_TABLE = loadHexBytes("catalog/bidi/bracket_lookup@0.0.0/x86_64/rodata.hex");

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

function callNative(
  arch: NativeArch,
  routine: string,
  buffers: readonly Uint8Array[],
  args: readonly (number | { buf: number })[],
  rwInput: boolean = false,
): { result: number; buffers: Uint8Array[] } {
  const rnames = arch === "arm64"
    ? ["x0", "x1", "x2", "x3", "x4", "x5"]
    : ["rdi", "rsi", "rdx", "rcx", "r8", "r9"];
  const { image, offsets } = packBuffers(buffers);
  const regs: Record<string, string> = {};
  for (let i = 0; i < args.length; i++) {
    const a = args[i]!;
    regs[rnames[i]!] = typeof a === "object" ? `input+0x${offsets[a.buf]!.toString(16)}` : u64Hex(a);
  }
  const reply = runGuest({
    code: loadHexBytes(`catalog/bidi/${routine}@0.0.0/${arch}/code.hex`),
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
  assert.equal(reply.error, "", `${arch} ${routine} error: ${reply.error}: ${reply.detail}`);
  assert.equal(reply.run.outcome, "returned", `${arch} ${routine} outcome=${reply.run.outcome}: ${reply.detail}`);
  const after = reply.inputAfter ?? image;
  return {
    result: Number(BigInt.asIntN(64, BigInt(reply.run.result))),
    buffers: buffers.map((b, idx) => after.slice(offsets[idx]!, offsets[idx]! + b.length)),
  };
}

function callWasm(
  routine: string,
  buffers: readonly Uint8Array[],
  args: readonly (number | { buf: number })[],
): { result: number; buffers: Uint8Array[] } {
  const decoded = decodeWasmModule(loadHexBytes(`catalog/bidi/${routine}@0.0.0/wasm32/code.hex`));
  assert.equal(decoded.ok, true, `decode wasm32 ${routine}`);
  const inst = instantiateModule(decoded.module, { limits: WASM_LIMITS, imports: [], hooks: null });
  assert.equal(inst.ok, true, `instantiate wasm32 ${routine}`);
  const mem = inst.instance.memories[0]!;
  const { image, offsets } = packBuffers(buffers);
  mem.bytes.set(image, 0);
  const wArgs: WasmValue[] = args.map((a) => i32Val((typeof a === "object" ? offsets[a.buf]! : a) | 0));
  const res = callExport(inst.instance, routine, wArgs);
  assert.equal(res.status, "returned", `wasm32 ${routine} status=${res.status}`);
  assert.equal(res.values[0]?.tag, VAL_I32);
  return {
    result: res.values[0]!.a | 0,
    buffers: buffers.map((b, idx) => mem.bytes.slice(offsets[idx]!, offsets[idx]! + b.length)),
  };
}

function callAny(
  arch: AllArch,
  routine: string,
  buffers: readonly Uint8Array[],
  args: readonly (number | { buf: number })[],
  rwInput: boolean = false,
): { result: number; buffers: Uint8Array[] } {
  return arch === "wasm32" ? callWasm(routine, buffers, args) : callNative(arch, routine, buffers, args, rwInput);
}

function runBidiPipeline(
  arch: AllArch,
  cps: readonly number[],
  mode: number,
): { paraLevel: number; levels: number[]; order: number[] } {
  const n = cps.length;
  const orig = new Uint8Array(n);
  const brks = new Uint8Array(n);
  for (let i = 0; i < n; i++) {
    orig[i] = callAny(arch, "class_lookup", [CLS_TABLE], [{ buf: 0 }, cps[i]!]).result;
    brks[i] = callAny(arch, "bracket_lookup", [BRK_TABLE], [{ buf: 0 }, cps[i]!]).result;
  }
  const paraLevel = callAny(arch, "paragraph_level", [orig], [{ buf: 0 }, n, mode]).result;
  const expl = callAny(
    arch,
    "explicit_levels",
    [orig, new Uint8Array(n), new Uint8Array(n), new Uint8Array(512)],
    [{ buf: 0 }, n, paraLevel, { buf: 1 }, { buf: 2 }, { buf: 3 }],
    true,
  );
  assert.equal(expl.result, 0);
  const scrRes = new Uint8Array(32768);
  scrRes[0] = paraLevel & 1;
  const res = callAny(
    arch,
    "resolve_weak_neutral",
    [orig, expl.buffers[1]!, expl.buffers[2]!, brks, scrRes],
    [{ buf: 0 }, { buf: 1 }, { buf: 2 }, { buf: 3 }, n, { buf: 4 }],
    true,
  );
  assert.equal(res.result, 0);
  const impl = callAny(
    arch,
    "implicit_levels",
    [orig, res.buffers[1]!, expl.buffers[2]!],
    [{ buf: 0 }, { buf: 1 }, { buf: 2 }, n, paraLevel],
    true,
  );
  const lvlsBuf = impl.buffers[2]!;
  const l2 = callAny(
    arch,
    "l2_reorder",
    [lvlsBuf, new Uint8Array(n * 4)],
    [{ buf: 0 }, n, { buf: 1 }],
    true,
  );
  const dv = new DataView(l2.buffers[1]!.buffer, l2.buffers[1]!.byteOffset, l2.buffers[1]!.byteLength);
  const order: number[] = [];
  for (let i = 0; i < l2.result; i++) order.push(dv.getUint32(i * 4, true));
  return { paraLevel, levels: Array.from(lvlsBuf), order };
}

type BidiVector = {
  readonly name: string;
  readonly cps: readonly number[];
  readonly mode: number;
  readonly paraLevel: number;
  readonly levels: readonly number[];
  readonly order: readonly number[];
};

// Official Unicode 18.0.0 UAX #9 BidiCharacterTest.txt normative vectors covering
// P2/P3, X1-X10 (embeddings, overrides, isolates, FSI, PDI, PDF), W1-W7, N0 BPA
// (including canonical angle brackets U+2329/U+3008 & U+232A/U+3009), N1-N2, I1-I2, L1, L2.
const OFFICIAL_UAX9_VECTORS: readonly BidiVector[] = [
  {
    name: "uax9_n0_nested_brackets_ltr",
    cps: [0x05D0, 0x05D1, 0x0028, 0x05D2, 0x05D3, 0x005B, 0x0026, 0x0065, 0x0066, 0x005D, 0x002E, 0x0029, 0x0067, 0x0068],
    mode: 0,
    paraLevel: 0,
    levels: [1, 1, 0, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    order: [1, 0, 2, 4, 3, 5, 6, 7, 8, 9, 10, 11, 12, 13],
  },
  {
    name: "uax9_n0_nested_brackets_rtl",
    cps: [0x05D0, 0x05D1, 0x0028, 0x05D2, 0x05D3, 0x005B, 0x0026, 0x0065, 0x0066, 0x005D, 0x002E, 0x0029, 0x0067, 0x0068],
    mode: 1,
    paraLevel: 1,
    levels: [1, 1, 1, 1, 1, 1, 1, 2, 2, 1, 1, 1, 2, 2],
    order: [12, 13, 11, 10, 9, 7, 8, 6, 5, 4, 3, 2, 1, 0],
  },
  {
    name: "uax9_arabic_book_parens_rtl",
    cps: [0x0627, 0x0628, 0x062C, 0x0020, 0x0062, 0x006F, 0x006F, 0x006B, 0x0028, 0x0073, 0x0029],
    mode: 1,
    paraLevel: 1,
    levels: [1, 1, 1, 1, 2, 2, 2, 2, 2, 2, 2],
    order: [4, 5, 6, 7, 8, 9, 10, 3, 2, 1, 0],
  },
  {
    name: "uax9_canonical_angle_brackets_2329_3009",
    cps: [0x05D0, 0x2329, 0x05D1, 0x3009, 0x0061],
    mode: 0,
    paraLevel: 0,
    levels: [1, 1, 1, 1, 0],
    order: [3, 2, 1, 0, 4],
  },
  {
    name: "uax9_fsi_pdi_isolate_and_auto_p2_skip",
    cps: [0x2068, 0x05D0, 0x0020, 0x0031, 0x0032, 0x2069, 0x0020, 0x0061],
    mode: 2,
    paraLevel: 0,
    levels: [0, 1, 1, 2, 2, 0, 0, 0],
    order: [0, 3, 4, 2, 1, 5, 6, 7],
  },
  {
    name: "uax9_rlo_override_over_isolate_and_pdf_x9",
    cps: [0x202E, 0x0061, 0x2067, 0x0062, 0x2069, 0x0063, 0x202C, 0x0020],
    mode: 0,
    paraLevel: 0,
    levels: [255, 1, 1, 4, 1, 1, 255, 0],
    order: [5, 4, 3, 2, 1, 7],
  },
  {
    name: "uax9_w2_w4_w5_arabic_european_numbers_and_l1_trailing_ws",
    cps: [0x0627, 0x0020, 0x0024, 0x0031, 0x002C, 0x0032, 0x0020, 0x0020],
    mode: 2,
    paraLevel: 1,
    levels: [1, 1, 1, 2, 2, 2, 1, 1],
    order: [7, 6, 3, 4, 5, 2, 1, 0],
  },
  {
    name: "uax9_bracket_trailing_nsm_propagation",
    cps: [0x05D0, 0x0028, 0x0300, 0x05D1, 0x0029, 0x0301, 0x0061],
    mode: 0,
    paraLevel: 0,
    levels: [1, 1, 1, 1, 1, 1, 0],
    order: [5, 4, 3, 2, 1, 0, 6],
  },
  {
    name: "uax9_unassigned_missing_defaults_hebrew_arabic_currency",
    cps: [0x05FF, 0x0020, 0x07B2, 0x0020, 0x20CF, 0x0031],
    mode: 2,
    paraLevel: 1,
    levels: [1, 1, 1, 1, 1, 2],
    order: [5, 4, 3, 2, 1, 0],
  },
];

describe("Catalog Unicode Bidirectional Algorithm (UAX #9)", () => {
  it("validates, statically verifies, qualifies, and passes public tests + SLEB128 audit for all 7 bundles across x86_64, arm64, and wasm32", () => {
    for (const name of BIDI_ROUTINES) {
      const dir = join(ROOT, "catalog", "bidi", `${name}@0.0.0`);
      const val = validateBundleDir(dir);
      assert.equal(val.ok, true, `bidi/${name} validateBundleDir failed: ${JSON.stringify(val.errors)}`);

      const wb = parseHexInput(readFileSync(join(dir, "wasm32/code.hex"), "utf8"));
      assert.ok(wb.ok);
      const ast = decodeWasmModuleAst(new Uint8Array(wb.bytes));
      assert.ok(ast.ok);
      for (const body of ast.module.codes) {
        for (const ins of body.insns) {
          if (ins.mnemonic === "i32.const") {
            const v = (ins.imm as { value?: number } | undefined)?.value;
            assert.ok(
              typeof v !== "number" || v >= 0 || v === -1 || v === -2,
              `bidi/${name}/wasm32 off ${ins.offset}: unexpected negative i32.const ${v}`,
            );
          }
        }
      }

      for (const arch of ["x86_64", "arm64", "wasm32"] as const) {
        const adir = join(dir, arch);
        const rep = verifyCatalogBundle(adir, true);
        assert.equal(rep.ok, true, `bidi/${name}/${arch} verifyCatalogBundle failed: ${rep.code} — ${rep.message}`);
        assert.equal(rep.cases?.failed ?? 0, 0, `bidi/${name}/${arch} had failing public cases`);
        if (arch !== "wasm32") {
          const qual = qualifyCatalogBundle(adir, join(ROOT, "catalog"));
          assert.equal(qual.status, "qualified", `bidi/${name}/${arch} qualifyCatalogBundle failed: ${qual.status}`);
        }
      }
    }
  });

  it("matches official UAX #9 vectors bit-for-bit across x86_64, arm64, and wasm32", () => {
    for (const vec of OFFICIAL_UAX9_VECTORS) {
      for (const arch of ["x86_64", "arm64", "wasm32"] as const) {
        const got = runBidiPipeline(arch, vec.cps, vec.mode);
        assert.equal(got.paraLevel, vec.paraLevel, `${vec.name} (${arch}): paraLevel`);
        assert.deepEqual(got.levels, [...vec.levels], `${vec.name} (${arch}): levels`);
        assert.deepEqual(got.order, [...vec.order], `${vec.name} (${arch}): order`);
      }
    }
  });

  it("bounds work linearly on long nested-FSI paragraphs (DoS regression across x86_64, arm64, and wasm32)", () => {
    const checkLevels = (lvls: Uint8Array, n: number, label: string): void => {
      for (let i = 0; i < n; i++) {
        const exp = i < 62 ? i * 2 : 124;
        assert.equal(lvls[i], exp, `${label}: level mismatch at index ${String(i)}`);
      }
    };

    // 4,096 consecutive FSIs on x86_64, arm64, and wasm32 (with strict interpreter step cap that quadratic O(N^2) exceeds by >18x).
    const n4k = 4096;
    const fsi4k = new Uint8Array(n4k).fill(15);
    for (const arch of ["x86_64", "arm64"] as const) {
      const r = callNative(
        arch,
        "explicit_levels",
        [fsi4k, new Uint8Array(n4k), new Uint8Array(n4k), new Uint8Array(512)],
        [{ buf: 0 }, n4k, 0, { buf: 1 }, { buf: 2 }, { buf: 3 }],
        true,
      );
      assert.equal(r.result, 0, `${arch} 4k nested FSI status`);
      checkLevels(r.buffers[2]!, n4k, `${arch} 4k nested FSI`);
    }

    const decoded = decodeWasmModule(loadHexBytes("catalog/bidi/explicit_levels@0.0.0/wasm32/code.hex"));
    assert.equal(decoded.ok, true);
    const inst = instantiateModule(decoded.module, {
      limits: { ...WASM_LIMITS, maxSteps: 15_000_000 },
      imports: [],
      hooks: null,
    });
    assert.equal(inst.ok, true);
    const mem = inst.instance.memories[0]!;
    mem.bytes.fill(15, 0, n4k);
    const wRes = callExport(inst.instance, "explicit_levels", [
      i32Val(0),
      i32Val(n4k),
      i32Val(0),
      i32Val(4096),
      i32Val(8192),
      i32Val(16384),
    ]);
    assert.equal(wRes.status, "returned", `wasm32 4k nested FSI must finish within 15M steps (status=${wRes.status})`);
    assert.ok(wRes.steps < 15_000_000, `wasm32 4k nested FSI took ${String(wRes.steps)} steps`);
    checkLevels(mem.bytes.subarray(8192, 8192 + n4k), n4k, "wasm32 4k nested FSI");

    // 65,536 consecutive FSIs on native x86_64 (contract ceiling; quadratic scan would exceed 2.1B iterations).
    const n64k = 65536;
    const fsi64k = new Uint8Array(n64k).fill(15);
    const r64k = callNative(
      "x86_64",
      "explicit_levels",
      [fsi64k, new Uint8Array(n64k), new Uint8Array(n64k), new Uint8Array(512)],
      [{ buf: 0 }, n64k, 0, { buf: 1 }, { buf: 2 }, { buf: 3 }],
      true,
    );
    assert.equal(r64k.result, 0, "x86_64 64k nested FSI status");
    checkLevels(r64k.buffers[2]!, n64k, "x86_64 64k nested FSI");
  });

  it("proves all 9 Z3 proof obligations (class_lookup, bracket_lookup, paragraph_level x x86_64/arm64/wasm32) when Z3 is available", (t) => {
    const z3Check = spawnSync("z3", ["--version"], { encoding: "utf8" });
    if (z3Check.status !== 0) {
      t.skip("z3 not installed");
      return;
    }
    const tmp = mkdtempSync(join(tmpdir(), "zl-bidi-prove-"));
    try {
      for (const name of PROVED_ROUTINES) {
        const dir = join(ROOT, "catalog", "bidi", `${name}@0.0.0`);
        const m = JSON.parse(readFileSync(join(dir, "manifest.json"), "utf8")) as {
          arches: Record<string, { contract: Record<string, unknown>; files: Record<string, string> }>;
        };
        for (const [arch, target, prof] of [
          ["x86_64", "linux-x86_64", "zerolang-func-v2"],
          ["arm64", "linux-aarch64", "zerolang-func-arm64-v2"],
        ] as const) {
          const cPath = join(tmp, `${name}_${arch}_contract.json`);
          writeFileSync(cPath, JSON.stringify(m.arches[arch]!.contract), "utf8");
          const args = [
            "src/cli.ts", "prove",
            "--target", target,
            "--profile", prof,
            "--hex", join(dir, arch, "code.hex"),
            "--spec", join(dir, "spec.json"),
            "--contract", cPath,
            "--solver", "z3",
            "--json",
          ];
          if (`${arch}/proof.json` in m.arches[arch]!.files) {
            args.push("--hints", join(dir, arch, "proof.json"));
          }
          const r = spawnSync(process.execPath, args, { cwd: ROOT, encoding: "utf8" });
          assert.equal(r.status, 0, `prove bidi/${name}/${arch} failed: ${r.stdout}${r.stderr}`);
          const parsed = JSON.parse(r.stdout) as { verdict: string };
          assert.equal(parsed.verdict, "PROVED", `bidi/${name}/${arch} verdict=${parsed.verdict}`);
        }
        const wPath = join(tmp, `${name}.wasm`);
        writeFileSync(wPath, loadHexBytes(`catalog/bidi/${name}@0.0.0/wasm32/code.hex`));
        const wArgs = [
          "src/cli.ts", "prove",
          "--target", "wasm32",
          "--wasm", wPath,
          "--func", name,
          "--spec", join(dir, "wasm32", "spec.json"),
          "--solver", "z3",
          "--json",
        ];
        if ("wasm32/proof.json" in m.arches.wasm32!.files) {
          wArgs.push("--hints", join(dir, "wasm32", "proof.json"));
        }
        const wr = spawnSync(process.execPath, wArgs, { cwd: ROOT, encoding: "utf8" });
        assert.equal(wr.status, 0, `prove bidi/${name}/wasm32 failed: ${wr.stdout}${wr.stderr}`);
        const wParsed = JSON.parse(wr.stdout) as { verdict: string };
        assert.equal(wParsed.verdict, "PROVED", `bidi/${name}/wasm32 verdict=${wParsed.verdict}`);
      }
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  });
});
