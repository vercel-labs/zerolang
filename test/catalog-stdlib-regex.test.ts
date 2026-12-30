import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { validateBundleDir } from "../src/catalog/validate.ts";
import { qualifyCatalog } from "../src/xplat/qualify-catalog.ts";
import { DEFAULT_LIMITS as GUEST_LIMITS, runGuest } from "../src/host/guest-exec.ts";
import { parseHexInput } from "../src/verify/parse-hex.ts";
import {
  DEFAULT_LIMITS as WASM_LIMITS,
  VAL_I32,
  VAL_I64,
  callExport,
  decodeWasmModule,
  i32Val,
  i64Val,
  instantiateModule,
  type WasmValue,
} from "../src/wasm/interp/index.ts";

const ROOT = resolve(".");

const REGEX_BUNDLES: readonly string[] = [
  "catalog/regex/char_class_end@0.0.0",
  "catalog/regex/group_end_off@0.0.0",
  "catalog/regex/is_anchored@0.0.0",
  "catalog/regex/is_meta@0.0.0",
  "catalog/regex/needs_escape@0.0.0",
  "catalog/regex/quantifier_len@0.0.0",
  "catalog/regex/shorthand_match@0.0.0",
  "catalog/regex/literal_prefix_len@0.0.0",
  "catalog/regex/escape_meta@0.0.0",
  "catalog/regex/quantifier_bounds@0.0.0",
  "catalog/regex/cclass_match@0.0.0",
  "catalog/regex/cclass_scan_span@0.0.0",
  "catalog/regex/cclass_compile@0.0.0",
  "catalog/regex/find_literal@0.0.0",
  "catalog/regex/fuzzy_subseq_score@0.0.0",
  "catalog/regex/myers_peq_init@0.0.0",
  "catalog/regex/myers_search_dist@0.0.0",
  "catalog/regex/nfa_epsilon_close@0.0.0",
  "catalog/regex/nfa_step@0.0.0",
];

type ArchKind = "x64" | "arm64" | "wasm32";
type CallArg =
  | { kind: "buf"; index: number }
  | { kind: "int"; value: number | bigint; wasmType?: "i32" | "i64" };

function isHostUnavailable(error: string): boolean {
  return (
    error === "unsupported-host" ||
    error === "guest-exec-missing" ||
    error === "host-arch-mismatch" ||
    error === "unprivileged-userns-blocked" ||
    error === "seccomp-unavailable" ||
    error === "wsl-not-wsl2"
  );
}

let cachedX64Available: boolean | null = null;

function activeArches(): readonly ArchKind[] {
  if (cachedX64Available === null) {
    const reply = runGuest({
      code: Uint8Array.from([0x31, 0xc0, 0xc3]),
      stdin: new Uint8Array(0),
      limits: GUEST_LIMITS,
      maxInput: 4096,
      trace: false,
      maxSteps: 0,
      unverified: true,
      requireNamespaces: true,
      targetArch: "linux-x86_64",
    });
    if (reply.error === "" && reply.run.outcome === "returned") {
      cachedX64Available = true;
    } else if (isHostUnavailable(reply.error)) {
      cachedX64Available = false;
    } else {
      assert.fail(`unexpected x86-64 guest probe error: ${reply.error}: ${reply.detail}`);
    }
  }
  return cachedX64Available ? ["x64", "arm64", "wasm32"] : ["arm64", "wasm32"];
}

function loadCode(relBundle: string, arch: ArchKind): Uint8Array {
  const subdir = arch === "x64" ? "x86_64" : arch;
  const relHex = `${relBundle}/${subdir}/code.hex`;
  const parsed = parseHexInput(readFileSync(join(ROOT, relHex), "utf8"));
  assert.equal(parsed.ok, true, `failed to parse ${relHex}`);
  return Uint8Array.from(parsed.bytes);
}

function u64Hex(n: number | bigint): string {
  const v = typeof n === "bigint" ? n : BigInt(n);
  return "0x" + BigInt.asUintN(64, v).toString(16);
}

function packBuffers(buffers: readonly Uint8Array[], baseOffset = 0): { image: Uint8Array; offsets: number[] } {
  const offsets: number[] = [];
  let total = baseOffset;
  for (const buf of buffers) {
    const aligned = (total + 15) & ~15;
    offsets.push(aligned);
    total = aligned + Math.max(buf.length, 16);
  }
  const image = new Uint8Array(Math.max(total, 64));
  for (let i = 0; i < buffers.length; i++) {
    image.set(buffers[i]!, offsets[i]!);
  }
  return { image, offsets };
}

function callRoutine(
  arch: ArchKind,
  relBundle: string,
  exportName: string,
  buffers: readonly Uint8Array[],
  args: readonly CallArg[],
  wasmRetType: "i32" | "i64" = "i32",
  resultSigned: boolean = true,
): { ret: bigint; buffers: Uint8Array[] } {
  const code = loadCode(relBundle, arch);
  if (arch === "wasm32") {
    const { image, offsets } = packBuffers(buffers, 64);
    const decoded = decodeWasmModule(code);
    assert.equal(decoded.ok, true, `wasm decode failed for ${relBundle}`);
    const inst = instantiateModule(decoded.module, { limits: WASM_LIMITS, imports: null, hooks: null });
    assert.equal(inst.ok, true, `wasm instantiate failed for ${relBundle}`);
    const mem = inst.instance.memories[0]!;
    mem.bytes.set(image, 0);
    const wArgs: WasmValue[] = args.map((a) => {
      if (a.kind === "buf") return i32Val(offsets[a.index]!);
      if (a.wasmType === "i64") {
        const v = BigInt.asUintN(64, BigInt(a.value));
        return i64Val(Number(v & 0xffffffffn) | 0, Number((v >> 32n) & 0xffffffffn) | 0);
      }
      return i32Val(Number(a.value));
    });
    const res = callExport(inst.instance, exportName, wArgs);
    assert.equal(res.status, "returned", `wasm call failed for ${relBundle}: ${res.status}`);
    const retVal = res.values[0]!;
    const outBufs = buffers.map((b, i) => mem.bytes.slice(offsets[i]!, offsets[i]! + b.length));
    if (wasmRetType === "i64") {
      assert.equal(retVal.tag, VAL_I64);
      const u = (BigInt(retVal.b >>> 0) << 32n) | BigInt(retVal.a >>> 0);
      return { ret: resultSigned ? BigInt.asIntN(64, u) : BigInt.asUintN(64, u), buffers: outBufs };
    }
    assert.equal(retVal.tag, VAL_I32);
    return { ret: resultSigned ? BigInt(retVal.a | 0) : BigInt(retVal.a >>> 0), buffers: outBufs };
  }

  const { image, offsets } = packBuffers(buffers, 0);
  const regNames =
    arch === "arm64" ? ["x0", "x1", "x2", "x3", "x4", "x5"] : ["rdi", "rsi", "rdx", "rcx", "r8", "r9"];
  const regs: Record<string, string> = {};
  for (let i = 0; i < args.length; i++) {
    const a = args[i]!;
    regs[regNames[i]!] = a.kind === "buf" ? `input+0x${offsets[a.index]!.toString(16)}` : u64Hex(a.value);
  }
  const reply = runGuest({
    code,
    stdin: image,
    limits: GUEST_LIMITS,
    maxInput: 1 << 20,
    trace: false,
    maxSteps: 0,
    unverified: true,
    requireNamespaces: true,
    targetArch: arch === "arm64" ? "linux-aarch64" : "linux-x86_64",
    regs,
    rwInput: true,
    dumpInput: true,
  });
  assert.equal(reply.error, "", `${arch} ${relBundle}: ${reply.error}: ${reply.detail}`);
  assert.equal(reply.run.outcome, "returned", `${arch} ${relBundle} outcome=${reply.run.outcome}`);
  const raw = BigInt(reply.run.result);
  const ret = resultSigned ? BigInt.asIntN(64, raw) : BigInt.asUintN(64, raw);
  const after = reply.inputAfter ?? image;
  const outBufs = buffers.map((b, i) => after.slice(offsets[i]!, offsets[i]! + b.length));
  return { ret, buffers: outBufs };
}

function bytesOf(s: string): Uint8Array {
  return Uint8Array.from(Buffer.from(s, "utf8"));
}

function refSubstrEditDist(pat: string, text: string): number {
  const m = pat.length;
  const n = text.length;
  let prev = Array.from({ length: m + 1 }, (_, i) => i);
  let best = m;
  for (let j = 1; j <= n; j++) {
    const cur = new Array<number>(m + 1);
    cur[0] = 0;
    for (let i = 1; i <= m; i++) {
      const cost = pat[i - 1] === text[j - 1] ? 0 : 1;
      cur[i] = Math.min(prev[i]! + 1, cur[i - 1]! + 1, prev[i - 1]! + cost);
    }
    if (cur[m]! < best) best = cur[m]!;
    prev = cur;
  }
  return best;
}

test("Stdlib Area 20 (regex): all 19 bundles validate in v3 layout (x86_64, arm64, wasm32) and pass qualifyCatalog", () => {
  assert.equal(REGEX_BUNDLES.length, 19);
  for (const rel of REGEX_BUNDLES) {
    const abs = join(ROOT, rel);
    const val = validateBundleDir(abs);
    assert.equal(val.ok, true, `${rel} validate failed: ${val.message} ${JSON.stringify(val.errors)}`);
    const m = JSON.parse(readFileSync(join(abs, "manifest.json"), "utf8")) as {
      schema: string;
      version: string;
      arches: Record<string, unknown>;
    };
    assert.equal(m.schema, "zerolang-manifest-v3");
    assert.equal(m.version, "0.0.0");
    assert.ok(m.arches.x86_64 && m.arches.arm64 && m.arches.wasm32, `${rel} missing arch`);
  }
  const q = qualifyCatalog(join(ROOT, "catalog"));
  assert.equal(q.ok, true, `qualifyCatalog failed: unqualified=${String(q.unqualified)}`);
  assert.equal(q.unqualified, 0);
});

test("Stdlib Area 20 (regex): character-class compile -> match + scan_span composed parity across x86-64, AArch64, and wasm32", () => {
  const arches = activeArches();
  const patterns = ["[0-9a-fA-F]", "[^0-9]", "[\\w]", "[\\s]", "[]a-]", "[\\n\\t\\\\\\]]"];
  const texts = ["deadBEEF_xyz", "abc123", "hello_42!", " \t\n\rfoo", "]a-z", "\n\t\\]ok"];
  for (const arch of arches) {
    for (let p = 0; p < patterns.length; p++) {
      const pat = bytesOf(patterns[p]!);
      const bm = new Uint8Array(32);
      const comp = callRoutine(arch, "catalog/regex/cclass_compile@0.0.0", "cclass_compile", [pat, bm], [
        { kind: "buf", index: 0 },
        { kind: "int", value: pat.length },
        { kind: "buf", index: 1 },
      ]);
      assert.equal(comp.ret, BigInt(pat.length), `${arch} cclass_compile ${patterns[p]}`);
      const compiledBm = comp.buffers[1]!;

      const txt = bytesOf(texts[p]!);
      const scan = callRoutine(arch, "catalog/regex/cclass_scan_span@0.0.0", "cclass_scan_span", [compiledBm, txt], [
        { kind: "buf", index: 0 },
        { kind: "buf", index: 1 },
        { kind: "int", value: txt.length },
      ]);

      let expectedSpan = 0;
      for (let i = 0; i < txt.length; i++) {
        const m = callRoutine(arch, "catalog/regex/cclass_match@0.0.0", "cclass_match", [compiledBm], [
          { kind: "buf", index: 0 },
          { kind: "int", value: txt[i]! },
        ]);
        if (m.ret === 1n) expectedSpan++;
        else break;
      }
      assert.equal(scan.ret, BigInt(expectedSpan), `${arch} cclass_scan_span ${patterns[p]} on ${texts[p]}`);
    }
  }
});

test("Stdlib Area 20 (regex): Myers 1999 peq_init -> search_dist matches reference DP oracle across x86-64, AArch64, and wasm32", () => {
  const arches = activeArches();
  const pairs: readonly [string, string][] = [
    ["kitten", "sitting"],
    ["kitten", "xxkittenyy"],
    ["algorithm", "logarithm"],
    ["zerolang", "zero_lang"],
    ["abcdef", "fedcba"],
    ["a", "bbbbbbbb"],
    ["a", "bbbabbbb"],
    ["exact_match_test_longer_than_32_bytes_1234567890", "prefix_exact_match_test_longer_than_32_bytes_1234567890_suffix"],
    ["exact_match_test_longer_than_32_bytes_1234567890", "prefix_exact_mXtch_test_longer_than_32_byYtes_1234567890_suffix"],
  ];
  for (const arch of arches) {
    for (const [patStr, txtStr] of pairs) {
      const pat = bytesOf(patStr);
      const txt = bytesOf(txtStr);
      const peq = new Uint8Array(2048);
      const init = callRoutine(arch, "catalog/regex/myers_peq_init@0.0.0", "myers_peq_init", [pat, peq], [
        { kind: "buf", index: 0 },
        { kind: "int", value: pat.length },
        { kind: "buf", index: 1 },
      ]);
      assert.equal(init.ret, 0n, `${arch} myers_peq_init failed for ${patStr}`);
      const dist = callRoutine(arch, "catalog/regex/myers_search_dist@0.0.0", "myers_search_dist", [init.buffers[1]!, txt], [
        { kind: "buf", index: 0 },
        { kind: "int", value: pat.length },
        { kind: "buf", index: 1 },
        { kind: "int", value: txt.length },
      ]);
      const expected = refSubstrEditDist(patStr, txtStr);
      assert.equal(dist.ret, BigInt(expected), `${arch} myers_search_dist("${patStr}", "${txtStr}")`);
    }
  }
});

test("Stdlib Area 20 (regex): Thompson NFA epsilon_close + nfa_step full regex match parity across x86-64, AArch64, and wasm32", () => {
  // Compiled NFA for ^[a-z]+(\d+|foo)$
  const ins = (op: number, a0: number, a1: number, fl: number, o0: number, o1: number): number[] => [
    op, a0, a1, fl, o0, o1, 0, 0,
  ];
  const prog = Uint8Array.from([
    ...ins(6, 0, 0, 0, 1, 0xff),
    ...ins(3, 97, 122, 0, 2, 0xff),
    ...ins(5, 0, 0, 0, 1, 3),
    ...ins(5, 0, 0, 0, 4, 6),
    ...ins(4, 0, 0, 0, 5, 0xff),
    ...ins(5, 0, 0, 0, 4, 9),
    ...ins(1, 102, 0, 0, 7, 0xff),
    ...ins(1, 111, 0, 0, 8, 0xff),
    ...ins(1, 111, 0, 0, 9, 0xff),
    ...ins(7, 0, 0, 0, 10, 0xff),
    ...ins(0, 0, 0, 0, 0xff, 0xff),
  ]);
  const nStates = 11;
  const matchBit = 1n << 10n;

  const inputs: readonly [string, boolean][] = [
    ["abc123", true],
    ["z0", true],
    ["barfoo", true],
    ["afoo", true],
    ["123", false],
    ["abc", false],
    ["abc123x", false],
    ["ABC123", false],
    ["", false],
  ];

  for (const arch of activeArches()) {
    for (const [str, expected] of inputs) {
      const text = bytesOf(str);
      let mask = 1n;
      const startAnchors = 1 | (text.length === 0 ? 2 : 0);
      mask = callRoutine(
        arch,
        "catalog/regex/nfa_epsilon_close@0.0.0",
        "nfa_epsilon_close",
        [prog],
        [
          { kind: "buf", index: 0 },
          { kind: "int", value: nStates },
          { kind: "int", value: mask, wasmType: "i64" },
          { kind: "int", value: startAnchors },
        ],
        "i64",
        false,
      ).ret;

      for (let i = 0; i < text.length; i++) {
        mask = callRoutine(
          arch,
          "catalog/regex/nfa_step@0.0.0",
          "nfa_step",
          [prog],
          [
            { kind: "buf", index: 0 },
            { kind: "int", value: nStates },
            { kind: "int", value: mask, wasmType: "i64" },
            { kind: "int", value: text[i]! },
          ],
          "i64",
          false,
        ).ret;
        const anchors = i + 1 === text.length ? 2 : 0;
        mask = callRoutine(
          arch,
          "catalog/regex/nfa_epsilon_close@0.0.0",
          "nfa_epsilon_close",
          [prog],
          [
            { kind: "buf", index: 0 },
            { kind: "int", value: nStates },
            { kind: "int", value: mask, wasmType: "i64" },
            { kind: "int", value: anchors },
          ],
          "i64",
          false,
        ).ret;
      }
      assert.equal((mask & matchBit) !== 0n, expected, `${arch} NFA match("${str}")`);
    }
  }
});

test("Stdlib Area 20 (regex): escape_meta, literal_prefix_len, find_literal, quantifier_bounds, fuzzy_subseq_score parity", () => {
  for (const arch of activeArches()) {
    const raw = bytesOf("a.b+c?");
    const out = new Uint8Array(16);
    const esc = callRoutine(arch, "catalog/regex/escape_meta@0.0.0", "escape_meta", [raw, out], [
      { kind: "buf", index: 0 },
      { kind: "int", value: raw.length },
      { kind: "buf", index: 1 },
      { kind: "int", value: out.length },
    ]);
    assert.equal(esc.ret, 9n);
    assert.equal(Buffer.from(esc.buffers[1]!.slice(0, 9)).toString("utf8"), "a\\.b\\+c\\?");

    const pat = bytesOf("hello*world");
    const lpl = callRoutine(arch, "catalog/regex/literal_prefix_len@0.0.0", "literal_prefix_len", [pat], [
      { kind: "buf", index: 0 },
      { kind: "int", value: pat.length },
    ]);
    assert.equal(lpl.ret, 4n);

    const hay = bytesOf("say hell yeah");
    const needle = pat.slice(0, Number(lpl.ret));
    const fl = callRoutine(arch, "catalog/regex/find_literal@0.0.0", "find_literal", [hay, needle], [
      { kind: "buf", index: 0 },
      { kind: "int", value: hay.length },
      { kind: "buf", index: 1 },
      { kind: "int", value: needle.length },
    ]);
    assert.equal(fl.ret, 4n);

    const qbuf = bytesOf("{2,10}?");
    const qout = new Uint8Array(12);
    const qb = callRoutine(arch, "catalog/regex/quantifier_bounds@0.0.0", "quantifier_bounds", [qbuf, qout], [
      { kind: "buf", index: 0 },
      { kind: "int", value: qbuf.length },
      { kind: "buf", index: 1 },
    ]);
    assert.equal(qb.ret, 7n);
    const dv = new DataView(qb.buffers[1]!.buffer, qb.buffers[1]!.byteOffset, 12);
    assert.equal(dv.getUint32(0, true), 2);
    assert.equal(dv.getUint32(4, true), 10);
    assert.equal(dv.getUint32(8, true), 1);

    const fpat = bytesOf("fb");
    const ftxt = bytesOf("foo_bar");
    const fz = callRoutine(arch, "catalog/regex/fuzzy_subseq_score@0.0.0", "fuzzy_subseq_score", [fpat, ftxt], [
      { kind: "buf", index: 0 },
      { kind: "int", value: fpat.length },
      { kind: "buf", index: 1 },
      { kind: "int", value: ftxt.length },
    ]);
    assert.equal(fz.ret, 73n);
  }
});
