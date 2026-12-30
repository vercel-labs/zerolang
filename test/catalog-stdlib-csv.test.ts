import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { validateBundleDir } from "../src/catalog/validate.ts";
import { qualifyCatalog } from "../src/xplat/qualify-catalog.ts";
import { DEFAULT_LIMITS as GUEST_LIMITS, runGuest } from "../src/host/guest-exec.ts";
import { parseHexInput } from "../src/verify/parse-hex.ts";
import {
  DEFAULT_LIMITS as WASM_LIMITS,
  VAL_I32,
  callExport,
  decodeWasmModule,
  i32Val,
  instantiateModule,
} from "../src/wasm/interp/index.ts";

const ROOT = resolve(".");

const CSV_BUNDLES: readonly string[] = [
  "catalog/csv/field_count@0.0.0",
  "catalog/csv/formula_risk@0.0.0",
  "catalog/csv/needs_quoting@0.0.0",
  "catalog/csv/quoted_field_end@0.0.0",
  "catalog/csv/row_end_off@0.0.0",
  "catalog/csv/unquoted_field_end@0.0.0",
  "catalog/csv/is_textdata@0.0.0",
  "catalog/csv/is_delim_char@0.0.0",
  "catalog/csv/is_formula_trigger@0.0.0",
  "catalog/csv/is_eol_char@0.0.0",
  "catalog/csv/is_tsv_escape_char@0.0.0",
  "catalog/csv/quote_kind@0.0.0",
  "catalog/csv/eol_len@0.0.0",
  "catalog/csv/has_utf8_bom@0.0.0",
  "catalog/csv/is_quoted_field_start@0.0.0",
  "catalog/csv/is_escaped_quote_at@0.0.0",
  "catalog/csv/tsv_field_end@0.0.0",
  "catalog/csv/quote_count@0.0.0",
];

type ArchKind = "x64" | "arm64" | "wasm32";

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

function callInt(arch: ArchKind, relBundle: string, exportName: string, arg: number): number {
  const code = loadCode(relBundle, arch);
  if (arch === "wasm32") {
    const decoded = decodeWasmModule(code);
    assert.equal(decoded.ok, true);
    const inst = instantiateModule(decoded.module, { limits: WASM_LIMITS, imports: null, hooks: null });
    assert.equal(inst.ok, true);
    const res = callExport(inst.instance, exportName, [i32Val(arg | 0)]);
    assert.equal(res.status, "returned");
    const retVal = res.values[0]!;
    assert.equal(retVal.tag, VAL_I32);
    return retVal.a | 0;
  }
  const regName = arch === "arm64" ? "x0" : "rdi";
  const reply = runGuest({
    code,
    stdin: new Uint8Array(64),
    limits: GUEST_LIMITS,
    maxInput: 4096,
    trace: false,
    maxSteps: 0,
    unverified: true,
    requireNamespaces: true,
    targetArch: arch === "arm64" ? "linux-aarch64" : "linux-x86_64",
    regs: { [regName]: "0x" + (arg >>> 0).toString(16) },
    rwInput: false,
    dumpInput: false,
  });
  assert.equal(reply.error, "", `${arch} ${relBundle}: ${reply.error}`);
  assert.equal(reply.run.outcome, "returned");
  return Number(BigInt.asIntN(64, BigInt(reply.run.result)));
}

function callBuf(arch: ArchKind, relBundle: string, exportName: string, bufHex: string): number {
  const buf = Uint8Array.from(Buffer.from(bufHex, "hex"));
  const code = loadCode(relBundle, arch);
  if (arch === "wasm32") {
    const decoded = decodeWasmModule(code);
    assert.equal(decoded.ok, true);
    const inst = instantiateModule(decoded.module, { limits: WASM_LIMITS, imports: null, hooks: null });
    assert.equal(inst.ok, true);
    const mem = inst.instance.memories[0]!;
    mem.bytes.set(buf, 16);
    const res = callExport(inst.instance, exportName, [i32Val(16), i32Val(buf.length)]);
    assert.equal(res.status, "returned");
    const retVal = res.values[0]!;
    assert.equal(retVal.tag, VAL_I32);
    return retVal.a | 0;
  }
  const regs: Record<string, string> =
    arch === "arm64"
      ? { x0: "input+0x0", x1: "0x" + buf.length.toString(16) }
      : { rdi: "input+0x0", rsi: "0x" + buf.length.toString(16) };
  const reply = runGuest({
    code,
    stdin: buf,
    limits: GUEST_LIMITS,
    maxInput: 4096,
    trace: false,
    maxSteps: 0,
    unverified: true,
    requireNamespaces: true,
    targetArch: arch === "arm64" ? "linux-aarch64" : "linux-x86_64",
    regs,
    rwInput: false,
    dumpInput: false,
  });
  assert.equal(reply.error, "", `${arch} ${relBundle}: ${reply.error}`);
  assert.equal(reply.run.outcome, "returned");
  return Number(BigInt.asIntN(64, BigInt(reply.run.result)));
}

test("Area 18 csv catalog validation: all 18 bundles validate in v3 layout (x86_64, arm64, wasm32) and pass qualifyCatalog", () => {
  assert.equal(CSV_BUNDLES.length, 18);
  for (const rel of CSV_BUNDLES) {
    const v = validateBundleDir(join(ROOT, rel));
    assert.equal(v.ok, true, `validateBundleDir failed for ${rel}: ${v.message}`);
    const m = JSON.parse(readFileSync(join(ROOT, rel, "manifest.json"), "utf8")) as {
      schema: string;
      arches: Record<string, unknown>;
    };
    assert.equal(m.schema, "zerolang-manifest-v3");
    assert.ok(m.arches.x86_64 && m.arches.arm64 && m.arches.wasm32, `missing arch in ${rel}`);
  }
  const q = qualifyCatalog(join(ROOT, "catalog"));
  assert.equal(q.ok, true, `qualifyCatalog failed: unqualified=${String(q.unqualified)}`);
  assert.equal(q.unqualified, 0);
});

test("Area 18 csv RFC 4180 CSV & TSV cross-arch execution parity", () => {
  const arches = activeArches();
  for (const arch of arches) {
    assert.equal(callInt(arch, "catalog/csv/is_textdata@0.0.0", "is_textdata", 0x41), 1);
    assert.equal(callInt(arch, "catalog/csv/is_textdata@0.0.0", "is_textdata", 0x2c), 0);
    assert.equal(callInt(arch, "catalog/csv/is_delim_char@0.0.0", "is_delim_char", 0x09), 1);
    assert.equal(callInt(arch, "catalog/csv/is_formula_trigger@0.0.0", "is_formula_trigger", 0x3d), 1);
    assert.equal(callInt(arch, "catalog/csv/is_eol_char@0.0.0", "is_eol_char", 0x0d), 1);
    assert.equal(callInt(arch, "catalog/csv/is_tsv_escape_char@0.0.0", "is_tsv_escape_char", 0x74), 1);
    assert.equal(callInt(arch, "catalog/csv/quote_kind@0.0.0", "quote_kind", 0x22), 1);
    assert.equal(callInt(arch, "catalog/csv/quote_kind@0.0.0", "quote_kind", 0x5c), 3);

    assert.equal(callBuf(arch, "catalog/csv/field_count@0.0.0", "field_count", "22612c622222632c64222c65"), 2);
    assert.equal(callBuf(arch, "catalog/csv/formula_risk@0.0.0", "formula_risk", "3d53554d"), 1);
    assert.equal(callBuf(arch, "catalog/csv/needs_quoting@0.0.0", "needs_quoting", "612c62"), 1);
    assert.equal(callBuf(arch, "catalog/csv/quoted_field_end@0.0.0", "quoted_field_end", "226122226222"), 5);
    assert.equal(callBuf(arch, "catalog/csv/row_end_off@0.0.0", "row_end_off", "22610a62222c630a64"), 7);
    assert.equal(callBuf(arch, "catalog/csv/unquoted_field_end@0.0.0", "unquoted_field_end", "6162632c646566"), 3);
    assert.equal(callBuf(arch, "catalog/csv/eol_len@0.0.0", "eol_len", "0d0a61"), 2);
    assert.equal(callBuf(arch, "catalog/csv/has_utf8_bom@0.0.0", "has_utf8_bom", "efbbbf612c62"), 1);
    assert.equal(callBuf(arch, "catalog/csv/is_quoted_field_start@0.0.0", "is_quoted_field_start", "226122"), 1);
    assert.equal(callBuf(arch, "catalog/csv/is_escaped_quote_at@0.0.0", "is_escaped_quote_at", "222261"), 1);
    assert.equal(callBuf(arch, "catalog/csv/tsv_field_end@0.0.0", "tsv_field_end", "666f6f09626172"), 3);
    assert.equal(callBuf(arch, "catalog/csv/quote_count@0.0.0", "quote_count", "2261226222"), 3);
  }
});

test("Area 18 csv: all 18 routines (54/54 arch obligations) prove live when Z3 is available", (t) => {
  try {
    execFileSync("z3", ["--version"], { stdio: "pipe" });
  } catch {
    t.skip("z3 not available on PATH");
    return;
  }
  const tmp = mkdtempSync(join(tmpdir(), "zl-csv-z3-"));
  try {
    for (const rel of CSV_BUNDLES) {
      const name = rel.split("/")[2]!.replace("@0.0.0", "");
      const dir = join(ROOT, rel);
      for (const [arch, target] of [
        ["x86_64", "linux-x86_64"],
        ["arm64", "linux-aarch64"],
      ] as const) {
        const out = JSON.parse(
          execFileSync("node", ["src/cli.ts", "prove", "--target", target, "--dir", join(dir, arch), "--solver", "z3", "--json"], {
            cwd: ROOT,
            encoding: "utf8",
          }),
        ) as { verdict: string };
        assert.equal(out.verdict, "PROVED", `${name}/${arch} expected PROVED`);
      }
      const parsed = parseHexInput(readFileSync(join(dir, "wasm32", "code.hex"), "utf8"));
      assert.equal(parsed.ok, true);
      const wasmPath = join(tmp, `${name}.wasm`);
      writeFileSync(wasmPath, Buffer.from(parsed.bytes));
      const wArgs = [
        "src/cli.ts",
        "prove",
        "--target",
        "wasm32",
        "--wasm",
        wasmPath,
        "--func",
        name,
        "--spec",
        join(dir, "wasm32", "spec.json"),
        "--solver",
        "z3",
        "--json",
      ];
      const wHints = join(dir, "wasm32", "proof.json");
      if (existsSync(wHints)) wArgs.push("--hints", wHints);
      const outW = JSON.parse(execFileSync("node", wArgs, { cwd: ROOT, encoding: "utf8" })) as { verdict: string };
      assert.equal(outW.verdict, "PROVED", `${name}/wasm32 expected PROVED`);
    }
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});
