import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, it } from "node:test";

import { validateBundleDir } from "../src/catalog/validate.ts";
import { verifyCatalogBundle } from "../src/catalog/verify.ts";
import { parseHexInput } from "../src/verify/parse-hex.ts";
import { qualifyCatalog } from "../src/xplat/qualify-catalog.ts";
import { ROOT } from "./harness.ts";

const VARFONT_ROUTINES = [
  "avar_segment_map_apply",
  "hvar_delta_set_index",
  "ivs_delta_eval",
  "hvar_advance_delta",
  "stat_axis_parse",
  "stat_axis_value_parse",
] as const;

const ARCHES = ["x86_64", "arm64", "wasm32"] as const;

const PROVED_OBLIGATIONS: ReadonlyArray<{
  readonly routine: (typeof VARFONT_ROUTINES)[number];
  readonly arch: (typeof ARCHES)[number];
  readonly hints: boolean;
}> = [
  { routine: "stat_axis_parse", arch: "x86_64", hints: true },
  { routine: "stat_axis_parse", arch: "arm64", hints: true },
  { routine: "stat_axis_parse", arch: "wasm32", hints: true },
  { routine: "stat_axis_value_parse", arch: "x86_64", hints: true },
  { routine: "hvar_delta_set_index", arch: "x86_64", hints: false },
  { routine: "hvar_delta_set_index", arch: "arm64", hints: false },
  { routine: "hvar_delta_set_index", arch: "wasm32", hints: false },
];

interface WasmMemoryLike {
  readonly buffer: ArrayBuffer;
}
interface WasmInstanceLike {
  readonly exports: Record<string, unknown>;
}
interface WasmApi {
  readonly Module: new (bytes: Uint8Array) => unknown;
  readonly Instance: new (mod: unknown) => WasmInstanceLike;
}

function instantiateFontWasm(routine: string): WasmInstanceLike {
  const hex = readFileSync(join(ROOT, "catalog", "font", `${routine}@0.0.0`, "wasm32", "code.hex"), "utf8");
  const parsed = parseHexInput(hex);
  assert.equal(parsed.ok, true, `failed to parse wasm32 hex for ${routine}`);
  const wasm = (globalThis as unknown as { WebAssembly: WasmApi }).WebAssembly;
  return new wasm.Instance(new wasm.Module(new Uint8Array(parsed.bytes)));
}

function loadCaseBuffer(routine: string, caseName: string, bufName: string): Uint8Array {
  const raw = JSON.parse(
    readFileSync(join(ROOT, "catalog", "font", `${routine}@0.0.0`, "tests", "public.json"), "utf8"),
  ) as { cases: Array<{ name: string; buffers?: Record<string, string> }> };
  const found = raw.cases.find((c) => c.name === caseName);
  assert.ok(found !== undefined, `missing case ${caseName} in ${routine}`);
  const hex = found.buffers?.[bufName];
  assert.ok(typeof hex === "string", `missing buffer ${bufName} in ${routine}/${caseName}`);
  return new Uint8Array(Buffer.from(hex, "hex"));
}

function runCli(args: string[]): { status: number; stdout: string; stderr: string } {
  const zeroBin = process.env.ZERO_BIN;
  const cmd = zeroBin ? zeroBin : process.execPath;
  const cmdArgs = zeroBin ? args : [join(ROOT, "src/cli.ts"), ...args];
  const res = spawnSync(cmd, cmdArgs, {
    cwd: ROOT,
    encoding: "utf8",
    maxBuffer: 32 * 1024 * 1024,
  });
  return { status: res.status ?? 1, stdout: res.stdout, stderr: res.stderr };
}

describe("catalog/font variable-font tables (avar, HVAR, ItemVariationStore, DeltaSetIndexMap, STAT)", () => {
  it("validates, verifies, executes all public cases across x86_64/arm64/wasm32, and qualifies", () => {
    for (const routine of VARFONT_ROUTINES) {
      const base = join(ROOT, "catalog", "font", `${routine}@0.0.0`);
      const vAll = validateBundleDir(base);
      assert.equal(vAll.ok, true, `${routine} validate failed: ${vAll.errors.map((e) => e.message).join("; ")}`);

      for (const arch of ARCHES) {
        const adir = join(base, arch);
        const val = validateBundleDir(adir);
        assert.equal(val.ok, true, `${routine}/${arch} validate failed: ${val.errors.map((e) => e.message).join("; ")}`);
        const ver = verifyCatalogBundle(adir, true);
        assert.equal(ver.ok, true, `${routine}/${arch} verify failed: ${ver.code}: ${ver.message}`);
        assert.equal(ver.cases?.failed ?? 0, 0, `${routine}/${arch} had failing cases`);
        const total = (ver.cases?.executed ?? 0) + (ver.cases?.skipped ?? 0);
        assert.ok(total >= 10, `${routine}/${arch} expected >= 10 public cases, got ${total}`);
        if (arch === "arm64" || arch === "wasm32") {
          assert.ok((ver.cases?.executed ?? 0) >= 10, `${routine}/${arch} expected >= 10 executed cases`);
          assert.equal(ver.cases?.skipped ?? 0, 0, `${routine}/${arch} expected zero skipped cases`);
        }
      }
    }

    const qual = qualifyCatalog(join(ROOT, "catalog", "font"));
    assert.equal(qual.ok, true, "catalog/font xplat-qualify failed");
    assert.equal(qual.unqualified, 0, "expected zero unqualified bundles in catalog/font");
    const qualIds = new Set(qual.entries.filter((e) => e.status === "qualified").map((e) => e.id));
    for (const routine of VARFONT_ROUTINES) {
      assert.equal(qualIds.has(`font/${routine}`), true, `font/${routine} must be qualified`);
      assert.equal(qualIds.has(`font-arm64/${routine}`), true, `font-arm64/${routine} must be qualified`);
    }
  });

  it("composes fvar_axis_normalize -> avar_segment_map_apply -> hvar_delta_set_index -> ivs_delta_eval == hvar_advance_delta on real Inter Variable and Sahel VF bytes", () => {
    const fvarInst = instantiateFontWasm("fvar_axis_normalize");
    const avarInst = instantiateFontWasm("avar_segment_map_apply");
    const dsimInst = instantiateFontWasm("hvar_delta_set_index");
    const ivsInst = instantiateFontWasm("ivs_delta_eval");
    const hvarInst = instantiateFontWasm("hvar_advance_delta");

    const fvarNorm = fvarInst.exports.fvar_axis_normalize as (v: number, mn: number, df: number, mx: number) => number;
    const avarApply = avarInst.exports.avar_segment_map_apply as (b: number, l: number, ax: number, c: number) => number;
    const dsimLookup = dsimInst.exports.hvar_delta_set_index as (b: number, l: number, idx: number) => bigint;
    const ivsEval = ivsInst.exports.ivs_delta_eval as (b: number, l: number, dsi: number, c: number, ac: number) => bigint;
    const hvarDelta = hvarInst.exports.hvar_advance_delta as (b: number, l: number, gid: number, c: number, ac: number) => bigint;

    // Inter Variable: opsz=[14, 14, 32], wght=[100, 400, 900], real avar (52 B) and real HVAR (11,239 B)
    const interAvar = loadCaseBuffer("avar_segment_map_apply", "inter_vf_wght_interp_0_5", "buf");
    const interHvar = loadCaseBuffer("hvar_advance_delta", "inter_vf_gid1_opsz1_wght0", "buf");
    const ivsOff = new DataView(interHvar.buffer, interHvar.byteOffset).getUint32(4, false);
    const advOff = new DataView(interHvar.buffer, interHvar.byteOffset).getUint32(8, false);
    const interIvs = interHvar.subarray(ivsOff, advOff);
    const interDsim = interHvar.subarray(advOff);

    new Uint8Array((avarInst.exports.memory as WasmMemoryLike).buffer).set(interAvar, 64);
    new Uint8Array((dsimInst.exports.memory as WasmMemoryLike).buffer).set(interDsim, 64);
    new Uint8Array((ivsInst.exports.memory as WasmMemoryLike).buffer).set(interIvs, 256);
    new Uint8Array((hvarInst.exports.memory as WasmMemoryLike).buffer).set(interHvar, 256);

    const ivsDv = new DataView((ivsInst.exports.memory as WasmMemoryLike).buffer);
    const hvarDv = new DataView((hvarInst.exports.memory as WasmMemoryLike).buffer);

    const userCoords: ReadonlyArray<readonly [number, number]> = [
      [14, 400],
      [32, 400],
      [14, 650],
      [23, 700],
      [32, 900],
      [20, 200],
    ];
    for (const [opszUser, wghtUser] of userCoords) {
      const opszRaw = fvarNorm(opszUser << 16, 14 << 16, 14 << 16, 32 << 16);
      const wghtRaw = fvarNorm(wghtUser << 16, 100 << 16, 400 << 16, 900 << 16);
      const opszMapped = avarApply(64, interAvar.length, 0, opszRaw);
      const wghtMapped = avarApply(64, interAvar.length, 1, wghtRaw);
      assert.ok(opszMapped >= -16384 && opszMapped <= 16384);
      assert.ok(wghtMapped >= -16384 && wghtMapped <= 16384);

      ivsDv.setInt16(16, opszMapped, true);
      ivsDv.setInt16(18, wghtMapped, true);
      hvarDv.setInt16(16, opszMapped, true);
      hvarDv.setInt16(18, wghtMapped, true);

      for (const gid of [0, 1, 2, 36, 100, 500, 2936, 5000]) {
        const varIdx = dsimLookup(64, interDsim.length, gid);
        assert.ok(varIdx >= 0n, `dsim lookup failed for Inter gid=${gid}`);
        const dSplit = ivsEval(256, interIvs.length, Number(varIdx), 16, 2);
        const dDirect = hvarDelta(256, interHvar.length, gid, 16, 2);
        assert.equal(dDirect, dSplit, `HVAR vs DSIM+IVS mismatch on Inter gid=${gid} (${opszUser},${wghtUser})`);
        assert.notEqual(dDirect, -2147483649n);
      }
    }

    // Sahel VF: full 943 B real HVAR table composition check
    const sahelHvar = loadCaseBuffer("hvar_advance_delta", "sahel_vf_gid1_at_max", "buf");
    const sIvsOff = new DataView(sahelHvar.buffer, sahelHvar.byteOffset).getUint32(4, false);
    const sAdvOff = new DataView(sahelHvar.buffer, sahelHvar.byteOffset).getUint32(8, false);
    const sahelIvs = sahelHvar.subarray(sIvsOff, sAdvOff);
    const sahelDsim = sahelHvar.subarray(sAdvOff);

    new Uint8Array((dsimInst.exports.memory as WasmMemoryLike).buffer).set(sahelDsim, 64);
    new Uint8Array((ivsInst.exports.memory as WasmMemoryLike).buffer).set(sahelIvs, 256);
    new Uint8Array((hvarInst.exports.memory as WasmMemoryLike).buffer).set(sahelHvar, 256);
    for (const c of [-16384, 0, 8192, 16384]) {
      ivsDv.setInt16(16, c, true);
      hvarDv.setInt16(16, c, true);
      for (const gid of [0, 1, 3, 5, 10, 100, 500]) {
        const varIdx = dsimLookup(64, sahelDsim.length, gid);
        assert.ok(varIdx >= 0n);
        assert.equal(
          hvarDelta(256, sahelHvar.length, gid, 16, 1),
          ivsEval(256, sahelIvs.length, Number(varIdx), 16, 1),
          `HVAR vs DSIM+IVS mismatch on Sahel gid=${gid} c=${c}`,
        );
      }
    }

    // Unsupported axis_count (> 64) must fail closed on wasm32 as well as native arches
    assert.equal(ivsEval(256, sahelIvs.length, 0, 16, 65), -2147483649n);
    assert.equal(hvarDelta(256, sahelHvar.length, 0, 16, 65), -2147483649n);
  });

  it("parses all design axes and axis values of real Inter Variable STAT table", () => {
    const axisInst = instantiateFontWasm("stat_axis_parse");
    const valInst = instantiateFontWasm("stat_axis_value_parse");
    const axisParse = axisInst.exports.stat_axis_parse as (o: number, b: number, l: number, i: number) => number;
    const valParse = valInst.exports.stat_axis_value_parse as (o: number, b: number, l: number, i: number) => number;

    const interStat = loadCaseBuffer("stat_axis_parse", "inter_vf_axis0_opsz", "buf");
    new Uint8Array((axisInst.exports.memory as WasmMemoryLike).buffer).set(interStat, 64);
    new Uint8Array((valInst.exports.memory as WasmMemoryLike).buffer).set(interStat, 64);
    const axisDv = new DataView((axisInst.exports.memory as WasmMemoryLike).buffer);
    const valDv = new DataView((valInst.exports.memory as WasmMemoryLike).buffer);

    const expectedTags = [0x6f70737a, 0x77676874, 0x6974616c]; // opsz, wght, ital
    for (let a = 0; a < expectedTags.length; a++) {
      assert.equal(axisParse(0, 64, interStat.length, a), 3);
      assert.equal(axisDv.getUint32(0, true), expectedTags[a]);
      assert.equal(axisDv.getUint32(8, true), a);
      assert.equal(axisDv.getUint32(16, true), 12);
      assert.equal(axisDv.getUint32(20, true), 2);
    }
    assert.equal(axisParse(0, 64, interStat.length, 3), -1);

    let fmt1Count = 0;
    let fmt3Count = 0;
    for (let v = 0; v < 12; v++) {
      const fmt = valParse(0, 64, interStat.length, v);
      assert.ok(fmt === 1 || fmt === 3, `unexpected Inter STAT axis value format ${fmt} at index ${v}`);
      assert.equal(valDv.getUint32(0, true), fmt);
      if (fmt === 1) fmt1Count++;
      if (fmt === 3) fmt3Count++;
    }
    assert.equal(fmt1Count, 10);
    assert.equal(fmt3Count, 2);
    assert.equal(valParse(0, 64, interStat.length, 12), -1);
  });

  it("proves all 7 formal proof obligations live when Z3 is available", (t) => {
    const z3Check = spawnSync("z3", ["--version"], { encoding: "utf8" });
    if (z3Check.status !== 0) {
      t.skip("z3 not available on PATH");
      return;
    }

    const tmp = mkdtempSync(join(tmpdir(), "zl-vf-prove-"));
    try {
      for (const ob of PROVED_OBLIGATIONS) {
        const base = join("catalog", "font", `${ob.routine}@0.0.0`, ob.arch);
        const args = ["prove", "--spec", join(base, "spec.json"), "--solver", "z3", "--json"];
        if (ob.hints) {
          args.push("--hints", join(base, "proof.json"));
        }
        if (ob.arch === "wasm32") {
          const parsed = parseHexInput(readFileSync(join(ROOT, base, "code.hex"), "utf8"));
          assert.equal(parsed.ok, true);
          const wasmPath = join(tmp, `${ob.routine}.wasm`);
          writeFileSync(wasmPath, Buffer.from(parsed.bytes));
          args.push("--target", "wasm32", "--wasm", wasmPath, "--func", ob.routine);
        } else if (ob.arch === "arm64") {
          args.push("--dir", base, "--target", "linux-aarch64", "--profile", "zerolang-func-arm64-v2");
        } else {
          args.push("--dir", base, "--target", "linux-x86_64");
        }
        const res = runCli(args);
        assert.equal(res.status, 0, `${ob.routine}/${ob.arch} prove failed: ${res.stdout}${res.stderr}`);
        const json = JSON.parse(res.stdout) as { ok: boolean; verdict: string };
        assert.equal(json.ok, true, `${ob.routine}/${ob.arch} prove ok=false`);
        assert.equal(json.verdict, "PROVED", `${ob.routine}/${ob.arch} expected PROVED, got ${json.verdict}`);
      }
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  });
});
