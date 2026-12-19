import { test } from "node:test";
import assert from "node:assert/strict";
import { readdirSync, readFileSync, existsSync } from "node:fs";
import { join, resolve } from "node:path";

import { verifyCatalogBundle, verifyContractBytes } from "../src/catalog/verify.ts";
import { parseJson } from "../src/catalog/json.ts";
import { validateContract, type RoutineContract } from "../src/catalog/schema.ts";
import { runCli } from "./harness.ts";

const ROOT = resolve(".");

const PREVIOUSLY_FAILING: readonly string[] = [
  "arena/alloc@0.0.0",
  "core/fmt_i64_dec@0.0.0",
  "core/fmt_u64_dec@0.0.0",
  "core/fmt_u64_hex@0.0.0",
  "core/sort_u64@0.0.0",
  "geom/bvh_build_sah@0.0.0",
  "geom/bvh_traverse@0.0.0",
  "geom/grid_traverse@0.0.0",
  "img/aa_resolve@0.0.0",
  "img/denoise_atrous@0.0.0",
  "img/fmt_ppm_header@0.0.0",
  "img/write_png_stored@0.0.0",
  "rast/clip_tri_frustum@0.0.0",
  "rast/tri_raster_z@0.0.0",
];

function loadBundle(rel: string): { contract: RoutineContract; code: number[] } {
  const dir = join(ROOT, "catalog", rel);
  const raw = readFileSync(join(dir, "contract.json"), "utf8");
  const parsed = parseJson(raw);
  assert.equal(parsed.ok, true, `${rel}: contract JSON parse failed`);
  const val = validateContract(parsed.value);
  assert.equal(val.ok, true, `${rel}: contract validation failed`);
  const bin = Array.from(readFileSync(join(dir, "x86_64", "code.bin")));
  return { contract: val.value, code: bin };
}

function nopOut(code: readonly number[], offset: number, length: number): number[] {
  const out = code.slice();
  for (let i = 0; i < length; i++) {
    out[offset + i] = 0x90;
  }
  return out;
}

function findAllBundles(dir: string, out: string[] = []): string[] {
  for (const ent of readdirSync(dir, { withFileTypes: true })) {
    const p = join(dir, ent.name);
    if (ent.isDirectory()) {
      if (existsSync(join(p, "manifest.json"))) out.push(p);
      else findAllBundles(p, out);
    }
  }
  return out;
}

test("all 88 catalog bundles pass verifyCatalogBundle and CLI catalog verify", () => {
  const bundles = findAllBundles(join(ROOT, "catalog")).sort();
  assert.ok(bundles.length >= 88, `expected at least 88 catalog bundles, got ${bundles.length}`);
  for (const abs of bundles) {
    const rep = verifyCatalogBundle(abs);
    assert.equal(rep.ok, true, `${abs}: ${rep.code}: ${rep.message}`);
  }
  for (const rel of PREVIOUSLY_FAILING) {
    const abs = join(ROOT, "catalog", rel);
    const cli = runCli(["catalog", "verify", "--dir", abs, "--json"]);
    assert.equal(cli.status, 0, `${rel} CLI failed: ${cli.stdout}${cli.stderr}`);
    const parsed = JSON.parse(cli.stdout) as { ok: boolean; code: string };
    assert.equal(parsed.ok, true, `${rel}: CLI JSON ok !== true`);
    assert.equal(parsed.code, "verified", `${rel}: CLI JSON code !== verified`);
  }
});

test("negative: arena/alloc fails closed when capacity or overflow guard is removed", () => {
  const { contract, code } = loadBundle("arena/alloc@0.0.0");
  // Positive baseline
  assert.equal(verifyContractBytes(contract, code).ok, true);
  // NOP out the `cmp r8, [rdi+0x10]; ja fail` capacity check at 0x3b..0x41
  const noCap = nopOut(code, 0x3b, 6);
  const capRes = verifyContractBytes(contract, noCap);
  assert.equal(capRes.ok, false, "arena/alloc without capacity guard must fail closed");
  // NOP out the `jb fail` overflow check after `add r8, rsi` at 0x39..0x3b
  const noOv = nopOut(code, 0x39, 2);
  const ovRes = verifyContractBytes(contract, noOv);
  assert.equal(ovRes.ok, false, "arena/alloc without overflow guard must fail closed");
});

test("negative: decimal and hex formatters fail closed when output span is shrunk by 1 byte", () => {
  const cases: readonly [string, number][] = [
    ["core/fmt_u64_hex@0.0.0", 15],
    ["core/fmt_u64_dec@0.0.0", 9],
    ["core/fmt_i64_dec@0.0.0", 19],
    ["img/fmt_ppm_header@0.0.0", 18],
  ];
  for (const [rel, shrunkSpan] of cases) {
    const { contract, code } = loadBundle(rel);
    assert.equal(verifyContractBytes(contract, code).ok, true, `${rel} baseline must verify`);
    const shrunk: RoutineContract = structuredClone(contract);
    const ptrParam = shrunk.abi.params.find((p) => p.kind === "ptr");
    assert.ok(ptrParam !== undefined && ptrParam.kind === "ptr", rel);
    ptrParam.span_bytes = { op: "const", value: shrunkSpan };
    const res = verifyContractBytes(shrunk, code);
    assert.equal(res.ok, false, `${rel} with span_bytes=${shrunkSpan} must fail closed`);
    assert.equal(res.code, "illegal-memory-access", `${rel}: got ${res.code}`);
  }
});

test("negative: clip_tri_frustum fails closed when 3-cycle wrap check is broken", () => {
  const { contract, code } = loadBundle("rast/clip_tri_frustum@0.0.0");
  assert.equal(verifyContractBytes(contract, code).ok, true);
  // Corrupt `cmp r9d, 3` (0x41 0x83 0xf9 0x03) to `cmp r9d, 4` so wrap allows index 3 -> OOB.
  const idx = code.findIndex(
    (_, i) => code[i] === 0x41 && code[i + 1] === 0x83 && code[i + 2] === 0xf9 && code[i + 3] === 0x03,
  );
  assert.ok(idx >= 0, "expected `cmp r9d, 3` in clip_tri_frustum");
  const bad = code.slice();
  bad[idx + 3] = 0x04;
  const res = verifyContractBytes(contract, bad);
  assert.equal(res.ok, false, "clip_tri_frustum with wrap limit 4 must fail closed");
});

test("negative: bvh_traverse fails closed when DFS stack push limit exceeds scratch capacity", () => {
  const { contract, code } = loadBundle("geom/bvh_traverse@0.0.0");
  assert.equal(verifyContractBytes(contract, code).ok, true);
  // Raise `cmp r9d, 0x3e` (41 83 f9 3e) push guard to `0x41` so stack can overflow 64-entry scratch.
  const idx = code.findIndex(
    (_, i) => code[i] === 0x41 && code[i + 1] === 0x83 && code[i + 2] === 0xf9 && code[i + 3] === 0x3e,
  );
  assert.ok(idx >= 0, "expected `cmp r9d, 0x3e` stack depth check in bvh_traverse");
  const bad = code.slice();
  bad[idx + 3] = 0x41;
  const res = verifyContractBytes(contract, bad);
  assert.equal(res.ok, false, "bvh_traverse with oversized stack push limit must fail closed");
});

test("negative: bvh_build_sah fails closed when max depth guard exceeds scratch capacity", () => {
  const { contract, code } = loadBundle("geom/bvh_build_sah@0.0.0");
  assert.equal(verifyContractBytes(contract, code).ok, true);
  // Find `cmp ebp, 0x3e` (0x83 0xfd 0x3e) and raise it to `0x42` (exceeds 64-entry DFS stack).
  const idx = code.findIndex(
    (_, i) => code[i] === 0x83 && code[i + 1] === 0xfd && code[i + 2] === 0x3e,
  );
  assert.ok(idx >= 0, "expected `cmp ebp, 0x3e` depth guard in bvh_build_sah");
  const bad = code.slice();
  bad[idx + 2] = 0x42;
  const res = verifyContractBytes(contract, bad);
  assert.equal(res.ok, false, "bvh_build_sah with depth guard 66 must fail closed");
});

test("negative: 2D and polynomial span routines fail closed when declared span shrinks", () => {
  // img/write_png_stored: shrink out_buf constant from 63 to 60 -> IEND write exceeds span.
  {
    const { contract, code } = loadBundle("img/write_png_stored@0.0.0");
    assert.equal(verifyContractBytes(contract, code).ok, true);
    const shrunk: RoutineContract = structuredClone(contract);
    const outParam = shrunk.abi.params.find((p) => p.name === "out_buf");
    assert.ok(outParam !== undefined && outParam.kind === "ptr");
    assert.ok(typeof outParam.span_bytes === "object" && outParam.span_bytes.op === "add");
    outParam.span_bytes = {
      op: "add",
      a: { op: "const", value: 60 },
      b: outParam.span_bytes.b,
    };
    const res = verifyContractBytes(shrunk, code);
    assert.equal(res.ok, false, "write_png_stored with 60-byte header constant must fail closed");
    assert.equal(res.code, "illegal-memory-access");
  }

  // img/aa_resolve: shrink output span from 4*w*h to 3*w*h.
  {
    const { contract, code } = loadBundle("img/aa_resolve@0.0.0");
    assert.equal(verifyContractBytes(contract, code).ok, true);
    const shrunk: RoutineContract = structuredClone(contract);
    const outParam = shrunk.abi.params.find((p) => p.kind === "ptr" && p.access === "write");
    assert.ok(outParam !== undefined && outParam.kind === "ptr");
    const wParam = shrunk.abi.params.find((p) => p.name === "w");
    const hParam = shrunk.abi.params.find((p) => p.name === "h");
    assert.ok(wParam !== undefined && hParam !== undefined);
    outParam.span_bytes = {
      op: "mul",
      a: { op: "mul", a: { op: "param", reg: wParam.reg }, b: { op: "param", reg: hParam.reg } },
      b: { op: "const", value: 3 },
    };
    const res = verifyContractBytes(shrunk, code);
    assert.equal(res.ok, false, "aa_resolve with 3*w*h span must fail closed");
    assert.equal(res.code, "illegal-memory-access");
  }

  // rast/tri_raster_z: shrink color output span from 4*w*h to 2*w*h.
  {
    const { contract, code } = loadBundle("rast/tri_raster_z@0.0.0");
    assert.equal(verifyContractBytes(contract, code).ok, true);
    const shrunk: RoutineContract = structuredClone(contract);
    const outParam = shrunk.abi.params.find((p) => p.kind === "ptr" && p.access === "write");
    assert.ok(outParam !== undefined && outParam.kind === "ptr");
    const wParam = shrunk.abi.params.find((p) => p.name === "w");
    const hParam = shrunk.abi.params.find((p) => p.name === "h");
    assert.ok(wParam !== undefined && hParam !== undefined);
    outParam.span_bytes = {
      op: "mul",
      a: { op: "mul", a: { op: "param", reg: wParam.reg }, b: { op: "param", reg: hParam.reg } },
      b: { op: "const", value: 2 },
    };
    const res = verifyContractBytes(shrunk, code);
    assert.equal(res.ok, false, "tri_raster_z with 2*w*h color_buf span must fail closed");
    assert.equal(res.code, "illegal-memory-access");
  }
});
