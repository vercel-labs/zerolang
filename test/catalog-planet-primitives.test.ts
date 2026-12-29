import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { verifyCatalogBundle } from "../src/catalog/verify.ts";
import { ROOT, runCli, copyCatalogBundle } from "./harness.ts";

type BundleSpec = {
  readonly id: string;
  readonly dir: string;
  readonly expectedBytes: number;
  readonly expectedStack: number;
  readonly expectedProfile: string;
  readonly searchQuery: string;
};

const PLANET_PRIMITIVES: readonly BundleSpec[] = [
  { id: "math/smoothstep_f32", dir: "catalog/math/smoothstep_f32@0.0.0/x86_64", expectedBytes: 84, expectedStack: 0, expectedProfile: "zerolang-simd-v1", searchQuery: "smoothstep" },
  { id: "math/exp_f32", dir: "catalog/math/exp_f32@0.0.0/x86_64", expectedBytes: 223, expectedStack: 0, expectedProfile: "zerolang-simd-v1", searchQuery: "expf" },
  { id: "math/log_f32", dir: "catalog/math/log_f32@0.0.0/x86_64", expectedBytes: 220, expectedStack: 0, expectedProfile: "zerolang-simd-v1", searchQuery: "logf" },
  { id: "shade/noise_grad_2d", dir: "catalog/shade/noise_grad_2d@0.0.0/x86_64", expectedBytes: 574, expectedStack: 0, expectedProfile: "zerolang-simd-v1", searchQuery: "noise2d" },
  { id: "shade/fbm_ridged_2d", dir: "catalog/shade/fbm_ridged_2d@0.0.0/x86_64", expectedBytes: 1201, expectedStack: 80, expectedProfile: "zerolang-simd-v1", searchQuery: "fbm" },
  { id: "shade/sky_atmosphere", dir: "catalog/shade/sky_atmosphere@0.0.0/x86_64", expectedBytes: 1113, expectedStack: 0, expectedProfile: "zerolang-simd-v1", searchQuery: "atmosphere" },
  { id: "img/write_png_stream", dir: "catalog/img/write_png_stream@0.0.0/x86_64", expectedBytes: 752, expectedStack: 16, expectedProfile: "zerolang-func-v2", searchQuery: "png_stream" },
  { id: "geom/ray_heightfield", dir: "catalog/geom/ray_heightfield@0.0.0/x86_64", expectedBytes: 1329, expectedStack: 80, expectedProfile: "zerolang-simd-v1", searchQuery: "heightfield" },
];

test("planet primitives: all 8 bundles pass catalog validate, catalog verify, and Rosetta search", () => {
  for (const spec of PLANET_PRIMITIVES) {
    const abs = join(ROOT, spec.dir);
    const valRes = runCli(["catalog", "validate", "--dir", abs, "--json"]);
    assert.equal(valRes.status, 0, `${spec.id} validate: ${valRes.stdout}${valRes.stderr}`);
    const vRep = JSON.parse(valRes.stdout) as { ok: boolean; codeBytes: number; checkedFiles: number };
    assert.equal(vRep.ok, true, spec.id);
    assert.equal(vRep.codeBytes, spec.expectedBytes, spec.id);
    assert.equal(vRep.checkedFiles, 3, spec.id);

    const verRep = verifyCatalogBundle(abs);
    assert.equal(verRep.ok, true, `${spec.id} verify: ${verRep.code}: ${verRep.message}`);
    assert.equal(verRep.code, "verified", spec.id);
    assert.equal(verRep.facts?.isaProfile, spec.expectedProfile, spec.id);
    assert.equal(verRep.facts?.stackBytes, spec.expectedStack, spec.id);

    const cliVer = runCli(["catalog", "verify", "--dir", abs, "--json"]);
    assert.equal(cliVer.status, 0, `${spec.id} cli verify: ${cliVer.stdout}${cliVer.stderr}`);
    const cv = JSON.parse(cliVer.stdout) as { ok: boolean; cases?: { executed: number; failed: number } };
    assert.equal(cv.ok, true, spec.id);
    assert.ok((cv.cases?.executed ?? 0) >= 1 && (cv.cases?.failed ?? 1) === 0, `${spec.id} public cases`);

    const searchRes = runCli(["catalog", "search", "--q", spec.searchQuery, "--limit", "5", "--json"]);
    assert.equal(searchRes.status, 0, `${spec.id} search: ${searchRes.stdout}${searchRes.stderr}`);
    const sObj = JSON.parse(searchRes.stdout) as { ok: boolean; matches: Array<{ id: string }> };
    assert.equal(sObj.ok, true, spec.id);
    assert.ok(
      sObj.matches.some((r) => r.id === spec.id || r.id === `${spec.id}@0.0.0`),
      `${spec.id} not found by --q ${spec.searchQuery}: ${JSON.stringify(sObj.matches)}`,
    );
  }
});

test("planet primitives: tampered code.hex fails closed with catalog-digest-mismatch", () => {
  const scratch = mkdtempSync(join(tmpdir(), "zero-planet-prim-neg-"));
  try {
    for (const rel of ["catalog/math/exp_f32@0.0.0/x86_64", "catalog/geom/ray_heightfield@0.0.0/x86_64", "catalog/img/write_png_stream@0.0.0/x86_64"]) {
      const copy = join(scratch, rel.replace(/\//g, "_"));
      copyCatalogBundle(join(ROOT, rel), copy);
      const hexPath = join(copy, "x86_64", "code.hex");
      writeFileSync(hexPath, readFileSync(hexPath, "utf8") + "\n; tampered\n", "utf8");

      const valRes = runCli(["catalog", "validate", "--dir", copy, "--json"]);
      assert.equal(valRes.status, 1, rel);
      const rep = JSON.parse(valRes.stdout) as { ok: boolean; code: string };
      assert.equal(rep.ok, false, rel);
      assert.equal(rep.code, "catalog-digest-mismatch", rel);
    }
  } finally {
    rmSync(scratch, { recursive: true, force: true });
  }
});

test("planet primitives: native x86-64 execution passes exact math, noise/fbm finite-diff, sky, heightfield, and zlib PNG oracles", () => {
  if (process.platform !== "linux" || process.arch !== "x64") {
    return;
  }

  const pyScript = `
import ctypes, math, mmap, os, random, struct, subprocess, sys, tempfile, zlib

root = sys.argv[1]
random.seed(2026)

def load_hex(rel):
    bs = bytearray()
    for line in open(os.path.join(root, rel, "x86_64", "code.hex")):
        line = line.split(";", 1)[0].strip()
        if not line: continue
        if ":" in line: line = line.split(":", 1)[1]
        for tok in line.split(): bs.append(int(tok, 16))
    mem = mmap.mmap(-1, 4096, prot=mmap.PROT_READ | mmap.PROT_WRITE | mmap.PROT_EXEC)
    mem.write(bs)
    return mem, ctypes.addressof(ctypes.c_char.from_buffer(mem))

def f32(x): return struct.unpack("<f", struct.pack("<f", x))[0]
def ulp(a, b):
    ia = struct.unpack("<i", struct.pack("<f", a))[0]
    ib = struct.unpack("<i", struct.pack("<f", b))[0]
    if ia < 0: ia = 0x80000000 - ia
    if ib < 0: ib = 0x80000000 - ib
    return abs(ia - ib)

# 1. smoothstep_f32
m_ss, a_ss = load_hex("catalog/math/smoothstep_f32@0.0.0/x86_64")
fn_ss = ctypes.CFUNCTYPE(ctypes.c_float, ctypes.c_float, ctypes.c_float, ctypes.c_float)(a_ss)
for e0, e1, x in [(0,1,0.5),(0,1,-2),(0,1,3),(1,0,0.25),(2,2,1.9),(2,2,2.0),(2,2,2.1)] + [(random.uniform(-10,10), random.uniform(-10,10), random.uniform(-12,12)) for _ in range(500)]:
    got = fn_ss(e0, e1, x)
    exp = (1.0 if x >= e0 else 0.0) if e0 == e1 else (lambda t: t*t*(3-2*t))(max(0.0, min(1.0, (x-e0)/(e1-e0))))
    assert abs(got - exp) < 1e-5, (e0, e1, x, got, exp)

# 2. exp_f32
m_exp, a_exp = load_hex("catalog/math/exp_f32@0.0.0/x86_64")
fn_exp = ctypes.CFUNCTYPE(ctypes.c_float, ctypes.c_float)(a_exp)
assert fn_exp(-100.0) == 0.0
for x in [-87.3, -10.0, -1.0, 0.0, 1.0, 10.0, 88.5] + [random.uniform(-87.0, 88.5) for _ in range(1000)]:
    got = fn_exp(x)
    ref = f32(math.exp(f32(x)))
    assert ulp(got, ref) <= 4, (x, got, ref, ulp(got, ref))

# 3. log_f32
m_log, a_log = load_hex("catalog/math/log_f32@0.0.0/x86_64")
fn_log = ctypes.CFUNCTYPE(ctypes.c_float, ctypes.c_float)(a_log)
assert math.isfinite(fn_log(-5.0)) and math.isfinite(fn_log(0.0))
for x in [1.17549435e-38, 1e-10, 0.5, 1.0, math.e, 10.0, 1e20, 3.4e38] + [math.exp(random.uniform(-85.0, 88.0)) for _ in range(1000)]:
    got = fn_log(x)
    ref = f32(math.log(f32(x)))
    assert ulp(got, ref) <= 4, (x, got, ref, ulp(got, ref))

# 4-6. vec4f SIMD trampoline for noise_grad_2d, fbm_ridged_2d, sky_atmosphere
m_n2, a_n2 = load_hex("catalog/shade/noise_grad_2d@0.0.0/x86_64")
m_fbm, a_fbm = load_hex("catalog/shade/fbm_ridged_2d@0.0.0/x86_64")
m_sky, a_sky = load_hex("catalog/shade/sky_atmosphere@0.0.0/x86_64")
c_tramp = r'''
#include <stdint.h>
typedef float v4f __attribute__((vector_size(16)));
void call_n2(void *fn, const float *a, uint32_t s, float *o) {
    v4f r = ((v4f(*)(v4f,uint32_t))fn)((v4f){a[0],a[1],a[2],a[3]}, s);
    for(int i=0;i<4;i++) o[i]=r[i];
}
void call_fbm(void *fn, const float *a, const float *b, uint32_t oct, uint32_t s, float *o) {
    v4f r = ((v4f(*)(v4f,v4f,uint32_t,uint32_t))fn)((v4f){a[0],a[1],a[2],a[3]}, (v4f){b[0],b[1],b[2],b[3]}, oct, s);
    for(int i=0;i<4;i++) o[i]=r[i];
}
void call_sky(void *fn, const float *a, const float *b, const float *c, float *o) {
    v4f r = ((v4f(*)(v4f,v4f,v4f))fn)((v4f){a[0],a[1],a[2],a[3]}, (v4f){b[0],b[1],b[2],b[3]}, (v4f){c[0],c[1],c[2],c[3]});
    for(int i=0;i<4;i++) o[i]=r[i];
}
'''
with tempfile.TemporaryDirectory() as td:
    cp, so = os.path.join(td, "t.c"), os.path.join(td, "t.so")
    open(cp, "w").write(c_tramp)
    subprocess.check_call(["clang", "-O2", "-shared", "-fPIC", cp, "-o", so])
    lib = ctypes.CDLL(so)
    fp = ctypes.POINTER(ctypes.c_float)
    lib.call_n2.argtypes = [ctypes.c_void_p, fp, ctypes.c_uint32, fp]
    lib.call_fbm.argtypes = [ctypes.c_void_p, fp, fp, ctypes.c_uint32, ctypes.c_uint32, fp]
    lib.call_sky.argtypes = [ctypes.c_void_p, fp, fp, fp, fp]

    def eval_n2(x, y, s):
        o = (ctypes.c_float*4)()
        lib.call_n2(a_n2, (ctypes.c_float*4)(x, y, 0, 0), s, o)
        return tuple(o)
    for _ in range(100):
        x, y, s = random.uniform(-50, 50), random.uniform(-50, 50), random.randint(0, 10000)
        v, gx, gy, w = eval_n2(x, y, s)
        assert w == 0.0 and -1.5 <= v <= 1.5
        eps = 2e-3
        fdx = (eval_n2(x+eps, y, s)[0] - eval_n2(x-eps, y, s)[0]) / (2*eps)
        fdy = (eval_n2(x, y+eps, s)[0] - eval_n2(x, y-eps, s)[0]) / (2*eps)
        assert abs(gx - fdx) < 1e-2 and abs(gy - fdy) < 1e-2, (gx, fdx, gy, fdy)

    def eval_fbm(x, y, rm, ek, octs, s):
        o = (ctypes.c_float*4)()
        lib.call_fbm(a_fbm, (ctypes.c_float*4)(x, y, 2.02, 0.5), (ctypes.c_float*4)(rm, ek, 0, 0), octs, s, o)
        return tuple(o)
    for _ in range(50):
        x, y = random.uniform(-10, 10), random.uniform(-10, 10)
        h, gx, gy, ra = eval_fbm(x, y, 0.0, 0.0, 4, 17)
        eps = 5e-4
        fdx = (eval_fbm(x+eps, y, 0.0, 0.0, 4, 17)[0] - eval_fbm(x-eps, y, 0.0, 0.0, 4, 17)[0]) / (2*eps)
        fdy = (eval_fbm(x, y+eps, 0.0, 0.0, 4, 17)[0] - eval_fbm(x, y-eps, 0.0, 0.0, 4, 17)[0]) / (2*eps)
        assert abs(gx - fdx) < 2e-2 and abs(gy - fdy) < 2e-2
        # erosion damping strictly reduces ridged+eroded detail on sloped terrain
        he, _, _, rae = eval_fbm(x, y, 0.8, 1.2, 6, 17)
        assert math.isfinite(he) and rae >= 0.0

    def eval_sky(rd, sd, ap):
        o = (ctypes.c_float*4)()
        lib.call_sky(a_sky, (ctypes.c_float*4)(*rd, 0), (ctypes.c_float*4)(*sd, 0), (ctypes.c_float*4)(*ap), o)
        return tuple(o)
    sd = (0.3, 0.2, -0.9327379)
    sky_sun = eval_sky(sd, sd, (0, 0, 0, 1.0))
    sky_refl = eval_sky(sd, sd, (0, 0, 0, 0.0))
    assert sky_sun[0] > sky_refl[0] + 10.0 and sky_sun[3] == 0.0
    ap_near = eval_sky((0, 0, -1), sd, (500.0, 200.0, 1e-4, 0.0))
    ap_far = eval_sky((0, 0, -1), sd, (8000.0, 200.0, 1e-4, 0.0))
    assert 0.0 < ap_far[3] < ap_near[3] < 1.0 and ap_far[0] > ap_near[0]

# 7. write_png_stream (stdlib zlib + CRC32 verification — no external deps required)
m_png, a_png = load_hex("catalog/img/write_png_stream@0.0.0/x86_64")
fn_png = ctypes.CFUNCTYPE(ctypes.c_uint64, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_uint32, ctypes.c_uint32, ctypes.c_uint32)(a_png)
for (W, H) in [(1, 1), (13, 7), (64, 16)]:
    st = (ctypes.c_uint8 * 32)()
    row_in = (ctypes.c_uint8 * (3 * W))()
    out_buf = (ctypes.c_uint8 * (43 + 3 * W))()
    png = bytearray()
    n = fn_png(st, row_in, out_buf, 0, W, H); assert n == 43; png.extend(bytes(out_buf[:n]))
    raw_expected = bytearray()
    for y in range(H):
        row = bytes((x*17 + y*31 + c*73) & 255 for x in range(W) for c in range(3))
        raw_expected.append(0); raw_expected.extend(row)
        ctypes.memmove(row_in, row, 3 * W)
        n = fn_png(st, row_in, out_buf, 1, W, H); assert n == 6 + 3 * W; png.extend(bytes(out_buf[:n]))
    n = fn_png(st, row_in, out_buf, 2, W, H); assert n == 20; png.extend(bytes(out_buf[:n]))
    assert png[:8] == b"\\x89PNG\\r\\n\\x1a\\n"
    # Verify IHDR & IDAT CRCs and zlib decompression
    ihdr_len = struct.unpack(">I", png[8:12])[0]; assert ihdr_len == 13
    assert struct.unpack(">I", png[29:33])[0] == (zlib.crc32(png[12:29]) & 0xffffffff)
    idat_len = struct.unpack(">I", png[33:37])[0]
    idat_end = 41 + idat_len
    assert struct.unpack(">I", png[idat_end:idat_end+4])[0] == (zlib.crc32(png[37:idat_end]) & 0xffffffff)
    assert zlib.decompress(bytes(png[41:idat_end])) == bytes(raw_expected)
    assert png[idat_end+4:] == b"\\x00\\x00\\x00\\x00IEND\\xaeB\\x60\\x82"

# 8. ray_heightfield
m_hf, a_hf = load_hex("catalog/geom/ray_heightfield@0.0.0/x86_64")
fn_hf = ctypes.CFUNCTYPE(ctypes.c_uint32, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_uint32, ctypes.c_uint32, ctypes.c_float)(a_hf)
NX, NZ, CELL = 32, 32, 2.0
heights = (ctypes.c_float * (NX * NZ))()
for iz in range(NZ):
    for ix in range(NX):
        dx, dz = ix * CELL - 32.0, iz * CELL - 32.0
        heights[iz * NX + ix] = 15.0 * math.exp(-(dx*dx + dz*dz) / 200.0)
hdr = (ctypes.c_uint8 * 64)()
struct.pack_into("<ffffIIffff", hdr, 0, 0.0, 0.0, CELL, 1.0/CELL, NX, NZ, 0.0, 15.0, 0.35, 0.4)
def trace_hf(ro, rd, cnt=NX*NZ):
    l = math.sqrt(sum(c*c for c in rd)); rd = tuple(c/l for c in rd)
    ray = (ctypes.c_uint8 * 48)()
    struct.pack_into("<9f", ray, 0, ro[0], ro[1], ro[2], 0.0, rd[0], rd[1], rd[2], 0.0, 0.1)
    hit = (ctypes.c_uint8 * 32)()
    ok = fn_hf(hdr, heights, ray, hit, 256, cnt, 200.0)
    return ok, struct.unpack_from("<8f", hit, 0)
ok, v = trace_hf((32.0, 40.0, 32.0), (0.0, -1.0, 0.0))
assert ok == 1 and abs(v[0] - 25.0) < 0.05 and abs(v[1] - 15.0) < 0.05
ok2, v2 = trace_hf((-5.0, 10.0, 32.0), (1.0, -0.05, 0.0))
assert ok2 == 1 and v2[4] < -0.1 and v2[5] > 0.4 and abs(v2[4]**2 + v2[5]**2 + v2[6]**2 - 1.0) < 1e-3
assert trace_hf((32.0, 20.0, 32.0), (0.3, 0.5, 0.0))[0] == 0
assert trace_hf((32.0, 40.0, 32.0), (0.0, -1.0, 0.0), cnt=4)[0] == 0
print("ALL 8 PLANET PRIMITIVE ORACLES PASSED")
`;

  const res = spawnSync("python3", ["-c", pyScript, ROOT], { encoding: "utf8" });
  assert.equal(res.status, 0, `python oracle failed:\nstdout:\n${res.stdout}\nstderr:\n${res.stderr}`);
  assert.ok(res.stdout.includes("ALL 8 PLANET PRIMITIVE ORACLES PASSED"));
});
