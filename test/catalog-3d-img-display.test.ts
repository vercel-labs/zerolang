import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { buildRender3dElf, decodeAndVerifyPng } from "../examples/render3d/lib.ts";
import { verifyCatalogBundle } from "../src/catalog/verify.ts";
import { ROOT, runCli, withTempDecodedCatalog } from "./harness.ts";

type ImgSpec = {
  id: string;
  dir: string;
  expectedBytes: number;
  expectedStack: number;
  hasRodata: boolean;
};

const PR10_ROUTINES: readonly ImgSpec[] = [
  { id: "img/tonemap_aces", dir: "catalog/img/tonemap_aces@0.0.0", expectedBytes: 51, expectedStack: 0, hasRodata: true },
  { id: "img/tonemap_agx", dir: "catalog/img/tonemap_agx@0.0.0", expectedBytes: 468, expectedStack: 0, hasRodata: true },
  { id: "img/linear_to_srgb", dir: "catalog/img/linear_to_srgb@0.0.0", expectedBytes: 261, expectedStack: 0, hasRodata: true },
  { id: "img/aa_resolve", dir: "catalog/img/aa_resolve@0.0.0", expectedBytes: 203, expectedStack: 48, hasRodata: false },
  { id: "img/denoise_atrous", dir: "catalog/img/denoise_atrous@0.0.0", expectedBytes: 711, expectedStack: 96, hasRodata: false },
];

test("PR 10: all 5 new img/ bundles pass catalog validate and catalog verify", () => {
  for (const spec of PR10_ROUTINES) {
    const abs = join(ROOT, spec.dir);
    const valRes = runCli(["catalog", "validate", "--dir", abs, "--json"]);
    assert.equal(valRes.status, 0, `${spec.id} validate: ${valRes.stdout}${valRes.stderr}`);
    const vRep = JSON.parse(valRes.stdout) as { ok: boolean; codeBytes: number; checkedFiles: number };
    assert.equal(vRep.ok, true, spec.id);
    assert.equal(vRep.codeBytes, spec.expectedBytes, spec.id);
    assert.equal(vRep.checkedFiles, spec.hasRodata ? 7 : 6, spec.id);

    const verRep = verifyCatalogBundle(abs);
    if (spec.id === "img/denoise_atrous") {
      // Waiting on prover (proofs L2) with audited entry in catalog/exceptions.json.
      assert.equal(verRep.ok, false, `${spec.id} must fail closed without exception`);
      assert.equal(verRep.code, "non-monotone-back-edge", spec.id);
    } else {
      assert.equal(verRep.ok, true, `${spec.id} verify: ${verRep.code}: ${verRep.message}`);
      assert.equal(verRep.code, "verified", spec.id);
      assert.equal(verRep.facts?.isaProfile, "zerolang-simd-v1", spec.id);
      assert.equal(verRep.facts?.stackBytes, spec.expectedStack, spec.id);
    }
  }

  const aaContract = JSON.parse(
    readFileSync(join(ROOT, "catalog/img/aa_resolve@0.0.0/contract.json"), "utf8"),
  ) as { abi: { params: Array<{ name: string; max?: number }> } };
  const paramMax = new Map(aaContract.abi.params.map((p) => [p.name, p.max]));
  assert.equal(paramMax.get("w"), 4096);
  assert.equal(paramMax.get("h"), 4096);
  assert.equal(paramMax.get("scale"), 8);
});

test("PR 10: tampered linear_to_srgb x86_64/rodata.bin fails closed with catalog-digest-mismatch", () => {
  const scratch = mkdtempSync(join(tmpdir(), "zero-pr10-neg-"));
  try {
    const copy = join(scratch, "linear_to_srgb");
    cpSync(join(ROOT, "catalog/img/linear_to_srgb@0.0.0"), copy, { recursive: true });
    const roPath = join(copy, "x86_64", "rodata.hex");
    writeFileSync(roPath, readFileSync(roPath, "utf8") + "\n; tampered\n", "utf8");

    const valRes = runCli(["catalog", "validate", "--dir", copy, "--json"]);
    assert.equal(valRes.status, 1);
    const rep = JSON.parse(valRes.stdout) as { ok: boolean; code: string };
    assert.equal(rep.ok, false);
    assert.equal(rep.code, "catalog-digest-mismatch");
  } finally {
    rmSync(scratch, { recursive: true, force: true });
  }
});

test("PR 10: native x86-64 execution passes ACES, AgX, exact IEC sRGB LSB, SSAA resolve, and A-Trous oracles", () => {
  if (process.platform !== "linux" || process.arch !== "x64") {
    return;
  }

  const pyScript = `
import ctypes, math, mmap, os, random, struct, sys

root = sys.argv[1]
u64 = ctypes.c_uint64
u32 = ctypes.c_uint32

def f32(x):
    return struct.unpack("<f", struct.pack("<f", x))[0]

def load_bin(rel):
    data = open(os.path.join(root, "catalog", rel, "x86_64", "code.bin"), "rb").read()
    page = mmap.mmap(-1, 4096, prot=mmap.PROT_READ | mmap.PROT_WRITE | mmap.PROT_EXEC)
    page.write(data)
    return page, ctypes.addressof(ctypes.c_char.from_buffer(page))

def load_rodata(rel):
    data = open(os.path.join(root, "catalog", rel, "x86_64", "rodata.bin"), "rb").read()
    page = mmap.mmap(-1, 4096, prot=mmap.PROT_READ | mmap.PROT_WRITE)
    page.write(data)
    return page, ctypes.addressof(ctypes.c_char.from_buffer(page))

def alloc_buf(size=4096):
    sz = max(4096, ((size + 4095) // 4096) * 4096)
    p = mmap.mmap(-1, sz, prot=mmap.PROT_READ | mmap.PROT_WRITE)
    return p, ctypes.addressof(ctypes.c_char.from_buffer(p))

# Trampoline: invoke_tm(fn=rdi, rodata=rsi, xmm_in=rdx, xmm_out=rcx)
TRAMP = bytes.fromhex("48 89 f8 48 89 f7 0f 10 02 51 ff d0 59 0f 11 01 c3")
tp = mmap.mmap(-1, 4096, prot=mmap.PROT_READ | mmap.PROT_WRITE | mmap.PROT_EXEC)
tp.write(TRAMP)
invoke_tm = ctypes.CFUNCTYPE(u64, u64, u64, u64, u64)(ctypes.addressof(ctypes.c_char.from_buffer(tp)))

p_xi, a_xi = alloc_buf()
p_xo, a_xo = alloc_buf()
def call_tm(fn, ro, rgb):
    p_xi.seek(0); p_xi.write(struct.pack("<4f", *rgb))
    invoke_tm(fn, ro, a_xi, a_xo)
    p_xo.seek(0)
    return struct.unpack("<4f", p_xo.read(16))

rng = random.Random(10001)

# --- 1. img/tonemap_aces ---
p_ac, fn_aces = load_bin("img/tonemap_aces@0.0.0")
pr_ac, ar_ac = load_rodata("img/tonemap_aces@0.0.0")
for _ in range(300):
    rgb = [f32(rng.uniform(-0.2, 12.0)) for _ in range(3)] + [0.0]
    got = call_tm(fn_aces, ar_ac, rgb)
    for k in range(3):
        x = max(0.0, rgb[k])
        want = max(0.0, min(1.0, (x*(2.51*x + 0.03)) / (x*(2.43*x + 0.59) + 0.14)))
        assert abs(got[k] - want) < 1e-5, (rgb, got, want)
    assert got[3] == 0.0

# --- 2. img/tonemap_agx ---
p_ag, fn_agx = load_bin("img/tonemap_agx@0.0.0")
pr_ag, ar_ag = load_rodata("img/tonemap_agx@0.0.0")
def agx_ref(rgb):
    c = [max(rgb[k], 1e-10) for k in range(3)]
    m_in = [
        [0.84247906, 0.07843360, 0.07922375],
        [0.04232824, 0.87846864, 0.07916613],
        [0.04237565, 0.07843360, 0.87914297],
    ]
    m_out = [
        [1.19687900, -0.09802088, -0.09902975],
        [-0.05289685, 1.15190313, -0.09896118],
        [-0.05297163, -0.09804345, 1.15107368],
    ]
    v = [max(1e-10, sum(m_in[r][k]*c[k] for k in range(3))) for r in range(3)]
    x = [max(0.0, min(1.0, (math.log2(vk) + 12.47393) / 16.5)) for vk in v]
    s = [(((((15.5*xk - 40.14)*xk + 31.96)*xk - 6.868)*xk + 0.4298)*xk + 0.1191)*xk - 0.00232 for xk in x]
    out = [max(0.0, min(1.0, sum(m_out[r][k]*s[k] for k in range(3)))) for r in range(3)]
    return out

for _ in range(300):
    rgb = [f32(rng.uniform(0.0, 12.0)) for _ in range(3)] + [0.0]
    got = call_tm(fn_agx, ar_ag, rgb)
    want = agx_ref(rgb)
    for k in range(3):
        assert abs(got[k] - want[k]) < 1e-4, (rgb, got, want)
    assert got[3] == 0.0

# --- 3. img/linear_to_srgb (exact IEC 61966-2-1 LSB check across ALL 256 levels!) ---
p_sr, fn_srgb_addr = load_bin("img/linear_to_srgb@0.0.0")
pr_sr, ar_sr = load_rodata("img/linear_to_srgb@0.0.0")
fn_srgb = ctypes.CFUNCTYPE(u64, u64, u64, u32, u64)(fn_srgb_addr)

N = 2048
p_lin, a_lin = alloc_buf(N * 16)
p_rgb8, a_rgb8 = alloc_buf(N * 3)
lin_vals = []
for i in range(N):
    # Cover every sRGB level densely plus negative/over-1 clamp edges
    if i < 256:
        s = i / 255.0
        lin = s / 12.92 if s <= 0.04045 else ((s + 0.055) / 1.055) ** 2.4
        r, g, b = lin, lin, lin
    elif i == 256:
        r, g, b = -0.5, 0.0031308, 1.5
    else:
        r, g, b = rng.random(), rng.random(), rng.random()
    lin_vals.append((f32(r), f32(g), f32(b), 0.0))

p_lin.seek(0)
p_lin.write(b"".join(struct.pack("<4f", *px) for px in lin_vals))
ret = fn_srgb(a_lin, a_rgb8, N, ar_sr)
assert ret == N
p_rgb8.seek(0)
got_bytes = p_rgb8.read(N * 3)

def exact_srgb8(x):
    c = max(0.0, min(1.0, x))
    s = 12.92 * c if c <= 0.0031308 else 1.055 * (c ** (1.0 / 2.4)) - 0.055
    return int(s * 255.0 + 0.5)

max_lsb = 0
for i in range(N):
    for k in range(3):
        g = got_bytes[i*3 + k]
        w = exact_srgb8(lin_vals[i][k])
        diff = abs(g - w)
        if diff > max_lsb:
            max_lsb = diff
        assert diff <= 1, (i, k, lin_vals[i][k], g, w)
# All 256 exact round-trip levels must hit <= 1 LSB (in fact 0 LSB)
for lvl in range(256):
    assert got_bytes[lvl*3] == lvl, (lvl, got_bytes[lvl*3])

# --- 4. img/aa_resolve ---
p_aa, fn_aa_addr = load_bin("img/aa_resolve@0.0.0")
fn_aa = ctypes.CFUNCTYPE(u64, u64, u64, u32, u32, u32)(fn_aa_addr)
for scale in (2, 4):
    W, H = 5, 4
    hi_w, hi_h = W * scale, H * scale
    p_hi, a_hi = alloc_buf(hi_w * hi_h * 16)
    p_lo, a_lo = alloc_buf(W * H * 16)
    hi_px = [[f32(rng.random()) for _ in range(4)] for _ in range(hi_w * hi_h)]
    p_hi.seek(0); p_hi.write(b"".join(struct.pack("<4f", *px) for px in hi_px))
    ret = fn_aa(a_hi, a_lo, W, H, scale)
    assert ret == a_lo
    p_lo.seek(0)
    for oy in range(H):
        for ox in range(W):
            got = struct.unpack("<4f", p_lo.read(16))
            want = [0.0]*4
            for sy in range(scale):
                for sx in range(scale):
                    px = hi_px[(oy*scale + sy)*hi_w + (ox*scale + sx)]
                    for k in range(4):
                        want[k] += px[k]
            want = [v / (scale * scale) for v in want]
            for k in range(4):
                assert abs(got[k] - want[k]) < 1e-5, (scale, ox, oy, got, want)

# --- 5. img/denoise_atrous ---
p_dn, fn_dn_addr = load_bin("img/denoise_atrous@0.0.0")
fn_dn = ctypes.CFUNCTYPE(u64, u64, u64, u64, u64, u64, u32)(fn_dn_addr)
W, H, STEP = 8, 8, 2
p_dst, a_dst = alloc_buf(W * H * 16)
p_src, a_src = alloc_buf(W * H * 16)
p_nrm, a_nrm = alloc_buf(W * H * 16)
p_alb, a_alb = alloc_buf(W * H * 16)
p_prm, a_prm = alloc_buf(32)

src_px = [[f32(rng.uniform(0.0, 1.0)) for _ in range(3)] + [0.0] for _ in range(W * H)]
# Sharp normal/albedo edge at x = 4
nrm_px = [[0.0, 0.0, 1.0, 0.0] if (i % W) < 4 else [1.0, 0.0, 0.0, 0.0] for i in range(W * H)]
alb_px = [[0.8, 0.2, 0.2, 0.0] if (i % W) < 4 else [0.2, 0.2, 0.8, 0.0] for i in range(W * H)]
inv_sc2, inv_sn2, inv_sa2 = f32(2.0), f32(16.0), f32(8.0)

for p, arr in ((p_src, src_px), (p_nrm, nrm_px), (p_alb, alb_px)):
    p.seek(0); p.write(b"".join(struct.pack("<4f", *px) for px in arr))
p_prm.seek(0); p_prm.write(struct.pack("<4I4f", W, H, STEP, 0, inv_sc2, inv_sn2, inv_sa2, 0.0))

ret = fn_dn(a_dst, a_src, a_nrm, a_alb, a_prm, W * H)
assert ret == a_dst

kern = [0.0625, 0.25, 0.375, 0.25, 0.0625]
p_dst.seek(0)
for py in range(H):
    for px in range(W):
        got = struct.unpack("<4f", p_dst.read(16))
        c0, n0, a0 = src_px[py*W + px], nrm_px[py*W + px], alb_px[py*W + px]
        acc = [0.0]*3
        wsum = 0.0
        for dy in range(-2, 3):
            qy = max(0, min(H - 1, py + dy * STEP))
            ky = kern[dy + 2]
            for dx in range(-2, 3):
                qx = max(0, min(W - 1, px + dx * STEP))
                kx = kern[dx + 2]
                qi = qy * W + qx
                dc2 = sum((c0[k] - src_px[qi][k])**2 for k in range(3))
                dn2 = sum((n0[k] - nrm_px[qi][k])**2 for k in range(3))
                da2 = sum((a0[k] - alb_px[qi][k])**2 for k in range(3))
                e = dc2 * inv_sc2 + dn2 * inv_sn2 + da2 * inv_sa2
                w = kx * ky / (1.0 + e + 0.5 * e * e)
                wsum += w
                for k in range(3):
                    acc[k] += src_px[qi][k] * w
        for k in range(3):
            assert abs(got[k] - acc[k]/wsum) < 1e-4, (px, py, k, got[k], acc[k]/wsum)

# --- 6. Contract-minimum PROT_NONE guard-page + hostile dimension tests ---
libc = ctypes.CDLL("libc.so.6")
libc.mprotect.argtypes = [u64, ctypes.c_size_t, ctypes.c_int]
libc.mprotect.restype = ctypes.c_int

def alloc_guarded_tail(nbytes):
    p = mmap.mmap(-1, 8192, prot=mmap.PROT_READ | mmap.PROT_WRITE)
    base = ctypes.addressof(ctypes.c_char.from_buffer(p))
    assert libc.mprotect(base + 4096, 4096, 0) == 0
    return p, base + 4096 - nbytes

# 6a. aa_resolve: 1x1 scale=1 (16 B src, 16 B dst) before PROT_NONE guard pages + contract bounds + hostile dims
pg_hi, ag_hi = alloc_guarded_tail(16)
pg_lo, ag_lo = alloc_guarded_tail(16)
pg_hi.seek(4096 - 16); pg_hi.write(struct.pack("<4f", 0.25, 0.5, 0.75, 1.0))
assert fn_aa(ag_hi, ag_lo, 1, 1, 1) == ag_lo
pg_lo.seek(4096 - 16)
assert struct.unpack("<4f", pg_lo.read(16)) == (0.25, 0.5, 0.75, 1.0)
for max_w, max_h, max_s in ((4096, 1, 1), (1, 4096, 1), (1, 1, 8)):
    pm_hi, am_hi = alloc_buf(max_w * max_s * max_h * max_s * 16)
    pm_lo, am_lo = alloc_buf(max_w * max_h * 16)
    pm_hi.seek(0); pm_hi.write(struct.pack("<4f", 0.25, 0.5, 0.75, 1.0) * (max_w * max_s * max_h * max_s))
    pm_lo.seek(0); pm_lo.write(struct.pack("<4f", 42.0, 42.0, 42.0, 42.0) * (max_w * max_h))
    assert fn_aa(am_hi, am_lo, max_w, max_h, max_s) == am_lo
    pm_lo.seek(0)
    assert struct.unpack("<4f", pm_lo.read(16)) == (0.25, 0.5, 0.75, 1.0)
    pm_lo.seek((max_w * max_h - 1) * 16)
    assert struct.unpack("<4f", pm_lo.read(16)) == (0.25, 0.5, 0.75, 1.0)
pg_lo.seek(4096 - 16); pg_lo.write(struct.pack("<4f", 42.0, 42.0, 42.0, 42.0))
for bw, bh, bs in ((0, 1, 1), (1, 0, 1), (1, 1, 0), (4097, 1, 1), (1, 4097, 1), (1, 1, 9), (1, 1, 16), (8192, 1, 1), (65536, 65536, 4)):
    assert fn_aa(ag_hi, ag_lo, bw, bh, bs) == ag_lo
    pg_lo.seek(4096 - 16)
    assert struct.unpack("<4f", pg_lo.read(16)) == (42.0, 42.0, 42.0, 42.0)

# 6b. denoise_atrous: 1-pixel (16 B) buffers before PROT_NONE guard pages + hostile dims/steps
pg_d, ag_d = alloc_guarded_tail(16)
pg_c, ag_c = alloc_guarded_tail(16)
pg_n, ag_n = alloc_guarded_tail(16)
pg_a, ag_a = alloc_guarded_tail(16)
for p, vals in ((pg_c, (0.5, 0.25, 0.75, 0.0)), (pg_n, (0.0, 0.0, 1.0, 0.0)), (pg_a, (1.0, 1.0, 1.0, 0.0))):
    p.seek(4096 - 16); p.write(struct.pack("<4f", *vals))
p_prm.seek(0); p_prm.write(struct.pack("<4I4f", 1, 1, 1, 0, 2.0, 16.0, 8.0, 0.0))
assert fn_dn(ag_d, ag_c, ag_n, ag_a, a_prm, 1) == ag_d
pg_d.seek(4096 - 16)
gd = struct.unpack("<4f", pg_d.read(16))
assert abs(gd[0] - 0.5) < 1e-5 and abs(gd[1] - 0.25) < 1e-5 and abs(gd[2] - 0.75) < 1e-5
assert fn_dn(ag_d, ag_c, ag_n, ag_a, a_prm, 0) == ag_d
assert fn_dn(ag_d, ag_c, ag_n, ag_a, a_prm, 16777217) == ag_d
for bw, bh, bstep in ((2, 1, 1), (100, 100, 1), (65536, 65536, 1), (0xffffffff, 2, 1), (1, 1, 0), (1, 1, 4097)):
    p_prm.seek(0); p_prm.write(struct.pack("<4I4f", bw, bh, bstep, 0, 2.0, 16.0, 8.0, 0.0))
    assert fn_dn(ag_d, ag_c, ag_n, ag_a, a_prm, 1) == ag_d

print("ALL_PR10_ORACLES_OK", max_lsb)
`;
  const res = withTempDecodedCatalog((tempRoot) =>
    spawnSync("python3", ["-c", pyScript, tempRoot], { encoding: "utf8" }),
  );
  assert.equal(res.status, 0, `python oracle failed:\n${res.stdout}\n${res.stderr}`);
  assert.match(res.stdout, /ALL_PR10_ORACLES_OK/);
});

test("PR 10: end-to-end zero run-elf on render3d produces a verified lossless 32x32 PNG", () => {
  if (process.platform !== "linux" || process.arch !== "x64") {
    return;
  }
  const { elf } = buildRender3dElf(ROOT);
  const scratch = mkdtempSync(join(tmpdir(), "zero-pr10-elf-"));
  try {
    const elfPath = join(scratch, "render3d.elf");
    writeFileSync(elfPath, elf);
    const cliRes = runCli(["run-elf", "--unverified", "--elf", elfPath, "--allow-no-namespaces", "--json"]);
    assert.equal(cliRes.status, 0, `run-elf failed:\n${cliRes.stdout}\n${cliRes.stderr}`);
    const rep = JSON.parse(cliRes.stdout) as { ok: boolean; exit: number; stdout: string };
    assert.equal(rep.ok, true);
    assert.equal(rep.exit, 0);
    const pngBytes = Buffer.from(rep.stdout, "hex");
    const { width, height, rgb } = decodeAndVerifyPng(pngBytes);
    assert.equal(width, 32);
    assert.equal(height, 32);
    assert.ok(rgb[2]! > rgb[0]!, "top-left sky pixel should be blue");
    const c = (16 * 32 + 16) * 3;
    assert.ok(rgb[c]! > rgb[c + 2]!, "center sphere pixel should be warm red-orange");
  } finally {
    rmSync(scratch, { recursive: true, force: true });
  }
});
