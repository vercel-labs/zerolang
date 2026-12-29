import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { verifyCatalogBundle } from "../src/catalog/verify.ts";
import { ROOT, runCli, withTempDecodedCatalog, copyCatalogBundle } from "./harness.ts";

type ShadeSpec = {
  id: string;
  dir: string;
  expectedBytes: number;
  expectedStack: number;
  hasRodata: boolean;
};

const PR9_ROUTINES: readonly ShadeSpec[] = [
  { id: "shade/brdf_lambert", dir: "catalog/shade/x86_64/brdf_lambert@0.0.0", expectedBytes: 49, expectedStack: 0, hasRodata: false },
  { id: "shade/fresnel_schlick", dir: "catalog/shade/x86_64/fresnel_schlick@0.0.0", expectedBytes: 60, expectedStack: 0, hasRodata: false },
  { id: "shade/mis_power", dir: "catalog/shade/x86_64/mis_power@0.0.0", expectedBytes: 36, expectedStack: 0, hasRodata: false },
  { id: "shade/bump_perturb", dir: "catalog/shade/x86_64/bump_perturb@0.0.0", expectedBytes: 112, expectedStack: 0, hasRodata: false },
  { id: "shade/noise_grad_3d", dir: "catalog/shade/x86_64/noise_grad_3d@0.0.0", expectedBytes: 758, expectedStack: 80, hasRodata: false },
  { id: "shade/sky_nishita", dir: "catalog/shade/x86_64/sky_nishita@0.0.0", expectedBytes: 496, expectedStack: 0, hasRodata: true },
  { id: "shade/brdf_ggx_eval", dir: "catalog/shade/x86_64/brdf_ggx_eval@0.0.0", expectedBytes: 1299, expectedStack: 96, hasRodata: false },
  { id: "shade/brdf_ggx_sample", dir: "catalog/shade/x86_64/brdf_ggx_sample@0.0.0", expectedBytes: 1307, expectedStack: 112, hasRodata: false },
];

test("PR 9: all 8 shade/ bundles pass catalog validate and catalog verify", () => {
  for (const spec of PR9_ROUTINES) {
    const abs = join(ROOT, spec.dir);
    const valRes = runCli(["catalog", "validate", "--dir", abs, "--json"]);
    assert.equal(valRes.status, 0, `${spec.id} validate: ${valRes.stdout}${valRes.stderr}`);
    const vRep = JSON.parse(valRes.stdout) as { ok: boolean; codeBytes: number; checkedFiles: number };
    assert.equal(vRep.ok, true, spec.id);
    assert.equal(vRep.codeBytes, spec.expectedBytes, spec.id);
    assert.equal(vRep.checkedFiles, spec.hasRodata ? 7 : 6, spec.id);

    const verRep = verifyCatalogBundle(abs);
    assert.equal(verRep.ok, true, `${spec.id} verify: ${verRep.code}: ${verRep.message}`);
    assert.equal(verRep.code, "verified", spec.id);
    assert.equal(verRep.facts?.isaProfile, "zerolang-simd-v1", spec.id);
    assert.equal(verRep.facts?.stackBytes, spec.expectedStack, spec.id);
  }
});

test("PR 9: tampered sky_nishita x86_64/rodata.bin fails closed with catalog-digest-mismatch", () => {
  const scratch = mkdtempSync(join(tmpdir(), "zero-pr9-neg-"));
  try {
    const copy = join(scratch, "sky_nishita");
    copyCatalogBundle(join(ROOT, "catalog/shade/x86_64/sky_nishita@0.0.0"), copy);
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

test("PR 9: native x86-64 execution passes all 8 shading oracles, noise finite-diff, and GGX white furnace", () => {
  if (process.platform !== "linux" || process.arch !== "x64") {
    return;
  }

  const pyScript = `
import ctypes, math, mmap, os, random, struct, sys

root = sys.argv[1]
u64 = ctypes.c_uint64

def f32(x):
    return struct.unpack("<f", struct.pack("<f", x))[0]

def ulp_diff(a, b):
    if a == b:
        return 0
    ia = struct.unpack("<i", struct.pack("<f", a))[0]
    ib = struct.unpack("<i", struct.pack("<f", b))[0]
    if ia < 0: ia = 0x80000000 - ia
    if ib < 0: ib = 0x80000000 - ib
    return abs(ia - ib)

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
    p = mmap.mmap(-1, max(4096, size), prot=mmap.PROT_READ | mmap.PROT_WRITE)
    return p, ctypes.addressof(ctypes.c_char.from_buffer(p))

# Trampoline:
# invoke_shade(fn=rdi, a_rdi=rsi, a_rsi=rdx, a_rdx=rcx, xmm_in=r8, xmm_out=r9) -> rax
# Loads xmm0..xmm3 from [r8 + 0/16/32/48], calls fn(a_rdi, a_rsi, a_rdx), stores xmm0, xmm1 to [r9 + 0/16].
# Bytes:
#   48 89 f8             mov rax, rdi
#   48 89 f7             mov rdi, rsi
#   48 89 d6             mov rsi, rdx
#   48 89 ca             mov rdx, rcx
#   41 0f 10 00          movups xmm0, [r8]
#   41 0f 10 48 10       movups xmm1, [r8+0x10]
#   41 0f 10 50 20       movups xmm2, [r8+0x20]
#   41 0f 10 58 30       movups xmm3, [r8+0x30]
#   41 51                push r9
#   ff d0                call rax
#   41 59                pop r9
#   41 0f 11 01          movups [r9], xmm0
#   41 0f 11 49 10       movups [r9+0x10], xmm1
#   c3                   ret
TRAMP = bytes.fromhex(
    "48 89 f8 48 89 f7 48 89 d6 48 89 ca "
    "41 0f 10 00 41 0f 10 48 10 41 0f 10 50 20 41 0f 10 58 30 "
    "41 51 ff d0 41 59 41 0f 11 01 41 0f 11 49 10 c3"
)
tp = mmap.mmap(-1, 4096, prot=mmap.PROT_READ | mmap.PROT_WRITE | mmap.PROT_EXEC)
tp.write(TRAMP)
invoke = ctypes.CFUNCTYPE(u64, u64, u64, u64, u64, u64, u64)(
    ctypes.addressof(ctypes.c_char.from_buffer(tp))
)

p_xi, a_xi = alloc_buf()
p_xo, a_xo = alloc_buf()

def call_s(fn, rdi=0, rsi=0, rdx=0, x0=(0,0,0,0), x1=(0,0,0,0), x2=(0,0,0,0), x3=(0,0,0,0)):
    p_xi.seek(0)
    p_xi.write(struct.pack("<16f", *(list(x0) + list(x1) + list(x2) + list(x3))))
    invoke(fn, rdi, rsi, rdx, a_xi, a_xo)
    p_xo.seek(0)
    vals = struct.unpack("<8f", p_xo.read(32))
    return vals[:4], vals[4:]

def norm3(v):
    l = math.sqrt(v[0]*v[0] + v[1]*v[1] + v[2]*v[2])
    return [f32(v[0]/l), f32(v[1]/l), f32(v[2]/l), 0.0]

def dot3(a, b):
    return a[0]*b[0] + a[1]*b[1] + a[2]*b[2]

def cross3(a, b):
    return [a[1]*b[2]-a[2]*b[1], a[2]*b[0]-a[0]*b[2], a[0]*b[1]-a[1]*b[0], 0.0]

rng = random.Random(9001)

# --- 1. brdf_lambert ---
p1, fn_lam = load_bin("shade/brdf_lambert@0.0.0")
for _ in range(300):
    alb = [f32(rng.random()) for _ in range(3)] + [0.0]
    n = norm3([rng.uniform(-1, 1) for _ in range(3)])
    l = norm3([rng.uniform(-1, 1) for _ in range(3)])
    o0, _ = call_s(fn_lam, x0=alb, x1=n, x2=l)
    ndotl = max(0.0, dot3(n, l))
    for k in range(3):
        want = f32(alb[k] * ndotl / math.pi)
        assert abs(o0[k] - want) < 1e-5, (o0, want)

# --- 2. fresnel_schlick ---
p2, fn_fre = load_bin("shade/fresnel_schlick@0.0.0")
for _ in range(300):
    f0 = [f32(rng.random()) for _ in range(3)] + [0.0]
    ct = f32(rng.uniform(-0.2, 1.2))
    o0, _ = call_s(fn_fre, x0=f0, x1=(ct, 0, 0, 0))
    c = max(0.0, min(1.0, ct))
    x5 = (1.0 - c) ** 5
    for k in range(3):
        want = f32(f0[k] + (1.0 - f0[k]) * x5)
        assert ulp_diff(o0[k], want) <= 3, (o0[k], want)

# --- 3. mis_power ---
p3, fn_mis = load_bin("shade/mis_power@0.0.0")
o0, _ = call_s(fn_mis, x0=(0.0, 0, 0, 0), x1=(0.0, 0, 0, 0))
assert o0 == (0.0, 0.0, 0.0, 0.0)
for _ in range(300):
    pa = f32(rng.uniform(0.001, 20.0))
    pb = f32(rng.uniform(0.001, 20.0))
    wa, _ = call_s(fn_mis, x0=(pa, 0, 0, 0), x1=(pb, 0, 0, 0))
    wb, _ = call_s(fn_mis, x0=(pb, 0, 0, 0), x1=(pa, 0, 0, 0))
    want = f32((pa*pa) / (pa*pa + pb*pb))
    assert ulp_diff(wa[0], want) <= 2
    assert abs((wa[0] + wb[0]) - 1.0) < 1e-6

# --- 4. bump_perturb ---
p4, fn_bmp = load_bin("shade/bump_perturb@0.0.0")
for _ in range(300):
    n = norm3([rng.uniform(-1, 1) for _ in range(3)])
    g = [f32(rng.uniform(-2, 2)) for _ in range(3)] + [0.0]
    s = f32(rng.uniform(0.0, 1.0))
    o0, _ = call_s(fn_bmp, x0=n, x1=g, x2=(s, 0, 0, 0))
    gn = dot3(g, n)
    gs = [g[k] - gn * n[k] for k in range(3)]
    np = [n[k] - s * gs[k] for k in range(3)]
    want = norm3(np)
    for k in range(3):
        assert abs(o0[k] - want[k]) < 1e-5, (o0, want)
    assert o0[3] == 0.0

# --- 5. noise_grad_3d (analytic gradient vs central finite differences) ---
p5, fn_noi = load_bin("shade/noise_grad_3d@0.0.0")
h = 1e-3
for _ in range(200):
    p = [f32(rng.uniform(-5, 5)) for _ in range(3)] + [0.0]
    seed = rng.randint(0, 100000)
    o0, _ = call_s(fn_noi, rdi=seed, x0=p)
    assert -2.0 <= o0[0] <= 2.0
    for axis in range(3):
        pp = list(p); pm = list(p)
        pp[axis] = f32(p[axis] + h); pm[axis] = f32(p[axis] - h)
        vp, _ = call_s(fn_noi, rdi=seed, x0=pp)
        vm, _ = call_s(fn_noi, rdi=seed, x0=pm)
        fd = (vp[0] - vm[0]) / (pp[axis] - pm[axis])
        assert abs(o0[axis + 1] - fd) < 2e-3, (p, axis, o0[axis + 1], fd)

# --- 6. sky_nishita ---
p6, fn_sky = load_bin("shade/sky_nishita@0.0.0")
pr6, ar6 = load_rodata("shade/sky_nishita@0.0.0")
def sky_ref(rd, sd):
    beta_R = [0.058, 0.135, 0.331]
    beta_M = [0.021, 0.021, 0.021]
    cos_th = dot3(rd, sd)
    m_v = 1.0 / (max(rd[1], 0.02) + 0.15)
    m_s = 1.0 / (max(sd[1], 0.0) + 0.15)
    def T(b, m):
        return [1.0 / (1.0 + x + 0.5*x*x + (1.0/6.0)*x*x*x) for x in [bk*m for bk in b]]
    tvr, tsr = T(beta_R, m_v), T(beta_R, m_s)
    tvm, tsm = T(beta_M, m_v), T(beta_M, m_s)
    pr_val = (3.0 / (16.0 * math.pi)) * (1.0 + cos_th * cos_th)
    g = 0.76
    d_m = 1.0 + g*g - 2.0*g*cos_th
    pm_val = (1.0 - g*g) / (4.0 * math.pi * d_m * math.sqrt(d_m))
    rgb = [20.0 * (beta_R[k]*pr_val*(1-tvr[k])*tsr[k] + beta_M[k]*pm_val*(1-tvm[k])*tsm[k]) for k in range(3)]
    if cos_th > 0.9995:
        disk = [50.0, 48.0, 44.0]
        rgb = [rgb[k] + disk[k] * tsr[k] * tvr[k] for k in range(3)]
    if rd[1] < 0.0:
        blend = 1.0 / (1.0 - 4.0 * rd[1])
        gnd = [0.05, 0.045, 0.04]
        rgb = [rgb[k]*blend + gnd[k]*(1.0 - blend) for k in range(3)]
    return rgb

# Noon zenith must be blue (B > R)
zen, _ = call_s(fn_sky, rdi=ar6, x0=(0.0, 1.0, 0.0, 0.0), x1=(0.0, 0.8, 0.6, 0.0))
assert zen[2] > zen[0] > 0.0, zen
# Solar disk must be bright
sun_hit, _ = call_s(fn_sky, rdi=ar6, x0=(0.0, 0.8, 0.6, 0.0), x1=(0.0, 0.8, 0.6, 0.0))
assert sun_hit[0] > 10.0, sun_hit
for _ in range(200):
    rd = norm3([rng.uniform(-1, 1) for _ in range(3)])
    sd = norm3([rng.uniform(-1, 1), rng.uniform(0.05, 1.0), rng.uniform(-1, 1)])
    o0, _ = call_s(fn_sky, rdi=ar6, x0=rd, x1=sd)
    want = sky_ref(rd, sd)
    for k in range(3):
        assert abs(o0[k] - want[k]) < max(2e-4, 1e-4 * want[k]), (o0, want)
    assert o0[3] == 0.0

# --- 7. brdf_ggx_eval ---
p7, fn_eval = load_bin("shade/brdf_ggx_eval@0.0.0")
p_mat, a_mat = alloc_buf()
for _ in range(200):
    alb = [f32(rng.uniform(0.05, 0.9)) for _ in range(3)] + [0.0]
    f0 = [f32(rng.uniform(0.02, 0.95)) for _ in range(3)] + [f32(rng.uniform(0.0, 0.5))]
    ax = f32(rng.uniform(0.05, 0.9))
    ay = f32(rng.uniform(0.05, 0.9))
    coat = f32(rng.uniform(0.0, 1.0))
    cr = f32(rng.uniform(0.05, 0.6))
    p_mat.seek(0)
    p_mat.write(struct.pack("<12f", *(alb + f0 + [ax, ay, coat, cr])))
    n = [0.0, 0.0, 1.0, 0.0]
    t = [1.0, 0.0, 0.0, 0.0]
    v = norm3([rng.uniform(-0.8, 0.8), rng.uniform(-0.8, 0.8), rng.uniform(0.1, 1.0)])
    l = norm3([rng.uniform(-0.8, 0.8), rng.uniform(-0.8, 0.8), rng.uniform(0.1, 1.0)])
    o_vl, pdf_vl = call_s(fn_eval, rdi=a_mat, x0=v, x1=l, x2=n, x3=t)
    o_lv, pdf_lv = call_s(fn_eval, rdi=a_mat, x0=l, x1=v, x2=n, x3=t)
    assert pdf_vl[0] > 0.0 and all(x >= 0.0 for x in o_vl[:3]) and o_vl[3] == 0.0
    # Helmholtz reciprocity: f(V, L) == f(L, V) -> (f*ndotl)/ndotl == (f*ndotv)/ndotv
    for k in range(3):
        f_vl = o_vl[k] / l[2]
        f_lv = o_lv[k] / v[2]
        assert abs(f_vl - f_lv) < max(1e-4, 2e-4 * f_vl), (f_vl, f_lv)

# Back-lit must return 0
o_back, pdf_back = call_s(fn_eval, rdi=a_mat, x0=[0,0,1,0], x1=[0,0,-1,0], x2=[0,0,1,0], x3=[1,0,0,0])
assert o_back == (0.0, 0.0, 0.0, 0.0) and pdf_back[0] == 0.0

# White-dielectric grazing-incidence white-furnace energy conservation (<= 1.0)
for alpha, coat in ((0.2, 0.0), (0.5, 0.0), (0.2, 1.0), (0.5, 1.0)):
    p_mat.seek(0)
    p_mat.write(struct.pack("<12f", 1.0,1.0,1.0,0.0, 0.04,0.04,0.04,0.0, alpha,alpha,coat,0.15))
    for nv in (0.01, 0.05, 0.2, 1.0):
        vx = math.sqrt(max(0.0, 1.0 - nv*nv))
        v = [f32(vx), 0.0, f32(nv), 0.0]
        nt, np_ = 24, 32
        dth = (math.pi * 0.5) / nt
        dph = (2.0 * math.pi) / np_
        e_acc = 0.0
        for it in range(nt):
            th = (it + 0.5) * dth
            st, ct = math.sin(th), math.cos(th)
            for ip in range(np_):
                ph = (ip + 0.5) * dph
                l = [f32(st*math.cos(ph)), f32(st*math.sin(ph)), f32(ct), 0.0]
                ov, _ = call_s(fn_eval, rdi=a_mat, x0=v, x1=l, x2=[0,0,1,0], x3=[1,0,0,0])
                e_acc += ov[0] * st * dth * dph
        assert 0.0 < e_acc <= 1.0, (alpha, coat, nv, e_acc)

# --- 8. brdf_ggx_sample (white-furnace energy conservation test!) ---
p8, fn_samp = load_bin("shade/brdf_ggx_sample@0.0.0")
p_hm, a_hm = alloc_buf()
p_ray, a_ray = alloc_buf()
p_thr, a_thr = alloc_buf()

for alpha in (0.05, 0.2, 0.5, 0.9):
    p_hm.seek(0)
    # pos=(0,0,0), n=(0,0,1), f0=(1,1,1,alpha), albedo=(0,0,0,1)
    p_hm.write(struct.pack("<16f", 0,0,0,0, 0,0,1,0, 1,1,1,alpha, 0,0,0,1))
    total_w = 0.0
    N_SAMP = 1000
    for s_i in range(N_SAMP):
        u1 = f32((s_i + 0.5) / N_SAMP)
        u2 = f32(((s_i * 2654435761) & 0xffff) / 65536.0)
        v_dir = norm3([0.4, 0.2, 0.8])
        # incoming ray.dir = -v_dir
        p_ray.seek(0)
        p_ray.write(struct.pack("<12f", 0,0,0,0, -v_dir[0],-v_dir[1],-v_dir[2],0, 0,0,0,0))
        p_thr.seek(0)
        p_thr.write(struct.pack("<4f", 1.0, 1.0, 1.0, 1.0))
        pdf_out, _ = call_s(fn_samp, rdi=a_hm, rsi=a_ray, rdx=a_thr, x0=(u1, u2, 0, 0))
        p_thr.seek(0)
        tw = struct.unpack("<4f", p_thr.read(16))
        assert 0.0 <= tw[0] <= 1.0001 and abs(tw[0] - tw[1]) < 1e-6, (alpha, tw)
        total_w += tw[0]
        if pdf_out[0] > 0.0:
            p_ray.seek(0)
            rv = struct.unpack("<12f", p_ray.read(48))
            L = rv[4:7]
            assert L[2] > 0.0
            assert abs(math.sqrt(L[0]*L[0]+L[1]*L[1]+L[2]*L[2]) - 1.0) < 1e-4
    furnace = total_w / N_SAMP
    # Exact Dupuy-Benyoub float64 reference furnace reflectance
    v_ref = norm3([0.4, 0.2, 0.8])
    vh_ref = [alpha * v_ref[0], alpha * v_ref[1], v_ref[2]]
    lvh = math.sqrt(sum(x * x for x in vh_ref))
    vh_ref = [x / lvh for x in vh_ref]
    a2 = alpha * alpha
    ref_tot = 0.0
    for s_i in range(N_SAMP):
        u1 = (s_i + 0.5) / N_SAMP
        u2 = ((s_i * 2654435761) & 0xffff) / 65536.0
        phi = 2.0 * math.pi * u1
        z = (1.0 - u2) * (1.0 + vh_ref[2]) - vh_ref[2]
        st = math.sqrt(max(0.0, 1.0 - z * z))
        hr = [alpha * (st * math.cos(phi) + vh_ref[0]), alpha * (st * math.sin(phi) + vh_ref[1]), max(0.0, z + vh_ref[2])]
        lhr = math.sqrt(sum(x * x for x in hr))
        hr = [x / lhr for x in hr]
        vdh = sum(v_ref[k] * hr[k] for k in range(3))
        nl = 2.0 * vdh * hr[2] - v_ref[2]
        if nl <= 1e-6:
            continue
        nv = v_ref[2]
        sv = math.sqrt(a2 + (1.0 - a2) * nv * nv)
        sl = math.sqrt(a2 + (1.0 - a2) * nl * nl)
        ref_tot += (nl * (nv + sv)) / (nl * sv + nv * sl)
    ref_furnace = ref_tot / N_SAMP
    assert 0.0 < furnace <= 1.0001, (alpha, furnace)
    assert abs(furnace - ref_furnace) < 1e-3, (alpha, furnace, ref_furnace)
    if alpha <= 0.06:
        assert furnace > 0.95, (alpha, furnace)

print("ALL_PR9_ORACLES_OK")
`;
  const res = withTempDecodedCatalog((tempRoot) =>
    spawnSync("python3", ["-c", pyScript, tempRoot], { encoding: "utf8" }),
  );
  assert.equal(res.status, 0, `python oracle failed:\n${res.stdout}\n${res.stderr}`);
  assert.match(res.stdout, /ALL_PR9_ORACLES_OK/);
});
