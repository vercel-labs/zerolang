import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { verifyCatalogBundle } from "../src/catalog/verify.ts";
import { ROOT, runCli, withTempDecodedCatalog } from "./harness.ts";

type BvhSpec = {
  id: string;
  dir: string;
  expectedBytes: number;
  expectedStack: number;
};

const PR7_ROUTINES: readonly BvhSpec[] = [
  { id: "geom/bvh_build_sah", dir: "catalog/geom/bvh_build_sah@0.0.0", expectedBytes: 1341, expectedStack: 144 },
  { id: "geom/bvh_traverse", dir: "catalog/geom/bvh_traverse@0.0.0", expectedBytes: 837, expectedStack: 48 },
  { id: "geom/grid_traverse", dir: "catalog/geom/grid_traverse@0.0.0", expectedBytes: 1171, expectedStack: 112 },
];

test("PR 7: all 3 geom acceleration bundles pass catalog validate and catalog verify", () => {
  for (const spec of PR7_ROUTINES) {
    const abs = join(ROOT, spec.dir);
    const valRes = runCli(["catalog", "validate", "--dir", abs, "--json"]);
    assert.equal(valRes.status, 0, `${spec.id} validate: ${valRes.stdout}${valRes.stderr}`);
    const vRep = JSON.parse(valRes.stdout) as { ok: boolean; codeBytes: number; checkedFiles: number };
    assert.equal(vRep.ok, true, spec.id);
    assert.equal(vRep.codeBytes, spec.expectedBytes, spec.id);
    assert.equal(vRep.checkedFiles, 6, spec.id);

    const verRep = verifyCatalogBundle(abs);
    if (spec.id === "geom/bvh_build_sah") {
      // Waiting on prover (proofs L2) with audited entry in catalog/exceptions.json.
      assert.equal(verRep.ok, false, `${spec.id} must fail closed without exception`);
      assert.equal(verRep.code, "analysis-limit", spec.id);
    } else {
      assert.equal(verRep.ok, true, `${spec.id} verify: ${verRep.code}: ${verRep.message}`);
      assert.equal(verRep.code, "verified", spec.id);
      assert.equal(verRep.facts?.stackBytes, spec.expectedStack, spec.id);
    }
  }
});

test("PR 7: tampered bvh_traverse x86_64/code.bin fails closed with catalog-digest-mismatch", () => {
  const scratch = mkdtempSync(join(tmpdir(), "zero-pr7-neg-"));
  try {
    const copy = join(scratch, "bvh_traverse");
    cpSync(join(ROOT, "catalog/geom/bvh_traverse@0.0.0"), copy, { recursive: true });
    const hexPath = join(copy, "x86_64", "code.hex");
    writeFileSync(hexPath, readFileSync(hexPath, "utf8") + "\n; tampered\n", "utf8");

    const valRes = runCli(["catalog", "validate", "--dir", copy, "--json"]);
    assert.equal(valRes.status, 1);
    const rep = JSON.parse(valRes.stdout) as { ok: boolean; code: string };
    assert.equal(rep.ok, false);
    assert.equal(rep.code, "catalog-digest-mismatch");
  } finally {
    rmSync(scratch, { recursive: true, force: true });
  }
});

test("PR 7: native x86-64 execution passes BVH SAH build/traverse and 3D DDA grid oracles", () => {
  if (process.platform !== "linux" || process.arch !== "x64") {
    return;
  }

  const pyScript = `
import ctypes, math, mmap, os, random, struct, sys

root = sys.argv[1]
u64 = ctypes.c_uint64
u32 = ctypes.c_uint32
f32_c = ctypes.c_float

def f32(x):
    try:
        return struct.unpack("<f", struct.pack("<f", x))[0]
    except OverflowError:
        return math.copysign(float("inf"), x)

def load_bin(rel):
    data = open(os.path.join(root, "catalog", rel, "x86_64", "code.bin"), "rb").read()
    page = mmap.mmap(-1, 4096, prot=mmap.PROT_READ | mmap.PROT_WRITE | mmap.PROT_EXEC)
    page.write(data)
    return page, ctypes.addressof(ctypes.c_char.from_buffer(page))

def alloc_buf(size):
    sz = max(4096, ((size + 4095) // 4096) * 4096)
    p = mmap.mmap(-1, sz, prot=mmap.PROT_READ | mmap.PROT_WRITE)
    return p, ctypes.addressof(ctypes.c_char.from_buffer(p))

p_build, addr_build = load_bin("geom/bvh_build_sah@0.0.0")
p_trav, addr_trav = load_bin("geom/bvh_traverse@0.0.0")
p_grid, addr_grid = load_bin("geom/grid_traverse@0.0.0")

fn_build = ctypes.CFUNCTYPE(u32, u64, u32, u64, u64)(addr_build)
fn_trav = ctypes.CFUNCTYPE(u32, u64, u64, u64, u64, u64, u32, f32_c)(addr_trav)
fn_grid = ctypes.CFUNCTYPE(u32, u64, u64, u64, u64, u32, u32, f32_c)(addr_grid)

def cross3(a, b):
    return [
        f32(f32(a[1]*b[2]) - f32(a[2]*b[1])),
        f32(f32(a[2]*b[0]) - f32(a[0]*b[2])),
        f32(f32(a[0]*b[1]) - f32(a[1]*b[0])),
    ]

def dot3(a, b):
    return f32(f32(f32(a[0]*b[0]) + f32(a[1]*b[1])) + f32(a[2]*b[2]))

def ray_tri_ref(orig, d, v0, e1, e2, tmax):
    p = cross3(d, e2)
    det = dot3(e1, p)
    if math.isnan(det) or abs(det) < f32(1e-8):
        return None
    inv_det = f32(1.0 / det)
    tvec = [f32(orig[k] - v0[k]) for k in range(3)]
    u = f32(dot3(tvec, p) * inv_det)
    if math.isnan(u) or u < 0.0 or u > 1.0:
        return None
    q = cross3(tvec, e1)
    v = f32(dot3(d, q) * inv_det)
    if math.isnan(v) or v < 0.0 or f32(u + v) > 1.0:
        return None
    t = f32(dot3(e2, q) * inv_det)
    if math.isnan(t) or t < 0.0 or t > tmax:
        return None
    return (t, u, v, cross3(e1, e2))

def brute_force(tris, orig, d, tmax):
    best = None
    best_t = tmax
    for idx, (v0, e1, e2) in enumerate(tris):
        h = ray_tri_ref(orig, d, v0, e1, e2, best_t)
        if h is not None:
            best_t = h[0]
            best = (h[0], h[1], h[2], idx, h[3])
    return best

def make_ray_bytes(orig, d):
    inv = [f32(1.0/x) if x != 0.0 else (float("inf") if math.copysign(1.0, x) > 0 else float("-inf")) for x in d]
    return struct.pack("<12f", *(orig + d + inv))

# 1. Empty mesh
p_tris, a_tris = alloc_buf(48)
p_nodes, a_nodes = alloc_buf(64)
p_scr, a_scr = alloc_buf(2048)
assert fn_build(a_tris, 0, a_nodes, a_scr) == 0

# 2. Test meshes: single triangle, 8 tris, 64 tris, 256 tris, and 64 coincident degenerate tris
rng = random.Random(7001)
mesh_configs = [
    ("single", [([0.0, 0.0, 0.0, 0.0], [1.0, 0.0, 0.0, 0.0], [0.0, 1.0, 0.0, 0.0])]),
]
for n in (8, 64, 256):
    tris = []
    for _ in range(n):
        v0 = [f32(rng.uniform(-4, 4)) for _ in range(3)] + [0.0]
        e1 = [f32(rng.uniform(-1.5, 1.5)) for _ in range(3)] + [0.0]
        e2 = [f32(rng.uniform(-1.5, 1.5)) for _ in range(3)] + [0.0]
        tris.append((v0, e1, e2))
    mesh_configs.append((f"rand_{n}", tris))

# Coincident degenerate mesh (all 64 tris share identical centroid)
degen = [([0.0, 0.0, 0.0, 0.0], [1.0, 0.0, 0.0, 0.0], [0.0, 1.0, 0.0, 0.0]) for _ in range(64)]
mesh_configs.append(("coincident_64", degen))

p_ray, a_ray = alloc_buf(48)
p_hit, a_hit = alloc_buf(32)
p_stk, a_stk = alloc_buf(256)

total_hits = 0
for name, tris_in in mesh_configs:
    n = len(tris_in)
    p_tris, a_tris = alloc_buf(n * 48)
    p_nodes, a_nodes = alloc_buf(2 * n * 32)
    p_scr, a_scr = alloc_buf(2048)
    raw = b"".join(struct.pack("<12f", *(v0 + e1 + e2)) for v0, e1, e2 in tris_in)
    p_tris.seek(0)
    p_tris.write(raw)
    n_nodes = fn_build(a_tris, n, a_nodes, a_scr)
    assert 1 <= n_nodes <= 2 * n, (name, n_nodes)
    if name in ("rand_64", "rand_256"):
        assert n_nodes > 1, (name, "expected SAH split")

    # Read back reordered triangles so brute_force uses same ordering
    p_tris.seek(0)
    reordered = []
    for _ in range(n):
        vals = struct.unpack("<12f", p_tris.read(48))
        reordered.append((list(vals[0:4]), list(vals[4:8]), list(vals[8:12])))

    # Verify tree structural invariants: every tri covered once by leaves
    p_nodes.seek(0)
    nodes = []
    for _ in range(n_nodes):
        b0, b1, b2, lf, m0, m1, m2, cnt = struct.unpack("<3fI3fI", p_nodes.read(32))
        nodes.append((lf, cnt))
    covered = [0] * n
    stack = [0]
    visited = set()
    while stack:
        ni = stack.pop()
        assert ni not in visited and 0 <= ni < n_nodes
        visited.add(ni)
        lf, cnt = nodes[ni]
        if cnt == 0:
            stack.append(lf)
            stack.append(lf + 1)
        else:
            for k in range(lf, lf + cnt):
                covered[k] += 1
    assert all(c == 1 for c in covered), (name, "leaf coverage mismatch")

    # Exhaustive ray equivalence test
    for r_i in range(300):
        orig = [f32(rng.uniform(-6, 6)) for _ in range(3)] + [0.0]
        if r_i % 2 == 0:
            v0, e1, e2 = reordered[r_i % n]
            ru, rv = rng.uniform(0.05, 0.45), rng.uniform(0.05, 0.45)
            tgt = [v0[k] + ru*e1[k] + rv*e2[k] for k in range(3)]
            d = [f32(tgt[k] - orig[k]) for k in range(3)] + [0.0]
        else:
            d = [f32(rng.uniform(-2, 2)) for _ in range(3)] + [0.0]
        tmax = f32(rng.uniform(2.0, 25.0))
        p_ray.seek(0)
        p_ray.write(make_ray_bytes(orig, d))
        got_hit = fn_trav(a_nodes, a_ray, a_hit, a_tris, a_stk, n, tmax)
        want = brute_force(reordered, orig, d, tmax)
        if want is None:
            assert got_hit == 0, (name, r_i, "unexpected hit")
        else:
            assert got_hit == 1, (name, r_i, "missed hit", want)
            total_hits += 1
            p_hit.seek(0)
            gt, gu, gv, gprim, gnx, gny, gnz, gnw = struct.unpack("<3fI4f", p_hit.read(32))
            assert abs(gt - want[0]) < 1e-4, (name, gt, want[0])
            # If closest t is unique, prim/u/v/normal must match closely
            if abs(gt - want[0]) < 1e-5 and gprim == want[3]:
                assert abs(gu - want[1]) < 1e-4 and abs(gv - want[2]) < 1e-4
                for a, b in zip((gnx, gny, gnz), want[4]):
                    assert abs(a - b) < 1e-3

# 3. geom/grid_traverse 3D DDA oracle
def dda_ref(bmin, cell, dims, voxels, orig, d, max_steps, tmax):
    nx, ny, nz = dims
    if max_steps == 0 or nx == 0 or ny == 0 or nz == 0:
        return None
    bmax = [f32(bmin[k] + dims[k] * cell[k]) for k in range(3)]
    inv = [f32(1.0/d[k]) if d[k] != 0.0 else (float("inf") if math.copysign(1.0, d[k]) > 0 else float("-inf")) for k in range(3)]
    tmin = 0.0
    tfar = tmax
    norm = [0.0, 0.0, 0.0]
    for k in range(3):
        t0 = f32(f32(bmin[k] - orig[k]) * inv[k])
        t1 = f32(f32(bmax[k] - orig[k]) * inv[k])
        if math.isnan(t0) or math.isnan(t1):
            continue
        lo, hi = (t0, t1) if t0 < t1 else (t1, t0)
        if lo > tmin:
            tmin = lo
            norm = [0.0, 0.0, 0.0]
            norm[k] = 1.0 if d[k] < 0.0 else -1.0
        if hi < tfar:
            tfar = hi
    if math.isnan(tfar) or tfar < tmin:
        return None
    p = [f32(orig[k] + d[k] * tmin) for k in range(3)]
    ix = max(0, min(nx - 1, int(f32(f32(p[0] - bmin[0]) * f32(1.0/cell[0])))))
    iy = max(0, min(ny - 1, int(f32(f32(p[1] - bmin[1]) * f32(1.0/cell[1])))))
    iz = max(0, min(nz - 1, int(f32(f32(p[2] - bmin[2]) * f32(1.0/cell[2])))))
    step = [0, 0, 0]
    tMax = [float("inf")] * 3
    tDelta = [float("inf")] * 3
    idx_arr = [ix, iy, iz]
    for k in range(3):
        if d[k] > 0.0:
            step[k] = 1
            tMax[k] = f32(f32(f32(bmin[k] + f32((idx_arr[k] + 1) * cell[k])) - orig[k]) * inv[k])
            tDelta[k] = f32(cell[k] * inv[k])
        elif d[k] < 0.0:
            step[k] = -1
            tMax[k] = f32(f32(f32(bmin[k] + f32(idx_arr[k] * cell[k])) - orig[k]) * inv[k])
            tDelta[k] = f32(-f32(cell[k] * inv[k]))
    t_curr = tmin
    for _ in range(max_steps):
        if not (0 <= idx_arr[0] < nx and 0 <= idx_arr[1] < ny and 0 <= idx_arr[2] < nz):
            return None
        if t_curr > tmax:
            return None
        if voxels[(idx_arr[2] * ny + idx_arr[1]) * nx + idx_arr[0]] != 0:
            return (t_curr, idx_arr[0], idx_arr[1], idx_arr[2], norm)
        if tMax[0] <= tMax[1] and tMax[0] <= tMax[2]:
            t_curr = tMax[0]
            tMax[0] = f32(tMax[0] + tDelta[0])
            idx_arr[0] += step[0]
            norm = [-float(step[0]), 0.0, 0.0]
        elif tMax[1] <= tMax[2]:
            t_curr = tMax[1]
            tMax[1] = f32(tMax[1] + tDelta[1])
            idx_arr[1] += step[1]
            norm = [0.0, -float(step[1]), 0.0]
        else:
            t_curr = tMax[2]
            tMax[2] = f32(tMax[2] + tDelta[2])
            idx_arr[2] += step[2]
            norm = [0.0, 0.0, -float(step[2])]
    return None

nx, ny, nz = 8, 8, 8
bmin = [-2.0, -2.0, -2.0, 0.0]
cell = [0.5, 0.5, 0.5, 0.0]
inv_cell = [2.0, 2.0, 2.0, 0.0]
vox = bytearray(nx * ny * nz)
rng = random.Random(7002)
for i in range(len(vox)):
    if rng.random() < 0.12:
        vox[i] = 1

p_hdr, a_hdr = alloc_buf(64)
p_hdr.seek(0)
p_hdr.write(struct.pack("<12f4I", *(bmin + cell + inv_cell), nx, ny, nz, 0))
p_vox, a_vox = alloc_buf(len(vox))
p_vox.seek(0)
p_vox.write(vox)

# max_steps = 0 must miss
p_ray.seek(0)
p_ray.write(make_ray_bytes([0.0, 0.0, 0.0, 0.0], [1.0, 0.0, 0.0, 0.0]))
assert fn_grid(a_hdr, a_vox, a_ray, a_hit, 0, len(vox), f32(100.0)) == 0

dda_hits = 0
for r_i in range(500):
    orig = [f32(rng.uniform(-4, 4)) for _ in range(3)] + [0.0]
    if r_i % 2 == 0:
        tgt = [rng.uniform(-1.9, 1.9) for _ in range(3)]
        d = [f32(tgt[k] - orig[k]) for k in range(3)] + [0.0]
    else:
        d = [f32(0.0 if rng.random() < 0.15 else rng.uniform(-2, 2)) for _ in range(3)] + [0.0]
    if d[0] == 0.0 and d[1] == 0.0 and d[2] == 0.0:
        d[0] = 1.0
    tmax = f32(rng.uniform(0.5, 15.0))
    max_s = rng.choice([2, 8, 64])
    p_ray.seek(0)
    p_ray.write(make_ray_bytes(orig, d))
    got = fn_grid(a_hdr, a_vox, a_ray, a_hit, max_s, len(vox), tmax)
    want = dda_ref(bmin, cell, (nx, ny, nz), vox, orig, d, max_s, tmax)
    if want is None:
        assert got == 0, ("dda unexpected hit", orig, d, max_s, tmax)
    else:
        assert got == 1, ("dda missed hit", orig, d, max_s, tmax, want)
        dda_hits += 1
        p_hit.seek(0)
        gt, gx, gy, gz, gnx, gny, gnz, gnw = struct.unpack("<f3I4f", p_hit.read(32))
        assert (gx, gy, gz) == (want[1], want[2], want[3]), ((gx,gy,gz), want)
        assert abs(gt - want[0]) < 1e-4, (gt, want[0])
        assert (gnx, gny, gnz) == tuple(want[4]), ((gnx,gny,gnz), want[4])

assert total_hits > 300 and dda_hits > 50

# 4. Contract-minimum PROT_NONE guard-page tests + hostile BVH and grid inputs
libc = ctypes.CDLL("libc.so.6")
libc.mprotect.argtypes = [u64, ctypes.c_size_t, ctypes.c_int]
libc.mprotect.restype = ctypes.c_int

def alloc_guarded_tail(nbytes):
    p = mmap.mmap(-1, 8192, prot=mmap.PROT_READ | mmap.PROT_WRITE)
    base = ctypes.addressof(ctypes.c_char.from_buffer(p))
    assert libc.mprotect(base + 4096, 4096, 0) == 0
    return p, base + 4096 - nbytes

# 4a. bvh_traverse: contract-minimum 1-triangle buffers (64 B nodes, 48 B tris) before PROT_NONE guard pages
pg_nodes, ag_nodes = alloc_guarded_tail(64)
pg_tris, ag_tris = alloc_guarded_tail(48)
pg_tris.seek(4096 - 48)
pg_tris.write(struct.pack("<12f", 0.0,0.0,0.0,0.0, 1.0,0.0,0.0,0.0, 0.0,1.0,0.0,0.0))
p_ray.seek(0)
p_ray.write(make_ray_bytes([0.25, 0.25, -2.0, 0.0], [0.0, 0.0, 1.0, 0.0]))

# Valid 1-triangle root leaf hits cleanly at exact end of guarded page
pg_nodes.seek(4096 - 64)
pg_nodes.write(struct.pack("<3fI3fI", -1,-1,-1, 0, 2,2,2, 1))
assert fn_trav(ag_nodes, a_ray, a_hit, ag_tris, a_stk, 1, f32(100.0)) == 1

# Exact vertex hit on a flat AABB where reciprocal rounding makes t_exit 1 ULP < t_enter
pg_tris.seek(4096 - 48)
pg_tris.write(struct.pack("<12f", 1.0,1.0,1.0,0.0, 0.0,-1.0,0.0,0.0, 0.0,0.0,-1.0,0.0))
pg_nodes.seek(4096 - 64)
pg_nodes.write(struct.pack("<3fI3fI", 1.0,0.0,0.0, 0, 1.0,1.0,1.0, 1))
vx_o = [f32(-0.39), f32(-1.11), f32(-2.13), 0.0]
vx_v = [1.0 - vx_o[0], 1.0 - vx_o[1], 1.0 - vx_o[2]]
vx_l = math.sqrt(vx_v[0]*vx_v[0] + vx_v[1]*vx_v[1] + vx_v[2]*vx_v[2])
vx_d = [f32(vx_v[0]/vx_l), f32(vx_v[1]/vx_l), f32(vx_v[2]/vx_l), 0.0]
p_ray.seek(0)
p_ray.write(make_ray_bytes(vx_o, vx_d))
assert fn_trav(ag_nodes, a_ray, a_hit, ag_tris, a_stk, 1, f32(100.0)) == 1
pg_tris.seek(4096 - 48)
pg_tris.write(struct.pack("<12f", 0.0,0.0,0.0,0.0, 1.0,0.0,0.0,0.0, 0.0,1.0,0.0,0.0))
p_ray.seek(0)
p_ray.write(make_ray_bytes([0.25, 0.25, -2.0, 0.0], [0.0, 0.0, 1.0, 0.0]))

# n_tris == 0 and n_tris > 65535 return 0 without touching guarded buffers
assert fn_trav(ag_nodes, a_ray, a_hit, ag_tris, a_stk, 0, f32(100.0)) == 0
assert fn_trav(ag_nodes, a_ray, a_hit, ag_tris, a_stk, 65536, f32(100.0)) == 0

# Hostile BVH nodes: OOB leaf index, count > n_tris, u32 wraparound, OOB internal children, cyclic root
for left_first, count in (
    (1, 1),
    (999999, 1),
    (0, 2),
    (0xffffffff, 2),
    (1, 0),
    (999999, 0),
    (0xffffffff, 0),
    (0, 0),
):
    pg_nodes.seek(4096 - 64)
    pg_nodes.write(struct.pack("<3fI3fI3fI3fI", -1,-1,-1, left_first, 2,2,2, count, -1,-1,-1, 0, 2,2,2, 0))
    assert fn_trav(ag_nodes, a_ray, a_hit, ag_tris, a_stk, 1, f32(100.0)) == 0, (left_first, count)

# 4a-bis. Hostile cyclic BVH whose leaf lists all n_tris triangles must stay linearly budgeted
import time
n_cyc = 4096
p_cn, a_cn = alloc_buf(2 * n_cyc * 32)
p_ct, a_ct = alloc_buf(n_cyc * 48)
p_cn.seek(0)
p_cn.write(struct.pack("<3fI3fI", -10,-10,-10, 1, 10,10,10, 0))
p_cn.write(struct.pack("<3fI3fI", -10,-10,-10, 0, 10,10,10, n_cyc))
p_cn.write(struct.pack("<3fI3fI", -10,-10,-10, 1, 10,10,10, 0))
p_ray.seek(0)
p_ray.write(make_ray_bytes([0.0, 0.0, -5.0, 0.0], [0.0, 0.0, 1.0, 0.0]))
t0 = time.perf_counter()
assert fn_trav(a_cn, a_ray, a_hit, a_ct, a_stk, n_cyc, f32(100.0)) == 0
dt_ms = (time.perf_counter() - t0) * 1000.0
assert dt_ms < 25.0, f"cyclic full-leaf BVH took {dt_ms:.2f} ms (expected linear total-work budget)"

# 4b. grid_traverse: contract-minimum 1-byte voxel buffer before PROT_NONE guard page
pg_vox, ag_vox = alloc_guarded_tail(1)
pg_vox.seek(4095); pg_vox.write(bytes([1]))
p_hdr.seek(0); p_hdr.write(struct.pack("<12f4I", 0,0,0,0, 1,1,1,0, 1,1,1,0, 1,1,1,0))
p_ray.seek(0); p_ray.write(make_ray_bytes([0.5, 0.5, -1.0, 0.0], [0.0, 0.0, 1.0, 0.0]))
assert fn_grid(a_hdr, ag_vox, a_ray, a_hit, 16, 1, f32(10.0)) == 1

# Hostile voxel_bytes (0 or > 67108864) and hostile header dims (nx*ny*nz > voxel_bytes or overflow)
assert fn_grid(a_hdr, ag_vox, a_ray, a_hit, 16, 0, f32(10.0)) == 0
assert fn_grid(a_hdr, ag_vox, a_ray, a_hit, 16, 67108865, f32(10.0)) == 0
for bx, by, bz in (
    (2, 1, 1),
    (100, 100, 100),
    (65536, 65536, 1),
    (0xffffffff, 2, 2),
    (0, 1, 1),
):
    p_hdr.seek(0); p_hdr.write(struct.pack("<12f4I", 0,0,0,0, 1,1,1,0, 1,1,1,0, bx,by,bz,0))
    assert fn_grid(a_hdr, ag_vox, a_ray, a_hit, 16, 1, f32(10.0)) == 0, (bx, by, bz)
print("ALL_PR7_ORACLES_OK", total_hits, dda_hits)
`;
  const res = withTempDecodedCatalog((tempRoot) =>
    spawnSync("python3", ["-c", pyScript, tempRoot], { encoding: "utf8" }),
  );
  assert.equal(res.status, 0, `python oracle failed:\n${res.stdout}\n${res.stderr}`);
  assert.match(res.stdout, /ALL_PR7_ORACLES_OK/);
});
