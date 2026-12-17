import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { verifyCatalogBundle } from "../src/catalog/verify.ts";
import { ROOT, runCli } from "./harness.ts";

type RastSpec = {
  id: string;
  dir: string;
  expectedBytes: number;
  expectedStack: number;
};

const PR8_ROUTINES: readonly RastSpec[] = [
  { id: "rast/zbuf_clear", dir: "catalog/rast/zbuf_clear@0.0.0", expectedBytes: 44, expectedStack: 0 },
  { id: "rast/clip_tri_frustum", dir: "catalog/rast/clip_tri_frustum@0.0.0", expectedBytes: 132, expectedStack: 0 },
  { id: "rast/tri_raster_z", dir: "catalog/rast/tri_raster_z@0.0.0", expectedBytes: 929, expectedStack: 112 },
];

test("PR 8: all 3 rast/ bundles pass catalog validate and catalog verify", () => {
  for (const spec of PR8_ROUTINES) {
    const abs = join(ROOT, spec.dir);
    const valRes = runCli(["catalog", "validate", "--dir", abs, "--json"]);
    assert.equal(valRes.status, 0, `${spec.id} validate: ${valRes.stdout}${valRes.stderr}`);
    const vRep = JSON.parse(valRes.stdout) as { ok: boolean; codeBytes: number; checkedFiles: number };
    assert.equal(vRep.ok, true, spec.id);
    assert.equal(vRep.codeBytes, spec.expectedBytes, spec.id);
    assert.equal(vRep.checkedFiles, 7, spec.id);

    const verRep = verifyCatalogBundle(abs);
    assert.equal(verRep.ok, true, `${spec.id} verify: ${verRep.code}: ${verRep.message}`);
    assert.equal(verRep.code, "verified", spec.id);
    assert.equal(verRep.facts?.isaProfile, "zerolang-simd-v1", spec.id);
    assert.equal(verRep.facts?.stackBytes, spec.expectedStack, spec.id);
  }
});

test("PR 8: tampered tri_raster_z x86_64.bin fails closed with catalog-digest-mismatch", () => {
  const scratch = mkdtempSync(join(tmpdir(), "zero-pr8-neg-"));
  try {
    const copy = join(scratch, "tri_raster_z");
    cpSync(join(ROOT, "catalog/rast/tri_raster_z@0.0.0"), copy, { recursive: true });
    const binPath = join(copy, "x86_64.bin");
    const data = Buffer.from(readFileSync(binPath));
    data[0] = (data[0] as number) ^ 0xff;
    writeFileSync(binPath, data);

    const valRes = runCli(["catalog", "validate", "--dir", copy, "--json"]);
    assert.equal(valRes.status, 1);
    const rep = JSON.parse(valRes.stdout) as { ok: boolean; code: string };
    assert.equal(rep.ok, false);
    assert.equal(rep.code, "catalog-digest-mismatch");
  } finally {
    rmSync(scratch, { recursive: true, force: true });
  }
});

test("PR 8: native x86-64 execution passes zbuf_clear, clip_tri_frustum, and tri_raster_z oracles", () => {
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
    return struct.unpack("<f", struct.pack("<f", x))[0]

def load_bin(rel):
    data = open(os.path.join(root, "catalog", rel, "x86_64.bin"), "rb").read()
    page = mmap.mmap(-1, 4096, prot=mmap.PROT_READ | mmap.PROT_WRITE | mmap.PROT_EXEC)
    page.write(data)
    return page, ctypes.addressof(ctypes.c_char.from_buffer(page))

def alloc_buf(size):
    sz = max(4096, ((size + 4095) // 4096) * 4096)
    p = mmap.mmap(-1, sz, prot=mmap.PROT_READ | mmap.PROT_WRITE)
    return p, ctypes.addressof(ctypes.c_char.from_buffer(p))

pz, az = load_bin("rast/zbuf_clear@0.0.0")
pc, ac = load_bin("rast/clip_tri_frustum@0.0.0")
pr, ar = load_bin("rast/tri_raster_z@0.0.0")

fn_zclear = ctypes.CFUNCTYPE(u64, u64, u32, f32_c)(az)
fn_clip = ctypes.CFUNCTYPE(u32, u64, u64)(ac)
fn_rast = ctypes.CFUNCTYPE(u32, u64, u64, u64, u64)(ar)

# --- 1. rast/zbuf_clear ---
p_buf, a_buf = alloc_buf(4096 * 4)
for cnt in (0, 1, 2, 3, 4, 5, 7, 16, 1023):
    sentinel = f32(-999.0)
    p_buf.seek(0)
    p_buf.write(struct.pack(f"<{cnt + 4}f", *([sentinel] * (cnt + 4))))
    val = f32(1.0) if cnt % 2 == 0 else f32(0.375)
    ret = fn_zclear(a_buf, cnt, val)
    assert ret == a_buf
    p_buf.seek(0)
    got = struct.unpack(f"<{cnt + 4}f", p_buf.read((cnt + 4) * 4))
    assert all(x == val for x in got[:cnt]), (cnt, got[:cnt])
    assert all(x == sentinel for x in got[cnt:]), (cnt, "canary overwritten")

# --- 2. rast/clip_tri_frustum ---
def clip_ref(verts):
    out = []
    for i in range(3):
        a = verts[i]
        b = verts[(i + 1) % 3]
        in_a = (not math.isnan(a[2])) and a[2] >= 0.0
        in_b = (not math.isnan(b[2])) and b[2] >= 0.0
        if in_a:
            out.append(a)
        if in_a != in_b:
            t = f32(a[2] / f32(a[2] - b[2]))
            out.append([f32(a[k] + f32(t * f32(b[k] - a[k]))) for k in range(4)])
    return out

p_in, a_in = alloc_buf(64)
p_out, a_out = alloc_buf(64)
rng = random.Random(8001)
counts_seen = set()
for _ in range(300):
    verts = [[f32(rng.uniform(-2, 2)), f32(rng.uniform(-2, 2)), f32(rng.uniform(-1, 1)), f32(rng.uniform(0.5, 3))] for _ in range(3)]
    p_in.seek(0)
    p_in.write(struct.pack("<12f", *(v for vert in verts for v in vert)))
    n = fn_clip(a_in, a_out)
    want = clip_ref(verts)
    assert n == len(want), (n, len(want), verts)
    counts_seen.add(n)
    p_out.seek(0)
    for k in range(n):
        got_v = struct.unpack("<4f", p_out.read(16))
        for a, b in zip(got_v, want[k]):
            assert abs(a - b) < 1e-5, (got_v, want[k])
assert counts_seen == {0, 3, 4}, counts_seen

# --- 3. rast/tri_raster_z ---
def is_top_left(dx, dy):
    return (dy < 0.0) or (dy == 0.0 and dx > 0.0)

def rast_ref(rgba, zbuf, w, h, tri):
    p0, c0, p1, c1, p2, c2 = tri
    dx2, dy2 = f32(p1[0] - p0[0]), f32(p1[1] - p0[1])
    area = f32(f32(f32(p2[1] - p0[1]) * dx2) - f32(f32(p2[0] - p0[0]) * dy2))
    if math.isnan(area) or area <= 0.0:
        return 0
    inv_area = f32(1.0 / area)
    dx0, dy0 = f32(p2[0] - p1[0]), f32(p2[1] - p1[1])
    dx1, dy1 = f32(p0[0] - p2[0]), f32(p0[1] - p2[1])
    tl0 = is_top_left(dx0, dy0)
    tl1 = is_top_left(dx1, dy1)
    tl2 = is_top_left(dx2, dy2)
    minx_f = min(p0[0], p1[0], p2[0])
    maxx_f = max(p0[0], p1[0], p2[0])
    miny_f = min(p0[1], p1[1], p2[1])
    maxy_f = max(p0[1], p1[1], p2[1])
    if maxx_f < 0.0 or maxy_f < 0.0:
        return 0
    minx = max(0, int(minx_f))
    maxx = min(w - 1, int(maxx_f))
    miny = max(0, int(miny_f))
    maxy = min(h - 1, int(maxy_f))
    if minx > maxx or miny > maxy:
        return 0
    written = 0
    for py in range(miny, maxy + 1):
        sy = f32(f32(py) + 0.5)
        for px in range(minx, maxx + 1):
            sx = f32(f32(px) + 0.5)
            e0 = f32(f32(f32(sy - p1[1]) * dx0) - f32(f32(sx - p1[0]) * dy0))
            if e0 < 0.0 or (e0 == 0.0 and not tl0):
                continue
            e1 = f32(f32(f32(sy - p2[1]) * dx1) - f32(f32(sx - p2[0]) * dy1))
            if e1 < 0.0 or (e1 == 0.0 and not tl1):
                continue
            e2 = f32(f32(f32(sy - p0[1]) * dx2) - f32(f32(sx - p0[0]) * dy2))
            if e2 < 0.0 or (e2 == 0.0 and not tl2):
                continue
            w0 = f32(e0 * inv_area)
            w1 = f32(e1 * inv_area)
            w2 = f32(e2 * inv_area)
            z = f32(f32(f32(w0 * p0[2]) + f32(w1 * p1[2])) + f32(w2 * p2[2]))
            idx = py * w + px
            if not (z < zbuf[idx]):
                continue
            zbuf[idx] = z
            pw0 = f32(w0 * p0[3])
            pw1 = f32(w1 * p1[3])
            pw2 = f32(w2 * p2[3])
            inv_s = f32(1.0 / f32(f32(pw0 + pw1) + pw2))
            ch = []
            for k in range(4):
                v = f32(f32(f32(f32(pw0 * c0[k]) + f32(pw1 * c1[k])) + f32(pw2 * c2[k])) * inv_s)
                v = min(1.0, max(0.0, v))
                ch.append(int(f32(f32(v * 255.0) + 0.5)))
            rgba[idx] = ch[0] | (ch[1] << 8) | (ch[2] << 16) | (ch[3] << 24)
            written += 1
    return written

# 3a. Watertight shared-edge quad test (16x16 = 256 pixels, zero cracks, zero double writes)
W, H = 16, 16
p_rgba, a_rgba = alloc_buf(W * H * 4)
p_zbuf, a_zbuf = alloc_buf(W * H * 4)
p_dims, a_dims = alloc_buf(16)
p_tri, a_tri = alloc_buf(96)
p_dims.seek(0); p_dims.write(struct.pack("<4I", W, H, 0, 0))
fn_zclear(a_zbuf, W * H, f32(1.0))

tri_a = ([0.0, 0.0, 0.5, 1.0], [1.0, 0.0, 0.0, 1.0], [16.0, 0.0, 0.5, 1.0], [1.0, 0.0, 0.0, 1.0], [16.0, 16.0, 0.5, 1.0], [1.0, 0.0, 0.0, 1.0])
tri_b = ([0.0, 0.0, 0.5, 1.0], [0.0, 1.0, 0.0, 1.0], [16.0, 16.0, 0.5, 1.0], [0.0, 1.0, 0.0, 1.0], [0.0, 16.0, 0.5, 1.0], [0.0, 1.0, 0.0, 1.0])
p_tri.seek(0); p_tri.write(struct.pack("<24f", *(x for v in tri_a for x in v)))
wa = fn_rast(a_rgba, a_zbuf, a_dims, a_tri)
p_tri.seek(0); p_tri.write(struct.pack("<24f", *(x for v in tri_b for x in v)))
wb = fn_rast(a_rgba, a_zbuf, a_dims, a_tri)
assert wa + wb == W * H, (wa, wb)

# 3b. Depth occlusion test
fn_zclear(a_zbuf, W * H, f32(1.0))
near_t = ([0.0, 0.0, 0.2, 1.0], [1.0, 0.0, 0.0, 1.0], [16.0, 0.0, 0.2, 1.0], [1.0, 0.0, 0.0, 1.0], [0.0, 16.0, 0.2, 1.0], [1.0, 0.0, 0.0, 1.0])
far_t  = ([0.0, 0.0, 0.8, 1.0], [0.0, 0.0, 1.0, 1.0], [16.0, 0.0, 0.8, 1.0], [0.0, 0.0, 1.0, 1.0], [0.0, 16.0, 0.8, 1.0], [0.0, 0.0, 1.0, 1.0])
p_tri.seek(0); p_tri.write(struct.pack("<24f", *(x for v in near_t for x in v)))
wn = fn_rast(a_rgba, a_zbuf, a_dims, a_tri)
p_tri.seek(0); p_tri.write(struct.pack("<24f", *(x for v in far_t for x in v)))
wf = fn_rast(a_rgba, a_zbuf, a_dims, a_tri)
assert wn > 0 and wf == 0, (wn, wf)

# 3c. Pixel-exact match against Pineda oracle across 50 overlapping random triangles on 32x32
W, H = 32, 32
p_rgba, a_rgba = alloc_buf(W * H * 4)
p_zbuf, a_zbuf = alloc_buf(W * H * 4)
p_dims.seek(0); p_dims.write(struct.pack("<4I", W, H, 0, 0))
fn_zclear(a_zbuf, W * H, f32(1.0))
p_rgba.seek(0); p_rgba.write(bytes(W * H * 4))
ref_rgba = [0] * (W * H)
ref_zbuf = [f32(1.0)] * (W * H)

rng = random.Random(8002)
total_px = 0
for _ in range(50):
    p0 = [f32(rng.uniform(-4, 36)), f32(rng.uniform(-4, 36)), f32(rng.uniform(0.05, 0.95)), f32(rng.uniform(0.2, 2.0))]
    p1 = [f32(rng.uniform(-4, 36)), f32(rng.uniform(-4, 36)), f32(rng.uniform(0.05, 0.95)), f32(rng.uniform(0.2, 2.0))]
    p2 = [f32(rng.uniform(-4, 36)), f32(rng.uniform(-4, 36)), f32(rng.uniform(0.05, 0.95)), f32(rng.uniform(0.2, 2.0))]
    c0 = [f32(rng.random()) for _ in range(3)] + [1.0]
    c1 = [f32(rng.random()) for _ in range(3)] + [1.0]
    c2 = [f32(rng.random()) for _ in range(3)] + [1.0]
    tri = (p0, c0, p1, c1, p2, c2)
    p_tri.seek(0); p_tri.write(struct.pack("<24f", *(x for v in tri for x in v)))
    got_w = fn_rast(a_rgba, a_zbuf, a_dims, a_tri)
    want_w = rast_ref(ref_rgba, ref_zbuf, W, H, tri)
    assert got_w == want_w, (got_w, want_w)
    total_px += got_w

p_rgba.seek(0)
got_rgba = list(struct.unpack(f"<{W*H}I", p_rgba.read(W * H * 4)))
p_zbuf.seek(0)
got_zbuf = list(struct.unpack(f"<{W*H}f", p_zbuf.read(W * H * 4)))
assert got_rgba == ref_rgba, "RGBA mismatch"
assert got_zbuf == ref_zbuf, "Z-buffer mismatch"
assert total_px > 500
print("ALL_PR8_ORACLES_OK", total_px)
`;
  const res = spawnSync("python3", ["-c", pyScript, ROOT], { encoding: "utf8" });
  assert.equal(res.status, 0, `python oracle failed:\n${res.stdout}\n${res.stderr}`);
  assert.match(res.stdout, /ALL_PR8_ORACLES_OK/);
});
