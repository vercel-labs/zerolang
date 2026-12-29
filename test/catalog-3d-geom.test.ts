import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { verifyCatalogBundle } from "../src/catalog/verify.ts";
import { ROOT, runCli, withTempDecodedCatalog, copyCatalogBundle } from "./harness.ts";

type GeomSpec = {
  id: string;
  dir: string;
  expectedBytes: number;
};

const PR6_ROUTINES: readonly GeomSpec[] = [
  { id: "geom/ray_aabb", dir: "catalog/geom/ray_aabb@0.0.0/x86_64", expectedBytes: 134 },
  { id: "geom/ray_tri", dir: "catalog/geom/ray_tri@0.0.0/x86_64", expectedBytes: 312 },
  { id: "geom/sdf_round_box", dir: "catalog/geom/sdf_round_box@0.0.0/x86_64", expectedBytes: 91 },
];

test("PR 6: all 3 geom/ bundles pass catalog validate and catalog verify", () => {
  for (const spec of PR6_ROUTINES) {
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
    assert.equal(verRep.facts?.isaProfile, "zerolang-simd-v1", spec.id);
    assert.equal(verRep.facts?.stackBytes, 0, spec.id);
  }
});

test("PR 6: tampered x86_64/code.bin fails closed with catalog-digest-mismatch", () => {
  const scratch = mkdtempSync(join(tmpdir(), "zero-pr6-neg-"));
  try {
    const copy = join(scratch, "ray_aabb");
    copyCatalogBundle(join(ROOT, "catalog/geom/ray_aabb@0.0.0/x86_64"), copy);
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

test("PR 6: native x86-64 execution passes ray_aabb, ray_tri, and sdf_round_box oracles", () => {
  if (process.platform !== "linux" || process.arch !== "x64") {
    return;
  }

  const pyScript = `
import ctypes, json, math, mmap, os, random, struct, sys

root = sys.argv[1]
u64 = ctypes.c_uint64

def f32(x):
    try:
        return struct.unpack("<f", struct.pack("<f", x))[0]
    except OverflowError:
        return math.copysign(float("inf"), x)

def f32_bits(x):
    return struct.unpack("<I", struct.pack("<f", x))[0]

def ulp_diff(a, b):
    if math.isnan(a) or math.isnan(b):
        return 0 if (math.isnan(a) and math.isnan(b)) else 999999999
    if a == b:
        return 0
    ia = struct.unpack("<i", struct.pack("<f", a))[0]
    ib = struct.unpack("<i", struct.pack("<f", b))[0]
    if ia < 0:
        ia = 0x80000000 - ia
    if ib < 0:
        ib = 0x80000000 - ib
    return abs(ia - ib)

def load_bin(rel):
    data = open(os.path.join(root, "catalog", rel, "x86_64", "code.bin"), "rb").read()
    page = mmap.mmap(-1, 4096, prot=mmap.PROT_READ | mmap.PROT_WRITE | mmap.PROT_EXEC)
    page.write(data)
    return page, ctypes.addressof(ctypes.c_char.from_buffer(page))

# Trampoline:
# invoke_geom(fn=rdi, arg_rdi=rsi, arg_rsi=rdx, xmm_in_ptr=rcx, xmm_out_ptr=r8) -> rax
# Loads xmm0=[rcx], xmm1=[rcx+16], xmm2=[rcx+32], calls fn(arg_rdi, arg_rsi), stores xmm0->[r8].
# Bytes:
#   48 89 f8             mov rax, rdi
#   48 89 f7             mov rdi, rsi
#   48 89 d6             mov rsi, rdx
#   0f 10 01             movups xmm0, [rcx]
#   0f 10 49 10          movups xmm1, [rcx+0x10]
#   0f 10 51 20          movups xmm2, [rcx+0x20]
#   41 50                push r8
#   ff d0                call rax
#   41 58                pop r8
#   41 0f 11 00          movups [r8], xmm0
#   c3                   ret
TRAMP = bytes.fromhex(
    "48 89 f8 48 89 f7 48 89 d6 "
    "0f 10 01 0f 10 49 10 0f 10 51 20 "
    "41 50 ff d0 41 58 41 0f 11 00 c3"
)
tp = mmap.mmap(-1, 4096, prot=mmap.PROT_READ | mmap.PROT_WRITE | mmap.PROT_EXEC)
tp.write(TRAMP)
invoke = ctypes.CFUNCTYPE(u64, u64, u64, u64, u64, u64)(
    ctypes.addressof(ctypes.c_char.from_buffer(tp))
)

def make_f32_buf(vals):
    p = mmap.mmap(-1, 4096, prot=mmap.PROT_READ | mmap.PROT_WRITE)
    p.write(struct.pack(f"<{len(vals)}f", *vals))
    return p, ctypes.addressof(ctypes.c_char.from_buffer(p))

def call_geom(fn_addr, rdi_val, rsi_val, x0=(0,0,0,0), x1=(0,0,0,0), x2=(0,0,0,0)):
    pi, ai = make_f32_buf(list(x0) + list(x1) + list(x2))
    po, ao = make_f32_buf([0.0]*4)
    ret = invoke(fn_addr, rdi_val, rsi_val, ai, ao)
    po.seek(0)
    out0 = struct.unpack("<4f", po.read(16))
    return ret, out0

def sse_min(a, b):
    return a if a < b else b

def sse_max(a, b):
    return a if a > b else b

def ray_aabb_ref(orig, inv_dir, bmin, bmax, tmax):
    tnear = [0.0]*3
    tfar = [0.0]*3
    for k in range(3):
        t0 = f32(f32(bmin[k] - orig[k]) * inv_dir[k])
        t1 = f32(f32(bmax[k] - orig[k]) * inv_dir[k])
        if math.isnan(t0) or math.isnan(t1):
            tnear[k] = float("nan")
            tfar[k] = float("nan")
        else:
            tnear[k] = sse_min(t0, t1)
            tfar[k] = sse_max(t0, t1)
    tmin = sse_max(tnear[0], 0.0)
    tmin = sse_max(tnear[1], tmin)
    tmin = sse_max(tnear[2], tmin)
    tf = sse_min(tfar[0], tmax)
    tf = sse_min(tfar[1], tf)
    tf = sse_min(tfar[2], tf)
    hit = 1 if (not math.isnan(tf) and not math.isnan(tmin) and tf >= tmin and not math.isinf(tmin)) else 0
    return hit, f32(tmin)

# --- 1. geom/ray_aabb ---
p_aabb, addr_aabb = load_bin("geom/ray_aabb@0.0.0")

def _floats(raw_hex):
    raw = bytes.fromhex(raw_hex)
    return list(struct.unpack("<" + str(len(raw) // 4) + "f", raw))

def _case(c):
    """A case in the shape the oracles below read, whichever schema its file uses."""
    if not isinstance(c.get("params"), dict):
        return c
    if not any(isinstance(v, dict) and ("bytes" in v or "buffer" in v) for v in c["params"].values()):
        return c
    out = {"name": c["name"], "tmax": None}
    bufs = c.get("buffers") or {}
    for name, image in bufs.items():
        vals = _floats(image)
        if name == "ray" and len(vals) == 12:
            out["origin"], out["dir"], out["inv_dir"] = vals[0:4], vals[4:8], vals[8:12]
        elif name == "aabb" and len(vals) == 8:
            out["bmin"], out["bmax"] = vals[0:4], vals[4:8]
        elif name == "tri" and len(vals) == 12:
            out["v0"], out["e1"], out["e2"] = vals[0:4], vals[4:8], vals[8:12]
    for name, p in (c.get("params") or {}).items():
        if isinstance(p, dict) and "bytes" in p:
            vals = _floats(p["bytes"])
            out[name] = vals[0] if len(vals) == 1 else vals
    for name, r in (c.get("returns") or {}).items():
        if not isinstance(r, dict):
            out["expected_" + name] = r
            continue
        if "bytes" in r:
            vals = _floats(r["bytes"])
            out["expected_" + name] = vals[0] if len(vals) == 1 else vals
        elif name == "hit":
            out["expected_hit"] = r
    if "expected_signed_dist" in out:
        out["expected"] = out["expected_signed_dist"]
    return out

def load_cases(rel):
    path = os.path.join(root, "catalog", rel, "tests", "public.json")
    return [_case(c) for c in json.load(open(path))["cases"]]

for c in load_cases("geom/ray_aabb@0.0.0"):
    orig = [f32(x) for x in c["origin"]]
    d = [f32(x) for x in c["dir"]]
    inv = [f32(1.0/x) if x != 0.0 else (float("inf") if math.copysign(1.0, x) > 0 else float("-inf")) for x in d]
    pr, ar = make_f32_buf(orig + d + inv)
    pb, ab = make_f32_buf(c["bmin"] + c["bmax"])
    hit, out0 = call_geom(addr_aabb, ar, ab, (c["tmax"], 0, 0, 0))
    assert hit == c["expected_hit"], (c["name"], hit)
    if "expected_tmin" in c:
        assert abs(out0[0] - c["expected_tmin"]) < 1e-6, (c["name"], out0)
    assert out0[1:] == (0.0, 0.0, 0.0)

# Axis-aligned zero directions, boundary rays (0 * inf = NaN), subnormals, NaN tmax
edge_rays = [
    # On min boundary with dir.x = 0 -> (bmin.x - orig.x)*inf = 0*inf = NaN
    ([0.0, 0.5, -2.0, 0.0], [0.0, 0.0, 1.0, 0.0], [0.0, 0.0, 0.0, 0.0], [1.0, 1.0, 1.0, 0.0], 10.0),
    # On max boundary with dir.x = 0
    ([1.0, 0.5, -2.0, 0.0], [-0.0, 0.0, 1.0, 0.0], [0.0, 0.0, 0.0, 0.0], [1.0, 1.0, 1.0, 0.0], 10.0),
    # Outside min boundary with dir.x = 0
    ([-1e-6, 0.5, -2.0, 0.0], [0.0, 0.0, 1.0, 0.0], [0.0, 0.0, 0.0, 0.0], [1.0, 1.0, 1.0, 0.0], 10.0),
    # Subnormal direction
    ([0.5, 0.5, -1.0, 0.0], [1e-40, 0.0, 1.0, 0.0], [0.0, 0.0, 0.0, 0.0], [1.0, 1.0, 1.0, 0.0], 10.0),
    # NaN tmax -> must miss
    ([0.5, 0.5, -1.0, 0.0], [0.0, 0.0, 1.0, 0.0], [0.0, 0.0, 0.0, 0.0], [1.0, 1.0, 1.0, 0.0], float("nan")),
    # Negative tmax -> must miss
    ([0.5, 0.5, -1.0, 0.0], [0.0, 0.0, 1.0, 0.0], [0.0, 0.0, 0.0, 0.0], [1.0, 1.0, 1.0, 0.0], -1.0),
    # Box behind ray -> must miss
    ([0.5, 0.5, 5.0, 0.0], [0.0, 0.0, 1.0, 0.0], [0.0, 0.0, 0.0, 0.0], [1.0, 1.0, 1.0, 0.0], 100.0),
    # Stationary ray outside box with tmax=+inf -> must miss (tmin = tfar = +inf)
    ([-1.0, 0.5, 0.5, 0.0], [0.0, 0.0, 0.0, 0.0], [0.0, 0.0, 0.0, 0.0], [1.0, 1.0, 1.0, 0.0], float("inf")),
    # Stationary ray inside box with tmax=+inf -> must hit at tmin=0
    ([0.5, 0.5, 0.5, 0.0], [0.0, 0.0, 0.0, 0.0], [0.0, 0.0, 0.0, 0.0], [1.0, 1.0, 1.0, 0.0], float("inf")),
    # Axis-aligned outside ray with tmax=+inf -> must miss
    ([-1.0, 0.5, -2.0, 0.0], [0.0, 0.0, 1.0, 0.0], [0.0, 0.0, 0.0, 0.0], [1.0, 1.0, 1.0, 0.0], float("inf")),
]
for orig, d, bmin, bmax, tmax in edge_rays:
    inv = [f32(1.0/x) if x != 0.0 else (float("inf") if math.copysign(1.0, x) > 0 else float("-inf")) for x in d]
    pr, ar = make_f32_buf(orig + d + inv)
    pb, ab = make_f32_buf(bmin + bmax)
    hit, out0 = call_geom(addr_aabb, ar, ab, (tmax, 0, 0, 0))
    ehit, etmin = ray_aabb_ref([f32(x) for x in orig], inv, [f32(x) for x in bmin], [f32(x) for x in bmax], f32(tmax))
    assert hit == ehit, (orig, d, tmax, hit, ehit)
    if ehit:
        assert f32_bits(out0[0]) == f32_bits(etmin), (out0[0], etmin)

rng = random.Random(6001)
for _ in range(2000):
    orig = [f32(rng.uniform(-5, 5)) for _ in range(3)] + [0.0]
    d = [f32(0.0 if rng.random() < 0.15 else rng.uniform(-2, 2)) for _ in range(3)] + [0.0]
    inv = [f32(1.0/x) if x != 0.0 else (float("inf") if rng.random() < 0.5 else float("-inf")) for x in d]
    bmin = [f32(rng.uniform(-3, 1)) for _ in range(3)] + [0.0]
    bmax = [f32(bmin[k] + rng.uniform(0.0, 3.0)) for k in range(3)] + [0.0]
    tmax = f32(rng.uniform(0.1, 20.0))
    pr, ar = make_f32_buf(orig + d + inv)
    pb, ab = make_f32_buf(bmin + bmax)
    hit, out0 = call_geom(addr_aabb, ar, ab, (tmax, 0, 0, 0))
    ehit, etmin = ray_aabb_ref(orig, inv, bmin, bmax, tmax)
    assert hit == ehit, (hit, ehit, orig, d, bmin, bmax, tmax)
    if ehit:
        assert f32_bits(out0[0]) == f32_bits(etmin), (out0[0], etmin)

# --- 2. geom/ray_tri ---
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
        return 0, (0.0, 0.0, 0.0, 0.0)
    inv_det = f32(1.0 / det)
    tvec = [f32(orig[k] - v0[k]) for k in range(3)]
    u = f32(dot3(tvec, p) * inv_det)
    if math.isnan(u) or u < 0.0 or u > 1.0:
        return 0, (0.0, 0.0, 0.0, 0.0)
    q = cross3(tvec, e1)
    v = f32(dot3(d, q) * inv_det)
    if math.isnan(v) or v < 0.0 or f32(u + v) > 1.0:
        return 0, (0.0, 0.0, 0.0, 0.0)
    t = f32(dot3(e2, q) * inv_det)
    if math.isnan(t) or math.isnan(tmax) or t < 0.0 or t > tmax:
        return 0, (0.0, 0.0, 0.0, 0.0)
    return 1, (t, u, v, 0.0)

p_tri, addr_tri = load_bin("geom/ray_tri@0.0.0")
for c in load_cases("geom/ray_tri@0.0.0"):
    pr, ar = make_f32_buf(c["origin"] + c["dir"] + [0,0,0,0])
    pt, at = make_f32_buf(c["v0"] + c["e1"] + c["e2"])
    hit, out0 = call_geom(addr_tri, ar, at, (c["tmax"], 0, 0, 0))
    assert hit == c["expected_hit"], (c["name"], hit)
    if "expected_tuv" in c:
        for a, b in zip(out0, c["expected_tuv"]):
            assert abs(a - b) < 1e-5, (c["name"], out0, c["expected_tuv"])

# Edge, vertex, backface, grazing, NaN cases
tri_edges = [
    # Backface hit
    ([0.25, 0.25, 1.0, 0.0], [0.0, 0.0, -1.0, 0.0], [0,0,0,0], [1,0,0,0], [0,1,0,0], 10.0),
    # Exact vertex v0
    ([0.0, 0.0, -1.0, 0.0], [0.0, 0.0, 1.0, 0.0], [0,0,0,0], [1,0,0,0], [0,1,0,0], 10.0),
    # Exact hypotenuse edge u + v == 1
    ([0.5, 0.5, -1.0, 0.0], [0.0, 0.0, 1.0, 0.0], [0,0,0,0], [1,0,0,0], [0,1,0,0], 10.0),
    # NaN tmax
    ([0.25, 0.25, -1.0, 0.0], [0.0, 0.0, 1.0, 0.0], [0,0,0,0], [1,0,0,0], [0,1,0,0], float("nan")),
    # Behind ray
    ([0.25, 0.25, 1.0, 0.0], [0.0, 0.0, 1.0, 0.0], [0,0,0,0], [1,0,0,0], [0,1,0,0], 10.0),
]
for orig, d, v0, e1, e2, tmax in tri_edges:
    pr, ar = make_f32_buf(orig + d + [0,0,0,0])
    pt, at = make_f32_buf(v0 + e1 + e2)
    hit, out0 = call_geom(addr_tri, ar, at, (tmax, 0, 0, 0))
    ehit, etuv = ray_tri_ref([f32(x) for x in orig], [f32(x) for x in d], [f32(x) for x in v0], [f32(x) for x in e1], [f32(x) for x in e2], f32(tmax))
    assert hit == ehit, (hit, ehit, orig, d)
    if ehit:
        for a, b in zip(out0, etuv):
            assert abs(a - b) < 1e-5, (out0, etuv)

rng = random.Random(6002)
hits_seen = 0
for _ in range(2000):
    v0 = [f32(rng.uniform(-2, 2)) for _ in range(3)] + [0.0]
    e1 = [f32(rng.uniform(-2, 2)) for _ in range(3)] + [0.0]
    e2 = [f32(rng.uniform(-2, 2)) for _ in range(3)] + [0.0]
    orig = [f32(rng.uniform(-3, 3)) for _ in range(3)] + [0.0]
    # Aim half the rays near the triangle interior so hits are well exercised
    if rng.random() < 0.6:
        ru, rv = rng.uniform(-0.2, 1.1), rng.uniform(-0.2, 1.1)
        tgt = [v0[k] + ru*e1[k] + rv*e2[k] for k in range(3)]
        d = [f32(tgt[k] - orig[k]) for k in range(3)] + [0.0]
    else:
        d = [f32(rng.uniform(-2, 2)) for _ in range(3)] + [0.0]
    tmax = f32(rng.uniform(0.5, 10.0))
    pr, ar = make_f32_buf(orig + d + [0,0,0,0])
    pt, at = make_f32_buf(v0 + e1 + e2)
    hit, out0 = call_geom(addr_tri, ar, at, (tmax, 0, 0, 0))
    ehit, etuv = ray_tri_ref(orig, d, v0, e1, e2, tmax)
    assert hit == ehit, (hit, ehit, orig, d, v0, e1, e2, tmax)
    if ehit:
        hits_seen += 1
        for a, b in zip(out0, etuv):
            assert abs(a - b) < 1e-5, (out0, etuv)
assert hits_seen > 300, hits_seen

# --- 3. geom/sdf_round_box ---
def sdf_box_ref(p, b, r):
    q = [f32(abs(p[k]) - b[k]) for k in range(3)]
    qp = [max(q[k], 0.0) for k in range(3)]
    outside = f32(math.sqrt(f32(f32(f32(qp[0]*qp[0]) + f32(qp[1]*qp[1])) + f32(qp[2]*qp[2]))))
    inside = min(max(q[0], max(q[1], q[2])), 0.0)
    return f32(f32(outside + inside) - r)

p_sdf, addr_sdf = load_bin("geom/sdf_round_box@0.0.0")
for c in load_cases("geom/sdf_round_box@0.0.0"):
    _, out0 = call_geom(addr_sdf, 0, 0, c["p"], c["half_extents"], (c["radius"], 0, 0, 0))
    assert ulp_diff(out0[0], f32(c["expected"])) <= 2, (c["name"], out0[0], c["expected"])
    assert out0[1:] == (0.0, 0.0, 0.0)

rng = random.Random(6003)
for _ in range(2000):
    p = [f32(rng.uniform(-5, 5)) for _ in range(3)] + [0.0]
    b = [f32(rng.uniform(0.01, 3.0)) for _ in range(3)] + [0.0]
    r = f32(rng.uniform(0.0, 1.0))
    _, out0 = call_geom(addr_sdf, 0, 0, p, b, (r, 0, 0, 0))
    want = sdf_box_ref(p, b, r)
    assert ulp_diff(out0[0], want) <= 2, (p, b, r, out0[0], want)
    assert out0[1:] == (0.0, 0.0, 0.0)

print("ALL_PR6_ORACLES_OK", hits_seen)
`;
  const res = withTempDecodedCatalog((tempRoot) =>
    spawnSync("python3", ["-c", pyScript, tempRoot], { encoding: "utf8" }),
  );
  assert.equal(res.status, 0, `python oracle failed:\n${res.stdout}\n${res.stderr}`);
  assert.match(res.stdout, /ALL_PR6_ORACLES_OK/);
});
