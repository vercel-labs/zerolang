import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { join } from "node:path";

import { verifyCatalogBundle } from "../src/catalog/verify.ts";
import { ROOT, runCli, withTempDecodedCatalog } from "./harness.ts";

type RngSpec = {
  id: string;
  dir: string;
  expectedBytes: number;
  hasRodata: boolean;
};

const PR5_ROUTINES: readonly RngSpec[] = [
  { id: "rng/pcg32", dir: "catalog/rng/x86_64/pcg32@0.0.0", expectedBytes: 94, hasRodata: false },
  { id: "rng/sobol_2d", dir: "catalog/rng/x86_64/sobol_2d@0.0.0", expectedBytes: 124, hasRodata: true },
  { id: "rng/sample_disk", dir: "catalog/rng/x86_64/sample_disk@0.0.0", expectedBytes: 185, hasRodata: true },
  { id: "rng/sample_hemi_cos", dir: "catalog/rng/x86_64/sample_hemi_cos@0.0.0", expectedBytes: 429, hasRodata: true },
];

test("PR 5: all 4 rng/ bundles pass catalog validate and catalog verify", () => {
  for (const spec of PR5_ROUTINES) {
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
    assert.equal(verRep.facts?.stackBytes, 0, spec.id);
  }
});

test("PR 5: native x86-64 execution passes PCG32, Sobol 2D, disk, and hemisphere oracles", () => {
  if (process.platform !== "linux" || process.arch !== "x64") {
    return;
  }

  const pyScript = `
import ctypes, math, mmap, os, random, struct, sys

root = sys.argv[1]
u64 = ctypes.c_uint64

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

TRAMP_HEX = "48 89 f8 48 89 f7 0f 10 02 0f 10 09 41 0f 10 10 41 51 ff d0 41 59 41 0f 11 01 41 0f 11 49 10 c3"
tramp_page = mmap.mmap(-1, 4096, prot=mmap.PROT_READ | mmap.PROT_WRITE | mmap.PROT_EXEC)
tramp_page.write(bytes.fromhex(TRAMP_HEX))
invoke_xmm = ctypes.CFUNCTYPE(u64, u64, u64, u64, u64, u64, u64)(
    ctypes.addressof(ctypes.c_char.from_buffer(tramp_page))
)

def make_buf(raw):
    p = mmap.mmap(-1, 4096, prot=mmap.PROT_READ | mmap.PROT_WRITE)
    p.write(raw)
    return p, ctypes.addressof(ctypes.c_char.from_buffer(p))

def make_f32(vals):
    return make_buf(struct.pack(f"<{len(vals)}f", *vals))

def call_v(fn_addr, rdi_val, v0=(0,0,0,0), v1=(0,0,0,0)):
    p0, a0 = make_f32(v0)
    p1, a1 = make_f32(v1)
    p2, a2 = make_f32((0,0,0,0))
    po, ao = make_f32([0.0]*8)
    ret = invoke_xmm(fn_addr, rdi_val, a0, a1, a2, ao)
    po.seek(0)
    out = struct.unpack("<8f", po.read(32))
    return ret, out[:4], out[4:]

# 1. pcg32
p, addr = load_bin("rng/pcg32@0.0.0")
state, inc = 0x853c49e6748fea9b, 0xda3e39cb94b95bdb
ps, a_s = make_buf(struct.pack("<QQ", state, inc))
for _ in range(50):
    ret, o0, _ = call_v(addr, a_s)
    old = state
    state = (old * 6364136223846793005 + (inc | 1)) & 0xffffffffffffffff
    xs = (((old >> 18) ^ old) >> 27) & 0xffffffff
    rot = (old >> 59) & 31
    exp = ((xs >> rot) | ((xs << ((-rot) & 31)) & 0xffffffff)) & 0xffffffff
    assert (ret & 0xffffffff) == exp
    exp_f = struct.unpack("<f", struct.pack("<I", 0x3f800000 | (exp >> 9)))[0] - 1.0
    assert o0[0] == exp_f and 0.0 <= o0[0] < 1.0

# 2. sobol_2d
pr, ar = load_rodata("rng/sobol_2d@0.0.0")
p, addr = load_bin("rng/sobol_2d@0.0.0")
f_sobol = ctypes.CFUNCTYPE(ctypes.c_double, ctypes.c_uint32, ctypes.c_uint32, u64)(addr)
q = [0, 0, 0, 0]
for idx in range(64):
    u0, u1 = struct.unpack("<2f", struct.pack("<d", f_sobol(12345, idx, ar)))
    assert 0.0 <= u0 < 1.0 and 0.0 <= u1 < 1.0
    q[(1 if u0 >= 0.5 else 0) + (2 if u1 >= 0.5 else 0)] += 1
assert q == [16, 16, 16, 16]

# The samples depend on the seed and the index alone. The reference below is the
# scrambling the intent describes, over the direction table the routine reads, so a
# sample that also took anything from the caller's registers would not match it.
dir_words = struct.unpack("<64I", pr[:256])
def f32(x):
    return struct.unpack("<f", struct.pack("<f", x))[0]
def sobol_ref(seed, idx):
    r8 = ((seed ^ 0xcaeb8519) * 0x27f3d945) & 0xffffffff
    r8 ^= r8 >> 16
    r9 = (r8 * 0x453b912d) & 0xffffffff
    r9 ^= r9 >> 16
    for bit in range(32):
        if (idx >> bit) & 1:
            r8 ^= dir_words[bit]
            r9 ^= dir_words[32 + bit]
    u0 = f32(struct.unpack("<f", struct.pack("<I", 0x3f800000 | (r8 >> 9)))[0] - 1.0)
    u1 = f32(struct.unpack("<f", struct.pack("<I", 0x3f800000 | (r9 >> 9)))[0] - 1.0)
    return (u0, u1)
for seed in (12345, 1, 0xffffffff):
    for idx in (0, 1, 2, 7, 31, 63, 0xffffffff):
        got = struct.unpack("<2f", struct.pack("<d", f_sobol(seed, idx, ar)))
        want = sobol_ref(seed, idx)
        assert all(abs(g - w) < 1e-6 for g, w in zip(got, want)), (seed, idx, got, want)

# 3. sample_disk
pd, ad = load_rodata("rng/sample_disk@0.0.0")
p, addr = load_bin("rng/sample_disk@0.0.0")
_, o0, _ = call_v(addr, ad, (0.5, 0.5, 0, 0))
assert o0 == (0.0, 0.0, 0.0, 0.0)
rng = random.Random(5050)
for _ in range(300):
    u1, u2 = rng.random(), rng.random()
    _, o0, _ = call_v(addr, ad, (u1, u2, 0, 0))
    sx, sy = 2*u1 - 1, 2*u2 - 1
    if abs(sx) > abs(sy):
        r, th = sx, (math.pi/4)*(sy/sx)
    else:
        r, th = sy, math.pi/2 - (math.pi/4)*(sx/sy)
    assert abs(o0[0] - r*math.cos(th)) < 1e-5 and abs(o0[1] - r*math.sin(th)) < 1e-5

# 4. sample_hemi_cos
ph, ah = load_rodata("rng/sample_hemi_cos@0.0.0")
p, addr = load_bin("rng/sample_hemi_cos@0.0.0")
for n in [(0,0,1,0), (0,0,-1,0), (0,1,0,0), (0.57735027, 0.57735027, 0.57735027, 0)]:
    for _ in range(100):
        u1, u2 = rng.random(), rng.random()
        _, d, pdf = call_v(addr, ah, (u1, u2, 0, 0), n)
        L = math.sqrt(sum(x*x for x in d[:3]))
        nd = sum(d[i]*n[i] for i in range(3))
        assert abs(L - 1.0) < 1e-5 and nd >= -1e-6 and abs(pdf[0] - nd / math.pi) < 1e-5

print("ALL_RNG_OK")
`;

  const res = withTempDecodedCatalog((tempRoot) =>
    spawnSync("python3", ["-c", pyScript, tempRoot], { encoding: "utf8", timeout: 30_000 }),
  );
  assert.equal(res.status, 0, `rng oracle failed: ${res.stdout}${res.stderr}`);
  assert.match(res.stdout, /ALL_RNG_OK/);
});
