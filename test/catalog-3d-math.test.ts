import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { verifyCatalogBundle } from "../src/catalog/verify.ts";
import { ROOT, runCli, withTempDecodedCatalog, copyCatalogBundle } from "./harness.ts";

type MathSpec = {
  id: string;
  dir: string;
  expectedBytes: number;
  hasRodata: boolean;
  hasSpec?: boolean;
};

const PR4_ROUTINES: readonly MathSpec[] = [
  { id: "math/vec3_dot", dir: "catalog/math/vec3_dot@0.0.0/x86_64", expectedBytes: 22, hasRodata: false },
  { id: "math/vec3_cross", dir: "catalog/math/vec3_cross@0.0.0/x86_64", expectedBytes: 28, hasRodata: false, hasSpec: true },
  { id: "math/vec3_norm", dir: "catalog/math/vec3_norm@0.0.0/x86_64", expectedBytes: 54, hasRodata: false },
  { id: "math/vec3_reflect", dir: "catalog/math/vec3_reflect@0.0.0/x86_64", expectedBytes: 39, hasRodata: false },
  { id: "math/onb_frisvad", dir: "catalog/math/onb_frisvad@0.0.0/x86_64", expectedBytes: 153, hasRodata: false },
  { id: "math/mat4_mul_vec4", dir: "catalog/math/mat4_mul_vec4@0.0.0/x86_64", expectedBytes: 50, hasRodata: false, hasSpec: true },
  { id: "math/mat4_mul", dir: "catalog/math/mat4_mul@0.0.0/x86_64", expectedBytes: 85, hasRodata: false },
  { id: "math/mat4_perspective", dir: "catalog/math/mat4_perspective@0.0.0/x86_64", expectedBytes: 86, hasRodata: false },
  { id: "math/mat4_lookat", dir: "catalog/math/mat4_lookat@0.0.0/x86_64", expectedBytes: 297, hasRodata: false },
  { id: "math/sincos_f32", dir: "catalog/math/sincos_f32@0.0.0/x86_64", expectedBytes: 179, hasRodata: true },
  { id: "math/pow_f32", dir: "catalog/math/pow_f32@0.0.0/x86_64", expectedBytes: 234, hasRodata: true },
];

test("PR 4: all 11 math/ bundles pass catalog validate and catalog verify", () => {
  for (const spec of PR4_ROUTINES) {
    const abs = join(ROOT, spec.dir);
    const valRes = runCli(["catalog", "validate", "--dir", abs, "--json"]);
    assert.equal(valRes.status, 0, `${spec.id} validate: ${valRes.stdout}${valRes.stderr}`);
    const vRep = JSON.parse(valRes.stdout) as { ok: boolean; code: string; codeBytes: number; checkedFiles: number };
    assert.equal(vRep.ok, true, spec.id);
    assert.equal(vRep.codeBytes, spec.expectedBytes, spec.id);
    assert.equal(vRep.checkedFiles, 3 + (spec.hasRodata ? 1 : 0) + (spec.hasSpec ? 1 : 0), spec.id);

    const verRep = verifyCatalogBundle(abs);
    assert.equal(verRep.ok, true, `${spec.id} verify: ${verRep.code}: ${verRep.message}`);
    assert.equal(verRep.code, "verified", spec.id);
    assert.equal(verRep.facts?.isaProfile, "zerolang-simd-v1", spec.id);
    assert.equal(verRep.facts?.stackBytes, 0, spec.id);
  }
});

test("PR 4: tampering rodata.bin fails closed with catalog-digest-mismatch", () => {
  const dir = mkdtempSync(join(tmpdir(), "zerolang-pr4-tamper-"));
  try {
    const copy = join(dir, "sincos_f32@0.0.0");
    copyCatalogBundle(join(ROOT, "catalog/math/sincos_f32@0.0.0/x86_64"), copy);
    const roPath = join(copy, "x86_64", "rodata.hex");
    writeFileSync(roPath, readFileSync(roPath, "utf8") + "\n; tampered\n", "utf8");
    const rep = verifyCatalogBundle(copy);
    assert.equal(rep.ok, false);
    assert.equal(rep.code, "catalog-digest-mismatch");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("PR 4: native x86-64 execution passes public vectors and randomized float32 reference oracles", () => {
  if (process.platform !== "linux" || process.arch !== "x64") {
    return;
  }

  const pyScript = `
import ctypes, json, math, mmap, os, random, struct, sys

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

def _flatten(c):
    """A case in the shape the oracles below read, whichever schema its file uses."""
    if not isinstance(c.get("params"), dict):
        return c
    if not any(isinstance(v, dict) and ("bytes" in v or "buffer" in v) for v in c["params"].values()):
        return c
    out = {"name": c["name"]}
    bufs = c.get("buffers") or {}
    for name, p in (c.get("params") or {}).items():
        if isinstance(p, dict) and "buffer" in p:
            raw = bytes.fromhex(bufs[p["buffer"]])
            out[name] = list(struct.unpack("<" + str(len(raw) // 4) + "f", raw))
    for name, p in (c.get("params") or {}).items():
        if isinstance(p, dict) and "bytes" in p:
            raw = bytes.fromhex(p["bytes"])
            vals = struct.unpack("<" + str(len(raw) // 4) + "f", raw)
            out[name] = list(vals) if len(vals) > 1 else vals[0]
    for name, r in (c.get("returns") or {}).items():
        if isinstance(r, dict) and "bytes" in r:
            raw = bytes.fromhex(r["bytes"])
            vals = struct.unpack("<" + str(len(raw) // 4) + "f", raw)
            out["expected"] = list(vals) if len(vals) > 1 else vals[0]
            out["expected_" + name] = out["expected"]
            out[name] = out["expected"]
    for buf, image in (c.get("post") or {}).items():
        raw = bytes.fromhex(image)
        vals = struct.unpack("<" + str(len(raw) // 4) + "f", raw)
        out["expected"] = list(vals)
    if "incident" in out:
        out["i"] = out["incident"]
    if "normal" in out:
        out["n"] = out["normal"]
    if "mat" in out:
        out["m"] = out["mat"]
    return out

def load_public(rel):
    cases = json.load(open(os.path.join(root, "catalog", rel, "tests", "public.json"), "r", encoding="utf-8"))["cases"]
    return [_flatten(c) for c in cases]

TRAMP_HEX = "48 89 f8 48 89 f7 0f 10 02 0f 10 09 41 0f 10 10 41 51 ff d0 41 59 41 0f 11 01 41 0f 11 49 10 c3"
tramp_page = mmap.mmap(-1, 4096, prot=mmap.PROT_READ | mmap.PROT_WRITE | mmap.PROT_EXEC)
tramp_page.write(bytes.fromhex(TRAMP_HEX))
invoke_xmm = ctypes.CFUNCTYPE(u64, u64, u64, u64, u64, u64, u64)(
    ctypes.addressof(ctypes.c_char.from_buffer(tramp_page))
)

def make_f32_buf(vals):
    p = mmap.mmap(-1, 4096, prot=mmap.PROT_READ | mmap.PROT_WRITE)
    p.write(struct.pack(f"<{len(vals)}f", *vals))
    return p, ctypes.addressof(ctypes.c_char.from_buffer(p))

def read_f32(p, n):
    p.seek(0)
    return struct.unpack(f"<{n}f", p.read(4 * n))

def call_v(fn_addr, rdi_val, v0=(0,0,0,0), v1=(0,0,0,0), v2=(0,0,0,0)):
    p0, a0 = make_f32_buf(v0)
    p1, a1 = make_f32_buf(v1)
    p2, a2 = make_f32_buf(v2)
    po, ao = make_f32_buf([0.0]*8)
    ret = invoke_xmm(fn_addr, rdi_val, a0, a1, a2, ao)
    out = read_f32(po, 8)
    return ret, out[:4], out[4:]

rng = random.Random(4040)

# 1. vec3_dot
p, addr = load_bin("math/vec3_dot@0.0.0")
for c in load_public("math/vec3_dot@0.0.0"):
    _, o0, _ = call_v(addr, 0, c["a"], c["b"])
    assert abs(o0[0] - c["expected"]) < 1e-5
for _ in range(200):
    a = [rng.uniform(-10, 10) for _ in range(3)] + [rng.uniform(-10, 10)]
    b = [rng.uniform(-10, 10) for _ in range(3)] + [rng.uniform(-10, 10)]
    _, o0, _ = call_v(addr, 0, a, b)
    assert abs(o0[0] - (a[0]*b[0] + a[1]*b[1] + a[2]*b[2])) < 1e-4

# 2. vec3_cross
p, addr = load_bin("math/vec3_cross@0.0.0")
for c in load_public("math/vec3_cross@0.0.0"):
    _, o0, _ = call_v(addr, 0, c["a"], c["b"])
    assert all(abs(o0[i] - c["expected"][i]) < 1e-5 for i in range(4))
for _ in range(200):
    a = [rng.uniform(-10, 10) for _ in range(3)] + [0.0]
    b = [rng.uniform(-10, 10) for _ in range(3)] + [0.0]
    _, o0, _ = call_v(addr, 0, a, b)
    exp = (a[1]*b[2]-a[2]*b[1], a[2]*b[0]-a[0]*b[2], a[0]*b[1]-a[1]*b[0], 0.0)
    assert all(abs(o0[i] - exp[i]) < 1e-4 for i in range(4))

# 3. vec3_norm
p, addr = load_bin("math/vec3_norm@0.0.0")
for c in load_public("math/vec3_norm@0.0.0"):
    _, o0, _ = call_v(addr, 0, c["v"])
    assert all(abs(o0[i] - c["expected"][i]) < 1e-5 for i in range(4))
for _ in range(200):
    a = [rng.uniform(-10, 10) for _ in range(3)] + [0.0]
    _, o0, _ = call_v(addr, 0, a)
    L = math.sqrt(a[0]**2 + a[1]**2 + a[2]**2)
    assert all(abs(o0[i] - a[i]/L) < 1e-5 for i in range(3)) and o0[3] == 0.0

# 4. vec3_reflect
p, addr = load_bin("math/vec3_reflect@0.0.0")
for c in load_public("math/vec3_reflect@0.0.0"):
    _, o0, _ = call_v(addr, 0, c["i"], c["n"])
    assert all(abs(o0[i] - c["expected"][i]) < 1e-5 for i in range(4))

# 5. onb_frisvad
p, addr = load_bin("math/onb_frisvad@0.0.0")
normals = [c["n"] for c in load_public("math/onb_frisvad@0.0.0")]
for _ in range(200):
    n = [rng.uniform(-1, 1) for _ in range(3)]
    L = math.sqrt(sum(x*x for x in n))
    normals.append([x/L for x in n] + [0.0])
for n in normals:
    _, T, B = call_v(addr, 0, n)
    assert abs(sum(x*x for x in T[:3]) - 1.0) < 1e-5
    assert abs(sum(x*x for x in B[:3]) - 1.0) < 1e-5
    assert abs(sum(T[i]*n[i] for i in range(3))) < 1e-5
    assert abs(sum(B[i]*n[i] for i in range(3))) < 1e-5
    assert abs(sum(T[i]*B[i] for i in range(3))) < 1e-5

# 6. mat4_mul_vec4
p, addr = load_bin("math/mat4_mul_vec4@0.0.0")
for c in load_public("math/mat4_mul_vec4@0.0.0"):
    pm, am = make_f32_buf(c["m"])
    _, o0, _ = call_v(addr, am, c["v"])
    assert all(abs(o0[i] - c["expected"][i]) < 1e-5 for i in range(4))

# 7. mat4_mul
p, addr = load_bin("math/mat4_mul@0.0.0")
f_mm = ctypes.CFUNCTYPE(u64, u64, u64, u64)(addr)
for c in load_public("math/mat4_mul@0.0.0"):
    pa, aa = make_f32_buf(c["a"])
    pb, ab = make_f32_buf(c["b"])
    pd, ad = make_f32_buf([0.0]*16)
    assert f_mm(ad, aa, ab) == ad
    D = read_f32(pd, 16)
    assert all(abs(D[i] - c["expected"][i]) < 1e-5 for i in range(16))

# 8. mat4_perspective
p, addr = load_bin("math/mat4_perspective@0.0.0")
f_persp = ctypes.CFUNCTYPE(u64, u64, ctypes.c_float, ctypes.c_float, ctypes.c_float, ctypes.c_float)(addr)
for c in load_public("math/mat4_perspective@0.0.0"):
    pd, ad = make_f32_buf([9.0]*16)
    assert f_persp(ad, c["tan_half_fov"], c["aspect"], c["znear"], c["zfar"]) == ad
    M = read_f32(pd, 16)
    fy = 1.0 / c["tan_half_fov"]
    assert abs(M[0] - fy / c["aspect"]) < 1e-5 and abs(M[5] - fy) < 1e-5 and M[11] == -1.0

# 9. mat4_lookat
p, addr = load_bin("math/mat4_lookat@0.0.0")
for c in load_public("math/mat4_lookat@0.0.0"):
    pd, ad = make_f32_buf([0.0]*16)
    ret, _, _ = call_v(addr, ad, c["eye"], c["target"], c["up"])
    assert ret == ad
    M = read_f32(pd, 16)
    e = c["eye"][:3] + [1.0]
    ev = [sum(M[col*4 + r]*e[col] for col in range(4)) for r in range(4)]
    assert all(abs(ev[i] - [0,0,0,1][i]) < 1e-5 for i in range(4))

# 10. sincos_f32
p, addr = load_bin("math/sincos_f32@0.0.0")
pr, ar = load_rodata("math/sincos_f32@0.0.0")
for c in load_public("math/sincos_f32@0.0.0"):
    _, o0, o1 = call_v(addr, ar, (c["rad"], 0, 0, 0))
    assert abs(o0[0] - c["sin"]) < 1e-6 and abs(o1[0] - c["cos"]) < 1e-6
for _ in range(300):
    x32 = struct.unpack("<f", struct.pack("<f", rng.uniform(-1000, 1000)))[0]
    _, o0, o1 = call_v(addr, ar, (x32, 0, 0, 0))
    assert abs(o0[0] - math.sin(x32)) < 1e-6 and abs(o1[0] - math.cos(x32)) < 1e-6

# 11. pow_f32
p, addr = load_bin("math/pow_f32@0.0.0")
pr, ar = load_rodata("math/pow_f32@0.0.0")
for c in load_public("math/pow_f32@0.0.0"):
    _, o0, _ = call_v(addr, ar, (c["base"], 0, 0, 0), (c["exp"], 0, 0, 0))
    exp = c["expected"]
    err = abs(o0[0] - exp) / max(1e-30, abs(exp)) if exp != 0.0 else abs(o0[0])
    assert err < 1e-5
for _ in range(300):
    b32 = struct.unpack("<f", struct.pack("<f", rng.uniform(1e-4, 50.0)))[0]
    e32 = struct.unpack("<f", struct.pack("<f", rng.uniform(-3.0, 3.0)))[0]
    _, o0, _ = call_v(addr, ar, (b32, 0, 0, 0), (e32, 0, 0, 0))
    exp = b32 ** e32
    assert abs(o0[0] - exp) / max(1e-30, abs(exp)) < 1e-5

# 12. the documented domains hold at their edges, and end where the intent
# file says they end. A subnormal base is not claimed by pow_f32.
p, addr = load_bin("math/pow_f32@0.0.0")
pr, ar = load_rodata("math/pow_f32@0.0.0")
for base, exp in [(2e-38, 1.0), (1e-10, 0.5), (1e-4, -2.0), (2.0, 10.0), (50.0, 3.0), (1e10, 0.5), (1e38, 1.0), (1e38, 0.5)]:
    _, o0, _ = call_v(addr, ar, (struct.unpack("<f", struct.pack("<f", base))[0], 0, 0, 0), (exp, 0, 0, 0))
    want = base ** exp
    assert abs(o0[0] - want) / abs(want) < 1e-5, (base, exp, o0[0], want)
_, o0, _ = call_v(addr, ar, (1e-40, 0, 0, 0), (0.5, 0, 0, 0))
assert o0[0] != 0.0 and abs(o0[0] - 1e-20) > 1e-5 * 1e-20, ("subnormal base is not normalized or flushed to zero", o0[0])
_, o0, _ = call_v(addr, ar, (2.0, 0, 0, 0), (-126.0, 0, 0, 0))
assert o0[0] == 0.0, ("underflow flushes to zero", o0[0])
_, o0, _ = call_v(addr, ar, (3e38, 0, 0, 0), (1.0, 0, 0, 0))
assert o0[0] == 2.0 ** 127, ("overflow saturates at 2**127", o0[0])
_, o0, _ = call_v(addr, ar, (2.0, 0, 0, 0), (128.0, 0, 0, 0))
assert o0[0] == 2.0 ** 127, ("overflow saturates at 2**127", o0[0])

p, addr = load_bin("math/sincos_f32@0.0.0")
pr, ar = load_rodata("math/sincos_f32@0.0.0")
for rad in (2e5, -2e5):
    _, o0, o1 = call_v(addr, ar, (rad, 0, 0, 0))
    assert abs(o0[0] - math.sin(rad)) < 2e-6, ("sin at the limit", rad, o0[0])
    assert abs(o1[0] - math.cos(rad)) < 2e-6, ("cos at the limit", rad, o1[0])
_, o0, o1 = call_v(addr, ar, (3e5, 0, 0, 0))
assert abs(o0[0] - math.sin(3e5)) > 1e-3 or abs(o1[0] - math.cos(3e5)) > 1e-3, ("past the limit", o0[0], o1[0])

print("ALL_MATH_OK")
`;

  const res = withTempDecodedCatalog((tempRoot) =>
    spawnSync("python3", ["-c", pyScript, tempRoot], { encoding: "utf8", timeout: 30_000 }),
  );
  assert.equal(res.status, 0, `math oracle failed: ${res.stdout}${res.stderr}`);
  assert.match(res.stdout, /ALL_MATH_OK/);
});
