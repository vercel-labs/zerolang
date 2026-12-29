import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { parseJson } from "../src/catalog/json.ts";
import { validateContract } from "../src/catalog/schema.ts";
import { sha256Buffer } from "../src/catalog/validate.ts";
import { verifyCatalogBundle, verifyContractBytes } from "../src/catalog/verify.ts";
import { deriveAllowedSyscalls } from "../src/verify/syscalls.ts";
import { ROOT, readHexFile, runCli, copyCatalogBundle } from "./harness.ts";

const HARDENED_SYSCALLS: readonly [string, number][] = [
  ["catalog/sys/x86_64/mmap_guarded@0.0.0", 29],
  ["catalog/sys/x86_64/mprotect_guarded@0.0.0", 47],
  ["catalog/sys/x86_64/seccomp_install@0.0.0", 64],
];

const SIMD_STRINGS: readonly [string, number][] = [
  ["catalog/core/x86_64/memchr_sse2@0.0.0", 80],
  ["catalog/core/x86_64/strnlen_sse2@0.0.0", 66],
  ["catalog/core/x86_64/memcmp_sse2@0.0.0", 79],
];

test("positive: all 3 hardened syscall bundles and 3 SSE2 string bundles pass catalog validate and verify", () => {
  for (const [rel, expectedBytes] of HARDENED_SYSCALLS) {
    const abs = join(ROOT, rel);
    const val = runCli(["catalog", "validate", "--dir", abs, "--json"]);
    assert.equal(val.status, 0, `${rel} validate: ${val.stdout}${val.stderr}`);
    const vRep = JSON.parse(val.stdout) as { ok: boolean; codeBytes: number };
    assert.equal(vRep.ok, true, rel);
    assert.equal(vRep.codeBytes, expectedBytes, rel);

    const ver = runCli(["catalog", "verify", "--dir", abs, "--json"]);
    assert.equal(ver.status, 0, `${rel} verify: ${ver.stdout}${ver.stderr}`);
    const r = JSON.parse(ver.stdout) as { ok: boolean; code: string };
    assert.equal(r.ok, true, rel);
    assert.equal(r.code, "audited-syscall-verified", rel);
  }

  for (const [rel, expectedBytes] of SIMD_STRINGS) {
    const abs = join(ROOT, rel);
    const val = runCli(["catalog", "validate", "--dir", abs, "--json"]);
    assert.equal(val.status, 0, `${rel} validate: ${val.stdout}${val.stderr}`);
    const vRep = JSON.parse(val.stdout) as { ok: boolean; codeBytes: number };
    assert.equal(vRep.ok, true, rel);
    assert.equal(vRep.codeBytes, expectedBytes, rel);

    const ver = runCli(["catalog", "verify", "--dir", abs, "--json"]);
    assert.equal(ver.status, 0, `${rel} verify: ${ver.stdout}${ver.stderr}`);
    const r = JSON.parse(ver.stdout) as { ok: boolean; code: string; facts: { isaProfile: string; stackBytes: number } };
    assert.equal(r.ok, true, rel);
    assert.equal(r.code, "verified", rel);
    assert.equal(r.facts.isaProfile, "zerolang-simd-v1", rel);
    assert.equal(r.facts.stackBytes, 0, rel);
  }
});

test("positive: native x86-64 execution passes W^X syscall guard and SSE2 string oracles", () => {
  if (process.platform !== "linux" || process.arch !== "x64") return;
  const py = `
import ctypes, mmap, os, sys

ROOT = sys.argv[1]
def read_code_hex(path):
    out = bytearray()
    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.split(";", 1)[0].strip()
            if not line:
                continue
            if ":" in line:
                line = line.split(":", 1)[1].strip()
            if line:
                out.extend(bytes.fromhex(line))
    return bytes(out)

def load_fn(rel, restype, argtypes):
    code = read_code_hex(os.path.join(ROOT, rel, "x86_64", "code.hex"))
    buf = mmap.mmap(-1, 4096, prot=mmap.PROT_READ | mmap.PROT_WRITE | mmap.PROT_EXEC)
    buf.write(code)
    addr = ctypes.addressof(ctypes.c_char.from_buffer(buf))
    fn = ctypes.CFUNCTYPE(restype, *argtypes)(addr)
    return buf, fn

# 1. sys/mmap_guarded
b1, f_mmap = load_fn("catalog/sys/x86_64/mmap_guarded@0.0.0", ctypes.c_int64,
    [ctypes.c_uint64, ctypes.c_uint64, ctypes.c_uint32, ctypes.c_uint32, ctypes.c_int32, ctypes.c_uint64])
assert f_mmap(0, 0, 3, 0x22, -1, 0) == -22, "zero length must return -EINVAL"
for bad_prot in (4, 5, 6, 7):
    assert f_mmap(0, 4096, bad_prot, 0x22, -1, 0) == -22, f"PROT_EXEC ({bad_prot}) must return -EINVAL"
mapped = f_mmap(0, 4096, 3, 0x22, -1, 0)
assert mapped > 0 and (mapped & 0xfff) == 0, f"expected valid RW page, got {mapped}"

# 2. sys/mprotect_guarded
b2, f_mprot = load_fn("catalog/sys/x86_64/mprotect_guarded@0.0.0", ctypes.c_int64,
    [ctypes.c_uint64, ctypes.c_uint64, ctypes.c_uint32])
assert f_mprot(mapped, 0, 1) == -22, "zero length must return -EINVAL"
assert f_mprot(mapped + 1, 4096, 1) == -22, "unaligned addr must return -EINVAL"
assert f_mprot(mapped, 4096, 6) == -22, "W+X (6) must return -EINVAL"
assert f_mprot(mapped, 4096, 7) == -22, "R+W+X (7) must return -EINVAL"
assert f_mprot(mapped, 4096, 8) == -22, "unknown prot bit (8) must return -EINVAL"
assert f_mprot(mapped, 4096, 1) == 0, "valid PROT_READ mprotect must succeed"
libc = ctypes.CDLL(None)
libc.munmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
assert libc.munmap(ctypes.c_void_p(mapped), 4096) == 0

# 3. sys/seccomp_install (null pointer rejected with -EINVAL without syscall, non-null installs filter)
b3, f_sec = load_fn("catalog/sys/x86_64/seccomp_install@0.0.0", ctypes.c_int64, [ctypes.c_uint64])
assert f_sec(0) == -22, "null fprog must return -EINVAL"
class SockFilter(ctypes.Structure):
    _fields_ = [("code", ctypes.c_uint16), ("jt", ctypes.c_uint8), ("jf", ctypes.c_uint8), ("k", ctypes.c_uint32)]
class SockFprog(ctypes.Structure):
    _fields_ = [("len", ctypes.c_uint16), ("filter", ctypes.POINTER(SockFilter))]
pid = os.fork()
if pid == 0:
    flt = (SockFilter * 1)(SockFilter(0x0006, 0, 0, 0x7fff0000))  # BPF_RET|BPF_K SECCOMP_RET_ALLOW
    prog = SockFprog(1, flt)
    rc = f_sec(ctypes.addressof(prog))
    os._exit(0 if rc == 0 else (100 + ((-rc) & 0x7f)))
_, status = os.waitpid(pid, 0)
assert os.WIFEXITED(status) and os.WEXITSTATUS(status) == 0, f"non-null seccomp_install failed: status={status}"

# 4. core/memchr_sse2
b4, f_memchr = load_fn("catalog/core/x86_64/memchr_sse2@0.0.0", ctypes.c_uint64,
    [ctypes.c_char_p, ctypes.c_uint64, ctypes.c_uint8])
for n in (0, 1, 15, 16, 17, 31, 32, 33, 64, 97):
    data = bytearray(b"A" * n)
    assert f_memchr(bytes(data), n, ord("Z")) == n
    for pos in sorted(set([0, n // 2, max(0, n - 1), min(15, max(0, n - 1)), min(16, max(0, n - 1))])):
        if pos < n:
            d2 = bytearray(data)
            d2[pos] = ord("Z")
            assert f_memchr(bytes(d2), n, ord("Z")) == pos, f"memchr n={n} pos={pos}"

# 5. core/strnlen_sse2
b5, f_strnlen = load_fn("catalog/core/x86_64/strnlen_sse2@0.0.0", ctypes.c_uint64,
    [ctypes.c_char_p, ctypes.c_uint64])
for n in (0, 1, 15, 16, 17, 32, 65):
    data = bytearray(b"x" * n)
    assert f_strnlen(bytes(data), n) == n
    for pos in sorted(set([0, n // 2, max(0, n - 1), min(15, max(0, n - 1)), min(16, max(0, n - 1))])):
        if pos < n:
            d2 = bytearray(data)
            d2[pos] = 0
            assert f_strnlen(bytes(d2), n) == pos, f"strnlen n={n} pos={pos}"

# 6. core/memcmp_sse2
b6, f_memcmp = load_fn("catalog/core/x86_64/memcmp_sse2@0.0.0", ctypes.c_int64,
    [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_uint64])
for n in (0, 1, 15, 16, 17, 33, 64):
    a = bytes((i * 7 + 3) & 0xff for i in range(n))
    assert f_memcmp(a, a, n) == 0
    for pos in sorted(set([0, n // 2, max(0, n - 1), min(15, max(0, n - 1)), min(16, max(0, n - 1))])):
        if pos < n:
            b = bytearray(a)
            b[pos] = (b[pos] + 13) & 0xff
            expected = a[pos] - b[pos]
            got = f_memcmp(a, bytes(b), n)
            assert got == expected, f"memcmp n={n} pos={pos} got={got} expected={expected}"

print("ALL_PHASE4A_ORACLES_OK")
`;
  const run = spawnSync("python3", ["-c", py, ROOT], { encoding: "utf8" });
  assert.equal(run.status, 0, run.stdout + run.stderr);
  assert.ok(run.stdout.includes("ALL_PHASE4A_ORACLES_OK"));
});

test("negative: tampered bundle digest, 1-byte SSE2 overshoot, and self_verified syscall class all fail closed", () => {
  // 1. Tampered code.hex fails catalog validate with catalog-digest-mismatch
  const scratch = mkdtempSync(join(tmpdir(), "zero-p4a-neg-"));
  try {
    const copy = join(scratch, "mmap_guarded");
    copyCatalogBundle(join(ROOT, "catalog/sys/x86_64/mmap_guarded@0.0.0"), copy);
    const hexPath = join(copy, "x86_64", "code.hex");
    const text = readFileSync(hexPath, "utf8");
    writeFileSync(hexPath, text.replace("0000: ", "0000: 90 "), "utf8");
    const rep = runCli(["catalog", "validate", "--dir", copy, "--json"]);
    assert.equal(rep.status, 1);
    assert.equal((JSON.parse(rep.stdout) as { code: string }).code, "catalog-digest-mismatch");
  } finally {
    rmSync(scratch, { recursive: true, force: true });
  }

  // 2. 1-byte SSE2 overread mutation (`lea r8, [rsi - 16]` -> `lea r8, [rsi - 15]`, 0xf0 -> 0xf1) fails closed!
  for (const [rel] of SIMD_STRINGS) {
    const dir = join(ROOT, rel);
    const raw = parseJson(readFileSync(join(dir, "contract.json"), "utf8"));
    assert.equal(raw.ok, true);
    if (!raw.ok) continue;
    const val = validateContract(raw.value);
    assert.equal(val.ok, true);
    if (!val.ok) continue;
    const code = Array.from(readHexFile(join(dir, "x86_64", "code.hex")));
    assert.equal(verifyCatalogBundle(dir).ok, true);
    const idx = code.indexOf(0xf0);
    assert.ok(idx >= 0, `${rel}: expected -16 displacement 0xf0`);
    const mutated = code.slice();
    mutated[idx] = 0xf1; // len - 15 allows 16-byte load to read 1 byte past span!
    const mutatedContract = { ...val.value, code_sha256: sha256Buffer(Buffer.from(mutated)) };
    const res = verifyContractBytes(mutatedContract, mutated);
    assert.equal(res.ok, false, `${rel} with 1-byte SSE2 overread must fail closed`);
    assert.equal(res.code, "illegal-memory-access", `${rel}: got ${res.code}`);
  }

  // 3. Declaring self_verified on syscall:mprotect or syscall:seccomp fails schema validation!
  for (const se of ["syscall:mprotect", "syscall:seccomp"]) {
    const base = JSON.parse(readFileSync(join(ROOT, "catalog/sys/x86_64/mprotect_guarded@0.0.0/contract.json"), "utf8")) as Record<string, unknown>;
    base["verification_mode"] = "self_verified";
    (base["memory"] as Record<string, unknown>)["side_effect_class"] = se;
    const parsed = parseJson(JSON.stringify(base));
    assert.equal(parsed.ok, true);
    if (parsed.ok) {
      const checked = validateContract(parsed.value);
      assert.equal(checked.ok, false, `self_verified with ${se} must fail schema validation`);
    }
  }
});

test("deriveAllowedSyscalls includes prctl and seccomp for syscall:seccomp and mprotect for syscall:mprotect", () => {
  const syscalls = deriveAllowedSyscalls([
    { span_id: "envelope", span_kind: "envelope", file_offset: 0x1000, bytes_hex: "0f 05", encoding: "syscall", allowed: true, side_effect_class: null },
    { span_id: "seccomp_fn", span_kind: "catalog", file_offset: 0x1200, bytes_hex: "0f 05", encoding: "syscall", allowed: true, side_effect_class: "syscall:seccomp" },
    { span_id: "mprot_fn", span_kind: "catalog", file_offset: 0x1300, bytes_hex: "0f 05", encoding: "syscall", allowed: true, side_effect_class: "syscall:mprotect" },
  ]);
  assert.equal(syscalls.includes("prctl"), true);
  assert.equal(syscalls.includes("seccomp"), true);
  assert.equal(syscalls.includes("mprotect"), true);
});
