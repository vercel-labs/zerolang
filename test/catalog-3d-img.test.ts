import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { buildCfg } from "../src/verify/cfg.ts";
import { crossCheck } from "../src/verify/cross-check.ts";
import { decodeLeaf, type DecodedInsn } from "../src/verify/decode-x64.ts";
import { normalizeReg } from "../src/verify/isa-profile.ts";
import { parseHexInput } from "../src/verify/parse-hex.ts";
import { ROOT, readHexFile, runCli, withTempDecodedCatalog, copyCatalogBundle } from "./harness.ts";

type CatalogReport = {
  ok: boolean;
  code: string;
  message: string;
  id: string | null;
  version: string | null;
  bundleDigest: string | null;
  codeSha256: string | null;
  codeBytes: number | null;
  checkedFiles: number;
  errors: { path: string; message: string }[];
};

type VerifyReport = {
  ok: boolean;
  code: string;
  message: string;
  facts: {
    bytes: number;
    instructions: number;
    loops: number;
    stackBytes: number;
    calleeSavedUsed: string[];
    branches: number;
    calls: number;
  } | null;
  oracle: { used: boolean; name: string | null; checked: number };
};

type RoutineSpec = {
  id: string;
  dir: string;
  expectedBytes: number;
  expectedLoops: number;
  expectedStack: number;
  standaloneLeafVerifiable: boolean;
  pureCallable: boolean;
};

const PR3_ROUTINES: readonly RoutineSpec[] = [
  {
    id: "core/crc32",
    dir: "catalog/core/x86_64/crc32@0.0.0",
    expectedBytes: 62,
    expectedLoops: 2,
    expectedStack: 0,
    standaloneLeafVerifiable: true,
    pureCallable: true,
  },
  {
    id: "core/adler32",
    dir: "catalog/core/x86_64/adler32@0.0.0",
    expectedBytes: 100,
    expectedLoops: 1,
    expectedStack: 0,
    standaloneLeafVerifiable: true,
    pureCallable: true,
  },
  {
    id: "img/fmt_ppm_header",
    dir: "catalog/img/x86_64/fmt_ppm_header@0.0.0",
    expectedBytes: 150,
    expectedLoops: 3,
    expectedStack: 0,
    standaloneLeafVerifiable: false,
    pureCallable: false,
  },
  {
    id: "img/write_png_stored",
    dir: "catalog/img/x86_64/write_png_stored@0.0.0",
    expectedBytes: 542,
    expectedLoops: 5,
    expectedStack: 48,
    standaloneLeafVerifiable: false,
    pureCallable: false,
  },
];

function bundleAbs(rel: string): string {
  return join(ROOT, rel);
}

function verifyCaller(callerHex: string, spec: RoutineSpec): { status: number; report: VerifyReport } {
  const contractObj = JSON.parse(readFileSync(join(bundleAbs(spec.dir), "contract.json"), "utf8")) as Record<string, unknown>;
  const dir = mkdtempSync(join(tmpdir(), "zerolang-pr3-calls-"));
  try {
    const tablePath = join(dir, "calls.json");
    const table = {
      caller_range_id: "range_caller",
      caller_va: 0x1000,
      targets: [
        {
          range_id: spec.id.replace("/", "_"),
          entry_va: 0x1100,
          contract: contractObj,
        },
      ],
    };
    writeFileSync(tablePath, JSON.stringify(table, null, 2), "utf8");
    const res = runCli(["verify-leaf", "--hex", callerHex, "--calls", tablePath]);
    return { status: res.status, report: JSON.parse(res.stdout) as VerifyReport };
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

test("PR 3: all 4 bundles pass `catalog validate --dir` and `--contract`", () => {
  for (const spec of PR3_ROUTINES) {
    const dirPath = bundleAbs(spec.dir);
    const dirRes = runCli(["catalog", "validate", "--dir", dirPath, "--json"]);
    assert.equal(dirRes.status, 0, `${spec.id}: ${dirRes.stdout}${dirRes.stderr}`);
    const report = JSON.parse(dirRes.stdout) as CatalogReport;
    assert.equal(report.ok, true, spec.id);
    assert.equal(report.code, "valid", spec.id);
    assert.equal(report.id, spec.id);
    assert.equal(report.version, "0.0.0");
    assert.equal(report.codeBytes, spec.expectedBytes);
    assert.equal(report.checkedFiles, 6);
    assert.deepEqual(report.errors, []);

    const contractRes = runCli(["catalog", "validate", "--contract", join(dirPath, "contract.json"), "--json"]);
    assert.equal(contractRes.status, 0, `${spec.id} contract: ${contractRes.stdout}`);
    const cReport = JSON.parse(contractRes.stdout) as CatalogReport;
    assert.equal(cReport.ok, true, spec.id);
  }
});

test("PR 3: tampering x86_64/code.bin fails closed with catalog-digest-mismatch", () => {
  const dir = mkdtempSync(join(tmpdir(), "zerolang-pr3-tamper-"));
  try {
    const copy = join(dir, "write_png_stored@0.0.0");
    copyCatalogBundle(bundleAbs("catalog/img/x86_64/write_png_stored@0.0.0"), copy);
    const hexPath = join(copy, "x86_64", "code.hex");
    writeFileSync(hexPath, readFileSync(hexPath, "utf8") + "\n; tampered\n", "utf8");
    const res = runCli(["catalog", "validate", "--dir", copy, "--json"]);
    assert.equal(res.status, 1);
    const report = JSON.parse(res.stdout) as CatalogReport;
    assert.equal(report.ok, false);
    assert.equal(report.code, "catalog-digest-mismatch");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("PR 3: all 4 routines match x86_64/code.hex, decode cleanly, pass CFG, dual-decoder crossCheck, and clobber audit", () => {
  for (const spec of PR3_ROUTINES) {
    const dirPath = bundleAbs(spec.dir);
    const bin = readHexFile(join(dirPath, "x86_64", "code.hex"));
    const hexText = readFileSync(join(dirPath, "x86_64", "code.hex"), "utf8");
    const parsed = parseHexInput(hexText);
    if (parsed.ok === false) {
      assert.fail(`${spec.id}: x86_64/code.hex parse failed: ${parsed.error.message}`);
    }
    assert.equal(bin.length, spec.expectedBytes, spec.id);
    assert.deepEqual(Array.from(bin), parsed.bytes, `${spec.id}: bin/hex mismatch`);

    const decoded = decodeLeaf(parsed.bytes);
    if (decoded.ok === false) {
      assert.fail(`${spec.id}: decodeLeaf failed: ${decoded.message}`);
    }

    const contract = JSON.parse(readFileSync(join(dirPath, "contract.json"), "utf8")) as {
      abi: { clobbers: string[]; preserves: string[] };
    };
    const clobberSet = new Set(contract.abi.clobbers);
    const pushedSaved = new Set<string>();
    const indexOf = new Map<number, number>();

    for (let i = 0; i < decoded.insns.length; i++) {
      const insn: DecodedInsn = decoded.insns[i] as DecodedInsn;
      assert.notEqual(insn.opClass, "call", `${spec.id}: catalog bundle must have no external call`);
      for (const mem of insn.memAccess) {
        assert.equal(mem.ripRelative, false, `${spec.id}: no RIP-relative memory access`);
      }
      if (insn.opName === "push" && insn.readsRegs[0] !== undefined) {
        pushedSaved.add(insn.readsRegs[0]);
      }
      for (const written of insn.writesRegs) {
        const canon = normalizeReg(written);
        if (canon === "rsp" || pushedSaved.has(canon)) {
          continue;
        }
        assert.equal(
          clobberSet.has(canon),
          true,
          `${spec.id}: writes ${canon} at offset ${insn.offset} without listing it in abi.clobbers`,
        );
      }
      indexOf.set(insn.offset, i);
    }

    const cfg = buildCfg(decoded.insns, indexOf, parsed.bytes.length);
    assert.equal(cfg.ok, true, `${spec.id}: buildCfg failed: ${cfg.ok === false ? cfg.violation.message : ""}`);

    const xchk = crossCheck(parsed.bytes, decoded.insns);
    assert.equal(xchk.ok, true, `${spec.id}: crossCheck failed: ${xchk.ok === false ? xchk.message : ""}`);
  }
});

test("PR 3: pure routines pass standalone verify-leaf and direct call contracts, and mem_write routines are capability-gated", () => {
  for (const spec of PR3_ROUTINES) {
    if (!spec.standaloneLeafVerifiable) continue;
    const res = runCli(["verify-leaf", "--file", join(bundleAbs(spec.dir), "x86_64", "code.hex"), "--json"]);
    assert.equal(res.status, 0, `${spec.id}: ${res.stdout}${res.stderr}`);
    const report = JSON.parse(res.stdout) as VerifyReport;
    assert.equal(report.ok, true, spec.id);
    assert.equal(report.code, "verified", spec.id);
    assert.equal(report.oracle.used, true, spec.id);
    assert.equal(report.facts?.bytes, spec.expectedBytes, spec.id);
    assert.equal(report.facts?.loops, spec.expectedLoops, spec.id);
    assert.equal(report.facts?.stackBytes, spec.expectedStack, spec.id);
  }

  // Positive direct calls at VA 0x1000 -> pinned routine at VA 0x1100:
  // crc32: xor edx, edx; call 0x1100; ret
  const okCrc = verifyCaller("31 d2 e8 f9 00 00 00 c3", PR3_ROUTINES[0]!);
  assert.equal(okCrc.status, 0, okCrc.report.message);
  assert.equal(okCrc.report.facts?.calls, 1);

  // adler32: mov edx, 1; call 0x1100; ret
  const okAdler = verifyCaller("ba 01 00 00 00 e8 f6 00 00 00 c3", PR3_ROUTINES[1]!);
  assert.equal(okAdler.status, 0, okAdler.report.message);
  assert.equal(okAdler.report.facts?.calls, 1);

  // Negative: mem_write routines must fail with capability-denied under pure LEAF_PROFILE
  for (const spec of PR3_ROUTINES) {
    if (spec.pureCallable) continue;
    const denied = verifyCaller("31 d2 e8 f9 00 00 00 c3", spec);
    assert.equal(denied.status, 1, spec.id);
    assert.equal(denied.report.code, "capability-denied", spec.id);
  }
});

test("PR 3: native x86-64 execution passes all public vectors and randomized C/Python zlib and PNG oracles", () => {
  if (process.platform !== "linux" || process.arch !== "x64") {
    return;
  }

  const pyScript = `
import ctypes, json, mmap, os, random, struct, sys, zlib

root = sys.argv[1]
u64 = ctypes.c_uint64
GUARD = 16
CANARY = 0xFE

def load_routine(rel_dir, restype, argtypes):
    path = os.path.join(root, "catalog", rel_dir, "x86_64", "code.bin")
    with open(path, "rb") as f:
        code = f.read()
    page = mmap.mmap(-1, 4096, prot=mmap.PROT_READ | mmap.PROT_WRITE | mmap.PROT_EXEC)
    page.write(code)
    addr = ctypes.addressof(ctypes.c_char.from_buffer(page))
    fn = ctypes.CFUNCTYPE(restype, *argtypes)(addr)
    fn._page = page
    return fn

def _flatten(c):
    """A case in the shape the oracles below read, whichever schema its file uses."""
    if not isinstance(c.get("params"), dict):
        return c
    if not any(isinstance(v, dict) for v in c["params"].values()):
        return c
    out = {"name": c["name"]}
    for name, p in c["params"].items():
        if isinstance(p, dict) and "buffer" in p:
            bufs0 = c.get("buffers") or {}
            out[name + "_hex"] = bufs0[p["buffer"]]
        elif isinstance(p, dict) and "bytes" in p:
            out[name] = bytes.fromhex(p["bytes"])
        elif isinstance(p, int):
            out[name] = p
    int_returns = 0
    for name, r in (c.get("returns") or {}).items():
        if isinstance(r, int):
            out[name] = r
            out.setdefault("expected", r)
            int_returns += 1
    bufs = c.get("buffers") or {}
    if "rgb8" in bufs:
        out["rgb_hex"] = bufs["rgb8"]
    posts = c.get("post") or {}
    if "dst" in posts:
        out["expected_hex"] = posts["dst"]
    if "out" in posts:
        out["expected_png_hex"] = posts["out"]
    if "buf_hex" in out and "input_hex" not in out:
        out["input_hex"] = out["buf_hex"]
    if "written" in out:
        out["expected_len"] = out["written"]
    if "png_bytes" in out:
        out["expected_len"] = out["png_bytes"]
    return out

def load_public(rel_dir):
    path = os.path.join(root, "catalog", rel_dir, "tests", "public.json")
    with open(path, "r", encoding="utf-8") as f:
        return [_flatten(c) for c in json.load(f)["cases"]]

def guarded_buf(data: bytes):
    arr = (ctypes.c_uint8 * (len(data) + 2 * GUARD))()
    for i in range(GUARD):
        arr[i] = CANARY
        arr[GUARD + len(data) + i] = CANARY
    for i, b in enumerate(data):
        arr[GUARD + i] = b
    return arr, ctypes.addressof(arr) + GUARD

def check_guards(arr, data_len: int, label: str):
    for i in range(GUARD):
        assert arr[i] == CANARY, f"{label}: underflow guard corrupted"
        assert arr[GUARD + data_len + i] == CANARY, f"{label}: overflow guard corrupted"

f_crc = load_routine("core/crc32@0.0.0", u64, [u64, u64, u64])
f_adl = load_routine("core/adler32@0.0.0", u64, [u64, u64, u64])
f_ppm = load_routine("img/fmt_ppm_header@0.0.0", u64, [u64, u64, u64])
f_png = load_routine("img/write_png_stored@0.0.0", u64, [u64, u64, u64, u64])

# 1. core/crc32 public + randomized
for c in load_public("core/crc32@0.0.0"):
    data = bytes.fromhex(c["input_hex"])
    arr, ptr = guarded_buf(data)
    got = f_crc(ptr, len(data), c["seed"])
    check_guards(arr, len(data), f"crc32 {c['name']}")
    assert got == c["expected"], f"crc32 {c['name']}: got {got:#x} != {c['expected']:#x}"

rng = random.Random(3030)
for _ in range(300):
    data = rng.randbytes(rng.randint(0, 512))
    seed = rng.getrandbits(32)
    arr, ptr = guarded_buf(data)
    got = f_crc(ptr, len(data), seed)
    check_guards(arr, len(data), "crc32 rand")
    assert got == (zlib.crc32(data, seed) & 0xffffffff)

# 2. core/adler32 public + randomized
for c in load_public("core/adler32@0.0.0"):
    data = bytes.fromhex(c["input_hex"])
    arr, ptr = guarded_buf(data)
    got = f_adl(ptr, len(data), c["seed"])
    check_guards(arr, len(data), f"adler32 {c['name']}")
    assert got == c["expected"], f"adler32 {c['name']}: got {got:#x} != {c['expected']:#x}"

for _ in range(300):
    data = rng.randbytes(rng.randint(0, 512))
    seed = rng.getrandbits(32)
    arr, ptr = guarded_buf(data)
    got = f_adl(ptr, len(data), seed)
    check_guards(arr, len(data), "adler32 rand")
    assert got == (zlib.adler32(data, seed) & 0xffffffff)

# 3. img/fmt_ppm_header public + randomized
for c in load_public("img/fmt_ppm_header@0.0.0"):
    arr, ptr = guarded_buf(bytes([0xaa] * 32))
    n = f_ppm(ptr, c["width"], c["height"])
    check_guards(arr, 32, f"ppm {c['name']}")
    assert n == c["expected_len"]
    assert bytes(arr[GUARD : GUARD + n]).hex() == c["expected_hex"]

for _ in range(300):
    w = rng.randint(1, 65535)
    h = rng.randint(1, 65535)
    arr, ptr = guarded_buf(bytes([0xaa] * 32))
    n = f_ppm(ptr, w, h)
    check_guards(arr, 32, "ppm rand")
    exp = f"P6\\n{w} {h}\\n255\\n".encode("ascii")
    assert n == len(exp) and bytes(arr[GUARD : GUARD + n]) == exp

# 4. img/write_png_stored public + full PNG decode round-trip
def verify_png(png: bytes, exp_w: int, exp_h: int, exp_rgb: bytes):
    assert png[:8] == b"\\x89PNG\\r\\n\\x1a\\n"
    pos = 8
    idat = bytearray()
    ihdr_ok = iend_ok = False
    while pos < len(png):
        clen, ctype = struct.unpack_from(">I4s", png, pos)
        cdata = png[pos + 8 : pos + 8 + clen]
        (ccrc,) = struct.unpack_from(">I", png, pos + 8 + clen)
        assert ccrc == (zlib.crc32(ctype + cdata) & 0xffffffff)
        pos += 12 + clen
        if ctype == b"IHDR":
            assert struct.unpack(">IIBBBBB", cdata) == (exp_w, exp_h, 8, 2, 0, 0, 0)
            ihdr_ok = True
        elif ctype == b"IDAT":
            idat.extend(cdata)
        elif ctype == b"IEND":
            assert clen == 0
            iend_ok = True
    assert ihdr_ok and iend_ok and pos == len(png)
    raw = zlib.decompress(bytes(idat))
    row_len = 1 + 3 * exp_w
    assert len(raw) == exp_h * row_len
    decoded = bytearray()
    for y in range(exp_h):
        assert raw[y * row_len] == 0
        decoded.extend(raw[y * row_len + 1 : (y + 1) * row_len])
    assert bytes(decoded) == exp_rgb

for c in load_public("img/write_png_stored@0.0.0"):
    rgb = bytes.fromhex(c["rgb_hex"])
    src_arr, src_ptr = guarded_buf(rgb)
    dst_arr, dst_ptr = guarded_buf(bytes([0xee] * c["expected_len"]))
    got_len = f_png(src_ptr, c["width"], c["height"], dst_ptr)
    check_guards(src_arr, len(rgb), f"png src {c['name']}")
    check_guards(dst_arr, c["expected_len"], f"png dst {c['name']}")
    assert got_len == c["expected_len"]
    png_bytes = bytes(dst_arr[GUARD : GUARD + got_len])
    assert png_bytes.hex() == c["expected_png_hex"]
    verify_png(png_bytes, c["width"], c["height"], rgb)

for w, h in [(1, 1), (5, 7), (17, 13), (64, 33), (129, 65), (257, 129)]:
    rgb = rng.randbytes(3 * w * h)
    exp_len = 63 + h * (6 + 3 * w)
    src_arr, src_ptr = guarded_buf(rgb)
    dst_arr, dst_ptr = guarded_buf(bytes([0xee] * exp_len))
    got_len = f_png(src_ptr, w, h, dst_ptr)
    check_guards(src_arr, len(rgb), f"png rand src {w}x{h}")
    check_guards(dst_arr, exp_len, f"png rand dst {w}x{h}")
    assert got_len == exp_len
    verify_png(bytes(dst_arr[GUARD : GUARD + got_len]), w, h, rgb)

print("ALL_OK")
`;

  const res = withTempDecodedCatalog((tempRoot) =>
    spawnSync("python3", ["-c", pyScript, tempRoot], { encoding: "utf8", timeout: 30_000 }),
  );
  assert.equal(res.status, 0, `python oracle harness failed: ${res.stdout}${res.stderr}`);
  assert.match(res.stdout, /ALL_OK/);
});
