import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { parseJson } from "../src/catalog/json.ts";
import { resolveBundleFileOnDisk } from "../src/catalog/layout.ts";
import { validateContract, type RoutineContract } from "../src/catalog/schema.ts";
import { buildCfg } from "../src/verify/cfg.ts";
import { crossCheck } from "../src/verify/cross-check.ts";
import { decodeLeaf } from "../src/verify/decode-x64.ts";
import { parseHexInput } from "../src/verify/parse-hex.ts";
import { resolveCatalogRef, ROOT, runCli, withTempDecodedCatalog } from "./harness.ts";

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
  name: string;
  id: string;
  version: string;
  expectedBytes: number;
  expectedLoops: number;
  standaloneLeafVerifiable: boolean;
  pureCallable: boolean;
};

const GROUP_A_ROUTINES: readonly RoutineSpec[] = [
  { name: "memcpy", id: "core/memcpy", version: "0.0.0", expectedBytes: 54, expectedLoops: 2, standaloneLeafVerifiable: false, pureCallable: false },
  { name: "memmove", id: "core/memmove", version: "0.0.0", expectedBytes: 116, expectedLoops: 4, standaloneLeafVerifiable: false, pureCallable: false },
  { name: "memset", id: "core/memset", version: "0.0.0", expectedBytes: 63, expectedLoops: 2, standaloneLeafVerifiable: false, pureCallable: false },
  { name: "memcmp", id: "core/memcmp", version: "0.0.0", expectedBytes: 60, expectedLoops: 2, standaloneLeafVerifiable: false, pureCallable: true },
  { name: "memchr", id: "core/memchr", version: "0.0.0", expectedBytes: 28, expectedLoops: 1, standaloneLeafVerifiable: true, pureCallable: true },
  { name: "strlen", id: "core/strlen", version: "0.0.0", expectedBytes: 22, expectedLoops: 1, standaloneLeafVerifiable: true, pureCallable: true },
  { name: "find_byte", id: "core/find_byte", version: "0.0.0", expectedBytes: 21, expectedLoops: 1, standaloneLeafVerifiable: true, pureCallable: true },
  { name: "span_eq", id: "core/span_eq", version: "0.0.0", expectedBytes: 68, expectedLoops: 2, standaloneLeafVerifiable: false, pureCallable: true },
];

function bundleDir(spec: RoutineSpec): string {
  return resolveCatalogRef(`${spec.id}@${spec.version}`);
}

function loadContract(spec: RoutineSpec): RoutineContract {
  const raw = readFileSync(join(bundleDir(spec), "contract.json"), "utf8");
  const parsed = parseJson(raw);
  if (parsed.ok === false) {
    assert.fail(`invalid JSON in ${spec.id} contract.json: ${parsed.message}`);
  }
  const checked = validateContract(parsed.value);
  if (checked.ok === false) {
    assert.fail(`contract schema failed for ${spec.id}: ${checked.errors.map((e) => `${e.path}: ${e.message}`).join("; ")}`);
  }
  return checked.value;
}

function verifyCallerWithContract(
  callerHex: string,
  spec: RoutineSpec,
): { status: number; report: VerifyReport } {
  const contractObj = JSON.parse(readFileSync(join(bundleDir(spec), "contract.json"), "utf8")) as Record<string, unknown>;
  const dir = mkdtempSync(join(tmpdir(), "zerolang-group-a-calls-"));
  const tablePath = join(dir, "calls.json");
  const table = {
    caller_range_id: "range_caller",
    caller_va: 0x1000,
    targets: [
      {
        range_id: `cat_${spec.name}`,
        entry_va: 0x1100,
        contract: contractObj,
      },
    ],
  };
  writeFileSync(tablePath, JSON.stringify(table, null, 2), "utf8");
  const res = runCli(["verify-leaf", "--hex", callerHex, "--calls", tablePath]);
  return { status: res.status, report: JSON.parse(res.stdout) as VerifyReport };
}

test("Group A: all 8 bundles pass `catalog validate --dir` and `--contract`", () => {
  for (const spec of GROUP_A_ROUTINES) {
    const dir = bundleDir(spec);
    const dirRes = runCli(["catalog", "validate", "--dir", dir, "--json"]);
    assert.equal(dirRes.status, 0, `${spec.id} validate --dir failed: ${dirRes.stdout}${dirRes.stderr}`);
    const report = JSON.parse(dirRes.stdout) as CatalogReport;
    assert.equal(report.ok, true);
    assert.equal(report.code, "valid");
    assert.equal(report.id, spec.id);
    assert.equal(report.version, spec.version);
    assert.equal(report.codeBytes, spec.expectedBytes);
    const expectedFiles =
      6 + (resolveBundleFileOnDisk(dir, "spec.json") !== null ? 1 : 0) + (existsSync(join(dir, "proof", "x86_64", "proof.json")) ? 1 : 0);
    assert.equal(report.checkedFiles, expectedFiles);
    assert.deepEqual(report.errors, []);

    const contractRes = runCli(["catalog", "validate", "--contract", join(dir, "contract.json"), "--json"]);
    assert.equal(contractRes.status, 0, `${spec.id} validate --contract failed: ${contractRes.stdout}`);
    const cReport = JSON.parse(contractRes.stdout) as CatalogReport;
    assert.equal(cReport.ok, true);
    assert.equal(cReport.id, spec.id);
  }
});

test("Group A: all 8 routines match x86_64/code.hex, pass dual-decoder cross-check, CFG, and clobber audit", () => {
  for (const spec of GROUP_A_ROUTINES) {
    const dir = bundleDir(spec);
    const hexText = readFileSync(join(dir, "x86_64", "code.hex"), "utf8");
    const parsedHex = parseHexInput(hexText);
    if (parsedHex.ok === false) {
      assert.fail(`${spec.id} x86_64/code.hex parse failed: ${parsedHex.error.message}`);
    }

    assert.equal(parsedHex.bytes.length, spec.expectedBytes, `${spec.id} code_bytes mismatch`);

    const decoded = decodeLeaf(parsedHex.bytes);
    if (decoded.ok === false) {
      assert.fail(`${spec.id} decodeLeaf failed: ${decoded.message}`);
    }

    const indexOf = new Map<number, number>();
    for (let i = 0; i < decoded.insns.length; i++) {
      indexOf.set(decoded.insns[i]!.offset, i);
    }
    const cfg = buildCfg(decoded.insns, indexOf, parsedHex.bytes.length);
    assert.equal(cfg.ok, true, `${spec.id} buildCfg failed: ${cfg.ok ? "" : cfg.violation.message}`);
    if (cfg.ok) {
      assert.equal(cfg.cfg.loops.length, spec.expectedLoops, `${spec.id} loop count`);
    }

    const cross = crossCheck(parsedHex.bytes, decoded.insns);
    assert.equal(cross.ok, true, `${spec.id} dual-decoder crossCheck failed: ${cross.ok ? "" : cross.message}`);

    const contract = loadContract(spec);
    for (const insn of decoded.insns) {
      assert.notEqual(insn.opClass, "call", `${spec.id} must have no external calls`);
      for (const access of insn.memAccess) {
        assert.equal(access.ripRelative, false, `${spec.id} must have no RIP-relative addressing`);
      }
      for (const reg of insn.writesRegs) {
        assert.ok(
          contract.abi.clobbers.includes(reg),
          `${spec.id} writes ${reg} which is missing from contract.abi.clobbers`,
        );
        assert.equal(
          contract.abi.preserves.includes(reg),
          false,
          `${spec.id} writes ${reg} which is listed in contract.abi.preserves`,
        );
      }
    }
  }
});

test("Group A: single-buffer pure routines pass standalone `verify-leaf`", () => {
  for (const spec of GROUP_A_ROUTINES) {
    if (!spec.standaloneLeafVerifiable) continue;
    const hexPath = join(bundleDir(spec), "x86_64", "code.hex");
    const res = runCli(["verify-leaf", "--file", hexPath, "--json"]);
    assert.equal(res.status, 0, `${spec.id} verify-leaf failed: ${res.stdout}${res.stderr}`);
    const report = JSON.parse(res.stdout) as VerifyReport;
    assert.equal(report.ok, true);
    assert.equal(report.code, "verified");
    assert.equal(report.oracle.used, true);
    assert.equal(report.facts?.bytes, spec.expectedBytes);
    assert.equal(report.facts?.loops, spec.expectedLoops);
    assert.equal(report.facts?.stackBytes, 0);
  }
});

test("Group A: direct calls to pure routines verify against contracts, and invalid calls fail closed", () => {
  const byName = new Map<string, RoutineSpec>(GROUP_A_ROUTINES.map((s) => [s.name, s]));

  // Hand-authored callers at VA 0x1000 calling pinned target at VA 0x1100:
  const validCallers: { name: string; hex: string }[] = [
    // strlen: call 0x1100; cmp rax, rsi; jae +4; movzx eax, byte [rdi+rax]; ret
    { name: "strlen", hex: "e8 fb 00 00 00 48 39 f0 73 04 0f b6 04 07 c3" },
    // find_byte: mov edx, 0x0a; call 0x1100; cmp rax, rsi; jae +4; movzx eax, byte [rdi+rax]; ret
    { name: "find_byte", hex: "ba 0a 00 00 00 e8 f6 00 00 00 48 39 f0 73 04 0f b6 04 07 c3" },
    // memchr: mov edx, 0x0a; call 0x1100; ret
    { name: "memchr", hex: "ba 0a 00 00 00 e8 f6 00 00 00 c3" },
    // memcmp: cmp rsi, 8; jb +0x0e; lea rsi, [rdi+4]; mov edx, 4; call 0x1100; ret
    { name: "memcmp", hex: "48 83 fe 08 72 0e 48 8d 77 04 ba 04 00 00 00 e8 ec 00 00 00 c3" },
    // span_eq: cmp rsi, 8; jb +0x13; lea rdx, [rdi+4]; mov esi, 4; mov ecx, 4; call 0x1100; ret
    { name: "span_eq", hex: "48 83 fe 08 72 13 48 8d 57 04 be 04 00 00 00 b9 04 00 00 00 e8 e7 00 00 00 c3" },
  ];

  for (const item of validCallers) {
    const spec = byName.get(item.name)!;
    const { status, report } = verifyCallerWithContract(item.hex, spec);
    assert.equal(status, 0, `${spec.id} caller failed: ${report.code}: ${report.message}`);
    assert.equal(report.ok, true);
    assert.equal(report.facts?.calls, 1);
  }

  // Negative: mem_write routines must be refused with capability-denied under pure LEAF_PROFILE
  for (const name of ["memcpy", "memmove", "memset"]) {
    const spec = byName.get(name)!;
    const { status, report } = verifyCallerWithContract("31 d2 e8 f9 00 00 00 c3", spec);
    assert.equal(status, 1);
    assert.equal(report.code, "capability-denied");
  }

  // Negative: memcmp with unguarded length 16 -> contract-precondition-failed
  const badMemcmp = verifyCallerWithContract(
    "48 89 fe ba 10 00 00 00 e8 f3 00 00 00 c3",
    byName.get("memcmp")!,
  );
  assert.equal(badMemcmp.status, 1);
  assert.equal(badMemcmp.report.code, "contract-precondition-failed");

  // Negative: find_byte with out-of-range needle 300 > 255 -> contract-precondition-failed
  const badFind = verifyCallerWithContract(
    "ba 2c 01 00 00 e8 f6 00 00 00 c3",
    byName.get("find_byte")!,
  );
  assert.equal(badFind.status, 1);
  assert.equal(badFind.report.code, "contract-precondition-failed");
});

test("Group A: native x86-64 execution passes all public vectors and exhaustive/randomized hidden-style oracles", () => {
  if (process.platform !== "linux" || process.arch !== "x64") {
    return;
  }

  const pyScript = `
import ctypes, json, mmap, os, random, sys

root = sys.argv[1]
u64 = ctypes.c_uint64
i64 = ctypes.c_int64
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


def _num(v):
    if isinstance(v, dict) and "u64" in v:
        s = v["u64"]
        return int(s, 16) if s.lower().startswith("0x") else int(s)
    return v

def _hex(v):
    n = _num(v)
    return format(n, "016x") if isinstance(n, int) and n >= 0 else None

def unpack(c):
    if "buffers" not in c:
        return c
    out = {"name": c["name"]}
    bufs = c.get("buffers") or {}
    params = c.get("params") or {}
    for b, h in bufs.items():
        out[b + "_hex"] = h
    for name, p in params.items():
        if isinstance(p, dict) and "buffer" in p:
            out[name + "_hex"] = bufs[p["buffer"]]
            out[name + "_offset"] = p.get("offset", 0)
            out[name + "_len"] = p.get("len", 0)
            out[name + "_init_hex"] = bufs[p["buffer"]]
        else:
            value = _num(p)
            out[name] = value
            out[name + "_hex"] = _hex(p)
    for name, r in (c.get("returns") or {}).items():
        if isinstance(r, dict) and "null" in r:
            out["expected_" + name] = None
            out["expected_offset"] = None
        elif isinstance(r, dict) and "buffer" in r:
            base = (params.get("buf") or {}).get("offset", 0)
            out["expected_offset"] = r["offset"] - base
        elif isinstance(r, dict) and "param" in r:
            out["return_same_as_dst"] = True
        else:
            value = _num(r)
            out["expected_" + name] = value
            out["expected_" + name + "_hex"] = _hex(r)
    for b, h in (c.get("post") or {}).items():
        out["expected_" + b + "_hex"] = h
    return out

def _alias(o):
    for side in ("a", "b"):
        if side + "_ptr_offset" in o:
            o[side + "_offset"] = o[side + "_ptr_offset"]
        if side + "_ptr_len" in o:
            o.setdefault(side + "_len", o[side + "_ptr_len"])
    if "buf_hex" in o and "input_hex" not in o:
        o["input_hex"] = o["buf_hex"]
    if "buf_hex" in o and "shared_buf_hex" not in o:
        o["shared_buf_hex"] = o["buf_hex"]
    if "dst_init_hex" in o:
        o.setdefault("dst_hex", o["dst_init_hex"])
    if "expected_buf_hex" in o:
        o.setdefault("expected_dst_hex", o["expected_buf_hex"])
    if "expected_dst_hex" in o and "expected_buf_hex" not in o:
        o["expected_buf_hex"] = o["expected_dst_hex"]
    for key in ("diff", "len", "index", "equal", "written", "adler", "crc"):
        if "expected_" + key in o:
            o.setdefault("expected_rax", o["expected_" + key])
    if "expected_rax" in o and "expected_rax_hex" not in o:
        o["expected_rax_hex"] = format(o["expected_rax"], "016x") if o["expected_rax"] >= 0 else None
    if "expected_hash" in o:
        o.setdefault("expected_rax_hex", o["expected_hash_hex"])
    if "expected_val" in o:
        o.setdefault("expected_rax_hex", o["expected_val_hex"])
    if "expected_adler" in o:
        o.setdefault("expected", o["expected_adler"])
    if "expected_crc" in o:
        o.setdefault("expected", o["expected_crc"])
    if "seed_hex" not in o and isinstance(o.get("seed"), int):
        o["seed_hex"] = format(o["seed"], "016x")
    if "arr_hex" in o and "input_u64_hex" not in o:
        raw = bytes.fromhex(o["arr_hex"])
        words = [raw[i:i+8][::-1].hex() for i in range(0, len(raw), 8)]
        o["input_u64_hex"] = words
    return o

def load_public(rel_dir):
    path = os.path.join(root, "catalog", rel_dir, "tests", "public.json")
    with open(path, "r", encoding="utf-8") as f:
        return [_alias(unpack(c)) for c in json.load(f)["cases"]]

def guarded_buf(data: bytes):
    arr = (ctypes.c_uint8 * (len(data) + 2 * GUARD))()
    for i in range(GUARD):
        arr[i] = CANARY
        arr[GUARD + len(data) + i] = CANARY
    for i, b in enumerate(data):
        arr[GUARD + i] = b
    base = ctypes.addressof(arr) + GUARD
    return arr, base

def check_guards(arr, data_len: int, label: str):
    for i in range(GUARD):
        assert arr[i] == CANARY, f"{label}: underflow guard corrupted at -{GUARD - i}"
        assert arr[GUARD + data_len + i] == CANARY, f"{label}: overflow guard corrupted at +{i}"

def read_buf(arr, data_len: int) -> bytes:
    return bytes(arr[GUARD : GUARD + data_len])

f_memcpy = load_routine("core/memcpy@0.0.0", u64, [u64, u64, u64])
f_memmove = load_routine("core/memmove@0.0.0", u64, [u64, u64, u64])
f_memset = load_routine("core/memset@0.0.0", u64, [u64, u64, u64])
f_memcmp = load_routine("core/memcmp@0.0.0", i64, [u64, u64, u64])
f_memchr = load_routine("core/memchr@0.0.0", u64, [u64, u64, u64])
f_strlen = load_routine("core/strlen@0.0.0", u64, [u64, u64])
f_find = load_routine("core/find_byte@0.0.0", u64, [u64, u64, u64])
f_span_eq = load_routine("core/span_eq@0.0.0", u64, [u64, u64, u64, u64])

counts = {}

# 1. memcpy: public + exhaustive + randomized
pub_cnt = 0
for c in load_public("core/memcpy@0.0.0"):
    dst_init = bytes.fromhex(c["dst_init_hex"])
    src_data = bytes.fromhex(c["src_hex"])
    dst_arr, dst_base = guarded_buf(dst_init)
    src_arr, src_base = guarded_buf(src_data)
    ret = f_memcpy(dst_base + c["dst_offset"], src_base + c["src_offset"], c["len"])
    assert ret == dst_base + c["dst_offset"], f"memcpy {c['name']}: bad return"
    check_guards(dst_arr, len(dst_init), f"memcpy {c['name']}")
    check_guards(src_arr, len(src_data), f"memcpy src {c['name']}")
    assert read_buf(dst_arr, len(dst_init)).hex() == c["expected_dst_hex"], f"memcpy {c['name']}"
    assert read_buf(src_arr, len(src_data)) == src_data, f"memcpy mutated src {c['name']}"
    pub_cnt += 1

hid_cnt = 0
rng = random.Random(0xA001)
for n in range(0, 34):
    for d_off in (0, 1, 3, 7):
        for s_off in (0, 1, 5, 7):
            src_data = bytes((i * 31 + n + s_off) & 0xFF for i in range(s_off + n + 4))
            dst_init = bytes([0xCC] * (d_off + n + 4))
            dst_arr, dst_base = guarded_buf(dst_init)
            src_arr, src_base = guarded_buf(src_data)
            ret = f_memcpy(dst_base + d_off, src_base + s_off, n)
            assert ret == dst_base + d_off
            check_guards(dst_arr, len(dst_init), f"memcpy exh n={n}")
            exp = bytearray(dst_init)
            exp[d_off : d_off + n] = src_data[s_off : s_off + n]
            assert read_buf(dst_arr, len(dst_init)) == bytes(exp)
            hid_cnt += 1
for trial in range(300):
    n = 4096 if trial == 0 else rng.randint(0, 4096)
    d_off = rng.randint(0, 15)
    s_off = rng.randint(0, 15)
    src_data = rng.randbytes(s_off + n + 8)
    dst_init = rng.randbytes(d_off + n + 8)
    dst_arr, dst_base = guarded_buf(dst_init)
    src_arr, src_base = guarded_buf(src_data)
    ret = f_memcpy(dst_base + d_off, src_base + s_off, n)
    assert ret == dst_base + d_off
    check_guards(dst_arr, len(dst_init), f"memcpy rand {trial}")
    exp = bytearray(dst_init)
    exp[d_off : d_off + n] = src_data[s_off : s_off + n]
    assert read_buf(dst_arr, len(dst_init)) == bytes(exp)
    hid_cnt += 1
counts["memcpy"] = {"public": pub_cnt, "hidden": hid_cnt}

# 2. memmove: public + exhaustive overlap matrix + randomized
pub_cnt = 0
for c in load_public("core/memmove@0.0.0"):
    init = bytes.fromhex(c["shared_buf_hex"])
    arr, base = guarded_buf(init)
    ret = f_memmove(base + c["dst_offset"], base + c["src_offset"], c["len"])
    assert ret == base + c["dst_offset"], f"memmove {c['name']}: bad return"
    check_guards(arr, len(init), f"memmove {c['name']}")
    assert read_buf(arr, len(init)).hex() == c["expected_buf_hex"], f"memmove {c['name']}"
    pub_cnt += 1

hid_cnt = 0
rng = random.Random(0xA002)
for n in range(0, 26):
    for delta in range(-26, 27):
        s_off = 28
        d_off = s_off + delta
        total = 84
        init = bytes((i * 19 + n + 7) & 0xFF for i in range(total))
        arr, base = guarded_buf(init)
        ret = f_memmove(base + d_off, base + s_off, n)
        assert ret == base + d_off
        check_guards(arr, total, f"memmove exh n={n} delta={delta}")
        exp = bytearray(init)
        exp[d_off : d_off + n] = init[s_off : s_off + n]
        assert read_buf(arr, total) == bytes(exp), f"memmove mismatch n={n} delta={delta}"
        hid_cnt += 1
for trial in range(300):
    n = 4096 if trial == 0 else rng.randint(0, 4096)
    max_shift = rng.randint(0, 64)
    total = n + max_shift + 32
    s_off = rng.randint(0, total - n)
    d_off = rng.randint(0, total - n)
    init = rng.randbytes(total)
    arr, base = guarded_buf(init)
    ret = f_memmove(base + d_off, base + s_off, n)
    assert ret == base + d_off
    check_guards(arr, total, f"memmove rand {trial}")
    exp = bytearray(init)
    exp[d_off : d_off + n] = init[s_off : s_off + n]
    assert read_buf(arr, total) == bytes(exp)
    hid_cnt += 1
counts["memmove"] = {"public": pub_cnt, "hidden": hid_cnt}

# 3. memset: public + exhaustive all 256 byte values + randomized
pub_cnt = 0
for c in load_public("core/memset@0.0.0"):
    init = bytes.fromhex(c["dst_init_hex"])
    arr, base = guarded_buf(init)
    ret = f_memset(base + c["dst_offset"], c["byte"], c["len"])
    assert ret == base + c["dst_offset"], f"memset {c['name']}: bad return"
    check_guards(arr, len(init), f"memset {c['name']}")
    assert read_buf(arr, len(init)).hex() == c["expected_dst_hex"], f"memset {c['name']}"
    pub_cnt += 1

hid_cnt = 0
rng = random.Random(0xA003)
for bv in range(256):
    for n in (0, 1, 7, 8, 9, 15, 16, 17):
        off = bv & 7
        init = bytes([0x5A ^ (bv & 1)] * (off + n + 4))
        arr, base = guarded_buf(init)
        # Also verify upper bits of rsi are ignored
        ret = f_memset(base + off, 0xCAFEBABE00 | bv, n)
        assert ret == base + off
        check_guards(arr, len(init), f"memset exh bv={bv} n={n}")
        exp = bytearray(init)
        exp[off : off + n] = bytes([bv] * n)
        assert read_buf(arr, len(init)) == bytes(exp)
        hid_cnt += 1
for trial in range(300):
    n = 4096 if trial == 0 else rng.randint(0, 4096)
    off = rng.randint(0, 15)
    bv = rng.randint(0, 255)
    init = rng.randbytes(off + n + 8)
    arr, base = guarded_buf(init)
    ret = f_memset(base + off, bv, n)
    assert ret == base + off
    check_guards(arr, len(init), f"memset rand {trial}")
    exp = bytearray(init)
    exp[off : off + n] = bytes([bv] * n)
    assert read_buf(arr, len(init)) == bytes(exp)
    hid_cnt += 1
counts["memset"] = {"public": pub_cnt, "hidden": hid_cnt}

# 4. memcmp: public + exhaustive mismatch positions + randomized
def ref_memcmp(a: bytes, b: bytes) -> int:
    for x, y in zip(a, b):
        if x != y:
            return x - y
    return 0

pub_cnt = 0
for c in load_public("core/memcmp@0.0.0"):
    a_data = bytes.fromhex(c["a_hex"])
    b_data = bytes.fromhex(c["b_hex"])
    a_arr, a_base = guarded_buf(a_data)
    b_arr, b_base = guarded_buf(b_data)
    ret = f_memcmp(a_base + c["a_offset"], b_base + c["b_offset"], c["len"])
    assert ret == c["expected_rax"], f"memcmp {c['name']}: got {ret}, expected {c['expected_rax']}"
    pub_cnt += 1

hid_cnt = 0
rng = random.Random(0xA004)
for n in range(0, 34):
    base_bytes = bytes((i * 41 + 5) & 0xFF for i in range(n))
    a_arr, a_base = guarded_buf(base_bytes)
    b_arr, b_base = guarded_buf(base_bytes)
    assert f_memcmp(a_base, b_base, n) == 0
    assert f_memcmp(a_base, a_base, n) == 0
    hid_cnt += 2
    for pos in range(n):
        for va, vb in ((0x00, 0xFF), (0xFF, 0x00), (0x7F, 0x80), (0x80, 0x7F)):
            ma = bytearray(base_bytes); ma[pos] = va
            mb = bytearray(base_bytes); mb[pos] = vb
            aa, ab = guarded_buf(bytes(ma))
            ba, bb = guarded_buf(bytes(mb))
            assert f_memcmp(ab, bb, n) == va - vb, f"memcmp exh n={n} pos={pos}"
            hid_cnt += 1
for trial in range(400):
    n = 4096 if trial == 0 else rng.randint(0, 4096)
    a_off = rng.randint(0, 15)
    b_off = rng.randint(0, 15)
    common = rng.randbytes(n)
    ma = bytearray(common)
    mb = bytearray(common)
    if n > 0 and trial % 3 != 0:
        pos = rng.randint(0, n - 1)
        mb[pos] = (mb[pos] + rng.randint(1, 255)) & 0xFF
    a_full = rng.randbytes(a_off) + bytes(ma) + rng.randbytes(4)
    b_full = rng.randbytes(b_off) + bytes(mb) + rng.randbytes(4)
    aa, ab = guarded_buf(a_full)
    ba, bb = guarded_buf(b_full)
    got = f_memcmp(ab + a_off, bb + b_off, n)
    exp = ref_memcmp(bytes(ma), bytes(mb))
    assert got == exp, f"memcmp rand {trial}: got {got} != {exp}"
    hid_cnt += 1
counts["memcmp"] = {"public": pub_cnt, "hidden": hid_cnt}

# 5. memchr: public + exhaustive + randomized
pub_cnt = 0
for c in load_public("core/memchr@0.0.0"):
    data = bytes.fromhex(c["buf_hex"])
    arr, base = guarded_buf(data)
    start = base + c["buf_offset"]
    ret = f_memchr(start, c["len"], c["byte"])
    exp = 0 if c["expected_offset"] is None else start + c["expected_offset"]
    assert ret == exp, f"memchr {c['name']}: got {ret}, expected {exp}"
    pub_cnt += 1

hid_cnt = 0
rng = random.Random(0xA005)
for n in range(0, 34):
    # Sentinel byte 0xEE placed immediately after slice must never match
    base_data = bytes([0x11] * n + [0xEE])
    arr, base = guarded_buf(base_data)
    assert f_memchr(base, n, 0xEE) == 0
    hid_cnt += 1
    for pos in range(n):
        buf = bytearray(base_data)
        buf[pos] = 0xEE
        if pos + 2 < n:
            buf[pos + 2] = 0xEE
        a2, b2 = guarded_buf(bytes(buf))
        assert f_memchr(b2, n, 0xEE) == b2 + pos
        hid_cnt += 1
for bv in range(256):
    buf = bytes([(bv + 1) & 0xFF] * 5 + [bv] + [(bv + 2) & 0xFF] * 3)
    arr, base = guarded_buf(buf)
    assert f_memchr(base, len(buf), bv) == base + 5
    hid_cnt += 1
for trial in range(400):
    n = 4096 if trial == 0 else rng.randint(0, 4096)
    off = rng.randint(0, 15)
    needle = rng.randint(0, 255)
    data = rng.randbytes(off + n + 4)
    arr, base = guarded_buf(data)
    start = base + off
    got = f_memchr(start, n, needle)
    idx = data[off : off + n].find(needle)
    exp = 0 if idx < 0 else start + idx
    assert got == exp, f"memchr rand {trial}"
    hid_cnt += 1
counts["memchr"] = {"public": pub_cnt, "hidden": hid_cnt}

# 6. strlen: public + exhaustive + randomized
pub_cnt = 0
for c in load_public("core/strlen@0.0.0"):
    data = bytes.fromhex(c["buf_hex"])
    arr, base = guarded_buf(data)
    ret = f_strlen(base + c["buf_offset"], c["max_len"])
    assert ret == c["expected_rax"], f"strlen {c['name']}: got {ret}, expected {c['expected_rax']}"
    pub_cnt += 1

hid_cnt = 0
rng = random.Random(0xA006)
for max_len in range(0, 36):
    # No NUL inside max_len, but NUL immediately at index max_len
    no_nul = bytes([0x41 + (i % 26) for i in range(max_len)] + [0x00])
    arr, base = guarded_buf(no_nul)
    assert f_strlen(base, max_len) == max_len
    hid_cnt += 1
    for nul_pos in range(max_len):
        buf = bytearray(no_nul)
        buf[nul_pos] = 0x00
        a2, b2 = guarded_buf(bytes(buf))
        assert f_strlen(b2, max_len) == nul_pos
        hid_cnt += 1
# All non-NUL bytes 0x01..0xff counted, stops at 0x00
all_non_nul = bytes(range(1, 256)) + b"\\x00\\x41"
arr, base = guarded_buf(all_non_nul)
assert f_strlen(base, len(all_non_nul)) == 255
hid_cnt += 1
for trial in range(400):
    max_len = 4096 if trial == 0 else rng.randint(0, 4096)
    off = rng.randint(0, 15)
    body = bytearray(rng.randint(1, 255) for _ in range(max_len))
    if max_len > 0 and trial % 3 != 0:
        pos = rng.randint(0, max_len - 1)
        body[pos] = 0
    full = rng.randbytes(off) + bytes(body) + b"\\x00"
    arr, base = guarded_buf(full)
    got = f_strlen(base + off, max_len)
    idx = body.find(0)
    exp = max_len if idx < 0 else idx
    assert got == exp, f"strlen rand {trial}"
    hid_cnt += 1
counts["strlen"] = {"public": pub_cnt, "hidden": hid_cnt}

# 7. find_byte: public + exhaustive + randomized
pub_cnt = 0
for c in load_public("core/find_byte@0.0.0"):
    data = bytes.fromhex(c["buf_hex"])
    arr, base = guarded_buf(data)
    ret = f_find(base + c["buf_offset"], c["len"], c["needle"])
    assert ret == c["expected_rax"], f"find_byte {c['name']}: got {ret}, expected {c['expected_rax']}"
    pub_cnt += 1

hid_cnt = 0
rng = random.Random(0xA007)
for n in range(0, 34):
    base_data = bytes([0x22] * n + [0xDD])
    arr, base = guarded_buf(base_data)
    assert f_find(base, n, 0xDD) == n
    hid_cnt += 1
    for pos in range(n):
        buf = bytearray(base_data)
        buf[pos] = 0xDD
        if pos + 3 < n:
            buf[pos + 3] = 0xDD
        a2, b2 = guarded_buf(bytes(buf))
        assert f_find(b2, n, 0xDD) == pos
        hid_cnt += 1
for bv in range(256):
    buf = bytes([(bv + 7) & 0xFF] * 4 + [bv] + [(bv + 9) & 0xFF] * 2)
    arr, base = guarded_buf(buf)
    assert f_find(base, len(buf), bv) == 4
    hid_cnt += 1
for trial in range(400):
    n = 4096 if trial == 0 else rng.randint(0, 4096)
    off = rng.randint(0, 15)
    needle = rng.randint(0, 255)
    data = rng.randbytes(off + n + 4)
    arr, base = guarded_buf(data)
    got = f_find(base + off, n, needle)
    idx = data[off : off + n].find(needle)
    exp = n if idx < 0 else idx
    assert got == exp, f"find_byte rand {trial}"
    hid_cnt += 1
counts["find_byte"] = {"public": pub_cnt, "hidden": hid_cnt}

# 8. span_eq: public + exhaustive single-bit flips + randomized
pub_cnt = 0
for c in load_public("core/span_eq@0.0.0"):
    a_data = bytes.fromhex(c["a_hex"])
    b_data = bytes.fromhex(c["b_hex"])
    aa, ab = guarded_buf(a_data)
    ba, bb = guarded_buf(b_data)
    ret = f_span_eq(ab + c["a_offset"], c["a_len"], bb + c["b_offset"], c["b_len"])
    assert ret == c["expected_rax"], f"span_eq {c['name']}: got {ret}, expected {c['expected_rax']}"
    pub_cnt += 1

hid_cnt = 0
rng = random.Random(0xA008)
for n in range(0, 34):
    buf = bytes((i * 23 + 11) & 0xFF for i in range(n + 2))
    aa, ab = guarded_buf(buf)
    ba, bb = guarded_buf(buf)
    assert f_span_eq(ab, n, bb, n) == 1
    assert f_span_eq(ab, n, ab, n) == 1
    assert f_span_eq(ab, n, bb, n + 1) == 0
    assert f_span_eq(ab, n + 1, bb, n) == 0
    hid_cnt += 4
    for pos in range(n):
        mut = bytearray(buf)
        mut[pos] ^= 1 << (pos & 7)
        ma, mb = guarded_buf(bytes(mut))
        assert f_span_eq(ab, n, mb, n) == 0, f"span_eq exh n={n} pos={pos}"
        hid_cnt += 1
for trial in range(400):
    a_len = 4096 if trial == 0 else rng.randint(0, 4096)
    b_len = a_len if trial % 4 != 0 else rng.randint(0, 4096)
    a_off = rng.randint(0, 15)
    b_off = rng.randint(0, 15)
    a_slice = bytearray(rng.randbytes(a_len))
    if b_len == a_len:
        b_slice = bytearray(a_slice)
        if a_len > 0 and trial % 2 == 1:
            pos = rng.randint(0, a_len - 1)
            b_slice[pos] ^= rng.randint(1, 255)
    else:
        b_slice = bytearray(rng.randbytes(b_len))
    a_full = rng.randbytes(a_off) + bytes(a_slice) + rng.randbytes(4)
    b_full = rng.randbytes(b_off) + bytes(b_slice) + rng.randbytes(4)
    aa, ab = guarded_buf(a_full)
    ba, bb = guarded_buf(b_full)
    got = f_span_eq(ab + a_off, a_len, bb + b_off, b_len)
    exp = 1 if bytes(a_slice) == bytes(b_slice) else 0
    assert got == exp, f"span_eq rand {trial}"
    hid_cnt += 1
counts["span_eq"] = {"public": pub_cnt, "hidden": hid_cnt}

print(json.dumps(counts))
`;

  const run = withTempDecodedCatalog((tempRoot) =>
    spawnSync("python3", ["-c", pyScript, tempRoot], {
      encoding: "utf8",
      timeout: 60_000,
    }),
  );
  assert.equal(run.status, 0, `native oracle runner failed:\nstdout: ${run.stdout}\nstderr: ${run.stderr}`);
  const summary = JSON.parse(run.stdout.trim()) as Record<string, { public: number; hidden: number }>;
  for (const spec of GROUP_A_ROUTINES) {
    const entry = summary[spec.name];
    assert.ok(entry !== undefined, `missing summary for ${spec.name}`);
    assert.ok(entry.public >= 10, `${spec.name} should have at least 10 public cases`);
    assert.ok(entry.hidden >= 500, `${spec.name} should have at least 500 hidden oracle cases`);
  }
});
