import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { buildCfg } from "../src/verify/cfg.ts";
import { crossCheck } from "../src/verify/cross-check.ts";
import { decodeLeaf } from "../src/verify/decode-x64.ts";
import { normalizeReg } from "../src/verify/isa-profile.ts";
import { parseHexInput } from "../src/verify/parse-hex.ts";
import { readCatalogContract, ROOT, runCli, withTempDecodedCatalog } from "./harness.ts";

type RoutineMeta = {
  id: string;
  dir: string;
  pure: boolean;
  expectedBytes: number;
  expectedFiles?: number;
};

const GROUP_B_ROUTINES: readonly RoutineMeta[] = [
  { id: "core/fnv1a_64", dir: "catalog/core/fnv1a_64@0.0.0/x86_64", pure: true, expectedBytes: 41, expectedFiles: 5 },
  { id: "core/hash64_fast", dir: "catalog/core/hash64_fast@0.0.0/x86_64", pure: true, expectedBytes: 125, expectedFiles: 5 },
  { id: "core/parse_u64_dec", dir: "catalog/core/parse_u64_dec@0.0.0/x86_64", pure: true, expectedBytes: 87, expectedFiles: 5 },
  { id: "core/parse_i64_dec", dir: "catalog/core/parse_i64_dec@0.0.0/x86_64", pure: true, expectedBytes: 127, expectedFiles: 5 },
  { id: "core/parse_u64_hex", dir: "catalog/core/parse_u64_hex@0.0.0/x86_64", pure: true, expectedBytes: 95, expectedFiles: 5 },
  { id: "core/fmt_u64_hex", dir: "catalog/core/fmt_u64_hex@0.0.0/x86_64", pure: false, expectedBytes: 71 },
  { id: "core/fmt_u64_dec", dir: "catalog/core/fmt_u64_dec@0.0.0/x86_64", pure: false, expectedBytes: 123 },
  { id: "core/fmt_i64_dec", dir: "catalog/core/fmt_i64_dec@0.0.0/x86_64", pure: false, expectedBytes: 143 },
  { id: "core/sort_u64", dir: "catalog/core/sort_u64@0.0.0/x86_64", pure: false, expectedBytes: 111 },
];

type CatalogValidateReport = {
  ok: boolean;
  code: string;
  message: string;
  id: string | null;
  version: string | null;
  codeBytes: number | null;
  checkedFiles: number;
  errors: { path: string; message: string }[];
};

type VerifyLeafReport = {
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

type ContractJson = {
  id: string;
  code_bytes: number;
  abi: {
    clobbers: string[];
    preserves: string[];
  };
};

function bundleAbs(rel: string): string {
  return join(ROOT, rel);
}

function readContract(relDir: string): ContractJson {
  return readCatalogContract<ContractJson>(bundleAbs(relDir));
}

function writeCallTable(table: Record<string, unknown>): string {
  const dir = mkdtempSync(join(tmpdir(), "zerolang-group-b-calls-"));
  const file = join(dir, "targets.json");
  writeFileSync(file, JSON.stringify(table, null, 2), "utf8");
  return file;
}

test("all 9 Group B catalog bundles pass `catalog validate --dir` and `--contract`", () => {
  for (const routine of GROUP_B_ROUTINES) {
    const dirPath = bundleAbs(routine.dir);
    const dirRes = runCli(["catalog", "validate", "--dir", dirPath, "--json"]);
    assert.equal(dirRes.status, 0, `${routine.id}: ${dirRes.stdout} ${dirRes.stderr}`);
    const dirReport = JSON.parse(dirRes.stdout) as CatalogValidateReport;
    assert.equal(dirReport.ok, true, routine.id);
    assert.equal(dirReport.code, "valid", routine.id);
    assert.equal(dirReport.id, routine.id);
    assert.equal(dirReport.version, "0.0.0");
    assert.equal(dirReport.codeBytes, routine.expectedBytes);
    assert.equal(dirReport.checkedFiles, routine.expectedFiles ?? 3);

    const contractRes = runCli([
      "catalog",
      "validate",
      "--contract",
      dirPath,
      "--json",
    ]);
    assert.equal(contractRes.status, 0, `${routine.id} contract: ${contractRes.stdout}`);
    const contractReport = JSON.parse(contractRes.stdout) as CatalogValidateReport;
    assert.equal(contractReport.ok, true, routine.id);
  }
});

test("all 9 Group B routines decode cleanly, pass objdump cross-check, have reducible CFGs, and respect clobbers/preserves", () => {
  for (const routine of GROUP_B_ROUTINES) {
    const dirPath = bundleAbs(routine.dir);
    const hexText = readFileSync(join(dirPath, "code.hex"), "utf8");
    const parsedHex = parseHexInput(hexText);
    if (parsedHex.ok === false) {
      assert.fail(`${routine.id}: x86_64/code.hex parse failed: ${parsedHex.error.message}`);
    }

    const decoded = decodeLeaf(parsedHex.bytes);
    if (decoded.ok === false) {
      assert.fail(`${routine.id}: decodeLeaf failed: ${decoded.message}`);
    }

    const indexOf = new Map<number, number>();
    for (let i = 0; i < decoded.insns.length; i++) {
      const insn = decoded.insns[i];
      if (insn === undefined) {
        assert.fail(`${routine.id}: missing decoded instruction at index ${String(i)}`);
      }
      assert.notEqual(insn.opClass, "call", `${routine.id}: catalog routine must have no external call`);
      indexOf.set(insn.offset, i);
    }

    const cfg = buildCfg(decoded.insns, indexOf, parsedHex.bytes.length);
    assert.equal(cfg.ok, true, `${routine.id}: buildCfg failed`);

    const cross = crossCheck(parsedHex.bytes, decoded.insns);
    assert.equal(cross.ok, true, `${routine.id}: objdump crossCheck failed`);

    const contract = readContract(routine.dir);
    for (const insn of decoded.insns) {
      for (const written of insn.writesRegs) {
        const reg = normalizeReg(written);
        assert.ok(
          contract.abi.clobbers.includes(reg),
          `${routine.id}: instruction at +${String(insn.offset)} writes ${reg}, which is not in abi.clobbers`,
        );
        assert.ok(
          !contract.abi.preserves.includes(reg),
          `${routine.id}: instruction at +${String(insn.offset)} writes preserved register ${reg}`,
        );
      }
    }
  }
});

test("all 5 pure Group B routines pass standalone `verify-leaf` with dual-decoder oracle", () => {
  for (const routine of GROUP_B_ROUTINES) {
    if (!routine.pure) continue;
    const hexPath = join(bundleAbs(routine.dir), "code.hex");
    const res = runCli(["verify-leaf", "--file", hexPath]);
    assert.equal(res.status, 0, `${routine.id}: ${res.stdout} ${res.stderr}`);
    const report = JSON.parse(res.stdout) as VerifyLeafReport;
    assert.equal(report.ok, true, routine.id);
    assert.equal(report.code, "verified", routine.id);
    assert.equal(report.oracle.used, true, routine.id);
    assert.equal(report.facts?.bytes, routine.expectedBytes, routine.id);
    assert.equal(report.facts?.stackBytes, 0, routine.id);
  }
});

test("direct calls to all 5 pure Group B routines verify against their real contract.json files", () => {
  // Hand-authored caller (VA 0x1000 -> call 0x1100) for hash routines:
  // 0000: mov edx, 0x12345678 (5B); 0005: call +0xf6 (5B -> 0x1100); 000a: ret (1B)
  const CALL_HASH = "ba 78 56 34 12 e8 f6 00 00 00 c3";

  for (const hashDir of ["catalog/core/fnv1a_64@0.0.0/x86_64", "catalog/core/hash64_fast@0.0.0/x86_64"]) {
    const contract = readContract(hashDir);
    const tablePath = writeCallTable({
      caller_range_id: "range_caller",
      caller_va: 0x1000,
      targets: [{ range_id: contract.id, entry_va: 0x1100, contract }],
    });
    const res = runCli(["verify-leaf", "--hex", CALL_HASH, "--calls", tablePath]);
    assert.equal(res.status, 0, `${contract.id}: ${res.stdout}`);
    const report = JSON.parse(res.stdout) as VerifyLeafReport;
    assert.equal(report.ok, true);
    assert.equal(report.facts?.calls, 1);
  }

  // Hand-authored caller (VA 0x1000 -> call 0x1100) for parse routines:
  // Calls parser, then verifies postcondition rcx <= rsi (max_param: "rsi") by guarding rcx < rsi
  // and reading byte [rdi + rcx] safely:
  // 0000: call +0xfb (5B -> 0x1100)
  // 0005: cmp rcx, rsi (3B: 48 39 f1)
  // 0008: jae +4 (2B: 73 04 -> 000e)
  // 000a: movzx eax, byte [rdi + rcx] (4B: 0f b6 04 0f)
  // 000e: ret (1B: c3)
  const CALL_PARSE_AND_READ = "e8 fb 00 00 00 48 39 f1 73 04 0f b6 04 0f c3";

  for (const parseDir of [
    "catalog/core/parse_u64_dec@0.0.0/x86_64",
    "catalog/core/parse_i64_dec@0.0.0/x86_64",
    "catalog/core/parse_u64_hex@0.0.0/x86_64",
  ]) {
    const contract = readContract(parseDir);
    const tablePath = writeCallTable({
      caller_range_id: "range_caller",
      caller_va: 0x1000,
      targets: [{ range_id: contract.id, entry_va: 0x1100, contract }],
    });
    const res = runCli(["verify-leaf", "--hex", CALL_PARSE_AND_READ, "--calls", tablePath]);
    assert.equal(res.status, 0, `${contract.id}: ${res.stdout}`);
    const report = JSON.parse(res.stdout) as VerifyLeafReport;
    assert.equal(report.ok, true);
    assert.equal(report.facts?.calls, 1);
  }

  // Negative check: calling a mem_write routine from pure zerolang-leaf-v1 is denied by capability gate.
  const fmtContract = readContract("catalog/core/fmt_u64_dec@0.0.0/x86_64");
  const deniedTable = writeCallTable({
    caller_range_id: "range_caller",
    caller_va: 0x1000,
    targets: [{ range_id: fmtContract.id, entry_va: 0x1100, contract: fmtContract }],
  });
  const denied = runCli(["verify-leaf", "--hex", "e8 fb 00 00 00 c3", "--calls", deniedTable]);
  assert.equal(denied.status, 1);
  assert.equal((JSON.parse(denied.stdout) as VerifyLeafReport).code, "capability-denied");
});

test("hostile caller cannot shift a full-width catalog return into a false in-bounds index", () => {
  // Caller (VA 0x1000 -> call 0x1100), 20 bytes. It shifts the 64-bit result right by
  // 32 and indexes the input with the remainder, so the leaf only verifies if the
  // verifier narrowed a full-width return to a small interval:
  // 0000: call +0xfb (5B -> 0x1100)
  // 0005: cmp rsi, 1 (4B: 48 83 fe 01)
  // 0009: jb +8 (2B: 72 08 -> 0013)
  // 000b: shr rax, 32 (4B: 48 c1 e8 20)
  // 000f: movzx eax, byte [rdi + rax] (4B: 0f b6 04 07)
  // 0013: ret (1B: c3)
  const SHIFT_AND_INDEX_PARSE = "e8 fb 00 00 00 48 83 fe 01 72 08 48 c1 e8 20 0f b6 04 07 c3";

  // Same shape for a seeded hash, with `mov edx, 0x12345678` (5B) before the call:
  // 0005: call +0xf6 (5B -> 0x1100); 000a: cmp rsi, 1; 000e: jb +8 (-> 0018);
  // 0010: shr rax, 32; 0014: movzx eax, byte [rdi + rax]; 0018: ret
  const SHIFT_AND_INDEX_HASH =
    "ba 78 56 34 12 e8 f6 00 00 00 48 83 fe 01 72 08 48 c1 e8 20 0f b6 04 07 c3";

  const hostile: readonly { dir: string; hex: string }[] = [
    { dir: "catalog/core/parse_u64_dec@0.0.0/x86_64", hex: SHIFT_AND_INDEX_PARSE },
    { dir: "catalog/core/parse_u64_hex@0.0.0/x86_64", hex: SHIFT_AND_INDEX_PARSE },
    { dir: "catalog/core/fnv1a_64@0.0.0/x86_64", hex: SHIFT_AND_INDEX_HASH },
    { dir: "catalog/core/hash64_fast@0.0.0/x86_64", hex: SHIFT_AND_INDEX_HASH },
  ];

  for (const entry of hostile) {
    const contract = readContract(entry.dir);
    const tablePath = writeCallTable({
      caller_range_id: "range_caller",
      caller_va: 0x1000,
      targets: [{ range_id: contract.id, entry_va: 0x1100, contract }],
    });
    const res = runCli(["verify-leaf", "--hex", entry.hex, "--calls", tablePath]);
    const report = JSON.parse(res.stdout) as VerifyLeafReport;
    assert.equal(res.status, 1, `${contract.id}: a full-width return must stay unknown`);
    assert.equal(report.ok, false, contract.id);
    assert.equal(report.code, "illegal-memory-access", contract.id);
  }
});

test("native x86-64 execution of all 9 routines: public vectors, edge cases, register preservation, and exhaustive/randomized hidden-style tests", (t) => {
  if (process.platform !== "linux" || process.arch !== "x64") {
    t.skip("native x86-64 Linux execution check requires linux/x64");
    return;
  }

  const pyScript = `
import ctypes, itertools, json, mmap, os, random, struct, sys

ROOT = sys.argv[1]
MASK = (1 << 64) - 1

# Hand-authored host-side test trampoline to snapshot all 16 GPRs and rsp balance across calls.
TRAMP_HEX = (
    "53 55 41 54 41 55 41 56 41 57 "
    "57 56 48 83 ec 08 "
    "48 89 67 38 "
    "48 8b 07 48 8b 5f 08 48 8b 4f 10 "
    "48 8b 57 18 48 8b 77 20 48 8b 6f 30 "
    "4c 8b 47 40 4c 8b 4f 48 4c 8b 57 50 "
    "4c 8b 5f 58 4c 8b 67 60 4c 8b 6f 68 "
    "4c 8b 77 70 4c 8b 7f 78 "
    "48 8b 7f 28 "
    "ff 54 24 08 "
    "48 87 7c 24 10 "
    "48 29 67 38 "
    "48 89 07 48 89 5f 08 48 89 4f 10 "
    "48 89 57 18 48 89 77 20 48 89 6f 30 "
    "4c 89 47 40 4c 89 4f 48 4c 89 57 50 "
    "4c 89 5f 58 4c 89 67 60 4c 89 6f 68 "
    "4c 89 77 70 4c 89 7f 78 "
    "48 8b 44 24 10 48 89 47 28 "
    "48 83 c4 18 "
    "41 5f 41 5e 41 5d 41 5c 5d 5b c3"
)

REG_NAMES = ["rax","rbx","rcx","rdx","rsi","rdi","rbp","rsp","r8","r9","r10","r11","r12","r13","r14","r15"]
CANARIES = [0x1122334455667700 + i for i in range(16)]

tramp_mem = mmap.mmap(-1, 4096, prot=mmap.PROT_READ | mmap.PROT_WRITE | mmap.PROT_EXEC)
tramp_mem.write(bytes.fromhex(TRAMP_HEX))
tramp_fn = ctypes.CFUNCTYPE(None, ctypes.POINTER(ctypes.c_uint64), ctypes.c_void_p)(
    ctypes.addressof(ctypes.c_char.from_buffer(tramp_mem))
)

loaded = {}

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
        else:
            value = _num(p)
            out[name] = value
            out[name + "_hex"] = _hex(p)
    for name, r in (c.get("returns") or {}).items():
        if isinstance(r, dict) and ("null" in r or "buffer" in r or "param" in r):
            if "param" in r:
                out["return_same_as_dst"] = True
            continue
        value = _num(r)
        out["expected_" + name] = value
        out["expected_" + name + "_hex"] = _hex(r)
    for b, h in (c.get("post") or {}).items():
        out["expected_" + b + "_hex"] = h
    return out

def _alias(o):
    if "buf_hex" in o and "input_hex" not in o:
        o["input_hex"] = o["buf_hex"]
    for key in ("val", "hash", "adler", "crc", "len", "index", "equal", "written"):
        if "expected_" + key in o:
            o.setdefault("expected_rax", o["expected_" + key])
    for key in ("status", "consumed"):
        if "expected_" + key in o:
            o.setdefault("expected_rdx" if key == "status" else "expected_rcx", o["expected_" + key])
    if "expected_rax" in o and "expected_rax_hex" not in o:
        o["expected_rax_hex"] = format(o["expected_rax"], "016x") if o["expected_rax"] >= 0 else None
    if "expected_val_hex" in o:
        o.setdefault("expected_rax_hex", o["expected_val_hex"])
    if "expected_hash_hex" in o:
        o.setdefault("expected_rax_hex", o["expected_hash_hex"])
    if "seed_hex" not in o and isinstance(o.get("seed"), int):
        o["seed_hex"] = format(o["seed"], "016x")
    if "arr_hex" in o and "input_u64_hex" not in o:
        raw = bytes.fromhex(o["arr_hex"])
        o["input_u64_hex"] = [raw[i:i+8][::-1].hex() for i in range(0, len(raw), 8)]
    if "expected_dst_hex" in o and "expected_out_hex" not in o:
        written = o.get("expected_written")
        o["expected_out_hex"] = o["expected_dst_hex"][: 2 * written] if isinstance(written, int) else o["expected_dst_hex"]
    if "expected_arr_hex" in o and "expected_u64_hex" not in o:
        raw = bytes.fromhex(o["expected_arr_hex"])
        o["expected_u64_hex"] = [raw[i:i+8][::-1].hex() for i in range(0, len(raw), 8)]
    return o

def load_routine(name):
    if name in loaded:
        return loaded[name]
    bdir = os.path.join(ROOT, "catalog", "core", f"{name}@0.0.0")
    with open(os.path.join(bdir, "x86_64", "code.bin"), "rb") as f:
        code = f.read()
    with open(os.path.join(bdir, "contract.json"), "r", encoding="utf-8") as f:
        contract = json.load(f)
    with open(os.path.join(bdir, "tests", "public.json"), "r", encoding="utf-8") as f:
        pub = json.load(f)
    m = mmap.mmap(-1, 4096, prot=mmap.PROT_READ | mmap.PROT_WRITE | mmap.PROT_EXEC)
    m.write(code)
    addr = ctypes.addressof(ctypes.c_char.from_buffer(m))
    loaded[name] = (m, addr, contract["abi"]["preserves"], [_alias(unpack(c)) for c in pub["cases"]])
    return loaded[name]

def call_routine(name, rdi=0, rsi=0, rdx=0):
    _, addr, preserves, _ = load_routine(name)
    regs = (ctypes.c_uint64 * 16)(*CANARIES)
    regs[5] = rdi & MASK
    regs[4] = rsi & MASK
    regs[3] = rdx & MASK
    before = list(regs)
    tramp_fn(regs, addr)
    after = list(regs)
    assert after[7] == 0, f"{name}: rsp imbalance {after[7]}"
    for reg in preserves:
        if reg == "rsp":
            continue
        idx = REG_NAMES.index(reg)
        assert after[idx] == before[idx], f"{name}: preserved reg {reg} clobbered"
    return {REG_NAMES[i]: after[i] for i in range(16)}

def ref_fnv1a(data, seed):
    h = seed & MASK
    for b in data:
        h = ((h ^ b) * 0x00000100000001b3) & MASK
    return h

def ref_hash64(data, seed):
    M = 0xc6a4a7935bd1e995
    h = ((len(data) * M) ^ (seed & MASK)) & MASK
    n = len(data)
    i = 0
    while i + 8 <= n:
        w = struct.unpack_from("<Q", data, i)[0]
        h = (h ^ w) & MASK
        h = (h * M) & MASK
        h = (h ^ (h >> 47)) & MASK
        h = (h * M) & MASK
        i += 8
    while i < n:
        h = ((h ^ data[i]) * M) & MASK
        i += 1
    h = ((h ^ (h >> 47)) * M) & MASK
    h = (h ^ (h >> 47)) & MASK
    return h

def ref_parse_u64_dec(data):
    if len(data) == 0:
        return (0, 1, 0)
    val = 0
    for i, b in enumerate(data):
        if b < 0x30 or b > 0x39:
            return (0, 2, i)
        d = b - 0x30
        if val > 1844674407370955161 or (val == 1844674407370955161 and d > 5):
            return (0, 3, i)
        val = val * 10 + d
    return (val, 0, len(data))

def ref_parse_i64_dec(data):
    if len(data) == 0:
        return (0, 1, 0)
    neg = False
    i = 0
    if data[0] == 0x2d:
        neg = True
        i = 1
    elif data[0] == 0x2b:
        i = 1
    if i >= len(data):
        return (0, 1, i)
    val = 0
    max_last = 8 if neg else 7
    while i < len(data):
        b = data[i]
        if b < 0x30 or b > 0x39:
            return (0, 2, i)
        d = b - 0x30
        if val > 922337203685477580 or (val == 922337203685477580 and d > max_last):
            return (0, 3, i)
        val = val * 10 + d
        i += 1
    if neg:
        val = (-val) & MASK
    return (val, 0, len(data))

def ref_parse_u64_hex(data):
    if len(data) == 0:
        return (0, 1, 0)
    val = 0
    for i, b in enumerate(data):
        if 0x30 <= b <= 0x39:
            d = b - 0x30
        elif 0x41 <= b <= 0x46:
            d = b - 0x41 + 10
        elif 0x61 <= b <= 0x66:
            d = b - 0x61 + 10
        else:
            return (0, 2, i)
        if val > 0x0fffffffffffffff:
            return (0, 3, i)
        val = (val << 4) | d
    return (val, 0, len(data))

counts = {}
rng = random.Random(20261213)

# 1. fnv1a_64
c = 0
for case in load_routine("fnv1a_64")[3]:
    data = bytes.fromhex(case["buf_hex"])
    seed = int(case["seed_hex"], 16)
    buf = ctypes.create_string_buffer(data, max(1, len(data)))
    r = call_routine("fnv1a_64", ctypes.addressof(buf), len(data), seed)
    assert r["rax"] == int(case["expected_rax_hex"], 16), f"fnv1a_64 public {case['name']}"
    c += 1
# Exhaustive all 256 1-byte inputs
for b in range(256):
    buf = ctypes.create_string_buffer(bytes([b]), 1)
    r = call_routine("fnv1a_64", ctypes.addressof(buf), 1, 0xcbf29ce484222325)
    assert r["rax"] == ref_fnv1a(bytes([b]), 0xcbf29ce484222325)
    c += 1
# Streaming split property + 500 randomized cases
for _ in range(500):
    n = rng.randint(0, 512)
    data = rng.randbytes(n)
    seed = rng.getrandbits(64)
    buf = ctypes.create_string_buffer(data, max(1, n))
    r = call_routine("fnv1a_64", ctypes.addressof(buf), n, seed)
    assert r["rax"] == ref_fnv1a(data, seed)
    c += 1
counts["core/fnv1a_64"] = c

# 2. hash64_fast
c = 0
for case in load_routine("hash64_fast")[3]:
    data = bytes.fromhex(case["buf_hex"])
    seed = int(case["seed_hex"], 16)
    buf = ctypes.create_string_buffer(data, max(1, len(data)))
    r = call_routine("hash64_fast", ctypes.addressof(buf), len(data), seed)
    assert r["rax"] == int(case["expected_rax_hex"], 16), f"hash64_fast public {case['name']}"
    c += 1
# Exhaustive lengths 0..64
for n in range(65):
    data = bytes((i * 53 + 7) & 0xff for i in range(n))
    buf = ctypes.create_string_buffer(data, max(1, n))
    r = call_routine("hash64_fast", ctypes.addressof(buf), n, 0x9e3779b97f4a7c15)
    assert r["rax"] == ref_hash64(data, 0x9e3779b97f4a7c15)
    c += 1
# 500 randomized cases
for _ in range(500):
    n = rng.randint(0, 512)
    data = rng.randbytes(n)
    seed = rng.getrandbits(64)
    buf = ctypes.create_string_buffer(data, max(1, n))
    r = call_routine("hash64_fast", ctypes.addressof(buf), n, seed)
    assert r["rax"] == ref_hash64(data, seed)
    c += 1
# Avalanche test (64 single-bit flips on 16-byte key) + 4096-key collision-free check
base_key = bytearray(b"zerolang-avalanche-test-key-0001")
base_buf = ctypes.create_string_buffer(bytes(base_key), len(base_key))
base_h = call_routine("hash64_fast", ctypes.addressof(base_buf), len(base_key), 0)["rax"]
flips = 0
for bit in range(64):
    k2 = bytearray(base_key)
    k2[bit // 8] ^= 1 << (bit % 8)
    b2 = ctypes.create_string_buffer(bytes(k2), len(k2))
    h2 = call_routine("hash64_fast", ctypes.addressof(b2), len(k2), 0)["rax"]
    flips += (base_h ^ h2).bit_count()
    c += 1
assert 24.0 <= (flips / 64.0) <= 40.0, f"poor avalanche: {flips / 64.0}"
seen = set()
for i in range(4096):
    k = struct.pack("<Q", i)
    bk = ctypes.create_string_buffer(k, 8)
    h = call_routine("hash64_fast", ctypes.addressof(bk), 8, 0x42)["rax"]
    seen.add(h)
    c += 1
assert len(seen) == 4096, "unexpected hash collision on sequential keys"
counts["core/hash64_fast"] = c

# 3. parse_u64_dec
c = 0
for case in load_routine("parse_u64_dec")[3]:
    data = bytes.fromhex(case["input_hex"])
    buf = ctypes.create_string_buffer(data, max(1, len(data)))
    r = call_routine("parse_u64_dec", ctypes.addressof(buf), len(data))
    assert (r["rax"], r["rdx"], r["rcx"]) == (int(case["expected_rax_hex"], 16), case["expected_rdx"], case["expected_rcx"]), case["name"]
    c += 1
# Exhaustive all 256 1-byte inputs
for b in range(256):
    data = bytes([b])
    buf = ctypes.create_string_buffer(data, 1)
    r = call_routine("parse_u64_dec", ctypes.addressof(buf), 1)
    assert (r["rax"], r["rdx"], r["rcx"]) == ref_parse_u64_dec(data)
    c += 1
# Exhaustive 00..99 + boundary neighborhood around UINT64_MAX
for x in range(100):
    data = f"{x:02d}".encode()
    buf = ctypes.create_string_buffer(data, 2)
    r = call_routine("parse_u64_dec", ctypes.addressof(buf), 2)
    assert (r["rax"], r["rdx"], r["rcx"]) == (x, 0, 2)
    c += 1
for delta in range(-25, 26):
    data = str(MASK + delta).encode()
    buf = ctypes.create_string_buffer(data, len(data))
    r = call_routine("parse_u64_dec", ctypes.addressof(buf), len(data))
    assert (r["rax"], r["rdx"], r["rcx"]) == ref_parse_u64_dec(data)
    c += 1
# 500 randomized valid, overflow, and bad-digit inputs
for _ in range(500):
    kind = rng.randint(0, 3)
    if kind == 0:
        data = ("0" * rng.randint(0, 6) + str(rng.getrandbits(64))).encode()
    elif kind == 1:
        data = str(MASK + rng.randint(1, 10**12)).encode()
    elif kind == 2:
        s = bytearray(str(rng.getrandbits(48)).encode())
        pos = rng.randint(0, len(s) - 1)
        s[pos] = rng.choice([0, 0x20, 0x2d, 0x2f, 0x3a, 0x41, 0x61, 0xff])
        data = bytes(s)
    else:
        data = rng.randbytes(rng.randint(0, 25))
    buf = ctypes.create_string_buffer(data, max(1, len(data)))
    r = call_routine("parse_u64_dec", ctypes.addressof(buf), len(data))
    assert (r["rax"], r["rdx"], r["rcx"]) == ref_parse_u64_dec(data)
    c += 1
counts["core/parse_u64_dec"] = c

# 4. parse_i64_dec
c = 0
for case in load_routine("parse_i64_dec")[3]:
    data = bytes.fromhex(case["input_hex"])
    buf = ctypes.create_string_buffer(data, max(1, len(data)))
    r = call_routine("parse_i64_dec", ctypes.addressof(buf), len(data))
    assert (r["rax"], r["rdx"], r["rcx"]) == (int(case["expected_rax_hex"], 16), case["expected_rdx"], case["expected_rcx"]), case["name"]
    c += 1
# Exhaustive all 256 1-byte inputs
for b in range(256):
    data = bytes([b])
    buf = ctypes.create_string_buffer(data, 1)
    r = call_routine("parse_i64_dec", ctypes.addressof(buf), 1)
    assert (r["rax"], r["rdx"], r["rcx"]) == ref_parse_i64_dec(data)
    c += 1
# Exhaustive -99..99 + boundaries around INT64_MIN and INT64_MAX
for x in range(-99, 100):
    for s in [str(x), (f"+{x}" if x >= 0 else str(x))]:
        data = s.encode()
        buf = ctypes.create_string_buffer(data, len(data))
        r = call_routine("parse_i64_dec", ctypes.addressof(buf), len(data))
        assert (r["rax"], r["rdx"], r["rcx"]) == ref_parse_i64_dec(data)
        c += 1
for base in [-(1 << 63), (1 << 63) - 1]:
    for delta in range(-25, 26):
        data = str(base + delta).encode()
        buf = ctypes.create_string_buffer(data, len(data))
        r = call_routine("parse_i64_dec", ctypes.addressof(buf), len(data))
        assert (r["rax"], r["rdx"], r["rcx"]) == ref_parse_i64_dec(data)
        c += 1
# 500 randomized signed inputs
for _ in range(500):
    kind = rng.randint(0, 3)
    if kind == 0:
        v = rng.randint(-(1 << 63), (1 << 63) - 1)
        sign = "-" if v < 0 else rng.choice(["", "+"])
        data = (sign + "0" * rng.randint(0, 5) + str(abs(v))).encode()
    elif kind == 1:
        v = rng.choice([-(1 << 63) - rng.randint(1, 10**12), (1 << 63) + rng.randint(0, 10**12)])
        data = str(v).encode()
    elif kind == 2:
        data = (rng.choice(["", "-", "+", "--", "+-"]) + str(rng.getrandbits(40)) + rng.choice(["a", " ", "/"])).encode()
    else:
        data = rng.randbytes(rng.randint(0, 24))
    buf = ctypes.create_string_buffer(data, max(1, len(data)))
    r = call_routine("parse_i64_dec", ctypes.addressof(buf), len(data))
    assert (r["rax"], r["rdx"], r["rcx"]) == ref_parse_i64_dec(data)
    c += 1
counts["core/parse_i64_dec"] = c

# 5. parse_u64_hex
c = 0
for case in load_routine("parse_u64_hex")[3]:
    data = bytes.fromhex(case["input_hex"])
    buf = ctypes.create_string_buffer(data, max(1, len(data)))
    r = call_routine("parse_u64_hex", ctypes.addressof(buf), len(data))
    assert (r["rax"], r["rdx"], r["rcx"]) == (int(case["expected_rax_hex"], 16), case["expected_rdx"], case["expected_rcx"]), case["name"]
    c += 1
# Exhaustive all 256 1-byte inputs
for b in range(256):
    data = bytes([b])
    buf = ctypes.create_string_buffer(data, 1)
    r = call_routine("parse_u64_hex", ctypes.addressof(buf), 1)
    assert (r["rax"], r["rdx"], r["rcx"]) == ref_parse_u64_hex(data)
    c += 1
# Exhaustive 00..ff in lower and upper
for x in range(256):
    for fmt in ("02x", "02X"):
        data = format(x, fmt).encode()
        buf = ctypes.create_string_buffer(data, 2)
        r = call_routine("parse_u64_hex", ctypes.addressof(buf), 2)
        assert (r["rax"], r["rdx"], r["rcx"]) == (x, 0, 2)
        c += 1
# 500 randomized hex inputs
for _ in range(500):
    kind = rng.randint(0, 3)
    if kind == 0:
        v = rng.getrandbits(64)
        s = "0" * rng.randint(0, 8) + format(v, rng.choice(["x", "X"]))
        data = "".join(ch.upper() if rng.getrandbits(1) else ch.lower() for ch in s).encode()
    elif kind == 1:
        data = format((1 << 64) + rng.getrandbits(64), "x").encode()
    elif kind == 2:
        data = (format(rng.getrandbits(32), "x") + rng.choice(["g", "G", "x", " ", "\\x10"])).encode()
    else:
        data = rng.randbytes(rng.randint(0, 20))
    buf = ctypes.create_string_buffer(data, max(1, len(data)))
    r = call_routine("parse_u64_hex", ctypes.addressof(buf), len(data))
    assert (r["rax"], r["rdx"], r["rcx"]) == ref_parse_u64_hex(data)
    c += 1
counts["core/parse_u64_hex"] = c

# 6. fmt_u64_hex
c = 0
for case in load_routine("fmt_u64_hex")[3]:
    v = int(case["val_hex"], 16)
    out = (ctypes.c_ubyte * 32)(*([0xaa] * 32))
    r = call_routine("fmt_u64_hex", ctypes.addressof(out) + 8, v)
    exp = bytes.fromhex(case["expected_out_hex"])
    assert r["rax"] == case["expected_rax"] and bytes(out[8:8+r["rax"]]) == exp
    assert bytes(out[:8]) == b"\\xaa" * 8 and bytes(out[8+r["rax"]:]) == b"\\xaa" * (24 - r["rax"])
    c += 1
# Exhaustive 0..1024 + powers of 2/16 +/- 1 + 1000 randomized round-trips
vals_hex = list(range(1025))
for k in range(64):
    for d in (-1, 0, 1):
        v = (1 << k) + d
        if 0 <= v <= MASK:
            vals_hex.append(v)
for _ in range(1000):
    vals_hex.append(rng.getrandbits(64))
for v in vals_hex:
    out = (ctypes.c_ubyte * 32)(*([0xa5] * 32))
    r = call_routine("fmt_u64_hex", ctypes.addressof(out) + 8, v)
    exp = format(v, "x").encode()
    assert r["rax"] == len(exp) and bytes(out[8:8+r["rax"]]) == exp
    assert bytes(out[:8]) == b"\\xa5" * 8 and bytes(out[8+r["rax"]:]) == b"\\xa5" * (24 - r["rax"])
    pr = call_routine("parse_u64_hex", ctypes.addressof(out) + 8, r["rax"])
    assert (pr["rax"], pr["rdx"], pr["rcx"]) == (v, 0, r["rax"])
    c += 1
counts["core/fmt_u64_hex"] = c

# 7. fmt_u64_dec
c = 0
for case in load_routine("fmt_u64_dec")[3]:
    v = int(case["val_hex"], 16)
    out = (ctypes.c_ubyte * 40)(*([0xaa] * 40))
    r = call_routine("fmt_u64_dec", ctypes.addressof(out) + 8, v)
    exp = bytes.fromhex(case["expected_out_hex"])
    assert r["rax"] == case["expected_rax"] and bytes(out[8:8+r["rax"]]) == exp
    assert bytes(out[:8]) == b"\\xaa" * 8 and bytes(out[8+r["rax"]:]) == b"\\xaa" * (32 - r["rax"])
    c += 1
vals_u = list(range(1001)) + [MASK - i for i in range(26)]
for k in range(20):
    for d in (-3, -2, -1, 0, 1, 2, 3):
        v = 10**k + d
        if 0 <= v <= MASK:
            vals_u.append(v)
for _ in range(1000):
    vals_u.append(rng.getrandbits(64))
for v in vals_u:
    out = (ctypes.c_ubyte * 40)(*([0x5a] * 40))
    r = call_routine("fmt_u64_dec", ctypes.addressof(out) + 8, v)
    exp = str(v).encode()
    assert r["rax"] == len(exp) and bytes(out[8:8+r["rax"]]) == exp
    assert bytes(out[:8]) == b"\\x5a" * 8 and bytes(out[8+r["rax"]:]) == b"\\x5a" * (32 - r["rax"])
    pr = call_routine("parse_u64_dec", ctypes.addressof(out) + 8, r["rax"])
    assert (pr["rax"], pr["rdx"], pr["rcx"]) == (v, 0, r["rax"])
    c += 1
counts["core/fmt_u64_dec"] = c

# 8. fmt_i64_dec
c = 0
for case in load_routine("fmt_i64_dec")[3]:
    v_u = int(case["val_hex"], 16)
    out = (ctypes.c_ubyte * 40)(*([0xaa] * 40))
    r = call_routine("fmt_i64_dec", ctypes.addressof(out) + 8, v_u)
    exp = bytes.fromhex(case["expected_out_hex"])
    assert r["rax"] == case["expected_rax"] and bytes(out[8:8+r["rax"]]) == exp
    assert bytes(out[:8]) == b"\\xaa" * 8 and bytes(out[8+r["rax"]:]) == b"\\xaa" * (32 - r["rax"])
    c += 1
vals_i = list(range(-500, 501)) + [-(1 << 63) + i for i in range(26)] + [(1 << 63) - 1 - i for i in range(26)]
for _ in range(1000):
    vals_i.append(rng.randint(-(1 << 63), (1 << 63) - 1))
for v in vals_i:
    out = (ctypes.c_ubyte * 40)(*([0x3c] * 40))
    r = call_routine("fmt_i64_dec", ctypes.addressof(out) + 8, v & MASK)
    exp = str(v).encode()
    assert r["rax"] == len(exp) and bytes(out[8:8+r["rax"]]) == exp
    assert bytes(out[:8]) == b"\\x3c" * 8 and bytes(out[8+r["rax"]:]) == b"\\x3c" * (32 - r["rax"])
    pr = call_routine("parse_i64_dec", ctypes.addressof(out) + 8, r["rax"])
    assert (pr["rax"], pr["rdx"], pr["rcx"]) == (v & MASK, 0, r["rax"])
    c += 1
counts["core/fmt_i64_dec"] = c

# 9. sort_u64
c = 0
def check_sort(arr):
    n = len(arr)
    buf = (ctypes.c_uint64 * (n + 2))(0xdeadbeefdeadbeef, *arr, 0xcafebabecafebabe)
    call_routine("sort_u64", ctypes.addressof(buf) + 8, n)
    assert buf[0] == 0xdeadbeefdeadbeef and buf[n + 1] == 0xcafebabecafebabe
    assert list(buf[1:n + 1]) == sorted(arr)

for case in load_routine("sort_u64")[3]:
    arr = [int(x, 16) for x in case["input_u64_hex"]]
    exp = [int(x, 16) for x in case["expected_u64_hex"]]
    n = len(arr)
    buf = (ctypes.c_uint64 * (n + 2))(0xdeadbeefdeadbeef, *arr, 0xcafebabecafebabe)
    call_routine("sort_u64", ctypes.addressof(buf) + 8, n)
    assert buf[0] == 0xdeadbeefdeadbeef and buf[n + 1] == 0xcafebabecafebabe
    assert list(buf[1:n + 1]) == exp, case["name"]
    c += 1
# Exhaustive all permutations of lengths 0..6 (874 permutations)
for n in range(7):
    for perm in itertools.permutations(range(n)):
        check_sort(list(perm))
        c += 1
# Adversarial patterns + 200 randomized arrays + large arrays (512, 2048)
for arr in [
    list(range(128)),
    list(range(127, -1, -1)),
    [42] * 128,
    [0, MASK] * 64,
    list(range(64)) + list(range(63, -1, -1)),
    [rng.getrandbits(64) for _ in range(512)],
    [rng.getrandbits(64) for _ in range(2048)],
]:
    check_sort(arr)
    c += 1
for _ in range(200):
    n = rng.randint(0, 160)
    mode = rng.randint(0, 2)
    if mode == 0:
        arr = [rng.getrandbits(64) for _ in range(n)]
    elif mode == 1:
        arr = [rng.choice([0, 1, (1 << 63) - 1, 1 << 63, MASK]) for _ in range(n)]
    else:
        arr = [rng.randint(0, 15) for _ in range(n)]
    check_sort(arr)
    c += 1
counts["core/sort_u64"] = c

print(json.dumps(counts))
`;

  const res = withTempDecodedCatalog((tempRoot) =>
    spawnSync("python3", ["-c", pyScript, tempRoot], {
      encoding: "utf8",
      timeout: 60_000,
    }),
  );
  assert.equal(res.status, 0, `native execution failed:\nstdout: ${res.stdout}\nstderr: ${res.stderr}`);
  const counts = JSON.parse(res.stdout.trim()) as Record<string, number>;
  for (const routine of GROUP_B_ROUTINES) {
    const executed = counts[routine.id] ?? 0;
    assert.ok(executed >= 700, `${routine.id}: expected >= 700 executed vectors, got ${String(executed)}`);
  }
});
