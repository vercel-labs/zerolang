import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { computeBundleDigest, sha256Buffer } from "../src/catalog/validate.ts";
import { runCli } from "./harness.ts";

type RoutineReport = {
  ok: boolean;
  code: string;
  message: string;
  origin: "catalog" | "catalog-fork";
  id: string;
  version: string;
  sha256: string;
  bytes: number;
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
  offset: number | null;
  violatedInvariant: string | null;
};

function writeJson(name: string, obj: Record<string, unknown>): string {
  const dir = mkdtempSync(join(tmpdir(), "zerolang-cv-"));
  const file = join(dir, name);
  writeFileSync(file, JSON.stringify(obj, null, 2), "utf8");
  return file;
}

function hexToBuf(hex: string): Buffer {
  const tokens = hex.trim().split(/\s+/);
  const out = Buffer.alloc(tokens.length);
  for (let i = 0; i < tokens.length; i++) {
    out[i] = parseInt(tokens[i] as string, 16);
  }
  return out;
}

// Hand-authored byte-native routines:
const Q16_MUL_HEX = "48 63 c7 48 63 ce 48 0f af c1 48 c1 f8 10 c3";
const Q16_MUL_FORK_HEX = "48 63 c7 48 63 ce 48 0f af c1 48 c1 f8 0f c3";
const ARENA_RESET_HEX = "31 c0 48 89 47 10 c3";
const ARENA_RESET_OOB_HEX = "31 c0 48 89 47 18 c3";
const NULLABLE_GUARDED_RESET_HEX = "31 c0 48 85 ff 74 04 48 89 47 10 c3";
const MEMCPY_HEX =
  "48 89 f8 31 c9 48 39 d1 73 11 44 0f b6 04 0e 44 88 04 0f 48 ff c1 48 39 d1 72 ef c3";
const SYS_WRITE_HEX = "b8 01 00 00 00 0f 05 c3";
const SYS_EXECVE_SPOOF_HEX = "b8 3b 00 00 00 0f 05 c3";
const SYS_MMAP_RW_HEX =
  "48 89 fe 31 ff ba 03 00 00 00 41 ba 22 00 00 00 49 c7 c0 ff ff ff ff 45 31 c9 b8 09 00 00 00 0f 05 c3";
const SYS_MMAP_RWX_HEX =
  "48 89 fe 31 ff ba 07 00 00 00 41 ba 22 00 00 00 49 c7 c0 ff ff ff ff 45 31 c9 b8 09 00 00 00 0f 05 c3";

function makeQ16MulContract(): Record<string, unknown> {
  const buf = hexToBuf(Q16_MUL_HEX);
  return {
    schema: "zerolang-contract-v1",
    id: "render/q16_mul",
    version: "1.0.0",
    target: "linux-x86_64",
    isa_profile: "zerolang-leaf-v1",
    verification_mode: "self_verified",
    code_sha256: sha256Buffer(buf),
    code_bytes: buf.length,
    rodata: null,
    allowed_entry_offsets: [0],
    abi: {
      params: [
        { reg: "rdi", name: "a", kind: "int", width: 32, signed: true, min: -2147483648, max: 2147483647 },
        { reg: "rsi", name: "b", kind: "int", width: 32, signed: true, min: -2147483648, max: 2147483647 },
      ],
      returns: [
        { reg: "rax", name: "prod", kind: "int", width: 32, signed: true, min: -2147483648, max: 2147483647 },
      ],
      clobbers: ["rax", "rcx", "flags"],
      preserves: ["rbx", "rbp", "rsp", "r12", "r13", "r14", "r15", "rdx", "rdi", "rsi", "r8", "r9", "r10", "r11"],
      stack_bytes: 0,
      stack_align: 8,
    },
    memory: { side_effect_class: "pure", disjoint_pairs: [], writes_only_declared_params: true },
    termination: { kind: "straight_line", max_iterations: null },
  };
}

function makeMemcpyContract(hex: string = MEMCPY_HEX): Record<string, unknown> {
  const buf = hexToBuf(hex);
  return {
    schema: "zerolang-contract-v1",
    id: "core/memcpy",
    version: "1.0.0",
    target: "linux-x86_64",
    isa_profile: "zerolang-catalog-v1",
    verification_mode: "self_verified",
    code_sha256: sha256Buffer(buf),
    code_bytes: buf.length,
    rodata: null,
    allowed_entry_offsets: [0],
    abi: {
      params: [
        {
          reg: "rdi",
          name: "dst",
          kind: "ptr",
          access: "write",
          regions: ["scratch", "arena"],
          span_bytes: { op: "param", reg: "rdx" },
          align: 1,
          nullable: false,
        },
        {
          reg: "rsi",
          name: "src",
          kind: "ptr",
          access: "read",
          regions: ["buf", "rodata", "scratch"],
          span_bytes: { op: "param", reg: "rdx" },
          align: 1,
          nullable: false,
        },
        { reg: "rdx", name: "len", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_copy_bytes" },
      ],
      returns: [{ reg: "rax", name: "dst_out", kind: "ptr_alias", same_as_param: "rdi" }],
      clobbers: ["rax", "rcx", "r8", "flags"],
      preserves: ["rbx", "rbp", "rsp", "r12", "r13", "r14", "r15", "rdi", "rsi", "rdx", "r9", "r10", "r11"],
      stack_bytes: 0,
      stack_align: 8,
    },
    memory: { side_effect_class: "mem_write", disjoint_pairs: [["rdi", "rsi"]], writes_only_declared_params: true },
    termination: { kind: "bounded_loop", max_iterations: { op: "param", reg: "rdx" } },
  };
}

function makeArenaResetContract(hex: string = ARENA_RESET_HEX, nullable: boolean = false): Record<string, unknown> {
  const buf = hexToBuf(hex);
  return {
    schema: "zerolang-contract-v1",
    id: "core/arena_reset",
    version: "1.0.0",
    target: "linux-x86_64",
    isa_profile: "zerolang-catalog-v1",
    verification_mode: "self_verified",
    code_sha256: sha256Buffer(buf),
    code_bytes: buf.length,
    rodata: null,
    allowed_entry_offsets: [0],
    abi: {
      params: [
        {
          reg: "rdi",
          name: "hdr",
          kind: "struct_ptr",
          struct_type: "ArenaHeader",
          access: "readwrite",
          regions: ["scratch"],
          span_bytes: { op: "const", value: 24 },
          align: 8,
          nullable,
        },
      ],
      returns: [{ reg: "rax", name: "status", kind: "int", width: 32, signed: false, min: 0, max: 0 }],
      clobbers: ["rax", "flags"],
      preserves: ["rbx", "rbp", "rsp", "r12", "r13", "r14", "r15", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11"],
      stack_bytes: 0,
      stack_align: 8,
    },
    memory: { side_effect_class: "stateful_arena", disjoint_pairs: [], writes_only_declared_params: true },
    termination: { kind: "straight_line", max_iterations: null },
  };
}

function makeSysWriteContract(hex: string = SYS_WRITE_HEX): Record<string, unknown> {
  const buf = hexToBuf(hex);
  return {
    schema: "zerolang-contract-v1",
    id: "core/sys_write",
    version: "1.0.0",
    target: "linux-x86_64",
    isa_profile: "zerolang-syscall-v1",
    verification_mode: "audited_syscall_primitive",
    code_sha256: sha256Buffer(buf),
    code_bytes: buf.length,
    rodata: null,
    allowed_entry_offsets: [0],
    abi: {
      params: [
        { reg: "rdi", name: "fd", kind: "int", width: 32, signed: false, min: 1, max: 2 },
        {
          reg: "rsi",
          name: "src",
          kind: "ptr",
          access: "read",
          regions: ["buf", "scratch"],
          span_bytes: { op: "param", reg: "rdx" },
          align: 1,
          nullable: false,
        },
        { reg: "rdx", name: "len", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_input_bytes" },
      ],
      returns: [{ reg: "rax", name: "written", kind: "int", width: 64, signed: true, min: -4095, max: "profile.max_input_bytes" }],
      clobbers: ["rax", "rcx", "r11", "flags"],
      preserves: ["rbx", "rbp", "rsp", "r12", "r13", "r14", "r15", "rdi", "rsi", "rdx", "r8", "r9", "r10"],
      stack_bytes: 0,
      stack_align: 8,
    },
    memory: { side_effect_class: "syscall:write", disjoint_pairs: [], writes_only_declared_params: true },
    termination: { kind: "os_blocking", max_iterations: null },
  };
}

function makeSysMmapContract(hex: string = SYS_MMAP_RW_HEX): Record<string, unknown> {
  const buf = hexToBuf(hex);
  return {
    schema: "zerolang-contract-v1",
    id: "core/sys_mmap_anon",
    version: "1.0.0",
    target: "linux-x86_64",
    isa_profile: "zerolang-render-v1",
    verification_mode: "audited_syscall_primitive",
    code_sha256: sha256Buffer(buf),
    code_bytes: buf.length,
    rodata: null,
    allowed_entry_offsets: [0],
    abi: {
      params: [{ reg: "rdi", name: "size", kind: "int", width: 64, signed: false, min: 4096, max: "profile.max_tracked" }],
      returns: [
        { reg: "rax", name: "ptr", kind: "ptr", region: "arena", span_bytes: { op: "param", reg: "rdi" }, nullable: true },
      ],
      clobbers: ["rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11", "flags"],
      preserves: ["rbx", "rbp", "rsp", "r12", "r13", "r14", "r15"],
      stack_bytes: 0,
      stack_align: 8,
    },
    memory: { side_effect_class: "syscall:mmap_rw", disjoint_pairs: [], writes_only_declared_params: true },
    termination: { kind: "straight_line", max_iterations: null },
  };
}

test("`catalog verify --dir` self-verifies a full render/q16_mul bundle end-to-end", () => {
  const dir = mkdtempSync(join(tmpdir(), "zerolang-verify-bundle-"));
  mkdirSync(join(dir, "tests"), { recursive: true });
  const code = hexToBuf(Q16_MUL_HEX);
  const contract = makeQ16MulContract();
  const files = new Map<string, Buffer>([
    ["intent.md", Buffer.from("# render/q16_mul\n", "utf8")],
    ["contract.json", Buffer.from(JSON.stringify(contract, null, 2) + "\n", "utf8")],
    ["convention.md", Buffer.from("rdi, rsi -> rax\n", "utf8")],
    ["x86_64.bin", code],
    ["tests/public.json", Buffer.from('{"cases":[]}\n', "utf8")],
    ["proof-card.md", Buffer.from("# Proof\n", "utf8")],
  ]);
  const filesMap: Record<string, string> = {};
  const entries: { path: string; sha256: string }[] = [];
  for (const [rel, buf] of files.entries()) {
    writeFileSync(join(dir, rel), buf);
    const digest = sha256Buffer(buf);
    filesMap[rel] = digest;
    entries.push({ path: rel, sha256: digest });
  }
  const manifest = {
    schema: "zerolang-manifest-v1",
    id: "render/q16_mul",
    version: "1.0.0",
    files: filesMap,
    bundle_digest: computeBundleDigest(entries),
  };
  writeFileSync(join(dir, "manifest.json"), JSON.stringify(manifest, null, 2) + "\n", "utf8");

  const res = runCli(["catalog", "verify", "--dir", dir, "--json"]);
  assert.equal(res.status, 0, res.stdout + res.stderr);
  const report = JSON.parse(res.stdout) as RoutineReport;
  assert.equal(report.ok, true);
  assert.equal(report.origin, "catalog");
  assert.equal(report.facts?.instructions, 5);
  assert.equal(report.oracle.used, true);
});

test("`catalog verify` self-verifies multi-buffer writable core/memcpy with ptr_alias return", () => {
  const cFile = writeJson("memcpy.json", makeMemcpyContract());
  const res = runCli(["catalog", "verify", "--contract", cFile, "--hex", MEMCPY_HEX, "--json"]);
  assert.equal(res.status, 0, res.stdout + res.stderr);
  const report = JSON.parse(res.stdout) as RoutineReport;
  assert.equal(report.ok, true);
  assert.equal(report.facts?.loops, 1);
  assert.equal(report.oracle.used, true);
});

test("`catalog verify` self-verifies core/arena_reset (fixed 24B struct_ptr) and rejects OOB write", () => {
  const okFile = writeJson("arena_reset.json", makeArenaResetContract(ARENA_RESET_HEX));
  const ok = runCli(["catalog", "verify", "--contract", okFile, "--hex", ARENA_RESET_HEX, "--json"]);
  assert.equal(ok.status, 0, ok.stdout);

  const badFile = writeJson("arena_oob.json", makeArenaResetContract(ARENA_RESET_OOB_HEX));
  const bad = runCli(["catalog", "verify", "--contract", badFile, "--hex", ARENA_RESET_OOB_HEX, "--json"]);
  assert.equal(bad.status, 1);
  assert.equal((JSON.parse(bad.stdout) as RoutineReport).code, "illegal-memory-access");
});

test("nullable pointer dereference requires a dominating test/jz guard", () => {
  // Unguarded write to nullable ptr -> null-pointer-deref
  const unguardedFile = writeJson("null_bad.json", makeArenaResetContract(ARENA_RESET_HEX, true));
  const bad = runCli(["catalog", "verify", "--contract", unguardedFile, "--hex", ARENA_RESET_HEX, "--json"]);
  assert.equal(bad.status, 1);
  assert.equal((JSON.parse(bad.stdout) as RoutineReport).code, "null-pointer-deref");

  // Guarded write after `test rdi, rdi; jz done` -> verified!
  const guardedFile = writeJson("null_ok.json", makeArenaResetContract(NULLABLE_GUARDED_RESET_HEX, true));
  const ok = runCli(["catalog", "verify", "--contract", guardedFile, "--hex", NULLABLE_GUARDED_RESET_HEX, "--json"]);
  assert.equal(ok.status, 0, ok.stdout);
});

test("caller calling a routine that returns a nullable ptr must guard before deref", () => {
  const allocContract = {
    schema: "zerolang-contract-v1",
    id: "core/arena_alloc_24",
    version: "1.0.0",
    target: "linux-x86_64",
    isa_profile: "zerolang-leaf-v1",
    verification_mode: "self_verified",
    code_sha256: "sha256:" + "d".repeat(64),
    code_bytes: 32,
    rodata: null,
    allowed_entry_offsets: [0],
    abi: {
      params: [],
      returns: [
        { reg: "rax", name: "slot", kind: "ptr", region: "arena", span_bytes: { op: "const", value: 24 }, nullable: true },
      ],
      clobbers: ["rax", "rcx", "flags"],
      preserves: ["rbx", "rbp", "rsp", "r12", "r13", "r14", "r15", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11"],
      stack_bytes: 0,
      stack_align: 8,
    },
    memory: { side_effect_class: "pure", disjoint_pairs: [], writes_only_declared_params: true },
    termination: { kind: "straight_line", max_iterations: null },
  };
  const tableFile = writeJson("alloc_targets.json", {
    caller_range_id: "range_main",
    caller_va: 0x1000,
    targets: [{ range_id: "cat_alloc", entry_va: 0x1100, contract: allocContract }],
  });

  // Unguarded: call 0x1100; mov [rax+16], rdx; ret
  const badHex = "e8 fb 00 00 00 48 89 50 10 c3";
  const bad = runCli(["verify-leaf", "--hex", badHex, "--calls", tableFile]);
  assert.equal(bad.status, 1);
  assert.equal((JSON.parse(bad.stdout) as { code: string }).code, "null-pointer-deref");

  // Guarded: call 0x1100; test rax, rax; jz +4; mov [rax+16], rdx; ret
  const okHex = "e8 fb 00 00 00 48 85 c0 74 04 48 89 50 10 c3";
  const ok = runCli(["verify-leaf", "--hex", okHex, "--calls", tableFile]);
  assert.equal(ok.status, 0, ok.stdout);
});

test("`catalog verify --fork` re-verifies edited copies and rejects preserved-reg breaches", () => {
  const cFile = writeJson("q16.json", makeQ16MulContract());

  // Without --fork, edited bytes fail digest match
  const noFork = runCli(["catalog", "verify", "--contract", cFile, "--hex", Q16_MUL_FORK_HEX, "--json"]);
  assert.equal(noFork.status, 1);
  assert.equal((JSON.parse(noFork.stdout) as RoutineReport).code, "catalog-digest-mismatch");

  // With --fork, edited bytes conforming to contract pass as catalog-fork
  const okFork = runCli(["catalog", "verify", "--contract", cFile, "--hex", Q16_MUL_FORK_HEX, "--fork", "--json"]);
  assert.equal(okFork.status, 0, okFork.stdout);
  const okReport = JSON.parse(okFork.stdout) as RoutineReport;
  assert.equal(okReport.origin, "catalog-fork");

  // Fork that clobbers r10 (which contract promises to preserve!) fails contract-violation:
  // xor r10d, r10d (45 31 d2); xor eax, eax (31 c0); ret (c3)
  const badFork = runCli(["catalog", "verify", "--contract", cFile, "--hex", "45 31 d2 31 c0 c3", "--fork", "--json"]);
  assert.equal(badFork.status, 1);
  assert.equal((JSON.parse(badFork.stdout) as RoutineReport).code, "contract-violation");
});

test("audited_syscall_primitive checks exact syscall nr, W^X mmap flags, and forbids forking", () => {
  const writeFile = writeJson("sys_write.json", makeSysWriteContract(SYS_WRITE_HEX));
  const okWrite = runCli(["catalog", "verify", "--contract", writeFile, "--hex", SYS_WRITE_HEX, "--json"]);
  assert.equal(okWrite.status, 0, okWrite.stdout);

  // Forking an audited syscall primitive is strictly refused
  const forkRefused = runCli(["catalog", "verify", "--contract", writeFile, "--hex", SYS_WRITE_HEX, "--fork", "--json"]);
  assert.equal(forkRefused.status, 1);
  assert.equal((JSON.parse(forkRefused.stdout) as RoutineReport).code, "immutable-syscall-range");

  // Spoofing execve (59) inside a syscall:write contract is refused
  const spoofFile = writeJson("sys_spoof.json", makeSysWriteContract(SYS_EXECVE_SPOOF_HEX));
  const badSpoof = runCli(["catalog", "verify", "--contract", spoofFile, "--hex", SYS_EXECVE_SPOOF_HEX, "--json"]);
  assert.equal(badSpoof.status, 1);
  assert.equal((JSON.parse(badSpoof.stdout) as RoutineReport).code, "contract-violation");

  // mmap_rw with PROT_READ|PROT_WRITE (3) passes; PROT_READ|PROT_WRITE|PROT_EXEC (7) is refused!
  const mmapOkFile = writeJson("mmap_ok.json", makeSysMmapContract(SYS_MMAP_RW_HEX));
  const okMmap = runCli(["catalog", "verify", "--contract", mmapOkFile, "--hex", SYS_MMAP_RW_HEX, "--json"]);
  assert.equal(okMmap.status, 0, okMmap.stdout);

  const mmapRwxFile = writeJson("mmap_rwx.json", makeSysMmapContract(SYS_MMAP_RWX_HEX));
  const badMmap = runCli(["catalog", "verify", "--contract", mmapRwxFile, "--hex", SYS_MMAP_RWX_HEX, "--json"]);
  assert.equal(badMmap.status, 1);
  assert.equal((JSON.parse(badMmap.stdout) as RoutineReport).code, "contract-violation");
});

test("rejects ptr_alias violation and external call inside a catalog routine", () => {
  // Returning rsi instead of rdi violates ptr_alias same_as_param: "rdi"
  const badAliasHex = "48 89 f0 c3";
  const cFile = writeJson("bad_alias.json", makeMemcpyContract(badAliasHex));
  const badAlias = runCli(["catalog", "verify", "--contract", cFile, "--hex", badAliasHex, "--json"]);
  assert.equal(badAlias.status, 1);
  assert.equal((JSON.parse(badAlias.stdout) as RoutineReport).code, "contract-violation");

  // External call inside a catalog routine is refused (must be self-contained PIC)
  const callHex = "e8 10 00 00 00 c3";
  const q16File = writeJson("q16_call.json", makeQ16MulContract());
  const badCall = runCli(["catalog", "verify", "--contract", q16File, "--hex", callHex, "--fork", "--json"]);
  assert.equal(badCall.status, 1);
  assert.equal((JSON.parse(badCall.stdout) as RoutineReport).code, "opcode-not-allowed");
});
