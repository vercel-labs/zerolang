import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, readdirSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { computeBundleDigest, sha256Buffer } from "../src/catalog/validate.ts";
import { ROOT, runCli } from "./harness.ts";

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
const SYS_READ_HEX = "b8 00 00 00 00 0f 05 c3";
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

function makeSysReadContract(hex: string = SYS_READ_HEX, bufferAccess: "read" | "readwrite" = "readwrite"): Record<string, unknown> {
  const buf = hexToBuf(hex);
  return {
    schema: "zerolang-contract-v1",
    id: "core/sys_read",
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
        { reg: "rdi", name: "fd", kind: "int", width: 32, signed: false, min: 0, max: 2 },
        {
          reg: "rsi",
          name: "dst",
          kind: "ptr",
          access: bufferAccess,
          regions: ["scratch"],
          span_bytes: { op: "param", reg: "rdx" },
          align: 1,
          nullable: false,
        },
        { reg: "rdx", name: "len", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_input_bytes" },
      ],
      returns: [{ reg: "rax", name: "read", kind: "int", width: 64, signed: true, min: -4095, max: "profile.max_input_bytes" }],
      clobbers: ["rax", "rcx", "r11", "flags"],
      preserves: ["rbx", "rbp", "rsp", "r12", "r13", "r14", "r15", "rdi", "rsi", "rdx", "r8", "r9", "r10"],
      stack_bytes: 0,
      stack_align: 8,
    },
    memory: { side_effect_class: "syscall:read", disjoint_pairs: [], writes_only_declared_params: true },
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

test("a syscall's kernel buffer access is proven at the syscall, not skipped", () => {
  // A fork that rewrites the argument registers must declare them clobbered, which is
  // exactly the case where the syscall's buffer is not the declared parameter.
  const withClobberedArgs = (contract: Record<string, unknown>): Record<string, unknown> => {
    const abi = contract["abi"] as Record<string, unknown>;
    const preserves = (abi["preserves"] as string[]).filter((reg) => reg !== "rsi" && reg !== "rdx");
    const clobbers = (abi["clobbers"] as string[]).slice();
    if (clobbers.indexOf("rsi") < 0) clobbers.push("rsi");
    if (clobbers.indexOf("rdx") < 0) clobbers.push("rdx");
    abi["preserves"] = preserves;
    abi["clobbers"] = clobbers;
    return contract;
  };

  // A `read` wrapper that lets the kernel write into a proven buffer verifies.
  const readFile = writeJson("sys_read.json", makeSysReadContract(SYS_READ_HEX));
  const okRead = runCli(["catalog", "verify", "--contract", readFile, "--hex", SYS_READ_HEX, "--json"]);
  assert.equal(okRead.status, 0, okRead.stdout);

  // lea rsi, [rsp-8]; mov eax, 0; syscall; ret -- the kernel would write over this
  // routine's own return address.
  const toStackHex = "48 8d 74 24 f8 b8 00 00 00 00 0f 05 c3";
  const toStackFile = writeJson("sys_read_stack.json", withClobberedArgs(makeSysReadContract(toStackHex)));
  const toStack = runCli(["catalog", "verify", "--contract", toStackFile, "--hex", toStackHex, "--json"]);
  assert.equal(toStack.status, 1);
  const toStackReport = JSON.parse(toStack.stdout) as RoutineReport;
  assert.equal(toStackReport.code, "illegal-memory-access");
  assert.equal(toStackReport.violatedInvariant, "syscall buffer access");
  assert.match(toStackReport.message, /not a proven pointer/);

  // mov rsi, rsp; mov eax, 1; syscall; ret -- the same escape through a `write` wrapper.
  const writeToStackHex = "48 89 e6 b8 01 00 00 00 0f 05 c3";
  const writeToStackFile = writeJson("sys_write_stack.json", withClobberedArgs(makeSysWriteContract(writeToStackHex)));
  const writeToStack = runCli(["catalog", "verify", "--contract", writeToStackFile, "--hex", writeToStackHex, "--json"]);
  assert.equal(writeToStack.status, 1);
  assert.equal((JSON.parse(writeToStack.stdout) as RoutineReport).violatedInvariant, "syscall buffer access");

  // lea rdx, [rdx+16] -- a length past the region the buffer points into.
  const pastLenHex = "48 8d 52 10 b8 00 00 00 00 0f 05 c3";
  const pastLenFile = writeJson("sys_read_past_len.json", withClobberedArgs(makeSysReadContract(pastLenHex)));
  const pastLen = runCli(["catalog", "verify", "--contract", pastLenFile, "--hex", pastLenHex, "--json"]);
  assert.equal(pastLen.status, 1);
  const pastLenReport = JSON.parse(pastLen.stdout) as RoutineReport;
  assert.equal(pastLenReport.code, "illegal-memory-access");
  assert.match(pastLenReport.message, /not proven inside region/);

  // mov rax, rdx; lea rdx, [rax+16] -- the same overrun spelled through another register.
  const pushedLenHex = "48 89 d0 48 8d 50 10 b8 00 00 00 00 0f 05 c3";
  const pushedLenFile = writeJson("sys_read_push_len.json", withClobberedArgs(makeSysReadContract(pushedLenHex)));
  const pushedLen = runCli(["catalog", "verify", "--contract", pushedLenFile, "--hex", pushedLenHex, "--json"]);
  assert.equal(pushedLen.status, 1);
  assert.match((JSON.parse(pushedLen.stdout) as RoutineReport).message, /not proven inside region/);

  // A read wrapper whose declared buffer is read-only would hand the kernel write access
  // the contract never granted.
  const readOnlyFile = writeJson("sys_read_readonly.json", makeSysReadContract(SYS_READ_HEX, "read"));
  const readOnly = runCli(["catalog", "verify", "--contract", readOnlyFile, "--hex", SYS_READ_HEX, "--json"]);
  assert.equal(readOnly.status, 1);
  assert.match((JSON.parse(readOnly.stdout) as RoutineReport).message, /read-only/);

  // The audited write wrapper still verifies: reading a read-only buffer is what it does.
  const writeFile = writeJson("sys_write_still.json", makeSysWriteContract(SYS_WRITE_HEX));
  const okWrite = runCli(["catalog", "verify", "--contract", writeFile, "--hex", SYS_WRITE_HEX, "--json"]);
  assert.equal(okWrite.status, 0, okWrite.stdout);
});

test("a nonzero test of a displaced nullable pointer does not prove its base non-null", () => {
  // lea rax, [rdi+8]; test rax, rax; jz done; nop; nop; mov [rax+8], rdx; done: xor eax, eax; ret
  // A null rdi makes rax 8, which tests nonzero, so the write would reach address 16.
  const displacedHex = "48 8d 47 08 48 85 c0 74 06 90 90 48 89 50 08 31 c0 c3";
  const displacedFile = writeJson("null_displaced.json", makeArenaResetContract(displacedHex, true));
  const displaced = runCli(["catalog", "verify", "--contract", displacedFile, "--hex", displacedHex, "--json"]);
  assert.equal(displaced.status, 1);
  const displacedReport = JSON.parse(displaced.stdout) as RoutineReport;
  assert.equal(displacedReport.code, "null-pointer-deref");
  assert.equal(displacedReport.violatedInvariant, "memory access");

  // test rdi, rdi; jz done; lea rax, [rdi+8]; nop; nop; mov [rax+8], rdx; done: xor eax, eax; ret
  // Testing the base itself does discharge nullability, and the displaced access is
  // then proven inside the declared 24-byte capacity.
  const baseTestedHex = "48 85 ff 74 0a 48 8d 47 08 90 90 48 89 50 08 31 c0 c3";
  const baseTestedFile = writeJson("null_base_tested.json", makeArenaResetContract(baseTestedHex, true));
  const baseTested = runCli(["catalog", "verify", "--contract", baseTestedFile, "--hex", baseTestedHex, "--json"]);
  assert.equal(baseTested.status, 0, baseTested.stdout);
});

test("flags listed in abi.preserves must be left untouched", () => {
  const withFlagsPreserved = (contract: Record<string, unknown>): Record<string, unknown> => {
    const abi = contract["abi"] as Record<string, unknown>;
    abi["clobbers"] = (abi["clobbers"] as string[]).filter((reg) => reg !== "flags");
    abi["preserves"] = [...(abi["preserves"] as string[]).filter((reg) => reg !== "flags"), "flags"];
    return contract;
  };

  // mov rax, 0; ret -- writes no flags, so it conforms either way.
  const quietHex = "48 c7 c0 00 00 00 00 c3";
  const quietFile = writeJson("flags_quiet.json", withFlagsPreserved(makeArenaResetContract(quietHex)));
  const ok = runCli(["catalog", "verify", "--contract", quietFile, "--hex", quietHex, "--json"]);
  assert.equal(ok.status, 0, ok.stdout);

  // xor eax, eax; ret writes the zero flag, which the same contract promises to preserve.
  const xorHex = "31 c0 c3";
  const badFile = writeJson("flags_xor.json", withFlagsPreserved(makeArenaResetContract(xorHex)));
  const bad = runCli(["catalog", "verify", "--contract", badFile, "--hex", xorHex, "--json"]);
  assert.equal(bad.status, 1);
  const report = JSON.parse(bad.stdout) as RoutineReport;
  assert.equal(report.code, "contract-violation");
  assert.equal(report.violatedInvariant, "preserved registers");
  assert.match(report.message, /modifies the flags/);

  // Declaring flags clobbered makes the same bytes conform.
  const clobberedFile = writeJson("flags_clobbered.json", makeArenaResetContract(xorHex));
  const clobbered = runCli(["catalog", "verify", "--contract", clobberedFile, "--hex", xorHex, "--json"]);
  assert.equal(clobbered.status, 0, clobbered.stdout);
});

test("a caller keeps comparison facts only across a callee that preserves flags", () => {
  const target = (id: string, entryVa: number, flags: "clobber" | "preserve", params: unknown[]): Record<string, unknown> => {
    const preserves = ["rbx", "rbp", "rsp", "r12", "r13", "r14", "r15", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11"];
    const clobbers = ["rax"];
    if (flags === "clobber") {
      clobbers.push("flags");
    } else {
      preserves.push("flags");
    }
    return {
      schema: "zerolang-contract-v1",
      id,
      version: "1.0.0",
      target: "linux-x86_64",
      isa_profile: "zerolang-leaf-v1",
      verification_mode: "self_verified",
      code_sha256: "sha256:" + "f".repeat(64),
      code_bytes: 32,
      rodata: null,
      allowed_entry_offsets: [0],
      abi: { params, returns: [], clobbers, preserves, stack_bytes: 0, stack_align: 8 },
      memory: { side_effect_class: "pure", disjoint_pairs: [], writes_only_declared_params: true },
      termination: { kind: "straight_line", max_iterations: null },
    };
  };
  const boundedTarget = { reg: "rdx", name: "n", kind: "int", width: 64, signed: false, min: 0, max: 8 };
  const table = (flags: "clobber" | "preserve"): string =>
    writeJson(flags + "_targets.json", {
      caller_range_id: "range_main",
      caller_va: 0x1000,
      targets: [
        { range_id: "cat_probe", entry_va: 0x1100, contract: target("core/probe", 0x1100, flags, []) },
        { range_id: "cat_bounded", entry_va: 0x1200, contract: target("core/bounded", 0x1200, "clobber", [boundedTarget]) },
      ],
    });

  // mov rdx, rsi; cmp rdx, 8; call probe; jbe in_range; jmp end; in_range: call bounded(rdx); end: ret
  // The second call needs rdx <= 8, a fact the comparison established before the first
  // call; it survives only when that callee preserves the flags.
  const callerHex = "48 89 f2 48 83 fa 08 e8 f4 00 00 00 76 05 e9 05 00 00 00 e8 e8 01 00 00 c3";
  const preserved = runCli(["verify-leaf", "--hex", callerHex, "--calls", table("preserve")]);
  assert.equal(preserved.status, 0, preserved.stdout);

  const clobbered = runCli(["verify-leaf", "--hex", callerHex, "--calls", table("clobber")]);
  assert.equal(clobbered.status, 1);
  const report = JSON.parse(clobbered.stdout) as { code: string; message: string };
  assert.equal(report.code, "contract-precondition-failed");
  assert.match(report.message, /exceeds \[0, 8\]/);
});

test("an allowed interior entry is verified from its own entry state", () => {
  // test rdi, rdi; jz done; mov [rdi+16], rax; done: xor eax, eax; ret
  const guardedHex = "48 85 ff 74 04 48 89 47 10 31 c0 c3";

  // Entering only at offset 0, the null guard dominates the store.
  const entryZeroFile = writeJson("entry_zero.json", makeArenaResetContract(guardedHex, true));
  const entryZero = runCli(["catalog", "verify", "--contract", entryZeroFile, "--hex", guardedHex, "--json"]);
  assert.equal(entryZero.status, 0, entryZero.stdout);

  // Declaring offset 5 a second entry lets a caller start at the store, where the guard
  // has not run and the parameter is still nullable: the store must be refused.
  const interior = makeArenaResetContract(guardedHex, true);
  interior["allowed_entry_offsets"] = [0, 5];
  const interiorFile = writeJson("entry_interior.json", interior);
  const interiorRun = runCli(["catalog", "verify", "--contract", interiorFile, "--hex", guardedHex, "--json"]);
  assert.equal(interiorRun.status, 1);
  const interiorReport = JSON.parse(interiorRun.stdout) as RoutineReport;
  assert.equal(interiorReport.code, "null-pointer-deref");
  assert.equal(interiorReport.offset, 5);

  // An interior entry that proves everything on its own is accepted: five nops, then
  // mov rax, 0; ret, with offset 5 declared as a second entry.
  const selfContainedHex = "90 90 90 90 90 48 c7 c0 00 00 00 00 c3";
  const selfContained = makeArenaResetContract(selfContainedHex);
  selfContained["allowed_entry_offsets"] = [0, 5];
  const selfContainedFile = writeJson("entry_self_contained.json", selfContained);
  const selfContainedRun = runCli(["catalog", "verify", "--contract", selfContainedFile, "--hex", selfContainedHex, "--json"]);
  assert.equal(selfContainedRun.status, 0, selfContainedRun.stdout);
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

// A struct_ptr parameter with a fixed 24-byte capacity, a read-only view of the same
// region, and a read-only rodata pointer, behind a return that hands back a pointer
// into the writable scratch region.
function makePtrReturnContract(hex: string, spanBytes: number = 24): Record<string, unknown> {
  const buf = hexToBuf(hex);
  return {
    schema: "zerolang-contract-v1",
    id: "core/arena_head",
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
          nullable: false,
        },
        {
          reg: "rsi",
          name: "view",
          kind: "ptr",
          access: "read",
          regions: ["scratch"],
          span_bytes: { op: "const", value: 8 },
          align: 1,
          nullable: false,
        },
        {
          reg: "r8",
          name: "labels",
          kind: "ptr",
          access: "read",
          regions: ["rodata"],
          span_bytes: { op: "const", value: 8 },
          align: 1,
          nullable: false,
        },
      ],
      returns: [
        {
          reg: "rax",
          name: "head",
          kind: "ptr",
          region: "scratch",
          span_bytes: { op: "const", value: spanBytes },
          nullable: false,
        },
      ],
      clobbers: ["rax", "flags"],
      preserves: ["rbx", "rbp", "rsp", "r12", "r13", "r14", "r15", "rcx", "rdx", "rdi", "rsi", "r8", "r9", "r10", "r11"],
      stack_bytes: 0,
      stack_align: 8,
    },
    memory: { side_effect_class: "pure", disjoint_pairs: [], writes_only_declared_params: true },
    termination: { kind: "straight_line", max_iterations: null },
  };
}

function makeIndexReturnContract(hex: string): Record<string, unknown> {
  const buf = hexToBuf(hex);
  return {
    schema: "zerolang-contract-v1",
    id: "core/next_index",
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
          regions: ["scratch"],
          span_bytes: { op: "param", reg: "rdx" },
          align: 1,
          nullable: false,
        },
        { reg: "rdx", name: "len", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_copy_bytes" },
      ],
      returns: [
        {
          reg: "rax",
          name: "at",
          kind: "int",
          width: 64,
          signed: false,
          min: 0,
          max: "profile.max_copy_bytes",
          max_param: "rdx",
        },
      ],
      clobbers: ["rax", "flags"],
      preserves: ["rbx", "rbp", "rsp", "r12", "r13", "r14", "r15", "rcx", "rdx", "rdi", "rsi", "r8", "r9", "r10", "r11"],
      stack_bytes: 0,
      stack_align: 8,
    },
    memory: { side_effect_class: "pure", disjoint_pairs: [], writes_only_declared_params: true },
    termination: { kind: "straight_line", max_iterations: null },
  };
}

test("rejects a fork that returns a made-up address under a pointer return contract", () => {
  // mov rax, 8; ret -- an address with no region behind it. It is inside the declared
  // 24-byte span, so only the provenance/region proof can refuse it.
  const madeUpHex = "48 c7 c0 08 00 00 00 c3";
  const madeUpFile = writeJson("ptr_made_up.json", makePtrReturnContract(madeUpHex));
  const bad = runCli(["catalog", "verify", "--contract", madeUpFile, "--hex", madeUpHex, "--fork", "--json"]);
  assert.equal(bad.status, 1);
  const badReport = JSON.parse(bad.stdout) as RoutineReport;
  assert.equal(badReport.code, "contract-violation");
  assert.equal(badReport.violatedInvariant, "return postcondition");
  assert.match(badReport.message, /not a proven pointer/);

  // mov rax, r8; ret -- a rodata pointer returned where the contract declares scratch.
  const wrongRegionHex = "4c 89 c0 c3";
  const wrongFile = writeJson("ptr_wrong_region.json", makePtrReturnContract(wrongRegionHex));
  const wrong = runCli(["catalog", "verify", "--contract", wrongFile, "--hex", wrongRegionHex, "--fork", "--json"]);
  assert.equal(wrong.status, 1);
  const wrongReport = JSON.parse(wrong.stdout) as RoutineReport;
  assert.equal(wrongReport.violatedInvariant, "return postcondition");
  assert.match(wrongReport.message, /not the declared region/);

  // mov rax, rsi; ret -- a read-only view of scratch returned as a writable region.
  const readOnlyHex = "48 89 f0 c3";
  const readOnlyFile = writeJson("ptr_read_only.json", makePtrReturnContract(readOnlyHex));
  const readOnly = runCli(["catalog", "verify", "--contract", readOnlyFile, "--hex", readOnlyHex, "--fork", "--json"]);
  assert.equal(readOnly.status, 1);
  const readOnlyReport = JSON.parse(readOnly.stdout) as RoutineReport;
  assert.equal(readOnlyReport.violatedInvariant, "return postcondition");
  assert.match(readOnlyReport.message, /not proven writable/);

  // A span wider than the parameter's proven capacity is refused even for honest bytes.
  const overWideFile = writeJson("ptr_over_wide.json", makePtrReturnContract("48 89 f8 c3", 4096));
  const overWide = runCli(["catalog", "verify", "--contract", overWideFile, "--hex", "48 89 f8 c3", "--fork", "--json"]);
  assert.equal(overWide.status, 1);
  const overWideReport = JSON.parse(overWide.stdout) as RoutineReport;
  assert.equal(overWideReport.violatedInvariant, "return postcondition");
  assert.match(overWideReport.message, /not proven to hold the declared span/);

  // mov rax, rdi; ret proves provenance, region, write permission and capacity.
  const okFile = writeJson("ptr_ok.json", makePtrReturnContract("48 89 f8 c3"));
  const ok = runCli(["catalog", "verify", "--contract", okFile, "--hex", "48 89 f8 c3", "--fork", "--json"]);
  assert.equal(ok.status, 0, ok.stdout);
});

test("rejects a fork whose returned index outruns its symbolic bound", () => {
  // mov rax, rdx; ret -- the returned index is the proven length.
  const okFile = writeJson("index_ok.json", makeIndexReturnContract("48 89 d0 c3"));
  const ok = runCli(["catalog", "verify", "--contract", okFile, "--hex", "48 89 d0 c3", "--fork", "--json"]);
  assert.equal(ok.status, 0, ok.stdout);

  // lea rax, [rdx+8]; ret -- past the length the contract promises, under a symbolic
  // max_param bound the old checker skipped entirely.
  const pastHex = "48 8d 42 08 c3";
  const pastFile = writeJson("index_past.json", makeIndexReturnContract(pastHex));
  const past = runCli(["catalog", "verify", "--contract", pastFile, "--hex", pastHex, "--fork", "--json"]);
  assert.equal(past.status, 1);
  const pastReport = JSON.parse(past.stdout) as RoutineReport;
  assert.equal(pastReport.code, "contract-violation");
  assert.equal(pastReport.violatedInvariant, "return postcondition");

  // A returned pointer is not a proven index either.
  const aliasFile = writeJson("index_alias.json", makeIndexReturnContract("48 89 f8 c3"));
  const alias = runCli(["catalog", "verify", "--contract", aliasFile, "--hex", "48 89 f8 c3", "--fork", "--json"]);
  assert.equal(alias.status, 1);
  assert.equal((JSON.parse(alias.stdout) as RoutineReport).violatedInvariant, "return postcondition");
});

test("a caller gains only the capability the callee's return postcondition proved", () => {
  const allocContract = {
    schema: "zerolang-contract-v1",
    id: "core/arena_alloc_24",
    version: "1.0.0",
    target: "linux-x86_64",
    isa_profile: "zerolang-leaf-v1",
    verification_mode: "self_verified",
    code_sha256: "sha256:" + "e".repeat(64),
    code_bytes: 32,
    rodata: null,
    allowed_entry_offsets: [0],
    abi: {
      params: [],
      returns: [
        { reg: "rax", name: "slot", kind: "ptr", region: "arena", span_bytes: { op: "const", value: 24 }, nullable: false },
      ],
      clobbers: ["rax", "rcx", "flags"],
      preserves: ["rbx", "rbp", "rsp", "r12", "r13", "r14", "r15", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11"],
      stack_bytes: 0,
      stack_align: 8,
    },
    memory: { side_effect_class: "pure", disjoint_pairs: [], writes_only_declared_params: true },
    termination: { kind: "straight_line", max_iterations: null },
  };
  const tableFile = writeJson("ptr_targets.json", {
    caller_range_id: "range_main",
    caller_va: 0x1000,
    targets: [{ range_id: "cat_alloc", entry_va: 0x1100, contract: allocContract }],
  });

  // call 0x1100; mov [rax+16], rdx; ret -- inside the proven 24-byte region.
  const inside = "e8 fb 00 00 00 48 89 50 10 c3";
  const ok = runCli(["verify-leaf", "--hex", inside, "--calls", tableFile]);
  assert.equal(ok.status, 0, ok.stdout);

  // call 0x1100; mov [rax+32], rdx; ret -- past the capacity the callee proved.
  const outside = "e8 fb 00 00 00 48 89 50 20 c3";
  const bad = runCli(["verify-leaf", "--hex", outside, "--calls", tableFile]);
  assert.equal(bad.status, 1);
  assert.equal((JSON.parse(bad.stdout) as { code: string }).code, "illegal-memory-access");

  // And the routine that would hand out an unproven address never verifies, so a
  // pointer-return contract can never be attached to it in the first place.
  const lyingHex = "48 c7 c0 08 00 00 00 c3";
  const lyingFile = writeJson("ptr_lying.json", makePtrReturnContract(lyingHex));
  const lying = runCli(["catalog", "verify", "--contract", lyingFile, "--hex", lyingHex, "--fork", "--json"]);
  assert.equal(lying.status, 1);
  assert.equal((JSON.parse(lying.stdout) as RoutineReport).violatedInvariant, "return postcondition");
});

test("`catalog verify --dir` statically verifies every shipped Group A bundle in catalog/core/", () => {
  const coreDir = join(ROOT, "catalog", "core");
  const entries = readdirSync(coreDir).sort();
  assert.ok(entries.length >= 8, "expected all 8 Group A bundles");
  for (const name of entries) {
    const res = runCli(["catalog", "verify", "--dir", join(coreDir, name), "--json"]);
    assert.equal(res.status, 0, `${name} failed: ${res.stdout}${res.stderr}`);
    const report = JSON.parse(res.stdout) as RoutineReport;
    assert.equal(report.ok, true);
    assert.equal(report.origin, "catalog");
    assert.equal(report.oracle.used, true);
  }
});

test("rejects unguarded secondary-length buffer read when lengths were not proven equal", () => {
  const spanEqContract = join(ROOT, "catalog", "core", "span_eq@1.0.0", "contract.json");
  // Skip `cmp rsi, rcx; jne` and read [rdx] after checking only rsi >= 1:
  // xor eax,eax; test rsi,rsi; jz ret; movzx eax, byte [rdx]; ret
  const badHex = "31 c0 48 85 f6 74 03 0f b6 02 c3";
  const res = runCli(["catalog", "verify", "--contract", spanEqContract, "--hex", badHex, "--fork", "--json"]);
  assert.equal(res.status, 1);
  assert.equal((JSON.parse(res.stdout) as RoutineReport).code, "illegal-memory-access");
});

test("rejects signed difference exceeding declared [-255, 255] return range", () => {
  const memcmpContract = join(ROOT, "catalog", "core", "memcmp@1.0.0", "contract.json");
  // Subtracting two 16-bit loads yields [-65535, 65535], which exceeds [-255, 255]:
  // xor eax,eax; cmp rdx, 2; jb ret; movzx eax, word [rdi]; movzx r8d, word [rsi]; sub rax, r8; ret
  const wideDiffHex = "31 c0 48 83 fa 02 72 0a 0f b7 07 44 0f b7 06 4c 29 c0 c3";
  const res = runCli(["catalog", "verify", "--contract", memcmpContract, "--hex", wideDiffHex, "--fork", "--json"]);
  assert.equal(res.status, 1);
  assert.equal((JSON.parse(res.stdout) as RoutineReport).code, "contract-violation");
});
