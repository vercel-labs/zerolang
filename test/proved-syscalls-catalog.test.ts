/**
 * Tests for exact constant syscall proving across all shipped `catalog/sys/*` and
 * `catalog/sys-arm64/*` bundles, additive `proved_syscalls` / `required_grants` / `memory_proof`
 * fields (while keeping legacy `derived_syscalls` frozen), and `zero fuzz --project` unification
 * onto `resolveExecutionPolicy`.
 */
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

import { archById } from "../src/arch/descriptor.ts";
import { parseHexWithMap } from "../src/verify/source-map.ts";
import {
  deriveAllowedSyscalls,
  deriveProvedSyscallSummary,
  proveCatalogBundleSyscalls,
  syscallPolicy,
  type SyscallSpan,
} from "../src/verify/syscalls.ts";

const X86_64_ARCH = archById("linux-x86_64")!;
const AARCH64_ARCH = archById("linux-aarch64")!;

function runCli(args: string[]): { status: number | null; stdout: string; stderr: string } {
  const res = spawnSync(process.execPath, ["src/cli.ts", ...args], {
    cwd: process.cwd(),
    encoding: "utf8",
  });
  return { status: res.status, stdout: res.stdout, stderr: res.stderr };
}

test("all 37 shipped catalog/sys and catalog/sys-arm64 bundles prove exact constant syscall numbers", () => {
  const expectedByBundle: Record<string, string[]> = {
    "close@0.0.0": ["close"],
    "exit@0.0.0": ["exit_group"],
    "fstat@0.0.0": ["fstat"],
    "futex_wait@0.0.0": ["futex"],
    "futex_wake@0.0.0": ["futex"],
    "getcwd@0.0.0": ["getcwd"],
    "getdents64@0.0.0": ["getdents64"],
    "mmap@0.0.0": ["mmap"],
    "mmap_guarded@0.0.0": ["mmap"],
    "mprotect_guarded@0.0.0": ["mprotect"],
    "munmap@0.0.0": ["munmap"],
    "newfstatat@0.0.0": ["newfstatat"],
    "open@0.0.0": ["open"],
    "openat@0.0.0": ["openat"],
    "read@0.0.0": ["read"],
    "seccomp_install@0.0.0": ["prctl", "seccomp"],
    "spawn_worker@0.0.0": ["clone", "mmap", "munmap"],
    "write@0.0.0": ["write"],
    "write_all@0.0.0": ["write"],
  };

  let checked = 0;
  for (const [dir, arch, sub] of [
    ["catalog/sys/x86_64", X86_64_ARCH, "x86_64"],
    ["catalog/sys/arm64", AARCH64_ARCH, "aarch64"],
  ] as const) {
    const entries = readdirSync(dir).sort();
    for (const bundle of entries) {
      const hexPath = join(dir, bundle, sub, "code.hex");
      const contractPath = join(dir, bundle, "contract.json");
      const parsed = parseHexWithMap(readFileSync(hexPath, "utf8"), hexPath);
      assert.equal(parsed.ok, true, `failed to parse ${hexPath}`);
      if (!parsed.ok) continue;
      const contract = JSON.parse(readFileSync(contractPath, "utf8")) as {
        memory: { side_effect_class: string };
      };
      const bundleProof = proveCatalogBundleSyscalls(parsed.map.bytes, arch);
      assert.equal(bundleProof.ok, true, `${dir}/${bundle} proveCatalogBundleSyscalls failed`);
      if (!bundleProof.ok) continue;
      const want = expectedByBundle[bundle];
      assert.ok(want !== undefined, `unexpected sys bundle ${bundle}`);
      assert.deepEqual(bundleProof.summary.proved_syscalls, want, `${dir}/${bundle} proved_syscalls mismatch`);
      if (bundle === "spawn_worker@0.0.0") {
        assert.deepEqual(bundleProof.summary.required_grants, ["threads"]);
      }

      const span: SyscallSpan = {
        span_id: `${dir}/${bundle}`,
        kind: "catalog",
        file_offset: 0x2000,
        vaddr: 0x402000,
        bytes: parsed.map.bytes,
        audited: true,
        pinned: true,
        side_effect_class: contract.memory.side_effect_class,
      };
      const pol = syscallPolicy([span], arch);
      if (contract.memory.side_effect_class === "syscall:clone") {
        // spawn_worker intentionally uses a child-stack ret; syscallPolicy keeps its existing refusal.
        assert.equal(pol.ok, false, `${dir}/${bundle} syscall:clone return guard must stay fail-closed`);
      } else {
        assert.equal(pol.ok, true, `${dir}/${bundle} failed syscallPolicy: ${pol.ok ? "" : pol.message}`);
        assert.ok(pol.sites.length >= 1, `${dir}/${bundle} should have at least 1 syscall site`);
        for (const s of pol.sites) {
          assert.equal(typeof s.syscall_number, "number", `${dir}/${bundle} site missing syscall_number`);
          assert.equal(typeof s.syscall_name, "string", `${dir}/${bundle} site missing syscall_name`);
        }
        const summary = deriveProvedSyscallSummary(pol.sites);
        assert.deepEqual(summary.proved_syscalls, want, `${dir}/${bundle} syscallPolicy proved_syscalls mismatch`);
      }
      checked += 1;
    }
  }
  assert.equal(checked, 37);
});

test("exact proving eliminates coarse side_effect_class widening while keeping legacy deriveAllowedSyscalls frozen", () => {
  // sys/mmap@0.0.0 declares side_effect_class "syscall:mmap_rw":
  // - legacy deriveAllowedSyscalls still returns ["mmap", "munmap", "mprotect"] (frozen)
  // - deriveProvedSyscallSummary returns strictly ["mmap"]!
  const mmapHex = join("catalog/sys/x86_64/mmap@0.0.0/x86_64/code.hex");
  const parsed = parseHexWithMap(readFileSync(mmapHex, "utf8"), mmapHex);
  assert.equal(parsed.ok, true);
  if (!parsed.ok) return;

  const span: SyscallSpan = {
    span_id: "catalog/sys/x86_64/mmap@0.0.0",
    kind: "catalog",
    file_offset: 0x2000,
    vaddr: 0x402000,
    bytes: parsed.map.bytes,
    audited: true,
    pinned: true,
    side_effect_class: "syscall:mmap_rw",
  };
  const pol = syscallPolicy([span], X86_64_ARCH);
  assert.equal(pol.ok, true);

  const legacy = deriveAllowedSyscalls(pol.sites);
  assert.deepEqual(legacy, ["mmap", "munmap", "mprotect"]);

  const proved = deriveProvedSyscallSummary(pol.sites);
  assert.deepEqual(proved.proved_syscalls, ["mmap"]);
  assert.deepEqual(proved.required_grants, []);
  assert.equal(proved.memory_proof["mmap"], "unknown");
});

test("pinned catalog span with unproved or permanently forbidden syscall fails closed with elf-syscall", () => {
  // 1. Pinned catalog span with bare `syscall` (no constant load into eax) -> refused!
  const unprovedPinned: SyscallSpan = {
    span_id: "catalog/sys/bad_unproved@0.0.0",
    kind: "catalog",
    file_offset: 0x2000,
    vaddr: 0x402000,
    bytes: [0x0f, 0x05, 0xc3], // syscall; ret
    audited: true,
    pinned: true,
    side_effect_class: "syscall:read",
  };
  const rUnproved = syscallPolicy([unprovedPinned], X86_64_ARCH);
  assert.equal(rUnproved.ok, false);
  if (!rUnproved.ok) {
    assert.equal(rUnproved.code, "elf-syscall");
    assert.match(rUnproved.message, /unproved syscall number/);
  }

  // 2. Audited catalog span loading `execve` (nr 59 on x86-64) -> refused as permanently forbidden!
  const forbiddenCatalog: SyscallSpan = {
    span_id: "catalog/sys/bad_execve@0.0.0",
    kind: "catalog",
    file_offset: 0x2000,
    vaddr: 0x402000,
    bytes: [0xb8, 0x3b, 0x00, 0x00, 0x00, 0x0f, 0x05, 0xc3], // mov eax, 59; syscall; ret
    audited: true,
    pinned: true,
    side_effect_class: "syscall:write",
  };
  const rForbid = syscallPolicy([forbiddenCatalog], X86_64_ARCH);
  assert.equal(rForbid.ok, false);
  if (!rForbid.ok) {
    assert.equal(rForbid.code, "elf-syscall");
    assert.match(rForbid.message, /permanently forbidden/);
  }
});

test("zero verify --project and zero fuzz --project emit additive proved_syscalls/required_grants/memory_proof and enforce policy", () => {
  const scratch = mkdtempSync(join(tmpdir(), "zero-pr1b-"));
  const dir = join(scratch, "app");
  try {
    assert.equal(runCli(["new", dir, "--template", "elf64-pie-cet"]).status, 0);

    // 1. zero verify --project emits frozen derived_syscalls AND additive proved_syscalls / required_grants / memory_proof
    const ver = runCli(["verify", "--project", dir, "--no-compact"]);
    assert.equal(ver.status, 0, ver.stdout + ver.stderr);
    const verJson = JSON.parse(ver.stdout) as {
      ok: boolean;
      derived_syscalls: string[];
      proved_syscalls: string[];
      required_grants: string[];
      memory_proof: Record<string, string>;
    };
    assert.equal(verJson.ok, true);
    assert.deepEqual(verJson.derived_syscalls, ["read", "write", "exit_group", "rt_sigreturn"]);
    assert.deepEqual(verJson.proved_syscalls, ["exit_group", "read", "write"]);
    assert.deepEqual(verJson.required_grants, []);
    assert.equal(verJson.memory_proof["read"], "write_buf_len");
    assert.equal(verJson.memory_proof["write"], "read_buf_len");
    assert.equal(verJson.memory_proof["exit_group"], "no_mem");

    // 2. zero fuzz --project resolves allowlist through resolveExecutionPolicy and emits additive proved fields
    const fuzzOk = runCli(["fuzz", "--project", dir, "--iterations", "2", "--seed", "1"]);
    assert.equal(fuzzOk.status, 0, fuzzOk.stdout + fuzzOk.stderr);
    const fuzzJson = JSON.parse(fuzzOk.stdout) as {
      ok: boolean;
      derived_syscalls: string[];
      proved_syscalls: string[];
      required_grants: string[];
      memory_proof: Record<string, string>;
      allow_syscalls: string;
    };
    assert.equal(fuzzJson.ok, true);
    assert.deepEqual(fuzzJson.derived_syscalls, ["read", "write", "exit_group", "rt_sigreturn"]);
    assert.deepEqual(fuzzJson.proved_syscalls, ["exit_group", "read", "write"]);
    assert.deepEqual(fuzzJson.required_grants, []);
    assert.equal(fuzzJson.memory_proof["exit_group"], "no_mem");
    assert.ok(fuzzJson.allow_syscalls.includes("read"));
    assert.ok(fuzzJson.allow_syscalls.includes("write"));
    assert.ok(fuzzJson.allow_syscalls.includes("exit_group"));

    // 3. Explicit CLI --allow-syscalls with a permanently forbidden syscall fails closed!
    const fuzzForbid = runCli([
      "fuzz",
      "--project",
      dir,
      "--iterations",
      "2",
      "--seed",
      "1",
      "--allow-syscalls",
      "read,write,execve,exit_group",
    ]);
    assert.equal(fuzzForbid.status, 1);
    const forbidJson = JSON.parse(fuzzForbid.stdout) as { ok: boolean; code: string };
    assert.equal(forbidJson.ok, false);
    assert.equal(forbidJson.code, "syscall-permanently-forbidden");

    // 4. Untrusted tests/fuzz.json requesting a forbidden syscall fails closed with fuzz-config-invalid!
    writeFileSync(
      join(dir, "tests", "fuzz.json"),
      JSON.stringify({
        schema: "zerolang-fuzz-v1",
        seed: 1,
        iterations: 2,
        max_input: 64,
        allow_syscalls: "read,write,ptrace,exit_group",
      }),
    );
    const fuzzBadCfg = runCli(["fuzz", "--project", dir, "--iterations", "2", "--seed", "1"]);
    assert.equal(fuzzBadCfg.status, 1);
    const badCfgJson = JSON.parse(fuzzBadCfg.stdout) as { ok: boolean; code: string };
    assert.equal(badCfgJson.ok, false);
    assert.equal(badCfgJson.code, "fuzz-config-invalid");
  } finally {
    rmSync(scratch, { recursive: true, force: true });
  }
});
