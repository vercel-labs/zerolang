import assert from "node:assert/strict";
import { test } from "node:test";

import {
  evaluateSyscallSites,
  MAP_FIXED,
  MAP_FIXED_NOREPLACE,
  PROT_EXEC,
  SYSCALL_RELATIONAL_SPECS,
} from "../src/verify/syscall-contracts.ts";

test("evaluateSyscallSites accepts safe RW mmap, read-only mprotect, and bounded read/write with short-IO premises", () => {
  // Raw Linux `exit` terminates only the calling thread (NOT whole process), unlike `exit_group`.
  assert.equal(SYSCALL_RELATIONAL_SPECS["exit"]!.terminates_process, false);
  assert.equal(SYSCALL_RELATIONAL_SPECS["exit_group"]!.terminates_process, true);
  const res = evaluateSyscallSites([
    { site_id: "s0", syscall: "mmap", prot_flags: 0x3, map_flags: 0x22 },
    { site_id: "s1", syscall: "mprotect", prot_flags: 0x1 },
    { site_id: "s2", syscall: "read" },
    { site_id: "s3", syscall: "write" },
    { site_id: "s4", syscall: "exit_group" },
  ]);
  assert.equal(res.ok, true, JSON.stringify(res.violations));
  assert.deepEqual(res.premises, ["syscall_short_io:read", "syscall_short_io:write"]);
});

test("evaluateSyscallSites negative controls refuse MAP_FIXED, PROT_EXEC, >uint32 flag wrap, unmodeled syscalls, and unverified clone targets", () => {
  const mapFixed = evaluateSyscallSites([
    { site_id: "s_fixed", syscall: "mmap", prot_flags: 0x3, map_flags: 0x22 | MAP_FIXED },
    { site_id: "s_fixed_nr", syscall: "mmap", prot_flags: 0x3, map_flags: 0x22 | MAP_FIXED_NOREPLACE },
  ]);
  assert.equal(mapFixed.ok, false);
  assert.equal(mapFixed.violations.length, 2);

  const wx = evaluateSyscallSites([
    { site_id: "s_mmap_x", syscall: "mmap", prot_flags: 0x3 | PROT_EXEC, map_flags: 0x22 },
    { site_id: "s_mprot_x", syscall: "mprotect", prot_flags: 0x1 | PROT_EXEC },
    { site_id: "s_wrap", syscall: "mmap", prot_flags: 0x1_0000_0003, map_flags: 0x22 },
  ]);
  assert.equal(wx.ok, false);
  assert.equal(wx.violations.length, 3);

  const cloneStrict = evaluateSyscallSites(
    [{ site_id: "s_clone", syscall: "clone", worker_entry_va: 0x401003 }],
    { verified_entry_vas: [0x401000] },
  );
  assert.equal(cloneStrict.ok, false);
  assert.ok(cloneStrict.premises.includes("native_threads_unmodeled"));
  assert.equal(cloneStrict.violations.length, 2);

  const cloneBadTarget = evaluateSyscallSites(
    [{ site_id: "s_clone", syscall: "clone", worker_entry_va: 0x402000 }],
    { verified_entry_vas: [0x401000], allow_unmodeled_native_threads: true },
  );
  assert.equal(cloneBadTarget.ok, false);
  assert.ok(cloneBadTarget.violations.some((v) => v.includes("worker_entry_va")));

  const unknown = evaluateSyscallSites([{ site_id: "s_ptrace", syscall: "ptrace" }]);
  assert.equal(unknown.ok, false);

  // Kept explicitly refused: context restoration, remapping, nested vectors, and retained-pointer syscalls.
  for (const refused of [
    "rt_sigreturn",
    "mremap",
    "readv",
    "writev",
    "sendmsg",
    "recvmsg",
    "sendmmsg",
    "recvmmsg",
    "set_tid_address",
    "set_robust_list",
    "rseq",
  ]) {
    const r = evaluateSyscallSites([{ site_id: `s_${refused}`, syscall: refused }]);
    assert.equal(r.ok, false, `unmodeled/refused syscall ${refused} must stay rejected`);
  }
});

test("evaluateSyscallSites accepts paired synchronous flat-buffer syscalls with exact short-IO premises", () => {
  const flatRes = evaluateSyscallSites([
    { site_id: "s0", syscall: "openat" },
    { site_id: "s1", syscall: "fstat" },
    { site_id: "s2", syscall: "statx" },
    { site_id: "s3", syscall: "clock_gettime" },
    { site_id: "s4", syscall: "nanosleep" },
    { site_id: "s5", syscall: "pipe2" },
    { site_id: "s6", syscall: "uname" },
    { site_id: "s7", syscall: "sendto" },
    { site_id: "s8", syscall: "recvfrom" },
  ]);
  assert.equal(flatRes.ok, true, JSON.stringify(flatRes.violations));
  assert.deepEqual(flatRes.premises, ["syscall_short_io:recvfrom", "syscall_short_io:sendto"]);
});
