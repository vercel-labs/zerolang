/**
 * Versioned relational Linux syscall contracts & static memory/thread policy gate
 * (`P3.2` / `A2-11`, `FB2-04`).
 *
 * Encodes explicit relational effect contracts for Linux syscalls (`read`, `write`, `mmap`,
 * `munmap`, `mprotect`, `clone`, `futex`, `seccomp`, `exit`, `exit_group`) and statically enforces:
 *   1. `mmap`: refuses `MAP_FIXED` (`0x10`) and `MAP_FIXED_NOREPLACE` (`0x100000`), refuses
 *      any `PROT_EXEC` (`0x4`) mapping, and requires flags in uint32 range `[0, 0xffffffff]`.
 *   2. `mprotect`: refuses any `PROT_EXEC` (`0x4`) transition and requires uint32 flags.
 *   3. `clone`: emits `native_threads_unmodeled` premise unless a verified concurrent model is
 *      explicitly enabled, and refuses any worker entry address not matching a verified routine
 *      entry offset (blocking jumps to data or instruction interiors).
 *   4. `read`/`write`: flags `short_io_possible` so callers cannot assume full-buffer completion.
 */

export const SYSCALL_CONTRACT_VERSION = "zerolang-syscall-contracts-v1";

export const PROT_EXEC = 0x4;
export const MAP_FIXED = 0x10;
export const MAP_FIXED_NOREPLACE = 0x100000;

export type SyscallRelationalSpec = {
  readonly name: string;
  readonly short_io_possible: boolean;
  readonly may_block: boolean;
  readonly mutates_mappings: boolean;
  readonly spawns_thread: boolean;
  readonly terminates_thread: boolean;
  readonly terminates_process: boolean;
};

export const SYSCALL_RELATIONAL_SPECS: Readonly<Record<string, SyscallRelationalSpec>> = {
  read: { name: "read", short_io_possible: true, may_block: true, mutates_mappings: false, spawns_thread: false, terminates_thread: false, terminates_process: false },
  write: { name: "write", short_io_possible: true, may_block: true, mutates_mappings: false, spawns_thread: false, terminates_thread: false, terminates_process: false },
  mmap: { name: "mmap", short_io_possible: false, may_block: false, mutates_mappings: true, spawns_thread: false, terminates_thread: false, terminates_process: false },
  munmap: { name: "munmap", short_io_possible: false, may_block: false, mutates_mappings: true, spawns_thread: false, terminates_thread: false, terminates_process: false },
  mprotect: { name: "mprotect", short_io_possible: false, may_block: false, mutates_mappings: true, spawns_thread: false, terminates_thread: false, terminates_process: false },
  clone: { name: "clone", short_io_possible: false, may_block: false, mutates_mappings: false, spawns_thread: true, terminates_thread: false, terminates_process: false },
  futex: { name: "futex", short_io_possible: false, may_block: true, mutates_mappings: false, spawns_thread: false, terminates_thread: false, terminates_process: false },
  seccomp: { name: "seccomp", short_io_possible: false, may_block: false, mutates_mappings: false, spawns_thread: false, terminates_thread: false, terminates_process: false },
  exit: { name: "exit", short_io_possible: false, may_block: false, mutates_mappings: false, spawns_thread: false, terminates_thread: true, terminates_process: false },
  exit_group: { name: "exit_group", short_io_possible: false, may_block: false, mutates_mappings: false, spawns_thread: false, terminates_thread: true, terminates_process: true },
};

export type SyscallSiteCheck = {
  readonly site_id: string;
  readonly syscall: string;
  readonly prot_flags?: number;
  readonly map_flags?: number;
  readonly worker_entry_va?: number;
};

export type SyscallPolicyOptions = {
  readonly verified_entry_vas?: readonly number[];
  readonly allow_unmodeled_native_threads?: boolean;
};

export type SyscallContractEvaluation = {
  readonly ok: boolean;
  readonly version: typeof SYSCALL_CONTRACT_VERSION;
  readonly premises: readonly string[];
  readonly violations: readonly string[];
};

function isUint32(n: number | undefined): n is number {
  return n !== undefined && Number.isSafeInteger(n) && n >= 0 && n <= 0xffffffff;
}

export function evaluateSyscallSites(
  sites: readonly SyscallSiteCheck[],
  opts: SyscallPolicyOptions = {},
): SyscallContractEvaluation {
  const violations: string[] = [];
  const premiseSet = new Set<string>();
  const verifiedEntries = new Set<number>(opts.verified_entry_vas ?? []);

  for (let i = 0; i < sites.length; i++) {
    const s = sites[i]!;
    const spec = Object.prototype.hasOwnProperty.call(SYSCALL_RELATIONAL_SPECS, s.syscall)
      ? SYSCALL_RELATIONAL_SPECS[s.syscall]
      : undefined;
    if (spec === undefined) {
      violations.push(`${s.site_id}: unmodeled syscall '${s.syscall}'`);
      continue;
    }

    if (spec.short_io_possible) {
      premiseSet.add(`syscall_short_io:${spec.name}`);
    }

    if (spec.name === "mmap") {
      if (!isUint32(s.prot_flags)) {
        violations.push(`${s.site_id}: mmap requires static uint32 prot_flags`);
      } else if ((s.prot_flags & PROT_EXEC) !== 0) {
        violations.push(`${s.site_id}: mmap with PROT_EXEC (0x${s.prot_flags.toString(16)}) is statically refused`);
      }
      if (!isUint32(s.map_flags)) {
        violations.push(`${s.site_id}: mmap requires static uint32 map_flags`);
      } else if ((s.map_flags & (MAP_FIXED | MAP_FIXED_NOREPLACE)) !== 0) {
        violations.push(`${s.site_id}: mmap with MAP_FIXED/MAP_FIXED_NOREPLACE (0x${s.map_flags.toString(16)}) is statically refused`);
      }
    }

    if (spec.name === "mprotect") {
      if (!isUint32(s.prot_flags)) {
        violations.push(`${s.site_id}: mprotect requires static uint32 prot_flags`);
      } else if ((s.prot_flags & PROT_EXEC) !== 0) {
        violations.push(`${s.site_id}: mprotect with PROT_EXEC (0x${s.prot_flags.toString(16)}) is statically refused`);
      }
    }

    if (spec.name === "clone") {
      premiseSet.add("native_threads_unmodeled");
      if (opts.allow_unmodeled_native_threads !== true) {
        violations.push(`${s.site_id}: reachable clone carries native_threads_unmodeled (refused by strict policy)`);
      }
      if (
        s.worker_entry_va === undefined ||
        !Number.isSafeInteger(s.worker_entry_va) ||
        !verifiedEntries.has(s.worker_entry_va)
      ) {
        violations.push(`${s.site_id}: clone worker_entry_va does not match any verified routine entry VA`);
      }
    }
  }

  return {
    ok: violations.length === 0,
    version: SYSCALL_CONTRACT_VERSION,
    premises: Array.from(premiseSet).sort(),
    violations,
  };
}
