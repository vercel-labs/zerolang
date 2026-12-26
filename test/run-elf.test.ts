/**
 * `guest-exec --elf` and `zero run-elf`: whole static programs.
 *
 * Every program here is written out by hand in `elf-fixture.ts`, header bytes included.
 * Nothing in this file assembles, compiles, or generates an instruction, and nothing in
 * the helper translates or relocates a byte: a segment is mapped at the address the image
 * names for it, or the run is refused.
 */
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import assert from "node:assert/strict";
import { after, before, test } from "node:test";

import { DEFAULT_LIMITS, buildGuest, guestBinaryPath, runElf, type ElfRequest } from "../src/host/guest-exec.ts";
import type { GuestRun } from "../src/host/protocol.ts";
import { triageRun, type FaultTriage } from "../src/host/fault-class.ts";
import { ROOT, runCli } from "./harness.ts";
import {
  CODE_VA,
  DATA_VA,
  elfImage,
  EXIT_42,
  EXIT_ARGC,
  GETPID,
  HIT_STACK_GUARD,
  OPEN_ARGV1,
  OPEN_ARGV1_WRONLY,
  READ_NULL,
  WRITE_CODE,
  WRITE_DATA,
  patched,
} from "./elf-fixture.ts";

let scratch: string = "";

function elfFile(name: string, bytes: Uint8Array): string {
  const path: string = join(scratch, name);
  writeFileSync(path, bytes);
  return path;
}

function request(elf: Uint8Array, overrides?: Partial<ElfRequest>): ElfRequest {
  return {
    elf,
    argv: [],
    stdin: new Uint8Array(0),
    fixtureDir: null,
    allowSyscalls: "elf-static",
    limits: DEFAULT_LIMITS,
    maxCode: 16 * 1024 * 1024,
    maxInput: 1024 * 1024,
    stackBytes: 64 * 1024,
    requireNamespaces: true,
    ...overrides,
  };
}

/** One run together with the triage the command line would print for it. */
function run(image: Uint8Array, overrides?: Partial<ElfRequest>): GuestRun & FaultTriage {
  const reply = runElf(request(image, overrides));
  assert.equal(reply.error, "", `guest-exec --elf: ${reply.error} ${reply.detail}`);
  return { ...reply.run, ...triageRun(reply.run) };
}

before(() => {
  if (process.cwd() !== ROOT) process.chdir(ROOT);
  const built = buildGuest();
  assert.equal(built.error, "", `building native/guest-exec.c failed: ${built.detail}`);
  assert.equal(guestBinaryPath(), join(ROOT, "dist", "guest-exec"));
  scratch = mkdtempSync(join(tmpdir(), "zerolang-elf-"));
});

after(() => {
  if (scratch !== "") rmSync(scratch, { recursive: true, force: true });
});

/* ---- loading and running --------------------------------------------- */

test("--elf runs a static image and reports the status it exited with", () => {
  const result = run(elfImage({ codeHex: EXIT_42 }));
  assert.equal(result.mode, "elf");
  assert.equal(result.ok, true);
  assert.equal(result.outcome, "exited");
  assert.equal(result.exit, 42);
  assert.equal(result.fault, null);
});

test("--elf maps each segment at the address the image names for it", () => {
  const result = run(elfImage({ codeHex: WRITE_DATA, dataHex: "68 69 0a" }));
  assert.equal(result.outcome, "exited");
  assert.equal(result.exit, 0);
  /* The program wrote its data segment's three bytes to fd 1. */
  assert.equal(result.stdout, "68690a");
  const at = (address: number) => result.regions.find((region) => parseInt(region.base, 16) === address);
  const code = at(CODE_VA);
  const data = at(DATA_VA);
  assert.ok(code !== undefined, "the code segment is reported at its address");
  assert.ok(data !== undefined, "the data segment is reported at its address");
  assert.equal(code?.name, "text");
  assert.equal(code?.perms, "rx");
  assert.equal(data?.perms, "r");
  assert.equal(result.entry, "0x" + CODE_VA.toString(16));
});

test("--argv reaches the guest as an argument vector", () => {
  const result = run(elfImage({ codeHex: EXIT_ARGC }), { argv: ["one", "two", "three"] });
  /* argv[0] is the image's own name, then the three the caller passed. */
  assert.equal(result.outcome, "exited");
  assert.equal(result.exit, 4);
  assert.deepEqual(result.argv, ["image", "one", "two", "three"]);
});

test("--elf passes --stdin through descriptor zero", () => {
  /* read(0, rsp-16, 16) ; movzx eax, byte [rsp-16] ; mov edi, eax ; mov eax, 231 ; syscall. */
  const readOne: string =
    "31c031ff488d7424f0ba010000000f05480fb64424f089c7b8e70000000f05";
  const result = run(elfImage({ codeHex: readOne }), { stdin: new TextEncoder().encode("Z") });
  assert.equal(result.outcome, "exited");
  assert.equal(result.exit, 90);
});

test("--fixture-dir exposes a read-only directory and nothing else", () => {
  const fixture: string = join(scratch, "fixtures");
  mkdirSync(fixture, { recursive: true });
  writeFileSync(join(fixture, "in.txt"), "fixture\n");
  const image: Uint8Array = elfImage({ codeHex: OPEN_ARGV1 });

  /* The path the guest must use depends on the boundary the host allows: `/fixture` inside
   * a root the run entered, or the caller's own path when the host refuses the mount and
   * the ruleset is what holds. The run says which, so a caller reads it instead of
   * assuming one. */
  const probe = run(elfImage({ codeHex: EXIT_42 }), { fixtureDir: fixture });
  const dir: string = probe.fixture === null ? "" : probe.fixture.path;
  assert.ok(dir.length > 0, "the reply names the directory the guest can read");
  assert.equal(probe.fixture?.readOnly, true);
  assert.equal(typeof probe.fixture?.mounted, "boolean");

  const opened = run(image, { argv: [dir + "/in.txt"], fixtureDir: fixture });
  assert.equal(opened.outcome, "exited");
  /* Descriptor 3 is the opened file: stdio holds 0, 1, 2. */
  assert.equal(opened.exit, 3);
  assert.equal(opened.fixture?.path, dir);

  /* The same file opened for writing is refused: the directory is read-only on either
   * boundary, by the mount or by the ruleset. */
  const written = run(elfImage({ codeHex: OPEN_ARGV1_WRONLY }), { argv: [dir + "/in.txt"], fixtureDir: fixture });
  assert.equal(written.outcome, "exited");
  assert.notEqual(written.exit, 3);

  const missing = run(image, { argv: [dir + "/absent.txt"], fixtureDir: fixture });
  assert.equal(missing.outcome, "exited");
  assert.notEqual(missing.exit, 3);

  /* Nothing outside the directory is readable, and with no fixture there is no path at
   * all for the guest to reach. */
  const outside = run(image, { argv: ["/etc/passwd"], fixtureDir: fixture });
  assert.equal(outside.outcome, "exited");
  assert.notEqual(outside.exit, 3);

  const noFixture = run(image, { argv: [dir + "/in.txt"] });
  assert.equal(noFixture.outcome, "exited");
  assert.notEqual(noFixture.exit, 3);
  assert.equal(noFixture.fixture, null);
});

test("--allow-syscalls declares exactly the syscalls the guest may issue", () => {
  const refused = run(elfImage({ codeHex: GETPID }));
  assert.equal(refused.outcome, "seccomp");
  assert.deepEqual(refused.syscalls.declared, [
    "read", "write", "writev", "open", "openat", "close", "lseek", "fstat",
    "dup", "dup2", "dup3", "fcntl", "newfstatat", "getdents64", "readlinkat",
    "mmap", "munmap", "mprotect", "brk",
    "arch_prctl", "set_tid_address", "set_robust_list", "rseq", "prlimit64", "getrandom",
    "futex", "rt_sigreturn", "ioctl", "exit", "exit_group",
  ]);

  const allowed = run(elfImage({ codeHex: GETPID }), { allowSyscalls: "getpid,exit_group" });
  assert.equal(allowed.outcome, "exited");
  assert.equal(allowed.exit, 0);
  assert.deepEqual(allowed.syscalls.declared, ["getpid", "exit_group"]);
});

test("--allow-syscalls refuses a name it does not know", () => {
  const reply = runElf(request(elfImage({ codeHex: EXIT_42 }), { allowSyscalls: "read,teleport" }));
  assert.equal(reply.error, "unknown-syscall");
  assert.match(reply.detail, /teleport/);
});

test("--max-code raises the ceiling a whole program needs", () => {
  /* 200 KiB of slack bytes before the entry, which is larger than the leaf ceiling. */
  const big: Uint8Array = elfImage({ codeHex: EXIT_42, codePrefix: 200 * 1024 });
  const refused = runElf(request(big, { maxCode: 65536 }));
  assert.equal(refused.error, "elf-too-large");

  const ran = runElf(request(big, { maxCode: 1024 * 1024 }));
  assert.equal(ran.error, "", ran.detail);
  assert.equal(ran.run.exit, 42);
});

test("an image that is not a static executable is refused, and nothing runs", () => {
  const good: Uint8Array = elfImage({ codeHex: EXIT_42 });

  const magic = runElf(request(patched(good, 1, [0x46])));
  assert.equal(magic.error, "elf-magic");

  /* e_type 3 is ET_DYN: a position-dependent base would mean choosing an address. */
  const dyn = runElf(request(patched(good, 16, [0x03, 0x00])));
  assert.equal(dyn.error, "elf-dynamic-base");

  /* A PT_INTERP header asks for a dynamic loader that this guest cannot have. */
  const withInterp = patched(good, 64, [0x03, 0x00, 0x00, 0x00]);
  const interp = runElf(request(withInterp));
  assert.equal(interp.error, "elf-interpreter");

  /* A segment that is not page-aligned would need its bytes moved to be mapped. */
  const unaligned = patched(good, 64 + 56 + 8, [0x08, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
  const shifted = runElf(request(unaligned));
  assert.equal(shifted.error, "elf-segment-unaligned");
});

function u64Bytes(value: bigint): number[] {
  const bytes: number[] = [];
  let v = value;
  for (let i = 0; i < 8; i++) {
    bytes.push(Number(v & 0xffn));
    v >>= 8n;
  }
  return bytes;
}

function patchPh(image: Uint8Array, index: number, fieldOffset: number, value: bigint): Uint8Array {
  return patched(image, 64 + index * 56 + fieldOffset, u64Bytes(value));
}

test("crafted segment bounds that wrap or overlap are refused, and valid shifted segments run", () => {
  const good: Uint8Array = elfImage({ codeHex: EXIT_42, dataHex: "01" });

  /* Positive check: a segment with matching non-zero page offsets runs at its exact address. */
  const shiftedCode: Uint8Array = elfImage({ codeHex: EXIT_42, codePrefix: 0x800, dataHex: "01" });
  const nonZeroPageOff: Uint8Array = patchPh(
    patchPh(
      patchPh(
        patchPh(shiftedCode, 1, 8, 0x1800n),
        1,
        16,
        0x401800n,
      ),
      1,
      32,
      BigInt(EXIT_42.length / 2),
    ),
    1,
    40,
    BigInt(EXIT_42.length / 2),
  );
  const shiftedResult = run(nonZeroPageOff);
  assert.equal(shiftedResult.outcome, "exited");
  assert.equal(shiftedResult.exit, 42);

  /* p_memsz wrapping page_off + mem_size + PAGE - 1 with a larger file span. */
  const bigCode: Uint8Array = elfImage({ codeHex: EXIT_42, codePrefix: 0x4800, dataHex: "01" });
  const wrappedWithPageOff: Uint8Array = patched(
    patchPh(
      patchPh(
        patchPh(
          patchPh(bigCode, 1, 8, 0x1800n),
          1,
          16,
          0x401800n,
        ),
        1,
        32,
        0x4000n,
      ),
      1,
      40,
      0xffffffffffffffffn,
    ),
    24,
    u64Bytes(0x401800n),
  );
  assert.equal(runElf(request(wrappedWithPageOff)).error, "elf-segment");

  /* p_memsz wrapping during page rounding when page_off is zero. */
  const wrappedRoundUp: Uint8Array = patchPh(good, 1, 40, 0xfffffffffffff800n);
  assert.equal(runElf(request(wrappedRoundUp)).error, "elf-segment");

  /* p_vaddr + seg.len wrapping past 2^64. */
  const wrappedVaddr: Uint8Array = patched(
    patchPh(
      patchPh(good, 1, 16, 0xfffffffffffff000n),
      1,
      40,
      0x2000n,
    ),
    24,
    u64Bytes(0xfffffffffffff000n),
  );
  assert.equal(runElf(request(wrappedVaddr)).error, "elf-segment");

  /* p_offset + p_filesz wrapping past 2^64. */
  const wrappedFileOff: Uint8Array = patchPh(
    patchPh(
      patchPh(good, 1, 8, 0xfffffffffffff000n),
      1,
      32,
      0x2000n,
    ),
    1,
    40,
    0x2000n,
  );
  assert.equal(runElf(request(wrappedFileOff)).error, "elf-segment");

  /* e_phoff + e_phnum * e_phentsize wrapping past 2^64. */
  const wrappedPhoff: Uint8Array = patched(good, 32, u64Bytes(0xffffffffffffffe0n));
  assert.equal(runElf(request(wrappedPhoff)).error, "elf-header-short");

  /* A segment targeting the null page is refused. */
  const nullPage: Uint8Array = patchPh(good, 0, 16, 0n);
  assert.equal(runElf(request(nullPage)).error, "elf-segment");

  /* Cumulative segment sizes wrapping past 2^64 across segments. */
  const wrappedTotal: Uint8Array = patchPh(
    patchPh(good, 0, 40, 0x9000000000000000n),
    2,
    40,
    0x9000000000000000n,
  );
  assert.equal(runElf(request(wrappedTotal)).error, "elf-segment");

  /* Two non-entry segments overlapping in virtual address space are refused. */
  const nonEntryOverlap: Uint8Array = patched(
    patchPh(
      patchPh(good, 0, 40, 0x3000n),
      1,
      16,
      0x405000n,
    ),
    24,
    u64Bytes(0x405000n),
  );
  assert.equal(runElf(request(nonEntryOverlap)).error, "elf-segment-overlap");

  /* An entry segment overlapping another segment is refused. */
  const entryOverlap: Uint8Array = patchPh(good, 0, 40, 0x2000n);
  assert.equal(runElf(request(entryOverlap)).error, "elf-segment-overlap");

  /* argv count accounts for argv[0] so 255 extra values run and 256 are refused. */
  const maxExtra: string[] = Array.from({ length: 255 }, (_, i) => String(i));
  const atLimit = run(elfImage({ codeHex: EXIT_ARGC }), { argv: maxExtra });
  assert.equal(atLimit.outcome, "exited");
  assert.equal(atLimit.argv.length, 256);

  const overLimit: string[] = Array.from({ length: 256 }, (_, i) => String(i));
  assert.equal(runElf(request(elfImage({ codeHex: EXIT_ARGC }), { argv: overLimit })).error, "too-many-arguments");
});

/* ---- triage ---------------------------------------------------------- */

test("a fault in a whole program names its class, its region, and the stack", () => {
  const nullDeref = run(elfImage({ codeHex: READ_NULL }));
  assert.equal(nullDeref.outcome, "fault");
  assert.equal(nullDeref.faultClass, "null-near-deref");
  assert.equal(nullDeref.fault?.addr, "0x0");

  const codeWrite = run(elfImage({ codeHex: WRITE_CODE }));
  assert.equal(codeWrite.outcome, "fault");
  assert.equal(codeWrite.faultClass, "code-write-wx");
  assert.equal(codeWrite.faultRegion?.name, "text");

  const guard = run(elfImage({ codeHex: HIT_STACK_GUARD }));
  assert.equal(guard.outcome, "fault");
  assert.equal(guard.faultClass, "stack-guard-overflow");
  assert.equal(guard.faultRegion?.name, "stack-guard");

  assert.equal(nullDeref.fault?.stackDump.length, 128);
  assert.equal(nullDeref.fault?.stackDumpBase, nullDeref.fault?.registers.rsp);
});

test("run-elf prints one JSON verdict, exits 1 on a fault, and names the source line", () => {
  const image: Uint8Array = elfImage({ codeHex: READ_NULL });
  const elfPath: string = elfFile("null.bin", image);
  /* The same bytes as a hex source, so a faulting image offset lands on a line with a
   * label and an author comment. */
  const hexLines: string[] = [];
  for (let offset = 0; offset < image.length; offset += 16) {
    const chunk: string[] = [];
    for (let i = offset; i < Math.min(offset + 16, image.length); i++) {
      chunk.push((image[i] as number).toString(16).padStart(2, "0"));
    }
    const annotation: string = offset === 0 ? " ; image: the whole static image" : offset === 0x1000 ? " ; entry:" : "";
    hexLines.push(chunk.join(" ") + annotation);
  }
  const sourcePath: string = join(scratch, "null.hex");
  writeFileSync(sourcePath, hexLines.join("\n") + "\n");

  const faulted = runCli(["run-elf", "--unverified", "--elf", elfPath, "--json"]);
  assert.equal(faulted.status, 1);
  const verdict = JSON.parse(faulted.stdout) as Record<string, unknown>;
  assert.equal(verdict.outcome, "fault");
  assert.equal(verdict.faultClass, "null-near-deref");

  const sourced = runCli(["run-elf", "--unverified", "--elf", elfPath, "--source", sourcePath, "--json"]);
  assert.equal(sourced.status, 1);
  const named = JSON.parse(sourced.stdout) as {
    source: { file: string; line: number; label: string | null; offset: number; authorComment: string; contextLines: { line: number; text: string }[] };
  };
  assert.equal(named.source.file, sourcePath);
  /* The fault is in the code segment: its image offset is CODE_OFFSET plus the faulting
   * instruction's own offset inside the segment. */
  assert.equal(named.source.offset, 0x1000);
  assert.equal(named.source.line, 0x1000 / 16 + 1);
  assert.equal(named.source.label, "entry");
  assert.ok(named.source.contextLines.length > 0);
});

test("run-elf refuses an image it cannot read", () => {
  const missing = runCli(["run-elf", "--elf", join(scratch, "absent.bin"), "--json"]);
  assert.equal(missing.status, 2);
  const reply = JSON.parse(missing.stderr) as { ok: boolean; error: string };
  assert.equal(reply.ok, false);
  assert.equal(reply.error, "elf-unreadable");

  const usage = runCli(["run-elf", "--json"]);
  assert.equal(usage.status, 2);
});

test("run-elf verifies the image against its project, and runs neither a refused image nor one with no project", () => {
  const dir: string = join(scratch, "verified-project");
  const created = runCli(["new", dir, "--json"]);
  assert.equal(created.status, 0, created.stdout + created.stderr);
  const spec = JSON.parse(created.stdout) as { range_offset: number };
  const appPath: string = join(dir, "app");

  /* The project is named on the command line and never taken from the image's own
   * directory: an image beside a project.json still needs --project, so an untrusted image
   * cannot supply the ranges that decide whether it passes. */
  const unnamed = runCli(["run-elf", "--elf", appPath, "--stdin-hex", "6162", "--json"]);
  assert.equal(unnamed.status, 2);
  assert.equal(unnamed.stdout, "");
  assert.equal((JSON.parse(unnamed.stderr) as { error: string }).error, "no-project");

  /* A named project verifies the image, and the report says so. */
  const verified = runCli(["run-elf", "--elf", appPath, "--project", dir, "--stdin-hex", "6162", "--json"]);
  assert.equal(verified.status, 0, verified.stdout + verified.stderr);
  const verifiedReport = JSON.parse(verified.stdout) as { verified: boolean; stdout: string };
  assert.equal(verifiedReport.verified, true);
  assert.equal(Buffer.from(verifiedReport.stdout, "hex").toString("utf8"), "2\n");

  /* --project also verifies an image that sits somewhere else. */
  const elsewhere: string = elfFile("verified-copy.bin", readFileSync(appPath));
  const named = runCli(["run-elf", "--elf", elsewhere, "--project", dir, "--stdin-hex", "61", "--json"]);
  assert.equal(named.status, 0, named.stdout + named.stderr);
  assert.equal((JSON.parse(named.stdout) as { verified: boolean }).verified, true);

  /* Naming a project and asking to skip verification at once is a usage error, so a flag
   * in a wrapper script cannot turn a verified run into an unverified one. */
  const both = runCli(["run-elf", "--elf", appPath, "--project", dir, "--unverified", "--json"]);
  assert.equal(both.status, 2);
  assert.equal(both.stdout, "");
  const bothReply = JSON.parse(both.stderr) as { error: string; detail: string };
  assert.equal(bothReply.error, "usage");
  assert.match(bothReply.detail, /--project/);
  assert.match(bothReply.detail, /--unverified/);

  /* Two bytes of `ud2` replace the start of the leaf, which the verifier refuses as inline
   * data. The refusal is the one `verify-elf` prints for the same image, and nothing runs. */
  const damaged: Uint8Array = new Uint8Array(readFileSync(appPath));
  damaged[spec.range_offset] = 0x0f;
  damaged[spec.range_offset + 1] = 0x0b;
  writeFileSync(appPath, damaged);

  const staticVerdict = runCli(["verify-elf", "--elf", appPath, "--project", dir, "--json"]);
  assert.equal(staticVerdict.status, 1);
  const refused = runCli(["run-elf", "--elf", appPath, "--project", dir, "--json"]);
  assert.equal(refused.status, 1);
  assert.equal(refused.stderr, "");
  assert.deepEqual(JSON.parse(refused.stdout), JSON.parse(staticVerdict.stdout));

  /* --unverified is the lab escape: the same image runs, and the report says it was
   * never verified. The leaf traps, so the run ends in a fault rather than an exit. */
  const skipped = runCli(["run-elf", "--unverified", "--elf", appPath, "--json"]);
  assert.equal(skipped.status, 1);
  const skippedReport = JSON.parse(skipped.stdout) as { verified: boolean; outcome: string; signalName: string };
  assert.equal(skippedReport.verified, false);
  assert.equal(skippedReport.outcome, "fault");
  assert.equal(skippedReport.signalName, "SIGILL");

  /* A hand-written image with no project at all cannot be verified, so it is refused
   * before it runs, and the refusal names both ways forward. */
  const bare: string = elfFile("bare.elf", elfImage({ codeHex: EXIT_42 }));
  const noProject = runCli(["run-elf", "--elf", bare, "--json"]);
  assert.equal(noProject.status, 2);
  assert.equal(noProject.stdout, "");
  const noProjectReply = JSON.parse(noProject.stderr) as { ok: boolean; error: string; detail: string };
  assert.equal(noProjectReply.ok, false);
  assert.equal(noProjectReply.error, "no-project");
  assert.match(noProjectReply.detail, /--project/);
  assert.match(noProjectReply.detail, /--unverified/);

  const bareRun = runCli(["run-elf", "--unverified", "--elf", bare, "--json"]);
  assert.equal(bareRun.status, 0, bareRun.stdout + bareRun.stderr);
  const bareReport = JSON.parse(bareRun.stdout) as { exit: number; verified: boolean };
  assert.equal(bareReport.exit, 42);
  assert.equal(bareReport.verified, false);
});

test("the whole-program path reads no leaf decoder", () => {
  /* A2 must not depend on decode-x64.ts or oracle-x64.ts: the helper maps bytes and the
   * host reports them. This is a source-level check of that constraint. */
  const hostDir: string = join(ROOT, "src", "host");
  const names: string[] = ["cli.ts", "guest-exec.ts", "protocol.ts", "runner.ts", "fault-class.ts", "source-json.ts", "trace-diff.ts"];
  for (const name of names) {
    const text: string = readFileSync(join(hostDir, name), "utf8");
    assert.equal(text.includes("decode-x64"), false, name + " imports the leaf decoder");
    assert.equal(text.includes("oracle-x64"), false, name + " imports the oracle decoder");
  }
  const helper: string = readFileSync(join(ROOT, "native", "guest-exec.c"), "utf8");
  assert.equal(helper.includes("PTRACE_POKETEXT"), false, "the helper never writes a guest byte");
  const archX64: string = readFileSync(join(ROOT, "native", "guest-arch-x64.h"), "utf8");
  assert.equal(archX64.includes("PTRACE_POKETEXT"), false, "the x64 arch header never writes a guest byte");
});

test("default ELF syscalls cannot rewrite supervisor-shared metadata via mprotect", () => {
  /* mprotect(0x50000000, 4096, PROT_READ|PROT_WRITE), then write entry=0xdeadbeef and
   * region_count=0 into the shared metadata page at 0x50000000, then exit_group(0). */
  const REWRITE_SHARED_METADATA: string =
    "b80a000000" + // mov eax, 10 (SYS_mprotect)
    "bf00000050" + // mov edi, 0x50000000 (SHARE_BASE)
    "be00100000" + // mov esi, 4096
    "ba03000000" + // mov edx, PROT_READ|PROT_WRITE
    "0f05" + // syscall
    "bf00000050" + // mov edi, 0x50000000
    "c74730efbeadde" + // mov dword [rdi+48], 0xdeadbeef (entry lo)
    "c7473400000000" + // mov dword [rdi+52], 0 (entry hi)
    "c7476000000000" + // mov dword [rdi+96], 0 (region_count)
    "b8e7000000" + // mov eax, 231 (SYS_exit_group)
    "31ff" + // xor edi, edi
    "0f05"; // syscall

  const attempt = run(elfImage({ codeHex: REWRITE_SHARED_METADATA }));
  assert.equal(attempt.outcome, "fault", "writing to SHARE_BASE must fault once unmapped");
  assert.equal(attempt.signalName, "SIGSEGV");
  assert.equal(attempt.entry, "0x401000", "supervisor entry metadata must remain intact");
  assert.ok(attempt.regions.length > 0, "supervisor region table must remain intact");
});
