/**
 * Memory peek (`--peek`), stack word dump (`--stack-words`), and stack sizing (`--stack-bytes`)
 * tests for `zero run-leaf` and `zero trace-leaf` across native Linux x86-64 `guest-exec` and
 * the built-in AArch64 emulator (`arm64-emu`), run under both Node 24 and `scriptc --strict`.
 */
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import test from "node:test";

import {
  MAX_DEBUG_PEEKS,
  MAX_DEBUG_PEEK_BYTES,
  MAX_DEBUG_STACK_BYTES,
  MAX_DEBUG_STACK_WORDS,
  MIN_DEBUG_STACK_BYTES,
  parseGuestDebugPeekSpec,
  parseGuestDebugStackBytes,
  parseGuestDebugStackWords,
  validateGuestDebugMemoryOptions,
} from "../src/host/guest-debug.ts";
import { DEFAULT_LIMITS, guestArguments, type GuestRequest } from "../src/host/guest-exec.ts";
import { ROOT, runCli } from "./harness.ts";

function runCliWithEnv(
  args: readonly string[],
  envOverrides: Record<string, string>,
): { status: number; stdout: string; stderr: string } {
  const zeroBin = process.env["ZERO_BIN"] ?? "";
  const env: NodeJS.ProcessEnv = { ...process.env, ...envOverrides };
  const res =
    zeroBin !== ""
      ? spawnSync(zeroBin, args, { cwd: ROOT, encoding: "utf8", env })
      : spawnSync(process.execPath, ["src/cli.ts", ...args], { cwd: ROOT, encoding: "utf8", env });
  return {
    status: res.status ?? -1,
    stdout: res.stdout ?? "",
    stderr: res.stderr ?? "",
  };
}

const CAN_RUN_NATIVE_X64 = process.platform === "linux" && process.arch === "x64";

/**
 * Verified x86-64 leaf:
 *   0:  48 83 ec 10                      sub rsp, 16
 *   4:  48 b8 88 77 66 55 44 33 22 11    mov rax, 0x1122334455667788
 *  14:  48 89 04 24                      mov [rsp], rax
 *  18:  48 c7 44 24 08 78 56 34 12       mov qword [rsp+8], 0x12345678
 *  27:  48 83 c4 10                      add rsp, 16
 *  31:  c3                               ret
 */
const X64_STACK_LEAF = "4883ec1048b888776655443322114889042448c7442408785634124883c410c3";

/**
 * Unverified x86-64 leaf that writes 0x1122334455667788 to [rsp] then traps with `ud2`:
 *   0:  48 83 ec 10                      sub rsp, 16
 *   4:  48 b8 88 77 66 55 44 33 22 11    mov rax, 0x1122334455667788
 *  14:  48 89 04 24                      mov [rsp], rax
 *  18:  0f 0b                            ud2
 */
const X64_FAULT_LEAF = "4883ec1048b88877665544332211488904240f0b";

/**
 * AArch64 leaf:
 *   0:  ff 43 00 d1   sub sp, sp, #16
 *   4:  e1 03 00 f9   str x1, [sp]
 *   8:  ff 43 00 91   add sp, sp, #16
 *  12:  e0 03 01 aa   mov x0, x1
 *  16:  c0 03 5f d6   ret
 */
const ARM64_STACK_LEAF = "ff4300d1e10300f9ff430091e00301aac0035fd6";

/**
 * Unverified AArch64 leaf that writes x1 to [sp] then executes `brk #0`:
 *   0:  ff 43 00 d1   sub sp, sp, #16
 *   4:  e1 03 00 f9   str x1, [sp]
 *   8:  00 00 20 d4   brk #0
 */
const ARM64_TRAP_LEAF = "ff4300d1e10300f9000020d4";

type LeafReport = {
  ok: boolean;
  outcome: string;
  result: string;
  resultDec: string;
  verified: boolean;
  steps: number;
  trace: { offset: number }[];
  addresses: { code: string; input: string; stackTop: string };
  limits: { stackBytes: number };
  regions: { name: string; base: string; size: number; perms: string }[];
  hwHits: { slot: number; kind: string; offset: number | null }[];
  peeks: { addr: string; requested: number; bytesHex: string }[];
  stackWords: string[];
};

test("shared guest-debug memory parsers, guestArguments plumbing, and CLI help flag allowlists", () => {
  const okPeek = parseGuestDebugPeekSpec("0x30010fe8:16");
  assert.equal(okPeek.ok, true);
  if (okPeek.ok) {
    assert.equal(okPeek.peek.addr, 0x30010fe8);
    assert.equal(okPeek.peek.len, 16);
  }
  const tooBig = parseGuestDebugPeekSpec("0x1000:" + String(MAX_DEBUG_PEEK_BYTES + 1));
  assert.equal(tooBig.ok, false);
  if (!tooBig.ok) assert.equal(tooBig.code, "peek-too-large");

  assert.equal(parseGuestDebugStackWords("0").ok, true);
  assert.equal(parseGuestDebugStackWords(String(MAX_DEBUG_STACK_WORDS)).ok, true);
  assert.equal(parseGuestDebugStackWords(String(MAX_DEBUG_STACK_WORDS + 1)).ok, false);

  assert.equal(parseGuestDebugStackBytes(String(MIN_DEBUG_STACK_BYTES)).ok, true);
  assert.equal(parseGuestDebugStackBytes(String(MAX_DEBUG_STACK_BYTES)).ok, true);
  assert.equal(parseGuestDebugStackBytes(String(MIN_DEBUG_STACK_BYTES - 1)).ok, false);
  assert.equal(parseGuestDebugStackBytes(String(MAX_DEBUG_STACK_BYTES + 1)).ok, false);

  assert.equal(
    validateGuestDebugMemoryOptions({
      peeks: [{ addr: 0x30010fe8, len: 16 }],
      stackWords: 4,
      stackBytes: 131072,
    }).ok,
    true,
  );

  const req: GuestRequest = {
    code: new Uint8Array([0x31, 0xc0, 0xc3]),
    stdin: new Uint8Array(0),
    limits: DEFAULT_LIMITS,
    trace: false,
    maxSteps: 16,
    unverified: false,
    requireNamespaces: true,
    peeks: [
      { addr: 0x30010fe8, len: 8 },
      { addr: 0x20001ff0, len: 16 },
    ],
    stackWords: 4,
    stackBytes: 131072,
  };
  const argv = guestArguments(req, "code.bin", "stdin.bin");
  assert.equal(argv[argv.indexOf("--stack-bytes") + 1], "131072");
  assert.equal(argv[argv.indexOf("--stack-words") + 1], "4");
  const peekIdx = argv.indexOf("--peek");
  assert.ok(peekIdx >= 0);
  assert.equal(argv[peekIdx + 1], "0x30010fe8:8");
  assert.equal(argv[argv.lastIndexOf("--peek") + 1], "0x20001ff0:16");

  const plain = guestArguments(
    { ...req, peeks: undefined, stackWords: undefined, stackBytes: undefined },
    "code.bin",
    "stdin.bin",
  );
  assert.equal(plain.includes("--peek"), false);
  assert.equal(plain.includes("--stack-words"), false);
  assert.equal(plain.includes("--stack-bytes"), false);

  for (const cmd of ["run-leaf", "trace-leaf"]) {
    const help = runCli([cmd, "--help", "--json"]);
    assert.equal(help.status, 0, help.stderr);
    const parsed = JSON.parse(help.stdout) as { ok: boolean; flags: string[] };
    assert.equal(parsed.ok, true);
    assert.ok(parsed.flags.includes("--peek"), `${cmd} help missing --peek`);
    assert.ok(parsed.flags.includes("--stack-words"), `${cmd} help missing --stack-words`);
    assert.ok(parsed.flags.includes("--stack-bytes"), `${cmd} help missing --stack-bytes`);
  }
});

test("run-leaf and trace-leaf (--target linux-aarch64): --peek, --stack-words, and --stack-bytes", () => {
  // 1. Clean return without breakpoint: --peek reads scratch stack slot and input, --stack-words reads top stack words.
  const ret = runCli([
    "run-leaf",
    "--target", "linux-aarch64",
    "--unverified",
    "--code-hex", ARM64_STACK_LEAF,
    "--stdin-hex", "616263",
    "--peek", "0x3000fff0:8",
    "--peek", "0x20000ffe:8",
    "--peek", "0xdead0000:16",
    "--stack-words", "2",
    "--json",
  ]);
  assert.equal(ret.status, 0, ret.stdout + ret.stderr);
  const retJson = JSON.parse(ret.stdout) as LeafReport;
  assert.equal(retJson.ok, true);
  assert.equal(retJson.outcome, "returned");
  assert.equal(retJson.resultDec, "3");
  assert.equal(retJson.peeks.length, 3);
  assert.deepEqual(retJson.peeks[0], { addr: "0x3000fff0", requested: 8, bytesHex: "0300000000000000" });
  // Crosses into PROT_NONE input-guard at 0x20001000: must stop cleanly at 2 mapped bytes ("bc").
  assert.deepEqual(retJson.peeks[1], { addr: "0x20000ffe", requested: 8, bytesHex: "6263" });
  // Unmapped address: empty hex, never 0xff.
  assert.deepEqual(retJson.peeks[2], { addr: "0xdead0000", requested: 16, bytesHex: "" });
  assert.deepEqual(retJson.stackWords, ["0x3", "0x0"]);

  // 2. Breakpoint before epilogue (`--break-offset 8`): captures live frame at SP + trace-leaf records steps.
  const bp = runCli([
    "trace-leaf",
    "--target", "linux-aarch64",
    "--unverified",
    "--code-hex", ARM64_STACK_LEAF,
    "--stdin-hex", "61626364",
    "--break-offset", "8",
    "--peek", "0x3000fff0:8",
    "--stack-words", "2",
    "--json",
  ]);
  assert.equal(bp.status, 0, bp.stdout + bp.stderr);
  const bpJson = JSON.parse(bp.stdout) as LeafReport;
  assert.equal(bpJson.ok, true);
  assert.equal(bpJson.steps, 5);
  assert.equal(bpJson.hwHits.length, 1);
  assert.deepEqual(bpJson.peeks, [{ addr: "0x3000fff0", requested: 8, bytesHex: "0400000000000000" }]);
  assert.deepEqual(bpJson.stackWords, ["0x4", "0x0"]);

  // 3. Peeking a watched address MUST NOT emit spurious watchpoint events!
  const watched = runCli([
    "run-leaf",
    "--target", "linux-aarch64",
    "--unverified",
    "--code-hex", ARM64_STACK_LEAF,
    "--stdin-hex", "6162",
    "--watch-addr", "0x3000fff0:8:rw",
    "--peek", "0x3000fff0:8",
    "--stack-words", "2",
    "--json",
  ]);
  assert.equal(watched.status, 0, watched.stdout + watched.stderr);
  const watchedJson = JSON.parse(watched.stdout) as LeafReport;
  assert.equal(watchedJson.hwHits.length, 1);
  assert.deepEqual(watchedJson.peeks, [{ addr: "0x3000fff0", requested: 8, bytesHex: "0200000000000000" }]);
  assert.deepEqual(watchedJson.stackWords, ["0x2", "0x0"]);

  // 4. Trap/fault captures peeks and stackWords at the faulting SP.
  const trapped = runCli([
    "run-leaf",
    "--target", "linux-aarch64",
    "--unverified",
    "--code-hex", ARM64_TRAP_LEAF,
    "--stdin-hex", "6162636465",
    "--peek", "0x3000fff0:8",
    "--stack-words", "2",
    "--json",
  ]);
  assert.equal(trapped.status, 1);
  const trappedJson = JSON.parse(trapped.stdout) as LeafReport;
  assert.equal(trappedJson.outcome, "trap");
  assert.deepEqual(trappedJson.peeks, [{ addr: "0x3000fff0", requested: 8, bytesHex: "0500000000000000" }]);
  assert.deepEqual(trappedJson.stackWords, ["0x5", "0x0"]);

  // 5. --stack-bytes resizes the leaf stack and shifts stackTop cleanly.
  const bigStack = runCli([
    "run-leaf",
    "--target", "linux-aarch64",
    "--unverified",
    "--code-hex", ARM64_STACK_LEAF,
    "--stdin-hex", "616263",
    "--stack-bytes", "131072",
    "--peek", "0x3001fff0:8",
    "--stack-words", "0",
    "--json",
  ]);
  assert.equal(bigStack.status, 0, bigStack.stdout + bigStack.stderr);
  const bigJson = JSON.parse(bigStack.stdout) as LeafReport;
  assert.equal(bigJson.limits.stackBytes, 131072);
  assert.equal(bigJson.addresses.stackTop, "0x30020000");
  const stackReg = bigJson.regions.find((r) => r.name === "stack");
  assert.equal(stackReg?.size, 131072);
  assert.deepEqual(bigJson.peeks, [{ addr: "0x3001fff0", requested: 8, bytesHex: "0300000000000000" }]);
  assert.deepEqual(bigJson.stackWords, []);

  // 6. Auto-compact (`ZERO_OUTPUT=compact`) falls back to full JSON when --peek or --stack-words is passed.
  const autoFull = runCliWithEnv(
    [
      "run-leaf",
      "--target", "linux-aarch64",
      "--unverified",
      "--code-hex", ARM64_STACK_LEAF,
      "--stdin-hex", "61",
      "--peek", "0x3000fff0:8",
    ],
    { ZERO_OUTPUT: "compact" },
  );
  assert.equal(autoFull.status, 0, autoFull.stdout + autoFull.stderr);
  const autoFullJson = JSON.parse(autoFull.stdout) as LeafReport;
  assert.deepEqual(autoFullJson.peeks, [{ addr: "0x3000fff0", requested: 8, bytesHex: "0100000000000000" }]);
});

test(
  "run-leaf and trace-leaf (linux-x86_64 native): --peek, --stack-words, and --stack-bytes",
  { skip: !CAN_RUN_NATIVE_X64 },
  () => {
    // 1. Clean return without breakpoint: --peek reads scratch stack & guard-bounded input, --stack-words reads top words.
    const ret = runCli([
      "run-leaf",
      "--profile", "zerolang-func-v2",
      "--code-hex", X64_STACK_LEAF,
      "--stdin-hex", "61626364",
      "--peek", "0x30010fe8:16",
      "--peek", "0x20001ffe:8",
      "--peek", "0xdead0000:16",
      "--stack-words", "3",
      "--json",
    ]);
    assert.equal(ret.status, 0, ret.stdout + ret.stderr);
    const retJson = JSON.parse(ret.stdout) as LeafReport;
    assert.equal(retJson.ok, true);
    assert.equal(retJson.verified, true);
    assert.equal(retJson.outcome, "returned");
    assert.equal(retJson.peeks.length, 3);
    assert.deepEqual(retJson.peeks[0], {
      addr: "0x30010fe8",
      requested: 16,
      bytesHex: "88776655443322117856341200000000",
    });
    // Crosses into PROT_NONE input-guard at 0x20002000: must stop cleanly at 2 mapped bytes ("cd").
    assert.deepEqual(retJson.peeks[1], { addr: "0x20001ffe", requested: 8, bytesHex: "6364" });
    // Unmapped address: empty hex, never 0xff.
    assert.deepEqual(retJson.peeks[2], { addr: "0xdead0000", requested: 16, bytesHex: "" });
    assert.equal(retJson.stackWords.length, 3);
    assert.equal(retJson.stackWords[0], "0x1122334455667788");
    assert.equal(retJson.stackWords[1], "0x12345678");

    // 2. trace-leaf + --break-offset 27 (before epilogue): captures live SP frame + trace.
    const traced = runCli([
      "trace-leaf",
      "--profile", "zerolang-func-v2",
      "--code-hex", X64_STACK_LEAF,
      "--break-offset", "27",
      "--peek", "0x30010fe8:8",
      "--stack-words", "2",
      "--json",
    ]);
    assert.equal(traced.status, 0, traced.stdout + traced.stderr);
    const tracedJson = JSON.parse(traced.stdout) as LeafReport;
    assert.equal(tracedJson.ok, true);
    assert.equal(tracedJson.steps, 6);
    assert.equal(tracedJson.hwHits.length, 1);
    assert.deepEqual(tracedJson.peeks, [{ addr: "0x30010fe8", requested: 8, bytesHex: "8877665544332211" }]);
    assert.deepEqual(tracedJson.stackWords, ["0x1122334455667788", "0x12345678"]);

    // 3. Peeking a watched address MUST NOT emit spurious watchpoint events!
    const watched = runCli([
      "run-leaf",
      "--profile", "zerolang-func-v2",
      "--code-hex", X64_STACK_LEAF,
      "--watch-addr", "0x30010fe8:8:rw",
      "--peek", "0x30010fe8:8",
      "--stack-words", "1",
      "--json",
    ]);
    assert.equal(watched.status, 0, watched.stdout + watched.stderr);
    const watchedJson = JSON.parse(watched.stdout) as LeafReport;
    assert.equal(watchedJson.hwHits.length, 1);
    assert.deepEqual(watchedJson.peeks, [{ addr: "0x30010fe8", requested: 8, bytesHex: "8877665544332211" }]);
    assert.deepEqual(watchedJson.stackWords, ["0x1122334455667788"]);

    // 4. Faulting leaf captures peeks and stackWords at the faulting SP.
    const faulted = runCli([
      "run-leaf",
      "--unverified",
      "--code-hex", X64_FAULT_LEAF,
      "--peek", "0x30010fe8:8",
      "--stack-words", "1",
      "--json",
    ]);
    assert.equal(faulted.status, 1);
    const faultJson = JSON.parse(faulted.stdout) as LeafReport;
    assert.equal(faultJson.outcome, "fault");
    assert.deepEqual(faultJson.peeks, [{ addr: "0x30010fe8", requested: 8, bytesHex: "8877665544332211" }]);
    assert.deepEqual(faultJson.stackWords, ["0x1122334455667788"]);

    // 5. --stack-bytes resizes the leaf stack and shifts stackTop cleanly.
    const bigStack = runCli([
      "run-leaf",
      "--profile", "zerolang-func-v2",
      "--code-hex", X64_STACK_LEAF,
      "--stack-bytes", "131072",
      "--peek", "0x30020fe8:8",
      "--stack-words", "0",
      "--json",
    ]);
    assert.equal(bigStack.status, 0, bigStack.stdout + bigStack.stderr);
    const bigJson = JSON.parse(bigStack.stdout) as LeafReport;
    assert.equal(bigJson.limits.stackBytes, 131072);
    assert.equal(bigJson.addresses.stackTop, "0x30021000");
    const stackReg = bigJson.regions.find((r) => r.name === "stack");
    assert.equal(stackReg?.size, 131072);
    assert.deepEqual(bigJson.peeks, [{ addr: "0x30020fe8", requested: 8, bytesHex: "8877665544332211" }]);
    assert.deepEqual(bigJson.stackWords, []);

    // 6. --stack-bytes exceeding --rss-bytes fails closed with rss-limit-exceeded.
    const overRss = runCli([
      "run-leaf",
      "--profile", "zerolang-func-v2",
      "--code-hex", X64_STACK_LEAF,
      "--stack-bytes", "33554432",
      "--json",
    ]);
    assert.equal(overRss.status, 2);
    assert.equal((JSON.parse(overRss.stderr) as { error: string }).error, "rss-limit-exceeded");

    // 7. Peeks into or across unrecorded PROT_NONE guard pages (upper stack guard, lower/upper code guard,
    // lower input guard) must stop cleanly at the readable region boundary and never fabricate zero bytes;
    // --stack-words must likewise stop at stackTop (3 words above sp=0x30010fe8, not 8).
    const guardRes = runCli([
      "run-leaf",
      "--profile", "zerolang-func-v2",
      "--code-hex", X64_STACK_LEAF,
      "--stdin-hex", "61626364",
      "--break-offset", "27",
      "--peek", "0x30011000:16",
      "--peek", "0x30010ffe:8",
      "--peek", "0x10000000:8",
      "--peek", "0x10002000:8",
      "--peek", "0x20000000:8",
      "--stack-words", "8",
      "--json",
    ]);
    assert.equal(guardRes.status, 0, guardRes.stdout + guardRes.stderr);
    const guardJson = JSON.parse(guardRes.stdout) as LeafReport;
    assert.equal(guardJson.peeks.length, 5);
    assert.deepEqual(guardJson.peeks[0], { addr: "0x30011000", requested: 16, bytesHex: "" });
    // Only the final 2 bytes of the mapped stack (0x30010ffe..0x30010fff) are readable before upper stack guard.
    assert.equal(guardJson.peeks[1]?.addr, "0x30010ffe");
    assert.equal(guardJson.peeks[1]?.requested, 8);
    assert.equal(guardJson.peeks[1]?.bytesHex.length, 4);
    assert.deepEqual(guardJson.peeks[2], { addr: "0x10000000", requested: 8, bytesHex: "" });
    assert.deepEqual(guardJson.peeks[3], { addr: "0x10002000", requested: 8, bytesHex: "" });
    assert.deepEqual(guardJson.peeks[4], { addr: "0x20000000", requested: 8, bytesHex: "" });
    assert.equal(guardJson.stackWords.length, 3);
    assert.equal(guardJson.stackWords[0], "0x1122334455667788");
    assert.equal(guardJson.stackWords[1], "0x12345678");
  },
);

test("run-leaf and trace-leaf fail closed on invalid --peek, --stack-words, --stack-bytes, and incompatible flags", () => {
  for (const cmd of ["run-leaf", "trace-leaf"]) {
    // --peek length past 256 B -> peek-too-large (exit 2)
    const tooLarge = runCli([cmd, "--code-hex", "31c0c3", "--peek", "0x30010fe8:257"]);
    assert.equal(tooLarge.status, 2);
    assert.equal((JSON.parse(tooLarge.stderr) as { error: string }).error, "peek-too-large");

    // --peek length 0 or malformed -> usage (exit 2)
    assert.equal(runCli([cmd, "--code-hex", "31c0c3", "--peek", "0x30010fe8:0"]).status, 2);
    assert.equal(runCli([cmd, "--code-hex", "31c0c3", "--peek", "bad-spec"]).status, 2);

    // More than MAX_DEBUG_PEEKS (16) -> usage (exit 2)
    const manyPeeks: string[] = [cmd, "--code-hex", "31c0c3"];
    for (let i = 0; i < MAX_DEBUG_PEEKS + 1; i++) {
      manyPeeks.push("--peek", "0x30010fe8:4");
    }
    assert.equal(runCli(manyPeeks).status, 2);

    // --stack-words out of range -> usage (exit 2)
    assert.equal(runCli([cmd, "--code-hex", "31c0c3", "--stack-words", "65"]).status, 2);
    assert.equal(runCli([cmd, "--code-hex", "31c0c3", "--stack-words", "-1"]).status, 2);
    assert.equal(runCli([cmd, "--code-hex", "31c0c3", "--stack-words", "abc"]).status, 2);

    // --stack-bytes out of range -> usage (exit 2)
    assert.equal(runCli([cmd, "--code-hex", "31c0c3", "--stack-bytes", "8192"]).status, 2);
    assert.equal(runCli([cmd, "--code-hex", "31c0c3", "--stack-bytes", "100000000"]).status, 2);
    assert.equal(runCli([cmd, "--code-hex", "31c0c3", "--stack-bytes", "notnum"]).status, 2);
  }

  // Combining --compact or --case with --peek / --stack-words fails closed (exit 2).
  assert.equal(runCli(["run-leaf", "--code-hex", "31c0c3", "--peek", "0x30010fe8:8", "--compact"]).status, 2);
  assert.equal(runCli(["run-leaf", "--code-hex", "31c0c3", "--stack-words", "4", "--compact"]).status, 2);
  assert.equal(runCli(["run-leaf", "--code-hex", "31c0c3", "--peek", "0x30010fe8:8", "--case", "=0"]).status, 2);
  assert.equal(runCli(["run-leaf", "--code-hex", "31c0c3", "--stack-words", "4", "--case", "=0"]).status, 2);
});
