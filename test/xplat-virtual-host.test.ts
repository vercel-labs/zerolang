import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { checkXplatIsolation } from "../scripts/check-xplat-isolation.ts";
import {
  HOST_ERRNO,
  HOST_OPEN_FLAGS,
  HOST_POLL_EVENTS,
  HOST_POLL_OP,
  HOST_SEEK_WHENCE,
  HOST_TRANSCRIPT_SCHEMA,
  HOST_UNLINK_FLAGS,
  PORTABLE_CAT_ARM64,
  PORTABLE_CAT_X64,
  PORTABLE_ECHO_ARM64,
  PORTABLE_ECHO_X64,
  VIRTUAL_HOST_LAYOUT,
  computeTranscriptDigest,
  packLinuxPortableElf,
  parseArm64PilotBytes,
  parsePilotBytes,
  replayArm64Transcript,
  runArm64PortableEmulated,
  slotOffset,
  verifyWriteSafety,
  type HostCallTranscript,
} from "../src/xplat/index.ts";

const CAN_RUN_LINUX_X64 = process.platform === "linux" && process.arch === "x64";

function le32(n: number): number[] {
  return [n & 0xff, (n >>> 8) & 0xff, (n >>> 16) & 0xff, (n >>> 24) & 0xff];
}

function armBl(pc: number, target: number): number[] {
  const imm26 = ((target - pc) >> 2) & 0x03ffffff;
  return le32((0x94000000 | imm26) >>> 0);
}

function armMovZ(rd: number, imm16: number, shift: 0 | 16 | 32 | 48 = 0): number[] {
  const hw = shift / 16;
  return le32((0xd2800000 | (hw << 21) | ((imm16 & 0xffff) << 5) | (rd & 31)) >>> 0);
}

function armMovK(rd: number, imm16: number, shift: 0 | 16 | 32 | 48): number[] {
  const hw = shift / 16;
  return le32((0xf2800000 | (hw << 21) | ((imm16 & 0xffff) << 5) | (rd & 31)) >>> 0);
}

function armMovReg(rd: number, rm: number): number[] {
  return le32((0xaa0003e0 | ((rm & 31) << 16) | (rd & 31)) >>> 0);
}

function armAddImm(rd: number, rn: number, imm12: number): number[] {
  return le32((0x91000000 | ((imm12 & 0xfff) << 10) | ((rn & 31) << 5) | (rd & 31)) >>> 0);
}

function armCmpImm(rn: number, imm12: number): number[] {
  return le32((0xf100001f | ((imm12 & 0xfff) << 10) | ((rn & 31) << 5)) >>> 0);
}

function armCmpReg(rn: number, rm: number): number[] {
  return le32((0xeb00001f | ((rm & 31) << 16) | ((rn & 31) << 5)) >>> 0);
}

function armSubReg(rd: number, rn: number, rm: number): number[] {
  return le32((0xcb000000 | ((rm & 31) << 16) | ((rn & 31) << 5) | (rd & 31)) >>> 0);
}

function armBcond(cond: number, byteDelta: number): number[] {
  const imm19 = (byteDelta >> 2) & 0x7ffff;
  return le32((0x54000000 | (imm19 << 5) | (cond & 0xf)) >>> 0);
}

function armLdrU64(rt: number, rn: number, byteOff: number): number[] {
  return le32((0xf9400000 | (((byteOff >> 3) & 0xfff) << 10) | ((rn & 31) << 5) | (rt & 31)) >>> 0);
}

function armStrU64(rt: number, rn: number, byteOff: number): number[] {
  return le32((0xf9000000 | (((byteOff >> 3) & 0xfff) << 10) | ((rn & 31) << 5) | (rt & 31)) >>> 0);
}

function armStrB(rt: number, rn: number, byteOff: number): number[] {
  return le32((0x39000000 | ((byteOff & 0xfff) << 10) | ((rn & 31) << 5) | (rt & 31)) >>> 0);
}

function armLdrU32(rt: number, rn: number, byteOff: number): number[] {
  return le32((0xb9400000 | (((byteOff >> 2) & 0xfff) << 10) | ((rn & 31) << 5) | (rt & 31)) >>> 0);
}

const COND_EQ = 0x0;
const COND_NE = 0x1;
const COND_LT = 0xb;

function emitAsciiStore(code: number[], baseReg: number, offset: number, text: string): void {
  for (let i = 0; i < text.length; i++) {
    code.push(...armMovZ(9, text.charCodeAt(i)));
    code.push(...armStrB(9, baseReg, offset + i));
  }
}

test("check-xplat-isolation confirms src/arm64/emu/ has zero imports from src/xplat/", () => {
  const report = checkXplatIsolation(process.cwd());
  assert.equal(report.ok, true, JSON.stringify(report));
  assert.equal(report.violations.length, 0);
  assert.deepEqual(report.xplatImporters, ["src/cli.ts"]);
});

test("OS-free portable arch-aarch64 pilots (cat, echo) pass write safety, match Linux x86-64 outputs, and replay deterministically", () => {
  const catBytes = parseArm64PilotBytes(PORTABLE_CAT_ARM64);
  const echoBytes = parseArm64PilotBytes(PORTABLE_ECHO_ARM64);

  const catWs = verifyWriteSafety({
    isa: "aarch64",
    bytes: catBytes,
    allowedHostSlots: PORTABLE_CAT_ARM64.allowedHostSlots,
  });
  assert.equal(catWs.ok, true, catWs.ok ? "" : catWs.message);

  const echoWs = verifyWriteSafety({
    isa: "aarch64",
    bytes: echoBytes,
    allowedHostSlots: PORTABLE_ECHO_ARM64.allowedHostSlots,
  });
  assert.equal(echoWs.ok, true, echoWs.ok ? "" : echoWs.message);

  const payload = "portable-cross-platform-line-1\nline-2\n";
  const catRun = runArm64PortableEmulated({
    coreBytes: catBytes,
    allowedHostSlots: PORTABLE_CAT_ARM64.allowedHostSlots,
    stdin: Buffer.from(payload, "utf8"),
  });
  assert.equal(catRun.ok, true);
  if (!catRun.ok) return;
  assert.equal(catRun.outcome, "exited");
  assert.equal(catRun.exitCode, 0);
  assert.equal(Buffer.from(catRun.stdout).toString("utf8"), payload);
  assert.equal(catRun.transcript.schema, HOST_TRANSCRIPT_SCHEMA);
  assert.equal(catRun.transcript.entries.length, 4); // read, write, read(0), exit(0)

  // Replay bit-exact parity (without providing stdin — replay injects recorded host outputs!).
  const catReplay = replayArm64Transcript(
    {
      coreBytes: catBytes,
      allowedHostSlots: PORTABLE_CAT_ARM64.allowedHostSlots,
    },
    catRun.transcript,
  );
  assert.equal(catReplay.ok, true);
  if (!catReplay.ok) return;
  assert.equal(catReplay.outcome, "exited");
  assert.equal(catReplay.exitCode, 0);
  assert.equal(Buffer.from(catReplay.stdout).toString("utf8"), payload);
  assert.equal(catReplay.steps, catRun.steps);
  assert.equal(catReplay.transcript.transcript_sha256, catRun.transcript.transcript_sha256);

  // Replay negative tests: any tamper (integrity hash, core digest, truncated entries, or forged payload) fails closed!
  const tamperedHash: HostCallTranscript = {
    ...catRun.transcript,
    transcript_sha256: "sha256:" + "0".repeat(64),
  };
  const badHashRes = replayArm64Transcript(
    { coreBytes: catBytes, allowedHostSlots: PORTABLE_CAT_ARM64.allowedHostSlots },
    tamperedHash,
  );
  assert.equal(badHashRes.ok, true);
  if (badHashRes.ok) assert.equal(badHashRes.outcome, "replay-mismatch");

  const truncatedBase = {
    ...catRun.transcript,
    entries: catRun.transcript.entries.slice(0, 2),
  };
  const truncatedTranscript: HostCallTranscript = {
    ...truncatedBase,
    transcript_sha256: computeTranscriptDigest(truncatedBase),
  };
  const badTruncRes = replayArm64Transcript(
    { coreBytes: catBytes, allowedHostSlots: PORTABLE_CAT_ARM64.allowedHostSlots },
    truncatedTranscript,
  );
  assert.equal(badTruncRes.ok, true);
  if (badTruncRes.ok) assert.equal(badTruncRes.outcome, "replay-mismatch");

  // Truncating a recording, relabeling outcome as `transcript-cap`, and re-digesting MUST still fail closed
  // with `replay-mismatch` when configured budgets allow more calls.
  const forgedCapBase = {
    ...catRun.transcript,
    outcome: "transcript-cap" as const,
    exitCode: null,
    entries: catRun.transcript.entries.slice(0, 2),
  };
  const forgedCapTranscript: HostCallTranscript = {
    ...forgedCapBase,
    transcript_sha256: computeTranscriptDigest(forgedCapBase),
  };
  const badForgedCapRes = replayArm64Transcript(
    { coreBytes: catBytes, allowedHostSlots: PORTABLE_CAT_ARM64.allowedHostSlots },
    forgedCapTranscript,
  );
  assert.equal(badForgedCapRes.ok, true);
  if (badForgedCapRes.ok) assert.equal(badForgedCapRes.outcome, "replay-mismatch");

  const wrongCoreRes = replayArm64Transcript(
    { coreBytes: echoBytes, allowedHostSlots: PORTABLE_ECHO_ARM64.allowedHostSlots },
    catRun.transcript,
  );
  assert.equal(wrongCoreRes.ok, true);
  if (wrongCoreRes.ok) assert.equal(wrongCoreRes.outcome, "replay-mismatch");

  // Echo pilot + replay + native Linux x86-64 parity check!
  const echoArgs = ["echo", "hello", "portable", "arm64"];
  const echoRun = runArm64PortableEmulated({
    coreBytes: echoBytes,
    allowedHostSlots: PORTABLE_ECHO_ARM64.allowedHostSlots,
    argv: echoArgs,
  });
  assert.equal(echoRun.ok, true);
  if (!echoRun.ok) return;
  assert.equal(echoRun.outcome, "exited");
  assert.equal(echoRun.exitCode, 0);
  assert.equal(Buffer.from(echoRun.stdout).toString("utf8"), "hello portable arm64\n");

  const echoReplay = replayArm64Transcript(
    { coreBytes: echoBytes, allowedHostSlots: PORTABLE_ECHO_ARM64.allowedHostSlots, argv: echoArgs },
    echoRun.transcript,
  );
  assert.equal(echoReplay.ok, true);
  if (echoReplay.ok) {
    assert.equal(echoReplay.outcome, "exited");
    assert.equal(echoReplay.transcript.transcript_sha256, echoRun.transcript.transcript_sha256);
  }

  // Cross-arch parity against native Linux x86-64 packed ELF pilots when running on Linux x64.
  if (CAN_RUN_LINUX_X64) {
    const workDir = mkdtempSync(join(tmpdir(), "zl-xplat-p5-"));
    try {
      const x64Cat = packLinuxPortableElf({
        coreBytes: parsePilotBytes(PORTABLE_CAT_X64),
        allowedHostSlots: PORTABLE_CAT_X64.allowedHostSlots,
      });
      const x64Echo = packLinuxPortableElf({
        coreBytes: parsePilotBytes(PORTABLE_ECHO_X64),
        allowedHostSlots: PORTABLE_ECHO_X64.allowedHostSlots,
      });
      assert.equal(x64Cat.ok, true);
      assert.equal(x64Echo.ok, true);
      if (x64Cat.ok && x64Echo.ok) {
        const catBin = join(workDir, "cat");
        const echoBin = join(workDir, "echo");
        writeFileSync(catBin, x64Cat.image, { mode: 0o755 });
        writeFileSync(echoBin, x64Echo.image, { mode: 0o755 });
        const nativeCat = spawnSync(catBin, [], { input: payload, encoding: "utf8" });
        const nativeEcho = spawnSync(echoBin, echoArgs.slice(1), { encoding: "utf8" });
        assert.equal(nativeCat.status, catRun.exitCode);
        assert.equal(nativeCat.stdout, Buffer.from(catRun.stdout).toString("utf8"));
        assert.equal(nativeEcho.status, echoRun.exitCode);
        assert.equal(nativeEcho.stdout, Buffer.from(echoRun.stdout).toString("utf8"));
      }
    } finally {
      rmSync(workDir, { recursive: true, force: true });
    }
  }
});

test("Virtual host conformance: Core (clock/sleep/random/mem/sys_info/user_name), FS (open/write/seek/read/fstat/dir/rename/stale-EBADF/unlink), and Net (loopback TCP + poll)", () => {
  // === 1. Core slots (0, 4..11) ===
  const coreCode: number[] = [];
  const emitFailExit = (exitNum: number): number[] => [
    ...armMovZ(0, exitNum),
    ...armBl(coreCode.length + 4, slotOffset(0)),
  ];
  void emitFailExit;

  // x19 = scratch_ptr
  coreCode.push(...armLdrU64(19, 0, 40));
  // host_sys_info(x19, 64) == 15 ("virtual aarch64")
  coreCode.push(...armMovReg(0, 19), ...armMovZ(1, 64));
  coreCode.push(...armBl(coreCode.length, slotOffset(10)));
  coreCode.push(...armCmpImm(0, 15));
  const failPatchesCore: number[] = [];
  failPatchesCore.push(coreCode.length);
  coreCode.push(...armBcond(COND_NE, 0));

  // host_user_name(x19 + 64, 32) == 4 ("user")
  coreCode.push(...armAddImm(0, 19, 64), ...armMovZ(1, 32));
  coreCode.push(...armBl(coreCode.length, slotOffset(11)));
  coreCode.push(...armCmpImm(0, 4));
  failPatchesCore.push(coreCode.length);
  coreCode.push(...armBcond(COND_NE, 0));

  // host_clock_mono_ns -> x20; host_sleep_ns(5000); host_clock_mono_ns -> x0; assert x0 - x20 >= 5000
  coreCode.push(...armBl(coreCode.length, slotOffset(6)));
  coreCode.push(...armMovReg(20, 0));
  coreCode.push(...armMovZ(0, 5000));
  coreCode.push(...armBl(coreCode.length, slotOffset(8)));
  coreCode.push(...armBl(coreCode.length, slotOffset(6)));
  coreCode.push(...armSubReg(0, 0, 20));
  coreCode.push(...armCmpImm(0, 4095)); // 5000 > 4095 (imm12 max)
  failPatchesCore.push(coreCode.length);
  coreCode.push(...armBcond(COND_LT, 0));

  // host_get_random(x19 + 128, 16) == 16
  coreCode.push(...armAddImm(0, 19, 128), ...armMovZ(1, 16));
  coreCode.push(...armBl(coreCode.length, slotOffset(9)));
  coreCode.push(...armCmpImm(0, 16));
  failPatchesCore.push(coreCode.length);
  coreCode.push(...armBcond(COND_NE, 0));

  // host_mem_alloc(4096) -> x21; store & reload; host_mem_free(x21, 4096) == 0
  coreCode.push(...armMovZ(0, 4096));
  coreCode.push(...armBl(coreCode.length, slotOffset(4)));
  coreCode.push(...armCmpImm(0, 0));
  failPatchesCore.push(coreCode.length);
  coreCode.push(...armBcond(COND_LT, 0));
  coreCode.push(...armMovReg(21, 0));
  coreCode.push(...armMovZ(1, 0x42));
  coreCode.push(...armStrU64(1, 21, 0));
  coreCode.push(...armLdrU64(2, 21, 0));
  coreCode.push(...armCmpImm(2, 0x42));
  failPatchesCore.push(coreCode.length);
  coreCode.push(...armBcond(COND_NE, 0));
  coreCode.push(...armMovReg(0, 21), ...armMovZ(1, 4096));
  coreCode.push(...armBl(coreCode.length, slotOffset(5)));
  coreCode.push(...armCmpImm(0, 0));
  failPatchesCore.push(coreCode.length);
  coreCode.push(...armBcond(COND_NE, 0));

  // Success: host_exit(0)
  coreCode.push(...armMovZ(0, 0));
  coreCode.push(...armBl(coreCode.length, slotOffset(0)));

  // Fail label: host_exit(77)
  const coreFailOff = coreCode.length;
  coreCode.push(...armMovZ(0, 77));
  coreCode.push(...armBl(coreCode.length, slotOffset(0)));
  for (const p of failPatchesCore) {
    const cond = coreCode[p]! & 0xf;
    const patched = armBcond(cond, coreFailOff - p);
    for (let k = 0; k < 4; k++) coreCode[p + k] = patched[k]!;
  }

  const coreSlots = [
    "host_exit",
    "host_mem_alloc",
    "host_mem_free",
    "host_clock_mono_ns",
    "host_sleep_ns",
    "host_get_random",
    "host_sys_info",
    "host_user_name",
  ];
  const coreRun1 = runArm64PortableEmulated({ coreBytes: coreCode, allowedHostSlots: coreSlots, randomSeed: 0xfeedface });
  const coreRun2 = runArm64PortableEmulated({ coreBytes: coreCode, allowedHostSlots: coreSlots, randomSeed: 0xfeedface });
  assert.equal(coreRun1.ok, true, coreRun1.ok ? "" : coreRun1.message);
  assert.equal(coreRun2.ok, true);
  if (coreRun1.ok && coreRun2.ok) {
    assert.equal(coreRun1.outcome, "exited");
    assert.equal(coreRun1.exitCode, 0);
    // Deterministic seeded virtual host produces bit-identical transcripts across runs!
    assert.equal(coreRun1.transcript.transcript_sha256, coreRun2.transcript.transcript_sha256);
    const coreReplay = replayArm64Transcript({ coreBytes: coreCode, allowedHostSlots: coreSlots }, coreRun1.transcript);
    assert.equal(coreReplay.ok, true);
    if (coreReplay.ok) {
      assert.equal(coreReplay.outcome, "exited");
      assert.equal(coreReplay.exitCode, 0);
    }
  }

  // === 2. FS slots (open/write/seek/read/fstat/mkdir/dir_open/dir_read/dir_close/rename/close/stale-EBADF/unlink) ===
  const fsCode: number[] = [];
  const failPatchesFs: number[] = [];
  fsCode.push(...armLdrU64(19, 0, 40)); // x19 = scratch
  emitAsciiStore(fsCode, 19, 0, "/sub");
  emitAsciiStore(fsCode, 19, 16, "/sub/a.txt");
  emitAsciiStore(fsCode, 19, 32, "/sub/b.txt");
  emitAsciiStore(fsCode, 19, 48, "HELLO");

  // host_mkdir("/sub", 4, 0755) == 0
  fsCode.push(...armMovReg(0, 19), ...armMovZ(1, 4), ...armMovZ(2, 0o755));
  fsCode.push(...armBl(fsCode.length, slotOffset(18)));
  fsCode.push(...armCmpImm(0, 0));
  failPatchesFs.push(fsCode.length);
  fsCode.push(...armBcond(COND_NE, 0));

  // host_open("/sub/a.txt", 10, RDWR|CREAT|TRUNC, 0644) -> x20
  fsCode.push(
    ...armAddImm(0, 19, 16),
    ...armMovZ(1, 10),
    ...armMovZ(2, HOST_OPEN_FLAGS.RDWR | HOST_OPEN_FLAGS.CREAT | HOST_OPEN_FLAGS.TRUNC),
    ...armMovZ(3, 0o644),
  );
  fsCode.push(...armBl(fsCode.length, slotOffset(12)));
  fsCode.push(...armCmpImm(0, 0));
  failPatchesFs.push(fsCode.length);
  fsCode.push(...armBcond(COND_LT, 0));
  fsCode.push(...armMovReg(20, 0));

  // host_write(x20, scratch+48, 5) == 5
  fsCode.push(...armMovReg(0, 20), ...armAddImm(1, 19, 48), ...armMovZ(2, 5));
  fsCode.push(...armBl(fsCode.length, slotOffset(2)));
  fsCode.push(...armCmpImm(0, 5));
  failPatchesFs.push(fsCode.length);
  fsCode.push(...armBcond(COND_NE, 0));

  // host_fstat(x20, scratch+128) == 0 && size == 5
  fsCode.push(...armMovReg(0, 20), ...armAddImm(1, 19, 128));
  fsCode.push(...armBl(fsCode.length, slotOffset(14)));
  fsCode.push(...armCmpImm(0, 0));
  failPatchesFs.push(fsCode.length);
  fsCode.push(...armBcond(COND_NE, 0));
  fsCode.push(...armLdrU64(1, 19, 128));
  fsCode.push(...armCmpImm(1, 5));
  failPatchesFs.push(fsCode.length);
  fsCode.push(...armBcond(COND_NE, 0));

  // host_seek(x20, 0, SET) == 0; host_read(x20, scratch+64, 5) == 5
  fsCode.push(...armMovReg(0, 20), ...armMovZ(1, 0), ...armMovZ(2, HOST_SEEK_WHENCE.SET));
  fsCode.push(...armBl(fsCode.length, slotOffset(25)));
  fsCode.push(...armCmpImm(0, 0));
  failPatchesFs.push(fsCode.length);
  fsCode.push(...armBcond(COND_NE, 0));
  fsCode.push(...armMovReg(0, 20), ...armAddImm(1, 19, 64), ...armMovZ(2, 5));
  fsCode.push(...armBl(fsCode.length, slotOffset(1)));
  fsCode.push(...armCmpImm(0, 5));
  failPatchesFs.push(fsCode.length);
  fsCode.push(...armBcond(COND_NE, 0));
  // write read bytes to stdout so test checks exact "HELLO"
  fsCode.push(...armMovZ(0, 1), ...armAddImm(1, 19, 64), ...armMovZ(2, 5));
  fsCode.push(...armBl(fsCode.length, slotOffset(2)));

  // host_close(x20) == 0; stale host_read(x20, ...) == -EBADF (-9)
  fsCode.push(...armMovReg(0, 20));
  fsCode.push(...armBl(fsCode.length, slotOffset(3)));
  fsCode.push(...armCmpImm(0, 0));
  failPatchesFs.push(fsCode.length);
  fsCode.push(...armBcond(COND_NE, 0));
  fsCode.push(...armMovReg(0, 20), ...armAddImm(1, 19, 64), ...armMovZ(2, 5));
  fsCode.push(...armBl(fsCode.length, slotOffset(1)));
  fsCode.push(...armAddImm(0, 0, -HOST_ERRNO.EBADF)); // x0 + 9 == 0
  fsCode.push(...armCmpImm(0, 0));
  failPatchesFs.push(fsCode.length);
  fsCode.push(...armBcond(COND_NE, 0));

  // host_dir_open("/sub", 4) -> x21; host_dir_read(x21, scratch+200, 32) == 6 ("a.txt\n"); host_dir_close(x21)
  fsCode.push(...armMovReg(0, 19), ...armMovZ(1, 4));
  fsCode.push(...armBl(fsCode.length, slotOffset(15)));
  fsCode.push(...armCmpImm(0, 0));
  failPatchesFs.push(fsCode.length);
  fsCode.push(...armBcond(COND_LT, 0));
  fsCode.push(...armMovReg(21, 0));
  fsCode.push(...armMovReg(0, 21), ...armAddImm(1, 19, 200), ...armMovZ(2, 32));
  fsCode.push(...armBl(fsCode.length, slotOffset(16)));
  fsCode.push(...armCmpImm(0, 6));
  failPatchesFs.push(fsCode.length);
  fsCode.push(...armBcond(COND_NE, 0));
  fsCode.push(...armMovReg(0, 21));
  fsCode.push(...armBl(fsCode.length, slotOffset(17)));

  // host_rename("/sub/a.txt", "/sub/b.txt"); host_unlink("/sub/b.txt", 0); host_unlink("/sub", RMDIR)
  fsCode.push(...armAddImm(0, 19, 16), ...armMovZ(1, 10), ...armAddImm(2, 19, 32), ...armMovZ(3, 10));
  fsCode.push(...armBl(fsCode.length, slotOffset(20)));
  fsCode.push(...armCmpImm(0, 0));
  failPatchesFs.push(fsCode.length);
  fsCode.push(...armBcond(COND_NE, 0));
  fsCode.push(...armAddImm(0, 19, 32), ...armMovZ(1, 10), ...armMovZ(2, 0));
  fsCode.push(...armBl(fsCode.length, slotOffset(19)));
  fsCode.push(...armCmpImm(0, 0));
  failPatchesFs.push(fsCode.length);
  fsCode.push(...armBcond(COND_NE, 0));
  fsCode.push(...armMovReg(0, 19), ...armMovZ(1, 4), ...armMovZ(2, HOST_UNLINK_FLAGS.RMDIR));
  fsCode.push(...armBl(fsCode.length, slotOffset(19)));
  fsCode.push(...armCmpImm(0, 0));
  failPatchesFs.push(fsCode.length);
  fsCode.push(...armBcond(COND_NE, 0));

  fsCode.push(...armMovZ(0, 0));
  fsCode.push(...armBl(fsCode.length, slotOffset(0)));
  const fsFailOff = fsCode.length;
  fsCode.push(...armMovZ(0, 88));
  fsCode.push(...armBl(fsCode.length, slotOffset(0)));
  for (const p of failPatchesFs) {
    const cond = fsCode[p]! & 0xf;
    const patched = armBcond(cond, fsFailOff - p);
    for (let k = 0; k < 4; k++) fsCode[p + k] = patched[k]!;
  }

  const fsSlots = [
    "host_exit",
    "host_read",
    "host_write",
    "host_close",
    "host_open",
    "host_fstat",
    "host_dir_open",
    "host_dir_read",
    "host_dir_close",
    "host_mkdir",
    "host_unlink",
    "host_rename",
    "host_seek",
  ];
  const fsRun = runArm64PortableEmulated({ coreBytes: fsCode, allowedHostSlots: fsSlots });
  assert.equal(fsRun.ok, true, fsRun.ok ? "" : fsRun.message);
  if (fsRun.ok) {
    assert.equal(fsRun.outcome, "exited");
    assert.equal(fsRun.exitCode, 0);
    assert.equal(Buffer.from(fsRun.stdout).toString("utf8"), "HELLO");
  }

  // === 3. Net slots (tcp_listen, tcp_connect, poll_create/ctl/wait, tcp_accept, write/read "PING", shutdown, close) ===
  const netCode: number[] = [];
  const failPatchesNet: number[] = [];
  netCode.push(...armLdrU64(19, 0, 40)); // x19 = scratch
  emitAsciiStore(netCode, 19, 0, "PING");

  // listen_h = host_tcp_listen(scratch+64, 9090, 8) -> x20
  netCode.push(...armAddImm(0, 19, 64), ...armMovZ(1, 9090), ...armMovZ(2, 8));
  netCode.push(...armBl(netCode.length, slotOffset(26)));
  netCode.push(...armCmpImm(0, 0));
  failPatchesNet.push(netCode.length);
  netCode.push(...armBcond(COND_LT, 0));
  netCode.push(...armMovReg(20, 0));

  // cli_h = host_tcp_connect(scratch+64, 9090) -> x21
  netCode.push(...armAddImm(0, 19, 64), ...armMovZ(1, 9090));
  netCode.push(...armBl(netCode.length, slotOffset(28)));
  netCode.push(...armCmpImm(0, 0));
  failPatchesNet.push(netCode.length);
  netCode.push(...armBcond(COND_LT, 0));
  netCode.push(...armMovReg(21, 0));

  // ph = host_poll_create() -> x22; poll_ctl(ph, ADD, listen_h, IN, 777); poll_wait(ph, scratch+128, 4, 100) == 1 && tag == 777
  netCode.push(...armBl(netCode.length, slotOffset(30)));
  netCode.push(...armMovReg(22, 0));
  netCode.push(...armMovReg(0, 22), ...armMovZ(1, HOST_POLL_OP.ADD), ...armMovReg(2, 20), ...armMovZ(3, HOST_POLL_EVENTS.IN), ...armMovZ(4, 777));
  netCode.push(...armBl(netCode.length, slotOffset(31)));
  netCode.push(...armMovReg(0, 22), ...armAddImm(1, 19, 128), ...armMovZ(2, 4), ...armMovZ(3, 100));
  netCode.push(...armBl(netCode.length, slotOffset(32)));
  netCode.push(...armCmpImm(0, 1));
  failPatchesNet.push(netCode.length);
  netCode.push(...armBcond(COND_NE, 0));
  netCode.push(...armLdrU32(1, 19, 128));
  netCode.push(...armCmpImm(1, 777));
  failPatchesNet.push(netCode.length);
  netCode.push(...armBcond(COND_NE, 0));

  // srv_h = host_tcp_accept(listen_h) -> x23
  netCode.push(...armMovReg(0, 20));
  netCode.push(...armBl(netCode.length, slotOffset(27)));
  netCode.push(...armCmpImm(0, 0));
  failPatchesNet.push(netCode.length);
  netCode.push(...armBcond(COND_LT, 0));
  netCode.push(...armMovReg(23, 0));

  // host_write(cli_h, "PING", 4); host_read(srv_h, scratch+32, 4); host_write(1, scratch+32, 4)
  netCode.push(...armMovReg(0, 21), ...armMovReg(1, 19), ...armMovZ(2, 4));
  netCode.push(...armBl(netCode.length, slotOffset(2)));
  netCode.push(...armMovReg(0, 23), ...armAddImm(1, 19, 32), ...armMovZ(2, 4));
  netCode.push(...armBl(netCode.length, slotOffset(1)));
  netCode.push(...armCmpImm(0, 4));
  failPatchesNet.push(netCode.length);
  netCode.push(...armBcond(COND_NE, 0));
  netCode.push(...armMovZ(0, 1), ...armAddImm(1, 19, 32), ...armMovZ(2, 4));
  netCode.push(...armBl(netCode.length, slotOffset(2)));

  // shutdown + close + exit(0)
  netCode.push(...armMovReg(0, 21), ...armMovZ(1, 1));
  netCode.push(...armBl(netCode.length, slotOffset(29)));
  netCode.push(...armMovZ(0, 0));
  netCode.push(...armBl(netCode.length, slotOffset(0)));
  const netFailOff = netCode.length;
  netCode.push(...armMovZ(0, 99));
  netCode.push(...armBl(netCode.length, slotOffset(0)));
  for (const p of failPatchesNet) {
    const cond = netCode[p]! & 0xf;
    const patched = armBcond(cond, netFailOff - p);
    for (let k = 0; k < 4; k++) netCode[p + k] = patched[k]!;
  }

  const netSlots = [
    "host_exit",
    "host_read",
    "host_write",
    "host_tcp_listen",
    "host_tcp_accept",
    "host_tcp_connect",
    "host_tcp_shutdown",
    "host_poll_create",
    "host_poll_ctl",
    "host_poll_wait",
  ];
  const netRun = runArm64PortableEmulated({ coreBytes: netCode, allowedHostSlots: netSlots });
  assert.equal(netRun.ok, true, netRun.ok ? "" : netRun.message);
  if (netRun.ok) {
    assert.equal(netRun.outcome, "exited");
    assert.equal(netRun.exitCode, 0);
    assert.equal(Buffer.from(netRun.stdout).toString("utf8"), "PING");
  }
});

test("Virtual host enforces verify-by-default, RO HostContext, PERM_NONE shim guard, disabled slot SIGTRAP, raw svc SIGSYS, caller-saved poisoning, and step cap", () => {
  // 1. Default mode (`allowUnverified: false`) refuses unverified store before executing.
  const unverifiedStore = [
    ...armStrU64(31, 0, 0), // str xzr, [x0] (HostContext is read-only!)
    0xc0, 0x03, 0x5f, 0xd6, // ret
  ];
  const refusedDefault = runArm64PortableEmulated({
    coreBytes: unverifiedStore,
    allowedHostSlots: [],
  });
  assert.equal(refusedDefault.ok, false);

  // 2. Unverified mode (`allowUnverified: true`) faults SIGSEGV on RO HostContext write (0x60020000).
  const roFault = runArm64PortableEmulated({
    coreBytes: unverifiedStore,
    allowedHostSlots: [],
    allowUnverified: true,
  });
  assert.equal(roFault.ok, true);
  if (roFault.ok) {
    assert.equal(roFault.outcome, "fault");
    assert.equal(roFault.signal, 11); // SIGSEGV
    assert.equal(roFault.faultAddr, VIRTUAL_HOST_LAYOUT.contextVa);
  }

  // 3. Unverified mode faults SIGSEGV on PERM_NONE shim_state guard page access (0x60024000).
  const shimGuardRead = [
    ...armMovZ(1, VIRTUAL_HOST_LAYOUT.shimGuardVa & 0xffff, 0),
    ...armMovK(1, (VIRTUAL_HOST_LAYOUT.shimGuardVa >>> 16) & 0xffff, 16),
    ...armLdrU64(2, 1, 0),
    0xc0, 0x03, 0x5f, 0xd6,
  ];
  const guardFault = runArm64PortableEmulated({
    coreBytes: shimGuardRead,
    allowedHostSlots: [],
    allowUnverified: true,
  });
  assert.equal(guardFault.ok, true);
  if (guardFault.ok) {
    assert.equal(guardFault.outcome, "fault");
    assert.equal(guardFault.signal, 11);
    assert.equal(guardFault.faultAddr, VIRTUAL_HOST_LAYOUT.shimGuardVa);
  }

  // 4. Calling a disabled host slot traps with SIGTRAP (5).
  const disabledSlotCall = [
    ...armBl(0, slotOffset(12)), // host_open not in allowedHostSlots!
    0xc0, 0x03, 0x5f, 0xd6,
  ];
  const trapRes = runArm64PortableEmulated({
    coreBytes: disabledSlotCall,
    allowedHostSlots: ["host_exit"],
    allowUnverified: true,
  });
  assert.equal(trapRes.ok, true);
  if (trapRes.ok) {
    assert.equal(trapRes.outcome, "trap");
    assert.equal(trapRes.signal, 5); // SIGTRAP
  }

  // 5. Raw `svc #0` traps with SIGSYS (31).
  const rawSvc = [0x01, 0x00, 0x00, 0xd4, 0xc0, 0x03, 0x5f, 0xd6];
  const svcRes = runArm64PortableEmulated({
    coreBytes: rawSvc,
    allowedHostSlots: [],
    allowUnverified: true,
  });
  assert.equal(svcRes.ok, true);
  if (svcRes.ok) {
    assert.equal(svcRes.outcome, "syscall-trapped");
    assert.equal(svcRes.signal, 31);
  }

  // 6. Post-call AArch64 caller-saved poisoning: x9 is poisoned (no longer 0x1234), while x19 stays 0x1234!
  const poisonCheck: number[] = [];
  poisonCheck.push(...armMovZ(9, 0x1234));
  poisonCheck.push(...armMovZ(19, 0x1234));
  poisonCheck.push(...armBl(poisonCheck.length, slotOffset(6))); // host_clock_mono_ns
  // Check x19 == 0x1234 (callee-saved preserved) and x9 != 0x1234 (caller-saved poisoned)
  poisonCheck.push(...armMovZ(1, 0x1234));
  poisonCheck.push(...armCmpReg(19, 1));
  poisonCheck.push(...armBcond(COND_NE, 20)); // fail -> exit(1)
  poisonCheck.push(...armCmpReg(9, 1));
  poisonCheck.push(...armBcond(COND_EQ, 12)); // fail if NOT poisoned -> exit(1)
  poisonCheck.push(...armMovZ(0, 0));
  poisonCheck.push(...armBl(poisonCheck.length, slotOffset(0)));
  poisonCheck.push(...armMovZ(0, 1));
  poisonCheck.push(...armBl(poisonCheck.length, slotOffset(0)));
  const poisonRes = runArm64PortableEmulated({
    coreBytes: poisonCheck,
    allowedHostSlots: ["host_exit", "host_clock_mono_ns"],
    allowUnverified: true,
  });
  assert.equal(poisonRes.ok, true);
  if (poisonRes.ok) {
    assert.equal(poisonRes.outcome, "exited");
    assert.equal(poisonRes.exitCode, 0);
  }

  // 7. Infinite loop terminates cleanly under `maxSteps` (`outcome: "timeout"`).
  const infLoop = [0x00, 0x00, 0x00, 0x14]; // b .
  const timeoutRes = runArm64PortableEmulated({
    coreBytes: infLoop,
    allowedHostSlots: [],
    allowUnverified: true,
    maxSteps: 100,
  });
  assert.equal(timeoutRes.ok, true);
  if (timeoutRes.ok) {
    assert.equal(timeoutRes.outcome, "timeout");
    assert.equal(timeoutRes.steps, 100);
  }
});

test("PR #907 hardening: step-counted host dispatch, sparse/shared-inode VFS cap, transcript cap, -ENOMEM alloc, >=120 argv, rename/unlink open handles, exact negative seek, and full replay checks", () => {
  // Security #1: self-returning x30 into a no-arg host trampoline must count against maxSteps and time out cleanly.
  const trampAddr = VIRTUAL_HOST_LAYOUT.coreVa + slotOffset(6); // host_clock_mono_ns
  const selfRetHostLoop = [
    ...armMovZ(30, trampAddr & 0xffff, 0),
    ...armMovK(30, (trampAddr >>> 16) & 0xffff, 16),
    ...le32((0x14000000 | (((slotOffset(6) - 8) >> 2) & 0x03ffffff)) >>> 0), // b host_clock_mono_ns
  ];
  const hostLoopRes = runArm64PortableEmulated({
    coreBytes: selfRetHostLoop,
    allowedHostSlots: ["host_clock_mono_ns"],
    allowUnverified: true,
    maxSteps: 50,
  });
  assert.equal(hostLoopRes.ok, true);
  if (hostLoopRes.ok) {
    assert.equal(hostLoopRes.outcome, "timeout");
    assert.equal(hostLoopRes.steps, 50);
  }

  // Security #2: sparse 16 MiB file + repeated hard links share one inode without copying, and exceeding maxVfsBytes returns -ENOMEM.
  const sparseCode: number[] = [];
  const sparseFails: number[] = [];
  sparseCode.push(...armLdrU64(19, 0, 40));
  emitAsciiStore(sparseCode, 19, 0, "/sp");
  emitAsciiStore(sparseCode, 19, 16, "/l1");
  emitAsciiStore(sparseCode, 19, 32, "/l2");
  emitAsciiStore(sparseCode, 19, 48, "X");
  // open("/sp", RDWR|CREAT|TRUNC) -> x20
  sparseCode.push(
    ...armMovReg(0, 19),
    ...armMovZ(1, 3),
    ...armMovZ(2, HOST_OPEN_FLAGS.RDWR | HOST_OPEN_FLAGS.CREAT | HOST_OPEN_FLAGS.TRUNC),
    ...armMovZ(3, 0o644),
  );
  sparseCode.push(...armBl(sparseCode.length, slotOffset(12)));
  sparseCode.push(...armMovReg(20, 0));
  // seek(x20, 16 MiB = 0x01000000, SET)
  sparseCode.push(...armMovReg(0, 20), ...armMovZ(1, 0x0100, 16), ...armMovZ(2, HOST_SEEK_WHENCE.SET));
  sparseCode.push(...armBl(sparseCode.length, slotOffset(25)));
  // write(x20, "X", 1) == 1 (allocates only 1 x 4 KiB sparse chunk!)
  sparseCode.push(...armMovReg(0, 20), ...armAddImm(1, 19, 48), ...armMovZ(2, 1));
  sparseCode.push(...armBl(sparseCode.length, slotOffset(2)));
  sparseCode.push(...armCmpImm(0, 1));
  sparseFails.push(sparseCode.length);
  sparseCode.push(...armBcond(COND_NE, 0));
  // link("/sp", "/l1") == 0; link("/sp", "/l2") == 0 (shared inode, zero byte copy!)
  sparseCode.push(...armMovReg(0, 19), ...armMovZ(1, 3), ...armAddImm(2, 19, 16), ...armMovZ(3, 3), ...armMovZ(4, 0));
  sparseCode.push(...armBl(sparseCode.length, slotOffset(21)));
  sparseCode.push(...armCmpImm(0, 0));
  sparseFails.push(sparseCode.length);
  sparseCode.push(...armBcond(COND_NE, 0));
  sparseCode.push(...armMovReg(0, 19), ...armMovZ(1, 3), ...armAddImm(2, 19, 32), ...armMovZ(3, 3), ...armMovZ(4, 0));
  sparseCode.push(...armBl(sparseCode.length, slotOffset(21)));
  sparseCode.push(...armCmpImm(0, 0));
  sparseFails.push(sparseCode.length);
  sparseCode.push(...armBcond(COND_NE, 0));
  // Now try writing a 12 KiB chunk at offset 0 under maxVfsBytes = 8192 -> MUST return -ENOMEM (-12)!
  sparseCode.push(...armMovReg(0, 20), ...armMovZ(1, 0), ...armMovZ(2, HOST_SEEK_WHENCE.SET));
  sparseCode.push(...armBl(sparseCode.length, slotOffset(25)));
  sparseCode.push(...armMovReg(0, 20), ...armMovReg(1, 19), ...armMovZ(2, 12288));
  sparseCode.push(...armBl(sparseCode.length, slotOffset(2)));
  sparseCode.push(...armAddImm(0, 0, -HOST_ERRNO.ENOMEM)); // x0 + 12 == 0
  sparseCode.push(...armCmpImm(0, 0));
  sparseFails.push(sparseCode.length);
  sparseCode.push(...armBcond(COND_NE, 0));
  sparseCode.push(...armMovZ(0, 0));
  sparseCode.push(...armBl(sparseCode.length, slotOffset(0)));
  const sparseFailOff = sparseCode.length;
  sparseCode.push(...armMovZ(0, 66));
  sparseCode.push(...armBl(sparseCode.length, slotOffset(0)));
  for (const p of sparseFails) {
    const cond = sparseCode[p]! & 0xf;
    const patched = armBcond(cond, sparseFailOff - p);
    for (let k = 0; k < 4; k++) sparseCode[p + k] = patched[k]!;
  }
  const sparseRes = runArm64PortableEmulated({
    coreBytes: sparseCode,
    allowedHostSlots: ["host_exit", "host_open", "host_write", "host_seek", "host_link"],
    maxVfsBytes: 8192,
  });
  assert.equal(sparseRes.ok, true, sparseRes.ok ? "" : sparseRes.message);
  if (sparseRes.ok) {
    assert.equal(sparseRes.outcome, "exited");
    assert.equal(sparseRes.exitCode, 0);
  }

  // Security #3: repeated host_write into bounded transcript fails closed with `transcript-cap`.
  const spamCode: number[] = [];
  spamCode.push(...armLdrU64(19, 0, 40));
  const loopOff = spamCode.length;
  spamCode.push(...armMovZ(0, 1), ...armMovReg(1, 19), ...armMovZ(2, 1024));
  spamCode.push(...armBl(spamCode.length, slotOffset(2)));
  spamCode.push(...le32((0x14000000 | (((loopOff - spamCode.length) >> 2) & 0x03ffffff)) >>> 0));
  const capBytesRes = runArm64PortableEmulated({
    coreBytes: spamCode,
    allowedHostSlots: ["host_write"],
    maxTranscriptBytes: 4096,
  });
  assert.equal(capBytesRes.ok, true);
  if (capBytesRes.ok) {
    assert.equal(capBytesRes.outcome, "transcript-cap");
    // Unrecorded triggering host_write must NOT have emitted stdout, and replaying the capped transcript reproduces `transcript-cap`!
    assert.equal(capBytesRes.stdout.length, capBytesRes.transcript.entries.length * 1024);
    const capReplay = replayArm64Transcript(
      { coreBytes: spamCode, allowedHostSlots: ["host_write"], maxTranscriptBytes: 4096 },
      capBytesRes.transcript,
    );
    assert.equal(capReplay.ok, true);
    if (capReplay.ok) {
      assert.equal(capReplay.outcome, "transcript-cap");
      assert.equal(capReplay.transcript.transcript_sha256, capBytesRes.transcript.transcript_sha256);
    }
  }

  const capEntriesRes = runArm64PortableEmulated({
    coreBytes: spamCode,
    allowedHostSlots: ["host_write"],
    maxTranscriptEntries: 3,
  });
  assert.equal(capEntriesRes.ok, true);
  if (capEntriesRes.ok) {
    assert.equal(capEntriesRes.outcome, "transcript-cap");
    assert.equal(capEntriesRes.stdout.length, 3 * 1024);
    const capEntriesReplay = replayArm64Transcript(
      { coreBytes: spamCode, allowedHostSlots: ["host_write"], maxTranscriptEntries: 3 },
      capEntriesRes.transcript,
    );
    assert.equal(capEntriesReplay.ok, true);
    if (capEntriesReplay.ok) assert.equal(capEntriesReplay.outcome, "transcript-cap");
  }

  // outHex-capped recording (`host_get_random` returning 2048 B per call under maxTranscriptBytes = 4096)
  // must replay cleanly to `transcript-cap` with matching digest without trusting `recorded.outcome`.
  const randSpamCode: number[] = [];
  randSpamCode.push(...armLdrU64(19, 0, 40));
  const randLoopOff = randSpamCode.length;
  randSpamCode.push(...armMovReg(0, 19), ...armMovZ(1, 2048));
  randSpamCode.push(...armBl(randSpamCode.length, slotOffset(9)));
  randSpamCode.push(...le32((0x14000000 | (((randLoopOff - randSpamCode.length) >> 2) & 0x03ffffff)) >>> 0));
  const randCapRes = runArm64PortableEmulated({
    coreBytes: randSpamCode,
    allowedHostSlots: ["host_get_random"],
    maxTranscriptBytes: 4096,
  });
  assert.equal(randCapRes.ok, true);
  if (randCapRes.ok) {
    assert.equal(randCapRes.outcome, "transcript-cap");
    assert.equal(randCapRes.transcript.entries.length, 1);
    const randCapReplay = replayArm64Transcript(
      { coreBytes: randSpamCode, allowedHostSlots: ["host_get_random"], maxTranscriptBytes: 4096 },
      randCapRes.transcript,
    );
    assert.equal(randCapReplay.ok, true);
    if (randCapReplay.ok) {
      assert.equal(randCapReplay.outcome, "transcript-cap");
      assert.equal(randCapReplay.transcript.transcript_sha256, randCapRes.transcript.transcript_sha256);
    }
  }

  // initialFiles exceeding maxVfsBytes must fail closed with `vfs-init-overflow` (never expose an empty file).
  const initOverflow = runArm64PortableEmulated({
    coreBytes: parseArm64PilotBytes(PORTABLE_CAT_ARM64),
    allowedHostSlots: PORTABLE_CAT_ARM64.allowedHostSlots,
    maxVfsBytes: 4096,
    initialFiles: [{ path: "/too-big.bin", content: new Uint8Array(8192) }],
  });
  assert.equal(initOverflow.ok, false);
  if (!initOverflow.ok) assert.equal(initOverflow.code, "vfs-init-overflow");

  // Agent Review #1 (PRRT_kwDOSejWrM7IzKf8): host_mem_alloc exhaustion returns canonical -ENOMEM (-12), not -1.
  const oomCode: number[] = [];
  oomCode.push(...armMovZ(0, 0x0300, 16)); // 48 MiB
  oomCode.push(...armBl(oomCode.length, slotOffset(4)));
  oomCode.push(...armMovZ(0, 0x0300, 16)); // 48 MiB (total 96 MiB)
  oomCode.push(...armBl(oomCode.length, slotOffset(4)));
  oomCode.push(...armMovZ(0, 0x0300, 16)); // 48 MiB -> exceeds 128 MiB -> must return -ENOMEM (-12)
  oomCode.push(...armBl(oomCode.length, slotOffset(4)));
  oomCode.push(...armAddImm(0, 0, -HOST_ERRNO.ENOMEM)); // 0 iff x0 == -12
  oomCode.push(...armBl(oomCode.length, slotOffset(0)));
  const oomRes = runArm64PortableEmulated({
    coreBytes: oomCode,
    allowedHostSlots: ["host_exit", "host_mem_alloc"],
  });
  assert.equal(oomRes.ok, true);
  if (oomRes.ok) {
    assert.equal(oomRes.outcome, "exited");
    assert.equal(oomRes.exitCode, 0);
  }

  // Agent Review #2 (PRRT_kwDOSejWrM7IzKf_): >=120 argv entries do not corrupt strings, and >16 KiB fails closed.
  const manyArgv: string[] = ["echo"];
  for (let i = 1; i <= 150; i++) manyArgv.push(`a${String(i)}`);
  const echoBytes = parseArm64PilotBytes(PORTABLE_ECHO_ARM64);
  const manyRun = runArm64PortableEmulated({
    coreBytes: echoBytes,
    allowedHostSlots: PORTABLE_ECHO_ARM64.allowedHostSlots,
    argv: manyArgv,
  });
  assert.equal(manyRun.ok, true, manyRun.ok ? "" : manyRun.message);
  if (manyRun.ok) {
    assert.equal(manyRun.outcome, "exited");
    assert.equal(Buffer.from(manyRun.stdout).toString("utf8"), manyArgv.slice(1).join(" ") + "\n");
  }
  const hugeArgv = ["echo", "x".repeat(20000)];
  const overflowRun = runArm64PortableEmulated({
    coreBytes: echoBytes,
    allowedHostSlots: PORTABLE_ECHO_ARM64.allowedHostSlots,
    argv: hugeArgv,
  });
  assert.equal(overflowRun.ok, false);
  if (!overflowRun.ok) assert.equal(overflowRun.code, "context-overflow");

  // Agent Review #3 (PRRT_kwDOSejWrM7IzKgF) & #6 (PRRT_kwDOSejWrM7IzKgS):
  // Open file handle survives rename + unlink, AND host_seek(h, -1, END) seeks to size - 1 (exact negative signed offset!).
  const openInodeCode: number[] = [];
  const openFails: number[] = [];
  openInodeCode.push(...armLdrU64(19, 0, 40));
  emitAsciiStore(openInodeCode, 19, 0, "/old");
  emitAsciiStore(openInodeCode, 19, 16, "/new");
  emitAsciiStore(openInodeCode, 19, 32, "HELLO");
  // open("/old", RDWR|CREAT|TRUNC) -> x20
  openInodeCode.push(
    ...armMovReg(0, 19),
    ...armMovZ(1, 4),
    ...armMovZ(2, HOST_OPEN_FLAGS.RDWR | HOST_OPEN_FLAGS.CREAT | HOST_OPEN_FLAGS.TRUNC),
    ...armMovZ(3, 0o644),
  );
  openInodeCode.push(...armBl(openInodeCode.length, slotOffset(12)));
  openInodeCode.push(...armMovReg(20, 0));
  // write(x20, "HELLO", 5) == 5
  openInodeCode.push(...armMovReg(0, 20), ...armAddImm(1, 19, 32), ...armMovZ(2, 5));
  openInodeCode.push(...armBl(openInodeCode.length, slotOffset(2)));
  // rename("/old", "/new") == 0; unlink("/new", 0) == 0
  openInodeCode.push(...armMovReg(0, 19), ...armMovZ(1, 4), ...armAddImm(2, 19, 16), ...armMovZ(3, 4));
  openInodeCode.push(...armBl(openInodeCode.length, slotOffset(20)));
  openInodeCode.push(...armAddImm(0, 19, 16), ...armMovZ(1, 4), ...armMovZ(2, 0));
  openInodeCode.push(...armBl(openInodeCode.length, slotOffset(19)));
  // fstat(x20, scratch+128) == 0 && size == 5 (still valid after rename + unlink!)
  openInodeCode.push(...armMovReg(0, 20), ...armAddImm(1, 19, 128));
  openInodeCode.push(...armBl(openInodeCode.length, slotOffset(14)));
  openInodeCode.push(...armCmpImm(0, 0));
  openFails.push(openInodeCode.length);
  openInodeCode.push(...armBcond(COND_NE, 0));
  openInodeCode.push(...armLdrU64(1, 19, 128));
  openInodeCode.push(...armCmpImm(1, 5));
  openFails.push(openInodeCode.length);
  openInodeCode.push(...armBcond(COND_NE, 0));
  // seek(x20, -1, END) -> MUST return 4 (not 5!) and read 'O'!
  // movn x1, #0 -> 0x92800001 (sets x1 = 0xffffffffffffffff = -1)
  openInodeCode.push(...armMovReg(0, 20), ...le32(0x92800001), ...armMovZ(2, HOST_SEEK_WHENCE.END));
  openInodeCode.push(...armBl(openInodeCode.length, slotOffset(25)));
  openInodeCode.push(...armCmpImm(0, 4));
  openFails.push(openInodeCode.length);
  openInodeCode.push(...armBcond(COND_NE, 0));
  openInodeCode.push(...armMovReg(0, 20), ...armAddImm(1, 19, 64), ...armMovZ(2, 1));
  openInodeCode.push(...armBl(openInodeCode.length, slotOffset(1)));
  openInodeCode.push(...armCmpImm(0, 1));
  openFails.push(openInodeCode.length);
  openInodeCode.push(...armBcond(COND_NE, 0));
  openInodeCode.push(...armMovZ(0, 1), ...armAddImm(1, 19, 64), ...armMovZ(2, 1));
  openInodeCode.push(...armBl(openInodeCode.length, slotOffset(2)));
  openInodeCode.push(...armMovReg(0, 20));
  openInodeCode.push(...armBl(openInodeCode.length, slotOffset(3)));
  openInodeCode.push(...armMovZ(0, 0));
  openInodeCode.push(...armBl(openInodeCode.length, slotOffset(0)));
  const openFailOff = openInodeCode.length;
  openInodeCode.push(...armMovZ(0, 55));
  openInodeCode.push(...armBl(openInodeCode.length, slotOffset(0)));
  for (const p of openFails) {
    const cond = openInodeCode[p]! & 0xf;
    const patched = armBcond(cond, openFailOff - p);
    for (let k = 0; k < 4; k++) openInodeCode[p + k] = patched[k]!;
  }
  const openInodeRes = runArm64PortableEmulated({
    coreBytes: openInodeCode,
    allowedHostSlots: ["host_exit", "host_read", "host_write", "host_close", "host_open", "host_fstat", "host_unlink", "host_rename", "host_seek"],
  });
  assert.equal(openInodeRes.ok, true, openInodeRes.ok ? "" : openInodeRes.message);
  if (openInodeRes.ok) {
    assert.equal(openInodeRes.outcome, "exited");
    assert.equal(openInodeRes.exitCode, 0);
    assert.equal(Buffer.from(openInodeRes.stdout).toString("utf8"), "O");
  }

  // Agent Review #4 (PRRT_kwDOSejWrM7IzKgJ): replay rejects mismatched terminal exitCode even with 0 host calls.
  const retZero = [...armMovZ(0, 0), 0xc0, 0x03, 0x5f, 0xd6]; // mov x0, #0; ret
  const retRun = runArm64PortableEmulated({ coreBytes: retZero, allowedHostSlots: [] });
  assert.equal(retRun.ok, true);
  if (retRun.ok) {
    const forgedBase = { ...retRun.transcript, exitCode: 1 };
    const forged: HostCallTranscript = { ...forgedBase, transcript_sha256: computeTranscriptDigest(forgedBase) };
    const badExitReplay = replayArm64Transcript({ coreBytes: retZero, allowedHostSlots: [] }, forged);
    assert.equal(badExitReplay.ok, true);
    if (badExitReplay.ok) assert.equal(badExitReplay.outcome, "replay-mismatch");
  }

  // Agent Review #5 (PRRT_kwDOSejWrM7IzKgM): replay compares pointed-to filesystem path bytes (`inHex`) at the same guest address.
  const openPathCode: number[] = [];
  openPathCode.push(...armLdrU64(19, 0, 40));
  emitAsciiStore(openPathCode, 19, 0, "/a");
  openPathCode.push(...armMovReg(0, 19), ...armMovZ(1, 2), ...armMovZ(2, HOST_OPEN_FLAGS.RDONLY), ...armMovZ(3, 0));
  openPathCode.push(...armBl(openPathCode.length, slotOffset(12)));
  openPathCode.push(...armMovZ(0, 0));
  openPathCode.push(...armBl(openPathCode.length, slotOffset(0)));
  const openPathRun = runArm64PortableEmulated({
    coreBytes: openPathCode,
    allowedHostSlots: ["host_exit", "host_open"],
  });
  assert.equal(openPathRun.ok, true);
  if (openPathRun.ok) {
    // Mutate only the recorded `inHex` path byte ("/a" -> "/b") while keeping exact same guest pointer & length!
    const origEntry = openPathRun.transcript.entries[0]!;
    assert.ok(origEntry.inHex.length > 0, "expected host_open path bytes captured in inHex");
    const mutatedInHex = origEntry.inHex.replace(/2f61$/, "2f62");
    assert.notEqual(mutatedInHex, origEntry.inHex);
    const mutatedEntries = [{ ...origEntry, inHex: mutatedInHex }, ...openPathRun.transcript.entries.slice(1)];
    const forgedPathBase = { ...openPathRun.transcript, entries: mutatedEntries };
    const forgedPath: HostCallTranscript = {
      ...forgedPathBase,
      transcript_sha256: computeTranscriptDigest(forgedPathBase),
    };
    const badPathReplay = replayArm64Transcript(
      { coreBytes: openPathCode, allowedHostSlots: ["host_exit", "host_open"] },
      forgedPath,
    );
    assert.equal(badPathReplay.ok, true);
    if (badPathReplay.ok) assert.equal(badPathReplay.outcome, "replay-mismatch");
  }
});

test("replay refuses host_mem_alloc results that overlap existing mappings or fall outside fresh unmapped range", () => {
  // Verified AArch64 core:
  //   x0 = host_mem_alloc(8192)
  //   if (x0 <= 0) host_exit(1)
  //   *(u64 *)x0 = 0
  //   host_exit(0)
  const allocWriteCode: number[] = [];
  allocWriteCode.push(...armMovZ(0, 8192));
  allocWriteCode.push(...armBl(allocWriteCode.length, slotOffset(4))); // host_mem_alloc(8192)
  allocWriteCode.push(...armCmpImm(0, 0));
  const failBrOff = allocWriteCode.length;
  allocWriteCode.push(...armBcond(0xd, 0)); // b.le fail (patched below)
  allocWriteCode.push(...armStrU64(31, 0, 0)); // str xzr, [x0]
  allocWriteCode.push(...armMovZ(0, 0));
  allocWriteCode.push(...armBl(allocWriteCode.length, slotOffset(0))); // host_exit(0)
  const failOff = allocWriteCode.length;
  allocWriteCode.push(...armMovZ(0, 1));
  allocWriteCode.push(...armBl(allocWriteCode.length, slotOffset(0))); // host_exit(1)
  const patchedBr = armBcond(0xd, failOff - failBrOff);
  for (let k = 0; k < 4; k++) allocWriteCode[failBrOff + k] = patchedBr[k]!;

  const slots = ["host_exit", "host_mem_alloc"];
  const liveRun = runArm64PortableEmulated({ coreBytes: allocWriteCode, allowedHostSlots: slots });
  assert.equal(liveRun.ok, true, liveRun.ok ? "" : liveRun.message);
  if (!liveRun.ok) return;
  assert.equal(liveRun.outcome, "exited");
  assert.equal(liveRun.exitCode, 0);

  // Positive control: legitimate transcript replays cleanly.
  const okReplay = replayArm64Transcript({ coreBytes: allocWriteCode, allowedHostSlots: slots }, liveRun.transcript);
  assert.equal(okReplay.ok, true, okReplay.ok ? "" : okReplay.message);
  if (okReplay.ok) {
    assert.equal(okReplay.outcome, "exited");
    assert.equal(okReplay.exitCode, 0);
  }

  const forgeAllocResult = (resultVa: number): HostCallTranscript => {
    const entries = liveRun.transcript.entries.map((e, idx) => (idx === 0 ? { ...e, result: resultVa } : e));
    const base = { ...liveRun.transcript, entries };
    return { ...base, transcript_sha256: computeTranscriptDigest(base) };
  };

  // Every overlapping, unaligned, or out-of-range recorded allocation MUST fail closed with replay-mismatch.
  const badVas: readonly { label: string; va: number }[] = [
    { label: "read-only HostContext", va: VIRTUAL_HOST_LAYOUT.contextVa },
    { label: "PERM_NONE shim guard", va: VIRTUAL_HOST_LAYOUT.shimGuardVa },
    { label: "PERM_NONE stack guard", va: VIRTUAL_HOST_LAYOUT.stackGuardVa },
    { label: "RX core image", va: VIRTUAL_HOST_LAYOUT.coreVa },
    { label: "read-only rodata", va: VIRTUAL_HOST_LAYOUT.rodataVa },
    { label: "partial overlap into HostContext", va: VIRTUAL_HOST_LAYOUT.contextVa - 0x1000 },
    { label: "unaligned address", va: 0x40000100 },
    { label: "null page / zero", va: 0 },
    { label: "below anonymous range", va: 0x1000 },
    { label: "at anonymous upper bound", va: 0x70000000 },
    { label: "crosses anonymous upper bound", va: 0x6ffff000 },
  ];
  for (const tc of badVas) {
    const res = replayArm64Transcript({ coreBytes: allocWriteCode, allowedHostSlots: slots }, forgeAllocResult(tc.va));
    assert.equal(res.ok, true, `${tc.label}: unexpected verifier failure`);
    if (res.ok) {
      assert.equal(
        res.outcome,
        "replay-mismatch",
        `expected replay-mismatch for ${tc.label} (0x${tc.va.toString(16)}), got ${res.outcome}: ${res.detail}`,
      );
    }
  }

  // Overlapping a previously allocated live region in the same replay must also be refused.
  const doubleAllocCode: number[] = [];
  doubleAllocCode.push(...armMovZ(0, 4096));
  doubleAllocCode.push(...armBl(doubleAllocCode.length, slotOffset(4)));
  doubleAllocCode.push(...armMovZ(0, 4096));
  doubleAllocCode.push(...armBl(doubleAllocCode.length, slotOffset(4)));
  doubleAllocCode.push(...armMovZ(0, 0));
  doubleAllocCode.push(...armBl(doubleAllocCode.length, slotOffset(0)));

  const dblRun = runArm64PortableEmulated({ coreBytes: doubleAllocCode, allowedHostSlots: slots });
  assert.equal(dblRun.ok, true, dblRun.ok ? "" : dblRun.message);
  if (!dblRun.ok) return;
  assert.equal(dblRun.outcome, "exited");
  const firstVa = dblRun.transcript.entries[0]!.result;
  assert.ok(firstVa > 0);
  const overlapEntries = dblRun.transcript.entries.map((e, idx) => (idx === 1 ? { ...e, result: firstVa } : e));
  const overlapBase = { ...dblRun.transcript, entries: overlapEntries };
  const overlapTranscript: HostCallTranscript = {
    ...overlapBase,
    transcript_sha256: computeTranscriptDigest(overlapBase),
  };
  const overlapReplay = replayArm64Transcript({ coreBytes: doubleAllocCode, allowedHostSlots: slots }, overlapTranscript);
  assert.equal(overlapReplay.ok, true);
  if (overlapReplay.ok) {
    assert.equal(overlapReplay.outcome, "replay-mismatch");
  }
});

test("ctx[64..127] reads strictly zero across virtual host and native Linux x86-64 with argv+env populated", () => {
  // AArch64 core: OR all 8 qwords in [x0+64 .. x0+120] into x1, check argv_ptr - ctx >= 128, exit 0 iff clean.
  const ctxZeroArm: number[] = [];
  ctxZeroArm.push(...armMovZ(1, 0)); // x1 = accumulator = 0
  for (let off = 64; off < 128; off += 8) {
    ctxZeroArm.push(...armLdrU64(2, 0, off)); // ldr x2, [x0, #off]
    // orr x1, x1, x2 -> 0xaa020021
    ctxZeroArm.push(0x21, 0x00, 0x02, 0xaa);
  }
  // Verify argv_ptr >= ctx + 128:
  ctxZeroArm.push(...armLdrU64(2, 0, 16)); // ldr x2, [x0, #16] (argv_ptr)
  // sub x3, x2, x0 -> 0xcb000043
  ctxZeroArm.push(0x43, 0x00, 0x00, 0xcb);
  // cmp x3, #128 -> subs xzr, x3, #128 (0xf102007f)
  ctxZeroArm.push(0x7f, 0x00, 0x02, 0xf1);
  // b.hs +8 (skip setting error) -> 0x54000042
  ctxZeroArm.push(0x42, 0x00, 0x00, 0x54);
  ctxZeroArm.push(...armMovZ(1, 99)); // mark argv_ptr < ctx + 128 error
  // cmp x1, #0 -> b.eq +8 -> exit(0) else exit(1)
  ctxZeroArm.push(...armCmpImm(1, 0));
  ctxZeroArm.push(...armBcond(0, 12)); // b.eq ok (skip 2 insns + branch)
  ctxZeroArm.push(...armMovZ(0, 1));
  ctxZeroArm.push(...armBl(ctxZeroArm.length, slotOffset(0)));
  ctxZeroArm.push(...armMovZ(0, 0));
  ctxZeroArm.push(...armBl(ctxZeroArm.length, slotOffset(0)));

  const armRes = runArm64PortableEmulated({
    coreBytes: ctxZeroArm,
    allowedHostSlots: ["host_exit"],
    argv: ["app", "arg1", "arg2", "arg3"],
    env: ["FOO=bar", "BAZ=qux"],
  });
  assert.equal(armRes.ok, true, armRes.ok ? "" : armRes.message);
  if (armRes.ok) {
    assert.equal(armRes.outcome, "exited");
    assert.equal(armRes.exitCode, 0);
  }

  // Native Linux x86-64 parity: OR all 8 qwords [rdi+64 .. rdi+120] and exit(0) iff all zero.
  if (CAN_RUN_LINUX_X64) {
    const x64Core: number[] = [
      0x31, 0xc0, // xor eax, eax
      0x48, 0x0b, 0x47, 0x40, // or rax, [rdi + 0x40]
      0x48, 0x0b, 0x47, 0x48, // or rax, [rdi + 0x48]
      0x48, 0x0b, 0x47, 0x50, // or rax, [rdi + 0x50]
      0x48, 0x0b, 0x47, 0x58, // or rax, [rdi + 0x58]
      0x48, 0x0b, 0x47, 0x60, // or rax, [rdi + 0x60]
      0x48, 0x0b, 0x47, 0x68, // or rax, [rdi + 0x68]
      0x48, 0x0b, 0x47, 0x70, // or rax, [rdi + 0x70]
      0x48, 0x0b, 0x47, 0x78, // or rax, [rdi + 0x78]
      0x48, 0x85, 0xc0, // test rax, rax
      0x0f, 0x95, 0xc0, // setnz al
      0x0f, 0xb6, 0xff, // movzx edi, dil -> overwrite below: movzx edi, al
    ];
    x64Core[x64Core.length - 1] = 0xc0; // movzx edi, al
    // call host_exit (slot 0 -> offset -16): rel32 = -16 - (x64Core.length + 5)
    const rel = slotOffset(0) - (x64Core.length + 5);
    x64Core.push(0xe8, rel & 0xff, (rel >> 8) & 0xff, (rel >> 16) & 0xff, (rel >> 24) & 0xff);
    const packed = packLinuxPortableElf({ coreBytes: x64Core, allowedHostSlots: ["host_exit"] });
    assert.equal(packed.ok, true, packed.ok ? "" : packed.message);
    if (packed.ok) {
      const tmp = mkdtempSync(join(tmpdir(), "xplat-ctx128-"));
      try {
        const bin = join(tmp, "ctxzero");
        writeFileSync(bin, packed.image, { mode: 0o755 });
        const run = spawnSync(bin, ["arg1", "arg2"], { env: { FOO: "bar" } });
        assert.equal(run.status, 0);
      } finally {
        rmSync(tmp, { recursive: true, force: true });
      }
    }
  }
});

test("virtual host enforces 9-kind handle matrix, poller close, >1024 cycles, and non-wrapping generation retirement", () => {
  // 1. Matrix checks:
  //    - dir_open("/") -> x20; host_close(x20) == -EBADF (-9); host_dir_close(x20) == 0
  //    - open("/f", RDWR|CREAT, 0644) -> x21; host_dir_close(x21) == -EBADF (-9)
  //    - poll_create() -> x22; poll_ctl(x22, ADD, x21, IN, 1) == -EBADF (-9)
  //    - host_close(x21) == 0; host_close(x22) == 0; poll_wait(x22, scratch, 4, 0) == -EBADF (-9)
  const matrixCode: number[] = [];
  matrixCode.push(...armLdrU64(19, 0, 40)); // x19 = scratch
  // Write "/\0" at scratch+0 and "/f" at scratch+8
  matrixCode.push(...armMovZ(1, 0x2f), ...armStrU64(1, 19, 0));
  matrixCode.push(...armMovZ(1, 0x662f), ...armStrU64(1, 19, 8));

  // x20 = host_dir_open("/", 1)
  matrixCode.push(...armMovReg(0, 19), ...armMovZ(1, 1));
  matrixCode.push(...armBl(matrixCode.length, slotOffset(15)));
  matrixCode.push(...armMovReg(20, 0));
  // host_close(x20) must return -EBADF (-9)
  matrixCode.push(...armMovReg(0, 20));
  matrixCode.push(...armBl(matrixCode.length, slotOffset(3)));
  // host_dir_close(x20) must return 0
  matrixCode.push(...armMovReg(0, 20));
  matrixCode.push(...armBl(matrixCode.length, slotOffset(17)));

  // x21 = host_open("/f", 2, RDWR|CREAT, 0644)
  matrixCode.push(
    ...armAddImm(0, 19, 8),
    ...armMovZ(1, 2),
    ...armMovZ(2, HOST_OPEN_FLAGS.RDWR | HOST_OPEN_FLAGS.CREAT),
    ...armMovZ(3, 0o644),
  );
  matrixCode.push(...armBl(matrixCode.length, slotOffset(12)));
  matrixCode.push(...armMovReg(21, 0));
  // host_dir_close(x21) must return -EBADF (-9)
  matrixCode.push(...armMovReg(0, 21));
  matrixCode.push(...armBl(matrixCode.length, slotOffset(17)));

  // x22 = host_poll_create()
  matrixCode.push(...armBl(matrixCode.length, slotOffset(30)));
  matrixCode.push(...armMovReg(22, 0));
  // host_poll_ctl(x22, ADD=1, x21 /*file*/, IN=1, 1) must return -EBADF (-9)
  matrixCode.push(...armMovReg(0, 22), ...armMovZ(1, 1), ...armMovReg(2, 21), ...armMovZ(3, 1), ...armMovZ(4, 1));
  matrixCode.push(...armBl(matrixCode.length, slotOffset(31)));

  // host_close(x21) == 0, host_close(x22) == 0, host_poll_wait(x22, scratch+64, 4, 0) == -EBADF (-9)
  matrixCode.push(...armMovReg(0, 21));
  matrixCode.push(...armBl(matrixCode.length, slotOffset(3)));
  matrixCode.push(...armMovReg(0, 22));
  matrixCode.push(...armBl(matrixCode.length, slotOffset(3)));
  matrixCode.push(...armMovReg(0, 22), ...armAddImm(1, 19, 64), ...armMovZ(2, 4), ...armMovZ(3, 0));
  matrixCode.push(...armBl(matrixCode.length, slotOffset(32)));

  matrixCode.push(...armMovZ(0, 0));
  matrixCode.push(...armBl(matrixCode.length, slotOffset(0)));

  const matrixSlots = [
    "host_exit",
    "host_close",
    "host_open",
    "host_dir_open",
    "host_dir_close",
    "host_poll_create",
    "host_poll_ctl",
    "host_poll_wait",
  ];
  const mRes = runArm64PortableEmulated({ coreBytes: matrixCode, allowedHostSlots: matrixSlots });
  assert.equal(mRes.ok, true, mRes.ok ? "" : mRes.message);
  if (!mRes.ok) return;
  assert.equal(mRes.outcome, "exited");
  assert.equal(mRes.exitCode, 0);
  const e = mRes.transcript.entries;
  assert.equal(e[1]!.slotName, "host_close");
  assert.equal(e[1]!.result, HOST_ERRNO.EBADF, "host_close on DIR must return -EBADF");
  assert.equal(e[2]!.slotName, "host_dir_close");
  assert.equal(e[2]!.result, 0, "host_dir_close on DIR must succeed");
  assert.equal(e[4]!.slotName, "host_dir_close");
  assert.equal(e[4]!.result, HOST_ERRNO.EBADF, "host_dir_close on FILE must return -EBADF");
  assert.equal(e[6]!.slotName, "host_poll_ctl");
  assert.equal(e[6]!.result, HOST_ERRNO.EBADF, "host_poll_ctl on FILE must return -EBADF");
  assert.equal(e[7]!.slotName, "host_close");
  assert.equal(e[7]!.result, 0);
  assert.equal(e[8]!.slotName, "host_close");
  assert.equal(e[8]!.result, 0, "host_close on POLLER must succeed");
  assert.equal(e[9]!.slotName, "host_poll_wait");
  assert.equal(e[9]!.result, HOST_ERRNO.EBADF, "closed POLLER must return -EBADF");

  // 2. >1,024 create/close cycles (1,100 iterations) with strictly monotonic generations on slot 3:
  const cycleCode: number[] = [];
  cycleCode.push(...armMovZ(19, 1100)); // loop counter
  const loopOff = cycleCode.length;
  cycleCode.push(...armBl(cycleCode.length, slotOffset(30))); // host_poll_create() -> x0
  cycleCode.push(...armBl(cycleCode.length, slotOffset(3))); // host_close(x0)
  // subs x19, x19, #1 -> 0xf1000673
  cycleCode.push(0x73, 0x06, 0x00, 0xf1);
  // b.ne loopOff
  cycleCode.push(...armBcond(1, loopOff - cycleCode.length));
  cycleCode.push(...armMovZ(0, 0));
  cycleCode.push(...armBl(cycleCode.length, slotOffset(0)));

  const cycleRes = runArm64PortableEmulated({
    coreBytes: cycleCode,
    allowedHostSlots: ["host_exit", "host_close", "host_poll_create"],
    maxTranscriptEntries: 4096,
  });
  assert.equal(cycleRes.ok, true, cycleRes.ok ? "" : cycleRes.message);
  if (!cycleRes.ok) return;
  assert.equal(cycleRes.outcome, "exited");
  assert.equal(cycleRes.exitCode, 0);
  // 1st create = (1 << 16) | 3; 1100th create = (1100 << 16) | 3
  assert.equal(cycleRes.transcript.entries[0]!.result, (1 << 16) | 3);
  assert.equal(cycleRes.transcript.entries[1099 * 2]!.result, (1100 << 16) | 3);

  // 3. Non-wrapping permanent retirement at gen=0xFFFF:
  //    Start at gen=0xFFFE: create #1 -> (0xFFFE<<16)|3, close -> gen=0xFFFF;
  //    create #2 -> (0xFFFF<<16)|3, close -> slot 3 PERMANENTLY RETIRED;
  //    create #3 -> (0xFFFE<<16)|4 (slot 4, NEVER wraps slot 3 back to gen=1!).
  const retireCode: number[] = [];
  for (let k = 0; k < 3; k++) {
    retireCode.push(...armBl(retireCode.length, slotOffset(30)));
    retireCode.push(...armBl(retireCode.length, slotOffset(3)));
  }
  retireCode.push(...armMovZ(0, 0));
  retireCode.push(...armBl(retireCode.length, slotOffset(0)));

  const retireRes = runArm64PortableEmulated({
    coreBytes: retireCode,
    allowedHostSlots: ["host_exit", "host_close", "host_poll_create"],
    initialHandleGen: 0xfffe,
  });
  assert.equal(retireRes.ok, true, retireRes.ok ? "" : retireRes.message);
  if (!retireRes.ok) return;
  assert.equal(retireRes.outcome, "exited");
  assert.equal(retireRes.transcript.entries[0]!.result, ((0xfffe << 16) | 3) >>> 0);
  assert.equal(retireRes.transcript.entries[2]!.result, ((0xffff << 16) | 3) >>> 0);
  assert.equal(retireRes.transcript.entries[4]!.result, ((0xfffe << 16) | 4) >>> 0);
});

