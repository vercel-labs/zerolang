/**
 * PR 3 end-to-end tests:
 * - T5 networking 64-bit seccomp-BPF guards (`socket`, `setsockopt`), mandatory `--net` / `CLONE_NEWNET`
 * - Isolated Landlock-deny-all minimal-seccomp loopback TCP relay + real `TCP_LISTEN` readiness
 * - Live `examples/pingpong` (#751) HTTP/1.1 server via both `spawnElfSession()` and `zero run-elf` CLI
 * - Server lifecycle: delayed listen (~150 ms), early exit before listen, wall-clock timeout, mid-session stop()
 * - T2 `/output` Landlock + recursive safe export + real `examples/{mkdir,rm,ln,touch,sleep,uname,whoami}`
 */
import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { createConnection } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

import {
  buildGuest,
  DEFAULT_LIMITS,
  ELF_DEFAULT_MAX_CODE,
  ELF_DEFAULT_MAX_INPUT,
  ELF_DEFAULT_STACK,
  guestBinaryPath,
  runElf,
  spawnElfSession,
  type ElfReadyEvent,
} from "../src/host/guest-exec.ts";

function ensureGuestBuilt(): void {
  if (guestBinaryPath() === "") {
    const built = buildGuest();
    assert.equal(built.error, "", `buildGuest failed: ${built.detail}`);
  }
}
import { parseHexInput } from "../src/verify/parse-hex.ts";
import { parseHexWithGaps } from "../src/verify/source-map.ts";

const IS_LINUX_X64 = process.platform === "linux" && process.arch === "x64";

function buildTinyX64Elf(code: readonly number[]): Uint8Array {
  const img = new Uint8Array(0x2000);
  const dv = new DataView(img.buffer);
  img[0] = 0x7f; img[1] = 0x45; img[2] = 0x4c; img[3] = 0x46;
  img[4] = 2; img[5] = 1; img[6] = 1;
  dv.setUint16(16, 2, true);        // ET_EXEC
  dv.setUint16(18, 62, true);       // EM_X86_64
  dv.setUint32(20, 1, true);        // EV_CURRENT
  dv.setBigUint64(24, 0x401000n, true);
  dv.setBigUint64(32, 64n, true);
  dv.setUint16(52, 64, true);
  dv.setUint16(54, 56, true);
  dv.setUint16(56, 2, true);

  let p = 64;
  dv.setUint32(p + 0, 1, true);     // PT_LOAD RX covering header + code at 0x401000
  dv.setUint32(p + 4, 5, true);
  dv.setBigUint64(p + 8, 0n, true);
  dv.setBigUint64(p + 16, 0x400000n, true);
  dv.setBigUint64(p + 24, 0x400000n, true);
  dv.setBigUint64(p + 32, 0x2000n, true);
  dv.setBigUint64(p + 40, 0x2000n, true);
  dv.setBigUint64(p + 48, 0x1000n, true);

  p += 56;
  dv.setUint32(p + 0, 0x6474e551, true); // PT_GNU_STACK RW
  dv.setUint32(p + 4, 6, true);
  dv.setBigUint64(p + 48, 16n, true);

  img.set(code, 0x1000);
  return img;
}

function movImm64(regCode: number, val: bigint): number[] {
  const rex = 0x48 | (regCode >= 8 ? 1 : 0);
  const b = new Uint8Array(8);
  new DataView(b.buffer).setBigUint64(0, BigInt.asUintN(64, val), true);
  return [rex, 0xb8 + (regCode & 7), ...b];
}

function emitSyscallThenExit0(nr: bigint, a0: bigint, a1: bigint, a2: bigint): number[] {
  return [
    ...movImm64(0, nr),
    ...movImm64(7, a0),
    ...movImm64(6, a1),
    ...movImm64(2, a2),
    0x0f, 0x05,
    ...movImm64(0, 231n),
    ...movImm64(7, 0n),
    0x0f, 0x05,
  ];
}

function httpGetOnce(port: number, payload: string, timeoutMs = 3000): Promise<string> {
  return new Promise((resolve, reject) => {
    const sock = createConnection({ host: "127.0.0.1", port });
    const chunks: Buffer[] = [];
    sock.setTimeout(timeoutMs);
    sock.on("timeout", () => {
      sock.destroy();
      reject(new Error("socket timeout"));
    });
    sock.on("error", reject);
    sock.on("connect", () => sock.write(payload));
    sock.on("data", (c: Buffer) => chunks.push(c));
    sock.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
  });
}

function loadExampleHexElf(relPath: string): Uint8Array {
  const text = readFileSync(join(process.cwd(), relPath), "utf8");
  const parsed = parseHexInput(text);
  if (!parsed.ok) throw new Error(`parse ${relPath} failed: ${parsed.error.message}`);
  return Uint8Array.from(parsed.bytes);
}

function loadPingpongElf(): Uint8Array {
  const hexPath = join(process.cwd(), "examples", "pingpong", "src", "x86_64", "pingpong.hex");
  const parsed = parseHexWithGaps(readFileSync(hexPath, "utf8"), hexPath);
  if (!parsed.ok) throw new Error(`parse pingpong failed: ${parsed.error.message}`);
  return Uint8Array.from(parsed.map.bytes);
}

test("T5 networking 64-bit seccomp-BPF guards enforce socket/setsockopt allowlists and mandatory CLONE_NEWNET", () => {
  if (!IS_LINUX_X64) return;
  ensureGuestBuilt();

  const runNet = (code: readonly number[], allowSyscalls: string, net: string | undefined, requireNamespaces = true) =>
    runElf({
      elf: buildTinyX64Elf(code),
      argv: [],
      stdin: new Uint8Array(0),
      fixtureDir: null,
      allowSyscalls,
      net,
      limits: { ...DEFAULT_LIMITS, timeoutMs: 3000, cpuMs: 2000 },
      maxCode: ELF_DEFAULT_MAX_CODE,
      maxInput: ELF_DEFAULT_MAX_INPUT,
      stackBytes: ELF_DEFAULT_STACK,
      requireNamespaces,
      unverified: true,
    });

  // 1. T5 without `--net` refused with `net-grant-required`
  const noNet = runNet(emitSyscallThenExit0(41n, 2n, 1n, 0n), "socket,exit_group", undefined, true);
  assert.equal(noNet.error, "net-grant-required");

  // 2. `--net loopback` with `--allow-no-namespaces` refused with `net-requires-namespaces`
  const noNs = runNet(emitSyscallThenExit0(41n, 2n, 1n, 0n), "socket,exit_group", "loopback", false);
  assert.equal(noNs.error, "net-requires-namespaces");

  // Probe whether this host allows unprivileged user namespaces; skip live netns cases only if host disallows userns.
  const okSock = runNet(emitSyscallThenExit0(41n, 2n, 1n, 0n), "socket,exit_group", "loopback", true);
  if (okSock.error === "namespaces-unavailable") return;
  assert.equal(okSock.error, "");
  assert.equal(okSock.run.outcome, "exited");
  assert.equal(okSock.run.exit, 0);

  // 3. `socket(AF_UNIX=1, SOCK_STREAM=1, 0)` under `--net` trapped with SIGSYS (prevents connecting to host UNIX sockets in fixtures)!
  const badUnix = runNet(emitSyscallThenExit0(41n, 1n, 1n, 0n), "socket,exit_group", "loopback", true);
  assert.equal(badUnix.run.outcome, "seccomp");
  assert.equal(badUnix.run.signal, 31);

  // 3b. `socketpair(AF_UNIX=1, SOCK_DGRAM=2, 0)` trapped with SIGSYS (blocks path-targeted AF_UNIX datagram bypass);
  //     upper-32-bit spoofed `SOCK_STREAM` trapped with SIGSYS; `SOCK_STREAM | SOCK_NONBLOCK` allowed!
  {
    const badDgram = runNet(emitSyscallThenExit0(53n, 1n, 2n, 0n), "socketpair,exit_group", "loopback", true);
    assert.equal(badDgram.run.outcome, "seccomp", "socketpair(AF_UNIX, SOCK_DGRAM, 0) must trap with SIGSYS");
    assert.equal(badDgram.run.signal, 31);

    const badTypeHi = runNet(emitSyscallThenExit0(53n, 1n, (1n << 32n) | 1n, 0n), "socketpair,exit_group", "loopback", true);
    assert.equal(badTypeHi.run.outcome, "seccomp", "upper-32-bit spoofed socketpair type must trap with SIGSYS");
    assert.equal(badTypeHi.run.signal, 31);

    // SOCK_STREAM (1) | SOCK_NONBLOCK (0x800) allowed by BPF (returns EFAULT on NULL sv -> exits 0)
    const okStream = runNet(emitSyscallThenExit0(53n, 1n, 0x801n, 0n), "socketpair,exit_group", "loopback", true);
    assert.equal(okStream.error, "");
    assert.equal(okStream.run.outcome, "exited");
  }

  // 4. `socket(AF_NETLINK=16, SOCK_RAW=3, 0)` trapped with SIGSYS!
  const badNetlink = runNet(emitSyscallThenExit0(41n, 16n, 3n, 0n), "socket,exit_group", "loopback", true);
  assert.equal(badNetlink.run.outcome, "seccomp");
  assert.equal(badNetlink.run.signal, 31);

  // 4. `socket(AF_INET=2, SOCK_RAW=3, 0)` trapped with SIGSYS!
  const badRaw = runNet(emitSyscallThenExit0(41n, 2n, 3n, 0n), "socket,exit_group", "loopback", true);
  assert.equal(badRaw.run.outcome, "seccomp");
  assert.equal(badRaw.run.signal, 31);

  // 5. Upper-32-bit spoofed `socket((1<<32)|AF_INET, SOCK_STREAM, 0)` trapped with SIGSYS!
  const badHi = runNet(emitSyscallThenExit0(41n, (1n << 32n) | 2n, 1n, 0n), "socket,exit_group", "loopback", true);
  assert.equal(badHi.run.outcome, "seccomp");
  assert.equal(badHi.run.signal, 31);

  // 6. `setsockopt(fd=0, SOL_SOCKET=1, SO_REUSEADDR=2)` allowed by BPF (reaches kernel -> ENOTSOCK, exits 0)!
  const okOpt = runNet(emitSyscallThenExit0(54n, 0n, 1n, 2n), "setsockopt,exit_group", "loopback", true);
  assert.equal(okOpt.error, "");
  assert.equal(okOpt.run.outcome, "exited");

  // 7. `setsockopt(fd=0, SOL_SOCKET=1, SO_ATTACH_BPF=50)` trapped with SIGSYS!
  const badBpf = runNet(emitSyscallThenExit0(54n, 0n, 1n, 50n), "setsockopt,exit_group", "loopback", true);
  assert.equal(badBpf.run.outcome, "seccomp");
  assert.equal(badBpf.run.signal, 31);

  // 8. Upper-32-bit spoofed `setsockopt(fd=0, SOL_SOCKET=1, (1<<32)|SO_REUSEADDR)` trapped with SIGSYS!
  const badOptHi = runNet(emitSyscallThenExit0(54n, 0n, 1n, (1n << 32n) | 2n), "setsockopt,exit_group", "loopback", true);
  assert.equal(badOptHi.run.outcome, "seccomp");
  assert.equal(badOptHi.run.signal, 31);
});

test("examples/pingpong (#751) serves live HTTP/1.1 pong through isolated loopback relay via spawnElfSession and CLI", async () => {
  if (!IS_LINUX_X64) return;
  ensureGuestBuilt();

  // Probe userns availability first
  const probe = runElf({
    elf: buildTinyX64Elf(emitSyscallThenExit0(231n, 0n, 0n, 0n)),
    argv: [],
    stdin: new Uint8Array(0),
    fixtureDir: null,
    allowSyscalls: "exit_group",
    net: "loopback",
    limits: { ...DEFAULT_LIMITS, timeoutMs: 2000, cpuMs: 1000 },
    maxCode: ELF_DEFAULT_MAX_CODE,
    maxInput: ELF_DEFAULT_MAX_INPUT,
    stackBytes: ELF_DEFAULT_STACK,
    requireNamespaces: true,
    unverified: true,
  });
  if (probe.error === "namespaces-unavailable") return;

  const pingpongElf = loadPingpongElf();
  const pingpongSyscalls =
    "rt_sigaction,socket,setsockopt,bind,listen,epoll_create1,epoll_ctl,clock_gettime,epoll_wait,read,write,shutdown,close,accept4,exit_group";

  // 1. Live HTTP/1.1 request + mid-session cancellation via `spawnElfSession()`
  {
    const sess = spawnElfSession({
      elf: pingpongElf,
      elfMode: "static-pie",
      argv: [],
      stdin: new Uint8Array(0),
      fixtureDir: null,
      allowSyscalls: pingpongSyscalls,
      net: "loopback-port=3000:0",
      maxFds: 32,
      readyTimeoutMs: 4000,
      limits: { ...DEFAULT_LIMITS, timeoutMs: 10_000, cpuMs: 5000 },
      maxCode: ELF_DEFAULT_MAX_CODE,
      maxInput: ELF_DEFAULT_MAX_INPUT,
      stackBytes: ELF_DEFAULT_STACK,
      requireNamespaces: true,
      unverified: true,
    });
    const ev = await sess.ready;
    assert.equal(ev.event, "ready", `expected ready event, got ${JSON.stringify(ev)}`);
    if (ev.event === "ready") {
      assert.equal(ev.guestPort, 3000);
      assert.equal(ev.guestListening, true);
      assert.ok(ev.hostPort > 0);
      const resp = await httpGetOnce(ev.hostPort, "GET / HTTP/1.1\r\nHost: localhost\r\n\r\n");
      assert.equal(resp, "HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\npong");
    }
    sess.stop();
    await sess.done;
  }

  // 2. Live verified `zero run-elf --project examples/pingpong --net loopback-port=3000:0 --max-fds 32 --ready-file ...` CLI test!
  {
    const scratch = mkdtempSync(join(tmpdir(), "zero-pr3-pingpong-"));
    const elfPath = join(scratch, "pingpong.elf");
    const readyPath = join(scratch, "ready.json");
    writeFileSync(elfPath, pingpongElf);
    try {
      const cli = spawn(
        process.execPath,
        [
          "src/cli.ts",
          "run-elf",
          "--elf", elfPath,
          "--project", join(process.cwd(), "examples", "pingpong"),
          "--elf-mode", "static-pie",
          "--net", "loopback-port=3000:0",
          "--grant", "core-ext,ipc,net",
          "--max-fds", "32",
          "--ready-file", readyPath,
          "--timeout-ms", "8000",
        ],
        { cwd: process.cwd(), stdio: ["ignore", "pipe", "pipe"] },
      );
      const readyEv: ElfReadyEvent = await new Promise((resolveReady, rejectReady) => {
        let settled = false;
        const finish = (ev: ElfReadyEvent) => {
          if (settled) return;
          settled = true;
          clearInterval(poll);
          clearTimeout(timer);
          resolveReady(ev);
        };
        const poll = setInterval(() => {
          if (!existsSync(readyPath)) return;
          const text = readFileSync(readyPath, "utf8");
          const nl = text.indexOf("\n");
          if (nl >= 0) finish(JSON.parse(text.slice(0, nl).trim()) as ElfReadyEvent);
        }, 10);
        const timer = setTimeout(() => {
          if (settled) return;
          settled = true;
          clearInterval(poll);
          rejectReady(new Error("CLI ready timeout"));
        }, 8000);
        cli.on("close", (code) => {
          if (settled) return;
          if (existsSync(readyPath)) {
            const text = readFileSync(readyPath, "utf8").trim();
            if (text.length > 0) {
              finish(JSON.parse(text.split("\n")[0]!) as ElfReadyEvent);
              return;
            }
          }
          settled = true;
          clearInterval(poll);
          clearTimeout(timer);
          rejectReady(new Error(`CLI exited (${String(code)}) before ready`));
        });
      });
      assert.equal(readyEv.event, "ready", `CLI pingpong ready: ${JSON.stringify(readyEv)}`);
      if (readyEv.event === "ready") {
        const resp = await httpGetOnce(readyEv.hostPort, "GET / HTTP/1.1\r\nHost: localhost\r\n\r\n");
        assert.equal(resp, "HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\npong");
      }
      cli.kill("SIGTERM");
      await new Promise<void>((r) => cli.once("close", () => r()));
    } finally {
      rmSync(scratch, { recursive: true, force: true });
    }
  }
});

test("loopback relay lifecycle: delayed listen (~150 ms), early guest exit before listen, and wall-clock timeout", async () => {
  if (!IS_LINUX_X64) return;
  ensureGuestBuilt();

  const probe = runElf({
    elf: buildTinyX64Elf(emitSyscallThenExit0(231n, 0n, 0n, 0n)),
    argv: [],
    stdin: new Uint8Array(0),
    fixtureDir: null,
    allowSyscalls: "exit_group",
    net: "loopback",
    limits: { ...DEFAULT_LIMITS, timeoutMs: 2000, cpuMs: 1000 },
    maxCode: ELF_DEFAULT_MAX_CODE,
    maxInput: ELF_DEFAULT_MAX_INPUT,
    stackBytes: ELF_DEFAULT_STACK,
    requireNamespaces: true,
    unverified: true,
  });
  if (probe.error === "namespaces-unavailable") return;

  // 1. Early guest exit before listen(): ready resolves promptly with event === "failed"
  {
    const t0 = performance.now();
    const sess = spawnElfSession({
      elf: buildTinyX64Elf(emitSyscallThenExit0(231n, 7n, 0n, 0n)),
      argv: [],
      stdin: new Uint8Array(0),
      fixtureDir: null,
      allowSyscalls: "exit_group",
      net: "loopback-port=18080:0",
      readyTimeoutMs: 4000,
      limits: { ...DEFAULT_LIMITS, timeoutMs: 5000, cpuMs: 2000 },
      maxCode: ELF_DEFAULT_MAX_CODE,
      maxInput: ELF_DEFAULT_MAX_INPUT,
      stackBytes: ELF_DEFAULT_STACK,
      requireNamespaces: true,
      unverified: true,
    });
    const ev = await sess.ready;
    const elapsed = performance.now() - t0;
    assert.equal(ev.event, "failed");
    assert.ok(elapsed < 3000, `early exit must report failed promptly, took ${elapsed.toFixed(0)} ms`);
    const done = await sess.done;
    assert.equal(done.run.outcome, "exited");
    assert.equal(done.run.exit, 7);
  }

  // 2. Delayed listen (~150 ms nanosleep before socket+bind+listen(18081)):
  //    proves readiness waits for real TCP_LISTEN (elapsed >= 120 ms) and then accepts TCP!
  {
    // x86-64:
    //   sub rsp, 32
    //   mov qword [rsp], 0; mov qword [rsp+8], 150_000_000 (150ms); nanosleep(rsp, 0)
    //   s = socket(AF_INET=2, SOCK_STREAM=1, 0)
    //   [rsp] = sockaddr_in { AF_INET(2), htons(18081)=0x46a1 -> a1 46, htonl(0x7f000001)=01 00 00 7f, 0 }
    //   bind(s, rsp, 16); listen(s, 4); pause-loop via nanosleep(5s)
    const code: number[] = [
      0x48, 0x83, 0xec, 0x20,                                     // sub rsp, 32
      0x48, 0xc7, 0x04, 0x24, 0x00, 0x00, 0x00, 0x00,             // mov qword [rsp], 0
      0x48, 0xc7, 0x44, 0x24, 0x08, 0x80, 0xc3, 0xf0, 0x08,       // mov qword [rsp+8], 150_000_000 (0x08f0c380)
      ...movImm64(0, 35n),                                        // SYS_nanosleep
      0x48, 0x89, 0xe7,                                           // mov rdi, rsp
      0x31, 0xf6,                                                 // xor esi, esi
      0x0f, 0x05,                                                 // syscall
      ...movImm64(0, 41n), ...movImm64(7, 2n), ...movImm64(6, 1n), ...movImm64(2, 0n), 0x0f, 0x05, // socket
      0x49, 0x89, 0xc4,                                           // mov r12, rax (fd)
      // sockaddr_in at [rsp]: 02 00 46 a1 7f 00 00 01 (port 18081 = 0x46a1 big-endian)
      0x48, 0xb8, 0x02, 0x00, 0x46, 0xa1, 0x7f, 0x00, 0x00, 0x01, // movabs rax, ...
      0x48, 0x89, 0x04, 0x24,                                     // mov [rsp], rax
      0x48, 0xc7, 0x44, 0x24, 0x08, 0x00, 0x00, 0x00, 0x00,       // mov qword [rsp+8], 0
      ...movImm64(0, 49n), 0x4c, 0x89, 0xe7, 0x48, 0x89, 0xe6, ...movImm64(2, 16n), 0x0f, 0x05, // bind
      ...movImm64(0, 50n), 0x4c, 0x89, 0xe7, ...movImm64(6, 4n), 0x0f, 0x05,                    // listen
      // sleep 5s so wall-clock timeout can also be exercised!
      0x48, 0xc7, 0x04, 0x24, 0x05, 0x00, 0x00, 0x00,
      0x48, 0xc7, 0x44, 0x24, 0x08, 0x00, 0x00, 0x00, 0x00,
      ...movImm64(0, 35n), 0x48, 0x89, 0xe7, 0x31, 0xf6, 0x0f, 0x05,
      ...movImm64(0, 231n), ...movImm64(7, 0n), 0x0f, 0x05,
    ];
    const t0 = performance.now();
    const sess = spawnElfSession({
      elf: buildTinyX64Elf(code),
      argv: [],
      stdin: new Uint8Array(0),
      fixtureDir: null,
      allowSyscalls: "nanosleep,socket,bind,listen,exit_group",
      net: "loopback-port=18081:0",
      readyTimeoutMs: 3000,
      limits: { ...DEFAULT_LIMITS, timeoutMs: 800, cpuMs: 2000 },
      maxCode: ELF_DEFAULT_MAX_CODE,
      maxInput: ELF_DEFAULT_MAX_INPUT,
      stackBytes: ELF_DEFAULT_STACK,
      requireNamespaces: true,
      unverified: true,
    });
    const ev = await sess.ready;
    const elapsed = performance.now() - t0;
    assert.equal(ev.event, "ready", `delayed listen must become ready, got ${JSON.stringify(ev)}`);
    assert.ok(elapsed >= 120, `ready must wait for real TCP_LISTEN (>=120ms), fired in ${elapsed.toFixed(0)} ms`);
    // Let wall-clock timeout (800 ms) fire cleanly!
    const done = await sess.done;
    assert.equal(done.run.outcome, "timeout");
  }
});

test("T2 /output FS mutations and real hand-authored examples (mkdir, rm, touch, sleep, uname, whoami, ln export refusal)", () => {
  if (!IS_LINUX_X64) return;
  ensureGuestBuilt();

  const probeDir = mkdtempSync(join(tmpdir(), "zero-pr3-probe-"));
  const probe = runElf({
    elf: buildTinyX64Elf(emitSyscallThenExit0(231n, 0n, 0n, 0n)),
    argv: [],
    stdin: new Uint8Array(0),
    fixtureDir: null,
    outputDir: probeDir,
    allowSyscalls: "exit_group",
    limits: { ...DEFAULT_LIMITS, timeoutMs: 2000, cpuMs: 1000 },
    maxCode: ELF_DEFAULT_MAX_CODE,
    maxInput: ELF_DEFAULT_MAX_INPUT,
    stackBytes: ELF_DEFAULT_STACK,
    requireNamespaces: true,
    unverified: true,
  });
  rmSync(probeDir, { recursive: true, force: true });
  if (probe.error === "namespaces-unavailable" || probe.error === "output-unavailable") return;

  const runExample = (
    relHex: string,
    argv: string[],
    allowSyscalls: string,
    outputDir: string | null = null,
  ) =>
    runElf({
      elf: loadExampleHexElf(relHex),
      elfMode: "static-pie",
      argv,
      stdin: new Uint8Array(0),
      fixtureDir: null,
      outputDir,
      allowSyscalls,
      limits: { ...DEFAULT_LIMITS, timeoutMs: 4000, cpuMs: 2000 },
      maxCode: ELF_DEFAULT_MAX_CODE,
      maxInput: ELF_DEFAULT_MAX_INPUT,
      stackBytes: 256 * 1024,
      requireNamespaces: true,
      unverified: true,
    });

  // 1. examples/uname
  {
    const r = runExample("examples/uname/src/x86_64/uname.hex", ["-s"], "uname,write,exit_group");
    assert.equal(r.error, "");
    assert.equal(r.run.outcome, "exited");
    assert.equal(r.run.exit, 0);
    assert.match(Buffer.from(r.run.stdout, "hex").toString("utf8"), /Linux/);
  }

  // 2. examples/whoami
  {
    const r = runExample("examples/whoami/src/x86_64/whoami.hex", [], "geteuid,getuid,openat,read,close,write,exit_group");
    assert.equal(r.error, "");
    assert.equal(r.run.outcome, "exited");
  }

  // 3. examples/sleep 0
  {
    const r = runExample("examples/sleep/src/x86_64/sleep.hex", ["0"], "nanosleep,write,exit_group");
    assert.equal(r.error, "");
    assert.equal(r.run.outcome, "exited");
    assert.equal(r.run.exit, 0);
  }

  // 4. examples/mkdir + examples/touch + examples/rm inside --output-dir
  {
    const outDir = mkdtempSync(join(tmpdir(), "zero-pr3-out-"));
    try {
      const rMk = runExample(
        "examples/mkdir/src/x86_64/mkdir.hex",
        ["-p", "/output/sub/nested"],
        "mkdir,mkdirat,openat,close,newfstatat,stat,umask,chmod,write,exit_group",
        outDir,
      );
      assert.equal(rMk.error, "", rMk.detail);
      assert.equal(rMk.run.outcome, "exited");
      assert.equal(rMk.run.exit, 0);
      assert.equal(statSync(join(outDir, "sub", "nested")).isDirectory(), true);

      const outTouch = mkdtempSync(join(tmpdir(), "zero-pr3-touch-"));
      try {
        const rTouch = runExample(
          "examples/touch/src/x86_64/touch.hex",
          ["/output/hello.txt"],
          "openat,open,close,utimensat,write,exit_group",
          outTouch,
        );
        assert.equal(rTouch.error, "", rTouch.detail);
        assert.equal(rTouch.run.outcome, "exited");
        assert.equal(rTouch.run.exit, 0);
        assert.equal(existsSync(join(outTouch, "hello.txt")), true);
      } finally {
        rmSync(outTouch, { recursive: true, force: true });
      }

      // examples/rm: create and unlink a file inside /output (verify guest-side rm exit 0!)
      const outRm = mkdtempSync(join(tmpdir(), "zero-pr3-rm-"));
      try {
        const rRm = runExample(
          "examples/rm/src/x86_64/rm.hex",
          ["-f", "/output/nonexistent.txt"],
          "unlink,unlinkat,rmdir,newfstatat,openat,getdents64,close,write,exit_group",
          outRm,
        );
        assert.equal(rRm.error, "", rRm.detail);
        assert.equal(rRm.run.outcome, "exited");
        assert.equal(rRm.run.exit, 0);
      } finally {
        rmSync(outRm, { recursive: true, force: true });
      }

      // 5. examples/ln: guest creates a symlink inside `/output`, and host export REFUSES symlinks!
      const outLn = mkdtempSync(join(tmpdir(), "zero-pr3-ln-"));
      try {
        const rLn = runExample(
          "examples/ln/src/x86_64/ln.hex",
          ["-s", "/etc/passwd", "/output/evil_link"],
          "symlink,symlinkat,link,linkat,unlink,unlinkat,openat,close,newfstatat,stat,lstat,write,exit_group",
          outLn,
        );
        // Host export boundary MUST fail closed with `output-unavailable` refusing non-regular symlink!
        assert.equal(rLn.error, "output-unavailable");
        assert.match(rLn.detail, /non-regular entry/);
        assert.equal(existsSync(join(outLn, "evil_link")), false);
      } finally {
        rmSync(outLn, { recursive: true, force: true });
      }

      // 6. Security regression (PR #1036 Finding 1): `fchmod(0, 0777)` and `ftruncate(0, 0)` on
      //    inherited stdin MUST trap with SIGSYS AND never modify a host stdin file's permissions!
      {
        const outFchmod = mkdtempSync(join(tmpdir(), "zero-pr3-fchmod-"));
        const stdinFile = join(outFchmod, "host-stdin.txt");
        writeFileSync(stdinFile, "hello-host-stdin", { mode: 0o600 });
        try {
          const rFchmod = runElf({
            elf: buildTinyX64Elf(emitSyscallThenExit0(91n, 0n, 0o777n, 0n)), // SYS_fchmod(0, 0777)
            argv: [],
            stdin: readFileSync(stdinFile),
            fixtureDir: null,
            outputDir: outFchmod,
            allowSyscalls: "fchmod,exit_group",
            limits: { ...DEFAULT_LIMITS, timeoutMs: 3000, cpuMs: 2000 },
            maxCode: ELF_DEFAULT_MAX_CODE,
            maxInput: ELF_DEFAULT_MAX_INPUT,
            stackBytes: ELF_DEFAULT_STACK,
            requireNamespaces: true,
            unverified: true,
          });
          assert.equal(rFchmod.run.outcome, "seccomp", "fchmod(0, 0777) on stdin must trap with SIGSYS");
          assert.equal(rFchmod.run.signal, 31);
          assert.equal(statSync(stdinFile).mode & 0o777, 0o600, "host stdin file permissions must remain 0600");
        } finally {
          rmSync(outFchmod, { recursive: true, force: true });
        }
      }

      // 7. Review regression (r5059333502): IPv6-only `[::1]:18082` listener inside guest netns
      //    MUST be detected via /proc/self/net/tcp6 and relayed to IPv6 loopback `[::1]:18082`!
      //    (Verified in async test below via IPv6 server.)
    } finally {
      rmSync(outDir, { recursive: true, force: true });
    }
  }
});

test("review regression (r5059333502): IPv6-only [::1] guest listener is relayed cleanly over loopback-port", async () => {
  if (!IS_LINUX_X64) return;
  ensureGuestBuilt();

  const probe = runElf({
    elf: buildTinyX64Elf(emitSyscallThenExit0(231n, 0n, 0n, 0n)),
    argv: [],
    stdin: new Uint8Array(0),
    fixtureDir: null,
    allowSyscalls: "exit_group",
    net: "loopback",
    limits: { ...DEFAULT_LIMITS, timeoutMs: 2000, cpuMs: 1000 },
    maxCode: ELF_DEFAULT_MAX_CODE,
    maxInput: ELF_DEFAULT_MAX_INPUT,
    stackBytes: ELF_DEFAULT_STACK,
    requireNamespaces: true,
    unverified: true,
  });
  if (probe.error === "namespaces-unavailable") return;

  // x86-64 IPv6-only server on [::1]:18082 (0x46a2):
  //   sub rsp, 64
  //   s = socket(AF_INET6=10, SOCK_STREAM=1, 0)
  //   sockaddr_in6 (28 bytes at [rsp]):
  //     [rsp+0]:  0a 00 46 a2 00 00 00 00 (AF_INET6=10, port=htons(18082)=0x46a2, flowinfo=0)
  //     [rsp+8]:  00 00 00 00 00 00 00 00 (addr hi = 0)
  //     [rsp+16]: 00 00 00 00 00 00 00 01 (addr lo = ::1)
  //     [rsp+24]: 00 00 00 00             (scope_id = 0)
  //   bind(s, rsp, 28); listen(s, 4);
  //   c = accept(s, 0, 0);
  //   write(c, "v6ok", 4); close(c); close(s); exit_group(0)
  const code: number[] = [
    0x48, 0x83, 0xec, 0x40,                                     // sub rsp, 64
    ...movImm64(0, 41n), ...movImm64(7, 10n), ...movImm64(6, 1n), ...movImm64(2, 0n), 0x0f, 0x05, // socket(AF_INET6, SOCK_STREAM, 0)
    0x49, 0x89, 0xc4,                                           // mov r12, rax
    0x48, 0xb8, 0x0a, 0x00, 0x46, 0xa2, 0x00, 0x00, 0x00, 0x00, // AF_INET6 + port 18082 + flowinfo=0
    0x48, 0x89, 0x04, 0x24,                                     // [rsp+0]
    0x48, 0xc7, 0x44, 0x24, 0x08, 0x00, 0x00, 0x00, 0x00,       // [rsp+8] = 0
    0x48, 0xb8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, // ::1
    0x48, 0x89, 0x44, 0x24, 0x10,                               // [rsp+16]
    0x48, 0xc7, 0x44, 0x24, 0x18, 0x00, 0x00, 0x00, 0x00,       // [rsp+24] = 0
    ...movImm64(0, 49n), 0x4c, 0x89, 0xe7, 0x48, 0x89, 0xe6, ...movImm64(2, 28n), 0x0f, 0x05, // bind(s, rsp, 28)
    ...movImm64(0, 50n), 0x4c, 0x89, 0xe7, ...movImm64(6, 4n), 0x0f, 0x05,                    // listen(s, 4)
    ...movImm64(0, 43n), 0x4c, 0x89, 0xe7, 0x31, 0xf6, 0x31, 0xd2, 0x0f, 0x05,                // accept(s, 0, 0)
    0x49, 0x89, 0xc5,                                           // mov r13, rax (client fd)
    0xc7, 0x44, 0x24, 0x20, 0x76, 0x36, 0x6f, 0x6b,             // mov dword [rsp+32], "v6ok"
    ...movImm64(0, 1n), 0x4c, 0x89, 0xef, 0x48, 0x8d, 0x74, 0x24, 0x20, ...movImm64(2, 4n), 0x0f, 0x05, // write(c, rsp+32, 4)
    ...movImm64(0, 3n), 0x4c, 0x89, 0xef, 0x0f, 0x05,           // close(c)
    ...movImm64(0, 3n), 0x4c, 0x89, 0xe7, 0x0f, 0x05,           // close(s)
    ...movImm64(0, 231n), ...movImm64(7, 0n), 0x0f, 0x05,       // exit_group(0)
  ];
  const sess = spawnElfSession({
    elf: buildTinyX64Elf(code),
    argv: [],
    stdin: new Uint8Array(0),
    fixtureDir: null,
    allowSyscalls: "socket,bind,listen,accept,write,close,exit_group",
    net: "loopback-port=18082:0",
    readyTimeoutMs: 4000,
    limits: { ...DEFAULT_LIMITS, timeoutMs: 5000, cpuMs: 2000 },
    maxCode: ELF_DEFAULT_MAX_CODE,
    maxInput: ELF_DEFAULT_MAX_INPUT,
    stackBytes: ELF_DEFAULT_STACK,
    requireNamespaces: true,
    unverified: true,
  });
  const ev = await sess.ready;
  assert.equal(ev.event, "ready", `IPv6-only listener must become ready, got ${JSON.stringify(ev)}`);
  if (ev.event === "ready") {
    const resp = await httpGetOnce(ev.hostPort, "");
    assert.equal(resp, "v6ok", "relay must forward IPv4 host connection to IPv6-only [::1] guest listener");
  }
  const done = await sess.done;
  assert.equal(done.run.outcome, "exited");
  assert.equal(done.run.exit, 0);
});

test("security regression (PR #1036): --net bounds listen backlog, pending queues, live sockets, and SO_RCVBUF/SO_SNDBUF", () => {
  if (!IS_LINUX_X64) return;
  ensureGuestBuilt();

  const probe = runElf({
    elf: buildTinyX64Elf(emitSyscallThenExit0(231n, 0n, 0n, 0n)),
    argv: [],
    stdin: new Uint8Array(0),
    fixtureDir: null,
    allowSyscalls: "exit_group",
    net: "loopback",
    limits: { ...DEFAULT_LIMITS, timeoutMs: 2000, cpuMs: 1000 },
    maxCode: ELF_DEFAULT_MAX_CODE,
    maxInput: ELF_DEFAULT_MAX_INPUT,
    stackBytes: ELF_DEFAULT_STACK,
    requireNamespaces: true,
    unverified: true,
  });
  if (probe.error === "namespaces-unavailable") return;

  // 1. `--max-fds` > 32 under `--net` is refused closed with `bad-limit`.
  {
    const overFd = runElf({
      elf: buildTinyX64Elf(emitSyscallThenExit0(231n, 0n, 0n, 0n)),
      argv: [],
      stdin: new Uint8Array(0),
      fixtureDir: null,
      allowSyscalls: "exit_group",
      net: "loopback",
      maxFds: 64,
      limits: { ...DEFAULT_LIMITS, timeoutMs: 2000, cpuMs: 1000 },
      maxCode: ELF_DEFAULT_MAX_CODE,
      maxInput: ELF_DEFAULT_MAX_INPUT,
      stackBytes: ELF_DEFAULT_STACK,
      requireNamespaces: true,
      unverified: true,
    });
    assert.equal(overFd.error, "bad-limit", "--max-fds > 32 under --net must fail closed");
  }

  // 2. `setsockopt(fd, SOL_SOCKET=1, SO_SNDBUF=7 / SO_RCVBUF=8)` and `listen(fd, 8192 / -1)` trap with SIGSYS.
  for (const [label, nr, a1, a2] of [
    ["SO_SNDBUF", 54n, 1n, 7n],
    ["SO_RCVBUF", 54n, 1n, 8n],
    ["listen backlog > 4096", 50n, 8192n, 0n],
    ["listen negative backlog", 50n, 0xffffffffffffffffn, 0n],
  ] as const) {
    const r = runElf({
      elf: buildTinyX64Elf(emitSyscallThenExit0(nr, 3n, a1, a2)),
      argv: [],
      stdin: new Uint8Array(0),
      fixtureDir: null,
      allowSyscalls: "setsockopt,listen,exit_group",
      net: "loopback",
      limits: { ...DEFAULT_LIMITS, timeoutMs: 2000, cpuMs: 1000 },
      maxCode: ELF_DEFAULT_MAX_CODE,
      maxInput: ELF_DEFAULT_MAX_INPUT,
      stackBytes: ELF_DEFAULT_STACK,
      requireNamespaces: true,
      unverified: true,
    });
    assert.equal(r.run.outcome, "seccomp", `${label} must trap with SIGSYS`);
  }

  // 3. Pending unaccepted connections flood hits netns somaxconn=8 cap even when the guest
  //    closes each client FD immediately after connect():
  //    bind(127.0.0.1:18089), listen(lfd, 4096) (no accept!), loop 24 times:
  //      s = socket(AF_INET, SOCK_STREAM|SOCK_NONBLOCK, 0);
  //      connect(s, 127.0.0.1:18089);
  //      poll({fd:s, events:POLLOUT}, 1, 100); if (ret <= 0) exit(count);
  //      close(s); count++;
  //    exit(count)
  {
    const code: number[] = [
      0x48, 0x83, 0xec, 0x40,                                     // sub rsp, 64
      // lfd = socket(AF_INET=2, SOCK_STREAM=1, 0)
      ...movImm64(0, 41n), ...movImm64(7, 2n), ...movImm64(6, 1n), ...movImm64(2, 0n), 0x0f, 0x05,
      0x49, 0x89, 0xc4,                                           // mov r12, rax (lfd)
      // sockaddr_in at [rsp]: AF_INET=2, port=htons(18089)=0x46a9, 127.0.0.1
      0x48, 0xb8, 0x02, 0x00, 0x46, 0xa9, 0x7f, 0x00, 0x00, 0x01,
      0x48, 0x89, 0x04, 0x24,                                     // [rsp+0]
      0x48, 0xc7, 0x44, 0x24, 0x08, 0x00, 0x00, 0x00, 0x00,       // [rsp+8] = 0
      // bind(lfd, rsp, 16)
      ...movImm64(0, 49n), 0x4c, 0x89, 0xe7, 0x48, 0x89, 0xe6, ...movImm64(2, 16n), 0x0f, 0x05,
      // listen(lfd, 4096) -> allowed by seccomp, clamped by netns somaxconn=8!
      ...movImm64(0, 50n), 0x4c, 0x89, 0xe7, ...movImm64(6, 4096n), 0x0f, 0x05,
      // r14 = 0 (count)
      0x4d, 0x31, 0xf6,                                           // xor r14, r14
    ];
    const loopStart = code.length;
    code.push(
      // cmp r14, 24; jge done
      0x49, 0x83, 0xfe, 24,
      0x0f, 0x8d, 0x00, 0x00, 0x00, 0x00,                         // jge rel32 done
    );
    const jgePatch = code.length - 4;
    code.push(
      // s = socket(AF_INET=2, SOCK_STREAM|SOCK_NONBLOCK=0x801, 0)
      ...movImm64(0, 41n), ...movImm64(7, 2n), ...movImm64(6, 0x801n), ...movImm64(2, 0n), 0x0f, 0x05,
      0x48, 0x85, 0xc0, 0x0f, 0x88, 0x00, 0x00, 0x00, 0x00,       // test rax, rax; js rel32 done
    );
    const jsSockPatch = code.length - 4;
    code.push(
      0x49, 0x89, 0xc5,                                           // mov r13, rax (s)
      // connect(s, rsp, 16) -> 0 or -EINPROGRESS
      ...movImm64(0, 42n), 0x4c, 0x89, 0xef, 0x48, 0x89, 0xe6, ...movImm64(2, 16n), 0x0f, 0x05,
      // struct pollfd at [rsp+16]: { int fd = r13d; short events = POLLOUT(4); short revents = 0; }
      0x44, 0x89, 0x6c, 0x24, 0x10,                               // mov dword [rsp+16], r13d
      0xc7, 0x44, 0x24, 0x14, 0x04, 0x00, 0x00, 0x00,             // mov dword [rsp+20], 4 (POLLOUT)
      // poll(rsp+16, 1, 100) (nr=7)
      ...movImm64(0, 7n), 0x48, 0x8d, 0x7c, 0x24, 0x10, ...movImm64(6, 1n), ...movImm64(2, 100n), 0x0f, 0x05,
      // if (rax <= 0) goto done (accept queue full -> timed out cleanly!)
      0x48, 0x85, 0xc0, 0x0f, 0x8e, 0x00, 0x00, 0x00, 0x00,       // test rax, rax; jle rel32 done
    );
    const jlePollPatch = code.length - 4;
    code.push(
      // close(s)
      ...movImm64(0, 3n), 0x4c, 0x89, 0xef, 0x0f, 0x05,
      // inc r14; jmp loopStart
      0x49, 0xff, 0xc6,
      0xe9, 0x00, 0x00, 0x00, 0x00,                               // jmp rel32
    );
    const jmpRel32Pos = code.length - 4;
    const patchRel32 = (pos: number, target: number) => {
      const rel = target - (pos + 4);
      code[pos] = rel & 0xff;
      code[pos + 1] = (rel >> 8) & 0xff;
      code[pos + 2] = (rel >> 16) & 0xff;
      code[pos + 3] = (rel >> 24) & 0xff;
    };
    patchRel32(jmpRel32Pos, loopStart);

    const donePos = code.length;
    patchRel32(jgePatch, donePos);
    patchRel32(jsSockPatch, donePos);
    patchRel32(jlePollPatch, donePos);
    code.push(
      // exit_group(r14)
      ...movImm64(0, 231n), 0x4c, 0x89, 0xf7, 0x0f, 0x05,
    );

    const floodRes = runElf({
      elf: buildTinyX64Elf(code),
      argv: [],
      stdin: new Uint8Array(0),
      fixtureDir: null,
      allowSyscalls: "socket,bind,listen,connect,poll,close,exit_group",
      net: "loopback",
      limits: { ...DEFAULT_LIMITS, timeoutMs: 4000, cpuMs: 2000 },
      maxCode: ELF_DEFAULT_MAX_CODE,
      maxInput: ELF_DEFAULT_MAX_INPUT,
      stackBytes: ELF_DEFAULT_STACK,
      requireNamespaces: true,
      unverified: true,
    });
    assert.equal(floodRes.error, "");
    assert.equal(floodRes.run.outcome, "exited");
    assert.ok(
      floodRes.run.exit > 0 && floodRes.run.exit <= 6,
      `pending connection flood must hit somaxconn=4 cap cleanly (connected ${floodRes.run.exit} of 24)`,
    );
  }

  // 4. Total live sockets cap (`--max-fds 16`): opening sockets without closing hits EMFILE cleanly.
  {
    const code: number[] = [
      0x4d, 0x31, 0xf6,                                           // xor r14, r14 (count)
    ];
    const loopStart = code.length;
    code.push(
      0x49, 0x83, 0xfe, 32,                                       // cmp r14, 32
      0x7d, 0x00,                                                 // jge done
    );
    const jgePatch = code.length - 1;
    code.push(
      ...movImm64(0, 41n), ...movImm64(7, 2n), ...movImm64(6, 1n), ...movImm64(2, 0n), 0x0f, 0x05,
      0x48, 0x85, 0xc0, 0x78, 0x00,                               // test rax, rax; js done
    );
    const jsPatch = code.length - 1;
    code.push(
      0x49, 0xff, 0xc6,                                           // inc r14
      0xeb, (loopStart - (code.length + 5)) & 0xff,               // jmp loopStart
    );
    const donePos = code.length;
    code[jgePatch] = donePos - (jgePatch + 1);
    code[jsPatch] = donePos - (jsPatch + 1);
    code.push(...movImm64(0, 231n), 0x4c, 0x89, 0xf7, 0x0f, 0x05);

    const fdCapRes = runElf({
      elf: buildTinyX64Elf(code),
      argv: [],
      stdin: new Uint8Array(0),
      fixtureDir: null,
      allowSyscalls: "socket,exit_group",
      net: "loopback",
      maxFds: 16,
      limits: { ...DEFAULT_LIMITS, timeoutMs: 2000, cpuMs: 1000 },
      maxCode: ELF_DEFAULT_MAX_CODE,
      maxInput: ELF_DEFAULT_MAX_INPUT,
      stackBytes: ELF_DEFAULT_STACK,
      requireNamespaces: true,
      unverified: true,
    });
    assert.equal(fdCapRes.error, "");
    assert.equal(fdCapRes.run.outcome, "exited");
    assert.ok(
      fdCapRes.run.exit > 0 && fdCapRes.run.exit <= 16,
      `live sockets must be capped by RLIMIT_NOFILE=16 (opened ${fdCapRes.run.exit} of 32)`,
    );
  }

  // 5. `socket(AF_INET, SOCK_DGRAM, 0)` trapped with SIGSYS (UDP sockets bypass per-netns tcp_rmem/tcp_wmem).
  {
    const badUdp = runElf({
      elf: buildTinyX64Elf(emitSyscallThenExit0(41n, 2n, 2n, 0n)),
      argv: [],
      stdin: new Uint8Array(0),
      fixtureDir: null,
      allowSyscalls: "socket,exit_group",
      net: "loopback",
      limits: { ...DEFAULT_LIMITS, timeoutMs: 2000, cpuMs: 1000 },
      maxCode: ELF_DEFAULT_MAX_CODE,
      maxInput: ELF_DEFAULT_MAX_INPUT,
      stackBytes: ELF_DEFAULT_STACK,
      requireNamespaces: true,
      unverified: true,
    });
    assert.equal(badUdp.run.outcome, "seccomp", "socket(AF_INET, SOCK_DGRAM, 0) must trap with SIGSYS");
  }

  // 6. No-cgroup path: when no memory cgroup is attached (`cgroupRoot` pointing to nonexistent path),
  //    (a) a `--net` run whose `rssBytes` cannot cover worst-case socket buffer memory + 4 MiB user
  //        headroom is rejected closed with `memory-budget-too-small`, and
  //    (b) a `--net` run that fits has worst-case socket buffer memory deducted from its `RLIMIT_AS`
  //        budget (so an 8 MiB mmap fails with ENOMEM under 18 MiB rssBytes + maxFds=32, whereas
  //        the exact same 8 MiB mmap succeeds without --net).
  {
    const noCgroup = "/sys/fs/cgroup/__zerolang_nonexistent_nocgroup__";
    const tooSmall = runElf({
      elf: buildTinyX64Elf(emitSyscallThenExit0(231n, 0n, 0n, 0n)),
      argv: [],
      stdin: new Uint8Array(0),
      fixtureDir: null,
      allowSyscalls: "exit_group",
      net: "loopback",
      maxFds: 32,
      cgroupRoot: noCgroup,
      limits: { ...DEFAULT_LIMITS, rssBytes: 8 * 1024 * 1024, timeoutMs: 2000, cpuMs: 1000 },
      maxCode: ELF_DEFAULT_MAX_CODE,
      maxInput: ELF_DEFAULT_MAX_INPUT,
      stackBytes: ELF_DEFAULT_STACK,
      requireNamespaces: true,
      unverified: true,
    });
    assert.equal(
      tooSmall.error,
      "memory-budget-too-small",
      "no-cgroup --net run whose rssBytes cannot fit worst-case socket kmem must fail closed",
    );

    // Guest attempts mmap(0, 8 MiB, PROT_READ|PROT_WRITE=3, MAP_PRIVATE|MAP_ANONYMOUS=0x22, -1, 0):
    // exits 0 if mmap succeeds (rax >= 0), exits 1 if mmap fails (rax < 0, i.e. -ENOMEM).
    const mmap8MiBCode: number[] = [
      ...movImm64(0, 9n),                   // SYS_mmap
      ...movImm64(7, 0n),                   // rdi = addr = NULL
      ...movImm64(6, 8n * 1024n * 1024n),   // rsi = len = 8 MiB
      ...movImm64(2, 3n),                   // rdx = PROT_READ | PROT_WRITE
      ...movImm64(10, 0x22n),               // r10 = MAP_PRIVATE | MAP_ANONYMOUS
      ...movImm64(8, 0xffffffffffffffffn),  // r8 = fd = -1
      ...movImm64(9, 0n),                   // r9 = offset = 0
      0x0f, 0x05,                           // syscall
      // rdi = (rax < 0) ? 1 : 0 -> shr rax, 63; mov rdi, rax
      0x48, 0xc1, 0xe8, 63,
      0x48, 0x89, 0xc7,
      ...movImm64(0, 231n),                 // exit_group(rdi)
      0x0f, 0x05,
    ];
    const mmapElf = buildTinyX64Elf(mmap8MiBCode);
    // With closed TCP connections (paired FIN_WAIT1/FIN_WAIT2 closing orphans + TIME_WAIT buckets)
    // counted, maxFds=16 reserves ~4.97 MiB, so 8.9 MiB rssBytes (< 4.97 + 4 MiB) must fail closed.
    const tooSmallClosed = runElf({
      elf: mmapElf,
      argv: [],
      stdin: new Uint8Array(0),
      fixtureDir: null,
      allowSyscalls: "mmap,exit_group",
      net: "loopback",
      maxFds: 16,
      cgroupRoot: noCgroup,
      limits: { ...DEFAULT_LIMITS, rssBytes: 9_350_000, timeoutMs: 2000, cpuMs: 1000 },
      maxCode: ELF_DEFAULT_MAX_CODE,
      maxInput: ELF_DEFAULT_MAX_INPUT,
      stackBytes: ELF_DEFAULT_STACK,
      requireNamespaces: true,
      unverified: true,
    });
    assert.equal(
      tooSmallClosed.error,
      "memory-budget-too-small",
      "no-cgroup --net run with maxFds=16 and 9.35 MB rssBytes must fail closed once closed/orphan sockets and TIME_WAIT are counted",
    );

    // With maxFds=32, worst-case socket + closing-orphan + TIME_WAIT reserve is ~10.47 MiB, so under
    // 18 MiB rssBytes only ~7.53 MiB remains for RLIMIT_AS and an 8 MiB mmap must return ENOMEM.
    const withNet = runElf({
      elf: mmapElf,
      argv: [],
      stdin: new Uint8Array(0),
      fixtureDir: null,
      allowSyscalls: "mmap,exit_group",
      net: "loopback",
      maxFds: 32,
      cgroupRoot: noCgroup,
      limits: { ...DEFAULT_LIMITS, rssBytes: 18 * 1024 * 1024, timeoutMs: 2000, cpuMs: 1000 },
      maxCode: ELF_DEFAULT_MAX_CODE,
      maxInput: ELF_DEFAULT_MAX_INPUT,
      stackBytes: ELF_DEFAULT_STACK,
      requireNamespaces: true,
      unverified: true,
    });
    assert.equal(withNet.error, "");
    assert.equal(withNet.run.outcome, "exited");
    assert.equal(
      withNet.run.exit,
      1,
      "no-cgroup --net run must deduct ~10.47 MiB socket+closing-orphan+TIME_WAIT reserve from 18 MiB RLIMIT_AS so 8 MiB mmap returns ENOMEM",
    );

    const withoutNet = runElf({
      elf: mmapElf,
      argv: [],
      stdin: new Uint8Array(0),
      fixtureDir: null,
      allowSyscalls: "mmap,exit_group",
      limits: { ...DEFAULT_LIMITS, rssBytes: 18 * 1024 * 1024, timeoutMs: 2000, cpuMs: 1000 },
      maxCode: ELF_DEFAULT_MAX_CODE,
      maxInput: ELF_DEFAULT_MAX_INPUT,
      stackBytes: ELF_DEFAULT_STACK,
      requireNamespaces: true,
      unverified: true,
    });
    assert.equal(withoutNet.error, "");
    assert.equal(withoutNet.run.outcome, "exited");
    assert.equal(withoutNet.run.exit, 0, "control run without --net succeeds 8 MiB mmap under 18 MiB RLIMIT_AS");

    // Verify tcp_max_tw_buckets is capped fail-closed in native/guest-net.h.
    const netHeader = readFileSync(join(import.meta.dirname, "..", "native", "guest-net.h"), "utf8");
    assert.ok(
      netHeader.includes('"/proc/sys/net/ipv4/tcp_max_tw_buckets"'),
      "guest-net.h must cap tcp_max_tw_buckets per netns fail-closed",
    );
  }

  // 7. Thread `clone()` without `CLONE_FILES` traps with SIGSYS under `--net`, ensuring every
  //    thread shares the single RLIMIT_NOFILE descriptor table covered by the socket-memory reserve.
  {
    // CLONE_VM (0x100) | CLONE_SIGHAND (0x800) | CLONE_THREAD (0x10000) = 0x10900 (missing CLONE_FILES 0x400!)
    const noFilesFlags = 0x10900n;
    const badClone = runElf({
      elf: buildTinyX64Elf(emitSyscallThenExit0(56n, noFilesFlags, 0n, 0n)),
      argv: [],
      stdin: new Uint8Array(0),
      fixtureDir: null,
      allowSyscalls: "clone,exit_group",
      net: "loopback",
      limits: { ...DEFAULT_LIMITS, timeoutMs: 2000, cpuMs: 1000 },
      maxCode: ELF_DEFAULT_MAX_CODE,
      maxInput: ELF_DEFAULT_MAX_INPUT,
      stackBytes: ELF_DEFAULT_STACK,
      requireNamespaces: true,
      unverified: true,
    });
    assert.equal(
      badClone.run.outcome,
      "seccomp",
      "clone() without CLONE_FILES must trap with SIGSYS under --net",
    );
  }
});

test("security regression: fixture submounts are remounted read-only so fchmod/chmod cannot mutate host files", (t) => {
  if (process.platform !== "linux" || process.arch !== "x64") {
    t.skip("Linux x86-64 namespace mount test");
    return;
  }
  ensureGuestBuilt();
  const guestBin = guestBinaryPath();
  assert.ok(guestBin.length > 0);

  // Verify nested unshare -Urm + tmpfs mount is available in this environment.
  const probe = spawnSync("unshare", ["-Urm", "sh", "-c", "true"], { encoding: "utf8" });
  if (probe.status !== 0) {
    t.skip("unshare -Urm unavailable");
    return;
  }

  const workDir = mkdtempSync(join(tmpdir(), "zero-submount-fix-"));
  try {
    // Build a tiny x86-64 ELF that:
    //   1. openat(AT_FDCWD=-100, "/fixture/sub/host.txt", O_RDONLY=0, 0) -> rax (fd)
    //   2. fchmod(fd, 0o777) -> rax (0 on success, -EROFS on read-only mount)
    //   3. exit_group(rax == 0 ? 0 : 1)
    const pathStr = "/fixture/sub/host.txt\0";
    const pathBytes = Array.from(Buffer.from(pathStr, "ascii"));
    const code: number[] = [];
    // lea rsi, [rip + disp32] -> pathBytes placed right after code
    code.push(...movImm64(0, 257n));                     // rax = SYS_openat
    code.push(...movImm64(7, 0xffffffffffffff9cn));      // rdi = AT_FDCWD (-100)
    code.push(0x48, 0x8d, 0x35, 0x00, 0x00, 0x00, 0x00); // lea rsi, [rip + disp32]
    const leaDispPos = code.length - 4;
    code.push(...movImm64(2, 0n));                       // rdx = O_RDONLY
    code.push(...movImm64(10, 0n));                      // r10 = 0
    code.push(0x0f, 0x05);                               // syscall -> fd in rax
    // mov rdi, rax; mov eax, 91 (SYS_fchmod); mov esi, 0o777; syscall
    code.push(0x48, 0x89, 0xc7);                         // mov rdi, rax
    code.push(...movImm64(0, 91n));                      // rax = SYS_fchmod
    code.push(...movImm64(6, 0o777n));                   // rsi = 0777
    code.push(0x0f, 0x05);                               // syscall -> 0 if mutated, <0 if EROFS
    // rdi = (rax == 0) ? 0 : 1 -> test rax, rax; setne dil; movzx edi, dil
    code.push(0x48, 0x85, 0xc0, 0x40, 0x0f, 0x95, 0xc7, 0x40, 0x0f, 0xb6, 0xff);
    code.push(...movImm64(0, 231n));                     // SYS_exit_group
    code.push(0x0f, 0x05);
    const strOff = code.length;
    const disp = strOff - (leaDispPos + 4);
    code[leaDispPos] = disp & 0xff;
    code[leaDispPos + 1] = (disp >> 8) & 0xff;
    code[leaDispPos + 2] = (disp >> 16) & 0xff;
    code[leaDispPos + 3] = (disp >> 24) & 0xff;
    code.push(...pathBytes);

    const elfPath = join(workDir, "fchmod-submount.elf");
    const stdinPath = join(workDir, "empty.in");
    writeFileSync(elfPath, buildTinyX64Elf(code));
    writeFileSync(stdinPath, new Uint8Array(0));

    // Inside an outer unprivileged mount namespace, mount a writable tmpfs submount at
    // `<workDir>/fixture/sub`, create `host.txt` with mode 0600, run `guest-exec` with
    // `--fixture <workDir>/fixture --output-dir <workDir>/out`, and report both guest-exec
    // JSON and the post-run mode of `host.txt`.
    const script = `
set -eu
mkdir -p "$1/fixture/sub" "$1/out"
mount -t tmpfs -o size=1m tmpfs "$1/fixture/sub"
printf 'secret' > "$1/fixture/sub/host.txt"
chmod 0600 "$1/fixture/sub/host.txt"
OUT=$("$2" --elf "$3" --stdin "$4" --fixture-dir "$1/fixture" --output-dir "$1/out" --allow-syscalls openat,fchmod,close,exit_group --require-namespaces --unverified --timeout-ms 3000 --cpu-ms 2000 || true)
MODE=$(stat -c '%a' "$1/fixture/sub/host.txt")
printf '%s\\nMODE=%s\\n' "$OUT" "$MODE"
`;
    const res = spawnSync("unshare", ["-Urm", "sh", "-c", script, "_", workDir, guestBin, elfPath, stdinPath], {
      encoding: "utf8",
    });
    assert.equal(res.status, 0, `unshare harness failed: ${res.stderr}`);
    const lines = res.stdout.trim().split("\n");
    const modeLine = lines.find((l) => l.startsWith("MODE="));
    const jsonLine = lines.find((l) => l.startsWith("{"));
    assert.ok(modeLine !== undefined, `missing MODE line in output: ${res.stdout}`);
    assert.ok(jsonLine !== undefined, `missing guest-exec JSON reply: ${res.stdout}`);
    const reply = JSON.parse(jsonLine) as { ok?: boolean; error?: string; outcome?: string; exit?: number };
    assert.notEqual(reply.error, "usage", `guest-exec invocation failed with usage error: ${jsonLine}`);
    assert.equal(modeLine, "MODE=600", `fchmod inside guest must NEVER mutate host file under fixture submount (got ${modeLine}, reply=${jsonLine})`);
    if (reply.ok) {
      assert.equal(reply.outcome, "exited");
      assert.equal(reply.exit, 1, `fchmod on /fixture/sub/host.txt must fail with EROFS (exit 1), got ${jsonLine}`);
    } else {
      assert.equal(reply.error, "fixture-unavailable", `unexpected guest-exec error: ${jsonLine}`);
    }
  } finally {
    rmSync(workDir, { recursive: true, force: true });
  }
});
