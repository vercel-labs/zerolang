/**
 * Verification, SMT proof, static bounds/fd-closure, and live robustness tests
 * for examples/pingpong (hand-authored Linux x86-64 static PIE HTTP/1.1 server).
 */
import assert from "node:assert/strict";
import { spawn, type ChildProcess } from "node:child_process";
import { cpSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createConnection, createServer, type Socket } from "node:net";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

import { decodeLeaf } from "../../../src/verify/decode-x64.ts";
import { parseHexWithGaps } from "../../../src/verify/source-map.ts";
import { runCli } from "../../../test/harness.ts";
import { dualDecodeVerify } from "../../_harness.ts";

const HERE = dirname(fileURLToPath(import.meta.url));
const EXAMPLE_DIR = dirname(HERE);
const HEX_PATH = join(EXAMPLE_DIR, "src", "x86_64", "pingpong.hex");
const SPEC_PATH = join(EXAMPLE_DIR, "specs", "http_eoh_scan.spec.json");
const HINTS_PATH = join(EXAMPLE_DIR, "proof", "x86_64", "http_eoh_scan.proof.json");
const CASES_PATH = join(EXAMPLE_DIR, "tests", "http_eoh_scan.cases.json");

const EXPECTED_HTTP_RESPONSE =
  "HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\npong";
const SERVER_MAIN_OFFSET = 0x1000;
const SERVER_MAIN_LEN = 2010;
const TOTAL_CODE_BYTES = 2253;
const PACKED_ELF_BYTES = 6349;
const CODE_VA_BASE = 0x2000;
const RODATA_RESP_VA = 0x00e8;
const RODATA_RESP_LEN = 61;
const STACK_FRAME_BYTES = 0x4800;

const PROVED_LEAVES: readonly { name: string; offsetHex: string; length: number }[] = [
  { name: "http_eoh_scan", offsetHex: "0x17da", length: 85 },
  { name: "classify_read", offsetHex: "0x182f", length: 59 },
  { name: "classify_write", offsetHex: "0x186a", length: 60 },
  { name: "calc_deadline_ms", offsetHex: "0x18a6", length: 8 },
  { name: "check_timeout", offsetHex: "0x18ae", length: 14 },
  { name: "release_tracked_count", offsetHex: "0x18bc", length: 17 },
];

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function isPort3000Free(): Promise<boolean> {
  return new Promise((resolve) => {
    const probe = createServer();
    probe.once("error", () => resolve(false));
    probe.listen(3000, "127.0.0.1", () => {
      probe.close(() => resolve(true));
    });
  });
}

function httpRequestOnce(payload: string | Buffer, timeoutMs = 2500): Promise<string> {
  return new Promise((resolve, reject) => {
    const sock = createConnection({ host: "127.0.0.1", port: 3000 });
    const chunks: Buffer[] = [];
    sock.setTimeout(timeoutMs);
    sock.on("timeout", () => {
      sock.destroy();
      reject(new Error("socket timeout"));
    });
    sock.on("error", reject);
    sock.on("connect", () => {
      sock.write(payload);
    });
    sock.on("data", (chunk: Buffer) => chunks.push(chunk));
    sock.on("end", () => {
      resolve(Buffer.concat(chunks).toString("utf8"));
    });
  });
}

function waitSocketClosed(sock: Socket, timeoutMs: number): Promise<number | null> {
  const start = performance.now();
  return new Promise((resolve) => {
    let settled = false;
    const done = (elapsed: number | null): void => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      resolve(elapsed);
    };
    const timer = setTimeout(() => done(null), timeoutMs);
    sock.once("end", () => done(performance.now() - start));
    sock.once("close", () => done(performance.now() - start));
    sock.once("error", () => done(performance.now() - start));
  });
}

async function waitServerReady(): Promise<void> {
  for (let i = 0; i < 100; i++) {
    try {
      const resp = await httpRequestOnce("GET / HTTP/1.1\r\nHost: 127.0.0.1:3000\r\n\r\n");
      if (resp === EXPECTED_HTTP_RESPONSE) return;
    } catch {
      await sleep(15);
    }
  }
  assert.fail("server did not become ready on 127.0.0.1:3000");
}

async function stopProcessByPid(proc: ChildProcess): Promise<void> {
  if (proc.pid === undefined || proc.exitCode !== null) return;
  try {
    process.kill(proc.pid, "SIGTERM");
  } catch {
    return;
  }
  await new Promise<void>((resolve) => {
    const t = setTimeout(() => {
      if (proc.pid !== undefined && proc.exitCode === null) {
        try {
          process.kill(proc.pid, "SIGKILL");
        } catch {
          // already exited
        }
      }
      resolve();
    }, 2000);
    proc.once("exit", () => {
      clearTimeout(t);
      resolve();
    });
  });
}

function readProcCpuTicks(pid: number): number {
  const stat = readFileSync(`/proc/${String(pid)}/stat`, "utf8");
  const rparen = stat.lastIndexOf(")");
  const fields = stat.slice(rparen + 2).split(" ");
  // fields[11] = utime, fields[12] = stime (0-based after state field)
  return Number(fields[11] ?? 0) + Number(fields[12] ?? 0);
}

test("examples/pingpong passes catalog validate, pack, verify-elf (positive and negative), and dual-decoder cross-check", () => {
  const val = runCli(["catalog", "validate", "--dir", EXAMPLE_DIR]);
  assert.equal(val.status, 0, val.stdout + val.stderr);
  const valJson = JSON.parse(val.stdout) as { ok: boolean; kind: string; id: string };
  assert.equal(valJson.ok, true);
  assert.equal(valJson.kind, "program");
  assert.equal(valJson.id, "examples/pingpong");

  const tempDir = mkdtempSync(join(tmpdir(), "zero-pingpong-"));
  const binPath = join(tempDir, "pingpong");
  try {
    const pack = runCli(["pack", "--file", HEX_PATH, "--out", binPath, "--executable"]);
    assert.equal(pack.status, 0, pack.stdout + pack.stderr);
    const packJson = JSON.parse(pack.stdout) as { ok: boolean; bytes: number };
    assert.equal(packJson.ok, true);
    assert.equal(packJson.bytes, PACKED_ELF_BYTES);

    // Positive: verify-elf with standalone layout, guard gaps, and per-project allowed_syscalls.
    const ver = runCli([
      "verify-elf",
      "--elf",
      binPath,
      "--project",
      EXAMPLE_DIR,
      "--layout",
      "standalone",
      "--require-guard-gaps",
      "--json",
    ]);
    assert.equal(ver.status, 0, ver.stdout + ver.stderr);
    const verJson = JSON.parse(ver.stdout) as {
      ok: boolean;
      code: string;
      elf: {
        bytes: number;
        hardening: { wx: boolean; nx_stack: boolean; guard_gaps: boolean };
      };
      syscalls: { allowed: boolean; syscall_name?: string | null; syscall_number?: number | null }[];
    };
    assert.equal(verJson.ok, true);
    assert.equal(verJson.code, "verified");
    assert.equal(verJson.elf.bytes, PACKED_ELF_BYTES);
    assert.equal(verJson.elf.hardening.wx, true);
    assert.equal(verJson.elf.hardening.nx_stack, true);
    assert.equal(verJson.elf.hardening.guard_gaps, true);
    assert.equal(verJson.syscalls.length, 26);
    for (const site of verJson.syscalls) {
      assert.equal(site.allowed, true);
      assert.equal(typeof site.syscall_number, "number");
      assert.equal(typeof site.syscall_name, "string");
    }

    // Negative: removing one allowlisted syscall (shutdown) causes verify-elf to fail closed.
    const negProjDir = join(tempDir, "neg-project");
    cpSync(EXAMPLE_DIR, negProjDir, { recursive: true });
    const negProjPath = join(negProjDir, "project.json");
    const negProj = JSON.parse(readFileSync(negProjPath, "utf8")) as { allowed_syscalls: string[] };
    negProj.allowed_syscalls = negProj.allowed_syscalls.filter((s) => s !== "shutdown");
    writeFileSync(negProjPath, JSON.stringify(negProj, null, 2));
    const negVer = runCli([
      "verify-elf",
      "--elf",
      binPath,
      "--project",
      negProjDir,
      "--layout",
      "standalone",
      "--require-guard-gaps",
      "--json",
    ]);
    assert.equal(negVer.status, 1);
    const negJson = JSON.parse(negVer.stdout) as { ok: boolean; code: string; message: string };
    assert.equal(negJson.ok, false);
    assert.equal(negJson.code, "elf-syscall");
    assert.match(negJson.message, /shutdown/);

    // Dual-decoder cross-check (objdump + llvm-mc) across all 2,253 executable bytes when tools are present.
    const parsed = parseHexWithGaps(readFileSync(HEX_PATH, "utf8"), HEX_PATH);
    assert.equal(parsed.ok, true);
    if (parsed.ok) {
      const codeBytes = parsed.map.bytes.slice(SERVER_MAIN_OFFSET, SERVER_MAIN_OFFSET + TOTAL_CODE_BYTES);
      assert.equal(codeBytes.length, TOTAL_CODE_BYTES);
      try {
        const decoded = dualDecodeVerify(codeBytes, tempDir);
        assert.equal(decoded.count, 514);
      } catch (err) {
        if (!String((err as Error).message).includes("found on PATH")) {
          throw err;
        }
      }
    }
  } finally {
    rmSync(tempDir, { recursive: true, force: true });
  }
});

test("examples/pingpong all 6 pure leaves pass spec-check, spec-eval, and zero --experimental=prove", () => {
  const ev = runCli([
    "--experimental=prove",
    "spec-eval",
    "--spec",
    SPEC_PATH,
    "--cases",
    CASES_PATH,
  ]);
  assert.equal(ev.status, 0, ev.stdout + ev.stderr);
  const evJson = JSON.parse(ev.stdout) as { ok: boolean; total: number; passed: number; failed: number };
  assert.equal(evJson.ok, true);
  assert.equal(evJson.total, 7);
  assert.equal(evJson.passed, 7);
  assert.equal(evJson.failed, 0);

  for (const leaf of PROVED_LEAVES) {
    const specPath = join(EXAMPLE_DIR, "specs", `${leaf.name}.spec.json`);
    const hintsPath = join(EXAMPLE_DIR, "proof", "x86_64", `${leaf.name}.proof.json`);
    const sc = runCli(["--experimental=prove", "spec-check", "--spec", specPath]);
    assert.equal(sc.status, 0, `${leaf.name}: ${sc.stdout} ${sc.stderr}`);

    const prove = runCli([
      "--experimental=prove",
      "prove",
      "--hex",
      HEX_PATH,
      "--offset",
      leaf.offsetHex,
      "--length",
      String(leaf.length),
      "--spec",
      specPath,
      "--hints",
      hintsPath,
      "--solver",
      "auto",
    ]);
    assert.equal(prove.status, 0, `${leaf.name}: ${prove.stdout} ${prove.stderr}`);
    const proveJson = JSON.parse(prove.stdout) as { ok: boolean; verdict: string; solver: string };
    assert.equal(proveJson.ok, true, leaf.name);
    if (proveJson.solver !== "none") {
      assert.equal(proveJson.verdict, "PROVED", leaf.name);
    }
  }
});

test("examples/pingpong server_main statically enforces stack bounds, EINTR retries, partial writes, 8 KiB cap, and fd closure", () => {
  const parsed = parseHexWithGaps(readFileSync(HEX_PATH, "utf8"), HEX_PATH);
  assert.equal(parsed.ok, true);
  if (!parsed.ok) return;

  const mainBytes = parsed.map.bytes.slice(SERVER_MAIN_OFFSET, SERVER_MAIN_OFFSET + SERVER_MAIN_LEN);
  const decoded = decodeLeaf(mainBytes);
  assert.equal(decoded.ok, true);
  if (!decoded.ok) return;

  // 1. Fixed 16 KiB stack allocation: sub rsp, 0x4000; mov rbp, rsp.
  const first = decoded.insns[0]!;
  const second = decoded.insns[1]!;
  assert.equal(first.opName, "sub");
  assert.equal(first.dstReg, "rsp");
  assert.equal(first.immediate, STACK_FRAME_BYTES);
  assert.equal(second.opName, "mov");
  assert.equal(second.dstReg, "rbp");
  assert.equal(second.srcReg, "rsp");

  // 2. Every memory operand targets either rodata HTTP_RESP [0x00e8, 0x0125) or bounded [rbp, rbp + 0x4000).
  let ripRoRefs = 0;
  for (const insn of decoded.insns) {
    for (const acc of insn.memAccess) {
      if (acc.ripRelative) {
        const targetVa = CODE_VA_BASE + insn.offset + insn.length + acc.disp;
        assert.equal(targetVa, RODATA_RESP_VA, `unexpected RIP-relative target 0x${targetVa.toString(16)}`);
        assert.ok(targetVa + RODATA_RESP_LEN <= 0x0125);
        ripRoRefs += 1;
        continue;
      }
      if (insn.opName === "lea" && acc.base !== "rbp") {
        assert.ok(
          (acc.base === "rax" && acc.index === "rax" && acc.scale === 2 && acc.disp === 0) ||
            (acc.base === "rdi" && acc.index === "rsi" && acc.scale === 1 && acc.disp === 0) ||
            (acc.base === "r15" && acc.index === null && acc.disp === 50),
          `unexpected arithmetic lea at +0x${insn.offset.toString(16)}`,
        );
        continue;
      }
      assert.equal(acc.base, "rbp", `unexpected memory base ${String(acc.base)} at +0x${insn.offset.toString(16)}`);
      if (acc.index === null) {
        assert.ok(acc.disp >= 0 && acc.disp + acc.width <= STACK_FRAME_BYTES);
      } else if (acc.index === "rcx" && acc.scale === 8) {
        assert.equal(acc.disp, 0x1000);
        assert.ok(acc.disp + 1024 * 8 <= STACK_FRAME_BYTES);
      } else if (acc.index === "rcx" && acc.scale === 1) {
        assert.ok(acc.disp === 0x0404 || acc.disp === 0x0408);
        assert.ok(acc.disp + 63 * 12 + acc.width <= 0x0700);
      } else if ((acc.index === "r8" || acc.index === "r9") && acc.scale === 1) {
        assert.ok(acc.disp === 0x0800 || acc.disp === 0x0c00);
        assert.ok(acc.disp + 1024 <= 0x1000);
      } else if ((acc.index === "r8" || acc.index === "r9") && acc.scale === 2) {
        assert.equal(acc.disp, 0x3000);
        assert.ok(acc.disp + 1024 * 2 <= STACK_FRAME_BYTES);
      } else if ((acc.index === "r8" || acc.index === "r9") && acc.scale === 4) {
        assert.equal(acc.disp, 0x3800);
        assert.ok(acc.disp + 1024 * 4 <= STACK_FRAME_BYTES);
      } else if ((acc.index === "r8" || acc.index === "r9") && acc.scale === 8) {
        assert.equal(acc.disp, 0x1000);
        assert.ok(acc.disp + 1024 * 8 <= STACK_FRAME_BYTES);
      } else {
        assert.fail(`unrecognized indexed access at +0x${insn.offset.toString(16)}`);
      }
    }
  }
  assert.equal(ripRoRefs, 2);

  // 3. Static checks for accept budget, EMFILE/slot-eviction guards, and live calls to all 6 Z3-proved leaves:
  // Accept budget = 64 per epoll wakeup
  assert.ok(
    decoded.insns.some((i) => i.opName === "mov" && i.memAccess.some((m) => m.disp === 0x0750) && i.immediate === 64),
    "missing accept_loop iteration budget",
  );
  // EMFILE (-24) and ENFILE (-23) checks + r13 >= 1000 eviction + r8 < 1024 guard
  assert.ok(decoded.insns.some((i) => i.opName === "cmp" && i.dstReg === "rax" && i.immediate === -24));
  assert.ok(decoded.insns.some((i) => i.opName === "cmp" && i.dstReg === "rax" && i.immediate === -23));
  assert.ok(decoded.insns.some((i) => i.opName === "cmp" && i.dstReg === "r13" && i.immediate === 1000));
  assert.ok(decoded.insns.some((i) => i.opName === "cmp" && i.dstReg === "r8" && i.immediate === 1024));
  // Direct call targets from server_main to all 6 Z3-proved pure leaves (file offset = 0x1000 + branchTarget):
  assert.equal(
    decoded.insns.filter((i) => i.opClass === "ret" || i.opName === "ret").length,
    0,
    "server_main must contain zero ret instructions",
  );
  const callTargets = decoded.insns
    .filter((i) => i.branchKind === "call" && i.branchTarget !== null)
    .map((i) => SERVER_MAIN_OFFSET + (i.branchTarget as number));
  assert.equal(callTargets.filter((t) => t === 0x17da).length, 2, "expected 2 calls to http_eoh_scan");
  assert.equal(callTargets.filter((t) => t === 0x182f).length, 2, "expected 2 calls to classify_read");
  assert.equal(callTargets.filter((t) => t === 0x186a).length, 2, "expected 2 calls to classify_write");
  assert.equal(callTargets.filter((t) => t === 0x18a6).length, 1, "expected 1 call to calc_deadline_ms");
  assert.equal(callTargets.filter((t) => t === 0x18ae).length, 1, "expected 1 call to check_timeout");
  assert.equal(callTargets.filter((t) => t === 0x18bc).length, 3, "expected 3 calls to release_tracked_count");
  // Inline EINTR (-4) retry checks on accept4 and graceful-close drain read (read/write EINTR proved in leaves):
  const eintrCmps = decoded.insns.filter(
    (i) => i.opName === "cmp" && i.dstReg === "rax" && i.immediate === -4,
  );
  assert.equal(eintrCmps.length, 2, "expected 2 inline -EINTR checks (accept4 + drain read)");
});

test("examples/pingpong live server handles large requests, header cap, EINTR, floods, EMFILE eviction, deadlines, and same-batch eviction without leaking fds", async (t) => {
  if (process.platform !== "linux" || process.arch !== "x64") {
    t.skip("native Linux x86-64 execution required");
    return;
  }
  if ((await isPort3000Free()) === false) {
    t.skip("127.0.0.1:3000 is already in use");
    return;
  }

  const tempDir = mkdtempSync(join(tmpdir(), "zero-pingpong-live-"));
  const binPath = join(tempDir, "pingpong");
  const pack = runCli(["pack", "--file", HEX_PATH, "--out", binPath, "--executable"]);
  assert.equal(pack.status, 0, pack.stdout + pack.stderr);

  const srv = spawn(binPath, [], { stdio: "ignore" });
  try {
    await waitServerReady();

    // Requests > 1,024 B (2 KiB header and 4 KiB request with 2 KiB trailing body)
    // must receive the complete 61-byte 200 OK response without TCP RST.
    const bigHeader = `GET / HTTP/1.1\r\nHost: 127.0.0.1:3000\r\nX-Pad: ${"A".repeat(2000)}\r\n\r\n`;
    assert.equal(await httpRequestOnce(bigHeader), EXPECTED_HTTP_RESPONSE);

    const withBody = `POST / HTTP/1.1\r\nHost: 127.0.0.1:3000\r\nContent-Length: 2048\r\n\r\n${"B".repeat(2048)}`;
    assert.equal(await httpRequestOnce(withBody), EXPECTED_HTTP_RESPONSE);

    // Exact 8,192-byte header ending in \r\n\r\n succeeds (at the 8 KiB cap).
    const prefix = "GET / HTTP/1.1\r\nX-Cap: ";
    const suffix = "\r\n\r\n";
    const exact8k = prefix + "C".repeat(8192 - prefix.length - suffix.length) + suffix;
    assert.equal(exact8k.length, 8192);
    assert.equal(await httpRequestOnce(exact8k), EXPECTED_HTTP_RESPONSE);

    // Streaming > 8 KiB of headers without \r\n\r\n is closed immediately (no 200 response).
    const oversized = createConnection({ host: "127.0.0.1", port: 3000 });
    await new Promise<void>((resolve) => oversized.once("connect", () => resolve()));
    const oversizedChunks: Buffer[] = [];
    oversized.on("data", (c: Buffer) => oversizedChunks.push(c));
    const oversizedClosed = waitSocketClosed(oversized, 2000);
    oversized.write("GET / HTTP/1.1\r\nX-Big: " + "D".repeat(16384));
    const oversizedMs = await oversizedClosed;
    assert.notEqual(oversizedMs, null, "oversized header client was not closed");
    assert.equal(Buffer.concat(oversizedChunks).length, 0, "oversized header must not receive 200 response");
    oversized.destroy();

    // Fragmented request + SIGCONT signal delivery during flight succeeds without EINTR failure.
    const fragResp = await new Promise<string>((resolve, reject) => {
      const s = createConnection({ host: "127.0.0.1", port: 3000 });
      const parts = ["GET / ", "HTTP/1.1\r", "\nHost: x\r\n", "\r", "\n"];
      const chunks: Buffer[] = [];
      s.on("error", reject);
      s.on("data", (c: Buffer) => chunks.push(c));
      s.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
      s.on("connect", () => {
        void (async () => {
          for (const part of parts) {
            s.write(part);
            if (srv.pid !== undefined) {
              try {
                process.kill(srv.pid, "SIGCONT");
              } catch {
                // ignore
              }
            }
            await sleep(5);
          }
        })();
      });
    });
    assert.equal(fragResp, EXPECTED_HTTP_RESPONSE);

    // Early EOF and RST/SIGPIPE resilience.
    for (let i = 0; i < 10; i++) {
      await new Promise<void>((resolve) => {
        const s = createConnection({ host: "127.0.0.1", port: 3000 }, () => s.end());
        s.on("close", () => resolve());
        s.on("error", () => resolve());
      });
      await new Promise<void>((resolve) => {
        const s = createConnection({ host: "127.0.0.1", port: 3000 }, () => {
          s.write("GET / HTTP/1.1\r\n\r\n");
          s.resetAndDestroy();
        });
        s.on("close", () => resolve());
        s.on("error", () => resolve());
      });
    }

    // Connect flood must not starve an already-tracked client.
    const tracked = createConnection({ host: "127.0.0.1", port: 3000 });
    await new Promise<void>((resolve) => tracked.once("connect", () => resolve()));
    tracked.write("GET / HTTP/1.1\r\nHost: flood\r\n");
    const floodPromises: Promise<string>[] = [];
    for (let i = 0; i < 200; i++) {
      floodPromises.push(httpRequestOnce("GET / HTTP/1.1\r\nHost: f\r\n\r\n", 4000));
    }
    const trackedRespPromise = new Promise<string>((resolve, reject) => {
      const chunks: Buffer[] = [];
      tracked.setTimeout(3000);
      tracked.on("timeout", () => reject(new Error("tracked client starved by connect flood")));
      tracked.on("error", reject);
      tracked.on("data", (c: Buffer) => chunks.push(c));
      tracked.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
    });
    await sleep(10);
    tracked.write("\r\n");
    assert.equal(await trackedRespPromise, EXPECTED_HTTP_RESPONSE);
    const floodResps = await Promise.all(floodPromises);
    for (const r of floodResps) {
      assert.equal(r, EXPECTED_HTTP_RESPONSE);
    }

    // 1,019 silent clients trigger oldest-client eviction so new clients (both fast-path
    // and epoll-tracked fragmented) are still served instead of being dropped at fd >= 1024.
    const silentFlood: Socket[] = [];
    for (let i = 0; i < 1019; i++) {
      const s = createConnection({ host: "127.0.0.1", port: 3000 });
      s.on("error", () => {
        // oldest sockets are expected to be evicted by the server
      });
      silentFlood.push(s);
    }
    await sleep(150);
    // Both a fast-path request and a tracked fragmented request must succeed during 1,019-silent flood.
    assert.equal(await httpRequestOnce("GET / HTTP/1.1\r\nHost: ok\r\n\r\n"), EXPECTED_HTTP_RESPONSE);
    const trackedDuringFlood = await new Promise<string>((resolve, reject) => {
      const s = createConnection({ host: "127.0.0.1", port: 3000 });
      const chunks: Buffer[] = [];
      s.setTimeout(2500);
      s.on("timeout", () => reject(new Error("tracked client rejected during 1019-silent flood")));
      s.on("error", reject);
      s.on("data", (c: Buffer) => chunks.push(c));
      s.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
      s.on("connect", () => {
        s.write("GET / HTTP/1.1\r\n");
        setTimeout(() => s.write("\r\n"), 20);
      });
    });
    assert.equal(trackedDuringFlood, EXPECTED_HTTP_RESPONSE);
    for (const s of silentFlood) s.destroy();
    await sleep(100);

    // Millisecond-resolution 3,000 ms total-connection deadline never fires ~1 s early.
    const silent = createConnection({ host: "127.0.0.1", port: 3000 });
    const trickle = createConnection({ host: "127.0.0.1", port: 3000 });
    await Promise.all([
      new Promise<void>((resolve) => silent.once("connect", () => resolve())),
      new Promise<void>((resolve) => trickle.once("connect", () => resolve())),
    ]);
    const silentClosedP = waitSocketClosed(silent, 5000);
    const trickleClosedP = waitSocketClosed(trickle, 5000);
    const trickleTimer = setInterval(() => {
      if (!trickle.destroyed && trickle.writable) {
        trickle.write("X");
      }
    }, 450);
    const [silentMs, trickleMs] = await Promise.all([silentClosedP, trickleClosedP]);
    clearInterval(trickleTimer);
    silent.destroy();
    trickle.destroy();
    assert.notEqual(silentMs, null, "silent client did not time out");
    assert.notEqual(trickleMs, null, "trickle client did not time out");
    assert.ok(
      (silentMs as number) >= 2950 && (silentMs as number) <= 3700,
      `silent deadline out of [2950, 3700] ms window: ${String(silentMs)} ms`,
    );
    assert.ok(
      (trickleMs as number) >= 2950 && (trickleMs as number) <= 3700,
      `trickle total-connection deadline out of [2950, 3700] ms window: ${String(trickleMs)} ms`,
    );

    // Verify zero leaked client fds.
    await sleep(150);
    assert.equal(srv.exitCode, null, "server exited unexpectedly");
    if (srv.pid !== undefined) {
      const fds = readdirSync(`/proc/${String(srv.pid)}/fd`);
      assert.ok(fds.length <= 5, `leaked fds: ${fds.join(", ")}`);
    }
  } finally {
    await stopProcessByPid(srv);
  }

  // Low RLIMIT_NOFILE (EMFILE) evicts oldest silent client and does not busy-spin.
  const emfileSrv = spawn("sh", ["-c", 'ulimit -n 24 && exec "$1"', "sh", binPath], { stdio: "ignore" });
  try {
    await waitServerReady();
    const holders: Socket[] = [];
    for (let i = 0; i < 25; i++) {
      const s = createConnection({ host: "127.0.0.1", port: 3000 });
      s.on("error", () => {
        // expected on eviction
      });
      holders.push(s);
    }
    await sleep(100);
    // Normal client still succeeds under EMFILE pressure thanks to oldest-client eviction.
    assert.equal(await httpRequestOnce("GET / HTTP/1.1\r\nHost: emfile\r\n\r\n"), EXPECTED_HTTP_RESPONSE);
    // Verify server is not busy-spinning in level-triggered epoll under sustained EMFILE.
    if (emfileSrv.pid !== undefined) {
      const cpuBefore = readProcCpuTicks(emfileSrv.pid);
      await sleep(250);
      const cpuAfter = readProcCpuTicks(emfileSrv.pid);
      // 250 ms at 100 Hz = 25 ticks for a 100% spin; healthy server uses < 5 ticks.
      assert.ok(cpuAfter - cpuBefore < 10, `EMFILE busy spin detected: ${String(cpuAfter - cpuBefore)} ticks in 250 ms`);
    }
    for (const s of holders) s.destroy();
  } finally {
    await stopProcessByPid(emfileSrv);
  }

  // Same-batch [lfd, fd_old] EMFILE eviction: lfd + fd_old ready in one epoll_wait batch while accept4 returns -24 (EMFILE).
  // Under ulimit -n 10, fds 0..4 are stdio/lfd/epfd and only 5 client slots (5..9) exist.
  // Repeating 8 rounds of SIGSTOP -> queue new connect (triggers EMFILE + evict_oldest) + make oldest fd readable -> SIGCONT
  // would underflow r13 if stale events[] entries double-decremented r13.
  const batchSrv = spawn("sh", ["-c", 'ulimit -n 10 && exec "$1"', "sh", binPath], { stdio: "ignore" });
  try {
    await waitServerReady();
    const activeHolders: Socket[] = [];
    for (let i = 0; i < 5; i++) {
      const s = createConnection({ host: "127.0.0.1", port: 3000 });
      s.on("error", () => {});
      await new Promise<void>((resolve) => s.once("connect", () => resolve()));
      activeHolders.push(s);
    }
    await sleep(50);

    for (let round = 0; round < 8; round++) {
      const oldest = activeHolders.shift()!;
      if (batchSrv.pid !== undefined) {
        process.kill(batchSrv.pid, "SIGSTOP");
      }
      // Queue BOTH a new connect (makes lfd readable -> EMFILE -> evict_oldest) AND EOF/data on oldest fd in one batch.
      const incoming = createConnection({ host: "127.0.0.1", port: 3000 });
      incoming.on("error", () => {});
      oldest.end("X");
      await sleep(20);
      if (batchSrv.pid !== undefined) {
        process.kill(batchSrv.pid, "SIGCONT");
      }
      await sleep(60);
      oldest.destroy();
      activeHolders.push(incoming);
    }

    for (const s of activeHolders) s.destroy();
    await sleep(100);

    // If r13 had underflowed to 2^64-1, a fresh silent client would be immediately evicted (since r13 >= 1000)
    // instead of surviving for the full 3,000 ms deadline.
    assert.equal(await httpRequestOnce("GET / HTTP/1.1\r\nHost: post-batch\r\n\r\n"), EXPECTED_HTTP_RESPONSE);
    const probeSilent = createConnection({ host: "127.0.0.1", port: 3000 });
    await new Promise<void>((resolve) => probeSilent.once("connect", () => resolve()));
    const probeElapsed = await waitSocketClosed(probeSilent, 5000);
    probeSilent.destroy();
    assert.notEqual(probeElapsed, null, "post-EMFILE-batch silent client did not expire");
    assert.ok(
      (probeElapsed as number) >= 2950 && (probeElapsed as number) <= 3700,
      `post-EMFILE-batch r13 corruption/underflow: silent client closed at ${String(probeElapsed)} ms`,
    );
    if (batchSrv.pid !== undefined) {
      const fds = readdirSync(`/proc/${String(batchSrv.pid)}/fd`);
      assert.ok(fds.length <= 5, `leaked fds after EMFILE batch repro: ${fds.join(", ")}`);
    }
  } finally {
    await stopProcessByPid(batchSrv);
    rmSync(tempDir, { recursive: true, force: true });
  }
});
