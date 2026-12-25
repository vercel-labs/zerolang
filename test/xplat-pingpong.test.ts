import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import {
  FIXED_LINUX_X64_STARTUP_SYSCALLS,
  HOST_SLOT_SUMMARIES,
  PINGPONG_EXPECTED_RESPONSE,
  PORTABLE_CAT_X64,
  PORTABLE_PINGPONG_ALLOWED_SLOTS,
  PORTABLE_PINGPONG_RODATA_BYTES,
  computeHostSummaryProofDigest,
  deriveLinuxPortableSyscallAllowlist,
  packLinuxPortableElf,
  parsePilotBytes,
  parsePortablePingpongBytes,
  verifyLinuxAbiSeam,
  verifyLinuxPortableElf,
  verifyWriteSafety,
} from "../src/xplat/index.ts";
import { ROOT } from "./harness.ts";

const CAN_RUN_LINUX_X64 = process.platform === "linux" && process.arch === "x64";

test("HOST_SLOT_SUMMARIES cover all 33 active slots, derive minimal Linux syscall allowlists, and verifyLinuxAbiSeam proves all 40 Linux x86-64 shim chunks", () => {
  assert.equal(HOST_SLOT_SUMMARIES.length, 33);
  for (let i = 0; i < HOST_SLOT_SUMMARIES.length; i++) {
    const s = HOST_SLOT_SUMMARIES[i]!;
    assert.equal(s.slotIndex, i);
    assert.equal(s.preservesCalleeSaved, true);
    assert.equal(s.preservesStackPointer, true);
    assert.equal(s.clobbersCallerSaved, true);
    assert.equal(s.minErrno, -4095);
    assert.equal(s.maxErrno, -1);
  }

  const d1 = computeHostSummaryProofDigest();
  const d2 = computeHostSummaryProofDigest();
  assert.equal(d1, d2);
  assert.match(d1, /^sha256:[0-9a-f]{64}$/);

  // Exact minimal allowlist for portable cat: startup (mprotect, rt_sigaction, exit_group) + read + write = 5 syscalls.
  const catAllow = deriveLinuxPortableSyscallAllowlist(PORTABLE_CAT_X64.allowedHostSlots);
  assert.equal(catAllow.ok, true);
  if (catAllow.ok) {
    assert.deepEqual(catAllow.names, ["read", "write", "mprotect", "rt_sigaction", "exit_group"]);
  }

  // Exact minimal allowlist for portable pingpong: 16 syscalls (15 server syscalls + mprotect for RO HostContext).
  const ppAllow = deriveLinuxPortableSyscallAllowlist(PORTABLE_PINGPONG_ALLOWED_SLOTS);
  assert.equal(ppAllow.ok, true);
  if (ppAllow.ok) {
    assert.equal(ppAllow.numbers.length, 16);
    for (const fixed of FIXED_LINUX_X64_STARTUP_SYSCALLS) {
      assert.ok(ppAllow.numbers.includes(fixed));
    }
    assert.ok(ppAllow.names.includes("socket"));
    assert.ok(ppAllow.names.includes("epoll_wait"));
    assert.ok(ppAllow.names.includes("accept4"));
    assert.ok(!ppAllow.names.includes("openat"));
    assert.ok(!ppAllow.names.includes("mmap"));
  }

  // Unknown slot fails closed.
  const badAllow = deriveLinuxPortableSyscallAllowlist(["host_nonexistent"]);
  assert.equal(badAllow.ok, false);

  // Static Linux --abi-seam proof over all 40 shim chunks (callee-saved, balanced stack, constant proved syscalls).
  const seam = verifyLinuxAbiSeam();
  assert.equal(seam.ok, true, seam.ok ? "" : `${seam.chunk}@0x${seam.offset.toString(16)}: ${seam.message}`);
  if (seam.ok) {
    assert.equal(seam.chunksVerified, 40);
    for (let i = 0; i < seam.reports.length; i++) {
      assert.equal(seam.reports[i]!.calleeSavedPreserved, true);
      assert.equal(seam.reports[i]!.stackBalanced, true);
    }
  }

  // Negative ABI-seam regression tests (PRRT_kwDOSejWrM7IwyPo, PRRT_kwDOSejWrM7IwyPp, PRRT_kwDOSejWrM7IwyPr):
  // 1. Overwriting a saved callee-saved stack slot (`push rbx; mov rbx, rdi; mov qword [rsp], 0; pop rbx; ret`) must fail closed.
  const badSavedStore = verifyLinuxAbiSeam([
    { name: "corrupt_saved", va: 0x1280, slotIndex: 10, hex: "53 48 89 fb 48 c7 04 24 00 00 00 00 5b c3" },
  ]);
  assert.equal(badSavedStore.ok, false);
  if (!badSavedStore.ok) assert.equal(badSavedStore.code, "abi-seam-callee-saved-clobbered");

  // 1b. Overwriting saved slot via SP-derived pointer (`push rbx; mov rbx, rdi; mov rax, rsp; mov qword [rax], 0; pop rbx; ret`) must fail closed.
  const badSpDerivedStore = verifyLinuxAbiSeam([
    { name: "corrupt_sp_derived", va: 0x1280, slotIndex: 10, hex: "53 48 89 fb 48 89 e0 48 c7 00 00 00 00 00 5b c3" },
  ]);
  assert.equal(badSpDerivedStore.ok, false);
  if (!badSpDerivedStore.ok) assert.equal(badSpDerivedStore.code, "abi-seam-callee-saved-clobbered");

  // 2. Direct call to an unrecognized VA must fail closed (`abi-seam-unknown-call`).
  const badUnknownCall = verifyLinuxAbiSeam([
    { name: "unknown_call", va: 0x1280, slotIndex: 10, hex: "e8 7b 1d 00 00 c3" }, // call 0x3000 (not in chunks)
  ]);
  assert.equal(badUnknownCall.ok, false);
  if (!badUnknownCall.ok) assert.equal(badUnknownCall.code, "abi-seam-unknown-call");

  // 3a. Tail jump to another chunk with unbalanced stack (`push rbx; jmp 0x1400`) must fail closed.
  const badTailUnbal = verifyLinuxAbiSeam([
    { name: "target_ok", va: 0x1400, slotIndex: -1, hex: "c3" },
    { name: "bad_tail_sp", va: 0x1b00, slotIndex: 10, hex: "53 e9 fa f8 ff ff" }, // push rbx; jmp 0x1400
  ]);
  assert.equal(badTailUnbal.ok, false);
  if (!badTailUnbal.ok) assert.equal(badTailUnbal.code, "abi-seam-unbalanced-tail-jmp");

  // 3b. Tail jump to another chunk with clobbered callee-saved reg (`mov rbx, rdi; jmp 0x1400`) must fail closed.
  const badTailCallee = verifyLinuxAbiSeam([
    { name: "target_ok", va: 0x1400, slotIndex: -1, hex: "c3" },
    { name: "bad_tail_reg", va: 0x1b00, slotIndex: 10, hex: "48 89 fb e9 f8 f8 ff ff" }, // mov rbx, rdi; jmp 0x1400
  ]);
  assert.equal(badTailCallee.ok, false);
  if (!badTailCallee.ok) assert.equal(badTailCallee.code, "abi-seam-callee-saved-clobbered");

  // 4. Fallthrough past end of a shim chunk (`nop` without ret/jmp/exit_group) must fail closed.
  const badFallthrough = verifyLinuxAbiSeam([
    { name: "fallthrough_chunk", va: 0x1280, slotIndex: -1, hex: "90" },
  ]);
  assert.equal(badFallthrough.ok, false);
  if (!badFallthrough.ok) assert.equal(badFallthrough.code, "abi-seam-chunk-fallthrough");

  // 5. Control-flow join merging `topPushAt`: pushing a constant on one path and an unknown register on a
  // second path into a shared `pop rax; syscall` must merge `topPushAt` to unknown and fail closed.
  const badJoinTopPush = verifyLinuxAbiSeam([
    { name: "join_toppush", va: 0x1280, slotIndex: -1, hex: "6a 03 58 0f 05 85 ff 74 03 57 eb f6 c3" },
  ]);
  assert.equal(badJoinTopPush.ok, false);
  if (!badJoinTopPush.ok) assert.equal(badJoinTopPush.code, "abi-seam-unproved-syscall");

  // 6. Partial accumulator writes (`mov al, 3`, `mov ax, 3`, `xor al, al`) must invalidate syscall constant tracking.
  for (const hex of ["b0 03 0f 05 c3", "66 b8 03 00 0f 05 c3", "b8 03 00 00 00 b0 01 0f 05 c3", "30 c0 0f 05 c3"]) {
    const badPartialAcc = verifyLinuxAbiSeam([{ name: "partial_acc", va: 0x1280, slotIndex: -1, hex }]);
    assert.equal(badPartialAcc.ok, false, `expected partial accumulator '${hex}' to fail`);
    if (!badPartialAcc.ok) assert.equal(badPartialAcc.code, "abi-seam-unproved-syscall");
  }

  // 7. RSP-relative memory POP (`pop qword [rsp]`) invalidates the post-increment saved-register slot.
  const badPopMemRsp = verifyLinuxAbiSeam([
    { name: "pop_mem_rsp", va: 0x1280, slotIndex: -1, hex: "53 31 db 31 c0 50 8f 04 24 5b c3" },
  ]);
  assert.equal(badPopMemRsp.ok, false);
  if (!badPopMemRsp.ok) assert.equal(badPopMemRsp.code, "abi-seam-callee-saved-clobbered");

  // 8. Memory PUSH [rbx] (`ff 33`) pushes loaded memory, NOT rbx itself.
  const badPushMemRbx = verifyLinuxAbiSeam([
    { name: "push_mem_rbx", va: 0x1280, slotIndex: -1, hex: "ff 33 31 db 5b c3" },
  ]);
  assert.equal(badPushMemRbx.ok, false);
  if (!badPushMemRbx.ok) assert.equal(badPushMemRbx.code, "abi-seam-callee-saved-clobbered");
});

test("R1 early feasibility gate: OS-free portable pingpong core passes verifyWriteSafety, packs into 112 KiB ELF64 PIE, and passes byte-for-byte re-derivation", () => {
  const coreBytes = parsePortablePingpongBytes();
  assert.equal(coreBytes.length, 1200);
  assert.equal(PORTABLE_PINGPONG_RODATA_BYTES.length, 61);

  const ws = verifyWriteSafety({
    isa: "x86_64",
    bytes: coreBytes,
    allowedHostSlots: PORTABLE_PINGPONG_ALLOWED_SLOTS,
  });
  assert.equal(ws.ok, true, ws.ok ? "" : ws.message);
  if (ws.ok) {
    assert.equal(ws.writeSafety, "proved-in-bounds");
    assert.ok(ws.storesChecked >= 25);
    assert.equal(ws.hostBuffersChecked, 3);
  }

  const packed = packLinuxPortableElf({
    coreBytes,
    rodataBytes: PORTABLE_PINGPONG_RODATA_BYTES,
    allowedHostSlots: PORTABLE_PINGPONG_ALLOWED_SLOTS,
  });
  assert.equal(packed.ok, true, packed.ok ? "" : packed.message);
  if (!packed.ok) return;

  assert.equal(packed.receipt.write_safety, "proved-in-bounds");
  assert.equal(packed.receipt.os_boundary, "host-table-only");
  assert.equal(packed.receipt.launcher_policy, "not-run");

  // Re-derivation passes on untouched image and fails on 1-byte rodata tamper.
  const okCheck = verifyLinuxPortableElf(packed.image, {
    coreBytes,
    rodataBytes: PORTABLE_PINGPONG_RODATA_BYTES,
    allowedHostSlots: PORTABLE_PINGPONG_ALLOWED_SLOTS,
  });
  assert.equal(okCheck.ok, true);

  const tampered = packed.image.slice();
  tampered[0x18000] = (tampered[0x18000]! ^ 0x01) & 0xff;
  const badCheck = verifyLinuxPortableElf(tampered, {
    coreBytes,
    rodataBytes: PORTABLE_PINGPONG_RODATA_BYTES,
    allowedHostSlots: PORTABLE_PINGPONG_ALLOWED_SLOTS,
  });
  assert.equal(badCheck.ok, false);
  if (!badCheck.ok) assert.equal(badCheck.code, "elf-rederivation-mismatch");
});

test("AR6 in-namespace loopback robustness suite: portable pingpong handles HTTP/1.1, split headers, 16 concurrent clients, >8 KiB header cap, >1 KiB body drain, and 3s deadline timeout", () => {
  if (!CAN_RUN_LINUX_X64) return;

  const coreBytes = parsePortablePingpongBytes();
  const packed = packLinuxPortableElf({
    coreBytes,
    rodataBytes: PORTABLE_PINGPONG_RODATA_BYTES,
    allowedHostSlots: PORTABLE_PINGPONG_ALLOWED_SLOTS,
  });
  assert.equal(packed.ok, true);
  if (!packed.ok) return;

  const dir = mkdtempSync(join(tmpdir(), "zerolang-xplat-pp-"));
  const binPath = join(dir, "pingpong");
  const harnessPath = join(dir, "in_netns_client.mjs");
  try {
    writeFileSync(binPath, packed.image, { mode: 0o755 });

    // Self-contained Node client harness executed INSIDE `unshare -Urn` alongside the server
    // so both share an isolated loopback interface with zero host network exposure (`AR6`).
    const harnessSrc = `
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import net from "node:net";

const binPath = process.argv[2];
const port = 3000;
const EXPECTED = ${JSON.stringify(PINGPONG_EXPECTED_RESPONSE)};

function req(payload, splitMs = 0) {
  return new Promise((resolve, reject) => {
    const s = net.createConnection({ host: "127.0.0.1", port });
    const chunks = [];
    s.setTimeout(5000);
    s.on("timeout", () => { s.destroy(); reject(new Error("timeout")); });
    s.on("error", reject);
    s.on("connect", () => {
      if (splitMs > 0) {
        const half = Math.floor(payload.length / 2);
        s.write(payload.slice(0, half));
        setTimeout(() => s.write(payload.slice(half)), splitMs);
      } else {
        s.write(payload);
      }
    });
    s.on("data", (c) => chunks.push(c));
    s.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
  });
}

const srv = spawn(binPath, [String(port)], { stdio: "ignore" });
try {
  await new Promise((r) => setTimeout(r, 120));

  // 1. Standard HTTP/1.1 request
  assert.equal(await req("GET / HTTP/1.1\\r\\nHost: localhost\\r\\n\\r\\n"), EXPECTED);

  // 2. Fragmented / split header delivery across two packets
  assert.equal(await req("GET / HTTP/1.1\\r\\nHost: localhost\\r\\n\\r\\n", 50), EXPECTED);

  // 3. 16 concurrent simultaneous connections
  const conc = await Promise.all(
    Array.from({ length: 16 }, () => req("GET / HTTP/1.1\\r\\nHost: localhost\\r\\n\\r\\n")),
  );
  for (const r of conc) assert.equal(r, EXPECTED);

  // 4. Large request (>1 KiB trailing body after \\r\\n\\r\\n) -> clean shutdown(SHUT_WR) + drain
  const bigBody = "GET / HTTP/1.1\\r\\nHost: localhost\\r\\n\\r\\n" + "B".repeat(2048);
  assert.equal(await req(bigBody), EXPECTED);

  // 5. Oversized header (>8,192 B without \\r\\n\\r\\n) -> server closes without response, stays alive
  const oversizedResp = await new Promise((resolve) => {
    const s = net.createConnection({ host: "127.0.0.1", port });
    const chunks = [];
    s.on("connect", () => s.write("GET / HTTP/1.1\\r\\nX-Pad: " + "A".repeat(9000)));
    s.on("data", (c) => chunks.push(c));
    s.on("close", () => resolve(Buffer.concat(chunks).toString("utf8")));
    s.on("error", () => resolve(""));
  });
  assert.equal(oversizedResp, "");
  assert.equal(await req("GET / HTTP/1.1\\r\\nHost: localhost\\r\\n\\r\\n"), EXPECTED);

  // 6. Silent slowloris client -> closed by 3,000 ms deadline sweep (>= 2,850 ms and < 4,500 ms)
  const elapsedMs = await new Promise((resolve, reject) => {
    const t0 = performance.now();
    const s = net.createConnection({ host: "127.0.0.1", port });
    const timer = setTimeout(() => { s.destroy(); reject(new Error("slowloris did not close within 4500ms")); }, 4500);
    s.on("close", () => { clearTimeout(timer); resolve(performance.now() - t0); });
    s.on("error", () => {});
  });
  assert.ok(elapsedMs >= 2850, "closed too early: " + String(elapsedMs));
  assert.ok(elapsedMs < 4500, "closed too late: " + String(elapsedMs));

  // Server still healthy after timeout sweep
  assert.equal(await req("GET / HTTP/1.1\\r\\nHost: localhost\\r\\n\\r\\n"), EXPECTED);
  console.log(JSON.stringify({ ok: true, slowlorisMs: Math.round(elapsedMs) }));
} finally {
  srv.kill("SIGTERM");
}
`;
    writeFileSync(harnessPath, harnessSrc, "utf8");

    // Check if unprivileged user+net namespace (`unshare -Urn`) is available; run inside it!
    const probe = spawnSync("unshare", ["-Urn", "true"], { encoding: "utf8" });
    let runRes;
    if (probe.status === 0) {
      const cmd = [
        'python3 -c \'import socket,fcntl,struct; s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); fcntl.ioctl(s.fileno(),0x8914,struct.pack("16sH",b"lo",1|8))\'',
        `exec ${JSON.stringify(process.execPath)} ${JSON.stringify(harnessPath)} ${JSON.stringify(binPath)}`,
      ].join(" && ");
      runRes = spawnSync("unshare", ["-Urn", "bash", "-c", cmd], {
        encoding: "utf8",
        timeout: 20_000,
      });
    } else {
      runRes = spawnSync(process.execPath, [harnessPath, binPath], {
        encoding: "utf8",
        timeout: 20_000,
      });
    }
    assert.equal(runRes.status, 0, `pingpong harness failed:\nstdout: ${runRes.stdout}\nstderr: ${runRes.stderr}`);
    const parsed = JSON.parse(runRes.stdout.trim()) as { ok: boolean; slowlorisMs: number };
    assert.equal(parsed.ok, true);
    assert.ok(parsed.slowlorisMs >= 2850 && parsed.slowlorisMs < 4500);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("Linux guest-exec enforces derived minimal portable syscall allowlist when dist/guest-exec is present", () => {
  if (!CAN_RUN_LINUX_X64) return;
  const guestExecPath = join(ROOT, "dist", "guest-exec");
  if (!existsSync(guestExecPath)) return;

  const catCore = parsePilotBytes(PORTABLE_CAT_X64);
  const packed = packLinuxPortableElf({
    coreBytes: catCore,
    allowedHostSlots: PORTABLE_CAT_X64.allowedHostSlots,
  });
  assert.equal(packed.ok, true);
  if (!packed.ok) return;

  const allow = deriveLinuxPortableSyscallAllowlist(PORTABLE_CAT_X64.allowedHostSlots);
  assert.equal(allow.ok, true);
  if (!allow.ok) return;

  const dir = mkdtempSync(join(tmpdir(), "zerolang-xplat-ge-"));
  const binPath = join(dir, "cat");
  const inPath = join(dir, "in.txt");
  try {
    writeFileSync(binPath, packed.image, { mode: 0o755 });
    writeFileSync(inPath, "sandboxed-portable-cat\n", "utf8");

    // 1. Positive: runs cleanly inside guest-exec with the exact derived 5-syscall allowlist!
    const baseArgs = [
      "--elf", binPath,
      "--elf-mode", "static-pie",
      "--stdin", inPath,
      "--timeout-ms", "5000",
      "--cpu-ms", "2000",
      "--rss-bytes", String(32 * 1024 * 1024),
      "--stdout-cap", "4096",
      "--stderr-cap", "4096",
      "--max-code", String(1024 * 1024),
      "--max-input", "4096",
      "--stack-bytes", String(64 * 1024),
      "--allow-no-namespaces",
    ];
    const okRun = spawnSync(
      guestExecPath,
      [...baseArgs, "--allow-syscalls", allow.names.join(",")],
      { encoding: "utf8", timeout: 10_000 },
    );
    assert.equal(okRun.status, 0, okRun.stdout + okRun.stderr);
    const okJson = JSON.parse(okRun.stdout) as { ok: boolean; outcome?: string; exit?: number; stdout?: string };
    assert.equal(okJson.ok, true, okRun.stdout);
    assert.equal(okJson.outcome, "exited");
    assert.equal(okJson.exit, 0);
    assert.equal(Buffer.from(okJson.stdout ?? "", "hex").toString("utf8"), "sandboxed-portable-cat\n");

    // 2. Negative: dropping `write` from --allow-syscalls causes seccomp-bpf trap (SIGSYS)!
    const reduced = allow.names.filter((n) => n !== "write");
    const badRun = spawnSync(
      guestExecPath,
      [...baseArgs, "--allow-syscalls", reduced.join(",")],
      { encoding: "utf8", timeout: 10_000 },
    );
    const badJson = JSON.parse(badRun.stdout) as { ok: boolean; outcome?: string; signalName?: string | null };
    assert.equal(badJson.ok, false);
    assert.equal(badJson.outcome, "seccomp");
    assert.equal(badJson.signalName, "SIGSYS");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
