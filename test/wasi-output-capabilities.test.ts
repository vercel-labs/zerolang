/**
 * Opt-in WASI preview1 capability tier tests (`fs-write` + `/output` preopen with
 * 64 MiB / 256 inode quotas and descriptor-relative export, plus `poll` / `poll_oneoff`).
 */
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, renameSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

import {
  MAX_OUTPUT_INODES,
  MAX_OUTPUT_TOTAL_BYTES,
  WasiPreview1Host,
  buildWasiPreview1Imports,
} from "../src/wasm/interp/wasi-host.ts";
import { decodeWasmModule } from "../src/wasm/interp/decode.ts";
import { i32Val, i64Val } from "../src/wasm/interp/types.ts";
import { traceWasmModule } from "../src/wasm/trace.ts";
import { WASI_FIXTURE_FD, WASI_OUTPUT_FD } from "../src/wasm/wasi.ts";

function uleb(n: number): number[] {
  const out: number[] = [];
  let v = n >>> 0;
  do {
    let b = v & 0x7f;
    v >>>= 7;
    if (v !== 0) b |= 0x80;
    out.push(b);
  } while (v !== 0);
  return out;
}

function section(id: number, payload: readonly number[]): number[] {
  return [id, ...uleb(payload.length), ...payload];
}

function encodeStr(s: string): number[] {
  const b = [...Buffer.from(s, "utf8")];
  return [...uleb(b.length), ...b];
}

/**
 * Hand-authored minimal WASI module that creates `/output/result.txt` via fd 4,
 * writes `"hello-out\n"` (`10` bytes), closes the fd, and calls `proc_exit(0)`.
 */
function makeWasiOutputWriterModule(): Uint8Array {
  // Type 0: path_open (i32, i32, i32, i32, i32, i64, i64, i32, i32) -> (i32)
  // Type 1: fd_write  (i32, i32, i32, i32) -> (i32)
  // Type 2: fd_close  (i32) -> (i32)
  // Type 3: proc_exit (i32) -> ()
  // Type 4: _start    () -> ()
  const typeSec = section(1, [
    5,
    0x60, 9, 0x7f, 0x7f, 0x7f, 0x7f, 0x7f, 0x7e, 0x7e, 0x7f, 0x7f, 1, 0x7f,
    0x60, 4, 0x7f, 0x7f, 0x7f, 0x7f, 1, 0x7f,
    0x60, 1, 0x7f, 1, 0x7f,
    0x60, 1, 0x7f, 0,
    0x60, 0, 0,
  ]);
  const importSec = section(2, [
    4,
    ...encodeStr("wasi_snapshot_preview1"), ...encodeStr("path_open"), 0x00, 0,
    ...encodeStr("wasi_snapshot_preview1"), ...encodeStr("fd_write"), 0x00, 1,
    ...encodeStr("wasi_snapshot_preview1"), ...encodeStr("fd_close"), 0x00, 2,
    ...encodeStr("wasi_snapshot_preview1"), ...encodeStr("proc_exit"), 0x00, 3,
  ]);
  const funcSec = section(3, [1, 4]);
  const memSec = section(5, [1, 0x01, 1, 1]);
  const exportSec = section(7, [
    2,
    ...encodeStr("memory"), 0x02, 0,
    ...encodeStr("_start"), 0x00, 4,
  ]);
  // Data:
  //   0..9   : "result.txt" (10 bytes)
  //   16..25 : "hello-out\n" (10 bytes)
  //   32..39 : iovec { ptr=16, len=10 }
  //   48     : out fd (i32)
  //   52     : nwritten (i32)
  const body = [
    0x00,
    // path_open(4, 0, 0, 10, OFLAG_CREAT|OFLAG_TRUNC=9, rights=0x40 (FD_WRITE), 0, 0, 48)
    0x41, 0x04,
    0x41, 0x00,
    0x41, 0x00,
    0x41, 0x0a,
    0x41, 0x09,
    0x42, 0xc0, 0x00, // i64.const 64 (0x40)
    0x42, 0x00,
    0x41, 0x00,
    0x41, 0x30,
    0x10, 0x00, 0x1a, // call path_open; drop
    // iovec at 32: ptr=16, len=10
    0x41, 0x20, 0x41, 0x10, 0x36, 0x02, 0x00,
    0x41, 0x24, 0x41, 0x0a, 0x36, 0x02, 0x00,
    // fd_write(mem[48], 32, 1, 52)
    0x41, 0x30, 0x28, 0x02, 0x00,
    0x41, 0x20,
    0x41, 0x01,
    0x41, 0x34,
    0x10, 0x01, 0x1a, // call fd_write; drop
    // fd_close(mem[48])
    0x41, 0x30, 0x28, 0x02, 0x00,
    0x10, 0x02, 0x1a, // call fd_close; drop
    // proc_exit(0)
    0x41, 0x00,
    0x10, 0x03,
    0x0b,
  ];
  const codeSec = section(10, [1, ...uleb(body.length), ...body]);
  const nameBytes = [...Buffer.from("result.txt", "utf8")];
  const msgBytes = [...Buffer.from("hello-out\n", "utf8")];
  const dataSec = section(11, [
    2,
    0x00, 0x41, 0x00, 0x0b, ...uleb(nameBytes.length), ...nameBytes,
    0x00, 0x41, 0x10, 0x0b, ...uleb(msgBytes.length), ...msgBytes,
  ]);
  return Uint8Array.from([
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    ...typeSec,
    ...importSec,
    ...funcSec,
    ...memSec,
    ...exportSec,
    ...codeSec,
    ...dataSec,
  ]);
}

function makeWasiPollModule(): Uint8Array {
  // Type 0: poll_oneoff (i32, i32, i32, i32) -> (i32)
  // Type 1: proc_exit   (i32) -> ()
  // Type 2: _start      () -> ()
  const typeSec = section(1, [
    3,
    0x60, 4, 0x7f, 0x7f, 0x7f, 0x7f, 1, 0x7f,
    0x60, 1, 0x7f, 0,
    0x60, 0, 0,
  ]);
  const importSec = section(2, [
    2,
    ...encodeStr("wasi_snapshot_preview1"), ...encodeStr("poll_oneoff"), 0x00, 0,
    ...encodeStr("wasi_snapshot_preview1"), ...encodeStr("proc_exit"), 0x00, 1,
  ]);
  const funcSec = section(3, [1, 2]);
  const memSec = section(5, [1, 0x01, 1, 1]);
  const exportSec = section(7, [
    2,
    ...encodeStr("memory"), 0x02, 0,
    ...encodeStr("_start"), 0x00, 2,
  ]);
  // Subscription at 0 (48 bytes): userdata=7, tag=0 (CLOCK), clock_id=1 (MONOTONIC), timeout=1000ns
  // Out events at 64 (32 bytes); nevents at 128
  const body = [
    0x00,
    0x41, 0x00, 0x41, 0x07, 0x36, 0x02, 0x00, // userdata lo = 7
    0x41, 0x10, 0x41, 0x01, 0x36, 0x02, 0x00, // clock_id = 1
    0x41, 0x18, 0x41, 0xe8, 0x07, 0x36, 0x02, 0x00, // timeout = 1000
    0x41, 0x00, 0x41, 0xc0, 0x00, 0x41, 0x01, 0x41, 0x80, 0x01, 0x10, 0x00, 0x1a, // poll_oneoff(0, 64, 1, 128); drop
    0x41, 0x80, 0x01, 0x28, 0x02, 0x00, // load nevents (expect 1)
    0x41, 0x01, 0x6b,                   // nevents - 1 (expect 0)
    0x10, 0x01,                         // proc_exit(nevents - 1)
    0x0b,
  ];
  const codeSec = section(10, [1, ...uleb(body.length), ...body]);
  return Uint8Array.from([
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    ...typeSec,
    ...importSec,
    ...funcSec,
    ...memSec,
    ...exportSec,
    ...codeSec,
  ]);
}

test("default WASI host refuses ungranted fs-write / poll imports and ungranted --output-dir", () => {
  const scratch = mkdtempSync(join(tmpdir(), "zero-wasi-pr6b-deny-"));
  const outDir = join(scratch, "out");
  mkdirSync(outDir, { recursive: true });
  try {
    // 1. --output-dir without fs-write grant fails closed with capability-grant-required
    const noGrantOut = traceWasmModule(makeWasiOutputWriterModule(), { outputDir: outDir });
    assert.equal(noGrantOut.ok, false);
    assert.equal(noGrantOut.code, "capability-grant-required");

    // 2. Strict WASI host refuses poll_oneoff without poll grant (and without trace runtime mode)
    const decPoll = decodeWasmModule(makeWasiPollModule());
    assert.equal(decPoll.ok, true);
    if (decPoll.ok) {
      const noGrantPoll = buildWasiPreview1Imports(decPoll.module, {});
      assert.equal(noGrantPoll.ok, false);
      if (!noGrantPoll.ok) {
        assert.equal(noGrantPoll.code, "import-not-allowed");
      }
    }

    // 3. trace enables poll_oneoff by default and with explicit poll grant
    const traceDefaultPoll = traceWasmModule(makeWasiPollModule(), {});
    assert.equal(traceDefaultPoll.ok, true, traceDefaultPoll.detail ?? "");
    assert.equal(traceDefaultPoll.wasi?.exitCode, 0);

    const okPoll = traceWasmModule(makeWasiPollModule(), { wasiGrants: ["poll"] });
    assert.equal(okPoll.ok, true, okPoll.detail ?? "");
    assert.equal(okPoll.wasi?.exitCode, 0);
    assert.deepEqual(okPoll.wasi?.grants, ["poll"]);
  } finally {
    rmSync(scratch, { recursive: true, force: true });
  }
});

test("fs-write preopens /output at fd 4, enforces 64 MiB / 256 inode quotas, and keeps /fixture read-only", () => {
  const scratch = mkdtempSync(join(tmpdir(), "zero-wasi-pr6b-fs-"));
  const fixtureDir = join(scratch, "fixture");
  mkdirSync(fixtureDir, { recursive: true });
  writeFileSync(join(fixtureDir, "ro.txt"), "immutable");

  const host = new WasiPreview1Host({
    fixtureDir,
    grants: ["fs-write", "poll"],
    clockStartNs: 1_000_000n,
  });
  const mem = new Uint8Array(65536);
  const putStr = (off: number, s: string): number => {
    const b = Buffer.from(s, "utf8");
    mem.set(b, off);
    return b.length;
  };
  const call = (fn: string, args: ReturnType<typeof i32Val>[]): number => {
    const hf = host.makeHostFunc(fn);
    assert.ok(hf !== null, `missing WASI function ${fn}`);
    const r = hf.call(args, mem);
    assert.equal(r.ok, true);
    return r.ok ? (r.values[0]!.a >>> 0) : -1;
  };

  try {
    // 1. fd_prestat_get / fd_prestat_dir_name on fd 4 returns "/output"
    assert.equal(call("fd_prestat_get", [i32Val(WASI_OUTPUT_FD), i32Val(0)]), 0);
    const outLen = new DataView(mem.buffer).getUint32(4, true);
    assert.equal(outLen, "/output".length);
    assert.equal(call("fd_prestat_dir_name", [i32Val(WASI_OUTPUT_FD), i32Val(16), i32Val(outLen)]), 0);
    assert.equal(Buffer.from(mem.subarray(16, 16 + outLen)).toString("utf8"), "/output");

    // 2. /fixture (fd 3) remains strictly read-only (WASI_EROFS = 69) even with fs-write grant!
    if (process.platform === "linux") {
      const roLen = putStr(64, "ro.txt");
      assert.equal(call("path_unlink_file", [i32Val(WASI_FIXTURE_FD), i32Val(64), i32Val(roLen)]), 69);
      const subLen = putStr(96, "sub");
      assert.equal(call("path_create_directory", [i32Val(WASI_FIXTURE_FD), i32Val(96), i32Val(subLen)]), 69);
      assert.equal(
        call("path_open", [
          i32Val(WASI_FIXTURE_FD),
          i32Val(0),
          i32Val(64),
          i32Val(roLen),
          i32Val(1), // O_CREAT
          i64Val(0x40, 0),
          i64Val(0, 0),
          i32Val(0),
          i32Val(128),
        ]),
        69,
      );
    }

    // 3. Traversal outside /output fails with WASI_ENOTCAPABLE (76)
    const escLen = putStr(160, "../escape.txt");
    assert.equal(call("path_create_directory", [i32Val(WASI_OUTPUT_FD), i32Val(160), i32Val(escLen)]), 76);

    // 4. mkdir, open(O_CREAT), write, seek, read, set_size, sync, rename, unlink, rmdir on /output
    const dLen = putStr(200, "sub");
    assert.equal(call("path_create_directory", [i32Val(WASI_OUTPUT_FD), i32Val(200), i32Val(dLen)]), 0);
    const fLen = putStr(220, "sub/a.txt");
    assert.equal(
      call("path_open", [
        i32Val(WASI_OUTPUT_FD),
        i32Val(0),
        i32Val(220),
        i32Val(fLen),
        i32Val(1 | 8), // O_CREAT | O_TRUNC
        i64Val(0x42, 0),
        i64Val(0, 0),
        i32Val(0),
        i32Val(256),
      ]),
      0,
    );
    const wfd = new DataView(mem.buffer).getUint32(256, true);
    assert.ok(wfd >= 5);

    // Write "abcd"
    const pLen = putStr(300, "abcd");
    new DataView(mem.buffer).setUint32(320, 300, true);
    new DataView(mem.buffer).setUint32(324, pLen, true);
    assert.equal(call("fd_write", [i32Val(wfd), i32Val(320), i32Val(1), i32Val(340)]), 0);
    assert.equal(new DataView(mem.buffer).getUint32(340, true), 4);
    assert.equal(call("fd_sync", [i32Val(wfd)]), 0);
    assert.equal(call("fd_datasync", [i32Val(wfd)]), 0);

    // Quota: fd_filestat_set_size above 64 MiB fails closed with WASI_EFBIG (22)
    assert.equal(call("fd_filestat_set_size", [i32Val(wfd), i64Val(MAX_OUTPUT_TOTAL_BYTES + 1, 0)]), 22);
    // Truncate to 2 bytes ("ab") succeeds
    assert.equal(call("fd_filestat_set_size", [i32Val(wfd), i64Val(2, 0)]), 0);
    assert.equal(host.summary().outputBytesWritten, 2);

    // Seek to 0 and read back "ab"
    assert.equal(call("fd_seek", [i32Val(wfd), i64Val(0, 0), i32Val(0), i32Val(360)]), 0);
    new DataView(mem.buffer).setUint32(380, 400, true);
    new DataView(mem.buffer).setUint32(384, 8, true);
    assert.equal(call("fd_read", [i32Val(wfd), i32Val(380), i32Val(1), i32Val(390)]), 0);
    assert.equal(new DataView(mem.buffer).getUint32(390, true), 2);
    assert.equal(Buffer.from(mem.subarray(400, 402)).toString("utf8"), "ab");
    assert.equal(call("fd_close", [i32Val(wfd)]), 0);

    // Rename sub/a.txt -> sub/b.txt, unlink, rmdir
    const bLen = putStr(440, "sub/b.txt");
    assert.equal(
      call("path_rename", [
        i32Val(WASI_OUTPUT_FD),
        i32Val(220),
        i32Val(fLen),
        i32Val(WASI_OUTPUT_FD),
        i32Val(440),
        i32Val(bLen),
      ]),
      0,
    );
    // Removing non-empty directory returns WASI_ENOTEMPTY (55)
    assert.equal(call("path_remove_directory", [i32Val(WASI_OUTPUT_FD), i32Val(200), i32Val(dLen)]), 55);
    assert.equal(call("path_unlink_file", [i32Val(WASI_OUTPUT_FD), i32Val(440), i32Val(bLen)]), 0);
    assert.equal(call("path_remove_directory", [i32Val(WASI_OUTPUT_FD), i32Val(200), i32Val(dLen)]), 0);
    assert.equal(host.summary().outputBytesWritten, 0);
    assert.equal(host.summary().outputInodesCreated, 0);

    // 5. Inode cap (MAX_OUTPUT_INODES = 256): 256 dirs succeed, 257th fails with WASI_ENOSPC (51)
    for (let i = 0; i < MAX_OUTPUT_INODES; i++) {
      const nmLen = putStr(500, "d" + String(i));
      assert.equal(call("path_create_directory", [i32Val(WASI_OUTPUT_FD), i32Val(500), i32Val(nmLen)]), 0);
    }
    const overLen = putStr(500, "d_over");
    assert.equal(call("path_create_directory", [i32Val(WASI_OUTPUT_FD), i32Val(500), i32Val(overLen)]), 51);

    // 6. poll_oneoff bounds: nsubs=0 or nsubs=65 fails with WASI_EINVAL (28)
    assert.equal(call("poll_oneoff", [i32Val(1024), i32Val(2048), i32Val(0), i32Val(4096)]), 28);
    assert.equal(call("poll_oneoff", [i32Val(1024), i32Val(2048), i32Val(65), i32Val(4096)]), 28);
  } finally {
    host.closeAll();
    rmSync(scratch, { recursive: true, force: true });
  }
});

test("security regressions: open-file unlink keeps byte/inode quota until close, and self-rename does not refund quota", () => {
  const host = new WasiPreview1Host({ grants: ["fs-write"] });
  const mem = new Uint8Array(65536);
  const putStr = (off: number, s: string): number => {
    const b = Buffer.from(s, "utf8");
    mem.set(b, off);
    return b.length;
  };
  const call = (fn: string, args: ReturnType<typeof i32Val>[]): number => {
    const hf = host.makeHostFunc(fn);
    assert.ok(hf !== null);
    const r = hf.call(args, mem);
    assert.equal(r.ok, true);
    return r.ok ? (r.values[0]!.a >>> 0) : -1;
  };

  try {
    // 1. Create a 40 MiB file, self-rename it repeatedly: quota must NOT drop or allow exceeding 64 MiB!
    const aLen = putStr(0, "big.bin");
    assert.equal(
      call("path_open", [
        i32Val(WASI_OUTPUT_FD),
        i32Val(0),
        i32Val(0),
        i32Val(aLen),
        i32Val(1 | 8),
        i64Val(0x42, 0),
        i64Val(0, 0),
        i32Val(0),
        i32Val(64),
      ]),
      0,
    );
    const fd1 = new DataView(mem.buffer).getUint32(64, true);
    const fortyMiB = 40 * 1024 * 1024;
    assert.equal(call("fd_filestat_set_size", [i32Val(fd1), i64Val(fortyMiB, 0)]), 0);
    assert.equal(host.summary().outputBytesWritten, fortyMiB);
    assert.equal(host.summary().outputInodesCreated, 1);

    // Self-rename big.bin -> big.bin must be a no-op for accounting
    for (let i = 0; i < 5; i++) {
      assert.equal(
        call("path_rename", [
          i32Val(WASI_OUTPUT_FD),
          i32Val(0),
          i32Val(aLen),
          i32Val(WASI_OUTPUT_FD),
          i32Val(0),
          i32Val(aLen),
        ]),
        0,
      );
    }
    assert.equal(host.summary().outputBytesWritten, fortyMiB);
    assert.equal(host.summary().outputInodesCreated, 1);

    // 2. Unlink big.bin while fd1 is STILL open: 40 MiB and 1 inode remain charged until fd_close(fd1)!
    assert.equal(call("path_unlink_file", [i32Val(WASI_OUTPUT_FD), i32Val(0), i32Val(aLen)]), 0);
    assert.equal(host.summary().outputBytesWritten, fortyMiB);
    assert.equal(host.summary().outputInodesCreated, 1);

    // Creating a second file and trying to grow it to 30 MiB (40 + 30 > 64 MiB) MUST fail with WASI_EFBIG (22)!
    const bLen = putStr(32, "second.bin");
    assert.equal(
      call("path_open", [
        i32Val(WASI_OUTPUT_FD),
        i32Val(0),
        i32Val(32),
        i32Val(bLen),
        i32Val(1 | 8),
        i64Val(0x42, 0),
        i64Val(0, 0),
        i32Val(0),
        i32Val(68),
      ]),
      0,
    );
    const fd2 = new DataView(mem.buffer).getUint32(68, true);
    assert.equal(call("fd_filestat_set_size", [i32Val(fd2), i64Val(30 * 1024 * 1024, 0)]), 22);

    // While fd1 (unlinked) and fd2 (linked) are alive (2 inodes used), creating 255 more dirs must hit MAX_OUTPUT_INODES (256)
    for (let i = 0; i < MAX_OUTPUT_INODES - 2; i++) {
      const nLen = putStr(100, "x" + String(i));
      assert.equal(call("path_create_directory", [i32Val(WASI_OUTPUT_FD), i32Val(100), i32Val(nLen)]), 0);
    }
    const extraLen = putStr(100, "x_over");
    assert.equal(call("path_create_directory", [i32Val(WASI_OUTPUT_FD), i32Val(100), i32Val(extraLen)]), 51);

    // Closing fd1 now reclaims BOTH its 40 MiB and its 1 inode!
    assert.equal(call("fd_close", [i32Val(fd1)]), 0);
    assert.equal(host.summary().outputBytesWritten, 0);
    assert.equal(host.summary().outputInodesCreated, MAX_OUTPUT_INODES - 1);
    assert.equal(call("fd_filestat_set_size", [i32Val(fd2), i64Val(30 * 1024 * 1024, 0)]), 0);
    assert.equal(call("path_create_directory", [i32Val(WASI_OUTPUT_FD), i32Val(100), i32Val(extraLen)]), 0);
    assert.equal(call("fd_close", [i32Val(fd2)]), 0);
  } finally {
    host.closeAll();
  }
});

test("review regressions: root-relative output depth, removed open-dir inode/mutation confinement, and poll_oneoff earliest wakeup + clock alignment", () => {
  const host = new WasiPreview1Host({ grants: ["fs-write", "poll"] });
  const mem = new Uint8Array(65536);
  const dv = new DataView(mem.buffer);
  const call = (name: string, args: ReturnType<typeof i32Val>[]): number => {
    const fn = host.makeHostFunc(name);
    assert.ok(fn !== null, `missing ${name}`);
    const res = fn.call(args, mem);
    assert.equal(res.ok, true);
    return res.ok ? res.values[0]!.a : -1;
  };
  const putStr = (off: number, s: string): number => {
    const b = Buffer.from(s, "utf8");
    mem.set(b, off);
    return b.length;
  };

  try {
    // 1. Root-relative output depth: 32 nested subdirs via open dirfds succeed, 33rd fails with EINVAL (28)
    let curFd = WASI_OUTPUT_FD;
    const openedDirs: number[] = [];
    for (let depth = 1; depth <= 32; depth++) {
      const nLen = putStr(64, "d");
      assert.equal(call("path_create_directory", [i32Val(curFd), i32Val(64), i32Val(nLen)]), 0, `depth ${depth}`);
      assert.equal(
        call("path_open", [i32Val(curFd), i32Val(0), i32Val(64), i32Val(nLen), i32Val(2), i64Val(0, 0), i64Val(0, 0), i32Val(0), i32Val(256)]),
        0,
      );
      curFd = dv.getUint32(256, true);
      openedDirs.push(curFd);
    }
    const leafLen = putStr(64, "too_deep");
    assert.equal(call("path_create_directory", [i32Val(curFd), i32Val(64), i32Val(leafLen)]), 28);
    assert.equal(
      call("path_open", [i32Val(curFd), i32Val(0), i32Val(64), i32Val(leafLen), i32Val(1), i64Val(0, 0), i64Val(0, 0), i32Val(0), i32Val(256)]),
      28,
    );
    for (const dfd of openedDirs) assert.equal(call("fd_close", [i32Val(dfd)]), 0);

    // 2. Open directory removed while open: inode stays charged until fd_close AND detached dirfd refuses mutations (ENOENT=44)
    const beforeInodes = host.summary().outputInodesCreated ?? 0;
    const tmpDirLen = putStr(64, "ephem");
    assert.equal(call("path_create_directory", [i32Val(WASI_OUTPUT_FD), i32Val(64), i32Val(tmpDirLen)]), 0);
    assert.equal(host.summary().outputInodesCreated, beforeInodes + 1);
    assert.equal(
      call("path_open", [i32Val(WASI_OUTPUT_FD), i32Val(0), i32Val(64), i32Val(tmpDirLen), i32Val(2), i64Val(0, 0), i64Val(0, 0), i32Val(0), i32Val(256)]),
      0,
    );
    const ephemFd = dv.getUint32(256, true);
    assert.equal(call("path_remove_directory", [i32Val(WASI_OUTPUT_FD), i32Val(64), i32Val(tmpDirLen)]), 0);
    assert.equal(host.summary().outputInodesCreated, beforeInodes + 1, "inode must remain charged while dirfd is open");
    const childLen = putStr(128, "ghost");
    assert.equal(call("path_create_directory", [i32Val(ephemFd), i32Val(128), i32Val(childLen)]), 44);
    assert.equal(call("fd_close", [i32Val(ephemFd)]), 0);
    assert.equal(host.summary().outputInodesCreated, beforeInodes, "inode reclaimed only once final dirfd closes");

    // 3. poll_oneoff earliest wakeup + observable production clock_time_get advancement
    assert.equal(call("clock_time_get", [i32Val(1), i64Val(0, 0), i32Val(512)]), 0);
    const tBefore = dv.getBigUint64(512, true);
    const subBase = 1024;
    mem.fill(0, subBase, subBase + 96);
    // Sub 0: userdata=11, tag=0 (clock), clockId=1 (monotonic), timeout=100ms
    dv.setUint32(subBase + 0, 11, true);
    mem[subBase + 8] = 0;
    dv.setUint32(subBase + 16, 1, true);
    dv.setBigUint64(subBase + 24, 100_000_000n, true);
    // Sub 1: userdata=22, tag=0 (clock), clockId=1 (monotonic), timeout=500ms
    dv.setUint32(subBase + 48 + 0, 22, true);
    mem[subBase + 48 + 8] = 0;
    dv.setUint32(subBase + 48 + 16, 1, true);
    dv.setBigUint64(subBase + 48 + 24, 500_000_000n, true);

    assert.equal(call("poll_oneoff", [i32Val(subBase), i32Val(2048), i32Val(2), i32Val(3000)]), 0);
    assert.equal(dv.getUint32(3000, true), 1, "only earliest timer should fire");
    assert.equal(dv.getUint32(2048, true), 11, "userdata of earliest timer must match");
    assert.equal(call("clock_time_get", [i32Val(1), i64Val(0, 0), i32Val(512)]), 0);
    const tAfter = dv.getBigUint64(512, true);
    assert.ok(tAfter - tBefore >= 100_000_000n, "production clock_time_get must advance past fired deadline");
    assert.ok(tAfter - tBefore < 450_000_000n, "poll_oneoff must not sum both timers' delays");

    // 4. poll_oneoff mixing a 500ms timer + ready stdout FD_WRITE emits ONLY FD_WRITE without advancing clock
    mem.fill(0, subBase, subBase + 96);
    dv.setUint32(subBase + 0, 33, true);
    mem[subBase + 8] = 0;
    dv.setUint32(subBase + 16, 1, true);
    dv.setBigUint64(subBase + 24, 500_000_000n, true);
    dv.setUint32(subBase + 48 + 0, 44, true);
    mem[subBase + 48 + 8] = 2; // EVENTTYPE_FD_WRITE
    dv.setUint32(subBase + 48 + 16, 1, true); // stdout
    assert.equal(call("poll_oneoff", [i32Val(subBase), i32Val(2048), i32Val(2), i32Val(3000)]), 0);
    assert.equal(dv.getUint32(3000, true), 1, "only ready fd_write should emit");
    assert.equal(dv.getUint32(2048, true), 44, "userdata of fd_write must match");
    assert.equal(call("clock_time_get", [i32Val(1), i64Val(0, 0), i32Val(512)]), 0);
    const tAfterFd = dv.getBigUint64(512, true);
    assert.ok(tAfterFd - tAfter < 200_000_000n, "immediate fd event must not advance clock by 500ms");
  } finally {
    host.closeAll();
  }
});

test("security regression: small fuel budget stops repeated near-quota writable-file grow/shrink cycles before large allocations", () => {
  const host = new WasiPreview1Host({ grants: ["fs-write"] });
  const mem = new Uint8Array(65536);
  const dv = new DataView(mem.buffer);
  let remainingFuel = 200_000;
  const meter = (units: number, opName: string) => {
    const cost = 1 + (units > 0 ? units : 0);
    if (remainingFuel < cost) {
      return { ok: false as const, reason: "out-of-fuel" as const, detail: `${opName} exhausted fuel` };
    }
    remainingFuel -= cost;
    return { ok: true as const };
  };
  const putStr = (off: number, s: string): number => {
    const b = Buffer.from(s, "utf8");
    mem.set(b, off);
    return b.length;
  };

  try {
    const nameLen = putStr(0, "churn.bin");
    const openFn = host.makeHostFunc("path_open")!;
    const openRes = openFn.call(
      [i32Val(WASI_OUTPUT_FD), i32Val(0), i32Val(0), i32Val(nameLen), i32Val(1 | 8), i64Val(0x42, 0), i64Val(0, 0), i32Val(0), i32Val(64)],
      mem,
      meter,
    );
    assert.equal(openRes.ok, true);
    const fd = dv.getUint32(64, true);

    const setSizeFn = host.makeHostFunc("fd_filestat_set_size")!;
    // 1. Attempting a 16 MiB grow on a 200k fuel budget MUST stop with fuel exhaustion BEFORE allocating!
    const hugeGrow = setSizeFn.call([i32Val(fd), i64Val(16 * 1024 * 1024, 0)], mem, meter);
    assert.equal(hugeGrow.ok, false);
    if (!hugeGrow.ok) assert.equal(hugeGrow.stop, "out-of-fuel");
    assert.equal(host.summary().outputBytesWritten, 0, "failed fuel-metered grow must not allocate or mutate file size");

    // 2. Repeated 32 KiB grow/shrink cycles exhaust the 200k fuel budget after just a few iterations!
    let stoppedByFuel = false;
    let cycles = 0;
    for (; cycles < 100; cycles++) {
      const g = setSizeFn.call([i32Val(fd), i64Val(32 * 1024, 0)], mem, meter);
      if (!g.ok) {
        assert.equal(g.stop, "out-of-fuel");
        stoppedByFuel = true;
        break;
      }
      const s = setSizeFn.call([i32Val(fd), i64Val(0, 0)], mem, meter);
      if (!s.ok) {
        assert.equal(s.stop, "out-of-fuel");
        stoppedByFuel = true;
        break;
      }
    }
    assert.equal(stoppedByFuel, true, "small fuel budget must stop repeated grow/shrink cycles");
    assert.ok(cycles < 10, `expected fuel stop in <10 cycles, ran ${String(cycles)}`);

    // 3. Sparse seek + 1-byte write past EOF charges fuel for the backing allocation BEFORE allocating!
    remainingFuel = 10_000;
    const seekFn = host.makeHostFunc("fd_seek")!;
    assert.equal(seekFn.call([i32Val(fd), i64Val(1024 * 1024, 0), i32Val(0), i32Val(128)], mem, meter).ok, true);
    mem[256] = 0x41;
    dv.setUint32(300, 256, true);
    dv.setUint32(304, 1, true);
    const writeFn = host.makeHostFunc("fd_write")!;
    const sparseWrite = writeFn.call([i32Val(fd), i32Val(300), i32Val(1), i32Val(320)], mem, meter);
    assert.equal(sparseWrite.ok, false);
    if (!sparseWrite.ok) assert.equal(sparseWrite.stop, "out-of-fuel");
  } finally {
    host.closeAll();
  }
});

test("CLI zero trace --wasm --wasi-grant fs-write --output-dir exports /output safely and refuses symlinks or collisions", () => {
  if (process.platform !== "linux") return;
  const scratch = mkdtempSync(join(tmpdir(), "zero-wasi-pr6b-cli-"));
  const wasmPath = join(scratch, "writer.wasm");
  const outDir = join(scratch, "out");
  const outsideDir = join(scratch, "outside");
  const symOut = join(scratch, "sym-out");
  mkdirSync(outDir, { recursive: true });
  mkdirSync(outsideDir, { recursive: true });
  symlinkSync(outsideDir, symOut);
  writeFileSync(wasmPath, makeWasiOutputWriterModule());

  const runCli = (args: string[]) =>
    spawnSync(process.execPath, ["src/cli.ts", ...args], {
      cwd: process.cwd(),
      encoding: "utf8",
    });

  try {
    // 1. Positive CLI export
    const ok = runCli(["trace", "--wasm", wasmPath, "--wasi-grant", "fs-write", "--output-dir", outDir]);
    assert.equal(ok.status, 0, ok.stdout + ok.stderr);
    const rep = JSON.parse(ok.stdout) as {
      ok: boolean;
      wasi: { exitCode: number; outputGranted: boolean; outputBytesWritten: number; outputInodesCreated: number; grants: string[] };
    };
    assert.equal(rep.ok, true);
    assert.equal(rep.wasi.exitCode, 0);
    assert.equal(rep.wasi.outputGranted, true);
    assert.equal(rep.wasi.outputBytesWritten, 10);
    assert.equal(rep.wasi.outputInodesCreated, 1);
    assert.deepEqual(rep.wasi.grants, ["fs-write"]);
    assert.equal(readFileSync(join(outDir, "result.txt"), "utf8"), "hello-out\n");

    // 2. TOCTOU ancestor-symlink-swap regression: validate outputDir at host construction,
    //    then swap an ancestor directory component to a symlink pointing to an attacker directory
    //    before exportOutputToDir(). Export MUST write via the kept validated dir fd (never the swapped target).
    const toctouParent = join(scratch, "toctou-parent");
    const toctouOut = join(toctouParent, "out");
    const movedParent = join(scratch, "toctou-parent-moved");
    const victimParent = join(scratch, "victim-parent");
    const victimOut = join(victimParent, "out");
    mkdirSync(toctouOut, { recursive: true });
    mkdirSync(victimOut, { recursive: true });

    const host = new WasiPreview1Host({ grants: ["fs-write"], outputDir: toctouOut });
    try {
      const mem = new Uint8Array(4096);
      const dv = new DataView(mem.buffer);
      const nameBytes = new TextEncoder().encode("toctou.txt");
      mem.set(nameBytes, 0);
      const openFn = host.makeHostFunc("path_open")!;
      const openRes = openFn.call(
        [i32Val(WASI_OUTPUT_FD), i32Val(0), i32Val(0), i32Val(nameBytes.length), i32Val(1 | 8), i64Val(0x42, 0), i64Val(0, 0), i32Val(0), i32Val(64)],
        mem,
      );
      assert.equal(openRes.ok, true);
      const fd = dv.getUint32(64, true);
      const payload = new TextEncoder().encode("confined");
      mem.set(payload, 128);
      dv.setUint32(256, 128, true);
      dv.setUint32(260, payload.length, true);
      const writeFn = host.makeHostFunc("fd_write")!;
      assert.equal(writeFn.call([i32Val(fd), i32Val(256), i32Val(1), i32Val(320)], mem).ok, true);

      // Swap ancestor directory `toctou-parent` to a symlink pointing to `victim-parent` BEFORE export!
      renameSync(toctouParent, movedParent);
      symlinkSync(victimParent, toctouParent);

      assert.equal(host.exportOutputToDir(toctouOut), true);
      assert.equal(existsSync(join(victimOut, "toctou.txt")), false, "export must NOT follow swapped ancestor symlink into victim dir");
      assert.equal(readFileSync(join(movedParent, "out", "toctou.txt"), "utf8"), "confined");
    } finally {
      host.closeAll();
    }

    // 2. Negative: pre-existing colliding file in outDir fails closed on export (O_EXCL, never overwrites!)
    const collide = runCli(["trace", "--wasm", wasmPath, "--wasi-grant", "fs-write", "--output-dir", outDir]);
    assert.equal(collide.status, 1);
    assert.equal((JSON.parse(collide.stdout) as { code: string }).code, "output-export-failed");

    // 3. Negative: symlinked --output-dir (bare, with trailing '/', and with '/.') all fail closed!
    for (const badOut of [symOut, symOut + "/", symOut + "/.", symOut + "///.//"]) {
      const symRes = runCli(["trace", "--wasm", wasmPath, "--wasi-grant", "fs-write", "--output-dir", badOut]);
      assert.equal(symRes.status, 1, `symlinked output dir "${badOut}" must be refused`);
      assert.equal((JSON.parse(symRes.stdout) as { code: string }).code, "output-unavailable");
    }

    // 4. Negative: symlinked --fixture-dir with trailing '/' or '/.' also fails closed!
    for (const badFix of [symOut + "/", symOut + "/."]) {
      const symFix = runCli(["trace", "--wasm", wasmPath, "--wasi-grant", "fs-write", "--fixture-dir", badFix]);
      assert.equal(symFix.status, 1, `symlinked fixture dir "${badFix}" must be refused`);
      assert.equal((JSON.parse(symFix.stdout) as { code: string }).code, "fixture-unavailable");
    }
  } finally {
    rmSync(scratch, { recursive: true, force: true });
  }
});
