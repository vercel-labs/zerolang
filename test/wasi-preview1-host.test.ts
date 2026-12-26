/**
 * Sandboxed 18-function `wasi_snapshot_preview1` host runtime tests.
 *
 * Exercises the built-in `wasm32-wasi` starter template, `zero trace --wasm`,
 * all 18 allowlisted WASI preview1 functions, read-only `/fixture` confinement,
 * nested `iovec` bounds checking, CSPRNG vs deterministic `--wasi-test-seed`,
 * and fail-closed refusal of unlisted or mismatched WASI imports.
 */
import assert from "node:assert/strict";
import { closeSync, ftruncateSync, mkdirSync, mkdtempSync, openSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, before, test } from "node:test";

import {
  WasiPreview1Host,
  buildWasiPreview1Imports,
  i32Val,
  i64Val,
  instantiateModule,
  prepareCall,
  readMemory,
  refuel,
  run,
} from "../src/wasm/interp/index.ts";
import { MAX_FIXTURE_ENTRIES, MAX_WASI_IO_BYTES, MAX_WASI_RANDOM_BYTES } from "../src/wasm/interp/wasi-host.ts";
import { decodeWasmModule } from "../src/wasm/interp/decode.ts";
import { findWasmTemplate, materializeWasmTemplate } from "../src/wasm/templates.ts";
import { traceWasmModule } from "../src/wasm/trace.ts";
import { WASI_PREVIEW1_ALLOWED_NAMES } from "../src/wasm/wasi.ts";
import { runCli } from "./harness.ts";

let scratch: string = "";

before(() => {
  scratch = mkdtempSync(join(tmpdir(), "zerolang-wasi-host-"));
});

after(() => {
  if (scratch !== "") {
    rmSync(scratch, { recursive: true, force: true });
  }
});

function wasmSection(id: number, payload: readonly number[]): number[] {
  return [id, payload.length, ...payload];
}

function wasmStr(text: string): number[] {
  const bytes = Array.from(Buffer.from(text, "utf8"));
  return [bytes.length, ...bytes];
}

/**
 * Hand-authored minimal WASI module:
 * - imports `wasi_snapshot_preview1.fd_write` (func 0) and `proc_exit` (func 1)
 * - 1 memory (1..2 pages), data segment at 0x0010 = "hi\n" (3 bytes),
 *   iovec at 0x0000 = { ptr=0x0010, len=3 }
 * - `_start` calls `fd_write(1, 0, 1, 0x0020)` then `proc_exit(exitCode)`
 */
function makeWasiHelloModule(exitCode: number): Uint8Array {
  const code = [
    0x00, // 0 locals
    0x41, 0x01, // i32.const 1 (stdout)
    0x41, 0x00, // i32.const 0 (iovs ptr)
    0x41, 0x01, // i32.const 1 (iovs len)
    0x41, 0x20, // i32.const 32 (nwritten ptr)
    0x10, 0x00, // call 0 (fd_write)
    0x1a, // drop
    0x41, exitCode & 0x7f, // i32.const exitCode
    0x10, 0x01, // call 1 (proc_exit)
    0x0b, // end
  ];
  const bytes: number[] = [
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    ...wasmSection(1, [
      0x03,
      0x60, 0x04, 0x7f, 0x7f, 0x7f, 0x7f, 0x01, 0x7f,
      0x60, 0x01, 0x7f, 0x00,
      0x60, 0x00, 0x00,
    ]),
    ...wasmSection(2, [
      0x02,
      ...wasmStr("wasi_snapshot_preview1"), ...wasmStr("fd_write"), 0x00, 0x00,
      ...wasmStr("wasi_snapshot_preview1"), ...wasmStr("proc_exit"), 0x00, 0x01,
    ]),
    ...wasmSection(3, [0x01, 0x02]),
    ...wasmSection(5, [0x01, 0x01, 0x01, 0x02]),
    ...wasmSection(7, [
      0x02,
      ...wasmStr("memory"), 0x02, 0x00,
      ...wasmStr("_start"), 0x00, 0x02,
    ]),
    ...wasmSection(10, [0x01, code.length, ...code]),
    ...wasmSection(11, [
      0x02,
      0x00, 0x41, 0x00, 0x0b, 0x08, 0x10, 0x00, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00,
      0x00, 0x41, 0x10, 0x0b, 0x03, 0x68, 0x69, 0x0a,
    ]),
  ];
  return new Uint8Array(bytes);
}

/** Minimal module importing an unlisted WASI function (`path_unlink_file`) to test fail-closed refusal. */
function makeDisallowedWasiImportModule(): Uint8Array {
  const bytes: number[] = [
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    ...wasmSection(1, [0x02, 0x60, 0x03, 0x7f, 0x7f, 0x7f, 0x01, 0x7f, 0x60, 0x00, 0x00]),
    ...wasmSection(2, [0x01, ...wasmStr("wasi_snapshot_preview1"), ...wasmStr("path_unlink_file"), 0x00, 0x00]),
    ...wasmSection(3, [0x01, 0x01]),
    ...wasmSection(7, [0x01, ...wasmStr("_start"), 0x00, 0x01]),
    ...wasmSection(10, [0x01, 0x02, 0x00, 0x0b]),
  ];
  return new Uint8Array(bytes);
}

/** Minimal module importing `fd_write` with a wrong signature `(i32)->(i32)` to test fail-closed signature check. */
function makeBadSigWasiImportModule(): Uint8Array {
  const bytes: number[] = [
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    ...wasmSection(1, [0x02, 0x60, 0x01, 0x7f, 0x01, 0x7f, 0x60, 0x00, 0x00]),
    ...wasmSection(2, [0x01, ...wasmStr("wasi_snapshot_preview1"), ...wasmStr("fd_write"), 0x00, 0x00]),
    ...wasmSection(3, [0x01, 0x01]),
    ...wasmSection(7, [0x01, ...wasmStr("_start"), 0x00, 0x01]),
    ...wasmSection(10, [0x01, 0x02, 0x00, 0x0b]),
  ];
  return new Uint8Array(bytes);
}

test("built-in wasm32-wasi starter template executes cleanly under zero trace --wasm", () => {
  const tmpl = findWasmTemplate("wasm32-wasi");
  assert.ok(tmpl !== null, "wasm32-wasi template must exist");
  const built = materializeWasmTemplate(tmpl);
  assert.equal(built.ok, true);
  if (!built.ok) return;

  const wasmPath = join(scratch, "starter-wasi.wasm");
  writeFileSync(wasmPath, Uint8Array.from(built.bytes));

  const cli = runCli(["trace", "--wasm", wasmPath, "--json"]);
  assert.equal(cli.status, 0, cli.stdout + cli.stderr);
  const json = JSON.parse(cli.stdout) as {
    ok: boolean;
    status: string;
    wasi?: { exited: boolean; exitCode: number | null; importedFunctions: string[]; fixtureGranted: boolean };
  };
  assert.equal(json.ok, true);
  assert.ok(json.status === "exited" || json.status === "returned");
  assert.ok(json.wasi !== undefined);
  assert.deepEqual(json.wasi.importedFunctions, ["fd_write", "proc_exit"]);
  assert.equal(json.wasi.fixtureGranted, false);
});

test("WASI fd_write + proc_exit(0) and proc_exit(7) work cleanly via traceWasmModule and CLI", () => {
  const okWasm = makeWasiHelloModule(0);
  const okRep = traceWasmModule(okWasm);
  assert.equal(okRep.ok, true);
  assert.equal(okRep.status, "exited");
  assert.equal(okRep.code, "exited");
  assert.ok(okRep.wasi !== undefined);
  assert.equal(okRep.wasi.exited, true);
  assert.equal(okRep.wasi.exitCode, 0);
  assert.equal(Buffer.from(okRep.wasi.stdoutHex, "hex").toString("utf8"), "hi\n");

  const failWasm = makeWasiHelloModule(7);
  const failPath = join(scratch, "wasi-exit7.wasm");
  writeFileSync(failPath, failWasm);
  const cli = runCli(["trace", "--wasm", failPath, "--json"]);
  assert.equal(cli.status, 1);
  const failJson = JSON.parse(cli.stdout) as { ok: boolean; status: string; code: string; wasi?: { exitCode: number } };
  assert.equal(failJson.ok, false);
  assert.equal(failJson.status, "exited");
  assert.equal(failJson.code, "wasi-exit");
  assert.equal(failJson.wasi?.exitCode, 7);
});

test("unlisted or signature-mismatched WASI imports fail closed before execution", () => {
  const badName = traceWasmModule(makeDisallowedWasiImportModule());
  assert.equal(badName.ok, false);
  assert.equal(badName.code, "import-not-allowed");

  const badSig = traceWasmModule(makeBadSigWasiImportModule());
  assert.equal(badSig.ok, false);
  assert.equal(badSig.code, "import-signature-mismatch");

  // Non-WASI module does not receive a `wasi` summary field.
  const coreTmpl = findWasmTemplate("wasm32-core");
  assert.ok(coreTmpl !== null);
  const built = materializeWasmTemplate(coreTmpl);
  assert.equal(built.ok, true);
  if (built.ok) {
    const coreRep = traceWasmModule(Uint8Array.from(built.bytes), { args: [i32Val(0), i32Val(5)] });
    assert.equal(coreRep.ok, true);
    assert.equal(coreRep.wasi, undefined);
  }
});

test("all 18 WASI preview1 functions enforce RO /fixture confinement, nested iovec bounds, symlink refusal, and distinct RNG modes", () => {
  const fixDir = join(scratch, "fixture-ro");
  const subDir = join(fixDir, "sub");
  const outsideFile = join(scratch, "outside-secret.txt");
  mkdirSync(subDir, { recursive: true });
  writeFileSync(join(fixDir, "hello.txt"), "hello-fixture");
  writeFileSync(join(subDir, "nested.txt"), "nested");
  writeFileSync(outsideFile, "secret");
  symlinkSync(outsideFile, join(fixDir, "escape-link.txt"));

  const host = new WasiPreview1Host({
    argv: ["prog", "--flag"],
    stdin: new TextEncoder().encode("in-bytes"),
    fixtureDir: fixDir,
    stdoutCap: 8,
    testSeed: 12345,
    clockStartNs: 1_000_000_000n,
  });
  try {
    // Every allowlisted preview1 function name has a concrete host implementation.
    for (const name of WASI_PREVIEW1_ALLOWED_NAMES) {
      assert.ok(host.makeHostFunc(name) !== null, `missing WASI host implementation for ${name}`);
    }

    const mem = new Uint8Array(65536);
    const dv = new DataView(mem.buffer);
    const call = (name: string, args: ReturnType<typeof i32Val | typeof i64Val>[]) => {
      const fn = host.makeHostFunc(name)!;
      const res = fn.call(args, mem);
      assert.equal(res.ok, true, `${name} unexpectedly trapped`);
      return res.ok ? (res.values[0]!.a >>> 0) : -1;
    };

    // 1. args_sizes_get + args_get + environ_sizes_get + environ_get
    assert.equal(call("args_sizes_get", [i32Val(0), i32Val(4)]), 0);
    assert.equal(dv.getUint32(0, true), 2);
    assert.equal(dv.getUint32(4, true), 12); // "prog\0" (5) + "--flag\0" (7)
    assert.equal(call("args_get", [i32Val(16), i32Val(32)]), 0);
    assert.equal(Buffer.from(mem.subarray(32, 36)).toString("utf8"), "prog");
    assert.equal(call("environ_sizes_get", [i32Val(0), i32Val(4)]), 0);
    assert.equal(dv.getUint32(0, true), 0);
    assert.equal(call("environ_get", [i32Val(16), i32Val(32)]), 0);

    // 2. clock_time_get (valid vs invalid clock ID)
    assert.equal(call("clock_time_get", [i32Val(1), i64Val(0, 0), i32Val(64)]), 0);
    assert.ok(dv.getBigUint64(64, true) > 1_000_000_000n);
    assert.equal(call("clock_time_get", [i32Val(99), i64Val(0, 0), i32Val(64)]), 28); // EINVAL

    // 3. random_get deterministic under explicit testSeed, distinct from CSPRNG default
    assert.equal(call("random_get", [i32Val(100), i32Val(16)]), 0);
    const det1 = Buffer.from(mem.subarray(100, 116)).toString("hex");
    const host2 = new WasiPreview1Host({ testSeed: 12345 });
    const mem2 = new Uint8Array(4096);
    host2.makeHostFunc("random_get")!.call([i32Val(0), i32Val(16)], mem2);
    assert.equal(Buffer.from(mem2.subarray(0, 16)).toString("hex"), det1);
    host2.closeAll();

    const csprngHost = new WasiPreview1Host();
    const mem3 = new Uint8Array(4096);
    csprngHost.makeHostFunc("random_get")!.call([i32Val(0), i32Val(32)], mem3);
    assert.notEqual(Buffer.from(mem3.subarray(0, 32)).toString("hex"), "00".repeat(32));
    csprngHost.closeAll();

    const putStr = (off: number, s: string): number => {
      const b = Buffer.from(s, "utf8");
      mem.set(b, off);
      return b.length;
    };

    // 4. fd_prestat_get + fd_prestat_dir_name on fd 3 (/fixture) and RO path_open confinement (Linux descriptor-relative snapshot)
    if (process.platform === "linux") {
    assert.equal(call("fd_prestat_get", [i32Val(3), i32Val(128)]), 0);
    assert.equal(dv.getUint32(128, true), 0);
    assert.equal(dv.getUint32(132, true), 8); // "/fixture".length
    assert.equal(call("fd_prestat_dir_name", [i32Val(3), i32Val(140), i32Val(8)]), 0);
    assert.equal(Buffer.from(mem.subarray(140, 148)).toString("utf8"), "/fixture");
    assert.equal(call("fd_prestat_get", [i32Val(4), i32Val(128)]), 8); // EBADF

    // 5. path_open (RO), fd_read, fd_seek, fd_filestat_get, fd_fdstat_get, fd_readdir, path_filestat_get, fd_close
    const helloLen = putStr(200, "hello.txt");
    assert.equal(
      call("path_open", [i32Val(3), i32Val(0), i32Val(200), i32Val(helloLen), i32Val(0), i64Val(2, 0), i64Val(0, 0), i32Val(0), i32Val(240)]),
      0,
    );
    const openedFd = dv.getUint32(240, true);
    assert.ok(openedFd >= 4);

    // Seek to offset 6 and read "fixture"
    assert.equal(call("fd_seek", [i32Val(openedFd), i64Val(6, 0), i32Val(0), i32Val(256)]), 0);
    assert.equal(dv.getBigUint64(256, true), 6n);
    dv.setUint32(300, 320, true); // iov.ptr = 320
    dv.setUint32(304, 16, true); // iov.len = 16
    assert.equal(call("fd_read", [i32Val(openedFd), i32Val(300), i32Val(1), i32Val(312)]), 0);
    assert.equal(dv.getUint32(312, true), 7);
    assert.equal(Buffer.from(mem.subarray(320, 327)).toString("utf8"), "fixture");

    // Writing to opened RO fixture fd fails with EROFS (69)
    assert.equal(call("fd_write", [i32Val(openedFd), i32Val(300), i32Val(1), i32Val(312)]), 69);

    // fd_fdstat_get, fd_filestat_get, path_filestat_get, fd_readdir, fd_close
    assert.equal(call("fd_fdstat_get", [i32Val(openedFd), i32Val(400)]), 0);
    assert.equal(mem[400], 4); // REGULAR_FILE
    assert.equal(call("fd_filestat_get", [i32Val(openedFd), i32Val(440)]), 0);
    assert.equal(dv.getBigUint64(440 + 32, true), 13n);
    assert.equal(call("path_filestat_get", [i32Val(3), i32Val(0), i32Val(200), i32Val(helloLen), i32Val(520)]), 0);
    assert.equal(dv.getBigUint64(520 + 32, true), 13n);
    assert.equal(call("fd_readdir", [i32Val(3), i32Val(600), i32Val(256), i64Val(0, 0), i32Val(592)]), 0);
    assert.ok(dv.getUint32(592, true) > 24);
    assert.equal(call("fd_close", [i32Val(openedFd)]), 0);

    // 6. Negative path_open checks: O_CREAT, write rights (base & inheriting), .., absolute path, symlink
    assert.equal(
      call("path_open", [i32Val(3), i32Val(0), i32Val(200), i32Val(helloLen), i32Val(1), i64Val(2, 0), i64Val(0, 0), i32Val(0), i32Val(240)]),
      69, // EROFS on OFLAG_CREAT
    );
    assert.equal(
      call("path_open", [i32Val(3), i32Val(0), i32Val(200), i32Val(helloLen), i32Val(0), i64Val(1 << 6, 0), i64Val(0, 0), i32Val(0), i32Val(240)]),
      69, // EROFS on RIGHT_FD_WRITE in base
    );
    assert.equal(
      call("path_open", [i32Val(3), i32Val(0), i32Val(200), i32Val(helloLen), i32Val(0), i64Val(2, 0), i64Val(1 << 6, 0), i32Val(0), i32Val(240)]),
      69, // EROFS on RIGHT_FD_WRITE in inheriting
    );
    const travLen = putStr(200, "../outside-secret.txt");
    assert.equal(
      call("path_open", [i32Val(3), i32Val(0), i32Val(200), i32Val(travLen), i32Val(0), i64Val(2, 0), i64Val(0, 0), i32Val(0), i32Val(240)]),
      76, // ENOTCAPABLE
    );
    const absLen = putStr(200, "/etc/passwd");
    assert.equal(
      call("path_open", [i32Val(3), i32Val(0), i32Val(200), i32Val(absLen), i32Val(0), i64Val(2, 0), i64Val(0, 0), i32Val(0), i32Val(240)]),
      76, // ENOTCAPABLE
    );
    const symLen = putStr(200, "escape-link.txt");
    assert.equal(
      call("path_open", [i32Val(3), i32Val(0), i32Val(200), i32Val(symLen), i32Val(0), i64Val(2, 0), i64Val(0, 0), i32Val(0), i32Val(240)]),
      2, // EACCES on symlink
    );
    } else {
      assert.equal(host.summary().fixtureGranted, false);
    }

    // 7. Nested iovec OOB returns EFAULT (21) cleanly
    dv.setUint32(300, 65530, true);
    dv.setUint32(304, 16, true); // 65530 + 16 > 65536
    assert.equal(call("fd_write", [i32Val(1), i32Val(300), i32Val(1), i32Val(312)]), 21);
    assert.equal(call("fd_read", [i32Val(0), i32Val(300), i32Val(1), i32Val(312)]), 21);

    // 8. Stdin fd_read + stdout truncation cap
    dv.setUint32(300, 900, true);
    dv.setUint32(304, 16, true);
    assert.equal(call("fd_read", [i32Val(0), i32Val(300), i32Val(1), i32Val(312)]), 0);
    assert.equal(dv.getUint32(312, true), 8);
    assert.equal(Buffer.from(mem.subarray(900, 908)).toString("utf8"), "in-bytes");

    const bigLen = putStr(920, "0123456789abcdef");
    dv.setUint32(300, 920, true);
    dv.setUint32(304, bigLen, true);
    assert.equal(call("fd_write", [i32Val(1), i32Val(300), i32Val(1), i32Val(312)]), 0);
    const sum = host.summary();
    assert.equal(sum.stdoutTruncated, true);
    assert.equal(Buffer.from(sum.stdoutHex, "hex").toString("utf8"), "01234567");
  } finally {
    host.closeAll();
  }

  // Verify buildWasiPreview1Imports binds ONLY imported functions
  const dec = decodeWasmModule(makeWasiHelloModule(0));
  assert.equal(dec.ok, true);
  if (dec.ok) {
    const built = buildWasiPreview1Imports(dec.module);
    assert.equal(built.ok, true);
    if (built.ok) {
      assert.equal(built.imports.length, 2);
      built.host?.closeAll();
    }
  }
});

test("security regression: replacing fixtureDir with a symlink to outside mid-run still serves only the immutable snapshot", { skip: process.platform !== "linux" }, () => {
  const parentDir = join(scratch, "swap-parent");
  const fixDir = join(parentDir, "fixture");
  const outsideDir = join(scratch, "swap-outside");
  mkdirSync(fixDir, { recursive: true });
  mkdirSync(outsideDir, { recursive: true });
  writeFileSync(join(fixDir, "hello.txt"), "from-snapshot");
  writeFileSync(join(outsideDir, "hello.txt"), "OUTSIDE-SECRET");
  writeFileSync(join(outsideDir, "secret.txt"), "OUTSIDE-ONLY");

  const host = new WasiPreview1Host({ fixtureDir: fixDir });
  try {
    // Swap the entire fixture directory on disk with a symlink pointing outside the grant.
    rmSync(fixDir, { recursive: true, force: true });
    symlinkSync(outsideDir, fixDir);

    const mem = new Uint8Array(65536);
    const dv = new DataView(mem.buffer);
    const call = (name: string, args: ReturnType<typeof i32Val | typeof i64Val>[]) => {
      const fn = host.makeHostFunc(name)!;
      const res = fn.call(args, mem);
      assert.equal(res.ok, true, `${name} unexpectedly trapped`);
      return res.ok ? (res.values[0]!.a >>> 0) : -1;
    };
    const putStr = (off: number, s: string): number => {
      const b = Buffer.from(s, "utf8");
      mem.set(b, off);
      return b.length;
    };

    // Reading hello.txt after the swap must still serve "from-snapshot", never "OUTSIDE-SECRET".
    const helloLen = putStr(100, "hello.txt");
    assert.equal(
      call("path_open", [i32Val(3), i32Val(0), i32Val(100), i32Val(helloLen), i32Val(0), i64Val(2, 0), i64Val(0, 0), i32Val(0), i32Val(140)]),
      0,
    );
    const fd = dv.getUint32(140, true);
    dv.setUint32(200, 220, true);
    dv.setUint32(204, 32, true);
    assert.equal(call("fd_read", [i32Val(fd), i32Val(200), i32Val(1), i32Val(212)]), 0);
    const nread = dv.getUint32(212, true);
    assert.equal(Buffer.from(mem.subarray(220, 220 + nread)).toString("utf8"), "from-snapshot");
    assert.equal(call("fd_close", [i32Val(fd)]), 0);

    // path_filestat_get must report the snapshot's 13-byte size, not the outside file's 14-byte size.
    assert.equal(call("path_filestat_get", [i32Val(3), i32Val(0), i32Val(100), i32Val(helloLen), i32Val(300)]), 0);
    assert.equal(dv.getBigUint64(300 + 32, true), 13n);

    // secret.txt exists only in the replacement target and must remain invisible (ENOENT = 44).
    const secretLen = putStr(100, "secret.txt");
    assert.equal(
      call("path_open", [i32Val(3), i32Val(0), i32Val(100), i32Val(secretLen), i32Val(0), i64Val(2, 0), i64Val(0, 0), i32Val(0), i32Val(140)]),
      44,
    );

    // fd_readdir on fd 3 must list only "hello.txt", never "secret.txt".
    assert.equal(call("fd_readdir", [i32Val(3), i32Val(500), i32Val(256), i64Val(0, 0), i32Val(492)]), 0);
    const used = dv.getUint32(492, true);
    const listing = Buffer.from(mem.subarray(500, 500 + used)).toString("utf8");
    assert.ok(listing.includes("hello.txt"));
    assert.equal(listing.includes("secret.txt"), false);
  } finally {
    host.closeAll();
  }
});

test("security regression: symlink fixtureDir root is refused fail-closed, and rejected oversized sparse files count against MAX_FIXTURE_ENTRIES", { skip: process.platform !== "linux" }, () => {
  // 1. Symlink fixture root must be refused fail-closed (no root symlink following).
  const realTarget = join(scratch, "real-root");
  const symRoot = join(scratch, "sym-root");
  mkdirSync(realTarget, { recursive: true });
  writeFileSync(join(realTarget, "a.txt"), "data");
  symlinkSync(realTarget, symRoot);

  const symRep = traceWasmModule(makeWasiHelloModule(0), { fixtureDir: symRoot });
  assert.equal(symRep.ok, false);
  assert.equal(symRep.code, "fixture-unavailable");

  // Trailing slash(es) or "/." must not cause Linux to follow the symlinked root before O_NOFOLLOW.
  for (const variant of [symRoot + "/", symRoot + "///", symRoot + "/.", symRoot + "/./", symRoot + "/./."]) {
    const varRep = traceWasmModule(makeWasiHelloModule(0), { fixtureDir: variant });
    assert.equal(varRep.ok, false, `symlink fixture root variant '${variant}' must be refused`);
    assert.equal(varRep.code, "fixture-unavailable");
  }

  // Positive control: a real (non-symlink) fixture directory with trailing slash or "/." still succeeds.
  for (const okVariant of [realTarget + "/", realTarget + "/."]) {
    const okRep = traceWasmModule(makeWasiHelloModule(0), { fixtureDir: okVariant });
    assert.equal(okRep.ok, true, `real fixture root variant '${okVariant}' must succeed: ${okRep.code ?? ""}`);
  }

  // 2. Directory exceeding MAX_FIXTURE_ENTRIES (including rejected oversized sparse files)
  //    streams entries, stops as soon as the cap is exceeded, and fails closed.
  const sparseDir = join(scratch, "sparse-budget");
  mkdirSync(sparseDir, { recursive: true });
  const oversizedCount = MAX_FIXTURE_ENTRIES + 64;
  for (let i = 0; i < oversizedCount; i++) {
    const p = join(sparseDir, "a_" + String(i).padStart(4, "0") + ".bin");
    const fd = openSync(p, "w");
    ftruncateSync(fd, 80 * 1024 * 1024); // 80 MiB sparse (> 64 MiB fixture byte cap)
    closeSync(fd);
  }
  writeFileSync(join(sparseDir, "zzz_tail.txt"), "should-not-be-visited");

  const overRep = traceWasmModule(makeWasiHelloModule(0), { fixtureDir: sparseDir });
  assert.equal(overRep.ok, false);
  assert.equal(overRep.code, "fixture-unavailable");

  const host = new WasiPreview1Host({ fixtureDir: sparseDir });
  try {
    assert.equal(host.summary().fixtureGranted, false, "over-limit fixture directory must fail closed");
  } finally {
    host.closeAll();
  }

  // 3. Regular over-limit directory (small files > MAX_FIXTURE_ENTRIES) also stops early and fails closed.
  const manyDir = join(scratch, "many-entries");
  mkdirSync(manyDir, { recursive: true });
  for (let i = 0; i < MAX_FIXTURE_ENTRIES + 16; i++) {
    writeFileSync(join(manyDir, "f_" + String(i).padStart(4, "0") + ".txt"), "x");
  }
  const manyRep = traceWasmModule(makeWasiHelloModule(0), { fixtureDir: manyDir });
  assert.equal(manyRep.ok, false);
  assert.equal(manyRep.code, "fixture-unavailable");

  // 4. Directory with > MAX_FIXTURE_ENTRIES unsafe/backslash-named entries counts every seen entry
  //    against MAX_FIXTURE_ENTRIES and fails closed instead of enumerating without bound.
  const backslashDir = join(scratch, "backslash-entries");
  mkdirSync(backslashDir, { recursive: true });
  for (let i = 0; i < MAX_FIXTURE_ENTRIES + 16; i++) {
    writeFileSync(join(backslashDir, "bad\\" + String(i).padStart(4, "0") + ".txt"), "x");
  }
  const bsRep = traceWasmModule(makeWasiHelloModule(0), { fixtureDir: backslashDir });
  assert.equal(bsRep.ok, false);
  assert.equal(bsRep.code, "fixture-unavailable");
});

test("proc_exit called from a module start section exits cleanly (ok on 0, non-zero exitCode on non-zero)", () => {
  const makeStartExitModule = (exitCode: number): Uint8Array => {
    const code = [0x00, 0x41, exitCode & 0x7f, 0x10, 0x00, 0x0b];
    return new Uint8Array([
      0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
      ...wasmSection(1, [0x02, 0x60, 0x01, 0x7f, 0x00, 0x60, 0x00, 0x00]),
      ...wasmSection(2, [0x01, ...wasmStr("wasi_snapshot_preview1"), ...wasmStr("proc_exit"), 0x00, 0x00]),
      ...wasmSection(3, [0x01, 0x01]),
      ...wasmSection(7, [0x01, ...wasmStr("_start"), 0x00, 0x01]),
      ...wasmSection(8, [0x01]), // Start section: func 1
      ...wasmSection(10, [0x01, code.length, ...code]),
    ]);
  };

  const okRep = traceWasmModule(makeStartExitModule(0));
  assert.equal(okRep.ok, true);
  assert.equal(okRep.status, "exited");
  assert.equal(okRep.code, "exited");
  assert.equal(okRep.wasi?.exited, true);
  assert.equal(okRep.wasi?.exitCode, 0);

  const errRep = traceWasmModule(makeStartExitModule(5));
  assert.equal(errRep.ok, false);
  assert.equal(errRep.status, "exited");
  assert.equal(errRep.code, "wasi-exit");
  assert.equal(errRep.wasi?.exited, true);
  assert.equal(errRep.wasi?.exitCode, 5);
});

test("CLOCKID_MONOTONIC does not go backwards when wall clock Date.now jumps backwards", () => {
  const host = new WasiPreview1Host();
  const mem = new Uint8Array(64);
  const dv = new DataView(mem.buffer);
  const origNow = Date.now;
  try {
    const fn = host.makeHostFunc("clock_time_get")!;
    const r1 = fn.call([i32Val(1), i64Val(0, 0), i32Val(0)], mem);
    assert.equal(r1.ok, true);
    const t1 = dv.getBigUint64(0, true);

    // Simulate wall clock stepping backwards by 60 seconds
    Date.now = () => origNow() - 60_000;
    const r2 = fn.call([i32Val(1), i64Val(0, 0), i32Val(8)], mem);
    assert.equal(r2.ok, true);
    const t2 = dv.getBigUint64(8, true);

    assert.ok(t2 >= t1, `monotonic clock went backwards: ${String(t2)} < ${String(t1)}`);
  } finally {
    Date.now = origNow;
    host.closeAll();
  }
});

test("security regression: WASI bulk host calls meter fuel per byte before doing work and enforce per-call size caps", () => {
  const encodeS32Leb = (n: number): number[] => {
    const out: number[] = [];
    let v = n | 0;
    for (;;) {
      const byte = v & 0x7f;
      v >>= 7;
      if ((v === 0 && (byte & 0x40) === 0) || (v === -1 && (byte & 0x40) !== 0)) {
        out.push(byte);
        break;
      }
      out.push(byte | 0x80);
    }
    return out;
  };

  /** Builds a minimal WASI module calling `random_get(0, reqLen)` and returning errno. */
  const makeRandomGetModule = (reqLen: number, memPages: number): Uint8Array => {
    const code = [
      0x00, // 0 locals
      0x41, 0x00, // ptr = 0
      0x41, ...encodeS32Leb(reqLen), // len = reqLen
      0x10, 0x00, // call 0 (random_get)
      0x0b, // end
    ];
    return new Uint8Array([
      0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
      ...wasmSection(1, [0x02, 0x60, 0x02, 0x7f, 0x7f, 0x01, 0x7f, 0x60, 0x00, 0x01, 0x7f]),
      ...wasmSection(2, [0x01, ...wasmStr("wasi_snapshot_preview1"), ...wasmStr("random_get"), 0x00, 0x00]),
      ...wasmSection(3, [0x01, 0x01]),
      ...wasmSection(5, [0x01, 0x01, memPages, memPages]),
      ...wasmSection(7, [0x02, ...wasmStr("memory"), 0x02, 0x00, ...wasmStr("run"), 0x00, 0x01]),
      ...wasmSection(10, [0x01, code.length, ...code]),
    ]);
  };

  // 1. Tiny fuel budget + big random_get (64 KiB) with wall-clock timeout disabled traps out-of-fuel
  //    before writing any bytes to guest linear memory.
  const bigRandMod = makeRandomGetModule(MAX_WASI_RANDOM_BYTES, 2);
  const lowFuelRep = traceWasmModule(bigRandMod, {
    exportName: "run",
    fuel: 100,
    timeoutMs: -1,
    wasiTestSeed: 7,
    memDump: { offset: 0, len: 16 },
  });
  assert.equal(lowFuelRep.ok, false);
  assert.equal(lowFuelRep.status, "stopped");
  assert.equal(lowFuelRep.code, "out-of-fuel");
  assert.equal(lowFuelRep.reason, "out-of-fuel");
  assert.equal(lowFuelRep.memDumpHex, "00".repeat(16));

  // 2. With sufficient fuel for the byte cost, the exact same 64 KiB random_get succeeds.
  const okFuelRep = traceWasmModule(bigRandMod, {
    exportName: "run",
    fuel: MAX_WASI_RANDOM_BYTES + 100,
    timeoutMs: -1,
    wasiTestSeed: 7,
  });
  assert.equal(okFuelRep.ok, true, okFuelRep.detail ?? undefined);
  assert.equal(okFuelRep.values[0]?.dec, "0");
  assert.ok(okFuelRep.fuelConsumed >= MAX_WASI_RANDOM_BYTES);

  // 3. Per-call size cap rejects random_get > MAX_WASI_RANDOM_BYTES with WASI_EINVAL (28).
  const overCapRandMod = makeRandomGetModule(MAX_WASI_RANDOM_BYTES + 1, 2);
  const overCapRep = traceWasmModule(overCapRandMod, {
    exportName: "run",
    fuel: 200_000,
    timeoutMs: -1,
    wasiTestSeed: 7,
  });
  assert.equal(overCapRep.ok, true);
  assert.equal(overCapRep.values[0]?.dec, "28"); // WASI_EINVAL

  // 4. Tiny fuel budget + bulk fd_write (32 KiB) stops out-of-fuel before copying stdout.
  const makeBulkWriteModule = (writeLen: number): Uint8Array => {
    const code = [
      0x00,
      0x41, 0x01, // fd = stdout
      0x41, 0x00, // iovs = 0
      0x41, 0x01, // iovs_len = 1
      0x41, 0x10, // nwritten = 16
      0x10, 0x00, // call fd_write
      0x0b,
    ];
    const lenBytes = [
      writeLen & 0xff,
      (writeLen >>> 8) & 0xff,
      (writeLen >>> 16) & 0xff,
      (writeLen >>> 24) & 0xff,
    ];
    return new Uint8Array([
      0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
      ...wasmSection(1, [0x02, 0x60, 0x04, 0x7f, 0x7f, 0x7f, 0x7f, 0x01, 0x7f, 0x60, 0x00, 0x01, 0x7f]),
      ...wasmSection(2, [0x01, ...wasmStr("wasi_snapshot_preview1"), ...wasmStr("fd_write"), 0x00, 0x00]),
      ...wasmSection(3, [0x01, 0x01]),
      ...wasmSection(5, [0x01, 0x01, 2, 2]),
      ...wasmSection(7, [0x02, ...wasmStr("memory"), 0x02, 0x00, ...wasmStr("run"), 0x00, 0x01]),
      ...wasmSection(10, [0x01, code.length, ...code]),
      ...wasmSection(11, [0x01, 0x00, 0x41, 0x00, 0x0b, 0x08, 0x20, 0x00, 0x00, 0x00, ...lenBytes]),
    ]);
  };

  const writeLowFuel = traceWasmModule(makeBulkWriteModule(32 * 1024), {
    exportName: "run",
    fuel: 100,
    timeoutMs: -1,
  });
  assert.equal(writeLowFuel.ok, false);
  assert.equal(writeLowFuel.status, "stopped");
  assert.equal(writeLowFuel.code, "out-of-fuel");
  assert.equal(writeLowFuel.wasi?.stdoutHex, "");

  // 5. Per-call size cap rejects fd_write, fd_read, and fd_readdir > MAX_WASI_IO_BYTES with WASI_EINVAL (28).
  const overCapWrite = traceWasmModule(makeBulkWriteModule(MAX_WASI_IO_BYTES + 1), {
    exportName: "run",
    fuel: 200_000,
    timeoutMs: -1,
  });
  assert.equal(overCapWrite.ok, true);
  assert.equal(overCapWrite.values[0]?.dec, "28"); // WASI_EINVAL

  const host = new WasiPreview1Host({ stdin: new Uint8Array(MAX_WASI_IO_BYTES + 16) });
  try {
    const mem = new Uint8Array(MAX_WASI_IO_BYTES + 64);
    const dv = new DataView(mem.buffer);
    dv.setUint32(0, 32, true);
    dv.setUint32(4, MAX_WASI_IO_BYTES + 1, true);
    const readRes = host.makeHostFunc("fd_read")!.call([i32Val(0), i32Val(0), i32Val(1), i32Val(16)], mem);
    assert.equal(readRes.ok, true);
    if (readRes.ok) assert.equal(readRes.values[0]?.a, 28); // WASI_EINVAL

    const readdirRes = host.makeHostFunc("fd_readdir")!.call([i32Val(3), i32Val(32), i32Val(MAX_WASI_IO_BYTES + 1), i64Val(0, 0), i32Val(16)], mem);
    assert.equal(readdirRes.ok, true);
    if (readdirRes.ok) assert.equal(readdirRes.values[0]?.a, 28); // WASI_EINVAL
  } finally {
    host.closeAll();
  }
});

test("security regression: faulting args_get calls with many args charge fuel first and exhaust tiny fuel", () => {
  const manyArgs: string[] = [];
  for (let i = 0; i < 256; i++) {
    manyArgs.push("arg_" + String(i).padStart(3, "0") + "_payload");
  }

  // Module looping 100 times calling args_get(0x7fff0000, 0x7fff0000) (invalid pointers -> EFAULT).
  const code = [
    0x01, 0x01, 0x7f, // 1 local i32 (counter = 0)
    0x03, 0x40, // loop
    0x41, 0x80, 0x80, 0xfc, 0xff, 0x07, // i32.const 0x7fff0000 (OOB argv ptr)
    0x41, 0x80, 0x80, 0xfc, 0xff, 0x07, // i32.const 0x7fff0000 (OOB buf ptr)
    0x10, 0x00, // call 0 (args_get)
    0x1a, // drop errno
    0x20, 0x00, 0x41, 0x01, 0x6a, 0x22, 0x00, // local.tee 0 = local 0 + 1
    0x41, 0xe4, 0x00, 0x49, // i32.lt_u 100
    0x0d, 0x00, // br_if 0
    0x0b, // end loop
    0x20, 0x00, // return counter
    0x0b, // end func
  ];
  const modBytes = new Uint8Array([
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    ...wasmSection(1, [0x02, 0x60, 0x02, 0x7f, 0x7f, 0x01, 0x7f, 0x60, 0x00, 0x01, 0x7f]),
    ...wasmSection(2, [0x01, ...wasmStr("wasi_snapshot_preview1"), ...wasmStr("args_get"), 0x00, 0x00]),
    ...wasmSection(3, [0x01, 0x01]),
    ...wasmSection(5, [0x01, 0x01, 0x01, 0x01]),
    ...wasmSection(7, [0x02, ...wasmStr("memory"), 0x02, 0x00, ...wasmStr("run"), 0x00, 0x01]),
    ...wasmSection(10, [0x01, code.length, ...code]),
  ]);

  const dec = decodeWasmModule(modBytes);
  assert.equal(dec.ok, true);
  if (!dec.ok) return;
  const built = buildWasiPreview1Imports(dec.module, { argv: manyArgs });
  assert.equal(built.ok, true);
  if (!built.ok) return;
  try {
    const instRes = instantiateModule(dec.module, {
      limits: { fuel: 500, timeoutMs: -1 },
      imports: built.imports,
      hooks: null,
    });
    assert.equal(instRes.ok, true);
    if (!instRes.ok) return;
    const prep = prepareCall(instRes.instance, "run", []);
    assert.equal(prep.ok, true);
    if (!prep.ok) return;
    const res = run(instRes.instance);
    assert.equal(res.status, "stopped");
    if (res.status === "stopped") {
      assert.equal(res.reason, "out-of-fuel");
      assert.ok(res.steps < 20, `expected early out-of-fuel stop, got ${String(res.steps)} steps`);
    }
  } finally {
    built.host?.closeAll();
  }
});

test("host-call stop restores popped operands so refuel and resume complete both call and call_indirect", () => {
  const encodeS32Leb = (n: number): number[] => {
    const out: number[] = [];
    let v = n | 0;
    for (;;) {
      const byte = v & 0x7f;
      v >>= 7;
      if ((v === 0 && (byte & 0x40) === 0) || (v === -1 && (byte & 0x40) !== 0)) {
        out.push(byte);
        break;
      }
      out.push(byte | 0x80);
    }
    return out;
  };

  // Module exporting `direct()` (call 0) and `indirect()` (call_indirect type 0 table 0 slot 0 -> func 0)
  // both invoking `random_get(0, 4096)`.
  const directCode = [0x00, 0x41, 0x00, 0x41, ...encodeS32Leb(4096), 0x10, 0x00, 0x0b];
  const indirectCode = [0x00, 0x41, 0x00, 0x41, ...encodeS32Leb(4096), 0x41, 0x00, 0x11, 0x00, 0x00, 0x0b];
  const modBytes = new Uint8Array([
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    ...wasmSection(1, [0x02, 0x60, 0x02, 0x7f, 0x7f, 0x01, 0x7f, 0x60, 0x00, 0x01, 0x7f]),
    ...wasmSection(2, [0x01, ...wasmStr("wasi_snapshot_preview1"), ...wasmStr("random_get"), 0x00, 0x00]),
    ...wasmSection(3, [0x02, 0x01, 0x01]),
    ...wasmSection(4, [0x01, 0x70, 0x01, 0x01, 0x01]), // table 0: funcref min=1 max=1
    ...wasmSection(5, [0x01, 0x01, 0x01, 0x01]), // memory 0: 1 page
    ...wasmSection(7, [
      0x03,
      ...wasmStr("memory"), 0x02, 0x00,
      ...wasmStr("direct"), 0x00, 0x01,
      ...wasmStr("indirect"), 0x00, 0x02,
    ]),
    ...wasmSection(9, [0x01, 0x00, 0x41, 0x00, 0x0b, 0x01, 0x00]), // elem table 0[0] = func 0
    ...wasmSection(10, [0x02, directCode.length, ...directCode, indirectCode.length, ...indirectCode]),
  ]);

  const dec = decodeWasmModule(modBytes);
  assert.equal(dec.ok, true);
  if (!dec.ok) return;

  for (const exportName of ["direct", "indirect"]) {
    const built = buildWasiPreview1Imports(dec.module, { testSeed: 99 });
    assert.equal(built.ok, true);
    if (!built.ok) return;
    try {
      const instRes = instantiateModule(dec.module, {
        limits: { fuel: 50, timeoutMs: -1 },
        imports: built.imports,
        hooks: null,
      });
      assert.equal(instRes.ok, true);
      if (!instRes.ok) return;
      const prep = prepareCall(instRes.instance, exportName, []);
      assert.equal(prep.ok, true);
      if (!prep.ok) return;

      const r1 = run(instRes.instance);
      assert.equal(r1.status, "stopped", `${exportName}: expected stop`);
      if (r1.status === "stopped") assert.equal(r1.reason, "out-of-fuel");
      const before = readMemory(instRes.instance, 0, 0, 16);
      assert.ok(before !== null && before.every((b) => b === 0), `${exportName}: memory untouched before refuel`);

      refuel(instRes.instance, 10_000);
      const r2 = run(instRes.instance);
      assert.equal(r2.status, "returned", `${exportName}: expected return after refuel`);
      if (r2.status === "returned") {
        assert.equal(r2.values[0]?.a, 0, `${exportName}: expected WASI_ESUCCESS`);
      }
      const after = readMemory(instRes.instance, 0, 0, 16);
      assert.ok(after !== null && after.some((b) => b !== 0), `${exportName}: memory filled after refuel`);
    } finally {
      built.host?.closeAll();
    }
  }
});
