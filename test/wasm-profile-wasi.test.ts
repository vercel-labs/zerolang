import assert from "node:assert/strict";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import { profileWasmModule } from "../src/wasm/profile.ts";
import { runCli } from "./harness.ts";

function wasmSection(id: number, payload: readonly number[]): number[] {
  return [id, payload.length, ...payload];
}

function wasmStr(text: string): number[] {
  const bytes = Array.from(Buffer.from(text, "utf8"));
  return [bytes.length, ...bytes];
}

/** WASI module calling fd_write(1, 0, 1, 32) for "hi\n" and optionally proc_exit(exitCode). */
function makeWasiWriteModule(exitCode: number | null): Uint8Array {
  const code: number[] = [
    0x00,
    0x41, 0x01,
    0x41, 0x00,
    0x41, 0x01,
    0x41, 0x20,
    0x10, 0x00,
    0x1a,
  ];
  if (exitCode !== null) {
    code.push(0x41, exitCode & 0x7f, 0x10, 0x01);
  }
  code.push(0x0b);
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

/** WASI module importing fd_read(0) and echoing read bytes to fd_write(1). */
function makeWasiEchoModule(): Uint8Array {
  // iovec at 0x0000: { ptr=0x0040, len=16 }; nread at 0x0020; write iovec at 0x0010: { ptr=0x0040, len=*0x0020 }
  const code: number[] = [
    0x00,
    // fd_read(0, 0, 1, 0x20)
    0x41, 0x00, 0x41, 0x00, 0x41, 0x01, 0x41, 0x20, 0x10, 0x00, 0x1a,
    // store iovec[1].len = *0x20 at 0x14
    0x41, 0x14, 0x41, 0x20, 0x28, 0x02, 0x00, 0x36, 0x02, 0x00,
    // fd_write(1, 0x10, 1, 0x24)
    0x41, 0x01, 0x41, 0x10, 0x41, 0x01, 0x41, 0x24, 0x10, 0x01, 0x1a,
    0x0b,
  ];
  const bytes: number[] = [
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    ...wasmSection(1, [
      0x02,
      0x60, 0x04, 0x7f, 0x7f, 0x7f, 0x7f, 0x01, 0x7f,
      0x60, 0x00, 0x00,
    ]),
    ...wasmSection(2, [
      0x02,
      ...wasmStr("wasi_snapshot_preview1"), ...wasmStr("fd_read"), 0x00, 0x00,
      ...wasmStr("wasi_snapshot_preview1"), ...wasmStr("fd_write"), 0x00, 0x00,
    ]),
    ...wasmSection(3, [0x01, 0x01]),
    ...wasmSection(5, [0x01, 0x01, 0x01, 0x02]),
    ...wasmSection(7, [
      0x02,
      ...wasmStr("memory"), 0x02, 0x00,
      ...wasmStr("_start"), 0x00, 0x02,
    ]),
    ...wasmSection(10, [0x01, code.length, ...code]),
    ...wasmSection(11, [
      0x02,
      // read iovec at 0x00: ptr=0x40, len=16
      0x00, 0x41, 0x00, 0x0b, 0x08, 0x40, 0x00, 0x00, 0x00, 0x10, 0x00, 0x00, 0x00,
      // write iovec at 0x10: ptr=0x40, len=0
      0x00, 0x41, 0x10, 0x0b, 0x08, 0x40, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ]),
  ];
  return new Uint8Array(bytes);
}

/** WASI module importing an unlisted function (`sock_accept`) to test fail-closed refusal. */
function makeDisallowedWasiModule(): Uint8Array {
  const code = [0x00, 0x0b];
  const bytes: number[] = [
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    ...wasmSection(1, [
      0x02,
      0x60, 0x03, 0x7f, 0x7f, 0x7f, 0x01, 0x7f,
      0x60, 0x00, 0x00,
    ]),
    ...wasmSection(2, [
      0x01,
      ...wasmStr("wasi_snapshot_preview1"), ...wasmStr("sock_accept"), 0x00, 0x00,
    ]),
    ...wasmSection(3, [0x01, 0x01]),
    ...wasmSection(5, [0x01, 0x01, 0x01, 0x02]),
    ...wasmSection(7, [
      0x02,
      ...wasmStr("memory"), 0x02, 0x00,
      ...wasmStr("_start"), 0x00, 0x01,
    ]),
    ...wasmSection(10, [0x01, code.length, ...code]),
  ];
  return new Uint8Array(bytes);
}

test("zero profile --wasm runs wasi_snapshot_preview1 modules on return, proc_exit(0), non-zero exit, and stdin", () => {
  const dir = mkdtempSync(join(tmpdir(), "zero-wasm-profile-wasi-"));
  try {
    const exit0Path = join(dir, "exit0.wasm");
    writeFileSync(exit0Path, makeWasiWriteModule(0));
    const r0 = runCli(["profile", "--wasm", exit0Path, "--invoke", "_start"]);
    assert.equal(r0.status, 0, r0.stderr + r0.stdout);
    const j0 = JSON.parse(r0.stdout) as {
      ok: boolean;
      code: string;
      status: string;
      steps: number;
      functions: unknown[];
      opcodes: unknown[];
      wasi?: { stdoutHex: string; exitCode: number; exited: boolean };
    };
    assert.equal(j0.ok, true);
    assert.equal(j0.code, "profiled");
    assert.equal(j0.status, "exited");
    assert.ok(j0.steps > 0);
    assert.ok(j0.functions.length > 0);
    assert.ok(j0.opcodes.length > 0);
    assert.equal(j0.wasi?.stdoutHex, "68690a");
    assert.equal(j0.wasi?.exitCode, 0);
    assert.equal(j0.wasi?.exited, true);

    // Module returning without proc_exit.
    const retPath = join(dir, "ret.wasm");
    writeFileSync(retPath, makeWasiWriteModule(null));
    const rRet = runCli(["profile", "--wasm", retPath, "--invoke", "_start", "--stdout-cap", "2"]);
    assert.equal(rRet.status, 0, rRet.stderr + rRet.stdout);
    const jRet = JSON.parse(rRet.stdout) as {
      ok: boolean;
      status: string;
      wasi?: { stdoutHex: string; stdoutTruncated: boolean };
    };
    assert.equal(jRet.ok, true);
    assert.equal(jRet.status, "returned");
    assert.equal(jRet.wasi?.stdoutHex, "6869");
    assert.equal(jRet.wasi?.stdoutTruncated, true);

    // Non-zero proc_exit reports wasi-exit with exit status 1 and keeps profile counts.
    const exit7Path = join(dir, "exit7.wasm");
    writeFileSync(exit7Path, makeWasiWriteModule(7));
    const r7 = runCli(["profile", "--wasm", exit7Path, "--invoke", "_start"]);
    assert.equal(r7.status, 1);
    const j7 = JSON.parse(r7.stdout) as {
      ok: boolean;
      code: string;
      status: string;
      steps: number;
      wasi?: { exitCode: number };
    };
    assert.equal(j7.ok, false);
    assert.equal(j7.code, "wasi-exit");
    assert.equal(j7.status, "exited");
    assert.ok(j7.steps > 0);
    assert.equal(j7.wasi?.exitCode, 7);

    // WASI stdin via fd_read(0) does not clobber memory 0 and echoes cleanly.
    const echoPath = join(dir, "echo.wasm");
    writeFileSync(echoPath, makeWasiEchoModule());
    const rEcho = runCli(["profile", "--wasm", echoPath, "--invoke", "_start", "--stdin-hex", "6f6b"]);
    assert.equal(rEcho.status, 0, rEcho.stderr + rEcho.stdout);
    const jEcho = JSON.parse(rEcho.stdout) as { ok: boolean; wasi?: { stdoutHex: string } };
    assert.equal(jEcho.ok, true);
    assert.equal(jEcho.wasi?.stdoutHex, "6f6b");

    // Unlisted WASI import fails closed.
    const badPath = join(dir, "bad_wasi.wasm");
    writeFileSync(badPath, makeDisallowedWasiModule());
    const rBad = runCli(["profile", "--wasm", badPath, "--invoke", "_start"]);
    assert.equal(rBad.status, 1);
    assert.equal((JSON.parse(rBad.stdout) as { ok: boolean }).ok, false);

    // Usage errors on invalid or oversized WASI cap/seed flags exit 2.
    assert.equal(runCli(["profile", "--wasm", exit0Path, "--stdout-cap", "nope"]).status, 2);
    assert.equal(runCli(["profile", "--wasm", exit0Path, "--stderr-cap", "nope"]).status, 2);
    assert.equal(runCli(["profile", "--wasm", exit0Path, "--stdout-cap", "9999999"]).status, 2);
    assert.equal(runCli(["profile", "--wasm", exit0Path, "--stderr-cap", "9999999"]).status, 2);
    assert.equal(runCli(["profile", "--wasm", exit0Path, "--wasi-test-seed", "nope"]).status, 2);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

/** WASI module calling fd_write(1, 0, 1, 16) with a 2048-byte buffer at linear memory offset 32. */
function makeWasiLargeWriteModule(): Uint8Array {
  const code: number[] = [
    0x00,
    // iov[0].buf = 32
    0x41, 0x00, 0x41, 0x20, 0x36, 0x02, 0x00,
    // iov[0].len = 2048 (signed LEB128: 0x80 0x10)
    0x41, 0x04, 0x41, 0x80, 0x10, 0x36, 0x02, 0x00,
    // fd_write(1, 0, 1, 16) -> drop
    0x41, 0x01, 0x41, 0x00, 0x41, 0x01, 0x41, 0x10, 0x10, 0x00, 0x1a,
    0x0b,
  ];
  const bytes: number[] = [
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    ...wasmSection(1, [
      0x02,
      0x60, 0x04, 0x7f, 0x7f, 0x7f, 0x7f, 0x01, 0x7f,
      0x60, 0x00, 0x00,
    ]),
    ...wasmSection(2, [
      0x01,
      ...wasmStr("wasi_snapshot_preview1"), ...wasmStr("fd_write"), 0x00, 0x00,
    ]),
    ...wasmSection(3, [0x01, 0x01]),
    ...wasmSection(5, [0x01, 0x01, 0x01, 0x02]),
    ...wasmSection(7, [
      0x02,
      ...wasmStr("memory"), 0x02, 0x00,
      ...wasmStr("_start"), 0x00, 0x01,
    ]),
    ...wasmSection(10, [0x01, code.length, ...code]),
  ];
  return new Uint8Array(bytes);
}

test("profileWasmModule charges captured WASI output against maxReportBytes and sets reportTruncated", () => {
  const mod = makeWasiLargeWriteModule();
  const report = profileWasmModule(mod, "large.wasm", {
    exportName: "_start",
    maxReportBytes: 2048,
    stdoutCap: 4096,
  });
  assert.equal(report.ok, true);
  assert.equal(report.reportTruncated, true);
  assert.ok(report.wasi !== undefined);
  assert.equal(report.wasi.stdoutTruncated, true);
  assert.equal(report.wasi.stdoutHex.length % 2, 0);
  const serialized = JSON.stringify(report);
  assert.ok(
    serialized.length <= 2048,
    `serialized report (${serialized.length} bytes) exceeded maxReportBytes=2048`,
  );
});

function encodeUleb128(n: number): number[] {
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

function wasmSectionUleb(id: number, payload: readonly number[]): number[] {
  return [id, ...encodeUleb128(payload.length), ...payload];
}

/** Module with `count` repeated `wasi_snapshot_preview1.proc_exit` imports + `_start` calling proc_exit(0). */
function makeRepeatedWasiImportsModule(count: number): Uint8Array {
  const importEntry = [
    ...wasmStr("wasi_snapshot_preview1"),
    ...wasmStr("proc_exit"),
    0x00,
    0x00,
  ];
  const importPayload: number[] = [...encodeUleb128(count)];
  for (let i = 0; i < count; i++) {
    for (let j = 0; j < importEntry.length; j++) {
      importPayload.push(importEntry[j]!);
    }
  }
  const code = [0x00, 0x41, 0x00, 0x10, 0x00, 0x0b]; // call 0 (proc_exit(0))
  const bytes: number[] = [
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    ...wasmSectionUleb(1, [
      0x02,
      0x60, 0x01, 0x7f, 0x00,
      0x60, 0x00, 0x00,
    ]),
    ...wasmSectionUleb(2, importPayload),
    ...wasmSectionUleb(3, [0x01, 0x01]),
    ...wasmSectionUleb(7, [0x01, ...wasmStr("_start"), 0x00, ...encodeUleb128(count)]),
    ...wasmSectionUleb(10, [0x01, code.length, ...code]),
  ];
  return new Uint8Array(bytes);
}

test("profileWasmModule links large repeated WASI imports in linear time and enforces fuel budget", () => {
  const count = 20_000;
  const mod = makeRepeatedWasiImportsModule(count);
  const t0 = Date.now();
  const report = profileWasmModule(mod, "many_imports.wasm", { exportName: "_start" });
  const elapsedMs = Date.now() - t0;
  assert.equal(report.ok, true, report.detail ?? report.code);
  assert.equal(report.status, "exited");
  assert.equal(report.wasi?.exitCode, 0);
  assert.deepEqual(report.wasi?.importedFunctions, ["proc_exit"]);
  assert.ok(elapsedMs < 2000, `linear linking of ${count} repeated imports took ${elapsedMs}ms`);

  // Tiny fuel budget rejects linking before execution.
  const lowFuel = profileWasmModule(mod, "many_imports.wasm", { exportName: "_start", fuel: 100 });
  assert.equal(lowFuel.ok, false);

  // Unlimited fuel (-1) still instantiates and runs cleanly.
  const unlimitedFuel = profileWasmModule(mod, "many_imports.wasm", { exportName: "_start", fuel: -1 });
  assert.equal(unlimitedFuel.ok, true, unlimitedFuel.detail ?? unlimitedFuel.code);
  assert.equal(unlimitedFuel.wasi?.exitCode, 0);
});
