/**
 * Parity tests for `--allow-runtime-wasi` and `--max-module-bytes` on `zero profile --wasm`.
 */
import assert from "node:assert/strict";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import { profileWasmModule } from "../src/wasm/index.ts";
import { runCli } from "./harness.ts";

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

function sec(id: number, payload: readonly number[]): number[] {
  return [id, ...uleb(payload.length), ...payload];
}

function str(s: string): number[] {
  const b = Buffer.from(s, "utf8");
  const arr: number[] = [];
  for (let i = 0; i < b.length; i++) arr.push(b[i] as number);
  return [...uleb(arr.length), ...arr];
}

function funcType(params: readonly number[], results: readonly number[]): number[] {
  return [0x60, ...uleb(params.length), ...params, ...uleb(results.length), ...results];
}

function wasm(...sections: (readonly number[])[]): Uint8Array {
  const out: number[] = [0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];
  for (const s of sections) {
    for (let i = 0; i < s.length; i++) out.push(s[i] as number);
  }
  return new Uint8Array(out);
}

const I32 = 0x7f;

test("profile --wasm gates runtime WASI imports behind --allow-runtime-wasi and enforces --max-module-bytes", () => {
  // Minimal WASI module importing sched_yield() -> i32 (errno).
  const schedYieldMod = wasm(
    sec(1, [
      2,
      ...funcType([], [I32]), // type 0: () -> i32
      ...funcType([], []),    // type 1: () -> ()
    ]),
    sec(2, [1, ...str("wasi_snapshot_preview1"), ...str("sched_yield"), 0x00, 0]),
    sec(3, [1, 1]),
    sec(5, [1, 0x01, 1, 1]),
    sec(7, [2, ...str("memory"), 0x02, 0, ...str("_start"), 0x00, 1]),
    sec(10, [1, 5, 0x00, 0x10, 0x00, 0x1a, 0x0b]),
  );

  // Refused by default when allowRuntimeWasi is false/omitted.
  const refused = profileWasmModule(schedYieldMod, "sched.wasm", { exportName: "_start" });
  assert.equal(refused.ok, false);
  assert.equal(refused.status, "instantiate-error");

  // Accepted when opted in via allowRuntimeWasi: true.
  const allowed = profileWasmModule(schedYieldMod, "sched.wasm", {
    exportName: "_start",
    allowRuntimeWasi: true,
  });
  assert.equal(allowed.ok, true, allowed.detail ?? "");
  assert.equal(allowed.code, "profiled");

  const dir = mkdtempSync(join(tmpdir(), "zerolang-prof-wasi-flags-"));
  try {
    const p = join(dir, "sched.wasm");
    writeFileSync(p, schedYieldMod);

    // CLI without --allow-runtime-wasi fails closed.
    const cliDef = runCli(["profile", "--wasm", p, "--invoke", "_start", "--json"]);
    assert.notEqual(cliDef.status, 0);

    // CLI with --allow-runtime-wasi succeeds.
    const cliOk = runCli(["profile", "--wasm", p, "--invoke", "_start", "--allow-runtime-wasi", "--json"]);
    assert.equal(cliOk.status, 0, cliOk.stdout + cliOk.stderr);
    const rep = JSON.parse(cliOk.stdout) as { ok: boolean; code: string };
    assert.equal(rep.ok, true);
    assert.equal(rep.code, "profiled");

    // --max-module-bytes rejects modules larger than cap and accepts exact size.
    const cliSmall = runCli([
      "profile", "--wasm", p, "--invoke", "_start",
      "--allow-runtime-wasi",
      "--max-module-bytes", String(schedYieldMod.length - 1),
      "--json",
    ]);
    assert.notEqual(cliSmall.status, 0);

    const cliExact = runCli([
      "profile", "--wasm", p, "--invoke", "_start",
      "--allow-runtime-wasi",
      "--max-module-bytes", String(schedYieldMod.length),
      "--json",
    ]);
    assert.equal(cliExact.status, 0, cliExact.stdout + cliExact.stderr);

    // Invalid --max-module-bytes fails with usage error (exit 2).
    assert.equal(runCli(["profile", "--wasm", p, "--max-module-bytes", "0"]).status, 2);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
