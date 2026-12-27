/**
 * Operator-attested Browser WebAssembly `--host-imports-file` tests:
 * - Four independent effect axes (`memory_effect`, `global_effect`, `table_effect`, `reentry`)
 * - Direct `call` and `call_indirect` span bounds verification (wasm32-browser & wasm64-browser)
 * - Table-immutability refusal (`table_effect: "write"` + `call_indirect`)
 * - Re-entry refusal (`reentry: "may_reenter"`)
 * - Bounded trusted `mem0` runtime adapter (`wrapBoundedBrowserHostCallback`)
 * - CLI `--host-imports-file` on `validate-wasm` and `verify-wasm-leaf`
 */
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

import {
  BROWSER_HOST_IMPORTS_SCHEMA,
  parseBrowserHostImportsJson,
  wrapBoundedBrowserHostCallback,
  type BrowserHostImportSpec,
} from "../src/wasm/host-imports.ts";
import { i32Val } from "../src/wasm/interp/types.ts";
import {
  WASM32_BROWSER_PROFILE,
  WASM32_LEAF_PROFILE,
  WASM32_WASI_PROFILE,
  WASM64_BROWSER_PROFILE,
} from "../src/wasm/targets.ts";
import { validateWasmModuleBytes } from "../src/wasm/validate.ts";
import { verifyWasmModuleLeaf } from "../src/wasm/verify-leaf.ts";

const I32 = 0x7f;
const I64 = 0x7e;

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

function sleb(n: number): number[] {
  const out: number[] = [];
  let v = n | 0;
  let more = true;
  while (more) {
    let b = v & 0x7f;
    v >>= 7;
    if ((v === 0 && (b & 0x40) === 0) || (v === -1 && (b & 0x40) !== 0)) {
      more = false;
    } else {
      b |= 0x80;
    }
    out.push(b);
  }
  return out;
}

function section(id: number, payload: readonly number[]): number[] {
  return [id, ...uleb(payload.length), ...payload];
}

function vec(items: readonly (readonly number[])[]): number[] {
  const out = [...uleb(items.length)];
  for (const it of items) out.push(...it);
  return out;
}

function str(s: string): number[] {
  const b = [...Buffer.from(s, "utf8")];
  return [...uleb(b.length), ...b];
}

function encodeFuncType(params: readonly number[], results: readonly number[]): number[] {
  return [0x60, ...uleb(params.length), ...params, ...uleb(results.length), ...results];
}

function buildModule(sections: readonly (readonly number[])[]): number[] {
  const out = [0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];
  for (const s of sections) out.push(...s);
  return out;
}

/**
 * Builds a wasm32-browser module importing `env.render_span(ptr: i32, len: i32) -> i32`
 * and exporting `draw()` calling `render_span(callPtr, callLen)` (directly or via `call_indirect`).
 */
function makeBrowserCallbackModule(opts: {
  callPtr: number;
  callLen: number;
  viaIndirect?: boolean;
  is64?: boolean;
}): number[] {
  const addrT = opts.is64 ? I64 : I32;
  const constOp = opts.is64 ? 0x42 : 0x41;
  const typeSec = section(1, vec([encodeFuncType([addrT, addrT], [I32]), encodeFuncType([], [I32])]));
  const importSec = section(2, vec([[...str("env"), ...str("render_span"), 0x00, 0]]));
  const funcSec = section(3, [...uleb(1), 1]);
  const memLim = opts.is64 ? [0x05, 1, 1] : [0x01, 1, 1];
  const memSec = section(5, vec([memLim]));
  const expSec = section(7, vec([[...str("draw"), 0x00, 1]]));

  const sections: number[][] = [typeSec, importSec, funcSec];
  if (opts.viaIndirect) {
    sections.push(section(4, vec([[0x70, 0x01, 1, 1]]))); // immutable table[0] = func 0
  }
  sections.push(memSec, expSec);
  if (opts.viaIndirect) {
    sections.push(section(9, vec([[0x00, 0x41, 0x00, 0x0b, 1, 0x00]])));
  }

  const body = opts.viaIndirect
    ? [0x00, constOp, ...sleb(opts.callPtr), constOp, ...sleb(opts.callLen), 0x41, 0x00, 0x11, 0x00, 0x00, 0x0b]
    : [0x00, constOp, ...sleb(opts.callPtr), constOp, ...sleb(opts.callLen), 0x10, 0x00, 0x0b];
  sections.push(section(10, vec([[...uleb(body.length), ...body]])));
  return buildModule(sections);
}

test("parseBrowserHostImportsJson enforces schema, refuses WASI namespaces, and validates all 4 effect axes", () => {
  const validJson = JSON.stringify({
    schema: BROWSER_HOST_IMPORTS_SCHEMA,
    imports: [
      {
        module: "env",
        name: "render_span",
        params: ["i32", "i32"],
        results: ["i32"],
        memory_effect: "read_declared",
        global_effect: "none",
        table_effect: "none",
        reentry: "none",
        declared_spans: [{ ptr_param: 0, len_param: 1, access: "read" }],
      },
    ],
  });
  const ok = parseBrowserHostImportsJson(validJson, false);
  assert.equal(ok.ok, true);
  if (ok.ok) {
    assert.equal(ok.imports.length, 1);
    assert.equal(ok.imports[0]!.memoryEffect, "read_declared");
  }

  // WASI namespace refused fail-closed
  const wasiBad = parseBrowserHostImportsJson(
    JSON.stringify({
      schema: BROWSER_HOST_IMPORTS_SCHEMA,
      imports: [
        {
          module: "wasi_snapshot_preview1",
          name: "fd_write",
          params: ["i32", "i32", "i32", "i32"],
          results: ["i32"],
          memory_effect: "none",
          global_effect: "none",
          table_effect: "none",
          reentry: "none",
        },
      ],
    }),
    false,
  );
  assert.equal(wasiBad.ok, false);
  if (!wasiBad.ok) assert.equal(wasiBad.code, "wasi-import-disallowed");

  // Missing independent axis (global_effect omitted) fails closed
  const missingAxis = parseBrowserHostImportsJson(
    JSON.stringify({
      schema: BROWSER_HOST_IMPORTS_SCHEMA,
      imports: [
        {
          module: "env",
          name: "ping",
          params: [],
          results: [],
          memory_effect: "none",
          table_effect: "none",
          reentry: "none",
        },
      ],
    }),
    false,
  );
  assert.equal(missingAxis.ok, false);

  // Write span with memory_effect === "read_declared" fails closed
  const mismatchAccess = parseBrowserHostImportsJson(
    JSON.stringify({
      schema: BROWSER_HOST_IMPORTS_SCHEMA,
      imports: [
        {
          module: "env",
          name: "bad",
          params: ["i32", "i32"],
          results: [],
          memory_effect: "read_declared",
          global_effect: "none",
          table_effect: "none",
          reentry: "none",
          declared_spans: [{ ptr_param: 0, len_param: 1, access: "write" }],
        },
      ],
    }),
    false,
  );
  assert.equal(mismatchAccess.ok, false);
});

test("wasm32-browser & wasm64-browser verify attested host imports across direct call & call_indirect, and refuse OOB, table writes, reentry, and non-browser profiles", () => {
  const mkSpec = (overrides: Partial<BrowserHostImportSpec> = {}): BrowserHostImportSpec => ({
    module: "env",
    name: "render_span",
    params: ["i32", "i32"],
    results: ["i32"],
    memoryEffect: "read_declared",
    globalEffect: "none",
    tableEffect: "none",
    reentry: "none",
    declaredSpans: [{ ptrParam: 0, lenParam: 1, access: "read" }],
    ...overrides,
  });

  const okMod = makeBrowserCallbackModule({ callPtr: 0, callLen: 64 });
  // Default browser profile without hostImports still refuses imports!
  assert.equal(validateWasmModuleBytes(okMod, { profile: WASM32_BROWSER_PROFILE }).code, "import-not-allowed");
  assert.equal(verifyWasmModuleLeaf(okMod, { profile: WASM32_BROWSER_PROFILE }).code, "import-not-allowed");

  // Positive: attested direct call + call_indirect on wasm32-browser emit hostImportAssumptions
  const hostImports = [mkSpec()];
  assert.equal(validateWasmModuleBytes(okMod, { profile: WASM32_BROWSER_PROFILE, hostImports }).ok, true);
  const verOk = verifyWasmModuleLeaf(okMod, { profile: WASM32_BROWSER_PROFILE, hostImports });
  assert.equal(verOk.ok, true, `${verOk.code}: ${verOk.message}`);
  assert.equal(verOk.hostImportAssumptions?.length, 1);
  assert.equal(verOk.hostImportAssumptions?.[0]?.memory_effect, "read_declared");

  const okInd = makeBrowserCallbackModule({ callPtr: 16, callLen: 32, viaIndirect: true });
  const verInd = verifyWasmModuleLeaf(okInd, { profile: WASM32_BROWSER_PROFILE, hostImports });
  assert.equal(verInd.ok, true, `${verInd.code}: ${verInd.message}`);

  // Positive: wasm64-browser with i64 declared span
  const ok64 = makeBrowserCallbackModule({ callPtr: 0, callLen: 128, is64: true });
  const hostImports64 = [mkSpec({ params: ["i64", "i64"], memoryEffect: "write_declared", declaredSpans: [{ ptrParam: 0, lenParam: 1, access: "write" }] })];
  const ver64 = verifyWasmModuleLeaf(ok64, { profile: WASM64_BROWSER_PROFILE, hostImports: hostImports64 });
  assert.equal(ver64.ok, true, `${ver64.code}: ${ver64.message}`);
  assert.equal(ver64.facts?.writesMemory, true);

  // Negative 1: OOB declared span (ptr=65500, len=64 > 65536) fails closed on BOTH direct call and call_indirect!
  const oobDirect = makeBrowserCallbackModule({ callPtr: 65500, callLen: 64 });
  assert.equal(verifyWasmModuleLeaf(oobDirect, { profile: WASM32_BROWSER_PROFILE, hostImports }).code, "memory-out-of-bounds");
  const oobInd = makeBrowserCallbackModule({ callPtr: 65500, callLen: 64, viaIndirect: true });
  assert.equal(verifyWasmModuleLeaf(oobInd, { profile: WASM32_BROWSER_PROFILE, hostImports }).code, "memory-out-of-bounds");

  // Negative 2: table_effect: "write" refused whenever module uses call_indirect!
  const tblWriteImports = [mkSpec({ tableEffect: "write" })];
  assert.equal(
    verifyWasmModuleLeaf(okInd, { profile: WASM32_BROWSER_PROFILE, hostImports: tblWriteImports }).code,
    "host-import-table-mutation-disallowed",
  );

  // Negative 3: reentry: "may_reenter" refused fail-closed!
  const reenterImports = [mkSpec({ reentry: "may_reenter" })];
  assert.equal(
    verifyWasmModuleLeaf(okMod, { profile: WASM32_BROWSER_PROFILE, hostImports: reenterImports }).code,
    "host-import-reentry-disallowed",
  );

  // Negative 4: non-browser profiles (leaf, wasi) refuse hostImports fail-closed!
  for (const prof of [WASM32_LEAF_PROFILE, WASM32_WASI_PROFILE]) {
    assert.equal(validateWasmModuleBytes(okMod, { profile: prof, hostImports }).code, "host-imports-disallowed");
    assert.equal(verifyWasmModuleLeaf(okMod, { profile: prof, hostImports }).code, "host-imports-disallowed");
  }
});

test("wrapBoundedBrowserHostCallback isolates live mem0 outside declared spans and traps OOB", () => {
  const mem0 = new Uint8Array(256);
  mem0.fill(0xaa);
  mem0[16] = 0x11;
  mem0[17] = 0x22;

  // 1. read_declared: callback mutating its received copy MUST NOT modify live mem0!
  const roSpec: BrowserHostImportSpec = {
    module: "env",
    name: "hash_span",
    params: ["i32", "i32"],
    results: ["i32"],
    memoryEffect: "read_declared",
    globalEffect: "none",
    tableEffect: "none",
    reentry: "none",
    declaredSpans: [{ ptrParam: 0, lenParam: 1, access: "read" }],
  };
  const roFn = wrapBoundedBrowserHostCallback(roSpec, (_args, spans) => {
    assert.equal(spans.length, 1);
    assert.equal(spans[0]!.bytes.length, 2);
    assert.equal(spans[0]!.bytes[0], 0x11);
    spans[0]!.bytes[0] = 0xff; // attempted rogue write on read-only span copy!
    return { ok: true, values: [i32Val(2)] };
  })!;
  const roRes = roFn.call([i32Val(16), i32Val(2)], mem0);
  assert.equal(roRes.ok, true);
  assert.equal(mem0[16], 0x11, "read_declared callback must never mutate live mem0");

  // 2. write_declared: copies back ONLY [16, 18), leaving adjacent bytes untouched; OOB traps before callback!
  const rwSpec: BrowserHostImportSpec = {
    ...roSpec,
    name: "fill_span",
    memoryEffect: "write_declared",
    declaredSpans: [{ ptrParam: 0, lenParam: 1, access: "write" }],
  };
  let invokedOnOob = false;
  const rwFn = wrapBoundedBrowserHostCallback(rwSpec, (_args, spans) => {
    invokedOnOob = true;
    spans[0]!.bytes[0] = 0x55;
    spans[0]!.bytes[1] = 0x66;
    return { ok: true, values: [i32Val(2)] };
  })!;
  assert.equal(rwFn.call([i32Val(16), i32Val(2)], mem0).ok, true);
  assert.equal(mem0[15], 0xaa);
  assert.equal(mem0[16], 0x55);
  assert.equal(mem0[17], 0x66);
  assert.equal(mem0[18], 0xaa);

  invokedOnOob = false;
  const oobRes = rwFn.call([i32Val(250), i32Val(16)], mem0);
  assert.equal(oobRes.ok, false);
  assert.equal(invokedOnOob, false, "callback must not be invoked on OOB declared span");

  // 3. Security regression: callback attempting to mutate span descriptor (ptr/len/access/bytes)
  //    or append a forged span cannot redirect copy-back outside the originally authorized span!
  const tamperFn = wrapBoundedBrowserHostCallback(rwSpec, (_args, spans) => {
    const rogue = spans[0] as unknown as Record<string, unknown>;
    try { rogue["ptr"] = 0; } catch { /* frozen */ }
    try { rogue["len"] = 64; } catch { /* frozen */ }
    try { rogue["access"] = "write"; } catch { /* frozen */ }
    try { rogue["bytes"] = new Uint8Array(64).fill(0x99); } catch { /* frozen */ }
    try { (spans as unknown as unknown[]).push({ access: "write", ptr: 0, len: 16, bytes: new Uint8Array(16).fill(0x77) }); } catch { /* frozen */ }
    spans[0]!.bytes[0] = 0x33;
    spans[0]!.bytes[1] = 0x44;
    return { ok: true, values: [i32Val(2)] };
  })!;
  assert.equal(tamperFn.call([i32Val(16), i32Val(2)], mem0).ok, true);
  assert.equal(mem0[0], 0xaa, "descriptor mutation must not redirect copy-back to offset 0");
  assert.equal(mem0[15], 0xaa, "bytes before authorized span must remain untouched");
  assert.equal(mem0[16], 0x33);
  assert.equal(mem0[17], 0x44);
  assert.equal(mem0[18], 0xaa, "bytes after authorized span must remain untouched");
});

test("CLI validate-wasm and verify-wasm-leaf enforce --host-imports-file", () => {
  const scratch = mkdtempSync(join(tmpdir(), "zero-pr6c-cli-"));
  const wasmPath = join(scratch, "cb.wasm");
  const hiPath = join(scratch, "host-imports.json");
  writeFileSync(wasmPath, Uint8Array.from(makeBrowserCallbackModule({ callPtr: 0, callLen: 64 })));
  writeFileSync(
    hiPath,
    JSON.stringify({
      schema: BROWSER_HOST_IMPORTS_SCHEMA,
      imports: [
        {
          module: "env",
          name: "render_span",
          params: ["i32", "i32"],
          results: ["i32"],
          memory_effect: "read_declared",
          global_effect: "none",
          table_effect: "none",
          reentry: "none",
          declared_spans: [{ ptr_param: 0, len_param: 1, access: "read" }],
        },
      ],
    }),
  );

  const runCli = (args: string[]) =>
    spawnSync(process.execPath, ["src/cli.ts", ...args], {
      cwd: process.cwd(),
      encoding: "utf8",
    });

  try {
    // Without --host-imports-file: refused
    assert.equal(runCli(["validate-wasm", "--wasm", wasmPath, "--target", "wasm32-browser"]).status, 1);
    assert.equal(runCli(["verify-wasm-leaf", "--wasm", wasmPath, "--target", "wasm32-browser"]).status, 1);

    // With --host-imports-file: accepted and emits hostImportAssumptions
    const valOk = runCli(["validate-wasm", "--wasm", wasmPath, "--target", "wasm32-browser", "--host-imports-file", hiPath]);
    assert.equal(valOk.status, 0, valOk.stdout + valOk.stderr);

    const verOk = runCli(["verify-wasm-leaf", "--wasm", wasmPath, "--target", "wasm32-browser", "--host-imports-file", hiPath]);
    assert.equal(verOk.status, 0, verOk.stdout + verOk.stderr);
    const parsed = JSON.parse(verOk.stdout) as { ok: boolean; hostImportAssumptions?: Array<{ name: string }> };
    assert.equal(parsed.ok, true);
    assert.equal(parsed.hostImportAssumptions?.[0]?.name, "render_span");

    // Combined --scope + --host-imports-file also preserves hostImportAssumptions in the report
    const scopedOk = runCli([
      "verify-wasm-leaf",
      "--wasm",
      wasmPath,
      "--target",
      "wasm32-browser",
      "--host-imports-file",
      hiPath,
      "--scope",
      "0..64",
    ]);
    assert.equal(scopedOk.status, 0, scopedOk.stdout + scopedOk.stderr);
    const scopedParsed = JSON.parse(scopedOk.stdout) as { ok: boolean; hostImportAssumptions?: Array<{ name: string }> };
    assert.equal(scopedParsed.ok, true);
    assert.equal(scopedParsed.hostImportAssumptions?.[0]?.name, "render_span");
  } finally {
    rmSync(scratch, { recursive: true, force: true });
  }
});
