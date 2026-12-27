import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

import { DEFAULT_ARCH } from "../src/arch/descriptor.ts";
import { createExperimentalLspProofHook, resolveWasmFuncSelection } from "../src/experimental/prove/lsp-bridge.ts";
import { parseAndValidateSpec } from "../src/experimental/prove/schema.ts";

import {
  resolveLspWasmTarget,
  wasmDiagnosticsFromMap,
  wasmHoverAtMap,
  wasmTargetForDocument,
  type Diagnostic,
} from "../src/lsp/handlers.ts";
import { encodeFrame, type JsonObject } from "../src/lsp/protocol.ts";
import { handleMessage, type LspProofHook, type ServerState } from "../src/lsp/server.ts";
import { parseHexWithMap } from "../src/verify/source-map.ts";
import type { WasmTargetId } from "../src/wasm/types.ts";

const ROOT = fileURLToPath(new URL("..", import.meta.url));

// Minimal valid wasm32-core module: () -> i32 returning i32.const 42
const VALID_WASM32_HEX = [
  "; target: wasm32-core",
  "0000: 00 61 73 6d 01 00 00 00 ; magic + version",
  "0008: 01 05 01 60 00 01 7f    ; type section: () -> i32",
  "000f: 03 02 01 00             ; function section: func 0 -> type 0",
  "0013: 07 05 01 01 66 00 00    ; export section: export 'f' = func 0",
  "001a: 0a 06 01 04 00 41 2a 0b ; code section: i32.const 42; end",
  "",
].join("\n");

// Minimal valid wasm64-core module: memory64 (1..1 page) + () -> i32 returning 7
const VALID_WASM64_HEX = [
  "; target: wasm64-core",
  "0000: 00 61 73 6d 01 00 00 00 ; magic + version",
  "0008: 01 05 01 60 00 01 7f    ; type section",
  "000f: 03 02 01 00             ; func section",
  "0013: 05 04 01 05 01 01       ; memory64 limits: flags=5 (memory64+max), min=1, max=1",
  "0019: 07 05 01 01 66 00 00    ; export 'f'",
  "0020: 0a 06 01 04 00 41 07 0b ; code: i32.const 7; end",
  "",
].join("\n");

// Invalid wasm32-core module: uses disallowed `memory.grow` (0x40 0x00)
const REFUSED_WASM32_HEX = [
  "; target: wasm32-core",
  "0000: 00 61 73 6d 01 00 00 00",
  "0008: 01 05 01 60 00 01 7f",
  "000f: 03 02 01 00",
  "0013: 05 04 01 01 01 01",
  "0019: 07 05 01 01 66 00 00",
  "0020: 0a 08 01 06 00 41 01 40 00 0b ; i32.const 1; memory.grow 0; end",
  "",
].join("\n");

test("LSP target resolution supports wasm32-*, wasm64-*, short aliases, and magic auto-detection", () => {
  assert.equal(resolveLspWasmTarget("wasm32"), "wasm32-core");
  assert.equal(resolveLspWasmTarget("wasm64"), "wasm64-core");
  assert.equal(resolveLspWasmTarget("wasm32-threads"), "wasm32-core-threads");
  assert.equal(resolveLspWasmTarget("wasm64-threads"), "wasm64-core-threads");
  assert.equal(resolveLspWasmTarget("wasm64-browser-threads"), "wasm64-browser-threads");
  assert.equal(resolveLspWasmTarget("linux-x86_64"), null);

  assert.equal(wasmTargetForDocument(VALID_WASM32_HEX), "wasm32-core");
  assert.equal(wasmTargetForDocument(VALID_WASM64_HEX), "wasm64-core");
  // Auto-detects raw WASM magic without header
  assert.equal(wasmTargetForDocument("00 61 73 6d 01 00 00 00\n"), "wasm32-core");
  // Native header overrides any fallback wasm target
  assert.equal(wasmTargetForDocument("; target: linux-x86_64\nb8 01 00 00 00 c3\n", "wasm32-core"), null);
});

test("LSP publishes clean diagnostics and instruction hovers for wasm32 and wasm64 documents and flags refusals", () => {
  // 1. Valid wasm32-core -> 0 diagnostics + rich instruction hover on `i32.const 42`
  const f32 = parseHexWithMap(VALID_WASM32_HEX, "file:///valid32.hex");
  assert.equal(f32.ok, true);
  if (!f32.ok) return;
  const d32 = wasmDiagnosticsFromMap(VALID_WASM32_HEX, f32.map, null, "wasm32-core");
  assert.deepEqual(d32, []);

  // Line 5 (`001a: 0a 06 01 04 00 41 2a 0b`): byte `41` (`i32.const 42`) sits at character index 21
  const line5 = VALID_WASM32_HEX.split("\n")[5]!;
  const col41 = line5.indexOf("41");
  const hover32 = wasmHoverAtMap(f32.map, { line: 5, character: col41 }, "wasm32-core");
  assert.ok(hover32 !== null);
  assert.match(hover32.contents.value, /i32\.const 42/);
  assert.match(hover32.contents.value, /func 0/);
  assert.match(hover32.contents.value, /wasm32-core/);

  // 2. Valid wasm64-core (memory64) -> 0 diagnostics + hover on `i32.const 7`
  const f64 = parseHexWithMap(VALID_WASM64_HEX, "file:///valid64.hex");
  assert.equal(f64.ok, true);
  if (!f64.ok) return;
  const d64 = wasmDiagnosticsFromMap(VALID_WASM64_HEX, f64.map, null, "wasm64-core");
  assert.deepEqual(d64, []);

  // 3. Negative control: disallowed `memory.grow` -> verification diagnostic with non-empty code
  const fBad = parseHexWithMap(REFUSED_WASM32_HEX, "file:///bad32.hex");
  assert.equal(fBad.ok, true);
  if (!fBad.ok) return;
  const dBad = wasmDiagnosticsFromMap(REFUSED_WASM32_HEX, fBad.map, null, "wasm32-core");
  assert.ok(dBad.length >= 1, "memory.grow must produce a refusal diagnostic");
  assert.equal(dBad[0]!.severity, 1);

  // 4. Negative control: truncated/corrupt WASM bytes -> `wasm-decode` diagnostic
  const badDecodeText = "; target: wasm32-core\n00 61 73 6d 01 00\n";
  const fTrunc = parseHexWithMap(badDecodeText, "file:///trunc.hex");
  assert.equal(fTrunc.ok, true);
  if (!fTrunc.ok) return;
  const dTrunc = wasmDiagnosticsFromMap(badDecodeText, fTrunc.map, null, "wasm32-core");
  assert.equal(dTrunc.length, 1);
  assert.equal(dTrunc[0]!.code, "wasm-decode");
});

test("LSP server routes wasm32/wasm64 documents cleanly while preserving proofHook results", () => {
  const seenWasmTargets: (WasmTargetId | null | undefined)[] = [];
  const fakeHook: LspProofHook = {
    diagnosticsForDocument(_uri, _text, _map, _arch, wasmTarget): Diagnostic[] {
      seenWasmTargets.push(wasmTarget);
      return [
        {
          range: { start: { line: 0, character: 0 }, end: { line: 0, character: 1 } },
          severity: 3,
          source: "zero-prove",
          code: "prove-proved",
          message: `PROVED (${String(wasmTarget)})`,
        },
      ];
    },
    hoverSummaryForPosition(_uri, _text, _map, _pos, _arch, wasmTarget): string | null {
      seenWasmTargets.push(wasmTarget);
      return `**Proof:** \`PROVED (${String(wasmTarget)})\``;
    },
    onDidSave(_uri, _text, _map, _arch, wasmTarget): Diagnostic[] {
      seenWasmTargets.push(wasmTarget);
      return [];
    },
    onDidClose(): void {},
    proveRange(uri, _text, line, _arch, wasmTarget): JsonObject {
      seenWasmTargets.push(wasmTarget);
      return { ok: true, uri, line, target: wasmTarget ?? "native" };
    },
  };

  const state: ServerState = {
    documents: new Map(),
    shutdownRequested: false,
    wasmTarget: "wasm64-core",
    proofHook: fakeHook,
  };
  const out: string[] = [];
  const write = (payload: string) => out.push(payload);

  handleMessage(
    state,
    {
      jsonrpc: "2.0",
      method: "textDocument/didOpen",
      params: { textDocument: { uri: "file:///mod.hex", languageId: "zerolang-hex", version: 1, text: VALID_WASM64_HEX } },
    },
    "0.18.1",
    write,
  );
  const pub = JSON.parse(out[0]!) as { method: string; params: { diagnostics: { source: string; code: string }[] } };
  assert.equal(pub.method, "textDocument/publishDiagnostics");
  assert.equal(pub.params.diagnostics.length, 1);
  assert.equal(pub.params.diagnostics[0]!.source, "zero-prove");
  assert.equal(pub.params.diagnostics[0]!.code, "prove-proved");

  // Hover merges WASM instruction disassembly with proofHook summary
  const line6 = VALID_WASM64_HEX.split("\n")[6]!;
  const col41 = line6.indexOf("41");
  handleMessage(
    state,
    {
      jsonrpc: "2.0",
      id: 2,
      method: "textDocument/hover",
      params: { textDocument: { uri: "file:///mod.hex" }, position: { line: 6, character: col41 } },
    },
    "0.18.1",
    write,
  );
  const hov = JSON.parse(out[1]!) as { result: { contents: { value: string } } };
  assert.match(hov.result.contents.value, /i32\.const 7/);
  assert.match(hov.result.contents.value, /PROVED \(wasm64-core\)/);
  assert.deepEqual(seenWasmTargets, ["wasm64-core", "wasm64-core"]);

  // CLI smoke: `zero lsp --target wasm32` initializes and shuts down cleanly over stdio
  const initFrame = encodeFrame(
    JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: { capabilities: {} } }),
  );
  const shutdownFrame = encodeFrame(JSON.stringify({ jsonrpc: "2.0", id: 2, method: "shutdown", params: null }));
  const exitFrame = encodeFrame(JSON.stringify({ jsonrpc: "2.0", method: "exit", params: null }));
  const cli = spawnSync(process.execPath, [join(ROOT, "src", "cli.ts"), "lsp", "--target", "wasm32"], {
    cwd: ROOT,
    input: Buffer.concat([initFrame, shutdownFrame, exitFrame]),
    encoding: "utf8",
    timeout: 15_000,
  });
  assert.equal(cli.status, 0, cli.stderr);
  assert.match(cli.stdout, /zero-lsp/);
});

test("PR #1057 review regressions: initializationOptions.target supports WASM + native override, and proof bridge supplies --func", () => {
  // 1. initializationOptions.target accepts WASM target without unknown-target error
  const stWasm: ServerState = { documents: new Map(), shutdownRequested: false };
  const outWasm: string[] = [];
  handleMessage(
    stWasm,
    {
      jsonrpc: "2.0",
      id: 1,
      method: "initialize",
      params: { capabilities: {}, initializationOptions: { target: "wasm32-core" } },
    },
    "0.18.1",
    (p) => outWasm.push(p),
  );
  const initResp = JSON.parse(outWasm[0]!) as { result?: { serverInfo?: { name: string } }; error?: unknown };
  assert.equal(initResp.error, undefined);
  assert.equal(initResp.result?.serverInfo?.name, "zero-lsp");
  assert.equal(stWasm.wasmTarget, "wasm32-core");

  // 2. Native initializationOptions.target clears a WebAssembly CLI default
  const stOverride: ServerState = { documents: new Map(), shutdownRequested: false, wasmTarget: "wasm64-core" };
  const outOverride: string[] = [];
  handleMessage(
    stOverride,
    {
      jsonrpc: "2.0",
      id: 2,
      method: "initialize",
      params: { capabilities: {}, initializationOptions: { target: "linux-x86_64" } },
    },
    "0.18.1",
    (p) => outOverride.push(p),
  );
  const ovResp = JSON.parse(outOverride[0]!) as { result?: unknown; error?: unknown };
  assert.equal(ovResp.error, undefined);
  assert.equal(stOverride.wasmTarget, null);
  assert.equal(stOverride.arch?.id, "linux-x86_64");

  // 3. Proof bridge supplies --func=<export> for WebAssembly bundles (never fails with "requires --func")
  const dir = mkdtempSync(join(tmpdir(), "zero-lsp-wasm-prove-"));
  try {
    const hexPath = join(dir, "const42.hex");
    const specPath = join(dir, "const42.spec.json");
    writeFileSync(hexPath, VALID_WASM32_HEX);
    writeFileSync(
      specPath,
      JSON.stringify({
        name: "f",
        params: [],
        returns: { kind: "int", sort: "i32" },
        requires: [],
        ensures: [{ op: "==", a: { op: "ret" }, b: { op: "const", sort: "i32", value: 42 } }],
      }),
    );
    const hook = createExperimentalLspProofHook({ cacheDir: join(dir, "cache"), timeoutMs: 2000 });
    const uri = pathToFileURL(hexPath).href;
    const res = hook.proveRange(uri, VALID_WASM32_HEX, 0, DEFAULT_ARCH, "wasm32-core") as {
      ok?: boolean;
      code?: string;
      message?: string;
    };
    const msg = String(res.message ?? "");
    assert.ok(!msg.includes("requires --func"), `WASM proof bridge must supply --func, got: ${JSON.stringify(res)}`);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("PR #1057 security & review regressions: decoy-first multi-export fails closed, hover scoped to exact function range, and memory64/threads decode options passed", () => {
  // Two-export wasm32 module:
  //   export "good" (func 0): i32.const 42; end   (conforms to spec)
  //   export "bad"  (func 1): i32.const 0;  end   (violates spec!)
  const TWO_EXPORT_WASM_HEX = [
    "; target: wasm32-core",
    "00 61 73 6d 01 00 00 00",
    "01 05 01 60 00 01 7f",
    "03 03 02 00 00",
    "07 0e 02 04 67 6f 6f 64 00 00 03 62 61 64 00 01",
    "0a 0b 02",
    "04 00 41 2a 0b ; func 0: good (returns 42)",
    "04 00 41 00 0b ; func 1: bad (returns 0)",
    "",
  ].join("\n");

  const dir = mkdtempSync(join(tmpdir(), "zero-lsp-wasm-sec-"));
  try {
    // 1. Multi-export module with NO func/export selector in spec MUST fail closed ("not proved: no function selected")
    const hexPath = join(dir, "two.hex");
    const specNoFunc = join(dir, "two.spec.json");
    writeFileSync(hexPath, TWO_EXPORT_WASM_HEX);
    writeFileSync(
      specNoFunc,
      JSON.stringify({
        schema: "zerolang-spec-v1",
        params: [],
        returns: [{ name: "r", sort: "u32" }],
        requires: [],
        ensures: [{ op: "eq", a: { op: "result", name: "r" }, b: { op: "lit", sort: "u32", v: 42 } }],
      }),
    );
    const selNone = resolveWasmFuncSelection(specNoFunc, hexPath, "wasm32", TWO_EXPORT_WASM_HEX);
    assert.equal(selNone.ok, false);
    assert.match(selNone.reason, /not proved: no function selected/);

    const hook = createExperimentalLspProofHook({ cacheDir: join(dir, "cache"), timeoutMs: 2000 });
    const uri = pathToFileURL(hexPath).href;
    const framed = parseHexWithMap(TWO_EXPORT_WASM_HEX, uri);
    assert.equal(framed.ok, true);
    const diags = hook.diagnosticsForDocument(uri, TWO_EXPORT_WASM_HEX, framed.map, DEFAULT_ARCH, "wasm32-core");
    assert.ok(diags.some((d) => d.message.includes("not proved: no function selected")));
    // Hover on BOTH export 0 (line 6) and export 1 (line 7) must NEVER say PROVED
    const hov0 = hook.hoverSummaryForPosition(uri, TWO_EXPORT_WASM_HEX, framed.map, { line: 6, character: 6 }, DEFAULT_ARCH, "wasm32-core");
    const hov1 = hook.hoverSummaryForPosition(uri, TWO_EXPORT_WASM_HEX, framed.map, { line: 7, character: 6 }, DEFAULT_ARCH, "wasm32-core");
    assert.ok(hov0 !== null && !hov0.includes("`PROVED") && hov0.includes("not proved: no function selected"));
    assert.ok(hov1 !== null && !hov1.includes("`PROVED") && hov1.includes("not proved: no function selected"));
    const prNone = hook.proveRange(uri, TWO_EXPORT_WASM_HEX, 7, DEFAULT_ARCH, "wasm32-core") as { ok: boolean; message: string };
    assert.equal(prNone.ok, false);
    assert.match(prNone.message, /not proved: no function selected/);

    // 2. Multi-export module where spec explicitly selects func="good" (valid zerolang-spec-v1):
    //    - parseAndValidateSpec accepts `func` without spec-invalid failure!
    //    - hovering on export 1 ("bad", line 7) MUST NOT show PROVED!
    //    - unsaved edit to func 0's buffer (41 2a -> 41 00) is verified against live buffer (never stale on-disk bytes)!
    const goodSpecText = JSON.stringify({
      schema: "zerolang-spec-v1",
      func: "good",
      params: [],
      returns: [{ name: "r", sort: "u32" }],
      requires: [],
      ensures: [{ op: "eq", a: { op: "result", name: "r" }, b: { op: "lit", sort: "u32", v: 42 } }],
    });
    const parsedGoodSpec = parseAndValidateSpec(goodSpecText, null);
    assert.equal(parsedGoodSpec.ok, true, parsedGoodSpec.ok ? "" : parsedGoodSpec.message);
    writeFileSync(specNoFunc, goodSpecText);
    const selGood = resolveWasmFuncSelection(specNoFunc, hexPath, "wasm32", TWO_EXPORT_WASM_HEX);
    assert.equal(selGood.ok, true);
    assert.equal(selGood.selector, "good");
    assert.equal(selGood.funcIndex, 0);
    // Run onDidSave and verify hover on line 7 (func 1 "bad") NEVER shows PROVED!
    hook.onDidSave(uri, TWO_EXPORT_WASM_HEX, framed.map, DEFAULT_ARCH, "wasm32-core");
    const hovBad = hook.hoverSummaryForPosition(uri, TWO_EXPORT_WASM_HEX, framed.map, { line: 7, character: 6 }, DEFAULT_ARCH, "wasm32-core");
    assert.ok(hovBad !== null && !hovBad.includes("`PROVED"), `hovering second export 'bad' must never show PROVED, got: ${String(hovBad)}`);
    assert.ok(hovBad !== null && hovBad.includes("outside proved function"));

    // Unsaved incorrect edit to func 0 (41 2a -> 41 00) while disk still holds 41 2a:
    // proveRange & diagnostics must check the edited buffer, NEVER returning PROVED from on-disk bytes!
    const editedWasmHex = TWO_EXPORT_WASM_HEX.replace("04 00 41 2a 0b", "04 00 41 00 0b");
    const framedEdited = parseHexWithMap(editedWasmHex, uri);
    assert.equal(framedEdited.ok, true);
    const editedDiags = hook.diagnosticsForDocument(uri, editedWasmHex, framedEdited.map, DEFAULT_ARCH, "wasm32-core");
    assert.ok(editedDiags.length > 0, "unsaved edit must not retain cached PROVED status from on-disk bytes");
    const prEdited = hook.proveRange(uri, editedWasmHex, 6, DEFAULT_ARCH, "wasm32-core") as {
      ok: boolean;
      code?: string;
      verdict?: string;
      message?: string;
    };
    assert.equal(prEdited.ok, false, `edited incorrect buffer must never prove PROVED: ${JSON.stringify(prEdited)}`);
    assert.notEqual(prEdited.code, "spec-invalid", `valid spec with func must not fail spec-invalid: ${JSON.stringify(prEdited)}`);

    // 3. Review regression (lsp-bridge.ts:187): memory64 and shared-memory modules decode with target options
    //    and resolve a non-zero exported function index instead of falling back to "0"
    const m64Path = join(dir, "mem64.hex");
    const m64Spec = join(dir, "mem64.spec.json");
    const MEM64_TWO_FUNC_HEX = [
      "; target: wasm64-core",
      "00 61 73 6d 01 00 00 00",
      "01 05 01 60 00 01 7f",
      "03 03 02 00 00",
      "05 03 01 04 01", // memory64: flags=0x04, min=1
      "07 0a 01 06 74 61 72 67 65 74 00 01", // single export "target" -> func index 1!
      "0a 0b 02 04 00 41 00 0b 04 00 41 07 0b",
      "",
    ].join("\n");
    writeFileSync(m64Path, MEM64_TWO_FUNC_HEX);
    writeFileSync(
      m64Spec,
      JSON.stringify({ schema: "zerolang-spec-v1", func: "target", params: [], returns: [{ name: "r", sort: "u32" }], requires: [], ensures: [] }),
    );
    const selM64 = resolveWasmFuncSelection(m64Spec, m64Path, "wasm64", MEM64_TWO_FUNC_HEX);
    assert.equal(selM64.ok, true, selM64.ok ? "" : selM64.reason);
    assert.equal(selM64.selector, "target");
    assert.equal(selM64.funcIndex, 1);

    const thrPath = join(dir, "shared.hex");
    const thrSpec = join(dir, "shared.spec.json");
    const SHARED_TWO_FUNC_HEX = [
      "; target: wasm32-threads",
      "00 61 73 6d 01 00 00 00",
      "01 05 01 60 00 01 7f",
      "03 03 02 00 00",
      "05 04 01 03 01 01", // shared memory: flags=0x03, min=1, max=1
      "07 0a 01 06 77 6f 72 6b 65 72 00 01", // export "worker" -> func index 1!
      "0a 0b 02 04 00 41 00 0b 04 00 41 09 0b",
      "",
    ].join("\n");
    writeFileSync(thrPath, SHARED_TWO_FUNC_HEX);
    writeFileSync(
      thrSpec,
      JSON.stringify({ schema: "zerolang-spec-v1", func: "worker", params: [], returns: [{ name: "r", sort: "u32" }], requires: [], ensures: [] }),
    );
    const selThr = resolveWasmFuncSelection(thrSpec, thrPath, "wasm32-threads", SHARED_TWO_FUNC_HEX);
    assert.equal(selThr.ok, true, selThr.ok ? "" : selThr.reason);
    assert.equal(selThr.selector, "worker");
    assert.equal(selThr.funcIndex, 1);

    // 4. Security regression (two functions on ONE source line):
    //    Hover must resolve the exact byte at position.character, NOT the line's first byte,
    //    so hovering the second (unproved) function on the same line NEVER shows PROVED!
    const oneLinePath = join(dir, "oneline.hex");
    const oneLineSpec = join(dir, "oneline.spec.json");
    const codeLine = "04 00 41 2a 0b 04 00 41 00 0b ; func 0 (good) and func 1 (bad) on one line";
    const ONE_LINE_TWO_FUNCS_HEX = [
      "; target: wasm32-core",
      "00 61 73 6d 01 00 00 00",
      "01 05 01 60 00 01 7f",
      "03 03 02 00 00",
      "07 0e 02 04 67 6f 6f 64 00 00 03 62 61 64 00 01",
      "0a 0b 02",
      codeLine,
      "",
    ].join("\n");
    writeFileSync(oneLinePath, ONE_LINE_TWO_FUNCS_HEX);
    writeFileSync(oneLineSpec, goodSpecText);
    const oneUri = pathToFileURL(oneLinePath).href;
    const oneFramed = parseHexWithMap(ONE_LINE_TWO_FUNCS_HEX, oneUri);
    assert.equal(oneFramed.ok, true);
    hook.onDidSave(oneUri, ONE_LINE_TWO_FUNCS_HEX, oneFramed.map, DEFAULT_ARCH, "wasm32-core");
    // Column of `41 2a` (inside func 0 "good") vs column of `41 00` (inside func 1 "bad") on the SAME line (line 6)!
    const colGood = codeLine.indexOf("41 2a");
    const colBad = codeLine.indexOf("41 00");
    assert.ok(colGood >= 0 && colBad > colGood);
    const hovOneGood = hook.hoverSummaryForPosition(
      oneUri,
      ONE_LINE_TWO_FUNCS_HEX,
      oneFramed.map,
      { line: 6, character: colGood },
      DEFAULT_ARCH,
      "wasm32-core",
    );
    const hovOneBad = hook.hoverSummaryForPosition(
      oneUri,
      ONE_LINE_TWO_FUNCS_HEX,
      oneFramed.map,
      { line: 6, character: colBad },
      DEFAULT_ARCH,
      "wasm32-core",
    );
    assert.ok(hovOneGood !== null && hovOneGood.includes("func `good` #0"), `hover on func 0 bytes must target func good #0, got: ${String(hovOneGood)}`);
    assert.ok(
      hovOneBad !== null && !hovOneBad.includes("`PROVED") && hovOneBad.includes("outside proved function"),
      `hover on func 1 bytes on the same line must NEVER show PROVED, got: ${String(hovOneBad)}`,
    );

    // 5. Security regression (Unicode whitespace + le32 word-order + ambiguous whitespace/comment hover):
    // 5a. Unicode whitespace (\u00a0 NBSP and \u3000 ideographic space) between bytes on one line
    const uniPath = join(dir, "unicode-ws.hex");
    const uniSpec = join(dir, "unicode-ws.spec.json");
    const uniCodeLine = "04\u00a000\u300041\u00a02a\u00a00b\u300004\u00a000\u00a041\u00a000\u00a00b ; comment";
    const UNI_HEX = [
      "; target: wasm32-core",
      "00 61 73 6d 01 00 00 00",
      "01 05 01 60 00 01 7f",
      "03 03 02 00 00",
      "07 0e 02 04 67 6f 6f 64 00 00 03 62 61 64 00 01",
      "0a 0b 02",
      uniCodeLine,
      "",
    ].join("\n");
    writeFileSync(uniPath, UNI_HEX);
    writeFileSync(uniSpec, goodSpecText);
    const uniUri = pathToFileURL(uniPath).href;
    const uniFramed = parseHexWithMap(UNI_HEX, uniUri);
    assert.equal(uniFramed.ok, true);
    hook.onDidSave(uniUri, UNI_HEX, uniFramed.map, DEFAULT_ARCH, "wasm32-core");
    const uniColGood = uniCodeLine.indexOf("2a");
    const uniColBad = uniCodeLine.lastIndexOf("41");
    const uniColWs = uniCodeLine.indexOf("\u00a0");
    const uniColComment = uniCodeLine.indexOf("comment");
    const hovUniGood = hook.hoverSummaryForPosition(uniUri, UNI_HEX, uniFramed.map, { line: 6, character: uniColGood }, DEFAULT_ARCH, "wasm32-core");
    const hovUniBad = hook.hoverSummaryForPosition(uniUri, UNI_HEX, uniFramed.map, { line: 6, character: uniColBad }, DEFAULT_ARCH, "wasm32-core");
    const hovUniWs = hook.hoverSummaryForPosition(uniUri, UNI_HEX, uniFramed.map, { line: 6, character: uniColWs }, DEFAULT_ARCH, "wasm32-core");
    const hovUniComment = hook.hoverSummaryForPosition(uniUri, UNI_HEX, uniFramed.map, { line: 6, character: uniColComment }, DEFAULT_ARCH, "wasm32-core");
    assert.ok(hovUniGood !== null && hovUniGood.includes("func `good` #0"), `Unicode-ws func 0 byte must match func good #0, got: ${String(hovUniGood)}`);
    assert.ok(hovUniBad !== null && !hovUniBad.includes("`PROVED") && hovUniBad.includes("outside proved function"), `Unicode-ws func 1 byte must NEVER show PROVED, got: ${String(hovUniBad)}`);
    assert.ok(hovUniWs !== null && !hovUniWs.includes("`PROVED"), `ambiguous whitespace position must NEVER show PROVED, got: ${String(hovUniWs)}`);
    assert.ok(hovUniComment !== null && !hovUniComment.includes("`PROVED"), `comment position must NEVER show PROVED, got: ${String(hovUniComment)}`);

    // 5b. # word-order: le32 where an 8-digit word `00410004` straddles or reverses byte order:
    //     Bytes of func 0 (good): 04 00 41 2a 0b
    //     Bytes of func 1 (bad):  04 00 41 00 0b
    //     Packed with le32 words on one line:
    //       word 1: 2a410004 -> emits [04, 00, 41, 2a] (all inside func 0)
    //       word 2: 4100040b -> emits [0b (func 0 end!), 04 (func 1!), 00 (func 1!), 41 (func 1!)]
    //       bytes:  00 0b    -> emits [00, 0b] (func 1!)
    //     Inside word 2 (`4100040b`):
    //       - digits 6..7 (`0b`) are func 0's last byte -> inside func 0!
    //       - digits 0..1 (`41`) are func 1's 3rd byte -> OUTSIDE func 0 (must NEVER show PROVED)!
    const le32Path = join(dir, "le32-two.hex");
    const le32Spec = join(dir, "le32-two.spec.json");
    const le32Line = "2a410004 4100040b 00 0b";
    const LE32_HEX = [
      "; target: wasm32-core",
      "# word-order: le32",
      "00 61 73 6d 01 00 00 00",
      "01 05 01 60 00 01 7f",
      "03 03 02 00 00",
      "07 0e 02 04 67 6f 6f 64 00 00 03 62 61 64 00 01",
      "0a 0b 02",
      le32Line,
      "",
    ].join("\n");
    writeFileSync(le32Path, LE32_HEX);
    writeFileSync(le32Spec, goodSpecText);
    const le32Uri = pathToFileURL(le32Path).href;
    const le32Framed = parseHexWithMap(LE32_HEX, le32Uri);
    assert.equal(le32Framed.ok, true);
    assert.equal(le32Framed.map.wordOrder, "le32");
    hook.onDidSave(le32Uri, LE32_HEX, le32Framed.map, DEFAULT_ARCH, "wasm32-core");
    const w2Start = le32Line.indexOf("4100040b");
    assert.ok(w2Start > 0);
    // High byte of word 2 (at w2Start + 0, "41") is emitted as byte 3 of word 2 -> func 1 (unproved!)
    const hovLe32Bad = hook.hoverSummaryForPosition(le32Uri, LE32_HEX, le32Framed.map, { line: 7, character: w2Start }, DEFAULT_ARCH, "wasm32-core");
    // Low byte of word 2 (at w2Start + 6, "0b") is emitted as byte 0 of word 2 -> func 0 (proved!)
    const hovLe32Good = hook.hoverSummaryForPosition(le32Uri, LE32_HEX, le32Framed.map, { line: 7, character: w2Start + 6 }, DEFAULT_ARCH, "wasm32-core");
    assert.ok(hovLe32Bad !== null && !hovLe32Bad.includes("`PROVED") && hovLe32Bad.includes("outside proved function"), `le32 high byte belonging to func 1 must NEVER show PROVED, got: ${String(hovLe32Bad)}`);
    assert.ok(hovLe32Good !== null && hovLe32Good.includes("func `good` #0"), `le32 low byte belonging to func 0 must match func good #0, got: ${String(hovLe32Good)}`);

    // 6. Ruler-gap boundary consistency negative control:
    //    If a WebAssembly `.hex` file declares a non-contiguous ruler offset (e.g. a 5-byte gap inside a custom section),
    //    expanding gaps would shift func 0 (`good`, 0x30..0x35 gapped) directly onto func 1 (`bad`, 0x30..0x35 ungapped in the editor map).
    //    Selection and proving MUST share the exact contiguous byte layout and refuse non-contiguous ruler offsets fail-closed.
    const gapPath = join(dir, "ruler-gap-two.hex");
    const gapSpec = join(dir, "ruler-gap-two.spec.json");
    const RULER_GAP_HEX = [
      "; target: wasm32-core",
      "0000: 00 61 73 6d 01 00 00 00",
      "0008: 00 07 01 61",
      "0011: 01 05 01 60 00 01 7f",
      "0018: 03 03 02 00 00",
      "001d: 07 0e 02 04 67 6f 6f 64 00 00 03 62 61 64 00 01",
      "002d: 0a 0b 02",
      "0030: 04 00 41 2a 0b",
      "0035: 04 00 41 00 0b",
      "",
    ].join("\n");
    writeFileSync(gapPath, RULER_GAP_HEX);
    writeFileSync(gapSpec, goodSpecText);
    const gapSel = resolveWasmFuncSelection(gapSpec, gapPath, "wasm32", RULER_GAP_HEX);
    assert.equal(gapSel.ok, false, "WebAssembly hex with non-contiguous ruler gap must fail closed");
    if (!gapSel.ok) {
      assert.match(gapSel.reason, /non-contiguous ruler offset/);
    }
    const gapUri = pathToFileURL(gapPath).href;
    const gapFramed = parseHexWithMap(RULER_GAP_HEX, gapUri);
    assert.equal(gapFramed.ok, true);
    hook.onDidSave(gapUri, RULER_GAP_HEX, gapFramed.map, DEFAULT_ARCH, "wasm32-core");
    // Hovering line 8 (`0035: 04 00 41 00 0b`, `bad`, ungapped offsets 0x30..0x35) MUST NOT show PROVED or func `good`!
    const hovGapBad = hook.hoverSummaryForPosition(gapUri, RULER_GAP_HEX, gapFramed.map, { line: 8, character: 12 }, DEFAULT_ARCH, "wasm32-core");
    assert.ok(hovGapBad !== null && !hovGapBad.includes("`PROVED") && !hovGapBad.includes("func `good`"), `ruler-gap module must never project PROVED onto func 1, got: ${String(hovGapBad)}`);

    // Positive control: exact contiguous rulers on a two-export module succeed and preserve identical byte offsets across selection and editor map!
    const contigPath = join(dir, "contig-ruler-two.hex");
    const contigSpec = join(dir, "contig-ruler-two.spec.json");
    const CONTIG_RULER_HEX = [
      "; target: wasm32-core",
      "0000: 00 61 73 6d 01 00 00 00",
      "0008: 01 05 01 60 00 01 7f",
      "000f: 03 03 02 00 00",
      "0014: 07 0e 02 04 67 6f 6f 64 00 00 03 62 61 64 00 01",
      "0024: 0a 0b 02",
      "0027: 04 00 41 2a 0b",
      "002c: 04 00 41 00 0b",
      "",
    ].join("\n");
    writeFileSync(contigPath, CONTIG_RULER_HEX);
    writeFileSync(contigSpec, goodSpecText);
    const contigSel = resolveWasmFuncSelection(contigSpec, contigPath, "wasm32", CONTIG_RULER_HEX);
    assert.equal(contigSel.ok, true, contigSel.ok ? "" : contigSel.reason);
    if (contigSel.ok) {
      assert.equal(contigSel.byteStart, 0x27);
      assert.equal(contigSel.byteEnd, 0x2c);
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
