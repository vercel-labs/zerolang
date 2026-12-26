import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { pathToFileURL } from "node:url";

import { DEFAULT_ARCH } from "../src/arch/descriptor.ts";
import { createExperimentalLspProofHook } from "../src/experimental/prove/lsp-bridge.ts";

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

const ROOT = new URL("..", import.meta.url).pathname;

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
