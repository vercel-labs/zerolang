import { test } from "node:test";
import assert from "node:assert/strict";

import { handleMessage, type ServerState } from "../src/lsp/server.ts";
import type { JsonObject, JsonValue } from "../src/lsp/protocol.ts";

function createServerState(): ServerState {
  return { documents: new Map(), shutdownRequested: false };
}

function send(
  state: ReturnType<typeof createServerState>,
  msg: JsonObject,
): JsonObject[] {
  const out: JsonObject[] = [];
  handleMessage(state, msg, "0.18.1", (body) => {
    out.push(JSON.parse(body) as JsonObject);
  });
  return out;
}

test("P5.2 LSP: initialize advertises formatting, documentSymbol, and completion capabilities", () => {
  const state = createServerState();
  const res = send(state, { jsonrpc: "2.0", id: 1, method: "initialize", params: {} });
  assert.equal(res.length, 1);
  const result = res[0]!["result"] as JsonObject;
  const caps = result["capabilities"] as JsonObject;
  assert.equal(caps["documentFormattingProvider"], true);
  assert.equal(caps["documentSymbolProvider"], true);
  assert.ok(caps["completionProvider"] !== undefined && caps["completionProvider"] !== null);
});

test("P5.2 LSP: textDocument/formatting formats x86-64 hex byte-identically and fails closed on undecodable bytes", () => {
  const state = createServerState();
  const uri = "file:///tmp/p52-fmt.hex";
  // Valid x86-64 `xor eax, eax; ret` with sloppy spacing / missing canonical offset comments
  const sloppy = "31 c0  c3 ; return 0\n";
  send(state, {
    jsonrpc: "2.0",
    method: "textDocument/didOpen",
    params: { textDocument: { uri, version: 1, text: sloppy } },
  });

  const fmtRes = send(state, {
    jsonrpc: "2.0",
    id: 2,
    method: "textDocument/formatting",
    params: { textDocument: { uri }, options: { tabSize: 2, insertSpaces: true } },
  });
  assert.equal(fmtRes.length, 1);
  const edits = fmtRes[0]!["result"] as JsonValue[];
  assert.equal(edits.length, 1, "expected 1 full-document formatting edit");
  const formatted = (edits[0] as JsonObject)["newText"] as string;
  assert.ok(formatted.includes("31 c0"), "formatted text must preserve exact bytes");
  assert.ok(formatted.includes("c3"), "formatted text must preserve ret byte");

  // Re-formatting the canonical output is idempotent (0 edits).
  send(state, {
    jsonrpc: "2.0",
    method: "textDocument/didChange",
    params: { textDocument: { uri, version: 2 }, contentChanges: [{ text: formatted }] },
  });
  const fmtAgain = send(state, {
    jsonrpc: "2.0",
    id: 3,
    method: "textDocument/formatting",
    params: { textDocument: { uri }, options: { tabSize: 2, insertSpaces: true } },
  });
  assert.deepEqual(fmtAgain[0]!["result"], []);

  // Undecodable bytes fail closed with 0 edits (never corrupting source).
  const badUri = "file:///tmp/p52-bad.hex";
  send(state, {
    jsonrpc: "2.0",
    method: "textDocument/didOpen",
    params: { textDocument: { uri: badUri, version: 1, text: "ff ff ff ff\n" } },
  });
  const badRes = send(state, {
    jsonrpc: "2.0",
    id: 4,
    method: "textDocument/formatting",
    params: { textDocument: { uri: badUri }, options: { tabSize: 2, insertSpaces: true } },
  });
  assert.deepEqual(badRes[0]!["result"], []);
});

test("P5.2 LSP: textDocument/codeAction offers #864 --fix-sizes quick-fix on stale WebAssembly hex sizes", () => {
  const state = createServerState();
  const uri = "file:///tmp/p52-wasm.hex";
  // Minimal wasm32 module `() -> i32 { 42 }` with intentionally stale code section size (0x01 instead of 0x06)
  // and stale body size (0x01 instead of 0x04) so fixWasmSourceSizes repairs both!
  const staleWasm = [
    "; target: wasm32",
    "00 61 73 6d 01 00 00 00 ; header",
    "01 05 01 60 00 01 7f ; type section",
    "03 02 01 00 ; function section",
    "07 05 01 01 66 00 00 ; export f",
    "0a 01 ; code section (stale size 01 -> 06)",
    "01 ; 1 body",
    "01 ; body size (stale 01 -> 04)",
    "00 ; 0 locals",
    "41 2a ; i32.const 42",
    "0b ; end",
    "",
  ].join("\n");

  send(state, {
    jsonrpc: "2.0",
    method: "textDocument/didOpen",
    params: { textDocument: { uri, version: 1, text: staleWasm } },
  });

  const actionsRes = send(state, {
    jsonrpc: "2.0",
    id: 10,
    method: "textDocument/codeAction",
    params: {
      textDocument: { uri },
      range: { start: { line: 0, character: 0 }, end: { line: 0, character: 0 } },
      context: { diagnostics: [] },
    },
  });
  const actions = actionsRes[0]!["result"] as JsonObject[];
  const fixAction = actions.find((a) => String(a["title"]).includes("--fix-sizes"));
  assert.ok(fixAction !== undefined, "expected --fix-sizes quickfix codeAction on stale wasm hex");
  assert.equal(fixAction["kind"], "quickfix");
  const edit = fixAction["edit"] as JsonObject;
  const changes = edit["changes"] as JsonObject;
  const docEdits = changes[uri] as JsonObject[];
  assert.equal(docEdits.length, 1);
  const fixedText = docEdits[0]!["newText"] as string;
  assert.ok(fixedText.includes("0a 06") || fixedText.includes("06"), "recomputed section size must appear in fixed output");

  // Applying the fix makes subsequent codeAction requests emit no --fix-sizes quickfix.
  send(state, {
    jsonrpc: "2.0",
    method: "textDocument/didChange",
    params: { textDocument: { uri, version: 2 }, contentChanges: [{ text: fixedText }] },
  });
  const afterRes = send(state, {
    jsonrpc: "2.0",
    id: 11,
    method: "textDocument/codeAction",
    params: {
      textDocument: { uri },
      range: { start: { line: 0, character: 0 }, end: { line: 0, character: 0 } },
      context: { diagnostics: [] },
    },
  });
  const afterActions = afterRes[0]!["result"] as JsonObject[];
  assert.equal(afterActions.some((a) => String(a["title"]).includes("--fix-sizes")), false);
});

test("P5.2 LSP: documentSymbol and read-only completion expose labels, spans, WASM sections, directives, and target registers", () => {
  const state = createServerState();
  const uri = "file:///tmp/p52-sym.hex";
  const src = [
    "; target: linux-x86_64",
    "; entry:",
    "31 c0 ; xor eax, eax",
    "; loop_top:",
    "c3 ; ret",
    "; data:",
    "01 02 03 04 ; table",
    "; r",
    "90 ",
    "",
  ].join("\n");

  send(state, {
    jsonrpc: "2.0",
    method: "textDocument/didOpen",
    params: { textDocument: { uri, version: 1, text: src } },
  });

  // 1. documentSymbol lists labels + data span
  const symRes = send(state, {
    jsonrpc: "2.0",
    id: 20,
    method: "textDocument/documentSymbol",
    params: { textDocument: { uri } },
  });
  const syms = symRes[0]!["result"] as JsonObject[];
  const symNames = syms.map((s) => s["name"]);
  assert.ok(symNames.includes("entry"));
  assert.ok(symNames.includes("loop_top"));
  assert.ok(symNames.includes("data"));

  // 2. completion inside `; r` suggests x86-64 GPRs (`rax`, `rdi`, etc.)
  const compReg = send(state, {
    jsonrpc: "2.0",
    id: 21,
    method: "textDocument/completion",
    params: { textDocument: { uri }, position: { line: 7, character: 3 } },
  });
  const regItems = compReg[0]!["result"] as JsonObject[];
  const regLabels = regItems.map((i) => i["label"]);
  assert.ok(regLabels.includes("rax"), "expected x86-64 GPR 'rax' completion inside comment");
  assert.ok(regLabels.includes("rdi"), "expected x86-64 GPR 'rdi' completion inside comment");

  // 3. completion inside blank line suggests directives (never raw hex bytes!)
  const compBlank = send(state, {
    jsonrpc: "2.0",
    id: 22,
    method: "textDocument/completion",
    params: { textDocument: { uri }, position: { line: 9, character: 0 } },
  });
  const blankLabels = (compBlank[0]!["result"] as JsonObject[]).map((i) => i["label"]);
  assert.ok(blankLabels.includes("; target: linux-x86_64"));
  assert.ok(blankLabels.includes("; data:"));

  // 4. completion mid-hex-bytes returns [] (zero code synthesis!)
  const compHex = send(state, {
    jsonrpc: "2.0",
    id: 23,
    method: "textDocument/completion",
    params: { textDocument: { uri }, position: { line: 8, character: 3 } },
  });
  assert.deepEqual(compHex[0]!["result"], []);

  // 5. WASM documentSymbol exposes decoded section symbols AND user labels, and label completion works on `; target: wasm32`
  const wasmUri = "file:///tmp/p52-wasm-sym.hex";
  const wasmSrc = [
    "; target: wasm32",
    "; wasm_entry:",
    "00 61 73 6d 01 00 00 00",
    "01 05 01 60 00 01 7f",
    "03 02 01 00",
    "07 05 01 01 66 00 00",
    "0a 06 01 04 00 41 2a 0b",
    "; call wa",
    "",
  ].join("\n");
  send(state, {
    jsonrpc: "2.0",
    method: "textDocument/didOpen",
    params: { textDocument: { uri: wasmUri, version: 1, text: wasmSrc } },
  });
  const wasmSymsRes = send(state, {
    jsonrpc: "2.0",
    id: 24,
    method: "textDocument/documentSymbol",
    params: { textDocument: { uri: wasmUri } },
  });
  const wasmSymNames = (wasmSymsRes[0]!["result"] as JsonObject[]).map((s) => s["name"]);
  assert.ok(wasmSymNames.includes("wasm_entry"), `expected label symbol 'wasm_entry' in ${JSON.stringify(wasmSymNames)}`);
  assert.ok(wasmSymNames.includes("section.type"), `expected 'section.type' section symbol in ${JSON.stringify(wasmSymNames)}`);
  assert.ok(wasmSymNames.includes("section.code"), `expected 'section.code' section symbol in ${JSON.stringify(wasmSymNames)}`);
  const wasmCompRes = send(state, {
    jsonrpc: "2.0",
    id: 240,
    method: "textDocument/completion",
    params: { textDocument: { uri: wasmUri }, position: { line: 7, character: 9 } },
  });
  const wasmCompLabels = (wasmCompRes[0]!["result"] as JsonObject[]).map((i) => i["label"]);
  assert.ok(wasmCompLabels.includes("wasm_entry"), `expected label completion 'wasm_entry' on wasm32 doc, got ${JSON.stringify(wasmCompLabels)}`);
  // 6. Negative (PRRT_kwDOSejWrM7JAZfW): leading whitespace on a byte-bearing line must NOT suggest `; directive`
  //    (inserting `;` before existing hex bytes would comment them out of the parsed program).
  const indentUri = "file:///tmp/p52-indent.hex";
  send(state, {
    jsonrpc: "2.0",
    method: "textDocument/didOpen",
    params: { textDocument: { uri: indentUri, version: 1, text: "   31 c0 c3 ; ret\n" } },
  });
  for (const col of [0, 1, 2, 3]) {
    const compLead = send(state, {
      jsonrpc: "2.0",
      id: 25 + col,
      method: "textDocument/completion",
      params: { textDocument: { uri: indentUri }, position: { line: 0, character: col } },
    });
    assert.deepEqual(compLead[0]!["result"], [], `leading whitespace col ${String(col)} before bytes must return []`);
  }

  // 7. Regression (PRRT_kwDOSejWrM7JAZfY): Memory64 (`; target: wasm64`) and threads (`; target: wasm32-core-threads`)
  //    documents receive `--fix-sizes` quick-fix with the corresponding decoder/validator features enabled.
  const wasm64Uri = "file:///tmp/p52-wasm64.hex";
  const staleWasm64 = [
    "; target: wasm64",
    "00 61 73 6d 01 00 00 00 ; header",
    "05 01 ; memory section (stale size 01 -> 03)",
    "01 ; 1 memory",
    "04 01 ; memory64 flags=0x04, min=1",
    "",
  ].join("\n");
  send(state, {
    jsonrpc: "2.0",
    method: "textDocument/didOpen",
    params: { textDocument: { uri: wasm64Uri, version: 1, text: staleWasm64 } },
  });
  const w64Actions = (
    send(state, {
      jsonrpc: "2.0",
      id: 30,
      method: "textDocument/codeAction",
      params: {
        textDocument: { uri: wasm64Uri },
        range: { start: { line: 0, character: 0 }, end: { line: 0, character: 0 } },
        context: { diagnostics: [] },
      },
    })[0]!["result"] as JsonObject[]
  );
  assert.ok(
    w64Actions.some((a) => String(a["title"]).includes("--fix-sizes")),
    "expected --fix-sizes quickfix on stale wasm64 document",
  );

  const threadsUri = "file:///tmp/p52-wasm-threads.hex";
  const staleThreads = [
    "; target: wasm32-core-threads",
    "00 61 73 6d 01 00 00 00 ; header",
    "01 04 01 60 00 00 ; type () -> ()",
    "03 02 01 00 ; func section",
    "05 03 01 00 01 ; 1-page memory",
    "0a 01 ; code section (stale size 01 -> 07)",
    "01 ; 1 body",
    "01 ; body size (stale 01 -> 05)",
    "00 ; 0 locals",
    "fe 03 00 ; atomic.fence",
    "0b ; end",
    "",
  ].join("\n");
  send(state, {
    jsonrpc: "2.0",
    method: "textDocument/didOpen",
    params: { textDocument: { uri: threadsUri, version: 1, text: staleThreads } },
  });
  const thrActions = (
    send(state, {
      jsonrpc: "2.0",
      id: 31,
      method: "textDocument/codeAction",
      params: {
        textDocument: { uri: threadsUri },
        range: { start: { line: 0, character: 0 }, end: { line: 0, character: 0 } },
        context: { diagnostics: [] },
      },
    })[0]!["result"] as JsonObject[]
  );
  assert.ok(
    thrActions.some((a) => String(a["title"]).includes("--fix-sizes")),
    "expected --fix-sizes quickfix on stale wasm32-core-threads document",
  );

  // 8. Linear-time completion on a long comment line (no quadratic regex backtracking).
  const bigCommentUri = "file:///tmp/p52-big-comment.hex";
  const bigLine = "; " + "a".repeat(100_000) + " \n";
  send(state, {
    jsonrpc: "2.0",
    method: "textDocument/didOpen",
    params: { textDocument: { uri: bigCommentUri, version: 1, text: bigLine } },
  });
  const t0 = Date.now();
  const bigComp = send(state, {
    jsonrpc: "2.0",
    id: 32,
    method: "textDocument/completion",
    params: { textDocument: { uri: bigCommentUri }, position: { line: 0, character: bigLine.length - 1 } },
  });
  assert.ok(Date.now() - t0 < 500, "completion on 100 KB comment must finish in linear time");
  assert.ok(Array.isArray(bigComp[0]!["result"]));
});
