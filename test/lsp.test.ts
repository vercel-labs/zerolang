/**
 * `zero lsp`: the handlers on their own, then the server over a real stdio stream.
 *
 * The stream tests start the command the same way every other suite does, so they run
 * against Node and against `dist/zero` from `pnpm run test:strict` and check the two
 * answers agree.
 */
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { test } from "node:test";

import {
  analyze,
  applyChange,
  definitionAt,
  diagnosticsFor,
  hoverAt,
  offsetAt,
  referencesAt,
  type Position,
} from "../src/lsp/handlers.ts";
import { encodeFrame, readFrame } from "../src/lsp/protocol.ts";
import { cli, packageJson, ROOT } from "./harness.ts";

/** A leaf that verifies: a countdown loop that counts newlines. */
const COUNTED = [
  "0000: 31 c0                ; start: zero eax",
  "0002: 48 85 f6             ; the length arrives in rsi",
  "0005: 74 13                ; je done",
  "0007: 31 d2                ; zero the counter",
  "0009: 80 3c 17 0a          ; check: is this byte a newline",
  "000d: 75 03                ; jne skip",
  "000f: 48 ff c0             ; inc rax",
  "0012: 48 ff c2             ; skip: inc rdx",
  "0015: 48 39 f2             ; cmp rdx, rsi",
  "0018: 72 ef                ; jb check",
  "001a: c3                   ; done: ret",
  "",
].join("\n");

const URI = "file:///counted.hex";

test("a document that verifies reports no diagnostics", () => {
  const diagnostics = diagnosticsFor(COUNTED, URI);
  assert.deepEqual(diagnostics, []);
});

test("a parse error becomes one diagnostic on the line it was found", () => {
  const diagnostics = diagnosticsFor("0000: 31 c0\n0002: zz\n", URI);

  assert.equal(diagnostics.length, 1);
  const first = diagnostics[0];
  assert.equal(first?.code, "bad-hex");
  assert.equal(first?.severity, 1);
  assert.equal(first?.source, "zero");
  assert.equal(first?.range.start.line, 1);
});

test("a ruler that disagrees with the bytes becomes a diagnostic", () => {
  const diagnostics = diagnosticsFor("0000: 31 c0\n0005: c3\n", URI);

  assert.equal(diagnostics.length, 1);
  assert.equal(diagnostics[0]?.code, "ruler-mismatch");
  assert.equal(diagnostics[0]?.range.start.line, 1);
});

test("the verifier's refusal becomes a diagnostic at the refused byte", () => {
  const diagnostics = diagnosticsFor("0000: 31 c0\n0002: 0f 05\n0004: c3\n", URI);

  assert.equal(diagnostics.length, 1);
  const first = diagnostics[0];
  assert.equal(first?.code, "opcode-not-allowed");
  assert.deepEqual(first?.range.start, { line: 1, character: 6 });
});

test("a line under a data marker is not verified as code", () => {
  const text = [
    "0000: 31 c0    ; mov eax, 0",
    "0002: c3       ; ret",
    "0003: ; data:",
    "0003: 0f 05",
    "",
  ].join("\n");

  assert.deepEqual(diagnosticsFor(text, URI), []);
});

test("hover names the decoded instruction, its offset, its length, and its line", () => {
  const hover = hoverAt(COUNTED, URI, { line: 2, character: 9 });

  assert.notEqual(hover, null);
  assert.equal(hover?.contents.kind, "markdown");
  assert.match(hover?.contents.value ?? "", /`je 0x1a`/);
  assert.match(hover?.contents.value ?? "", /bytes 74 13 at offset 5 \(2 bytes\), line 3/);
  assert.deepEqual(hover?.range, {
    start: { line: 2, character: 6 },
    end: { line: 2, character: 11 },
  });
});

test("a cursor on the second digit of a byte hovers that byte's instruction", () => {
  const line = "0000: c3 31 c0           ; ret, then xor eax, eax\n";

  const first = hoverAt(line, URI, { line: 0, character: 6 });
  const second = hoverAt(line, URI, { line: 0, character: 7 });

  assert.match(first?.contents.value ?? "", /`ret`/);
  assert.match(second?.contents.value ?? "", /`ret`/);
  assert.match(second?.contents.value ?? "", /offset 0 \(1 byte\)/);
  assert.deepEqual(second?.range, {
    start: { line: 0, character: 6 },
    end: { line: 0, character: 8 },
  });
  assert.match(hoverAt(line, URI, { line: 0, character: 9 })?.contents.value ?? "", /`xor eax,eax`/);
});

test("a branch in a code span after data names a document offset", () => {
  const text = [
    "0000: 31 c0             ; mov eax, 0",
    "0002: c3                ; ret",
    "0003: ; data:",
    "0003: ff ff             ; a table the decoder cannot read",
    "0005: ; code:",
    "0005: 74 06             ; je +6",
    "0007: e8 00 00 00 00    ; call +0",
    "000c: c3                ; ret",
    "",
  ].join("\n");

  /* The span starts at byte 5, so a target the decoder renders inside the span is short
   * by 5. The jump reaches 0x5 + 2 + 6 and the call reaches 0x7 + 5. */
  assert.match(hoverAt(text, URI, { line: 5, character: 6 })?.contents.value ?? "", /`je 0xd`/);
  assert.match(hoverAt(text, URI, { line: 6, character: 6 })?.contents.value ?? "", /`call 0xc`/);
});

test("a backward branch in a code span after data names a document offset", () => {
  const text = [
    "0000: 31 c0             ; mov eax, 0",
    "0002: c3                ; ret",
    "0003: ; data:",
    "0003: ff ff             ; a table the decoder cannot read",
    "0005: ; code:",
    "0005: eb fd             ; jmp -3",
    "0007: c3                ; ret",
    "",
  ].join("\n");

  /* The span starts at byte 5, so the decoder renders this target as -0x1. It reaches
   * 0x5 + 2 - 3. */
  assert.match(hoverAt(text, URI, { line: 5, character: 6 })?.contents.value ?? "", /`jmp 0x4`/);
});

test("an unreadable data section does not take hover away from the code", () => {
  const text = [
    "0000: 31 c0               ; mov eax, 0",
    "0002: c3                  ; ret",
    "0003: ; data:",
    "0003: ff ff ff",
    "",
  ].join("\n");

  const hover = hoverAt(text, URI, { line: 0, character: 6 });
  assert.match(hover?.contents.value ?? "", /bytes 31 c0 at offset 0 \(2 bytes\), line 1/);
  assert.equal(hoverAt(text, URI, { line: 3, character: 6 }), null);
});

test("hover says nothing where no line carries bytes", () => {
  assert.equal(hoverAt(COUNTED, URI, { line: 11, character: 0 }), null);
  assert.equal(hoverAt("0000: 31 c0\n0002: c3\n0003: ; data:\n", URI, { line: 2, character: 6 }), null);
});

test("a position maps to the byte its character sits in", () => {
  const map = analyze(COUNTED, URI).map;
  assert.notEqual(map, null);
  if (map === null) {
    return;
  }

  const cases: [Position, number | null][] = [
    [{ line: 0, character: 6 }, 0],
    [{ line: 0, character: 9 }, 1],
    [{ line: 2, character: 9 }, 6],
    [{ line: 11, character: 0 }, null],
  ];
  for (const [position, expected] of cases) {
    assert.equal(offsetAt(map, position), expected);
  }
});

test("a branch comment defines a label and names it for the whole source", () => {
  const definition = definitionAt(COUNTED, URI, { line: 9, character: 27 });

  assert.deepEqual(definition, {
    uri: URI,
    range: { start: { line: 4, character: 29 }, end: { line: 4, character: 34 } },
  });

  const withDeclaration = referencesAt(COUNTED, URI, { line: 4, character: 30 }, true);
  assert.deepEqual(withDeclaration, [
    { uri: URI, range: { start: { line: 4, character: 29 }, end: { line: 4, character: 34 } } },
    { uri: URI, range: { start: { line: 9, character: 32 }, end: { line: 9, character: 37 } } },
  ]);
  assert.deepEqual(referencesAt(COUNTED, URI, { line: 4, character: 30 }, false), [
    { uri: URI, range: { start: { line: 9, character: 32 }, end: { line: 9, character: 37 } } },
  ]);
});

test("a change with a range edits that range and leaves the rest alone", () => {
  const text = "0000: 31 c0\n0005: c3\n";
  const edited = applyChange(text, {
    start: { line: 1, character: 0 },
    end: { line: 1, character: 4 },
  }, "0002");

  assert.equal(edited, "0000: 31 c0\n0002: c3\n");
  assert.equal(applyChange(text, null, "31 c0 c3"), "31 c0 c3");
});

type Message = Record<string, unknown>;

type Session = {
  send: (message: unknown) => void;
  write: (text: string | Uint8Array) => void;
  receive: () => Promise<Message>;
  end: () => void;
  closed: Promise<number>;
  stderr: () => string;
  stop: () => void;
};

/** One `zero lsp` process, with the framing handled on the test's side. */
function startServer(): Session {
  const { file, prefix } = cli();
  const child = spawn(file, [...prefix, "lsp"], { cwd: ROOT, stdio: ["pipe", "pipe", "pipe"] });
  const queue: Message[] = [];
  const waiters: ((message: Message) => void)[] = [];
  let buffer: Buffer = Buffer.alloc(0);
  let stderr = "";

  child.stderr.setEncoding("utf8");
  child.stderr.on("data", (chunk: string) => {
    stderr += chunk;
  });
  child.stdout.on("data", (chunk: Buffer) => {
    buffer = buffer.length === 0 ? chunk : Buffer.concat([buffer, chunk]);
    for (;;) {
      const frame = readFrame(buffer);
      if (frame.kind !== "message") {
        return;
      }
      buffer = frame.rest;
      const message = JSON.parse(frame.body) as Message;
      const waiter = waiters.shift();
      if (waiter === undefined) {
        queue.push(message);
      } else {
        waiter(message);
      }
    }
  });

  const closed = new Promise<number>((resolve) => {
    child.on("close", (code) => resolve(code ?? -1));
  });

  return {
    send: (message: unknown) => {
      child.stdin.write(encodeFrame(JSON.stringify(message)));
    },
    write: (text: string | Uint8Array) => {
      child.stdin.write(text);
    },
    receive: () => {
      const ready = queue.shift();
      if (ready !== undefined) {
        return Promise.resolve(ready);
      }
      return new Promise<Message>((resolve, reject) => {
        const timer = setTimeout(() => reject(new Error("no message within 20 s")), 20_000);
        waiters.push((message) => {
          clearTimeout(timer);
          resolve(message);
        });
      });
    },
    end: () => {
      child.stdin.end();
    },
    closed,
    stderr: () => stderr,
    stop: () => {
      child.kill();
    },
  };
}

test("the server initializes, shuts down, and exits with status 0", async () => {
  const server = startServer();
  try {
    server.send({ jsonrpc: "2.0", id: 1, method: "initialize", params: {} });
    const initialized = await server.receive();
    assert.equal(initialized["id"], 1);
    const result = initialized["result"] as Message;
    const capabilities = result["capabilities"] as Message;
    assert.equal(capabilities["hoverProvider"], true);
    assert.equal(capabilities["definitionProvider"], true);
    assert.equal(capabilities["referencesProvider"], true);
    assert.equal(capabilities["textDocumentSync"], 2);
    const serverInfo = result["serverInfo"] as Message;
    assert.equal(serverInfo["name"], "zero-lsp");
    assert.equal(serverInfo["version"], packageJson().version);

    server.send({ jsonrpc: "2.0", method: "initialized", params: {} });
    server.send({ jsonrpc: "2.0", id: 2, method: "shutdown", params: null });
    const shutdown = await server.receive();
    assert.equal(shutdown["id"], 2);
    assert.equal(shutdown["result"], null);

    server.send({ jsonrpc: "2.0", method: "exit", params: null });
    assert.equal(await server.closed, 0);
    assert.equal(server.stderr(), "");
  } finally {
    server.stop();
  }
});

test("an exit without a shutdown exits with status 1", async () => {
  const server = startServer();
  try {
    server.send({ jsonrpc: "2.0", id: 1, method: "initialize", params: {} });
    await server.receive();
    server.send({ jsonrpc: "2.0", method: "exit" });
    assert.equal(await server.closed, 1);
  } finally {
    server.stop();
  }
});

test("the end of input after a shutdown exits with status 0", async () => {
  const server = startServer();
  try {
    server.send({ jsonrpc: "2.0", id: 1, method: "shutdown", params: null });
    await server.receive();
    server.end();
    assert.equal(await server.closed, 0);
  } finally {
    server.stop();
  }
});

test("open, change, and close publish diagnostics in order", async () => {
  const server = startServer();
  try {
    const broken = "0000: 31 c0\n0005: c3\n";
    server.send({
      jsonrpc: "2.0",
      method: "textDocument/didOpen",
      params: { textDocument: { uri: URI, languageId: "zerolang", version: 1, text: broken } },
    });
    const opened = await server.receive();
    assert.equal(opened["method"], "textDocument/publishDiagnostics");
    const openedParams = opened["params"] as Message;
    assert.equal(openedParams["uri"], URI);
    assert.equal(openedParams["version"], 1);
    const before = openedParams["diagnostics"] as Message[];
    assert.equal(before.length, 1);
    assert.equal(before[0]?.["code"], "ruler-mismatch");

    server.send({
      jsonrpc: "2.0",
      method: "textDocument/didChange",
      params: {
        textDocument: { uri: URI, version: 2 },
        contentChanges: [{
          range: { start: { line: 1, character: 0 }, end: { line: 1, character: 4 } },
          text: "0002",
        }],
      },
    });
    const changed = await server.receive();
    const changedParams = changed["params"] as Message;
    assert.equal(changedParams["version"], 2);
    assert.deepEqual(changedParams["diagnostics"], []);

    server.send({
      jsonrpc: "2.0",
      method: "textDocument/didClose",
      params: { textDocument: { uri: URI } },
    });
    const closedDocument = await server.receive();
    const closedParams = closedDocument["params"] as Message;
    assert.deepEqual(closedParams["diagnostics"], []);
  } finally {
    server.stop();
  }
});

test("hover, definition, and references answer a request", async () => {
  const server = startServer();
  try {
    server.send({
      jsonrpc: "2.0",
      method: "textDocument/didOpen",
      params: { textDocument: { uri: URI, languageId: "zerolang", version: 1, text: COUNTED } },
    });
    await server.receive();

    server.send({
      jsonrpc: "2.0",
      id: 2,
      method: "textDocument/hover",
      params: { textDocument: { uri: URI }, position: { line: 2, character: 9 } },
    });
    const hover = await server.receive();
    const hovered = hover["result"] as Message;
    const contents = hovered["contents"] as Message;
    assert.match(String(contents["value"]), /`je 0x1a`/);

    server.send({
      jsonrpc: "2.0",
      id: 3,
      method: "textDocument/definition",
      params: { textDocument: { uri: URI }, position: { line: 9, character: 27 } },
    });
    const definition = await server.receive();
    assert.deepEqual((definition["result"] as Message)["range"], {
      start: { line: 4, character: 29 },
      end: { line: 4, character: 34 },
    });

    server.send({
      jsonrpc: "2.0",
      id: 4,
      method: "textDocument/references",
      params: {
        textDocument: { uri: URI },
        position: { line: 4, character: 30 },
        context: { includeDeclaration: false },
      },
    });
    const references = await server.receive();
    assert.deepEqual(references["result"], [
      { uri: URI, range: { start: { line: 9, character: 32 }, end: { line: 9, character: 37 } } },
    ]);
  } finally {
    server.stop();
  }
});

test("a malformed message is answered with an error and the stream keeps working", async () => {
  const server = startServer();
  try {
    server.write("Content-Length: 3\r\n\r\nnop");
    const notJson = await server.receive();
    assert.equal(notJson["id"], null);
    assert.equal((notJson["error"] as Message)["code"], -32700);

    server.write("Content-Type: application/json\r\n\r\n");
    const noLength = await server.receive();
    assert.equal((noLength["error"] as Message)["code"], -32700);

    server.send({ id: 2, method: "initialize" });
    const notVersioned = await server.receive();
    assert.equal(notVersioned["id"], 2);
    assert.equal((notVersioned["error"] as Message)["code"], -32600);

    server.send({ jsonrpc: "2.0", id: 3, method: "textDocument/rename", params: {} });
    const unknown = await server.receive();
    assert.equal((unknown["error"] as Message)["code"], -32601);

    server.send({ jsonrpc: "2.0", id: 4, method: "textDocument/hover", params: {} });
    const badParams = await server.receive();
    assert.equal((badParams["error"] as Message)["code"], -32602);

    server.send({ jsonrpc: "2.0", id: 5, method: "initialize", params: {} });
    const answered = await server.receive();
    assert.equal(answered["id"], 5);
    assert.equal(typeof answered["result"], "object");
  } finally {
    server.stop();
  }
});

test("readFrame measures Content-Length in UTF-8 bytes and preserves following frames", () => {
  const firstPayload = JSON.stringify({ text: "café — 日本語 🚀" });
  const secondPayload = JSON.stringify({ ok: true });
  const combined = Buffer.concat([encodeFrame(firstPayload), encodeFrame(secondPayload)]);

  // Truncated inside the first payload's multi-byte tail reports incomplete.
  const partial = readFrame(combined.subarray(0, encodeFrame(firstPayload).length - 1));
  assert.deepEqual(partial, { kind: "incomplete" });

  // Full buffer yields exact first body and leaves second frame intact in rest.
  const first = readFrame(combined);
  assert.equal(first.kind, "message");
  if (first.kind !== "message") {
    return;
  }
  assert.equal(first.body, firstPayload);

  const second = readFrame(first.rest);
  assert.equal(second.kind, "message");
  if (second.kind !== "message") {
    return;
  }
  assert.equal(second.body, secondPayload);
  assert.equal(second.rest.length, 0);

  // Invalid header followed by a valid frame drops only the bad header block.
  const invalidThenValid = Buffer.concat([
    Buffer.from("X-Note: café\n\n", "utf8"),
    encodeFrame(secondPayload),
  ]);
  const bad = readFrame(invalidThenValid);
  assert.equal(bad.kind, "invalid");
  if (bad.kind !== "invalid") {
    return;
  }
  const recovered = readFrame(bad.rest);
  assert.equal(recovered.kind, "message");
  if (recovered.kind === "message") {
    assert.equal(recovered.body, secondPayload);
  }
});

test("non-ASCII UTF-8 payloads frame by byte length without desyncing the stream", async () => {
  const server = startServer();
  try {
    const unicodeUri = "file:///café-日本語.hex";
    const unicodeDoc = [
      "0000: 31 c0                ; café — 日本語 🚀",
      "0002: c3                   ; ret",
      "",
    ].join("\n");
    const openFrame = encodeFrame(JSON.stringify({
      jsonrpc: "2.0",
      method: "textDocument/didOpen",
      params: { textDocument: { uri: unicodeUri, languageId: "zerolang", version: 1, text: unicodeDoc } },
    }));
    const hoverFrame = encodeFrame(JSON.stringify({
      jsonrpc: "2.0",
      id: 7,
      method: "textDocument/hover",
      params: { textDocument: { uri: unicodeUri }, position: { line: 0, character: 6 } },
    }));

    // Write both frames back-to-back, split in the middle of a multi-byte UTF-8 sequence.
    const combined = Buffer.concat([openFrame, hoverFrame]);
    const splitAt = combined.indexOf(0xf0) + 2; // inside the 4-byte UTF-8 sequence for 🚀
    assert.ok(splitAt > 2, "expected 4-byte UTF-8 sequence in frame");
    server.write(combined.subarray(0, splitAt));
    server.write(combined.subarray(splitAt));

    const published = await server.receive();
    assert.equal(published["method"], "textDocument/publishDiagnostics");
    const pubParams = published["params"] as Message;
    assert.equal(pubParams["uri"], unicodeUri);
    assert.deepEqual(pubParams["diagnostics"], []);

    const hover = await server.receive();
    assert.equal(hover["id"], 7);
    const hovered = hover["result"] as Message;
    const contents = hovered["contents"] as Message;
    assert.match(String(contents["value"]), /`xor eax,eax`/);

    server.send({ jsonrpc: "2.0", id: 8, method: "shutdown", params: null });
    const shutdown = await server.receive();
    assert.equal(shutdown["id"], 8);
    assert.equal(shutdown["result"], null);
    server.send({ jsonrpc: "2.0", method: "exit", params: null });
    assert.equal(await server.closed, 0);
  } finally {
    server.stop();
  }
});

test("responses larger than the stdout pipe buffer drain cleanly before the next request", async () => {
  const server = startServer();
  try {
    const bigUri = "file:///large-diagnostics.hex";
    const lines: string[] = [];
    for (let i = 0; i < 1500; i++) {
      lines.push("00ff: 90");
    }
    const bigDoc = lines.join("\n") + "\n";

    server.send({
      jsonrpc: "2.0",
      method: "textDocument/didOpen",
      params: { textDocument: { uri: bigUri, languageId: "zerolang", version: 1, text: bigDoc } },
    });

    const published = await server.receive();
    assert.equal(published["method"], "textDocument/publishDiagnostics");
    const serialized = JSON.stringify(published);
    assert.ok(Buffer.byteLength(serialized, "utf8") > 200000, "response must exceed the stdout pipe buffer");

    server.send({ jsonrpc: "2.0", id: 9, method: "shutdown", params: null });
    const shutdown = await server.receive();
    assert.equal(shutdown["id"], 9);
    assert.equal(shutdown["result"], null);
    server.send({ jsonrpc: "2.0", method: "exit", params: null });
    assert.equal(await server.closed, 0);
  } finally {
    server.stop();
  }
});
