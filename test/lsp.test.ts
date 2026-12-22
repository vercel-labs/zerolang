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

import { AARCH64_ARCH } from "../src/arch/descriptor.ts";
import {
  analyze,
  applyChange,
  archForDocument,
  byteSpanOf,
  codeActionsAt,
  definitionAt,
  diagnosticsFor,
  hoverAt,
  offsetAt,
  offsetPreviewAt,
  referencesAt,
  type Document,
  type Position,
} from "../src/lsp/handlers.ts";
import { encodeFrame, readFrame, type JsonObject } from "../src/lsp/protocol.ts";
import { handleMessage, type ServerState } from "../src/lsp/server.ts";
import { cli, packageJson, ROOT, runCli } from "./harness.ts";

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

test("hover shows the verifier's state at the instruction", () => {
  const value = hoverAt(COUNTED, URI, { line: 2, character: 9 })?.contents.value ?? "";

  assert.match(value, /verifier state before this instruction:/);
  assert.match(value, /\nlen buf 0\.\.4096\n/);
  assert.match(value, /\nrdi ptr buf\[0\.\.0\]\n/);
  assert.match(value, /\ncallee-saved rbx rbp r12 r13 r14 r15 unchanged\n/);
  assert.match(value, /\nrsp entry-0, frame 0 bytes\n/);

  /* The comparison before `jb check` is what the flags hold at that instruction. */
  const later = hoverAt(COUNTED, URI, { line: 9, character: 9 })?.contents.value ?? "";
  assert.match(later, /\nflags cmp rdx,rsi\n/);
  assert.match(later, /\nrdx 1\.\.4096\n/);
});

test("hover of a span the verifier refuses shows the instruction and no state", () => {
  const text = "0000: 31 c0\n0002: 0f 05\n0004: c3\n";
  const value = hoverAt(text, URI, { line: 0, character: 6 })?.contents.value ?? "";

  assert.match(value, /`xor eax,eax`/);
  assert.doesNotMatch(value, /verifier state/);
});

test("hover previews the displacement bytes a length change of the instruction needs", () => {
  const value = hoverAt(COUNTED, URI, { line: 5, character: 6 })?.contents.value ?? "";

  assert.match(value, /length change preview, proposals only:/);
  assert.match(value, /1 byte shorter, `jcc` at 0x5 becomes 0x5 with displacement `12` \(was `13`\), reaching 0x19/);
  assert.match(value, /1 byte longer, `jcc` at 0x18 becomes 0x19 with displacement `ee` \(was `ef`\), reaching 0x9/);
  assert.doesNotMatch(value, /2 bytes longer/);
});

test("hover shows no preview when every transfer moves with the instruction", () => {
  /* The `je done` at offset 5 is the only transfer whose ends straddle its own span. */
  const value = hoverAt(COUNTED, URI, { line: 2, character: 9 })?.contents.value ?? "";

  assert.match(value, /verifier state/);
  assert.doesNotMatch(value, /length change preview/);
});

test("a selection maps to the bytes it covers", () => {
  const map = analyze(COUNTED, URI).map;
  assert.notEqual(map, null);
  if (map === null) {
    return;
  }

  /* `75 03` on the `jne skip` line starts at character 6 and ends just past `03`. */
  assert.deepEqual(byteSpanOf(map, { start: { line: 5, character: 6 }, end: { line: 5, character: 11 } }), {
    from: 13,
    to: 15,
  });
  /* A selection that stops on the second digit of `75` covers `75`. */
  assert.deepEqual(byteSpanOf(map, { start: { line: 5, character: 6 }, end: { line: 5, character: 7 } }), {
    from: 13,
    to: 14,
  });
  assert.deepEqual(byteSpanOf(map, { start: { line: 5, character: 6 }, end: { line: 5, character: 6 } }), {
    from: 13,
    to: 13,
  });
});

test("a selected span offers one preview action per length change, and no edit", () => {
  const actions = codeActionsAt(COUNTED, URI, {
    start: { line: 5, character: 6 },
    end: { line: 5, character: 11 },
  });

  assert.deepEqual(actions.map((action) => action.title), [
    "Preview displacements if these 2 bytes become 0",
    "Preview displacements if these 2 bytes become 1",
    "Preview displacements if these 2 bytes become 3",
    "Preview displacements if these 2 bytes become 4",
    "Preview displacements if these 2 bytes become 6",
  ]);
  for (const action of actions) {
    assert.equal(action.kind, "refactor");
    assert.equal(action.command.command, "zero.offsetPreview");
    assert.equal("edit" in action, false);
    const argument = action.command.arguments[0];
    assert.equal(argument?.uri, URI);
    assert.equal(argument?.at, 13);
    assert.equal(argument?.old_length, 2);
  }
  assert.equal(actions[0]?.command.arguments[0]?.delta, -2);
  assert.equal(actions[4]?.command.arguments[0]?.delta, 4);
});

test("an empty selection and a data span offer no preview", () => {
  assert.deepEqual(codeActionsAt(COUNTED, URI, {
    start: { line: 5, character: 6 },
    end: { line: 5, character: 6 },
  }), []);

  const withData = "0000: 31 c0\n0002: c3\n0003: ; data:\n0003: ff ff\n";
  assert.deepEqual(codeActionsAt(withData, URI, {
    start: { line: 3, character: 6 },
    end: { line: 3, character: 9 },
  }), []);
});

test("a preview request for a length change answers in document offsets", () => {
  const answer = offsetPreviewAt(COUNTED, { uri: URI, at: 13, old_length: 2, delta: 1 });

  assert.equal(answer.report.ok, true);
  assert.equal(answer.report.reads_only, true);
  assert.equal(answer.report.at, 13);
  assert.equal(answer.report.old_length, 2);
  assert.equal(answer.report.new_length, 3);
  assert.equal(answer.report.delta, 1);
  assert.equal(answer.report.proposed_hex, null);
  assert.equal(answer.report.relocated.length, 2);
  const first = answer.report.relocated[0];
  assert.equal(first?.insn_offset, 5);
  assert.equal(first?.insn_offset_after, 5);
  assert.equal(first?.offset, 6);
  assert.equal(first?.target, 26);
  assert.equal(first?.target_after, 27);
  assert.equal(first?.old_hex, "13");
  assert.equal(first?.new_hex, "14");
  assert.deepEqual(answer.text, [
    "offset preview: bytes 0xd to 0xf, 2 bytes become 3",
    "2 displacements move",
    "- `jcc` at 0x5 becomes 0x5 with displacement `14` (was `13`), reaching 0x1b",
    "- `jcc` at 0x18 becomes 0x19 with displacement `ee` (was `ef`), reaching 0x9",
  ]);
});

test("a preview request with no bytes previews a deletion", () => {
  // An empty `new_hex` removes the span, which `zero offset propose` also accepts. It is not
  // a hex parse failure, and the offsets after the span move back by two.
  const answer = offsetPreviewAt(COUNTED, { uri: URI, at: 13, old_length: 2, new_hex: "" });

  assert.equal(answer.report.ok, true);
  assert.equal(answer.report.delta, -2);
  assert.equal(answer.report.new_length, 0);
  assert.equal(answer.report.replacement_hex, "");
  const reprised = answer.report.relocated[0];
  assert.equal(reprised?.target, 26);
  assert.equal(reprised?.target_after, 24);
  assert.equal(answer.text[0], "offset preview: bytes 0xd to 0xf, 2 bytes become 0");
});

test("a preview request for supplied bytes reports the proposed window", () => {
  const answer = offsetPreviewAt(COUNTED, { uri: URI, at: 13, old_length: 2, new_hex: "48 ff c0 90" });

  assert.equal(answer.report.ok, true);
  assert.equal(answer.report.delta, 2);
  assert.equal(answer.report.new_length, 4);
  assert.equal(answer.report.replacement_hex, "48 ff c0 90");
  assert.equal(
    answer.report.proposed_hex,
    "31 c0 48 85 f6 74 15 31 d2 80 3c 17 0a 48 ff c0 90 48 ff c0 48 ff c2 48 39 f2 72 ed c3",
  );
  assert.equal(answer.report.relocated.length, 2);
  assert.equal(answer.text[answer.text.length - 1], "proposed window: " + String(answer.report.proposed_hex));
});

test("a preview request refuses what the verifier would refuse", () => {
  const inside = offsetPreviewAt(COUNTED, { uri: URI, at: 9, old_length: 4, delta: 1 });
  assert.equal(inside.report.ok, false);
  assert.equal(inside.report.code, "target-inside-replaced-span");
  assert.equal(inside.report.offset, 24);
  assert.match(inside.text[0] ?? "", /^offset preview refused, target-inside-replaced-span: /);

  const unaligned = offsetPreviewAt(COUNTED, { uri: URI, at: 3, old_length: 2, delta: 1 });
  assert.equal(unaligned.report.code, "unaligned-offset");

  const pastEnd = offsetPreviewAt(COUNTED, { uri: URI, at: 26, old_length: 4, delta: 1 });
  assert.equal(pastEnd.report.code, "offset-out-of-range");

  const noChange = offsetPreviewAt(COUNTED, { uri: URI, at: 13, old_length: 2 });
  assert.equal(noChange.report.code, "bad-params");

  const badHex = offsetPreviewAt(COUNTED, { uri: URI, at: 13, old_length: 2, new_hex: "zz" });
  assert.equal(badHex.report.code, "bad-hex");

  const unopened = offsetPreviewAt(null, { uri: "file:///nope.hex", at: 0, old_length: 1, delta: 1 });
  assert.equal(unopened.report.code, "document-not-open");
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
function startServer(extraArgs: readonly string[] = []): Session {
  const { file, prefix } = cli();
  const child = spawn(file, [...prefix, "lsp", ...extraArgs], { cwd: ROOT, stdio: ["pipe", "pipe", "pipe"] });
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
    assert.equal(capabilities["codeActionProvider"], true);
    const commands = (capabilities["executeCommandProvider"] as Message)["commands"] as string[];
    assert.deepEqual(commands, ["zero.offsetPreview"]);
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

test("a code action and its command answer with a preview and no edit", async () => {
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
      id: 11,
      method: "textDocument/codeAction",
      params: {
        textDocument: { uri: URI },
        range: { start: { line: 5, character: 6 }, end: { line: 5, character: 11 } },
        context: { diagnostics: [] },
      },
    });
    const actions = await server.receive();
    const list = actions["result"] as Message[];
    assert.equal(list.length, 5);
    const first = list[0];
    assert.equal(first?.["title"], "Preview displacements if these 2 bytes become 0");
    assert.equal(first?.["kind"], "refactor");
    assert.equal(first?.["edit"], undefined);
    const command = first?.["command"] as Message;
    assert.equal(command["command"], "zero.offsetPreview");
    const argument = (command["arguments"] as Message[])[0];
    assert.deepEqual(argument, { uri: URI, at: 13, old_length: 2, delta: -2 });

    server.send({
      jsonrpc: "2.0",
      id: 12,
      method: "workspace/executeCommand",
      params: {
        command: "zero.offsetPreview",
        arguments: [{ uri: URI, at: 13, old_length: 2, delta: 1 }],
      },
    });
    const answer = await server.receive();
    const report = answer["result"] as Message;
    assert.equal(report["ok"], true);
    assert.equal(report["reads_only"], true);
    assert.equal(report["at"], 13);
    assert.equal(report["new_length"], 3);
    const relocated = report["relocated"] as Message[];
    assert.equal(relocated.length, 2);
    assert.equal(relocated[0]?.["new_hex"], "14");

    const shown = await server.receive();
    assert.equal(shown["method"], "window/showMessage");
    const shownParams = shown["params"] as Message;
    assert.equal(shownParams["type"], 3);
    assert.match(String(shownParams["message"]), /offset preview: bytes 0xd to 0xf, 2 bytes become 3/);

    server.send({
      jsonrpc: "2.0",
      id: 13,
      method: "workspace/executeCommand",
      params: { command: "zero.rename", arguments: [] },
    });
    const unknown = await server.receive();
    assert.equal(unknown["id"], 13);
    assert.equal((unknown["error"] as Message)["code"], -32602);

    server.send({
      jsonrpc: "2.0",
      id: 14,
      method: "textDocument/codeAction",
      params: { textDocument: { uri: URI } },
    });
    const badParams = await server.receive();
    assert.equal((badParams["error"] as Message)["code"], -32602);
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

const ARM64_COUNTED = [
  "0000: 02 00 80 d2 ; movz x2, #0",
  "0004: e1 00 00 b4 ; cbz x1, done",
  "0008: 03 14 40 38 ; loop: ldrb w3, [x0], #1",
  "000c: 7f 28 00 71 ; cmp w3, #0x0a",
  "0010: 41 00 00 54 ; b.ne skip",
  "0014: 42 04 00 91 ; add x2, x2, #1",
  "0018: 21 04 00 f1 ; skip: subs x1, x1, #1",
  "001c: 61 ff ff 54 ; b.ne loop",
  "0020: e0 03 02 aa ; done: mov x0, x2",
  "0024: c0 03 5f d6 ; ret",
  "",
].join("\n");

test("linux-aarch64 LSP handlers produce diagnostics, hover with flow state, rebased targets, labels, and 4-byte code actions", () => {
  const armUri = "file:///arm64-counted.hex";
  // Clean arm64 leaf: 0 diagnostics.
  assert.deepEqual(diagnosticsFor(ARM64_COUNTED, armUri, AARCH64_ARCH), []);

  // Disallowed svc #0 produces verifier diagnostic at the refused byte.
  const badSvc = "0000: 01 00 00 d4 ; svc #0\n0004: c0 03 5f d6 ; ret\n";
  const svcDiags = diagnosticsFor(badSvc, armUri, AARCH64_ARCH);
  assert.equal(svcDiags.length, 1);
  assert.equal(svcDiags[0]?.code, "opcode-not-allowed");
  assert.equal(svcDiags[0]?.range.start.line, 0);

  // Branch target mismatch on arm64 cbz is caught by branch-bytes + lint-offsets.
  const badBranch = [
    "0000: e1 00 00 b4 ; cbz x1, done",
    "0004: c0 03 5f d6 ; done: ret",
    "",
  ].join("\n");
  const branchDiags = diagnosticsFor(badBranch, armUri, AARCH64_ARCH);
  assert.ok(branchDiags.some((d) => d.code === "branch-target-mismatch"), JSON.stringify(branchDiags));

  // Hover on cbz decodes arm64 mnemonic + operands + verifier state before the instruction.
  const h = hoverAt(ARM64_COUNTED, armUri, { line: 1, character: 8 }, AARCH64_ARCH);
  assert.notEqual(h, null);
  assert.match(h?.contents.value ?? "", /`cbz x1, 0x20`/);
  assert.match(h?.contents.value ?? "", /bytes e1 00 00 b4 at offset 4 \(4 bytes\), line 2/);
  assert.match(h?.contents.value ?? "", /verifier state before this instruction:/);

  // Hover on a branch inside a second code span (after data) rebases the target operand.
  const twoSpans = [
    "0000: ; data:",
    "0000: 00 00 00 00 00 00 00 00",
    "0008: ; code:",
    "0008: 41 00 00 b4 ; cbz x1, done",
    "000c: 1f 20 03 d5 ; nop",
    "0010: c0 03 5f d6 ; done: ret",
    "",
  ].join("\n");
  const h2 = hoverAt(twoSpans, armUri, { line: 3, character: 8 }, AARCH64_ARCH);
  assert.notEqual(h2, null);
  assert.match(h2?.contents.value ?? "", /`cbz x1, 0x10`/);

  // Definition and references on arm64 labels.
  const def = definitionAt(ARM64_COUNTED, armUri, { line: 1, character: 29 }, AARCH64_ARCH);
  assert.notEqual(def, null);
  assert.equal(def?.range.start.line, 8);
  const refs = referencesAt(ARM64_COUNTED, armUri, { line: 7, character: 26 }, true, AARCH64_ARCH);
  assert.equal(refs.length, 2);

  // Code actions use 4-byte AArch64 deltas only.
  const actions = codeActionsAt(
    ARM64_COUNTED,
    armUri,
    { start: { line: 3, character: 6 }, end: { line: 3, character: 17 } },
    AARCH64_ARCH,
  );
  const deltas = actions.map((a) => a.command.arguments[0]?.delta);
  assert.deepEqual(deltas, [-4, 4, 8]);

  // Document header `; target: linux-aarch64` selects arm64 explicitly.
  assert.equal(archForDocument("; target: linux-aarch64\n" + ARM64_COUNTED).id, "linux-aarch64");
  assert.equal(archForDocument(COUNTED).id, "linux-x86_64");
});

test("zero lsp --target linux-aarch64 and initializationOptions.target work over stdio", async () => {
  // Negative CLI check: unknown --target exits 2.
  const badTarget = runCli(["lsp", "--target", "mips64"]);
  assert.equal(badTarget.status, 2);

  // 1. CLI --target linux-aarch64
  const server = startServer(["--target", "linux-aarch64"]);
  try {
    const uri = "file:///arm64-cli.hex";
    server.send({ jsonrpc: "2.0", id: 1, method: "initialize", params: {} });
    const init = await server.receive();
    assert.equal(init["id"], 1);
    assert.ok(init["result"] !== undefined);

    server.send({
      jsonrpc: "2.0",
      method: "textDocument/didOpen",
      params: { textDocument: { uri, languageId: "zerolang", version: 1, text: ARM64_COUNTED } },
    });
    const pub = await server.receive();
    assert.equal(pub["method"], "textDocument/publishDiagnostics");
    assert.deepEqual((pub["params"] as Message)["diagnostics"], []);

    server.send({
      jsonrpc: "2.0",
      id: 2,
      method: "textDocument/hover",
      params: { textDocument: { uri }, position: { line: 1, character: 8 } },
    });
    const hover = await server.receive();
    assert.equal(hover["id"], 2);
    const val = String(((hover["result"] as Message)["contents"] as Message)["value"]);
    assert.match(val, /`cbz x1, 0x20`/);

    server.send({ jsonrpc: "2.0", id: 3, method: "shutdown", params: null });
    await server.receive();
    server.send({ jsonrpc: "2.0", method: "exit", params: null });
    assert.equal(await server.closed, 0);
  } finally {
    server.stop();
  }

  // 2. initializationOptions.target (and negative unknown target -> -32602)
  const server2 = startServer();
  try {
    server2.send({
      jsonrpc: "2.0",
      id: 1,
      method: "initialize",
      params: { initializationOptions: { target: "no-such-arch" } },
    });
    const badInit = await server2.receive();
    assert.equal((badInit["error"] as Message)["code"], -32602);

    server2.send({
      jsonrpc: "2.0",
      id: 2,
      method: "initialize",
      params: { initializationOptions: { target: "linux-aarch64" } },
    });
    const okInit = await server2.receive();
    assert.equal(okInit["id"], 2);
    assert.ok(okInit["result"] !== undefined);

    const uri2 = "file:///arm64-init.hex";
    server2.send({
      jsonrpc: "2.0",
      method: "textDocument/didOpen",
      params: { textDocument: { uri: uri2, languageId: "zerolang", version: 1, text: ARM64_COUNTED } },
    });
    const pub2 = await server2.receive();
    assert.deepEqual((pub2["params"] as Message)["diagnostics"], []);

    server2.send({ jsonrpc: "2.0", id: 3, method: "shutdown", params: null });
    await server2.receive();
    server2.send({ jsonrpc: "2.0", method: "exit", params: null });
    assert.equal(await server2.closed, 0);
  } finally {
    server2.stop();
  }
});

test("handleMessage reuses the document byte map across lookups until edit or close", () => {
  const state: ServerState = { documents: new Map<string, Document>(), shutdownRequested: false };
  const sent: Message[] = [];
  const write = (payload: string) => {
    sent.push(JSON.parse(payload) as Message);
  };
  const send = (message: JsonObject) => {
    handleMessage(state, message, "0.0.0", write);
  };

  send({
    jsonrpc: "2.0",
    method: "textDocument/didOpen",
    params: { textDocument: { uri: URI, languageId: "zerolang", version: 1, text: COUNTED } },
  });
  const firstMap = state.documents.get(URI)?.map;
  assert.ok(firstMap !== undefined && firstMap !== null);

  send({
    jsonrpc: "2.0",
    id: 1,
    method: "textDocument/definition",
    params: { textDocument: { uri: URI }, position: { line: 9, character: 27 } },
  });
  send({
    jsonrpc: "2.0",
    id: 2,
    method: "textDocument/references",
    params: {
      textDocument: { uri: URI },
      position: { line: 4, character: 30 },
      context: { includeDeclaration: false },
    },
  });
  send({
    jsonrpc: "2.0",
    id: 3,
    method: "textDocument/hover",
    params: { textDocument: { uri: URI }, position: { line: 2, character: 9 } },
  });
  assert.equal(state.documents.get(URI)?.map, firstMap);

  // Edit with the same version number must replace the cached byte map.
  const renamed = COUNTED.replace("; check:", "; loop:").replace("; jb check", "; jb loop");
  send({
    jsonrpc: "2.0",
    method: "textDocument/didChange",
    params: {
      textDocument: { uri: URI, version: 1 },
      contentChanges: [{ text: renamed }],
    },
  });
  const secondMap = state.documents.get(URI)?.map;
  assert.ok(secondMap !== undefined && secondMap !== null);
  assert.notEqual(secondMap, firstMap);

  sent.length = 0;
  send({
    jsonrpc: "2.0",
    id: 4,
    method: "textDocument/definition",
    params: { textDocument: { uri: URI }, position: { line: 9, character: 33 } },
  });
  assert.deepEqual((sent[0]?.["result"] as Message)["range"], {
    start: { line: 4, character: 29 },
    end: { line: 4, character: 33 },
  });

  // Invalid hex caches null and clears lookups instead of returning stale locations.
  send({
    jsonrpc: "2.0",
    method: "textDocument/didChange",
    params: {
      textDocument: { uri: URI, version: 1 },
      contentChanges: [{ text: "0000: zz\n" }],
    },
  });
  assert.equal(state.documents.get(URI)?.map, null);

  sent.length = 0;
  send({
    jsonrpc: "2.0",
    id: 5,
    method: "textDocument/definition",
    params: { textDocument: { uri: URI }, position: { line: 0, character: 6 } },
  });
  assert.equal(sent[0]?.["result"], null);

  send({
    jsonrpc: "2.0",
    method: "textDocument/didClose",
    params: { textDocument: { uri: URI } },
  });
  assert.equal(state.documents.get(URI), undefined);
});

test("reused version edits and invalid hex invalidate cached byte maps over stdio", async () => {
  const server = startServer();
  try {
    server.send({
      jsonrpc: "2.0",
      method: "textDocument/didOpen",
      params: { textDocument: { uri: URI, languageId: "zerolang", version: 1, text: COUNTED } },
    });
    const opened = await server.receive();
    assert.deepEqual((opened["params"] as Message)["diagnostics"], []);

    // Edit with the same version number (1) and rename `check` to `scan`.
    const edited = COUNTED.replace("; check:", "; scan:").replace("; jb check", "; jb scan");
    server.send({
      jsonrpc: "2.0",
      method: "textDocument/didChange",
      params: {
        textDocument: { uri: URI, version: 1 },
        contentChanges: [{ text: edited }],
      },
    });
    const changed = await server.receive();
    assert.deepEqual((changed["params"] as Message)["diagnostics"], []);

    server.send({
      jsonrpc: "2.0",
      id: 1,
      method: "textDocument/definition",
      params: { textDocument: { uri: URI }, position: { line: 9, character: 33 } },
    });
    const def = await server.receive();
    assert.deepEqual((def["result"] as Message)["range"], {
      start: { line: 4, character: 29 },
      end: { line: 4, character: 33 },
    });

    // Replace with invalid hex while reusing version 1.
    server.send({
      jsonrpc: "2.0",
      method: "textDocument/didChange",
      params: {
        textDocument: { uri: URI, version: 1 },
        contentChanges: [{ text: "0000: zz\n" }],
      },
    });
    const broken = await server.receive();
    const diags = (broken["params"] as Message)["diagnostics"] as Message[];
    assert.equal(diags.length, 1);
    assert.equal(diags[0]?.["code"], "bad-hex");

    server.send({
      jsonrpc: "2.0",
      id: 2,
      method: "textDocument/definition",
      params: { textDocument: { uri: URI }, position: { line: 4, character: 30 } },
    });
    assert.equal((await server.receive())["result"], null);

    server.send({
      jsonrpc: "2.0",
      id: 3,
      method: "textDocument/references",
      params: {
        textDocument: { uri: URI },
        position: { line: 4, character: 30 },
        context: { includeDeclaration: true },
      },
    });
    assert.deepEqual((await server.receive())["result"], []);

    server.send({
      jsonrpc: "2.0",
      id: 4,
      method: "textDocument/hover",
      params: { textDocument: { uri: URI }, position: { line: 0, character: 6 } },
    });
    assert.equal((await server.receive())["result"], null);

    server.send({
      jsonrpc: "2.0",
      id: 5,
      method: "workspace/executeCommand",
      params: {
        command: "zero.offsetPreview",
        arguments: [{ uri: URI, at: 0, old_length: 1, delta: 1 }],
      },
    });
    const preview = await server.receive();
    assert.equal((preview["result"] as Message)["ok"], false);
    assert.equal((preview["result"] as Message)["code"], "parse");
    await server.receive(); // window/showMessage

    // Restore valid hex while still reusing version 1.
    server.send({
      jsonrpc: "2.0",
      method: "textDocument/didChange",
      params: {
        textDocument: { uri: URI, version: 1 },
        contentChanges: [{ text: COUNTED }],
      },
    });
    const restored = await server.receive();
    assert.deepEqual((restored["params"] as Message)["diagnostics"], []);

    server.send({
      jsonrpc: "2.0",
      id: 6,
      method: "textDocument/definition",
      params: { textDocument: { uri: URI }, position: { line: 9, character: 27 } },
    });
    const restoredDef = await server.receive();
    assert.deepEqual((restoredDef["result"] as Message)["range"], {
      start: { line: 4, character: 29 },
      end: { line: 4, character: 34 },
    });

    server.send({ jsonrpc: "2.0", id: 7, method: "shutdown", params: null });
    await server.receive();
    server.send({ jsonrpc: "2.0", method: "exit", params: null });
    assert.equal(await server.closed, 0);
  } finally {
    server.stop();
  }
});
