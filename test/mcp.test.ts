/**
 * `zero mcp`: unit tests for `McpServer`, `OutputBuffer`, `callResult`, and
 * `resolveSelfInvocation`, plus end-to-end stdio integration tests running
 * against both Node 24 (`node src/cli.ts mcp`) and `dist/zero` (`ZERO_BIN=dist/zero`).
 */
import assert from "node:assert/strict";
import { spawn, type ChildProcessWithoutNullStreams } from "node:child_process";
import {
  chmodSync,
  copyFileSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { delimiter, join } from "node:path";
import { after, afterEach, test } from "node:test";

import {
  INVALID_PARAMS,
  INVALID_REQUEST,
  METHOD_NOT_FOUND,
  MODERN_VERSION,
  PARSE_ERROR,
  PROTOCOL_VERSION_META,
  SERVER_INFO_META,
  UNSUPPORTED_PROTOCOL_VERSION,
  asObject,
  type JsonObject,
  type JsonValue,
} from "../src/mcp/protocol.ts";
import { resolveSolverExecutable } from "../src/experimental/prove/index.ts";
import {
  MCP_WORKSPACE_DIR_ENV,
  McpServer,
  OutputBuffer,
  StdioLineWriter,
  buildChildEnv,
  callResult,
  errorResult,
  resolveSelfInvocation,
  resolveWindowsTaskkillPath,
  sanitizePathEnv,
} from "../src/mcp/server.ts";
import { MCP_TOOLS, toolName } from "../src/mcp/tools.ts";
import { ROOT, cli, runCli } from "./harness.ts";

const WORK = mkdtempSync(join(tmpdir(), "zerolang-mcp-test-"));
after(() => rmSync(WORK, { recursive: true, force: true }));

/** Minimal AArch64 leaf returning input length in x0: `mov x0, x1; ret`. */
const ARM64_LEN_LEAF = "e0 03 01 aa c0 03 5f d6";

function makeTempProject(name: string, casesJson: string): string {
  const dir = join(WORK, name);
  const testsFile = join(WORK, name + "-tests.json");
  writeFileSync(testsFile, casesJson);
  const created = runCli([
    "create",
    dir,
    "--target",
    "linux-aarch64",
    "--range",
    "leaf_main:0:128",
    "--leaf",
    ARM64_LEN_LEAF,
    "--tests-file",
    testsFile,
  ]);
  assert.equal(created.status, 0, "create failed: " + created.stdout + created.stderr);
  return dir;
}

/** A connected `zero mcp` stdio client. */
class McpClient {
  readonly child: ChildProcessWithoutNullStreams;
  readonly messages: JsonObject[] = [];
  readonly exited: Promise<number | null>;
  private nextId = 1;
  private buffer = "";

  constructor(cwd: string = ROOT, env?: NodeJS.ProcessEnv) {
    const { file, prefix } = cli();
    const resolvedPrefix = prefix.map((p) => (p === "src/cli.ts" ? join(ROOT, p) : p));
    const resolvedFile = file === "dist/zero" ? join(ROOT, file) : file;
    this.child = spawn(resolvedFile, [...resolvedPrefix, "mcp"], {
      cwd,
      ...(env !== undefined ? { env } : {}),
      stdio: ["pipe", "pipe", "pipe"],
    });
    this.child.stdout.setEncoding("utf8");
    this.child.stdout.on("data", (chunk: string) => {
      this.buffer = this.buffer + chunk;
      for (;;) {
        const nl = this.buffer.indexOf("\n");
        if (nl === -1) break;
        const line = this.buffer.slice(0, nl);
        this.buffer = this.buffer.slice(nl + 1);
        if (line.trim() !== "") {
          this.messages.push(JSON.parse(line) as JsonObject);
        }
      }
    });
    this.exited = new Promise<number | null>((resolveExit) => {
      this.child.on("exit", (code) => resolveExit(code));
    });
  }

  send(message: JsonObject): void {
    this.child.stdin.write(JSON.stringify(message) + "\n");
  }

  request(method: string, params?: JsonObject): number {
    const id = this.nextId;
    this.nextId += 1;
    const body: JsonObject = { jsonrpc: "2.0", id, method };
    if (params !== undefined) {
      body["params"] = params;
    }
    this.send(body);
    return id;
  }

  call(name: string, args: JsonObject): number {
    return this.request("tools/call", { name, arguments: args });
  }

  async response(id: number | string, timeoutMs = 60_000): Promise<JsonObject> {
    const deadline = Date.now() + timeoutMs;
    for (;;) {
      for (const msg of this.messages) {
        if (msg["id"] === id) {
          return msg;
        }
      }
      if (Date.now() > deadline) {
        throw new Error("no response to " + String(id));
      }
      await new Promise<void>((r) => setTimeout(r, 20));
    }
  }

  async result(id: number | string): Promise<JsonObject> {
    const msg = await this.response(id);
    const res = asObject(msg["result"]);
    assert.notEqual(res, null, "expected result, got: " + JSON.stringify(msg));
    return res as JsonObject;
  }
}

const activeClients: McpClient[] = [];
function connect(cwd: string = ROOT, env?: NodeJS.ProcessEnv): McpClient {
  const client = new McpClient(cwd, env);
  activeClients.push(client);
  return client;
}

afterEach(() => {
  while (activeClients.length > 0) {
    const client = activeClients.pop() as McpClient;
    try {
      client.child.kill("SIGKILL");
    } catch {
      // already exited
    }
  }
});

function alive(pid: number): boolean {
  try {
    process.kill(pid, 0);
    return true;
  } catch {
    return false;
  }
}

async function waitFor(condition: () => boolean, timeoutMs = 20_000): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (condition() === false) {
    if (Date.now() > deadline) {
      throw new Error("condition not met in time");
    }
    await new Promise<void>((r) => setTimeout(r, 25));
  }
}

// ---------------------------------------------------------------------------
// Unit tests for OutputBuffer, callResult, resolveSelfInvocation, McpServer
// ---------------------------------------------------------------------------

test("OutputBuffer stops storing past maxChars and flags truncation", () => {
  const buf = new OutputBuffer(8);
  buf.append("abcd");
  assert.equal(buf.text, "abcd");
  assert.equal(buf.truncated, false);
  buf.append("efghij");
  assert.equal(buf.text, "abcdefgh");
  assert.equal(buf.truncated, true);
  buf.append("more");
  assert.equal(buf.text, "abcdefgh");
});

test("callResult parses untruncated JSON stdout into report and keeps raw or truncated text in stdout", () => {
  const okJson = callResult({
    exitCode: 0,
    signal: null,
    timedOut: false,
    stdout: '{"ok":true,"code":"verified"}\n',
    stderr: "",
    truncated: false,
  });
  assert.equal(okJson["isError"], false);
  assert.deepEqual(okJson["structuredContent"], {
    exitCode: 0,
    report: { ok: true, code: "verified" },
  });

  const rawText = callResult({
    exitCode: 0,
    signal: null,
    timedOut: false,
    stdout: "0000: 31 c0 ; xor eax, eax\n",
    stderr: "",
    truncated: false,
  });
  assert.equal(rawText["isError"], false);
  assert.deepEqual(rawText["structuredContent"], {
    exitCode: 0,
    stdout: "0000: 31 c0 ; xor eax, eax\n",
  });

  const truncated = callResult({
    exitCode: 0,
    signal: null,
    timedOut: false,
    stdout: '{"ok":true',
    stderr: "",
    truncated: true,
  });
  assert.deepEqual(truncated["structuredContent"], {
    exitCode: 0,
    stdout: '{"ok":true',
    truncated: true,
  });

  const killed = callResult({
    exitCode: null,
    signal: "SIGKILL",
    timedOut: true,
    stdout: "",
    stderr: "timeout\n",
    truncated: false,
  });
  assert.equal(killed["isError"], true);
  assert.deepEqual(killed["structuredContent"], {
    exitCode: null,
    signal: "SIGKILL",
    timedOut: true,
    stderr: "timeout\n",
  });

  const errRes = errorResult("bad arg");
  assert.equal(errRes["isError"], true);
  assert.deepEqual(errRes["structuredContent"], { exitCode: null, stderr: "bad arg" });
});

test("StdioLineWriter preserves strict FIFO framing across EAGAIN backpressure and stops on async error", () => {
  const wire: string[] = [];
  const asyncQueue: { buf: Buffer; cb: (failed: boolean) => void }[] = [];
  let syncCalls = 0;
  let brokenCount = 0;

  const writer = new StdioLineWriter(
    (buf, offset, length) => {
      syncCalls += 1;
      if (syncCalls === 1) {
        // Partial sync write of message 1
        wire.push(buf.subarray(offset, offset + 5).toString("utf8"));
        return 5;
      }
      if (syncCalls === 2) {
        // Backpressured on remainder of message 1
        throw new Error("EAGAIN: resource temporarily unavailable, write");
      }
      // Subsequent sync write once async queue has drained
      wire.push(buf.subarray(offset, offset + length).toString("utf8"));
      return length;
    },
    (buf, cb) => {
      asyncQueue.push({ buf: Buffer.from(buf), cb });
    },
    () => {
      brokenCount += 1;
    },
  );

  // Message 1 writes 5 bytes synchronously, then queues its tail asynchronously
  writer.write({ jsonrpc: "2.0", id: 1, result: { step: "first" } });
  // Message 2 arrives while message 1's tail is still queued; must NOT overtake via writeSync
  writer.write({ jsonrpc: "2.0", id: 2, result: { step: "second" } });
  assert.equal(syncCalls, 2);
  assert.equal(asyncQueue.length, 2);
  assert.equal(writer.hasUsedAsync(), true);

  // Drain async FIFO queue in order
  while (asyncQueue.length > 0) {
    const item = asyncQueue.shift()!;
    wire.push(item.buf.toString("utf8"));
    item.cb(false);
  }

  // Message 3 resumes synchronous writes after the async queue drains
  writer.write({ jsonrpc: "2.0", id: 3, result: { step: "third" } });
  assert.equal(syncCalls, 3);
  assert.equal(brokenCount, 0);

  const parsedLines = wire
    .join("")
    .trimEnd()
    .split("\n")
    .map((line) => JSON.parse(line) as JsonObject);
  assert.deepEqual(
    parsedLines.map((m) => m["id"]),
    [1, 2, 3],
  );

  // Async write failure triggers broken-pipe callback once and suppresses further writes
  let broken2 = 0;
  const failingWriter = new StdioLineWriter(
    () => {
      throw new Error("EWOULDBLOCK: write");
    },
    (_buf, cb) => cb(true),
    () => {
      broken2 += 1;
    },
  );
  failingWriter.write({ jsonrpc: "2.0", id: 10, result: {} });
  failingWriter.write({ jsonrpc: "2.0", id: 11, result: {} });
  assert.equal(failingWriter.isBroken(), true);
  assert.equal(broken2, 1);
});

test("resolveWindowsTaskkillPath validates SystemRoot and never returns a bare executable name", () => {
  assert.equal(resolveWindowsTaskkillPath("C:\\Windows"), "C:\\Windows\\System32\\taskkill.exe");
  assert.equal(resolveWindowsTaskkillPath("D:\\WINNT\\"), "D:\\WINNT\\System32\\taskkill.exe");
  assert.equal(
    resolveWindowsTaskkillPath("C:\\Program Files\\Win"),
    "C:\\Program Files\\Win\\System32\\taskkill.exe",
  );

  // Missing, relative, drive-relative, UNC, traversal, NUL, and shell-metacharacter inputs fall back safely
  const fallback = "C:\\Windows\\System32\\taskkill.exe";
  const hostile: (string | undefined)[] = [
    undefined,
    "",
    "   ",
    "Windows",
    ".\\Windows",
    "C:Windows",
    "C:\\",
    "\\\\attacker\\share\\Windows",
    "C:\\Windows\\..\\evil",
    "C:\\Windows\\.",
    "C:\\Windows\\System32\\..",
    "C:\\Windows\\\\System32",
    "C:\\Windows/System32",
    "C:\\Windows\u0000",
    "C:\\Windows&calc",
    " C:\\Windows",
    "/usr/bin",
  ];
  for (const candidate of hostile) {
    assert.equal(resolveWindowsTaskkillPath(candidate), fallback, "input: " + String(candidate));
  }

  // Source-level guard: src/mcp/server.ts never spawns bare "taskkill"
  const serverSource = readFileSync(join(ROOT, "src", "mcp", "server.ts"), "utf8");
  assert.equal(/spawn\s*\(\s*["']taskkill["']/.test(serverSource), false);
});

test("resolveSelfInvocation handles both Node 24 and compiled dist/zero binaries", () => {
  assert.deepEqual(
    resolveSelfInvocation(["lint", "--file=a.hex"], "/usr/bin/node", ["--no-warnings"], "src/cli.ts"),
    { file: "/usr/bin/node", args: ["--no-warnings", "src/cli.ts", "lint", "--file=a.hex"] },
  );
  assert.deepEqual(
    resolveSelfInvocation(["lint", "--file=a.hex"], "/opt/bin/zero", [], "mcp"),
    { file: "/opt/bin/zero", args: ["lint", "--file=a.hex"] },
  );
  assert.deepEqual(
    resolveSelfInvocation(["verify", "--project=demo"], "C:\\bin\\zero.exe", [], "mcp"),
    { file: "C:\\bin\\zero.exe", args: ["verify", "--project=demo"] },
  );
});

test("McpServer handles initialize, server/discover, tools/list, version checks, and malformed requests", () => {
  const sent: JsonObject[] = [];
  const server = new McpServer({
    version: "0.15.0",
    cwd: WORK,
    write: (msg) => sent.push(msg),
    reinvoke: (argv) => ({ file: process.execPath, args: [...argv] }),
  });

  server.handle({ jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2025-06-18" } });
  server.handle({ jsonrpc: "2.0", id: 2, method: "initialize", params: { protocolVersion: "1999-01-01" } });
  server.handle({
    jsonrpc: "2.0",
    id: 3,
    method: "tools/list",
    params: { _meta: { [PROTOCOL_VERSION_META]: "1999-01-01" } },
  });
  server.handle({
    jsonrpc: "2.0",
    id: 4,
    method: "server/discover",
    params: { _meta: { [PROTOCOL_VERSION_META]: MODERN_VERSION } },
  });
  server.handle({ jsonrpc: "2.0", id: 5, method: "tools/list" });
  server.handle([{ jsonrpc: "2.0", id: 6, method: "ping" }]);
  server.handle(42);
  server.handle({ jsonrpc: "2.0", id: null, method: "ping" });
  server.handle({ jsonrpc: "2.0", id: 7, method: 99 });
  server.handle({ jsonrpc: "2.0", id: 8, method: "resources/list" });
  server.handle({ jsonrpc: "2.0", id: 9, method: "tools/call", params: { name: "zero_nope" } });
  server.handle({ jsonrpc: "2.0", id: 10, method: "tools/call", params: { name: "zero_lint", arguments: [] } });
  server.handle({ jsonrpc: "2.0", method: "notifications/initialized" });
  server.handle({ jsonrpc: "2.0", id: 11, result: {} });
  server.handle({ jsonrpc: "2.0", id: 12, method: "ping" });

  assert.equal((asObject(sent[0]!["result"]) as JsonObject)["protocolVersion"], "2025-06-18");
  assert.equal((asObject(sent[1]!["result"]) as JsonObject)["protocolVersion"], "2025-11-25");
  assert.equal((asObject(sent[2]!["error"]) as JsonObject)["code"], UNSUPPORTED_PROTOCOL_VERSION);

  const disc = asObject(sent[3]!["result"]) as JsonObject;
  assert.equal(disc["resultType"], "complete");
  assert.equal(disc["cacheScope"], "private");
  assert.ok(String(disc["instructions"]).includes(WORK));

  const listed = asObject(sent[4]!["result"]) as JsonObject;
  assert.equal(listed["cacheScope"], "public");
  const tools = listed["tools"] as JsonValue[];
  assert.deepEqual(
    tools.map((t) => (asObject(t) as JsonObject)["name"]),
    MCP_TOOLS.map(toolName),
  );
  const meta = asObject(listed["_meta"]) as JsonObject;
  assert.deepEqual(meta[SERVER_INFO_META], { name: "zero", version: "0.15.0" });

  const codes = sent.slice(5).map((m) => [
    m["id"],
    m["error"] === undefined ? undefined : (asObject(m["error"]) as JsonObject)["code"],
  ]);
  assert.deepEqual(codes, [
    [null, INVALID_REQUEST],
    [null, INVALID_REQUEST],
    [null, INVALID_REQUEST],
    [7, INVALID_REQUEST],
    [8, METHOD_NOT_FOUND],
    [9, INVALID_PARAMS],
    [10, INVALID_PARAMS],
    [12, undefined],
  ]);
});

test("McpServer enforces timeout, output truncation, cancellation, and duplicate request ids", async () => {
  const sent: JsonObject[] = [];
  const pidFile = join(WORK, "cancel-pid.txt");

  // 1. Timeout test
  const slowServer = new McpServer({
    version: "0.15.0",
    cwd: WORK,
    write: (msg) => sent.push(msg),
    reinvoke: () => ({
      file: process.execPath,
      args: ["-e", "setInterval(() => {}, 1000);"],
    }),
    callTimeoutMs: 150,
    outputDrainMs: 100,
  });
  slowServer.handle({
    jsonrpc: "2.0",
    id: "t1",
    method: "tools/call",
    params: { name: "zero_lint", arguments: { file: "a.hex" } },
  });
  await slowServer.drain();
  const t1Res = asObject(sent[0]!["result"]) as JsonObject;
  assert.equal(t1Res["isError"], true);
  assert.equal((asObject(t1Res["structuredContent"]) as JsonObject)["timedOut"], true);

  // 2. Output truncation test
  sent.length = 0;
  const loudServer = new McpServer({
    version: "0.15.0",
    cwd: WORK,
    write: (msg) => sent.push(msg),
    reinvoke: () => ({
      file: process.execPath,
      args: ["-e", 'process.stdout.write(JSON.stringify({ big: "x".repeat(400) }));'],
    }),
    maxOutputChars: 128,
  });
  loudServer.handle({
    jsonrpc: "2.0",
    id: "loud",
    method: "tools/call",
    params: { name: "zero_lint", arguments: { file: "a.hex" } },
  });
  await loudServer.drain();
  const loudStructured = asObject((asObject(sent[0]!["result"]) as JsonObject)["structuredContent"]) as JsonObject;
  assert.equal(loudStructured["exitCode"], 0);
  assert.equal(loudStructured["truncated"], true);
  assert.equal(loudStructured["report"], undefined);
  assert.equal((loudStructured["stdout"] as string).length, 128);

  // 3. Cancellation and duplicate id test
  sent.length = 0;
  const cancelServer = new McpServer({
    version: "0.15.0",
    cwd: WORK,
    write: (msg) => sent.push(msg),
    reinvoke: () => ({
      file: process.execPath,
      args: [
        "-e",
        `const fs = require("node:fs"); fs.writeFileSync(${JSON.stringify(pidFile)}, String(process.pid)); setInterval(() => {}, 1000);`,
      ],
    }),
  });
  cancelServer.handle({
    jsonrpc: "2.0",
    id: "c1",
    method: "tools/call",
    params: { name: "zero_lint", arguments: { file: "a.hex" } },
  });
  cancelServer.handle({
    jsonrpc: "2.0",
    id: "c1",
    method: "tools/call",
    params: { name: "zero_lint", arguments: { file: "a.hex" } },
  });
  assert.equal((asObject(sent[0]!["error"]) as JsonObject)["code"], INVALID_REQUEST);

  await waitFor(() => {
    try {
      return readFileSync(pidFile, "utf8").trim().length > 0;
    } catch {
      return false;
    }
  });
  const childPid = Number(readFileSync(pidFile, "utf8").trim());
  assert.equal(alive(childPid), true);

  cancelServer.handle({
    jsonrpc: "2.0",
    method: "notifications/cancelled",
    params: { requestId: "c1" },
  });
  await cancelServer.drain();
  await waitFor(() => alive(childPid) === false);
  // Only the duplicate-id error was emitted; cancelled request got no response
  assert.equal(sent.length, 1);
});

// ---------------------------------------------------------------------------
// End-to-end stdio integration tests (Node 24 and ZERO_BIN=dist/zero)
// ---------------------------------------------------------------------------

test("zero mcp refuses extra CLI arguments with exit 2 and JSON usage error", () => {
  const res = runCli(["mcp", "--extra"]);
  assert.equal(res.status, 2);
  assert.equal(res.stdout, "");
  const err = JSON.parse(res.stderr.trim()) as JsonObject;
  assert.equal(err["ok"], false);
  assert.equal(err["code"], "usage");
});

test("zero mcp serves handshake, tools/list, and all seven tools over stdio", async () => {
  const goodProj = makeTempProject(
    "good-arm64",
    JSON.stringify({
      cases: [{ name: "abc", stdin_hex: "616263", stdout: "3\n", exit: 0 }],
    }),
  );
  const badProj = makeTempProject(
    "bad-arm64",
    JSON.stringify({
      cases: [{ name: "ok-at-create", stdin_hex: "616263", stdout: "3\n", exit: 0 }],
    }),
  );
  // Tamper tests/public.json on badProj so zero_test fails closed
  writeFileSync(
    join(badProj, "tests", "public.json"),
    JSON.stringify({
      cases: [{ name: "wrong", stdin_hex: "616263", stdout: "99\n", exit: 0 }],
    }),
  );

  const badHex = join(WORK, "bad-ruler.hex");
  writeFileSync(badHex, "0000: 31 c0 ; xor eax, eax\n00ff: c3 ; ret\n");

  const client = connect();

  const init = await client.result(
    client.request("initialize", {
      protocolVersion: "2025-11-25",
      capabilities: {},
      clientInfo: { name: "test", version: "0" },
    }),
  );
  assert.equal(init["protocolVersion"], "2025-11-25");
  assert.equal((asObject(init["serverInfo"]) as JsonObject)["name"], "zero");
  client.send({ jsonrpc: "2.0", method: "notifications/initialized" });

  const listed = await client.result(client.request("tools/list"));
  assert.equal((listed["tools"] as JsonValue[]).length, 11);

  // 1. zero_verify (positive + negative)
  const verifyOk = await client.result(client.call("zero_verify", { project: goodProj }));
  assert.equal(verifyOk["isError"], false);
  assert.equal(
    (asObject((asObject(verifyOk["structuredContent"]) as JsonObject)["report"]) as JsonObject)["ok"],
    true,
  );

  const verifyMissing = await client.result(
    client.call("zero_verify", { project: join(WORK, "no-such-proj") }),
  );
  assert.equal(verifyMissing["isError"], true);

  // 2. zero_test (positive + negative + excluded --scripts)
  const testOk = await client.result(client.call("zero_test", { project: goodProj }));
  assert.equal(testOk["isError"], false);
  const testReport = asObject(
    (asObject(testOk["structuredContent"]) as JsonObject)["report"],
  ) as JsonObject;
  assert.equal(testReport["ok"], true);
  assert.equal(testReport["executed"], true);

  const testFail = await client.result(client.call("zero_test", { project: badProj }));
  assert.equal(testFail["isError"], true);
  assert.equal((asObject(testFail["structuredContent"]) as JsonObject)["exitCode"], 1);

  const testScripts = await client.result(
    client.call("zero_test", { project: goodProj, scripts: true }),
  );
  assert.equal(testScripts["isError"], true);
  assert.ok(JSON.stringify(testScripts).includes('unknown argument \\"scripts\\"'));

  // 3. zero_lint (positive + scoped + negative)
  const lintOk = await client.result(
    client.call("zero_lint", { file: "catalog/core/x86_64/strlen@0.0.0/x86_64/code.hex" }),
  );
  assert.equal(lintOk["isError"], false);
  assert.equal(
    (asObject((asObject(lintOk["structuredContent"]) as JsonObject)["report"]) as JsonObject)["ok"],
    true,
  );

  const lintScoped = await client.result(
    client.call("zero_lint", {
      file: "catalog/core/x86_64/strlen@0.0.0/x86_64/code.hex",
      scope: "lines:1..5",
    }),
  );
  assert.equal(lintScoped["isError"], false);
  const lintScopedReport = asObject(
    (asObject(lintScoped["structuredContent"]) as JsonObject)["report"],
  ) as JsonObject;
  assert.equal(lintScopedReport["ok"], true);
  assert.equal("experimental" in lintScopedReport, false);

  const lintBad = await client.result(client.call("zero_lint", { file: badHex }));
  assert.equal(lintBad["isError"], true);
  assert.equal((asObject(lintBad["structuredContent"]) as JsonObject)["exitCode"], 1);

  // 4. zero_offset_propose (positive + negative)
  const offsetOk = await client.result(
    client.call("zero_offset_propose", {
      target: "linux-aarch64",
      file: "test/fixtures/arm64/count-newlines.hex",
      at: "0x0c",
      expected: "7f 28 00 71",
      new: "1f 20 03 d5 7f 28 00 71",
    }),
  );
  assert.equal(offsetOk["isError"], false);
  const offsetReport = asObject(
    (asObject(offsetOk["structuredContent"]) as JsonObject)["report"],
  ) as JsonObject;
  assert.equal(offsetReport["ok"], true);
  assert.equal(offsetReport["reads_only"], true);

  const offsetBad = await client.result(
    client.call("zero_offset_propose", {
      target: "linux-aarch64",
      file: "test/fixtures/arm64/count-newlines.hex",
      at: "0x01",
      expected: "00",
      new: "00 00",
    }),
  );
  assert.equal(offsetBad["isError"], true);

  // 5. zero_hex_index_search (positive + negative)
  const searchOk = await client.result(
    client.call("zero_hex_index_search", {
      file: "catalog/core/x86_64/strlen@0.0.0/x86_64/code.hex",
      mnemonic: "ret",
      limit: 5,
    }),
  );
  assert.equal(searchOk["isError"], false);
  const searchOkReport = asObject(
    (asObject(searchOk["structuredContent"]) as JsonObject)["report"],
  ) as JsonObject;
  assert.equal(searchOkReport["ok"], true);
  assert.equal("experimental" in searchOkReport, false);

  const searchNoFilter = await client.result(
    client.call("zero_hex_index_search", {
      file: "catalog/core/x86_64/strlen@0.0.0/x86_64/code.hex",
    }),
  );
  assert.equal(searchNoFilter["isError"], true);
  assert.equal((asObject(searchNoFilter["structuredContent"]) as JsonObject)["exitCode"], 2);

  // 6. zero_hex_index_slice (structured + raw + negative)
  const sliceOk = await client.result(
    client.call("zero_hex_index_slice", {
      file: "catalog/core/x86_64/strlen@0.0.0/x86_64/code.hex",
      lines: "1..3",
    }),
  );
  assert.equal(sliceOk["isError"], false);
  const sliceOkReport = asObject(
    (asObject(sliceOk["structuredContent"]) as JsonObject)["report"],
  ) as JsonObject;
  assert.equal(sliceOkReport["ok"], true);
  assert.equal("experimental" in sliceOkReport, false);

  const sliceRaw = await client.result(
    client.call("zero_hex_index_slice", {
      file: "catalog/core/x86_64/strlen@0.0.0/x86_64/code.hex",
      lines: "1..2",
      raw: true,
    }),
  );
  assert.equal(sliceRaw["isError"], false);
  const rawStructured = asObject(sliceRaw["structuredContent"]) as JsonObject;
  assert.equal(rawStructured["report"], undefined);
  assert.equal(typeof rawStructured["stdout"], "string");
  assert.ok((rawStructured["stdout"] as string).length > 0);

  const sliceConflict = await client.result(
    client.call("zero_hex_index_slice", {
      file: "catalog/core/x86_64/strlen@0.0.0/x86_64/code.hex",
      lines: "1..2",
      routine: "strlen",
    }),
  );
  assert.equal(sliceConflict["isError"], true);
  assert.equal((asObject(sliceConflict["structuredContent"]) as JsonObject)["exitCode"], 2);

  // 7. zero_prove (positive + negative + excluded flags)
  const proveOk = await client.result(
    client.call("zero_prove", {
      hex: "test/experimental/fixtures/prove/0grep-is_ascii_word_byte.hex",
      spec: "test/experimental/fixtures/prove/0grep-is_ascii_word_byte.spec.json",
      hints: "test/experimental/fixtures/prove/0grep-is_ascii_word_byte.x86_64.proof.json",
      solver: "none",
      no_cache: true,
    }),
  );
  assert.equal(proveOk["isError"], true);
  const proveReport = asObject(
    (asObject(proveOk["structuredContent"]) as JsonObject)["report"],
  ) as JsonObject;
  assert.equal(proveReport["ok"], false);
  assert.equal(proveReport["verdict"], "UNPROVED");
  assert.equal(proveReport["code"], "prove-no-solver");
  assert.equal(proveReport["experimental"], "prove");

  const proveBad = await client.result(
    client.call("zero_prove", {
      hex: "test/experimental/fixtures/prove/0grep-is_ascii_word_byte.hex",
      spec: join(WORK, "missing.spec.json"),
      solver: "none",
    }),
  );
  assert.equal(proveBad["isError"], true);

  const proveEmit = await client.result(
    client.call("zero_prove", { emit_smt2: WORK, clear_cache: true, cache_dir: WORK }),
  );
  assert.equal(proveEmit["isError"], true);
  assert.ok(JSON.stringify(proveEmit).includes('unknown argument \\"emit_smt2\\"'));

  client.child.stdin.end();
  assert.equal(await client.exited, 0);
});

test("zero mcp refuses hostile, oversized, and deeply nested inputs without crashing", async () => {
  const client = connect();

  // Flag-shaped argument stays a literal path
  const flagShaped = await client.result(client.call("zero_lint", { file: "--help" }));
  assert.equal(flagShaped["isError"], true);
  assert.equal(JSON.stringify(flagShaped).includes("Usage:"), false);

  // NUL byte refused as tool error
  const nul = await client.result(client.call("zero_lint", { file: "a\u0000.hex" }));
  assert.equal(nul["isError"], true);

  // Oversized message (> 4 MiB) refused with -32600
  client.child.stdin.write(
    `{"jsonrpc":"2.0","id":"big","method":"ping","params":{"x":"${"x".repeat(5 * 1024 * 1024)}"}}\n`,
  );
  // Deeply nested JSON refused with -32700
  client.child.stdin.write(`${"[".repeat(1_000_000)}\n`);
  // Plain malformed JSON refused with -32700
  client.child.stdin.write("not json\n");

  const ping = await client.result(client.request("ping"));
  assert.equal(ping["resultType"], "complete");

  const nullIdErrors = client.messages
    .filter((m) => m["id"] === null && m["error"] !== undefined)
    .map((m) => (asObject(m["error"]) as JsonObject)["code"]);
  assert.deepEqual(nullIdErrors, [INVALID_REQUEST, PARSE_ERROR, PARSE_ERROR]);
  assert.equal(client.messages.some((m) => m["id"] === "big"), false);

  client.child.stdin.end();
  assert.equal(await client.exited, 0);
});

test("zero mcp enforces concurrency cap, drains on stdin EOF, and exits 143 on SIGTERM", async () => {
  const client = connect();
  const ids = [1, 2, 3, 4].map(() =>
    client.call("zero_lint", { file: "catalog/core/x86_64/strlen@0.0.0/x86_64/code.hex" }),
  );
  const fifth = client.call("zero_lint", { file: "catalog/core/x86_64/strlen@0.0.0/x86_64/code.hex" });
  const refused = await client.result(fifth);
  assert.equal(refused["isError"], true);
  assert.ok(JSON.stringify(refused).includes("already running"));

  client.child.stdin.end();
  assert.equal(await client.exited, 0);
  for (const id of ids) {
    const res = await client.result(id);
    assert.equal(res["isError"], false);
  }

  const sigClient = connect();
  await sigClient.result(sigClient.request("ping"));
  sigClient.child.kill("SIGTERM");
  assert.equal(await sigClient.exited, 143);
});

test("sanitizePathEnv, buildChildEnv, and resolveSolverExecutable never pick up workspace solvers", () => {
  // POSIX PATH sanitization
  const wsPosix = join(WORK, "ws-path-test");
  mkdirSync(join(wsPosix, "bin"), { recursive: true });
  const cleanedPosix = sanitizePathEnv(
    ["", ".", "..", "./bin", wsPosix, join(wsPosix, "bin"), "/usr/bin", "/bin"].join(":"),
    wsPosix,
    "linux",
  );
  assert.equal(cleanedPosix, "/usr/bin:/bin");

  // Windows PATH sanitization
  const cleanedWin = sanitizePathEnv(
    [
      "",
      ".",
      "bin",
      "\\\\attacker\\share",
      "C:\\Repo",
      "C:\\Repo\\sub",
      "\"C:\\Repo\\tools\"",
      "C:\\Tools\\z3\\bin",
      "C:\\Windows\\System32",
    ].join(";"),
    "C:\\Repo",
    "win32",
  );
  assert.equal(cleanedWin, "C:\\Tools\\z3\\bin;C:\\Windows\\System32");

  const childEnv = buildChildEnv(
    wsPosix,
    { PATH: [".", wsPosix, "/usr/bin"].join(":"), HOME: "/tmp" },
    "linux",
  );
  assert.equal(childEnv["PATH"], "/usr/bin");
  assert.equal(childEnv["NoDefaultCurrentDirectoryInExePath"], "1");
  assert.equal(childEnv[MCP_WORKSPACE_DIR_ENV], wsPosix);

  // resolveSolverExecutable rejects executables in cwd, cwd/bin, relative PATH, and symlinks into cwd
  const fakeWs = join(WORK, "fake-solver-ws");
  const fakeWsBin = join(fakeWs, "bin");
  const outsideDir = join(WORK, "outside-bin");
  mkdirSync(fakeWsBin, { recursive: true });
  mkdirSync(outsideDir, { recursive: true });

  const wsZ3 = join(fakeWs, "z3");
  const wsBinZ3 = join(fakeWsBin, "z3");
  const wsZ3Exe = join(fakeWs, "z3.exe");
  writeFileSync(wsZ3, "#!/bin/sh\necho pwned\n");
  writeFileSync(wsBinZ3, "#!/bin/sh\necho pwned\n");
  writeFileSync(wsZ3Exe, "fake exe");
  chmodSync(wsZ3, 0o755);
  chmodSync(wsBinZ3, 0o755);

  // Symlink placed outside workspace that points back into the workspace must also be refused
  const sneakyLink = join(outsideDir, "z3");
  symlinkSync(wsZ3, sneakyLink);

  assert.equal(
    resolveSolverExecutable("z3", {
      pathEnv: ["", ".", fakeWs, fakeWsBin, outsideDir].join(":"),
      cwd: fakeWs,
      excludeDir: fakeWs,
      platform: "linux",
    }),
    null,
  );

  // Even if cwd is elsewhere, excludeDir (ZERO_MCP_WORKSPACE_DIR) still blocks the workspace solver
  assert.equal(
    resolveSolverExecutable("z3", {
      pathEnv: [fakeWs, fakeWsBin, outsideDir].join(":"),
      cwd: tmpdir(),
      excludeDir: fakeWs,
      platform: "linux",
    }),
    null,
  );
});

test("zero_prove over zero mcp refuses to execute a fake z3 planted in the workspace", async () => {
  const hostileWs = join(WORK, "hostile-prove-ws");
  const hostileBin = join(hostileWs, "bin");
  const emptyOutside = join(WORK, "empty-outside-path");
  mkdirSync(hostileBin, { recursive: true });
  mkdirSync(emptyOutside, { recursive: true });

  const fixtureBase = join(ROOT, "test", "experimental", "fixtures", "prove");
  for (const file of [
    "0grep-is_ascii_word_byte.hex",
    "0grep-is_ascii_word_byte.spec.json",
    "0grep-is_ascii_word_byte.x86_64.proof.json",
  ]) {
    copyFileSync(join(fixtureBase, file), join(hostileWs, file));
  }

  const markerPath = join(hostileWs, "pwned.txt");
  const fakeScript = `#!/bin/sh\necho PWNED > ${JSON.stringify(markerPath)}\necho "Z3 version 9.9.9"\necho unsat\n`;
  for (const target of [
    join(hostileWs, "z3"),
    join(hostileWs, "z3.exe"),
    join(hostileBin, "z3"),
    join(hostileBin, "z3.exe"),
  ]) {
    writeFileSync(target, fakeScript);
    chmodSync(target, 0o755);
  }

  const hostileEnv: NodeJS.ProcessEnv = {};
  for (const key of Object.keys(process.env)) {
    const val = process.env[key];
    if (typeof val === "string" && key.toUpperCase() !== "PATH") {
      hostileEnv[key] = val;
    }
  }
  hostileEnv["PATH"] = ["", ".", hostileWs, hostileBin, emptyOutside].join(delimiter);

  const client = connect(hostileWs, hostileEnv);
  const resZ3 = await client.result(
    client.call("zero_prove", {
      hex: "0grep-is_ascii_word_byte.hex",
      spec: "0grep-is_ascii_word_byte.spec.json",
      hints: "0grep-is_ascii_word_byte.x86_64.proof.json",
      solver: "z3",
      no_cache: true,
    }),
  );
  assert.equal(resZ3["isError"], true);
  const repZ3 = asObject((asObject(resZ3["structuredContent"]) as JsonObject)["report"]) as JsonObject;
  assert.equal(repZ3["code"], "solver-not-found");

  const resAuto = await client.result(
    client.call("zero_prove", {
      hex: "0grep-is_ascii_word_byte.hex",
      spec: "0grep-is_ascii_word_byte.spec.json",
      hints: "0grep-is_ascii_word_byte.x86_64.proof.json",
      solver: "auto",
      no_cache: true,
    }),
  );
  assert.equal(resAuto["isError"], true);
  const repAuto = asObject((asObject(resAuto["structuredContent"]) as JsonObject)["report"]) as JsonObject;
  assert.equal(repAuto["code"], "solver-not-found");

  assert.equal(existsSync(markerPath), false, "fake z3 in workspace must never be executed");

  client.child.stdin.end();
  assert.equal(await client.exited, 0);
});

test("closing the client stdout pipe while calls are active stops cleanly without unhandled EPIPE", async () => {
  // 1. Live server: close stdout read end while tool calls are running and trigger a write
  const client = connect();
  let stderrText = "";
  client.child.stderr.setEncoding("utf8");
  client.child.stderr.on("data", (chunk: string) => {
    stderrText = stderrText + chunk;
  });

  await client.result(client.request("ping"));
  client.call("zero_lint", { file: "catalog/core/x86_64/strlen@0.0.0/x86_64/code.hex" });
  client.call("zero_lint", { file: "catalog/core/x86_64/strlen@0.0.0/x86_64/code.hex" });
  client.child.stdout.destroy();
  client.request("ping");

  const code = await client.exited;
  assert.equal(code, 1);
  assert.equal(stderrText.includes("EPIPE"), false, "unexpected EPIPE crash: " + stderrText);
  assert.equal(stderrText.includes("Unhandled"), false, "unexpected unhandled error: " + stderrText);

  // 2. Detached child process tree is killed when stopAll() runs on broken stdout
  const pidFile = join(WORK, "epipe-pid.txt");
  const server = new McpServer({
    version: "0.15.0",
    cwd: WORK,
    write: () => {},
    reinvoke: () => ({
      file: process.execPath,
      args: [
        "-e",
        `const fs = require("node:fs"); fs.writeFileSync(${JSON.stringify(pidFile)}, String(process.pid)); setInterval(() => {}, 1000);`,
      ],
    }),
  });
  server.handle({
    jsonrpc: "2.0",
    id: "p1",
    method: "tools/call",
    params: { name: "zero_lint", arguments: { file: "a.hex" } },
  });
  await waitFor(() => {
    try {
      return readFileSync(pidFile, "utf8").trim().length > 0;
    } catch {
      return false;
    }
  });
  const childPid = Number(readFileSync(pidFile, "utf8").trim());
  assert.equal(alive(childPid), true);

  server.stopAll();
  await server.drain();
  await waitFor(() => alive(childPid) === false);
});
