/**
 * `zero mcp`: a Model Context Protocol server over stdio.
 *
 * Each tool call spawns this same `zero` binary with validated `--flag=value`
 * arguments, bounded per-stream output capture, wall-clock timeout, concurrency
 * limits, and process-group cleanup on cancellation or shutdown.
 */
import { spawn, type ChildProcess } from "node:child_process";
import { realpathSync, writeSync } from "node:fs";
import { resolve } from "node:path";

import {
  INTERNAL_ERROR,
  INVALID_PARAMS,
  INVALID_REQUEST,
  MAX_MESSAGE_CHARS,
  METHOD_NOT_FOUND,
  MessageReader,
  RpcError,
  SUPPORTED_VERSIONS,
  TOOLS_TTL_MS,
  asObject,
  checkProtocolVersion,
  errorEnvelope,
  isValidRequestId,
  negotiateLegacyVersion,
  oversizedErrorEnvelope,
  parseErrorEnvelope,
  resultEnvelope,
  type JsonObject,
  type JsonRpcId,
  type JsonValue,
  type RequestId,
  type ServerInfo,
} from "./protocol.ts";
import { MCP_TOOLS, findTool, toolArgv, toolDefinition } from "./tools.ts";

export const SERVER_NAME = "zero";
export const MAX_OUTPUT_CHARS = 1 * 1024 * 1024;
export const MAX_CONCURRENT_CALLS = 4;
export const CALL_TIMEOUT_MS = 5 * 60 * 1000;
export const OUTPUT_DRAIN_MS = 2_000;

/** Collected output and exit status from one finished child process. */
export type CallOutput = {
  readonly exitCode: number | null;
  readonly signal: string | null;
  readonly timedOut: boolean;
  readonly stdout: string;
  readonly stderr: string;
  readonly truncated: boolean;
};

/** Executable and argument vector that re-invokes this `zero` binary. */
export type SelfInvocation = {
  readonly file: string;
  readonly args: string[];
};

export type ReinvokeFn = (argv: readonly string[]) => SelfInvocation;

export type McpServerOptions = {
  readonly version: string;
  readonly cwd: string;
  readonly write: (message: JsonObject) => void;
  readonly reinvoke: ReinvokeFn;
  readonly maxOutputChars?: number;
  readonly maxConcurrentCalls?: number;
  readonly callTimeoutMs?: number;
  readonly outputDrainMs?: number;
};

export const MCP_WORKSPACE_DIR_ENV = "ZERO_MCP_WORKSPACE_DIR";

function safeRealpath(target: string): string {
  try {
    return realpathSync(target);
  } catch {
    return target;
  }
}

function normalizeDirCompare(pathText: string, isWin: boolean): string {
  const unified = isWin ? pathText.replaceAll("/", "\\").toLowerCase() : pathText;
  let end = unified.length;
  const minLen = isWin && /^[a-z]:\\/.test(unified) ? 3 : 1;
  while (end > minLen && (unified.charAt(end - 1) === "\\" || unified.charAt(end - 1) === "/")) {
    end -= 1;
  }
  return unified.slice(0, end);
}

function isSameOrInsideDir(candidate: string, parentDir: string, isWin: boolean): boolean {
  const cand = normalizeDirCompare(candidate, isWin);
  const parent = normalizeDirCompare(parentDir, isWin);
  if (cand === parent) return true;
  const sep = isWin ? "\\" : "/";
  const prefix = parent.endsWith(sep) ? parent : parent + sep;
  return cand.startsWith(prefix);
}

/**
 * Filters a `PATH` string to retain only strict absolute directories outside `workspaceDir`.
 * Drops empty entries, relative paths, UNC paths, and any entry equal to or inside the workspace.
 */
export function sanitizePathEnv(
  pathValue: string,
  workspaceDir: string,
  platform: string = process.platform,
): string {
  const isWin = platform === "win32";
  const sep = isWin ? ";" : ":";
  const wsAbs = isWin ? workspaceDir : resolve(workspaceDir);
  const wsReal = safeRealpath(wsAbs);
  const entries = pathValue.split(sep);
  const kept: string[] = [];

  for (let i = 0; i < entries.length; i += 1) {
    let dir = (entries[i] as string).trim();
    if (isWin && dir.startsWith('"') && dir.endsWith('"') && dir.length >= 2) {
      dir = dir.slice(1, dir.length - 1).trim();
    }
    const isAbs = isWin ? /^[A-Za-z]:[\\/]/.test(dir) : dir.startsWith("/");
    if (isAbs === false) {
      continue;
    }
    const dirReal = safeRealpath(dir);
    if (isSameOrInsideDir(dir, wsAbs, isWin) || isSameOrInsideDir(dirReal, wsReal, isWin)) {
      continue;
    }
    kept.push(dir);
  }
  return kept.join(sep);
}

/**
 * Builds the environment passed to child `zero` processes spawned by `zero mcp`:
 * sanitizes `PATH` entries against the workspace directory, sets `ZERO_MCP_WORKSPACE_DIR`,
 * and sets `NoDefaultCurrentDirectoryInExePath=1` so Windows never searches cwd for helpers.
 */
export function buildChildEnv(
  workspaceDir: string,
  baseEnv: NodeJS.ProcessEnv = process.env,
  platform: string = process.platform,
): Record<string, string> {
  const out: Record<string, string> = {};
  const keys = Object.keys(baseEnv);
  for (let i = 0; i < keys.length; i += 1) {
    const key = keys[i] as string;
    const val = baseEnv[key];
    if (typeof val !== "string") {
      continue;
    }
    if (key.toUpperCase() === "PATH") {
      out[key] = sanitizePathEnv(val, workspaceDir, platform);
    } else {
      out[key] = val;
    }
  }
  out["NoDefaultCurrentDirectoryInExePath"] = "1";
  out[MCP_WORKSPACE_DIR_ENV] = workspaceDir;
  if (out["ZERO_OUTPUT"] === undefined || out["ZERO_OUTPUT"].trim().length === 0) {
    out["ZERO_OUTPUT"] = "full";
  }
  return out;
}

/**
 * Resolves how to spawn this same `zero` CLI under both Node 24 (`node src/cli.ts ...`)
 * and the standalone `scriptc --strict` binary (`dist/zero ...`).
 */
export function resolveSelfInvocation(
  argv: readonly string[],
  execPath: string = process.execPath,
  execArgv: readonly string[] = process.execArgv,
  entryArg: string | undefined = process.argv[1],
): SelfInvocation {
  const parts = execPath.split(/[\\/]/);
  const base = (parts[parts.length - 1] ?? "").toLowerCase();
  const isNode =
    base === "node" || base === "node.exe" || /^node\d+(\.exe)?$/.test(base);
  const args: string[] = [];
  if (isNode && entryArg !== undefined && entryArg !== "") {
    for (let i = 0; i < execArgv.length; i += 1) {
      args.push(execArgv[i] as string);
    }
    args.push(entryArg);
  }
  for (let i = 0; i < argv.length; i += 1) {
    args.push(argv[i] as string);
  }
  return { file: execPath, args };
}

/** Collects one text stream up to `maxChars`, marking truncation while allowing reads to drain. */
export class OutputBuffer {
  text = "";
  truncated = false;
  private readonly maxChars: number;

  constructor(maxChars: number = MAX_OUTPUT_CHARS) {
    this.maxChars = maxChars;
  }

  append(chunk: string): void {
    if (this.truncated || chunk.length === 0) {
      return;
    }
    const room = this.maxChars - this.text.length;
    if (chunk.length <= room) {
      this.text = this.text + chunk;
      return;
    }
    if (room > 0) {
      this.text = this.text + chunk.slice(0, room);
    }
    this.truncated = true;
  }
}

/**
 * Maps a finished child process output to an MCP `CallToolResult`.
 *
 * When stdout is untruncated and parses to a plain JSON object, it is returned under
 * `structuredContent.report` (omitting `stdout`). Otherwise raw text stays in `stdout`.
 */
export function callResult(output: CallOutput): JsonObject {
  const structured: JsonObject = { exitCode: output.exitCode };
  if (output.signal !== null) {
    structured["signal"] = output.signal;
  }
  if (output.timedOut) {
    structured["timedOut"] = true;
  }

  let report: JsonObject | null = null;
  if (output.truncated === false && output.stdout.trim() !== "") {
    try {
      const parsed = JSON.parse(output.stdout) as JsonValue;
      report = asObject(parsed);
    } catch {
      report = null;
    }
  }
  if (report !== null) {
    structured["report"] = report;
  } else if (output.stdout !== "") {
    structured["stdout"] = output.stdout;
  }

  if (output.stderr !== "") {
    structured["stderr"] = output.stderr;
  }
  if (output.truncated) {
    structured["truncated"] = true;
  }

  return {
    content: [{ type: "text", text: JSON.stringify(structured) }],
    structuredContent: structured,
    isError: output.exitCode !== 0,
  };
}

/** Builds a tool-level error result so an agent can inspect and fix invalid calls. */
export function errorResult(message: string): JsonObject {
  return {
    content: [{ type: "text", text: message }],
    structuredContent: { exitCode: null, stderr: message },
    isError: true,
  };
}

const WINDOWS_FALLBACK_SYSTEM_ROOT = "C:\\Windows";
const WINDOWS_TASKKILL_SUFFIX = "\\System32\\taskkill.exe";
const WINDOWS_SEGMENT_RE = /^[^<>:"|?*%&;/'\x00-\x1f\\]+$/;

/**
 * Resolves Windows `taskkill.exe` as an absolute path under `%SystemRoot%\System32`,
 * validating `SystemRoot` against relative, UNC, traversal, and control-character inputs
 * and falling back to `C:\Windows\System32\taskkill.exe`. Never resolves via PATH or cwd.
 */
export function resolveWindowsTaskkillPath(
  systemRoot: string | undefined = process.env["SystemRoot"] ?? process.env["SYSTEMROOT"],
): string {
  if (systemRoot === undefined || systemRoot.length < 4) {
    return WINDOWS_FALLBACK_SYSTEM_ROOT + WINDOWS_TASKKILL_SUFFIX;
  }
  if (systemRoot.trim() !== systemRoot) {
    return WINDOWS_FALLBACK_SYSTEM_ROOT + WINDOWS_TASKKILL_SUFFIX;
  }
  const normalized = systemRoot.endsWith("\\")
    ? systemRoot.slice(0, systemRoot.length - 1)
    : systemRoot;
  if (/^[A-Za-z]:\\/.test(normalized) === false) {
    return WINDOWS_FALLBACK_SYSTEM_ROOT + WINDOWS_TASKKILL_SUFFIX;
  }
  const rest = normalized.slice(3);
  if (rest.length === 0) {
    return WINDOWS_FALLBACK_SYSTEM_ROOT + WINDOWS_TASKKILL_SUFFIX;
  }
  const segments = rest.split("\\");
  for (let i = 0; i < segments.length; i += 1) {
    const seg = segments[i] as string;
    if (seg.length === 0 || seg === "." || seg === ".." || WINDOWS_SEGMENT_RE.test(seg) === false) {
      return WINDOWS_FALLBACK_SYSTEM_ROOT + WINDOWS_TASKKILL_SUFFIX;
    }
  }
  return normalized + WINDOWS_TASKKILL_SUFFIX;
}

/**
 * Stops a child and every process it spawned: its process group on POSIX (even after
 * the child itself has exited) and its process tree on Windows via absolute `taskkill.exe`.
 */
export function killTree(child: ChildProcess): void {
  const pid = child.pid;
  if (pid === undefined || pid <= 0) {
    return;
  }
  if (
    process.platform === "win32" &&
    (child.exitCode !== null || child.signalCode !== null)
  ) {
    return;
  }
  try {
    if (process.platform === "win32") {
      const taskkillPath = resolveWindowsTaskkillPath();
      const system32Dir = taskkillPath.slice(0, taskkillPath.length - "\\taskkill.exe".length);
      const killer = spawn(taskkillPath, ["/pid", String(pid), "/T", "/F"], {
        cwd: system32Dir,
        stdio: "ignore",
        windowsHide: true,
      });
      killer.on("error", () => {
        try {
          child.kill();
        } catch {
          // ignore already-exited child
        }
      });
    } else {
      process.kill(-pid, "SIGKILL");
    }
  } catch {
    try {
      child.kill("SIGKILL");
    } catch {
      // ignore already-exited child
    }
  }
}

type RunningCall = {
  child: ChildProcess | null;
  cancelled: boolean;
};

/** Protocol state and process supervision for one `zero mcp` server instance. */
export class McpServer {
  private readonly info: ServerInfo;
  private readonly cwd: string;
  private readonly write: (message: JsonObject) => void;
  private readonly reinvoke: ReinvokeFn;
  private readonly maxOutputChars: number;
  private readonly maxConcurrentCalls: number;
  private readonly callTimeoutMs: number;
  private readonly outputDrainMs: number;
  private readonly running: Map<string, RunningCall> = new Map<string, RunningCall>();
  private readonly idle: (() => void)[] = [];
  private stopped = false;

  constructor(options: McpServerOptions) {
    this.info = { name: SERVER_NAME, version: options.version };
    this.cwd = options.cwd;
    this.write = options.write;
    this.reinvoke = options.reinvoke;
    this.maxOutputChars = options.maxOutputChars ?? MAX_OUTPUT_CHARS;
    this.maxConcurrentCalls = options.maxConcurrentCalls ?? MAX_CONCURRENT_CALLS;
    this.callTimeoutMs = options.callTimeoutMs ?? CALL_TIMEOUT_MS;
    this.outputDrainMs = options.outputDrainMs ?? OUTPUT_DRAIN_MS;
  }

  private instructions(): string {
    return (
      "zero verifies, proves, tests, lints, searches, slices, and computes offset proposals " +
      "for zerolang machine-code programs without generating or modifying bytes. " +
      "Use zero_hex_index_search and zero_hex_index_slice to inspect large .hex files selectively, " +
      "zero_lint to check rulers, branches, and comments, zero_offset_propose to preview displacement " +
      "updates before a length-changing edit, zero_verify and zero_test to check a project and run " +
      "its declarative public cases, and zero_prove for SMT functional or side-channel proofs. " +
      "Relative paths resolve against " +
      this.cwd +
      "."
    );
  }

  /** Handles one parsed JSON-RPC message. */
  handle(parsed: JsonValue): void {
    const message = asObject(parsed);
    if (message === null) {
      this.respondError(
        null,
        new RpcError(INVALID_REQUEST, "Invalid Request: expected one JSON-RPC object"),
      );
      return;
    }

    const method = message["method"];
    const id = message["id"];
    if (
      method === undefined &&
      (message["result"] !== undefined || message["error"] !== undefined)
    ) {
      return;
    }

    const params = asObject(message["params"]) ?? {};
    if (id === undefined) {
      if (method === "notifications/cancelled") {
        this.cancel(params["requestId"]);
      }
      return;
    }

    if (isValidRequestId(id) === false) {
      this.respondError(
        null,
        new RpcError(INVALID_REQUEST, "Invalid Request: id must be a string or number"),
      );
      return;
    }

    if (typeof method !== "string") {
      this.respondError(
        id,
        new RpcError(INVALID_REQUEST, "Invalid Request: method must be a string"),
      );
      return;
    }

    try {
      checkProtocolVersion(method, params);
      if (method === "tools/call") {
        this.startCall(id, params);
        return;
      }
      this.respond(id, this.result(method, params));
    } catch (error) {
      if (error instanceof RpcError) {
        this.respondError(id, error);
      } else {
        const msg = error instanceof Error ? error.message : String(error);
        this.respondError(id, new RpcError(INTERNAL_ERROR, msg));
      }
    }
  }

  /** Resolves once every running tool call has settled. */
  drain(): Promise<void> {
    return new Promise<void>((resolveIdle) => {
      if (this.running.size === 0) {
        resolveIdle();
      } else {
        this.idle.push(resolveIdle);
      }
    });
  }

  /** Stops every running tool call and its child process tree. */
  stopAll(): void {
    this.stopped = true;
    for (const call of this.running.values()) {
      call.cancelled = true;
      if (call.child !== null) {
        killTree(call.child);
      }
    }
  }

  private result(method: string, params: JsonObject): JsonObject {
    if (method === "initialize") {
      return {
        protocolVersion: negotiateLegacyVersion(params["protocolVersion"]),
        capabilities: { tools: {} },
        serverInfo: { name: this.info.name, version: this.info.version },
        instructions: this.instructions(),
      };
    }
    if (method === "server/discover") {
      const supported: JsonValue[] = [];
      for (let i = 0; i < SUPPORTED_VERSIONS.length; i += 1) {
        supported.push(SUPPORTED_VERSIONS[i] as string);
      }
      return {
        supportedVersions: supported,
        capabilities: { tools: {} },
        instructions: this.instructions(),
        ttlMs: TOOLS_TTL_MS,
        cacheScope: "private",
      };
    }
    if (method === "ping") {
      return {};
    }
    if (method === "tools/list") {
      const tools: JsonValue[] = [];
      for (let i = 0; i < MCP_TOOLS.length; i += 1) {
        tools.push(toolDefinition(MCP_TOOLS[i]!));
      }
      return {
        tools,
        ttlMs: TOOLS_TTL_MS,
        cacheScope: "public",
      };
    }
    throw new RpcError(METHOD_NOT_FOUND, "Method not found: " + method);
  }

  private startCall(id: RequestId, params: JsonObject): void {
    if (this.stopped) {
      return;
    }
    const name = params["name"];
    if (typeof name !== "string") {
      throw new RpcError(INVALID_PARAMS, "tools/call needs a tool name");
    }
    const spec = findTool(name);
    if (spec === null) {
      throw new RpcError(INVALID_PARAMS, "Unknown tool: " + name);
    }

    const given = params["arguments"];
    const args: JsonObject | null =
      given === undefined || given === null ? {} : asObject(given);
    if (args === null) {
      throw new RpcError(INVALID_PARAMS, "tool arguments must be an object");
    }

    const key = JSON.stringify(id);
    if (this.running.has(key)) {
      throw new RpcError(INVALID_REQUEST, "request id " + key + " is already running");
    }
    if (this.running.size >= this.maxConcurrentCalls) {
      this.respond(
        id,
        errorResult(
          String(this.maxConcurrentCalls) +
            " tool calls are already running, retry when one finishes",
        ),
      );
      return;
    }

    let argv: string[];
    try {
      argv = toolArgv(spec, args);
    } catch (error) {
      const msg = error instanceof Error ? error.message : String(error);
      this.respond(id, errorResult(msg));
      return;
    }

    const call: RunningCall = { child: null, cancelled: false };
    this.running.set(key, call);
    void this.runCall(argv, call).then((result) => {
      this.running.delete(key);
      if (call.cancelled === false) {
        this.respond(id, result);
      }
      if (this.running.size === 0) {
        const waiters = this.idle.splice(0, this.idle.length);
        for (let i = 0; i < waiters.length; i += 1) {
          (waiters[i] as () => void)();
        }
      }
    });
  }

  private runCall(argv: readonly string[], call: RunningCall): Promise<JsonObject> {
    return new Promise<JsonObject>((resolveResult) => {
      const invocation = this.reinvoke(argv);
      let child: ChildProcess;
      try {
        child = spawn(invocation.file, invocation.args, {
          cwd: this.cwd,
          env: buildChildEnv(this.cwd),
          stdio: ["ignore", "pipe", "pipe"],
          detached: process.platform !== "win32",
          windowsHide: true,
        });
      } catch (error) {
        const msg = error instanceof Error ? error.message : String(error);
        resolveResult(errorResult("cannot start zero: " + msg));
        return;
      }

      call.child = child;
      const stdout = new OutputBuffer(this.maxOutputChars);
      const stderr = new OutputBuffer(this.maxOutputChars);
      const outDecoder = new TextDecoder();
      const errDecoder = new TextDecoder();
      let timedOut = false;

      const timer = setTimeout(() => {
        timedOut = true;
        killTree(child);
      }, this.callTimeoutMs);

      if (child.stdout !== null) {
        child.stdout.on("data", (chunk: Buffer) => {
          stdout.append(outDecoder.decode(chunk, { stream: true }));
        });
      }
      if (child.stderr !== null) {
        child.stderr.on("data", (chunk: Buffer) => {
          stderr.append(errDecoder.decode(chunk, { stream: true }));
        });
      }

      let drainTimer: ReturnType<typeof setTimeout> | null = null;
      let settled = false;

      const settle = (result: JsonObject): void => {
        if (settled) {
          return;
        }
        settled = true;
        clearTimeout(timer);
        if (drainTimer !== null) {
          clearTimeout(drainTimer);
        }
        resolveResult(result);
      };

      const finish = (exitCode: number | null, signal: string | null): void => {
        stdout.append(outDecoder.decode());
        stderr.append(errDecoder.decode());
        settle(
          callResult({
            exitCode,
            signal,
            timedOut,
            stdout: stdout.text,
            stderr: stderr.text,
            truncated: stdout.truncated || stderr.truncated,
          }),
        );
      };

      child.on("error", (error: Error) => {
        settle(errorResult("cannot start zero: " + error.message));
      });

      child.on("exit", (exitCode: number | null, signal: string | null) => {
        clearTimeout(timer);
        drainTimer = setTimeout(() => {
          if (child.stdout !== null) {
            child.stdout.pause();
          }
          if (child.stderr !== null) {
            child.stderr.pause();
          }
          finish(exitCode, signal);
        }, this.outputDrainMs);
      });

      child.on("close", (exitCode: number | null, signal: string | null) => {
        finish(exitCode, signal);
      });
    });
  }

  private cancel(requestId: JsonValue | undefined): void {
    if (isValidRequestId(requestId) === false) {
      return;
    }
    const call = this.running.get(JSON.stringify(requestId));
    if (call === undefined) {
      return;
    }
    call.cancelled = true;
    if (call.child !== null) {
      killTree(call.child);
    }
  }

  private respond(id: RequestId, result: JsonObject): void {
    this.write(resultEnvelope(id, result, this.info));
  }

  private respondError(id: JsonRpcId, error: RpcError): void {
    this.write(errorEnvelope(id, error));
  }
}

/** Attaches an error listener to a stdio stream so a broken pipe stops child trees cleanly. */
function onStreamError( // scriptc-allow SC6107 — Node's stdio stream typings leave on("error") untyped
  stream: NodeJS.WriteStream | NodeJS.ReadStream,
  handler: () => void,
): void {
  stream.on("error", () => {
    handler();
  });
}

export type SyncWriteChunkFn = (buf: Buffer, offset: number, length: number) => number;
export type AsyncWriteBufFn = (buf: Buffer, cb: (failed: boolean) => void) => void;

/**
 * Writes newline-delimited JSON-RPC frames to stdout synchronously for immediate EPIPE
 * detection, switching to ordered async queuing whenever the pipe reports EAGAIN/EWOULDBLOCK
 * so subsequent messages never overtake an asynchronously queued response tail.
 */
export class StdioLineWriter {
  private broken = false;
  private asyncPending = 0;
  private usedAsync = false;
  private readonly writeSyncChunk: SyncWriteChunkFn;
  private readonly writeAsyncBuf: AsyncWriteBufFn;
  private readonly onBroken: () => void;

  constructor(
    writeSyncChunk: SyncWriteChunkFn,
    writeAsyncBuf: AsyncWriteBufFn,
    onBroken: () => void,
  ) {
    this.writeSyncChunk = writeSyncChunk;
    this.writeAsyncBuf = writeAsyncBuf;
    this.onBroken = onBroken;
  }

  hasUsedAsync(): boolean {
    return this.usedAsync;
  }

  isBroken(): boolean {
    return this.broken;
  }

  markBroken(): void {
    if (this.broken) {
      return;
    }
    this.broken = true;
    this.onBroken();
  }

  private queueAsync(buf: Buffer): void {
    this.usedAsync = true;
    this.asyncPending += 1;
    try {
      this.writeAsyncBuf(buf, (failed: boolean) => {
        if (this.asyncPending > 0) {
          this.asyncPending -= 1;
        }
        if (failed) {
          this.markBroken();
        }
      });
    } catch {
      if (this.asyncPending > 0) {
        this.asyncPending -= 1;
      }
      this.markBroken();
    }
  }

  write(message: JsonObject): void {
    if (this.broken) {
      return;
    }
    const payload = Buffer.from(JSON.stringify(message) + "\n", "utf8");
    if (this.asyncPending > 0) {
      this.queueAsync(payload);
      return;
    }
    let written = 0;
    while (written < payload.length) {
      try {
        const n = this.writeSyncChunk(payload, written, payload.length - written);
        if (n <= 0) {
          this.markBroken();
          return;
        }
        written += n;
      } catch (error) {
        const msg = error instanceof Error ? error.message : String(error);
        if (msg.indexOf("EINTR") >= 0) {
          continue;
        }
        if (msg.indexOf("EAGAIN") >= 0 || msg.indexOf("EWOULDBLOCK") >= 0) {
          this.queueAsync(payload.subarray(written));
          return;
        }
        this.markBroken();
        return;
      }
    }
  }
}

/**
 * Serves MCP over stdin and stdout until stdin ends, drains running calls, and exits
 * once stdout has flushed. SIGTERM, SIGINT, and a broken stdout pipe stop every running
 * child process tree first so detached tool processes are never left unsupervised.
 */
export function serveMcp(version: string): Promise<number> {
  let onBrokenPipe: () => void = () => {};

  const lineWriter = new StdioLineWriter(
    (buf, offset, length) => writeSync(1, buf, offset, length),
    (buf, cb) => {
      process.stdout.write(buf, (err?: Error | null) => {
        cb(err !== undefined && err !== null);
      });
    },
    () => onBrokenPipe(),
  );

  const writeMessage = (message: JsonObject): void => {
    lineWriter.write(message);
  };

  const server = new McpServer({
    version,
    cwd: process.cwd(),
    write: writeMessage,
    reinvoke: (argv) => resolveSelfInvocation(argv),
  });

  const reader = new MessageReader(
    (line) => {
      let message: JsonValue;
      try {
        message = JSON.parse(line) as JsonValue;
      } catch (error) {
        const msg = error instanceof Error ? error.message : String(error);
        writeMessage(parseErrorEnvelope(msg));
        return;
      }
      server.handle(message);
    },
    () => {
      writeMessage(oversizedErrorEnvelope(MAX_MESSAGE_CHARS));
    },
    MAX_MESSAGE_CHARS,
  );

  return new Promise<number>(() => {
    const decoder = new TextDecoder();
    let ended = false;
    let drained = false;

    const finish = (): void => {
      if (ended) {
        return;
      }
      ended = true;
      reader.push(decoder.decode());
      reader.end();
      void server.drain().then(() => {
        drained = true;
        const status = typeof process.exitCode === "number" ? process.exitCode : 0;
        if (lineWriter.isBroken() || lineWriter.hasUsedAsync() === false) {
          process.exit(status);
          return;
        }
        try {
          process.stdout.write("", () => {
            process.exit(status);
          });
        } catch {
          process.exit(status);
        }
      });
    };

    const stop = (status: number): void => {
      server.stopAll();
      process.exitCode = status;
      process.stdin.destroy();
      finish();
    };

    onBrokenPipe = (): void => {
      if (drained) {
        process.exit(1);
        return;
      }
      stop(1);
    };

    onStreamError(process.stdout, () => lineWriter.markBroken());
    onStreamError(process.stdin, () => stop(1));

    process.stdin.on("data", (chunk: Buffer) => {
      if (ended) {
        return;
      }
      reader.push(decoder.decode(chunk, { stream: true }));
    });

    process.once("SIGTERM", () => stop(143));
    process.once("SIGINT", () => stop(130));
    process.stdin.on("end", finish);
  });
}
