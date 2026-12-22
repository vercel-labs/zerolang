/**
 * Unit and CLI-contract tests for `src/mcp/protocol.ts` and `src/mcp/tools.ts`.
 *
 * Exercises framing, protocol version checks, envelopes, tool schema invariants,
 * safety exclusions, argument translation, negative validation, and live CLI
 * acceptance of generated argv against both Node 24 and `dist/zero`.
 */
import assert from "node:assert/strict";
import { test } from "node:test";

import {
  INVALID_REQUEST,
  LEGACY_VERSIONS,
  MAX_MESSAGE_CHARS,
  MODERN_VERSION,
  MessageReader,
  PARSE_ERROR,
  PROTOCOL_VERSION_META,
  RpcError,
  SERVER_INFO_META,
  SUPPORTED_VERSIONS,
  UNSUPPORTED_PROTOCOL_VERSION,
  asObject,
  checkProtocolVersion,
  errorEnvelope,
  isValidRequestId,
  negotiateLegacyVersion,
  oversizedErrorEnvelope,
  parseErrorEnvelope,
  resultEnvelope,
  type JsonObject,
  type JsonValue,
} from "../src/mcp/protocol.ts";
import {
  MCP_TOOLS,
  findTool,
  outputSchema,
  toolArgv,
  toolDefinition,
  toolName,
  type McpOptionSpec,
  type McpToolSpec,
} from "../src/mcp/tools.ts";
import { runCli } from "./harness.ts";

function requireTool(name: string): McpToolSpec {
  const found = findTool(name);
  assert.notEqual(found, null, "expected tool " + name);
  return found as McpToolSpec;
}

// ---------------------------------------------------------------------------
// Protocol framing, version checks, and JSON-RPC envelopes
// ---------------------------------------------------------------------------

test("MessageReader splits newline and CRLF messages across chunk boundaries", () => {
  const lines: string[] = [];
  let oversized = 0;
  const reader = new MessageReader(
    (line) => lines.push(line),
    () => {
      oversized += 1;
    },
    64,
  );
  reader.push('{"id":1}\n\n{"id":');
  reader.push('2}\r\n   \n{"id":3}');
  reader.end();

  assert.equal(oversized, 0);
  assert.deepEqual(lines, ['{"id":1}', '{"id":2}\r', '{"id":3}']);
});

test("MessageReader refuses an oversized message without buffering and keeps serving", () => {
  const lines: string[] = [];
  let oversized = 0;
  const reader = new MessageReader(
    (line) => lines.push(line),
    () => {
      oversized += 1;
    },
    32,
  );
  reader.push('{"id":1}\n{"id":"');
  reader.push("x".repeat(40));
  reader.push("y".repeat(40));
  reader.push('"}\n{"id":3}\n');
  reader.end();

  assert.equal(oversized, 1);
  assert.deepEqual(lines, ['{"id":1}', '{"id":3}']);
});

test("negotiateLegacyVersion echoes supported legacy versions and falls back to 2025-11-25", () => {
  for (const version of LEGACY_VERSIONS) {
    assert.equal(negotiateLegacyVersion(version), version);
  }
  assert.equal(negotiateLegacyVersion("1999-01-01"), "2025-11-25");
  assert.equal(negotiateLegacyVersion(undefined), "2025-11-25");
  assert.equal(negotiateLegacyVersion(42), "2025-11-25");
});

test("checkProtocolVersion allows initialize and modern version, refuses unknown modern version", () => {
  assert.doesNotThrow(() => checkProtocolVersion("tools/list", {}));
  assert.doesNotThrow(() =>
    checkProtocolVersion("initialize", {
      _meta: { [PROTOCOL_VERSION_META]: "1999-01-01" },
    }),
  );
  assert.doesNotThrow(() =>
    checkProtocolVersion("tools/list", {
      _meta: { [PROTOCOL_VERSION_META]: MODERN_VERSION },
    }),
  );
  assert.throws(
    () =>
      checkProtocolVersion("tools/list", {
        _meta: { [PROTOCOL_VERSION_META]: "1999-01-01" },
      }),
    (err: unknown) => {
      assert.ok(err instanceof RpcError);
      assert.equal(err.code, UNSUPPORTED_PROTOCOL_VERSION);
      const data = asObject(err.data);
      assert.notEqual(data, null);
      assert.equal((data as JsonObject)["requested"], "1999-01-01");
      assert.deepEqual((data as JsonObject)["supported"], [...SUPPORTED_VERSIONS]);
      return true;
    },
  );
});

test("asObject and isValidRequestId validate JSON-RPC shapes", () => {
  assert.equal(asObject(null), null);
  assert.equal(asObject(undefined), null);
  assert.equal(asObject([]), null);
  assert.equal(asObject("str"), null);
  assert.equal(asObject(123), null);
  assert.deepEqual(asObject({ a: 1 }), { a: 1 });

  assert.equal(isValidRequestId(1), true);
  assert.equal(isValidRequestId("req-1"), true);
  assert.equal(isValidRequestId(null), false);
  assert.equal(isValidRequestId(undefined), false);
  assert.equal(isValidRequestId(true), false);
  assert.equal(isValidRequestId({}), false);
});

test("resultEnvelope and errorEnvelope match scriptc MCP response shapes", () => {
  const ok = resultEnvelope(7, { tools: [] }, { name: "zero", version: "0.15.0" });
  assert.deepEqual(ok, {
    jsonrpc: "2.0",
    id: 7,
    result: {
      tools: [],
      resultType: "complete",
      _meta: {
        [SERVER_INFO_META]: { name: "zero", version: "0.15.0" },
      },
    },
  });

  const err = errorEnvelope("e1", new RpcError(-32602, "Unknown tool", { name: "bad" }));
  assert.deepEqual(err, {
    jsonrpc: "2.0",
    id: "e1",
    error: { code: -32602, message: "Unknown tool", data: { name: "bad" } },
  });

  const parseErr = parseErrorEnvelope("unexpected token");
  assert.equal((asObject(parseErr["error"]) as JsonObject)["code"], PARSE_ERROR);
  assert.equal(parseErr["id"], null);

  const bigErr = oversizedErrorEnvelope();
  assert.equal((asObject(bigErr["error"]) as JsonObject)["code"], INVALID_REQUEST);
  assert.ok(String((asObject(bigErr["error"]) as JsonObject)["message"]).includes(String(MAX_MESSAGE_CHARS)));
});

// ---------------------------------------------------------------------------
// Tool registry invariants and safety exclusions
// ---------------------------------------------------------------------------

test("MCP_TOOLS defines the seven expected tools with unique portable names", () => {
  const names = MCP_TOOLS.map(toolName);
  assert.deepEqual(names, [
    "zero_verify",
    "zero_prove",
    "zero_test",
    "zero_lint",
    "zero_offset_propose",
    "zero_hex_index_search",
    "zero_hex_index_slice",
  ]);
  assert.equal(new Set(names).size, names.length);
  for (const name of names) {
    assert.match(name, /^[a-zA-Z0-9_]{1,64}$/);
    assert.notEqual(findTool(name), null);
  }
  assert.equal(findTool("zero_nonexistent"), null);
});

test("every tool definition has closed inputSchema, shared outputSchema, and readOnly annotations", () => {
  const sharedOut = outputSchema();
  assert.equal(sharedOut["additionalProperties"], false);
  assert.deepEqual(sharedOut["required"], ["exitCode"]);

  for (const spec of MCP_TOOLS) {
    const def = toolDefinition(spec);
    assert.equal(def["name"], toolName(spec));
    assert.equal(def["title"], spec.title);
    assert.deepEqual(def["outputSchema"], sharedOut);
    assert.deepEqual(def["annotations"], { readOnlyHint: true, openWorldHint: false });

    const input = asObject(def["inputSchema"]) as JsonObject;
    assert.equal(input["type"], "object");
    assert.equal(input["additionalProperties"], false);

    const props = asObject(input["properties"]) as JsonObject;
    const propNames = Object.keys(props);
    assert.equal(propNames.length, spec.options.length);
    for (const propName of propNames) {
      assert.match(propName, /^[a-z][a-z0-9_]*$/);
      assert.notEqual(propName, "json", "server owns --json on " + spec.name);
    }

    const required = input["required"];
    if (required !== undefined) {
      assert.ok(Array.isArray(required));
      for (const req of required) {
        assert.equal(typeof req, "string");
        assert.ok(propNames.includes(req as string), "missing required prop " + String(req));
      }
    }
  }
});

test("excluded execution and file-writing flags are absent from tool schemas", () => {
  const testProps = Object.keys(
    asObject((asObject(toolDefinition(requireTool("zero_test"))["inputSchema"]) as JsonObject)["properties"]) as JsonObject,
  );
  assert.equal(testProps.includes("scripts"), false);
  assert.equal(testProps.includes("dir"), false);
  assert.equal(testProps.includes("timeout_ms"), false);

  const proveProps = Object.keys(
    asObject((asObject(toolDefinition(requireTool("zero_prove"))["inputSchema"]) as JsonObject)["properties"]) as JsonObject,
  );
  assert.equal(proveProps.includes("emit_smt2"), false);
  assert.equal(proveProps.includes("clear_cache"), false);
  assert.equal(proveProps.includes("cache_dir"), false);
});

// ---------------------------------------------------------------------------
// Argument translation and negative validation
// ---------------------------------------------------------------------------

test("toolArgv builds expected argv for all seven tools and handles experimental opt-ins", () => {
  assert.deepEqual(
    toolArgv(requireTool("zero_verify"), {
      project: "demo",
      layout: "standalone",
      max_bss_bytes: 2_097_152,
      cet: "required",
      require_guard_gaps: true,
      full: false,
      source: null,
    }),
    [
      "verify",
      "--project=demo",
      "--layout=standalone",
      "--max-bss-bytes=2097152",
      "--cet=required",
      "--require-guard-gaps",
    ],
  );

  assert.deepEqual(
    toolArgv(requireTool("zero_prove"), {
      target: "linux-x86_64",
      hex: "a.hex",
      spec: "a.spec.json",
      solver: "none",
      timeout_ms: 5000,
      rlimit: 10000,
      jobs: 2,
      no_cache: true,
      smt_only: false,
      fragment_exit: ["0x10", "-4"],
    }),
    [
      "--experimental=prove",
      "prove",
      "--target=linux-x86_64",
      "--hex=a.hex",
      "--spec=a.spec.json",
      "--solver=none",
      "--timeout-ms=5000",
      "--rlimit=10000",
      "--jobs=2",
      "--no-cache",
      "--fragment-exit=0x10",
      "--fragment-exit=-4",
    ],
  );

  assert.deepEqual(
    toolArgv(requireTool("zero_test"), { project: "demo", range: "leaf_main" }),
    ["test", "--project=demo", "--range=leaf_main"],
  );

  assert.deepEqual(
    toolArgv(requireTool("zero_lint"), { file: "a.hex", base: "0x1000", scope: null }),
    ["lint", "--file=a.hex", "--base=0x1000"],
  );

  assert.deepEqual(
    toolArgv(requireTool("zero_lint"), { file: "a.hex", scope: "lines:1..10" }),
    ["--experimental=hex-index", "lint", "--file=a.hex", "--scope=lines:1..10"],
  );

  assert.deepEqual(
    toolArgv(requireTool("zero_offset_propose"), {
      project: "demo",
      range: "leaf_main",
      at: "0x02",
      expected: "48 85 f6",
      new: "48 85 f6 90",
    }),
    [
      "offset",
      "propose",
      "--json",
      "--project=demo",
      "--range=leaf_main",
      "--at=0x02",
      "--expected=48 85 f6",
      "--new=48 85 f6 90",
    ],
  );

  assert.deepEqual(
    toolArgv(requireTool("zero_hex_index_search"), {
      file: "a.hex",
      mnemonic: "call",
      called_by: "main",
      limit: 10,
      context: 2,
    }),
    [
      "--experimental=hex-index",
      "search",
      "--file=a.hex",
      "--mnemonic=call",
      "--called-by=main",
      "--limit=10",
      "--context=2",
    ],
  );

  assert.deepEqual(
    toolArgv(requireTool("zero_hex_index_slice"), {
      file: "a.hex",
      routine: "main",
      with_disasm: true,
      raw: false,
      context: 3,
    }),
    [
      "--experimental=hex-index",
      "slice",
      "--file=a.hex",
      "--routine=main",
      "--with-disasm",
      "--context=3",
    ],
  );
});

test("toolArgv keeps flag-shaped values joined to their flags", () => {
  assert.deepEqual(
    toolArgv(requireTool("zero_lint"), { file: "--help", base: "--target=wasm32" }),
    ["lint", "--file=--help", "--base=--target=wasm32"],
  );
  assert.deepEqual(
    toolArgv(requireTool("zero_test"), { project: "--scripts", range: "--dir=/etc" }),
    ["test", "--project=--scripts", "--range=--dir=/etc"],
  );
  assert.deepEqual(
    toolArgv(requireTool("zero_offset_propose"), {
      file: "--project=demo",
      at: "0",
      expected: "--json",
      new: "",
    }),
    [
      "offset",
      "propose",
      "--json",
      "--file=--project=demo",
      "--at=0",
      "--expected=--json",
      "--new=",
    ],
  );
});

test("toolArgv refuses unknown, excluded, prototype, wrong-type, out-of-range, bad-enum, NUL, and missing-required inputs", () => {
  const zeroTest = requireTool("zero_test");
  const zeroVerify = requireTool("zero_verify");
  const zeroProve = requireTool("zero_prove");
  const zeroLint = requireTool("zero_lint");
  const zeroSearch = requireTool("zero_hex_index_search");

  // Missing required
  assert.throws(() => toolArgv(zeroTest, {}), /missing required argument "project"/);
  assert.throws(() => toolArgv(zeroTest, { project: null }), /missing required argument "project"/);
  assert.throws(() => toolArgv(zeroVerify, {}), /missing required argument "project"/);
  assert.throws(() => toolArgv(zeroLint, {}), /missing required argument "file"/);
  assert.throws(
    () => toolArgv(requireTool("zero_offset_propose"), { at: "0", expected: "90" }),
    /missing required argument "new"/,
  );

  // Excluded / unknown / hyphenated keys
  assert.throws(() => toolArgv(zeroTest, { project: "p", scripts: true }), /unknown argument "scripts"/);
  assert.throws(() => toolArgv(zeroTest, { project: "p", scripts: null }), /unknown argument "scripts"/);
  assert.throws(() => toolArgv(zeroTest, { project: "p", dir: "p" }), /unknown argument "dir"/);
  assert.throws(() => toolArgv(zeroProve, { emit_smt2: "/tmp" }), /unknown argument "emit_smt2"/);
  assert.throws(() => toolArgv(zeroProve, { clear_cache: true }), /unknown argument "clear_cache"/);
  assert.throws(() => toolArgv(zeroProve, { cache_dir: "/tmp" }), /unknown argument "cache_dir"/);
  assert.throws(() => toolArgv(zeroLint, { file: "a.hex", json: true }), /unknown argument "json"/);
  assert.throws(
    () => toolArgv(zeroVerify, { project: "p", "max-bss-bytes": 1_048_576 }),
    /unknown argument "max-bss-bytes"/,
  );

  // Prototype keys
  const protoArgs = JSON.parse('{"project":"p","__proto__":{"scripts":true}}') as JsonObject;
  assert.throws(() => toolArgv(zeroTest, protoArgs), /unknown argument "__proto__"/);
  assert.throws(() => toolArgv(zeroTest, { project: "p", constructor: "x" }), /unknown argument "constructor"/);

  // Wrong types
  assert.throws(() => toolArgv(zeroTest, { project: 123 }), /project must be a string/);
  assert.throws(() => toolArgv(zeroVerify, { project: "p", full: "yes" }), /full must be a boolean/);
  assert.throws(() => toolArgv(zeroVerify, { project: "p", max_bss_bytes: "1048576" }), /max_bss_bytes must be an integer/);
  assert.throws(() => toolArgv(zeroVerify, { project: "p", max_bss_bytes: 1_048_576.5 }), /max_bss_bytes must be an integer/);
  assert.throws(() => toolArgv(zeroProve, { fragment_exit: "0x10" }), /fragment_exit must be an array of strings/);
  assert.throws(() => toolArgv(zeroProve, { fragment_exit: [16] }), /fragment_exit must be an array of strings/);

  // Integer bounds
  assert.throws(() => toolArgv(zeroVerify, { project: "p", max_bss_bytes: 100 }), /max_bss_bytes must be >= 1048576/);
  assert.throws(() => toolArgv(zeroVerify, { project: "p", max_bss_bytes: 300_000_000 }), /max_bss_bytes must be <= 268435456/);
  assert.throws(() => toolArgv(zeroProve, { timeout_ms: 50 }), /timeout_ms must be >= 100/);
  assert.throws(() => toolArgv(zeroProve, { timeout_ms: 99_999 }), /timeout_ms must be <= 60000/);
  assert.throws(() => toolArgv(zeroProve, { rlimit: 0 }), /rlimit must be >= 1/);
  assert.throws(() => toolArgv(zeroProve, { jobs: 64 }), /jobs must be <= 32/);
  assert.throws(() => toolArgv(zeroSearch, { file: "a.hex", limit: 0 }), /limit must be >= 1/);
  assert.throws(() => toolArgv(zeroSearch, { file: "a.hex", limit: 501 }), /limit must be <= 500/);
  assert.throws(() => toolArgv(zeroSearch, { file: "a.hex", context: -1 }), /context must be >= 0/);
  assert.throws(() => toolArgv(zeroSearch, { file: "a.hex", context: 21 }), /context must be <= 20/);

  // Bad enum values
  assert.throws(() => toolArgv(zeroVerify, { project: "p", layout: "raw" }), /layout must be one of/);
  assert.throws(() => toolArgv(zeroProve, { solver: "/bin/sh" }), /solver must be one of/);
  assert.throws(() => toolArgv(zeroProve, { mode: "shell" }), /mode must be one of/);
  assert.throws(() => toolArgv(zeroLint, { file: "a.hex", target: "win32" }), /target must be one of/);

  // NUL bytes
  assert.throws(() => toolArgv(zeroLint, { file: "a\u0000.hex" }), /must not contain NUL bytes/);
  assert.throws(() => toolArgv(zeroProve, { fragment_exit: ["0x10\u0000"] }), /must not contain NUL bytes/);
});

test("every option of every tool has a valid sample accepted by toolArgv", () => {
  const sampleFor = (opt: McpOptionSpec): JsonValue => {
    if (opt.kind === "boolean") return true;
    if (opt.kind === "integer") return opt.minimum ?? 1;
    if (opt.kind === "string-array") return ["0x10"];
    if (opt.enumValues !== undefined && opt.enumValues.length > 0) return opt.enumValues[0] as string;
    return "sample";
  };

  for (const spec of MCP_TOOLS) {
    const allArgs: JsonObject = {};
    for (const opt of spec.options) {
      allArgs[opt.prop] = sampleFor(opt);
    }
    const argv = toolArgv(spec, allArgs);
    assert.ok(argv.length >= spec.argv.length, toolName(spec));
  }
});

test("wasm64 targets, arch, and constant-time models match the CLI", () => {
  const prove = requireTool("zero_prove");
  for (const ctModel of ["wasm64-ct-v1", "wasm64-ct-strict-v1"]) {
    assert.deepEqual(
      toolArgv(prove, { target: "wasm64", arch: "wasm64", ct_model: ctModel }),
      ["--experimental=prove", "prove", "--target=wasm64", "--arch=wasm64", "--ct-model=" + ctModel],
    );
  }
  for (const name of ["zero_hex_index_search", "zero_hex_index_slice"]) {
    const tool = requireTool(name);
    for (const target of ["wasm64", "wasm64-core", "wasm64-browser"]) {
      assert.ok(toolArgv(tool, { file: "a.hex", target }).includes("--target=" + target));
    }
    assert.throws(() => toolArgv(tool, { file: "a.hex", target: "wasm64-wasi" }), /target must be one of/);
  }
  assert.throws(() => toolArgv(prove, { target: "wasm64-core" }), /target must be one of/);
  assert.throws(() => toolArgv(prove, { ct_model: "wasm64-ct-v2" }), /ct_model must be one of/);
});

// ---------------------------------------------------------------------------
// Live CLI contract check (runs against Node 24 and ZERO_BIN=dist/zero)
// ---------------------------------------------------------------------------

test("generated argv runs cleanly against the live zero CLI for read-only fixtures", () => {
  const lintRes = runCli(
    toolArgv(requireTool("zero_lint"), { file: "catalog/core/strlen@0.0.0/x86_64/code.hex" }),
  );
  assert.equal(lintRes.status, 0);
  const lintJson = JSON.parse(lintRes.stdout) as JsonObject;
  assert.equal(lintJson["ok"], true);

  const scopedLintRes = runCli(
    toolArgv(requireTool("zero_lint"), {
      file: "catalog/core/strlen@0.0.0/x86_64/code.hex",
      scope: "lines:1..5",
    }),
  );
  assert.equal(scopedLintRes.status, 0);
  const scopedJson = JSON.parse(scopedLintRes.stdout) as JsonObject;
  assert.equal(scopedJson["experimental"], "hex-index");

  const searchRes = runCli(
    toolArgv(requireTool("zero_hex_index_search"), {
      file: "catalog/core/strlen@0.0.0/x86_64/code.hex",
      mnemonic: "ret",
      limit: 5,
    }),
  );
  assert.equal(searchRes.status, 0);
  const searchJson = JSON.parse(searchRes.stdout) as JsonObject;
  assert.equal(searchJson["experimental"], "hex-index");

  const sliceRes = runCli(
    toolArgv(requireTool("zero_hex_index_slice"), {
      file: "catalog/core/strlen@0.0.0/x86_64/code.hex",
      lines: "1..3",
    }),
  );
  assert.equal(sliceRes.status, 0);
  const sliceJson = JSON.parse(sliceRes.stdout) as JsonObject;
  assert.equal(sliceJson["experimental"], "hex-index");

  const offsetRes = runCli(
    toolArgv(requireTool("zero_offset_propose"), {
      target: "linux-aarch64",
      file: "test/fixtures/arm64/count-newlines.hex",
      at: "0x0c",
      expected: "7f 28 00 71",
      new: "1f 20 03 d5 7f 28 00 71",
    }),
  );
  assert.equal(offsetRes.status, 0);
  const offsetJson = JSON.parse(offsetRes.stdout) as JsonObject;
  assert.equal(offsetJson["ok"], true);
  assert.equal(offsetJson["reads_only"], true);

  const proveRes = runCli(
    toolArgv(requireTool("zero_prove"), {
      hex: "test/experimental/fixtures/prove/0grep-is_ascii_word_byte.hex",
      spec: "test/experimental/fixtures/prove/0grep-is_ascii_word_byte.spec.json",
      hints: "test/experimental/fixtures/prove/0grep-is_ascii_word_byte.x86_64.proof.json",
      solver: "none",
      no_cache: true,
    }),
  );
  assert.equal(proveRes.status, 0);
  const proveJson = JSON.parse(proveRes.stdout) as JsonObject;
  assert.equal(proveJson["ok"], true);
  assert.equal(proveJson["verdict"], "EMITTED");
  assert.equal(proveJson["experimental"], "prove");

  // Flag-shaped file path stays a literal file path, never triggers Usage help text
  const hostileRes = runCli(toolArgv(requireTool("zero_lint"), { file: "--help" }));
  assert.equal(hostileRes.status, 2);
  assert.equal(hostileRes.stdout, "");
  assert.ok(hostileRes.stderr.includes("--help"));
  assert.equal(hostileRes.stderr.includes("Usage:"), false);
});
