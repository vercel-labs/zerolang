/**
 * Unit and CLI-contract tests for `src/mcp/protocol.ts` and `src/mcp/tools.ts`.
 *
 * Exercises framing, protocol version checks, envelopes, tool schema invariants,
 * safety exclusions, argument translation, negative validation, and live CLI
 * acceptance of generated argv against both Node 24 and `dist/zero`.
 */
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import { buildWasm, i64Const, T_I64 } from "../scripts/wasm-lockstep/wasm-builder.ts";
import {
  ANATOMY_ARCHS,
  CLI_TARGET_VALUES,
  CT_MODEL_IDS,
  PROOF_TARGETS,
} from "../src/arch/targets.ts";
import { resolveHexIndexTarget } from "../src/hex-index/parse.ts";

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

test("MCP_TOOLS defines the eleven expected read-only tools with unique portable names", () => {
  const names = MCP_TOOLS.map(toolName);
  assert.deepEqual(names, [
    "zero_verify",
    "zero_prove",
    "zero_test",
    "zero_lint",
    "zero_offset_propose",
    "zero_hex_index_search",
    "zero_hex_index_slice",
    "zero_coverage_report",
    "zero_coverage_show",
    "zero_catalog_search",
    "zero_catalog_show",
  ]);
  assert.equal(new Set(names).size, names.length);
  for (const name of names) {
    assert.match(name, /^[a-zA-Z0-9_]{1,64}$/);
    assert.notEqual(findTool(name), null);
  }
  assert.equal(findTool("zero_nonexistent"), null);
  // Side-effecting coverage and catalog placement subcommands are intentionally not registered.
  assert.equal(findTool("zero_coverage_merge"), null);
  assert.equal(findTool("zero_coverage_export"), null);
  assert.equal(findTool("zero_catalog_place"), null);
  const showSpec = findTool("zero_catalog_show");
  assert.notEqual(showSpec, null);
  assert.equal(showSpec!.options.some((o) => o.flag === "out"), false);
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
  assert.equal(testProps.includes("coverage"), false);
  assert.equal(testProps.includes("coverage_dir"), false);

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
    ["lint", "--file=a.hex", "--scope=lines:1..10"],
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
  assert.equal("experimental" in scopedJson, false);
  assert.equal(scopedJson["ok"], true);

  const searchRes = runCli(
    toolArgv(requireTool("zero_hex_index_search"), {
      file: "catalog/core/strlen@0.0.0/x86_64/code.hex",
      mnemonic: "ret",
      limit: 5,
    }),
  );
  assert.equal(searchRes.status, 0);
  const searchJson = JSON.parse(searchRes.stdout) as JsonObject;
  assert.equal("experimental" in searchJson, false);
  assert.equal(searchJson["ok"], true);

  const sliceRes = runCli(
    toolArgv(requireTool("zero_hex_index_slice"), {
      file: "catalog/core/strlen@0.0.0/x86_64/code.hex",
      lines: "1..3",
    }),
  );
  assert.equal(sliceRes.status, 0);
  const sliceJson = JSON.parse(sliceRes.stdout) as JsonObject;
  assert.equal("experimental" in sliceJson, false);
  assert.equal(sliceJson["ok"], true);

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
  assert.equal(proveRes.status, 1);
  const proveJson = JSON.parse(proveRes.stdout) as JsonObject;
  assert.equal(proveJson["ok"], false);
  assert.equal(proveJson["verdict"], "UNPROVED");
  assert.equal(proveJson["code"], "prove-no-solver");
  assert.equal("experimental" in proveJson, false);

  // Flag-shaped file path stays a literal file path, never triggers Usage help text
  const hostileRes = runCli(toolArgv(requireTool("zero_lint"), { file: "--help" }));
  assert.equal(hostileRes.status, 2);
  assert.equal(hostileRes.stdout, "");
  assert.ok(hostileRes.stderr.includes("--help"));
  assert.equal(hostileRes.stderr.includes("Usage:"), false);
});

test("MCP tool registry accepts every CLI wasm64 target, arch, and ct-model while refusing unknown targets", () => {
  const zeroProve = requireTool("zero_prove");
  const zeroSearch = requireTool("zero_hex_index_search");
  const zeroSlice = requireTool("zero_hex_index_slice");
  const zeroLint = requireTool("zero_lint");
  const zeroOffset = requireTool("zero_offset_propose");

  const optionEnum = (spec: McpToolSpec, prop: string): readonly string[] => {
    const props = asObject((asObject(toolDefinition(spec)["inputSchema"]) as JsonObject)["properties"]) as JsonObject;
    const schema = asObject(props[prop]) as JsonObject;
    const vals = schema["enum"];
    assert.ok(Array.isArray(vals), toolName(spec) + "." + prop + " must have enum");
    return vals as string[];
  };

  // Schema enums stay locked to the shared CLI lists.
  assert.deepEqual(optionEnum(zeroProve, "target"), [...PROOF_TARGETS]);
  assert.deepEqual(optionEnum(zeroProve, "arch"), [...ANATOMY_ARCHS]);
  assert.deepEqual(optionEnum(zeroProve, "ct_model"), [...CT_MODEL_IDS]);
  assert.deepEqual(optionEnum(zeroSearch, "target"), [...CLI_TARGET_VALUES]);
  assert.deepEqual(optionEnum(zeroSlice, "target"), [...CLI_TARGET_VALUES]);
  assert.deepEqual(optionEnum(zeroLint, "target"), [...CLI_TARGET_VALUES]);
  assert.deepEqual(optionEnum(zeroOffset, "target"), [...CLI_TARGET_VALUES]);

  // Every hex-index target enum value resolves in the CLI; unknown targets stay refused.
  for (const target of optionEnum(zeroSearch, "target")) {
    assert.notEqual(resolveHexIndexTarget(target), null, "CLI must accept " + target);
  }
  assert.equal(resolveHexIndexTarget("wasm64-wasi"), "wasm64");
  assert.equal(resolveHexIndexTarget("wasm64-wasi-threads"), null);

  // toolArgv accepts wasm64 options on zero_prove, zero_hex_index_search, and zero_hex_index_slice.
  for (const ctModel of ["wasm64-ct-v1", "wasm64-ct-strict-v1"]) {
    assert.deepEqual(
      toolArgv(zeroProve, {
        target: "wasm64",
        arch: "wasm64",
        ct_model: ctModel,
        wasm: "m64.wasm",
        func: "id64",
        spec: "id64.spec.json",
        solver: "none",
      }),
      [
        "prove",
        "--target=wasm64",
        "--arch=wasm64",
        "--ct-model=" + ctModel,
        "--wasm=m64.wasm",
        "--func=id64",
        "--spec=id64.spec.json",
        "--solver=none",
      ],
    );
  }

  for (const target of ["wasm64", "wasm64-core", "wasm64-wasi", "wasm64-browser"]) {
    assert.deepEqual(
      toolArgv(zeroSearch, { file: "m64.hex", target, mnemonic: "i64.const" }),
      ["search", "--file=m64.hex", "--target=" + target, "--mnemonic=i64.const"],
    );
    assert.deepEqual(
      toolArgv(zeroSlice, { file: "m64.hex", target, lines: "1..2" }),
      ["slice", "--file=m64.hex", "--target=" + target, "--lines=1..2"],
    );
  }

  // Negative: unknown targets are refused everywhere; concrete wasm64-* targets stay refused by zero_prove --target.
  assert.throws(() => toolArgv(zeroProve, { target: "wasm64-wasi" }), /target must be one of/);
  assert.throws(() => toolArgv(zeroProve, { target: "wasm64-core" }), /target must be one of/);
  assert.throws(() => toolArgv(zeroProve, { target: "wasm64-browser" }), /target must be one of/);
  assert.throws(() => toolArgv(zeroProve, { arch: "wasm64-wasi" }), /arch must be one of/);
  assert.throws(() => toolArgv(zeroSearch, { file: "m64.hex", target: "wasm64-wasi-threads" }), /target must be one of/);
  assert.throws(() => toolArgv(zeroSlice, { file: "m64.hex", target: "wasm64-wasi-threads" }), /target must be one of/);
  assert.throws(() => toolArgv(zeroLint, { file: "m64.hex", target: "wasm64-wasi-threads" }), /target must be one of/);
  assert.throws(
    () => toolArgv(zeroOffset, { file: "m64.hex", target: "wasm64-wasi-threads", at: "0", expected: "01", new: "01" }),
    /target must be one of/,
  );

  // Live CLI check: generated wasm64 argv runs cleanly on prove, hex-index search, and hex-index slice.
  const dir = mkdtempSync(join(tmpdir(), "zerolang-mcp-wasm64-"));
  try {
    const wasmBytes = buildWasm({
      memory: { min: 1, max: 1, memory64: true },
      funcs: [{ name: "id64", params: [T_I64], results: [T_I64], body: [0x20, 0x00, ...i64Const(0n), 0x7c] }],
    });
    const wasmPath = join(dir, "id64.wasm");
    writeFileSync(wasmPath, Buffer.from(wasmBytes));

    const hexPath = join(dir, "id64.hex");
    writeFileSync(hexPath, "0000: 20 00 42 00 7c 0b ; local.get 0; i64.const 0; i64.add; end\n", "utf8");

    const specPath = join(dir, "id64.spec.json");
    writeFileSync(
      specPath,
      JSON.stringify({
        schema: "zerolang-spec-v1",
        params: [{ name: "x", kind: "int", sort: "u64" }],
        returns: [{ name: "r", sort: "u64" }],
        requires: [],
        ensures: [{ op: "eq", a: { op: "result", name: "r" }, b: { op: "param", name: "x" } }],
      }),
      "utf8",
    );

    for (const target of ["wasm64", "wasm64-core", "wasm64-browser"]) {
      const sRes = runCli(toolArgv(zeroSearch, { file: hexPath, target, mnemonic: "i64.const" }));
      assert.equal(sRes.status, 0, target + " search: " + sRes.stdout + sRes.stderr);
      const sJson = JSON.parse(sRes.stdout) as JsonObject;
      assert.equal(sJson["ok"], true);
      assert.equal(sJson["target"], "wasm64");

      const slRes = runCli(toolArgv(zeroSlice, { file: hexPath, target, lines: "1..1" }));
      assert.equal(slRes.status, 0, target + " slice: " + slRes.stdout + slRes.stderr);
      const slJson = JSON.parse(slRes.stdout) as JsonObject;
      assert.equal(slJson["ok"], true);
      assert.equal(slJson["target"], "wasm64");
    }

    for (const ctModel of ["wasm64-ct-v1", "wasm64-ct-strict-v1"]) {
      const pRes = runCli(
        toolArgv(zeroProve, {
          target: "wasm64",
          wasm: wasmPath,
          func: "id64",
          spec: specPath,
          ct_model: ctModel,
          solver: "none",
          no_cache: true,
        }),
      );
      assert.equal(pRes.status, 1, ctModel + " prove: " + pRes.stdout + pRes.stderr);
      const pJson = JSON.parse(pRes.stdout) as JsonObject;
      assert.equal(pJson["ok"], false);
      assert.equal(pJson["verdict"], "UNPROVED");
      assert.equal(pJson["code"], "prove-no-solver");
      assert.equal(pJson["target"], "wasm64");
    }

    // Anatomy dir auto-discovery with arch="wasm64"
    const anatomyDir = join(dir, "bundle");
    mkdirSync(join(anatomyDir, "src", "wasm64"), { recursive: true });
    const modHex = Array.from(wasmBytes, (b) => b.toString(16).padStart(2, "0")).join(" ") + "\n";
    writeFileSync(join(anatomyDir, "src", "wasm64", "id64.hex"), modHex, "utf8");
    writeFileSync(
      join(anatomyDir, "spec.json"),
      JSON.stringify({
        schema: "zerolang-spec-v1",
        params: [{ name: "x", kind: "int", sort: "u64" }],
        returns: [{ name: "r", sort: "u64" }],
        requires: [],
        ensures: [{ op: "eq", a: { op: "result", name: "r" }, b: { op: "param", name: "x" } }],
      }),
      "utf8",
    );
    const archRes = runCli(
      toolArgv(zeroProve, {
        target: "wasm64",
        dir: anatomyDir,
        arch: "wasm64",
        routine: "id64",
        func: "id64",
        solver: "none",
        no_cache: true,
      }),
    );
    assert.equal(archRes.status, 1, "arch=wasm64 prove: " + archRes.stdout + archRes.stderr);
    const archJson = JSON.parse(archRes.stdout) as JsonObject;
    assert.equal(archJson["ok"], false);
    assert.equal(archJson["verdict"], "UNPROVED");
    assert.equal(archJson["code"], "prove-no-solver");
    assert.equal(archJson["target"], "wasm64");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
