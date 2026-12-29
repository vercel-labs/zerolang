import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";

import { ROOT } from "./harness.ts";
import { parseJson, type JsonValue } from "../src/catalog/json.ts";
import { validateContract, type RoutineContract } from "../src/catalog/schema.ts";
import { parseCases, CASES_SCHEMA_V2 } from "../src/catalog/cases.ts";

function allocContract(): RoutineContract {
  const raw = JSON.parse(readFileSync(join(ROOT, "catalog/arena/x86_64/alloc@0.0.0/contract.json"), "utf8")) as unknown;
  const parsed = parseJson(JSON.stringify(raw));
  assert.equal(parsed.ok, true, parsed.ok ? "" : parsed.message);
  if (!parsed.ok) throw new Error("contract JSON did not parse");
  const contract = validateContract(parsed.value);
  assert.equal(contract.ok, true, contract.ok ? "" : JSON.stringify(contract.errors));
  if (!contract.ok) throw new Error("contract did not validate");
  return contract.value;
}

const CONTRACT = allocContract();

function bytesHex(length: number, filled: number): string {
  const parts: string[] = [];
  for (let i = 0; i < length; i++) parts.push((i < filled ? "aa" : "00"));
  return parts.join(" ");
}

function casesFile(cases: readonly unknown[]): unknown {
  return { schema: CASES_SCHEMA_V2, cases };
}

function validCase(): Record<string, unknown> {
  return {
    name: "alloc_16_align_8",
    buffers: { arena: bytesHex(48, 0) },
    params: {
      arena: { buffer: "arena", offset: 0 },
      size: { u64: "0x10" },
      align: 8,
    },
    returns: { ptr: { buffer: "arena", offset: 8 } },
    post: { arena: bytesHex(48, 8) },
  };
}

function parse(cases: readonly unknown[]): ReturnType<typeof parseCases> {
  const root = parseJson(JSON.stringify(casesFile(cases)));
  assert.equal(root.ok, true, root.ok ? "" : root.message);
  if (!root.ok) throw new Error("cases JSON did not parse");
  return parseCases(root.value, CONTRACT);
}

test("catalog cases v2 accepts a case keyed by contract parameter and return names", () => {
  const parsed = parse([validCase()]);
  assert.equal(parsed.ok, true, parsed.ok ? "" : `${parsed.code}: ${parsed.message}`);
  if (!parsed.ok) return;
  assert.equal(parsed.value.cases.length, 1);
  const one = parsed.value.cases[0]!;
  assert.equal(one.name, "alloc_16_align_8");
  const size = one.params["size"];
  assert.ok(size !== undefined && size.kind === "u64" && size.dec === "16");
  const span = one.params["arena"];
  assert.ok(span !== undefined && span.kind === "span" && span.len === 24, "the contract's const span sets the length");
  assert.ok(one.post["arena"] !== undefined, "a writable span may carry a post image");
});

test("catalog cases v2 refuses missing, extra, and mistyped parameters", () => {
  const missing = validCase();
  delete (missing["params"] as Record<string, unknown>)["size"];
  assert.equal(parse([missing]).ok, false);

  const extra = validCase();
  (extra["params"] as Record<string, unknown>)["extra"] = 1;
  assert.equal(parse([extra]).ok, false);

  const wrongKind = validCase();
  (wrongKind["params"] as Record<string, unknown>)["arena"] = { u64: "0x0" };
  assert.equal(parse([wrongKind]).ok, false);
});

test("catalog cases v2 refuses a span that leaves its buffer or breaks alignment", () => {
  const overflow = validCase();
  (overflow["params"] as Record<string, unknown>)["arena"] = { buffer: "arena", offset: 40 };
  assert.equal(parse([overflow]).ok, false);

  const misaligned = validCase();
  (misaligned["params"] as Record<string, unknown>)["arena"] = { buffer: "arena", offset: 4, len: 24 };
  assert.equal(parse([misaligned]).ok, false);

  const undeclared = validCase();
  (undeclared["params"] as Record<string, unknown>)["arena"] = { buffer: "nope", offset: 0 };
  assert.equal(parse([undeclared]).ok, false);
});

test("catalog cases v2 refuses integers above u64 and keeps hex exact", () => {
  const tooBig = validCase();
  (tooBig["params"] as Record<string, unknown>)["size"] = { u64: "0x10000000000000000" };
  assert.equal(parse([tooBig]).ok, false);

  const max = validCase();
  (max["params"] as Record<string, unknown>)["size"] = { u64: "0xffffffffffffffff" };
  const parsed = parse([max]);
  assert.equal(parsed.ok, true, parsed.ok ? "" : parsed.message);
  if (!parsed.ok) return;
  const size = parsed.value.cases[0]!.params["size"];
  assert.ok(size !== undefined && size.kind === "u64" && size.dec === "18446744073709551615");
});

test("catalog cases v2 refuses duplicate names, unknown top-level keys, and a post image that changes a length", () => {
  assert.equal(parse([validCase(), validCase()]).ok, false);

  const unknownTop = { schema: CASES_SCHEMA_V2, cases: [], notes: "x" };
  const root = parseJson(JSON.stringify(unknownTop));
  assert.equal(root.ok, true);
  if (root.ok) assert.equal(parseCases(root.value, CONTRACT).ok, false);

  const shortPost = validCase();
  (shortPost["post"] as Record<string, unknown>)["arena"] = "00 00";
  assert.equal(parse([shortPost]).ok, false);

  const postOnReadOnly = validCase();
  const ro = JSON.parse(JSON.stringify(CONTRACT)) as RoutineContract;
  (ro.abi.params as { access?: string }[])[0]!.access = "read";
  const root2 = parseJson(JSON.stringify(casesFile([postOnReadOnly])));
  assert.equal(root2.ok, true);
  if (root2.ok) assert.equal(parseCases(root2.value, ro).ok, false);
});

test("catalog cases v2 refuses the v1 schema so a migration cannot silently pass", () => {
  const v1 = { schema: "zerolang-catalog-cases-v1", cases: [] };
  const root = parseJson(JSON.stringify(v1));
  assert.equal(root.ok, true);
  if (!root.ok) return;
  const parsed = parseCases(root.value, CONTRACT);
  assert.equal(parsed.ok, false);
  if (!parsed.ok) assert.equal(parsed.code, "cases-schema");
});

test("pointer-word validation caches decoded hex buffers instead of reparsing per reference", () => {
  const bigHex = "aa".repeat(65_536);
  const words = Array.from({ length: 8192 }, () => "big+0");
  const manyRefsCase = {
    name: "many_pointer_refs",
    buffers: {
      arena: bytesHex(48, 0),
      big: bigHex,
      ptrs: { size: words.length * 8, words },
    },
    params: {
      arena: { buffer: "arena", offset: 0 },
      size: { u64: "0x10" },
      align: 8,
    },
    returns: { ptr: { buffer: "arena", offset: 8 } },
  };
  const root = parseJson(JSON.stringify(casesFile([manyRefsCase])));
  assert.equal(root.ok, true);
  if (!root.ok) return;
  const t0 = performance.now();
  const parsed = parseCases(root.value, CONTRACT);
  const elapsedMs = performance.now() - t0;
  assert.equal(parsed.ok, true, parsed.ok ? "" : `${parsed.code}: ${parsed.message}`);
  assert.ok(elapsedMs < 500, `pointer-word validation took ${elapsedMs.toFixed(1)}ms; expected <500ms`);
});

function toJsonValue(value: unknown): JsonValue {
  if (value === null) return { kind: "null" };
  if (typeof value === "boolean") return { kind: "bool", value };
  if (typeof value === "number") return { kind: "num", value };
  if (typeof value === "string") return { kind: "str", value };
  if (Array.isArray(value)) return { kind: "arr", items: value.map(toJsonValue) };
  const obj = value as Record<string, unknown>;
  const keys = Object.keys(obj);
  return { kind: "obj", keys, values: keys.map((k) => toJsonValue(obj[k])) };
}

test("catalog cases v2 caps total hex decode work across the file before guest limits apply", () => {
  const buffers: Record<string, string> = { arena: bytesHex(48, 0) };
  for (let i = 0; i < 20; i++) {
    const byteHex = i.toString(16).padStart(2, "0");
    buffers["b" + String(i)] = byteHex.repeat(65_536);
  }
  const hugeCase = {
    name: "too_much_decode_work",
    buffers,
    params: {
      arena: { buffer: "arena", offset: 0 },
      size: { u64: "0x10" },
      align: 8,
    },
    returns: { ptr: { buffer: "arena", offset: 8 } },
  };
  const parsed = parseCases(toJsonValue(casesFile([hugeCase])), CONTRACT);
  assert.equal(parsed.ok, false, "buffers exceeding the decode work budget must be refused");
  if (!parsed.ok) assert.equal(parsed.code, "cases-decode-budget");

  const paddedCase = {
    name: "whitespace_flood",
    buffers: { arena: " ".repeat(4_500_000) + "00" },
    params: {
      arena: { buffer: "arena", offset: 0 },
      size: { u64: "0x10" },
      align: 8,
    },
    returns: { ptr: { buffer: "arena", offset: 8 } },
  };
  const padded = parseCases(toJsonValue(casesFile([paddedCase])), CONTRACT);
  assert.equal(padded.ok, false, "whitespace-padded buffer past char budget must be refused");
  if (!padded.ok) assert.equal(padded.code, "cases-decode-budget");
});
