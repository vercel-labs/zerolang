import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import { CASES_SCHEMA_V2, MAX_BUFFER_BYTES, parseCases } from "../src/catalog/cases.ts";
import { runPublicCases } from "../src/catalog/execute.ts";
import { parseJson, type JsonValue } from "../src/catalog/json.ts";
import { validateContract, type RoutineContract } from "../src/catalog/schema.ts";
import {
  MAX_WASM_THREADS_PER_CASE,
  WASM_CASES_SCHEMA,
  runWasmPublicCases,
} from "../src/catalog/wasm-cases.ts";
import type { WasmRoutineContract } from "../src/catalog/wasm-contract.ts";
import { DEFAULT_LIMITS, runGuest, type GuestRequest } from "../src/host/guest-exec.ts";
import { emptyRun, parseGuestRun } from "../src/host/protocol.ts";
import { readCatalogContract, resolveCatalogRef } from "./harness.ts";

function realContract(id: string): RoutineContract {
  const parsed = parseJson(JSON.stringify(readCatalogContract(resolveCatalogRef(id))));
  assert.equal(parsed.ok, true, parsed.ok ? "" : parsed.message);
  if (!parsed.ok) throw new Error("contract JSON did not parse");
  const contract = validateContract(parsed.value);
  assert.equal(contract.ok, true, contract.ok ? "" : JSON.stringify(contract.errors));
  if (!contract.ok) throw new Error("contract did not validate");
  return contract.value;
}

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

function multiRetContract(target: "linux-x86_64" | "linux-aarch64", regs: readonly { reg: string; name: string }[]): RoutineContract {
  const base = realContract(target === "linux-aarch64" ? "core/strlen@0.0.0" : "arena/alloc@0.0.0");
  return {
    ...base,
    id: "test/multi_ret",
    target,
    abi: {
      ...base.abi,
      params: [],
      returns: regs.map((r) => ({
        reg: r.reg,
        name: r.name,
        kind: "int" as const,
        width: 64 as const,
        signed: false,
        min: 0,
        max: "profile.max_u64" as const,
      })),
    },
  };
}

function leafReq(code: readonly number[], extra: Partial<GuestRequest> = {}): GuestRequest {
  return {
    code: Uint8Array.from(code),
    stdin: new Uint8Array(8),
    limits: DEFAULT_LIMITS,
    trace: false,
    maxSteps: 0,
    unverified: true,
    requireNamespaces: true,
    targetArch: "linux-x86_64",
    ...extra,
  };
}

function runOrSkip(req: GuestRequest): ReturnType<typeof runGuest> | null {
  const reply = runGuest(req);
  if (
    reply.error === "guest-exec-missing" ||
    reply.error === "windows-not-wsl2" ||
    reply.error === "wsl-not-wsl2" ||
    reply.error === "namespaces-unavailable" ||
    reply.error === "isolation-unavailable"
  ) {
    return null;
  }
  return reply;
}

// Hand-authored x86-64:
//   mov eax, 0x1111 ; mov edx, 0x2222 ; mov ecx, 0x3333 ; mov r10d, 0x4444 ; ret
const X64_MULTI_GPR = [
  0xb8, 0x11, 0x11, 0x00, 0x00, // mov eax, 0x1111
  0xba, 0x22, 0x22, 0x00, 0x00, // mov edx, 0x2222
  0xb9, 0x33, 0x33, 0x00, 0x00, // mov ecx, 0x3333
  0x41, 0xba, 0x44, 0x44, 0x00, 0x00, // mov r10d, 0x4444
  0xc3, // ret
];

// Hand-authored x86-64 loop (> 65,536 instructions: 100,000 iterations = 200,000+ insns):
//   mov ecx, 100000 (0x000186a0)
// 1: sub ecx, 1
//   jnz 1b
//   mov eax, 0x5678
//   mov edx, 0x1234
//   mov r10d, 0x9abc
//   ret
const X64_LONG_LOOP_MULTI_GPR = [
  0xb9, 0xa0, 0x86, 0x01, 0x00, // mov ecx, 100000
  0x83, 0xe9, 0x01, // sub ecx, 1
  0x75, 0xfb, // jnz -5
  0xb8, 0x78, 0x56, 0x00, 0x00, // mov eax, 0x5678
  0xba, 0x34, 0x12, 0x00, 0x00, // mov edx, 0x1234
  0x41, 0xba, 0xbc, 0x9a, 0x00, 0x00, // mov r10d, 0x9abc
  0xc3, // ret
];

// Hand-authored x86-64 re-entrant leaf:
//   mov rax, rdi ; mov rdx, rsi ; mov r10, rdi ; add r10, rsi ; ret
const X64_REENTRANT_GPRS = [
  0x48, 0x89, 0xf8, // mov rax, rdi
  0x48, 0x89, 0xf2, // mov rdx, rsi
  0x49, 0x89, 0xfa, // mov r10, rdi
  0x49, 0x01, 0xf2, // add r10, rsi
  0xc3, // ret
];

// Hand-authored AArch64 loop (> 65,536 instructions: 100,000 iterations = 200,000+ insns):
//   movz x3, #0x86a0         -> 00 d4 90 d2
//   movk x3, #1, lsl #16     -> 23 00 a0 f2  (wait: x3 is rd=3 -> 03 d4 90 d2, 23 00 a0 f2)
// 1: subs x3, x3, #1         -> 63 04 00 f1
//   b.ne 1b (-4 bytes)       -> e1 ff ff 54
//   movz x0, #0x5678         -> 00 cf 8a d2
//   movz x1, #0x1234         -> 81 46 82 d2
//   movz x4, #0x9abc         -> 84 57 93 d2
//   ret                      -> c0 03 5f d6
const ARM64_LONG_LOOP_MULTI_GPR = [
  0x03, 0xd4, 0x90, 0xd2, // movz x3, #0x86a0
  0x23, 0x00, 0xa0, 0xf2, // movk x3, #1, lsl #16
  0x63, 0x04, 0x00, 0xf1, // subs x3, x3, #1
  0xe1, 0xff, 0xff, 0x54, // b.ne -4
  0x00, 0xcf, 0x8a, 0xd2, // movz x0, #0x5678
  0x81, 0x46, 0x82, 0xd2, // movz x1, #0x1234
  0x84, 0x57, 0x93, 0xd2, // movz x4, #0x9abc
  0xc0, 0x03, 0x5f, 0xd6, // ret
];

// =========================================================================
// Part A: guest-exec final GPRs (x86-64 and AArch64 parity)
// =========================================================================

test("guest-exec reports all final GPRs including r10 on x86-64 return without single-step tracing", () => {
  const reply = runOrSkip(leafReq(X64_MULTI_GPR));
  if (reply === null) return;
  assert.equal(reply.error, "", reply.detail);
  assert.equal(reply.run.outcome, "returned");
  assert.equal(reply.run.steps, 0, "no single-step tracing requested");
  assert.equal(reply.run.trace.length, 0);
  assert.ok(reply.run.registers !== undefined && reply.run.registers !== null, "final GPRs must be reported");
  assert.equal(reply.run.registers["rax"], "0x1111");
  assert.equal(reply.run.registers["rdx"], "0x2222");
  assert.equal(reply.run.registers["rcx"], "0x3333");
  assert.equal(reply.run.registers["r10"], "0x4444", "stub must not clobber r10 before guest_trap_on_return");
});

test("x86-64 catalog routine returning secondary GPRs runs >65,536 instructions without hitting trace step-limit", () => {
  const contract = multiRetContract("linux-x86_64", [
    { reg: "rax", name: "a" },
    { reg: "rdx", name: "b" },
    { reg: "r10", name: "c" },
  ]);
  const okRaw = parseJson(
    JSON.stringify({
      schema: CASES_SCHEMA_V2,
      cases: [{ name: "long_loop_ok", params: {}, returns: { a: 0x5678, b: 0x1234, c: 0x9abc } }],
    }),
  );
  assert.equal(okRaw.ok, true);
  if (!okRaw.ok) return;
  const okReport = runPublicCases(contract.id, X64_LONG_LOOP_MULTI_GPR, okRaw.value, "linux-x86_64", contract);
  if (okReport.host !== "") return;
  assert.equal(okReport.executed, 1);
  assert.equal(okReport.failed, 0, JSON.stringify(okReport.cases));

  // Negative: wrong secondary GPR still fails closed
  const badRaw = parseJson(
    JSON.stringify({
      schema: CASES_SCHEMA_V2,
      cases: [{ name: "long_loop_bad_r10", params: {}, returns: { a: 0x5678, b: 0x1234, c: 0x9abd } }],
    }),
  );
  assert.equal(badRaw.ok, true);
  if (!badRaw.ok) return;
  const badReport = runPublicCases(contract.id, X64_LONG_LOOP_MULTI_GPR, badRaw.value, "linux-x86_64", contract);
  assert.equal(badReport.failed, 1);
  assert.match(badReport.cases[0]?.detail ?? "", /c is 0x9abc, the case expects 0x0000000000009abd/);
});

test("AArch64 parity: final GPRs x0..x30 reported without tracing and >65,536-insn multi-GPR loop passes", () => {
  const direct = runGuest({
    ...leafReq(ARM64_LONG_LOOP_MULTI_GPR),
    targetArch: "linux-aarch64",
  });
  assert.equal(direct.error, "", direct.detail);
  assert.equal(direct.run.outcome, "returned");
  assert.equal(direct.run.steps, 0);
  assert.ok(direct.run.registers !== undefined && direct.run.registers !== null);
  assert.equal(direct.run.registers["x0"], "0x5678");
  assert.equal(direct.run.registers["x1"], "0x1234");
  assert.equal(direct.run.registers["x4"], "0x9abc");

  const contract = multiRetContract("linux-aarch64", [
    { reg: "x0", name: "a" },
    { reg: "x1", name: "b" },
    { reg: "x4", name: "c" },
  ]);
  const okRaw = parseJson(
    JSON.stringify({
      schema: CASES_SCHEMA_V2,
      cases: [{ name: "arm64_long_loop", params: {}, returns: { a: 0x5678, b: 0x1234, c: 0x9abc } }],
    }),
  );
  assert.equal(okRaw.ok, true);
  if (!okRaw.ok) return;
  const okReport = runPublicCases(contract.id, ARM64_LONG_LOOP_MULTI_GPR, okRaw.value, "linux-aarch64", contract);
  assert.equal(okReport.executed, 1);
  assert.equal(okReport.failed, 0, JSON.stringify(okReport.cases));

  // Negative: wrong x4 fails closed
  const badRaw = parseJson(
    JSON.stringify({
      schema: CASES_SCHEMA_V2,
      cases: [{ name: "arm64_bad_x4", params: {}, returns: { a: 0x5678, b: 0x1234, c: 0x9abd } }],
    }),
  );
  assert.equal(badRaw.ok, true);
  if (!badRaw.ok) return;
  const badReport = runPublicCases(contract.id, ARM64_LONG_LOOP_MULTI_GPR, badRaw.value, "linux-aarch64", contract);
  assert.equal(badReport.failed, 1);
  assert.match(badReport.cases[0]?.detail ?? "", /c is 0x9abc, the case expects 0x0000000000009abd/);
});

test("multi-call guest-exec reports per-call callRegisters and faulting runs omit top-level registers", () => {
  const multi = runOrSkip(
    leafReq(X64_REENTRANT_GPRS, {
      calls: [
        { rdi: "0x10", rsi: "0x05" },
        { rdi: "0x20", rsi: "0x07" },
      ],
    }),
  );
  if (multi === null) return;
  assert.equal(multi.error, "", multi.detail);
  assert.equal(multi.run.outcome, "returned");
  assert.deepEqual(multi.run.calls, ["0x10", "0x20"]);
  assert.equal(multi.run.callRegisters?.length, 2);
  assert.equal(multi.run.callRegisters?.[0]?.["rdx"], "0x5");
  assert.equal(multi.run.callRegisters?.[0]?.["r10"], "0x15");
  assert.equal(multi.run.callRegisters?.[1]?.["rdx"], "0x7");
  assert.equal(multi.run.callRegisters?.[1]?.["r10"], "0x27");

  // Negative: faulting leaf does not claim final return registers
  const faultReply = runOrSkip(leafReq([0x48, 0xc7, 0x07, 0x2a, 0x00, 0x00, 0x00, 0xc3]));
  if (faultReply === null) return;
  assert.equal(faultReply.run.outcome, "fault");
  assert.equal(faultReply.run.registers ?? null, null);
});

test("parseGuestRun fails closed on malformed registers or callRegisters payloads", () => {
  const valid = {
    ...emptyRun(),
    ok: true,
    outcome: "returned" as const,
    registers: { rax: "0x1", rdx: "0x2" },
    calls: ["0x1"],
    callRegisters: [{ rax: "0x1", rdx: "0x2" }],
  };
  assert.notEqual(parseGuestRun(JSON.stringify(valid)), null);

  assert.equal(parseGuestRun(JSON.stringify({ ...valid, registers: ["0x1"] })), null, "array registers refused");
  assert.equal(parseGuestRun(JSON.stringify({ ...valid, registers: { rax: "not-hex" } })), null, "non-hex register refused");
  assert.equal(parseGuestRun(JSON.stringify({ ...valid, callRegisters: { rax: "0x1" } })), null, "non-array callRegisters refused");
  assert.equal(
    parseGuestRun(JSON.stringify({ ...valid, callRegisters: [{ rax: "0x1" }, { rax: "0x1234567890abcdef0" }] })),
    null,
    "over-wide 68-bit hex register refused",
  );
});

// =========================================================================
// Part B: MAX_BUFFER_BYTES = 1 MiB in zerolang-catalog-cases-v2
// =========================================================================

test("catalog cases v2 accepts buffers up to 1 MiB and still refuses >1 MiB buffers and >64 KiB pipes", () => {
  assert.equal(MAX_BUFFER_BYTES, 1 << 20);
  const contract = realContract("core/strlen@0.0.0");

  // Positive: 128 KiB hex buffer (> old 64 KiB cap) parses and runs in guest-exec
  const buf128k = "41".repeat(131_072);
  const raw128k = parseJson(
    JSON.stringify({
      schema: CASES_SCHEMA_V2,
      cases: [
        {
          name: "buf_128k",
          buffers: { buf: buf128k },
          params: { buf: { buffer: "buf", offset: 0, len: 131_072 }, max_len: 131_072 },
          returns: { len: 131_072 },
        },
      ],
    }),
  );
  assert.equal(raw128k.ok, true);
  if (!raw128k.ok) return;
  const parsed128k = parseCases(raw128k.value, contract);
  assert.equal(parsed128k.ok, true, parsed128k.ok ? "" : `${parsed128k.code}: ${parsed128k.message}`);
  // mov rax, rsi ; ret (returns max_len directly to confirm guest-exec accepts >64 KiB case input)
  const retRsi = [0x48, 0x89, 0xf0, 0xc3];
  const rep128k = runPublicCases(contract.id, retRsi, raw128k.value, "linux-x86_64", contract);
  if (rep128k.host === "") {
    assert.equal(rep128k.executed, 1);
    assert.equal(rep128k.failed, 0, JSON.stringify(rep128k.cases));
  }

  // Positive: exact 1 MiB word-form buffer parses cleanly
  const allocContract = realContract("arena/alloc@0.0.0");
  const words1m = new Array<number>(MAX_BUFFER_BYTES / 8).fill(0);
  const oneMibWordCase = {
    schema: CASES_SCHEMA_V2,
    cases: [
      {
        name: "word_1mib",
        buffers: { arena: { size: MAX_BUFFER_BYTES, words: words1m } },
        params: { arena: { buffer: "arena", offset: 0 }, size: 16, align: 8 },
        returns: { ptr: { buffer: "arena", offset: 8 } },
      },
    ],
  };
  const parsed1m = parseCases(toJsonValue(oneMibWordCase), allocContract);
  assert.equal(parsed1m.ok, true, parsed1m.ok ? "" : `${parsed1m.code}: ${parsed1m.message}`);

  // Negative: 1 MiB + 8 bytes word-form buffer is refused
  const overWords = new Array<number>((MAX_BUFFER_BYTES + 8) / 8).fill(0);
  const overWordRes = parseCases(
    toJsonValue({
      schema: CASES_SCHEMA_V2,
      cases: [
        {
          name: "word_over_1mib",
          buffers: { arena: { size: MAX_BUFFER_BYTES + 8, words: overWords } },
          params: { arena: { buffer: "arena", offset: 0 }, size: 16, align: 8 },
          returns: { ptr: { buffer: "arena", offset: 8 } },
        },
      ],
    }),
    allocContract,
  );
  assert.equal(overWordRes.ok, false, "word buffer above 1 MiB must fail closed");

  // Negative: 1 MiB + 1 byte hex buffer is refused
  const overHexRes = parseCases(
    toJsonValue({
      schema: CASES_SCHEMA_V2,
      cases: [
        {
          name: "hex_over_1mib",
          buffers: { buf: "00".repeat(MAX_BUFFER_BYTES + 1) },
          params: { buf: { buffer: "buf", offset: 0, len: 1 }, max_len: 1 },
          returns: { len: 0 },
        },
      ],
    }),
    contract,
  );
  assert.equal(overHexRes.ok, false, "hex buffer above 1 MiB must fail closed");

  // Negative: pipe_in > 64 KiB stays refused (matches native MAX_PIPE_OUT)
  const writeContract = realContract("sys/write@0.0.0");
  const overPipe = parseCases(
    toJsonValue({
      schema: CASES_SCHEMA_V2,
      cases: [
        {
          name: "pipe_over_64k",
          syscalls: ["write"],
          pipe_in: "aa".repeat(65_537),
          buffers: { buf: "00000000" },
          params: { fd: 4, buf: { buffer: "buf", offset: 0, len: 4 }, count: 4 },
          returns: { bytes_written: 4 },
        },
      ],
    }),
    writeContract,
  );
  assert.equal(overPipe.ok, false, "pipe_in over 64 KiB must stay refused");
  if (!overPipe.ok) assert.equal(overPipe.code, "case-pipe-in");
});

// =========================================================================
// Part C: wasm-cases.ts extensions (hand-authored minimal Wasm modules)
// =========================================================================

function makeWasmContract(opts: {
  id: string;
  exportName: string;
  target?: WasmRoutineContract["target"];
  profile?: WasmRoutineContract["isa_profile"];
  shared?: boolean;
  sideEffect?: WasmRoutineContract["memory"]["side_effect_class"];
  params: WasmRoutineContract["abi"]["params"];
  results: WasmRoutineContract["abi"]["results"];
  codeBytes: number;
}): WasmRoutineContract {
  return {
    schema: "zerolang-wasm-contract-v1",
    id: opts.id,
    version: "0.0.0",
    target: opts.target ?? "wasm32-core",
    isa_profile: opts.profile ?? "zerolang-wasm32-leaf-v1",
    verification_mode: "self_verified",
    worker_only: false,
    code_sha256: "sha256:" + "0".repeat(64),
    code_bytes: opts.codeBytes,
    export: opts.exportName,
    abi: { params: opts.params, results: opts.results },
    memory: {
      shared: opts.shared ?? false,
      min_pages: 1,
      max_pages: 1,
      side_effect_class: opts.sideEffect ?? "mem_write",
    },
    termination: { kind: "straight_line", max_iterations: null },
  };
}

function runWasmSuite(
  contract: WasmRoutineContract,
  modBytes: readonly number[],
  suite: Record<string, unknown>,
  budget?: { maxSuiteFuel?: number; maxSuiteWallMs?: number },
): ReturnType<typeof runWasmPublicCases> {
  const dir = mkdtempSync(join(tmpdir(), "zl-wasm-cases-ext-"));
  try {
    mkdirSync(join(dir, "tests"), { recursive: true });
    writeFileSync(join(dir, "tests/public.json"), JSON.stringify(suite, null, 2) + "\n", "utf8");
    return runWasmPublicCases(dir, dir, new Set<string>(["tests/public.json"]), contract, modBytes, budget);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

// Hand-authored wasm32 void routine: store_i32(addr: i32, val: i32) -> ()
//   body: local.get 0; local.get 1; i32.store align=2 offset=0; end
const WASM_VOID_STORE_I32: readonly number[] = [
  0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
  0x01, 0x06, 0x01, 0x60, 0x02, 0x7f, 0x7f, 0x00, // (i32, i32) -> ()
  0x03, 0x02, 0x01, 0x00,
  0x05, 0x04, 0x01, 0x01, 0x01, 0x01, // mem 0: min 1, max 1
  0x07, 0x09, 0x01, 0x05, 0x73, 0x74, 0x6f, 0x72, 0x65, 0x00, 0x00, // export "store"
  0x0a, 0x0b, 0x01, 0x09, 0x00, 0x20, 0x00, 0x20, 0x01, 0x36, 0x02, 0x00, 0x0b,
];

// Hand-authored wasm32 multi-value routine: sum_diff(a: i32, b: i32) -> (i32, i32)
//   body: local.get 0; local.get 1; i32.add; local.get 0; local.get 1; i32.sub; end
const WASM_MULTIVAL_SUM_DIFF: readonly number[] = [
  0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
  0x01, 0x08, 0x01, 0x60, 0x02, 0x7f, 0x7f, 0x02, 0x7f, 0x7f, // (i32, i32) -> (i32, i32)
  0x03, 0x02, 0x01, 0x00,
  0x05, 0x04, 0x01, 0x01, 0x01, 0x01,
  0x07, 0x08, 0x01, 0x04, 0x70, 0x61, 0x69, 0x72, 0x00, 0x00, // export "pair"
  0x0a, 0x0e, 0x01, 0x0c, 0x00, 0x20, 0x00, 0x20, 0x01, 0x6a, 0x20, 0x00, 0x20, 0x01, 0x6b, 0x0b,
];

// Hand-authored wasm32 trapping routine: div_s(a: i32, b: i32) -> (i32)
//   body: local.get 0; local.get 1; i32.div_s; end
const WASM_DIV_S: readonly number[] = [
  0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
  0x01, 0x07, 0x01, 0x60, 0x02, 0x7f, 0x7f, 0x01, 0x7f,
  0x03, 0x02, 0x01, 0x00,
  0x05, 0x04, 0x01, 0x01, 0x01, 0x01,
  0x07, 0x07, 0x01, 0x03, 0x64, 0x69, 0x76, 0x00, 0x00, // export "div"
  0x0a, 0x09, 0x01, 0x07, 0x00, 0x20, 0x00, 0x20, 0x01, 0x6d, 0x0b,
];

// Hand-authored wasm32 f32 routine: add_f32(a: f32, b: f32) -> (f32) and stores result at [0]
//   body: i32.const 0; local.get 0; local.get 1; f32.add; f32.store [0]; local.get 0; local.get 1; f32.add; end
const WASM_F32_ADD_AND_STORE: readonly number[] = [
  0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
  0x01, 0x07, 0x01, 0x60, 0x02, 0x7d, 0x7d, 0x01, 0x7d,
  0x03, 0x02, 0x01, 0x00,
  0x05, 0x04, 0x01, 0x01, 0x01, 0x01,
  0x07, 0x08, 0x01, 0x04, 0x66, 0x61, 0x64, 0x64, 0x00, 0x00, // export "fadd"
  0x0a, 0x13, 0x01, 0x11, 0x00,
  0x41, 0x00, 0x20, 0x00, 0x20, 0x01, 0x92, 0x38, 0x02, 0x00,
  0x20, 0x00, 0x20, 0x01, 0x92, 0x0b,
];

// Hand-authored wasm32 stateful accumulator: add_mem0(delta: i32) -> (i32)
//   body: i32.const 0; i32.const 0; i32.load; local.get 0; i32.add; i32.store; i32.const 0; i32.load; end
const WASM_MEM_ACCUM: readonly number[] = [
  0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
  0x01, 0x06, 0x01, 0x60, 0x01, 0x7f, 0x01, 0x7f,
  0x03, 0x02, 0x01, 0x00,
  0x05, 0x04, 0x01, 0x01, 0x01, 0x01,
  0x07, 0x07, 0x01, 0x03, 0x61, 0x63, 0x63, 0x00, 0x00, // export "acc"
  0x0a, 0x16, 0x01, 0x14, 0x00,
  0x41, 0x00, 0x41, 0x00, 0x28, 0x02, 0x00, 0x20, 0x00, 0x6a, 0x36, 0x02, 0x00,
  0x41, 0x00, 0x28, 0x02, 0x00, 0x0b,
];

// Hand-authored wasm32-core-threads module importing shared memory ("env"."memory", flags=0x03 min=1 max=1):
//   export "inc"(addr: i32, delta: i32) -> (i32):
//   body: local.get 0; local.get 1; i32.atomic.rmw.add align=2 offset=0; local.get 1; i32.add; end
//   (returns the new value after atomic add!)
const WASM_SHARED_ATOMIC_INC: readonly number[] = [
  0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
  // Type 0: (i32, i32) -> (i32)
  0x01, 0x07, 0x01, 0x60, 0x02, 0x7f, 0x7f, 0x01, 0x7f,
  // Import 0: "env"."memory" mem(shared, min=1, max=1)
  0x02, 0x10, 0x01,
  0x03, 0x65, 0x6e, 0x76, // "env"
  0x06, 0x6d, 0x65, 0x6d, 0x6f, 0x72, 0x79, // "memory"
  0x02, 0x03, 0x01, 0x01, // memory kind=2, flags=3 (shared+max), min=1, max=1
  // Func 0 -> Type 0
  0x03, 0x02, 0x01, 0x00,
  // Export "inc" -> func 0
  0x07, 0x07, 0x01, 0x03, 0x69, 0x6e, 0x63, 0x00, 0x00,
  // Code: local.get 0; local.get 1; i32.atomic.rmw.add (0xfe 0x1e 0x02 0x00); local.get 1; i32.add; end
  0x0a, 0x0f, 0x01, 0x0d, 0x00,
  0x20, 0x00, 0x20, 0x01, 0xfe, 0x1e, 0x02, 0x00, 0x20, 0x01, 0x6a, 0x0b,
];

test("wasm-cases supports void returns (expected: null and expected: []) and fails closed on arity mismatch", () => {
  const contract = makeWasmContract({
    id: "wasm/void_store",
    exportName: "store",
    params: [
      { index: 0, name: "addr", type: "i32" },
      { index: 1, name: "val", type: "i32" },
    ],
    results: [],
    codeBytes: WASM_VOID_STORE_I32.length,
  });

  const okRes = runWasmSuite(contract, WASM_VOID_STORE_I32, {
    schema: WASM_CASES_SCHEMA,
    cases: [
      { name: "void_null", args: ["i32:0", "i32:0x11223344"], expected: null, mem_checks: [{ offset: 0, hex: "44332211" }] },
      { name: "void_empty_arr", args: ["i32:4", "i32:0x55667788"], expected: [], mem_checks: [{ offset: 4, hex: "88776655" }] },
    ],
  });
  assert.equal(okRes.ok, true, okRes.ok ? "" : okRes.message);
  assert.equal(okRes.report.executed, 2);

  // Negative: expecting 1 value from a void function fails closed
  const badVoid = runWasmSuite(contract, WASM_VOID_STORE_I32, {
    schema: WASM_CASES_SCHEMA,
    cases: [{ name: "wrong_arity_void", args: ["i32:0", "i32:1"], expected: "i32:0" }],
  });
  assert.equal(badVoid.ok, false);
  assert.match(badVoid.ok ? "" : badVoid.message, /expected 1 result\(s\), got 0/);

  // Negative: expecting void from a 1-result function fails closed
  const divContract = makeWasmContract({
    id: "wasm/div_s",
    exportName: "div",
    params: [
      { index: 0, name: "a", type: "i32" },
      { index: 1, name: "b", type: "i32" },
    ],
    results: [{ index: 0, name: "q", type: "i32" }],
    codeBytes: WASM_DIV_S.length,
  });
  const badNonVoid = runWasmSuite(divContract, WASM_DIV_S, {
    schema: WASM_CASES_SCHEMA,
    cases: [{ name: "void_on_i32", args: ["i32:10", "i32:2"], expected: null }],
  });
  assert.equal(badNonVoid.ok, false);
  assert.match(badNonVoid.ok ? "" : badNonVoid.message, /expected 0 result\(s\), got 1/);
});

test("wasm-cases supports multi-value returns and fails closed on arity or slot mismatch", () => {
  const contract = makeWasmContract({
    id: "wasm/pair",
    exportName: "pair",
    params: [
      { index: 0, name: "a", type: "i32" },
      { index: 1, name: "b", type: "i32" },
    ],
    results: [
      { index: 0, name: "sum", type: "i32" },
      { index: 1, name: "diff", type: "i32" },
    ],
    codeBytes: WASM_MULTIVAL_SUM_DIFF.length,
  });

  const okRes = runWasmSuite(contract, WASM_MULTIVAL_SUM_DIFF, {
    schema: WASM_CASES_SCHEMA,
    cases: [{ name: "sum_diff", args: ["i32:10", "i32:3"], expected: ["i32:13", "i32:7"] }],
  });
  assert.equal(okRes.ok, true, okRes.ok ? "" : okRes.message);

  // Negative: single-value expectation on 2-result export must fail closed (never ignore slot 1!)
  const badArity = runWasmSuite(contract, WASM_MULTIVAL_SUM_DIFF, {
    schema: WASM_CASES_SCHEMA,
    cases: [{ name: "missing_slot1", args: ["i32:10", "i32:3"], expected: "i32:13" }],
  });
  assert.equal(badArity.ok, false);
  assert.match(badArity.ok ? "" : badArity.message, /expected 1 result\(s\), got 2/);

  // Negative: second slot value mismatch fails closed
  const badSlot1 = runWasmSuite(contract, WASM_MULTIVAL_SUM_DIFF, {
    schema: WASM_CASES_SCHEMA,
    cases: [{ name: "wrong_slot1", args: ["i32:10", "i32:3"], expected: ["i32:13", "i32:99"] }],
  });
  assert.equal(badSlot1.ok, false);
  assert.match(badSlot1.ok ? "" : badSlot1.message, /result\[1\]/);
});

test("wasm-cases supports expected_trap and fails closed on wrong trap, normal return, or budget exhaustion", () => {
  const contract = makeWasmContract({
    id: "wasm/div_s",
    exportName: "div",
    params: [
      { index: 0, name: "a", type: "i32" },
      { index: 1, name: "b", type: "i32" },
    ],
    results: [{ index: 0, name: "q", type: "i32" }],
    codeBytes: WASM_DIV_S.length,
  });

  const okTrap = runWasmSuite(contract, WASM_DIV_S, {
    schema: WASM_CASES_SCHEMA,
    cases: [
      { name: "div_ok", args: ["i32:20", "i32:4"], expected: "i32:5" },
      { name: "div_zero_traps", args: ["i32:20", "i32:0"], expected_trap: "integer-divide-by-zero" },
    ],
  });
  assert.equal(okTrap.ok, true, okTrap.ok ? "" : okTrap.message);

  // Negative: wrong trap kind
  const wrongTrap = runWasmSuite(contract, WASM_DIV_S, {
    schema: WASM_CASES_SCHEMA,
    cases: [{ name: "wrong_trap_kind", args: ["i32:20", "i32:0"], expected_trap: "unreachable" }],
  });
  assert.equal(wrongTrap.ok, false);
  assert.match(wrongTrap.ok ? "" : wrongTrap.message, /expected trap "unreachable", got "integer-divide-by-zero"/);

  // Negative: normal return when trap expected
  const noTrap = runWasmSuite(contract, WASM_DIV_S, {
    schema: WASM_CASES_SCHEMA,
    cases: [{ name: "did_not_trap", args: ["i32:20", "i32:4"], expected_trap: "integer-divide-by-zero" }],
  });
  assert.equal(noTrap.ok, false);
  assert.match(noTrap.ok ? "" : noTrap.message, /expected trap "integer-divide-by-zero", got returned/);

  // Negative: unknown trap kind refused at parse time
  const badTrapName = runWasmSuite(contract, WASM_DIV_S, {
    schema: WASM_CASES_SCHEMA,
    cases: [{ name: "bogus_trap", args: ["i32:20", "i32:0"], expected_trap: "bogus-trap" }],
  });
  assert.equal(badTrapName.ok, false);
  assert.equal(badTrapName.ok ? "" : badTrapName.code, "case-invalid");

  // Negative: mixing expected and expected_trap refused
  const mixed = runWasmSuite(contract, WASM_DIV_S, {
    schema: WASM_CASES_SCHEMA,
    cases: [{ name: "mixed", args: ["i32:20", "i32:0"], expected: "i32:0", expected_trap: "integer-divide-by-zero" }],
  });
  assert.equal(mixed.ok, false);
  assert.equal(mixed.ok ? "" : mixed.code, "case-invalid");

  // Negative: fuel exhaustion never satisfies expected_trap
  const oom = runWasmSuite(
    contract,
    WASM_DIV_S,
    {
      schema: WASM_CASES_SCHEMA,
      cases: [{ name: "fuel_exhaust", args: ["i32:20", "i32:0"], expected_trap: "integer-divide-by-zero" }],
    },
    { maxSuiteFuel: 1 },
  );
  assert.equal(oom.ok, false);
  assert.match(oom.ok ? "" : oom.message, /aborted suite on out-of-fuel/);
});

test("wasm-cases supports float tolerance on returns and mem_checks and rejects NaN/Inf/invalid schemas", () => {
  const contract = makeWasmContract({
    id: "wasm/fadd",
    exportName: "fadd",
    params: [
      { index: 0, name: "a", type: "f32" },
      { index: 1, name: "b", type: "f32" },
    ],
    results: [{ index: 0, name: "sum", type: "f32" }],
    codeBytes: WASM_F32_ADD_AND_STORE.length,
  });

  // 0.1 + 0.2 = 0.3000000119...; 0.3f is 0x3e99999a (LE: 9a99993e)
  const okTol = runWasmSuite(contract, WASM_F32_ADD_AND_STORE, {
    schema: WASM_CASES_SCHEMA,
    cases: [
      {
        name: "f32_within_tol",
        args: ["f32:0.1", "f32:0.2"],
        expected: { value: "f32:0.3001", tolerance: 0.001 },
        mem_checks: [{ offset: 0, hex: "9a99993e", tolerance: 0.001, lane_type: "f32" }],
      },
    ],
  });
  assert.equal(okTol.ok, true, okTol.ok ? "" : okTol.message);

  // Negative: NaN never passes tolerance!
  const nanTol = runWasmSuite(contract, WASM_F32_ADD_AND_STORE, {
    schema: WASM_CASES_SCHEMA,
    cases: [{ name: "nan_fails_tol", args: ["f32:nan", "f32:1.0"], expected: { value: "f32:1.0", tolerance: 100.0 } }],
  });
  assert.equal(nanTol.ok, false);

  // Negative: tolerance on i32 is refused as case-invalid
  const intTol = runWasmSuite(contract, WASM_F32_ADD_AND_STORE, {
    schema: WASM_CASES_SCHEMA,
    cases: [{ name: "int_tol", args: ["f32:1.0", "f32:2.0"], expected: { value: "i32:3", tolerance: 0.1 } }],
  });
  assert.equal(intTol.ok, false);
  assert.equal(intTol.ok ? "" : intTol.code, "case-invalid");

  // Negative: mem_checks lane_type without tolerance is refused
  const bareLane = runWasmSuite(contract, WASM_F32_ADD_AND_STORE, {
    schema: WASM_CASES_SCHEMA,
    cases: [
      {
        name: "bare_lane",
        args: ["f32:1.0", "f32:2.0"],
        expected: "f32:3.0",
        mem_checks: [{ offset: 0, hex: "00004040", lane_type: "f32" }],
      },
    ],
  });
  assert.equal(bareLane.ok, false);
  assert.equal(bareLane.ok ? "" : bareLane.code, "case-invalid");
});

test("wasm-cases supports per-step mem_writes and mem_checks in multi-step cases", () => {
  const contract = makeWasmContract({
    id: "wasm/acc",
    exportName: "acc",
    params: [{ index: 0, name: "delta", type: "i32" }],
    results: [{ index: 0, name: "total", type: "i32" }],
    codeBytes: WASM_MEM_ACCUM.length,
  });

  const okSteps = runWasmSuite(contract, WASM_MEM_ACCUM, {
    schema: WASM_CASES_SCHEMA,
    cases: [
      {
        name: "per_step_mem",
        mem_writes: [{ offset: 0, hex: "01000000" }],
        steps: [
          { args: ["i32:4"], expected: "i32:5", mem_checks: [{ offset: 0, hex: "05000000" }] },
          { mem_writes: [{ offset: 0, hex: "0a000000" }], args: ["i32:2"], expected: "i32:12", mem_checks: [{ offset: 0, hex: "0c000000" }] },
        ],
      },
    ],
  });
  assert.equal(okSteps.ok, true, okSteps.ok ? "" : okSteps.message);

  // Negative: wrong intermediate step mem_check fails closed on step 0
  const badStepMem = runWasmSuite(contract, WASM_MEM_ACCUM, {
    schema: WASM_CASES_SCHEMA,
    cases: [
      {
        name: "bad_step_mem",
        mem_writes: [{ offset: 0, hex: "01000000" }],
        steps: [
          { args: ["i32:4"], expected: "i32:5", mem_checks: [{ offset: 0, hex: "06000000" }] },
          { args: ["i32:1"], expected: "i32:6" },
        ],
      },
    ],
  });
  assert.equal(badStepMem.ok, false);
  assert.match(badStepMem.ok ? "" : badStepMem.message, /step 0 memory byte at offset 0/);
});

test("wasm-cases supports multi-step persistence and cooperative multi-thread plans on shared linear memory", () => {
  const contract = makeWasmContract({
    id: "wasm/shared_inc",
    exportName: "inc",
    target: "wasm32-core-threads",
    profile: "zerolang-wasm32-threads-v1",
    shared: true,
    sideEffect: "atomic_wait",
    params: [
      { index: 0, name: "addr", type: "i32" },
      { index: 1, name: "delta", type: "i32" },
    ],
    results: [{ index: 0, name: "after", type: "i32" }],
    codeBytes: WASM_SHARED_ATOMIC_INC.length,
  });

  // Positive: multi-step shared-memory case persists memory across steps!
  const multiStep = runWasmSuite(contract, WASM_SHARED_ATOMIC_INC, {
    schema: WASM_CASES_SCHEMA,
    cases: [
      {
        name: "shared_multi_step",
        mem_writes: [{ offset: 0, hex: "00000000" }],
        steps: [
          { args: ["i32:0", "i32:1"], expected: "i32:1", mem_checks: [{ offset: 0, hex: "01000000" }] },
          { args: ["i32:0", "i32:2"], expected: "i32:3", mem_checks: [{ offset: 0, hex: "03000000" }] },
          { args: ["i32:0", "i32:3"], expected: "i32:6" },
        ],
        mem_checks: [{ offset: 0, hex: "06000000" }],
      },
    ],
  });
  assert.equal(multiStep.ok, true, multiStep.ok ? "" : multiStep.message);

  // Positive: cooperative multi-thread case (2 threads atomically incrementing distinct/shared slots)
  const multiThread = runWasmSuite(contract, WASM_SHARED_ATOMIC_INC, {
    schema: WASM_CASES_SCHEMA,
    cases: [
      {
        name: "two_threads_atomic",
        mem_writes: [{ offset: 0, hex: "0000000000000000" }],
        schedule: "round-robin",
        quantum: 1,
        threads: [
          { args: ["i32:0", "i32:5"], expected: "i32:5" },
          { args: ["i32:4", "i32:9"], expected: "i32:9" },
        ],
        mem_checks: [{ offset: 0, hex: "0500000009000000" }],
      },
      {
        name: "thread_trap_unaligned",
        threads: [
          { args: ["i32:0", "i32:1"], expected: "i32:1" },
          { args: ["i32:1", "i32:1"], expected_trap: "unaligned-atomic-access" },
        ],
      },
    ],
  });
  assert.equal(multiThread.ok, true, multiThread.ok ? "" : multiThread.message);
  assert.equal(multiThread.report.executed, 2);

  // Negative: wrong worker expectation in threads case fails closed
  const badThread = runWasmSuite(contract, WASM_SHARED_ATOMIC_INC, {
    schema: WASM_CASES_SCHEMA,
    cases: [
      {
        name: "thread_mismatch",
        threads: [
          { args: ["i32:0", "i32:5"], expected: "i32:5" },
          { args: ["i32:4", "i32:9"], expected: "i32:10" },
        ],
      },
    ],
  });
  assert.equal(badThread.ok, false);
  assert.match(badThread.ok ? "" : badThread.message, /thread 1 expected i32:10, got i32:9/);

  // Negative: threads case on non-shared module fails closed
  const nonSharedContract = makeWasmContract({
    id: "wasm/div_s",
    exportName: "div",
    params: [
      { index: 0, name: "a", type: "i32" },
      { index: 1, name: "b", type: "i32" },
    ],
    results: [{ index: 0, name: "q", type: "i32" }],
    codeBytes: WASM_DIV_S.length,
  });
  const nonSharedThreads = runWasmSuite(nonSharedContract, WASM_DIV_S, {
    schema: WASM_CASES_SCHEMA,
    cases: [
      {
        name: "threads_without_shared_mem",
        threads: [{ args: ["i32:10", "i32:2"], expected: "i32:5" }],
      },
    ],
  });
  assert.equal(nonSharedThreads.ok, false);
  assert.match(nonSharedThreads.ok ? "" : nonSharedThreads.message, /threads cases require an imported shared linear memory/);

  // Negative: threads count exceeding MAX_WASM_THREADS_PER_CASE fails closed at parse time
  const tooManyThreads = [];
  for (let t = 0; t < MAX_WASM_THREADS_PER_CASE + 1; t++) {
    tooManyThreads.push({ args: ["i32:0", "i32:1"], expected: "i32:1" });
  }
  const overThreads = runWasmSuite(contract, WASM_SHARED_ATOMIC_INC, {
    schema: WASM_CASES_SCHEMA,
    cases: [{ name: "too_many_threads", threads: tooManyThreads }],
  });
  assert.equal(overThreads.ok, false);
  assert.equal(overThreads.ok ? "" : overThreads.code, "case-invalid");
});

// Hand-authored shared-memory module with an active data segment ([0] = 5) AND a mutable
// instance-local global ($g0 = 10):
//   export "step_op"(delta: i32) -> (i32):
//     $g0 = $g0 + delta
//     old = i32.atomic.rmw.add [0], $g0
//     return old + $g0
const WASM_SHARED_ACTIVE_DATA_AND_GLOBAL: readonly number[] = [
  0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
  // Type 0: (i32) -> (i32)
  0x01, 0x06, 0x01, 0x60, 0x01, 0x7f, 0x01, 0x7f,
  // Import 0: "env"."memory" shared min=1 max=1
  0x02, 0x10, 0x01,
  0x03, 0x65, 0x6e, 0x76,
  0x06, 0x6d, 0x65, 0x6d, 0x6f, 0x72, 0x79,
  0x02, 0x03, 0x01, 0x01,
  // Func 0 -> Type 0
  0x03, 0x02, 0x01, 0x00,
  // Global 0: mutable i32 = 10 (0x0a)
  0x06, 0x06, 0x01, 0x7f, 0x01, 0x41, 0x0a, 0x0b,
  // Export "step_op" -> func 0
  0x07, 0x0b, 0x01, 0x07, 0x73, 0x74, 0x65, 0x70, 0x5f, 0x6f, 0x70, 0x00, 0x00,
  // Code: global.get 0; local.get 0; i32.add; global.set 0;
  //       i32.const 0; global.get 0; i32.atomic.rmw.add align=2 offset=0;
  //       global.get 0; i32.add; end
  0x0a, 0x16, 0x01, 0x14, 0x00,
  0x23, 0x00, 0x20, 0x00, 0x6a, 0x24, 0x00,
  0x41, 0x00, 0x23, 0x00, 0xfe, 0x1e, 0x02, 0x00,
  0x23, 0x00, 0x6a, 0x0b,
  // Data section: active segment at offset 0 with bytes [0x05, 0x00, 0x00, 0x00]
  0x0b, 0x0a, 0x01, 0x00, 0x41, 0x00, 0x0b, 0x04, 0x05, 0x00, 0x00, 0x00,
];

test("shared-memory multi-step cases reuse one WasmInstance so active data segments do not clobber writes and globals persist", () => {
  const contract = makeWasmContract({
    id: "wasm/shared_stateful",
    exportName: "step_op",
    target: "wasm32-core-threads",
    profile: "zerolang-wasm32-threads-v1",
    shared: true,
    sideEffect: "atomic_wait",
    params: [{ index: 0, name: "delta", type: "i32" }],
    results: [{ index: 0, name: "total", type: "i32" }],
    codeBytes: WASM_SHARED_ACTIVE_DATA_AND_GLOBAL.length,
  });

  // Step 0: [0]=5 (from active data), $g0=10 -> $g0=11, [0]=5+11=16
  // Step 1: same instance! [0]=16 (not reset to 5), $g0=11 (not reset to 10) -> $g0=13, [0]=16+13=29
  const persisted = runWasmSuite(contract, WASM_SHARED_ACTIVE_DATA_AND_GLOBAL, {
    schema: WASM_CASES_SCHEMA,
    cases: [
      {
        name: "shared_instance_persists",
        steps: [
          { args: ["i32:1"], expected: "i32:16", mem_checks: [{ offset: 0, hex: "10000000" }] },
          { args: ["i32:2"], expected: "i32:29", mem_checks: [{ offset: 0, hex: "1d000000" }] },
        ],
      },
    ],
  });
  assert.equal(persisted.ok, true, persisted.ok ? "" : persisted.message);

  // Negative: expecting reset state (5 + 12 = 17) on step 1 fails closed
  const staleReset = runWasmSuite(contract, WASM_SHARED_ACTIVE_DATA_AND_GLOBAL, {
    schema: WASM_CASES_SCHEMA,
    cases: [
      {
        name: "stale_reset_fails",
        steps: [
          { args: ["i32:1"], expected: "i32:16" },
          { args: ["i32:2"], expected: "i32:17" },
        ],
      },
    ],
  });
  assert.equal(staleReset.ok, false);
  assert.match(staleReset.ok ? "" : staleReset.message, /step 1 expected i32:17, got i32:29/);
});

test("expected_trap rejects shared-memory worker start-function traps and accepts export traps after start succeeds", () => {
  // Bad module: shared memory import, start func 0 executes `unreachable` (0x00),
  // export "run" (func 1) returns i32 42 (never traps!).
  const WASM_SHARED_START_TRAPS: readonly number[] = [
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    // Type section: type 0 = () -> (), type 1 = () -> (i32)
    0x01, 0x08, 0x02,
    0x60, 0x00, 0x00,
    0x60, 0x00, 0x01, 0x7f,
    // Import section: "env"."memory" shared min=1 max=1
    0x02, 0x10, 0x01,
    0x03, 0x65, 0x6e, 0x76,
    0x06, 0x6d, 0x65, 0x6d, 0x6f, 0x72, 0x79,
    0x02, 0x03, 0x01, 0x01,
    // Function section: func 0 -> type 0 (start), func 1 -> type 1 (export "run")
    0x03, 0x03, 0x02, 0x00, 0x01,
    // Export section: "run" -> func 1
    0x07, 0x07, 0x01, 0x03, 0x72, 0x75, 0x6e, 0x00, 0x01,
    // Start section: func 0
    0x08, 0x01, 0x00,
    // Code section: func 0 = unreachable; end; func 1 = i32.const 42; end
    0x0a, 0x0a, 0x02,
    0x03, 0x00, 0x00, 0x0b,
    0x04, 0x00, 0x41, 0x2a, 0x0b,
  ];

  // Good module: shared memory import, start func 0 succeeds (nop),
  // export "run" (func 1) executes `unreachable` (0x00).
  const WASM_SHARED_EXPORT_TRAPS: readonly number[] = [
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    0x01, 0x08, 0x02,
    0x60, 0x00, 0x00,
    0x60, 0x00, 0x01, 0x7f,
    0x02, 0x10, 0x01,
    0x03, 0x65, 0x6e, 0x76,
    0x06, 0x6d, 0x65, 0x6d, 0x6f, 0x72, 0x79,
    0x02, 0x03, 0x01, 0x01,
    0x03, 0x03, 0x02, 0x00, 0x01,
    0x07, 0x07, 0x01, 0x03, 0x72, 0x75, 0x6e, 0x00, 0x01,
    0x08, 0x01, 0x00,
    0x0a, 0x09, 0x02,
    0x03, 0x00, 0x01, 0x0b, // func 0 (start): nop; end
    0x03, 0x00, 0x00, 0x0b, // func 1 (run): unreachable; end
  ];

  const badContract = makeWasmContract({
    id: "wasm/shared_start_trap",
    exportName: "run",
    target: "wasm32-core-threads",
    profile: "zerolang-wasm32-threads-v1",
    shared: true,
    sideEffect: "atomic_wait",
    params: [],
    results: [{ index: 0, name: "out", type: "i32" }],
    codeBytes: WASM_SHARED_START_TRAPS.length,
  });

  // Bad case 1: single-worker shared-memory case expecting "unreachable" must NOT accept start-function trap.
  const badSingle = runWasmSuite(badContract, WASM_SHARED_START_TRAPS, {
    schema: WASM_CASES_SCHEMA,
    cases: [{ name: "start_trap_single", args: [], expected_trap: "unreachable" }],
  });
  assert.equal(badSingle.ok, false, "start-function trap must not satisfy single-worker expected_trap");

  // Bad case 2: multi-thread case expecting "unreachable" must NOT accept start-function trap.
  const badThreads = runWasmSuite(badContract, WASM_SHARED_START_TRAPS, {
    schema: WASM_CASES_SCHEMA,
    cases: [
      {
        name: "start_trap_threads",
        threads: [
          { args: [], expected_trap: "unreachable" },
          { args: [], expected_trap: "unreachable" },
        ],
      },
    ],
  });
  assert.equal(badThreads.ok, false, "start-function trap must not satisfy multi-thread expected_trap");

  // Good cases: start succeeds and export itself traps -> PASSES in both single-worker and multi-thread modes.
  const goodContract = makeWasmContract({
    id: "wasm/shared_export_trap",
    exportName: "run",
    target: "wasm32-core-threads",
    profile: "zerolang-wasm32-threads-v1",
    shared: true,
    sideEffect: "atomic_wait",
    params: [],
    results: [{ index: 0, name: "out", type: "i32" }],
    codeBytes: WASM_SHARED_EXPORT_TRAPS.length,
  });
  const goodSingle = runWasmSuite(goodContract, WASM_SHARED_EXPORT_TRAPS, {
    schema: WASM_CASES_SCHEMA,
    cases: [{ name: "export_trap_single", args: [], expected_trap: "unreachable" }],
  });
  assert.equal(goodSingle.ok, true, goodSingle.ok ? "" : goodSingle.message);

  const goodThreads = runWasmSuite(goodContract, WASM_SHARED_EXPORT_TRAPS, {
    schema: WASM_CASES_SCHEMA,
    cases: [
      {
        name: "export_trap_threads",
        threads: [
          { args: [], expected_trap: "unreachable" },
          { args: [], expected_trap: "unreachable" },
        ],
      },
    ],
  });
  assert.equal(goodThreads.ok, true, goodThreads.ok ? "" : goodThreads.message);
});
