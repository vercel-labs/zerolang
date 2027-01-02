/**
 * Running a catalog bundle's public cases in the isolated guest.
 *
 * A case is a literal: bytes in, a value out. The guest leaf ABI hands the routine one
 * read-only buffer in `rdi` and its length in `rsi`, and leaves `rax`, `rcx`, `rdx`, and
 * `r8` to `r11` at zero. So a case runs only when the routine's shape is that one: a
 * read-only buffer, a length the case supplies, and expectations in registers the run
 * reports. A case that needs a writable buffer, a second pointer, a file descriptor, or a
 * nonzero value in another register is not executable under this ABI, and the report names
 * the case and the reason instead of counting it as a pass.
 *
 * The mapping from a case's fields to those registers is per bundle and explicit: a bundle
 * with no adapter runs nothing, and a case that omits a field its adapter names is a
 * failure, never a skip that reads as success.
 */
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { DEFAULT_ARCH } from "../arch/descriptor.ts";
import { CASES_SCHEMA_V2, parseCases, type CatalogCase, type CaseParamArg } from "./cases.ts";
import { planCaseSteps as planCatalogSteps, type CasePlan, type PlannedExpectation } from "./case-runner.ts";
import { asArr, asObj, asSafeInt, asString, objGet, parseJson, type JsonValue } from "./json.ts";
import type { RoutineContract } from "./schema.ts";
import { DEFAULT_LIMITS, runGuest, type RunReply } from "../host/guest-exec.ts";
import type { TraceStep } from "../host/protocol.ts";
import { parseHexInput } from "../verify/parse-hex.ts";

/** One expected register value a case names. */
type Expectation = {
  /** The case field that holds the expected value. */
  field: string;
  /** The register the run reports it in. */
  register: "rax" | "rcx" | "rdx" | "x0" | "x1" | "x2";
  /** True when the field is a hex string, false when it is a decimal integer. */
  hex: boolean;
};

/**
 * How one bundle's cases map onto the leaf ABI. `buffer` and, when present, `offset` and
 * `length` decide the bytes and the length register; every other register the guest leaves
 * at zero, so a bundle whose contract takes one must not be described here.
 */
export type CaseAdapter = {
  id: string;
  buffer: string;
  offset: string | null;
  length: string | null;
  expects: readonly Expectation[];
};

/**
 * The bundles whose public cases the leaf ABI can decide: one read-only buffer, a length,
 * and values returned in registers. Each entry names the fields its cases actually use.
 */
export const CASE_ADAPTERS: readonly CaseAdapter[] = [
  {
    id: "core/strlen",
    buffer: "buf_hex",
    offset: "buf_offset",
    length: "max_len",
    expects: [{ field: "expected_rax", register: "rax", hex: false }],
  },
  {
    id: "core/parse_u64_dec",
    buffer: "input_hex",
    offset: null,
    length: null,
    expects: [
      { field: "expected_rax_hex", register: "rax", hex: true },
      { field: "expected_rcx", register: "rcx", hex: false },
      { field: "expected_rdx", register: "rdx", hex: false },
    ],
  },
  {
    id: "core/parse_i64_dec",
    buffer: "input_hex",
    offset: null,
    length: null,
    expects: [
      { field: "expected_rax_hex", register: "rax", hex: true },
      { field: "expected_rcx", register: "rcx", hex: false },
      { field: "expected_rdx", register: "rdx", hex: false },
    ],
  },
  {
    id: "core/parse_u64_hex",
    buffer: "input_hex",
    offset: null,
    length: null,
    expects: [
      { field: "expected_rax_hex", register: "rax", hex: true },
      { field: "expected_rcx", register: "rcx", hex: false },
      { field: "expected_rdx", register: "rdx", hex: false },
    ],
  },
];

export type CaseOutcome = {
  name: string;
  /** False when the case was not run, and `detail` says why. */
  executed: boolean;
  ok: boolean;
  detail: string;
};

export type CaseReport = {
  /** How many cases ran in the guest. */
  executed: number;
  /** How many cases the leaf ABI cannot decide. */
  skipped: number;
  /** How many cases ran and disagreed with their expectation. */
  failed: number;
  /**
   * Why the suite did not run at all, when the host could not run a guest: the helper is
   * missing, or the host gives it no namespace to isolate with. Empty when it ran.
   */
  host: string;
  cases: CaseOutcome[];
};/** The trace is capped so one long input cannot make a reply unbounded. */
const MAX_TRACE_STEPS = 65536;

function emptyReport(): CaseReport {
  return { executed: 0, skipped: 0, failed: 0, host: "", cases: [] };
}

function adapterFor(id: string): CaseAdapter | null {
  for (const adapter of CASE_ADAPTERS) {
    if (adapter.id === id) {
      return adapter;
    }
  }
  return null;
}

/** A hex string as bytes, or null when it is not hexadecimal. An empty string is no bytes. */
function hexBytes(text: string): number[] | null {
  if (text.trim().length === 0) {
    return [];
  }
  const parsed = parseHexInput(text);
  return parsed.ok === false ? null : parsed.bytes;
}

/**
 * A 64-bit value as 16 lowercase hex digits. Whether the text is hex or decimal comes from
 * the caller, never from the digits: `19` is nineteen in a decimal field and the byte the
 * hex field says, and guessing between them would compare the wrong number.
 */
function hex64(text: string, isHex: boolean): string | null {
  const trimmed = text.trim();
  if (isHex) {
    const digits = trimmed.startsWith("0x") || trimmed.startsWith("0X") ? trimmed.slice(2) : trimmed;
    if (/^[0-9a-fA-F]{1,16}$/.test(digits) === false) {
      return null;
    }
    return digits.toLowerCase().padStart(16, "0");
  }
  if (/^[0-9]+$/.test(trimmed) === false) {
    return null;
  }
  const value = Number(trimmed);
  if (Number.isSafeInteger(value) === false || value < 0) {
    return null;
  }
  return value.toString(16).padStart(16, "0");
}

function sameText(left: string, right: string): boolean {
  return left === right;
}

type PlannedCase =
  | { ok: true; name: string; input: Uint8Array; expects: { register: string; want: string }[]; trace: boolean }
  | { ok: false; name: string; detail: string };

/** Reads one case against its bundle's adapter, or names the field that does not fit. */
function planCase(adapter: CaseAdapter, item: JsonValue, index: number): PlannedCase {
  const obj = asObj(item);
  if (obj === null) {
    return { ok: false, name: `case ${String(index)}`, detail: "the case is not an object" };
  }
  const named = asString(objGet(obj, "name"));
  const name = named === null || named.length === 0 ? `case ${String(index)}` : named;
  const bufferHex = asString(objGet(obj, adapter.buffer));
  if (bufferHex === null) {
    return { ok: false, name, detail: `the case names no ${adapter.buffer}` };
  }
  const buffer = hexBytes(bufferHex);
  if (buffer === null) {
    return { ok: false, name, detail: `${adapter.buffer} is not hex bytes` };
  }
  let body = buffer;
  if (adapter.offset !== null) {
    const offset = asSafeInt(objGet(obj, adapter.offset));
    if (offset === null || offset < 0 || offset > buffer.length) {
      return { ok: false, name, detail: `${adapter.offset} is not an offset inside ${adapter.buffer}` };
    }
    body = buffer.slice(offset);
  }
  if (adapter.length !== null) {
    const length = asSafeInt(objGet(obj, adapter.length));
    if (length === null || length < 0 || length > body.length) {
      return { ok: false, name, detail: `${adapter.length} is not a length inside ${adapter.buffer}` };
    }
    body = body.slice(0, length);
  }
  const expects: { register: string; want: string }[] = [];
  for (const expectation of adapter.expects) {
    const raw = objGet(obj, expectation.field);
    if (raw === null) {
      return { ok: false, name, detail: `the case names no ${expectation.field}` };
    }
    const want = expectation.hex ? asString(raw) : asSafeInt(raw);
    if (want === null) {
      return { ok: false, name, detail: `${expectation.field} is not ${expectation.hex ? "a hex value" : "an integer"}` };
    }
    const text = typeof want === "number" ? String(want) : want;
    const canonical = hex64(text, expectation.hex);
    if (canonical === null) {
      return { ok: false, name, detail: `${expectation.field} is not a 64-bit value` };
    }
    expects.push({ register: expectation.register, want: canonical });
  }
  return { ok: true, name, input: Uint8Array.from(body), expects, trace: false };
}

/** Host conditions that mean the guest never started, as opposed to a case that failed. */
function hostProblem(error: string): boolean {
  return (
    error === "guest-exec-missing" ||
    error === "guest-build" ||
    error === "arch-mismatch" ||
    error === "namespaces-unavailable" ||
    error === "isolation-unavailable" ||
    error === "guest-spawn" ||
    error === "guest-nonsense" ||
    error === "wsl-missing" ||
    error === "wsl-no-distribution" ||
    error === "wsl-not-wsl2"
  );
}

/** The registers a run left, as 16 hex digits: primary result from the verdict, secondary from final GPRs (or trace fallback). */
function returnedRegisters(
  reply: RunReply,
): { rax: string; rcx: string | null; rdx: string | null; x0: string; x1: string | null; x2: string | null } {
  const primary = hex64(reply.run.result, true);
  let rcx: string | null = null;
  let rdx: string | null = null;
  let x1: string | null = null;
  let x2: string | null = null;
  const regs = reply.run.registers;
  if (regs !== undefined && regs !== null) {
    if (typeof regs["rcx"] === "string") rcx = hex64(regs["rcx"], true);
    if (typeof regs["rdx"] === "string") rdx = hex64(regs["rdx"], true);
    if (typeof regs["x1"] === "string") x1 = hex64(regs["x1"], true);
    if (typeof regs["x2"] === "string") x2 = hex64(regs["x2"], true);
  } else {
    const steps = reply.run.trace;
    if (steps.length > 0) {
      const last = steps[steps.length - 1] as TraceStep;
      if (last.rcx !== undefined) rcx = hex64(last.rcx, true);
      if (last.rdx !== undefined) rdx = hex64(last.rdx, true);
      if (last.x1 !== undefined) x1 = hex64(last.x1, true);
      if (last.x2 !== undefined) x2 = hex64(last.x2, true);
    }
  }
  const p = primary === null ? "" : primary;
  return { rax: p, rcx, rdx, x0: p, x1, x2 };
}

/** Compares every expected register, and reports the first disagreement. */
function compareCase(expects: readonly { register: string; want: string }[], reply: RunReply): string {
  if (reply.run.outcome !== "returned") {
    const signal = reply.run.signalName === null ? "" : " (" + reply.run.signalName + ")";
    return "the run ended in " + reply.run.outcome + signal + ", not a return";
  }
  const got = returnedRegisters(reply);
  for (const expectation of expects) {
    let have: string | null = null;
    if (expectation.register === "rax") have = got.rax;
    else if (expectation.register === "rcx") have = got.rcx;
    else if (expectation.register === "rdx") have = got.rdx;
    else if (expectation.register === "x0") have = got.x0;
    else if (expectation.register === "x1") have = got.x1;
    else if (expectation.register === "x2") have = got.x2;
    if (have === null || have === "") {
      return "the run did not report " + expectation.register;
    }
    if (sameText(have, expectation.want) === false) {
      return expectation.register + " is 0x" + have + ", the case expects 0x" + expectation.want;
    }
  }
  return "";
}

function caseName(item: JsonValue, index: number): string {
  const obj = asObj(item);
  const named = obj === null ? null : asString(objGet(obj, "name"));
  return named === null || named.length === 0 ? `case ${String(index)}` : named;
}

function registersNamed(expects: readonly { register: string; want: string }[]): string {
  const names: string[] = [];
  for (const expectation of expects) {
    names.push(expectation.register);
  }
  return names.join(", ");
}

/**
 * Runs every case in a bundle's `tests/public.json`. `raw` is the parsed file the caller
 * already digested and validated, and `bytes` is the same bundle code the static verifier
 * read, so the cases run exactly the bytes that were verified.
 */
/** Write a case's files into a directory the guest can read at /fixture. A case that names files
 *  needs a guest root, so a host that cannot give one reports the case rather than failing it. */
function writeFixtureDir(files: Record<string, string>): string {
  const dir = mkdtempSync(join(tmpdir(), "zerolang-fixture-"));
  for (const [name, hex] of Object.entries(files)) {
    const bytes = Buffer.alloc(hex.length / 2);
    for (let i = 0; i < bytes.length; i++) bytes[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
    writeFileSync(join(dir, name), bytes, { mode: 0o444 });
  }
  return dir;
}

const PATH_METADATA_SYSCALLS: ReadonlySet<string> = new Set([
  "stat",
  "lstat",
  "access",
  "statfs",
  "newfstatat",
  "statx",
  "readlink",
  "readlinkat",
  "faccessat",
  "faccessat2",
  "getcwd",
]);

/**
 * True when the run could not give the guest an empty chroot root (`isolation.root !== true`),
 * which both `/fixture` file cases and Landlock-blocked path-metadata syscalls (`getcwd`,
 * `newfstatat`, `readlinkat`, etc. — blocked by `guest-exec.c` when `allow_path_meta == 0`) require.
 */
export function needsRootAndHasNone(one: CatalogCase, reply: RunReply): boolean {
  const needsRoot =
    one.files !== undefined ||
    (one.syscalls !== undefined && one.syscalls.some((s) => PATH_METADATA_SYSCALLS.has(s)));
  if (!needsRoot) return false;
  return reply.run.isolation === null || reply.run.isolation === undefined || reply.run.isolation.root !== true;
}

const CATALOG_CASE_CODE_VA = 0x1_0000_0000;

function guestRodataLayout(
  contract: RoutineContract | null,
  rodataBytes: readonly number[] | null,
): { readonly codeVa: number | undefined; readonly roRegions: readonly { readonly va: number; readonly bytes: Uint8Array }[] | undefined } {
  if (
    contract !== null &&
    contract.rodata !== null &&
    contract.rodata.pc_rel_offset !== undefined &&
    rodataBytes !== null &&
    rodataBytes.length > 0
  ) {
    return {
      codeVa: CATALOG_CASE_CODE_VA,
      roRegions: [{ va: CATALOG_CASE_CODE_VA + contract.rodata.pc_rel_offset, bytes: Uint8Array.from(rodataBytes) }],
    };
  }
  return { codeVa: undefined, roRegions: undefined };
}

export function runPublicCases(
  id: string,
  bytes: readonly number[],
  raw: JsonValue,
  targetArch: string = DEFAULT_ARCH.id,
  contract: RoutineContract | null = null,
  rodataBytes: readonly number[] | null = null,
): CaseReport {
  if (contract !== null) {
    const root = asObj(raw);
    if (root !== null && asString(objGet(root, "schema")) === CASES_SCHEMA_V2) {
      return runV2Cases(contract, bytes, raw, targetArch, rodataBytes);
    }
  }
  const roLayout = guestRodataLayout(contract, rodataBytes);
  const report = emptyReport();
  const adapter = adapterFor(id);
  const root = asObj(raw);
  const items = root === null ? null : asArr(objGet(root, "cases"));
  if (items === null) {
    report.failed += 1;
    report.cases.push({
      name: "tests/public.json",
      executed: false,
      ok: false,
      detail: "the cases file has no cases list",
    });
    return report;
  }
  const code = Uint8Array.from(bytes);
  for (let i = 0; i < items.length; i++) {
    const item = items[i] as JsonValue;
    if (adapter === null) {
      report.skipped += 1;
      report.cases.push({
        name: caseName(item, i),
        executed: false,
        ok: true,
        detail: "no case adapter for " + id + ": the leaf ABI cannot decide this bundle's cases",
      });
      continue;
    }
    const planned = planCase(adapter, item, i);
    if (planned.ok === false) {
      /* A case the adapter cannot read is a failure of the bundle's own cases file: it
       * names a field that is missing, out of its buffer, or not a 64-bit value. */
      report.failed += 1;
      report.cases.push({ name: planned.name, executed: false, ok: false, detail: planned.detail });
      continue;
    }
    const reply = runGuest({
      code,
      stdin: planned.input,
      limits: DEFAULT_LIMITS,
      trace: planned.trace,
      maxSteps: planned.trace ? MAX_TRACE_STEPS : 0,
      unverified: roLayout.roRegions !== undefined,
      requireNamespaces: true,
      targetArch,
      codeVa: roLayout.codeVa,
      roRegions: roLayout.roRegions,
    });
    if (reply.error !== "") {
      if (hostProblem(reply.error)) {
        /* The host, not the bundle: no case ran, and the report says so rather than
         * counting the case either way. */
        report.host = reply.error;
        report.skipped += 1;
        report.cases.push({
          name: planned.name,
          executed: false,
          ok: true,
          detail: "the host ran no guest: " + reply.error + ": " + reply.detail,
        });
        continue;
      }
      report.executed += 1;
      report.failed += 1;
      report.cases.push({ name: planned.name, executed: true, ok: false, detail: reply.error + ": " + reply.detail });
      continue;
    }
    report.executed += 1;
    const disagreement = compareCase(planned.expects, reply);
    if (disagreement === "") {
      report.cases.push({
        name: planned.name,
        executed: true,
        ok: true,
        detail: "matched " + registersNamed(planned.expects),
      });
    } else {
      report.failed += 1;
      report.cases.push({ name: planned.name, executed: true, ok: false, detail: disagreement });
    }
  }
  return report;
}

/* ---- the unified case schema ---------------------------------------- */

function u64Hex(lo: number, hi: number): string {
  const part = (value: number, width: number): string => {
    let out = value.toString(16);
    while (out.length < width) out = "0" + out;
    return out;
  };
  return "0x" + part(hi >>> 0, 8) + part(lo >>> 0, 8);
}

function addressOf(text: string): number | null {
  const clean = text.trim();
  const hex = clean.startsWith("0x") || clean.startsWith("0X") ? clean.slice(2) : clean;
  if (hex.length === 0 || !/^[0-9a-fA-F]+$/.test(hex)) return null;
  const value = Number.parseInt(hex, 16);
  return Number.isSafeInteger(value) ? value : null;
}

/** The value a run reports for one register, from `result`, final GPRs (`registers`), or trace fallback. */
function registerValue(reply: RunReply, reg: string): string | null {
  if (reg === "rax" || reg === "x0") return reply.run.result;
  const regs = reply.run.registers;
  if (regs !== undefined && regs !== null) {
    const val = regs[reg];
    return typeof val === "string" ? val : null;
  }
  const steps = reply.run.trace;
  if (steps.length === 0) return null;
  const last = steps[steps.length - 1] as TraceStep;
  const named: Record<string, string | undefined> = {
    rdi: last.rdi,
    rsi: last.rsi,
    rcx: last.rcx,
    rdx: last.rdx,
    r8: last.r8,
    r9: last.r9,
    r10: last.r10,
    r11: last.r11,
    x1: last.x1,
    x2: last.x2,
    x3: last.x3,
    x4: last.x4,
    x5: last.x5,
    x6: last.x6,
    x7: last.x7,
  };
  return named[reg] ?? null;
}

/** Two 64-bit values are equal when their canonical hex forms are: no arithmetic, so a
 * value wider than a double keeps every bit. */
/** True when two lanes agree within the named tolerance. Written so a NaN on either side is
 * a mismatch, which `Math.abs(a - b) <= tolerance` would silently pass. */
function withinTolerance(got: number, want: number, tolerance: number): boolean {
  if (!Number.isFinite(got) || !Number.isFinite(want)) return got === want;
  return Math.abs(got - want) <= tolerance;
}

/** One 32-bit float lane of a register's hex bytes, little-endian. */
function f32At(hex: string, lane: number): number | null {
  const clean = hex.startsWith("0x") ? hex.slice(2) : hex;
  const slice = clean.slice(lane * 8, lane * 8 + 8);
  if (slice.length !== 8) return null;
  const bytes = new Uint8Array(4);
  for (let i = 0; i < 4; i++) bytes[i] = Number.parseInt(slice.slice(i * 2, i * 2 + 2), 16);
  return new DataView(bytes.buffer).getFloat32(0, true);
}

/** One 64-bit IEEE-754 float lane of a register's hex bytes, little-endian. */
function f64At(hex: string, lane: number): number | null {
  const clean = hex.startsWith("0x") ? hex.slice(2) : hex;
  const slice = clean.slice(lane * 16, lane * 16 + 16);
  if (slice.length !== 16) return null;
  const bytes = new Uint8Array(8);
  for (let i = 0; i < 8; i++) bytes[i] = Number.parseInt(slice.slice(i * 2, i * 2 + 2), 16);
  return new DataView(bytes.buffer).getFloat64(0, true);
}

function bytesToHex(bytes: readonly number[]): string {
  let hex = "";
  for (const byte of bytes) hex += (byte < 16 ? "0" : "") + byte.toString(16);
  return hex;
}

function sameValue(a: string | null, b: string): boolean {
  if (a === null) return false;
  const canonical = (text: string): string | null => {
    const clean = text.trim();
    const hex = clean.startsWith("0x") || clean.startsWith("0X") ? clean.slice(2) : clean;
    if (hex.length === 0 || !/^[0-9a-fA-F]+$/.test(hex)) return null;
    return hex.toLowerCase().replace(/^0+/, "") || "0";
  };
  const left = canonical(a);
  const right = canonical(b);
  return left !== null && right !== null && left === right;
}

/** One byte past the expectation, so a write that goes on past it is visible. */
function pipeOutCap(plan: CasePlan): number {
  const expected = plan.pipeOut === undefined ? 0 : plan.pipeOut.length / 2;
  return expected + 1;
}

/** How much of a mismatch message is worth printing: enough to recognise the bytes, never the
 *  whole image. A bundle of mismatches must not become a wall of hex in the report. */
const PIPE_PREFIX_BYTES = 16;

/** A short, bounded description of some pipe bytes: how many there were, and the first few. */
function describePipeBytes(hex: string): string {
  const bytes = hex.length / 2;
  if (bytes === 0) return "nothing";
  const prefix = hex.slice(0, PIPE_PREFIX_BYTES * 2);
  const more = bytes > PIPE_PREFIX_BYTES ? ", and " + String(bytes) + " bytes" : "";
  return String(bytes) + (bytes === 1 ? " byte (" : " bytes (") + prefix + more + ")";
}

/** What the routine wrote to its pipe, against what the case says it must write. */
function checkPipeOut(plan: CasePlan, reply: RunReply): string {
  if (plan.pipeOut === undefined) return "";  // a sink case gives the pipe and checks the return
  if (reply.run.pipeOutTruncated === true) {
    return "the routine wrote past the " + String(plan.pipeOut.length / 2) + " bytes the case expects";
  }
  const got = reply.run.pipeOut ?? "";
  if (got === plan.pipeOut) return "";
  /* The message names the sizes and the start of each side, so a case cannot make the report
   * large however long its expectation is. */
  return "the pipe holds " + describePipeBytes(got) + ", the case expects " + describePipeBytes(plan.pipeOut);
}

function comparePlan(plan: CasePlan, reply: RunReply): string {
  if (reply.run.outcome !== "returned") {
    const signal = reply.run.signalName === null ? "" : " (" + reply.run.signalName + ")";
    return "the run ended in " + reply.run.outcome + signal + ", not a return";
  }
  const inputAddress = addressOf(reply.run.addresses.input);
  if (inputAddress === null) return "the run did not report its input address";
  const bufferOffset = (name: string): number | null => {
    for (const b of plan.buffers) {
      if (b.name === name) return b.offset;
    }
    return null;
  };
  for (const expected of plan.returns) {
    if (expected.kind === "int") {
      const reg = returnRegisterName(plan, expected.name);
      if (reg === null) return "the plan names a return the contract does not";
      const got = registerValue(reply, reg);
      const want = u64Hex(expected.lo, expected.hi);
      if (!sameValue(got, want)) {
        return expected.name + " is " + String(got) + ", the case expects " + want;
      }
      continue;
    }
    if (expected.kind === "null") {
      const reg = returnRegisterName(plan, expected.name);
      if (reg === null) return "the plan names a return the contract does not";
      const got = registerValue(reply, reg);
      if (got === null || !sameValue(got, "0x0")) return expected.name + " is " + String(got) + ", the case expects null";
      continue;
    }
    if (expected.kind === "ptr") {
      const offset = bufferOffset(expected.buffer);
      if (offset === null) return "the case points a return at a buffer the plan does not hold";
      const reg = returnRegisterName(plan, expected.name);
      if (reg === null) return "the plan names a return the contract does not";
      const got = registerValue(reply, reg);
      const want = "0x" + (inputAddress + offset + expected.offset).toString(16);
      if (!sameValue(got, want)) return expected.name + " is " + String(got) + ", the case expects " + want;
      continue;
    }
    if (expected.kind === "param") {
      const reg = returnRegisterName(plan, expected.name);
      if (reg === null) return "the plan names a return the contract does not";
      let want: string | null = null;
      for (const p of plan.params) {
        if (p.name === expected.param && p.kind === "span") want = "0x" + (inputAddress + p.offset).toString(16);
      }
      if (want === null) return "the case aliases a return to a parameter that is not a span";
      const got = registerValue(reply, reg);
      if (!sameValue(got, want)) return expected.name + " is " + String(got) + ", the case expects " + want;
      continue;
    }
    const reg = plan.returnRegs[expected.name];
    const isVecReg = reg !== undefined && (reg.startsWith("xmm") || (reg.startsWith("v") && reg.length >= 2));
    if (!isVecReg) return expected.name + " is a vector return the contract does not place in a vector register";
    const lane = Number.parseInt(reg.startsWith("xmm") ? reg.slice(3) : reg.slice(1), 10);
    const reported = reply.run.vectors?.[lane];
    if (reported === undefined || reported === null) return expected.name + " has no reported vector register";
    if (expected.tolerance !== undefined) {
      const isDouble = expected.kind === "f64";
      const laneCount = isDouble ? expected.bytes.length / 8 : expected.bytes.length / 4;
      for (let lane = 0; lane < laneCount; lane++) {
        const got = isDouble ? f64At(reported, lane) : f32At(reported, lane);
        const want = isDouble ? f64At(bytesToHex(expected.bytes), lane) : f32At(bytesToHex(expected.bytes), lane);
        if (got === null || want === null) return expected.name + " has an unreadable lane";
        /* A tolerance widens the comparison, it never excuses a value the case did not ask
         * for: a NaN lane makes |a-b| > tol false, so the test is written as "not within" and
         * a non-finite lane against a finite expectation is a mismatch before any arithmetic. */
        if (Number.isFinite(want) && !Number.isFinite(got)) {
          return expected.name + " lane " + String(lane) + " is " + String(got) + ", the case expects " + String(want);
        }
        if (!withinTolerance(got, want, expected.tolerance)) {
          return expected.name + " lane " + String(lane) + " is " + String(got) + ", the case expects " + String(want) + " within " + String(expected.tolerance);
        }
      }
      continue;
    }
    for (let i = 0; i < expected.bytes.length; i++) {
      const pair = reported.slice(i * 2, i * 2 + 2);
      if (pair.length !== 2) return expected.name + " reports a short vector";
      if (Number.parseInt(pair, 16) !== expected.bytes[i]) {
        return expected.name + " lane byte " + String(i) + " is 0x" + pair + ", the case expects 0x" + expected.bytes[i]!.toString(16).padStart(2, "0");
      }
    }
    continue;
  }
  if (plan.post.length > 0) {
    const after = reply.inputAfter;
    if (after === undefined || after === null) return "the run returned no post image";
    for (const post of plan.post) {
      const offset = bufferOffset(post.buffer);
      if (offset === null) return "the case posts a buffer the plan does not hold";
      if (plan.postTolerance !== undefined) {
        /* One linear pass over the two images as typed arrays. Reading lanes through hex
         * strings rebuilt the whole image per lane, which is quadratic work in the verifier
         * process, outside anything the guest's limits bound. */
        const length = post.bytes.length;
        if (length % 4 !== 0) return post.buffer + " post image is not a whole number of 32-bit lanes";
        const gotBytes = Uint8Array.from(after.slice(offset, offset + length));
        if (gotBytes.length !== length) return post.buffer + " was not reported in full by the run";
        const wantBytes = Uint8Array.from(post.bytes);
        const gotLanes = new DataView(gotBytes.buffer, gotBytes.byteOffset, length);
        const wantLanes = new DataView(wantBytes.buffer, wantBytes.byteOffset, length);
        for (let at = 0; at < length; at += 4) {
          const got = gotLanes.getFloat32(at, true);
          const want = wantLanes.getFloat32(at, true);
          if (Number.isFinite(want) && !Number.isFinite(got)) {
            return post.buffer + " lane " + String(at / 4) + " is " + String(got) + ", the case expects " + String(want);
          }
          if (!withinTolerance(got, want, plan.postTolerance)) {
            return (
              post.buffer + " lane " + String(at / 4) + " is " + String(got) +
              ", the case expects " + String(want) + " within " + String(plan.postTolerance)
            );
          }
        }
        continue;
      }
      for (let i = 0; i < post.bytes.length; i++) {
        const got = after[offset + i];
        if (got !== post.bytes[i]) {
          return post.buffer + " at offset " + String(offset + i) + " is " + String(got) + ", the case expects " + String(post.bytes[i]);
        }
      }
    }
  }
  return "";
}

function returnRegisterName(plan: CasePlan, name: string): string | null {
  return plan.returnRegs[name] ?? null;
}

function runV2Cases(
  contract: RoutineContract,
  bytes: readonly number[],
  raw: JsonValue,
  targetArch: string,
  rodataBytes: readonly number[] | null = null,
): CaseReport {
  const roLayout = guestRodataLayout(contract, rodataBytes);
  const report = emptyReport();
  const parsed = parseCases(raw, contract);
  if (!parsed.ok) {
    report.failed += 1;
    report.cases.push({ name: "tests/public.json", executed: false, ok: false, detail: parsed.code + ": " + parsed.message });
    return report;
  }
  if (parsed.value.cases.length === 0) {
    report.cases.push({ name: "tests/public.json", executed: false, ok: true, detail: "the bundle lists no cases" });
    return report;
  }
  for (const one of parsed.value.cases as readonly CatalogCase[]) {
    const planned = planCatalogSteps(one, contract);
    if (!planned.ok) {
      const unsupported = planned.code === "case-unsupported";
      if (unsupported) report.skipped += 1;
      else report.failed += 1;
      report.cases.push({ name: one.name, executed: false, ok: unsupported, detail: planned.code + ": " + planned.message });
      continue;
    }
    const many = planned.count > 1;
    const firstPlan = planned.planAt(0);
    if (!firstPlan.ok) {
      const unsupported = firstPlan.code === "case-unsupported";
      if (unsupported) report.skipped += 1;
      else report.failed += 1;
      report.cases.push({ name: one.name, executed: false, ok: unsupported, detail: firstPlan.code + ": " + firstPlan.message });
      continue;
    }
    /* One process, several calls: the helper re-enters the leaf with each call's registers, so
     * descriptor, pipe and futex state carries between the steps instead of being lost with a
     * process. The reply reports what every call returned, in order. */
    if ((firstPlan.plan as CasePlan).sameProcess === true) {
      const calls: Record<string, string>[] = [];
      const plans: CasePlan[] = [];
      let broken = "";
      for (let index = 0; index < planned.count; index++) {
        const built = planned.planAt(index);
        if (!built.ok) {
          broken = "step " + String(index + 1) + ": " + built.code + ": " + built.message;
          break;
        }
        const plan = built.plan as CasePlan;
        /* A vector parameter or a vector return cannot be set or read per call: the stub loads
         * the vector registers once, before the first call. A case that asks for one is refused
         * rather than run with that input silently dropped. */
        for (const p of plan.params) {
          if (p.kind === "vec") {
            broken = "step " + String(index + 1) + ": case-same-process-vectors: a vector parameter cannot be given per call";
            break;
          }
        }
        for (const e of plan.returns) {
          if (broken !== "") break;
          const reg = plan.returnRegs[e.name];
          if (reg !== undefined && (reg.startsWith("xmm") || (reg.startsWith("v") && reg.length >= 2))) {
            broken = "step " + String(index + 1) + ": case-same-process-vectors: a vector return cannot be read per call";
            break;
          }
        }
        if (broken !== "") break;
        plans.push(plan);
        const regs: Record<string, string> = {};
        for (const p of plan.params) {
          if (p.kind === "int") regs[p.reg] = u64Hex(p.lo, p.hi);
          else if (p.kind === "span") regs[p.reg] = "input+0x" + p.offset.toString(16);
        }
        calls.push(regs);
      }
      if (broken !== "") {
        report.executed += 1;
        report.failed += 1;
        report.cases.push({ name: one.name, executed: true, ok: false, detail: broken });
        continue;
      }
      const last = plans[plans.length - 1] as CasePlan;
      const fixtureDir = one.files === undefined ? undefined : writeFixtureDir(one.files);
      const reply = runGuest({
        fixtureDir,
        code: Uint8Array.from(bytes),
        stdin: Uint8Array.from(last.image),
        limits: DEFAULT_LIMITS,
        maxInput: 1 << 20,
        trace: false,
        maxSteps: 0,
        unverified: true,
        requireNamespaces: true,
        targetArch,
        codeVa: roLayout.codeVa,
        roRegions: roLayout.roRegions,
        calls: calls.map((regs) => (Object.keys(regs).length === 0 ? {} : regs)),
        inputAddr: last.inputAddr,
        leafSyscalls: last.syscalls,
        pipeIn: last.pipeIn,
        pipeOut: last.pipeOut !== undefined || last.pipeOutSink === true,
        pipeOutCap: last.pipeOutSink === true ? 1 : pipeOutCap(last),
        rwInput: true,
        dumpInput: last.post.length > 0,
      });
      if (fixtureDir !== undefined) rmSync(fixtureDir, { recursive: true, force: true });
      if (reply.error === "" && needsRootAndHasNone(one, reply)) {
        report.skipped += 1;
        report.cases.push({
          name: one.name,
          executed: false,
          ok: true,
          detail: "this host cannot give the guest a root, and the case opens a path in /fixture",
        });
        continue;
      }
      if (reply.error !== "") {
        if (hostProblem(reply.error)) {
          report.host = reply.error;
          report.skipped += 1;
          report.cases.push({ name: one.name, executed: false, ok: true, detail: "the host ran no guest: " + reply.error });
          continue;
        }
        report.executed += 1;
        report.failed += 1;
        report.cases.push({ name: one.name, executed: true, ok: false, detail: reply.error + ": " + reply.detail });
        continue;
      }
      const pipeMismatch = checkPipeOut(last, reply);
      if (pipeMismatch !== "") {
        report.executed += 1;
        report.failed += 1;
        report.cases.push({ name: one.name, executed: true, ok: false, detail: pipeMismatch });
        continue;
      }
      const results = reply.run.calls ?? (plans.length === 1 ? [reply.run.result] : []);
      if (results.length !== plans.length) {
        report.executed += 1;
        report.failed += 1;
        report.cases.push({
          name: one.name,
          executed: true,
          ok: false,
          detail: "the run reported " + String(results.length) + " calls, the case names " + String(plans.length),
        });
        continue;
      }
      const callRegs = reply.run.callRegisters;
      let mismatch = "";
      for (let index = 0; index < plans.length; index++) {
        const plan = plans[index] as CasePlan;
        const stepRegs =
          callRegs !== undefined && callRegs !== null && index < callRegs.length
            ? (callRegs[index] as Record<string, string>)
            : index + 1 === plans.length
              ? (reply.run.registers ?? null)
              : null;
        /* Each call's own return and final GPR snapshot are compared against the values the reply
         * reports for it. Earlier steps never fall back to the final call's registers or trace. */
        const perCall: RunReply = {
          ...reply,
          run: { ...reply.run, result: results[index] as string, registers: stepRegs, trace: [] },
        };
        const found = comparePlan(plan, perCall);
        if (found !== "") {
          mismatch = "step " + String(index + 1) + ": " + found;
          break;
        }
      }
      report.executed += 1;
      if (mismatch === "") report.cases.push({ name: one.name, executed: true, ok: true, detail: "matched" });
      else {
        report.failed += 1;
        report.cases.push({ name: one.name, executed: true, ok: false, detail: mismatch });
      }
      continue;
    }
    /* A case with steps carries its state between calls: each call reads the image the one
     * before it left behind, and every step is checked against its own expectations. */
    let image: Uint8Array | null = null;
    let failure = "";
    let ran = 0;
    for (let stepIndex = 0; stepIndex < planned.count; stepIndex++) {
      const built = planned.planAt(stepIndex);
      if (!built.ok) {
        failure = many ? "step " + String(stepIndex + 1) + ": " + built.code + ": " + built.message : built.code + ": " + built.message;
        break;
      }
      const plan = built.plan as CasePlan;
      const prefix = many ? "step " + String(stepIndex + 1) + ": " : "";
      const regs: Record<string, string> = {};
      for (const p of plan.params) {
        if (p.kind === "int") regs[p.reg] = u64Hex(p.lo, p.hi);
        else if (p.kind === "span") regs[p.reg] = "input+0x" + p.offset.toString(16);
      }
      let needsVecs = false;
      for (const e of plan.returns) {
        const reg = plan.returnRegs[e.name];
        if (reg === undefined) continue;
        if (reg.startsWith("xmm") || (reg.startsWith("v") && reg.length >= 2)) needsVecs = true;
      }
      const vecValues: Record<string, string> = {};
      for (const [reg, bytes] of Object.entries(plan.vecs)) {
        let hex = "";
        for (const byte of bytes) hex += (byte < 16 ? "0" : "") + byte.toString(16);
        vecValues[reg] = hex;
      }
      /* The caller is the catalog verifier: it has already verified these bytes against the
       * bundle's contract, which is the check this run must not repeat with the narrower leaf
       * profile. Running unverified here is the same trust boundary a placed range has, and
       * the reply records it. */
      const fixtureDir = one.files === undefined ? undefined : writeFixtureDir(one.files);
      const reply = runGuest({
        fixtureDir,
        code: Uint8Array.from(bytes),
        stdin: image === null ? Uint8Array.from(plan.image) : Uint8Array.from(image),
        limits: DEFAULT_LIMITS,
        maxInput: 1 << 20,
        trace: false,
        maxSteps: 0,
        unverified: true,
        requireNamespaces: true,
        targetArch,
        codeVa: roLayout.codeVa,
        roRegions: roLayout.roRegions,
        regs: Object.keys(regs).length === 0 ? undefined : regs,
        vecs: Object.keys(vecValues).length === 0 ? undefined : vecValues,
        readVecs: needsVecs,
        rwInput: plan.buffers.some((b) => b.writable) || many || plan.rwInput === true,
        inputAddr: plan.inputAddr,
        leafSyscalls: plan.syscalls,
        pipeIn: plan.pipeIn,
        pipeOut: plan.pipeOut !== undefined || plan.pipeOutSink === true,
        pipeOutCap: plan.pipeOutSink === true ? 1 : pipeOutCap(plan),
        dumpInput: plan.post.length > 0 || many,
      });
      if (fixtureDir !== undefined) rmSync(fixtureDir, { recursive: true, force: true });
      if (reply.error === "" && needsRootAndHasNone(one, reply)) {
        report.skipped += 1;
        report.cases.push({
          name: one.name,
          executed: false,
          ok: true,
          detail: "this host cannot give the guest a root, and the case opens a path in /fixture",
        });
        failure = "";
        ran = -1;
        break;
      }
      if (reply.error !== "") {
        if (hostProblem(reply.error)) {
          report.host = reply.error;
          report.skipped += 1;
          report.cases.push({ name: one.name, executed: false, ok: true, detail: "the host ran no guest: " + reply.error });
          failure = "";
          ran = -1;
          break;
        }
        failure = prefix + reply.error + ": " + reply.detail;
        break;
      }
      ran += 1;
      const pipeMismatch = checkPipeOut(plan, reply);
      if (pipeMismatch !== "") {
        failure = prefix + pipeMismatch;
        break;
      }
      const mismatch = comparePlan(plan, reply);
      if (mismatch !== "") {
        failure = prefix + mismatch;
        break;
      }
      image = reply.inputAfter ?? null;
      if (many && stepIndex + 1 < planned.count && image === null) {
        failure = prefix + "the run did not report the image it left behind";
        break;
      }
    }
    if (ran === -1) continue;
    if (ran === 0 && failure !== "") {
      report.executed += 1;
      report.failed += 1;
      report.cases.push({ name: one.name, executed: true, ok: false, detail: failure });
      continue;
    }
    report.executed += 1;
    if (failure === "") {
      report.cases.push({ name: one.name, executed: true, ok: true, detail: "matched" });
    } else {
      report.failed += 1;
      report.cases.push({ name: one.name, executed: true, ok: false, detail: failure });
    }
  }
  return report;
}
