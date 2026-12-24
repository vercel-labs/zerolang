/**
 * Literal test cases from `tests/*.json`, run against one set of program bytes.
 *
 * A case matches the artifact contract: hex input, the exact bytes expected on stdout,
 * an exit status, and optional limits. Nothing here computes an expected value. A test
 * that needs one belongs to the evaluator's own oracle instead.
 */
import { DEFAULT_ARCH } from "../arch/descriptor.ts";
import { clampLimits, DEFAULT_LIMITS, runGuest, type GuestLimits, type RunReply } from "./guest-exec.ts";
import type { GuestRun } from "./protocol.ts";

export type CaseLimits = {
  wall_ms?: number;
  rss_bytes?: number;
};

export type TestCase = {
  name: string;
  stdin_hex: string;
  stdout: string;
  exit: number;
  /** Optional target range_id for multi-range projects; defaults to the selected `--range`. */
  range?: string;
  limits?: CaseLimits;
};

export type Suite = {
  cases: TestCase[];
};

export type CaseResult = {
  name: string;
  ok: boolean;
  /** Expected stdout as hex bytes, and the exit status. */
  expected: { stdout: string; exit: number };
  /** What the guest did. */
  actual: { stdout: string; exit: number; outcome: string };
  run: GuestRun;
};

export type SuiteReport = {
  ok: boolean;
  cases: CaseResult[];
};

export type CaseReply = {
  result: CaseResult | null;
  error: string;
  detail: string;
};

export type SuiteReply = {
  report: SuiteReport | null;
  error: string;
  detail: string;
};

export function bytesToHex(bytes: Uint8Array): string {
  let out: string = "";
  for (const byte of bytes) out += byte.toString(16).padStart(2, "0");
  return out;
}

function hexDigit(code: number): number {
  if (code >= 48 && code <= 57) return code - 48;
  if (code >= 97 && code <= 102) return code - 87;
  if (code >= 65 && code <= 70) return code - 55;
  return -1;
}

/** Strict hex: even length, hex digits only, no separators and no prefixes. */
export function hexToBytes(text: string): Uint8Array | null {
  if (text.length % 2 !== 0) return null;
  const out: Uint8Array = new Uint8Array(text.length / 2);
  for (let i = 0; i < out.length; i++) {
    const hi: number = hexDigit(text.charCodeAt(i * 2));
    const lo: number = hexDigit(text.charCodeAt(i * 2 + 1));
    if (hi < 0 || lo < 0) return null;
    out[i] = hi * 16 + lo;
  }
  return out;
}

/** UTF-8 bytes of a string: the encoding a case's `stdout` field is compared in. */
export function utf8Bytes(text: string): Uint8Array {
  const out: number[] = [];
  for (let i = 0; i < text.length; i++) {
    const unit: number = text.charCodeAt(i);
    if (unit < 0x80) {
      out.push(unit);
    } else if (unit < 0x800) {
      out.push(0xc0 | (unit >> 6), 0x80 | (unit & 0x3f));
    } else if (unit >= 0xd800 && unit <= 0xdbff && i + 1 < text.length) {
      const low: number = text.charCodeAt(i + 1);
      if (low >= 0xdc00 && low <= 0xdfff) {
        const point: number = 0x10000 + ((unit - 0xd800) << 10) + (low - 0xdc00);
        out.push(
          0xf0 | (point >> 18),
          0x80 | ((point >> 12) & 0x3f),
          0x80 | ((point >> 6) & 0x3f),
          0x80 | (point & 0x3f),
        );
        i++;
      } else {
        out.push(0xef, 0xbf, 0xbd);
      }
    } else if (unit >= 0xd800 && unit <= 0xdfff) {
      out.push(0xef, 0xbf, 0xbd);
    } else {
      out.push(0xe0 | (unit >> 12), 0x80 | ((unit >> 6) & 0x3f), 0x80 | (unit & 0x3f));
    }
  }
  return new Uint8Array(out);
}

const MIN_I64: bigint = -(1n << 63n);
const MAX_U64: bigint = (1n << 64n) - 1n;

export type ExpectedLeafInt = {
  /** Trimmed decimal string the case wrote. */
  readonly text: string;
  /** Exact 64-bit unsigned hex representation (`0x...`) matching `run.result`. */
  readonly resultHex: string;
  /** Exact 64-bit signed decimal representation matching `run.resultDec`. */
  readonly resultDec: string;
};

/**
 * Parses a leaf test case's expected `stdout` decimal integer across the full signed 64-bit
 * (`-9223372036854775808..9223372036854775807`) and unsigned 64-bit
 * (`0..18446744073709551615`) ranges. Refuses non-decimal strings and values outside
 * `[-2^63, 2^64 - 1]`.
 */
export function parseExpectedLeafInt(stdout: string): ExpectedLeafInt | null {
  const text = stdout.trim();
  if (/^-?[0-9]+$/.test(text) === false) {
    return null;
  }
  const value = BigInt(text);
  if (value < MIN_I64 || value > MAX_U64) {
    return null;
  }
  const u64 = BigInt.asUintN(64, value);
  const i64 = BigInt.asIntN(64, value);
  return {
    text,
    resultHex: "0x" + u64.toString(16),
    resultDec: i64.toString(10),
  };
}

export function leafResultMatchesExpected(
  outcome: string,
  result: string,
  resultDec: string,
  expected: ExpectedLeafInt | null,
): boolean {
  if (expected === null || outcome !== "returned") {
    return false;
  }
  return resultDec === expected.resultDec && result === expected.resultHex;
}

export function formatLeafCaseDetail(
  outcome: string,
  result: string,
  resultDec: string,
  expected: ExpectedLeafInt | null,
  ok: boolean,
): string {
  if (ok && expected !== null) {
    return "returned " + (expected.text === expected.resultDec ? resultDec : expected.text);
  }
  if (expected === null) {
    return "expected a decimal line, got " + outcome + " " + resultDec;
  }
  if (expected.text !== expected.resultDec) {
    return (
      "expected " +
      expected.text +
      " (" +
      expected.resultHex +
      "), got " +
      outcome +
      " " +
      resultDec +
      " (" +
      result +
      ")"
    );
  }
  return "expected " + expected.text + ", got " + outcome + " " + resultDec;
}

/** Parse a suite, refusing anything the contract does not define. */
export function parseSuite(text: string): { suite: Suite | null; error: string; detail: string } {
  let raw: Suite;
  try {
    raw = JSON.parse(text) as Suite;
  } catch {
    return { suite: null, error: "suite-invalid", detail: "tests file is not JSON" };
  }
  if (raw === null || !Array.isArray(raw.cases)) {
    return { suite: null, error: "suite-invalid", detail: "tests file has no cases array" };
  }
  for (const item of raw.cases) {
    if (typeof item.name !== "string" || item.name.length === 0) {
      return { suite: null, error: "suite-invalid", detail: "a case has no name" };
    }
    if (typeof item.stdin_hex !== "string" || hexToBytes(item.stdin_hex) === null) {
      return { suite: null, error: "suite-invalid", detail: item.name + ": stdin_hex is not hex" };
    }
    if (typeof item.stdout !== "string") {
      return { suite: null, error: "suite-invalid", detail: item.name + ": stdout is not a string" };
    }
    if (typeof item.exit !== "number") {
      return { suite: null, error: "suite-invalid", detail: item.name + ": exit is not a number" };
    }
  }
  return { suite: raw, error: "", detail: "" };
}

function finiteOr(value: number | undefined, fallback: number): number {
  return typeof value === "number" && Number.isFinite(value) ? value : fallback;
}

/**
 * The limits a case asks for, clamped to what the host will honour. The file that carries
 * these numbers belongs to the project under test, so a case can lower a limit but never
 * raise one past the ceiling.
 */
export function limitsFor(testCase: TestCase): GuestLimits {
  const wall: number = finiteOr(testCase.limits?.wall_ms, DEFAULT_LIMITS.timeoutMs);
  const rss: number = finiteOr(testCase.limits?.rss_bytes, DEFAULT_LIMITS.rssBytes);
  return clampLimits({
    timeoutMs: wall,
    cpuMs: wall > DEFAULT_LIMITS.cpuMs ? wall : DEFAULT_LIMITS.cpuMs,
    rssBytes: rss,
    stdoutCap: DEFAULT_LIMITS.stdoutCap,
    stderrCap: DEFAULT_LIMITS.stderrCap,
  });
}

/**
 * Run one case. A case passes only on exact stdout bytes, exact exit, and a clean run.
 * The bytes are verified first unless the caller says they are lab fixtures.
 */
export function runCase(
  code: Uint8Array,
  testCase: TestCase,
  unverified: boolean = false,
  targetArch: string = DEFAULT_ARCH.id,
): CaseReply {
  const input: Uint8Array | null = hexToBytes(testCase.stdin_hex);
  if (input === null) {
    return { result: null, error: "case-invalid", detail: testCase.name + ": stdin_hex is not hex" };
  }
  const reply: RunReply = runGuest({
    code,
    stdin: input,
    limits: limitsFor(testCase),
    trace: false,
    maxSteps: 0,
    unverified,
    requireNamespaces: true,
    targetArch: unverified ? undefined : targetArch,
  });
  if (reply.error !== "") return { result: null, error: reply.error, detail: reply.detail };
  const run: GuestRun = reply.run;
  const expectedStdout: string = bytesToHex(utf8Bytes(testCase.stdout));
  const ok: boolean = run.ok && run.exit === testCase.exit && run.stdout === expectedStdout;
  return {
    result: {
      name: testCase.name,
      ok,
      expected: { stdout: expectedStdout, exit: testCase.exit },
      actual: { stdout: run.stdout, exit: run.exit, outcome: run.outcome },
      run,
    },
    error: "",
    detail: "",
  };
}

export function runSuite(
  code: Uint8Array,
  suite: Suite,
  unverified: boolean = false,
  targetArch: string = DEFAULT_ARCH.id,
): SuiteReply {
  const cases: CaseResult[] = [];
  for (const testCase of suite.cases) {
    const reply: CaseReply = runCase(code, testCase, unverified, targetArch);
    if (reply.error !== "") {
      return { report: null, error: reply.error, detail: reply.detail };
    }
    cases.push(reply.result as CaseResult);
  }
  let ok: boolean = true;
  for (const result of cases) {
    if (!result.ok) ok = false;
  }
  return { report: { ok, cases }, error: "", detail: "" };
}
