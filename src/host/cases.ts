/**
 * Running a project's public cases against a leaf, in the isolated guest.
 *
 * The envelope prints the leaf's return value as a decimal line, so a case names that
 * line in `stdout`. The guest returns the same value in `rax`, one layer lower, and the
 * comparison is the same one the envelope's output would make. A case that cannot be run
 * is a refusal, not a pass.
 */
import { runGuest, type RunReply } from "./guest-exec.ts";
import { hexToBytes, limitsFor, parseSuite, type TestCase } from "./runner.ts";
import type { CaseResult } from "../receipt/receipt.ts";

export type CasesRun =
  | { ok: true; results: CaseResult[] }
  | { ok: false; code: string; message: string; results: CaseResult[] };

/** The expected return value a case names in `stdout`, as a decimal line. */
export function expectedResult(testCase: TestCase): number | null {
  const text = testCase.stdout.trim();
  if (/^-?[0-9]+$/.test(text) === false) {
    return null;
  }
  const value = Number(text);
  return Number.isSafeInteger(value) ? value : null;
}

export function runCases(leaf: readonly number[], tests: string): CasesRun {
  const parsed = parseSuite(tests);
  const results: CaseResult[] = [];
  if (parsed.suite === null) {
    return { ok: false, code: "case-invalid", message: parsed.detail === "" ? parsed.error : parsed.detail, results };
  }
  const code = Uint8Array.from(leaf);
  for (const testCase of parsed.suite.cases) {
    const input = hexToBytes(testCase.stdin_hex);
    if (input === null) {
      return { ok: false, code: "case-invalid", message: testCase.name + ": stdin_hex is not hex", results };
    }
    const reply: RunReply = runGuest({
      code,
      stdin: input,
      limits: limitsFor(testCase),
      trace: false,
      maxSteps: 0,
      unverified: false,
      /* A project is untrusted input, so its cases never get to run on a host without the
       * namespaces: the run is refused, the same way the command line refuses it. */
      requireNamespaces: true,
    });
    if (reply.error !== "") {
      /* A host that cannot build the helper, give the guest its namespaces, or deny it the
       * host file system did not run the case: that is the host, not the project's case. */
      const host: boolean =
        reply.error.indexOf("helper") >= 0 ||
        reply.error === "namespaces-unavailable" ||
        reply.error === "isolation-unavailable";
      const failureCode = host ? "host-unavailable" : "case-invalid";
      return { ok: false, code: failureCode, message: reply.error + ": " + reply.detail, results };
    }
    const run = reply.run;
    const expected = expectedResult(testCase);
    const ok = expected !== null && run.outcome === "returned" && run.resultDec === String(expected);
    results.push({
      name: testCase.name,
      ok,
      detail: ok
        ? "returned " + run.resultDec
        : "expected " + (expected === null ? "a decimal line" : String(expected)) + ", got " + run.outcome + " " + run.resultDec,
    });
  }
  for (const result of results) {
    if (!result.ok) {
      return { ok: false, code: "case-failed", message: result.name + ": " + result.detail, results };
    }
  }
  return { ok: true, results };
}
