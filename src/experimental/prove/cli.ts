/**
 * Experimental feature registration and CLI command handlers for `prove` (Step L1):
 *   - `zero --experimental=prove spec-check --spec <path> [--contract <path>]`
 *   - `zero --experimental=prove spec-fmt --spec <path> [--contract <path>]`
 *   - `zero --experimental=prove spec-eval --spec <path> --cases <path> [--contract <path>] [--max-iters <n>]`
 *
 * Commands return `ExperimentalResult` and write nothing directly. The experimental
 * registry appends `"experimental": "prove"` to every JSON report.
 */
import { closeSync, constants, fstatSync, lstatSync, openSync, readSync } from "node:fs";

import { MAX_JSON_CHARS } from "../../catalog/json.ts";
import type { ExperimentalFeature, ExperimentalResult } from "../registry.ts";
import { evaluateCasesJson } from "./eval.ts";
import { formatSpecInfix } from "./format.ts";
import { parseAndValidateSpec } from "./schema.ts";
import { DEFAULT_QUANTIFIER_CAP, MAX_QUANTIFIER_CAP } from "./types.ts";

const EXIT_OK = 0;
const EXIT_REFUSED = 1;
const EXIT_USAGE = 2;

type Flag = { name: string; value: string | null };

function parseFlags(argv: readonly string[]): Flag[] {
  const flags: Flag[] = [];
  let i = 0;
  while (i < argv.length) {
    const arg = argv[i] as string;
    i += 1;
    if (!arg.startsWith("--")) {
      continue;
    }
    const eq = arg.indexOf("=");
    if (eq > 0) {
      flags.push({ name: arg.slice(2, eq), value: arg.slice(eq + 1) });
      continue;
    }
    const name = arg.slice(2);
    const next = i < argv.length ? (argv[i] as string) : null;
    if (next !== null && !next.startsWith("--")) {
      flags.push({ name, value: next });
      i += 1;
      continue;
    }
    flags.push({ name, value: null });
  }
  return flags;
}

function flagValue(flags: readonly Flag[], name: string): string | null {
  for (let i = 0; i < flags.length; i++) {
    const f = flags[i] as Flag;
    if (f.name === name) return f.value;
  }
  return null;
}

function usageError(message: string): ExperimentalResult {
  return {
    status: EXIT_USAGE,
    report: null,
    json: null,
    text: null,
    error: JSON.stringify({ ok: false, code: "usage", message }),
  };
}

function jsonOut(status: number, json: string): ExperimentalResult {
  return { status, report: null, json, text: null, error: "" };
}

const O_NONBLOCK_FLAG: number = process.platform === "win32" ? 0 : constants.O_NONBLOCK;
const O_NOFOLLOW_FLAG: number = process.platform === "win32" ? 0 : constants.O_NOFOLLOW;
const REGULAR_READ_FLAGS: number = constants.O_RDONLY | O_NONBLOCK_FLAG | O_NOFOLLOW_FLAG;

function readBoundedUtf8(path: string, label: string): { ok: true; text: string } | { ok: false; result: ExperimentalResult } {
  if (process.platform === "win32") {
    try {
      if (lstatSync(path).isSymbolicLink()) {
        return {
          ok: false,
          result: jsonOut(EXIT_REFUSED, JSON.stringify({ ok: false, code: "file-unreadable", message: `${label} path refuses symbolic links: ${path}` })),
        };
      }
    } catch {
      return {
        ok: false,
        result: jsonOut(EXIT_REFUSED, JSON.stringify({ ok: false, code: "file-not-found", message: `${label} file not found: ${path}` })),
      };
    }
  }
  let fd = -1;
  try {
    fd = openSync(path, REGULAR_READ_FLAGS);
  } catch (error) {
    const msg = error instanceof Error ? error.message : String(error);
    let isSym = msg.indexOf("ELOOP") >= 0 || msg.toLowerCase().indexOf("symbolic link") >= 0;
    if (!isSym) {
      try {
        isSym = lstatSync(path).isSymbolicLink();
      } catch {
        isSym = false;
      }
    }
    const code = isSym ? "file-symlink-refused" : msg.indexOf("ENOENT") >= 0 ? "file-not-found" : "file-unreadable";
    return {
      ok: false,
      result: jsonOut(EXIT_REFUSED, JSON.stringify({ ok: false, code, message: `${label} file unreadable: ${path}` })),
    };
  }
  try {
    const st = fstatSync(fd);
    if (!st.isFile()) {
      return {
        ok: false,
        result: jsonOut(EXIT_REFUSED, JSON.stringify({ ok: false, code: "file-not-regular", message: `${label} path is not a regular file: ${path}` })),
      };
    }
    if (st.size > MAX_JSON_CHARS) {
      return {
        ok: false,
        result: jsonOut(EXIT_REFUSED, JSON.stringify({ ok: false, code: "file-too-large", message: `${label} file exceeds ${String(MAX_JSON_CHARS)} bytes` })),
      };
    }
    const limit = MAX_JSON_CHARS + 1;
    const chunks: Buffer[] = [];
    let total = 0;
    while (total < limit) {
      const remaining = limit - total;
      const want = remaining < 65536 ? remaining : 65536;
      const chunk = Buffer.alloc(want);
      const n = readSync(fd, chunk, 0, want, null);
      if (n <= 0) break;
      chunks.push(n === want ? chunk : chunk.subarray(0, n));
      total += n;
    }
    if (total > MAX_JSON_CHARS) {
      return {
        ok: false,
        result: jsonOut(EXIT_REFUSED, JSON.stringify({ ok: false, code: "file-too-large", message: `${label} file exceeds ${String(MAX_JSON_CHARS)} bytes` })),
      };
    }
    return { ok: true, text: Buffer.concat(chunks, total).toString("utf8") };
  } catch {
    return {
      ok: false,
      result: jsonOut(EXIT_REFUSED, JSON.stringify({ ok: false, code: "file-unreadable", message: `${label} file unreadable: ${path}` })),
    };
  } finally {
    if (fd >= 0) {
      try {
        closeSync(fd);
      } catch {
        // ignore close failure
      }
    }
  }
}

function parseMaxIters(raw: string | null): { ok: true; value: number } | { ok: false; result: ExperimentalResult } {
  if (raw === null) return { ok: true, value: DEFAULT_QUANTIFIER_CAP };
  if (!/^[0-9]+$/.test(raw)) {
    return { ok: false, result: usageError(`--max-iters must be a positive integer, got '${raw}'`) };
  }
  const n = Number(raw);
  if (!Number.isSafeInteger(n) || n < 1 || n > MAX_QUANTIFIER_CAP) {
    return { ok: false, result: usageError(`--max-iters must be in [1, ${String(MAX_QUANTIFIER_CAP)}]`) };
  }
  return { ok: true, value: n };
}

function loadSpecFromFlags(flags: readonly Flag[]): { ok: true; spec: ReturnType<typeof parseAndValidateSpec> & { ok: true } } | { ok: false; result: ExperimentalResult } {
  const specPath = flagValue(flags, "spec");
  if (specPath === null || specPath.length === 0) {
    return { ok: false, result: usageError("missing required --spec <path>") };
  }
  const specFile = readBoundedUtf8(specPath, "spec");
  if (!specFile.ok) return specFile;

  const contractPath = flagValue(flags, "contract");
  let contractText: string | null = null;
  if (contractPath !== null && contractPath.length > 0) {
    const cFile = readBoundedUtf8(contractPath, "contract");
    if (!cFile.ok) return cFile;
    contractText = cFile.text;
  }

  const parsed = parseAndValidateSpec(specFile.text, contractText);
  if (!parsed.ok) {
    return {
      ok: false,
      result: jsonOut(EXIT_REFUSED, JSON.stringify({ ok: false, code: parsed.code, message: parsed.message })),
    };
  }
  return { ok: true, spec: parsed };
}

function runSpecCheck(args: readonly string[]): ExperimentalResult {
  const flags = parseFlags(args);
  const loaded = loadSpecFromFlags(flags);
  if (!loaded.ok) return loaded.result;
  const sp = loaded.spec.spec;
  return jsonOut(
    EXIT_OK,
    JSON.stringify({
      ok: true,
      code: "ok",
      schema: sp.schema,
      contractId: sp.contractId,
      params: sp.params.length,
      returns: sp.returns.length,
      lets: sp.lets.length,
      folds: sp.folds.length,
      requires: sp.requires.length,
      ensures: sp.ensures.length,
      stackBytes: sp.stackBytes,
      redZoneBytes: sp.redZoneBytes,
    }),
  );
}

function runSpecFmt(args: readonly string[]): ExperimentalResult {
  const flags = parseFlags(args);
  const loaded = loadSpecFromFlags(flags);
  if (!loaded.ok) return loaded.result;
  return {
    status: EXIT_OK,
    report: null,
    json: null,
    text: formatSpecInfix(loaded.spec.spec),
    error: "",
  };
}

function runSpecEval(args: readonly string[]): ExperimentalResult {
  const flags = parseFlags(args);
  const loaded = loadSpecFromFlags(flags);
  if (!loaded.ok) return loaded.result;

  const casesPath = flagValue(flags, "cases");
  if (casesPath === null || casesPath.length === 0) {
    return usageError("missing required --cases <path>");
  }
  const maxRes = parseMaxIters(flagValue(flags, "max-iters"));
  if (!maxRes.ok) return maxRes.result;

  const casesFile = readBoundedUtf8(casesPath, "cases");
  if (!casesFile.ok) return casesFile.result;

  const report = evaluateCasesJson(loaded.spec.spec, casesFile.text, maxRes.value);
  return jsonOut(report.ok ? EXIT_OK : EXIT_REFUSED, JSON.stringify(report));
}

export const PROVE_FEATURE: ExperimentalFeature = {
  name: "prove",
  summary: "Check, render, and concretely evaluate zerolang-spec-v1 routine specifications",
  commands: [
    {
      name: "spec-check",
      summary: "parse and typecheck a zerolang-spec-v1 spec.json",
      run: runSpecCheck,
    },
    {
      name: "spec-fmt",
      summary: "render a zerolang-spec-v1 spec.json in read-only infix form",
      run: runSpecFmt,
    },
    {
      name: "spec-eval",
      summary: "concretely evaluate a zerolang-spec-v1 spec against known-answer cases",
      run: runSpecEval,
    },
  ],
};
