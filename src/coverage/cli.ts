/**
 * CLI handler for `zero coverage`.
 *
 * Implements `zero coverage merge --counters <file-or-dir>... -o <path>` with
 * regular-file-only bounded reads, deterministic directory traversal, verified
 * map checking when `--project` is supplied, and evaluator HMAC sealing.
 */
import {
  closeSync,
  constants,
  fstatSync,
  lstatSync,
  openSync,
  readdirSync,
  readSync,
} from "node:fs";
import { join, relative, resolve, sep } from "node:path";

import { MAX_JSON_CHARS } from "../catalog/json.ts";
import { loadProject, testsDigest } from "../project/project.ts";
import { readEvaluatorKey } from "../receipt/key.ts";
import { parseCovRawJson, serializeCovRawFile } from "./covraw.ts";
import { buildProjectCoverageMap } from "./map.ts";
import { mergeCovRawFiles } from "./merge.ts";
import { writeFileSafeNoFollow } from "./safe-io.ts";
import type { CoverageMap, CovRawFile } from "./types.ts";

const EXIT_OK = 0;
const EXIT_REJECTED = 1;
const EXIT_USAGE = 2;

const O_NONBLOCK_FLAG: number = process.platform === "win32" ? 0 : constants.O_NONBLOCK;
const O_NOFOLLOW_FLAG: number = process.platform === "win32" ? 0 : constants.O_NOFOLLOW;
const REGULAR_READ_FLAGS: number = constants.O_RDONLY | O_NONBLOCK_FLAG | O_NOFOLLOW_FLAG;

function emit(text: string): void {
  process.stdout.write(text + "\n");
}

function usageErr(message: string): number {
  process.stderr.write(JSON.stringify({ ok: false, code: "usage", message }) + "\n");
  return EXIT_USAGE;
}

function refuse(code: string, message: string): number {
  emit(JSON.stringify({ ok: false, code, message }, null, 2));
  return EXIT_REJECTED;
}

function readBoundedRegularFile(path: string): { ok: true; text: string } | { ok: false; code: string; message: string } {
  let fd = -1;
  try {
    fd = openSync(path, REGULAR_READ_FLAGS);
  } catch (err) {
    return { ok: false, code: "cov-raw-unreadable", message: "cannot open " + path + ": " + (err as Error).message };
  }
  try {
    const st = fstatSync(fd);
    if (!st.isFile()) {
      return { ok: false, code: "cov-raw-unreadable", message: path + " is not a regular file" };
    }
    if (st.size > MAX_JSON_CHARS) {
      return { ok: false, code: "cov-raw-invalid", message: path + " exceeds " + String(MAX_JSON_CHARS) + "-byte limit" };
    }
    const buf = Buffer.allocUnsafe(MAX_JSON_CHARS + 1);
    let total = 0;
    while (total <= MAX_JSON_CHARS) {
      const n = readSync(fd, buf, total, MAX_JSON_CHARS + 1 - total, null);
      if (n <= 0) break;
      total += n;
    }
    if (total > MAX_JSON_CHARS) {
      return { ok: false, code: "cov-raw-invalid", message: path + " exceeds " + String(MAX_JSON_CHARS) + "-byte limit" };
    }
    return { ok: true, text: buf.subarray(0, total).toString("utf8") };
  } catch (err) {
    return { ok: false, code: "cov-raw-unreadable", message: "cannot read " + path + ": " + (err as Error).message };
  } finally {
    try {
      closeSync(fd);
    } catch {
      // ignore close error
    }
  }
}

function expandCounterPaths(inputs: readonly string[]): { ok: true; files: string[] } | { ok: false; code: string; message: string } {
  const files: string[] = [];
  for (let i = 0; i < inputs.length; i++) {
    const p = inputs[i] as string;
    let st;
    try {
      st = lstatSync(p);
    } catch (err) {
      return { ok: false, code: "cov-raw-unreadable", message: "cannot stat " + p + ": " + (err as Error).message };
    }
    if (st.isSymbolicLink()) {
      return { ok: false, code: "cov-raw-unreadable", message: p + " must not be a symbolic link" };
    }
    if (st.isDirectory()) {
      const entries = readdirSync(p);
      entries.sort();
      for (let j = 0; j < entries.length; j++) {
        const name = entries[j] as string;
        if (!name.endsWith(".json")) continue;
        files.push(join(p, name));
      }
    } else if (st.isFile()) {
      files.push(p);
    } else {
      return { ok: false, code: "cov-raw-unreadable", message: p + " is neither a regular file nor a directory" };
    }
  }
  return { ok: true, files };
}

function runMergeSubcommand(args: readonly string[]): number {
  const counterInputs: string[] = [];
  let outputPath: string | null = null;
  let projectDir: string | null = null;
  let requireSealed = false;

  let i = 0;
  while (i < args.length) {
    const tok = args[i] as string;
    i += 1;
    if (tok === "--counters") {
      const val = i < args.length ? (args[i] as string) : null;
      if (val === null || val.startsWith("-")) return usageErr("--counters needs a file or directory path");
      counterInputs.push(val);
      i += 1;
    } else if (tok.startsWith("--counters=")) {
      const val = tok.slice("--counters=".length);
      if (val.length === 0) return usageErr("--counters needs a file or directory path");
      counterInputs.push(val);
    } else if (tok === "-o" || tok === "--out") {
      const val = i < args.length ? (args[i] as string) : null;
      if (val === null || val.startsWith("-")) return usageErr(tok + " needs an output file path");
      outputPath = val;
      i += 1;
    } else if (tok.startsWith("--out=")) {
      const val = tok.slice("--out=".length);
      if (val.length === 0) return usageErr("--out needs an output file path");
      outputPath = val;
    } else if (tok === "--project") {
      const val = i < args.length ? (args[i] as string) : null;
      if (val === null || val.startsWith("-")) return usageErr("--project needs a directory path");
      projectDir = val;
      i += 1;
    } else if (tok.startsWith("--project=")) {
      const val = tok.slice("--project=".length);
      if (val.length === 0) return usageErr("--project needs a directory path");
      projectDir = val;
    } else if (tok === "--require-sealed") {
      requireSealed = true;
    } else if (tok === "--json") {
      // JSON is the default output format.
    } else {
      return usageErr("unknown flag for coverage merge: " + tok);
    }
  }

  if (counterInputs.length === 0) {
    return usageErr("coverage merge requires at least one --counters <file-or-dir>");
  }
  if (outputPath === null) {
    return usageErr("coverage merge requires -o <path>");
  }

  let map: CoverageMap | null = null;
  let expectedTestsDigest: string | null = null;
  if (projectDir !== null) {
    const loaded = loadProject(projectDir);
    if (loaded.ok === false) {
      return refuse(loaded.code, loaded.message);
    }
    const built = buildProjectCoverageMap(loaded.project);
    if (built.ok === false) {
      return refuse(built.code, built.message);
    }
    map = built.map;
    expectedTestsDigest = testsDigest(loaded.project);
  }

  const expanded = expandCounterPaths(counterInputs);
  if (expanded.ok === false) {
    return refuse(expanded.code, expanded.message);
  }
  if (expanded.files.length === 0) {
    return refuse("cov-merge-empty", "no counter JSON files found in the given --counters paths");
  }

  const parsedFiles: CovRawFile[] = [];
  for (let k = 0; k < expanded.files.length; k++) {
    const fpath = expanded.files[k] as string;
    const raw = readBoundedRegularFile(fpath);
    if (raw.ok === false) {
      return refuse(raw.code, raw.message);
    }
    const parsed = parseCovRawJson(raw.text, map);
    if (parsed.ok === false) {
      return refuse(parsed.code, fpath + ": " + parsed.message);
    }
    parsedFiles.push(parsed.file);
  }

  const key = readEvaluatorKey();
  const mergedRes = mergeCovRawFiles(parsedFiles, {
    map,
    evaluatorKey: key,
    requireSealed,
    expectedTestsDigest,
  });
  if (mergedRes.ok === false) {
    return refuse(mergedRes.code, mergedRes.message);
  }

  let rootBound: string | null = null;
  if (projectDir !== null) {
    const relToProj = relative(resolve(projectDir), resolve(outputPath));
    if (relToProj === "" || (!relToProj.startsWith("..") && !relToProj.startsWith(sep))) {
      rootBound = projectDir;
    }
  }
  try {
    writeFileSafeNoFollow(outputPath, serializeCovRawFile(mergedRes.merged) + "\n", rootBound);
  } catch (err) {
    return refuse("cov-write-failed", "cannot write " + outputPath + ": " + (err as Error).message);
  }

  emit(
    JSON.stringify(
      {
        ok: true,
        code: "ok",
        action: "merge",
        output: outputPath,
        run_id: mergedRes.merged.run_id,
        constituent_runs: mergedRes.merged.constituent_run_ids.length,
        inputs_total: mergedRes.inputs_total,
        inputs_deduped: mergedRes.inputs_deduped,
        provenance: mergedRes.merged.provenance,
        sealed: mergedRes.merged.seal !== null,
        complete: mergedRes.merged.manifest.complete,
        truncated: mergedRes.merged.manifest.truncated,
        saturated: mergedRes.merged.manifest.saturated,
      },
      null,
      2,
    ),
  );
  return EXIT_OK;
}

/** Dispatches `zero coverage <subcommand>`. */
export function coverageCommand(args: readonly string[]): number {
  const sub = args.length > 0 ? (args[0] as string) : "";
  if (sub === "" || sub === "--help" || sub === "-h") {
    return usageErr("usage: zero coverage merge --counters <file-or-dir>... -o <path> [--project <dir>] [--require-sealed]");
  }
  if (sub === "merge") {
    return runMergeSubcommand(args.slice(1));
  }
  return usageErr("unknown coverage subcommand: " + sub + " (available: merge)");
}
