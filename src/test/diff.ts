/**
 * Differential testing (`zero test --diff`) for project revisions and `--a`/`--b` oracles.
 *
 * Security invariants:
 *   - Every `elf:` operand requires `--project <dir>` (which runs `verifyElfAgainstProject`
 *     before execution) or explicit `--unverified` (exact same gate as `zero run-elf`).
 *   - `cmd:` oracles are strictly interactive-CLI-only under explicit `--allow-cmd-oracle`,
 *     always run with `shell: false` (never shell-interpolated), bounded timeout and output,
 *     and are unconditionally refused in MCP mode (`ZERO_MCP_MODE=1`) and project files.
 *   - `wasm:` and `hex:`/`code:` operands are statically verified before execution unless
 *     `--unverified` is explicitly set.
 */
import { spawnSync } from "node:child_process";
import { closeSync, fstatSync, openSync, readSync } from "node:fs";

import { DEFAULT_ARCH, archById } from "../arch/descriptor.ts";
import { asArr, asObj, asSafeInt, asString, objGet, parseJson } from "../catalog/json.ts";
import { runElf, runGuest, type GuestLimits, type RunReply } from "../host/guest-exec.ts";
import { verifyElfAgainstProject } from "../verify/elf-project.ts";
import { parseHexInput } from "../verify/parse-hex.ts";
import {
  DEFAULT_LIMITS,
  decodeWasmModule,
  i32Val,
  i64Val,
  instantiateModule,
  prepareCall,
  run as runWasm,
  type WasmValue,
} from "../wasm/interp/index.ts";
import { WASM32_LEAF_PROFILE } from "../wasm/targets.ts";
import { verifyWasmModuleLeaf } from "../wasm/verify-leaf.ts";

export const TEST_DIFF_SCHEMA = "zerolang-test-diff-v1";
const MAX_DIFF_ELF_BYTES = 16 * 1024 * 1024;
const MAX_DIFF_WASM_BYTES = 4 * 1024 * 1024;
const MAX_DIFF_TEXT_BYTES = 1024 * 1024;
const MAX_DIFF_CASES = 1024;
const MAX_CMD_STDOUT_BYTES = 1024 * 1024;
const DEFAULT_TIMEOUT_MS = 5000;

export type DiffCaseInput = {
  readonly name: string;
  readonly stdinHex: string;
  readonly args: number[];
};

export type DiffOutcome = {
  readonly ok: boolean;
  readonly status: string;
  readonly exitCode: number | null;
  readonly resultDec: string | null;
  readonly stdoutHex: string;
  readonly detail: string;
};

export type DiffCaseComparison = {
  readonly index: number;
  readonly name: string;
  readonly match: boolean;
  readonly diff_kind: string;
  readonly input_stdin_hex: string;
  readonly input_args: number[];
  readonly a: DiffOutcome;
  readonly b: DiffOutcome;
};

export type ProjectRevCaseOutcome = {
  readonly name: string;
  readonly ok: boolean;
  readonly detail: string;
};

export type ProjectRevCaseDiff = {
  readonly name: string;
  readonly classification: "same_pass" | "same_fail" | "regression" | "improvement" | "detail_changed";
  readonly a_ok: boolean;
  readonly b_ok: boolean;
  readonly a_detail: string;
  readonly b_detail: string;
};

export type ProjectRevDiffReport = {
  readonly schema: string;
  readonly mode: "project-revision";
  readonly ok: boolean;
  readonly code: string;
  readonly range: string;
  readonly rev_a: string;
  readonly rev_b: string;
  readonly byte_len_a: number;
  readonly byte_len_b: number;
  readonly bytes_identical: boolean;
  readonly summary: {
    readonly total: number;
    readonly same_pass: number;
    readonly same_fail: number;
    readonly regressions: number;
    readonly improvements: number;
    readonly detail_changed: number;
  };
  readonly cases: ProjectRevCaseDiff[];
};

export type OracleDiffOptions = {
  readonly operandA: string;
  readonly operandB: string;
  readonly projectDir: string | null;
  readonly unverified: boolean;
  readonly allowCmdOracle: boolean;
  readonly targetArch: string;
  readonly timeoutMs: number;
  readonly maxCases: number;
  readonly cases: DiffCaseInput[];
  readonly mcpMode: boolean;
};

export type OracleDiffReport = {
  readonly schema: string;
  readonly mode: "oracle";
  readonly ok: boolean;
  readonly code: string;
  readonly operand_a: string;
  readonly operand_b: string;
  readonly total: number;
  readonly matched: number;
  readonly mismatched: number;
  readonly first_mismatch: DiffCaseComparison | null;
  readonly cases: DiffCaseComparison[];
};

export type OracleDiffReply =
  | { readonly status: "ok"; readonly report: OracleDiffReport }
  | { readonly status: "usage"; readonly code: string; readonly message: string }
  | { readonly status: "refused"; readonly code: string; readonly message: string };

type ParsedOperand =
  | { readonly scheme: "wasm"; readonly path: string; readonly exportName: string | null }
  | { readonly scheme: "hex"; readonly path: string }
  | { readonly scheme: "code"; readonly hex: string }
  | { readonly scheme: "elf"; readonly path: string }
  | { readonly scheme: "cmd"; readonly argv: string[] };

type BoundedReadResult =
  | { readonly ok: true; readonly bytes: Uint8Array }
  | { readonly ok: false; readonly code: string; readonly detail: string };

function readFileBounded(path: string, maxBytes: number): BoundedReadResult {
  let fd = -1;
  try {
    fd = openSync(path, "r");
    const st = fstatSync(fd);
    if (!st.isFile()) {
      return { ok: false, code: "not-a-file", detail: path + " is not a regular file" };
    }
    if (st.size > maxBytes) {
      return {
        ok: false,
        code: "file-too-large",
        detail: path + " (" + String(st.size) + " bytes) exceeds limit of " + String(maxBytes) + " bytes",
      };
    }
    const buf = Buffer.allocUnsafe(st.size);
    let off = 0;
    while (off < st.size) {
      const n = readSync(fd, buf, off, st.size - off, off);
      if (n <= 0) break;
      off += n;
    }
    return { ok: true, bytes: new Uint8Array(buf.buffer, buf.byteOffset, off) };
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    return { ok: false, code: "read-failed", detail: "cannot read " + path + ": " + msg };
  } finally {
    if (fd >= 0) {
      try {
        closeSync(fd);
      } catch {
        // ignore close error
      }
    }
  }
}

function bytesToHex(bytes: Uint8Array): string {
  let out = "";
  const digits = "0123456789abcdef";
  for (let i = 0; i < bytes.length; i++) {
    const b = bytes[i] as number;
    out += digits[(b >>> 4) & 0xf]! + digits[b & 0xf]!;
  }
  return out;
}

function hexToUint8(hex: string): Uint8Array | null {
  const clean = hex.replace(/[\s_]/g, "");
  if (clean.length % 2 !== 0) return null;
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < clean.length; i += 2) {
    const pair = clean.slice(i, i + 2);
    if (!/^[0-9a-fA-F]{2}$/.test(pair)) return null;
    out[i / 2] = parseInt(pair, 16);
  }
  return out;
}

/** Parses an operand spec (`wasm:<path>[:<export>]`, `hex:<path>`, `code:<hex>`, `elf:<path>`, `cmd:<argv>`). */
export function parseDiffOperand(
  raw: string,
): { readonly ok: true; readonly operand: ParsedOperand } | { readonly ok: false; readonly message: string } {
  const colon = raw.indexOf(":");
  if (colon <= 0) {
    return {
      ok: false,
      message: `operand "${raw}" must start with a scheme: wasm:<path>[:<export>], hex:<path>, code:<hex>, elf:<path>, or cmd:<argv>`,
    };
  }
  const scheme = raw.slice(0, colon);
  const rest = raw.slice(colon + 1);
  if (rest.length === 0) {
    return { ok: false, message: `operand "${raw}" is missing a value after "${scheme}:"` };
  }
  if (scheme === "wasm") {
    // Allow optional trailing `:exportName` after the `.wasm` path.
    const lastColon = rest.lastIndexOf(":");
    if (lastColon > 0 && rest.slice(lastColon + 1).indexOf("/") < 0 && rest.slice(lastColon + 1).indexOf("\\") < 0) {
      const path = rest.slice(0, lastColon);
      const exportName = rest.slice(lastColon + 1);
      if (path.length > 0 && exportName.length > 0) {
        return { ok: true, operand: { scheme: "wasm", path, exportName } };
      }
    }
    return { ok: true, operand: { scheme: "wasm", path: rest, exportName: null } };
  }
  if (scheme === "hex") {
    return { ok: true, operand: { scheme: "hex", path: rest } };
  }
  if (scheme === "code") {
    return { ok: true, operand: { scheme: "code", hex: rest } };
  }
  if (scheme === "elf") {
    return { ok: true, operand: { scheme: "elf", path: rest } };
  }
  if (scheme === "cmd") {
    const trimmed = rest.trim();
    if (trimmed.startsWith("[")) {
      const parsed = parseJson(trimmed);
      if (parsed.ok === false) {
        return { ok: false, message: `cmd: JSON argv parse error: ${parsed.message}` };
      }
      const arr = asArr(parsed.value);
      if (arr === null || arr.length === 0) {
        return { ok: false, message: "cmd: JSON argv must be a non-empty array of strings" };
      }
      const argv: string[] = [];
      for (let i = 0; i < arr.length; i++) {
        const s = asString(arr[i] ?? null);
        if (s === null || (i === 0 && s.length === 0)) {
          return { ok: false, message: "cmd: every argv element must be a string and argv[0] non-empty" };
        }
        argv.push(s);
      }
      return { ok: true, operand: { scheme: "cmd", argv } };
    }
    const parts = trimmed.split(/\s+/).filter((p) => p.length > 0);
    if (parts.length === 0) {
      return { ok: false, message: "cmd: requires a non-empty executable argv" };
    }
    return { ok: true, operand: { scheme: "cmd", argv: parts } };
  }
  return {
    ok: false,
    message: `unknown operand scheme "${scheme}"; expected wasm:, hex:, code:, elf:, or cmd:`,
  };
}

/** Parses differential test cases from a JSON file (`[{ name?, stdin_hex?, stdin?, args? }]`). */
export function parseDiffCasesFile(
  path: string,
  maxCases: number,
): { readonly ok: true; readonly cases: DiffCaseInput[] } | { readonly ok: false; readonly message: string } {
  const read = readFileBounded(path, MAX_DIFF_TEXT_BYTES);
  if (read.ok === false) return { ok: false, message: read.detail };
  const text = Buffer.from(read.bytes).toString("utf8");
  const parsed = parseJson(text);
  if (parsed.ok === false) return { ok: false, message: path + ": invalid JSON: " + parsed.message };

  let arr = asArr(parsed.value);
  if (arr === null) {
    const rootObj = asObj(parsed.value);
    if (rootObj !== null) {
      arr = asArr(objGet(rootObj, "cases"));
    }
  }
  if (arr === null || arr.length === 0) {
    return { ok: false, message: path + ": expected a non-empty JSON array of cases or { cases: [...] }" };
  }
  const limit = maxCases > 0 && maxCases <= MAX_DIFF_CASES ? maxCases : MAX_DIFF_CASES;
  if (arr.length > limit) {
    return { ok: false, message: path + ": " + String(arr.length) + " cases exceeds max-cases cap of " + String(limit) };
  }

  const out: DiffCaseInput[] = [];
  for (let i = 0; i < arr.length; i++) {
    const item = asObj(arr[i] ?? null);
    if (item === null) return { ok: false, message: path + ": case " + String(i) + " must be an object" };
    const nameRaw = asString(objGet(item, "name"));
    const name = nameRaw !== null && nameRaw.length > 0 ? nameRaw : "case-" + String(i);
    let stdinHex = "";
    const rawHex = asString(objGet(item, "stdin_hex"));
    const rawStr = asString(objGet(item, "stdin"));
    if (rawHex !== null) {
      if (hexToUint8(rawHex) === null) {
        return { ok: false, message: path + ": case " + name + " has invalid stdin_hex" };
      }
      stdinHex = rawHex.replace(/[\s_]/g, "").toLowerCase();
    } else if (rawStr !== null) {
      stdinHex = bytesToHex(Uint8Array.from(Buffer.from(rawStr, "utf8")));
    }
    const args: number[] = [];
    const rawArgs = asArr(objGet(item, "args"));
    if (rawArgs !== null) {
      for (let j = 0; j < rawArgs.length; j++) {
        const n = asSafeInt(rawArgs[j] ?? null);
        if (n === null) {
          return { ok: false, message: path + ": case " + name + " args[" + String(j) + "] must be an integer" };
        }
        args.push(n);
      }
    }
    out.push({ name, stdinHex, args });
  }
  return { ok: true, cases: out };
}

/** Computes a deterministic revision diff between two authenticated project test-suite runs. */
export function diffProjectRevisionRuns(opts: {
  readonly range: string;
  readonly revA: string;
  readonly revB: string;
  readonly bytesA: readonly number[];
  readonly bytesB: readonly number[];
  readonly casesA: readonly ProjectRevCaseOutcome[];
  readonly casesB: readonly ProjectRevCaseOutcome[];
}): ProjectRevDiffReport {
  let bytesIdentical = opts.bytesA.length === opts.bytesB.length;
  if (bytesIdentical) {
    for (let i = 0; i < opts.bytesA.length; i++) {
      if ((opts.bytesA[i] as number) !== (opts.bytesB[i] as number)) {
        bytesIdentical = false;
        break;
      }
    }
  }

  const byNameA = new Map<string, ProjectRevCaseOutcome>();
  const byNameB = new Map<string, ProjectRevCaseOutcome>();
  const names: string[] = [];
  const seen = new Set<string>();
  for (let i = 0; i < opts.casesA.length; i++) {
    const c = opts.casesA[i]!;
    byNameA.set(c.name, c);
    if (!seen.has(c.name)) {
      seen.add(c.name);
      names.push(c.name);
    }
  }
  for (let i = 0; i < opts.casesB.length; i++) {
    const c = opts.casesB[i]!;
    byNameB.set(c.name, c);
    if (!seen.has(c.name)) {
      seen.add(c.name);
      names.push(c.name);
    }
  }

  let samePass = 0;
  let sameFail = 0;
  let regressions = 0;
  let improvements = 0;
  let detailChanged = 0;
  const cases: ProjectRevCaseDiff[] = [];

  for (let i = 0; i < names.length; i++) {
    const name = names[i]!;
    const a = byNameA.get(name);
    const b = byNameB.get(name);
    const aOk = a !== undefined ? a.ok : false;
    const bOk = b !== undefined ? b.ok : false;
    const aDetail = a !== undefined ? a.detail : "missing in rev-a";
    const bDetail = b !== undefined ? b.detail : "missing in rev-b";

    let classification: "same_pass" | "same_fail" | "regression" | "improvement" | "detail_changed";
    if (aOk && bOk) {
      classification = "same_pass";
      samePass += 1;
    } else if (aOk && !bOk) {
      classification = "regression";
      regressions += 1;
    } else if (!aOk && bOk) {
      classification = "improvement";
      improvements += 1;
    } else if (aDetail === bDetail) {
      classification = "same_fail";
      sameFail += 1;
    } else {
      classification = "detail_changed";
      detailChanged += 1;
    }
    cases.push({
      name,
      classification,
      a_ok: aOk,
      b_ok: bOk,
      a_detail: aDetail,
      b_detail: bDetail,
    });
  }

  const ok = regressions === 0 && sameFail === 0 && detailChanged === 0;
  return {
    schema: TEST_DIFF_SCHEMA,
    mode: "project-revision",
    ok,
    code: ok ? "matched" : regressions > 0 ? "regression" : "failures-present",
    range: opts.range,
    rev_a: opts.revA,
    rev_b: opts.revB,
    byte_len_a: opts.bytesA.length,
    byte_len_b: opts.bytesB.length,
    bytes_identical: bytesIdentical,
    summary: {
      total: cases.length,
      same_pass: samePass,
      same_fail: sameFail,
      regressions,
      improvements,
      detail_changed: detailChanged,
    },
    cases,
  };
}

type PreparedOperand =
  | { readonly kind: "wasm"; readonly bytes: Uint8Array; readonly exportName: string }
  | { readonly kind: "leaf"; readonly bytes: Uint8Array }
  | { readonly kind: "elf"; readonly bytes: Uint8Array }
  | { readonly kind: "cmd"; readonly argv: string[] };

function prepareOperand(
  parsed: ParsedOperand,
  opts: OracleDiffOptions,
):
  | { readonly status: "ok"; readonly prepared: PreparedOperand }
  | { readonly status: "usage"; readonly code: string; readonly message: string }
  | { readonly status: "refused"; readonly code: string; readonly message: string } {
  if (parsed.scheme === "cmd") {
    if (opts.mcpMode) {
      return {
        status: "usage",
        code: "cmd-oracle-mcp-forbidden",
        message: "cmd: differential oracles are forbidden in MCP mode",
      };
    }
    if (!opts.allowCmdOracle) {
      return {
        status: "usage",
        code: "cmd-oracle-disallowed",
        message: "cmd: differential oracles require explicit --allow-cmd-oracle on the interactive CLI",
      };
    }
    return { status: "ok", prepared: { kind: "cmd", argv: parsed.argv } };
  }

  if (parsed.scheme === "elf") {
    if (opts.projectDir === null && !opts.unverified) {
      return {
        status: "usage",
        code: "elf-verification-required",
        message: "elf: differential operands require --project <dir> or explicit --unverified",
      };
    }
    const read = readFileBounded(parsed.path, MAX_DIFF_ELF_BYTES);
    if (read.ok === false) {
      return { status: "usage", code: read.code, message: read.detail };
    }
    if (opts.projectDir !== null && !opts.unverified) {
      const elfList: number[] = [];
      for (let i = 0; i < read.bytes.length; i++) elfList.push(read.bytes[i] as number);
      const verdict = verifyElfAgainstProject(elfList, opts.projectDir, { layout: "standalone" });
      if (verdict.status === "usage") {
        return { status: "usage", code: "elf-verify-usage", message: verdict.message };
      }
      if (verdict.status === "project") {
        return { status: "refused", code: verdict.code, message: verdict.message };
      }
      if (verdict.status === "refused") {
        return { status: "refused", code: verdict.report.code, message: verdict.report.message };
      }
    }
    return { status: "ok", prepared: { kind: "elf", bytes: read.bytes } };
  }

  if (parsed.scheme === "wasm") {
    const read = readFileBounded(parsed.path, MAX_DIFF_WASM_BYTES);
    if (read.ok === false) {
      return { status: "usage", code: read.code, message: read.detail };
    }
    if (!opts.unverified) {
      const list: number[] = [];
      for (let i = 0; i < read.bytes.length; i++) list.push(read.bytes[i] as number);
      const ver = verifyWasmModuleLeaf(list, {
        profile: WASM32_LEAF_PROFILE,
        funcSelector: parsed.exportName,
      });
      if (ver.ok === false) {
        return { status: "refused", code: ver.code, message: ver.message };
      }
    }
    const dec = decodeWasmModule(read.bytes);
    if (dec.ok === false) {
      return { status: "refused", code: "wasm-decode-failed", message: dec.error };
    }
    let expName = parsed.exportName;
    if (expName === null) {
      for (let i = 0; i < dec.module.exports.length; i++) {
        const ex = dec.module.exports[i]!;
        if (ex.kind === "func") {
          expName = ex.name;
          break;
        }
      }
    }
    if (expName === null) {
      return { status: "usage", code: "wasm-no-export", message: parsed.path + " exports no function" };
    }
    return { status: "ok", prepared: { kind: "wasm", bytes: read.bytes, exportName: expName } };
  }

  if (parsed.scheme === "hex") {
    const read = readFileBounded(parsed.path, MAX_DIFF_TEXT_BYTES);
    if (read.ok === false) {
      return { status: "usage", code: read.code, message: read.detail };
    }
    const parsedHex = parseHexInput(Buffer.from(read.bytes).toString("utf8"));
    if (parsedHex.ok === false) {
      return { status: "usage", code: parsedHex.error.code, message: parsedHex.error.message };
    }
    return { status: "ok", prepared: { kind: "leaf", bytes: Uint8Array.from(parsedHex.bytes) } };
  }

  // scheme === "code"
  const parsedHex = parseHexInput(parsed.hex);
  if (parsedHex.ok === false) {
    return { status: "usage", code: parsedHex.error.code, message: parsedHex.error.message };
  }
  return { status: "ok", prepared: { kind: "leaf", bytes: Uint8Array.from(parsedHex.bytes) } };
}

function runPreparedCase(
  prepared: PreparedOperand,
  tc: DiffCaseInput,
  opts: OracleDiffOptions,
): DiffOutcome {
  const stdinBytes = hexToUint8(tc.stdinHex) ?? new Uint8Array(0);

  if (prepared.kind === "cmd") {
    const res = spawnSync(prepared.argv[0]!, prepared.argv.slice(1), {
      shell: false,
      input: Buffer.from(stdinBytes).toString("latin1"),
      encoding: "latin1",
      timeout: opts.timeoutMs,
      maxBuffer: MAX_CMD_STDOUT_BYTES,
      env: { PATH: process.env["PATH"] ?? "" },
    });
    if (res.error !== undefined) {
      return {
        ok: false,
        status: "spawn-error",
        exitCode: null,
        resultDec: null,
        stdoutHex: "",
        detail: res.error.message,
      };
    }
    const rawOut = typeof res.stdout === "string" ? res.stdout : "";
    const outBuf = Buffer.from(rawOut, "latin1");
    const outBytes = new Uint8Array(outBuf.buffer, outBuf.byteOffset, outBuf.byteLength);
    const exitCode = res.status;
    return {
      ok: exitCode === 0,
      status: exitCode === 0 ? "ok" : "exit",
      exitCode,
      resultDec: exitCode !== null ? String(exitCode) : null,
      stdoutHex: bytesToHex(outBytes),
      detail: res.signal !== null ? "signal " + String(res.signal) : "exit " + String(exitCode),
    };
  }

  if (prepared.kind === "wasm") {
    const dec = decodeWasmModule(prepared.bytes);
    if (dec.ok === false) {
      return { ok: false, status: "decode-error", exitCode: null, resultDec: null, stdoutHex: "", detail: dec.error };
    }
    const inst = instantiateModule(dec.module, { limits: { ...DEFAULT_LIMITS }, imports: [], hooks: null });
    if (inst.ok === false) {
      return { ok: false, status: "instantiate-error", exitCode: null, resultDec: null, stdoutHex: "", detail: inst.detail };
    }
    // Look up exported function type so we pass exact `i32`/`i64` arguments or `(ptr=0, len)` stdin bytes.
    let fnIdx = -1;
    for (let i = 0; i < dec.module.exports.length; i++) {
      const ex = dec.module.exports[i]!;
      if (ex.kind === "func" && ex.name === prepared.exportName) {
        fnIdx = ex.index;
        break;
      }
    }
    if (fnIdx < 0) {
      return {
        ok: false,
        status: "missing-export",
        exitCode: null,
        resultDec: null,
        stdoutHex: "",
        detail: "export not found: " + prepared.exportName,
      };
    }
    const definedIdx = fnIdx - dec.module.importedFuncCount;
    const typeIdx = definedIdx >= 0 ? (dec.module.funcTypeIndices[definedIdx] ?? -1) : -1;
    const ft = typeIdx >= 0 ? dec.module.types[typeIdx] : undefined;
    const callArgs: WasmValue[] = [];
    if (ft !== undefined) {
      if (tc.args.length === 0 && stdinBytes.length > 0 && ft.params.length === 2 && ft.params[0] === "i32" && ft.params[1] === "i32") {
        // Leaf `(ptr, len)` convention: copy stdinBytes into linear memory at offset 0.
        const mem0 = inst.instance.memories[0];
        if (mem0 !== undefined && stdinBytes.length <= mem0.bytes.length) {
          mem0.bytes.set(stdinBytes, 0);
        }
        callArgs.push(i32Val(0));
        callArgs.push(i32Val(stdinBytes.length));
      } else {
        for (let i = 0; i < ft.params.length; i++) {
          const v = tc.args[i] ?? 0;
          if (ft.params[i] === "i64") {
            const lo = v >>> 0;
            const hi = v < 0 ? -1 : 0;
            callArgs.push(i64Val(lo, hi));
          } else {
            callArgs.push(i32Val(v));
          }
        }
      }
    }
    const prep = prepareCall(inst.instance, prepared.exportName, callArgs);
    if (prep.ok === false) {
      return { ok: false, status: "call-error", exitCode: null, resultDec: null, stdoutHex: "", detail: prep.detail };
    }
    const ran = runWasm(inst.instance);
    if (ran.status === "returned") {
      const first = ran.values[0];
      const resStr = first !== undefined ? String(first.a | 0) : "0";
      return {
        ok: true,
        status: "ok",
        exitCode: 0,
        resultDec: resStr,
        stdoutHex: "",
        detail: "returned " + resStr,
      };
    }
    return {
      ok: false,
      status: ran.status,
      exitCode: null,
      resultDec: null,
      stdoutHex: "",
      detail: ran.status === "trapped" ? ran.trap + ": " + ran.detail : ran.status,
    };
  }

  const limits: GuestLimits = {
    timeoutMs: opts.timeoutMs,
    cpuMs: opts.timeoutMs,
    rssBytes: 64 * 1024 * 1024,
    stdoutCap: 65536,
    stderrCap: 65536,
  };

  if (prepared.kind === "elf") {
    const reply: RunReply = runElf({
      elf: prepared.bytes,
      argv: [],
      stdin: stdinBytes,
      fixtureDir: null,
      allowSyscalls: "elf-static",
      limits,
      maxCode: MAX_DIFF_ELF_BYTES,
      maxInput: MAX_DIFF_TEXT_BYTES,
      stackBytes: 1024 * 1024,
      requireNamespaces: !opts.unverified,
      unverified: opts.unverified,
    });
    if (reply.error !== "") {
      return {
        ok: false,
        status: "host-error",
        exitCode: null,
        resultDec: null,
        stdoutHex: "",
        detail: reply.error + ": " + reply.detail,
      };
    }
    const ok = reply.run.ok;
    return {
      ok,
      status: ok ? "ok" : reply.run.outcome,
      exitCode: reply.run.exit,
      resultDec: String(reply.run.exit),
      stdoutHex: bytesToHex(Uint8Array.from(Buffer.from(reply.run.stdout, "utf8"))),
      detail: reply.run.outcome + " exit=" + String(reply.run.exit),
    };
  }

  // kind === "leaf"
  const arch = archById(opts.targetArch) ?? DEFAULT_ARCH;
  const reply: RunReply = runGuest({
    code: prepared.bytes,
    stdin: stdinBytes,
    limits,
    trace: false,
    maxSteps: 0,
    unverified: opts.unverified,
    requireNamespaces: !opts.unverified,
    targetArch: arch.id,
  });
  if (reply.error !== "") {
    return {
      ok: false,
      status: "host-error",
      exitCode: null,
      resultDec: null,
      stdoutHex: "",
      detail: reply.error + ": " + reply.detail,
    };
  }
  const ok = reply.run.ok;
  return {
    ok,
    status: ok ? "ok" : reply.run.outcome,
    exitCode: ok ? 0 : null,
    resultDec: reply.run.resultDec,
    stdoutHex: "",
    detail: reply.run.outcome + " result=" + reply.run.resultDec,
  };
}

function compareOutcomes(a: DiffOutcome, b: DiffOutcome): { readonly match: boolean; readonly kind: string } {
  if (a.status !== b.status) {
    if (a.status === "trapped" || b.status === "trapped") {
      return { match: false, kind: "trap-mismatch" };
    }
    return { match: false, kind: "status-mismatch" };
  }
  if (a.stdoutHex !== b.stdoutHex) {
    return { match: false, kind: "output-mismatch" };
  }
  if (a.resultDec !== b.resultDec) {
    return { match: false, kind: "return-mismatch" };
  }
  if (a.exitCode !== b.exitCode) {
    return { match: false, kind: "status-mismatch" };
  }
  return { match: true, kind: "matched" };
}

/** Runs `--a` vs `--b` differential testing across all cases, stopping cleanly and reporting first mismatch. */
export function runDifferentialOracle(opts: OracleDiffOptions): OracleDiffReply {
  if (opts.cases.length === 0) {
    return { status: "usage", code: "diff-no-cases", message: "differential oracle requires at least one case (--input, --input-file, or --cases-file)" };
  }
  const parsedA = parseDiffOperand(opts.operandA);
  if (parsedA.ok === false) return { status: "usage", code: "diff-bad-operand", message: "--a: " + parsedA.message };
  const parsedB = parseDiffOperand(opts.operandB);
  if (parsedB.ok === false) return { status: "usage", code: "diff-bad-operand", message: "--b: " + parsedB.message };

  const prepA = prepareOperand(parsedA.operand, opts);
  if (prepA.status !== "ok") return prepA;
  const prepB = prepareOperand(parsedB.operand, opts);
  if (prepB.status !== "ok") return prepB;

  const limit = opts.maxCases > 0 && opts.maxCases <= MAX_DIFF_CASES ? opts.maxCases : MAX_DIFF_CASES;
  const total = opts.cases.length < limit ? opts.cases.length : limit;
  const comparisons: DiffCaseComparison[] = [];
  let matched = 0;
  let mismatched = 0;
  let firstMismatch: DiffCaseComparison | null = null;

  for (let i = 0; i < total; i++) {
    const tc = opts.cases[i]!;
    const outA = runPreparedCase(prepA.prepared, tc, opts);
    const outB = runPreparedCase(prepB.prepared, tc, opts);
    const cmp = compareOutcomes(outA, outB);
    const row: DiffCaseComparison = {
      index: i,
      name: tc.name,
      match: cmp.match,
      diff_kind: cmp.kind,
      input_stdin_hex: tc.stdinHex,
      input_args: tc.args,
      a: outA,
      b: outB,
    };
    comparisons.push(row);
    if (cmp.match) {
      matched += 1;
    } else {
      mismatched += 1;
      if (firstMismatch === null) firstMismatch = row;
    }
  }

  return {
    status: "ok",
    report: {
      schema: TEST_DIFF_SCHEMA,
      mode: "oracle",
      ok: mismatched === 0,
      code: mismatched === 0 ? "matched" : firstMismatch !== null ? firstMismatch.diff_kind : "mismatch",
      operand_a: opts.operandA,
      operand_b: opts.operandB,
      total,
      matched,
      mismatched,
      first_mismatch: firstMismatch,
      cases: comparisons,
    },
  };
}

export function defaultDiffTimeoutMs(raw: string | null): number | null {
  if (raw === null) return DEFAULT_TIMEOUT_MS;
  const n = Number(raw);
  if (!Number.isFinite(n) || n < 100 || n > 30000) return null;
  return Math.trunc(n);
}
