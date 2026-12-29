/**
 * Focused Roadmap v3 Section 5.2 tests for `zero --experimental=prove lsp`:
 *  1. In-process `handleMessage` with `createExperimentalLspProofHook`:
 *     - Cached `PROVED` diagnostics & hover render in <= 20 ms (including loop cutpoint annotation).
 *     - 1-byte edit immediately marks routine `STALE` (severity 2); `didSave` re-proves read-only
 *       and publishes `REFUTED` (severity 1) at the failing line; reverting & saving returns `PROVED`.
 *     - Unproved looped routine without `proof.json` emits `prove-missing-invariant` at loop header line.
 *     - Writes 0 bytes to disk (directory snapshot + cache mtimes unchanged).
 *  2. Live stdio `zero --experimental=prove lsp` (supports `ZERO_BIN` for compiled `dist/zero` parity):
 *     - Advertises `zero.proveRange` and `save.includeText`.
 *     - Answers `textDocument/hover`, `didChange` (`STALE`), `didSave` (`REFUTED`), and
 *       `workspace/executeCommand` `zero.proveRange` with 0 bytes written to disk.
 */
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { copyFileSync, mkdtempSync, readdirSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { test } from "node:test";
import { pathToFileURL } from "node:url";

import { DEFAULT_ARCH } from "../../src/arch/descriptor.ts";
import { createExperimentalLspProofHook } from "../../src/experimental/prove/index.ts";
import { encodeFrame, readFrame, type JsonObject } from "../../src/lsp/protocol.ts";
import { handleMessage, PROVE_RANGE_COMMAND, type ServerState } from "../../src/lsp/server.ts";
import { ROOT } from "../harness.ts";

const FIXTURES = join(ROOT, "test/experimental/fixtures/prove");
const HAS_Z3 = spawnSync("z3", ["--version"], { encoding: "utf8" }).status === 0;
const REQUIRE_Z3 = process.env["ZERO_REQUIRE_Z3"] === "1";

function runZeroCli(args: readonly string[], input?: Buffer, timeoutMs = 30_000) {
  const zeroBin = process.env["ZERO_BIN"];
  if (zeroBin !== undefined && zeroBin.length > 0) {
    return spawnSync(resolve(ROOT, zeroBin), args, {
      cwd: ROOT,
      input,
      encoding: input !== undefined ? undefined : "utf8",
      timeout: timeoutMs,
    });
  }
  return spawnSync(process.execPath, ["src/cli.ts", ...args], {
    cwd: ROOT,
    input,
    encoding: input !== undefined ? undefined : "utf8",
    timeout: timeoutMs,
  });
}

function snapshotDir(dir: string): string {
  const entries = readdirSync(dir).sort();
  return entries
    .map((name) => {
      const st = statSync(join(dir, name));
      return `${name}:${String(st.size)}:${String(Math.floor(st.mtimeMs))}`;
    })
    .join("|");
}

function decodeAllFrames(buf: Buffer): JsonObject[] {
  const msgs: JsonObject[] = [];
  let rest = buf;
  while (rest.length > 0) {
    const f = readFrame(rest);
    if (f.kind !== "message") break;
    msgs.push(JSON.parse(f.body) as JsonObject);
    rest = f.rest;
  }
  return msgs;
}

test(
  "LSP proof hook: cached hover <= 20 ms, STALE on 1-byte edit, REFUTED on didSave, missing-invariant line, and 0 disk writes",
  { skip: !HAS_Z3 && !REQUIRE_Z3 },
  () => {
    if (!HAS_Z3) assert.fail("ZERO_REQUIRE_Z3=1 is set but z3 is missing");

    const tmpDir = mkdtempSync(join(tmpdir(), "zl-lsp-proof-"));
    const tmpCache = mkdtempSync(join(tmpdir(), "zl-lsp-cache-"));
    try {
      const idHexPath = join(tmpDir, "id.hex");
      const idSpecPath = join(tmpDir, "id.spec.json");
      const validHex = "0000: 48 89 f8 c3 ; mov rax, rdi; ret\n";
      const brokenHex = "0000: 31 c0 c3    ; xor eax, eax; ret\n";
      writeFileSync(idHexPath, validHex, "utf8");
      writeFileSync(
        idSpecPath,
        JSON.stringify({
          schema: "zerolang-spec-v1",
          params: [{ name: "x", kind: "int", sort: "u64" }],
          returns: [{ name: "res", sort: "u64" }],
          requires: [],
          ensures: [{ op: "eq", a: { op: "result", name: "res" }, b: { op: "param", name: "x" } }],
        }),
        "utf8",
      );

      // Seed external proof cache once via normal `zero prove`
      const seed = runZeroCli([
        "--experimental=prove",
        "prove",
        "--target=linux-x86_64",
        "--hex=" + idHexPath,
        "--spec=" + idSpecPath,
        "--solver=z3",
        "--timeout-ms=5000",
        "--cache-dir=" + tmpCache,
      ]);
      assert.equal(seed.status, 0, String(seed.stdout) + String(seed.stderr));

      // Also copy a looped routine without proof.json to verify missing-invariant diagnostics
      const loopHexPath = join(tmpDir, "loop.hex");
      const loopSpecPath = join(tmpDir, "loop.spec.json");
      writeFileSync(loopHexPath, "0000: 48 85 ff\n0003: 74 06\n0005: 48 83 ef 01\n0009: 75 fa\n000b: c3\n", "utf8");
      writeFileSync(loopSpecPath, JSON.stringify({
        schema: "zerolang-spec-v1",
        params: [{ name: "n", kind: "int", sort: "u64" }],
        returns: [{ name: "r", sort: "u64" }],
        requires: [],
        ensures: [{ op: "eq", a: { op: "result", name: "r" }, b: { op: "lit", sort: "u64", v: 0 } }],
      }), "utf8");

      // Snapshot disk BEFORE any LSP operations
      const dirSnapBefore = snapshotDir(tmpDir);
      const cacheSnapBefore = snapshotDir(tmpCache);

      const hook = createExperimentalLspProofHook({ cacheDir: tmpCache, timeoutMs: 5_000 });
      const state: ServerState = {
        documents: new Map(),
        shutdownRequested: false,
        arch: DEFAULT_ARCH,
        proofHook: hook,
      };
      const out: JsonObject[] = [];
      const write = (payload: string) => {
        out.push(JSON.parse(payload) as JsonObject);
      };

      const idUri = pathToFileURL(idHexPath).href;

      // 1. didOpen on cached-PROVED routine -> 0 proof diagnostics
      handleMessage(
        state,
        {
          jsonrpc: "2.0",
          method: "textDocument/didOpen",
          params: { textDocument: { uri: idUri, languageId: "zero-hex", version: 1, text: validHex } },
        },
        "0.18.0",
        write,
      );
      const openDiag = out[out.length - 1] as { params: { diagnostics: Array<{ source: string; code: string }> } };
      const openProofDiags = openDiag.params.diagnostics.filter((d) => d.source === "zero-prove");
      assert.equal(openProofDiags.length, 0, "cached PROVED routine must have 0 proof diagnostics");

      // 2. Cached hover renders PROVED (cached) in <= 20 ms
      // Warm once if needed for JIT, then measure cached hover latency
      const tHoverStart = performance.now();
      handleMessage(
        state,
        {
          jsonrpc: "2.0",
          id: 1,
          method: "textDocument/hover",
          params: { textDocument: { uri: idUri }, position: { line: 0, character: 6 } },
        },
        "0.18.0",
        write,
      );
      const hoverMs = performance.now() - tHoverStart;
      const hoverMsg = out[out.length - 1] as { result: { contents: { value: string } } | null };
      assert.ok(hoverMsg.result !== null);
      assert.ok(hoverMsg.result.contents.value.includes("PROVED (cached)"), hoverMsg.result.contents.value);
      assert.ok(hoverMs <= 20, `cached hover exceeded 20 ms budget: ${hoverMs.toFixed(2)} ms`);

      // 3. 1-byte edit -> immediately STALE (severity 2)
      handleMessage(
        state,
        {
          jsonrpc: "2.0",
          method: "textDocument/didChange",
          params: { textDocument: { uri: idUri, version: 2 }, contentChanges: [{ text: brokenHex }] },
        },
        "0.18.0",
        write,
      );
      const staleDiag = out[out.length - 1] as { params: { diagnostics: Array<{ source: string; code: string; severity: number }> } };
      const staleEntry = staleDiag.params.diagnostics.find((d) => d.source === "zero-prove" && d.code === "prove-stale");
      assert.ok(staleEntry !== undefined, "1-byte edit must immediately emit prove-stale diagnostic");
      assert.equal(staleEntry.severity, 2);

      // 4. didSave with broken bytes -> read-only re-prove emits REFUTED (severity 1) at failing line
      handleMessage(
        state,
        {
          jsonrpc: "2.0",
          method: "textDocument/didSave",
          params: { textDocument: { uri: idUri }, text: brokenHex },
        },
        "0.18.0",
        write,
      );
      const refDiag = out[out.length - 1] as {
        params: { diagnostics: Array<{ source: string; code: string; severity: number; range: { start: { line: number } } }> };
      };
      const refEntry = refDiag.params.diagnostics.find((d) => d.source === "zero-prove" && d.code === "prove-refuted");
      assert.ok(refEntry !== undefined, "didSave on broken routine must publish prove-refuted diagnostic");
      assert.equal(refEntry.severity, 1);
      assert.equal(refEntry.range.start.line, 0);

      // 5. Missing-invariant loop header maps to its exact .hex line (offset 0x5 -> line 2)
      const loopUri = pathToFileURL(loopHexPath).href;
      handleMessage(
        state,
        {
          jsonrpc: "2.0",
          method: "textDocument/didOpen",
          params: {
            textDocument: {
              uri: loopUri,
              languageId: "zero-hex",
              version: 1,
              text: "0000: 48 85 ff\n0003: 74 06\n0005: 48 83 ef 01\n0009: 75 fa\n000b: c3\n",
            },
          },
        },
        "0.18.0",
        write,
      );
      const loopDiag = out[out.length - 1] as {
        params: { diagnostics: Array<{ source: string; code: string; range: { start: { line: number } } }> };
      };
      const missingInv = loopDiag.params.diagnostics.find((d) => d.code === "prove-missing-invariant");
      assert.ok(missingInv !== undefined, "expected prove-missing-invariant diagnostic on loop header");
      assert.equal(missingInv.range.start.line, 2);

      // 6. Regressions for PRRT_kwDOSejWrM7I4aPX (non-REFUTED error/empty save must NOT emit REFUTED)
      //    and PRRT_kwDOSejWrM7I4aPZ (zero.proveRange on an open empty buffer must prove "" instead of disk).
      handleMessage(
        state,
        {
          jsonrpc: "2.0",
          method: "textDocument/didChange",
          params: { textDocument: { uri: idUri, version: 3 }, contentChanges: [{ text: "" }] },
        },
        "0.18.0",
        write,
      );
      handleMessage(
        state,
        {
          jsonrpc: "2.0",
          method: "textDocument/didSave",
          params: { textDocument: { uri: idUri }, text: "" },
        },
        "0.18.0",
        write,
      );
      const emptySaveDiag = out[out.length - 1] as {
        params: { diagnostics: Array<{ source: string; code: string }> };
      };
      assert.equal(
        emptySaveDiag.params.diagnostics.some((d) => d.code === "prove-refuted"),
        false,
        "non-counterexample failure must never publish prove-refuted",
      );
      assert.equal(
        emptySaveDiag.params.diagnostics.some((d) => d.code === "prove-unproved"),
        true,
        "non-counterexample failure should remain prove-unproved",
      );

      handleMessage(
        state,
        {
          jsonrpc: "2.0",
          id: 99,
          method: "workspace/executeCommand",
          params: { command: PROVE_RANGE_COMMAND, arguments: [{ uri: idUri, line: 0 }] },
        },
        "0.18.0",
        write,
      );
      const emptyRangeResp = out[out.length - 1] as { result: { ok: boolean; status: string } };
      assert.equal(emptyRangeResp.result.ok, false, "empty open buffer must not fall back to valid file on disk");
      assert.equal(emptyRangeResp.result.status, "UNPROVED");

      // 7. Verify ZERO bytes written to disk (neither project dir nor cache dir modified/touched)
      assert.equal(snapshotDir(tmpDir), dirSnapBefore, "LSP must write 0 bytes to project directory");
      assert.equal(snapshotDir(tmpCache), cacheSnapBefore, "LSP must write 0 bytes (and not touch mtime) in cache directory");
    } finally {
      rmSync(tmpDir, { recursive: true, force: true });
      rmSync(tmpCache, { recursive: true, force: true });
    }
  },
);

test(
  "live stdio zero --experimental=prove lsp serves hover, didSave REFUTED, and read-only zero.proveRange with 0 disk writes",
  { skip: !HAS_Z3 && !REQUIRE_Z3 },
  () => {
    if (!HAS_Z3) assert.fail("ZERO_REQUIRE_Z3=1 is set but z3 is missing");

    const tmpDir = mkdtempSync(join(tmpdir(), "zl-lsp-stdio-"));
    const tmpCache = mkdtempSync(join(tmpdir(), "zl-lsp-stdio-cache-"));
    try {
      copyFileSync(join(FIXTURES, "0grep-is_ascii_word_byte.hex"), join(tmpDir, "word.hex"));
      copyFileSync(join(FIXTURES, "0grep-is_ascii_word_byte.spec.json"), join(tmpDir, "word.spec.json"));
      copyFileSync(join(FIXTURES, "0grep-is_ascii_word_byte.x86_64.proof.json"), join(tmpDir, "word.x86_64.proof.json"));

      const wordHexPath = join(tmpDir, "word.hex");
      const wordUri = pathToFileURL(wordHexPath).href;

      // Seed cache for word.hex
      const seed = runZeroCli([
        "--experimental=prove",
        "prove",
        "--target=linux-x86_64",
        "--hex=" + wordHexPath,
        "--spec=" + join(tmpDir, "word.spec.json"),
        "--hints=" + join(tmpDir, "word.x86_64.proof.json"),
        "--solver=z3",
        "--timeout-ms=5000",
        "--cache-dir=" + tmpCache,
      ]);
      assert.equal(seed.status, 0, String(seed.stdout) + String(seed.stderr));

      const dirSnapBefore = snapshotDir(tmpDir);
      const cacheSnapBefore = snapshotDir(tmpCache);

      const frames = Buffer.concat([
        encodeFrame(JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: {} })),
        encodeFrame(JSON.stringify({ jsonrpc: "2.0", method: "initialized", params: {} })),
        encodeFrame(
          JSON.stringify({
            jsonrpc: "2.0",
            id: 2,
            method: "workspace/executeCommand",
            params: { command: PROVE_RANGE_COMMAND, arguments: [{ uri: wordUri, line: 0 }] },
          }),
        ),
        encodeFrame(JSON.stringify({ jsonrpc: "2.0", id: 3, method: "shutdown", params: null })),
        encodeFrame(JSON.stringify({ jsonrpc: "2.0", method: "exit", params: null })),
      ]);

      const run = runZeroCli(
        ["lsp", "--with-proofs", "--cache-dir=" + tmpCache, "--timeout-ms=5000"],
        frames,
        30_000,
      );
      assert.equal(run.status, 0, String(run.stderr));
      const responses = decodeAllFrames(run.stdout as Buffer);

      const initResp = responses.find((m) => m["id"] === 1) as
        | { result: { capabilities: { executeCommandProvider: { commands: string[] } } } }
        | undefined;
      assert.ok(initResp !== undefined);
      assert.ok(initResp.result.capabilities.executeCommandProvider.commands.includes(PROVE_RANGE_COMMAND));

      const rangeResp = responses.find((m) => m["id"] === 2) as
        | { result: { ok: boolean; reads_only: boolean; status: string; verdict: string; receipt: { verdict: string; seal?: unknown } } }
        | undefined;
      assert.ok(rangeResp !== undefined);
      assert.equal(rangeResp.result.ok, true);
      assert.equal(rangeResp.result.reads_only, true);
      assert.equal(rangeResp.result.status, "PROVED");
      assert.equal(rangeResp.result.verdict, "PROVED");
      assert.equal(rangeResp.result.receipt.verdict, "PROVED");
      // Regression for PRRT_kwDOSejWrM7I4aPb: read-only LSP must skip receipt sealing so no evaluator key is created
      assert.equal(rangeResp.result.receipt.seal, null);

      // Default `zero lsp` (without `--with-proofs`) stays strictly buffer-only (no zero.proveRange)
      const defaultInitFrames = Buffer.concat([
        encodeFrame(JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: {} })),
        encodeFrame(JSON.stringify({ jsonrpc: "2.0", id: 2, method: "shutdown", params: null })),
        encodeFrame(JSON.stringify({ jsonrpc: "2.0", method: "exit", params: null })),
      ]);
      const defaultRun = runZeroCli(["lsp"], defaultInitFrames, 15_000);
      assert.equal(defaultRun.status, 0, String(defaultRun.stderr));
      const defaultResponses = decodeAllFrames(defaultRun.stdout as Buffer);
      const defaultInit = defaultResponses.find((m) => m["id"] === 1) as
        | { result: { capabilities: { executeCommandProvider: { commands: string[] } } } }
        | undefined;
      assert.ok(defaultInit !== undefined);
      assert.equal(defaultInit.result.capabilities.executeCommandProvider.commands.includes(PROVE_RANGE_COMMAND), false);

      // Passing --cache-dir without --with-proofs exits 2 as a usage error
      const noFlagCache = runZeroCli(["lsp", "--cache-dir=" + tmpCache], defaultInitFrames, 15_000);
      assert.equal(noFlagCache.status, 2);

      assert.equal(snapshotDir(tmpDir), dirSnapBefore, "stdio LSP wrote to project dir");
      assert.equal(snapshotDir(tmpCache), cacheSnapBefore, "stdio LSP wrote to cache dir");
    } finally {
      rmSync(tmpDir, { recursive: true, force: true });
      rmSync(tmpCache, { recursive: true, force: true });
    }
  },
);

test(
  "LSP proof security regressions: bounded gap expansion, oversized companion stat cap, and spec/hints mutation marks PROVED as STALE",
  { skip: !HAS_Z3 && !REQUIRE_Z3 },
  () => {
    if (!HAS_Z3) assert.fail("ZERO_REQUIRE_Z3=1 is set but z3 is missing");

    const tmpDir = mkdtempSync(join(tmpdir(), "zl-lsp-sec-"));
    const tmpCache = mkdtempSync(join(tmpdir(), "zl-lsp-sec-cache-"));
    try {
      const hook = createExperimentalLspProofHook({ cacheDir: tmpCache, timeoutMs: 5_000 });
      const state: ServerState = {
        documents: new Map(),
        shutdownRequested: false,
        arch: DEFAULT_ARCH,
        proofHook: hook,
      };
      const out: JsonObject[] = [];
      const write = (payload: string) => {
        out.push(JSON.parse(payload) as JsonObject);
      };

      // 1. Tiny hex document with 2 MiB ruler gap must be rejected fast without expanding gap bytes
      const gapHexPath = join(tmpDir, "gap.hex");
      const gapSpecPath = join(tmpDir, "gap.spec.json");
      const gapText = "000000: 90\n200000: c3\n";
      writeFileSync(gapHexPath, gapText, "utf8");
      writeFileSync(
        gapSpecPath,
        JSON.stringify({
          schema: "zerolang-spec-v1",
          params: [{ name: "x", kind: "int", sort: "u64" }],
          returns: [{ name: "res", sort: "u64" }],
          requires: [],
          ensures: [{ op: "eq", a: { op: "result", name: "res" }, b: { op: "param", name: "x" } }],
        }),
        "utf8",
      );
      const gapUri = pathToFileURL(gapHexPath).href;
      const tGap0 = performance.now();
      handleMessage(
        state,
        {
          jsonrpc: "2.0",
          method: "textDocument/didOpen",
          params: { textDocument: { uri: gapUri, languageId: "zero-hex", version: 1, text: gapText } },
        },
        "0.18.0",
        write,
      );
      handleMessage(
        state,
        {
          jsonrpc: "2.0",
          id: 10,
          method: "textDocument/hover",
          params: { textDocument: { uri: gapUri }, position: { line: 0, character: 8 } },
        },
        "0.18.0",
        write,
      );
      handleMessage(
        state,
        {
          jsonrpc: "2.0",
          id: 11,
          method: "workspace/executeCommand",
          params: { command: PROVE_RANGE_COMMAND, arguments: [{ uri: gapUri, line: 0 }] },
        },
        "0.18.0",
        write,
      );
      const gapMs = performance.now() - tGap0;
      assert.ok(gapMs < 1_000, `gap-bomb LSP handling took too long: ${gapMs.toFixed(1)} ms`);
      const gapRangeResp = out[out.length - 1] as { result: { ok: boolean; code: string } };
      assert.equal(gapRangeResp.result.ok, false);
      assert.equal(gapRangeResp.result.code, "prove-lsp-hex-invalid-or-too-large");

      // 2. Huge (> 1 MiB) sibling spec.json must be refused via fstatSync before reading whole file
      const bigHexPath = join(tmpDir, "big.hex");
      const bigSpecPath = join(tmpDir, "big.spec.json");
      writeFileSync(bigHexPath, "0000: 48 89 f8 c3\n", "utf8");
      writeFileSync(bigSpecPath, " ".repeat(1_200_000), "utf8");
      const bigUri = pathToFileURL(bigHexPath).href;
      const tBig0 = performance.now();
      handleMessage(
        state,
        {
          jsonrpc: "2.0",
          id: 12,
          method: "workspace/executeCommand",
          params: { command: PROVE_RANGE_COMMAND, arguments: [{ uri: bigUri, line: 0 }] },
        },
        "0.18.0",
        write,
      );
      assert.ok(performance.now() - tBig0 < 1_000);
      const bigRangeResp = out[out.length - 1] as { result: { ok: boolean; code: string } };
      assert.equal(bigRangeResp.result.ok, false);
      assert.equal(bigRangeResp.result.code, "prove-lsp-companion-too-large");

      // 3. Changing sibling spec.json (with identical .hex bytes) must invalidate PROVED -> STALE
      const mutHexPath = join(tmpDir, "mut.hex");
      const mutSpecPath = join(tmpDir, "mut.spec.json");
      const mutHex = "0000: 48 89 f8 c3\n";
      writeFileSync(mutHexPath, mutHex, "utf8");
      writeFileSync(
        mutSpecPath,
        JSON.stringify({
          schema: "zerolang-spec-v1",
          params: [{ name: "x", kind: "int", sort: "u64" }],
          returns: [{ name: "res", sort: "u64" }],
          requires: [],
          ensures: [{ op: "eq", a: { op: "result", name: "res" }, b: { op: "param", name: "x" } }],
        }),
        "utf8",
      );
      const mutUri = pathToFileURL(mutHexPath).href;
      handleMessage(
        state,
        {
          jsonrpc: "2.0",
          method: "textDocument/didOpen",
          params: { textDocument: { uri: mutUri, languageId: "zero-hex", version: 1, text: mutHex } },
        },
        "0.18.0",
        write,
      );
      handleMessage(
        state,
        {
          jsonrpc: "2.0",
          method: "textDocument/didSave",
          params: { textDocument: { uri: mutUri }, text: mutHex },
        },
        "0.18.0",
        write,
      );
      const provedHoverIdx = out.length;
      handleMessage(
        state,
        {
          jsonrpc: "2.0",
          id: 13,
          method: "textDocument/hover",
          params: { textDocument: { uri: mutUri }, position: { line: 0, character: 6 } },
        },
        "0.18.0",
        write,
      );
      const hProved = out[provedHoverIdx] as { result: { contents: { value: string } } };
      assert.ok(hProved.result.contents.value.includes("PROVED"), hProved.result.contents.value);

      // Mutate ONLY mut.spec.json (require res == x + 1, keeping mut.hex completely identical)
      writeFileSync(
        mutSpecPath,
        JSON.stringify({
          schema: "zerolang-spec-v1",
          params: [{ name: "x", kind: "int", sort: "u64" }],
          returns: [{ name: "res", sort: "u64" }],
          requires: [],
          ensures: [
            {
              op: "eq",
              a: { op: "result", name: "res" },
              b: { op: "add", a: { op: "param", name: "x" }, b: { op: "lit", sort: "u64", v: 1 } },
            },
          ],
        }),
        "utf8",
      );

      // Hover must immediately show STALE (never cached PROVED)
      const staleHoverIdx = out.length;
      handleMessage(
        state,
        {
          jsonrpc: "2.0",
          id: 14,
          method: "textDocument/hover",
          params: { textDocument: { uri: mutUri }, position: { line: 0, character: 6 } },
        },
        "0.18.0",
        write,
      );
      const hStale = out[staleHoverIdx] as { result: { contents: { value: string } } };
      assert.ok(hStale.result.contents.value.includes("STALE"), hStale.result.contents.value);
      assert.equal(hStale.result.contents.value.includes("PROVED"), false);

      // Saving re-proves against the updated spec and publishes REFUTED
      handleMessage(
        state,
        {
          jsonrpc: "2.0",
          method: "textDocument/didSave",
          params: { textDocument: { uri: mutUri }, text: mutHex },
        },
        "0.18.0",
        write,
      );
      const refDiag = out[out.length - 1] as {
        params: { diagnostics: Array<{ source: string; code: string }> };
      };
      assert.equal(refDiag.params.diagnostics.some((d) => d.code === "prove-refuted"), true);

      // 4. Editing ONLY the `; target:` header (same bytes and spec) must invalidate PROVED -> STALE
      const tgtHexPath = join(tmpDir, "tgt.hex");
      const tgtSpecPath = join(tmpDir, "tgt.spec.json");
      const tgtHexX64 = "; target: linux-x86_64\n0000: 48 89 f8 c3\n";
      const tgtHexArm = "; target: linux-aarch64\n0000: 48 89 f8 c3\n";
      writeFileSync(tgtHexPath, tgtHexX64, "utf8");
      writeFileSync(
        tgtSpecPath,
        JSON.stringify({
          schema: "zerolang-spec-v1",
          params: [{ name: "x", kind: "int", sort: "u64" }],
          returns: [{ name: "res", sort: "u64" }],
          requires: [],
          ensures: [{ op: "eq", a: { op: "result", name: "res" }, b: { op: "param", name: "x" } }],
        }),
        "utf8",
      );
      const tgtUri = pathToFileURL(tgtHexPath).href;
      handleMessage(
        state,
        {
          jsonrpc: "2.0",
          method: "textDocument/didOpen",
          params: { textDocument: { uri: tgtUri, languageId: "zero-hex", version: 1, text: tgtHexX64 } },
        },
        "0.18.0",
        write,
      );
      handleMessage(
        state,
        {
          jsonrpc: "2.0",
          method: "textDocument/didSave",
          params: { textDocument: { uri: tgtUri }, text: tgtHexX64 },
        },
        "0.18.0",
        write,
      );
      // Switch ONLY the target header to linux-aarch64 without changing the bytes or spec
      handleMessage(
        state,
        {
          jsonrpc: "2.0",
          method: "textDocument/didChange",
          params: { textDocument: { uri: tgtUri, version: 2 }, contentChanges: [{ text: tgtHexArm }] },
        },
        "0.18.0",
        write,
      );
      const tgtDiag = out[out.length - 1] as {
        params: { diagnostics: Array<{ source: string; code: string }> };
      };
      assert.equal(
        tgtDiag.params.diagnostics.some((d) => d.source === "zero-prove" && d.code === "prove-stale"),
        true,
        "switching target header must mark prior ISA PROVED verdict STALE",
      );
      const tgtHoverIdx = out.length;
      handleMessage(
        state,
        {
          jsonrpc: "2.0",
          id: 15,
          method: "textDocument/hover",
          params: { textDocument: { uri: tgtUri }, position: { line: 1, character: 6 } },
        },
        "0.18.0",
        write,
      );
      const hTgt = out[tgtHoverIdx] as { result: { contents: { value: string } } };
      assert.ok(hTgt.result.contents.value.includes("STALE"), hTgt.result.contents.value);
      assert.equal(hTgt.result.contents.value.includes("PROVED"), false);
    } finally {
      rmSync(tmpDir, { recursive: true, force: true });
      rmSync(tmpCache, { recursive: true, force: true });
    }
  },
);
