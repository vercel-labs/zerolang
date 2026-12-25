import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdtempSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, relative } from "node:path";

import { resolveSolver } from "../src/experimental/prove/index.ts";
import { i32Val, i64Val } from "../src/wasm/interp/types.ts";
import {
  WASM32_LEAF_PROFILE,
  WASM32_THREADS_PROFILE,
  WASM64_LEAF_PROFILE,
  traceWasmModule,
  validateWasmModuleBytes,
  verifyWasmModuleLeaf,
} from "../src/wasm/index.ts";
import { verifyLeaf } from "../src/verify/index.ts";
import { ROOT, BIN, runCli } from "./harness.ts";

/**
 * Every hex program in the README and the docs must be one the verifier accepts.
 * A reader who copies an example and runs it gets a verified leaf, not a rejection.
 *
 * We collect framed x86-64 fixtures, inline blocks (lines like `0000: 31 c0 ; note`),
 * and the `expected_hex` and `new_hex` fields of edit requests. A value that is cut
 * short with an ellipsis is an illustration, not a program, and is skipped.
 */

type Example = { file: string; line: number; bytes: number[] };

const FRAMED_LINE = /^([0-9a-f]{4}):\s+((?:[0-9a-f]{2}\s*)+?)\s*(?:;.*)?$/;
const EDIT_FIELD = /"(?:expected_hex|new_hex)"\s*:\s*"([^"]*)"/;
const FENCE_OPEN = /^```(.*)$/;
const NON_LEAF_FENCE = /\b(?:non-leaf|elf)\b/;

function exampleFiles(): string[] {
  const files: string[] = [join(ROOT, "README.md")];
  const walk = (dir: string): void => {
    for (const entry of readdirSync(dir)) {
      if (entry === "node_modules" || entry === ".next") {
        continue;
      }
      const path = join(dir, entry);
      const stat = statSync(path);
      if (stat.isDirectory()) {
        walk(path);
        continue;
      }
      if (entry.endsWith(".md") || entry.endsWith(".mdx") ||
          (dir === join(ROOT, "docs", "fixtures", "x86_64") && entry.endsWith(".hex"))) {
        files.push(path);
      }
    }
  };
  walk(join(ROOT, "docs"));
  return files;
}

function hexList(text: string): number[] | null {
  const out: number[] = [];
  for (const piece of text.trim().split(/\s+/)) {
    if (piece.length === 0) {
      continue;
    }
    if (/^[0-9a-f]{2}$/.test(piece) === false) {
      return null;
    }
    out.push(Number.parseInt(piece, 16));
  }
  return out.length > 0 ? out : null;
}

function examplesIn(path: string): Example[] {
  const text = readFileSync(path, "utf8");
  const lines = text.split("\n");
  const found: Example[] = [];

  // Instruction-framed blocks: a run of lines that each start with a byte offset.
  // Code fences tagged `non-leaf` or `elf` illustrate whole-program or syscall bytes
  // outside the v1 leaf profile and are skipped; every other framed block must verify.
  let index = 0;
  let inFence = false;
  let skipFence = false;
  while (index < lines.length) {
    const raw = lines[index] as string;
    const fence = FENCE_OPEN.exec(raw.trim());
    if (fence !== null) {
      if (inFence) {
        inFence = false;
        skipFence = false;
      } else {
        inFence = true;
        skipFence = NON_LEAF_FENCE.test(fence[1] as string);
      }
      index += 1;
      continue;
    }
    if (skipFence) {
      index += 1;
      continue;
    }
    const match = FRAMED_LINE.exec(raw);
    if (match === null) {
      index += 1;
      continue;
    }
    const startLine = index + 1;
    const bytes: number[] = [];
    while (index < lines.length) {
      const lineMatch = FRAMED_LINE.exec(lines[index] as string);
      if (lineMatch === null) {
        break;
      }
      const parsed = hexList(lineMatch[2] as string);
      if (parsed !== null) {
        for (const byte of parsed) {
          bytes.push(byte);
        }
      }
      index += 1;
    }
    if (bytes.length > 0) {
      found.push({ file: relative(ROOT, path), line: startLine, bytes });
    }
  }

  // Edit requests carry a full leaf on both sides.
  for (let number = 0; number < lines.length; number++) {
    const line = lines[number] as string;
    if (line.indexOf("…") >= 0) {
      continue;
    }
    const match = EDIT_FIELD.exec(line);
    if (match === null) {
      continue;
    }
    const parsed = hexList(match[1] as string);
    if (parsed !== null) {
      found.push({ file: relative(ROOT, path), line: number + 1, bytes: parsed });
    }
  }

  return found;
}

const examples: Example[] = [];
for (const file of exampleFiles()) {
  for (const example of examplesIn(file)) {
    examples.push(example);
  }
}

test("the README and the docs contain hex examples to check", () => {
  assert.ok(examples.length >= 6, "found " + String(examples.length) + " hex examples");
});

for (const example of examples) {
  const label = example.file + ":" + String(example.line) + " (" + String(example.bytes.length) + " bytes)";
  test("every documented hex example verifies: " + label, () => {
    const result = verifyLeaf(example.bytes);
    assert.equal(result.ok, true, label + " is refused: " + result.code + " " + result.message);

    if (BIN !== "") {
      const hex = example.bytes.map((byte) => byte.toString(16).padStart(2, "0")).join(" ");
      const shipped = runCli(["verify-leaf", "--hex", hex]);
      const parsed = JSON.parse(shipped.stdout) as { ok: boolean; code: string };
      assert.equal(parsed.ok, true, label + " is refused by the shipped binary: " + parsed.code);
      assert.equal(shipped.status, 0, label + " exited " + String(shipped.status) + " in the shipped binary");
    }
  });
}

/**
 * The quick-start proof example on the WebAssembly page: `add.spec.json` proves `add.wasm`, and
 * the documented `i32.or` edit to the same module refutes that spec. The module, the spec, and the
 * edited line are read from the page and its linked fixtures, so an example that stops matching what `zero` prints fails
 * here. The proof needs `z3` or `bitwuzla` on `PATH`.
 */

const WASM_PAGE = join(ROOT, "docs/content/docs/wasm/index.mdx");
const FENCE_TITLE = /^```[^\n]*\btitle="([^"]+)"/;

/** Read the linked WebAssembly module or a named inline block. */
function wasmExample(title: string): string[] | null {
  const page = readFileSync(WASM_PAGE, "utf8");
  if (title.endsWith(".hex")) {
    const path = "docs/fixtures/wasm/" + title;
    assert.ok(page.includes("/blob/main/" + path + ")"), "missing fixture link: " + path);
    return readFileSync(join(ROOT, path), "utf8").trimEnd().split("\n");
  }
  const lines = page.split("\n");
  const collected: string[] = [];
  let collecting = false;
  for (const raw of lines) {
    const trimmed = raw.trim();
    if (collecting) {
      if (trimmed === "```") {
        return collected;
      }
      collected.push(raw);
      continue;
    }
    const match = FENCE_TITLE.exec(trimmed);
    if (match !== null && match[1] === title) {
      collecting = true;
    }
  }
  return null;
}

/** Instruction-framed lines of a block, as the offset each line declares and the bytes it holds. */
function framedLines(lines: readonly string[]): { offset: number; bytes: number[] }[] {
  const frames: { offset: number; bytes: number[] }[] = [];
  for (const raw of lines) {
    const match = FRAMED_LINE.exec(raw);
    if (match === null) {
      continue;
    }
    const parsed = hexList(match[2] as string);
    if (parsed === null) {
      continue;
    }
    frames.push({ offset: Number.parseInt(match[1] as string, 16), bytes: parsed });
  }
  return frames;
}

const REQUIRE_Z3 = process.env.ZERO_REQUIRE_Z3 === "1";
const Z3_SOLVER = resolveSolver("z3");

test(
  "the documented proof example proves add and refutes the i32.or edit",
  { skip: !REQUIRE_Z3 && !Z3_SOLVER.ok ? "z3 is not on PATH" : false },
  () => {
    assert.equal(Z3_SOLVER.ok, true, "ZERO_REQUIRE_Z3=1 is set but z3 is not on PATH");
    const addLines = wasmExample("add.hex");
    const specLines = wasmExample("add.spec.json");
    const orLines = wasmExample("or.hex, last line");
    assert.notEqual(addLines, null, "the page has no add.hex block");
    assert.notEqual(specLines, null, "the page has no add.spec.json block");
    assert.notEqual(orLines, null, "the page has no or.hex last-line block");

    const addFrames = framedLines(addLines as string[]);
    const addBytes = addFrames.flatMap((frame) => frame.bytes);
    assert.equal(addBytes.length, 47, "the documented add.hex is not 47 bytes");
    const lastFrame = addFrames[addFrames.length - 1] as { offset: number; bytes: number[] };
    assert.equal(lastFrame.offset, 0x28, "the documented add.hex does not end at offset 0028");

    const orFrames = framedLines(orLines as string[]);
    assert.equal(orFrames.length, 1, "the documented or.hex block is not one line");
    const orFrame = orFrames[0] as { offset: number; bytes: number[] };
    assert.equal(orFrame.offset, lastFrame.offset, "the documented or.hex line is at another offset");
    const orBytes = addBytes.slice();
    orBytes.splice(orFrame.offset, orFrame.bytes.length, ...orFrame.bytes);
    const changed: number[] = [];
    for (let index = 0; index < addBytes.length; index++) {
      if (addBytes[index] !== orBytes[index]) {
        changed.push(index);
      }
    }
    assert.deepEqual(changed.length, 1, "the i32.or edit does not change exactly one byte");
    assert.equal(addBytes[changed[0] as number], 0x6a, "the documented last line is not i32.add");
    assert.equal(orBytes[changed[0] as number], 0x72, "the documented edit is not i32.or");

    const dir = mkdtempSync(join(tmpdir(), "zerolang-docs-prove-"));
    try {
      const specPath = join(dir, "add.spec.json");
      const addWasm = join(dir, "add.wasm");
      const orWasm = join(dir, "or.wasm");
      writeFileSync(specPath, (specLines as string[]).join("\n") + "\n", "utf8");
      writeFileSync(addWasm, Buffer.from(addBytes));
      writeFileSync(orWasm, Buffer.from(orBytes));

      // `zero pack` writes the framed bytes unchanged, so the page's own pack output pins them.
      const pageText = readFileSync(WASM_PAGE, "utf8");
      const documentedHash = /"out": "add\.wasm",\s*"bytes": 47,\s*"gaps": 0,\s*"sha256": "(sha256:[0-9a-f]{64})"/.exec(pageText);
      assert.notEqual(documentedHash, null, "the page prints no sha256 for the packed add.wasm");
      const addHash = "sha256:" + createHash("sha256").update(Buffer.from(addBytes)).digest("hex");
      assert.equal(addHash, documentedHash?.[1], "the documented add.hex does not hash to the printed sha256");

      const validated = validateWasmModuleBytes(orBytes, { profile: WASM32_LEAF_PROFILE });
      assert.equal(validated.ok, true, "the edited module does not validate: " + validated.code);
      const verified = verifyWasmModuleLeaf(orBytes, { profile: WASM32_LEAF_PROFILE });
      assert.equal(verified.ok, true, "the edited module does not verify: " + verified.code);

      for (const expected of [
        { args: [2, 40], dec: "42" },
        { args: [1, 1], dec: "1" },
      ]) {
        const trace = traceWasmModule(new Uint8Array(orBytes), {
          exportName: "add",
          args: [i32Val(expected.args[0] as number), i32Val(expected.args[1] as number)],
        });
        const value = trace.values[0] as { dec: string };
        assert.equal(value.dec, expected.dec);
      }

      const proved = runCli([
        "--experimental=prove", "prove", "--target", "wasm32", "--wasm", addWasm,
        "--func", "add", "--spec", specPath,
      ]);
      assert.equal(proved.status, 0, "add.wasm did not prove: " + proved.stdout + proved.stderr);
      const provedReceipt = JSON.parse(proved.stdout) as { ok: boolean; verdict: string; code: string };
      assert.equal(provedReceipt.ok, true);
      assert.equal(provedReceipt.verdict, "PROVED");
      assert.equal(provedReceipt.code, "ok");

      const refuted = runCli([
        "--experimental=prove", "prove", "--target", "wasm32", "--wasm", orWasm,
        "--func", "add", "--spec", specPath,
      ]);
      assert.equal(refuted.status, 1, "or.wasm did not exit 1: " + refuted.stdout + refuted.stderr);
      const refutedReceipt = JSON.parse(refuted.stdout) as { ok: boolean; verdict: string; code: string };
      assert.equal(refutedReceipt.ok, false);
      assert.equal(refutedReceipt.verdict, "REFUTED");
      assert.equal(refutedReceipt.code, "prove-refuted");
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  },
);

test(
  "the documented Memory64 example validates, verifies, traces, proves under wasm64, and fails closed unprofiled",
  { skip: !REQUIRE_Z3 && !Z3_SOLVER.ok ? "z3 is not on PATH" : false },
  () => {
    assert.equal(Z3_SOLVER.ok, true, "ZERO_REQUIRE_Z3=1 is set but z3 is not on PATH");
    const add64Lines = wasmExample("add64.hex");
    const spec64Lines = wasmExample("add64.spec.json");
    assert.notEqual(add64Lines, null, "the page has no add64.hex block");
    assert.notEqual(spec64Lines, null, "the page has no add64.spec.json block");

    const add64Frames = framedLines(add64Lines as string[]);
    const add64Bytes = add64Frames.flatMap((frame) => frame.bytes);
    assert.equal(add64Bytes.length, 47, "the documented add64.hex is not 47 bytes");

    const pageText = readFileSync(WASM_PAGE, "utf8");
    const add64Hash = "sha256:" + createHash("sha256").update(Buffer.from(add64Bytes)).digest("hex");
    assert.ok(pageText.includes(add64Hash), "the page does not print the exact sha256 of add64.wasm: " + add64Hash);

    // Unprofiled validate-wasm refuses Memory64 fail-closed.
    const unprofiled = validateWasmModuleBytes(add64Bytes);
    assert.equal(unprofiled.ok, false);
    assert.equal(unprofiled.code, "wasm-invalid-limits");

    const validated = validateWasmModuleBytes(add64Bytes, { profile: WASM64_LEAF_PROFILE });
    assert.equal(validated.ok, true, "add64.wasm did not validate: " + validated.code);
    const verified = verifyWasmModuleLeaf(add64Bytes, { profile: WASM64_LEAF_PROFILE });
    assert.equal(verified.ok, true, "add64.wasm did not verify: " + verified.code);

    const traced = traceWasmModule(new Uint8Array(add64Bytes), {
      exportName: "add",
      args: [i64Val(2, 0), i64Val(40, 0)],
    });
    assert.equal(traced.ok, true);
    assert.equal((traced.values[0] as { dec: string }).dec, "42");

    const dir = mkdtempSync(join(tmpdir(), "zerolang-docs-wasm64-"));
    try {
      const hexPath = join(dir, "add64.hex");
      const wasmPath = join(dir, "add64.wasm");
      const specPath = join(dir, "add64.spec.json");
      writeFileSync(hexPath, (add64Lines as string[]).join("\n") + "\n", "utf8");
      writeFileSync(wasmPath, Buffer.from(add64Bytes));
      writeFileSync(specPath, (spec64Lines as string[]).join("\n") + "\n", "utf8");

      assert.equal(runCli(["fmt", "--target", "wasm64-core", "--file", hexPath, "--check"]).status, 0);
      assert.equal(runCli(["lint", "--target", "wasm64-core", "--file", hexPath]).status, 0);

      const proved = runCli([
        "--experimental=prove", "prove", "--target", "wasm64", "--wasm", wasmPath,
        "--func", "add", "--spec", specPath,
      ]);
      assert.equal(proved.status, 0, "add64.wasm did not prove: " + proved.stdout + proved.stderr);
      const receipt = JSON.parse(proved.stdout) as { ok: boolean; verdict: string; lowering: string };
      assert.equal(receipt.ok, true);
      assert.equal(receipt.verdict, "PROVED");
      assert.equal(receipt.lowering, "wasm64-v1");
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  },
);

test("the documented WebAssembly Threads example validates, verifies, traces, formats, lints, and fails closed unprofiled", () => {
  const thrLines = wasmExample("atomic_inc.hex");
  assert.notEqual(thrLines, null, "the page has no atomic_inc.hex block");

  const thrFrames = framedLines(thrLines as string[]);
  const thrBytes = thrFrames.flatMap((frame) => frame.bytes);
  assert.equal(thrBytes.length, 51, "the documented atomic_inc.hex is not 51 bytes");

  const pageText = readFileSync(WASM_PAGE, "utf8");
  const thrHash = "sha256:" + createHash("sha256").update(Buffer.from(thrBytes)).digest("hex");
  assert.ok(pageText.includes(thrHash), "the page does not print the exact sha256 of atomic_inc.wasm: " + thrHash);

  // Unprofiled validate-wasm refuses shared memory (0x03) fail-closed.
  const unprofiled = validateWasmModuleBytes(thrBytes);
  assert.equal(unprofiled.ok, false);
  assert.equal(unprofiled.code, "wasm-invalid-limits");

  const validated = validateWasmModuleBytes(thrBytes, { profile: WASM32_THREADS_PROFILE });
  assert.equal(validated.ok, true, "atomic_inc.wasm did not validate: " + validated.code);
  assert.equal(validated.facts?.usesSharedMemory, true);
  assert.equal(validated.facts?.usesAtomics, true);

  const verified = verifyWasmModuleLeaf(thrBytes, { profile: WASM32_THREADS_PROFILE });
  assert.equal(verified.ok, true, "atomic_inc.wasm did not verify: " + verified.code);
  assert.equal(verified.assumptions?.entryAbiGranted, false);
  assert.equal(verified.race_freedom, "not-checked");

  const traced = traceWasmModule(new Uint8Array(thrBytes), { exportName: "inc", args: [] });
  assert.equal(traced.ok, true);
  assert.equal((traced.values[0] as { dec: string }).dec, "0");

  const dir = mkdtempSync(join(tmpdir(), "zerolang-docs-wasm-threads-"));
  try {
    const hexPath = join(dir, "atomic_inc.hex");
    const wasmPath = join(dir, "atomic_inc.wasm");
    const specPath = join(dir, "inc.spec.json");
    writeFileSync(hexPath, (thrLines as string[]).join("\n") + "\n", "utf8");
    writeFileSync(wasmPath, Buffer.from(thrBytes));
    writeFileSync(
      specPath,
      JSON.stringify({
        schema: "zerolang-spec-v1",
        params: [],
        returns: [{ name: "r", sort: "u32" }],
        requires: [],
        ensures: [{ op: "eq", a: { op: "result", name: "r" }, b: { op: "lit", sort: "u32", v: "0" } }],
      }),
      "utf8",
    );

    assert.equal(runCli(["fmt", "--target", "wasm32-core-threads", "--file", hexPath, "--check"]).status, 0);
    assert.equal(runCli(["lint", "--target", "wasm32-core-threads", "--file", hexPath]).status, 0);

    // Phase 1 prove refuses shared-memory modules fail-closed (`prove-shared-memory-unsupported`).
    const sharedProve = runCli([
      "--experimental=prove", "prove", "--target", "wasm32-threads",
      "--wasm", wasmPath, "--func", "inc", "--spec", specPath, "--solver", "none",
    ]);
    assert.equal(sharedProve.status, 1);
    assert.equal((JSON.parse(sharedProve.stdout) as { code: string }).code, "prove-shared-memory-unsupported");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
