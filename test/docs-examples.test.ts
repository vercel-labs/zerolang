import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, relative } from "node:path";

import { resolveSolver } from "../src/experimental/prove/index.ts";
import { verifyLeaf } from "../src/verify/index.ts";
import { ROOT, BIN, runCli } from "./harness.ts";

/**
 * Every hex program in the README and the docs must be one the verifier accepts.
 * A reader who copies an example and runs it gets a verified leaf, not a rejection.
 *
 * Two things are collected: instruction-framed blocks (lines like `0000: 31 c0 ; note`)
 * and the `expected_hex` and `new_hex` fields of edit requests. A value that is cut
 * short with an ellipsis is an illustration, not a program, and is skipped.
 */

type Example = { file: string; line: number; bytes: number[] };

const FRAMED_LINE = /^([0-9a-f]{4}):\s+((?:[0-9a-f]{2}\s*)+?)\s*(?:;.*)?$/;
const EDIT_FIELD = /"(?:expected_hex|new_hex)"\s*:\s*"([^"]*)"/;
const FENCE_OPEN = /^```(.*)$/;
const NON_LEAF_FENCE = /\b(?:non-leaf|elf)\b/;

function markdownFiles(): string[] {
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
      if (entry.endsWith(".md") || entry.endsWith(".mdx")) {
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
for (const file of markdownFiles()) {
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
 * edited line are read from the page, so an example that stops matching what `zero` prints fails
 * here. The proof needs `z3` or `bitwuzla` on `PATH`.
 */

const WASM_PAGE = join(ROOT, "docs/content/docs/wasm/index.mdx");
const FENCE_TITLE = /^```[^\n]*\btitle="([^"]+)"/;

/** Lines of the fenced block on the WebAssembly page whose opening fence names `title`. */
function fencedBlock(title: string): string[] | null {
  const lines = readFileSync(WASM_PAGE, "utf8").split("\n");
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

test(
  "the documented proof example proves add and refutes the i32.or edit",
  { skip: resolveSolver("z3").ok ? false : "z3 is not on PATH" },
  () => {
    const addLines = fencedBlock("add.hex");
    const specLines = fencedBlock("add.spec.json");
    const orLines = fencedBlock("or.hex, last line");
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
      const addHexPath = join(dir, "add.hex");
      const orHexPath = join(dir, "or.hex");
      const specPath = join(dir, "add.spec.json");
      writeFileSync(addHexPath, (addLines as string[]).join("\n") + "\n", "utf8");
      const orSource = (addLines as string[]).slice(0, -1).concat((orLines as string[]).map((line) => line));
      writeFileSync(orHexPath, orSource.join("\n") + "\n", "utf8");
      writeFileSync(specPath, (specLines as string[]).join("\n") + "\n", "utf8");

      const addWasm = join(dir, "add.wasm");
      const orWasm = join(dir, "or.wasm");
      for (const pair of [
        { hex: addHexPath, wasm: addWasm },
        { hex: orHexPath, wasm: orWasm },
      ]) {
        const packed = runCli(["pack", "--file", pair.hex, "--out", pair.wasm]);
        assert.equal(packed.status, 0, "pack failed: " + packed.stdout + packed.stderr);
        const parsed = JSON.parse(packed.stdout) as { ok: boolean; bytes: number };
        assert.equal(parsed.ok, true);
        assert.equal(parsed.bytes, 47);
      }

      const validated = runCli(["validate-wasm", "--wasm", orWasm, "--target", "wasm32-core"]);
      assert.equal(validated.status, 0, "the edited module does not validate: " + validated.stdout);
      const verified = runCli(["verify-wasm-leaf", "--wasm", orWasm, "--target", "wasm32-core"]);
      assert.equal(verified.status, 0, "the edited module does not verify: " + verified.stdout);

      for (const expected of [
        { args: ["i32:2", "i32:40"], dec: "42" },
        { args: ["i32:1", "i32:1"], dec: "1" },
      ]) {
        const traced = runCli([
          "trace", "--wasm", orWasm, "--invoke", "add", "--arg", expected.args[0] as string,
          "--arg", expected.args[1] as string,
        ]);
        assert.equal(traced.status, 0, "trace failed: " + traced.stdout + traced.stderr);
        const trace = JSON.parse(traced.stdout) as { values: { dec: string }[] };
        assert.equal((trace.values[0] as { dec: string }).dec, expected.dec);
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
