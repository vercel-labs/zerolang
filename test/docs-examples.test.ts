import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync, readdirSync, statSync } from "node:fs";
import { join, relative } from "node:path";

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
