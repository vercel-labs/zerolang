/**
 * Runs every leaf in the tree through the third-decoder cross-check.
 *
 * Leaves are collected from three places:
 *   - the instruction-framed blocks and the `expected_hex` and `new_hex` fields in
 *     README.md and docs/**, the same rules the docs example test uses;
 *   - hex byte strings in test/**, written either as spaced bytes ("31 c0 c3") or
 *     compact ("31c0c3");
 *   - catalog/<area>/<name>@<version>/x86_64/code.bin, for every bundle in the catalog.
 *
 * Our decoder accepts a byte string when it can read every instruction in it. The leaf
 * profile is a separate decision: the decoder reads `syscall`, the one-operand multiply
 * and divide forms, `xchg`, `cdq` and every `push` and `pop`, and the frozen
 * `zerolang-leaf-v1` profile refuses them. A byte string the decoder refuses is not
 * compared. One it reads is compared, whether or not the profile would accept it.
 *
 *   node scripts/third-decoder/corpus.ts [--verbose]
 *
 * Exit status: 0 when every accepted leaf agreed, 1 on a disagreement, 2 when the
 * harness could not run.
 */
import { existsSync, readFileSync, readdirSync, statSync } from "node:fs";
import { join, relative, sep } from "node:path";

import { decodeLeaf } from "../../src/verify/decode-x64.ts";
import { verifyLeaf } from "../../src/verify/index.ts";
import { parseHexInput } from "../../src/verify/parse-hex.ts";
import { ROOT, oracleBinary } from "./oracle.ts";
import { checkCases } from "./check.ts";
import type { Disagreement } from "./compare.ts";

export type Leaf = { source: string; line: number; hex: string; bytes: number[] };

const FRAMED_LINE = /^([0-9a-f]{4}):\s+((?:[0-9a-f]{2}\s*)+?)\s*(?:;.*)?$/;
const EDIT_FIELD = /"(?:expected_hex|new_hex)"\s*:\s*"([^"]*)"/;
const QUOTED_HEX = /"([0-9a-f]{2}(?:\s*[0-9a-f]{2})*)"/g;

/** Parses hex bytes: two digits at a time, with or without spaces between them. */
function parseHex(text: string): number[] | null {
  const compact = text.replace(/\s+/g, "");
  if (compact.length === 0 || compact.length % 2 !== 0) {
    return null;
  }
  const bytes: number[] = [];
  for (let index = 0; index < compact.length; index += 2) {
    const piece = compact.slice(index, index + 2);
    if (/^[0-9a-f]{2}$/.test(piece) === false) {
      return null;
    }
    bytes.push(Number.parseInt(piece, 16));
  }
  return bytes.length > 0 ? bytes : null;
}

function walk(dir: string, onFile: (path: string) => void): void {
  if (existsSync(dir) === false) {
    return;
  }
  for (const entry of readdirSync(dir)) {
    if (entry === "node_modules" || entry === ".next" || entry === "dist") {
      continue;
    }
    const path = join(dir, entry);
    if (statSync(path).isDirectory()) {
      walk(path, onFile);
      continue;
    }
    onFile(path);
  }
}

/** Instruction-framed blocks and edit request fields, as the docs example test reads them. */
function markdownLeaves(path: string): Leaf[] {
  const text = readFileSync(path, "utf8");
  const lines = text.split("\n");
  const found: Leaf[] = [];
  let index = 0;
  while (index < lines.length) {
    const match = FRAMED_LINE.exec(lines[index] as string);
    if (match === null) {
      index += 1;
      continue;
    }
    const startLine = index + 1;
    const pieces: string[] = [];
    while (index < lines.length) {
      const lineMatch = FRAMED_LINE.exec(lines[index] as string);
      if (lineMatch === null) {
        break;
      }
      pieces.push(lineMatch[2] as string);
      index += 1;
    }
    const bytes = parseHex(pieces.join(" "));
    if (bytes !== null) {
      found.push({ source: path, line: startLine, hex: bytes.map((b) => b.toString(16).padStart(2, "0")).join(" "), bytes });
    }
  }
  for (let i = 0; i < lines.length; i++) {
    const match = EDIT_FIELD.exec(lines[i] as string);
    if (match === null) {
      continue;
    }
    const value = match[1] as string;
    if (value.indexOf("...") >= 0 || value.length === 0) {
      continue;
    }
    const bytes = parseHex(value);
    if (bytes !== null) {
      found.push({ source: path, line: i + 1, hex: bytes.map((b) => b.toString(16).padStart(2, "0")).join(" "), bytes });
    }
  }
  return found;
}

/** Quoted hex byte strings: the hand-authored leaves the tests verify. */
export function testLeaves(path: string): Leaf[] {
  return testLeavesIn(readFileSync(path, "utf8"), path);
}

export function testLeavesIn(text: string, source: string): Leaf[] {
  const found: Leaf[] = [];
  const lines = text.split("\n");
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i] as string;
    QUOTED_HEX.lastIndex = 0;
    let match = QUOTED_HEX.exec(line);
    while (match !== null) {
      const bytes = parseHex(match[1] as string);
      if (bytes !== null) {
        found.push({ source, line: i + 1, hex: bytes.map((b) => b.toString(16).padStart(2, "0")).join(" "), bytes });
      }
      match = QUOTED_HEX.exec(line);
    }
  }
  return found;
}

function catalogLeaves(): Leaf[] {
  const found: Leaf[] = [];
  const dir = join(ROOT, "catalog");
  if (existsSync(dir) === false) {
    return found;
  }
  // Bundles are grouped by area: catalog/<area>/<name>@<version>/x86_64/code.hex.
  walk(dir, (path) => {
    if (path.replace(/\\/g, "/").endsWith("/x86_64/code.hex") === false) {
      return;
    }
    const parsed = parseHexInput(readFileSync(path, "utf8"));
    if (parsed.ok === false) return;
    const bytes = parsed.bytes;
    found.push({ source: path, line: 1, hex: bytes.map((b) => b.toString(16).padStart(2, "0")).join(" "), bytes });
  });
  return found.sort((left, right) => (left.source < right.source ? -1 : left.source > right.source ? 1 : 0));
}

export function collectLeaves(): Leaf[] {
  const leaves: Leaf[] = [];
  leaves.push(...markdownLeaves(join(ROOT, "README.md")));
  walk(join(ROOT, "docs"), (path) => {
    if (path.endsWith(".md") || path.endsWith(".mdx") ||
        (path.startsWith(join(ROOT, "docs", "fixtures", "x86_64") + sep) && path.endsWith(".hex"))) {
      leaves.push(...markdownLeaves(path));
    }
  });
  walk(join(ROOT, "test"), (path) => {
    if (path.endsWith(".ts")) {
      leaves.push(...testLeaves(path));
    }
  });
  leaves.push(...catalogLeaves());

  const seen = new Set<string>();
  const unique: Leaf[] = [];
  for (const leaf of leaves) {
    const key = leaf.hex;
    if (seen.has(key)) {
      continue;
    }
    seen.add(key);
    unique.push(leaf);
  }
  return unique;
}

export function main(): void {
  const verbose = process.argv.indexOf("--verbose") >= 0;
  const binary = oracleBinary();
  if (binary.ok === false) {
    process.stderr.write(`third-decoder corpus: ${binary.message}\n`);
    process.exit(2);
  }

  const leaves = collectLeaves();
  const accepted = leaves.filter((leaf) => decodeLeaf(leaf.bytes).ok);
  const result = checkCases(accepted.map((leaf) => leaf.bytes));
  if (result.ok === false) {
    process.stderr.write(`third-decoder corpus: ${result.message}\n`);
    process.exit(2);
  }

  const byHex: Map<string, Disagreement[]> = new Map();
  for (const disagreement of result.batch.disagreements) {
    const list = byHex.get(disagreement.hex) ?? [];
    list.push(disagreement);
    byHex.set(disagreement.hex, list);
  }

  let verified = 0;
  let refusedByVerifier = 0;
  let unverifiable = 0;
  for (const leaf of accepted) {
    const verdict = verifyLeaf(leaf.bytes);
    if (verdict.ok) {
      verified += 1;
    } else if (verdict.code === "oracle-missing" || verdict.code === "oracle-failed") {
      // The verifier's own cross-check needs a working objdump; that is not this
      // check's business, so the leaf is counted apart instead of as a refusal.
      unverifiable += 1;
    } else {
      refusedByVerifier += 1;
    }
    const problems = byHex.get(leaf.hex) ?? [];
    if (problems.length > 0) {
      process.stdout.write(`DISAGREEMENT ${relative(ROOT, leaf.source)}:${leaf.line} ${leaf.hex}\n`);
      for (const problem of problems) {
        process.stdout.write(`  ${problem.message}\n`);
      }
    } else if (verbose) {
      process.stdout.write(`ok ${relative(ROOT, leaf.source)}:${leaf.line} ${leaf.hex}\n`);
    }
  }

  const catalogCount = catalogLeaves().length;
  process.stdout.write(
    `third-decoder corpus: ${leaves.length} leaves (${catalogCount} from the catalog), ` +
      `${accepted.length} decodable by us, ${verified} verified as leaves, ` +
      `${refusedByVerifier} refused by the verifier, ${unverifiable} not checked by the verifier, ` +
      `${result.batch.disagreements.length} disagreements, Zydis ${binary.version}\n`,
  );
  process.exit(result.batch.disagreements.length === 0 ? 0 : 1);
}

if (import.meta.main) {
  main();
}
