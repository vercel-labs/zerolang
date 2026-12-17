/**
 * `zero observe` reports the two facts `zero lsp` shows on hover: the decoded instruction
 * boundaries of a range, and the verifier's state before each instruction.
 *
 * The state is solved the way `test` and `edit` verify the range, with the project's
 * profile and the call targets the receipt's placements resolve. A range that holds a
 * catalog placement has no leaf proof of its own, so `observe` claims nothing for it.
 */
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import { runCli as runZero } from "./harness.ts";

/** A leaf the verifier accepts: sum the input bytes in rax. */
const LEAF = "31 c0 48 85 f6 74 11 31 d2 0f b6 0c 17 48 01 c8 48 ff c2 48 39 f2 72 f1 c3";

/** A starter leaf the verifier accepts: clear rax and return. */
const STARTER = "31 c0 c3";

/** A caller that reads one byte of its input through `core/memchr`. */
const CALLER = "ba 0a 00 00 00 e8 76 00 00 00 c3";

const MEMCHR = "catalog/core/memchr@0.0.0";

function fresh(): string {
  return mkdtempSync(join(tmpdir(), "zerolang-observe-"));
}

function json(result: { stdout: string }): Record<string, unknown> {
  return JSON.parse(result.stdout) as Record<string, unknown>;
}

function observe(dir: string, range: string | null, flow = true): Record<string, unknown> {
  const args = ["observe", "--project", dir];
  if (range !== null) {
    args.push("--range", range);
  }
  if (flow) {
    args.push("--flow");
  }
  const result = runZero(args);
  assert.equal(result.status, 0, result.stdout + result.stderr);
  return json(result);
}

type InstructionLine = { offset: number; length: number; bytes_hex: string; op: string; target: number | null };

type FlowLine = {
  ok: boolean;
  code?: string;
  steps?: { offset: number; state: { length: { region: string; lo: number; hi: number } } }[];
};

test("observe reports the decoded instructions, and the state before each one when asked", () => {
  const dir = fresh();
  const created = runZero(["create", dir, "--range", "leaf_sum:4096:64", "--leaf", LEAF]);
  assert.equal(created.status, 0, created.stdout + created.stderr);

  const withoutFlow = observe(dir, "leaf_sum", false);
  assert.equal("flow" in withoutFlow, false, "the state is reported only with --flow");
  assert.equal((withoutFlow.instructions as InstructionLine[]).length, 10);

  const report = observe(dir, "leaf_sum");
  const instructions = report.instructions as InstructionLine[];
  assert.equal(instructions.length, 10);
  assert.deepEqual(instructions[0], { offset: 0, length: 2, bytes_hex: "31 c0", op: "xor", target: null });
  assert.deepEqual(instructions[2], { offset: 5, length: 2, bytes_hex: "74 11", op: "jcc", target: 24 });
  assert.deepEqual(instructions[9], { offset: 24, length: 1, bytes_hex: "c3", op: "ret", target: null });

  const flow = report.flow as FlowLine;
  assert.equal(flow.ok, true);
  const steps = flow.steps ?? [];
  assert.deepEqual(steps.map((step) => step.offset), instructions.map((line) => line.offset));
  assert.deepEqual(steps[0]?.state.length, { region: "buf", lo: 0, hi: 4096 });
  assert.deepEqual(steps[3]?.state.length, { region: "buf", lo: 1, hi: 4096 });
});

test("a range that calls a placement reads the same state the verifier reached", () => {
  const dir = fresh();
  const created = runZero([
    "create", dir, "--range", "call:4096:128", "--range", "memchr:4224:128", "--leaf", STARTER,
  ]);
  assert.equal(created.status, 0, created.stdout + created.stderr);
  const placed = runZero(["catalog", "place", "--project", dir, "--bundle", MEMCHR, "--range", "memchr"]);
  assert.equal(placed.status, 0, placed.stdout + placed.stderr);
  const wrote = runZero(["write", "--project", dir, "--range", "call", "--leaf-hex", CALLER]);
  assert.equal(wrote.status, 0, wrote.stdout + wrote.stderr);

  /* The call resolves only through the receipt's placement, so a state here proves the
   * command passed the same call context `test` verifies with. */
  const report = observe(dir, "call");
  const flow = report.flow as FlowLine;
  assert.equal(flow.ok, true);
  const steps = flow.steps ?? [];
  assert.equal(steps.length, 3);
  assert.equal(steps[0]?.offset, 0);
});

test("a range that holds a catalog placement has no leaf state, and observe says so", () => {
  const dir = fresh();
  const created = runZero([
    "create", dir, "--range", "call:4096:128", "--range", "memchr:4224:128", "--leaf", STARTER,
  ]);
  assert.equal(created.status, 0, created.stdout + created.stderr);
  const placed = runZero(["catalog", "place", "--project", dir, "--bundle", MEMCHR, "--range", "memchr"]);
  assert.equal(placed.status, 0, placed.stdout + placed.stderr);

  const report = observe(dir, "memchr");
  const flow = report.flow as FlowLine;
  assert.equal(flow.ok, false);
  assert.equal(flow.code, "catalog-range");
  /* The boundaries are still decoded bytes and still reported. */
  assert.equal((report.instructions as InstructionLine[]).length > 0, true);
});

test("the flow describes the accepted revision, not unpublished working files", () => {
  const dir = fresh();
  const created = runZero([
    "create", dir, "--range", "call:4096:128", "--range", "memchr:4224:128", "--leaf", STARTER,
  ]);
  assert.equal(created.status, 0, created.stdout + created.stderr);
  const placed = runZero(["catalog", "place", "--project", dir, "--bundle", MEMCHR, "--range", "memchr"]);
  assert.equal(placed.status, 0, placed.stdout + placed.stderr);
  const wrote = runZero(["write", "--project", dir, "--range", "call", "--leaf-hex", CALLER]);
  assert.equal(wrote.status, 0, wrote.stdout + wrote.stderr);

  const accepted = observe(dir, "call");
  assert.equal((accepted.flow as FlowLine).ok, true);
  const acceptedSteps = (accepted.flow as FlowLine).steps ?? [];
  assert.equal(acceptedSteps.length, 3);

  // Unpublished bytes and a moved range in project.json are both changes the report must
  // not see: `observe` names a revision, so call resolution is that revision's.
  const appPath = join(dir, "app");
  const app = readFileSync(appPath);
  app[4224] = 0x90;
  writeFileSync(appPath, app);
  const projectPath = join(dir, "project.json");
  const project = JSON.parse(readFileSync(projectPath, "utf8")) as {
    ranges: { range_id: string; file_offset: number }[];
  };
  for (const range of project.ranges) {
    if (range.range_id === "memchr") {
      range.file_offset = 4288;
    }
  }
  writeFileSync(projectPath, JSON.stringify(project));

  const after = observe(dir, "call");
  assert.deepEqual(after.flow, accepted.flow);
  assert.deepEqual(after.instructions, accepted.instructions);
});
