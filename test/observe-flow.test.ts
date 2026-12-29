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

import { AARCH64_ARCH } from "../src/arch/descriptor.ts";
import { flowLines, type FlowSummary } from "../src/verify/flow.ts";
import { runCli as runZero } from "./harness.ts";

/** A leaf the verifier accepts: sum the input bytes in rax. */
const LEAF = "31 c0 48 85 f6 74 11 31 d2 0f b6 0c 17 48 01 c8 48 ff c2 48 39 f2 72 f1 c3";

/** AArch64 leaf counting newline bytes in [x0, x0 + x1). */
const ARM64_COUNT_NEWLINES =
  "02 00 80 d2 e1 00 00 b4 03 14 40 38 7f 28 00 71 41 00 00 54 42 04 00 91 21 04 00 f1 61 ff ff 54 e0 03 02 aa c0 03 5f d6";

/** AArch64 NEON strided scan leaf (`zerolang-neon-arm64-v1`). */
const ARM64_NEON_SCAN =
  "22 ec 7c 92 03 00 80 d2 7f 00 02 eb a2 00 00 54 00 68 e3 3c 63 40 00 91 7f 00 02 eb a3 ff ff 54 00 00 80 d2 c0 03 5f d6";

const ARM64_SYS_EXIT = "catalog/sys/exit@0.0.0/arm64";

/** A starter leaf the verifier accepts: clear rax and return. */
const STARTER = "31 c0 c3";

/** A caller that reads one byte of its input through `core/memchr`. */
const CALLER = "ba 0a 00 00 00 e8 76 00 00 00 c3";

const MEMCHR = "catalog/core/memchr@0.0.0/x86_64";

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

test("observe decodes linux-aarch64 instructions, branch targets, and flow state", () => {
  const dir = fresh();
  const created = runZero([
    "create", dir, "--target", "linux-aarch64", "--range", "leaf_main:0:128", "--leaf", ARM64_COUNT_NEWLINES,
  ]);
  assert.equal(created.status, 0, created.stdout + created.stderr);

  const withoutFlow = observe(dir, "leaf_main", false);
  assert.equal("flow" in withoutFlow, false);
  const plainInsns = withoutFlow.instructions as InstructionLine[];
  assert.equal(plainInsns.length, 10);
  assert.deepEqual(plainInsns[0], {
    offset: 0,
    length: 4,
    bytes_hex: "02 00 80 d2",
    op: "movz",
    target: null,
  });
  assert.deepEqual(plainInsns[1], {
    offset: 4,
    length: 4,
    bytes_hex: "e1 00 00 b4",
    op: "cbz",
    target: 32,
  });
  assert.deepEqual(plainInsns[7], {
    offset: 28,
    length: 4,
    bytes_hex: "61 ff ff 54",
    op: "b.ne",
    target: 8,
  });
  assert.deepEqual(plainInsns[9], {
    offset: 36,
    length: 4,
    bytes_hex: "c0 03 5f d6",
    op: "ret",
    target: null,
  });

  const withFlow = observe(dir, "leaf_main", true);
  const flow = withFlow.flow as { ok: boolean; steps: { offset: number; state: FlowSummary }[] };
  assert.equal(flow.ok, true);
  assert.deepEqual(
    flow.steps.map((step) => step.offset),
    plainInsns.map((line) => line.offset),
  );
  const entryState = flow.steps[0]?.state as FlowSummary;
  assert.deepEqual(entryState.length, { region: "buf", lo: 0, hi: 4096 });
  assert.equal(entryState.registers[0]?.name, "x0");
  assert.equal(entryState.registers[1]?.name, "x1");

  const lines = flowLines(entryState, AARCH64_ARCH);
  assert.ok(lines.some((line) => line.startsWith("sp entry-0, frame 0 bytes")), lines.join("\n"));
});

test("observe decodes linux-aarch64 NEON leaves and placed arm64 catalog ranges", () => {
  const neonDir = fresh();
  const createdNeon = runZero([
    "create",
    neonDir,
    "--target", "linux-aarch64",
    "--abi", "zerolang-neon-arm64-v1",
    "--range", "scan:0:256",
    "--leaf", ARM64_NEON_SCAN,
  ]);
  assert.equal(createdNeon.status, 0, createdNeon.stdout + createdNeon.stderr);
  const neonObs = observe(neonDir, "scan", true);
  const neonInsns = neonObs.instructions as InstructionLine[];
  assert.equal(neonInsns.length, 10);
  assert.equal(neonInsns[4]?.op, "ldr");
  assert.equal((neonObs.flow as FlowLine).ok, true);

  // Placed arm64 catalog bundle: flow reports catalog-range, instructions still decode as AArch64.
  const catDir = fresh();
  const createdCat = runZero([
    "create",
    catDir,
    "--target", "linux-aarch64",
    "--range", "leaf_main:0:128",
    "--range", "sys_exit:128:64",
    "--leaf", "e0 03 01 aa c0 03 5f d6",
  ]);
  assert.equal(createdCat.status, 0, createdCat.stdout + createdCat.stderr);
  const placed = runZero([
    "catalog", "place", "--project", catDir, "--bundle", ARM64_SYS_EXIT, "--range", "sys_exit",
  ]);
  assert.equal(placed.status, 0, placed.stdout + placed.stderr);
  const catObs = observe(catDir, "sys_exit", true);
  assert.equal((catObs.flow as FlowLine).ok, false);
  assert.equal((catObs.flow as FlowLine).code, "catalog-range");
  const catInsns = catObs.instructions as InstructionLine[];
  assert.equal(catInsns.length, 3);
  assert.equal(catInsns[1]?.op, "svc");

  // Negative: unknown range is refused with range-unknown, and unpublished garbage in app is ignored.
  const missing = runZero(["observe", "--project", catDir, "--range", "no_such_range"]);
  assert.equal(missing.status, 1);
  assert.equal(json(missing).code, "range-unknown");

  const appPath = join(catDir, "app");
  const app = readFileSync(appPath);
  app[0] = 0x00;
  app[1] = 0x00;
  app[2] = 0x00;
  app[3] = 0x00;
  writeFileSync(appPath, app);
  const afterCorrupt = observe(catDir, "leaf_main", false);
  assert.equal((afterCorrupt.instructions as InstructionLine[]).length, 2);
});
