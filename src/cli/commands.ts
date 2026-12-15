/**
 * The `zero` command line: create a project, observe a range, edit it through the
 * mandatory verifier, inspect the revisions, and check the receipt.
 *
 * Every command prints JSON. A rejected artifact exits 1, a usage error exits 2.
 */
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";

import {
  checkReceipt,
  digestBytes,
  digestText,
  sealReceipt,
  RECEIPT_SCHEMA,
  type CaseResult,
  type RangeRecord,
  type Receipt,
  type SealedReceipt,
} from "../receipt/receipt.ts";
import {
  commitRevision,
  currentDigest,
  listRevisions,
  loadRevision,
  openStore,
  rollback,
  workingImageProblem,
  writeWorkingImage,
} from "../store/store.ts";
import { openEvaluatorKey, readEvaluatorKey } from "../receipt/key.ts";
import {
  appDigest,
  findRange,
  intentDigest,
  loadProject,
  parseRanges,
  PROJECT_SCHEMA,
  rangeBytes,
  testsDigest,
  usedBytes,
  type Project,
  type ProjectFile,
  type RangeSpec,
} from "../project/project.ts";
import { runGuest, type RunReply } from "../host/guest-exec.ts";
import { hexToBytes, limitsFor, parseSuite, type TestCase } from "../host/runner.ts";
import { verifyLeaf, type VerifyResult } from "../verify/index.ts";
import { findTemplate, TEMPLATES, templateLeaf, type Template } from "../templates/templates.ts";
import { parseHexInput } from "../verify/parse-hex.ts";
import { toHex } from "../verify/bytes.ts";
import { LEAF_PROFILE } from "../verify/isa-profile.ts";

export const NAME = "zero";
export const VERSION = "0.10.0";
export const TARGET = "linux-x86_64";
export const LEAF_ABI = "zerolang-leaf-v1";
export const VERIFIER_VERSION = "0.10.0";

/** Every command `zero` answers to, in the order the help report lists them. */
export const ALL_COMMANDS: readonly string[] = [
  "--version",
  "--help",
  "verify-leaf",
  "run-leaf",
  "trace-leaf",
  "catalog",
  "new",
  "create",
  "observe",
  "edit",
  "write",
  "test",
  "revisions",
  "receipt",
  "rollback",
];

const EXIT_OK = 0;
const EXIT_REJECTED = 1;
const EXIT_USAGE = 2;
/** A case that did not pass, or a guest that could not run, is a rejection. */
const EXIT_REFUSED_HOST = 1;

const USAGE = [
  NAME + " " + VERSION + ": build and change programs written as hex bytes",
  "",
  "Usage:",
  "  zero new <dir> [--template <name>]       start from a verified skeleton and",
  "                                          publish its first revision",
  "  zero create <dir> --range id:offset:capacity --leaf <hex>",
  "                                          create a project and publish its first revision",
  "                                          (--leaf-file <path> takes the bytes from a file)",
  "  zero observe --project <dir> [--range <id>]",
  "                                          read a range, its capacity, and the receipt digest",
  "  zero edit --project <dir> --range <id> --offset <n> --expected <hex> --new <hex>",
  "                                          replace bytes in a range, verified before publication",
  "  zero write --project <dir> --range <id> --leaf-file <path>",
  "                                          replace the range's whole content from a hex file",
  "  zero test --project <dir>               verify every range and run its public cases",
  "  zero revisions --project <dir>          list the stored revisions",
  "  zero receipt --project <dir>            check the current receipt against the artifacts",
  "  zero rollback --project <dir> --to <digest>",
  "                                          point the project at an earlier revision",
  "  zero verify-leaf --hex \"<hex>\" [--calls <json>] [--json]  verify one leaf from hex bytes",
  "  zero catalog validate --dir <bundle-dir> [--json]  validate a catalog bundle",
  "  zero run-leaf    --code FILE [--json]   run a leaf in the isolated guest",
  "  zero trace-leaf  --code FILE [--json]   run a leaf and record its instruction trace",
  "",
  "  zero --version [--json]                 version, target profile, and leaf ABI",
  "  zero --help    [--json]                 this message, or the command list as JSON",
  "",
  "Commands print JSON. A rejected artifact exits 1 and a usage error exits 2.",
].join("\n");

type Flag = { name: string; value: string | null };
type Args = { positionals: string[]; flags: Flag[] };

function parseArgs(args: readonly string[]): Args {
  const parsed: Args = { positionals: [], flags: [] };
  let index = 0;
  while (index < args.length) {
    const arg = args[index] as string;
    index += 1;
    if (arg.startsWith("--") === false) {
      parsed.positionals.push(arg);
      continue;
    }
    const eq = arg.indexOf("=");
    if (eq > 0) {
      parsed.flags.push({ name: arg.slice(2, eq), value: arg.slice(eq + 1) });
      continue;
    }
    const name = arg.slice(2);
    const next = index < args.length ? (args[index] as string) : null;
    if (next !== null && next.startsWith("--") === false) {
      parsed.flags.push({ name, value: next });
      index += 1;
      continue;
    }
    parsed.flags.push({ name, value: null });
  }
  return parsed;
}

function flagValue(args: Args, name: string): string | null {
  for (const flag of args.flags) {
    if (flag.name === name) {
      return flag.value;
    }
  }
  return null;
}

function flagValues(args: Args, name: string): string[] {
  const out: string[] = [];
  for (const flag of args.flags) {
    if (flag.name === name && flag.value !== null) {
      out.push(flag.value);
    }
  }
  return out;
}

function emit(text: string): void {
  process.stdout.write(text + "\n");
}

function usageError(message: string): number {
  process.stderr.write(JSON.stringify({ ok: false, code: "usage", message }) + "\n");
  return EXIT_USAGE;
}

function refuse(code: string, message: string): number {
  emit(JSON.stringify({ ok: false, code, message }, null, 2));
  return EXIT_REJECTED;
}

function hexBytes(text: string): number[] | null {
  const parsed = parseHexInput(text);
  if (parsed.ok === false) {
    return null;
  }
  return parsed.bytes;
}

const INTENT_TEMPLATE = [
  "# Intent",
  "",
  "Describe what this program must do, its non-goals, its resource limits, and the",
  "ruling you made wherever the intent was ambiguous.",
  "",
  "Input arrives on stdin, up to 4096 bytes. The program prints one integer in decimal.",
  "",
].join("\n");

const TESTS_TEMPLATE = '{\n  "cases": []\n}\n';

function readTextFlag(args: Args, name: string): string | null {
  const value = flagValue(args, name);
  if (value === null) {
    return null;
  }
  try {
    return readFileSync(value, "utf8");
  } catch {
    return null;
  }
}

function rangeRecords(project: Project): RangeRecord[] {
  const out: RangeRecord[] = [];
  for (const range of project.file.ranges) {
    const used = usedBytes(project.app, range);
    out.push({
      range_id: range.range_id,
      file_offset: range.file_offset,
      image_relative_va: range.file_offset,
      capacity: range.capacity,
      used_length: used.length,
      digest: digestBytes(used),
      allowed_edges: range.allowed_edges,
    });
  }
  return out;
}

function buildReceipt(project: Project, parent: string | null, publicResults: CaseResult[]): Receipt {
  const results: CaseResult[] = publicResults;
  return {
    schema: RECEIPT_SCHEMA,
    app_digest: appDigest(project),
    intent_digest: intentDigest(project),
    tests_digest: testsDigest(project),
    parent_digest: parent,
    verifier: { name: "zero", version: VERIFIER_VERSION, profile: LEAF_PROFILE.id },
    target: TARGET,
    abi: LEAF_ABI,
    envelope_digest: "none:unpinned",
    results: { public: results, hidden: [] },
    ranges: rangeRecords(project),
  };
}

/** Verifies every range of an image as a leaf, and reports the first refusal. */
function verifyRanges(app: readonly number[], ranges: readonly RangeSpec[]): VerifyResult | null {
  for (const range of ranges) {
    if (range.used_length === 0) {
      continue;
    }
    const used = usedBytes(app, range);
    const result = verifyLeaf(used);
    if (result.ok === false) {
      return result;
    }
  }
  return null;
}

/**
 * Runs a range's public cases in the isolated guest and compares the leaf's return
 * value with the number each case names in `stdout`. The envelope would print that
 * number as a line; the guest returns it in `rax`, which is the same value one layer
 * lower. A case that cannot be run is a refusal, not a pass.
 */
function runCases(leaf: readonly number[], tests: string): { ok: true; results: CaseResult[] } | { ok: false; code: string; message: string; results: CaseResult[] } {
  const parsed = parseSuite(tests);
  const results: CaseResult[] = [];
  if (parsed.suite === null) {
    return { ok: false, code: "case-invalid", message: parsed.detail === "" ? parsed.error : parsed.detail, results };
  }
  const code = Uint8Array.from(leaf);
  for (const testCase of parsed.suite.cases) {
    const input = hexToBytes(testCase.stdin_hex);
    if (input === null) {
      return { ok: false, code: "case-invalid", message: testCase.name + ": stdin_hex is not hex", results };
    }
    const reply: RunReply = runGuest({
      code,
      stdin: input,
      limits: limitsFor(testCase),
      trace: false,
      maxSteps: 0,
      unverified: false,
      /* A project is untrusted input, so its cases never get to run on a host without the
       * namespaces: the run is refused, the same way the command line refuses it. */
      requireNamespaces: true,
    });
    if (reply.error !== "") {
      /* A host that cannot build the helper, give the guest its namespaces, or deny it the
       * host file system did not run the case: that is the host, not the project's case. */
      const host: boolean =
        reply.error.indexOf("helper") >= 0 ||
        reply.error === "namespaces-unavailable" ||
        reply.error === "isolation-unavailable";
      const code = host ? "host-unavailable" : "case-invalid";
      return { ok: false, code, message: reply.error + ": " + reply.detail, results };
    }
    const run = reply.run;
    const expected = expectedResult(testCase);
    const ok =
      expected !== null &&
      run.outcome === "returned" &&
      run.resultDec === String(expected);
    results.push({
      name: testCase.name,
      ok,
      detail: ok
        ? "returned " + run.resultDec
        : "expected " + (expected === null ? "a decimal line" : String(expected)) + ", got " + run.outcome + " " + run.resultDec,
    });
  }
  for (const result of results) {
    if (!result.ok) {
      return { ok: false, code: "case-failed", message: result.name + ": " + result.detail, results };
    }
  }
  return { ok: true, results };
}

/** The expected return value a case names in `stdout`, as a decimal line. */
function expectedResult(testCase: TestCase): number | null {
  const text = testCase.stdout.trim();
  if (/^-?[0-9]+$/.test(text) === false) {
    return null;
  }
  const value = Number(text);
  return Number.isSafeInteger(value) ? value : null;
}

type SuiteState =
  | { kind: "empty" }
  | { kind: "cases" }
  | { kind: "invalid"; message: string };

/** What the tests file says. A file that will not parse is a refusal, not an empty suite. */
function suiteState(tests: string): SuiteState {
  const parsed = parseSuite(tests);
  if (parsed.suite === null) {
    return { kind: "invalid", message: parsed.detail === "" ? parsed.error : parsed.detail };
  }
  return parsed.suite.cases.length > 0 ? { kind: "cases" } : { kind: "empty" };
}

function sameBytes(left: readonly number[], right: readonly number[]): boolean {
  if (left.length !== right.length) {
    return false;
  }
  for (let i = 0; i < left.length; i++) {
    if ((left[i] as number) !== (right[i] as number)) {
      return false;
    }
  }
  return true;
}

function authorReceiptPresent(dir: string): boolean {
  return existsSync(join(dir, "receipt.json"));
}

function publish(
  project: Project,
  key: string,
  app: readonly number[],
  rangeId: string | null,
  expectedBase: string | null,
): { ok: true; digest: string; cases: CaseResult[] } | { ok: false; code: string; message: string } {
  // A project is untrusted input, so the working image is written only through a real
  // `app` entry inside it.
  const unsafe = workingImageProblem(project.dir);
  if (unsafe !== null) {
    return { ok: false, code: unsafe.code, message: unsafe.message };
  }
  // A receipt records what was verified, so the public cases run before publication
  // and a failing case stops it.
  let publicResults: CaseResult[] = [];
  const suite = suiteState(project.tests);
  if (suite.kind === "invalid") {
    return { ok: false, code: "suite-invalid", message: suite.message };
  }
  if (suite.kind === "cases") {
    const range = rangeId === null ? (project.file.ranges[0] as RangeSpec) : findRange(project, rangeId);
    if (range === null) {
      return { ok: false, code: "range-unknown", message: "no range named " + String(rangeId) };
    }
    const ran = runCases(usedBytes(app, range), project.tests);
    if (ran.ok === false) {
      return { ok: false, code: ran.code, message: ran.message };
    }
    publicResults = ran.results;
  }
  const receipt = buildReceipt({ ...project, app: app.slice() }, expectedBase, publicResults);
  const sealed: SealedReceipt = sealReceipt(receipt, key);
  const committed = commitRevision(project.dir, {
    app,
    sealed,
    expectedBase,
    intent: project.intent,
    tests: project.tests,
  });
  if (committed.ok === false) {
    return { ok: false, code: committed.code, message: committed.message };
  }
  const written = writeWorkingImage(project.dir, app);
  if (written !== null) {
    return { ok: false, code: written.code, message: written.message };
  }
  return { ok: true, digest: committed.digest, cases: publicResults };
}

/**
 * The bytes and text a project starts with. `--template` names one of the skeletons the
 * repository ships; an explicit `--range`, `--leaf`, `--leaf-file`, `--intent-file`, or
 * `--tests-file` replaces the template's value for that artifact.
 */
type Starter = {
  template: Template | null;
  ranges: RangeSpec[];
  leaf: number[];
  intent: string;
  tests: string;
};

function starterFrom(args: Args): Starter | { ok: false; status: number } {
  const rangeTexts = flagValues(args, "range");
  const templateName = flagValue(args, "template");
  let template: Template | null = null;
  if (templateName !== null) {
    template = findTemplate(templateName);
    if (template === null) {
      let known = "";
      for (const entry of TEMPLATES) {
        known += (known === "" ? "" : ", ") + entry.name;
      }
      usageError("no template named " + templateName + "; the templates are " + known);
      return { ok: false, status: EXIT_USAGE };
    }
  }

  let ranges: RangeSpec[] = [];
  if (rangeTexts.length > 0) {
    const parsed = parseRanges(rangeTexts);
    if (Array.isArray(parsed) === false) {
      const problem = parsed as { code: string; message: string };
      refuse(problem.code, problem.message);
      return { ok: false, status: EXIT_REJECTED };
    }
    ranges = parsed as RangeSpec[];
  } else if (template !== null) {
    ranges = [
      {
        range_id: template.range_id,
        file_offset: template.file_offset,
        capacity: template.capacity,
        used_length: template.capacity,
        allowed_edges: [],
      },
    ];
  } else {
    usageError("create needs at least one --range id:offset:capacity, or --template <name>");
    return { ok: false, status: EXIT_USAGE };
  }

  let leaf: number[] | null = null;
  const leafHex = flagValue(args, "leaf");
  const leafFile = flagValue(args, "leaf-file");
  if (leafHex !== null && leafFile !== null) {
    usageError("--leaf and --leaf-file both name the starter bytes; pass one");
    return { ok: false, status: EXIT_USAGE };
  }
  if (leafHex !== null) {
    leaf = hexBytes(leafHex);
    if (leaf === null) {
      refuse("bad-hex", "the --leaf value is not hex bytes");
      return { ok: false, status: EXIT_REJECTED };
    }
  } else if (leafFile !== null) {
    const text = readTextFlag(args, "leaf-file");
    if (text === null) {
      usageError("cannot read " + leafFile);
      return { ok: false, status: EXIT_USAGE };
    }
    leaf = hexBytes(text);
    if (leaf === null) {
      refuse("bad-hex", leafFile + " does not hold hex bytes");
      return { ok: false, status: EXIT_REJECTED };
    }
  } else if (template !== null) {
    leaf = templateLeaf(template);
    if (leaf === null) {
      refuse("bad-hex", "the " + template.name + " template's starter leaf is not hex");
      return { ok: false, status: EXIT_REJECTED };
    }
  } else {
    usageError("create needs --leaf \"<hex>\" or --leaf-file <path> for the first range");
    return { ok: false, status: EXIT_USAGE };
  }

  const intentText = readTextFlag(args, "intent-file");
  const testsText = readTextFlag(args, "tests-file");
  const intent = intentText ?? (template !== null ? template.intent : INTENT_TEMPLATE);
  const tests = testsText ?? (template !== null ? template.tests : TESTS_TEMPLATE);
  return { template, ranges, leaf, intent, tests };
}

function createCommand(args: Args): number {
  const target = args.positionals.length > 0 ? (args.positionals[0] as string) : "";
  if (target === "") {
    return usageError("create needs a directory: zero create <dir> --range id:offset:capacity --leaf <hex>");
  }
  if (existsSync(join(target, "project.json"))) {
    return refuse("exists", target + " already holds a project");
  }
  const starter = starterFrom(args);
  if ("ok" in starter) {
    return starter.status;
  }
  const ranges = starter.ranges;
  const leaf = starter.leaf;
  const first = ranges[0] as RangeSpec;
  if (leaf.length > first.capacity) {
    return refuse("capacity-overflow", "the leaf is larger than the first range's capacity");
  }
  const verified = verifyLeaf(leaf);
  if (verified.ok === false) {
    emit(JSON.stringify({ ok: false, code: verified.code, message: verified.message, verifier: verified }, null, 2));
    return EXIT_REJECTED;
  }

  let end = 0;
  for (const range of ranges) {
    const rangeEnd = range.file_offset + range.capacity;
    if (rangeEnd > end) {
      end = rangeEnd;
    }
  }
  for (const range of ranges) {
    range.used_length = 0;
  }
  first.used_length = leaf.length;
  const app: number[] = [];
  for (let i = 0; i < end; i++) {
    app.push(0xcc);
  }
  for (let i = 0; i < leaf.length; i++) {
    app[first.file_offset + i] = leaf[i] as number;
  }

  const intent = starter.intent;
  const tests = starter.tests;

  // The cases run before anything is written, so a project that cannot pass its own
  // spec leaves no half-made directory behind.
  const suite = suiteState(tests);
  if (suite.kind === "invalid") {
    return refuse("suite-invalid", suite.message);
  }
  if (suite.kind === "cases") {
    const ran = runCases(leaf, tests);
    if (ran.ok === false) {
      return refuse(ran.code, ran.message);
    }
  }

  // The key belongs to the evaluator and lives outside the project, so it is opened
  // before anything is written: a host that cannot keep a key leaves no project behind.
  const evaluatorKey = openEvaluatorKey();
  if (evaluatorKey.ok === false) {
    return refuse(evaluatorKey.code, evaluatorKey.message);
  }

  try {
    mkdirSync(join(target, "tests"), { recursive: true });
    writeFileSync(join(target, "intent.md"), intent);
    writeFileSync(join(target, "tests", "public.json"), tests);
    writeFileSync(
      join(target, "project.json"),
      JSON.stringify(
        { schema: PROJECT_SCHEMA, target: TARGET, abi: LEAF_ABI, ranges },
        null,
        2,
      ) + "\n",
    );
    const opened = openStore(target);
    if (opened.ok === false) {
      return refuse(opened.code, opened.message);
    }
    const project: Project = { dir: target, file: { schema: PROJECT_SCHEMA, target: TARGET, abi: LEAF_ABI, ranges }, intent, tests, app };
    const published = publish(project, evaluatorKey.key, app, first.range_id, null);
    if (published.ok === false) {
      return refuse(published.code, published.message);
    }
    emit(JSON.stringify({
      ok: true,
      project: target,
      revision: published.digest,
      template: starter.template === null ? null : starter.template.name,
      range_id: first.range_id,
      range_offset: first.file_offset,
      range_capacity: first.capacity,
      used_length: leaf.length,
      bytes: app.length,
      starter: starter.template === null ? null : starter.template.starter,
      starter_hex: starter.template === null ? null : starter.template.leaf_hex,
      next: "zero write --project " + target + " --range " + first.range_id + " --leaf-file <leaf.hex> --intent-file intent.md --tests-file tests.json",
      cases: published.cases,
    }, null, 2));
    return EXIT_OK;
  } catch (error) {
    return refuse("store-unavailable", (error as Error).message);
  }
}

function loadForCommand(args: Args): { ok: true; project: Project } | { ok: false; status: number } {
  const dir = flagValue(args, "project");
  if (dir === null) {
    usageError("this command needs --project <dir>");
    return { ok: false, status: EXIT_USAGE };
  }
  const loaded = loadProject(dir);
  if (loaded.ok === false) {
    refuse(loaded.code, loaded.message);
    return { ok: false, status: EXIT_REJECTED };
  }
  return { ok: true, project: loaded.project };
}

function observeCommand(args: Args): number {
  const loaded = loadForCommand(args);
  if (loaded.ok === false) {
    return loaded.status;
  }
  const project = loaded.project;
  const current = currentDigest(project.dir);
  if (current === null) {
    return refuse("range-unknown", "this project has no published revision");
  }
  const revision = loadRevision(project.dir, current);
  if (revision.ok === false) {
    return refuse(revision.code, revision.message);
  }
  const wanted = flagValue(args, "range");
  const ranges = revision.sealed.receipt.ranges;
  let chosen: RangeRecord | null = null;
  if (wanted === null) {
    if (ranges.length > 0) {
      chosen = ranges[0] as RangeRecord;
    }
  } else {
    for (const range of ranges) {
      if (range.range_id === wanted) {
        chosen = range;
      }
    }
    if (chosen === null) {
      return refuse("range-unknown", "no range named " + wanted);
    }
  }
  if (chosen === null) {
    emit(JSON.stringify({ ok: true, revision: current, ranges: 0 }, null, 2));
    return EXIT_OK;
  }
  const range = chosen;
  const bytes = revision.app.slice(range.file_offset, range.file_offset + range.used_length);
  emit(JSON.stringify({
    ok: true,
    revision: current,
    range_id: range.range_id,
    file_offset: range.file_offset,
    image_relative_va: range.image_relative_va,
    capacity: range.capacity,
    used_length: range.used_length,
    bytes_hex: toHex(bytes),
    allowed_edges: range.allowed_edges,
    digest: range.digest,
    receipt_digest: revision.sealed.seal.digest,
  }, null, 2));
  return EXIT_OK;
}

function editCommand(args: Args): number {
  const loaded = loadForCommand(args);
  if (loaded.ok === false) {
    return loaded.status;
  }
  const project = loaded.project;
  if (authorReceiptPresent(project.dir)) {
    return refuse("receipt-untrusted", "a receipt.json written by an author is not accepted; remove it and edit again");
  }
  const key = readEvaluatorKey();
  if (key === null) {
    return refuse("key-missing", "the evaluator has no receipt key; `zero create` makes one on first use");
  }
  const rangeId = flagValue(args, "range");
  const offsetText = flagValue(args, "offset");
  const expectedHex = flagValue(args, "expected");
  const newHex = flagValue(args, "new");
  if (rangeId === null || offsetText === null || expectedHex === null || newHex === null) {
    return usageError("edit needs --range <id> --offset <n> --expected <hex> --new <hex>");
  }
  const offset = Number(offsetText);
  if (Number.isInteger(offset) === false || offset < 0) {
    return usageError("--offset must be a non-negative integer");
  }
  const range = findRange(project, rangeId);
  if (range === null) {
    return refuse("range-unknown", "no range named " + rangeId);
  }

  // The base is read once, before verification and guest execution, and it is the base
  // the commit checks. The working image must be the accepted revision and its receipt
  // must authenticate, so an edit never builds on a base the receipt rejects.
  const base = currentDigest(project.dir);
  if (base === null) {
    return refuse("range-unknown", "this project has no published revision");
  }
  const accepted = loadRevision(project.dir, base);
  if (accepted.ok === false) {
    return refuse(accepted.code, accepted.message);
  }
  if (sameBytes(project.app, accepted.app) === false) {
    return refuse("stale-base", "the working image is not revision " + base);
  }
  const authenticated = checkReceipt(
    accepted.sealed,
    { app: accepted.app, intent: project.intent, tests: project.tests },
    key,
  );
  if (authenticated.ok === false) {
    return refuse("receipt-untrusted", authenticated.message);
  }

  const expected = hexBytes(expectedHex);
  const replacement = hexBytes(newHex);
  if (expected === null || replacement === null) {
    return refuse("bad-hex", "the expected or new bytes are not hex");
  }
  if (expected.length !== replacement.length) {
    return refuse("capacity-overflow", "an edit must replace bytes with the same number of bytes");
  }
  const absolute = range.file_offset + offset;
  if (absolute + replacement.length > range.file_offset + range.capacity) {
    return refuse("capacity-overflow", "the edit runs past the range's capacity");
  }
  for (let i = 0; i < expected.length; i++) {
    if ((project.app[absolute + i] as number) !== (expected[i] as number)) {
      return refuse(
        "expected-mismatch",
        "byte " + String(i) + " of the range is " + toHex([project.app[absolute + i] as number]) + ", not " + toHex([expected[i] as number]),
      );
    }
  }

  const nextApp = project.app.slice();
  for (let i = 0; i < replacement.length; i++) {
    nextApp[absolute + i] = replacement[i] as number;
  }
  let changedOutside = false;
  for (let i = 0; i < project.app.length; i++) {
    const inSpan = i >= absolute && i < absolute + replacement.length;
    if (!inSpan && (project.app[i] as number) !== (nextApp[i] as number)) {
      changedOutside = true;
    }
  }
  if (changedOutside) {
    return refuse("outside-span-changed", "the edit changed bytes outside the declared span");
  }

  const refusal = verifyRanges(nextApp, project.file.ranges);
  if (refusal !== null) {
    emit(JSON.stringify({
      ok: false,
      code: refusal.code,
      message: refusal.message,
      offset: refusal.offset,
      violatedInvariant: refusal.violatedInvariant,
    }, null, 2));
    return EXIT_REJECTED;
  }

  const published = publish(project, key, nextApp, range.range_id, base);
  if (published.ok === false) {
    return refuse(published.code, published.message);
  }
  emit(JSON.stringify({
    ok: true,
    revision: published.digest,
    range: range.range_id,
    offset,
    length: replacement.length,
    cases: published.cases,
  }, null, 2));
  return EXIT_OK;
}

/**
 * `zero write`: replace a range's whole used region with the author's bytes.
 *
 * `edit` replaces a span of equal length, which keeps a revision's layout fixed. A range
 * that starts from a skeleton needs the other half of that story: the slot stays where it
 * is, and its content is replaced whole, from the starter bytes to the program's bytes.
 * The rules that make a revision meaningful still hold. The base is the accepted
 * revision, the receipt must authenticate, nothing outside the range may change, the
 * range's entry address never moves, the content may not exceed the slot's capacity, and
 * the verifier and the public cases run before publication.
 */
function writeCommand(args: Args): number {
  const loaded = loadForCommand(args);
  if (loaded.ok === false) {
    return loaded.status;
  }
  const project = loaded.project;
  if (authorReceiptPresent(project.dir)) {
    return refuse("receipt-untrusted", "a receipt.json written by an author is not accepted; remove it and write again");
  }
  const key = readEvaluatorKey();
  if (key === null) {
    return refuse("key-missing", "the evaluator has no receipt key; `zero create` makes one on first use");
  }
  const rangeId = flagValue(args, "range");
  if (rangeId === null) {
    return usageError("write needs --range <id> and --leaf-file <path> (or --leaf <hex>)");
  }
  const range = findRange(project, rangeId);
  if (range === null) {
    return refuse("range-unknown", "no range named " + rangeId);
  }
  let leaf: number[] | null = null;
  const leafHex = flagValue(args, "leaf");
  const leafFile = flagValue(args, "leaf-file");
  if (leafHex !== null && leafFile !== null) {
    return usageError("--leaf and --leaf-file both name the bytes; pass one");
  }
  if (leafHex !== null) {
    leaf = hexBytes(leafHex);
  } else if (leafFile !== null) {
    const text = readTextFlag(args, "leaf-file");
    if (text === null) {
      return usageError("cannot read " + leafFile);
    }
    leaf = hexBytes(text);
  } else {
    return usageError("write needs --leaf-file <path> or --leaf <hex>");
  }
  if (leaf === null) {
    return refuse("bad-hex", "the bytes are not hex");
  }
  if (leaf.length > range.capacity) {
    return refuse("capacity-overflow", "the bytes are larger than the range's capacity of " + String(range.capacity));
  }

  const base = currentDigest(project.dir);
  if (base === null) {
    return refuse("range-unknown", "this project has no published revision");
  }
  const accepted = loadRevision(project.dir, base);
  if (accepted.ok === false) {
    return refuse(accepted.code, accepted.message);
  }
  if (sameBytes(project.app, accepted.app) === false) {
    return refuse("stale-base", "the working image is not revision " + base);
  }
  // The accepted revision carries its own intent and cases, so a write may replace them
  // in the same revision it publishes. What must authenticate is the revision being
  // replaced, checked against the artifacts it recorded. A revision stored before the
  // criteria were kept beside the image has none, so the working files are the record.
  const acceptedIntent = accepted.intent === null ? project.intent : accepted.intent;
  const acceptedTests = accepted.tests === null ? project.tests : accepted.tests;
  const authenticated = checkReceipt(
    accepted.sealed,
    { app: accepted.app, intent: acceptedIntent, tests: acceptedTests },
    key,
  );
  if (authenticated.ok === false) {
    return refuse("receipt-untrusted", authenticated.message);
  }

  const nextApp = project.app.slice();
  const span = Math.max(range.used_length, leaf.length);
  for (let i = 0; i < span; i++) {
    nextApp[range.file_offset + i] = i < leaf.length ? (leaf[i] as number) : 0xcc;
  }
  for (let i = 0; i < project.app.length; i++) {
    const inSpan = i >= range.file_offset && i < range.file_offset + span;
    if (!inSpan && (project.app[i] as number) !== (nextApp[i] as number)) {
      return refuse("outside-span-changed", "the write changed bytes outside the range");
    }
  }

  const nextRanges: RangeSpec[] = [];
  for (const entry of project.file.ranges) {
    if (entry.range_id === range.range_id) {
      nextRanges.push({
        range_id: entry.range_id,
        file_offset: entry.file_offset,
        capacity: entry.capacity,
        used_length: leaf.length,
        allowed_edges: entry.allowed_edges,
      });
    } else {
      nextRanges.push(entry);
    }
  }

  const refusal = verifyRanges(nextApp, nextRanges);
  if (refusal !== null) {
    emit(JSON.stringify({
      ok: false,
      code: refusal.code,
      message: refusal.message,
      offset: refusal.offset,
      violatedInvariant: refusal.violatedInvariant,
    }, null, 2));
    return EXIT_REJECTED;
  }

  // The first authoring revision takes over the starter's placeholder intent and cases
  // as well: the bytes and the criteria they are accepted against are published
  // together, and every later edit must keep both. A file that cannot be read is a
  // usage error, not a silent reuse of the starter's text.
  const intentText = readTextFlag(args, "intent-file");
  const testsText = readTextFlag(args, "tests-file");
  if (flagValue(args, "intent-file") !== null && intentText === null) {
    return usageError("cannot read " + String(flagValue(args, "intent-file")));
  }
  if (flagValue(args, "tests-file") !== null && testsText === null) {
    return usageError("cannot read " + String(flagValue(args, "tests-file")));
  }
  const nextIntent = intentText === null ? project.intent : intentText;
  const nextTests = testsText === null ? project.tests : testsText;
  const suite = suiteState(nextTests);
  if (suite.kind === "invalid") {
    return refuse("suite-invalid", suite.message);
  }

  const nextFile: ProjectFile = {
    schema: project.file.schema,
    target: project.file.target,
    abi: project.file.abi,
    ranges: nextRanges,
  };
  const nextProject: Project = {
    dir: project.dir,
    file: nextFile,
    intent: nextIntent,
    tests: nextTests,
    app: project.app,
  };
  const published = publish(nextProject, key, nextApp, range.range_id, base);
  if (published.ok === false) {
    return refuse(published.code, published.message);
  }
  // The receipt records the range's used length, and every later command reads the
  // project file, so the two are written together after publication succeeds.
  try {
    writeFileSync(join(project.dir, "project.json"), JSON.stringify(nextFile, null, 2) + "\n");
    writeFileSync(join(project.dir, "intent.md"), nextIntent);
    writeFileSync(join(project.dir, "tests", "public.json"), nextTests);
  } catch (error) {
    return refuse("store-unavailable", (error as Error).message);
  }
  emit(JSON.stringify({
    ok: true,
    revision: published.digest,
    range: range.range_id,
    used_length: leaf.length,
    capacity: range.capacity,
    cases: published.cases,
  }, null, 2));
  return EXIT_OK;
}

function testCommand(args: Args): number {
  const loaded = loadForCommand(args);
  if (loaded.ok === false) {
    return loaded.status;
  }
  const project = loaded.project;
  const refusal = verifyRanges(project.app, project.file.ranges);
  if (refusal !== null) {
    emit(JSON.stringify({ ok: false, code: refusal.code, message: refusal.message, offset: refusal.offset }, null, 2));
    return EXIT_REJECTED;
  }
  const current = currentDigest(project.dir);
  let recorded = 0;
  if (current !== null) {
    const revision = loadRevision(project.dir, current);
    if (revision.ok) {
      recorded = revision.sealed.receipt.results.public.length;
    }
  }
  const wanted = flagValue(args, "range");
  let chosen: RangeSpec | null = null;
  if (wanted === null) {
    chosen = project.file.ranges.length > 0 ? (project.file.ranges[0] as RangeSpec) : null;
  } else {
    chosen = findRange(project, wanted);
    if (chosen === null) {
      return refuse("range-unknown", "no range named " + wanted);
    }
  }
  if (chosen === null) {
    return refuse("range-unknown", "this project has no ranges");
  }
  const range = chosen;
  const suite = suiteState(project.tests);
  if (suite.kind === "invalid") {
    return refuse("suite-invalid", suite.message);
  }
  if (suite.kind === "empty") {
    emit(JSON.stringify({
      ok: true,
      code: "verified",
      ranges: project.file.ranges.length,
      recorded_cases: recorded,
      executed: false,
      cases: [],
      message: "every range verifies; the project has no public cases to run",
    }, null, 2));
    return EXIT_OK;
  }
  const ran = runCases(usedBytes(project.app, range), project.tests);
  const cases: { name: string; ok: boolean; detail: string }[] = [];
  for (const result of ran.results) {
    cases.push({ name: result.name, ok: result.ok, detail: result.detail });
  }
  if (ran.ok === false) {
    emit(JSON.stringify({ ok: false, code: ran.code, message: ran.message, range: range.range_id, executed: true, cases }, null, 2));
    return EXIT_REFUSED_HOST;
  }
  emit(JSON.stringify({
    ok: true,
    code: "verified",
    ranges: project.file.ranges.length,
    range: range.range_id,
    recorded_cases: recorded,
    executed: true,
    cases,
  }, null, 2));
  return EXIT_OK;
}

function revisionsCommand(args: Args): number {
  const loaded = loadForCommand(args);
  if (loaded.ok === false) {
    return loaded.status;
  }
  const project = loaded.project;
  emit(JSON.stringify({ ok: true, project: project.dir, current: currentDigest(project.dir), revisions: listRevisions(project.dir) }, null, 2));
  return EXIT_OK;
}

function receiptCommand(args: Args): number {
  const loaded = loadForCommand(args);
  if (loaded.ok === false) {
    return loaded.status;
  }
  const project = loaded.project;
  if (authorReceiptPresent(project.dir)) {
    return refuse("receipt-untrusted", "a receipt.json written by an author is not accepted; only the evaluator's revisions carry receipts");
  }
  const key = readEvaluatorKey();
  if (key === null) {
    return refuse("key-missing", "the evaluator has no receipt key; `zero create` makes one on first use");
  }
  const current = currentDigest(project.dir);
  if (current === null) {
    return refuse("range-unknown", "this project has no published revision");
  }
  const revision = loadRevision(project.dir, current);
  if (revision.ok === false) {
    return refuse(revision.code, revision.message);
  }
  const checked = checkReceipt(revision.sealed, { app: revision.app, intent: project.intent, tests: project.tests }, key);
  if (checked.ok === false) {
    emit(JSON.stringify({ ok: false, code: checked.code, message: checked.message, field: checked.field, problems: checked.problems }, null, 2));
    return EXIT_REJECTED;
  }
  emit(JSON.stringify({
    ok: true,
    code: "verified",
    revision: current,
    receipt_digest: checked.digest,
    ranges: revision.sealed.receipt.ranges.length,
    cases: revision.sealed.receipt.results.public.length,
  }, null, 2));
  return EXIT_OK;
}

function rollbackCommand(args: Args): number {
  const loaded = loadForCommand(args);
  if (loaded.ok === false) {
    return loaded.status;
  }
  const project = loaded.project;
  const target = flagValue(args, "to");
  if (target === null) {
    return usageError("rollback needs --project <dir> --to <digest>");
  }
  const key = readEvaluatorKey();
  if (key === null) {
    return refuse("key-missing", "the evaluator has no receipt key; `zero create` makes one on first use");
  }
  // The revision being restored is authenticated before the pointer moves, so a
  // rollback never lands on a receipt this evaluator did not sign. The criteria are
  // part of what a revision was accepted against, so the target is checked against the
  // criteria it recorded, not the ones the project holds now: a rollback that crosses a
  // criteria-changing write still restores that revision and the criteria it names.
  const revision = loadRevision(project.dir, target);
  if (revision.ok === false) {
    return refuse(revision.code, revision.message);
  }
  const targetIntent = revision.intent === null ? project.intent : revision.intent;
  const targetTests = revision.tests === null ? project.tests : revision.tests;
  const checked = checkReceipt(revision.sealed, { app: revision.app, intent: targetIntent, tests: targetTests }, key);
  if (checked.ok === false) {
    // A revision stored before the criteria were kept beside the image has no copy of
    // them, so the working files stand in for it. When those are not the criteria its
    // receipt names, restoring the image would leave the project describing one spec
    // and holding another, so nothing moves.
    return refuse("receipt-untrusted", checked.message);
  }
  const result = rollback(project.dir, target, currentDigest(project.dir), key);
  if (result.ok === false) {
    return refuse(result.code, result.message);
  }

  // The pointer and the image moved, so the rest of the working project moves with them.
  // A range's used length is recorded in the receipt, and the criteria are stored beside
  // the image; without both, the restored project would verify against a different spec
  // than the one its receipt names. A revision stored before the criteria were kept has
  // no copies, and the working criteria stay: the check above accepted that revision
  // only against those.
  const restored = loadRevision(project.dir, result.digest);
  if (restored.ok === false) {
    return refuse(restored.code, restored.message);
  }
  const nextRanges: RangeSpec[] = [];
  for (const entry of project.file.ranges) {
    let used = entry.used_length;
    for (const recorded of restored.sealed.receipt.ranges) {
      if (recorded.range_id === entry.range_id) {
        used = recorded.used_length;
      }
    }
    if (used > entry.capacity) {
      return refuse("capacity-overflow", "revision " + result.digest + " records " + entry.range_id + " past its capacity");
    }
    nextRanges.push({
      range_id: entry.range_id,
      file_offset: entry.file_offset,
      capacity: entry.capacity,
      used_length: used,
      allowed_edges: entry.allowed_edges,
    });
  }
  const nextFile: ProjectFile = {
    schema: project.file.schema,
    target: project.file.target,
    abi: project.file.abi,
    ranges: nextRanges,
  };
  try {
    writeFileSync(join(project.dir, "project.json"), JSON.stringify(nextFile, null, 2) + "\n");
    if (restored.intent !== null) {
      writeFileSync(join(project.dir, "intent.md"), restored.intent);
    }
    if (restored.tests !== null) {
      writeFileSync(join(project.dir, "tests", "public.json"), restored.tests);
    }
  } catch (error) {
    return refuse("store-unavailable", (error as Error).message);
  }

  emit(JSON.stringify({
    ok: true,
    revision: result.digest,
    replaced: result.replaced,
    intent_restored: restored.intent !== null,
    tests_restored: restored.tests !== null,
    ranges: nextRanges,
  }, null, 2));
  return EXIT_OK;
}

export function runCli(argv: readonly string[]): number {
  const args = argv.slice(2);
  const command = args.length > 0 ? (args[0] as string) : "";
  const wantsJson = args.indexOf("--json") >= 0;
  const parsed = parseArgs(args.slice(1));

  if (command === "") {
    process.stderr.write(NAME + ": no command given\n\n" + USAGE + "\n");
    return EXIT_USAGE;
  }
  if (command === "--help" || command === "-h" || command === "help") {
    if (wantsJson) {
      process.stdout.write(JSON.stringify({ name: NAME, version: VERSION, commands: ALL_COMMANDS }) + "\n");
      return EXIT_OK;
    }
    process.stdout.write(USAGE + "\n");
    return EXIT_OK;
  }
  if (command === "--version" || command === "-v" || command === "version") {
    if (wantsJson) {
      process.stdout.write(
        JSON.stringify({ name: NAME, version: VERSION, target: TARGET, leafAbi: LEAF_ABI, contract: "v1" }) + "\n",
      );
      return EXIT_OK;
    }
    process.stdout.write(NAME + " " + VERSION + " (" + TARGET + ")\n");
    return EXIT_OK;
  }

  if (command === "create" || command === "init") return createCommand(parsed);
  if (command === "new") {
    if (flagValue(parsed, "template") === null) {
      parsed.flags.push({ name: "template", value: "cli" });
    }
    return createCommand(parsed);
  }
  if (command === "observe" || command === "read") return observeCommand(parsed);
  if (command === "edit") return editCommand(parsed);
  if (command === "write") return writeCommand(parsed);
  if (command === "test") return testCommand(parsed);
  if (command === "revisions") return revisionsCommand(parsed);
  if (command === "receipt") return receiptCommand(parsed);
  if (command === "rollback") return rollbackCommand(parsed);

  process.stderr.write(JSON.stringify({ ok: false, error: "unknown-command", command }) + "\n");
  return EXIT_USAGE;
}

export { rangeBytes, digestText };
