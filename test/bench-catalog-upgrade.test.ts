import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";

import { ROOT } from "./harness.ts";
import {
  checkThresholds,
  mockProvider,
  parseManifest,
  planCells,
  formatLogRecord,
  runBenchmark,
  sanitizeText,
  summarize,
} from "../bench/catalog-upgrade/run.ts";

const MANIFEST_PATH = join(ROOT, "bench/catalog-upgrade/manifest.json");
const RAW = JSON.parse(readFileSync(MANIFEST_PATH, "utf8")) as unknown;

test("catalog-upgrade manifest parses and every preregistered field is present", () => {
  const parsed = parseManifest(RAW);
  assert.equal(parsed.ok, true, parsed.ok ? "" : parsed.message);
  if (!parsed.ok) return;
  const m = parsed.manifest;
  assert.equal(m.schema, "zerolang-bench-manifest-v1");
  assert.ok(m.models.length >= m.min_models);
  assert.ok(m.min_models >= 2, "the gate needs at least two models");
  assert.ok(m.sessions_per_cell >= 3, "the gate needs at least three fresh sessions per cell");
  assert.equal(m.thresholds.token_threshold, null, "token deltas are reported, never gated");
  const controls = m.controls.map((c) => c.catalog).sort();
  assert.deepEqual(controls, ["none", "stock", "upgraded"]);
  const categories = m.tasks.map((t) => t.category);
  assert.ok(categories.includes("absent match"));
  assert.ok(categories.includes("incompatible target"));
  assert.ok(categories.includes("AArch64 task"));
  assert.ok(categories.includes("wasm32 task"));
});

test("catalog-upgrade manifest refuses a design that breaks the preregistered rules", () => {
  const oneModel = JSON.parse(JSON.stringify(RAW)) as Record<string, unknown>;
  oneModel["models"] = ["one/model"];
  assert.equal(parseManifest(oneModel).ok, false, "one model must be refused");

  const fewSessions = JSON.parse(JSON.stringify(RAW)) as Record<string, unknown>;
  fewSessions["sessions_per_cell"] = 2;
  assert.equal(parseManifest(fewSessions).ok, false, "two sessions per cell must be refused");

  const gatedTokens = JSON.parse(JSON.stringify(RAW)) as Record<string, unknown>;
  (gatedTokens["thresholds"] as Record<string, unknown>)["token_threshold"] = 1000;
  const parsed = parseManifest(gatedTokens);
  assert.equal(parsed.ok, true);
  if (parsed.ok) assert.equal(parsed.manifest.thresholds.token_threshold, 1000, "an explicit token threshold is recorded when the user sets one");
});

test("catalog-upgrade cell plan is the full design in a deterministic randomized order", () => {
  const parsed = parseManifest(RAW);
  assert.equal(parsed.ok, true);
  if (!parsed.ok) return;
  const m = parsed.manifest;
  const cells = planCells(m);
  assert.equal(cells.length, m.tasks.length * m.controls.length * m.models.length * m.sessions_per_cell);
  const again = planCells(m).map((c) => `${c.task.id}|${c.control.id}|${c.model}|${c.session}`);
  assert.deepEqual(cells.map((c) => `${c.task.id}|${c.control.id}|${c.model}|${c.session}`), again);
  assert.notDeepEqual(
    cells.slice(0, 6).map((c) => c.task.id),
    m.tasks.slice(0, 6).map((t) => t.id),
    "the plan must be shuffled, not the manifest order",
  );
  const first = cells[0] as { index: number };
  assert.equal(first.index, 0);
});

test("catalog-upgrade sanitized log drops repository paths and credentials", () => {
  const line = `run at ${ROOT}/bench failed with token=abc123 and sk-ABCDEFGHIJKLMNOPQRSTUV`;
  const cleaned = sanitizeText(line, ROOT);
  assert.equal(cleaned.includes(ROOT), false);
  assert.equal(cleaned.includes("abc123"), false);
  assert.equal(cleaned.includes("sk-ABCDEFGHIJKLMNOPQRSTUV"), false);
});

test("catalog-upgrade sanitizer removes a bearer token whole, scheme included", () => {
  const cases = [
    "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig",
    '{"authorization":"Bearer abcdefghijklmnop123456"}',
    "proxy-authorization=Basic dXNlcjpwYXNzd29yZA==",
    "header Bearer ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789",
    "api_key: sk-live-abcdefghijklmnopqrstuvwx",
  ];
  for (const line of cases) {
    const cleaned = sanitizeText(line, ROOT);
    assert.equal(/bearer|basic|digest/i.test(cleaned), false, `scheme survived: ${cleaned}`);
    assert.equal(/eyJhbGci|abcdefghijklmnop123456|dXNlcjpwYXNzd29yZA|ghp_ABCDEF|sk-live-/.test(cleaned), false, `token survived: ${cleaned}`);
    assert.ok(cleaned.includes("<redacted>"));
  }
});

test("catalog-upgrade log records stay valid JSON for long or credential-ending details", () => {
  const long = "x".repeat(50_000) + " Authorization: Bearer super-secret-token-value";
  const record = {
    cell: 7,
    task: "crc-fnv-xor",
    control: "upgraded-catalog",
    session: 2,
    total_tokens: 1000,
    passed: true,
    detail: long,
  };
  const line = formatLogRecord(record, ROOT);
  const parsed = JSON.parse(line) as Record<string, unknown>;
  assert.equal(parsed["cell"], 7);
  assert.equal(parsed["passed"], true);
  assert.equal(typeof parsed["detail"], "string");
  const detail = parsed["detail"] as string;
  assert.ok(detail.length <= 2001, `detail field must be capped, got ${String(detail.length)}`);
  assert.equal(detail.includes("super-secret-token-value"), false);
  assert.equal(line.includes("\n"), false);

  const quoted = formatLogRecord({ detail: 'said "Bearer abcdefghijklmnopqrst" and \\ path' }, ROOT);
  assert.doesNotThrow(() => JSON.parse(quoted));
});

test("catalog-upgrade harness runs every cell on the offline mock and reports each arm", () => {
  const parsed = parseManifest(RAW);
  assert.equal(parsed.ok, true);
  if (!parsed.ok) return;
  const m = parsed.manifest;
  const providerFor = (model: string) => mockProvider(model, m.seed);
  const { results, logLines } = runBenchmark(m, providerFor, ROOT);
  assert.equal(results.length, planCells(m).length);
  assert.equal(logLines.length, results.length);
  for (const line of logLines) {
    assert.equal(line.includes(ROOT), false, "the raw log must not carry the repository path");
    const parsed = JSON.parse(line) as Record<string, unknown>;
    assert.equal(typeof parsed["task"], "string", "every log line must be valid JSON");
  }
  const summary = summarize(m, "mock", "sha256:test", results);
  assert.equal(summary.arms.length, m.controls.length);
  const noCatalog = summary.arms.find((a) => a.control === "no-catalog");
  assert.ok(noCatalog !== undefined);
  assert.equal(noCatalog.catalogBytes, 0, "the stock baseline places no catalog bytes");
  for (const arm of summary.arms) {
    assert.ok(arm.maxTotalTokens >= arm.medianTotalTokens);
    assert.ok(arm.medianTotalTokens >= arm.minTotalTokens);
    assert.ok(arm.passRate >= 0 && arm.passRate <= 1);
  }
  const problems = checkThresholds(m, summary);
  assert.deepEqual(problems, [], "the deterministic mock must meet the sanity floor");
});

test("catalog-upgrade gate refuses a hidden wrong answer and a missing cell", () => {
  const parsed = parseManifest(RAW);
  assert.equal(parsed.ok, true);
  if (!parsed.ok) return;
  const m = parsed.manifest;
  const providerFor = (model: string) => mockProvider(model, m.seed);
  const { results } = runBenchmark(m, providerFor, ROOT);
  const wrong = results.map((r, i) => (i === 0 ? { ...r, usage: { ...r.usage, hiddenWrongAnswers: 1 } } : r));
  const wrongSummary = summarize(m, "mock", "sha256:test", wrong);
  assert.ok(checkThresholds(m, wrongSummary).some((p) => p.includes("hidden wrong answers")));

  const short = summarize(m, "mock", "sha256:test", results.slice(1));
  assert.ok(checkThresholds(m, short).some((p) => p.includes("cells")));
});
