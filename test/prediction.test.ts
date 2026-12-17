/**
 * Prediction files: the documented formats parse, and a step the format does not
 * define refuses the file with `predict-invalid` before anything is executed.
 *
 * These cases live in their own file because they need no guest: parsing happens
 * before the run, so the same source runs wherever the suite runs.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { parsePrediction } from "../src/host/trace-diff.ts";
import { runCli } from "./harness.ts";

const VALID_BARE = '[{"offset":0,"rax":"0x0"},{"offset":5,"rax":"0x2a"}]';

test("a bare array prediction parses", () => {
  const steps = parsePrediction(VALID_BARE);
  assert.notEqual(steps, null);
  assert.equal((steps as unknown[]).length, 2);
});

test("a steps-object prediction parses", () => {
  const steps = parsePrediction('{"steps":' + VALID_BARE + "}");
  assert.notEqual(steps, null);
  assert.equal((steps as unknown[]).length, 2);
});

test("top-level fields other than steps are ignored", () => {
  const steps = parsePrediction('{"steps":' + VALID_BARE + ',"comment":"predicted by hand"}');
  assert.notEqual(steps, null);
  assert.equal((steps as unknown[]).length, 2);
});

test("a prediction with no step list is refused", () => {
  assert.equal(parsePrediction("not json"), null);
  assert.equal(parsePrediction("null"), null);
  assert.equal(parsePrediction('{"steps":"none"}'), null);
  assert.equal(parsePrediction('"a string"'), null);
});

test("a null step is refused in both formats", () => {
  assert.equal(parsePrediction("[null]"), null);
  assert.equal(parsePrediction('{"steps":[null]}'), null);
});

test("a step that is not an object is refused", () => {
  assert.equal(parsePrediction('["0"]'), null);
  assert.equal(parsePrediction("[0]"), null);
  assert.equal(parsePrediction("[true]"), null);
  assert.equal(parsePrediction("[[0]]"), null);
});

test("a step with no offset is refused", () => {
  assert.equal(parsePrediction('[{"rax":"0x0"}]'), null);
});

test("a step field that is not a non-empty string or finite number is refused", () => {
  assert.equal(parsePrediction('[{"offset":0,"rax":true}]'), null);
  assert.equal(parsePrediction('[{"offset":0,"rax":null}]'), null);
  assert.equal(parsePrediction('[{"offset":0,"rax":""}]'), null);
  assert.equal(parsePrediction('[{"offset":0,"rax":{}}]'), null);
  assert.equal(parsePrediction('[{"offset":0,"rax":[]}]'), null);
  assert.equal(parsePrediction('[{"offset":1e999}]'), null);
  assert.equal(parsePrediction('[{"offset":""}]'), null);
});

test("a step field the format does not define is refused", () => {
  assert.equal(parsePrediction('[{"offset":0,"bogus":1}]'), null);
  assert.equal(parsePrediction('[{"offset":0,"bogus":true}]'), null);
  assert.equal(parsePrediction('[{"offset":0,"__proto__":1}]'), null);
  assert.equal(parsePrediction('[{"offset":0,"RAX":"0x0"}]'), null);
});

test("trace-leaf refuses a null step with predict-invalid on the command line", () => {
  const dir = mkdtempSync(join(tmpdir(), "zerolang-prediction-"));
  const predictPath = join(dir, "prediction.json");
  writeFileSync(predictPath, "[null]\n");
  const result = runCli(["trace-leaf", "--code-hex", "b82a000000c3", "--predict", predictPath]);
  rmSync(dir, { recursive: true, force: true });
  assert.equal(result.status, 2);
  assert.match(result.stderr, /predict-invalid/);
});

test("trace-leaf refuses an unknown step field with predict-invalid on the command line", () => {
  const dir = mkdtempSync(join(tmpdir(), "zerolang-prediction-"));
  const predictPath = join(dir, "prediction.json");
  writeFileSync(predictPath, '{"steps":[{"offset":0,"rx":"0x0"}]}\n');
  const result = runCli(["trace-leaf", "--code-hex", "b82a000000c3", "--predict", predictPath]);
  rmSync(dir, { recursive: true, force: true });
  assert.equal(result.status, 2);
  assert.match(result.stderr, /predict-invalid/);
});
