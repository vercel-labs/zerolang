import assert from "node:assert/strict";
import { dirname, join } from "node:path";
import { after, before, test } from "node:test";
import { fileURLToPath } from "node:url";

import { gnuBin, loadVerifiedExample, runBin, type LoadedExample } from "../../_harness.ts";

const DIR = dirname(fileURLToPath(import.meta.url));
const GNU_WHOAMI = gnuBin("whoami");

let example: LoadedExample;

before(() => {
  example = loadVerifiedExample(join(dirname(DIR), "src", "x86_64", "whoami.hex"), "whoami");
});

after(() => {
  example.cleanup();
});

test("whoami verifies as 601-byte static PIE ELF64 with dual-decoder agreement", () => {
  assert.equal(example.totalBytes, 601);
  assert.equal(example.codeBytes, 425);
});

test("whoami matches GNU whoami with no args and with --", () => {
  for (const args of [[], ["--"]]) {
    const ours = runBin(example.binPath, args);
    const gnu = runBin(GNU_WHOAMI, args);
    assert.equal(ours.status, gnu.status);
    assert.equal(ours.stdoutText, gnu.stdoutText);
    assert.equal(ours.stderrText, gnu.stderrText);
    assert.ok(ours.stdoutText.trim().length > 0);
  }
});

test("whoami ignores USER env override just like GNU whoami", () => {
  const env = { ...process.env, USER: "definitely-not-me", LOGNAME: "also-not-me" };
  const ours = runBin(example.binPath, [], { env });
  const gnu = runBin(GNU_WHOAMI, [], { env });
  assert.equal(ours.status, gnu.status);
  assert.equal(ours.stdoutText, gnu.stdoutText);
});

test("whoami rejects extra operands and invalid flags like GNU whoami", () => {
  for (const args of [["extra"], ["-x"], ["--", "extra"]]) {
    const ours = runBin(example.binPath, args);
    const gnu = runBin(GNU_WHOAMI, args);
    assert.equal(ours.status, gnu.status);
    assert.equal(ours.status, 1);
    assert.equal(ours.stdoutText, "");
    assert.ok(ours.stderrText.length > 0);
    assert.ok(gnu.stderrText.length > 0);
  }
});
