import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { dirname, join } from "node:path";
import { after, before, test } from "node:test";
import { fileURLToPath } from "node:url";

import { gnuBin, loadVerifiedExample, type LoadedExample } from "../../_harness.ts";

const DIR = dirname(fileURLToPath(import.meta.url));
const GNU_YES = gnuBin("yes");

let example: LoadedExample;

before(() => {
  example = loadVerifiedExample(join(dirname(DIR), "src", "x86_64", "yes.hex"), "yes");
});

after(() => {
  example.cleanup();
});

async function readPrefix(bin: string, args: readonly string[], byteLimit: number): Promise<string> {
  return await new Promise((resolve, reject) => {
    const child = spawn(bin, args, { stdio: ["ignore", "pipe", "pipe"] });
    const chunks: Buffer[] = [];
    let total = 0;
    let settled = false;
    child.stdout.on("data", (chunk: Buffer) => {
      if (settled) return;
      chunks.push(chunk);
      total += chunk.length;
      if (total >= byteLimit) {
        settled = true;
        child.kill("SIGPIPE");
        resolve(Buffer.concat(chunks).subarray(0, byteLimit).toString("utf8"));
      }
    });
    child.on("error", reject);
    child.on("close", () => {
      if (!settled) {
        settled = true;
        resolve(Buffer.concat(chunks).subarray(0, byteLimit).toString("utf8"));
      }
    });
  });
}

test("yes verifies as 352-byte static PIE ELF64 with dual-decoder agreement", () => {
  assert.equal(example.totalBytes, 352);
  assert.equal(example.codeBytes, 176);
});

test("yes with no args matches GNU yes", async () => {
  const ours = await readPrefix(example.binPath, [], 200);
  const gnu = await readPrefix(GNU_YES, [], 200);
  assert.equal(ours, gnu);
  assert.equal(ours.slice(0, 6), "y\ny\ny\n");
});

test("yes with single arg matches GNU yes", async () => {
  const ours = await readPrefix(example.binPath, ["hello"], 200);
  const gnu = await readPrefix(GNU_YES, ["hello"], 200);
  assert.equal(ours, gnu);
});

test("yes with multiple args matches GNU yes", async () => {
  const ours = await readPrefix(example.binPath, ["foo", "bar", "baz"], 200);
  const gnu = await readPrefix(GNU_YES, ["foo", "bar", "baz"], 200);
  assert.equal(ours, gnu);
});

test("yes with empty string args matches GNU yes", async () => {
  for (const args of [[""], ["", ""], ["a", "", "b"]]) {
    const ours = await readPrefix(example.binPath, args, 100);
    const gnu = await readPrefix(GNU_YES, args, 100);
    assert.equal(ours, gnu);
  }
});

test("yes honors -- end-of-options marker like GNU yes", async () => {
  for (const args of [["--"], ["--", "hello"], ["--", "-x", "--foo"]]) {
    const ours = await readPrefix(example.binPath, args, 100);
    const gnu = await readPrefix(GNU_YES, args, 100);
    assert.equal(ours, gnu);
  }
});
