import assert from "node:assert/strict";
import { after, before, test } from "node:test";
import { join } from "node:path";

import { loadVerifiedExample, runBin, type LoadedExample } from "../../_harness.ts";

let example: LoadedExample;

before(() => {
  example = loadVerifiedExample(join(import.meta.dirname, "..", "src", "x86_64", "kv4.hex"), "kv4");
});

after(() => {
  example?.cleanup();
});

function check(input: string | Buffer, expected: string): void {
  const result = runBin(example.binPath, [], { input });
  assert.equal(result.signal, null);
  assert.equal(result.status, 0);
  assert.equal(result.stderrText, "");
  assert.equal(result.stdoutText, expected);
}

test("kv4 replaces in place, deletes and stops at QUIT", () => {
  check("", "");
  check(
    "GET USER\nPUT USER JOHN\nPUT CITY PUNE\nPUT USER JANE\nGET USER\nDELETE USER\nGET CITY\nGET USER\nDELETE USER\nQUIT\nGET CITY\n",
    "MISS\nOK\nOK\nOK\nVALUE JANE\nOK\nVALUE PUNE\nMISS\nMISS\n",
  );
  check("GET CITY", "MISS\n");
});

test("kv4 preserves field spaces and case with CRLF and a final unterminated line", () => {
  check("PUT  a ~  x  \r\nGET  A ~\r\nGET  a ~\r\nPUT          \r\nGET     ", "OK\nMISS\nVALUE  x  \nOK\nVALUE     \n");
});

test("kv4 rejects invalid lines without changing records or losing the next command", () => {
  const invalid = [
    "", "exit", "PUT ABCD abc", "PUT ABCD abcde", "PUT ABCD:abcd", "PUT ABCD abc\x7f",
    "PUT ABCD \x80abc", "GET ABC\0", "GET ABCD ", "DELETE ABC", "DELEXX ABCD", "X".repeat(4096),
  ];
  const input = Buffer.from(`PUT ABCD GOOD\n${invalid.join("\n")}\nGET ABCD\nGET ABCD\r`, "latin1");
  check(input, `OK\n${"ERR\n".repeat(invalid.length)}VALUE GOOD\nERR\n`);
});

test("kv4 matches a Map through overflow, replacement, compaction and reuse", () => {
  const records = new Map<string, string>();
  const commands: string[] = [];
  const replies: string[] = [];
  const keys = Array.from({ length: 129 }, (_, i) => String(i).padStart(4, "0"));
  function put(key: string, value: string): void {
    commands.push(`PUT ${key} ${value}`);
    if (!records.has(key) && records.size === 128) {
      replies.push("FULL");
    } else {
      records.set(key, value);
      replies.push("OK");
    }
  }
  function readAll(): void {
    for (const key of keys) {
      commands.push(`GET ${key}`);
      replies.push(records.has(key) ? `VALUE ${records.get(key)}` : "MISS");
    }
  }
  for (const key of keys) put(key, key);
  put("0127", "EDIT");
  readAll();
  for (const key of ["0000", "0127", "0127", "0064"]) {
    commands.push(`DELETE ${key}`);
    replies.push(records.delete(key) ? "OK" : "MISS");
  }
  for (const key of ["0128", "0064", "0127", "0000"]) put(key, "BACK");
  readAll();
  check(commands.join("\n"), replies.join("\n") + "\n");
});
