import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import {
  formatLeafCaseDetail,
  leafResultMatchesExpected,
  parseExpectedLeafInt,
} from "../src/host/runner.ts";
import { runCli } from "./harness.ts";

// x86-64 FNV-1a 64-bit hash of [rdi, rdi+rsi): offset basis 0xcbf29ce484222325, prime 0x100000001b3
const FNV1A_64_HEX =
  "48 b8 25 23 22 84 e4 9c f2 cb 48 85 f6 74 20 49 b9 b3 01 00 00 00 01 00 00 31 c9 44 0f b6 04 0f 4c 31 c0 49 0f af c1 48 ff c1 48 39 f1 72 ec c3";

test("parseExpectedLeafInt accepts full i64 and u64 decimal ranges and rejects out-of-range or non-decimal strings", () => {
  const fnvBasis = parseExpectedLeafInt("14695981039346656037\n");
  assert.deepEqual(fnvBasis, {
    text: "14695981039346656037",
    resultHex: "0xcbf29ce484222325",
    resultDec: "-3750763034362895579",
  });

  const fnvSigned = parseExpectedLeafInt("-3750763034362895579\n");
  assert.deepEqual(fnvSigned, {
    text: "-3750763034362895579",
    resultHex: "0xcbf29ce484222325",
    resultDec: "-3750763034362895579",
  });

  const maxU64 = parseExpectedLeafInt("18446744073709551615\n");
  assert.deepEqual(maxU64, {
    text: "18446744073709551615",
    resultHex: "0xffffffffffffffff",
    resultDec: "-1",
  });

  const minI64 = parseExpectedLeafInt("-9223372036854775808\n");
  assert.deepEqual(minI64, {
    text: "-9223372036854775808",
    resultHex: "0x8000000000000000",
    resultDec: "-9223372036854775808",
  });

  // Negative cases: overflow, underflow, non-decimal
  assert.equal(parseExpectedLeafInt("18446744073709551616\n"), null);
  assert.equal(parseExpectedLeafInt("-9223372036854775809\n"), null);
  assert.equal(parseExpectedLeafInt("0xcbf29ce484222325\n"), null);
  assert.equal(parseExpectedLeafInt("abc\n"), null);
  assert.equal(parseExpectedLeafInt(""), null);

  assert.equal(
    leafResultMatchesExpected("returned", "0xcbf29ce484222325", "-3750763034362895579", fnvBasis),
    true,
  );
  assert.equal(
    leafResultMatchesExpected("returned", "0xcbf29ce484222326", "-3750763034362895578", fnvBasis),
    false,
  );
  assert.match(
    formatLeafCaseDetail("returned", "0xcbf29ce484222325", "-3750763034362895579", fnvBasis, true),
    /returned 14695981039346656037/,
  );
});

test("zero write, zero test, and zero test --coverage accept full 64-bit unsigned and signed stdout cases on x86-64", () => {
  const dir = mkdtempSync(join(tmpdir(), "zerolang-u64-suite-"));
  try {
    const proj = join(dir, "fnv64");
    const leafFile = join(dir, "leaf.hex");
    const intentFile = join(dir, "intent.md");
    const testsFile = join(dir, "tests.json");
    writeFileSync(leafFile, FNV1A_64_HEX + "\n");
    writeFileSync(intentFile, "# Intent\n\nCompute 64-bit FNV-1a hash of stdin.\n");
    // FNV-1a 64-bit:
    //   "" -> 0xcbf29ce484222325 = 14695981039346656037 (u64) = -3750763034362895579 (i64)
    //   "a" -> 0xaf63dc4c8601ec8c = 12638187200555641996 (u64)
    //   "foobar" -> 0x85944171f73967e8 = 9625390261332436968 (u64)
    writeFileSync(
      testsFile,
      JSON.stringify(
        {
          cases: [
            { name: "empty_u64", stdin_hex: "", stdout: "14695981039346656037\n", exit: 0 },
            { name: "empty_i64", stdin_hex: "", stdout: "-3750763034362895579\n", exit: 0 },
            { name: "a_u64", stdin_hex: "61", stdout: "12638187200555641996\n", exit: 0 },
            { name: "foobar_u64", stdin_hex: "666f6f626172", stdout: "9625390261332436968\n", exit: 0 },
          ],
        },
        null,
        2,
      ) + "\n",
    );

    assert.equal(runCli(["new", proj, "--template", "elf64-pie"]).status, 0);
    const wr = runCli([
      "write",
      "--project",
      proj,
      "--range",
      "leaf_main",
      "--leaf-file",
      leafFile,
      "--intent-file",
      intentFile,
      "--tests-file",
      testsFile,
    ]);
    assert.equal(wr.status, 0, wr.stdout + wr.stderr);

    const tst = runCli(["test", "--project", proj]);
    assert.equal(tst.status, 0, tst.stdout + tst.stderr);
    const tstObj = JSON.parse(tst.stdout) as { ok: boolean; cases: { name: string; ok: boolean }[] };
    assert.equal(tstObj.ok, true);
    assert.equal(tstObj.cases.length, 4);

    // Coverage collection path must also accept full 64-bit u64/i64 cases!
    const covDir = join(dir, "cov");
    const cov = runCli(["test", "--project", proj, "--coverage", "--coverage-dir", covDir]);
    assert.equal(cov.status, 0, cov.stdout + cov.stderr);
    assert.equal((JSON.parse(cov.stdout) as { ok: boolean }).ok, true);

    // Negative: overflow value (> UINT64_MAX) must fail closed on write
    const projBad = join(dir, "bad_overflow");
    const badTests = join(dir, "bad_tests.json");
    writeFileSync(
      badTests,
      JSON.stringify({
        cases: [{ name: "overflow", stdin_hex: "", stdout: "18446744073709551616\n", exit: 0 }],
      }),
    );
    assert.equal(runCli(["new", projBad, "--template", "elf64-pie"]).status, 0);
    const badWr = runCli([
      "write",
      "--project",
      projBad,
      "--range",
      "leaf_main",
      "--leaf-file",
      leafFile,
      "--intent-file",
      intentFile,
      "--tests-file",
      badTests,
    ]);
    assert.equal(badWr.status, 1);
    assert.equal((JSON.parse(badWr.stdout) as { code: string }).code, "case-failed");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("zero write and zero test accept full 64-bit unsigned stdout cases on linux-aarch64", () => {
  const dir = mkdtempSync(join(tmpdir(), "zerolang-u64-arm64-"));
  try {
    const proj = join(dir, "arm64_u64");
    const leafFile = join(dir, "leaf.hex");
    const intentFile = join(dir, "intent.md");
    const testsFile = join(dir, "tests.json");
    // mov x0, #-1 (0xffffffffffffffff = 18446744073709551615); ret
    writeFileSync(leafFile, "; word-order: le32\n0000: 92800000 ; movn x0, #0\n0004: d65f03c0 ; ret\n");
    writeFileSync(intentFile, "# Intent\n\nReturn UINT64_MAX.\n");
    writeFileSync(
      testsFile,
      JSON.stringify({
        cases: [
          { name: "max_u64", stdin_hex: "", stdout: "18446744073709551615\n", exit: 0 },
          { name: "minus_one", stdin_hex: "", stdout: "-1\n", exit: 0 },
        ],
      }),
    );

    assert.equal(runCli(["new", proj, "--template", "elf64-pie-arm64"]).status, 0);
    const wr = runCli([
      "write",
      "--project",
      proj,
      "--range",
      "leaf_main",
      "--leaf-file",
      leafFile,
      "--intent-file",
      intentFile,
      "--tests-file",
      testsFile,
    ]);
    assert.equal(wr.status, 0, wr.stdout + wr.stderr);
    const tst = runCli(["test", "--project", proj]);
    assert.equal(tst.status, 0, tst.stdout + tst.stderr);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
