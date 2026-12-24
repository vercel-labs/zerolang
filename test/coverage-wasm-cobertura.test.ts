/**
 * Positive and negative tests for WebAssembly (`wasm32` and `wasm64`) coverage collection
 * (`if`, `br_if`, `br_table` selector arms, `select`, and true call entries via `onCall`),
 * literal wasm test cases (`zero coverage --wasm --cases`), wasm fuzz coverage, and
 * Cobertura (`coverage-04.dtd`) XML export (`zero coverage export --format cobertura`).
 */
import assert from "node:assert/strict";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import { sanitizeListingFilename } from "../src/coverage/lcov.ts";
import { KEY_PATH_ENV } from "../src/receipt/key.ts";
import { runCli } from "./harness.ts";

// Verified wasm32 module exporting `dispatch(i32) -> i32` using `br_table` (3 arms: 0, 1, default=2):
// (func (export "dispatch") (param i32) (result i32)
//   (block $b2
//     (block $b1
//       (block $b0
//         (local.get 0)
//         (br_table $b0 $b1 $b2))
//       (return (i32.const 10)))
//     (return (i32.const 20)))
//   (i32.const 30))
const WASM32_BR_TABLE = Uint8Array.from([
  0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
  // Type section: (i32) -> i32
  0x01, 0x06, 0x01, 0x60, 0x01, 0x7f, 0x01, 0x7f,
  // Function section: 1 func of type 0
  0x03, 0x02, 0x01, 0x00,
  // Export section: "dispatch" -> func 0
  0x07, 0x0c, 0x01, 0x08, 0x64, 0x69, 0x73, 0x70, 0x61, 0x74, 0x63, 0x68, 0x00, 0x00,
  // Code section: 1 body (len 26)
  0x0a, 0x1c, 0x01, 0x1a, 0x00,
  0x02, 0x40, // block $b2
  0x02, 0x40, // block $b1
  0x02, 0x40, // block $b0
  0x20, 0x00, // local.get 0
  0x0e, 0x02, 0x00, 0x01, 0x02, // br_table 0 1 2
  0x0b, // end $b0
  0x41, 0x0a, 0x0f, // i32.const 10; return
  0x0b, // end $b1
  0x41, 0x14, 0x0f, // i32.const 20; return
  0x0b, // end $b2
  0x41, 0x1e, // i32.const 30
  0x0b, // end func
]);

// Verified wasm64 (memory64) module exporting `countup(i32, i32) -> i32` with certified monotone
// `br_if` loop, `if`, and `select`:
// (memory i64 1 1)
// (func (export "countup") (param i32 i32) (result i32)
//   (block $exit
//     (loop $L
//       (local.get 0) (local.get 1) (i32.ge_u) (br_if $exit)
//       (local.get 0) (i32.const 1) (i32.add) (local.set 0)
//       (br $L)))
//   (local.get 0) (i32.const 0) (i32.gt_u) (if (then (nop)))
//   (i32.const 7) (i32.const 9) (local.get 0) (i32.eqz) (select))
const WASM64_COUNTUP = Uint8Array.from([
  0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
  // Type section: (i32, i32) -> i32
  0x01, 0x07, 0x01, 0x60, 0x02, 0x7f, 0x7f, 0x01, 0x7f,
  // Function section: 1 func of type 0
  0x03, 0x02, 0x01, 0x00,
  // Memory section: flags=0x05 (memory64 + max), min=1, max=1
  0x05, 0x04, 0x01, 0x05, 0x01, 0x01,
  // Export section: "countup" -> func 0
  0x07, 0x0b, 0x01, 0x07, 0x63, 0x6f, 0x75, 0x6e, 0x74, 0x75, 0x70, 0x00, 0x00,
  // Code section: 1 body (len 41 = 0x29, section len 43 = 0x2b)
  0x0a, 0x2b, 0x01, 0x29, 0x00,
  0x02, 0x40, // block $exit
  0x03, 0x40, // loop $L
  0x20, 0x00, 0x20, 0x01, 0x4f, // local.get 0; local.get 1; i32.ge_u
  0x0d, 0x01, // br_if $exit
  0x20, 0x00, 0x41, 0x01, 0x6a, 0x21, 0x00, // local.set 0 (local.get 0 + 1)
  0x0c, 0x00, // br $L
  0x0b, // end loop
  0x0b, // end block
  0x20, 0x00, 0x41, 0x00, 0x4b, // local.get 0; i32.const 0; i32.gt_u
  0x04, 0x40, 0x01, 0x0b, // if (nop) end
  0x41, 0x07, 0x41, 0x09, 0x20, 0x00, 0x45, 0x1b, // i32.const 7; i32.const 9; i32.eqz(local 0); select
  0x0b, // end func
]);

const ARM64_COUNT_NL_HEX =
  "020080d2 e10000b4 03144038 7f280071 41000054 42040091 210400f1 61ffff54 e00302aa c0035fd6";

function withTempKey<T>(fn: (work: string) => T): T {
  const work = mkdtempSync(join(tmpdir(), "zerolang-cov-wasm-"));
  const keyFile = join(work, "eval.key");
  const prev = process.env[KEY_PATH_ENV];
  process.env[KEY_PATH_ENV] = keyFile;
  try {
    return fn(work);
  } finally {
    if (prev === undefined) delete process.env[KEY_PATH_ENV];
    else process.env[KEY_PATH_ENV] = prev;
    rmSync(work, { recursive: true, force: true });
  }
}

test("wasm32 literal cases track exact br_table selector arms, true entry hits, and Cobertura XML export", () => {
  withTempKey((work) => {
    const wasmPath = join(work, "dispatch.wasm");
    writeFileSync(wasmPath, WASM32_BR_TABLE);

    // Hit only arms 0 and 2 (leaving arm 1 -> 20 uncovered!)
    const partialCases = join(work, "partial-cases.json");
    writeFileSync(
      partialCases,
      JSON.stringify({
        cases: [
          { name: "arm0", invoke: "dispatch", args: ["i32:0"], expect: ["i32:10"] },
          { name: "arm_default", invoke: "dispatch", args: ["i32:99"], expect: ["i32:30"] },
        ],
      }),
      "utf8",
    );

    const partialRep = runCli(["coverage", "--wasm", wasmPath, "--cases", partialCases, "--require-sealed"]);
    assert.equal(partialRep.status, 0, partialRep.stderr || partialRep.stdout);
    const pJson = JSON.parse(partialRep.stdout) as {
      ok: boolean;
      target: string;
      selector_mode: string;
      summary: { branches: { covered: number; total: number }; routines: { covered: number; total: number } };
      routines: { entry_hits: number }[];
    };
    assert.equal(pJson.ok, true);
    assert.equal(pJson.target, "wasm32-core");
    assert.equal(pJson.selector_mode, "selector-arms");
    assert.equal(pJson.summary.branches.total, 3);
    assert.equal(pJson.summary.branches.covered, 2);
    assert.equal(pJson.summary.routines.covered, 1);
    assert.equal(pJson.routines[0]!.entry_hits, 2);

    // Gate requiring 100% branch coverage fails closed with cov-below-min
    const failGate = runCli(["coverage", "--wasm", wasmPath, "--cases", partialCases, "--min-branches", "100"]);
    assert.equal(failGate.status, 1);
    assert.equal((JSON.parse(failGate.stdout) as { code: string }).code, "cov-below-min");

    // Full cases hit all 3 selector arms and export valid Cobertura XML!
    const fullCases = join(work, "full-cases.json");
    writeFileSync(
      fullCases,
      JSON.stringify({
        cases: [
          { name: "arm0", invoke: "dispatch", args: ["i32:0"], expect: ["i32:10"] },
          { name: "arm1", invoke: "dispatch", args: ["i32:1"], expect: ["i32:20"] },
          { name: "arm_default", invoke: "dispatch", args: ["i32:5"], expect: ["i32:30"] },
        ],
      }),
      "utf8",
    );
    const cobPath = join(work, "wasm-cobertura.xml");
    const cobRes = runCli([
      "coverage",
      "--wasm",
      wasmPath,
      "--cases",
      fullCases,
      "--min",
      "100",
      "--min-branches",
      "100",
      "--format",
      "cobertura",
      "-o",
      cobPath,
    ]);
    assert.equal(cobRes.status, 0, cobRes.stderr || cobRes.stdout);
    const xml = readFileSync(cobPath, "utf8");
    assert.ok(xml.includes('<!DOCTYPE coverage SYSTEM "http://cobertura.sourceforge.net/xml/coverage-04.dtd">'));
    assert.ok(xml.includes('line-rate="1.0000"'));
    assert.ok(xml.includes('branch-rate="1.0000"'));
    assert.ok(xml.includes('branches-covered="3" branches-valid="3"'));
  });
});

test("wasm64 (memory64) literal cases track if, br_if, select, and true entry_hits without loop double-counting", () => {
  withTempKey((work) => {
    const wasm64Path = join(work, "countup64.wasm");
    writeFileSync(wasm64Path, WASM64_COUNTUP);
    const casesPath = join(work, "cases64.json");
    writeFileSync(
      casesPath,
      JSON.stringify({
        cases: [
          // 1 invocation looping 3 times: entry_hits MUST be 1 (not 3!), hits br_if(fallthrough + taken), if(taken), select(false -> 9)
          { name: "count3", invoke: "countup", args: ["i32:0", "i32:3"], expect: ["i32:9"] },
        ],
      }),
      "utf8",
    );

    const res = runCli([
      "coverage",
      "--wasm",
      wasm64Path,
      "--target",
      "wasm64-core",
      "--cases",
      casesPath,
      "--require-sealed",
    ]);
    assert.equal(res.status, 0, res.stderr || res.stdout);
    const json = JSON.parse(res.stdout) as {
      ok: boolean;
      target: string;
      summary: { branches: { covered: number; total: number } };
      routines: { entry_hits: number }[];
    };
    assert.equal(json.ok, true);
    assert.equal(json.target, "wasm64-core");
    // 3 branch instructions (if, br_if, select) = 6 arms; count3 hits if-taken, br_if-taken, br_if-fallthrough, select-true = 4/6
    assert.equal(json.summary.branches.total, 6);
    assert.equal(json.summary.branches.covered, 4);
    // Crucial: loop iterated 3 times, yet onCall entry_hits is strictly 1!
    assert.equal(json.routines[0]!.entry_hits, 1);

    // Failing case refuses cleanly with case-failed
    const badCases = join(work, "bad-cases64.json");
    writeFileSync(
      badCases,
      JSON.stringify({ cases: [{ name: "wrong", invoke: "countup", args: ["i32:0", "i32:2"], expect: ["i32:999"] }] }),
      "utf8",
    );
    const badRes = runCli(["coverage", "--wasm", wasm64Path, "--target", "wasm64-core", "--cases", badCases]);
    assert.equal(badRes.status, 1);
    assert.equal((JSON.parse(badRes.stdout) as { code: string }).code, "case-failed");
  });
});

test("zero coverage export --format cobertura works on native AArch64 projects", () => {
  withTempKey((work) => {
    const projDir = join(work, "arm64-cob");
    const testsPath = join(work, "tests.json");
    writeFileSync(
      testsPath,
      JSON.stringify({ cases: [{ name: "no_nl", stdin_hex: "6162", stdout: "0\n", exit: 0 }] }),
      "utf8",
    );
    assert.equal(
      runCli([
        "new",
        projDir,
        "--template",
        "elf64-pie-arm64",
        "--leaf",
        ARM64_COUNT_NL_HEX,
        "--tests-file",
        testsPath,
      ]).status,
      0,
    );
    const covDir = join(work, "cov");
    assert.equal(runCli(["test", "--project", projDir, "--coverage", "--coverage-dir", covDir]).status, 0);

    const xmlPath = join(work, "arm64-cobertura.xml");
    const cobListingDir = join(work, "cob-listings");
    const exp = runCli([
      "coverage",
      "export",
      "--project",
      projDir,
      "--counters",
      covDir,
      "--format",
      "cobertura",
      "--listing-dir",
      cobListingDir,
      "-o",
      xmlPath,
    ]);
    assert.equal(exp.status, 0, exp.stderr || exp.stdout);
    const xml = readFileSync(xmlPath, "utf8");
    assert.ok(xml.includes('lines-covered="9" lines-valid="10"'));
    assert.ok(xml.includes('branches-covered="4" branches-valid="6"'));
    assert.ok(xml.includes('condition-coverage="'));

    // Regression (PR #758): Cobertura without --source writes real injective .hex listing files in --listing-dir
    // and emits the real listing path in <class filename="...">.
    const expectedListingName = sanitizeListingFilename("leaf_main");
    const expectedListingPath = join(cobListingDir, expectedListingName);
    assert.equal(existsSync(expectedListingPath), true);
    assert.ok(xml.includes(expectedListingName));
    assert.ok(!xml.includes('filename="listings/leaf_main.hex"'));

    // Security regression: Cobertura export refuses a symlink planted in --listing-dir!
    const symListingDir = join(work, "sym-cob-listings");
    mkdirSync(symListingDir, { recursive: true });
    const outsideVictim = join(work, "victim.txt");
    writeFileSync(outsideVictim, "UNTOUCHED\n", "utf8");
    symlinkSync(outsideVictim, join(symListingDir, expectedListingName));
    const symExp = runCli([
      "coverage",
      "export",
      "--project",
      projDir,
      "--counters",
      covDir,
      "--format",
      "cobertura",
      "--listing-dir",
      symListingDir,
      "-o",
      join(work, "sym-cob.xml"),
    ]);
    assert.equal(symExp.status, 1);
    assert.equal((JSON.parse(symExp.stdout) as { code: string }).code, "cov-write-failed");
    assert.equal(readFileSync(outsideVictim, "utf8"), "UNTOUCHED\n");
  });
});

test("security regression: wasm export names with newlines/control chars cannot inject LCOV/Cobertura/JSON records, and func_N collisions cannot satisfy 100% routine gate", () => {
  withTempKey((work) => {
    // 1. Wasm module exporting func 0 with an adversarial name containing `\nDA:1,999\nFNDA:999,fake`
    const evilName = "evil\nDA:1,999\nFNDA:999,fake";
    const evilBytes = Buffer.from(evilName, "utf8");
    const exportSecLen = 1 + 1 + evilBytes.length + 2;
    const wasmEvil = Uint8Array.from([
      0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
      0x01, 0x05, 0x01, 0x60, 0x00, 0x01, 0x7f, // () -> i32
      0x03, 0x02, 0x01, 0x00, // 1 func
      0x07, exportSecLen, 0x01, evilBytes.length, ...evilBytes, 0x00, 0x00,
      0x0a, 0x06, 0x01, 0x04, 0x00, 0x41, 0x2a, 0x0b, // i32.const 42; end
    ]);
    const evilPath = join(work, "evil-export.wasm");
    writeFileSync(evilPath, wasmEvil);
    const evilCases = join(work, "evil-cases.json");
    writeFileSync(
      evilCases,
      JSON.stringify({ cases: [{ name: "c1", invoke: evilName, args: [], expect: ["i32:42"] }] }),
      "utf8",
    );

    // JSON report must have zero control chars in range_id
    const evilJsonRes = runCli(["coverage", "--wasm", evilPath, "--cases", evilCases]);
    assert.equal(evilJsonRes.status, 0, evilJsonRes.stderr || evilJsonRes.stdout);
    const evilJson = JSON.parse(evilJsonRes.stdout) as { routines: { range_id: string }[] };
    assert.equal(/[\x00-\x1f\x7f]/.test(evilJson.routines[0]!.range_id), false);

    // LCOV export must have ZERO injected DA:1,999 or FNDA:999,fake lines!
    const evilInfo = join(work, "evil.info");
    const evilLcovRes = runCli([
      "coverage",
      "--wasm",
      evilPath,
      "--cases",
      evilCases,
      "--format",
      "lcov",
      "-o",
      evilInfo,
    ]);
    assert.equal(evilLcovRes.status, 0, evilLcovRes.stderr || evilLcovRes.stdout);
    const lcovLines = readFileSync(evilInfo, "utf8").split("\n");
    assert.equal(lcovLines.includes("DA:1,999"), false);
    assert.equal(lcovLines.includes("FNDA:999,fake"), false);

    // Cobertura XML export must have ZERO raw control characters!
    const evilCob = join(work, "evil-cob.xml");
    const evilCobRes = runCli([
      "coverage",
      "--wasm",
      evilPath,
      "--cases",
      evilCases,
      "--format",
      "cobertura",
      "-o",
      evilCob,
    ]);
    assert.equal(evilCobRes.status, 0, evilCobRes.stderr || evilCobRes.stdout);
    const cobXml = readFileSync(evilCob, "utf8");
    assert.equal(cobXml.includes("DA:1,999\n"), false);
    assert.equal(cobXml.includes("_x0a_"), true);

    // 2. Wasm module with 2 functions where func 0 is exported as "func_1" (colliding with unexported func 1's default name!):
    // Calling only func 0 MUST report 1/2 routines covered and FAIL --min-routines 100!
    const fn1Name = Buffer.from("func_1", "utf8");
    const wasmCollide = Uint8Array.from([
      0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
      0x01, 0x05, 0x01, 0x60, 0x00, 0x01, 0x7f, // () -> i32
      0x03, 0x03, 0x02, 0x00, 0x00, // 2 funcs of type 0
      0x07, 1 + 1 + fn1Name.length + 2, 0x01, fn1Name.length, ...fn1Name, 0x00, 0x00, // export "func_1" -> func 0
      0x0a, 0x0b, 0x02,
      0x04, 0x00, 0x41, 0x01, 0x0b, // func 0: i32.const 1
      0x04, 0x00, 0x41, 0x02, 0x0b, // func 1 (unexported): i32.const 2
    ]);
    const collidePath = join(work, "collide.wasm");
    writeFileSync(collidePath, wasmCollide);
    const collideCases = join(work, "collide-cases.json");
    writeFileSync(
      collideCases,
      JSON.stringify({ cases: [{ name: "call0", invoke: "func_1", args: [], expect: ["i32:1"] }] }),
      "utf8",
    );

    const collideGate = runCli([
      "coverage",
      "--wasm",
      collidePath,
      "--cases",
      collideCases,
      "--min-routines",
      "100",
    ]);
    assert.equal(collideGate.status, 1, collideGate.stdout);
    const collideJson = JSON.parse(collideGate.stdout) as {
      code: string;
      summary: { routines: { covered: number; total: number } };
      routines: { range_id: string; entry_hits: number }[];
    };
    assert.equal(collideJson.code, "cov-below-min");
    assert.equal(collideJson.summary.routines.total, 2);
    assert.equal(collideJson.summary.routines.covered, 1);
    assert.equal(collideJson.routines.length, 2);
    assert.notEqual(collideJson.routines[0]!.range_id, collideJson.routines[1]!.range_id);

    // 3. Regression (PR #758): default `zero fuzz --project <wasm-project> --coverage` without
    // --coverage-dir writes to the evaluator-owned coverage root outside the project tree
    // (never <project>/.zero-coverage) so helperless hosts succeed cleanly!
    const wasmProj = join(work, "wasm-fuzz-default-proj");
    mkdirSync(join(wasmProj, "tests"), { recursive: true });
    writeFileSync(join(wasmProj, "app"), wasmCollide);
    writeFileSync(join(wasmProj, "intent.md"), "# wasm fuzz default dir test\n", "utf8");
    writeFileSync(join(wasmProj, "tests", "public.json"), JSON.stringify({ cases: [] }), "utf8");
    writeFileSync(
      join(wasmProj, "project.json"),
      JSON.stringify({
        schema: "zerolang-project-v1",
        target: "wasm32-core",
        abi: "zerolang-wasm32-leaf-v1",
        ranges: [{ range_id: "fn0", file_offset: 0, capacity: 128, used_length: wasmCollide.length, allowed_edges: [] }],
      }),
      "utf8",
    );
    const fuzzDef = runCli(["fuzz", "--project", wasmProj, "--iterations", "3", "--seed", "1", "--coverage"]);
    assert.equal(fuzzDef.status, 0, fuzzDef.stderr || fuzzDef.stdout);
    const fuzzDefJson = JSON.parse(fuzzDef.stdout) as { coverage_file?: string };
    assert.ok(typeof fuzzDefJson.coverage_file === "string" && fuzzDefJson.coverage_file.length > 0);
    assert.equal(fuzzDefJson.coverage_file.startsWith(wasmProj + "/"), false);
  });
});
