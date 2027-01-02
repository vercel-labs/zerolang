/**
 * Tests for `zero profile --wasm` (`src/wasm/profile.ts`) and `zero fuzz --wasm`
 * (`src/wasm/fuzz.ts`) running on the built-in stepping interpreter with fuel, timeout,
 * and linear-memory caps. Runs under both Node and `ZERO_BIN=dist/zero`.
 */
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, rmSync, symlinkSync, truncateSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import { parseHexWithMap } from "../src/verify/source-map.ts";
import {
  WASM_TEMPLATES,
  materializeWasmTemplate,
  profileWasmModule,
  runWasmFuzz,
} from "../src/wasm/index.ts";
import { ROOT, runCli } from "./harness.ts";

function fresh(): string {
  return mkdtempSync(join(tmpdir(), "zerolang-wasm-prof-fuzz-"));
}

function uleb(n: number): number[] {
  const out: number[] = [];
  let v = n >>> 0;
  do {
    let b = v & 0x7f;
    v >>>= 7;
    if (v !== 0) b |= 0x80;
    out.push(b);
  } while (v !== 0);
  return out;
}

function sec(id: number, payload: readonly number[]): number[] {
  return [id, ...uleb(payload.length), ...payload];
}

function str(s: string): number[] {
  const b = Buffer.from(s, "utf8");
  const arr: number[] = [];
  for (let i = 0; i < b.length; i++) arr.push(b[i] as number);
  return [...uleb(arr.length), ...arr];
}

function funcType(params: readonly number[], results: readonly number[]): number[] {
  return [0x60, ...uleb(params.length), ...params, ...uleb(results.length), ...results];
}

function codeBody(locals: readonly (readonly [number, number])[], body: readonly number[]): number[] {
  const payload: number[] = [...uleb(locals.length)];
  for (const [count, vt] of locals) {
    payload.push(...uleb(count), vt);
  }
  payload.push(...body, 0x0b);
  return [...uleb(payload.length), ...payload];
}

function wasm(...sections: (readonly number[])[]): Uint8Array {
  const out: number[] = [0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];
  for (const s of sections) {
    for (let i = 0; i < s.length; i++) out.push(s[i] as number);
  }
  return new Uint8Array(out);
}

const I32 = 0x7f;

/** Byte-sum loop over `(ptr: i32, len: i32) -> i32`, calling helper `add_one` per byte. */
function buildLoopSumModule(): Uint8Array {
  return wasm(
    sec(1, [
      2,
      ...funcType([I32, I32], [I32]), // type 0
      ...funcType([I32], [I32]),      // type 1
    ]),
    sec(3, [2, 1, 0]),                // func 0 = helper(x)->x+1, func 1 = sum(ptr,len)->i32
    sec(5, [1, 0x01, 1, 1]),
    sec(7, [1, ...str("sum"), 0x00, 1]),
    sec(10, [
      2,
      ...codeBody([], [0x20, 0x00, 0x41, 0x01, 0x6a]),
      ...codeBody([[2, I32]], [
        0x02, 0x40,
          0x03, 0x40,
            0x20, 0x02, 0x20, 0x01, 0x4f,       // i >=u len
            0x0d, 0x01,                         // br_if exit
            0x20, 0x00, 0x20, 0x02, 0x6a,       // ptr + i
            0x2d, 0x00, 0x00,                   // i32.load8_u
            0x10, 0x00,                         // call helper
            0x20, 0x03, 0x6a, 0x21, 0x03,       // acc += helper(b)
            0x20, 0x02, 0x41, 0x01, 0x6a, 0x21, 0x02, // i += 1
            0x0c, 0x00,                         // br loop
          0x0b,
        0x0b,
        0x20, 0x03,
      ]),
    ]),
  );
}

/** Module that traps with `unreachable` whenever any input byte equals 0x2a (`*`). */
function buildTrapOnStarModule(): Uint8Array {
  return wasm(
    sec(1, [1, ...funcType([I32, I32], [I32])]),
    sec(3, [1, 0]),
    sec(5, [1, 0x01, 1, 1]),
    sec(7, [1, ...str("scan"), 0x00, 0]),
    sec(10, [
      1,
      ...codeBody([[1, I32]], [
        0x02, 0x40,
          0x03, 0x40,
            0x20, 0x02, 0x20, 0x01, 0x4f, // i >=u len
            0x0d, 0x01,
            0x20, 0x00, 0x20, 0x02, 0x6a, // ptr + i
            0x2d, 0x00, 0x00,             // i32.load8_u
            0x41, 0x2a, 0x46,             // byte == 0x2a ('*')
            0x04, 0x40,
              0x00,                       // unreachable!
            0x0b,
            0x20, 0x02, 0x41, 0x01, 0x6a, 0x21, 0x02,
            0x0c, 0x00,
          0x0b,
        0x0b,
        0x20, 0x01,
      ]),
    ]),
  );
}

/** Infinite loop module for testing fuel and timeout caps. */
function buildInfiniteLoopModule(): Uint8Array {
  return wasm(
    sec(1, [1, ...funcType([I32, I32], [I32])]),
    sec(3, [1, 0]),
    sec(5, [1, 0x01, 1, 1]),
    sec(7, [1, ...str("spin"), 0x00, 0]),
    sec(10, [1, ...codeBody([], [0x03, 0x40, 0x0c, 0x00, 0x0b, 0x41, 0x00])]),
  );
}

/** Oversized memory module (4 pages = 256 KiB) for testing --max-memory caps. */
function buildBigMemModule(): Uint8Array {
  return wasm(
    sec(1, [1, ...funcType([], [])]),
    sec(3, [1, 0]),
    sec(5, [1, 0x01, 4, 4]),
    sec(7, [1, ...str("noop"), 0x00, 0]),
    sec(10, [1, ...codeBody([], [])]),
  );
}

test("zero profile --wasm counts hot functions, opcodes, offsets, source lines, and enforces fuel, timeout, and memory caps", () => {
  const dir = fresh();
  const sumBytes = buildLoopSumModule();
  const sumPath = join(dir, "sum.wasm");
  writeFileSync(sumPath, sumBytes);

  const hexLines: string[] = [];
  for (let i = 0; i < sumBytes.length; i++) {
    hexLines.push(i.toString(16).padStart(4, "0") + ": " + (sumBytes[i] as number).toString(16).padStart(2, "0") + " ; off_" + String(i));
  }
  const srcPath = join(dir, "sum.hex");
  writeFileSync(srcPath, hexLines.join("\n") + "\n");

  const cli = runCli([
    "profile",
    "--wasm", sumPath,
    "--stdin-hex", "0102030405060708",
    "--source", srcPath,
    "--top", "8",
  ]);
  assert.equal(cli.status, 0, cli.stdout + cli.stderr);
  const report = JSON.parse(cli.stdout) as {
    ok: boolean;
    code: string;
    steps: number;
    fuelConsumed: number;
    memoryReads: number;
    peakMemoryBytes: number;
    functions: { funcIndex: number; calls: number; steps: number }[];
    opcodes: { mnemonic: string; steps: number }[];
    hotOffsets: { byteOffset: number; source: { line: number } | null }[];
  };
  assert.equal(report.ok, true);
  assert.equal(report.code, "profiled");
  assert.ok(report.steps > 50);
  assert.equal(report.fuelConsumed, report.steps);
  assert.equal(report.memoryReads, 8);
  assert.equal(report.peakMemoryBytes, 65536);
  const helperEntry = report.functions.find((f) => f.funcIndex === 0);
  assert.ok(helperEntry !== undefined && helperEntry.calls === 8, "helper called 8 times");
  assert.ok(report.opcodes.length > 0 && report.opcodes.length <= 8);
  assert.ok(report.hotOffsets[0]?.source !== null, "hot offset maps back to source line");

  // Fuel cap stops infinite loop cleanly (exit 1, code out-of-fuel).
  const spinPath = join(dir, "spin.wasm");
  writeFileSync(spinPath, buildInfiniteLoopModule());
  const fuelCli = runCli([
    "profile",
    "--wasm", spinPath,
    "--arg", "i32:0",
    "--arg", "i32:0",
    "--fuel", "40",
  ]);
  assert.equal(fuelCli.status, 1);
  const fuelRep = JSON.parse(fuelCli.stdout) as { ok: boolean; code: string; fuelConsumed: number };
  assert.equal(fuelRep.ok, false);
  assert.equal(fuelRep.code, "out-of-fuel");
  assert.equal(fuelRep.fuelConsumed, 40);

  // Timeout cap stops infinite loop cleanly (exit 1, code timeout).
  const timeoutRep = profileWasmModule(buildInfiniteLoopModule(), "spin.wasm", {
    args: [{ tag: 0x7f, a: 0, b: 0, c: 0, d: 0 }, { tag: 0x7f, a: 0, b: 0, c: 0, d: 0 }],
    fuel: 50_000_000,
    timeoutMs: 25,
  });
  assert.equal(timeoutRep.ok, false);
  assert.equal(timeoutRep.code, "timeout");

  // Start function initialization steps are excluded from export profile shares so shares never exceed 1000 permille.
  const startProfMod = wasm(
    sec(1, [2, ...funcType([], []), ...funcType([], [I32])]),
    sec(3, [2, 0, 1]),
    sec(7, [1, ...str("get"), 0x00, 1]),
    sec(8, [0]), // start func 0 executes 10 nops
    sec(10, [
      2,
      ...codeBody([], [0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01]),
      ...codeBody([], [0x41, 0x07]),
    ]),
  );
  const startProfRep = profileWasmModule(startProfMod, "start.wasm", { exportName: "get" });
  assert.equal(startProfRep.ok, true);
  assert.equal(startProfRep.functions.length, 1);
  assert.equal(startProfRep.functions[0]?.funcIndex, 1);
  assert.ok((startProfRep.functions[0]?.sharePermille ?? 0) <= 1000);

  // Security DoS regression: profiling a module with 2,500 distinct executed offsets against a
  // 5,000-line source map clips to --top FIRST and resolves labels via O(log L) index cleanly.
  const nops2500 = new Array<number>(2500).fill(0x01);
  const wideProfMod = wasm(
    sec(1, [1, ...funcType([], [I32])]),
    sec(3, [1, 0]),
    sec(7, [1, ...str("many"), 0x00, 0]),
    sec(10, [1, ...codeBody([], [...nops2500, 0x41, 0x01])]),
  );
  const wideSrcLines: string[] = [];
  for (let i = 0; i < wideProfMod.length; i++) {
    const lbl = i % 200 === 0 ? `lbl_${String(i)}: ` : "";
    wideSrcLines.push(i.toString(16).padStart(4, "0") + ": " + (wideProfMod[i] as number).toString(16).padStart(2, "0") + " ; " + lbl + "b" + String(i));
  }
  const wideMap = parseHexWithMap(wideSrcLines.join("\n") + "\n", "wide-prof.hex");
  assert.equal(wideMap.ok, true);
  if (wideMap.ok) {
    const t0 = Date.now();
    const wideRep = profileWasmModule(wideProfMod, "wide.wasm", {
      exportName: "many",
      sourceMap: wideMap.map,
      top: 8,
    });
    const elapsed = Date.now() - t0;
    assert.equal(wideRep.ok, true);
    assert.equal(wideRep.hotOffsets.length, 8);
    assert.ok(wideRep.hotOffsets[0]?.source !== null);
    assert.ok(wideRep.hotOffsets[0]?.source?.label !== null);
    assert.ok(elapsed < 5000, `top-K indexed source profile completed quickly (${String(elapsed)} ms)`);
  }

  // Memory cap rejects oversized module (exit 1, instantiate-error).
  const bigPath = join(dir, "big.wasm");
  writeFileSync(bigPath, buildBigMemModule());
  const memCli = runCli(["profile", "--wasm", bigPath, "--max-memory", "65536"]);
  assert.equal(memCli.status, 1);
  assert.equal((JSON.parse(memCli.stdout) as { code: string }).code, "instantiate-error");
});

test("zero fuzz --wasm finds and shrinks traps deterministically and enforces fuel, timeout, and memory caps", () => {
  const dir = fresh();

  // 1. Clean template module passes fuzzing with 0 crashes.
  const mat = materializeWasmTemplate(WASM_TEMPLATES[0]!);
  assert.equal(mat.ok, true);
  if (mat.ok) {
    const cleanPath = join(dir, "clean.wasm");
    writeFileSync(cleanPath, Buffer.from(mat.bytes));
    const cleanCli = runCli(["fuzz", "--wasm", cleanPath, "--iterations", "40", "--seed", "7"]);
    assert.equal(cleanCli.status, 0, cleanCli.stdout + cleanCli.stderr);
    const cleanRep = JSON.parse(cleanCli.stdout) as { ok: boolean; code: string; crashes: number; iterations: number };
    assert.equal(cleanRep.ok, true);
    assert.equal(cleanRep.code, "fuzz-clean");
    assert.equal(cleanRep.crashes, 0);
    assert.equal(cleanRep.iterations, 40);
  }

  // 2. Buggy module trapping on 0x2a ('*') is caught, mapped to source, and shrunk to 1 byte ("2a").
  const bugBytes = buildTrapOnStarModule();
  const bugPath = join(dir, "bug.wasm");
  writeFileSync(bugPath, bugBytes);
  const bugHexLines: string[] = [];
  for (let i = 0; i < bugBytes.length; i++) {
    bugHexLines.push(i.toString(16).padStart(4, "0") + ": " + (bugBytes[i] as number).toString(16).padStart(2, "0") + " ; b_" + String(i));
  }
  const bugSrc = join(dir, "bug.hex");
  writeFileSync(bugSrc, bugHexLines.join("\n") + "\n");

  const bugCli1 = runCli([
    "fuzz",
    "--wasm", bugPath,
    "--source", bugSrc,
    "--iterations", "80",
    "--seed", "3",
  ]);
  assert.equal(bugCli1.status, 1, bugCli1.stdout + bugCli1.stderr);
  const bugRep = JSON.parse(bugCli1.stdout) as {
    ok: boolean;
    code: string;
    crashes: number;
    faults: {
      trap: string;
      mnemonic: string;
      input: string;
      inputLength: number;
      source: { line: number } | null;
    }[];
  };
  assert.equal(bugRep.ok, false);
  assert.equal(bugRep.code, "fuzz-crashed");
  assert.equal(bugRep.crashes, 1);
  assert.equal(bugRep.faults[0]?.trap, "unreachable");
  assert.equal(bugRep.faults[0]?.mnemonic, "unreachable");
  assert.equal(bugRep.faults[0]?.input, "2a");
  assert.equal(bugRep.faults[0]?.inputLength, 1);
  assert.ok(bugRep.faults[0]?.source !== null, "fault mapped to hex source line");

  // Reproducibility: identical seed + iterations produces identical output.
  const bugCli2 = runCli([
    "fuzz",
    "--wasm", bugPath,
    "--source", bugSrc,
    "--iterations", "80",
    "--seed", "3",
  ]);
  assert.equal(bugCli2.stdout, bugCli1.stdout);

  // 3. Fuel cap stops every infinite-loop iteration cleanly.
  const spinPath = join(dir, "spin.wasm");
  writeFileSync(spinPath, buildInfiniteLoopModule());
  const fuelFuzz = runCli(["fuzz", "--wasm", spinPath, "--iterations", "5", "--fuel", "30"]);
  assert.equal(fuelFuzz.status, 0, fuelFuzz.stdout + fuelFuzz.stderr);
  const fuelRep = JSON.parse(fuelFuzz.stdout) as { fuelExhausted: number; crashes: number };
  assert.equal(fuelRep.fuelExhausted, 5);
  assert.equal(fuelRep.crashes, 0);

  // 4. Timeout cap stops infinite-loop iterations cleanly.
  const timeoutFuzz = runWasmFuzz({
    wasmBytes: buildInfiniteLoopModule(),
    filePath: "spin.wasm",
    iterations: 2,
    fuel: 50_000_000,
    timeoutMs: 20,
  });
  assert.equal(timeoutFuzz.kind, "report");
  if (timeoutFuzz.kind === "report") {
    assert.equal(timeoutFuzz.report.timeouts, 2);
  }

  // 5. Memory cap refuses oversized initial memory up front.
  const bigPath = join(dir, "big.wasm");
  writeFileSync(bigPath, buildBigMemModule());
  const memFuzz = runCli(["fuzz", "--wasm", bigPath, "--max-memory", "65536", "--iterations", "3"]);
  assert.equal(memFuzz.status, 1);
  assert.equal((JSON.parse(memFuzz.stdout) as { code: string }).code, "instantiate-error");

  // 5b. Memoryless function with two i32 params receives fuzz-derived nonzero arg0 (not hardcoded 0).
  const memlessTwoArg = wasm(
    sec(1, [1, ...funcType([I32, I32], [I32])]),
    sec(3, [1, 0]),
    sec(7, [1, ...str("check"), 0x00, 0]),
    sec(10, [
      1,
      ...codeBody([], [
        // if arg0 != 0 -> unreachable
        0x20, 0x00,
        0x04, 0x40,
          0x00,
        0x0b,
        0x20, 0x01,
      ]),
    ]),
  );
  const memlessRes = runWasmFuzz({ wasmBytes: memlessTwoArg, filePath: "memless.wasm", iterations: 20, seed: 1 });
  assert.equal(memlessRes.kind, "report");
  if (memlessRes.kind === "report") {
    assert.equal(memlessRes.report.crashes, 1, "memoryless (i32, i32) fuzzing supplies nonzero arg0 and catches trap");
  }

  // 5c. Hot-offset bucket cap explicitly reports truncation instead of silently dropping instructions.
  const bucketMod = wasm(
    sec(1, [1, ...funcType([], [I32])]),
    sec(3, [1, 0]),
    sec(7, [1, ...str("many"), 0x00, 0]),
    sec(10, [1, ...codeBody([], [0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x41, 0x07])]),
  );
  const bucketRep = profileWasmModule(bucketMod, "many.wasm", { maxBuckets: 3 });
  assert.equal(bucketRep.ok, true);
  assert.equal(bucketRep.hotOffsetsTruncated, true);
  assert.ok(bucketRep.droppedHotOffsetSteps > 0, "dropped hot-offset steps must be reported");

  // 5d. Security DoS regression: a module packed with 50,000 tiny custom sections must NOT
  // trigger a full rich re-decode retaining custom sections in profileWasmModule or runWasmFuzz.
  const customSections: number[] = [];
  for (let i = 0; i < 50_000; i++) {
    // Custom section id=0, payload size=1, name len=0 -> 3 bytes each (150 KB total)
    customSections.push(0x00, 0x01, 0x00);
  }
  const manyCustomMod = wasm(
    sec(1, [1, ...funcType([], [I32])]),
    sec(3, [1, 0]),
    sec(7, [1, ...str("ok"), 0x00, 0]),
    sec(10, [1, ...codeBody([], [0x41, 0x07])]),
    customSections,
  );
  const tProf0 = performance.now();
  const customProf = profileWasmModule(manyCustomMod, "custom.wasm");
  const tProfMs = performance.now() - tProf0;
  assert.equal(customProf.ok, true);
  assert.ok(customProf.opcodes.some((o) => o.mnemonic === "i32.const"));
  assert.ok(tProfMs < 2000, `profileWasmModule skips rich custom-section retention (took ${tProfMs.toFixed(1)} ms)`);

  // 5e. Security DoS regression: huge author comments + raw source lines across many hot offsets
  // must be capped per-comment/per-line, deduplicated across shared context lines, and bounded
  // by the aggregate report byte budget before serialization.
  const hugeComment = "C".repeat(50_000);
  const nNops = 120;
  const nopBody = new Array<number>(nNops).fill(0x01);
  nopBody.push(0x41, 0x07);
  const hugeSourceMod = wasm(
    sec(1, [1, ...funcType([], [I32])]),
    sec(3, [1, 0]),
    sec(7, [1, ...str("many"), 0x00, 0]),
    sec(10, [1, ...codeBody([], nopBody)]),
  );
  const hugeHexLines: string[] = [];
  for (let i = 0; i < hugeSourceMod.length; i++) {
    const b = (hugeSourceMod[i] as number).toString(16).padStart(2, "0");
    hugeHexLines.push(`${i.toString(16).padStart(4, "0")}: ${b} ; ${hugeComment}`);
  }
  const hugeMap = parseHexWithMap(hugeHexLines.join("\n"), "huge-comments.hex");
  assert.equal(hugeMap.ok, true);
  if (hugeMap.ok) {
    const boundedRep = profileWasmModule(hugeSourceMod, "huge-comments.wasm", {
      sourceMap: hugeMap.map,
      top: 120,
      maxReportBytes: 64 * 1024,
    });
    assert.equal(boundedRep.ok, true);
    const jsonSize = JSON.stringify(boundedRep).length;
    assert.ok(jsonSize <= 64 * 1024, `serialized profile JSON (${jsonSize} B) must stay within 64 KiB budget`);
    assert.equal(boundedRep.reportTruncated, true, "reportTruncated must flag budget enforcement");
    const seenLineNums = new Set<number>();
    for (const off of boundedRep.hotOffsets) {
      if (off.source !== null) {
        assert.ok(off.source.authorComment.length <= 512, "authorComment must be capped to 512 bytes");
        for (const cl of off.source.contextLines) {
          assert.ok(cl.text.length <= 512, "context line text must be capped to 512 bytes");
          assert.equal(seenLineNums.has(cl.line), false, `context line ${cl.line} must be deduplicated across hot offsets`);
          seenLineNums.add(cl.line);
        }
      }
    }
  }

  // 5f. Review regression: source comments filled with JSON-escaped control characters (\x01 -> \u0001,
  // 6 bytes each in JSON) must be accounted for accurately so serialized JSON never exceeds maxReportBytes.
  const ctrlComment = "\x01".repeat(500);
  const ctrlHexLines: string[] = [];
  for (let i = 0; i < hugeSourceMod.length; i++) {
    const b = (hugeSourceMod[i] as number).toString(16).padStart(2, "0");
    ctrlHexLines.push(`${i.toString(16).padStart(4, "0")}: ${b} ; ${ctrlComment}`);
  }
  const ctrlMap = parseHexWithMap(ctrlHexLines.join("\n"), "ctrl-comments.hex");
  assert.equal(ctrlMap.ok, true);
  if (ctrlMap.ok) {
    const ctrlRep = profileWasmModule(hugeSourceMod, "ctrl-comments.wasm", {
      sourceMap: ctrlMap.map,
      top: 120,
      maxReportBytes: 64 * 1024,
    });
    assert.equal(ctrlRep.ok, true);
    const ctrlJsonBytes = Buffer.byteLength(JSON.stringify(ctrlRep), "utf8");
    assert.ok(
      ctrlJsonBytes <= 64 * 1024,
      `serialized profile JSON with control-char comments (${ctrlJsonBytes} B) must stay within 64 KiB cap`,
    );
    assert.equal(ctrlRep.reportTruncated, true);
  }
  const customFuzz = runWasmFuzz({ wasmBytes: manyCustomMod, filePath: "custom.wasm", iterations: 5, seed: 1 });
  assert.equal(customFuzz.kind, "report");

  // 6. Byte-for-byte parity between Node and compiled dist/zero under ZERO_BIN=dist/zero.
  const bin = join(ROOT, "dist", "zero");
  if (process.env.ZERO_BIN && existsSync(bin)) {
    const cases: string[][] = [
      ["profile", "--wasm", join(dir, "clean.wasm"), "--stdin-hex", "68656c6c6f"],
      ["fuzz", "--wasm", bugPath, "--iterations", "40", "--seed", "3"],
      ["fuzz", "--wasm", spinPath, "--iterations", "3", "--fuel", "25"],
    ];
    for (const args of cases) {
      const n = spawnSync(process.execPath, ["src/cli.ts", ...args], { cwd: ROOT, encoding: "utf8" });
      const s = spawnSync(bin, args, { cwd: ROOT, encoding: "utf8" });
      assert.equal(s.status, n.status, `status parity for ${args.join(" ")}`);
      assert.equal(s.stdout, n.stdout, `stdout parity for ${args.join(" ")}`);
      assert.equal(s.stderr, n.stderr, `stderr parity for ${args.join(" ")}`);
    }
  }
});

test("wasm fuzz caps distinct fault entries and flags truncation", () => {
  const N = 300;
  const insns: number[] = [];
  for (let i = 0; i < N; i++) insns.push(0x02, 0x40);
  // local.get 0; i32.const 300; i32.rem_u; br_table [0..299]
  insns.push(0x20, 0x00, 0x41, 0xac, 0x02, 0x70, 0x0e, ...uleb(N));
  for (let i = 0; i < N; i++) insns.push(...uleb(i));
  insns.push(...uleb(N - 1));
  for (let i = 0; i < N; i++) insns.push(0x0b, 0x00);
  const manyTrapMod = wasm(
    sec(1, [1, ...funcType([I32], [])]),
    sec(3, [1, 0]),
    sec(7, [1, ...str("f"), 0x00, 0]),
    sec(10, [1, ...codeBody([], insns)]),
  );

  const seeds: number[][] = [];
  for (let i = 0; i < N; i++) {
    seeds.push([i & 0xff, (i >> 8) & 0xff, 0, 0]);
  }
  const res = runWasmFuzz({
    wasmBytes: manyTrapMod,
    filePath: "many-traps.wasm",
    iterations: N + 1,
    seeds,
    shrink: false,
  });
  assert.equal(res.kind, "report");
  if (res.kind !== "report") return;
  assert.equal(res.report.ok, false);
  assert.equal(res.report.code, "fuzz-crashed");
  assert.equal(res.report.faults.length, 256, "distinct faults must be capped at MAX_WASM_FUZZ_FAULTS");
  assert.equal(res.report.crashes, 256);
  assert.equal(res.report.faultsTruncated, true);
  assert.ok(res.report.omittedFaults >= 43, `expected omittedFaults >= 43, got ${String(res.report.omittedFaults)}`);

  // CLI check under both Node and dist/zero (random inputs hit > 256 distinct offsets across 1200 iterations).
  const dir = mkdtempSync(join(tmpdir(), "zl-fuzz-cap-"));
  const wasmPath = join(dir, "many-traps.wasm");
  writeFileSync(wasmPath, manyTrapMod);
  const cli = runCli(["fuzz", "--wasm", wasmPath, "--iterations", "1200", "--seed", "7", "--no-shrink", "--json"]);
  assert.equal(cli.status, 1, cli.stderr);
  const cliRep = JSON.parse(cli.stdout) as {
    ok: boolean;
    faults: unknown[];
    faultsTruncated: boolean;
    omittedFaults: number;
  };
  assert.equal(cliRep.ok, false);
  assert.ok(cliRep.faults.length <= 256);
  assert.equal(cliRep.faultsTruncated, true);
  assert.ok(cliRep.omittedFaults > 0);
});

test("wasm fuzz truncates echoed author comments and context lines and deduplicates shared context lines", () => {
  const N = 20;
  const insns: number[] = [];
  for (let i = 0; i < N; i++) insns.push(0x02, 0x40);
  insns.push(0x20, 0x00, 0x41, N, 0x70, 0x0e, ...uleb(N));
  for (let i = 0; i < N; i++) insns.push(...uleb(i));
  insns.push(...uleb(N - 1));
  for (let i = 0; i < N; i++) insns.push(0x0b, 0x00);
  const packedMod = wasm(
    sec(1, [1, ...funcType([I32], [])]),
    sec(3, [1, 0]),
    sec(7, [1, ...str("f"), 0x00, 0]),
    sec(10, [1, ...codeBody([], insns)]),
  );

  const hexBytes = Array.from(packedMod).map((b) => b.toString(16).padStart(2, "0")).join(" ");
  const hugeComment = "a".repeat(20_000);
  const packedHex = "0000: " + hexBytes + " ; " + hugeComment + "\n";

  const dir = mkdtempSync(join(tmpdir(), "zl-fuzz-comment-"));
  const wasmPath = join(dir, "packed.wasm");
  const hexPath = join(dir, "packed.hex");
  writeFileSync(wasmPath, packedMod);
  writeFileSync(hexPath, packedHex);

  const cli = runCli([
    "fuzz",
    "--wasm", wasmPath,
    "--source", hexPath,
    "--iterations", "120",
    "--seed", "5",
    "--no-shrink",
    "--json",
  ]);
  assert.equal(cli.status, 1, cli.stderr);
  assert.ok(cli.stdout.length < 32 * 1024, `bounded fuzz JSON should stay under 32 KiB, got ${String(cli.stdout.length)} B`);
  const rep = JSON.parse(cli.stdout) as {
    ok: boolean;
    faults: { source: { line: number | null; authorComment: string; contextLines: { line: number; text: string }[] } | null }[];
  };
  assert.equal(rep.ok, false);
  assert.ok(rep.faults.length >= 10, `expected >= 10 distinct faults, got ${String(rep.faults.length)}`);

  const seenCtxLines = new Set<number>();
  let nonEmptyComments = 0;
  for (const fault of rep.faults) {
    assert.ok(fault.source !== null);
    if (fault.source === null) continue;
    assert.ok(
      Buffer.byteLength(fault.source.authorComment, "utf8") <= 512,
      `authorComment must be <= 512 bytes, got ${String(Buffer.byteLength(fault.source.authorComment, "utf8"))}`,
    );
    if (fault.source.authorComment.length > 0) nonEmptyComments += 1;
    for (const cl of fault.source.contextLines) {
      assert.ok(
        Buffer.byteLength(cl.text, "utf8") <= 512,
        `context line text must be <= 512 bytes, got ${String(Buffer.byteLength(cl.text, "utf8"))}`,
      );
      assert.equal(seenCtxLines.has(cl.line), false, `context line ${String(cl.line)} must not repeat across faults`);
      seenCtxLines.add(cl.line);
    }
  }
  assert.equal(nonEmptyComments, 1, "shared packed-line comment should appear at most once");
});

test("wasm profile and fuzz bound --source reads and refuse oversized, symlinked, directory, and FIFO paths", () => {
  const dir = mkdtempSync(join(tmpdir(), "zl-wasm-src-bound-"));
  try {
    const trivialMod = wasm(
      sec(1, [1, ...funcType([], [])]),
      sec(3, [1, 0]),
      sec(7, [1, ...str("f"), 0x00, 0]),
      sec(10, [1, ...codeBody([], [0x01])]),
    );
    const wasmPath = join(dir, "trivial.wasm");
    writeFileSync(wasmPath, trivialMod);

    // Oversized (> 8 MiB) sparse regular file is refused before allocating/reading.
    const bigSrc = join(dir, "big.hex");
    writeFileSync(bigSrc, "0000: 00\n");
    truncateSync(bigSrc, 9 * 1024 * 1024);

    // Symlinked source file is refused without following.
    const smallSrc = join(dir, "small.hex");
    writeFileSync(smallSrc, "0000: 00 ; ok\n");
    const linkSrc = join(dir, "link.hex");
    symlinkSync(smallSrc, linkSrc);

    const profBig = runCli(["profile", "--wasm", wasmPath, "--source", bigSrc]);
    assert.equal(profBig.status, 2, "profile --source must refuse >8 MiB file");
    assert.match(profBig.stderr, /source limit/);

    const fuzzBig = runCli(["fuzz", "--wasm", wasmPath, "--source", bigSrc, "--iterations", "2"]);
    assert.equal(fuzzBig.status, 2, "fuzz --source must refuse >8 MiB file");
    assert.match(fuzzBig.stderr, /source limit/);

    const profLink = runCli(["profile", "--wasm", wasmPath, "--source", linkSrc]);
    assert.equal(profLink.status, 2, "profile --source must refuse symlink");
    assert.match(profLink.stderr, /symbolic link refused/);

    const fuzzLink = runCli(["fuzz", "--wasm", wasmPath, "--source", linkSrc, "--iterations", "2"]);
    assert.equal(fuzzLink.status, 2, "fuzz --source must refuse symlink");
    assert.match(fuzzLink.stderr, /symbolic link refused/);

    const profDir = runCli(["profile", "--wasm", wasmPath, "--source", dir]);
    assert.equal(profDir.status, 2, "profile --source must refuse directory");

    const fuzzDir = runCli(["fuzz", "--wasm", wasmPath, "--source", dir, "--iterations", "2"]);
    assert.equal(fuzzDir.status, 2, "fuzz --source must refuse directory");

    if (process.platform !== "win32") {
      const fifoPath = join(dir, "src.fifo");
      const mk = spawnSync("mkfifo", [fifoPath], { encoding: "utf8" });
      if (mk.status === 0) {
        const profFifo = runCli(["profile", "--wasm", wasmPath, "--source", fifoPath]);
        assert.equal(profFifo.status, 2, "profile --source must refuse FIFO without blocking");
        assert.match(profFifo.stderr, /not a regular file/);

        const fuzzFifo = runCli(["fuzz", "--wasm", wasmPath, "--source", fifoPath, "--iterations", "2"]);
        assert.equal(fuzzFifo.status, 2, "fuzz --source must refuse FIFO without blocking");
        assert.match(fuzzFifo.stderr, /not a regular file/);
      }
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("wasm fuzz applies one aggregate byte budget across fault entries and flags it", () => {
  const N = 300;
  const insns: number[] = [];
  for (let i = 0; i < N; i++) insns.push(0x02, 0x40);
  insns.push(0x20, 0x00, 0x41, 0xac, 0x02, 0x70, 0x0e, ...uleb(N));
  for (let i = 0; i < N; i++) insns.push(...uleb(i));
  insns.push(...uleb(N - 1));
  for (let i = 0; i < N; i++) insns.push(0x0b, 0x00);
  const manyTrapMod = wasm(
    sec(1, [1, ...funcType([I32], [])]),
    sec(3, [1, 0]),
    sec(7, [1, ...str("f"), 0x00, 0]),
    sec(10, [1, ...codeBody([], insns)]),
  );

  // Every byte of the module gets its own line, with its own long label and comment, so
  // no shared annotation can be deduplicated away: each distinct trap carries its own.
  const longLabel = "l" + "a".repeat(4000);
  const longComment = "c".repeat(4000);
  const hexLines: string[] = [];
  for (let i = 0; i < manyTrapMod.length; i++) {
    const b = (manyTrapMod[i] as number).toString(16).padStart(2, "0");
    hexLines.push(`${i.toString(16).padStart(4, "0")}: ${b} ; ${longLabel}${String(i)}: ${longComment}`);
  }
  const parsedMap = parseHexWithMap(hexLines.join("\n"), "hostile-labels.hex");
  assert.equal(parsedMap.ok, true);
  if (!parsedMap.ok) return;

  const seeds: number[][] = [];
  for (let i = 0; i < N; i++) {
    seeds.push([i & 0xff, (i >> 8) & 0xff, 0, 0]);
  }
  const budget = 64 * 1024;
  const res = runWasmFuzz({
    wasmBytes: manyTrapMod,
    filePath: "hostile-labels.wasm",
    sourcePath: "hostile-labels.hex",
    sourceMap: parsedMap.map,
    iterations: N + 1,
    seeds,
    shrink: false,
    maxReportBytes: budget,
  });
  assert.equal(res.kind, "report");
  if (res.kind !== "report") return;
  const bytes = Buffer.byteLength(JSON.stringify(res.report), "utf8");
  assert.ok(bytes <= budget, `serialized fuzz report (${bytes} B) must stay within its ${String(budget)}-byte budget`);
  assert.equal(res.report.reportTruncated, true, "reportTruncated must flag byte-budget enforcement");
  assert.ok(res.report.faults.length < res.report.crashes, "budget must drop entries it cannot afford");
  for (const fault of res.report.faults) {
    if (fault.source === null) continue;
    assert.ok(Buffer.byteLength(fault.source.authorComment, "utf8") <= 512);
    assert.ok(fault.source.contextLines.length <= 3);
    if (fault.source.label !== null) {
      assert.ok(Buffer.byteLength(fault.source.label, "utf8") <= 256, "source label must be capped to 256 bytes");
    }
  }
});

test("wasm fuzz keeps the report inside its budget when the export name is long", () => {
  const longName = "f" + "x".repeat(5000);
  const trappingMod = wasm(
    sec(1, [1, ...funcType([I32], [])]),
    sec(3, [1, 0]),
    sec(7, [1, ...str(longName), 0x00, 0]),
    sec(10, [1, ...codeBody([], [0x00])]),
  );

  const budget = 4096;
  const res = runWasmFuzz({
    wasmBytes: trappingMod,
    filePath: "long-export.wasm",
    iterations: 5,
    seed: 3,
    shrink: false,
    maxReportBytes: budget,
  });
  assert.equal(res.kind, "report");
  if (res.kind !== "report") return;
  const bytes = Buffer.byteLength(JSON.stringify(res.report), "utf8");
  assert.ok(bytes <= budget, `serialized fuzz report (${bytes} B) must stay within its ${String(budget)}-byte budget`);
  assert.equal(res.report.ok, false);
  assert.equal(res.report.faults.length > 0, true, "the budget must leave room for a fault entry");
  assert.ok(
    Buffer.byteLength(res.report.exportName, "utf8") <= 256,
    `export name must be capped, got ${String(Buffer.byteLength(res.report.exportName, "utf8"))} bytes`,
  );
  assert.equal(res.report.exportName.startsWith("fxxx"), true);
  assert.equal(res.report.exportName.endsWith("..."), true, "a cut export name must say it was cut");
  assert.equal(res.report.omittedFaults, 0, "the name cap must leave the faults in the report");
});

test("profile --wasm provisions imported linear memory (unshared, shared, memory64) and fails closed above cap", () => {
  // Unshared env.memory import (min=1, max=2): reads len bytes then grows by 1 page.
  const unsharedMod = wasm(
    sec(1, [1, ...funcType([I32, I32], [I32])]),
    sec(2, [1, ...str("env"), ...str("memory"), 0x02, 0x01, 1, 2]),
    sec(3, [1, 0]),
    sec(7, [1, ...str("sum_and_grow"), 0x00, 0]),
    sec(10, [
      1,
      ...codeBody([[2, I32]], [
        0x02, 0x40,
          0x03, 0x40,
            0x20, 0x02, 0x20, 0x01, 0x4f,       // i >=u len
            0x0d, 0x01,                         // br_if exit
            0x20, 0x00, 0x20, 0x02, 0x6a,       // ptr + i
            0x2d, 0x00, 0x00,                   // i32.load8_u
            0x20, 0x03, 0x6a, 0x21, 0x03,       // acc += b
            0x20, 0x02, 0x41, 0x01, 0x6a, 0x21, 0x02, // i += 1
            0x0c, 0x00,                         // br loop
          0x0b,
        0x0b,
        0x41, 0x01, 0x40, 0x00, 0x1a,           // memory.grow(1); drop
        0x20, 0x03,
      ]),
    ]),
  );

  const unsharedRep = profileWasmModule(unsharedMod, "imported-unshared.wasm", {
    exportName: "sum_and_grow",
    stdinBytes: [10, 20, 30],
    top: 16,
  });
  assert.equal(unsharedRep.ok, true, unsharedRep.detail ?? "");
  assert.equal(unsharedRep.code, "profiled");
  assert.equal(unsharedRep.memoryReads, 3);
  assert.equal(unsharedRep.peakMemoryBytes, 2 * 65536);

  // Shared env.memory import (flags 0x03, min=4, max=4) with atomic RMW add.
  const sharedMod = wasm(
    sec(1, [1, ...funcType([], [I32])]),
    sec(2, [1, ...str("env"), ...str("memory"), 0x02, 0x03, 4, 4]),
    sec(3, [1, 0]),
    sec(7, [1, ...str("inc"), 0x00, 0]),
    sec(10, [
      1,
      ...codeBody([], [
        0x41, 0x00,
        0x41, 0x01,
        0xfe, 0x1e, 0x02, 0x00, // i32.atomic.rmw.add align=2 offset=0
      ]),
    ]),
  );

  const sharedRep = profileWasmModule(sharedMod, "imported-shared.wasm", {
    exportName: "inc",
    top: 16,
  });
  assert.equal(sharedRep.ok, true, sharedRep.detail ?? "");
  assert.equal(sharedRep.peakMemoryBytes, 4 * 65536);
  assert.ok(sharedRep.opcodes.some((o) => o.mnemonic === "i32.atomic.rmw.add"), "resolved atomic RMW mnemonic");

  // CLI `zero profile --wasm` matches under both Node and dist/zero.
  const dir = fresh();
  try {
    const sharedPath = join(dir, "imported-shared.wasm");
    writeFileSync(sharedPath, sharedMod);
    const cliRes = runCli(["profile", "--wasm", sharedPath, "--invoke", "inc", "--json"]);
    assert.equal(cliRes.status, 0, cliRes.stdout + cliRes.stderr);
    const cliRep = JSON.parse(cliRes.stdout) as { ok: boolean; code: string; peakMemoryBytes: number };
    assert.equal(cliRep.ok, true);
    assert.equal(cliRep.code, "profiled");
    assert.equal(cliRep.peakMemoryBytes, 4 * 65536);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }

  // Shared memory64 import (flags 0x07, min=1, max=2).
  const shared64Mod = wasm(
    sec(1, [1, ...funcType([], [I32])]),
    sec(2, [1, ...str("env"), ...str("memory"), 0x02, 0x07, 1, 2]),
    sec(3, [1, 0]),
    sec(7, [1, ...str("inc64"), 0x00, 0]),
    sec(10, [
      1,
      ...codeBody([], [
        0x42, 0x00,
        0x41, 0x01,
        0xfe, 0x1e, 0x02, 0x00,
      ]),
    ]),
  );
  const shared64Rep = profileWasmModule(shared64Mod, "imported-shared64.wasm", {
    exportName: "inc64",
    top: 16,
  });
  assert.equal(shared64Rep.ok, true, shared64Rep.detail ?? "");
  assert.equal(shared64Rep.peakMemoryBytes, 65536);

  // Negative: imported memory whose min exceeds maxMemoryBytes is left unsupplied and fails closed.
  const capFailRep = profileWasmModule(sharedMod, "imported-shared.wasm", {
    exportName: "inc",
    maxMemoryBytes: 65536,
  });
  assert.equal(capFailRep.ok, false);
  assert.equal(capFailRep.status, "instantiate-error");
  assert.ok(capFailRep.detail?.includes("missing import env.memory"), capFailRep.detail ?? "");

  // Negative: memory64 import with min = 2^32 pages (minHi = 1) exceeds cap and fails closed.
  const hugeMin64Mod = wasm(
    sec(1, [1, ...funcType([], [])]),
    sec(2, [1, ...str("env"), ...str("memory"), 0x02, 0x04, 0x80, 0x80, 0x80, 0x80, 0x10]),
    sec(3, [1, 0]),
    sec(7, [1, ...str("noop"), 0x00, 0]),
    sec(10, [1, ...codeBody([], [])]),
  );
  const hugeMin64Rep = profileWasmModule(hugeMin64Mod, "huge-min64.wasm", { exportName: "noop" });
  assert.equal(hugeMin64Rep.ok, false);
  assert.equal(hugeMin64Rep.status, "instantiate-error");
  assert.ok(hugeMin64Rep.detail?.includes("missing import env.memory"), hugeMin64Rep.detail ?? "");

  // Negative: non-memory host imports alongside env.memory stay unsupplied and fail closed.
  const funcImportMod = wasm(
    sec(1, [1, ...funcType([], [])]),
    sec(2, [
      2,
      ...str("env"), ...str("memory"), 0x02, 0x03, 1, 1,
      ...str("env"), ...str("host_fn"), 0x00, 0,
    ]),
    sec(3, [1, 0]),
    sec(7, [1, ...str("noop"), 0x00, 1]),
    sec(10, [1, ...codeBody([], [])]),
  );
  const funcImportRep = profileWasmModule(funcImportMod, "func-import.wasm", { exportName: "noop" });
  assert.equal(funcImportRep.ok, false);
  assert.equal(funcImportRep.status, "instantiate-error");
  assert.ok(funcImportRep.detail?.includes("missing import env.host_fn"), funcImportRep.detail ?? "");
});
