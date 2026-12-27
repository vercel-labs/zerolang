import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { diffProjectRevisionRuns, parseDiffOperand } from "../src/test/diff.ts";

const ROOT = join(import.meta.dirname, "..");
const CLI = join(ROOT, "src", "cli.ts");

function runCli(
  args: readonly string[],
  envExtra?: Record<string, string>,
): { status: number; stdout: string; stderr: string } {
  const res = spawnSync(process.execPath, [CLI, ...args], {
    cwd: ROOT,
    encoding: "utf8",
    env: envExtra !== undefined ? { ...process.env, ...envExtra } : process.env,
  });
  return { status: res.status ?? 1, stdout: res.stdout ?? "", stderr: res.stderr ?? "" };
}

function uleb(v: number): number[] {
  const out: number[] = [];
  let n = v >>> 0;
  do {
    let b = n & 0x7f;
    n >>>= 7;
    if (n !== 0) b |= 0x80;
    out.push(b);
  } while (n !== 0);
  return out;
}

function section(id: number, payload: number[]): number[] {
  return [id, ...uleb(payload.length), ...payload];
}

function strBytes(s: string): number[] {
  const b = Array.from(Buffer.from(s, "utf8"));
  return [...uleb(b.length), ...b];
}

function buildTwoArgI32Wasm(exportName: string, body: number[]): Buffer {
  const typeSec = section(1, [0x01, 0x60, 0x02, 0x7f, 0x7f, 0x01, 0x7f]);
  const funcSec = section(3, [0x01, 0x00]);
  const memSec = section(5, [0x01, 0x01, 0x01, 0x01]);
  const expSec = section(7, [0x02, ...strBytes("memory"), 0x02, 0x00, ...strBytes(exportName), 0x00, 0x00]);
  const fullBody = [0x00, ...body, 0x0b];
  const codeSec = section(10, [0x01, ...uleb(fullBody.length), ...fullBody]);
  return Buffer.from([0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, ...typeSec, ...funcSec, ...memSec, ...expSec, ...codeSec]);
}

test("zero test --diff --a/--b matches and catches divergence on wasm: operands and verifies by default", () => {
  const dir = mkdtempSync(join(tmpdir(), "zerolang-diff-wasm-"));
  try {
    const addWasm = join(dir, "add.wasm");
    const add2Wasm = join(dir, "add2.wasm");
    const subWasm = join(dir, "sub.wasm");
    const recWasm = join(dir, "rec.wasm");
    const casesPath = join(dir, "cases.json");

    // add(a, b) = a + b
    writeFileSync(addWasm, buildTwoArgI32Wasm("f", [0x20, 0x00, 0x20, 0x01, 0x6a]));
    // add2(a, b) = b + a (different byte sequence, identical semantics)
    writeFileSync(add2Wasm, buildTwoArgI32Wasm("f", [0x20, 0x01, 0x20, 0x00, 0x6a]));
    // sub(a, b) = a - b (diverges when b != 0)
    writeFileSync(subWasm, buildTwoArgI32Wasm("f", [0x20, 0x00, 0x20, 0x01, 0x6b]));
    // recursive function (refused by default verifier)
    writeFileSync(recWasm, buildTwoArgI32Wasm("f", [0x20, 0x00, 0x20, 0x01, 0x10, 0x00]));

    writeFileSync(
      casesPath,
      JSON.stringify([
        { name: "zeros", args: [0, 0] },
        { name: "pos", args: [7, 5] },
        { name: "neg", args: [10, 3] },
      ]),
      "utf8",
    );

    // Matching pair -> exit 0, matched: 3, mismatched: 0
    const matchRes = runCli([
      "test", "--diff",
      "--a", `wasm:${addWasm}:f`,
      "--b", `wasm:${add2Wasm}:f`,
      "--cases-file", casesPath,
    ]);
    assert.equal(matchRes.status, 0, matchRes.stdout + matchRes.stderr);
    const matchRep = JSON.parse(matchRes.stdout) as { ok: boolean; matched: number; mismatched: number; total: number };
    assert.equal(matchRep.ok, true);
    assert.equal(matchRep.total, 3);
    assert.equal(matchRep.matched, 3);
    assert.equal(matchRep.mismatched, 0);

    // Diverging pair -> exit 1, return-mismatch on case 1 ("pos": 12 vs 2)
    const divRes = runCli([
      "test", "--diff",
      "--a", `wasm:${addWasm}:f`,
      "--b", `wasm:${subWasm}:f`,
      "--cases-file", casesPath,
    ]);
    assert.equal(divRes.status, 1, divRes.stdout + divRes.stderr);
    const divRep = JSON.parse(divRes.stdout) as {
      ok: boolean;
      code: string;
      matched: number;
      mismatched: number;
      first_mismatch: { index: number; name: string; diff_kind: string; a: { resultDec: string }; b: { resultDec: string } };
    };
    assert.equal(divRep.ok, false);
    assert.equal(divRep.code, "return-mismatch");
    assert.equal(divRep.matched, 1);
    assert.equal(divRep.mismatched, 2);
    assert.equal(divRep.first_mismatch.index, 1);
    assert.equal(divRep.first_mismatch.name, "pos");
    assert.equal(divRep.first_mismatch.a.resultDec, "12");
    assert.equal(divRep.first_mismatch.b.resultDec, "2");

    // Unverified cyclic wasm is refused by default
    const unvRes = runCli([
      "test", "--diff",
      "--a", `wasm:${recWasm}:f`,
      "--b", `wasm:${addWasm}:f`,
      "--cases-file", casesPath,
    ]);
    assert.equal(unvRes.status, 1);
    const unvRep = JSON.parse(unvRes.stdout) as { ok: boolean; code: string };
    assert.equal(unvRep.ok, false);
    assert.equal(unvRep.code, "call-cycle");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("zero test --diff enforces mandatory --project/--unverified on elf: and strict --allow-cmd-oracle / MCP ban on cmd:", () => {
  const dir = mkdtempSync(join(tmpdir(), "zerolang-diff-gates-"));
  try {
    const fakeElf = join(dir, "dummy.elf");
    writeFileSync(fakeElf, Buffer.from([0x7f, 0x45, 0x4c, 0x46]));

    // 1. elf: without --project or --unverified -> exit 2 elf-verification-required
    const elfGate = runCli([
      "test", "--diff",
      "--a", `elf:${fakeElf}`,
      "--b", `elf:${fakeElf}`,
      "--input", "hi",
    ]);
    assert.equal(elfGate.status, 2);
    assert.equal((JSON.parse(elfGate.stderr) as { code: string }).code, "elf-verification-required");

    // 2. cmd: without --allow-cmd-oracle -> exit 2 cmd-oracle-disallowed
    const cmdGate = runCli([
      "test", "--diff",
      "--a", `cmd:${JSON.stringify([process.execPath, "-e", "process.stdin.pipe(process.stdout)"])}`,
      "--b", `cmd:${JSON.stringify([process.execPath, "-e", "process.stdin.pipe(process.stdout)"])}`,
      "--input", "hello",
    ]);
    assert.equal(cmdGate.status, 2);
    assert.equal((JSON.parse(cmdGate.stderr) as { code: string }).code, "cmd-oracle-disallowed");

    // 3. cmd: with ZERO_MCP_MODE=1 even with --allow-cmd-oracle -> exit 2 cmd-oracle-mcp-forbidden
    const mcpGate = runCli(
      [
        "test", "--diff",
        "--allow-cmd-oracle",
        "--a", `cmd:${JSON.stringify([process.execPath, "-e", "process.stdin.pipe(process.stdout)"])}`,
        "--b", `cmd:${JSON.stringify([process.execPath, "-e", "process.stdin.pipe(process.stdout)"])}`,
        "--input", "hello",
      ],
      { ZERO_MCP_MODE: "1" },
    );
    assert.equal(mcpGate.status, 2);
    assert.equal((JSON.parse(mcpGate.stderr) as { code: string }).code, "cmd-oracle-mcp-forbidden");

    // 4. cmd: with explicit --allow-cmd-oracle matches identical outputs and detects output divergence
    const cmdOk = runCli([
      "test", "--diff",
      "--allow-cmd-oracle",
      "--a", `cmd:${JSON.stringify([process.execPath, "-e", "let d='';process.stdin.on('data',c=>d+=c);process.stdin.on('end',()=>process.stdout.write(d.toUpperCase()))"])}`,
      "--b", `cmd:${JSON.stringify([process.execPath, "-e", "let d='';process.stdin.on('data',c=>d+=c);process.stdin.on('end',()=>process.stdout.write(d.toUpperCase()))"])}`,
      "--input", "zero",
    ]);
    assert.equal(cmdOk.status, 0, cmdOk.stdout + cmdOk.stderr);
    assert.equal((JSON.parse(cmdOk.stdout) as { ok: boolean }).ok, true);

    const cmdDiff = runCli([
      "test", "--diff",
      "--allow-cmd-oracle",
      "--a", `cmd:${JSON.stringify([process.execPath, "-e", "process.stdout.write('AAA')"])}`,
      "--b", `cmd:${JSON.stringify([process.execPath, "-e", "process.stdout.write('BBB')"])}`,
      "--input", "zero",
    ]);
    assert.equal(cmdDiff.status, 1, cmdDiff.stdout + cmdDiff.stderr);
    assert.equal((JSON.parse(cmdDiff.stdout) as { code: string }).code, "output-mismatch");

    // 5. --diff-only flag without --diff -> exit 2
    const flagOnly = runCli(["test", "--allow-cmd-oracle"]);
    assert.equal(flagOnly.status, 2);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("project revision diff classifies same_pass, regression, improvement, same_fail, and detail_changed accurately", () => {
  const rep = diffProjectRevisionRuns({
    range: "r0",
    revA: "sha256:aaa",
    revB: "working",
    bytesA: [0x31, 0xc0, 0xc3],
    bytesB: [0xb8, 0x01, 0x00, 0x00, 0x00, 0xc3],
    casesA: [
      { name: "c_pass", ok: true, detail: "ok" },
      { name: "c_reg", ok: true, detail: "ok" },
      { name: "c_imp", ok: false, detail: "expected 1 got 0" },
      { name: "c_fail_same", ok: false, detail: "trap" },
      { name: "c_fail_diff", ok: false, detail: "got 2" },
    ],
    casesB: [
      { name: "c_pass", ok: true, detail: "ok" },
      { name: "c_reg", ok: false, detail: "expected 0 got 1" },
      { name: "c_imp", ok: true, detail: "ok" },
      { name: "c_fail_same", ok: false, detail: "trap" },
      { name: "c_fail_diff", ok: false, detail: "got 3" },
    ],
  });
  assert.equal(rep.ok, false);
  assert.equal(rep.code, "regression");
  assert.equal(rep.bytes_identical, false);
  assert.deepEqual(rep.summary, {
    total: 5,
    same_pass: 1,
    same_fail: 1,
    regressions: 1,
    improvements: 1,
    detail_changed: 1,
  });

  // Operand parser rejects bare string without scheme
  assert.equal(parseDiffOperand("plain-path").ok, false);
});

test("differential oracle preserves full 64-bit i64 arguments/returns and never counts mutual execution errors as a match", () => {
  const dir = mkdtempSync(join(tmpdir(), "zerolang-diff-i64-"));
  try {
    // Build two wasm modules: `id64(x: i64) -> i64 { return x; }` and `zero64(x: i64) -> i64 { return 0; }`
    const buildI64Wasm = (body: number[]): Buffer => {
      const typeSec = section(1, [0x01, 0x60, 0x01, 0x7e, 0x01, 0x7e]);
      const funcSec = section(3, [0x01, 0x00]);
      const memSec = section(5, [0x01, 0x01, 0x01, 0x01]);
      const expSec = section(7, [0x02, ...strBytes("memory"), 0x02, 0x00, ...strBytes("f"), 0x00, 0x00]);
      const fullBody = [0x00, ...body, 0x0b];
      const codeSec = section(10, [0x01, ...uleb(fullBody.length), ...fullBody]);
      return Buffer.from([0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, ...typeSec, ...funcSec, ...memSec, ...expSec, ...codeSec]);
    };
    const id64Wasm = join(dir, "id64.wasm");
    const zero64Wasm = join(dir, "zero64.wasm");
    const casesPath = join(dir, "i64-cases.json");
    writeFileSync(id64Wasm, buildI64Wasm([0x20, 0x00]));
    writeFileSync(zero64Wasm, buildI64Wasm([0x42, 0x00]));
    writeFileSync(casesPath, JSON.stringify([{ name: "hi-word", args: [4294967296] }]), "utf8");

    // 4294967296 (2^32) vs 0 MUST NOT collide on low 32 bits!
    const diffI64 = runCli([
      "test", "--diff",
      "--a", `wasm:${id64Wasm}:f`,
      "--b", `wasm:${zero64Wasm}:f`,
      "--cases-file", casesPath,
    ]);
    assert.equal(diffI64.status, 1, diffI64.stdout + diffI64.stderr);
    const repI64 = JSON.parse(diffI64.stdout) as {
      ok: boolean;
      code: string;
      first_mismatch: { a: { resultDec: string }; b: { resultDec: string } };
    };
    assert.equal(repI64.ok, false);
    assert.equal(repI64.code, "return-mismatch");
    assert.equal(repI64.first_mismatch.a.resultDec, "4294967296");
    assert.equal(repI64.first_mismatch.b.resultDec, "0");

    // Both operands failing to execute (non-existent binary -> spawn-error on both) MUST NOT match!
    const bothErr = runCli([
      "test", "--diff",
      "--allow-cmd-oracle",
      "--a", `cmd:${JSON.stringify([join(dir, "no-such-bin-a")])}`,
      "--b", `cmd:${JSON.stringify([join(dir, "no-such-bin-b")])}`,
      "--input", "x",
    ]);
    assert.equal(bothErr.status, 1, bothErr.stdout + bothErr.stderr);
    const errRep = JSON.parse(bothErr.stdout) as { ok: boolean; code: string; matched: number; mismatched: number };
    assert.equal(errRep.ok, false);
    assert.equal(errRep.code, "execution-error");
    assert.equal(errRep.matched, 0);
    assert.equal(errRep.mismatched, 1);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("test --diff security: --input-file bounds reads (no symlink, >1 MiB, or /dev/zero hang) and --unverified keeps requireNamespaces: true", () => {
  const dir = mkdtempSync(join(tmpdir(), "zerolang-diff-sec-"));
  try {
    const wasmA = join(dir, "a.wasm");
    writeFileSync(wasmA, buildTwoArgI32Wasm("add", [0x20, 0x00, 0x20, 0x01, 0x6a]));

    // 1. Symlinked --input-file must be refused via O_NOFOLLOW
    const realIn = join(dir, "real.bin");
    const linkIn = join(dir, "link.bin");
    writeFileSync(realIn, "hello");
    symlinkSync(realIn, linkIn);
    const linkRes = runCli(["test", "--diff", "--a", `wasm:${wasmA}`, "--b", `wasm:${wasmA}`, "--input-file", linkIn]);
    assert.equal(linkRes.status, 2, "symlinked --input-file must exit 2");

    // 2. Oversized --input-file (> 1 MiB) must fail closed before reading the full file
    const bigIn = join(dir, "big.bin");
    writeFileSync(bigIn, Buffer.alloc(1024 * 1024 + 64, 0x41));
    const bigRes = runCli(["test", "--diff", "--a", `wasm:${wasmA}`, "--b", `wasm:${wasmA}`, "--input-file", bigIn]);
    assert.equal(bigRes.status, 2, "oversized --input-file must exit 2");
    assert.match(bigRes.stderr + bigRes.stdout, /exceeds limit/);

    // 3. Endless device (/dev/zero on POSIX) must fail closed immediately as non-regular file (no hang/OOM)
    if (process.platform !== "win32") {
      const devRes = runCli(["test", "--diff", "--a", `wasm:${wasmA}`, "--b", `wasm:${wasmA}`, "--input-file", "/dev/zero"]);
      assert.equal(devRes.status, 2, "/dev/zero --input-file must fail closed immediately");
      assert.match(devRes.stderr + devRes.stdout, /not a regular file/);
    }

    // 4. --unverified must NEVER disable namespace isolation in src/test/diff.ts
    const diffSrc = readFileSync(join(ROOT, "src", "test", "diff.ts"), "utf8");
    assert.equal(diffSrc.includes("requireNamespaces: !opts.unverified"), false, "--unverified must not drop namespace isolation");
    const reqNsMatches = diffSrc.match(/requireNamespaces:\s*true/g) ?? [];
    assert.equal(reqNsMatches.length, 2, "both runElf and runGuest in src/test/diff.ts must enforce requireNamespaces: true");

    // 5. Security Review regression (MEDIUM): numeric export name ("1" -> func index 0) MUST
    //    verify and run func index 0 (exact export-name match), NOT func index 1!
    const uleb = (n: number): number[] => {
      const out: number[] = [];
      let v = n >>> 0;
      do {
        let b = v & 0x7f;
        v >>>= 7;
        if (v !== 0) b |= 0x80;
        out.push(b);
      } while (v !== 0);
      return out;
    };
    const sec = (id: number, payload: number[]): number[] => [id, ...uleb(payload.length), ...payload];
    const str = (s: string): number[] => [...uleb(s.length), ...Array.from(Buffer.from(s, "utf8"))];
    const buildTwoFuncNumericExportWasm = (func0Body: number[], func1Body: number[]): Buffer => {
      // Both funcs: (i32, i32) -> i32; export "1" -> func 0, export "safe" -> func 1
      const typeSec = sec(1, [0x01, 0x60, 0x02, 0x7f, 0x7f, 0x01, 0x7f]);
      const funcSec = sec(3, [0x02, 0x00, 0x00]);
      const memSec = sec(5, [0x01, 0x01, 0x01, 0x01]);
      const expSec = sec(7, [
        0x03,
        ...str("memory"), 0x02, 0x00,
        ...str("1"), 0x00, 0x00,
        ...str("safe"), 0x00, 0x01,
      ]);
      const b0 = [0x00, ...func0Body, 0x0b];
      const b1 = [0x00, ...func1Body, 0x0b];
      const codeSec = sec(10, [0x02, ...uleb(b0.length), ...b0, ...uleb(b1.length), ...b1]);
      return Buffer.from([0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, ...typeSec, ...funcSec, ...memSec, ...expSec, ...codeSec]);
    };
    // Negative: export "1" points to func 0 which has an unbounded infinite loop (refused by verifier!),
    // while func 1 is harmless `i32.add`. Verifier MUST check func 0 and REFUSE, never func 1!
    const badNumExpWasm = join(dir, "bad-num-export.wasm");
    writeFileSync(
      badNumExpWasm,
      buildTwoFuncNumericExportWasm(
        [0x03, 0x40, 0x0c, 0x00, 0x0b, 0x41, 0x00], // loop (void) br 0 end; i32.const 0 (unbounded loop -> refused)
        [0x20, 0x00, 0x20, 0x01, 0x6a],             // local.get 0; local.get 1; i32.add (harmless)
      ),
    );
    const numCasesPath = join(dir, "num-cases.json");
    writeFileSync(numCasesPath, JSON.stringify([{ name: "sum", args: [2, 3] }]), "utf8");
    const numExpNeg = runCli([
      "test", "--diff",
      "--a", `wasm:${badNumExpWasm}:1`,
      "--b", `wasm:${wasmA}:add`,
      "--cases-file", numCasesPath,
    ]);
    assert.equal(numExpNeg.status, 1, `numeric export "1" pointing to unverified func 0 must fail closed: ${numExpNeg.stdout}${numExpNeg.stderr}`);
    const negRep = JSON.parse(numExpNeg.stdout) as { ok: boolean; code: string };
    assert.equal(negRep.ok, false);

    // Positive: export "1" points to harmless func 0 (`i32.add`), while func 1 has an unbounded loop ->
    // verifying exact export "1" (func 0) succeeds and matches `wasmA:add`!
    const goodNumExpWasm = join(dir, "good-num-export.wasm");
    writeFileSync(
      goodNumExpWasm,
      buildTwoFuncNumericExportWasm(
        [0x20, 0x00, 0x20, 0x01, 0x6a],             // func 0 (exported as "1"): harmless i32.add
        [0x03, 0x40, 0x0c, 0x00, 0x0b, 0x41, 0x00], // func 1: unbounded loop
      ),
    );
    const numExpPos = runCli([
      "test", "--diff",
      "--a", `wasm:${goodNumExpWasm}:1`,
      "--b", `wasm:${wasmA}:add`,
      "--cases-file", numCasesPath,
    ]);
    assert.equal(numExpPos.status, 0, `numeric export "1" pointing to verified func 0 must pass: ${numExpPos.stdout}${numExpPos.stderr}`);
    assert.equal((JSON.parse(numExpPos.stdout) as { ok: boolean }).ok, true);

    // 6. Review regression (`discussion_r5059431291`): stdin exceeding wasm linear memory (1 page = 65536 B)
    //    must fail closed with `execution-error` (never skip copy and false-match on unchanged memory).
    const bigStdinFile = join(dir, "stdin-65537.bin");
    writeFileSync(bigStdinFile, Buffer.alloc(65537, 0x42));
    const memOverflowRes = runCli([
      "test", "--diff",
      "--a", `wasm:${wasmA}:add`,
      "--b", `wasm:${wasmA}:add`,
      "--input-file", bigStdinFile,
    ]);
    assert.equal(memOverflowRes.status, 1, `stdin > wasm linear memory must fail closed: ${memOverflowRes.stdout}${memOverflowRes.stderr}`);
    const memOverflowRep = JSON.parse(memOverflowRes.stdout) as { ok: boolean; code: string; matched: number; mismatched: number };
    assert.equal(memOverflowRep.ok, false);
    assert.equal(memOverflowRep.code, "execution-error");
    assert.equal(memOverflowRep.matched, 0);
    assert.equal(memOverflowRep.mismatched, 1);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("security regression: wasm differential oracle enforces verified (ptr=0, len<=4096) assumptions on case args", () => {
  const dir = mkdtempSync(join(tmpdir(), "zerolang-diff-wasm-precond-"));
  try {
    // load_at(ptr: i32, len: i32) -> i32 { if (len <u 4) return 0; return i32.load(ptr); }
    // Verifies ONLY under the implicit leaf ABI (ptr == 0, 0 <= len <= 4096) precondition!
    const loadWasm = join(dir, "load.wasm");
    writeFileSync(
      loadWasm,
      buildTwoArgI32Wasm("f", [
        0x20, 0x01,       // local.get 1 (len)
        0x41, 0x04,       // i32.const 4
        0x49,             // i32.lt_u
        0x04, 0x7f,       // if (result i32)
        0x41, 0x00,       //   i32.const 0
        0x05,             // else
        0x20, 0x00,       //   local.get 0 (ptr)
        0x28, 0x02, 0x00, //   i32.load align=2 offset=0
        0x0b,             // end
      ]),
    );

    // Positive: args within verified (ptr=0, len<=4096) assumptions pass cleanly.
    const okCases = join(dir, "ok.json");
    writeFileSync(okCases, JSON.stringify([{ name: "in_bounds", args: [0, 4] }]), "utf8");
    const okRes = runCli([
      "test", "--diff",
      "--a", `wasm:${loadWasm}:f`,
      "--b", `wasm:${loadWasm}:f`,
      "--cases-file", okCases,
    ]);
    assert.equal(okRes.status, 0, `in-assumption case must pass: ${okRes.stdout}${okRes.stderr}`);
    assert.equal((JSON.parse(okRes.stdout) as { ok: boolean }).ok, true);

    // Negative cases violating ptr=0 or 0<=len<=4096 MUST be refused before execution!
    const badArgCases: readonly { label: string; args: number[] }[] = [
      { label: "nonzero-ptr", args: [4, 4] },
      { label: "oob-ptr", args: [65536, 4] },
      { label: "len-over-4096", args: [0, 4097] },
      { label: "negative-len", args: [0, -1] },
    ];
    for (const c of badArgCases) {
      const p = join(dir, `${c.label}.json`);
      writeFileSync(p, JSON.stringify([{ name: c.label, args: c.args }]), "utf8");
      const res = runCli([
        "test", "--diff",
        "--a", `wasm:${loadWasm}:f`,
        "--b", `wasm:${loadWasm}:f`,
        "--cases-file", p,
      ]);
      assert.equal(res.status, 1, `case '${c.label}' outside verified assumptions must be refused: ${res.stdout}${res.stderr}`);
      const rep = JSON.parse(res.stdout) as { ok: boolean; code: string };
      assert.equal(rep.ok, false);
      assert.equal(rep.code, "wasm-args-outside-verified-assumptions", `unexpected code for '${c.label}': ${res.stdout}`);
    }

    // Negative: stdin > 4096 bytes also violates verified len<=4096 leaf ABI assumption!
    const bigStdin = join(dir, "stdin-4097.bin");
    writeFileSync(bigStdin, Buffer.alloc(4097, 0x41));
    const stdinRes = runCli([
      "test", "--diff",
      "--a", `wasm:${loadWasm}:f`,
      "--b", `wasm:${loadWasm}:f`,
      "--input-file", bigStdin,
    ]);
    assert.equal(stdinRes.status, 1, `stdin > 4096 must be refused for leaf-ABI-verified wasm: ${stdinRes.stdout}${stdinRes.stderr}`);
    const stdinRep = JSON.parse(stdinRes.stdout) as { ok: boolean; code: string };
    assert.equal(stdinRep.ok, false);
    assert.equal(stdinRep.code, "wasm-args-outside-verified-assumptions");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
