import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { buildHexIndex } from "../src/hex-index/index-cmd.ts";

const ROOT = join(import.meta.dirname, "..");
const CLI = join(ROOT, "src", "cli.ts");

function runCli(args: readonly string[]): { status: number; stdout: string; stderr: string } {
  const res = spawnSync(process.execPath, [CLI, ...args], {
    cwd: ROOT,
    encoding: "utf8",
  });
  return { status: res.status ?? 1, stdout: res.stdout ?? "", stderr: res.stderr ?? "" };
}

test("slice --with-disasm and index --with-disasm expose exact x86-64 operands including REX register selections, widths, memory, and branch targets", () => {
  const dir = mkdtempSync(join(tmpdir(), "zerolang-disasm-x64-"));
  try {
    const hexPath = join(dir, "rex.hex");
    // Deliberately contrast REX.W/R/B encodings that share mnemonic `mov`:
    //   48 89 c2 -> mov rdx, rax
    //   49 89 c2 -> mov r10, rax (REX.B=1 changes rdx -> r10!)
    //   4c 89 c2 -> mov rdx, r8  (REX.R=1 changes rax -> r8!)
    //   89 c2    -> mov edx, eax (32-bit without REX.W!)
    //   48 8b 44 8f 10 -> mov rax, [rdi+rcx*4+0x10]
    //   75 01    -> jne 0x15
    //   90       -> nop
    //   c3       -> ret
    writeFileSync(
      hexPath,
      [
        "; entry:",
        "0000: 48 89 c2 ; mov rdx, rax",
        "0003: 49 89 c2 ; mov r10, rax",
        "0006: 4c 89 c2 ; mov rdx, r8",
        "0009: 89 c2 ; mov edx, eax",
        "000b: 48 8b 44 8f 10 ; mov rax, [rdi+rcx*4+0x10]",
        "0010: 75 01 ; jne 0x13",
        "0012: 90 ; nop",
        "0013: c3 ; ret",
        "",
      ].join("\n"),
      "utf8",
    );

    const sliceRes = runCli(["slice", "--file", hexPath, "--routine", "entry", "--with-disasm"]);
    assert.equal(sliceRes.status, 0, sliceRes.stdout + sliceRes.stderr);
    const sliceObj = JSON.parse(sliceRes.stdout) as {
      ok: boolean;
      lines: Array<{ line: number; decoded: string | null }>;
    };
    assert.equal(sliceObj.ok, true);
    const decoded = sliceObj.lines.map((l) => l.decoded).filter((d): d is string => d !== null);
    assert.equal(decoded[0], "mov rdx, rax");
    assert.equal(decoded[1], "mov r10, rax");
    assert.equal(decoded[2], "mov rdx, r8");
    assert.equal(decoded[3], "mov edx, eax");
    assert.ok(decoded[4]!.includes("rax") && decoded[4]!.includes("rdi") && decoded[4]!.includes("rcx*4") && decoded[4]!.includes("0x10"), decoded[4]);
    assert.equal(decoded[5], "jne 0x13");
    assert.equal(decoded[6], "nop");
    assert.equal(decoded[7], "ret");

    // `zero index --with-disasm` includes per-routine operand disassembly in JSON and `--raw`
    const idxRes = runCli(["index", "--file", hexPath, "--with-disasm"]);
    assert.equal(idxRes.status, 0, idxRes.stdout + idxRes.stderr);
    const idxObj = JSON.parse(idxRes.stdout) as {
      ok: boolean;
      routines: Array<{ name: string; disasm?: string[] }>;
    };
    assert.equal(idxObj.ok, true);
    assert.ok(idxObj.routines[0]?.disasm?.includes("0x3: mov r10, rax"));
    assert.ok(idxObj.routines[0]?.disasm?.includes("0x6: mov rdx, r8"));

    const idxRawRes = runCli(["index", "--file", hexPath, "--with-disasm", "--raw"]);
    assert.equal(idxRawRes.status, 0, idxRawRes.stdout + idxRawRes.stderr);
    assert.ok(idxRawRes.stdout.includes("0x3: mov r10, rax"));

    // Without `--with-disasm`, `index` omits `disasm` (backwards-compatible)
    const idxPlain = runCli(["index", "--file", hexPath]);
    assert.equal(idxPlain.status, 0);
    const plainObj = JSON.parse(idxPlain.stdout) as { routines: Array<{ disasm?: string[] }> };
    assert.equal(plainObj.routines[0]?.disasm, undefined);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("slice --with-disasm formats AArch64 and WebAssembly operands accurately", () => {
  const dir = mkdtempSync(join(tmpdir(), "zerolang-disasm-arm-wasm-"));
  try {
    // AArch64: `add x0, x0, #1` (00 04 00 91), `add w0, w0, w1` (00 00 01 0b), `ret` (c0 03 5f d6)
    const armPath = join(dir, "arm.hex");
    writeFileSync(
      armPath,
      [
        "; inc:",
        "0000: 00 04 00 91 ; add x0, x0, #1",
        "0004: 00 00 01 0b ; add w0, w0, w1",
        "0008: c0 03 5f d6 ; ret",
        "",
      ].join("\n"),
      "utf8",
    );
    const armRes = runCli(["slice", "--target", "linux-aarch64", "--file", armPath, "--routine", "inc", "--with-disasm"]);
    assert.equal(armRes.status, 0, armRes.stdout + armRes.stderr);
    const armDecoded = (JSON.parse(armRes.stdout) as { lines: Array<{ decoded: string | null }> }).lines
      .map((l) => l.decoded)
      .filter((d): d is string => d !== null);
    assert.equal(armDecoded[0], "add x0, x0, #1");
    assert.equal(armDecoded[1], "add w0, w0, w1");
    assert.equal(armDecoded[2], "ret");

    // WASM standalone instruction stream: `local.get 0` (20 00), `i32.const 7` (41 07), `i32.add` (6a), `end` (0b)
    const wasmPath = join(dir, "w.hex");
    writeFileSync(
      wasmPath,
      [
        "; add7:",
        "0000: 20 00 ; local.get 0",
        "0002: 41 07 ; i32.const 7",
        "0004: 6a ; i32.add",
        "0005: 0b ; end",
        "",
      ].join("\n"),
      "utf8",
    );
    const wasmRes = runCli(["slice", "--target", "wasm32", "--file", wasmPath, "--routine", "add7", "--with-disasm"]);
    assert.equal(wasmRes.status, 0, wasmRes.stdout + wasmRes.stderr);
    const wasmDecoded = (JSON.parse(wasmRes.stdout) as { lines: Array<{ decoded: string | null }> }).lines
      .map((l) => l.decoded)
      .filter((d): d is string => d !== null);
    assert.equal(wasmDecoded[0], "local.get 0");
    assert.equal(wasmDecoded[1], "i32.const 7");
    assert.equal(wasmDecoded[2], "i32.add");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("review regressions: push rsp, cmp [rdi]/vpxor mem, AArch64 post-index/ubfx/movk, and WASM f32.const/f64.const", () => {
  const dir = mkdtempSync(join(tmpdir(), "zerolang-disasm-rev-"));
  try {
    const x64Path = join(dir, "x64-edge.hex");
    writeFileSync(
      x64Path,
      [
        "; edge:",
        "0000: 54 ; push rsp",
        "0001: ff f4 ; push rsp",
        "0003: 39 07 ; cmp dword ptr [rdi], eax",
        "0005: c5 f9 ef 07 ; vpxor xmm0, xmm0, [rdi]",
        "0009: c3 ; ret",
        "",
      ].join("\n"),
      "utf8",
    );
    const xRes = runCli(["slice", "--file", x64Path, "--routine", "edge", "--with-disasm"]);
    assert.equal(xRes.status, 0, xRes.stdout + xRes.stderr);
    const xDec = (JSON.parse(xRes.stdout) as { lines: Array<{ decoded: string | null }> }).lines
      .map((l) => l.decoded)
      .filter((d): d is string => d !== null);
    assert.equal(xDec[0], "push rsp");
    assert.equal(xDec[1], "push rsp");
    assert.equal(xDec[2], "cmp dword ptr [rdi], eax");
    assert.equal(xDec[3], "vpxor xmm0, xmm0, [rdi]");

    const armPath = join(dir, "arm-edge.hex");
    writeFileSync(
      armPath,
      [
        "; arm_edge:",
        "0000: 20 84 40 f8 ; ldr x0, [x1], #8",
        "0004: 20 2c 44 d3 ; ubfx x0, x1, #4, #8",
        "0008: 80 46 a2 f2 ; movk x0, #0x1234, lsl #16",
        "000c: c0 03 5f d6 ; ret",
        "",
      ].join("\n"),
      "utf8",
    );
    const aRes = runCli(["slice", "--target", "linux-aarch64", "--file", armPath, "--routine", "arm_edge", "--with-disasm"]);
    assert.equal(aRes.status, 0, aRes.stdout + aRes.stderr);
    const aDec = (JSON.parse(aRes.stdout) as { lines: Array<{ decoded: string | null }> }).lines
      .map((l) => l.decoded)
      .filter((d): d is string => d !== null);
    assert.equal(aDec[0], "ldr x0, [x1], #8");
    assert.equal(aDec[1], "ubfx x0, x1, #4, #8");
    assert.equal(aDec[2], "movk x0, #0x1234, lsl #16");

    const wasmPath = join(dir, "wasm-edge.hex");
    writeFileSync(
      wasmPath,
      [
        "; flt:",
        "0000: 43 00 00 c0 3f ; f32.const 1.5",
        "0005: 1a ; drop",
        "0006: 44 00 00 00 00 00 00 f0 3f ; f64.const 1",
        "000f: 0b ; end",
        "",
      ].join("\n"),
      "utf8",
    );
    const wRes = runCli(["slice", "--target", "wasm32", "--file", wasmPath, "--routine", "flt", "--with-disasm"]);
    assert.equal(wRes.status, 0, wRes.stdout + wRes.stderr);
    const wDec = (JSON.parse(wRes.stdout) as { lines: Array<{ decoded: string | null }> }).lines
      .map((l) => l.decoded)
      .filter((d): d is string => d !== null);
    assert.equal(wDec[0], "f32.const 1.5");
    assert.equal(wDec[2], "f64.const 1");

    // 4. WASM SIMD: v128.const, i8x16.shuffle, i32x4.extract_lane, v128.load32_lane
    const simdPath = join(dir, "wasm-simd.hex");
    writeFileSync(
      simdPath,
      [
        "; simd_ops:",
        "0000: fd 0c 01 02 03 04 05 06 07 08 09 0a 0b 0c 0d 0e 0f 10 ; v128.const",
        "0012: fd 0c 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 ; v128.const",
        "0024: fd 0d 00 01 02 03 04 05 06 07 08 09 0a 0b 0c 0d 0e 0f ; i8x16.shuffle",
        "0036: fd 1b 02 ; i32x4.extract_lane 2",
        "0039: 1a ; drop",
        "003a: fd 56 02 04 01 ; v128.load32_lane offset=4 align=2 lane=1",
        "003f: 0b ; end",
        "",
      ].join("\n"),
      "utf8",
    );
    const sRes = runCli(["slice", "--target", "wasm32", "--file", simdPath, "--routine", "simd_ops", "--with-disasm"]);
    assert.equal(sRes.status, 0, sRes.stdout + sRes.stderr);
    const sDec = (JSON.parse(sRes.stdout) as { lines: Array<{ decoded: string | null }> }).lines
      .map((l) => l.decoded)
      .filter((d): d is string => d !== null);
    assert.equal(sDec[0], "v128.const 0x0102030405060708090a0b0c0d0e0f10");
    assert.equal(sDec[2], "i8x16.shuffle 0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15");
    assert.equal(sDec[3], "i32x4.extract_lane 2");
    assert.equal(sDec[5], "v128.load32_lane offset=4 align=2 lane=1");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("security regression: index --with-disasm keys disassembly by span (no quadratic blowup on repeated labels), honors --limit before output, and caps total disasm", () => {
  const dir = mkdtempSync(join(tmpdir(), "zerolang-disasm-dos-"));
  try {
    // 250 distinct wasm code spans all sharing the exact same routine label `dup` (separated by data: lines),
    // 3 instructions per span = 750 total instructions (would be 250 * 750 = 187,500 if merged by name).
    const lines: string[] = [];
    let off = 0;
    const spanCount = 250;
    for (let i = 0; i < spanCount; i++) {
      lines.push("; code:");
      lines.push("; dup:");
      lines.push(`${off.toString(16).padStart(4, "0")}: 41 ${(i & 0x3f).toString(16).padStart(2, "0")} 1a 0b ; i32.const; drop; end`);
      off += 4;
      lines.push(`${off.toString(16).padStart(4, "0")}: 00 ; data: sep`);
      off += 1;
    }
    const text = lines.join("\n") + "\n";
    const dupPath = join(dir, "dup-wasm.hex");
    writeFileSync(dupPath, text, "utf8");

    // 1. JSON index --with-disasm attaches each span's 3 instructions strictly once (linear, 750 total).
    const idxRes = runCli(["index", "--target", "wasm32", "--file", dupPath, "--with-disasm"]);
    assert.equal(idxRes.status, 0, idxRes.stdout + idxRes.stderr);
    const idxObj = JSON.parse(idxRes.stdout) as {
      ok: boolean;
      routines: Array<{ name: string; span: { startOffset: number }; disasm?: string[] }>;
    };
    assert.equal(idxObj.ok, true);
    assert.equal(idxObj.routines.length, spanCount);
    let totalDisasmLines = 0;
    for (let i = 0; i < idxObj.routines.length; i++) {
      const r = idxObj.routines[i]!;
      assert.equal(r.name, "dup");
      assert.equal(r.disasm?.length, 3, `span ${String(i)} must only receive its own 3 instructions`);
      assert.ok(
        r.disasm[0]!.startsWith(`0x${r.span.startOffset.toString(16)}: `),
        `span ${String(i)} disasm must start at its own offset 0x${r.span.startOffset.toString(16)}, got ${r.disasm[0]}`,
      );
      totalDisasmLines += r.disasm.length;
    }
    assert.equal(totalDisasmLines, spanCount * 3);

    // 2. --raw --limit 5 honors --limit before building disasm (only first 5 routines carry disasm).
    const rawLimited = runCli(["index", "--target", "wasm32", "--file", dupPath, "--with-disasm", "--raw", "--limit", "5"]);
    assert.equal(rawLimited.status, 0, rawLimited.stdout + rawLimited.stderr);
    assert.ok(rawLimited.stdout.includes("5/250 routines"));
    const disasmIndentLines = rawLimited.stdout.split("\n").filter((l) => l.startsWith("  0x"));
    assert.equal(disasmIndentLines.length, 15, "only 5 * 3 = 15 disasm lines should be emitted for --limit 5");

    // 3. Direct buildHexIndex honors disasmRoutineLimit and caps total disasm instructions with disasmTruncated.
    const limBuilt = buildHexIndex(text, dupPath, "wasm32", null, true, undefined, 5);
    assert.equal(limBuilt.ok, true);
    if (limBuilt.ok) {
      for (let i = 0; i < 5; i++) assert.equal(limBuilt.routines[i]!.disasm?.length, 3);
      for (let i = 5; i < spanCount; i++) assert.equal(limBuilt.routines[i]!.disasm, undefined);
    }

    const capBuilt = buildHexIndex(text, dupPath, "wasm32", null, true, undefined, undefined, 20);
    assert.equal(capBuilt.ok, true);
    if (capBuilt.ok) {
      assert.equal(capBuilt.disasmTruncated, true);
      let emitted = 0;
      for (let i = 0; i < capBuilt.routines.length; i++) {
        emitted += capBuilt.routines[i]!.disasm?.length ?? 0;
      }
      assert.equal(emitted, 20);
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
