import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { runCli } from "../harness.ts";

function withTempDir(fn: (dir: string) => void): void {
  const dir = mkdtempSync(join(tmpdir(), "zerolang-clobbers-"));
  try {
    fn(dir);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

function w16(b: Uint8Array, off: number, v: number): void {
  b[off] = v & 0xff;
  b[off + 1] = (v >>> 8) & 0xff;
}

function w32(b: Uint8Array, off: number, v: number): void {
  b[off] = v & 0xff;
  b[off + 1] = (v >>> 8) & 0xff;
  b[off + 2] = (v >>> 16) & 0xff;
  b[off + 3] = (v >>> 24) & 0xff;
}

function w64(b: Uint8Array, off: number, v: number): void {
  w32(b, off, v >>> 0);
  w32(b, off + 4, Math.floor(v / 4294967296) >>> 0);
}

function buildSingleSymElf(machine: number, symName: string, code: readonly number[]): Uint8Array {
  const codeOff = 0x1000;
  const codeVa = 0x1000;
  const shstr = "\0.text\0.symtab\0.strtab\0.shstrtab\0";
  const strtab = "\0" + symName + "\0";
  const symtabOff = 0x2000;
  const symtabSize = 48;
  const strtabOff = symtabOff + symtabSize;
  const shstrOff = strtabOff + strtab.length;
  const shoff = (shstrOff + shstr.length + 7) & ~7;
  const buf = new Uint8Array(shoff + 5 * 64);

  buf[0] = 0x7f; buf[1] = 0x45; buf[2] = 0x4c; buf[3] = 0x46;
  buf[4] = 2; buf[5] = 1; buf[6] = 1;
  w16(buf, 16, 3);
  w16(buf, 18, machine);
  w32(buf, 20, 1);
  w64(buf, 24, codeVa);
  w64(buf, 32, 64);
  w64(buf, 40, shoff);
  w16(buf, 52, 64);
  w16(buf, 54, 56);
  w16(buf, 56, 1);
  w16(buf, 58, 64);
  w16(buf, 60, 5);
  w16(buf, 62, 4);

  w32(buf, 64, 1);
  w32(buf, 68, 5);
  w64(buf, 72, codeOff);
  w64(buf, 80, codeVa);
  w64(buf, 88, codeVa);
  w64(buf, 96, code.length);
  w64(buf, 104, code.length);
  w64(buf, 112, 0x1000);

  for (let i = 0; i < code.length; i++) buf[codeOff + i] = code[i]! & 0xff;
  w32(buf, symtabOff + 24, 1);
  buf[symtabOff + 24 + 4] = (1 << 4) | 2;
  w16(buf, symtabOff + 24 + 6, 1);
  w64(buf, symtabOff + 24 + 8, codeVa);
  w64(buf, symtabOff + 24 + 16, code.length);

  for (let i = 0; i < strtab.length; i++) buf[strtabOff + i] = strtab.charCodeAt(i);
  for (let i = 0; i < shstr.length; i++) buf[shstrOff + i] = shstr.charCodeAt(i);

  const writeSh = (idx: number, nameOff: number, type: number, flags: number, addr: number, off: number, size: number, link: number, info: number, entsize: number): void => {
    const o = shoff + idx * 64;
    w32(buf, o, nameOff);
    w32(buf, o + 4, type);
    w64(buf, o + 8, flags);
    w64(buf, o + 16, addr);
    w64(buf, o + 24, off);
    w64(buf, o + 32, size);
    w32(buf, o + 40, link);
    w32(buf, o + 44, info);
    w64(buf, o + 48, 8);
    w64(buf, o + 56, entsize);
  };
  writeSh(1, 1, 1, 6, codeVa, codeOff, code.length, 0, 0, 0);
  writeSh(2, 7, 2, 0, 0, symtabOff, symtabSize, 3, 1, 24);
  writeSh(3, 15, 3, 0, 0, strtabOff, strtab.length, 0, 0, 0);
  writeSh(4, 23, 3, 0, 0, shstrOff, shstr.length, 0, 0, 0);
  return buf;
}

test("clobbers requires --experimental=clobbers and reports exact x86-64 save/restore vs clobber", () => {
  // Without opt-in, `zero clobbers` is refused
  const blocked = runCli(["clobbers", "--hex", "31 c0 c3"]);
  assert.notEqual(blocked.status, 0);

  // Saved & restored rbx: push rbx (53); mov rbx, rdi (48 89 fb); mov rax, rbx (48 89 d8); pop rbx (5b); ret (c3)
  const restored = runCli(["--experimental=clobbers", "clobbers", "--hex", "53 48 89 fb 48 89 d8 5b c3"]);
  assert.equal(restored.status, 0, restored.stdout + restored.stderr);
  const rRep = JSON.parse(restored.stdout) as {
    ok: boolean;
    code: string;
    complete: boolean;
    unknown_clobbers: boolean;
    live_in: string[];
    callee_saved_restored: string[] | string;
    callee_saved_clobbered: string[];
    clobbers_caller_saved: string[];
    stack_bytes: number;
  };
  assert.equal(rRep.ok, true);
  assert.equal(rRep.code, "clobbers-complete");
  assert.equal(rRep.complete, true);
  assert.equal(rRep.unknown_clobbers, false);
  assert.ok(rRep.live_in.includes("rdi"));
  assert.deepEqual(rRep.callee_saved_restored, ["rbx"]);
  assert.deepEqual(rRep.callee_saved_clobbered, []);
  assert.deepEqual(rRep.clobbers_caller_saved, ["rax"]);
  assert.equal(rRep.stack_bytes, 8);

  // Unrestored rbx: mov rbx, rdi (48 89 fb); mov rax, rbx (48 89 d8); ret (c3)
  const dirty = runCli(["--experimental=clobbers", "clobbers", "--hex", "48 89 fb 48 89 d8 c3"]);
  assert.equal(dirty.status, 0, dirty.stdout + dirty.stderr);
  const dRep = JSON.parse(dirty.stdout) as {
    complete: boolean;
    callee_saved_restored: string[] | string;
    callee_saved_clobbered: string[];
  };
  assert.equal(dRep.complete, true);
  assert.deepEqual(dRep.callee_saved_restored, []);
  assert.deepEqual(dRep.callee_saved_clobbered, ["rbx"]);
});

test("clobbers handles AArch64 save/restore, SIMD upper clobbers, and fail-closed partial CFGs", () => {
  // Saved & restored x19/x30:
  // stp x19, x30, [sp, #-16]! (f3 7b bf a9); mov x19, x0 (f3 03 00 aa); mov x0, x19 (e0 03 13 aa); ldp x19, x30, [sp], #16 (f3 7b c1 a8); ret (c0 03 5f d6)
  const armSaved = runCli([
    "--experimental=clobbers",
    "clobbers",
    "--target",
    "linux-aarch64",
    "--hex",
    "f3 7b bf a9 f3 03 00 aa e0 03 13 aa f3 7b c1 a8 c0 03 5f d6",
  ]);
  assert.equal(armSaved.status, 0, armSaved.stdout + armSaved.stderr);
  const aRep = JSON.parse(armSaved.stdout) as {
    complete: boolean;
    callee_saved_restored: string[] | string;
    callee_saved_clobbered: string[];
    stack_bytes: number;
  };
  assert.equal(aRep.complete, true);
  assert.deepEqual(aRep.callee_saved_restored, ["x19", "x30"]);
  assert.deepEqual(aRep.callee_saved_clobbered, []);
  assert.equal(aRep.stack_bytes, 16);

  // Indirect branch (`br x0` = 00 00 1f d6) after touching x19 -> fail-closed partial CFG!
  const partial = runCli([
    "--experimental=clobbers",
    "clobbers",
    "--target",
    "linux-aarch64",
    "--hex",
    "f3 03 00 aa 00 00 1f d6",
  ]);
  assert.equal(partial.status, 0, partial.stdout + partial.stderr);
  const pRep = JSON.parse(partial.stdout) as {
    code: string;
    complete: boolean;
    unknown_clobbers: boolean;
    callee_saved_restored: string[] | string;
    callee_saved_clobbered: string[];
    incomplete_reasons: string[];
  };
  assert.equal(pRep.code, "clobbers-partial");
  assert.equal(pRep.complete, false);
  assert.equal(pRep.unknown_clobbers, true);
  assert.equal(pRep.callee_saved_restored, "unknown");
  assert.deepEqual(pRep.callee_saved_clobbered, ["x19"]);
  assert.ok(pRep.incomplete_reasons.some((r) => r.startsWith("indirect-control-flow")));
});

test("clobbers analyzes foreign x86-64 and AArch64 ELF symbols and rejects invalid flags", () => {
  withTempDir((dir) => {
    const x64Elf = join(dir, "x64.elf");
    // mov rax, rdi; add rax, rsi; ret
    writeFileSync(x64Elf, buildSingleSymElf(62, "add2", [0x48, 0x89, 0xf8, 0x48, 0x01, 0xf0, 0xc3]));
    const rx = runCli(["--experimental=clobbers", "clobbers", "--elf", x64Elf, "--symbol", "add2"]);
    assert.equal(rx.status, 0, rx.stdout + rx.stderr);
    const xRep = JSON.parse(rx.stdout) as { ok: boolean; target: string; complete: boolean; live_in: string[]; clobbers_caller_saved: string[] };
    assert.equal(xRep.ok, true);
    assert.equal(xRep.target, "linux-x86_64");
    assert.equal(xRep.complete, true);
    assert.deepEqual(xRep.live_in, ["rdi", "rsi"]);
    assert.deepEqual(xRep.clobbers_caller_saved, ["rax"]);

    const armElf = join(dir, "arm64.elf");
    // add x0, x0, x1 (00 00 01 8b); ret (c0 03 5f d6)
    writeFileSync(armElf, buildSingleSymElf(183, "add2_arm", [0x00, 0x00, 0x01, 0x8b, 0xc0, 0x03, 0x5f, 0xd6]));
    const ra = runCli(["--experimental=clobbers", "clobbers", "--elf", armElf, "--symbol", "add2_arm"]);
    assert.equal(ra.status, 0, ra.stdout + ra.stderr);
    const aRep = JSON.parse(ra.stdout) as { ok: boolean; target: string; complete: boolean; live_in: string[]; clobbers_caller_saved: string[] };
    assert.equal(aRep.ok, true);
    assert.equal(aRep.target, "linux-aarch64");
    assert.equal(aRep.complete, true);
    assert.deepEqual(aRep.live_in, ["x0", "x1"]);
    assert.deepEqual(aRep.clobbers_caller_saved, ["x0"]);

    // Negative controls
    assert.equal(runCli(["--experimental=clobbers", "clobbers", "--elf", x64Elf]).status, 2);
    assert.equal(runCli(["--experimental=clobbers", "clobbers", "--hex", "c3", "--bogus"]).status, 2);
    assert.equal(
      runCli(["--experimental=clobbers", "clobbers", "--target", "linux-x86_64", "--abi", "aapcs64", "--hex", "c3"]).status,
      2,
    );
    assert.equal(runCli(["--experimental=clobbers", "clobbers", "--elf", x64Elf, "--symbol", "missing"]).status, 1);
  });
});

test("clobbers distinguishes go-internal and go-abi0 register partitions on x86-64 and AArch64", () => {
  // x86-64: mov ebx, 1; mov r14d, 2; ret
  const x64Hex = "bb 01 00 00 00 41 be 02 00 00 00 c3";
  const x64GoInt = runCli([
    "--experimental=clobbers", "clobbers", "--target", "linux-x86_64", "--abi", "go-internal", "--hex", x64Hex,
  ]);
  assert.equal(x64GoInt.status, 0, x64GoInt.stdout + x64GoInt.stderr);
  const gInt = JSON.parse(x64GoInt.stdout) as {
    clobbers_caller_saved: string[];
    callee_saved_clobbered: string[];
  };
  assert.deepEqual(gInt.clobbers_caller_saved, ["rbx"]);
  assert.deepEqual(gInt.callee_saved_clobbered, ["r14"]);

  const x64GoAbi0 = runCli([
    "--experimental=clobbers", "clobbers", "--target", "linux-x86_64", "--abi", "go-abi0", "--hex", x64Hex,
  ]);
  assert.equal(x64GoAbi0.status, 0, x64GoAbi0.stdout + x64GoAbi0.stderr);
  const gAbi0 = JSON.parse(x64GoAbi0.stdout) as {
    clobbers_caller_saved: string[];
    callee_saved_clobbered: string[];
  };
  assert.deepEqual(gAbi0.clobbers_caller_saved, ["r14", "rbx"]);
  assert.deepEqual(gAbi0.callee_saved_clobbered, []);

  // AArch64: mov x19, #1 (33 00 80 d2); mov x28, #2 (5c 00 80 d2); ret (c0 03 5f d6)
  const armHex = "33 00 80 d2 5c 00 80 d2 c0 03 5f d6";
  const armGoInt = runCli([
    "--experimental=clobbers", "clobbers", "--target", "linux-aarch64", "--abi", "go-internal", "--hex", armHex,
  ]);
  assert.equal(armGoInt.status, 0, armGoInt.stdout + armGoInt.stderr);
  const aInt = JSON.parse(armGoInt.stdout) as {
    clobbers_caller_saved: string[];
    callee_saved_clobbered: string[];
  };
  assert.deepEqual(aInt.clobbers_caller_saved, ["x19"]);
  assert.deepEqual(aInt.callee_saved_clobbered, ["x28"]);

  const armGoAbi0 = runCli([
    "--experimental=clobbers", "clobbers", "--target", "linux-aarch64", "--abi", "go-abi0", "--hex", armHex,
  ]);
  assert.equal(armGoAbi0.status, 0, armGoAbi0.stdout + armGoAbi0.stderr);
  const aAbi0 = JSON.parse(armGoAbi0.stdout) as {
    clobbers_caller_saved: string[];
    callee_saved_clobbered: string[];
  };
  assert.deepEqual(aAbi0.clobbers_caller_saved, ["x19", "x28"]);
  assert.deepEqual(aAbi0.callee_saved_clobbered, []);

  // AVX2 / AVX-512 YMM/ZMM/extended XMM/opmask writes must appear in clobbers_caller_saved
  // vpxor ymm0, ymm0, ymm0 (c5 fd ef c0); vzeroupper (c5 f8 77); ret (c3)
  const avxRes = runCli([
    "--experimental=clobbers", "clobbers", "--target", "linux-x86_64", "--hex", "c5 fd ef c0 c5 f8 77 c3",
  ]);
  assert.equal(avxRes.status, 0, avxRes.stdout + avxRes.stderr);
  const avxRep = JSON.parse(avxRes.stdout) as {
    complete: boolean;
    writes: string[];
    clobbers_caller_saved: string[];
    simd_upper_clobbers: string[];
  };
  assert.equal(avxRep.complete, true);
  assert.ok(avxRep.writes.includes("ymm0") || avxRep.writes.includes("xmm0"));
  assert.deepEqual(avxRep.clobbers_caller_saved, avxRep.writes);
  assert.deepEqual(avxRep.simd_upper_clobbers, []);
});
