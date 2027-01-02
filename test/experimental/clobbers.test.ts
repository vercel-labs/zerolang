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

test("clobbers fails closed on all 4 stack-restoration soundness traps (CFG order, readwrite/overlap, unrelated pop/ldp, push [mem] & arm64 xzr/dup pair)", () => {
  type Rep = {
    complete: boolean;
    unknown_clobbers: boolean;
    incomplete_reasons: string[];
    live_in: string[];
    callee_saved_restored: string[] | "unknown";
    callee_saved_clobbered: string[];
  };

  // (1a) Lower-address clobber executed AFTER higher-address restore via CFG jump:
  // 00: push rbx (53); 01: jmp +6 -> 09 (eb 06);
  // 03: mov ebx, 1 (bb 01 00 00 00); 08: ret (c3);
  // 09: pop rbx (5b); 0a: jmp -9 -> 03 (eb f7)
  const cfgOrder = runCli([
    "--experimental=clobbers", "clobbers", "--hex", "53 eb 06 bb 01 00 00 00 c3 5b eb f7",
  ]);
  assert.equal(cfgOrder.status, 0, cfgOrder.stdout + cfgOrder.stderr);
  const r1a = JSON.parse(cfgOrder.stdout) as Rep;
  assert.deepEqual(r1a.callee_saved_restored, []);
  assert.deepEqual(r1a.callee_saved_clobbered, ["rbx"]);

  // (1b) Sound branching CFG saving/restoring rbx along both paths now succeeds via CFG dataflow!
  // 00: push rbx (53); 01: test edi, edi (85 ff); 03: je +5 (74 05 -> 0a); 05: mov ebx, 1 (bb 01 00 00 00); 0a: pop rbx (5b); 0b: ret (c3)
  const branching = runCli([
    "--experimental=clobbers", "clobbers", "--hex", "53 85 ff 74 05 bb 01 00 00 00 5b c3",
  ]);
  assert.equal(branching.status, 0, branching.stdout + branching.stderr);
  const r1b = JSON.parse(branching.stdout) as Rep & { stack_bytes: number | null };
  assert.equal(r1b.complete, true);
  assert.equal(r1b.unknown_clobbers, false);
  assert.deepEqual(r1b.callee_saved_restored, ["rbx"]);
  assert.deepEqual(r1b.callee_saved_clobbered, []);
  assert.equal(r1b.stack_bytes, 8);

  // (2) Overlapping `readwrite` byte mutation (`add byte [rsp+4], 1`) invalidates saved slot [rsp+0..rsp+8)
  // 00: push rbx (53); 01: add byte [rsp+4], 1 (80 44 24 04 01); 06: pop rbx (5b); 07: ret (c3)
  const rwOverlap = runCli([
    "--experimental=clobbers", "clobbers", "--hex", "53 80 44 24 04 01 5b c3",
  ]);
  assert.equal(rwOverlap.status, 0, rwOverlap.stdout + rwOverlap.stderr);
  const r2 = JSON.parse(rwOverlap.stdout) as Rep;
  assert.deepEqual(r2.callee_saved_restored, []);
  assert.deepEqual(r2.callee_saved_clobbered, ["rbx"]);

  // (3) Later `pop rbx` from an unrelated slot overwrites an earlier restored `rbx`
  // push rax (50); push rbx (53); mov ebx, 1 (bb 01 00 00 00); pop rbx (5b -> restores); pop rbx (5b -> clobbers from rax slot!); ret (c3)
  const popClobber = runCli([
    "--experimental=clobbers", "clobbers", "--hex", "50 53 bb 01 00 00 00 5b 5b c3",
  ]);
  assert.equal(popClobber.status, 0, popClobber.stdout + popClobber.stderr);
  const r3 = JSON.parse(popClobber.stdout) as Rep;
  assert.deepEqual(r3.callee_saved_restored, []);
  assert.deepEqual(r3.callee_saved_clobbered, ["rbx"]);

  // (4a) Memory-source `push qword [rbx]` MUST NOT record `rbx` as saved
  // push qword [rbx] (ff 33); mov ebx, 1 (bb 01 00 00 00); pop rbx (5b); ret (c3)
  const pushMem = runCli([
    "--experimental=clobbers", "clobbers", "--hex", "ff 33 bb 01 00 00 00 5b c3",
  ]);
  assert.equal(pushMem.status, 0, pushMem.stdout + pushMem.stderr);
  const r4a = JSON.parse(pushMem.stdout) as Rep;
  assert.deepEqual(r4a.callee_saved_restored, []);
  assert.deepEqual(r4a.callee_saved_clobbered, ["rbx"]);

  // (4b) AArch64 `stp xzr, x19, [sp, #-16]!` saves x19 at +8 (NOT +0); `ldp x19, xzr, [sp], #16` loads +0 (xzr!), NOT x19!
  // stp xzr, x19, [sp, #-16]! (ff 4f bf a9); mov x19, #1 (33 00 80 d2); ldp x19, xzr, [sp], #16 (f3 7f c1 a8); ret (c0 03 5f d6)
  const armPairMismatch = runCli([
    "--experimental=clobbers", "clobbers", "--target", "linux-aarch64",
    "--hex", "ff 4f bf a9 33 00 80 d2 f3 7f c1 a8 c0 03 5f d6",
  ]);
  assert.equal(armPairMismatch.status, 0, armPairMismatch.stdout + armPairMismatch.stderr);
  const r4b = JSON.parse(armPairMismatch.stdout) as Rep;
  assert.deepEqual(r4b.callee_saved_restored, []);
  assert.deepEqual(r4b.callee_saved_clobbered, ["x19"]);

  // Positive AArch64 control: `stp xzr, x19, [sp, #-16]!` paired with matching `ldp xzr, x19, [sp], #16` restores x19!
  const armPairMatch = runCli([
    "--experimental=clobbers", "clobbers", "--target", "linux-aarch64",
    "--hex", "ff 4f bf a9 33 00 80 d2 ff 4f c1 a8 c0 03 5f d6",
  ]);
  assert.equal(armPairMatch.status, 0, armPairMatch.stdout + armPairMatch.stderr);
  const r4bOk = JSON.parse(armPairMatch.stdout) as Rep;
  assert.equal(r4bOk.complete, true);
  assert.deepEqual(r4bOk.callee_saved_restored, ["x19"]);
  assert.deepEqual(r4bOk.callee_saved_clobbered, []);

  // (5a) ARM64 post-index `strb wzr, [sp], #16` invalidates saved x19 at [sp+0..sp+8) while leaving x20 at [sp+8..sp+16) intact.
  const armStrbPost = runCli([
    "--experimental=clobbers", "clobbers", "--target", "linux-aarch64",
    "--hex", "f3 53 bf a9 33 00 80 d2 ff 07 01 38 ff 43 00 d1 f3 53 c1 a8 c0 03 5f d6",
  ]);
  assert.equal(armStrbPost.status, 0, armStrbPost.stdout + armStrbPost.stderr);
  const r5a = JSON.parse(armStrbPost.stdout) as Rep;
  assert.deepEqual(r5a.callee_saved_restored, ["x20"]);
  assert.deepEqual(r5a.callee_saved_clobbered, ["x19"]);

  // (5b) ARM64 post-index `strh wzr, [sp], #16` invalidates saved x19 at [sp+0..sp+8).
  const armStrhPost = runCli([
    "--experimental=clobbers", "clobbers", "--target", "linux-aarch64",
    "--hex", "f3 53 bf a9 33 00 80 d2 ff 07 01 78 ff 43 00 d1 f3 53 c1 a8 c0 03 5f d6",
  ]);
  assert.equal(armStrhPost.status, 0, armStrhPost.stdout + armStrhPost.stderr);
  const r5b = JSON.parse(armStrhPost.stdout) as Rep;
  assert.deepEqual(r5b.callee_saved_restored, ["x20"]);
  assert.deepEqual(r5b.callee_saved_clobbered, ["x19"]);

  // (5c) ARM64 post-index `st1 {v0.16b}, [sp], #16` invalidates both x19 and x20 in [sp+0..sp+16).
  const armSt1Post = runCli([
    "--experimental=clobbers", "clobbers", "--target", "linux-aarch64",
    "--hex", "f3 53 bf a9 33 00 80 d2 34 00 80 d2 e0 73 9f 4c ff 43 00 d1 f3 53 c1 a8 c0 03 5f d6",
  ]);
  assert.equal(armSt1Post.status, 0, armSt1Post.stdout + armSt1Post.stderr);
  const r5c = JSON.parse(armSt1Post.stdout) as Rep;
  assert.deepEqual(r5c.callee_saved_restored, []);
  assert.deepEqual(r5c.callee_saved_clobbered, ["x19", "x20"]);

  // (6) x86-64 memory POP `pop qword [rsp + 0]` (`8f 04 24`) computes destination AFTER incrementing RSP,
  //     so it overwrites the saved `rbx` slot at `[-8, 0)`!
  const x64PopMemPostInc = runCli([
    "--experimental=clobbers", "clobbers",
    "--hex", "53 50 bb 01 00 00 00 8f 04 24 5b c3",
  ]);
  assert.equal(x64PopMemPostInc.status, 0, x64PopMemPostInc.stdout + x64PopMemPostInc.stderr);
  const r6 = JSON.parse(x64PopMemPostInc.stdout) as Rep;
  assert.deepEqual(r6.callee_saved_restored, []);
  assert.deepEqual(r6.callee_saved_clobbered, ["rbx"]);

  // (7a) LEA-derived stack alias + memory POP (`lea rax, [rsp + 8]; pop qword [rax]`) overwrites saved `rbx`
  //      and MUST fail closed as incomplete (`stack-slot-aliasing-possible`), never reporting a complete restore!
  const x64LeaPopAlias = runCli([
    "--experimental=clobbers", "clobbers",
    "--hex", "53 50 bb 01 00 00 00 48 8d 44 24 08 8f 00 5b c3",
  ]);
  assert.equal(x64LeaPopAlias.status, 0, x64LeaPopAlias.stdout + x64LeaPopAlias.stderr);
  const r7a = JSON.parse(x64LeaPopAlias.stdout) as Rep;
  assert.equal(r7a.complete, false);
  assert.equal(r7a.unknown_clobbers, true);
  assert.equal(r7a.callee_saved_restored, "unknown");
  assert.deepEqual(r7a.callee_saved_clobbered, ["rbx"]);
  assert.ok(r7a.incomplete_reasons.includes("stack-slot-aliasing-possible"));

  // (7b) LEA-derived stack alias + direct store (`lea rax, [rsp]; mov [rax], rcx`) also fails closed!
  const x64LeaStoreAlias = runCli([
    "--experimental=clobbers", "clobbers",
    "--hex", "53 bb 01 00 00 00 48 8d 04 24 48 89 08 5b c3",
  ]);
  assert.equal(x64LeaStoreAlias.status, 0, x64LeaStoreAlias.stdout + x64LeaStoreAlias.stderr);
  const r7b = JSON.parse(x64LeaStoreAlias.stdout) as Rep;
  assert.equal(r7b.complete, false);
  assert.equal(r7b.unknown_clobbers, true);
  assert.equal(r7b.callee_saved_restored, "unknown");
  assert.deepEqual(r7b.callee_saved_clobbered, ["rbx"]);
  assert.ok(r7b.incomplete_reasons.includes("stack-slot-aliasing-possible"));

  // (8) `vzeroupper` zeroes only bits [255:128] and keeps the low 128 bits intact, so a subsequent
  //     256-bit read (`vpaddd ymm0, ymm0, ymm1`) MUST preserve its live-in dependency on `ymm0` and `ymm1`!
  const x64VzeroLiveIn = runCli([
    "--experimental=clobbers", "clobbers",
    "--hex", "c5 f8 77 c5 fd fe c1 c3",
  ]);
  assert.equal(x64VzeroLiveIn.status, 0, x64VzeroLiveIn.stdout + x64VzeroLiveIn.stderr);
  const r8 = JSON.parse(x64VzeroLiveIn.stdout) as Rep;
  assert.equal(r8.complete, true);
  assert.ok(r8.live_in.includes("ymm0"), `expected ymm0 in live_in, got ${JSON.stringify(r8.live_in)}`);
  assert.ok(r8.live_in.includes("ymm1"), `expected ymm1 in live_in, got ${JSON.stringify(r8.live_in)}`);

  // (9) AArch64 `ret x1` (`20 00 5f d6`) branches through a non-LR register: must keep `x1` in live_in
  //     and mark the report incomplete with indirect-control-flow!
  const armNonLrRet = runCli([
    "--experimental=clobbers", "clobbers", "--target", "linux-aarch64",
    "--hex", "20 00 5f d6",
  ]);
  assert.equal(armNonLrRet.status, 0, armNonLrRet.stdout + armNonLrRet.stderr);
  const r9 = JSON.parse(armNonLrRet.stdout) as Rep;
  assert.equal(r9.complete, false);
  assert.equal(r9.unknown_clobbers, true);
  assert.equal(r9.callee_saved_restored, "unknown");
  assert.ok(r9.live_in.includes("x1"), `expected x1 in live_in for ret x1, got ${JSON.stringify(r9.live_in)}`);
  assert.ok(
    r9.incomplete_reasons.some((s) => s.startsWith("indirect-control-flow")),
    `expected indirect-control-flow reason, got ${JSON.stringify(r9.incomplete_reasons)}`,
  );

  // (10) Trailing conditional branch (`jcc` as last instruction) whose taken edge stays in-symbol
  //      still falls through past the end of the symbol -> MUST mark incomplete with `fallthrough-past-end`!
  //      00: jmp +1 -> 03 (eb 01); 02: ret (c3); 03: test edi, edi (85 ff); 05: je -5 -> 02 (74 fb)
  const trailingJcc = runCli([
    "--experimental=clobbers", "clobbers",
    "--hex", "eb 01 c3 85 ff 74 fb",
  ]);
  assert.equal(trailingJcc.status, 0, trailingJcc.stdout + trailingJcc.stderr);
  const r10 = JSON.parse(trailingJcc.stdout) as Rep;
  assert.equal(r10.complete, false);
  assert.equal(r10.unknown_clobbers, true);
  assert.equal(r10.callee_saved_restored, "unknown");
  assert.ok(
    r10.incomplete_reasons.includes("fallthrough-past-end"),
    `expected fallthrough-past-end, got ${JSON.stringify(r10.incomplete_reasons)}`,
  );

  // (11) `pop rsp` (`5c`) is an unknown stack pivot: must clear stack facts, set stack_bytes null,
  //      and mark callee-saved restoration unknown (`non-constant-stack-pointer`)!
  //      push rbx (53); mov ebx, 1 (bb 01 00 00 00); push rax (50); pop rsp (5c); pop rbx (5b); ret (c3)
  const popRspPivot = runCli([
    "--experimental=clobbers", "clobbers",
    "--hex", "53 bb 01 00 00 00 50 5c 5b c3",
  ]);
  assert.equal(popRspPivot.status, 0, popRspPivot.stdout + popRspPivot.stderr);
  const r11 = JSON.parse(popRspPivot.stdout) as Rep & { stack_bytes: number | null };
  assert.equal(r11.complete, false);
  assert.equal(r11.unknown_clobbers, true);
  assert.equal(r11.callee_saved_restored, "unknown");
  assert.deepEqual(r11.callee_saved_clobbered, ["rbx"]);
  assert.equal(r11.stack_bytes, null);
  assert.ok(
    r11.incomplete_reasons.includes("non-constant-stack-pointer"),
    `expected non-constant-stack-pointer, got ${JSON.stringify(r11.incomplete_reasons)}`,
  );

  // (12) Decode-time 10,000-instruction budget: 10,001 NOPs followed by an invalid opcode (`06`)
  //      must fail closed with `instruction-budget-exceeded` during decoding BEFORE reaching byte 10,001!
  const tmpDir = mkdtempSync(join(tmpdir(), "zerolang-clobbers-budget-"));
  try {
    const x64OverHex = join(tmpDir, "over-x64.hex");
    const lines: string[] = [];
    for (let off = 0; off < 10_000; off += 16) {
      const count = Math.min(16, 10_000 - off);
      lines.push(`${off.toString(16).padStart(4, "0")}: ${new Array<string>(count).fill("90").join(" ")}`);
    }
    lines.push("2710: 90 06"); // insn #10,001 (nop) followed by invalid byte 06
    writeFileSync(x64OverHex, lines.join("\n") + "\n", "utf8");
    const budgetX64 = runCli(["--experimental=clobbers", "clobbers", "--file", x64OverHex]);
    assert.equal(budgetX64.status, 1, budgetX64.stdout + budgetX64.stderr);
    const r12x = JSON.parse(budgetX64.stdout) as { ok: boolean; code: string };
    assert.equal(r12x.ok, false);
    assert.equal(r12x.code, "instruction-budget-exceeded");

    const armOverHex = join(tmpDir, "over-arm64.hex");
    const armLines: string[] = [];
    for (let i = 0; i < 10_000; i += 4) {
      armLines.push(`${(i * 4).toString(16).padStart(5, "0")}: 1f 20 03 d5 1f 20 03 d5 1f 20 03 d5 1f 20 03 d5`);
    }
    armLines.push("09c40: 1f 20 03 d5 00 00 00 00"); // insn #10,001 + invalid word 00000000
    writeFileSync(armOverHex, armLines.join("\n") + "\n", "utf8");
    const budgetArm = runCli(["--experimental=clobbers", "clobbers", "--target", "linux-aarch64", "--file", armOverHex]);
    assert.equal(budgetArm.status, 1, budgetArm.stdout + budgetArm.stderr);
    const r12a = JSON.parse(budgetArm.stdout) as { ok: boolean; code: string };
    assert.equal(r12a.ok, false);
    assert.equal(r12a.code, "instruction-budget-exceeded");
  } finally {
    rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("security regression: clobbers reports memory_effects for implicit x86-64 string ops (rep movs/stos/cmps/scas/lods)", () => {
  type MemRep = { complete: boolean; memory_effects: string };
  const cases: readonly { label: string; hex: string; expected: string }[] = [
    { label: "rep movsb", hex: "f3 a4 c3", expected: "readwrite" },
    { label: "movsq", hex: "48 a5 c3", expected: "readwrite" },
    { label: "rep stosb", hex: "f3 aa c3", expected: "write" },
    { label: "stosq", hex: "48 ab c3", expected: "write" },
    { label: "repe cmpsb", hex: "f3 a6 c3", expected: "read" },
    { label: "repne scasb", hex: "f2 ae c3", expected: "read" },
    { label: "lodsb", hex: "ac c3", expected: "read" },
  ];
  for (const c of cases) {
    const res = runCli(["--experimental=clobbers", "clobbers", "--hex", c.hex]);
    assert.equal(res.status, 0, `${c.label}: ${res.stdout}${res.stderr}`);
    const rep = JSON.parse(res.stdout) as MemRep;
    assert.equal(
      rep.memory_effects,
      c.expected,
      `${c.label} must report memory_effects=${c.expected}, got ${rep.memory_effects}`,
    );
  }
});

test("security regression: non-SP-based stores cannot forge complete callee-saved restoration summaries", () => {
  type Rep = {
    complete: boolean;
    unknown_clobbers: boolean;
    incomplete_reasons: string[];
    callee_saved_restored: string[] | "unknown";
    callee_saved_clobbered: string[];
  };

  // 1. x86-64 `push rbx; mov ebx, 1; mov [rdi], rax; pop rbx; ret`
  const x64NonSpStore = runCli([
    "--experimental=clobbers", "clobbers",
    "--hex", "53 bb 01 00 00 00 48 89 07 5b c3",
  ]);
  assert.equal(x64NonSpStore.status, 0, x64NonSpStore.stdout + x64NonSpStore.stderr);
  const r1 = JSON.parse(x64NonSpStore.stdout) as Rep;
  assert.equal(r1.complete, false, "non-SP store [rdi] while rbx is saved must fail closed as incomplete");
  assert.equal(r1.unknown_clobbers, true);
  assert.equal(r1.callee_saved_restored, "unknown");
  assert.deepEqual(r1.callee_saved_clobbered, ["rbx"]);
  assert.ok(r1.incomplete_reasons.includes("stack-slot-aliasing-possible"));

  // 2. x86-64 `push rbx; push rax; mov ebx, 1; pop qword [rdi]; pop rbx; ret`
  const x64PopNonSp = runCli([
    "--experimental=clobbers", "clobbers",
    "--hex", "53 50 bb 01 00 00 00 8f 07 5b c3",
  ]);
  assert.equal(x64PopNonSp.status, 0, x64PopNonSp.stdout + x64PopNonSp.stderr);
  const r2 = JSON.parse(x64PopNonSp.stdout) as Rep;
  assert.equal(r2.complete, false, "pop [rdi] while rbx is saved must fail closed as incomplete");
  assert.equal(r2.callee_saved_restored, "unknown");
  assert.ok(r2.incomplete_reasons.includes("stack-slot-aliasing-possible"));

  // 3. x86-64 `push rbx; mov ebx, 1; rep stosb; pop rbx; ret`
  const x64RepStos = runCli([
    "--experimental=clobbers", "clobbers",
    "--hex", "53 bb 01 00 00 00 f3 aa 5b c3",
  ]);
  assert.equal(x64RepStos.status, 0, x64RepStos.stdout + x64RepStos.stderr);
  const r3 = JSON.parse(x64RepStos.stdout) as Rep;
  assert.equal(r3.complete, false, "rep stosb while rbx is saved must fail closed as incomplete");
  assert.equal(r3.callee_saved_restored, "unknown");
  assert.ok(r3.incomplete_reasons.includes("stack-slot-aliasing-possible"));

  // 4. x86-64 register-indexed `push rbx; sub rsp, 8; mov ebx, 1; bts [rsp], rax; add rsp, 8; pop rbx; ret`
  const x64BtsReg = runCli([
    "--experimental=clobbers", "clobbers",
    "--hex", "53 48 83 ec 08 bb 01 00 00 00 48 0f ab 04 24 48 83 c4 08 5b c3",
  ]);
  assert.equal(x64BtsReg.status, 0, x64BtsReg.stdout + x64BtsReg.stderr);
  const r4 = JSON.parse(x64BtsReg.stdout) as Rep;
  assert.equal(r4.complete, false, "register-indexed bts [rsp], rax while rbx is saved must fail closed as incomplete");
  assert.equal(r4.callee_saved_restored, "unknown");
  assert.ok(r4.incomplete_reasons.includes("stack-slot-aliasing-possible"));

  // 5. AArch64 `stp x19, x30, [sp, #-16]!; mov x19, #1; str xzr, [x0]; ldp x19, x30, [sp], #16; ret`
  const armNonSpStore = runCli([
    "--experimental=clobbers", "clobbers", "--target", "linux-aarch64",
    "--hex", "f3 7b bf a9 33 00 80 d2 1f 00 00 f9 f3 7b c1 a8 c0 03 5f d6",
  ]);
  assert.equal(armNonSpStore.status, 0, armNonSpStore.stdout + armNonSpStore.stderr);
  const r5 = JSON.parse(armNonSpStore.stdout) as Rep;
  assert.equal(r5.complete, false, "AArch64 non-SP store [x0] while x19/x30 are saved must fail closed as incomplete");
  assert.equal(r5.callee_saved_restored, "unknown");
  assert.ok(r5.incomplete_reasons.includes("stack-slot-aliasing-possible"));

  // 6. Positive control: non-SP store with NO saved callee-saved slots (`mov [rdi], rax; ret`) remains complete!
  const leafStore = runCli([
    "--experimental=clobbers", "clobbers",
    "--hex", "48 89 07 c3",
  ]);
  assert.equal(leafStore.status, 0, leafStore.stdout + leafStore.stderr);
  const r6 = JSON.parse(leafStore.stdout) as Rep;
  assert.equal(r6.complete, true);
  assert.deepEqual(r6.callee_saved_restored, []);
});

test("clobbers CFG dataflow handles branching, balanced loops, multi-return, non-writeback SP saves, and vzeroupper across x86-64 and AArch64, while failing closed on unsound CFGs", () => {
  type FullRep = {
    complete: boolean;
    unknown_clobbers: boolean;
    incomplete_reasons: string[];
    callee_saved_restored: string[] | "unknown";
    callee_saved_clobbered: string[];
    simd_upper_clobbers: string[];
    stack_bytes: number | null;
  };

  // Positive 1: x86-64 balanced loop with callee-saved rbx (`push rbx; mov ebx, edi; loop: sub ebx, 1; jne loop; pop rbx; ret`)
  const x64Loop = runCli([
    "--experimental=clobbers", "clobbers",
    "--hex", "53 89 fb 83 eb 01 75 fb 5b c3",
  ]);
  assert.equal(x64Loop.status, 0, x64Loop.stdout + x64Loop.stderr);
  const lp = JSON.parse(x64Loop.stdout) as FullRep;
  assert.equal(lp.complete, true);
  assert.deepEqual(lp.callee_saved_restored, ["rbx"]);
  assert.deepEqual(lp.callee_saved_clobbered, []);
  assert.equal(lp.stack_bytes, 8);

  // Positive 2: AArch64 branching save/restore (`stp x19, x20, [sp, #-16]!; cbz x0, +8; mov x19, x0; ldp x19, x20, [sp], #16; ret`)
  const armBranch = runCli([
    "--experimental=clobbers", "clobbers", "--target", "linux-aarch64",
    "--hex", "f3 53 bf a9 40 00 00 b4 f3 03 00 aa f3 53 c1 a8 c0 03 5f d6",
  ]);
  assert.equal(armBranch.status, 0, armBranch.stdout + armBranch.stderr);
  const ab = JSON.parse(armBranch.stdout) as FullRep;
  assert.equal(ab.complete, true);
  assert.deepEqual(ab.callee_saved_restored, ["x19", "x20"]);
  assert.deepEqual(ab.callee_saved_clobbered, []);
  assert.equal(ab.stack_bytes, 16);

  // Positive 3a: x86-64 multi-return with early exit before save + normal epilogue
  // 00: test edi, edi; 02: je +7 -> 0b; 04: push rbx; 05: mov ebx, edi; 07: mov eax, ebx; 09: pop rbx; 0a: ret; 0b: xor eax, eax; 0d: ret
  const x64MultiOk = runCli([
    "--experimental=clobbers", "clobbers",
    "--hex", "85 ff 74 07 53 89 fb 89 d8 5b c3 31 c0 c3",
  ]);
  assert.equal(x64MultiOk.status, 0, x64MultiOk.stdout + x64MultiOk.stderr);
  const xm = JSON.parse(x64MultiOk.stdout) as FullRep;
  assert.equal(xm.complete, true);
  assert.deepEqual(xm.callee_saved_restored, ["rbx"]);
  assert.deepEqual(xm.callee_saved_clobbered, []);
  assert.equal(xm.stack_bytes, 8);

  // Positive 3b: AArch64 multi-return with early exit before save + normal epilogue
  const armMultiOk = runCli([
    "--experimental=clobbers", "clobbers", "--target", "linux-aarch64",
    "--hex", "c0 00 00 b4 f3 7b bf a9 f3 03 00 aa e0 03 13 aa f3 7b c1 a8 c0 03 5f d6 00 00 80 d2 c0 03 5f d6",
  ]);
  assert.equal(armMultiOk.status, 0, armMultiOk.stdout + armMultiOk.stderr);
  const am = JSON.parse(armMultiOk.stdout) as FullRep;
  assert.equal(am.complete, true);
  assert.deepEqual(am.callee_saved_restored, ["x19", "x30"]);
  assert.deepEqual(am.callee_saved_clobbered, []);
  assert.equal(am.stack_bytes, 16);

  // Positive 4: Non-writeback SP-relative save/restore on both x86-64 and AArch64
  const x64SpRel = runCli([
    "--experimental=clobbers", "clobbers",
    "--hex", "48 83 ec 10 48 89 5c 24 08 bb 01 00 00 00 48 8b 5c 24 08 48 83 c4 10 c3",
  ]);
  assert.equal(x64SpRel.status, 0, x64SpRel.stdout + x64SpRel.stderr);
  const xs = JSON.parse(x64SpRel.stdout) as FullRep;
  assert.equal(xs.complete, true);
  assert.deepEqual(xs.callee_saved_restored, ["rbx"]);
  assert.deepEqual(xs.callee_saved_clobbered, []);
  assert.equal(xs.stack_bytes, 16);

  const armSpRel = runCli([
    "--experimental=clobbers", "clobbers", "--target", "linux-aarch64",
    "--hex", "ff 43 00 d1 f3 53 00 a9 33 00 80 d2 f3 53 40 a9 ff 43 00 91 c0 03 5f d6",
  ]);
  assert.equal(armSpRel.status, 0, armSpRel.stdout + armSpRel.stderr);
  const asr = JSON.parse(armSpRel.stdout) as FullRep;
  assert.equal(asr.complete, true);
  assert.deepEqual(asr.callee_saved_restored, ["x19", "x20"]);
  assert.deepEqual(asr.callee_saved_clobbered, []);
  assert.equal(asr.stack_bytes, 16);

  // Negative 1a/1b: Conflicting stack depth at CFG join on x86-64 and AArch64 MUST fail closed!
  const x64SpConflict = runCli([
    "--experimental=clobbers", "clobbers",
    "--hex", "85 ff 74 01 53 c3",
  ]);
  assert.equal(x64SpConflict.status, 0, x64SpConflict.stdout + x64SpConflict.stderr);
  const xc = JSON.parse(x64SpConflict.stdout) as FullRep;
  assert.equal(xc.complete, false);
  assert.equal(xc.unknown_clobbers, true);
  assert.equal(xc.stack_bytes, null);
  assert.equal(xc.callee_saved_restored, "unknown");
  assert.ok(xc.incomplete_reasons.includes("stack-depth-mismatch"));

  const armSpConflict = runCli([
    "--experimental=clobbers", "clobbers", "--target", "linux-aarch64",
    "--hex", "40 00 00 b4 ff 43 00 d1 c0 03 5f d6",
  ]);
  assert.equal(armSpConflict.status, 0, armSpConflict.stdout + armSpConflict.stderr);
  const ac = JSON.parse(armSpConflict.stdout) as FullRep;
  assert.equal(ac.complete, false);
  assert.equal(ac.stack_bytes, null);
  assert.equal(ac.callee_saved_restored, "unknown");
  assert.ok(ac.incomplete_reasons.includes("stack-depth-mismatch"));

  // Negative 2: Unbalanced stack loop (`loop: push rbx; sub edi, 1; jne loop; ret`) MUST fail closed!
  const unbalLoop = runCli([
    "--experimental=clobbers", "clobbers",
    "--hex", "53 83 ef 01 75 fa c3",
  ]);
  assert.equal(unbalLoop.status, 0, unbalLoop.stdout + unbalLoop.stderr);
  const ul = JSON.parse(unbalLoop.stdout) as FullRep;
  assert.equal(ul.complete, false);
  assert.equal(ul.stack_bytes, null);
  assert.ok(ul.incomplete_reasons.includes("stack-depth-mismatch"));

  // Negative 3: Multi-return where ONE return path clobbers rbx without restoring -> rbx MUST be clobbered!
  const multiDirty = runCli([
    "--experimental=clobbers", "clobbers",
    "--hex", "85 ff 74 08 53 bb 01 00 00 00 5b c3 bb 02 00 00 00 c3",
  ]);
  assert.equal(multiDirty.status, 0, multiDirty.stdout + multiDirty.stderr);
  const md = JSON.parse(multiDirty.stdout) as FullRep;
  assert.equal(md.complete, true);
  assert.deepEqual(md.callee_saved_restored, []);
  assert.deepEqual(md.callee_saved_clobbered, ["rbx"]);

  // Negative 4: Saved stack slot clobbered on ONLY ONE branch before join + pop rbx -> MUST be clobbered!
  const branchSlotClobber = runCli([
    "--experimental=clobbers", "clobbers",
    "--hex", "53 85 ff 74 05 80 44 24 04 01 bb 01 00 00 00 5b c3",
  ]);
  assert.equal(branchSlotClobber.status, 0, branchSlotClobber.stdout + branchSlotClobber.stderr);
  const bsc = JSON.parse(branchSlotClobber.stdout) as FullRep;
  assert.equal(bsc.complete, true);
  assert.deepEqual(bsc.callee_saved_restored, []);
  assert.deepEqual(bsc.callee_saved_clobbered, ["rbx"]);

  // Negative 5: Loop-carried dirty save (`sub rsp, 16; loop: mov [rsp], rbx; mov ebx, 1; sub edi, 1; jne loop; mov rbx, [rsp]; add rsp, 16; ret`)
  // Iteration 2 overwrites [rsp] with dirty rbx, so rbx MUST NOT be reported as restored!
  const loopDirtySave = runCli([
    "--experimental=clobbers", "clobbers",
    "--hex", "48 83 ec 10 48 89 1c 24 bb 01 00 00 00 83 ef 01 75 f2 48 8b 1c 24 48 83 c4 10 c3",
  ]);
  assert.equal(loopDirtySave.status, 0, loopDirtySave.stdout + loopDirtySave.stderr);
  const lds = JSON.parse(loopDirtySave.stdout) as FullRep;
  assert.equal(lds.complete, true);
  assert.deepEqual(lds.callee_saved_restored, []);
  assert.deepEqual(lds.callee_saved_clobbered, ["rbx"]);

  // Negative 6: CFG vzeroupper hygiene — one branch returns with dirty upper YMM despite vzeroupper on sibling branch!
  const vzeroDirtyBranch = runCli([
    "--experimental=clobbers", "clobbers",
    "--hex", "c5 fd ef c0 85 ff 74 04 c5 f8 77 c3 c3",
  ]);
  assert.equal(vzeroDirtyBranch.status, 0, vzeroDirtyBranch.stdout + vzeroDirtyBranch.stderr);
  const vz = JSON.parse(vzeroDirtyBranch.stdout) as FullRep;
  assert.equal(vz.complete, true);
  assert.deepEqual(vz.simd_upper_clobbers, ["ymm/zmm[upper]"]);
});
