import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";

import { ROOT } from "./harness.ts";
import {
  HOST_ABI_SLOTS,
  PORTABLE_CAT_X64,
  PORTABLE_ECHO_X64,
  PORTABLE_PINGPONG_ALLOWED_SLOTS,
  PORTABLE_PINGPONG_RODATA_BYTES,
  PORTABLE_WC_X64,
  WIN32_X64_BCRYPT_IMPORTS,
  WIN32_X64_KERNEL32_IMPORTS,
  WIN32_X64_LAYOUT,
  WIN32_X64_MAX_AUDITED_THUNK_BYTES,
  WIN32_X64_MAX_TOTAL_AUDITED_SHIM_BYTES,
  WIN32_X64_SHIM_CHUNKS,
  WIN32_X64_WS2_32_IMPORTS,
  buildScrubbedWin32HelperEnv,
  deriveWin32X64ImportAllowlist,
  ensureWin32GuestExecHelper,
  extractWin32X64CoreUnwindEntries,
  inspectWin32X64PeHeaders,
  packWin32X64PortablePe,
  parsePilotBytes,
  parsePortablePingpongBytes,
  parseWin32GuestExecJson,
  runWin32PortableNative,
  slotOffset,
  verifyWin32X64AbiSeam,
  verifyWin32X64PeRederivation,
  type Win32X64ShimChunk,
} from "../src/xplat/index.ts";

/** Valid write-safe framed core (`sub rsp, 40; ...; call host_write; add rsp, 40; xor eax, eax; ret`). */
const FRAMED_WRITE_CORE_X64: readonly number[] = [
  0x48, 0x83, 0xec, 0x28,       // 00: sub rsp, 40
  0x48, 0x8b, 0x77, 0x28,       // 04: mov rsi, [rdi + 40] (scratch_ptr)
  0xc6, 0x06, 0x4f,             // 08: mov byte [rsi], 'O'
  0xbf, 0x01, 0x00, 0x00, 0x00, // 0b: mov edi, 1 (STDOUT)
  0xba, 0x01, 0x00, 0x00, 0x00, // 10: mov edx, 1
  0xe8, 0xb6, 0xff, 0xff, 0xff, // 15: call -0x30 (host_write; next=0x1a)
  0x48, 0x83, 0xc4, 0x28,       // 1a: add rsp, 40
  0x31, 0xc0,                   // 1e: xor eax, eax
  0xc3,                         // 20: ret
];

test("verifyWin32X64AbiSeam proves all 9 audited Win64 shim chunks under hard byte ceilings and derives minimal KERNEL32 imports", () => {
  const seam = verifyWin32X64AbiSeam();
  assert.equal(seam.ok, true, seam.ok ? "" : `${seam.code} (${seam.chunk}): ${seam.message}`);
  if (!seam.ok) return;

  assert.equal(seam.chunkCount, WIN32_X64_SHIM_CHUNKS.length);
  assert.ok(
    seam.totalAuditedBytes <= WIN32_X64_MAX_TOTAL_AUDITED_SHIM_BYTES,
    `total ${String(seam.totalAuditedBytes)} B > ceiling ${String(WIN32_X64_MAX_TOTAL_AUDITED_SHIM_BYTES)} B`,
  );
  assert.ok(
    seam.maxThunkBytes <= WIN32_X64_MAX_AUDITED_THUNK_BYTES,
    `max thunk ${String(seam.maxThunkBytes)} B > ceiling ${String(WIN32_X64_MAX_AUDITED_THUNK_BYTES)} B`,
  );

  // Every observed IAT call must be inside the pinned KERNEL32 + bcrypt + WS2_32 allowlists.
  const pinned = new Set<string>([
    ...WIN32_X64_KERNEL32_IMPORTS,
    ...WIN32_X64_BCRYPT_IMPORTS,
    ...WIN32_X64_WS2_32_IMPORTS,
  ]);
  for (const api of seam.importsObserved) {
    assert.equal(pinned.has(api), true, `unexpected IAT import ${api}`);
  }

  const derived = deriveWin32X64ImportAllowlist(["host_exit", "host_write"]);
  assert.equal(derived.ok, true);
  if (derived.ok) {
    assert.equal(derived.imports.includes("ExitProcess"), true);
    assert.equal(derived.imports.includes("WriteFile"), true);
    assert.equal(derived.imports.includes("ReadFile"), false);
    assert.equal(derived.imports.includes("WSAPoll"), false);
    assert.equal(derived.imports.includes("CreateWaitableTimerExW"), false);
  }

  const sleepDerived = deriveWin32X64ImportAllowlist(["host_exit", "host_sleep_ns"]);
  assert.equal(sleepDerived.ok, true);
  if (sleepDerived.ok) {
    for (const api of ["CreateWaitableTimerExW", "SetWaitableTimer", "WaitForSingleObject", "CloseHandle", "Sleep"]) {
      assert.equal(sleepDerived.imports.includes(api), true, `missing ${api} for host_sleep_ns`);
    }
  }

  // All 33 active host-abi-v1 slots (Core 0..11 + FS 12..25 + Net 26..32) derive cleanly.
  const derivedAll = deriveWin32X64ImportAllowlist(HOST_ABI_SLOTS.map((s) => s.name));
  assert.equal(derivedAll.ok, true);
  if (derivedAll.ok) {
    assert.equal(derivedAll.imports.includes("BCryptGenRandom"), true);
    assert.equal(derivedAll.imports.includes("VirtualAlloc"), true);
    assert.equal(derivedAll.imports.includes("QueryPerformanceCounter"), true);
    assert.equal(derivedAll.imports.includes("CreateFileW"), true);
    assert.equal(derivedAll.imports.includes("FindFirstFileW"), true);
    assert.equal(derivedAll.imports.includes("SetFilePointerEx"), true);
    assert.equal(derivedAll.imports.includes("WSAStartup"), true);
    assert.equal(derivedAll.imports.includes("WSAPoll"), true);
    assert.equal(derivedAll.imports.includes("bind"), true);
    assert.equal(derivedAll.imports.includes("accept"), true);
    assert.equal(derivedAll.imports.includes("connect"), true);
  }

  const unknown = deriveWin32X64ImportAllowlist(["host_exit", "host_nonexistent"]);
  assert.equal(unknown.ok, false);
  if (!unknown.ok) assert.equal(unknown.code, "host-slot-unknown");
});

test("verifyWin32X64AbiSeam fails closed on adversarial shim violations", () => {
  // 1. Unpinned IAT call target (`0x1C170` outside pinned KERNEL32/bcrypt IAT slots)
  const badIat: Win32X64ShimChunk[] = [
    {
      name: "bad_iat",
      rva: 0x1420,
      slotIndex: 0,
      unwind: "frame-rbp-ehandler",
      // prolog (12 B) + `ff 15 3e ad 01 00` -> 0x1432 + 0x1ad3e = 0x1C170 (unpinned!) + ud2
      hex: "55 48 89 e5 48 83 e4 f0 48 83 ec 20  ff 15 3e ad 01 00  0f 0b",
    },
  ];
  const r1 = verifyWin32X64AbiSeam(badIat);
  assert.equal(r1.ok, false);
  if (!r1.ok) assert.equal(r1.code, "win32-abi-seam-unknown-iat");

  // 2. Clobbering portable callee-saved `r12` inside a host thunk
  const badCallee: Win32X64ShimChunk[] = [
    {
      name: "bad_callee",
      rva: 0x1420,
      slotIndex: 0,
      unwind: "frame-rbp-ehandler",
      // prolog + `45 31 e4` (`xor r12d, r12d`) + epilog
      hex: "55 48 89 e5 48 83 e4 f0 48 83 ec 20  45 31 e4  48 89 ec 5d c3",
    },
  ];
  const r2 = verifyWin32X64AbiSeam(badCallee);
  assert.equal(r2.ok, false);
  if (!r2.ok) assert.equal(r2.code, "win32-abi-seam-callee-clobber");

  // 3. Missing self-aligning Win64 RBP prolog (`ret` directly)
  const badProlog: Win32X64ShimChunk[] = [
    { name: "bad_prolog", rva: 0x1420, slotIndex: 0, unwind: "frame-rbp-ehandler", hex: "31 c0 c3" },
  ];
  const r3 = verifyWin32X64AbiSeam(badProlog);
  assert.equal(r3.ok, false);
  if (!r3.ok) assert.equal(r3.code, "win32-abi-seam-bad-prolog");

  // 4. Return without `mov rsp, rbp; pop rbp` epilog
  const badEpilog: Win32X64ShimChunk[] = [
    {
      name: "bad_epilog",
      rva: 0x1420,
      slotIndex: 0,
      unwind: "frame-rbp-ehandler",
      hex: "55 48 89 e5 48 83 e4 f0 48 83 ec 20  c3",
    },
  ];
  const r4 = verifyWin32X64AbiSeam(badEpilog);
  assert.equal(r4.ok, false);
  if (!r4.ok) assert.equal(r4.code, "win32-abi-seam-bad-epilog");

  // 5. Raw `syscall` inside shim chunk
  const rawSys: Win32X64ShimChunk[] = [
    {
      name: "raw_sys",
      rva: 0x1420,
      slotIndex: 0,
      unwind: "frame-rbp-ehandler",
      hex: "55 48 89 e5 48 83 e4 f0 48 83 ec 20  0f 05  48 89 ec 5d c3",
    },
  ];
  const r5 = verifyWin32X64AbiSeam(rawSys);
  assert.equal(r5.ok, false);

  // 6. Leaf helper clobbering `rbx`
  const badLeaf: Win32X64ShimChunk[] = [
    { name: "bad_leaf", rva: 0x1370, slotIndex: -1, unwind: "leaf", hex: "31 db c3" },
  ];
  const r6 = verifyWin32X64AbiSeam(badLeaf);
  assert.equal(r6.ok, false);
  if (!r6.ok) assert.equal(r6.code, "win32-abi-seam-leaf-clobber");

  // 7. Thunk exceeding 128 B hard ceiling
  const hugeNops = Array.from({ length: 120 }, () => "90").join(" ");
  const tooBig: Win32X64ShimChunk[] = [
    {
      name: "too_big",
      rva: 0x1420,
      slotIndex: 0,
      unwind: "frame-rbp-ehandler",
      hex: `55 48 89 e5 48 83 e4 f0 48 83 ec 20 ${hugeNops} 48 89 ec 5d c3`,
    },
  ];
  const r7 = verifyWin32X64AbiSeam(tooBig);
  assert.equal(r7.ok, false);
  if (!r7.ok) assert.equal(r7.code, "win32-abi-seam-thunk-size");

  // 8a. Branch jumping straight to `pop rbp` (skipping `mov rsp, rbp`) must fail CFG frame check!
  //     prolog (12 B: 0x00..0x0b) | 0x0c: 74 03 (je +3 -> 0x11 `pop rbp`) | 0x0e: 48 89 ec | 0x11: 5d | 0x12: c3
  const skipMovRsp: Win32X64ShimChunk[] = [
    {
      name: "skip_mov_rsp",
      rva: 0x1420,
      slotIndex: 0,
      unwind: "frame-rbp-ehandler",
      hex: "55 48 89 e5 48 83 e4 f0 48 83 ec 20  74 03  48 89 ec  5d  c3",
    },
  ];
  const r8a = verifyWin32X64AbiSeam(skipMovRsp);
  assert.equal(r8a.ok, false);
  if (!r8a.ok) assert.equal(r8a.code, "win32-abi-seam-bad-epilog");

  // 8b. Branch jumping straight to `ret` (skipping both `mov rsp, rbp` and `pop rbp`) must fail CFG frame check!
  //     prolog (12 B: 0x00..0x0b) | 0x0c: 74 04 (je +4 -> 0x12 `ret`) | 0x0e: 48 89 ec | 0x11: 5d | 0x12: c3
  const skipEpilog: Win32X64ShimChunk[] = [
    {
      name: "skip_epilog",
      rva: 0x1420,
      slotIndex: 0,
      unwind: "frame-rbp-ehandler",
      hex: "55 48 89 e5 48 83 e4 f0 48 83 ec 20  74 04  48 89 ec  5d  c3",
    },
  ];
  const r8b = verifyWin32X64AbiSeam(skipEpilog);
  assert.equal(r8b.ok, false);
  if (!r8b.ok) assert.equal(r8b.code, "win32-abi-seam-bad-epilog");

  // 9a. Indirect jump `jmp rax` (`ff e0`) must fail closed!
  const indJmp: Win32X64ShimChunk[] = [
    {
      name: "ind_jmp",
      rva: 0x1420,
      slotIndex: 0,
      unwind: "frame-rbp-ehandler",
      hex: "55 48 89 e5 48 83 e4 f0 48 83 ec 20  ff e0",
    },
  ];
  const r9a = verifyWin32X64AbiSeam(indJmp);
  assert.equal(r9a.ok, false);

  // 9b. Indirect call `call rax` (`ff d0`) must fail closed!
  const indCall: Win32X64ShimChunk[] = [
    {
      name: "ind_call",
      rva: 0x1420,
      slotIndex: 0,
      unwind: "frame-rbp-ehandler",
      hex: "55 48 89 e5 48 83 e4 f0 48 83 ec 20  ff d0  48 89 ec 5d c3",
    },
  ];
  const r9b = verifyWin32X64AbiSeam(indCall);
  assert.equal(r9b.ok, false);

  // 9c. Direct store to saved caller rbp (`mov qword [rbp], 0`) and return address (`mov qword [rbp+8], 0`)
  //     and aliased store (`mov rax, rbp; mov qword [rax], 0`) MUST fail closed with win32-abi-seam-frame-clobber!
  const clobberRbp: Win32X64ShimChunk[] = [
    {
      name: "bad_rbp_save",
      rva: 0x1420,
      slotIndex: 0,
      unwind: "frame-rbp-ehandler",
      hex: "55 48 89 e5 48 83 e4 f0 48 83 ec 20  48 c7 45 00 00 00 00 00  48 89 ec 5d c3",
    },
  ];
  const r9c = verifyWin32X64AbiSeam(clobberRbp);
  assert.equal(r9c.ok, false);
  if (!r9c.ok) assert.equal(r9c.code, "win32-abi-seam-frame-clobber");

  const clobberRetAddr: Win32X64ShimChunk[] = [
    {
      name: "bad_ret_addr_save",
      rva: 0x1420,
      slotIndex: 0,
      unwind: "frame-rbp-ehandler",
      hex: "55 48 89 e5 48 83 e4 f0 48 83 ec 20  48 c7 45 08 00 00 00 00  48 89 ec 5d c3",
    },
  ];
  const r9d = verifyWin32X64AbiSeam(clobberRetAddr);
  assert.equal(r9d.ok, false);
  if (!r9d.ok) assert.equal(r9d.code, "win32-abi-seam-frame-clobber");

  const clobberRbpAlias: Win32X64ShimChunk[] = [
    {
      name: "bad_rbp_alias",
      rva: 0x1420,
      slotIndex: 0,
      unwind: "frame-rbp-ehandler",
      hex: "55 48 89 e5 48 83 e4 f0 48 83 ec 20  48 89 e8  48 c7 00 00 00 00 00  48 89 ec 5d c3",
    },
  ];
  const r9e = verifyWin32X64AbiSeam(clobberRbpAlias);
  assert.equal(r9e.ok, false);
  if (!r9e.ok) assert.equal(r9e.code, "win32-abi-seam-frame-clobber");

  // 9f. Negative-RBP LEA advanced via `add` into saved caller RBP (`lea rax, [rbp-8]; add rax, 8; mov qword [rax], 0`)
  const clobberNegLeaAdd: Win32X64ShimChunk[] = [
    {
      name: "bad_neg_lea_add",
      rva: 0x1420,
      slotIndex: 0,
      unwind: "frame-rbp-ehandler",
      hex: "55 48 89 e5 48 83 e4 f0 48 83 ec 20  48 8d 45 f8  48 83 c0 08  48 c7 00 00 00 00 00  48 89 ec 5d c3",
    },
  ];
  const r9f = verifyWin32X64AbiSeam(clobberNegLeaAdd);
  assert.equal(r9f.ok, false);
  if (!r9f.ok) assert.equal(r9f.code, "win32-abi-seam-frame-clobber");

  // 9g. Negative-RBP LEA with positive store displacement into saved caller RBP (`lea rax, [rbp-8]; mov qword [rax+8], 0`)
  const clobberNegLeaDisp: Win32X64ShimChunk[] = [
    {
      name: "bad_neg_lea_disp",
      rva: 0x1420,
      slotIndex: 0,
      unwind: "frame-rbp-ehandler",
      hex: "55 48 89 e5 48 83 e4 f0 48 83 ec 20  48 8d 45 f8  48 c7 40 08 00 00 00 00  48 89 ec 5d c3",
    },
  ];
  const r9g = verifyWin32X64AbiSeam(clobberNegLeaDisp);
  assert.equal(r9g.ok, false);
  if (!r9g.ok) assert.equal(r9g.code, "win32-abi-seam-frame-clobber");

  // 9h. Negative-RBP LEA whose store width straddles `[rbp+0]` (`lea rax, [rbp-4]; mov qword [rax], 0`)
  const clobberNegLeaStraddle: Win32X64ShimChunk[] = [
    {
      name: "bad_neg_lea_straddle",
      rva: 0x1420,
      slotIndex: 0,
      unwind: "frame-rbp-ehandler",
      hex: "55 48 89 e5 48 83 e4 f0 48 83 ec 20  48 8d 45 fc  48 c7 00 00 00 00 00  48 89 ec 5d c3",
    },
  ];
  const r9h = verifyWin32X64AbiSeam(clobberNegLeaStraddle);
  assert.equal(r9h.ok, false);
  if (!r9h.ok) assert.equal(r9h.code, "win32-abi-seam-frame-clobber");

  // 9i. Positive control: negative-RBP LEA advanced strictly within local frame (`lea rax, [rbp-16]; add rax, 8; mov qword [rax], 0`)
  const safeNegLeaAdd: Win32X64ShimChunk[] = [
    {
      name: "safe_neg_lea_add",
      rva: 0x1420,
      slotIndex: 0,
      unwind: "frame-rbp-ehandler",
      hex: "55 48 89 e5 48 83 e4 f0 48 83 ec 20  48 8d 45 f0  48 83 c0 08  48 c7 00 00 00 00 00  48 89 ec 5d c3",
    },
  ];
  const r9i = verifyWin32X64AbiSeam(safeNegLeaAdd);
  assert.equal(r9i.ok, true, r9i.ok ? "" : r9i.message);

  // 9j. Spilling a negative-RBP LEA to stack and reloading it (`lea rax, [rbp-8]; mov [rbp-16], rax; mov rcx, [rbp-16]; mov qword [rcx+8], 0`)
  const clobberNegLeaSpillReload: Win32X64ShimChunk[] = [
    {
      name: "bad_neg_lea_spill",
      rva: 0x1420,
      slotIndex: 0,
      unwind: "frame-rbp-ehandler",
      hex: "55 48 89 e5 48 83 e4 f0 48 83 ec 20  48 8d 45 f8  48 89 45 f0  48 8b 4d f0  48 c7 41 08 00 00 00 00  48 89 ec 5d c3",
    },
  ];
  const r9j = verifyWin32X64AbiSeam(clobberNegLeaSpillReload);
  assert.equal(r9j.ok, false);
  if (!r9j.ok) assert.equal(r9j.code, "win32-abi-seam-frame-clobber");

  // 9k. Register-indexed bit stores (`bts/btr/btc mem, reg`) add signed floor(reg / opWidth) * (opWidth / 8)
  //     to the base address and can overwrite saved rbp / return address from `[rbp-8]`, `[rsp]`, or an rbp alias.
  const btsRbp: Win32X64ShimChunk[] = [
    {
      name: "bad_bts_rbp_reg",
      rva: 0x1420,
      slotIndex: 0,
      unwind: "frame-rbp-ehandler",
      // prolog + `mov eax, 128; bts qword [rbp-8], rax` + epilog
      hex: "55 48 89 e5 48 83 e4 f0 48 83 ec 20  b8 80 00 00 00  48 0f ab 45 f8  48 89 ec 5d c3",
    },
  ];
  const r9k1 = verifyWin32X64AbiSeam(btsRbp);
  assert.equal(r9k1.ok, false, "register-indexed bts [rbp-8], rax must fail closed");
  if (!r9k1.ok) assert.equal(r9k1.code, "win32-abi-seam-frame-clobber");

  const btrRsp: Win32X64ShimChunk[] = [
    {
      name: "bad_btr_rsp_reg",
      rva: 0x1420,
      slotIndex: 0,
      unwind: "frame-rbp-ehandler",
      // prolog + `btr qword [rsp], rax` + epilog
      hex: "55 48 89 e5 48 83 e4 f0 48 83 ec 20  48 0f b3 04 24  48 89 ec 5d c3",
    },
  ];
  const r9k2 = verifyWin32X64AbiSeam(btrRsp);
  assert.equal(r9k2.ok, false, "register-indexed btr [rsp], rax must fail closed");
  if (!r9k2.ok) assert.equal(r9k2.code, "win32-abi-seam-frame-clobber");

  const btcAlias: Win32X64ShimChunk[] = [
    {
      name: "bad_btc_alias_reg",
      rva: 0x1420,
      slotIndex: 0,
      unwind: "frame-rbp-ehandler",
      // prolog + `lea rcx, [rbp-8]; btc qword [rcx], rax` + epilog
      hex: "55 48 89 e5 48 83 e4 f0 48 83 ec 20  48 8d 4d f8  48 0f bb 01  48 89 ec 5d c3",
    },
  ];
  const r9k3 = verifyWin32X64AbiSeam(btcAlias);
  assert.equal(r9k3.ok, false, "register-indexed btc [rbp-alias], rax must fail closed");
  if (!r9k3.ok) assert.equal(r9k3.code, "win32-abi-seam-frame-clobber");

  // Positive control: immediate `bts qword [rbp-8], 5` masks imm8 mod 64 so it stays strictly inside [rbp-8..rbp-1].
  const btsImmOk: Win32X64ShimChunk[] = [
    {
      name: "safe_bts_rbp_imm",
      rva: 0x1420,
      slotIndex: 0,
      unwind: "frame-rbp-ehandler",
      hex: "55 48 89 e5 48 83 e4 f0 48 83 ec 20  48 0f ba 6d f8 05  48 89 ec 5d c3",
    },
  ];
  const r9kOk = verifyWin32X64AbiSeam(btsImmOk);
  assert.equal(r9kOk.ok, true, r9kOk.ok ? "" : r9kOk.message);

  // 10. `self_verified` chunk invoking an OS IAT call must fail closed!
  const badSvIat: Win32X64ShimChunk[] = [
    {
      name: "bad_sv_iat",
      rva: 0x2800,
      slotIndex: -1,
      unwind: "frame-rbp-ehandler",
      kind: "self_verified",
      // prolog (12 B) + `ff 15 ee 97 01 00` -> 0x2812 + 0x197ee = 0x1C000 (ExitProcess) + epilog
      hex: "55 48 89 e5 48 83 e4 f0 48 83 ec 20  ff 15 ee 97 01 00  48 89 ec 5d c3",
    },
  ];
  const r10 = verifyWin32X64AbiSeam(badSvIat);
  assert.equal(r10.ok, false);
  if (!r10.ok) assert.equal(r10.code, "win32-abi-seam-self-verified-iat-call");
});

test("packWin32X64PortablePe refuses unsafe stores and unrepresentable frames, emits valid PE32+ (.reloc/.pdata/Commit==Reserve), and catches any 1-byte tamper", () => {
  // 1. Refuse unsafe arbitrary store (`mov dword [rdi], 1` writes read-only HostContext!)
  const unsafeRes = packWin32X64PortablePe({
    coreBytes: [0xc7, 0x07, 0x01, 0x00, 0x00, 0x00, 0x31, 0xff, 0xe8, 0xe3, 0xff, 0xff, 0xff],
    allowedHostSlots: ["host_exit"],
  });
  assert.equal(unsafeRes.ok, false);

  // 2. Refuse unrepresentable dynamic stack frame (`sub rsp, rax; ret`)
  const dynFrame = extractWin32X64CoreUnwindEntries([0x48, 0x29, 0xc4, 0xc3]);
  assert.equal(dynFrame.ok, false);
  if (!dynFrame.ok) assert.equal(dynFrame.code, "win32-unrepresentable-frame");

  // 3. Refuse unknown slot (`host_nonexistent`) + pack verbatim OS-free PORTABLE_PINGPONG_X64_HEX (slots 26..32)!
  const badSlot = packWin32X64PortablePe({
    coreBytes: parsePilotBytes(PORTABLE_ECHO_X64),
    allowedHostSlots: ["host_exit", "host_write", "host_nonexistent"],
  });
  assert.equal(badSlot.ok, false);
  if (!badSlot.ok) assert.equal(badSlot.code, "host-slot-unknown");

  const ppBytes = parsePortablePingpongBytes();
  const ppPacked = packWin32X64PortablePe({
    coreBytes: ppBytes,
    rodataBytes: PORTABLE_PINGPONG_RODATA_BYTES,
    allowedHostSlots: PORTABLE_PINGPONG_ALLOWED_SLOTS,
  });
  assert.equal(ppPacked.ok, true, ppPacked.ok ? "" : `${ppPacked.code}: ${ppPacked.message}`);
  if (ppPacked.ok) {
    const ppHdr = inspectWin32X64PeHeaders(ppPacked.image);
    assert.equal(ppHdr.ok, true, ppHdr.ok ? "" : `${ppHdr.code}: ${ppHdr.message}`);
    if (ppHdr.ok) {
      assert.deepEqual(ppHdr.importedDlls, ["KERNEL32.dll", "bcrypt.dll", "WS2_32.dll"]);
    }
    const ppRederiv = verifyWin32X64PeRederivation(
      ppPacked.image,
      ppBytes,
      PORTABLE_PINGPONG_ALLOWED_SLOTS,
      PORTABLE_PINGPONG_RODATA_BYTES,
    );
    assert.equal(ppRederiv.ok, true);
  }

  // 4. Pack all 3 unchanged OS-free x86-64 pilots (cat, echo, wc) + framed core and audit headers + re-derivation
  for (const spec of [PORTABLE_CAT_X64, PORTABLE_ECHO_X64, PORTABLE_WC_X64]) {
    const coreBytes = parsePilotBytes(spec);
    const packed = packWin32X64PortablePe({
      coreBytes,
      allowedHostSlots: spec.allowedHostSlots,
    });
    assert.equal(packed.ok, true, packed.ok ? "" : `${spec.name}: ${packed.code} ${packed.message}`);
    if (!packed.ok) continue;

    assert.equal(packed.image.length, WIN32_X64_LAYOUT.totalFileBytes);
    assert.equal(packed.receipt.target, "win32-x86_64");
    assert.equal(packed.receipt.write_safety, "proved-in-bounds");
    assert.equal(packed.receipt.os_boundary, "host-table-only");
    assert.equal(packed.receipt.launcher_policy, "not-run");

    const audit = inspectWin32X64PeHeaders(packed.image);
    assert.equal(audit.ok, true, audit.ok ? "" : `${audit.code}: ${audit.message}`);
    if (audit.ok) {
      assert.equal(audit.stackCommit, audit.stackReserve);
      assert.ok(audit.stackReserve >= 0x40000);
      assert.equal(audit.sectionCount, 6);
      assert.ok(audit.relocEntryCount >= 1);
      assert.ok(audit.pdataCount >= 6);
      assert.ok(audit.thunkEhandlerCount >= spec.allowedHostSlots.length);
      assert.deepEqual(audit.importedDlls, ["KERNEL32.dll", "bcrypt.dll", "WS2_32.dll"]);
    }

    const rederivOk = verifyWin32X64PeRederivation(packed.image, coreBytes, spec.allowedHostSlots);
    assert.equal(rederivOk.ok, true);

    // 1-byte tamper in header, shim, trampoline, core, and .rdata must all fail re-derivation!
    for (const off of [0x10, 0x1005, 0x3ff0, 0x4000, 0x1c800, 0x1f008]) {
      const tampered = Uint8Array.from(packed.image);
      tampered[off] = (tampered[off]! ^ 0x01) & 0xff;
      const rederivBad = verifyWin32X64PeRederivation(tampered, coreBytes, spec.allowedHostSlots);
      assert.equal(rederivBad.ok, false, `expected tamper at 0x${off.toString(16)} to fail`);
    }
  }

  // 5. Inspect negative header checks (stack commit mismatch, stripped relocs)
  const framed = packWin32X64PortablePe({
    coreBytes: FRAMED_WRITE_CORE_X64,
    allowedHostSlots: ["host_exit", "host_write"],
  });
  assert.equal(framed.ok, true);
  if (framed.ok) {
    const badStack = Uint8Array.from(framed.image);
    new DataView(badStack.buffer).setUint32(0x98 + 80, 0x1000, true); // Commit != Reserve
    const sRes = inspectWin32X64PeHeaders(badStack);
    assert.equal(sRes.ok, false);
    if (!sRes.ok) assert.equal(sRes.code, "pe-stack-commit-mismatch");

    const strippedReloc = Uint8Array.from(framed.image);
    new DataView(strippedReloc.buffer).setUint16(0x84 + 18, 0x0023, true); // set RELOCS_STRIPPED
    const rRes = inspectWin32X64PeHeaders(strippedReloc);
    assert.equal(rRes.ok, false);
    if (!rRes.ok) assert.equal(rRes.code, "pe-relocs-stripped");

    // Disallowed bcrypt.dll function import must fail closed
    const badBcrypt = Uint8Array.from(framed.image);
    const bcIlt = new DataView(badBcrypt.buffer).getUint32(WIN32_X64_LAYOUT.importDirRva + 20, true);
    const bcHint = new DataView(badBcrypt.buffer).getUint32(bcIlt, true);
    badBcrypt.set(Buffer.from("BCryptEvil\0", "ascii"), bcHint + 2);
    const bRes = inspectWin32X64PeHeaders(badBcrypt);
    assert.equal(bRes.ok, false);
    if (!bRes.ok) assert.equal(bRes.code, "pe-disallowed-import");

    // Disallowed WS2_32.dll function import must fail closed
    const badWs2 = Uint8Array.from(framed.image);
    const wsIlt = new DataView(badWs2.buffer).getUint32(WIN32_X64_LAYOUT.importDirRva + 40, true);
    const wsHint = new DataView(badWs2.buffer).getUint32(wsIlt, true);
    badWs2.set(Buffer.from("WSASocketW\0", "ascii"), wsHint + 2);
    const wRes = inspectWin32X64PeHeaders(badWs2);
    assert.equal(wRes.ok, false);
    if (!wRes.ok) assert.equal(wRes.code, "pe-disallowed-import");
  }

  // 6. Enabling `host_dir_close` (17) without `host_close` (3) must still emit `slot_3_close` body
  //    while keeping slot 3's trampoline trap-stamped (`0xCC`).
  const dirOnlyX64 = packWin32X64PortablePe({
    coreBytes: [0x31, 0xff, 0xe8, 0xe9, 0xff, 0xff, 0xff], // xor edi, edi; call host_exit
    allowedHostSlots: ["host_exit", "host_dir_open", "host_dir_close"],
  });
  assert.equal(dirOnlyX64.ok, true);
  if (dirOnlyX64.ok) {
    assert.notEqual(dirOnlyX64.image[0x1830], 0xcc); // slot_3_close body emitted for slot_17_dir_close tail jump
    assert.equal(dirOnlyX64.image[0x3fc0], 0xcc);    // slot 3 trampoline stays trap-stamped
  }
});

test("runWin32PortableNative refuses unverified execution natively (R2) and parseWin32GuestExecJson normalizes results", () => {
  const refused = runWin32PortableNative({
    coreBytes: parsePilotBytes(PORTABLE_ECHO_X64),
    allowedHostSlots: PORTABLE_ECHO_X64.allowedHostSlots,
    unverified: true,
  });
  assert.equal(refused.ok, false);
  assert.equal(refused.outcome, "refused");
  assert.equal(refused.code, "win32-unverified-native-refused");

  // Helper env scrubbing strips host secrets/tokens while preserving only SystemRoot.
  const scrubbed = buildScrubbedWin32HelperEnv({
    SystemRoot: "C:\\Windows",
    OPENAI_API_KEY: "sk-secret",
    GITHUB_TOKEN: "ghp_secret",
    ZERO_XPLAT_SECRET: "do-not-leak",
  });
  assert.deepEqual(scrubbed, { SystemRoot: "C:\\Windows" });
  assert.equal("OPENAI_API_KEY" in scrubbed, false);
  assert.equal("GITHUB_TOKEN" in scrubbed, false);
  assert.equal("ZERO_XPLAT_SECRET" in scrubbed, false);

  // Native helper enforces System32 DLL search order and SystemRoot-only Unicode guest env block.
  const win32HelperSrc = readFileSync(join(ROOT, "native", "guest-exec-win32.c"), "utf8");
  assert.ok(win32HelperSrc.includes("SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32)"));
  assert.ok(win32HelperSrc.includes("GetSystemWindowsDirectoryW"));
  assert.ok(win32HelperSrc.includes("CREATE_UNICODE_ENVIRONMENT"));
  assert.ok(win32HelperSrc.includes("guest_env"));

  const parsed = parseWin32GuestExecJson(
    JSON.stringify({
      ok: true,
      outcome: "trap",
      exit: 0,
      fault_code: "0x80000003",
      fault_name: "EXCEPTION_BREAKPOINT",
      fault_in_image: true,
      fault_rva: "0x152C",
      image_base: "0x7FF7AFA30000",
      relocated: true,
      saw_startup_breakpoint: true,
      acg_applied: true,
      force_reloc_applied: true,
      wall_ms: 16,
      unwind_frames: [
        { rva: "0x152D", has_pdata: true, has_ehandler: true },
        { rva: "0x401A", has_pdata: true, has_ehandler: false },
        { rva: "0x1113", has_pdata: true, has_ehandler: false },
      ],
      stdout: "",
      stderr: "",
      stdout_truncated: false,
      stderr_truncated: false,
    }),
  );
  assert.equal(parsed.ok, true);
  assert.equal(parsed.outcome, "trap");
  assert.equal(parsed.relocated, true);
  assert.equal(parsed.unwindFrames?.length, 3);
  assert.equal(parsed.unwindFrames?.[0]?.hasEhandler, true);

  const emptyErr = parseWin32GuestExecJson("");
  assert.equal(emptyErr.ok, false);
  assert.equal(emptyErr.outcome, "exec_error");
});

const isWin32X64 = process.platform === "win32" && process.arch === "x64";
const requireWin32 = process.env["ZERO_REQUIRE_WIN32_X64"] === "1";

test(
  "live win32-x86_64 guest-exec-win32 conformance, ASLR/ACG, UTF-8, timeout, RO .ctx fault, disabled-slot trap, check_out_buf, and native RtlVirtualUnwind across shim/core seam",
  {
    skip:
      !isWin32X64 && !requireWin32
        ? `win32-x86_64 native runner test runs on win32/x64 (host=${process.platform}/${process.arch})`
        : false,
  },
  () => {
    assert.equal(isWin32X64, true, "ZERO_REQUIRE_WIN32_X64=1 requires win32/x64 host");
    const helper = existsSync(resolve("dist", "guest-exec-win32.exe"))
      ? resolve("dist", "guest-exec-win32.exe")
      : ensureWin32GuestExecHelper();

    // 1. Identical OS-free `echo` core with UTF-8, quoted spaces, and Win32 CRT backslash-quote edge cases
    const echoRes = runWin32PortableNative({
      coreBytes: parsePilotBytes(PORTABLE_ECHO_X64),
      allowedHostSlots: PORTABLE_ECHO_X64.allowedHostSlots,
      args: ["hello", "win 2025", "café", "東京", "C:\\foo bar\\", 'a"b', 'a\\"b', 'a\\\\"b'],
      debugEvents: true,
      helperPath: helper,
    });
    assert.equal(echoRes.ok, true, echoRes.error);
    assert.equal(echoRes.outcome, "exited");
    assert.equal(echoRes.exit, 0);
    assert.equal(echoRes.stdout, 'hello win 2025 café 東京 C:\\foo bar\\ a"b a\\"b a\\\\"b\n');
    assert.equal(echoRes.relocated, true);
    assert.equal(echoRes.sawStartupBreakpoint, true);
    assert.equal(echoRes.acgApplied, true);
    assert.equal(echoRes.forceRelocApplied, true);
    assert.equal(echoRes.receipt?.launcher_policy, "win32-job-acg");

    // 2. Identical OS-free `cat` core with UTF-8 stdin/stdout
    const catRes = runWin32PortableNative({
      coreBytes: parsePilotBytes(PORTABLE_CAT_X64),
      allowedHostSlots: PORTABLE_CAT_X64.allowedHostSlots,
      stdin: "zero-win32-café-東京\nsecond line\n",
      helperPath: helper,
    });
    assert.equal(catRes.ok, true, catRes.error);
    assert.equal(catRes.outcome, "exited");
    assert.equal(catRes.exit, 0);
    assert.equal(catRes.stdout, "zero-win32-café-東京\nsecond line\n");

    // 3. Identical OS-free `wc` core with 10,000 B stdin and tiny maxOutputBytes=64 (stdin must NOT be truncated by maxOutputBytes!)
    const bigStdin = "a".repeat(9999) + "\n";
    const wcRes = runWin32PortableNative({
      coreBytes: parsePilotBytes(PORTABLE_WC_X64),
      allowedHostSlots: PORTABLE_WC_X64.allowedHostSlots,
      stdin: bigStdin,
      maxOutputBytes: 64,
      helperPath: helper,
    });
    assert.equal(wcRes.ok, true, wcRes.error);
    assert.equal(wcRes.outcome, "exited");
    assert.equal(wcRes.exit, 0);
    assert.equal(wcRes.stdout, "1 1 10000\n");

    // 4. Framed core returning via `ret` to `_start` -> `ExitProcess(0)`
    const framedRes = runWin32PortableNative({
      coreBytes: FRAMED_WRITE_CORE_X64,
      allowedHostSlots: ["host_exit", "host_write"],
      helperPath: helper,
    });
    assert.equal(framedRes.ok, true, framedRes.error);
    assert.equal(framedRes.outcome, "exited");
    assert.equal(framedRes.exit, 0);
    assert.equal(framedRes.stdout, "O");

    // 4b. Phase 10 full Core 0..11 native conformance on win32-x86_64
    const le32 = (v: number): number[] => [v & 0xff, (v >>> 8) & 0xff, (v >>> 16) & 0xff, (v >>> 24) & 0xff];
    const coreX64: number[] = [];
    const callSlotX64 = (slotIdx: number): void => {
      const rel = slotOffset(slotIdx) - (coreX64.length + 5);
      coreX64.push(0xe8, ...le32(rel));
    };
    const failFixupsX64: number[] = [];
    const jccFailX64 = (op2: number): void => {
      coreX64.push(0x0f, op2, 0, 0, 0, 0);
      failFixupsX64.push(coreX64.length);
    };
    coreX64.push(0x4c, 0x8b, 0x67, 0x28); // r12 = scratch_ptr
    coreX64.push(0x4c, 0x89, 0xe7, 0xbe, ...le32(64)); callSlotX64(10); // host_sys_info == 12
    coreX64.push(0x48, 0x83, 0xf8, 12); jccFailX64(0x85);
    coreX64.push(0x41, 0xc6, 0x44, 0x24, 12, 0x3a); // ':'
    coreX64.push(0x49, 0x8d, 0x7c, 0x24, 13, 0xbe, ...le32(32)); callSlotX64(11); // host_user_name == 4
    coreX64.push(0x48, 0x83, 0xf8, 4); jccFailX64(0x85);
    coreX64.push(0x41, 0xc6, 0x44, 0x24, 17, 0x0a); // '\n'
    callSlotX64(6); coreX64.push(0x48, 0x85, 0xc0); jccFailX64(0x84); coreX64.push(0x49, 0x89, 0xc5); // mono -> r13
    callSlotX64(7); coreX64.push(0x48, 0x85, 0xc0); jccFailX64(0x84); // wall > 0
    coreX64.push(0xbf, ...le32(2000000)); callSlotX64(8); coreX64.push(0x48, 0x85, 0xc0); jccFailX64(0x85); // sleep 2ms
    callSlotX64(6); coreX64.push(0x4c, 0x39, 0xe8); jccFailX64(0x82); // monotonic >= r13
    coreX64.push(0x49, 0x8d, 0x7c, 0x24, 64, 0xbe, ...le32(32)); callSlotX64(9); coreX64.push(0x48, 0x83, 0xf8, 32); jccFailX64(0x85);
    coreX64.push(0xbf, ...le32(4096)); callSlotX64(4); coreX64.push(0x48, 0x85, 0xc0); jccFailX64(0x8e); coreX64.push(0x49, 0x89, 0xc6);
    coreX64.push(0x4c, 0x89, 0xf7, 0xbe, ...le32(16)); callSlotX64(9); coreX64.push(0x48, 0x83, 0xf8, 16); jccFailX64(0x85);
    coreX64.push(0x49, 0xc7, 0x06, 0x2a, 0x00, 0x00, 0x00, 0x49, 0x83, 0x3e, 0x2a); jccFailX64(0x85);
    coreX64.push(0x4c, 0x89, 0xf7, 0xbe, ...le32(4096)); callSlotX64(5); coreX64.push(0x48, 0x85, 0xc0); jccFailX64(0x85);
    coreX64.push(0x31, 0xff); callSlotX64(3); coreX64.push(0x48, 0x83, 0xf8, 0xf7); jccFailX64(0x85);
    coreX64.push(0xbf, ...le32(0x10003)); callSlotX64(3); coreX64.push(0x48, 0x83, 0xf8, 0xf7); jccFailX64(0x85);
    coreX64.push(0xbf, ...le32(1), 0x4c, 0x89, 0xe6, 0xba, ...le32(18)); callSlotX64(2);
    coreX64.push(0x31, 0xff); callSlotX64(0);
    const failPosX64 = coreX64.length;
    coreX64.push(0xbf, ...le32(1)); callSlotX64(0);
    for (const endPos of failFixupsX64) {
      const b = le32(failPosX64 - endPos);
      for (let k = 0; k < 4; k++) coreX64[endPos - 4 + k] = b[k]!;
    }
    const coreX64Res = runWin32PortableNative({
      coreBytes: coreX64,
      allowedHostSlots: [
        "host_exit", "host_write", "host_close", "host_mem_alloc", "host_mem_free",
        "host_clock_mono_ns", "host_clock_wall_ns", "host_sleep_ns",
        "host_get_random", "host_sys_info", "host_user_name",
      ],
      helperPath: helper,
    });
    assert.equal(coreX64Res.ok, true, coreX64Res.error);
    assert.equal(coreX64Res.outcome, "exited");
    assert.equal(coreX64Res.exit, 0);
    assert.equal(coreX64Res.stdout, "win32 x86_64:user\n");

    // 4c. Phase 11 FS 12..25 native conformance on win32-x86_64
    const fsTmp = mkdtempSync(join(tmpdir(), "zl-win64-fs-"));
    try {
      const fsX64: number[] = [];
      const fCall = (slotIdx: number): void => {
        const rel = slotOffset(slotIdx) - (fsX64.length + 5);
        fsX64.push(0xe8, ...le32(rel));
      };
      const fFixups: number[] = [];
      const fJcc = (op2: number): void => { fsX64.push(0x0f, op2, 0, 0, 0, 0); fFixups.push(fsX64.length); };
      const fsRodata = new Uint8Array(512);
      const enc = new TextEncoder();
      const putS = (at: number, s: string): { at: number; len: number } => {
        const b = enc.encode(s);
        fsRodata.set(b, at);
        return { at, len: b.length };
      };
      const sD = putS(0, join(fsTmp, "d1"));
      const sF1 = putS(96, join(fsTmp, "d1", "a.txt"));
      const sF2 = putS(192, join(fsTmp, "d1", "b.txt"));
      const sF3 = putS(288, join(fsTmp, "d1", "c.txt"));
      const sHi = putS(384, "hello");
      const sWo = putS(400, "world");
      const sOk = putS(416, "FS_OK");
      // r12 = .rodata (lea r12, [rip + 0x13ff9] -> 0x18000), r13 = scratch_ptr ([rdi+40]), r14 = handle
      fsX64.push(0x4c, 0x8d, 0x25, 0xf9, 0x3f, 0x01, 0x00, 0x4c, 0x8b, 0x6f, 0x28);
      const leaRo = (reg: "rdi" | "rsi" | "rdx", at: number): void => {
        const modrm = reg === "rdi" ? 0xbc : reg === "rsi" ? 0xb4 : 0x94;
        fsX64.push(0x49, 0x8d, modrm, 0x24, ...le32(at));
      };
      // 1. getcwd(r13, 256) > 0
      fsX64.push(0x4c, 0x89, 0xef, 0xbe, ...le32(256)); fCall(23); fsX64.push(0x48, 0x85, 0xc0); fJcc(0x8e);
      // 2. mkdir(d1) == 0
      leaRo("rdi", sD.at); fsX64.push(0xbe, ...le32(sD.len), 0xba, ...le32(0o755)); fCall(18); fsX64.push(0x48, 0x85, 0xc0); fJcc(0x85);
      // 3. open(a.txt, WRONLY|CREAT|TRUNC=0x32, 0644) > 0 -> r14
      leaRo("rdi", sF1.at); fsX64.push(0xbe, ...le32(sF1.len), 0xba, ...le32(0x32), 0xb9, ...le32(0o644)); fCall(12); fsX64.push(0x48, 0x85, 0xc0); fJcc(0x8e); fsX64.push(0x49, 0x89, 0xc6);
      // 4. write(r14, "hello", 5) == 5
      fsX64.push(0x4c, 0x89, 0xf7); leaRo("rsi", sHi.at); fsX64.push(0xba, ...le32(sHi.len)); fCall(2); fsX64.push(0x48, 0x83, 0xf8, 5); fJcc(0x85);
      // 5. fstat(r14, r13) == 0, size == 5, kind == 8
      fsX64.push(0x4c, 0x89, 0xf7, 0x4c, 0x89, 0xee); fCall(14); fsX64.push(0x48, 0x85, 0xc0); fJcc(0x85);
      fsX64.push(0x49, 0x83, 0x7d, 0, 5); fJcc(0x85);
      fsX64.push(0x41, 0x83, 0x7d, 12, 8); fJcc(0x85);
      // 6. seek(r14, 0, 0) == 0; close(r14) == 0; close(r14) < 0
      fsX64.push(0x4c, 0x89, 0xf7, 0x31, 0xf6, 0x31, 0xd2); fCall(25); fsX64.push(0x48, 0x85, 0xc0); fJcc(0x85);
      fsX64.push(0x4c, 0x89, 0xf7); fCall(3); fsX64.push(0x48, 0x85, 0xc0); fJcc(0x85);
      fsX64.push(0x4c, 0x89, 0xf7); fCall(3); fsX64.push(0x48, 0x85, 0xc0); fJcc(0x89);
      // 7. open(a.txt, RDWR|APPEND=0x43, 0) -> write("world") -> seek(0) -> read(32)==10 -> close
      leaRo("rdi", sF1.at); fsX64.push(0xbe, ...le32(sF1.len), 0xba, ...le32(0x43), 0x31, 0xc9); fCall(12); fsX64.push(0x48, 0x85, 0xc0); fJcc(0x8e); fsX64.push(0x49, 0x89, 0xc6);
      fsX64.push(0x4c, 0x89, 0xf7); leaRo("rsi", sWo.at); fsX64.push(0xba, ...le32(sWo.len)); fCall(2); fsX64.push(0x48, 0x83, 0xf8, 5); fJcc(0x85);
      fsX64.push(0x4c, 0x89, 0xf7, 0x31, 0xf6, 0x31, 0xd2); fCall(25); fsX64.push(0x48, 0x85, 0xc0); fJcc(0x85);
      fsX64.push(0x4c, 0x89, 0xf7, 0x4c, 0x89, 0xee, 0xba, ...le32(32)); fCall(1); fsX64.push(0x48, 0x83, 0xf8, 10); fJcc(0x85);
      fsX64.push(0x4c, 0x89, 0xf7); fCall(3); fsX64.push(0x48, 0x85, 0xc0); fJcc(0x85);
      // 8. utimes + stat(size==10) + chmod(0444, 0644) + rename + link
      leaRo("rdi", sF1.at); fsX64.push(0xbe, ...le32(sF1.len), 0xba, ...le32(1700000000), 0xb9, ...le32(1700000100)); fCall(22); fsX64.push(0x48, 0x85, 0xc0); fJcc(0x85);
      leaRo("rdi", sF1.at); fsX64.push(0xbe, ...le32(sF1.len), 0x4c, 0x89, 0xea, 0xb9, ...le32(1)); fCall(13); fsX64.push(0x48, 0x85, 0xc0); fJcc(0x85);
      fsX64.push(0x49, 0x83, 0x7d, 0, 10); fJcc(0x85);
      leaRo("rdi", sF1.at); fsX64.push(0xbe, ...le32(sF1.len), 0xba, ...le32(0o444)); fCall(24); fsX64.push(0x48, 0x85, 0xc0); fJcc(0x85);
      // Verify stat on read-only file returns mode 0o444 (0x124), not 0o044
      leaRo("rdi", sF1.at); fsX64.push(0xbe, ...le32(sF1.len), 0x4c, 0x89, 0xea, 0xb9, ...le32(1)); fCall(13); fsX64.push(0x48, 0x85, 0xc0); fJcc(0x85);
      fsX64.push(0x41, 0x81, 0x7d, 8, ...le32(0o444)); fJcc(0x85);
      leaRo("rdi", sF1.at); fsX64.push(0xbe, ...le32(sF1.len), 0xba, ...le32(0o644)); fCall(24); fsX64.push(0x48, 0x85, 0xc0); fJcc(0x85);
      leaRo("rdi", sF1.at); fsX64.push(0xbe, ...le32(sF1.len)); leaRo("rdx", sF2.at); fsX64.push(0xb9, ...le32(sF2.len)); fCall(20); fsX64.push(0x48, 0x85, 0xc0); fJcc(0x85);
      leaRo("rdi", sF2.at); fsX64.push(0xbe, ...le32(sF2.len)); leaRo("rdx", sF3.at); fsX64.push(0xb9, ...le32(sF3.len), 0x45, 0x31, 0xc0); fCall(21); fsX64.push(0x48, 0x85, 0xc0); fJcc(0x85);
      // 9. dir_open(file)<0; dir_open(dir)>0 -> undersized dir_read(1)==-22 (keeps pending!) -> retry dir_read(64)>0 with trailing '\n' (0x0a) -> dir_close == 0
      leaRo("rdi", sF2.at); fsX64.push(0xbe, ...le32(sF2.len)); fCall(15); fsX64.push(0x48, 0x85, 0xc0); fJcc(0x89);
      leaRo("rdi", sD.at); fsX64.push(0xbe, ...le32(sD.len)); fCall(15); fsX64.push(0x48, 0x85, 0xc0); fJcc(0x8e); fsX64.push(0x49, 0x89, 0xc6);
      // Undersized buffer (1 byte, too small even for ".\n") must return -22 (-EINVAL) without consuming entry
      fsX64.push(0x4c, 0x89, 0xf7, 0x4c, 0x89, 0xee, 0xba, ...le32(1)); fCall(16); fsX64.push(0x48, 0x83, 0xf8, 0xea); fJcc(0x85);
      // Retry with 64-byte buffer: must return >0 AND end with '\n' (0x0a), NOT NUL (0x00)
      fsX64.push(0x4c, 0x89, 0xf7, 0x4c, 0x89, 0xee, 0xba, ...le32(64)); fCall(16); fsX64.push(0x48, 0x85, 0xc0); fJcc(0x8e);
      fsX64.push(0x41, 0x80, 0x7c, 0x05, 0xff, 0x0a); fJcc(0x85); // cmp byte [r13 + rax - 1], 0x0a
      // Verify second entry is also present (undersized read did not skip first entry; >= 2 entries exist)
      fsX64.push(0x4c, 0x89, 0xf7, 0x4c, 0x89, 0xee, 0xba, ...le32(64)); fCall(16); fsX64.push(0x48, 0x85, 0xc0); fJcc(0x8e);
      fsX64.push(0x41, 0x80, 0x7c, 0x05, 0xff, 0x0a); fJcc(0x85); // cmp byte [r13 + rax - 1], 0x0a
      fsX64.push(0x4c, 0x89, 0xf7); fCall(17); fsX64.push(0x48, 0x85, 0xc0); fJcc(0x85);
      // 10. unlink b.txt, c.txt, rmdir d1; write "FS_OK", exit(0)
      leaRo("rdi", sF2.at); fsX64.push(0xbe, ...le32(sF2.len), 0x31, 0xd2); fCall(19); fsX64.push(0x48, 0x85, 0xc0); fJcc(0x85);
      leaRo("rdi", sF3.at); fsX64.push(0xbe, ...le32(sF3.len), 0x31, 0xd2); fCall(19); fsX64.push(0x48, 0x85, 0xc0); fJcc(0x85);
      leaRo("rdi", sD.at); fsX64.push(0xbe, ...le32(sD.len), 0xba, ...le32(1)); fCall(19); fsX64.push(0x48, 0x85, 0xc0); fJcc(0x85);
      fsX64.push(0xbf, ...le32(1)); leaRo("rsi", sOk.at); fsX64.push(0xba, ...le32(sOk.len)); fCall(2);
      fsX64.push(0x31, 0xff); fCall(0);
      const fsFailPos = fsX64.length;
      fsX64.push(0xbf, ...le32(1)); fCall(0);
      for (const endPos of fFixups) {
        const b = le32(fsFailPos - endPos);
        for (let k = 0; k < 4; k++) fsX64[endPos - 4 + k] = b[k]!;
      }
      const fsX64Res = runWin32PortableNative({
        coreBytes: fsX64,
        rodataBytes: fsRodata,
        allowedHostSlots: [
          "host_exit", "host_read", "host_write", "host_close",
          "host_open", "host_stat", "host_fstat", "host_dir_open", "host_dir_read", "host_dir_close",
          "host_mkdir", "host_unlink", "host_rename", "host_link", "host_utimes", "host_getcwd", "host_chmod", "host_seek",
        ],
        helperPath: helper,
      });
      assert.equal(fsX64Res.ok, true, fsX64Res.error);
      assert.equal(fsX64Res.outcome, "exited");
      assert.equal(fsX64Res.exit, 0);
      assert.equal(fsX64Res.stdout, "FS_OK");
    } finally {
      rmSync(fsTmp, { recursive: true, force: true });
    }

    // 4c. Phase 12 Net & poll 26..32 loopback conformance on win32-x86_64
    const netX64: number[] = [];
    const nLe32 = (v: number): number[] => [v & 0xff, (v >>> 8) & 0xff, (v >>> 16) & 0xff, (v >>> 24) & 0xff];
    const nCall = (slot: number): void => {
      const next = netX64.length + 5;
      netX64.push(0xe8, ...nLe32((slotOffset(slot) - next) | 0));
    };
    const nFail = (step: number): void => { netX64.push(0xbf, ...nLe32(step)); nCall(0); };
    const nEq = (val: number, step: number): void => { netX64.push(0x48, 0x3d, ...nLe32(val), 0x74, 10); nFail(step); };
    const nGt0 = (step: number): void => { netX64.push(0x48, 0x85, 0xc0, 0x7f, 10); nFail(step); };
    const WIN64_NET_PORT = 39442;
    netX64.push(0x55, 0x53, 0x41, 0x54, 0x41, 0x55, 0x41, 0x56, 0x41, 0x57, 0x48, 0x83, 0xec, 0x08);
    netX64.push(0x4c, 0x8b, 0x67, 0x28);
    const nLeaNext = netX64.length + 7;
    netX64.push(0x4c, 0x8d, 0x2d, ...nLe32(0x14000 - nLeaNext));
    netX64.push(0x41, 0xc7, 0x04, 0x24, 0x7f, 0x00, 0x00, 0x01);
    netX64.push(0x4c, 0x89, 0xe7, 0xbe, ...nLe32(WIN64_NET_PORT), 0xba, ...nLe32(16)); nCall(26); nGt0(1); netX64.push(0x49, 0x89, 0xc6);
    netX64.push(0x4c, 0x89, 0xe7, 0xbe, ...nLe32(WIN64_NET_PORT), 0xba, ...nLe32(16)); nCall(26); nEq(-98, 2);
    netX64.push(0x4c, 0x89, 0xf7); nCall(27); nEq(-11, 3);
    nCall(30); nGt0(4); netX64.push(0x49, 0x89, 0xc7);
    netX64.push(0x4c, 0x89, 0xff, 0xbe, ...nLe32(1), 0x4c, 0x89, 0xf2, 0xb9, ...nLe32(1), 0x41, 0xb8, ...nLe32(100)); nCall(31); nEq(0, 5);
    netX64.push(0x4c, 0x89, 0xff, 0x49, 0x8d, 0x74, 0x24, 64, 0xba, ...nLe32(8), 0xb9, ...nLe32(5)); nCall(32); nEq(0, 6);
    netX64.push(0x4c, 0x89, 0xe7, 0xbe, ...nLe32(WIN64_NET_PORT)); nCall(28); nGt0(7); netX64.push(0x48, 0x89, 0xc3);
    netX64.push(0x4c, 0x89, 0xff, 0x49, 0x8d, 0x74, 0x24, 64, 0xba, ...nLe32(8), 0xb9, ...nLe32(1000)); nCall(32); nGt0(8);
    netX64.push(0x41, 0x8b, 0x44, 0x24, 64); nEq(100, 81);
    netX64.push(0x41, 0x8b, 0x44, 0x24, 68, 0x83, 0xe0, 1); nEq(1, 82);
    netX64.push(0x4c, 0x89, 0xf7); nCall(27); nGt0(9); netX64.push(0x48, 0x89, 0xc5);
    netX64.push(0x4c, 0x89, 0xff, 0xbe, ...nLe32(1), 0x48, 0x89, 0xea, 0xb9, ...nLe32(1), 0x41, 0xb8, ...nLe32(200)); nCall(31); nEq(0, 10);
    netX64.push(0x48, 0x89, 0xdf, 0x4c, 0x89, 0xee, 0xba, ...nLe32(4)); nCall(2); nEq(4, 11);
    netX64.push(0x4c, 0x89, 0xff, 0x49, 0x8d, 0x74, 0x24, 64, 0xba, ...nLe32(8), 0xb9, ...nLe32(1000)); nCall(32); nGt0(12);
    netX64.push(0x41, 0x8b, 0x44, 0x24, 64); nEq(200, 121);
    netX64.push(0x41, 0x8b, 0x44, 0x24, 68, 0x83, 0xe0, 1); nEq(1, 122);
    netX64.push(0x48, 0x89, 0xef, 0x49, 0x8d, 0xb4, 0x24, ...nLe32(256), 0xba, ...nLe32(16)); nCall(1); nEq(4, 13);
    netX64.push(0x41, 0x8b, 0x84, 0x24, ...nLe32(256), 0x41, 0x3b, 0x45, 0x00, 0x74, 10); nFail(131);
    netX64.push(0x4c, 0x89, 0xff, 0xbe, ...nLe32(3), 0x48, 0x89, 0xea, 0xb9, ...nLe32(4), 0x41, 0xb8, ...nLe32(201)); nCall(31); nEq(0, 14);
    netX64.push(0x4c, 0x89, 0xff, 0x49, 0x8d, 0x74, 0x24, 64, 0xba, ...nLe32(8), 0xb9, ...nLe32(1000)); nCall(32); nGt0(15);
    netX64.push(0x41, 0x8b, 0x44, 0x24, 64); nEq(201, 151);
    netX64.push(0x41, 0x8b, 0x44, 0x24, 68, 0x83, 0xe0, 4); nEq(4, 152);
    netX64.push(0x48, 0x89, 0xef, 0x49, 0x8d, 0x75, 4, 0xba, ...nLe32(4)); nCall(2); nEq(4, 16);
    netX64.push(0x48, 0x89, 0xef, 0xbe, ...nLe32(1)); nCall(29); nEq(0, 17);
    netX64.push(0x48, 0x89, 0xdf, 0x49, 0x8d, 0xb4, 0x24, ...nLe32(256), 0xba, ...nLe32(16)); nCall(1); nEq(4, 18);
    netX64.push(0x41, 0x8b, 0x84, 0x24, ...nLe32(256), 0x41, 0x3b, 0x45, 0x04, 0x74, 10); nFail(181);
    netX64.push(0x48, 0x89, 0xdf, 0x49, 0x8d, 0xb4, 0x24, ...nLe32(256), 0xba, ...nLe32(16)); nCall(1); nEq(0, 19);
    netX64.push(0x4c, 0x89, 0xff, 0xbe, ...nLe32(2), 0x48, 0x89, 0xea, 0x31, 0xc9, 0x45, 0x31, 0xc0); nCall(31); nEq(0, 20);
    netX64.push(0x4c, 0x89, 0xff, 0xbe, ...nLe32(2), 0x4c, 0x89, 0xf2, 0x31, 0xc9, 0x45, 0x31, 0xc0); nCall(31); nEq(0, 21);
    netX64.push(0x48, 0x89, 0xef); nCall(3); nEq(0, 22);
    netX64.push(0x48, 0x89, 0xdf); nCall(3); nEq(0, 221);
    netX64.push(0x4c, 0x89, 0xf7); nCall(3); nEq(0, 222);
    netX64.push(0x4c, 0x89, 0xff); nCall(3); nEq(0, 223);
    netX64.push(0x4c, 0x89, 0xe7, 0xbe, ...nLe32(WIN64_NET_PORT)); nCall(28); nEq(-111, 23);
    netX64.push(0xbf, ...nLe32(9999)); nCall(27); nEq(-9, 24);
    netX64.push(0xbf, ...nLe32(9999), 0xbe, ...nLe32(1)); nCall(29); nEq(-9, 241);
    netX64.push(0xbf, ...nLe32(1), 0x49, 0x8d, 0x75, 8, 0xba, ...nLe32(7)); nCall(2);
    netX64.push(0x31, 0xff); nCall(0);
    netX64.push(0x48, 0x83, 0xc4, 0x08, 0x41, 0x5f, 0x41, 0x5e, 0x41, 0x5d, 0x41, 0x5c, 0x5b, 0x5d, 0xc3);
    const netX64Res = runWin32PortableNative({
      coreBytes: netX64,
      rodataBytes: Array.from(Buffer.from("PINGPONGNET_OK\n", "utf8")),
      allowedHostSlots: [
        "host_exit", "host_read", "host_write", "host_close",
        "host_tcp_listen", "host_tcp_accept", "host_tcp_connect", "host_tcp_shutdown",
        "host_poll_create", "host_poll_ctl", "host_poll_wait",
      ],
      helperPath: helper,
    });
    assert.equal(netX64Res.ok, true, netX64Res.error);
    assert.equal(netX64Res.outcome, "exited");
    assert.equal(netX64Res.exit, 0);
    assert.equal(netX64Res.stdout, "NET_OK\n");

    // 5. Infinite-loop timeout enforced cleanly by Job Object + deadline
    const loopRes = runWin32PortableNative({
      coreBytes: [0xeb, 0xfe],
      allowedHostSlots: ["host_exit"],
      timeoutMs: 300,
      debugEvents: true,
      helperPath: helper,
    });
    assert.equal(loopRes.ok, true, loopRes.error);
    assert.equal(loopRes.outcome, "timeout");

    // 6-9. Low-level patched hardware enforcement tests via guest-exec-win32.exe directly:
    //      (a) disabled-slot `int3` trap at `0x3FE0` (both Debug & VEH modes)
    //      (b) hardware RO `.ctx` write fault (`ACCESS_VIOLATION` at `0x4000`, both Debug & VEH modes)
    //      (c) runtime `check_out_buf` defense-in-depth returning `-14` (`-EFAULT`)
    //      (d) LIVE Windows `RtlVirtualUnwind` crossing `slot_2_write` (ehandler=true) -> framed `core_main` -> `_start`!
    const tmp = mkdtempSync(join(tmpdir(), "zero-win32-hw-"));
    try {
      const catPacked = packWin32X64PortablePe({
        coreBytes: parsePilotBytes(PORTABLE_CAT_X64),
        allowedHostSlots: ["host_exit", "host_read", "host_write"],
      });
      assert.equal(catPacked.ok, true);
      if (!catPacked.ok) return;

      // (a) Disabled slot 1 trampoline (`0x3FE0..0x3FEF` filled with `0xCC`)
      const trapImg = Uint8Array.from(catPacked.image);
      trapImg.fill(0xcc, 0x3fe0, 0x3ff0);
      const trapExe = join(tmp, "trap.exe");
      writeFileSync(trapExe, trapImg);

      const trapDbg = parseWin32GuestExecJson(
        spawnSync(helper, ["--debug-events", "--", trapExe], { encoding: "utf8" }).stdout,
      );
      assert.equal(trapDbg.outcome, "trap");
      assert.equal(trapDbg.faultCode, "0x80000003");
      assert.equal(trapDbg.faultInImage, true);
      assert.equal(trapDbg.faultRva, "0x3FE0");

      const trapVeh = parseWin32GuestExecJson(
        spawnSync(helper, ["--", trapExe], { encoding: "utf8" }).stdout,
      );
      assert.equal(trapVeh.outcome, "trap");
      assert.equal(trapVeh.faultCode, "0x80000003");

      // (b) Write into hardware PAGE_READONLY `.ctx` (`mov dword [rdi], 99`)
      const roImg = Uint8Array.from(catPacked.image);
      roImg.set([0xc7, 0x07, 0x63, 0x00, 0x00, 0x00, 0xc3], 0x4000);
      const roExe = join(tmp, "rofault.exe");
      writeFileSync(roExe, roImg);

      const roDbg = parseWin32GuestExecJson(
        spawnSync(helper, ["--debug-events", "--", roExe], { encoding: "utf8" }).stdout,
      );
      assert.equal(roDbg.outcome, "fault");
      assert.equal(roDbg.faultCode, "0xC0000005");
      assert.equal(roDbg.faultInImage, true);
      assert.equal(roDbg.faultRva, "0x4000");

      const roVeh = parseWin32GuestExecJson(
        spawnSync(helper, ["--", roExe], { encoding: "utf8" }).stdout,
      );
      assert.equal(roVeh.outcome, "fault");
      assert.equal(roVeh.faultCode, "0xC0000005");

      // (c) Runtime `check_out_buf`: hostile core calls `host_read(0, &HostContext, 16)` -> `-14` (`-EFAULT`)
      const outBufImg = Uint8Array.from(catPacked.image);
      outBufImg.set(
        [
          0x48, 0x89, 0xfe,             // mov rsi, rdi (&HostContext)
          0x31, 0xff,                   // xor edi, edi (STDIN)
          0xba, 0x10, 0x00, 0x00, 0x00, // mov edx, 16
          0xe8, 0xd1, 0xff, 0xff, 0xff, // call -0x20 (host_read)
          0x48, 0xf7, 0xd8,             // neg rax -> 14
          0x48, 0x89, 0xc7,             // mov rdi, rax
          0xe8, 0xd6, 0xff, 0xff, 0xff, // call -0x10 (host_exit)
        ],
        0x4000,
      );
      const outBufExe = join(tmp, "outbuf.exe");
      writeFileSync(outBufExe, outBufImg);
      const outBufRun = parseWin32GuestExecJson(
        spawnSync(helper, ["--", outBufExe], { encoding: "utf8", input: "abc" }).stdout,
      );
      assert.equal(outBufRun.outcome, "exited");
      assert.equal(outBufRun.exit, 14);

      // (d) Native `RtlVirtualUnwind` crossing `slot_2_write` (0x152C, ehandler=true) -> framed `core_main` (0x401A) -> `_start` (0x1113)!
      const framedPacked = packWin32X64PortablePe({
        coreBytes: FRAMED_WRITE_CORE_X64,
        allowedHostSlots: ["host_exit", "host_write"],
      });
      assert.equal(framedPacked.ok, true);
      if (!framedPacked.ok) return;
      const unwindImg = Uint8Array.from(framedPacked.image);
      unwindImg[0x152c] = 0xcc; // software int3 inside slot_2_write right after prolog
      const unwindExe = join(tmp, "unwind_seam.exe");
      writeFileSync(unwindExe, unwindImg);

      const unwindRun = parseWin32GuestExecJson(
        spawnSync(helper, ["--unwind-probe", "--", unwindExe], { encoding: "utf8" }).stdout,
      );
      assert.equal(unwindRun.outcome, "trap");
      assert.equal(unwindRun.faultRva, "0x152C");
      assert.ok(unwindRun.unwindFrames !== undefined && unwindRun.unwindFrames.length >= 3);
      assert.equal(unwindRun.unwindFrames[0]?.hasPdata, true);
      assert.equal(unwindRun.unwindFrames[0]?.hasEhandler, true); // slot_2_write thunk boundary
      assert.equal(unwindRun.unwindFrames[1]?.rva, "0x401A");      // framed core_main return site
      assert.equal(unwindRun.unwindFrames[1]?.hasPdata, true);
      assert.equal(unwindRun.unwindFrames[2]?.rva, "0x1113");      // _start return site
      assert.equal(unwindRun.unwindFrames[2]?.hasPdata, true);

      // (e) Simultaneous dirFindData (0x2A000..0x2AFFF) + pollSets (0x2B000+) disjointness and
      // 10-iteration exhausted-dir close (kind=4 distinct from socket kind=6) slot-exhaustion regression
      const dpBytes: number[] = [];
      const dpEmit = (...bs: number[]): void => { for (const b of bs) dpBytes.push(b & 0xff); };
      const dpCall = (s: number): void => {
        const rel = (slotOffset(s) - (dpBytes.length + 5)) | 0;
        dpEmit(0xe8, rel & 0xff, (rel >> 8) & 0xff, (rel >> 16) & 0xff, (rel >> 24) & 0xff);
      };
      const dpFail = (step: number): void => { dpEmit(0xbf, step & 0xff, (step >> 8) & 0xff, 0, 0); dpCall(0); };
      const dpEq = (v: number, step: number): void => {
        dpEmit(0x48, 0x3d, v & 0xff, (v >> 8) & 0xff, (v >> 16) & 0xff, (v >> 24) & 0xff, 0x74, 10);
        dpFail(step);
      };
      const dpGt0 = (step: number): void => { dpEmit(0x48, 0x85, 0xc0, 0x7f, 10); dpFail(step); };
      const dpLea = (reg: "rdi" | "rsi", off: number): void => {
        const disp = (0x14000 + off - (dpBytes.length + 7)) | 0;
        dpEmit(0x48, 0x8d, reg === "rdi" ? 0x3d : 0x35, disp & 0xff, (disp >> 8) & 0xff, (disp >> 16) & 0xff, (disp >> 24) & 0xff);
      };
      dpEmit(0x53, 0x41, 0x54, 0x41, 0x55, 0x41, 0x56, 0x41, 0x57, 0x48, 0x83, 0xec, 0x08);
      dpEmit(0x48, 0x8b, 0x5f, 0x28, 0xc7, 0x03, 0x7f, 0x00, 0x00, 0x01);
      dpLea("rdi", 0); dpEmit(0xbe, 2, 0, 0, 0, 0xba, 0xed, 0x01, 0, 0); dpCall(18);
      dpLea("rdi", 0); dpEmit(0xbe, 4, 0, 0, 0, 0xba, 0x12, 0, 0, 0, 0xb9, 0xa4, 0x01, 0, 0); dpCall(12); dpGt0(9);
      dpEmit(0x48, 0x89, 0xc7); dpCall(3); dpEq(0, 91);
      dpEmit(0x48, 0x89, 0xdf, 0xbe, 39456 & 0xff, (39456 >> 8) & 0xff, 0, 0, 0xba, 8, 0, 0, 0); dpCall(26); dpGt0(1);
      dpEmit(0x49, 0x89, 0xc4);
      dpCall(30); dpGt0(2); dpEmit(0x49, 0x89, 0xc5);
      dpEmit(0x4c, 0x89, 0xef, 0xbe, 1, 0, 0, 0, 0x4c, 0x89, 0xe2, 0xb9, 1, 0, 0, 0, 0x41, 0xb8, 333 & 0xff, (333 >> 8) & 0xff, 0, 0); dpCall(31); dpEq(0, 3);
      dpEmit(0x48, 0x89, 0xdf, 0xbe, 39456 & 0xff, (39456 >> 8) & 0xff, 0, 0); dpCall(28); dpGt0(4); dpEmit(0x49, 0x89, 0xc6);
      dpEmit(0x41, 0xbf, 0, 0, 0, 0);
      const dpLoopStart = dpBytes.length;
      dpLea("rdi", 0); dpEmit(0xbe, 2, 0, 0, 0); dpCall(15); dpGt0(10);
      dpEmit(0x48, 0x89, 0x83, 0x00, 0x02, 0x00, 0x00);
      const dpDrainStart = dpBytes.length;
      dpEmit(0x48, 0x8b, 0xbb, 0x00, 0x02, 0x00, 0x00, 0x48, 0x8d, 0xb3, 0x00, 0x01, 0x00, 0x00, 0xba, 64, 0, 0, 0); dpCall(16);
      dpEmit(0x48, 0x85, 0xc0, 0x7f, (dpDrainStart - (dpBytes.length + 5)) & 0xff);
      dpEq(0, 11);
      // Repeated host_dir_read on exhausted dir_h (kind=4) MUST return 0 (EOF), never -EBADF!
      dpEmit(0x48, 0x8b, 0xbb, 0x00, 0x02, 0x00, 0x00, 0x48, 0x8d, 0xb3, 0x00, 0x01, 0x00, 0x00, 0xba, 64, 0, 0, 0); dpCall(16); dpEq(0, 14);
      dpEmit(0x48, 0x8b, 0xbb, 0x00, 0x02, 0x00, 0x00, 0x48, 0x8d, 0xb3, 0x00, 0x01, 0x00, 0x00, 0xba, 8, 0, 0, 0); dpCall(1); dpEq(-9, 12);
      dpEmit(0x48, 0x8b, 0xbb, 0x00, 0x02, 0x00, 0x00); dpCall(3); dpEq(0, 13);
      dpEmit(0x41, 0xff, 0xc7, 0x41, 0x83, 0xff, 10);
      const dpRelLoop = (dpLoopStart - (dpBytes.length + 6)) | 0;
      dpEmit(0x0f, 0x8c, dpRelLoop & 0xff, (dpRelLoop >> 8) & 0xff, (dpRelLoop >> 16) & 0xff, (dpRelLoop >> 24) & 0xff);
      // Passing poll_h (kind=5) or listen_h (kind=6) to host_dir_read MUST return -EBADF (-9) without corrupting handle kind!
      dpEmit(0x4c, 0x89, 0xef, 0x48, 0x8d, 0xb3, 0x00, 0x01, 0x00, 0x00, 0xba, 64, 0, 0, 0); dpCall(16); dpEq(-9, 15);
      dpEmit(0x4c, 0x89, 0xe7, 0x48, 0x8d, 0xb3, 0x00, 0x01, 0x00, 0x00, 0xba, 64, 0, 0, 0); dpCall(16); dpEq(-9, 16);
      dpEmit(0x4c, 0x89, 0xef, 0x48, 0x8d, 0x73, 0x40, 0xba, 8, 0, 0, 0, 0xb9, 0xd0, 0x07, 0, 0); dpCall(32); dpGt0(20);
      dpEmit(0x8b, 0x43, 0x40); dpEq(333, 21);
      dpEmit(0x4c, 0x89, 0xf7); dpCall(3); dpEq(0, 22);
      dpEmit(0x4c, 0x89, 0xe7); dpCall(3); dpEq(0, 23);
      dpEmit(0x4c, 0x89, 0xef); dpCall(3); dpEq(0, 24);
      dpEmit(0xbf, 1, 0, 0, 0); dpLea("rsi", 4); dpEmit(0xba, 6, 0, 0, 0); dpCall(2);
      dpEmit(0x31, 0xff); dpCall(0);
      dpEmit(0x48, 0x83, 0xc4, 0x08, 0x41, 0x5f, 0x41, 0x5e, 0x41, 0x5d, 0x41, 0x5c, 0x5b, 0xc3);
      const dpRes = runWin32PortableNative({
        coreBytes: dpBytes,
        rodataBytes: Buffer.from("d2/aDP_OK\n", "utf8"),
        allowedHostSlots: [
          "host_exit", "host_read", "host_write", "host_close",
          "host_open", "host_mkdir", "host_dir_open", "host_dir_read",
          "host_tcp_listen", "host_tcp_connect", "host_poll_create", "host_poll_ctl", "host_poll_wait",
        ],
        helperPath: helper,
      });
      assert.equal(dpRes.ok, true, dpRes.error);
      assert.equal(dpRes.outcome, "exited");
      assert.equal(dpRes.exit, 0);
      assert.equal(dpRes.stdout, "DP_OK\n");
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  },
);
