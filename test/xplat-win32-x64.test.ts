import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";

import {
  PORTABLE_CAT_X64,
  PORTABLE_ECHO_X64,
  PORTABLE_WC_X64,
  WIN32_X64_BCRYPT_IMPORTS,
  WIN32_X64_KERNEL32_IMPORTS,
  WIN32_X64_LAYOUT,
  WIN32_X64_MAX_AUDITED_THUNK_BYTES,
  WIN32_X64_MAX_TOTAL_AUDITED_SHIM_BYTES,
  WIN32_X64_SHIM_CHUNKS,
  deriveWin32X64ImportAllowlist,
  ensureWin32GuestExecHelper,
  extractWin32X64CoreUnwindEntries,
  inspectWin32X64PeHeaders,
  packWin32X64PortablePe,
  parsePilotBytes,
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

  // Every observed IAT call must be inside the pinned KERNEL32 + bcrypt allowlists.
  const pinned = new Set<string>([...WIN32_X64_KERNEL32_IMPORTS, ...WIN32_X64_BCRYPT_IMPORTS]);
  for (const api of seam.importsObserved) {
    assert.equal(pinned.has(api), true, `unexpected IAT import ${api}`);
  }

  const derived = deriveWin32X64ImportAllowlist(["host_exit", "host_write"]);
  assert.equal(derived.ok, true);
  if (derived.ok) {
    assert.equal(derived.imports.includes("ExitProcess"), true);
    assert.equal(derived.imports.includes("WriteFile"), true);
    assert.equal(derived.imports.includes("ReadFile"), false);
  }

  const derivedCoreFs = deriveWin32X64ImportAllowlist([
    "host_exit", "host_read", "host_write", "host_close",
    "host_mem_alloc", "host_mem_free", "host_clock_mono_ns", "host_clock_wall_ns",
    "host_sleep_ns", "host_get_random", "host_sys_info", "host_user_name",
    "host_open", "host_stat", "host_fstat", "host_dir_open", "host_dir_read", "host_dir_close",
    "host_mkdir", "host_unlink", "host_rename", "host_link", "host_utimes", "host_getcwd", "host_chmod", "host_seek",
  ]);
  assert.equal(derivedCoreFs.ok, true);
  if (derivedCoreFs.ok) {
    assert.equal(derivedCoreFs.imports.includes("BCryptGenRandom"), true);
    assert.equal(derivedCoreFs.imports.includes("VirtualAlloc"), true);
    assert.equal(derivedCoreFs.imports.includes("QueryPerformanceCounter"), true);
    assert.equal(derivedCoreFs.imports.includes("CreateFileW"), true);
    assert.equal(derivedCoreFs.imports.includes("FindFirstFileW"), true);
    assert.equal(derivedCoreFs.imports.includes("SetFilePointerEx"), true);
  }

  const unimpl = deriveWin32X64ImportAllowlist(["host_exit", "host_tcp_listen"]);
  assert.equal(unimpl.ok, false);
  if (!unimpl.ok) assert.equal(unimpl.code, "win32-slot-not-implemented");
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

  // 3. Refuse unimplemented Phase 12+ slot (`host_tcp_listen`)
  const unimplSlot = packWin32X64PortablePe({
    coreBytes: parsePilotBytes(PORTABLE_ECHO_X64),
    allowedHostSlots: ["host_exit", "host_write", "host_tcp_listen"],
  });
  assert.equal(unimplSlot.ok, false);
  if (!unimplSlot.ok) assert.equal(unimplSlot.code, "win32-slot-not-implemented");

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
      assert.equal(audit.thunkEhandlerCount, spec.allowedHostSlots.length);
      assert.deepEqual(audit.importedDlls, ["KERNEL32.dll", "bcrypt.dll"]);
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
      // r12 = rodata_ptr ([rdi+56]), r13 = scratch_ptr ([rdi+40]), r14 = handle
      fsX64.push(0x4c, 0x8b, 0x67, 0x38, 0x4c, 0x8b, 0x6f, 0x28);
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
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  },
);
