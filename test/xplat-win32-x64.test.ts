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

  const derivedCore = deriveWin32X64ImportAllowlist([
    "host_exit", "host_read", "host_write", "host_close",
    "host_mem_alloc", "host_mem_free", "host_clock_mono_ns", "host_clock_wall_ns",
    "host_sleep_ns", "host_get_random", "host_sys_info", "host_user_name",
  ]);
  assert.equal(derivedCore.ok, true);
  if (derivedCore.ok) {
    assert.equal(derivedCore.imports.includes("BCryptGenRandom"), true);
    assert.equal(derivedCore.imports.includes("VirtualAlloc"), true);
    assert.equal(derivedCore.imports.includes("QueryPerformanceCounter"), true);
  }

  const unimpl = deriveWin32X64ImportAllowlist(["host_exit", "host_open"]);
  assert.equal(unimpl.ok, false);
  if (!unimpl.ok) assert.equal(unimpl.code, "win32-slot-not-implemented");
});

test("verifyWin32X64AbiSeam fails closed on adversarial shim violations", () => {
  // 1. Unpinned IAT call target (`0x1C0D0` outside pinned IAT)
  const badIat: Win32X64ShimChunk[] = [
    {
      name: "bad_iat",
      rva: 0x1420,
      slotIndex: 0,
      unwind: "frame-rbp-ehandler",
      // prolog (12 B) + `ff 15 9e ac 01 00` -> 0x1432 + 0x1ac9e = 0x1C0D0 (unpinned!) + ud2
      hex: "55 48 89 e5 48 83 e4 f0 48 83 ec 20  ff 15 9e ac 01 00  0f 0b",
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

  // 3. Refuse unimplemented Phase 11+ slot (`host_open`)
  const unimplSlot = packWin32X64PortablePe({
    coreBytes: parsePilotBytes(PORTABLE_ECHO_X64),
    allowedHostSlots: ["host_exit", "host_write", "host_open"],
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
    const bcIlt = new DataView(badBcrypt.buffer).getUint32(0x1c100 + 20, true);
    const bcHint = new DataView(badBcrypt.buffer).getUint32(bcIlt, true);
    badBcrypt.set(Buffer.from("BCryptEvil\0", "ascii"), bcHint + 2);
    const bRes = inspectWin32X64PeHeaders(badBcrypt);
    assert.equal(bRes.ok, false);
    if (!bRes.ok) assert.equal(bRes.code, "pe-disallowed-import");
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
