import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";

import { XPLAT_112K_LAYOUT } from "../src/xplat/index.ts";

const ROOT = resolve(import.meta.dirname, "..");

test("native/app-template-win32.c enforces pinned embedded PE payload, W^X VirtualProtect, SysV<->Win64 stack trampoline, high-res timer, checked atomic save, and live alloc tracking", () => {
  const src = readFileSync(resolve(ROOT, "native/app-template-win32.c"), "utf8");

  // Fail-closed pinned embedded PE sections ONLY (no external --payload CLI execution!)
  assert.ok(src.includes(".zlpin"), "must pin payload SHA-256 in .zlpin PE section");
  assert.ok(src.includes(".zlpay"), "must embed payload in .zlpay PE section");
  assert.ok(src.includes("is_unpinned32"), "must refuse unpinned 0x00/0xFF sentinel");
  assert.ok(src.includes("ct_memeq32"), "must compare SHA-256 pin in constant time");
  assert.equal(src.includes('"--payload"'), false, "must NOT accept external --payload CLI flag");
  assert.ok(src.includes("int main(void)"), "must take no external payload CLI arguments");

  // W^X VirtualProtect + guard pages + Per-Monitor DPI v2 + safe guest normal return!
  assert.ok(src.includes("PAGE_NOACCESS"), "must surround regions with PAGE_NOACCESS guard pages");
  assert.ok(src.includes("PAGE_EXECUTE_READ"), "must lock core/thunks W^X with PAGE_EXECUTE_READ");
  assert.ok(src.includes("PAGE_READONLY"), "must lock rodata and HostContext read-only");
  assert.ok(src.includes("DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2"), "must opt into Per-Monitor DPI v2");
  assert.ok(src.includes("zl_enter_guest_x64"), "must include SysV-guest <-> Win64-host stack trampoline");
  assert.ok(src.includes("g_saved_host_rsp"), "must restore host stack cleanly on normal guest return");

  // Hardened timer, save, alloc, full payload capacity, XMM/MXCSR restore, HostContext offsets, and slot 44 invariants!
  assert.ok(src.includes("ZL_PAYLOAD_MAX_BYTES"), "must size .zlpay for full 72 + 16 MiB core + 64 MiB rodata");
  assert.ok(src.includes("#define ZL_CORE_MAX_BYTES    0x1000000ULL"), "must set 16 MiB core cap");
  assert.ok(src.includes("#define ZL_RODATA_MAX_BYTES  0x4000000ULL"), "must set 64 MiB rodata cap");
  assert.ok(src.includes("movups %xmm15"), "must save and restore Win64 non-volatile xmm6..xmm15");
  assert.ok(src.includes("ldmxcsr 160(%rsp)"), "must restore caller MXCSR on normal guest return");
  assert.ok(src.includes("ctx64[5] = (uint64_t)(uintptr_t)scratch_va"), "must place scratch_ptr at shared HostContext +40");
  assert.ok(src.includes("ctx64[6] = ZL_SCRATCH_BYTES"), "must place scratch_len at shared HostContext +48");
  assert.ok(src.includes("ctx32[1] = ftz;"), "must reflect FTZ_ACTIVE (bit 0) in HostContext.flags at +4");
  assert.equal(src.includes("ctx32[1] = 0U;"), false, "HostContext.flags must not hardcode 0 when FTZ/DAZ is enabled");
  assert.ok(src.includes("case 44:"), "must dispatch host_timer_wait_until at slot 44");  assert.ok(src.includes("CREATE_WAITABLE_TIMER_HIGH_RESOLUTION"), "must use high-resolution Win32 waitable timers");
  assert.ok(src.includes("any_audio_ready"), "must check audio_ready before timer wait");
  assert.ok(src.includes("FlushFileBuffers"), "must flush save temp file before atomic replace");
  assert.ok(src.includes("MoveFileExW"), "must commit save files atomically with MoveFileExW");
  assert.ok(src.includes("g_allocs"), "must track live allocations in g_allocs[] before VirtualFree");

  // HostAppInfo occupies the shared `app-v1` extension at +64, so a portable guest reads the
  // field it asks for instead of zeros, and +128 stays free for the argv/env tables.
  assert.ok(src.includes("memcpy(ctx_page + 64, &app_ver, 4)"), "must place app_version at shared HostAppInfo +64");
  assert.ok(src.includes("memcpy(ctx_page + 88, &actual_ro, 8)"), "must place actual_rodata at shared HostAppInfo +88");
  assert.ok(src.includes("memcpy(ctx_page + 96, &actual_code, 8)"), "must place actual_code at shared HostAppInfo +96");
  assert.equal(src.includes("(uint32_t *)(ctx_page + 128)"), false, "must not write HostAppInfo where argv/env tables begin");

  // Timer request bits and wake reasons are separate shared masks, and an expired deadline is a
  // reason bit rather than 0.
  assert.ok(src.includes("#define ZL_TIMER_WAKE_AUDIO (1U << 0)"), "must use the shared audio request bit");
  assert.ok(src.includes("#define ZL_TIMER_WAKE_INPUT (1U << 1)"), "must use the shared input request bit");
  assert.ok(src.includes("#define ZL_WAKE_DEADLINE    (1U << 0)"), "must return the shared deadline reason bit");
  assert.ok(src.includes("reason |= ZL_WAKE_DEADLINE"), "must compose the wake reason mask");
  assert.equal(src.includes("#define ZL_WAKE_DEADLINE    0U"), false, "an expired deadline must not report 0");
});

test("the Windows app template advertises exactly the scratch length the verifier substitutes", () => {
  // A load of HostContext+48 is replaced with XPLAT_112K_LAYOUT.scratchBytes during verification, so
  // a guest proves its destination buffer against that length. If the host advertises more at run
  // time, the same guest passes verification and then has more written past its buffer than it
  // reserved; the two numbers must be the same one.
  const src = readFileSync(resolve(ROOT, "native/app-template-win32.c"), "utf8");
  const match = /#define ZL_SCRATCH_BYTES\s+(0x[0-9a-fA-F]+|\d+)ULL/.exec(src);
  assert.ok(match !== null, "the template defines ZL_SCRATCH_BYTES");
  if (match === null) return;
  assert.equal(
    Number(match[1]),
    XPLAT_112K_LAYOUT.scratchBytes,
    "the host's advertised scratch length must equal the length the verifier substitutes",
  );
  assert.ok(src.includes("ctx64[6] = ZL_SCRATCH_BYTES;"), "the template writes that length to HostContext+48");
  assert.ok(src.includes("VirtualAlloc(scratch_va, ZL_SCRATCH_BYTES, MEM_COMMIT, PAGE_READWRITE)"), "and commits exactly that region RW");
});

test("native/app-template-win32.c implements full interactive host-abi-app-v1 GUI runtime (slots 33..46, UI thread, System32 DLL hardening, guest bounds checks)", () => {
  const src = readFileSync(resolve(ROOT, "native/app-template-win32.c"), "utf8");

  // DLL search hardening + dark titlebar + dedicated UI thread + live DIB presentation!
  assert.ok(src.includes("SetDefaultDllDirectories"), "must harden DLL search path with SetDefaultDllDirectories");
  assert.ok(src.includes("LOAD_LIBRARY_SEARCH_SYSTEM32"), "must restrict dynamic DLL loads to System32");
  assert.ok(src.includes("DwmSetWindowAttribute"), "must apply immersive dark titlebar via DwmSetWindowAttribute");
  assert.ok(src.includes("CreateWindowExW"), "must create real Win32 HWND on dedicated UI thread");
  assert.ok(src.includes("zl_ui_thread_main"), "must run Win32 message pump on dedicated UI thread");
  assert.ok(src.includes("StretchDIBits"), "must present guest BGRA8 frames via StretchDIBits");
  assert.ok(src.includes("SleepConditionVariableCS"), "must support immediate UI/input wakeups on slot 44");

  // Strict guest memory bounds checking + non-wrapping handle retirement!
  assert.ok(src.includes("guest_range_readable"), "must bounds-check readable guest pointers before dereference");
  assert.ok(src.includes("guest_range_writable"), "must bounds-check writable guest pointers before dereference");
  assert.ok(src.includes("retire_handle_slot"), "must retire handle slots without generation wrap-around");
  assert.ok(src.includes("g_sub_op_mask"), "must enforce pack-time allowed_sub_ops ceiling in slot 38");

  // All 14 host-abi-app-v1 slots (33..46) + base clock/sleep slots (7..8) dispatched!
  for (const slot of [7, 8, 33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 46]) {
    assert.ok(src.includes(`case ${String(slot)}:`), `must dispatch host slot ${String(slot)}`);
  }
  assert.ok(src.includes("GetOpenFileNameW"), "must broker open dialog (slot 45) via System32 comdlg32.dll");
  assert.ok(src.includes("GetSaveFileNameW"), "must broker save dialog (slot 46) via System32 comdlg32.dll");

  // Agent Review regressions (PR #1365): focus-loss key bitmap clear, HID usage mapping,
  // FULLSCREEN creation enforcement + application, and loop-guarded slot 44 wait!
  assert.ok(src.includes("win32_vk_to_hid"), "must translate Win32 VK codes to USB HID Usage Page 0x07");
  assert.ok(src.includes("memset(g_key_bitmap, 0, sizeof(g_key_bitmap));"), "must clear held keys on focus loss");
  assert.ok(src.includes("req->flags & ZL_WIN_FLAG_FULLSCREEN"), "must apply ZL_WIN_FLAG_FULLSCREEN during window creation");
  assert.ok(src.includes("while (!(g_win_state_flags & ZL_STATE_CLOSE_REQ)"), "slot 44 must re-check conditions in a loop on wakeup");
});
