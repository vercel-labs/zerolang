import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";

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
  assert.ok(src.includes("ZL_PAYLOAD_MAX_BYTES"), "must size .zlpay for full 72 + 256 KiB core + 1 MiB rodata");
  assert.ok(src.includes("movups %xmm15"), "must save and restore Win64 non-volatile xmm6..xmm15");
  assert.ok(src.includes("ldmxcsr 160(%rsp)"), "must restore caller MXCSR on normal guest return");
  assert.ok(src.includes("ctx64[5] = (uint64_t)(uintptr_t)scratch_va"), "must place scratch_ptr at shared HostContext +40");
  assert.ok(src.includes("ctx64[6] = ZL_SCRATCH_BYTES"), "must place scratch_len at shared HostContext +48");
  assert.ok(src.includes("case 44:"), "must dispatch host_timer_wait_until at slot 44");
  assert.ok(src.includes("CREATE_WAITABLE_TIMER_HIGH_RESOLUTION"), "must use high-resolution Win32 waitable timers");
  assert.ok(src.includes("any_audio_ready"), "must check audio_ready before timer wait");
  assert.ok(src.includes("FlushFileBuffers"), "must flush save temp file before atomic replace");
  assert.ok(src.includes("MoveFileExW"), "must commit save files atomically with MoveFileExW");
  assert.ok(src.includes("g_allocs"), "must track live allocations in g_allocs[] before VirtualFree");
});
