---
name: zerolang-apps
description: Author, verify, pack, replay, and benchmark interactive cross-OS zerolang `.hex` applications using opt-in `host-abi-app-v1` (window, framebuffer, input, audio, timer, clipboard, file dialogs) and `host-abi-gpu-v1` (`ZLGPU1` command streams) on top of `zero xplat-*`. Use only when building interactive GUI, audio, or GPU apps.
---

# zerolang-apps

Build interactive native desktop applications as **one OS-free `.hex` core per ISA** (`x86_64` or `aarch64`), verified fail-closed before execution, packed into pinned native host templates (`ZLAPPV1`), and tested deterministically with headless replay v2.

## Opt-in profiles and virtual layout

- **Base ABI (`host-abi-v1-draft`, slots `0..32`):** unchanged CLI/file/net surface; opt-in app profiles are never enabled by default.
- **`host-abi-app-v1-draft` (slots `33..46`):** `host_win_create` (33), `host_win_info` (34), `host_fb_acquire` (35), `host_fb_present` (36), `host_input_poll` (37), `host_audio_open` (38), `host_audio_write` (39), `host_audio_close` (40), `host_timer_wait_until` (41), `host_clipboard_get` (42), `host_clipboard_set` (43), `host_dialog_open` (44), `host_dialog_save` (45), `host_win_set_title` (46). Every slot takes `<= 4` register arguments; `HostAppInfo` sits at `HostContext + 128`.
- **`host-abi-gpu-v1-draft` (slots `47..50`):** `host_gpu_init` (47), `host_gpu_submit` (48), `host_gpu_readback` (49), `host_gpu_destroy` (50). Streams use `ZLGPU1` binary framing, atomic whole-stream validation, non-colliding `GPU_PIPE_KIND` built-ins (`SOLID_QUAD_2D`, `MESH_LIT_3D`, `OCEAN_WAVE_3D`), and explicit opt-in `gpu-shader-unverified` for custom shaders.
- **Single fixed `xplat-gui-v1` virtual layout:**
  - `core`: `[core_base, +0x40000)` (up to 256 KiB, `RX`)
  - `rodata`: `[core_base + 0x40000, +0x140000)` (up to 1 MiB, `R`)
  - `scratch`: `[core_base + 0x140000, +0x180000)` (256 KiB, `RW`)
  - `guest_stack`: 192 KiB isolated from the 1 MiB host stack across a guard page (`RW`).

## Authoring and verification discipline

1. **No generated machine code:** Every core byte is hand-authored or placed unmodified from verified `catalog/` bundles (`gfx2d`, `ui`, `audio`, `phys`, `math`, `rng`, `core`, `img`, `geom`).
2. **Mandatory fail-closed verification:** Pack only cores that pass `verifyWriteSafety` (and `verifyComposedCore` when placing catalog routines) with exact `rodataOffsetFromCore: 0x40000` and `rodataLimitBytes: rodata.length`. Native host templates execute only embedded payloads matching their pinned SHA-256 hash.
3. **Deterministic floating-point & replay:** Run cores with hardware/emulator `FPCR.FZ = 0` (IEEE-754 subnormals preserved). Record and replay interactive runs with `zerolang-host-transcript-v2`, checking frame digests, audio digests, and terminal outcome (`replay-mismatch` fails closed).
4. **4-class byte accounting:** Report every app and benchmark with all four separate byte classes:
   - `authored_core_bytes` (model- or human-authored `.hex` bytes)
   - `catalog_bytes` (unchanged verified catalog routine bytes)
   - `template_bytes` (audited native OS host runtime binary bytes)
   - `shader_bytes` (custom runtime shader source bytes, `0` when using built-in pipelines)
5. **Strict gate discipline:** Charge every attempt (retries, verification failures, and runs) in Apps Gate v1 (`zerolang-apps-gate-v1`). Never score survivors alone, never guess measurements, and verify non-blank animated output rather than exit-code-only checks.
