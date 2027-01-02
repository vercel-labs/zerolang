---
name: zerolang-apps
description: Author, verify, pack, and run interactive cross-OS desktop and GPU zerolang `.hex` applications (`host-abi-app-v1` slots 33..46 and `host-abi-gpu-v1` slots 47..50) using `zero xplat-app-*`, reproducible OS host templates, 4-class byte accounting, and the `zerolang-apps-gate-v1` / `zerolang-apps-fresh-agent-v1` acceptance harnesses. Use only when authoring or scoring interactive apps.
---

# zerolang-apps

Build interactive native desktop applications on top of zerolang's cross-OS portable core pipeline: **one OS-free `.hex` core per ISA** (`x86_64` for Linux + Windows, `aarch64` for macOS Apple Silicon + Headless Replay v2), statically verified fail-closed before execution, packed into pinned native OS host templates, and scored with 4-class byte accounting.

Exit codes follow the stable CLI contract: `0` pass, `1` refusal/failure, `2` usage error on `stderr`. Pass `--compact` for minimal single-line JSON.

## Local pack, verify, and run workflow

```sh
# 1. Build the reproducible native OS host template for the current host (writes dist/app-template-<target> + app-templates.manifest.json)
pnpm run build:app-templates -- --verify-repro

# 2. Pack + verify a portable app-v1 (or app-v1+gpu-v1) .hex core into a pinned executable + receipt
zero xplat-app-pack \
  --target linux-x86_64|win32-x86_64|darwin-aarch64 \
  --file core.hex [--rodata rodata.bin] \
  --slots host_exit,host_write,host_win_create,host_win_destroy,host_win_present,... \
  [--sub-ops gui-fullscreen,gui-cursor-lock,gui-cursor-shape,gui-close-ack] \
  [--ftz-daz] [--strict-reads] [--app-v2] [--max-windows 4] [--max-audio-streams 4] \
  [--gpu] [--allow-unverified-shaders] \
  --template dist/app-template-<target> \
  [--expected-template-sha256 sha256:<64-hex>] \
  --verify-image --receipt app.receipt.json --out prog

# 3. Strictly re-derive and verify a packed image byte-for-byte
zero xplat-app-verify-image \
  --target <id> --file core.hex [--rodata rodata.bin] \
  --slots <csv> [--strict-reads] [--gpu] \
  --template dist/app-template-<target> --image prog \
  [--expected-template-sha256 sha256:<64-hex>]

# 4. Run in Headless Replay v2 (deterministic AArch64 emulator on any OS) or natively
zero xplat-app-run --file core.hex --target <id> --mode headless|native|auto \
  [--template dist/app-template-<target>] [--image prog] \
  --slots <csv> [--rodata rodata.bin] [--strict-reads] [--gpu] [--max-steps 5000000]
```

Notes on `--bundled-template`:
- `--bundled-template` resolves a non-symlink `app-template-<target>` strictly beside the installed `zero` executable (or an explicit `--template-dir <dir>`), never from `process.cwd()`.
- It always requires an independently trusted SHA-256 pin (compiled into a release `zero` binary or passed via `--expected-template-sha256 <sha256:...>`); otherwise it fails closed with `app-template-pin-required`.

## Memory layout (`xplat-gui-v1`) and calling convention

1. **No generated machine code:** Every guest byte is hand-authored or placed unmodified from verified `catalog/` bundles. Audited native templates (`native/app-template-{linux.c,win32.c,macos.m}` + `native/zl-gpu-v1.h`) are host runtime equipment, never guest code.
2. **Virtual layout:**
   - Thunk table: `core_base - 0x400` (`64 × 16 B`, slots `0..50`; slot `s` sits at relative offset `-0x10 * (s + 1)`).
   - `core_code`: `core_base + 0x00000` (up to `256 KiB` RX).
   - `core_rodata`: `core_base + 0x40000` (up to `1 MiB` R, addressed PC-relatively via `lea reg, [rip + disp]` on `x86_64` or `adrp` + `add` on `aarch64`).
   - `HostContext` + `HostAppInfo`: `rdi` (`x86_64`) / `x0` (`aarch64`), read-only after init, `128 B` readable under `app-v1` (`[0..63]` base `HostContext`, `[64..127]` `HostAppInfo`; `[128..)` fails closed under `--strict-reads`).
   - Scratch arena: `HostContext.scratch_ptr` (`[ctx + 40]`), `64 KiB` (`0x10000` B at `[ctx + 48]`), RW.
   - Guest stack: `192 KiB` RW with guard pages (all host calls switch onto an isolated `1 MiB` host stack inside the audited trampoline).
3. **Host ABI profiles:**
   - Base `host-abi-v1` (`0..32`, sealed): console, files, directories, clocks (`6`: monotonic ns, `7`: wall ns, `8`: sleep ns), RNG, memory (`4`: `host_mem_alloc`, `5`: `host_mem_free`), TCP/poll.
   - Opt-in `host-abi-app-v1` (`33..46`, `<= 4` register args each): windowing (single window), framebuffer presentation (`BGRA8` sRGB), HID input ring + 256-bit key bitmap, single audio stream / Null Audio Sink, loop-guarded timer/audio/input wait (`44`), brokered open/save file dialogs (`45..46`).
   - Opt-in `host-abi-app-v2` (`--app-v2`, slots `33..46`, same wire offsets as `app-v1`): parameterized concurrent window cap (`--max-windows 1..16`, default `4`) and concurrent audio stream cap (`--max-audio-streams 1..16`, default `4`), published in `HostAppInfo` (`+64 app_abi_version = 2`, `+68 max_windows`, `+72 max_audio_streams`).
   - Opt-in `host-abi-gpu-v1` (`47..50`, requires `--gpu` + `app-v1` or `app-v2`): atomic `ZLGPU1` command stream submission (`host_gpu_init`, `host_gpu_submit`, `host_gpu_readback`, `host_gpu_destroy`), built-in pipelines (`SOLID_QUAD_2D = 1`, `MESH_LIT_3D = 2`, `OCEAN_WAVE_3D = 3`), and bounded ranged readback. Custom shaders fail closed (`-EPERM`) unless `--allow-unverified-shaders` is explicitly set.

## Verified store-loop authoring guide (`verifyWriteSafety` + `--strict-reads`)

Every store (and every read under `--strict-reads`) must be statically proved in-bounds of your stack frame, `HostContext` (`128 B` under `app-v1`), `core_rodata`, `scratch_ptr` (`0..65535`), or a checked `host_mem_alloc` buffer (`cmp ptr, 0; jle/b.le err` before dereference):

| Pattern | Verifier outcome | Notes |
| --- | --- | --- |
| Indexed loop `for (i = 0; i < N; i++) buf[i*stride + k] = ...` with constant `N`, `stride` (`mul` or `shl`) | **Proved** | Guard `cmp i, N; jae/b.hs exit` (or `jb/b.lo` back-edge) narrows `i` to `[0, N-1]` |
| Straight-line / unrolled stores at constant offsets `[base + const]` | **Proved** | Preferred for small descriptor initialization (`HostWinDesc`, `HostPresentDesc`, `HostAudioDesc`) |
| `host_mem_alloc(const_len)` followed by null/error check (`cmp reg, 0; jle/b.le`) + bounded index | **Proved** | Negative `-errno` returns are ruled out by `> 0` check |
| Pointer-bump loop (`p += stride; while (p < end)`) without explicit index counter | **Refused** | Rewrite as indexed counter `i` with `base + i * stride` |
| Unchecked `host_mem_alloc` dereference or variable-length loop bound without constant upper clamp | **Refused** | Always clamp variable bounds (`cmp n, MAX; ja/b.hi`) before looping |
| Reading `HostContext + 128` or beyond, or uninitialized stack slots under `--strict-reads` | **Refused** | Initialize stack buffers before reading; keep context reads in `[0..127]` |
| Raw `syscall` / `svc`, x86-64 `std`, x86-64 red zone `[rsp - k]`, AArch64 `x18`/`w18`, unaligned SP | **Refused** | Always call host slots via direct relative `call`/`bl` to `-0x10 * (slot + 1)` |

## Headless Replay v2 step & payload budgets

- `zero xplat-app-run --mode headless` executes AArch64 cores deterministically in `src/arm64/emu` (`--max-steps` defaults to `5_000_000`, `maxPayloadBytes` caps aggregate pixel/PCM/GPU payload bytes, `maxTranscriptBytes` caps transcript metadata).
- Use compact headless test resolutions (e.g. `64×64` or `160×120`) for multi-frame replay suites so runs finish well within default step budgets; run full physical resolutions natively via `--mode native`.
- Record transcripts (`zerolang-host-transcript-v2`) bind pixel, PCM, and GPU swapchain frames by `(sha256, bytes)` digest references (`payload_in` / `payload_out`) and replay bit-for-bit via `replayHeadlessAppV2`.

## 4-class byte accounting and Apps Gate scoring

1. **4-class byte accounting (`FourClassByteAccounting` / `zerolang-app-receipt-v1`):** Always report four separate non-negative byte classes:
   - `authored_core_bytes`: model- or human-authored `.hex` bytes
   - `catalog_bytes`: unchanged verified catalog routine bytes
   - `host_template_bytes` (`template_bytes`): audited native OS host template bytes
   - `shader_bytes`: custom runtime shader source bytes (`0` unless `--allow-unverified-shaders`)
2. **Strict Apps Gate v1 (`scoreAppsGate`, `APPS_GATE_SCHEMA = "zerolang-apps-gate-v1"`):**
   - Charge every attempt (`passed_attempts + failed_attempts === total_attempts`, `total_attempts >= 1`); never score survivors alone.
   - Require `verified: true`, `replay_digest_matched: true`, non-blank animated output (`frames_rendered >= 2`, `non_blank_frames === frames_rendered`, `distinct_frame_digests >= 2`), `startup_ms <= 250`, `p99_frame_jitter_ms <= 4.0`, `dropped_frames_per_1000 <= 1.0`, and `audio_underruns === 0`.
3. **Preregistered Fresh-Agent Apps Gate (`bench/apps-fresh-agent/manifest.json` / `scoreAppsFreshAgentGate`):**
   - Enforces `N >= 5` independent trials per cell, `Pass@3 >= 0.80` (with `Pass@1` and seeded bootstrap 95% CIs reported across all attempts), `0` verifier escapes, `0` hidden-trace/native-replay failures, strict `--strict-reads`, 4-class byte accounting, and exact `x86_64` `core_sha256` identity across Linux and Windows.

## Reference

Read [references/app-abi.md](references/app-abi.md) for the complete `host-abi-app-v1` (`33..46`) and `host-abi-gpu-v1` (`47..50`) slot tables, negative thunk offsets, wire descriptor layouts, `ZLGPU1` opcodes, and USB HID Usage Page `0x07` key codes.
