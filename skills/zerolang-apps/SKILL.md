---
name: zerolang-apps
description: Disciplines for building and scoring interactive cross-OS zerolang `.hex` applications on top of `zero xplat-*`, including 4-class byte accounting and the `zerolang-apps-gate-v1` acceptance harness (`scoreAppsGate`). Use only when authoring or scoring interactive apps.
---

# zerolang-apps

Build interactive native desktop applications on top of zerolang's cross-OS portable core pipeline: **one OS-free `.hex` core per ISA** (`x86_64` or `aarch64`), statically verified fail-closed before execution, and scored under the `zerolang-apps-gate-v1` acceptance harness.

## Current CLI support vs. in-progress app/GPU runtime profiles

- **Supported today in the `zero xplat-*` CLI:**
  - `host-abi-v1` (sealed, slots `0..32`: console, files, directories, clock/sleep, random, memory, loopback/TCP networking) via `zero xplat-abi`, `zero xplat-verify`, `zero xplat-pack`, `zero xplat-verify-image`, `zero xplat-run`, `zero xplat-test`, and `zero xplat-qualify`.
  - Programmatic TypeScript Apps Gate v1 scorer (`scoreAppsGate`, `APPS_GATE_SCHEMA = "zerolang-apps-gate-v1"`, `APPS_GATE_THRESHOLDS`) exported from `src/xplat/index.ts`.
- **Not yet wired into the `zero xplat-*` CLI:**
  - Windowing, framebuffer, input, audio, clipboard, file-dialog, and GPU host ABI profiles (`> slot 32`) are not yet accepted by `zero xplat-verify`, `zero xplat-pack`, or `zero xplat-run`. Do not pass unshipped slot names to `zero xplat-* --slots`; verify available slots with `zero xplat-abi`.

## Authoring and verification discipline

1. **No generated machine code:** Every core byte is hand-authored or placed unmodified from verified `catalog/` bundles.
2. **Fail-closed verification:** Verify every core with `zero xplat-verify` before packing or running natively. On macOS and Windows, native execution refuses unverified cores.
3. **4-class byte accounting (`FourClassByteAccounting`):** Report every app and gate trial with four separate non-negative byte classes:
   - `authored_core_bytes`: model- or human-authored `.hex` bytes
   - `catalog_bytes`: unchanged verified catalog routine bytes
   - `template_bytes`: audited native OS host runtime binary bytes
   - `shader_bytes`: custom runtime shader source bytes (`0` unless `allow_unverified_shaders` is explicitly enabled)
4. **Strict Apps Gate v1 scoring (`scoreAppsGate`):**
   - Charge every attempt (`passed_attempts + failed_attempts === total_attempts`, `total_attempts >= 1`); never score survivors alone.
   - Require `verified: true`, `replay_digest_matched: true`, non-blank animated output (`frames_rendered >= 2`, `non_blank_frames === frames_rendered`, `distinct_frame_digests >= 2`), `startup_ms <= 250`, `p99_frame_jitter_ms <= 4.0`, `dropped_frames_per_1000 <= 1.0` (fractional rates supported), and `audio_underruns === 0`.
