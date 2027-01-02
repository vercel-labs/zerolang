# `host-abi-app-v1` & `host-abi-gpu-v1` Quick Reference

All slots are invoked via direct relative `call` (`x86_64`, SysV args `rdi, rsi, rdx, rcx`, return `rax`) or `bl` (`aarch64`, args `x0, x1, x2, x3`, return `x0`) to negative offset `-0x10 * (slot + 1)` from `core_base`. Every slot takes at most 4 register arguments.

## `HostContext` (`[0..63]`) + `HostAppInfo` (`[64..127]`)

| Offset | Size | Field |
| --- | --- | --- |
| `+0` | 4 B | `abi_version` (`1`) |
| `+4` | 4 B | `runtime_flags` (`bit 0`: `FTZ_ACTIVE`) |
| `+8..+39` | 32 B | `argc`, `argv_ptr`, `envc`, `envp_ptr` (base v1) |
| `+40` | 8 B | `scratch_ptr` (`64 KiB` RW scratch arena) |
| `+48` | 8 B | `scratch_len` (`0x10000`) |
| `+56` | 8 B | `reserved` (`0`) |
| `+64..+127` | 64 B | `HostAppInfo` (readable under `app-v1`; `[128..)` refused by `--strict-reads`) |

## `host-abi-app-v1` Slots (`33..46`)

| Slot | Offset | Name | Signature (`<= 4` args) |
| --- | --- | --- | --- |
| `33` | `-0x220` | `host_win_create` | `(desc_ptr[48], title_ptr, title_len) -> win_h \| -errno` |
| `34` | `-0x230` | `host_win_destroy` | `(win_h) -> 0 \| -errno` |
| `35` | `-0x240` | `host_win_info` | `(win_h, out_info[96]) -> 0 \| -errno` (includes 256-bit HID `key_bitmap` at `+64..+95`) |
| `36` | `-0x250` | `host_win_present` | `(win_h, desc_ptr[32], pixels_ptr, pixels_len) -> 0 \| 1 (resized) \| 2 (nonblock-full) \| -errno` |
| `37` | `-0x260` | `host_win_set_title` | `(win_h, title_ptr, title_len) -> 0 \| -errno` |
| `38` | `-0x270` | `host_win_set_mode` | `(win_h, op, val) -> 0 \| -errno` (`1=gui-cursor-shape`, `2=gui-fullscreen`, `3=gui-cursor-lock`, `4=gui-close-ack`) |
| `39` | `-0x280` | `host_input_poll` | `(win_h, out_events[N*32], max_events) -> count \| -errno` |
| `40` | `-0x290` | `host_audio_open` | `(desc_ptr[24]) -> aud_h \| -errno` (`fmt: 1=S16_LE, 2=F32_LE`; `flags: bit0=WAKE_ON_WATERMARK`) |
| `41` | `-0x2a0` | `host_audio_write` | `(aud_h, samples_ptr, byte_len) -> bytes_written \| -errno` |
| `42` | `-0x2b0` | `host_audio_status` | `(aud_h, out_status[32]) -> 0 \| -errno` (`status_flags bit0 = NO_DEVICE` Null Audio Sink) |
| `43` | `-0x2c0` | `host_audio_close` | `(aud_h) -> 0 \| -errno` |
| `44` | `-0x2d0` | `host_timer_wait_until` | `(win_h, deadline_ns, flags) -> wake_reasons \| -errno` (`flags: bit0=WAKE_ON_AUDIO, bit1=WAKE_ON_INPUT`; return `bit0=DEADLINE, 1=AUDIO, 2=INPUT, 3=CLOSE, 4=RESIZE`) |
| `45` | `-0x2e0` | `host_dialog_open` | `(win_h, desc_ptr[32]) -> file_h \| -ECANCELED \| -errno` (regular non-symlink file only) |
| `46` | `-0x2f0` | `host_dialog_save` | `(win_h, desc_ptr[32]) -> file_h \| -ECANCELED \| -errno` (atomic temp-file + rename on `host_close`) |

### Per-call I/O Cap (`16 MiB`)

Across Linux, macOS, Windows (`ZL_IO_MAX_BYTES`), and Headless Replay v2 (`XPLAT_GUI_V1_LAYOUT.maxIoBytes`), `host_read` (slot `1`), `host_write` (slot `2`), and `host_audio_write` (slot `41`) share a single per-call cap of **`16 MiB` (`16,777,216` bytes)**. Requests with `len <= 16 MiB` are not clamped; requests with `len > 16 MiB` fail closed with **`-EINVAL` (`-22`)** (after `-EBADF` handle validation and before `-EFAULT` buffer validation on `host_read`/`host_write`).

## `host-abi-gpu-v1` Slots (`47..50`, requires `--gpu` + `app-v1`)

| Slot | Offset | Name | Signature (`<= 4` args) |
| --- | --- | --- | --- |
| `47` | `-0x300` | `host_gpu_init` | `(win_h, desc_ptr[32]) -> gpu_h \| -errno` (`+0: max_mem_bytes`, `+4..+31: 0`) |
| `48` | `-0x310` | `host_gpu_submit` | `(gpu_h, stream_ptr, stream_len, out_result[32]) -> 0 \| -errno` |
| `49` | `-0x320` | `host_gpu_readback` | `(gpu_h, res_id, out_buf, byte_len) -> bytes_copied \| -errno` (`res_id = 0` = swapchain) |
| `50` | `-0x330` | `host_gpu_destroy` | `(gpu_h) -> 0 \| -errno` |

### `ZLGPU1` Command Stream Wire Format (Little-Endian)

- **Header (`16 B`):** `+0..+7` `"ZLGPU1\0\0"`, `+8` `u32 command_count` (`<= 4096`), `+12` `u32 body_bytes` (`stream_len - 16`, `stream_len <= 4 MiB`).
- **Command framing:** `+0` `u32 opcode`, `+4` `u32 payload_bytes` (`>= 4`, multiple of `4`, total command size = `4 + payload_bytes`).
- **Opcodes:** `1=CREATE_BUFFER`, `2=UPLOAD_BUFFER`, `3=DESTROY_RESOURCE`, `4=CREATE_TEXTURE_2D`, `5=CREATE_SHADER_PIPELINE` (requires `--allow-unverified-shaders`), `6=BEGIN_PASS` (`target_id = 0` for swapchain, `clear_argb`), `7=BIND_PIPELINE` (`kind: 1=BUILTIN, 2=CUSTOM`; built-ins: `1=SOLID_QUAD_2D`, `2=MESH_LIT_3D`, `3=OCEAN_WAVE_3D`), `8=BIND_VERTEX_BUFFER`, `9=DRAW`, `10=END_PASS`, `11=PRESENT_SWAPCHAIN`.
- **Quotas & atomicity:** Validation completes before any state mutation; simultaneous preallocations + live memory cannot exceed `max_mem_bytes` (`<= 128 MiB`), live resources `<= 1024`, draws `<= 1024`, and pixel work `<= 16,777,216` per submit.

### Additive `ZLGPU2` Command Stream Wire Format (Little-Endian)

- **Header (`16 B`):** `+0..+7` `"ZLGPU2\0\0"`, `+8` `u32 command_count` (`<= 4096`), `+12` `u32 body_bytes` (`stream_len - 16`, `stream_len <= 4 MiB`). Retains all `ZLGPU1` opcodes `1..11` plus:
  - `12=BIND_INDEX_BUFFER` (`payload_bytes = 16`, inside pass): `res_id`, `offset` (aligned to `2`/`4`), `index_format` (`1=U16`, `2=U32`); requires `INDEX` buffer usage.
  - `13=DRAW_INDEXED` (`payload_bytes = 24`, inside pass): `index_count` (`1..1,000,000`, `<= 4,000,000` total per submit), `instance_count`, `first_index`, `base_vertex`, `first_instance`; validates both index-buffer byte bounds and referenced vertex indices against every bound vertex buffer.
  - `14=BIND_UNIFORM_BUFFER` (`payload_bytes = 20`, inside pass): `slot` (`0..7`), `res_id`, `offset` (`16 B`-aligned), `byte_size` (`1..65536`); requires `UNIFORM` buffer usage.
  - `15=UPLOAD_TEXTURE_2D` (`payload_bytes = 28 + byte_len`, outside pass): `res_id`, `dst_x`, `dst_y`, `width`, `height`, `byte_len` (`width * height * 4`), followed by texel bytes.
  - `16=BIND_TEXTURE_2D` (`payload_bytes = 16`, inside pass): `slot` (`0..7`), `res_id`, `sampler_flags` (`bit0=LINEAR`, `bit1=REPEAT`); refuses binding the active render pass color target (`gpu-texture-target-hazard`).
- **Backend-scaled pixel budget:** `ZLGPU2` scales the per-submit pixel-work budget to the target resolution and backend (`"null"`: `max(16 Mi, 8 × target_pixels)` capped at `128 Mi`, supporting multi-pass 4K `3840×2160` rendering; `"hardware"`: `max(256 Mi, 64 × target_pixels)` capped at `512 Mi`). `ZLGPU1` streams keep their fixed `16,777,216` cap and reject opcodes `12..16`.

## Portable Input Events (`HostInputEvent`, `32 B`) & HID Keys

- Event kinds (`HOST_INPUT_KIND`): `1=KEY_DOWN`, `2=KEY_UP`, `3=TEXT_UTF8`, `4=MOUSE_MOVE`, `5=MOUSE_MOVE_REL`, `6=MOUSE_BUTTON`, `7=MOUSE_WHEEL`, `8=WIN_RESIZE`, `9=WIN_CLOSE`, `10=WIN_FOCUS`.
- All three OS templates translate native keycodes to **USB HID Usage Page `0x07`**: `A..Z = 0x04..0x1d`, `1..9,0 = 0x1e..0x27`, `Enter = 0x28`, `Esc = 0x29`, `Backspace = 0x2a`, `Tab = 0x2b`, `Space = 0x2c`, `Right/Left/Down/Up = 0x4f..0x52`, `LCtrl..RGUI = 0xe0..0xe7`. Losing focus clears the authoritative 256-bit key bitmap and releases any active cursor lock.
