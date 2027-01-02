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
| `+64` | 4 B | `HostAppInfo.app_abi_version` (`1` for `app-v1`, `2` for `app-v2`) |
| `+68` | 4 B | `HostAppInfo.max_windows` (`1` for `app-v1`, `1..16` for `app-v2`) |
| `+72` | 4 B | `HostAppInfo.max_audio_streams` (`1` for `app-v1`, `1..16` for `app-v2`) |
| `+76..+127` | 52 B | Remaining `HostAppInfo` (`max_fb_bytes`, `actual_rodata_bytes`, `core_code_bytes`, `gpu_mem_budget_bytes`; `[128..)` refused by `--strict-reads`) |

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

## Portable Input Events (`HostInputEvent`, `32 B`) & HID Keys

- Event kinds (`HOST_INPUT_KIND`): `1=KEY_DOWN`, `2=KEY_UP`, `3=TEXT_UTF8`, `4=MOUSE_MOVE`, `5=MOUSE_MOVE_REL`, `6=MOUSE_BUTTON`, `7=MOUSE_WHEEL`, `8=WIN_RESIZE`, `9=WIN_CLOSE`, `10=WIN_FOCUS`.
- All three OS templates translate native keycodes to **USB HID Usage Page `0x07`**: `A..Z = 0x04..0x1d`, `1..9,0 = 0x1e..0x27`, `Enter = 0x28`, `Esc = 0x29`, `Backspace = 0x2a`, `Tab = 0x2b`, `Space = 0x2c`, `Right/Left/Down/Up = 0x4f..0x52`, `LCtrl..RGUI = 0xe0..0xe7`. Losing focus clears the authoritative 256-bit key bitmap and releases any active cursor lock.
