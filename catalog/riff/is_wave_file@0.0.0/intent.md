# riff/is_wave_file@0.0.0

## x86_64

Return `1` if `len >= 12`, `buf[0..4] == "RIFF"`, and `buf[8..12] == "WAVE"`, else `0`.

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = valid` (`0 | 1`).
- Edge cases: `<12` bytes -> `0`; `RIFF....WAVE` -> `1`; `RIFF....AVI ` or `RIFF....WEBP` -> `0`.

## arm64

Return `1` if `len >= 12`, `buf[0..4] == "RIFF"`, and `buf[8..12] == "WAVE"`, else `0`.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = valid` (`0 | 1`).
- Edge cases: `<12` bytes -> `0`; `RIFF....WAVE` -> `1`; `RIFF....AVI ` or `RIFF....WEBP` -> `0`.

## wasm32

Return `1` if `len >= 12`, `buf[0..4] == "RIFF"`, and `buf[8..12] == "WAVE"`, else `0`.

- ABI: `(buf: i32, len: i32) -> valid: i32`.
