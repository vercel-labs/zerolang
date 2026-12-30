# riff/form_kind@0.0.0

## x86_64

Classify a 12-byte RIFF form header `[buf, buf + len)` when `buf[0..4] == "RIFF"`: `1`=`"WAVE"`, `2`=`"AVI "`, `3`=`"WEBP"`, `4`=`"RMID"`, else `0`.

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = kind` (`0..4`).
- Edge cases: `<12` bytes or non-RIFF -> `0`; all 4 common RIFF form types -> `1..4`; unknown 4CC -> `0`.

## arm64

Classify a 12-byte RIFF form header `[buf, buf + len)` when `buf[0..4] == "RIFF"`: `1`=`"WAVE"`, `2`=`"AVI "`, `3`=`"WEBP"`, `4`=`"RMID"`, else `0`.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = kind` (`0..4`).
- Edge cases: `<12` bytes or non-RIFF -> `0`; all 4 common RIFF form types -> `1..4`; unknown 4CC -> `0`.

## wasm32

Classify RIFF form type when `len >= 12` and `buf[0..4] == "RIFF"`: `1=WAVE, 2=AVI , 3=WEBP, 4=RMID, else 0`.

- ABI: `(buf: i32, len: i32) -> kind: i32`.
