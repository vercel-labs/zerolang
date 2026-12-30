# fmt/is_float_special@0.0.0

## x86_64

Classify an exact IEEE 754 ASCII special floating-point literal (optional leading `'+'`/`'-'`, case-insensitive): `1`=`inf`/`infinity`, `2`=`nan`, else `0`.

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = kind` (`0..2`).
- Edge cases: `"inf"`, `"-INF"`, `"+Infinity"` -> `1`; `"NaN"`, `"-nan"` -> `2`; `"+in"`, `"infx"`, `"1.0"` -> `0`.

## arm64

Classify an exact IEEE 754 ASCII special floating-point literal (optional leading `'+'`/`'-'`, case-insensitive): `1`=`inf`/`infinity`, `2`=`nan`, else `0`.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = kind` (`0..2`).
- Edge cases: `"inf"`, `"-INF"`, `"+Infinity"` -> `1`; `"NaN"`, `"-nan"` -> `2`; `"+in"`, `"infx"`, `"1.0"` -> `0`.

## wasm32

Classify an exact IEEE 754 ASCII special floating-point literal (optional leading `'+'`/`'-'`, case-insensitive): `1`=`inf`/`infinity`, `2`=`nan`, else `0`.

- ABI: `(buf: i32, len: i32) -> kind: i32` (`0..2`).
- Edge cases: `"inf"`, `"-INF"`, `"+Infinity"` -> `1`; `"NaN"`, `"-nan"` -> `2`; `"+in"`, `"infx"`, `"1.0"` -> `0`.
