# log/logfmt_val_needs_quote@0.0.0

## x86_64

Return `1` if `[val, val + len)` must be double-quoted as a `logfmt` value (empty, or contains `'='`, `'"'`, `'\\'`, or any byte outside printable ASCII `0x21..0x7E`), else `0`.

- ABI: `rdi = val` (readable, span `rsi`), `rsi = len` -> `rax = needs_quote` (`0 | 1`).

## arm64

Same `logfmt` value quoting predicate.

- ABI: `x0 = val` (readable, span `x1`), `x1 = len` -> `x0 = needs_quote` (`0 | 1`).

## wasm32

Same `logfmt` value quoting predicate.

- ABI: `export "logfmt_val_needs_quote" (val: i32, len: i32) -> i32` (`0 | 1`).
