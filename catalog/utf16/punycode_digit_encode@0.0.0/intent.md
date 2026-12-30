# utf16/punycode_digit_encode@0.0.0

## x86_64

Encode an RFC 3492 Punycode base-36 digit `d` (`0..25` -> `a..z` or `A..Z`, `26..35` -> `0..9`), returning `-1` if `d > 35`.

- ABI: `rdi = d` (`0..255`), `rsi = upper` (`u64`) -> `rax = ch` (`-1 | 48..122`).

## arm64

- ABI: `x0 = d` (`0..255`), `x1 = upper` (`u64`) -> `x0 = ch` (`-1 | 48..122`).

## wasm32

- ABI: `(d: i32, upper: i32) -> ch: i32` (`-1 | 48..122`).
