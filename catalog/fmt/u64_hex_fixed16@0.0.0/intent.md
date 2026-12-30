# fmt/u64_hex_fixed16@0.0.0

## x86_64

Format unsigned 64-bit integer `val` as exactly 16 zero-padded ASCII hexadecimal digits (`upper == 0` lowercase, `upper != 0` uppercase) into `dst[0..15]`. Returns `16`, or `-1` leaving `dst` unchanged if `cap < 16`.

- ABI: `rdi = dst` (writable, span `rsi`), `rsi = cap` (`0..65536`), `rdx = val` (`u64`), `rcx = upper` (`u64`) -> `rax = written` (`-1 | 16`).

## arm64

Format unsigned 64-bit integer `val` as exactly 16 zero-padded ASCII hexadecimal digits (`upper == 0` lowercase, `upper != 0` uppercase) into `dst[0..15]`. Returns `16`, or `-1` leaving `dst` unchanged if `cap < 16`.

- ABI: `x0 = dst` (writable, span `x1`), `x1 = cap` (`0..65536`), `x2 = val` (`u64`), `x3 = upper` (`u64`) -> `x0 = written` (`-1 | 16`).

## wasm32

Format unsigned 64-bit integer `val` as exactly 16 zero-padded ASCII hexadecimal digits (`upper == 0` lowercase, `upper != 0` uppercase) into linear memory `dst[0..15]`. Returns `16`, or `-1` leaving `dst` unchanged if `cap < 16`.

- ABI: `(dst: i32, cap: i32, val: i64, upper: i32) -> written: i32` (`-1 | 16`).
