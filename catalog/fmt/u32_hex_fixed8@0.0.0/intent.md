# fmt/u32_hex_fixed8@0.0.0

## x86_64

Format unsigned 32-bit integer `val` as exactly 8 zero-padded ASCII hexadecimal digits (`upper == 0` lowercase, `upper != 0` uppercase) into `dst[0..7]`. Returns `8`, or `-1` leaving `dst` unchanged if `cap < 8`.

- ABI: `rdi = dst` (writable, span `rsi`), `rsi = cap` (`0..65536`), `rdx = val` (`0..4294967295`), `rcx = upper` (`u64`) -> `rax = written` (`-1 | 8`).

## arm64

Format unsigned 32-bit integer `val` as exactly 8 zero-padded ASCII hexadecimal digits (`upper == 0` lowercase, `upper != 0` uppercase) into `dst[0..7]`. Returns `8`, or `-1` leaving `dst` unchanged if `cap < 8`.

- ABI: `x0 = dst` (writable, span `x1`), `x1 = cap` (`0..65536`), `x2 = val` (`0..4294967295`), `x3 = upper` (`u64`) -> `x0 = written` (`-1 | 8`).

## wasm32

Format unsigned 32-bit integer `val` as exactly 8 zero-padded ASCII hexadecimal digits (`upper == 0` lowercase, `upper != 0` uppercase) into linear memory `dst[0..7]`. Returns `8`, or `-1` leaving `dst` unchanged if `cap < 8`.

- ABI: `(dst: i32, cap: i32, val: i32, upper: i32) -> written: i32` (`-1 | 8`).
