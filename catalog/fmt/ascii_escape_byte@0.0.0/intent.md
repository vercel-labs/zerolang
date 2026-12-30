# fmt/ascii_escape_byte@0.0.0

## x86_64

Format byte `ch` (`0..255`) as an escaped ASCII literal into `dst[0..cap-1]`: `\n`, `\r`, `\t`, `\\`, `\"` emit 2 bytes; printable ASCII (`0x20..0x7e` other than `\` and `"`) emits 1 byte; all other bytes emit 4-byte lowercase `\xHH`. Returns bytes written (`1`, `2`, or `4`), or `-1` leaving `dst` unchanged if `cap` is insufficient.

- ABI: `rdi = dst` (writable, span `rsi`), `rsi = cap` (`0..65536`), `rdx = ch` (`0..255`) -> `rax = written` (`-1 | 1 | 2 | 4`).

## arm64

Format byte `ch` (`0..255`) as an escaped ASCII literal into `dst[0..cap-1]`. Returns bytes written (`1`, `2`, or `4`), or `-1` leaving `dst` unchanged if `cap` is insufficient.

- ABI: `x0 = dst` (writable, span `x1`), `x1 = cap` (`0..65536`), `x2 = ch` (`0..255`) -> `x0 = written` (`-1 | 1 | 2 | 4`).

## wasm32

Format byte `ch` (`0..255`) as an escaped ASCII literal into linear memory `dst[0..cap-1]`. Returns bytes written (`1`, `2`, or `4`), or `-1` leaving `dst` unchanged if `cap` is insufficient.

- ABI: `(dst: i32, cap: i32, ch: i32) -> written: i32` (`-1 | 1 | 2 | 4`).
