# ntp/is_kod@0.0.0

## x86_64

Return `1` if `len >= 48` and `buf` is an RFC 5905 §7.4 Kiss-o'-Death packet (`stratum == 0` and `mode` is Server `4` or Broadcast `5`), else `0`.

- ABI: `rdi = buf`, `rsi = len` -> `rax = kod` (`0 | 1`).

## arm64

- ABI: `x0 = buf`, `x1 = len` -> `x0 = kod`.

## wasm32

- ABI: `(buf: i32, len: i32) -> kod: i32`.
