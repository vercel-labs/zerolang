# ntp/make_li_vn_mode@0.0.0

## x86_64

Pack RFC 5905 §7.3 NTP byte 0 `(li << 6) | (vn << 3) | mode` when `li <= 3`, `vn <= 7`, `mode <= 7`, else `-1`.

- ABI: `rdi = li`, `rsi = vn`, `rdx = mode` (`0..255`) -> `rax = b0` (`-1 | 0..255`).

## arm64

- ABI: `x0 = li`, `x1 = vn`, `x2 = mode` -> `x0 = b0`.

## wasm32

- ABI: `(li: i32, vn: i32, mode: i32) -> b0: i32`.
