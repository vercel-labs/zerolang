# coap/make_byte0@0.0.0

## x86_64

Build an RFC 7252 §3 CoAP v1 header byte 0 (`0x40 | (mtype << 4) | tkl`) when `mtype <= 3` and `tkl <= 8`, else `-1`.

- ABI: `rdi = mtype`, `rsi = tkl` (`0..255`) -> `rax = b0` (`-1 | 64..127`).

## arm64

- ABI: `x0 = mtype`, `x1 = tkl` -> `x0 = b0`.

## wasm32

- ABI: `(mtype: i32, tkl: i32) -> b0: i32`.
