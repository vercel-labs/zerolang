# mqtt/rem_len_bytes@0.0.0

## x86_64

Return the byte length (`1..4`) of a complete MQTT §2.2.3 Variable Byte Integer starting at `buf[0]`, or `0` if empty, truncated, or exceeding 4 bytes.

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = nbytes` (`0..4`).
- Edge cases: empty->`0`; `00`->`1`; `80 01`->`2`; `80 80 01`->`3`; `ff ff ff 7f`->`4`; `80 80 80 80`->`0`; truncated `80`->`0`.

## arm64

Return the byte length (`1..4`) of a complete MQTT §2.2.3 Variable Byte Integer starting at `buf[0]`, or `0` if empty, truncated, or exceeding 4 bytes.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = nbytes` (`0..4`).
- Edge cases: empty->`0`; `00`->`1`; `80 01`->`2`; `80 80 01`->`3`; `ff ff ff 7f`->`4`; `80 80 80 80`->`0`; truncated `80`->`0`.

## wasm32

Return byte count (`1..4`) of MQTT Variable Byte Integer at `buf[0]`, or `0` if truncated or >4 bytes.

- ABI: `(buf: i32, len: i32) -> nbytes: i32`.
