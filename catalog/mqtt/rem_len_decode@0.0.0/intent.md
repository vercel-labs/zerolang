# mqtt/rem_len_decode@0.0.0

## x86_64

Decode a canonical minimal OASIS MQTT v5.0 §1.5.5 Variable Byte Integer (`1..4` bytes, `0..268435455`) starting at `buf[0]`, or return `-1` if empty, truncated, overlong (trailing zero byte), or >4 bytes.

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = val` (`-1` or `0..268435455`).
- Edge cases: `00`->`0`; `7f`->`127`; `80 01`->`128`; `80 80 01`->`16384`; `ff ff ff 7f`->`268435455`; overlong `80 00`->`-1`; `80 80 80 80`->`-1`.

## arm64

Decode a canonical minimal OASIS MQTT v5.0 §1.5.5 Variable Byte Integer (`1..4` bytes, `0..268435455`) starting at `buf[0]`, or return `-1` if empty, truncated, overlong (trailing zero byte), or >4 bytes.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = val` (`-1` or `0..268435455`).
- Edge cases: `00`->`0`; `7f`->`127`; `80 01`->`128`; `80 80 01`->`16384`; `ff ff ff 7f`->`268435455`; overlong `80 00`->`-1`; `80 80 80 80`->`-1`.

## wasm32

Decode canonical minimal MQTT v5.0 Variable Byte Integer (`0..268435455`), else `-1`.

- ABI: `(buf: i32, len: i32) -> val: i32`.
