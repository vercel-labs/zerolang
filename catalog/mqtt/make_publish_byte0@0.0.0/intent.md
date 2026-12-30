# mqtt/make_publish_byte0@0.0.0

## x86_64

Build an MQTT v5.0 PUBLISH fixed-header byte `0x30 | (dup << 3) | (qos << 1) | retain` when `dup <= 1`, `qos <= 2`, `retain <= 1`, and `!(qos == 0 && dup != 0)`, else `-1`.

- ABI: `rdi = dup`, `rsi = qos`, `rdx = retain` (`0..255`) -> `rax = b0` (`-1 | 48..63`).

## arm64

- ABI: `x0 = dup`, `x1 = qos`, `x2 = retain` -> `x0 = b0`.

## wasm32

- ABI: `(dup: i32, qos: i32, retain: i32) -> b0: i32`.
