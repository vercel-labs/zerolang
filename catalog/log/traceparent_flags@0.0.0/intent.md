# log/traceparent_flags@0.0.0

## x86_64

Parse the 8-bit `trace-flags` byte (`0x00..0xFF`, bit 0 = sampled) from a 55-byte W3C Trace Context `traceparent` header `[buf, buf + len)`. Checks `len == 55`, dashes at offsets `2`, `35`, `52`, and lowercase hex at `53..54`; returns `0..255` or `-1` on invalid input.

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = flags` (`-1..255`).

## arm64

Same W3C `traceparent` flags parser.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = flags` (`-1..255`).

## wasm32

Same W3C `traceparent` flags parser.

- ABI: `export "traceparent_flags" (buf: i32, len: i32) -> i32` (`-1..255`).
