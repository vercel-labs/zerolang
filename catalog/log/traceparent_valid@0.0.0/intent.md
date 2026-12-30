# log/traceparent_valid@0.0.0

## x86_64

Validate a W3C Trace Context `traceparent` header `[buf, buf + len)`: exact 55 bytes (`vv-<32 lower hex>-<16 lower hex>-<2 lower hex>`), version `!= ff`, trace-id not all zero, and parent-id not all zero. Returns `1` if valid, else `0`.

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = valid` (`0 | 1`).

## arm64

Same W3C Trace Context `traceparent` validator.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = valid` (`0 | 1`).

## wasm32

Same W3C Trace Context `traceparent` validator.

- ABI: `export "traceparent_valid" (buf: i32, len: i32) -> i32` (`0 | 1`).
