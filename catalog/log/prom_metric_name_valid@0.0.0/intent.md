# log/prom_metric_name_valid@0.0.0

## x86_64

Return `1` if `[buf, buf + len)` is a valid Prometheus metric name matching `[a-zA-Z_:][a-zA-Z0-9_:]*`, else `0`.

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = valid` (`0 | 1`).

## arm64

Same Prometheus metric name validator.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = valid` (`0 | 1`).

## wasm32

Same Prometheus metric name validator.

- ABI: `export "prom_metric_name_valid" (buf: i32, len: i32) -> i32` (`0 | 1`).
