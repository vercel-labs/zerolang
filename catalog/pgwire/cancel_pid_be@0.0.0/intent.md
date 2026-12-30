# pgwire/cancel_pid_be@0.0.0

## x86_64

Validate a 16-byte PostgreSQL §55.7 `CancelRequest` packet at `[buf, buf + len)` (`len >= 16`, `buf[0..4] == 00 00 00 10`, `buf[4..8] == 04 d2 16 2e`) and return the big-endian 32-bit backend process ID at `buf[8..12)` (`0..4294967295`), or `-1` if invalid/short.

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = pid` (`-1` or `0..4294967295`).

## arm64

Validate 16-byte `CancelRequest` and decode big-endian u32 backend PID at `buf[8..12)`, or `-1`.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = pid` (`-1` or `0..4294967295`).

## wasm32

Validate 16-byte `CancelRequest` and decode big-endian u32 backend PID at `buf[8..12)` as `i64` (`0..4294967295`), or `-1`.
