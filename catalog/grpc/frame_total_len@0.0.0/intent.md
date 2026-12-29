# grpc/frame_total_len@0.0.0

## x86_64

Validate a 5-byte gRPC Length-Prefixed-Message header `[buf, buf + len)` (`len >= 5`, `buf[0] <= 1`, big-endian `msg_len <= 0x7ffffffa`) and return total frame byte length `msg_len + 5` (`5..0x7fffffff`), or `-1`.

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = total` (`-1` or `5..2147483647`).
- Edge cases: `<5` bytes -> `-1`; empty message -> `5`; 256-byte message -> `261`; max `0x7ffffffa` -> `0x7fffffff`; `0x7ffffffb` -> `-1`.

## arm64

Validate a 5-byte gRPC Length-Prefixed-Message header `[buf, buf + len)` (`len >= 5`, `buf[0] <= 1`, big-endian `msg_len <= 0x7ffffffa`) and return total frame byte length `msg_len + 5` (`5..0x7fffffff`), or `-1`.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = total` (`-1` or `5..2147483647`).
- Edge cases: `<5` bytes -> `-1`; empty message -> `5`; 256-byte message -> `261`; max `0x7ffffffa` -> `0x7fffffff`; `0x7ffffffb` -> `-1`.
