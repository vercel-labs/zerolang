# grpc/frame_msg_len@0.0.0

## x86_64

Validate a 5-byte gRPC Length-Prefixed-Message header `[buf, buf + len)` (`len >= 5`, `buf[0] <= 1`, big-endian 32-bit `msg_len <= 0x7ffffffa`) and return `msg_len`, or `-1`.

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = mlen` (`-1` or `0..2147483642`).
- Edge cases: `<5` bytes -> `-1`; bad flag `2` -> `-1`; empty message `00 00 00 00 00` -> `0`; compressed 256B -> `256`; `0x7ffffffb` -> `-1`.

## arm64

Validate a 5-byte gRPC Length-Prefixed-Message header `[buf, buf + len)` (`len >= 5`, `buf[0] <= 1`, big-endian 32-bit `msg_len <= 0x7ffffffa`) and return `msg_len`, or `-1`.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = mlen` (`-1` or `0..2147483642`).
- Edge cases: `<5` bytes -> `-1`; bad flag `2` -> `-1`; empty message `00 00 00 00 00` -> `0`; compressed 256B -> `256`; `0x7ffffffb` -> `-1`.
