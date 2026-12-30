# grpc/frame_is_complete@0.0.0

## x86_64

Return `1` if `[buf, buf + len)` contains a complete gRPC Length-Prefixed-Message frame (`len >= 5`, `buf[0] <= 1`, big-endian 32-bit `msg_len <= 0x7ffffffa`, and `len >= msg_len + 5`), else `0`.

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = complete` (`0 | 1`).

## arm64

Return `1` iff `[buf, buf + len)` holds a complete gRPC LPM frame, else `0`.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = complete` (`0 | 1`).

## wasm32

Return `1` iff `[buf, buf + len)` holds a complete gRPC LPM frame, else `0`.
