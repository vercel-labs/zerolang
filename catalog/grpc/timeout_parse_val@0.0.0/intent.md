# grpc/timeout_parse_val@0.0.0

## x86_64

Parse the unsigned decimal timeout value (`0..99999999`) of a gRPC HTTP/2 `grpc-timeout` header `[buf, buf + len)` (`2 <= len <= 9`, `buf[0..len-1)` all ASCII digits `'0'..'9'`, trailing unit byte `buf[len-1]` in `{'H','M','S','m','u','n'}`), or return `-1` if invalid.

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = value` (`-1 | 0..99999999`).

## arm64

Parse gRPC `grpc-timeout` value (`1..8` digits + valid unit) -> `0..99999999`, else `-1`.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = value` (`-1 | 0..99999999`).

## wasm32

Parse gRPC `grpc-timeout` value (`1..8` digits + valid unit) -> `0..99999999`, else `-1`.
