# grpc/timeout_unit_kind@0.0.0

## x86_64

Classify a gRPC `grpc-timeout` HTTP/2 header unit byte `u` (`0..255`):
- `1`: `'H'` (hours)
- `2`: `'M'` (minutes)
- `3`: `'S'` (seconds)
- `4`: `'m'` (milliseconds)
- `5`: `'u'` (microseconds)
- `6`: `'n'` (nanoseconds)
- `0`: invalid

- ABI: `rdi = u` (`0..255`) -> `rax = unit` (`0..6`).

## arm64

Classify gRPC `grpc-timeout` unit byte `u` (`0..255`) -> `0..6`.

- ABI: `x0 = u` (`0..255`) -> `x0 = unit` (`0..6`).

## wasm32

Classify gRPC `grpc-timeout` unit byte `u` -> `0..6`.
