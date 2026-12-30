# grpc/encoding_kind@0.0.0

## x86_64

Classify a gRPC HTTP/2 `grpc-encoding` header value `[buf, buf + len)`:
- `1`: `"identity"`
- `2`: `"gzip"`
- `3`: `"deflate"`
- `4`: `"snappy"`
- `0`: unknown / unsupported

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = kind` (`0..4`).

## arm64

Classify a gRPC `grpc-encoding` header value -> `0..4`.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = kind` (`0..4`).

## wasm32

Classify a gRPC `grpc-encoding` header value -> `0..4`.
