# grpc/is_grpc_content_type@0.0.0

## x86_64

Return `1` if `[buf, buf + len)` is a valid gRPC HTTP/2 `content-type` header value: begins with `"application/grpc"` (16 bytes) and either `len == 16` or `buf[16]` is `'+'` (e.g., `"application/grpc+proto"`) or `';'` (e.g., `"application/grpc; charset=utf-8"`), else `0`.

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = is_grpc` (`0 | 1`).

## arm64

Return `1` iff `[buf, buf + len)` is a valid gRPC `content-type` header value, else `0`.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = is_grpc` (`0 | 1`).

## wasm32

Return `1` iff `[buf, buf + len)` is a valid gRPC `content-type` header value, else `0`.
