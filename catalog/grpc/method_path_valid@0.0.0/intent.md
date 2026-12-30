# grpc/method_path_valid@0.0.0

## x86_64

Return `1` if `[buf, buf + len)` is a valid gRPC HTTP/2 `:path` (`"/<service>/<method>"`): `len >= 4`, `buf[0] == '/'`, contains exactly one additional `'/'` at index `2..len-2` separating non-empty service and method names, and every non-slash byte is visible printable ASCII (`0x21..0x7e`), else `0`.

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = valid` (`0 | 1`).

## arm64

Validate a gRPC HTTP/2 `:path` (`"/<service>/<method>"`) -> `0 | 1`.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = valid` (`0 | 1`).

## wasm32

Validate a gRPC HTTP/2 `:path` (`"/<service>/<method>"`) -> `0 | 1`.
