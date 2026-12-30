# grpc/status_parse_ascii@0.0.0

## x86_64

Parse an ASCII decimal `grpc-status` HTTP/2 trailer value `[buf, buf + len)` into a standard gRPC status code (`0..16`, accepting `"0"`..`"9"` for `len == 1` and `"10"`..`"16"` for `len == 2`, with no leading zeros), or return `-1` if invalid.

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = code` (`-1 | 0..16`).

## arm64

Parse ASCII decimal `grpc-status` (`"0"`..`"16"`) -> `0..16`, else `-1`.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = code` (`-1 | 0..16`).

## wasm32

Parse ASCII decimal `grpc-status` (`"0"`..`"16"`) -> `0..16`, else `-1`.
