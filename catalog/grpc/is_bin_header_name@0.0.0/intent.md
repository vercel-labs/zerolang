# grpc/is_bin_header_name@0.0.0

## x86_64

Return `1` if the gRPC metadata header name `[buf, buf + len)` is a binary metadata key (non-empty prefix followed by the 4-byte suffix `"-bin"`, i.e., `len >= 5` and `buf[len-4..len) == "-bin"`), else `0`.

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = is_bin` (`0 | 1`).

## arm64

Return `1` iff `len >= 5` and `[buf, buf + len)` ends with `"-bin"`, else `0`.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = is_bin` (`0 | 1`).

## wasm32

Return `1` iff `len >= 5` and `[buf, buf + len)` ends with `"-bin"`, else `0`.
