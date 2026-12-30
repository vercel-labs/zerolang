# grpc/is_web_trailer_flag@0.0.0

## x86_64

Return `1` if the gRPC-Web Length-Prefixed-Message flag byte `b0` (`0..255`) denotes a trailers frame (`0x80` uncompressed trailers or `0x81` compressed trailers), else `0`.

- ABI: `rdi = b0` (`0..255`) -> `rax = is_trailer` (`0 | 1`).

## arm64

Return `1` if `b0` is `0x80` or `0x81`, else `0`.

- ABI: `x0 = b0` (`0..255`) -> `x0 = is_trailer` (`0 | 1`).

## wasm32

Return `1` if `b0` is `0x80` or `0x81`, else `0`.
