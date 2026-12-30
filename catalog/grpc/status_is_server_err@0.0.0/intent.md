# grpc/status_is_server_err@0.0.0

## x86_64

Return `1` if `code` (`u32`) is a server-originated gRPC error status code (`2` UNKNOWN, `4` DEADLINE_EXCEEDED, `8` RESOURCE_EXHAUSTED, `12` UNIMPLEMENTED, `13` INTERNAL, `14` UNAVAILABLE, `15` DATA_LOSS), else `0`.

- ABI: `rdi = code` (`0..4294967295`) -> `rax = is_server` (`0 | 1`).

## arm64

Return `1` if `code` is a server-originated gRPC error status code (`{2,4,8,12,13,14,15}`), else `0`.

- ABI: `x0 = code` (`0..4294967295`) -> `x0 = is_server` (`0 | 1`).

## wasm32

Return `1` if `code` is a server-originated gRPC error status code, else `0`.
