# grpc/status_is_client_err@0.0.0

## x86_64

Return `1` if `code` (`u32`) is a client-originated gRPC error status code (`1` CANCELLED, `3` INVALID_ARGUMENT, `5` NOT_FOUND, `6` ALREADY_EXISTS, `7` PERMISSION_DENIED, `9` FAILED_PRECONDITION, `10` ABORTED, `11` OUT_OF_RANGE, `16` UNAUTHENTICATED), else `0`.

- ABI: `rdi = code` (`0..4294967295`) -> `rax = is_client` (`0 | 1`).

## arm64

Return `1` if `code` is a client-originated gRPC error status code (`{1,3,5,6,7,9,10,11,16}`), else `0`.

- ABI: `x0 = code` (`0..4294967295`) -> `x0 = is_client` (`0 | 1`).

## wasm32

Return `1` if `code` is a client-originated gRPC error status code, else `0`.
