# grpc-arm64/status_retryable@0.0.0

Return `1` if `code` (`u32`) is a transient retryable gRPC status code (`4`=DEADLINE_EXCEEDED, `8`=RESOURCE_EXHAUSTED, `10`=ABORTED, `14`=UNAVAILABLE), else `0`.

- ABI: `x0 = code` (`u32`) -> `x0 = retryable` (`0 | 1`).
- Edge cases: `4`, `8`, `10`, `14` -> `1`; `0` (OK), `3` (INVALID_ARGUMENT), `13` (INTERNAL), `17` -> `0`.
