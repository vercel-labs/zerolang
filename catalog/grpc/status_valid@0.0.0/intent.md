# grpc/status_valid@0.0.0

## x86_64

Return `1` if `code` (`u32`) is a standard gRPC status code (`0`=OK .. `16`=UNAUTHENTICATED), else `0`.

- ABI: `rdi = code` (`u32`) -> `rax = valid` (`0 | 1`).
- Edge cases: `0`, `14`, `16` -> `1`; `17`, `0xffffffff` -> `0`.

## arm64

Return `1` if `code` (`u32`) is a standard gRPC status code (`0`=OK .. `16`=UNAUTHENTICATED), else `0`.

- ABI: `x0 = code` (`u32`) -> `x0 = valid` (`0 | 1`).
- Edge cases: `0`, `14`, `16` -> `1`; `17`, `0xffffffff` -> `0`.
