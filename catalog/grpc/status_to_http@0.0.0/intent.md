# grpc/status_to_http@0.0.0

## x86_64

Map a gRPC status code (`u32`) to its canonical HTTP status code per Google AIP-193 (`0`->`200`, `1`->`499`, `3`/`9`/`11`->`400`, `4`->`504`, `5`->`404`, `6`/`10`->`409`, `7`->`403`, `8`->`429`, `12`->`501`, `14`->`503`, `16`->`401`, others->`500`).

- ABI: `rdi = code` (`u32`) -> `rax = http_status` (`200..504`).
- Edge cases: all 17 gRPC status codes map deterministically; unknown codes `>=17` fall back to `500`.

## arm64

Map a gRPC status code (`u32`) to its canonical HTTP status code per Google AIP-193 (`0`->`200`, `1`->`499`, `3`/`9`/`11`->`400`, `4`->`504`, `5`->`404`, `6`/`10`->`409`, `7`->`403`, `8`->`429`, `12`->`501`, `14`->`503`, `16`->`401`, others->`500`).

- ABI: `x0 = code` (`u32`) -> `x0 = http_status` (`200..504`).
- Edge cases: all 17 gRPC status codes map deterministically; unknown codes `>=17` fall back to `500`.
