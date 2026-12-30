# grpc/http_to_status@0.0.0

## x86_64

Map an HTTP status code (`u32`) to its canonical gRPC status code per the gRPC over HTTP/2 specification:
- `200` -> `0` (`OK`)
- `400` -> `13` (`INTERNAL`)
- `401` -> `16` (`UNAUTHENTICATED`)
- `403` -> `7` (`PERMISSION_DENIED`)
- `404` -> `12` (`UNIMPLEMENTED`)
- `429`, `502`, `503`, `504` -> `14` (`UNAVAILABLE`)
- all others -> `2` (`UNKNOWN`)

- ABI: `rdi = http` (`0..4294967295`) -> `rax = code` (`0..16`).

## arm64

Map an HTTP status code (`u32`) to its gRPC status code (`0..16`).

- ABI: `x0 = http` (`0..4294967295`) -> `x0 = code` (`0..16`).

## wasm32

Map an HTTP status code (`i32`) to its gRPC status code (`0..16`).
