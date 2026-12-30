# h2/stream_id_is_client@0.0.0

## x86_64

Return `1` if `sid` (`0..4294967295`, masking off the reserved MSB) is a client-initiated RFC 9113 §5.1.1 HTTP/2 stream identifier (non-zero odd 31-bit integer), else `0`.

- ABI: `rdi = sid` (`0..4294967295`) -> `rax = is_client` (`0 | 1`).

## arm64

Return `1` if `(sid & 0x7fffffff)` is a client-initiated stream ID (odd), else `0`.

- ABI: `x0 = sid` (`0..4294967295`) -> `x0 = is_client` (`0 | 1`).

## wasm32

Return `1` if `(sid & 0x7fffffff)` is odd, else `0`.
