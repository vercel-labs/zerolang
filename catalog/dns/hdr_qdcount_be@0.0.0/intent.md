# dns/hdr_qdcount_be@0.0.0

## x86_64

Extract the big-endian 16-bit RFC 1035 §4.1.1 DNS header QDCOUNT (`pkt[4..6)`, `0..65535`) from a 12-byte DNS header `[pkt, pkt + len)`, or return `-1` if `len < 12`.

- ABI: `rdi = pkt` (readable, span `rsi`), `rsi = len` -> `rax = qdcount` (`-1 | 0..65535`).

## arm64

Extract BE u16 DNS header QDCOUNT (`pkt[4..6)`) if `len >= 12`, else `-1`.

- ABI: `x0 = pkt` (readable, span `x1`), `x1 = len` -> `x0 = qdcount` (`-1 | 0..65535`).

## wasm32

Extract BE u16 DNS header QDCOUNT (`pkt[4..6)`) if `len >= 12`, else `-1`.
