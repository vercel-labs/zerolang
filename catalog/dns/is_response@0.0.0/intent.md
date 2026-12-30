# dns/is_response@0.0.0

## x86_64

Extract the RFC 1035 §4.1.1 QR (Query/Response) bit (`(flags >> 15) & 1`, `0`=query, `1`=response) from the 16-bit DNS header flags word `flags` (`0..65535`).

- ABI: `rdi = flags` (`0..65535`) -> `rax = qr` (`0 | 1`).

## arm64

Extract `(flags >> 15) & 1`.

- ABI: `x0 = flags` (`0..65535`) -> `x0 = qr` (`0 | 1`).

## wasm32

Extract `(flags >> 15) & 1`.
