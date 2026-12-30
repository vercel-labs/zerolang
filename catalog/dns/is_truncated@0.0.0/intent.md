# dns/is_truncated@0.0.0

## x86_64

Extract the RFC 1035 §4.1.1 TC (Truncation) bit (`(flags >> 9) & 1`, `0 | 1`) from the 16-bit DNS header flags word `flags` (`0..65535`).

- ABI: `rdi = flags` (`0..65535`) -> `rax = tc` (`0 | 1`).

## arm64

Extract `(flags >> 9) & 1`.

- ABI: `x0 = flags` (`0..65535`) -> `x0 = tc` (`0 | 1`).

## wasm32

Extract `(flags >> 9) & 1`.
