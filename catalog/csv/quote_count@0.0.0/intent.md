# csv/quote_count@0.0.0

## x86_64

Count occurrences of the double-quote byte `'"'` (`0x22`) in `[buf, buf + len)` (used to size RFC 4180 escaped CSV output buffers as `len + 2 + quote_count`).

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = count` (`0..profile.max_u64`).

## arm64

Count `'"'` (`0x22`) bytes in `[buf, buf + len)`.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = count` (`0..profile.max_u64`).

## wasm32

Count `'"'` (`0x22`) bytes in `[buf, buf + len)`.
