# tls/record_payload_len@0.0.0

## x86_64

Validate a 5-byte TLS record header `[buf, buf + len)` (content type `20..24`, version `0x0300..0x0304`, big-endian payload length `<= 18432`) and return the payload length (`0..18432`), or `-1` if short or malformed.

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = plen` (`-1` or `0..18432`).
- Edge cases: `<5` bytes -> `-1`; bad content type `19`/`25` -> `-1`; version `0x0200` or `0x0305` -> `-1`; `18432` (`0x4800`) -> `18432`; `18433` (`0x4801`) -> `-1`.

## arm64

Validate a 5-byte TLS record header `[buf, buf + len)` (content type `20..24`, version `0x0300..0x0304`, big-endian payload length `<= 18432`) and return the payload length (`0..18432`), or `-1` if short or malformed.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = plen` (`-1` or `0..18432`).
- Edge cases: `<5` bytes -> `-1`; bad content type `19`/`25` -> `-1`; version `0x0200` or `0x0305` -> `-1`; `18432` (`0x4800`) -> `18432`; `18433` (`0x4801`) -> `-1`.
