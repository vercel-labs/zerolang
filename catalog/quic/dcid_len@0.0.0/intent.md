# quic/dcid_len@0.0.0

## x86_64

Validate and return the RFC 9000 §17.2 QUIC Long Header Destination Connection ID Length (`buf[5]`, `0..20`) from `[buf, buf + len)` when `len >= 6`, Long Header bit 7 is set (`buf[0] & 0x80 != 0`), `dcid_len <= 20`, and `len >= 6 + dcid_len`, else return `-1`.

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = dcid_len` (`-1 | 0..20`).

## arm64

Validate and return RFC 9000 §17.2 Long Header DCID Length (`0..20`), else `-1`.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = dcid_len` (`-1 | 0..20`).

## wasm32

Validate and return RFC 9000 §17.2 Long Header DCID Length (`0..20`), else `-1`.
