# quic/scid_len@0.0.0

## x86_64

Validate and return the RFC 9000 §17.2 QUIC Long Header Source Connection ID Length (`buf[6 + dcid_len]`, `0..20`) from `[buf, buf + len)` when `len >= 7`, Long Header bit 7 is set (`buf[0] & 0x80 != 0`), `dcid_len <= 20`, `scid_len <= 20`, and `len >= 7 + dcid_len + scid_len`, else return `-1`.

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = scid_len` (`-1 | 0..20`).

## arm64

Validate and return RFC 9000 §17.2 Long Header SCID Length (`0..20`), else `-1`.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = scid_len` (`-1 | 0..20`).

## wasm32

Validate and return RFC 9000 §17.2 Long Header SCID Length (`0..20`), else `-1`.
