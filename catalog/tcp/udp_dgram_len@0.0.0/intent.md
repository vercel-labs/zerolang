# tcp/udp_dgram_len@0.0.0

## x86_64

Return the big-endian `u16` RFC 768 UDP datagram byte length at `buf[4..6]` when `len >= 8` and `8 <= ulen <= len`, else `-1`.

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = ulen` (`-1 | 8..65535`).
- Edge cases: `len=7`->`-1`; `ulen=7` (`<8`)->`-1`; `ulen=8` (empty payload, `len=8`)->`8`; `ulen=16` with `len=20`->`16`; `ulen=24` with `len=20` (truncated)->`-1`.

## arm64

Return the big-endian `u16` RFC 768 UDP datagram byte length at `buf[4..6]` when `len >= 8` and `8 <= ulen <= len`, else `-1`.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = ulen` (`-1 | 8..65535`).
- Edge cases: `len=7`->`-1`; `ulen=7` (`<8`)->`-1`; `ulen=8` (empty payload, `len=8`)->`8`; `ulen=16` with `len=20`->`16`; `ulen=24` with `len=20` (truncated)->`-1`.
