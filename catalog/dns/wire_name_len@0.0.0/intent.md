# dns/wire_name_len@0.0.0

## x86_64

Validate an uncompressed RFC 1035 wire-format domain name starting at `pkt[0]` within `[pkt, pkt + len)` (label lengths `1..63`, root `0x00`, total wire length `<= 255`) and return its byte length (`1..255`), or `-1` on truncation, compression pointer (`>= 0xC0`), reserved label byte, or length overflow.

- ABI: `rdi = pkt` (readable, span `rsi`), `rsi = len` -> `rax = wire_len` (`-1` or `1..255`).
- Edge cases: `""` -> `-1`; `00` -> `1`; `\x03www\x07example\x03com\x00` -> `17`; trailing QTYPE/QCLASS ignored -> `17`; `c0 0c` -> `-1`; truncated label -> `-1`; 255B -> `255`; 256B -> `-1`.

## arm64

Validate an uncompressed RFC 1035 wire-format domain name starting at `pkt[0]` within `[pkt, pkt + len)` (label lengths `1..63`, root `0x00`, total wire length `<= 255`) and return its byte length (`1..255`), or `-1` on truncation, compression pointer (`>= 0xC0`), reserved label byte, or length overflow.

- ABI: `x0 = pkt` (readable, span `x1`), `x1 = len` -> `x0 = wire_len` (`-1` or `1..255`).
- Edge cases: `""` -> `-1`; `00` -> `1`; `\x03www\x07example\x03com\x00` -> `17`; trailing QTYPE/QCLASS ignored -> `17`; `c0 0c` -> `-1`; truncated label -> `-1`; 255B -> `255`; 256B -> `-1`.
