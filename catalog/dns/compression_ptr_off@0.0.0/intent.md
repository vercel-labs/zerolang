# dns/compression_ptr_off@0.0.0

## x86_64

Decode an RFC 1035 §4.1.4 2-byte DNS name compression pointer at `[pkt, pkt + len)`: if `len >= 2` and `(pkt[0] & 0xC0) == 0xC0`, return the 14-bit message offset `((pkt[0] & 0x3F) << 8) | pkt[1]` (`0..16383`), else `-1`.

- ABI: `rdi = pkt` (readable, span `rsi`), `rsi = len` -> `rax = offset` (`-1` or `0..16383`).
- Edge cases: `""` -> `-1`; `c0` (1 byte) -> `-1`; `c0 00` -> `0`; `c0 0c` -> `12`; `ff ff` -> `16383`; `03 77` -> `-1`; `bf ff` -> `-1`.

## arm64

Decode an RFC 1035 §4.1.4 2-byte DNS name compression pointer at `[pkt, pkt + len)`: if `len >= 2` and `(pkt[0] & 0xC0) == 0xC0`, return the 14-bit message offset `((pkt[0] & 0x3F) << 8) | pkt[1]` (`0..16383`), else `-1`.

- ABI: `x0 = pkt` (readable, span `x1`), `x1 = len` -> `x0 = offset` (`-1` or `0..16383`).
- Edge cases: `""` -> `-1`; `c0` (1 byte) -> `-1`; `c0 00` -> `0`; `c0 0c` -> `12`; `ff ff` -> `16383`; `03 77` -> `-1`; `bf ff` -> `-1`.
