# h2/is_ack_flag@0.0.0

## x86_64

Return `1` if bit 0 (`0x01`, ACK on SETTINGS/PING or END_STREAM on DATA/HEADERS) is set in RFC 9113 frame `flags` (`0..255`), else `0`.

- ABI: `rdi = flags` (`0..255`) -> `rax = ack` (`0 | 1`).
- Edge cases: `0x00`, `0x04` (END_HEADERS), `0xfe` -> `0`; `0x01`, `0x05`, `0xff` -> `1`.

## arm64

Return `1` if bit 0 (`0x01`, ACK on SETTINGS/PING or END_STREAM on DATA/HEADERS) is set in RFC 9113 frame `flags` (`0..255`), else `0`.

- ABI: `x0 = flags` (`0..255`) -> `x0 = ack` (`0 | 1`).
- Edge cases: `0x00`, `0x04` (END_HEADERS), `0xfe` -> `0`; `0x01`, `0x05`, `0xff` -> `1`.
