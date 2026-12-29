# ntp/mode_of@0.0.0

Extract the 3-bit RFC 5905 §7.3 NTP Association Mode (`b0 & 7`, `0..7`) from the first packet byte.

- ABI: `rdi = b0` (`0..255`) -> `rax = mode` (`0..7`).
- Edge cases: `0x20`->`0`; `0x23` (client)->`3`; `0x24` (server)->`4`; `0xe7`->`7`.
