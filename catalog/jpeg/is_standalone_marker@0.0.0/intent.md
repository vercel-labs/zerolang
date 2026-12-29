# jpeg/is_standalone_marker@0.0.0

## x86_64

Return `1` if JPEG marker byte `m` (`0..255`) is a standalone ITU-T T.81 marker with no 2-byte length field (`0x01` TEM, `0xd0..0xd7` RST0..RST7, `0xd8` SOI, `0xd9` EOI), else `0`.

- ABI: `rdi = m` (`0..255`) -> `rax = standalone` (`0 | 1`).
- Edge cases: `0x01`, `0xd0`, `0xd7`, `0xd8`, `0xd9` -> `1`; `0x00` (stuffed), `0xc0` (SOF0), `0xda` (SOS), `0xe0` (APP0), `0xff` -> `0`.

## arm64

Return `1` if JPEG marker byte `m` (`0..255`) is a standalone ITU-T T.81 marker with no 2-byte length field (`0x01` TEM, `0xd0..0xd7` RST0..RST7, `0xd8` SOI, `0xd9` EOI), else `0`.

- ABI: `x0 = m` (`0..255`) -> `x0 = standalone` (`0 | 1`).
- Edge cases: `0x01`, `0xd0`, `0xd7`, `0xd8`, `0xd9` -> `1`; `0x00` (stuffed), `0xc0` (SOF0), `0xda` (SOS), `0xe0` (APP0), `0xff` -> `0`.
