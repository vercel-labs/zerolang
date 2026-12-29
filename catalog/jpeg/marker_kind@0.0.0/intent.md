# jpeg/marker_kind@0.0.0

## x86_64

Classify a JPEG marker byte `m` (`0..255`): `1`=SOI/EOI (`0xd8`/`0xd9`), `2`=SOF0..15 (`0xc0..0xcf` excl. `0xc4`/`0xc8`/`0xcc`), `3`=DHT/DQT (`0xc4`/`0xdb`), `4`=SOS (`0xda`), `5`=APP0..15 (`0xe0..0xef`), `6`=COM (`0xfe`), else `0`.

- ABI: `rdi = m` (`0..255`) -> `rax = kind` (`0..6`).
- Edge cases: `0xc0` (SOF0)->`2`, `0xc4` (DHT)->`3`, `0xc8` (JPG)->`0`, `0xcc` (DAC)->`0`, `0xda` (SOS)->`4`, `0xe1` (APP1)->`5`, `0xfe` (COM)->`6`.

## arm64

Classify a JPEG marker byte `m` (`0..255`): `1`=SOI/EOI (`0xd8`/`0xd9`), `2`=SOF0..15 (`0xc0..0xcf` excl. `0xc4`/`0xc8`/`0xcc`), `3`=DHT/DQT (`0xc4`/`0xdb`), `4`=SOS (`0xda`), `5`=APP0..15 (`0xe0..0xef`), `6`=COM (`0xfe`), else `0`.

- ABI: `x0 = m` (`0..255`) -> `x0 = kind` (`0..6`).
- Edge cases: `0xc0` (SOF0)->`2`, `0xc4` (DHT)->`3`, `0xc8` (JPG)->`0`, `0xcc` (DAC)->`0`, `0xda` (SOS)->`4`, `0xe1` (APP1)->`5`, `0xfe` (COM)->`6`.
