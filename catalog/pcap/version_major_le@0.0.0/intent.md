# pcap/version_major_le@0.0.0

## x86_64

Read the little-endian 16-bit `version_major` at `buf[4..6)` if `len >= 24` and `buf[0..4)` is a little-endian classic PCAP magic (`d4 c3 b2 a1` us or `4d 3c b2 a1` ns), else `-1`.

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = ver` (`-1 | 0..65535`).

## arm64

Read the little-endian 16-bit `version_major` at `buf[4..6)` if `len >= 24` and `buf[0..4)` is a little-endian classic PCAP magic, else `-1`.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = ver` (`-1 | 0..65535`).

## wasm32

Read the little-endian 16-bit `version_major` at `buf[4..6)` if `len >= 24`, within 64 KiB linear memory, and LE classic PCAP magic, else `-1`.
