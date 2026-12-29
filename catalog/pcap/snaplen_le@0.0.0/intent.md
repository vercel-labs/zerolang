# pcap/snaplen_le@0.0.0

## x86_64

Read the little-endian 32-bit `snaplen` at `buf[16..20]` if `len >= 24` and `buf[0..4]` is a little-endian classic PCAP magic (`d4 c3 b2 a1` µs or `4d 3c b2 a1` ns), else return `-1`.

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = snaplen` (`-1` or `0..4294967295`).
- Edge cases: `<24` bytes -> `-1`; BE magic -> `-1`; LE µs with `snaplen=262144` -> `262144`; LE ns with `snaplen=65535` -> `65535`.

## arm64

Read the little-endian 32-bit `snaplen` at `buf[16..20]` if `len >= 24` and `buf[0..4]` is a little-endian classic PCAP magic (`d4 c3 b2 a1` µs or `4d 3c b2 a1` ns), else return `-1`.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = snaplen` (`-1` or `0..4294967295`).
- Edge cases: `<24` bytes -> `-1`; BE magic -> `-1`; LE µs with `snaplen=262144` -> `262144`; LE ns with `snaplen=65535` -> `65535`.
