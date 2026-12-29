# pcap/magic_kind@0.0.0

## x86_64

Classify a classic libpcap global header magic number when `len >= 24`: `1`=LE microseconds (`d4 c3 b2 a1`), `2`=BE microseconds (`a1 b2 c3 d4`), `3`=LE nanoseconds (`4d 3c b2 a1`), `4`=BE nanoseconds (`a1 b2 3c 4d`), else `0`.

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = kind` (`0..4`).
- Edge cases: 23 bytes -> `0`; all 4 valid magics -> `1..4`; PCAPNG / unknown magic -> `0`.

## arm64

Classify a classic libpcap global header magic number when `len >= 24`: `1`=LE microseconds (`d4 c3 b2 a1`), `2`=BE microseconds (`a1 b2 c3 d4`), `3`=LE nanoseconds (`4d 3c b2 a1`), `4`=BE nanoseconds (`a1 b2 3c 4d`), else `0`.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = kind` (`0..4`).
- Edge cases: 23 bytes -> `0`; all 4 valid magics -> `1..4`; PCAPNG / unknown magic -> `0`.
