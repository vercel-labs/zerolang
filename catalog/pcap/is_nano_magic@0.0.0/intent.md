# pcap/is_nano_magic@0.0.0

## x86_64

Return `1` if `len >= 24` and `[buf, buf + 4)` matches either nanosecond-resolution classic PCAP magic (`4d 3c b2 a1` LE or `a1 b2 3c 4d` BE), else `0`.

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = nano` (`0 | 1`).
- Edge cases: `<24` bytes -> `0`; LE/BE nanosecond magics -> `1`; LE/BE microsecond magics -> `0`.

## arm64

Return `1` if `len >= 24` and `[buf, buf + 4)` matches either nanosecond-resolution classic PCAP magic (`4d 3c b2 a1` LE or `a1 b2 3c 4d` BE), else `0`.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = nano` (`0 | 1`).
- Edge cases: `<24` bytes -> `0`; LE/BE nanosecond magics -> `1`; LE/BE microsecond magics -> `0`.
