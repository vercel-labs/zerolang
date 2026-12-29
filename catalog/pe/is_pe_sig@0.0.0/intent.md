# pe/is_pe_sig@0.0.0

## x86_64

Return `1` if `len >= 24` (4B PE signature + 20B COFF FileHeader) and `buf[0..4]` matches `"PE\0\0"` (`0x00004550`), else `0`.

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = valid` (`0 | 1`).
- Edge cases: 23 bytes -> `0`; 24-byte `PE\0\0` -> `1`; `NE\0\0` or `PE\0\x01` -> `0`.

## arm64

Return `1` if `len >= 24` (4B PE signature + 20B COFF FileHeader) and `buf[0..4]` matches `"PE\0\0"` (`0x00004550`), else `0`.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = valid` (`0 | 1`).
- Edge cases: 23 bytes -> `0`; 24-byte `PE\0\0` -> `1`; `NE\0\0` or `PE\0\x01` -> `0`.
