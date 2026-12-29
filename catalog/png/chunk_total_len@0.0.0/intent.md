# png/chunk_total_len@0.0.0

## x86_64

Validate an 8-byte PNG chunk header `[buf, buf + len)` (big-endian `data_len <= 0x7fffffff` and 4-byte ASCII `[A-Za-z]` type) and return total chunk byte length `data_len + 12` (4B length + 4B type + data + 4B CRC), or `-1` if short or malformed.

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = total` (`-1` or `12..2147483659`).
- Edge cases: `<8` bytes -> `-1`; IEND (`len=0`) -> `12`; IHDR (`len=13`) -> `25`; max `0x7fffffff` -> `2147483659`; bit-31 set `0x80000000` -> `-1`; invalid chunk type -> `-1`.

## arm64

Validate an 8-byte PNG chunk header `[buf, buf + len)` (big-endian `data_len <= 0x7fffffff` and 4-byte ASCII `[A-Za-z]` type) and return total chunk byte length `data_len + 12` (4B length + 4B type + data + 4B CRC), or `-1` if short or malformed.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = total` (`-1` or `12..2147483659`).
- Edge cases: `<8` bytes -> `-1`; IEND (`len=0`) -> `12`; IHDR (`len=13`) -> `25`; max `0x7fffffff` -> `2147483659`; bit-31 set `0x80000000` -> `-1`; invalid chunk type -> `-1`.
