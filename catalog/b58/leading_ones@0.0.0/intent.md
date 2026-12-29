# b58/leading_ones@0.0.0

## x86_64

Count leading `'1'` (`0x31`) characters in Base58 string `[buf, buf + len)`, corresponding to leading `0x00` bytes in the decoded payload.

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = count` (`0..len`).
- Edge cases: `""` -> `0`; `"111abc"` -> `3`; `"1111"` -> `4`; `"Qm111"` -> `0`.

## arm64

Count leading `'1'` (`0x31`) characters in Base58 string `[buf, buf + len)`, corresponding to leading `0x00` bytes in the decoded payload.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = count` (`0..len`).
- Edge cases: `""` -> `0`; `"111abc"` -> `3`; `"1111"` -> `4`; `"Qm111"` -> `0`.
