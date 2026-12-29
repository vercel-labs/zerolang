# der/len_byte_count@0.0.0

## x86_64

Return the byte count (`1..5`) of a canonical X.690 §10.1 DER length field at `[buf, buf + len)` (short form `0x00..0x7f` -> `1`; long form `0x81..0x84` -> `2..5` with minimal encoding: no leading `0x00`, and `0x81` requires `buf[1] >= 0x80`), or `0` if invalid, non-minimal, indefinite (`0x80`), `>4` octets, or truncated.

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = nbytes` (`0..5`).
- Edge cases: `05`->`1`; `7f`->`1`; `80` (indef)->`0`; `81 7f` (non-minimal)->`0`; `81 80`->`2`; `82 00 ff` (leading zero)->`0`; `82 01 00`->`3`; `84 01 00 00 00`->`5`; `85 ...`->`0`; truncated `82 01`->`0`.

## arm64

Return the byte count (`1..5`) of a canonical X.690 §10.1 DER length field at `[buf, buf + len)` (short form `0x00..0x7f` -> `1`; long form `0x81..0x84` -> `2..5` with minimal encoding: no leading `0x00`, and `0x81` requires `buf[1] >= 0x80`), or `0` if invalid, non-minimal, indefinite (`0x80`), `>4` octets, or truncated.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = nbytes` (`0..5`).
- Edge cases: `05`->`1`; `7f`->`1`; `80` (indef)->`0`; `81 7f` (non-minimal)->`0`; `81 80`->`2`; `82 00 ff` (leading zero)->`0`; `82 01 00`->`3`; `84 01 00 00 00`->`5`; `85 ...`->`0`; truncated `82 01`->`0`.
