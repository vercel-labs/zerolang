# tar/typeflag_kind@0.0.0

## x86_64

Classify a POSIX/PAX/GNU tar `typeflag` byte (`0..255`): `0`=unknown, `1`=regular file (`'0'` or `'\0'`), `2`=hard link (`'1'`), `3`=symlink (`'2'`), `4`=char dev (`'3'`), `5`=block dev (`'4'`), `6`=directory (`'5'`), `7`=FIFO (`'6'`), `8`=PAX/GNU extended header (`'x'`, `'g'`, `'L'`, `'K'`).

- ABI: `rdi = tf` (`0..255`) -> `rax = kind` (`0..8`).
- Edge cases: `0x00` and `'0'` -> `1`; `'1'..'6'` -> `2..7`; `'x'`, `'g'`, `'L'`, `'K'` -> `8`; `'7'`, `'?'` -> `0`.

## arm64

Classify a POSIX/PAX/GNU tar `typeflag` byte (`0..255`): `0`=unknown, `1`=regular file (`'0'` or `'\0'`), `2`=hard link (`'1'`), `3`=symlink (`'2'`), `4`=char dev (`'3'`), `5`=block dev (`'4'`), `6`=directory (`'5'`), `7`=FIFO (`'6'`), `8`=PAX/GNU extended header (`'x'`, `'g'`, `'L'`, `'K'`).

- ABI: `x0 = tf` (`0..255`) -> `x0 = kind` (`0..8`).
- Edge cases: `0x00` and `'0'` -> `1`; `'1'..'6'` -> `2..7`; `'x'`, `'g'`, `'L'`, `'K'` -> `8`; `'7'`, `'?'` -> `0`.
