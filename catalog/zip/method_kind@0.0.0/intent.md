# zip/method_kind@0.0.0

## x86_64

Classify common PKWARE ZIP compression method codes (`0..65535`): `1`=Store (`0`), `2`=Deflate (`8`), `3`=BZip2 (`12`), `4`=LZMA (`14`), `5`=Zstd (`93`), else `0`.

- ABI: `rdi = m` (`u16`) -> `rax = kind` (`0..5`).
- Edge cases: `0`->`1`, `8`->`2`, `12`->`3`, `14`->`4`, `93`->`5`; `1`, `9` (Deflate64), `99` (AES) -> `0`.

## arm64

Classify common PKWARE ZIP compression method codes (`0..65535`): `1`=Store (`0`), `2`=Deflate (`8`), `3`=BZip2 (`12`), `4`=LZMA (`14`), `5`=Zstd (`93`), else `0`.

- ABI: `x0 = m` (`u16`) -> `x0 = kind` (`0..5`).
- Edge cases: `0`->`1`, `8`->`2`, `12`->`3`, `14`->`4`, `93`->`5`; `1`, `9` (Deflate64), `99` (AES) -> `0`.
