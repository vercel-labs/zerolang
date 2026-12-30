# riff/wave_fmt_kind@0.0.0

## x86_64

Classify a WAVE `wFormatTag` (`u16`): `1`=PCM (`1`), `2`=IEEE Float (`3`), `3`=A-law (`6`), `4`=mu-law (`7`), `5`=WAVE_FORMAT_EXTENSIBLE (`0xfffe`), else `0`.

- ABI: `rdi = tag` (`u16`) -> `rax = kind` (`0..5`).
- Edge cases: `1`->`1`, `3`->`2`, `6`->`3`, `7`->`4`, `0xfffe`->`5`; `0`, `2` (ADPCM), `0xffff` -> `0`.

## arm64

Classify a WAVE `wFormatTag` (`u16`): `1`=PCM (`1`), `2`=IEEE Float (`3`), `3`=A-law (`6`), `4`=mu-law (`7`), `5`=WAVE_FORMAT_EXTENSIBLE (`0xfffe`), else `0`.

- ABI: `x0 = tag` (`u16`) -> `x0 = kind` (`0..5`).
- Edge cases: `1`->`1`, `3`->`2`, `6`->`3`, `7`->`4`, `0xfffe`->`5`; `0`, `2` (ADPCM), `0xffff` -> `0`.

## wasm32

Classify WAVE wFormatTag: `1->1, 3->2, 6->3, 7->4, 0xfffe->5, else 0`.

- ABI: `(tag: i32) -> kind: i32`.
