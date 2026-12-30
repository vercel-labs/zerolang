# riff/chunk_padded_size@0.0.0

## x86_64

Compute the word-aligned total RIFF chunk byte size `8 + ((dlen + 1) & ~1)` for payload length `dlen <= 0x7ffffff0`, or return `-1` on overflow.

- ABI: `rdi = dlen` (`u32`) -> `rax = total` (`-1` or `8..2147483640`).
- Edge cases: `0`->`8`; `1`->`10` (odd byte padded); `2`->`10`; `3`->`12`; `0x7ffffff0`->`0x7ffffff8`; `0x7ffffff1`->`-1`.

## arm64

Compute the word-aligned total RIFF chunk byte size `8 + ((dlen + 1) & ~1)` for payload length `dlen <= 0x7ffffff0`, or return `-1` on overflow.

- ABI: `x0 = dlen` (`u32`) -> `x0 = total` (`-1` or `8..2147483640`).
- Edge cases: `0`->`8`; `1`->`10` (odd byte padded); `2`->`10`; `3`->`12`; `0x7ffffff0`->`0x7ffffff8`; `0x7ffffff1`->`-1`.

## wasm32

Compute `8 + ((dlen + 1) & ~1)` for `dlen <= 0x7ffffff0`, else `-1`.

- ABI: `(dlen: i32) -> total: i32`.
