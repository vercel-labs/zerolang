# tar/padded_blocks@0.0.0

## x86_64

Return the number of 512-byte tar data blocks needed for a payload of `size` (`0..4294967295`) bytes: `(size + 511) >> 9` (`0..8388608`).

- ABI: `rdi = size` (`u32`) -> `rax = blocks` (`0..8388608`).
- Edge cases: `0`->`0`; `1`->`1`; `512`->`1`; `513`->`2`; `0xffffffff`->`8388608` (no 32-bit wrap).

## arm64

Return the number of 512-byte tar data blocks needed for a payload of `size` (`0..4294967295`) bytes: `(size + 511) >> 9` (`0..8388608`).

- ABI: `x0 = size` (`u32`) -> `x0 = blocks` (`0..8388608`).
- Edge cases: `0`->`0`; `1`->`1`; `512`->`1`; `513`->`2`; `0xffffffff`->`8388608` (no 32-bit wrap).
