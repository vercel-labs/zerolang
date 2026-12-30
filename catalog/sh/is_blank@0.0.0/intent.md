# sh/is_blank@0.0.0

## x86_64

Return `1` if `ch` (`0..255`) is a POSIX `<blank>` byte (`SP` `0x20` or `HT` `0x09`), else `0`.

- ABI: `rdi = ch` (`0..255`) -> `rax = is_blank` (`0 | 1`).

## arm64

Return `1` iff `ch` is `SP` (`0x20`) or `HT` (`0x09`), else `0`.

- ABI: `x0 = ch` (`0..255`) -> `x0 = is_blank` (`0 | 1`).

## wasm32

Return `1` iff `ch` is `SP` (`0x20`) or `HT` (`0x09`), else `0`.
