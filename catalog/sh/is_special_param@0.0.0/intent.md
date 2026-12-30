# sh/is_special_param@0.0.0

## x86_64

Return `1` if `ch` (`0..255`) is one of the 8 POSIX §2.5.2 special shell parameter characters (`'@'`, `'*'`, `'#'`, `'?'`, `'-'`, `'$'`, `'!'`, `'0'`), else `0`.

- ABI: `rdi = ch` (`0..255`) -> `rax = is_special` (`0 | 1`).

## arm64

Return `1` iff `ch` is in `{'@', '*', '#', '?', '-', '$', '!', '0'}`, else `0`.

- ABI: `x0 = ch` (`0..255`) -> `x0 = is_special` (`0 | 1`).

## wasm32

Return `1` iff `ch` is in `{'@', '*', '#', '?', '-', '$', '!', '0'}`, else `0`.
