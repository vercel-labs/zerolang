# sh/is_glob_char@0.0.0

## x86_64

Return `1` if `ch` (`0..255`) is a POSIX §2.13 shell pathname-expansion glob character (`'*'` `0x2a`, `'?'` `0x3f`, or `'['` `0x5b`), else `0`.

- ABI: `rdi = ch` (`0..255`) -> `rax = is_glob` (`0 | 1`).

## arm64

Return `1` iff `ch` is `'*'`, `'?'`, or `'['`, else `0`.

- ABI: `x0 = ch` (`0..255`) -> `x0 = is_glob` (`0 | 1`).

## wasm32

Return `1` iff `ch` is `'*'`, `'?'`, or `'['`, else `0`.
