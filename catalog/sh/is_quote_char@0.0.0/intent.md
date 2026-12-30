# sh/is_quote_char@0.0.0

## x86_64

Return `1` if `ch` (`0..255`) is a POSIX §2.2 shell quoting character (`'\''` `0x27`, `'"'` `0x22`, or `'\\'` `0x5c`), else `0`.

- ABI: `rdi = ch` (`0..255`) -> `rax = is_quote` (`0 | 1`).

## arm64

Return `1` iff `ch` is `'\''`, `'"'`, or `'\\'`, else `0`.

- ABI: `x0 = ch` (`0..255`) -> `x0 = is_quote` (`0 | 1`).

## wasm32

Return `1` iff `ch` is `'\''`, `'"'`, or `'\\'`, else `0`.
