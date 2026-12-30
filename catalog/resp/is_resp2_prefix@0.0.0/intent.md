# resp/is_resp2_prefix@0.0.0

## x86_64

Return `1` if byte `b` (`0..255`) is one of the 5 core Redis RESP2 type prefix bytes (`'+'`, `'-'`, `':'`, `'$'`, `'*'`), else `0`.

- ABI: `rdi = b` (`0..255`) -> `rax = is_resp2` (`0 | 1`).

## arm64

Return `1` if `b` is `'+'`, `'-'`, `':'`, `'$'`, or `'*'`, else `0`.

- ABI: `x0 = b` (`0..255`) -> `x0 = is_resp2` (`0 | 1`).

## wasm32

Return `1` if `b` is one of the 5 RESP2 prefix bytes, else `0`.
