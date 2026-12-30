# sh/is_io_number@0.0.0

## x86_64

Return `1` if `[buf, buf + len)` is a valid POSIX §2.10.2 `IO_NUMBER` token (`1 <= len <= 9` and every byte is an ASCII decimal digit `'0'..'9'`), else `0`.

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = is_io_num` (`0 | 1`).

## arm64

Return `1` iff `1 <= len <= 9` and all bytes are ASCII digits `'0'..'9'`, else `0`.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = is_io_num` (`0 | 1`).

## wasm32

Return `1` iff `1 <= len <= 9` and all bytes are ASCII digits `'0'..'9'`, else `0`.
