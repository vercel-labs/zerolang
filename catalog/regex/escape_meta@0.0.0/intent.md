# regex/escape_meta@0.0.0

## x86_64

Escape literal bytes `[buf, buf + len)` into `[out, out + out_len)` by prepending `'\'` before each of the 14 POSIX/PCRE regex metacharacters (`. ^ $ * + ? ( ) [ ] { } \ |`). Returns the number of bytes written (`0..2*len`), or `-1` if `out_len` is insufficient.

- ABI: `rdi = buf` (read, span `rsi`), `rsi = len`, `rdx = out` (write, span `rcx`), `rcx = out_len` -> `rax = written` (`-1` or `0..out_len`).

## arm64

Escape literal bytes `[buf, buf + len)` into `[out, out + out_len)` by prepending `'\'` before each regex metacharacter.

- ABI: `x0 = buf` (read, span `x1`), `x1 = len`, `x2 = out` (write, span `x3`), `x3 = out_len` -> `x0 = written` (`-1` or `0..out_len`).

## wasm32

Escape literal bytes `[buf, buf + len)` into `[out, out + out_len)` by prepending `'\'` before each regex metacharacter.

- ABI: `(buf: i32, len: i32, out: i32, out_len: i32) -> written: i32` (`-1` or `0..out_len`).
