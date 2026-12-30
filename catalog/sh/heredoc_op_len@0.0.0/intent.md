# sh/heredoc_op_len@0.0.0

## x86_64

Return the byte length of a POSIX §2.7.4 Here-Document redirection operator starting at `buf[0]` in `[buf, buf + len)`: `3` for `"<<-"` (`DLESSDASH`), `2` for `"<<"` (`DLESS`), else `0`.

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = op_len` (`0 | 2 | 3`).

## arm64

Return `3` for `"<<-"`, `2` for `"<<"`, else `0`.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = op_len` (`0 | 2 | 3`).

## wasm32

Return `3` for `"<<-"`, `2` for `"<<"`, else `0`.
