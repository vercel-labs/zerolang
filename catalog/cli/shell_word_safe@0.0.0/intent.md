# cli/shell_word_safe@0.0.0

## x86_64

Return `1` if `[arg, arg + len)` is non-empty and safe to emit unquoted in a POSIX shell command (`^[A-Za-z0-9_./:=+-]+$`), else `0`.

- ABI: `rdi = arg` (readable, span `rsi`), `rsi = len` -> `rax = safe` (`0 | 1`).
- Edge cases: `""` -> `0`; `"/usr/bin/zero"` -> `1`; `"--out=a+b:1_2.txt"` -> `1`; `"a b"` -> `0`; `"$HOME"` -> `0`; `"a;b"` -> `0`; `"*.rs"` -> `0`; `"a'b"` -> `0`.

## arm64

Return `1` if `[arg, arg + len)` is non-empty and safe to emit unquoted in a POSIX shell command (`^[A-Za-z0-9_./:=+-]+$`), else `0`.

- ABI: `x0 = arg` (readable, span `x1`), `x1 = len` -> `x0 = safe` (`0 | 1`).
- Edge cases: `""` -> `0`; `"/usr/bin/zero"` -> `1`; `"--out=a+b:1_2.txt"` -> `1`; `"a b"` -> `0`; `"$HOME"` -> `0`; `"a;b"` -> `0`; `"*.rs"` -> `0`; `"a'b"` -> `0`.
