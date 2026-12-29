# diff/is_binary_notice@0.0.0

## x86_64

Return `1` if `[line, line + len)` begins with `"Binary files "` or `"GIT binary patch"`, else `0`.

- ABI: `rdi = line` (readable, span `rsi`), `rsi = len` -> `rax = is_bin` (`0 | 1`).
- Edge cases: `"Binary files a.png and b.png differ"` -> `1`; `"GIT binary patch"` -> `1`; `"Binary files"` -> `0`; `"GIT binary patc"` -> `0`; `""` -> `0`.

## arm64

Return `1` if `[line, line + len)` begins with `"Binary files "` or `"GIT binary patch"`, else `0`.

- ABI: `x0 = line` (readable, span `x1`), `x1 = len` -> `x0 = is_bin` (`0 | 1`).
- Edge cases: `"Binary files a.png and b.png differ"` -> `1`; `"GIT binary patch"` -> `1`; `"Binary files"` -> `0`; `"GIT binary patc"` -> `0`; `""` -> `0`.
