# sql/block_comment_end@0.0.0

## x86_64

If `[buf, buf + len)` starts with a SQL block comment `"/*"`, scan to the first closing `"*/"` and return total comment length including `"*/"` (`4..len`), or `-1` if absent or not starting with `"/*"`.

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = comment_len` (`-1` or `4..len`).
- Edge cases: `"/**/"` -> `4`; `"/***/"` -> `5`; `"/* hi */ SELECT"` -> `8`; `"/*/"` (overlap, unclosed) -> `-1`; `"/* unclosed"` -> `-1`; `"SELECT"` -> `-1`.

## arm64

If `[buf, buf + len)` starts with a SQL block comment `"/*"`, scan to the first closing `"*/"` and return total comment length including `"*/"` (`4..len`), or `-1` if absent or not starting with `"/*"`.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = comment_len` (`-1` or `4..len`).
- Edge cases: `"/**/"` -> `4`; `"/***/"` -> `5`; `"/* hi */ SELECT"` -> `8`; `"/*/"` (overlap, unclosed) -> `-1`; `"/* unclosed"` -> `-1`; `"SELECT"` -> `-1`.
