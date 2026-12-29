# path/glob_match_q@0.0.0

## x86_64

Return `1` if fixed-length pattern `pat[0..len)` matches `text[0..len)` under POSIX `FNM_PATHNAME` single-character wildcard semantics (`'?'` matches any byte except `'/'`, all other bytes match literally); else `0`.

- ABI: `rdi = pat`, `rsi = text` (both readable, span `rdx`), `rdx = len` (`0..profile.max_input_bytes`) -> `rax = matched` (`0 | 1`).
- Edge cases: `("", "")` -> `1`; `("a?c", "abc")` -> `1`; `("a?c", "a/c")` -> `0`; `("???", "foo")` -> `1`; `("a/b?", "a/bx")` -> `1`; `("a?b", "axc")` -> `0`.

## arm64

Return `1` if fixed-length pattern `pat[0..len)` matches `text[0..len)` under POSIX `FNM_PATHNAME` single-character wildcard semantics (`'?'` matches any byte except `'/'`, all other bytes match literally); else `0`.

- ABI: `x0 = pat`, `x1 = text` (both readable, span `x2`), `x2 = len` (`0..profile.max_input_bytes`) -> `x0 = matched` (`0 | 1`).
- Edge cases: `("", "")` -> `1`; `("a?c", "abc")` -> `1`; `("a?c", "a/c")` -> `0`; `("???", "foo")` -> `1`; `("a/b?", "a/bx")` -> `1`; `("a?b", "axc")` -> `0`.
