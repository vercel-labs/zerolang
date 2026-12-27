# path/glob_match_q@0.0.0

Return `1` if fixed-length pattern `pat[0..len)` matches `text[0..len)` under POSIX `FNM_PATHNAME` single-character wildcard semantics (`'?'` matches any byte except `'/'`, all other bytes match literally); else `0`.

- ABI: `rdi = pat`, `rsi = text` (both readable, span `rdx`), `rdx = len` (`0..profile.max_input_bytes`) -> `rax = matched` (`0 | 1`).
- Edge cases: `("", "")` -> `1`; `("a?c", "abc")` -> `1`; `("a?c", "a/c")` -> `0`; `("???", "foo")` -> `1`; `("a/b?", "a/bx")` -> `1`; `("a?b", "axc")` -> `0`.
