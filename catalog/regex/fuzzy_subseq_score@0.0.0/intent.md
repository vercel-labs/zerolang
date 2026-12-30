# regex/fuzzy_subseq_score@0.0.0

## x86_64

ASCII case-insensitive subsequence fuzzy matcher and relevance scorer over `[pat, pat + pat_len)` and `[text, text + text_len)`. Returns `0` when `pat_len == 0`, `-1` if `pat` is not a subsequence of `text`, or a positive score `>= 1` rewarding base match (`+16`), exact-case match (`+2`), prefix match at index 0 (`+24`), word-boundary match after `'/'`, `'_'`, `'-'`, `'.'`, `' '` (`+16`), and consecutive matches (`+12`), with `-1` penalty per skipped gap byte between matched characters.

- ABI: `rdi = pat` (read, span `rsi`), `rsi = pat_len`, `rdx = text` (read, span `rcx`), `rcx = text_len` -> `rax = score` (`-1`, `0`, or `>= 1`).

## arm64

ASCII case-insensitive subsequence fuzzy matcher and scorer.

- ABI: `x0 = pat` (read, span `x1`), `x1 = pat_len`, `x2 = text` (read, span `x3`), `x3 = text_len` -> `x0 = score`.

## wasm32

ASCII case-insensitive subsequence fuzzy matcher and scorer.

- ABI: `(pat: i32, pat_len: i32, text: i32, text_len: i32) -> score: i32`.
