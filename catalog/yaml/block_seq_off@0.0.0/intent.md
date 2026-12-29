# yaml/block_seq_off@0.0.0

## x86_64

Check if `[line, line + len)` is a YAML 1.2 §8.2.1 block sequence entry (leading SP* followed by `'-'` then EOF/CR/LF/(SP|HTAB)+); if so, return the byte offset of the item content after trailing SP/HTAB, else `-1`.

- ABI: `rdi = line` (readable, span `rsi`), `rsi = len` -> `rax = item_off` (`-1` or `1..len`).
- Edge cases: `"- foo"` -> `2`; `"  -   bar"` -> `6`; `"-"` -> `1`; `"-\n"` -> `1`; `"-1"`, `"---"`, `"\t- a"`, `""` -> `-1`.

## arm64

Check if `[line, line + len)` is a YAML 1.2 §8.2.1 block sequence entry (leading SP* followed by `'-'` then EOF/CR/LF/(SP|HTAB)+); if so, return the byte offset of the item content after trailing SP/HTAB, else `-1`.

- ABI: `x0 = line` (readable, span `x1`), `x1 = len` -> `x0 = item_off` (`-1` or `1..len`).
- Edge cases: `"- foo"` -> `2`; `"  -   bar"` -> `6`; `"-"` -> `1`; `"-\n"` -> `1`; `"-1"`, `"---"`, `"\t- a"`, `""` -> `-1`.
