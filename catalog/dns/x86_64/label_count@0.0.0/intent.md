# dns/label_count@0.0.0

Count non-empty dot-separated labels in DNS name `[name, name + len)` (ignoring any trailing or repeated `'.'` separators).

- ABI: `rdi = name` (readable, span `rsi`), `rsi = len` -> `rax = count`.
- Edge cases: `""` -> `0`; `"."` -> `0`; `"localhost"` -> `1`; `"localhost."` -> `1`; `"example.com"` -> `2`; `"www.example.com."` -> `3`.
