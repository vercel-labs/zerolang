# sh-arm64/word_end_off@0.0.0

Scan one POSIX §2.3 shell word starting at `buf[0]` (respecting `'...'`, `"..."` with `\` escapes, and unquoted `\` escapes) up to the first unquoted whitespace or shell operator (`SP`, `HTAB`, `CR`, `LF`, `|`, `&`, `;`, `<`, `>`, `(`, `)`) or EOF; return `-1` if a quote or trailing backslash is unclosed.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = end_off` (`-1` or `0..len`).
- Edge cases: `"echo hi"` -> `4`; `"foo'a b'bar baz"` -> `11`; `"a\"b\\\"c\"|x"` -> `9`; `"a\\ b c"` -> `4`; `"|foo"` -> `0`; `"'unclosed"`, `"a\\"` -> `-1`.
