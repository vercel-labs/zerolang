# email/plus_tag_off@0.0.0

## x86_64

Return the 0-based byte offset of the first RFC 5233 subaddress `'+'` (`0x2B`) delimiter in email local-part `[local, local + len)` (requiring a non-empty base user before `'+'`), or `-1` if absent or leading.

- ABI: `rdi = local` (readable, span `rsi`), `rsi = len` -> `rax = plus_off` (`-1` or `1..len-1`).
- Edge cases: `"alice+news"` -> `5`; `"alice"` -> `-1`; `"+tag"` -> `-1`; `"a+b+c"` -> `1`; `"a+"` -> `1`.

## arm64

Return the 0-based byte offset of the first RFC 5233 subaddress `'+'` (`0x2B`) delimiter in email local-part `[local, local + len)` (requiring a non-empty base user before `'+'`), or `-1` if absent or leading.

- ABI: `x0 = local` (readable, span `x1`), `x1 = len` -> `x0 = plus_off` (`-1` or `1..len-1`).
- Edge cases: `"alice+news"` -> `5`; `"alice"` -> `-1`; `"+tag"` -> `-1`; `"a+b+c"` -> `1`; `"a+"` -> `1`.
