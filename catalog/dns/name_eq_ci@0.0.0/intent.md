# dns/name_eq_ci@0.0.0

## x86_64

Return `1` if equal-length DNS names `[a, a + len)` and `[b, b + len)` are equal under RFC 4343 ASCII case-insensitive comparison (folding only `'A'..'Z'` to `'a'..'z'`), else `0`.

- ABI: `rdi = a` (readable, span `rdx`), `rsi = b` (readable, span `rdx`), `rdx = len` -> `rax = equal` (`0 | 1`).
- Edge cases: `("", "")` -> `1`; `("Example.COM", "example.com")` -> `1`; `("a-1.org", "A-1.ORG")` -> `1`; `("@", "`")` -> `0` (non-letters are never folded); `("[", "{")` -> `0`.

## arm64

Return `1` if equal-length DNS names `[a, a + len)` and `[b, b + len)` are equal under RFC 4343 ASCII case-insensitive comparison (folding only `'A'..'Z'` to `'a'..'z'`), else `0`.

- ABI: `x0 = a` (readable, span `x2`), `x1 = b` (readable, span `x2`), `x2 = len` -> `x0 = equal` (`0 | 1`).
- Edge cases: `("", "")` -> `1`; `("Example.COM", "example.com")` -> `1`; `("a-1.org", "A-1.ORG")` -> `1`; `("@", "`")` -> `0` (non-letters are never folded); `("[", "{")` -> `0`.
