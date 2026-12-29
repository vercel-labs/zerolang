# email/local_part_valid@0.0.0

## x86_64

Return `1` if `[local, local + len)` is a valid RFC 5322 unquoted `dot-atom` email local-part (`1 <= len <= 64`, no leading/trailing `'.'`, no consecutive `".."`, every non-dot byte is RFC 5322 `atext`), else `0`.

- ABI: `rdi = local` (readable, span `rsi`), `rsi = len` -> `rax = valid` (`0 | 1`).
- Edge cases: `"alice"` -> `1`; `"first.last+tag"` -> `1`; `""` -> `0`; `".a"` -> `0`; `"a."` -> `0`; `"a..b"` -> `0`; `"a b"` -> `0`; 64 bytes -> `1`; 65 bytes -> `0`.

## arm64

Return `1` if `[local, local + len)` is a valid RFC 5322 unquoted `dot-atom` email local-part (`1 <= len <= 64`, no leading/trailing `'.'`, no consecutive `".."`, every non-dot byte is RFC 5322 `atext`), else `0`.

- ABI: `x0 = local` (readable, span `x1`), `x1 = len` -> `x0 = valid` (`0 | 1`).
- Edge cases: `"alice"` -> `1`; `"first.last+tag"` -> `1`; `""` -> `0`; `".a"` -> `0`; `"a."` -> `0`; `"a..b"` -> `0`; `"a b"` -> `0`; 64 bytes -> `1`; 65 bytes -> `0`.
