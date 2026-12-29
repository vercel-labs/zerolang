# mime/type_slash_off@0.0.0

## x86_64

Validate the `type/subtype` prefix of a MIME media type `[buf, buf + len)` (stopping at `';'`, SP, HTAB, or end, requiring non-empty `[A-Za-z0-9.+_-]` type and subtype separated by a single `'/'`) and return the 0-based byte offset of `'/'`, or `-1` if malformed.

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = slash_off` (`-1` or `1..len-2`).
- Edge cases: `"text/html"` -> `4`; `"application/vnd.api+json; charset=utf-8"` -> `11`; `"image/svg+xml"` -> `5`; `""` -> `-1`; `"/plain"` -> `-1`; `"text/"` -> `-1`; `"a/b/c"` -> `-1`; `"text/html;a=1"` -> `4`.

## arm64

Validate the `type/subtype` prefix of a MIME media type `[buf, buf + len)` (stopping at `';'`, SP, HTAB, or end, requiring non-empty `[A-Za-z0-9.+_-]` type and subtype separated by a single `'/'`) and return the 0-based byte offset of `'/'`, or `-1` if malformed.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = slash_off` (`-1` or `1..len-2`).
- Edge cases: `"text/html"` -> `4`; `"application/vnd.api+json; charset=utf-8"` -> `11`; `"image/svg+xml"` -> `5`; `""` -> `-1`; `"/plain"` -> `-1`; `"text/"` -> `-1`; `"a/b/c"` -> `-1`; `"text/html;a=1"` -> `4`.
