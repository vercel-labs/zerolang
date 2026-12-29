# xml/tag_name_len@0.0.0

## x86_64

Return the byte length (`0..len`) of the leading ASCII XML 1.0 Name (`NameStartChar NameChar*`) at `buf[0]`, or `0` if empty or `buf[0]` is not `NameStartChar`.

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = name_len` (`0..len`).
- Edge cases: `""` -> `0`; `"div>"` -> `3`; `"svg:path-1.2 "` -> `12`; `"_private"` -> `8`; `"1bad"`, `"-bad"` -> `0`.

## arm64

Return the byte length (`0..len`) of the leading ASCII XML 1.0 Name (`NameStartChar NameChar*`) at `buf[0]`, or `0` if empty or `buf[0]` is not `NameStartChar`.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = name_len` (`0..len`).
- Edge cases: `""` -> `0`; `"div>"` -> `3`; `"svg:path-1.2 "` -> `12`; `"_private"` -> `8`; `"1bad"`, `"-bad"` -> `0`.
