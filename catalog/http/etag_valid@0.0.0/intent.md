# http/etag_valid@0.0.0

## x86_64

Return `1` if `[buf, buf + len)` is a valid RFC 9110 §8.8.3 HTTP entity-tag (`"etagc*"` strong or `W/"etagc*"` weak, where `etagc` is `0x21`, `0x23..0x7E`, or `obs-text` `0x80..0xFF`), else `0`.

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = valid` (`0 | 1`).
- Edge cases: `"\"\""` -> `1`; `"\"abc123\""` -> `1`; `"W/\"xyz\""` -> `1`; `"w/\"xyz\""` (lowercase w) -> `0`; `"\"a b\""` (space) -> `0`; `"\"a\"b\""` (interior quote) -> `0`; `"\"a\"x"` (trailing) -> `0`.

## arm64

Return `1` if `[buf, buf + len)` is a valid RFC 9110 §8.8.3 HTTP entity-tag (`"etagc*"` strong or `W/"etagc*"` weak, where `etagc` is `0x21`, `0x23..0x7E`, or `obs-text` `0x80..0xFF`), else `0`.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = valid` (`0 | 1`).
- Edge cases: `"\"\""` -> `1`; `"\"abc123\""` -> `1`; `"W/\"xyz\""` -> `1`; `"w/\"xyz\""` (lowercase w) -> `0`; `"\"a b\""` (space) -> `0`; `"\"a\"b\""` (interior quote) -> `0`; `"\"a\"x"` (trailing) -> `0`.
