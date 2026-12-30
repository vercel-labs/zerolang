# utf16/is_punycode_ace_label@0.0.0

## x86_64

Return `1` if `4 <= len <= 63` and `[buf, buf + 4)` matches the RFC 5890/3492 IDNA Punycode ACE prefix `"xn--"` (ASCII case-insensitive), else `0`.

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = ace` (`0 | 1`).
- Edge cases: `"xn--bcher-kva"`, `"XN--nxasmq6b"` -> `1`; `"xn-"` (`<4`B), `64`B label (`>63`B), `"ab--test"` -> `0`.

## arm64

Return `1` if `4 <= len <= 63` and `[buf, buf + 4)` matches the RFC 5890/3492 IDNA Punycode ACE prefix `"xn--"` (ASCII case-insensitive), else `0`.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = ace` (`0 | 1`).
- Edge cases: `"xn--bcher-kva"`, `"XN--nxasmq6b"` -> `1`; `"xn-"` (`<4`B), `64`B label (`>63`B), `"ab--test"` -> `0`.

## wasm32

Return `1` if `4 <= len <= 63` and `[buf, buf + 4)` matches RFC 5890/3492 IDNA Punycode ACE prefix `"xn--"` (ASCII case-insensitive), else `0`.

- ABI: `(buf: i32, len: i32) -> ace: i32` (`0 | 1`).
