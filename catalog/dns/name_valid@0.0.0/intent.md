# dns/name_valid@0.0.0

## x86_64

Return `1` if `[name, name + len)` is a valid RFC 1035 / RFC 1123 dotted DNS hostname (`1..253` bytes, or `<= 254` with a single trailing FQDN root dot, each label `1..63` bytes of `[A-Za-z0-9-]` without leading or trailing hyphens), else `0`.

- ABI: `rdi = name` (readable, span `rsi`), `rsi = len` -> `rax = valid` (`0 | 1`).
- Edge cases: `""` -> `0`; `"."` -> `0`; `"localhost"` -> `1`; `"example.com."` -> `1`; `"example.com.."` -> `0`; `".a"` -> `0`; `"a..b"` -> `0`; `"-a.com"` -> `0`; `"a-.com"` -> `0`; 253 bytes -> `1`; 253+`'.'` (254) -> `1`; 254 without dot -> `0`.

## arm64

Return `1` if `[name, name + len)` is a valid RFC 1035 / RFC 1123 dotted DNS hostname (`1..253` bytes, or `<= 254` with a single trailing FQDN root dot, each label `1..63` bytes of `[A-Za-z0-9-]` without leading or trailing hyphens), else `0`.

- ABI: `x0 = name` (readable, span `x1`), `x1 = len` -> `x0 = valid` (`0 | 1`).
- Edge cases: `""` -> `0`; `"."` -> `0`; `"localhost"` -> `1`; `"example.com."` -> `1`; `"example.com.."` -> `0`; `".a"` -> `0`; `"a..b"` -> `0`; `"-a.com"` -> `0`; `"a-.com"` -> `0`; 253 bytes -> `1`; 253+`'.'` (254) -> `1`; 254 without dot -> `0`.
