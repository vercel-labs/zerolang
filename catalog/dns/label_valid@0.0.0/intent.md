# dns/label_valid@0.0.0

## x86_64

Return `1` if `[label, label + len)` is a valid RFC 1035 / RFC 1123 DNS hostname label (`1 <= len <= 63`, bytes in `[A-Za-z0-9-]`, neither starting nor ending with `'-'`), else `0`.

- ABI: `rdi = label` (readable, span `rsi`), `rsi = len` -> `rax = valid` (`0 | 1`).
- Edge cases: `""` -> `0`; `"a"` -> `1`; `"0"` -> `1`; `"api-v2"` -> `1`; `"-a"` -> `0`; `"a-"` -> `0`; `"a_b"` -> `0`; 63 `'a'`s -> `1`; 64 `'a'`s -> `0`.

## arm64

Return `1` if `[label, label + len)` is a valid RFC 1035 / RFC 1123 DNS hostname label (`1 <= len <= 63`, bytes in `[A-Za-z0-9-]`, neither starting nor ending with `'-'`), else `0`.

- ABI: `x0 = label` (readable, span `x1`), `x1 = len` -> `x0 = valid` (`0 | 1`).
- Edge cases: `""` -> `0`; `"a"` -> `1`; `"0"` -> `1`; `"api-v2"` -> `1`; `"-a"` -> `0`; `"a-"` -> `0`; `"a_b"` -> `0`; 63 `'a'`s -> `1`; 64 `'a'`s -> `0`.
