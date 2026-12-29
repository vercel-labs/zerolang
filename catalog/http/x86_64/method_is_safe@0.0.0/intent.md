# http/method_is_safe@0.0.0

Return `1` if `[method, method + len)` is an RFC 9110 §9.2.1 safe HTTP method (`GET`, `HEAD`, `OPTIONS`, or `TRACE`, case-sensitive), else `0`.

- ABI: `rdi = method` (readable, span `rsi`), `rsi = len` -> `rax = is_safe` (`0 | 1`).
- Edge cases: `GET`, `HEAD`, `OPTIONS`, `TRACE` -> `1`; `POST`, `PUT`, `DELETE`, `PATCH`, `get`, `""` -> `0`.
