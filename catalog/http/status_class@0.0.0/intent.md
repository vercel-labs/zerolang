# http/status_class@0.0.0

## x86_64

Classify an RFC 9110 §15 HTTP status code (`100..599`) into its class digit `1..5` (`1xx` informational through `5xx` server error).

- ABI: `rdi = status_code` (`100..599`) -> `rax = status_class` (`1..5`).
- Edge cases: `100 -> 1`; `199 -> 1`; `200 -> 2`; `299 -> 2`; `300 -> 3`; `404 -> 4`; `500 -> 5`; `599 -> 5`.

## arm64

Classify an RFC 9110 §15 HTTP status code (`100..599`) into its class digit `1..5` (`1xx` informational through `5xx` server error).

- ABI: `x0 = status_code` (`100..599`) -> `x0 = status_class` (`1..5`).
- Edge cases: `100 -> 1`; `199 -> 1`; `200 -> 2`; `299 -> 2`; `300 -> 3`; `404 -> 4`; `500 -> 5`; `599 -> 5`.
