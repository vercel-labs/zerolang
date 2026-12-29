# http/is_retryable_status@0.0.0

## x86_64

Return `1` if HTTP `status_code` (`100..599`) is a standard transient retryable status (`408`, `425`, `429`, `500`, `502`, `503`, or `504`), else `0`.

- ABI: `rdi = status_code` (`100..599`) -> `rax = retryable` (`0 | 1`).
- Edge cases: `408`, `425`, `429`, `500`, `502`, `503`, `504` -> `1`; `200`, `400`, `404`, `501`, `505` -> `0`.

## arm64

Return `1` if HTTP `status_code` (`100..599`) is a standard transient retryable status (`408`, `425`, `429`, `500`, `502`, `503`, or `504`), else `0`.

- ABI: `x0 = status_code` (`100..599`) -> `x0 = retryable` (`0 | 1`).
- Edge cases: `408`, `425`, `429`, `500`, `502`, `503`, `504` -> `1`; `200`, `400`, `404`, `501`, `505` -> `0`.
