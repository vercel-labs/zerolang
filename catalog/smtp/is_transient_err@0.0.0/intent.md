# smtp/is_transient_err@0.0.0

## x86_64

Return `1` if `code` (`u32`) is an RFC 5321 `4yz` transient negative completion reply (`400..499`), else `0`.

- ABI: `rdi = code` (`u32`) -> `rax = transient` (`0 | 1`).
- Edge cases: `399`->`0`; `400`, `421`, `451`, `499` -> `1`; `500` -> `0`.

## arm64

Return `1` if `code` (`u32`) is an RFC 5321 `4yz` transient negative completion reply (`400..499`), else `0`.

- ABI: `x0 = code` (`u32`) -> `x0 = transient` (`0 | 1`).
- Edge cases: `399`->`0`; `400`, `421`, `451`, `499` -> `1`; `500` -> `0`.
