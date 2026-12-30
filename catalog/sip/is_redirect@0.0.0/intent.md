# sip/is_redirect@0.0.0

## x86_64

Return `1` if `code` (`u32`) is an RFC 3261 §21.3 SIP/RTSP `3xx` Redirection response code (`300..399`), else `0`.

- ABI: `rdi = code` (`u32`) -> `rax = ok` (`0 | 1`).

## arm64

Return `1` if `code` (`u32`) is an RFC 3261 §21.3 `3xx` Redirection response code (`300..399`), else `0`.

- ABI: `x0 = code` (`u32`) -> `x0 = ok` (`0 | 1`).

## wasm32

Return `1` if `code` (`i32`, unsigned) is in `300..399`, else `0`.
