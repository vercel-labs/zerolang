# sip/is_global_failure@0.0.0

## x86_64

Return `1` if `code` (`u32`) is an RFC 3261 §21.6 SIP `6xx` Global Failure response code (`600..699`), else `0`.

- ABI: `rdi = code` (`u32`) -> `rax = ok` (`0 | 1`).

## arm64

Return `1` if `code` (`u32`) is an RFC 3261 §21.6 SIP `6xx` Global Failure response code (`600..699`), else `0`.

- ABI: `x0 = code` (`u32`) -> `x0 = ok` (`0 | 1`).

## wasm32

Return `1` if `code` (`i32`, unsigned) is in `600..699`, else `0`.
