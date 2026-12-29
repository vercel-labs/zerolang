# sip-arm64/is_provisional@0.0.0

Return `1` if `code` (`u32`) is an RFC 3261 §21.1 SIP `1xx` provisional response code (`100..199`), else `0`.

- ABI: `x0 = code` (`u32`) -> `x0 = prov` (`0 | 1`).
- Edge cases: `99`->`0`; `100` (Trying), `180` (Ringing), `199` -> `1`; `200` (OK) -> `0`.
