# sip-arm64/method_kind@0.0.0

Classify a core RFC 3261 SIP request method prefix (followed by ASCII space `0x20`): `1`=`"INVITE "`, `2`=`"ACK "`, `3`=`"BYE "`, `4`=`"CANCEL "`, `5`=`"OPTIONS "`, else `0`.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = kind` (`0..5`).
- Edge cases: missing trailing space (`"INVITE"`) -> `0`; all 5 methods -> `1..5`; unknown method (`"GET /"`) -> `0`.
