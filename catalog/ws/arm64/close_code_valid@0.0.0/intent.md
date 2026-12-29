# ws-arm64/close_code_valid@0.0.0

Return `1` if `code` (`0..65535`) is a valid on-wire RFC 6455 §7.4 / IANA WebSocket close status code (`1000..1003`, `1007..1014`, or `3000..4999`), else `0` (rejecting `<1000`, `1004..1006`, `1015`, `1016..2999`, and `>=5000`).

- ABI: `x0 = code` (`0..65535`) -> `x0 = valid` (`0 | 1`).
- Edge cases: `1000`, `1003`, `1007`, `1014`, `3000`, `4999` -> `1`; `999`, `1004`, `1005`, `1006`, `1015`, `2999`, `5000` -> `0`.
