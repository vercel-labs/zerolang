# bgp/msg_type_valid@0.0.0

Validate RFC 4271 / RFC 2918 BGP message type byte.

Returns `1` iff BGP message type `t` is in `1..5` (`1`=OPEN, `2`=UPDATE, `3`=NOTIFICATION, `4`=KEEPALIVE, `5`=ROUTE-REFRESH), else `0`.

## wasm32

Return `1` if `1 <= t <= 5`, else `0`.

- ABI: `(t: i32) -> result: i32`.
