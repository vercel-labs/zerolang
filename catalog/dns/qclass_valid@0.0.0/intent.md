# dns/qclass_valid@0.0.0

## x86_64

Return `1` if `qclass` (`0..65535`) is a standard RFC 1035 / RFC 2136 DNS QCLASS (`1`=IN, `3`=CH, `4`=HS, `254`=NONE, `255`=ANY), else `0`.

- ABI: `rdi = qclass` (`0..65535`) -> `rax = valid` (`0 | 1`).

## arm64

Return `1` iff `qclass` is in `{1, 3, 4, 254, 255}`, else `0`.

- ABI: `x0 = qclass` (`0..65535`) -> `x0 = valid` (`0 | 1`).

## wasm32

Return `1` iff `qclass` is in `{1, 3, 4, 254, 255}`, else `0`.
