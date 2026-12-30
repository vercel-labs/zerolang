# coap/opt_is_critical@0.0.0

## x86_64

Return `1` if RFC 7252 §5.4.1 CoAP option number `num` is Critical (`num & 1`), else `0` (Elective).

- ABI: `rdi = num` (`u32`) -> `rax = crit` (`0 | 1`).

## arm64

- ABI: `x0 = num` -> `x0 = crit`.

## wasm32

- ABI: `(num: i32) -> crit: i32`.
