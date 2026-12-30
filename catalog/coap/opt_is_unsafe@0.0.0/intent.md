# coap/opt_is_unsafe@0.0.0

## x86_64

Return `1` if RFC 7252 §5.4.2 CoAP option number `num` is UnSafe-to-forward (`(num >> 1) & 1`), else `0` (Safe).

- ABI: `rdi = num` (`u32`) -> `rax = unsafe` (`0 | 1`).

## arm64

- ABI: `x0 = num` -> `x0 = unsafe`.

## wasm32

- ABI: `(num: i32) -> unsafe: i32`.
