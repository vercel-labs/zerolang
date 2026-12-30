# cbor/simple_value_kind@0.0.0

## x86_64

Classify RFC 8949 §3.3 CBOR major-type-7 initial byte `ib` (`0..255`): `1`=false, `2`=true, `3`=null, `4`=undefined, `5`=simple_1byte(`0xe0..0xf3`), `6`=simple_2byte(`0xf8`), `7`=f16(`0xf9`), `8`=f32(`0xfa`), `9`=f64(`0xfb`), `10`=break(`0xff`), else `0`.

- ABI: `rdi = ib` (`0..255`) -> `rax = kind` (`0..10`).

## arm64

- ABI: `x0 = ib` -> `x0 = kind`.

## wasm32

- ABI: `(ib: i32) -> kind: i32`.
