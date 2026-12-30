# fmt/f64_bits_classify@0.0.0

## x86_64

Classify an IEEE-754 binary64 (`f64`) bit pattern (`u64`) into its exact formatting class (`0..9`): `0`=`+0`, `1`=`-0`, `2`=`+subnormal`, `3`=`-subnormal`, `4`=`+normal`, `5`=`-normal`, `6`=`+inf`, `7`=`-inf`, `8`=`qNaN`, `9`=`sNaN`.

- ABI: `rdi = bits` (`u64`) -> `rax = cls` (`0..9`).
- Edge cases: `0x0000000000000000`->`0`; `0x8000000000000000`->`1`; `0x0000000000000001`->`2`; `0x3ff0000000000000`->`4`; `0x7ff0000000000000`->`6`; `0xfff0000000000000`->`7`; `0x7ff8000000000000`->`8`; `0x7ff0000000000001`->`9`.

## arm64

Classify an IEEE-754 binary64 (`f64`) bit pattern (`u64`) into its exact formatting class (`0..9`): `0`=`+0`, `1`=`-0`, `2`=`+subnormal`, `3`=`-subnormal`, `4`=`+normal`, `5`=`-normal`, `6`=`+inf`, `7`=`-inf`, `8`=`qNaN`, `9`=`sNaN`.

- ABI: `x0 = bits` (`u64`) -> `x0 = cls` (`0..9`).
- Edge cases: `0x0000000000000000`->`0`; `0x8000000000000000`->`1`; `0x0000000000000001`->`2`; `0x3ff0000000000000`->`4`; `0x7ff0000000000000`->`6`; `0xfff0000000000000`->`7`; `0x7ff8000000000000`->`8`; `0x7ff0000000000001`->`9`.

## wasm32

Classify an IEEE-754 binary64 (`f64`) bit pattern (`i64`) into its exact formatting class (`0..9`): `0`=`+0`, `1`=`-0`, `2`=`+subnormal`, `3`=`-subnormal`, `4`=`+normal`, `5`=`-normal`, `6`=`+inf`, `7`=`-inf`, `8`=`qNaN`, `9`=`sNaN`.

- ABI: `(bits: i64) -> cls: i32` (`0..9`).
- Edge cases: `0x0000000000000000`->`0`; `0x8000000000000000`->`1`; `0x0000000000000001`->`2`; `0x3ff0000000000000`->`4`; `0x7ff0000000000000`->`6`; `0xfff0000000000000`->`7`; `0x7ff8000000000000`->`8`; `0x7ff0000000000001`->`9`.
