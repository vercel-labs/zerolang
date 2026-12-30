# fmt/f32_bits_classify@0.0.0

## x86_64

Classify an IEEE-754 binary32 (`f32`) bit pattern (`0..0xffffffff`) into its exact formatting class (`0..9`): `0`=`+0`, `1`=`-0`, `2`=`+subnormal`, `3`=`-subnormal`, `4`=`+normal`, `5`=`-normal`, `6`=`+inf`, `7`=`-inf`, `8`=`qNaN`, `9`=`sNaN`.

- ABI: `rdi = bits` (`0..4294967295`) -> `rax = cls` (`0..9`).
- Edge cases: `0x00000000`->`0`; `0x80000000`->`1`; `0x00000001`->`2`; `0x3f800000`->`4`; `0x7f800000`->`6`; `0xff800000`->`7`; `0x7fc00000`->`8`; `0x7f800001`->`9`.

## arm64

Classify an IEEE-754 binary32 (`f32`) bit pattern (`0..0xffffffff`) into its exact formatting class (`0..9`): `0`=`+0`, `1`=`-0`, `2`=`+subnormal`, `3`=`-subnormal`, `4`=`+normal`, `5`=`-normal`, `6`=`+inf`, `7`=`-inf`, `8`=`qNaN`, `9`=`sNaN`.

- ABI: `x0 = bits` (`0..4294967295`) -> `x0 = cls` (`0..9`).
- Edge cases: `0x00000000`->`0`; `0x80000000`->`1`; `0x00000001`->`2`; `0x3f800000`->`4`; `0x7f800000`->`6`; `0xff800000`->`7`; `0x7fc00000`->`8`; `0x7f800001`->`9`.

## wasm32

Classify an IEEE-754 binary32 (`f32`) bit pattern (`i32`) into its exact formatting class (`0..9`): `0`=`+0`, `1`=`-0`, `2`=`+subnormal`, `3`=`-subnormal`, `4`=`+normal`, `5`=`-normal`, `6`=`+inf`, `7`=`-inf`, `8`=`qNaN`, `9`=`sNaN`.

- ABI: `(bits: i32) -> cls: i32` (`0..9`).
- Edge cases: `0x00000000`->`0`; `0x80000000`->`1`; `0x00000001`->`2`; `0x3f800000`->`4`; `0x7f800000`->`6`; `0xff800000`->`7`; `0x7fc00000`->`8`; `0x7f800001`->`9`.
