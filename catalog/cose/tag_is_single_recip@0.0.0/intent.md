# cose/tag_is_single_recip@0.0.0

## x86_64

Return `1` if `tag` is an RFC 9052 single-recipient/signer COSE CBOR tag (`16`=Encrypt0, `17`=Mac0, `18`=Sign1), else `0`.

- ABI: `rdi = tag` (`0..65535`) -> `rax = result` (`0 | 1`).

## arm64

- ABI: `x0 = tag` -> `x0 = result`.

## wasm32

- ABI: `(tag: i32) -> result: i32`.
