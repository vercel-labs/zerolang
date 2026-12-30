# cose/tag_is_multi_recip@0.0.0

## x86_64

Return `1` if `tag` is an RFC 9052 multi-recipient/signer COSE CBOR tag (`96`=Encrypt, `97`=Mac, `98`=Sign), else `0`.

- ABI: `rdi = tag` (`0..65535`) -> `rax = result` (`0 | 1`).

## arm64

- ABI: `x0 = tag` -> `x0 = result`.

## wasm32

- ABI: `(tag: i32) -> result: i32`.
