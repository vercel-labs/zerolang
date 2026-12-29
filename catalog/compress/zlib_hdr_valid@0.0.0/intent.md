# compress/zlib_hdr_valid@0.0.0

## x86_64

Validate an RFC 1950 zlib stream header at `[buf, buf + len)`: checks CM=8 (DEFLATE), CINFO<=7, `((CMF<<8)|FLG) % 31 == 0`, and FDICT length. Returns `2` (standard header), `6` (with 4-byte FDICT), or `0` if invalid or truncated.

## arm64

Validate an RFC 1950 zlib stream header at `[buf, buf + len)`: checks CM=8 (DEFLATE), CINFO<=7, `((CMF<<8)|FLG) % 31 == 0`, and FDICT length. Returns `2` (standard header), `6` (with 4-byte FDICT), or `0` if invalid or truncated.

- ABI: AAPCS64 `zerolang-leaf-arm64-v1` (`x0` = `buf`, `x1` = `len` -> `x0` = `hdr_len`).
- Clobbers `x0..x7` and flags; preserves `x8..x30` and `sp`.
- Code size: 104 bytes.
- Parity counterpart of `compress/zlib_hdr_valid@0.0.0`.

## wasm32

Validate an RFC 1950 zlib stream header at `[buf, buf + len)`, returning `2`, `6` (with FDICT), or `0` if invalid or truncated.

- Export: `zlib_hdr_valid` with signature `(i32 buf, i32 len) -> i32 hdr_len` on `wasm32-core` (`zerolang-wasm32-leaf-v1`).
- Bounds: Accepts `[buf, buf + len)` per `entry_preconditions` (`max_len: 4096`).
- Linear memory: 1 page (min=1, max=1, unshared), zero host imports, `side_effect_class: "pure"`.
- Parity counterpart of `compress/zlib_hdr_valid@0.0.0`.
