# compress/gzip_hdr_len@0.0.0

## x86_64

Validate a fixed-size RFC 1952 gzip header (`1F 8B 08`, flags using only FTEXT/FHCRC/FEXTRA with no NUL-terminated FNAME/FCOMMENT) at `[buf, buf + len)` and return its exact byte length (`>= 10`), or `-1` if invalid, unsupported flags, or truncated.

## arm64

Validate a fixed-size RFC 1952 gzip header (`1F 8B 08`, flags using only FTEXT/FHCRC/FEXTRA with no NUL-terminated FNAME/FCOMMENT) at `[buf, buf + len)` and return its exact byte length (`>= 10`), or `-1` if invalid, unsupported flags, or truncated.

- ABI: AAPCS64 `zerolang-leaf-arm64-v1` (`x0` = `buf`, `x1` = `len` -> `x0` = `hdr_len`).
- Clobbers `x0..x7` and flags; preserves `x8..x30` and `sp`.
- Code size: 128 bytes.
- Parity counterpart of `compress/gzip_hdr_len@0.0.0`.

## wasm32

Validate a fixed-size RFC 1952 gzip header (`1F 8B 08`, flags using only FTEXT/FHCRC/FEXTRA) at `[buf, buf + len)` and return its byte length (`>= 10`) or `-1`.

- Export: `gzip_hdr_len` with signature `(i32 buf, i32 len) -> i32 hdr_len` on `wasm32-core` (`zerolang-wasm32-leaf-v1`).
- Bounds: Accepts `[buf, buf + len)` per `entry_preconditions` (`max_len: 4096`).
- Linear memory: 1 page (min=1, max=1, unshared), zero host imports, `side_effect_class: "pure"`.
- Parity counterpart of `compress/gzip_hdr_len@0.0.0`.
