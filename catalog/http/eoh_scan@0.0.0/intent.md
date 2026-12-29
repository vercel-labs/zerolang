# http/eoh_scan@0.0.0

## x86_64

Scan HTTP/1.x headers in `[buf, buf + len)` for the first `\r\n\r\n` (`0D 0A 0D 0A`) end-of-headers delimiter. Returns the 0-based byte offset immediately after `\r\n\r\n` (`4..len`), or `-1` if absent.

## arm64

Scan HTTP/1.x headers in `[buf, buf + len)` for the first `\r\n\r\n` (`0D 0A 0D 0A`) end-of-headers delimiter. Returns the 0-based byte offset immediately after `\r\n\r\n` (`4..len`), or `-1` if absent.

- ABI: AAPCS64 `zerolang-leaf-arm64-v1` (`x0` = `buf`, `x1` = `len` -> `x0` = `body_offset`).
- Clobbers `x0..x7` and flags; preserves `x8..x30` and `sp`.
- Code size: 116 bytes.
- Parity counterpart of `http/eoh_scan@0.0.0`.

## wasm32

Scan `[buf, buf + len)` for the first `\r\n\r\n` end-of-headers delimiter, returning the byte offset immediately after it or `-1`.

- Export: `eoh_scan` with signature `(i32 buf, i32 len) -> i32 body_offset` on `wasm32-core` (`zerolang-wasm32-leaf-v1`).
- Bounds: Accepts `[buf, buf + len)` per `entry_preconditions` (`max_len: 4096`).
- Linear memory: 1 page (min=1, max=1, unshared), zero host imports, `side_effect_class: "pure"`.
- Parity counterpart of `http/eoh_scan@0.0.0`.
