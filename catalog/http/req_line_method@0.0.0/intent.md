# http/req_line_method@0.0.0

## x86_64

Classify the RFC 9110 HTTP request method followed by ASCII space (`0x20`) at the start of `[buf, buf + len)`: `1` `GET `, `2` `POST `, `3` `PUT `, `4` `DELETE `, `5` `HEAD `, `6` `PATCH `, `7` `OPTIONS `, or `0` otherwise.

## arm64

Classify the RFC 9110 HTTP request method followed by ASCII space (`0x20`) at the start of `[buf, buf + len)`: `1` `GET `, `2` `POST `, `3` `PUT `, `4` `DELETE `, `5` `HEAD `, `6` `PATCH `, `7` `OPTIONS `, or `0` otherwise.

- ABI: AAPCS64 `zerolang-neon-arm64-v1` (`x0` = `buf`, `x1` = `len` -> `x0` = `method_code`).
- Clobbers `x0..x7` and flags; preserves `x8..x30` and `sp`.
- Code size: 308 bytes.
- Parity counterpart of `http/req_line_method@0.0.0`.

## wasm32

Classify the RFC 9110 HTTP request method followed by space at `[buf, buf + len)`: `1` GET, `2` POST, `3` PUT, `4` DELETE, `5` HEAD, `6` PATCH, `7` OPTIONS, or `0`.

- Export: `req_line_method` with signature `(i32 buf, i32 len) -> i32 method_code` on `wasm32-browser` (`zerolang-wasm32-browser-v1`).
- Bounds: Accepts `[buf, buf + len)` per `entry_preconditions` (`max_len: 4096`).
- Linear memory: 1 page (min=1, max=1, unshared), zero host imports, `side_effect_class: "pure"`.
- Parity counterpart of `http/req_line_method@0.0.0`.
