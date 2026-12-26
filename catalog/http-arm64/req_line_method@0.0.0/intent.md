# http-arm64/req_line_method@0.0.0

Classify the RFC 9110 HTTP request method followed by ASCII space (`0x20`) at the start of `[buf, buf + len)`: `1` `GET `, `2` `POST `, `3` `PUT `, `4` `DELETE `, `5` `HEAD `, `6` `PATCH `, `7` `OPTIONS `, or `0` otherwise.

- ABI: AAPCS64 `zerolang-neon-arm64-v1` (`x0` = `buf`, `x1` = `len` -> `x0` = `method_code`).
- Clobbers `x0..x7` and flags; preserves `x8..x30` and `sp`.
- Code size: 308 bytes.
- Parity counterpart of `http/req_line_method@0.0.0`.
