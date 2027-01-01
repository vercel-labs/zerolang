# compress/zlib_stream_frame@0.0.0

Parses and validates an RFC 1950 zlib stream frame (`CMF`, `FLG`, `(CMF*256 + FLG) % 31 == 0`, `CM == 8`, `CINFO <= 7`, optional 4-byte `FDICT` dictionary ID) and, when `verify_adler != 0`, computes the RFC 1950 Adler-32 checksum over `payload[0..pay_len)` and verifies it matches the trailing 4-byte big-endian Adler-32 in `zlib_in[in_len-4..in_len)`. Writes `[deflate_off:u32, deflate_len:u32, (cinfo<<8)|fdict:u32, expected_adler32:u32]` to `info_out`.

- `zlib_in`: `read` `in_len` bytes (`0..65536`).
- `payload`: `read` `pay_len` bytes (`0..65536`, read only when `verify_adler != 0`).
- `verify_adler`: `0` (header+trailer parse only) or `1` (compute & verify Adler-32 over `payload`).
- `info_out`: `write` `16` bytes.
- Returns `deflate_len` (`>= 0`) on success, or `-1` on any malformed header, truncation, or Adler-32 mismatch.
