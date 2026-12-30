# quic/long_hdr_cid_end@0.0.0

## x86_64

Validate the RFC 9000 §17.2 QUIC Long Header DCID and SCID lengths in `[buf, buf + len)` (`len >= 7`, `buf[0] & 0x80 != 0`, `dcid_len <= 20`, `scid_len <= 20`, `len >= 7 + dcid_len + scid_len`) and return the byte offset immediately after the SCID (`7 + dcid_len + scid_len`, in `7..47`), or `-1` if invalid or truncated.

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = cid_end` (`-1 | 7..47`).

## arm64

Validate RFC 9000 §17.2 Long Header CID fields and return `7 + dcid_len + scid_len` (`7..47`), else `-1`.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = cid_end` (`-1 | 7..47`).

## wasm32

Validate RFC 9000 §17.2 Long Header CID fields and return `7 + dcid_len + scid_len` (`7..47`), else `-1`.
