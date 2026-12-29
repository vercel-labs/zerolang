# der/tlv_header_len@0.0.0

## x86_64

Return the total tag+length header byte count (`2..6`) of a low-tag-form (`(buf[0] & 0x1f) != 31`) canonical X.690 DER TLV at `[buf, buf + len)`, enforcing minimal DER length encoding, or `0` if invalid or truncated.

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = hlen` (`0` or `2..6`).
- Edge cases: `30 05 ...` (short SEQUENCE)->`2`; `30 81 80 ...`->`3`; `30 82 01 00 ...`->`4`; `30 81 7f` (non-minimal)->`0`; `30 82 00 ff` (leading zero)->`0`; `1f 20 01` (high-tag)->`0`; `<2` bytes->`0`.

## arm64

Return the total tag+length header byte count (`2..6`) of a low-tag-form (`(buf[0] & 0x1f) != 31`) canonical X.690 DER TLV at `[buf, buf + len)`, enforcing minimal DER length encoding, or `0` if invalid or truncated.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = hlen` (`0` or `2..6`).
- Edge cases: `30 05 ...` (short SEQUENCE)->`2`; `30 81 80 ...`->`3`; `30 82 01 00 ...`->`4`; `30 81 7f` (non-minimal)->`0`; `30 82 00 ff` (leading zero)->`0`; `1f 20 01` (high-tag)->`0`; `<2` bytes->`0`.
