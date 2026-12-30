# der/tlv_total_len@0.0.0

Validate a complete low-tag canonical X.690 DER TLV within `[buf, buf + len)` (`len <= 4096`): checks `(buf[0] & 0x1f) != 31`, minimal DER length encoding (`0..127`, `0x81 128..255`, or `0x82 256..4094`), and `header_len + value_len <= len`. Returns the total TLV byte length (`2..len`), or `-1` if malformed or truncated.

Pure leaf, 0 stack bytes.
