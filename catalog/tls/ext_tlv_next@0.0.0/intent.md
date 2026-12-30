# tls/ext_tlv_next@0.0.0

Validate one RFC 8446 TLS Extension TLV `[buf, buf + len)` (`2-byte type || 2-byte big-endian data_len || data[data_len]`): returns the total TLV byte length `4 + data_len` (`4..len`) if `len >= 4` and `4 + data_len <= len`, or `-1` if truncated.

Pure leaf, 0 stack bytes.
