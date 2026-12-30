# tls/alpn_next_len@0.0.0

Validate one RFC 7301 §3.1 ALPN `ProtocolName` entry `[buf, buf + len)` (`1-byte proto_len || proto_bytes[proto_len]`): checks `len >= 2`, `proto_len = buf[0] >= 1`, and `1 + proto_len <= len`. Returns total entry byte length `1 + proto_len` (`2..256`), or `-1` if empty or truncated.

Pure leaf, 0 stack bytes.
