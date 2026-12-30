# tls/ext_find@0.0.0

Scan an RFC 8446 TLS extensions block `[buf, buf + len)` (`len <= 4096`) for the first extension TLV whose 16-bit big-endian `ExtensionType` equals `target_type` (`0..65535`). Returns the TLV's byte offset (`0..len - 4`) if found (with the matched TLV and all preceding TLVs fitting inside `len`), or `-1` if absent or malformed.

Pure leaf, 0 stack bytes.
